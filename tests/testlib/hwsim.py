# SPDX-License-Identifier: Apache-2.0

"""mac80211_hwsim and network-namespace lifecycle helpers."""

import json
import re
import subprocess
import time
from pathlib import Path

from .cmdlib import exec_cmd
from .env import run_path, unique_name
from .retry import retry_till_true_or_timeout

HWSIM0_PERM_MAC = "02:00:00:00:00:00"
HWSIM1_PERM_MAC = "02:00:00:00:01:00"
TEST_NIC = "test-wlan0"
AP_NIC = "wifi_ap"
AP_IP = "192.0.2.1"
STA_IP = "192.0.2.10"
TEST_NET_NS = unique_name("shuli-interop")
TIMEOUT_SECS_SIM_WIFI_NICS = 30


def project_dir() -> Path:
    return Path(__file__).resolve().parents[2]


def binary(name: str, package: str | None = None) -> Path:
    path = project_dir() / "target" / "debug" / name
    if path.exists():
        return path
    cmd = ["cargo", "build"]
    if package:
        cmd += ["-p", package]
    subprocess.run(cmd, cwd=project_dir(), check=True)
    if not path.exists():
        raise RuntimeError(f"cargo did not build {name}")
    return path


def build_shuli_binaries() -> None:
    binary("shulid", "shulid")
    binary("shuli-apd", "shuli-apd")
    binary("shuli-apctl", "shuli-apd")


def netns_exec(args: list[str], check: bool = True):
    cmd = ["ip", "netns", "exec", TEST_NET_NS, *args]
    return exec_cmd(cmd, check=check)


def get_nic_name_by_perm_mac(mac: str) -> str | None:
    rc, out, _ = exec_cmd(["ip", "-j", "link", "show"], check=False)
    if rc != 0:
        return None
    for link in json.loads(out):
        if link.get("address") == mac:
            return link["ifname"]
    return None


def get_wifi_phy_name(nic: str) -> str:
    out = exec_cmd(["iw", "dev", nic, "info"])[1]
    match = re.search(r"wiphy ([0-9]+)", out)
    if not match:
        raise RuntimeError(f"cannot find wiphy for {nic}")
    return match.group(1)


def has_hwsim_nics() -> bool:
    exec_cmd(["udevadm", "settle"], check=False)
    return bool(
        get_nic_name_by_perm_mac(HWSIM0_PERM_MAC)
        and get_nic_name_by_perm_mac(HWSIM1_PERM_MAC)
    )


def scan_contains(ssid: str) -> bool:
    rc, out, _ = exec_cmd(["iw", TEST_NIC, "scan"], check=False)
    return rc == 0 and ssid in out


def add_station_ip() -> None:
    rc, _, _ = exec_cmd(
        ["ip", "addr", "add", f"{STA_IP}/24", "dev", TEST_NIC],
        check=False,
    )
    if rc != 0:
        _, out, _ = exec_cmd(["ip", "addr", "show", TEST_NIC], check=False)
        if f"{STA_IP}/24" not in out:
            raise RuntimeError(f"failed to assign {STA_IP} to {TEST_NIC}")


def ping_ap() -> bool:
    rc, _, _ = exec_cmd(
        ["ping", "-I", TEST_NIC, "-c", "1", "-W", "2", AP_IP],
        check=False,
    )
    return rc == 0


class HwsimEnv:
    """A pair of hwsim radios with the AP radio in its own netns."""

    def __init__(self):
        self.started = False

    def setup(self) -> None:
        exec_cmd(["modprobe", "-r", "mac80211_hwsim"], check=False)
        exec_cmd(["ip", "netns", "del", TEST_NET_NS], check=False)
        exec_cmd(["ip", "netns", "add", TEST_NET_NS])
        exec_cmd(["modprobe", "mac80211_hwsim", "radios=2"])
        if not retry_till_true_or_timeout(
            TIMEOUT_SECS_SIM_WIFI_NICS, has_hwsim_nics
        ):
            raise RuntimeError("hwsim radios did not appear")

        sta = get_nic_name_by_perm_mac(HWSIM0_PERM_MAC)
        ap = get_nic_name_by_perm_mac(HWSIM1_PERM_MAC)
        if not sta or not ap:
            raise RuntimeError("cannot find hwsim interfaces")
        if sta != TEST_NIC:
            exec_cmd(["ip", "link", "set", sta, "name", TEST_NIC])
        if ap != AP_NIC:
            exec_cmd(["ip", "link", "set", ap, "name", AP_NIC])

        phy = get_wifi_phy_name(AP_NIC)
        exec_cmd(["iw", f"phy#{phy}", "set", "netns", "name", TEST_NET_NS])
        exec_cmd(["ip", "link", "set", TEST_NIC, "up"])
        netns_exec(["ip", "link", "set", AP_NIC, "up"])
        netns_exec(["ip", "addr", "add", f"{AP_IP}/24", "dev", AP_NIC])
        add_station_ip()
        self.started = True
        time.sleep(0.2)

    def reset_station(self) -> None:
        exec_cmd(
            ["ip", "addr", "flush", "dev", TEST_NIC],
            check=False,
        )
        exec_cmd(["ip", "link", "set", TEST_NIC, "down"], check=False)
        exec_cmd(["ip", "link", "set", TEST_NIC, "up"], check=False)
        add_station_ip()

    def cleanup(self) -> None:
        exec_cmd(["ip", "link", "set", TEST_NIC, "down"], check=False)
        exec_cmd(["ip", "netns", "del", TEST_NET_NS], check=False)
        retry_till_true_or_timeout(
            10,
            lambda: exec_cmd(
                ["modprobe", "-r", "mac80211_hwsim"], check=False
            )[0]
            == 0,
        )
        self.started = False


def run_dir() -> Path:
    return Path(run_path("interop"))


def ensure_run_dir() -> Path:
    path = run_dir()
    path.mkdir(parents=True, exist_ok=True)
    return path


def wait_for(condition, timeout: float = 10.0, interval: float = 0.2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(interval)
    return False
