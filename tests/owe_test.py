# SPDX-License-Identifier: Apache-2.0

import os
import shutil
import subprocess

import pytest

from .testlib.capabilities import (
    require_file,
    require_hwsim,
    require_tools,
)
from .testlib.cmdlib import exec_cmd
from .testlib.env import run_path
from .testlib.retry import retry_till_true_or_timeout
from .testlib.hwsim import binary
from .testlib.wifi import (
    AP_IP,
    AP_NIC,
    HWSIM0_PERM_MAC,
    HWSIM1_PERM_MAC,
    IPV4_BLOCK,
    TEST_NET_NS,
    TEST_NIC,
    TIMEOUT_SECS_SIM_WIFI_NICS,
    prepare_hwsim_nic,
    get_wifi_phy_name,
    has_sim_wifi_nics,
    unload_wifi_sim_kernel_module,
)


OWE_SSID = "Test-WIFI-OWE"
STA_IP = f"{IPV4_BLOCK}.10"

HOSTAPD_OWE_CONF_PATH = run_path("hostapd-owe.conf")
HOSTAPD_OWE_PID_PATH = run_path("hostapd-owe.pid")

require_hwsim()
require_tools("hostapd")

SHULI_OWE_CONFIG = run_path("owe-config.yml")
SHULI_OWE_LOG = run_path("owe-shulid.log")
CONNECT_TIMEOUT = 15

HOSTAPD_OWE_CONF = f"""
interface={AP_NIC}
driver=nl80211

hw_mode=g
channel=1
ssid={OWE_SSID}

wpa=2
wpa_key_mgmt=OWE
rsn_pairwise=CCMP
ieee80211w=2
"""


def hostapd_owe_is_up():
    output = exec_cmd(f"iw {TEST_NIC} scan".split(), check=False)[1]
    return OWE_SSID in output


def _hostapd_owe_bin():
    """Return the configured or system hostapd binary."""
    configured = os.environ.get("HOSTAPD_OWE_BIN")
    if configured:
        require_file(configured, f"HOSTAPD_OWE_BIN={configured} is missing")
        return configured
    return shutil.which("hostapd")


@pytest.fixture(scope="module")
def wifi_env_owe():
    hostapd_bin = _hostapd_owe_bin()

    exec_cmd("modprobe -r mac80211_hwsim".split(), check=False)
    exec_cmd(f"ip netns del {TEST_NET_NS}".split(), check=False)
    exec_cmd(f"ip netns add {TEST_NET_NS}".split())

    exec_cmd("modprobe mac80211_hwsim radios=2".split())
    assert retry_till_true_or_timeout(
        TIMEOUT_SECS_SIM_WIFI_NICS, has_sim_wifi_nics
    )

    prepare_hwsim_nic(HWSIM0_PERM_MAC, TEST_NIC)
    prepare_hwsim_nic(HWSIM1_PERM_MAC, AP_NIC)

    phy_id = get_wifi_phy_name(AP_NIC)
    exec_cmd(f"iw phy#{phy_id} set netns name {TEST_NET_NS}".split())
    exec_cmd(f"ip link set {TEST_NIC} up".split())
    exec_cmd(
        f"ip netns exec {TEST_NET_NS} ip link set {AP_NIC} up".split()
    )
    exec_cmd(
        f"ip netns exec {TEST_NET_NS} "
        f"ip addr add {AP_IP}/24 dev {AP_NIC}".split()
    )
    with open(HOSTAPD_OWE_CONF_PATH, "w") as fd:
        fd.write(HOSTAPD_OWE_CONF)
    exec_cmd(
        f"ip netns exec {TEST_NET_NS} {hostapd_bin} -B "
        f"-P {HOSTAPD_OWE_PID_PATH} {HOSTAPD_OWE_CONF_PATH}".split()
    )
    assert retry_till_true_or_timeout(5, hostapd_owe_is_up)

    yield

    if os.path.exists(HOSTAPD_OWE_PID_PATH):
        with open(HOSTAPD_OWE_PID_PATH) as fd:
            pid = fd.read().strip()
        if pid:
            exec_cmd(f"kill {pid}".split(), check=False)
        try:
            os.remove(HOSTAPD_OWE_PID_PATH)
        except FileNotFoundError:
            pass
    exec_cmd(f"ip netns del {TEST_NET_NS}".split(), check=False)
    retry_till_true_or_timeout(10, unload_wifi_sim_kernel_module)


@pytest.fixture(scope="module")
def shulid_owe_connection(wifi_env_owe):
    shuli_bin = str(binary("shulid", "shulid"))

    with open(SHULI_OWE_CONFIG, "w") as fd:
        fd.write(f"""---
version: 1
wifis:
  - ssid: {OWE_SSID}
    interface: {TEST_NIC}
""")

    log_f = open(SHULI_OWE_LOG, "w")
    daemon_proc = subprocess.Popen(
        [shuli_bin, SHULI_OWE_CONFIG],
        stdout=log_f,
        stderr=subprocess.STDOUT,
        env={**os.environ, "RUST_LOG": "info"},
        start_new_session=True,
    )
    try:
        assert retry_till_true_or_timeout(
            CONNECT_TIMEOUT, shulid_owe_connected
        ), "shulid did not connect to OWE AP; log:\n" + _read_log()
    except BaseException:
        if daemon_proc.poll() is not None:
            print(f"shulid exited early with rc={daemon_proc.returncode}")
        raise
    yield daemon_proc
    daemon_proc.terminate()
    try:
        daemon_proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        daemon_proc.kill()
        daemon_proc.wait()


def shulid_owe_connected():
    if not os.path.exists(SHULI_OWE_LOG):
        return False
    return "connection established" in _read_log()


def _read_log():
    with open(SHULI_OWE_LOG) as fd:
        return fd.read()


def ping_ap():
    rc, _, _ = exec_cmd(f"ping -I {TEST_NIC} {AP_IP} -c 1 -w 2".split(), check=False)
    return rc == 0


def _add_sta_ip():
    rc, _, _ = exec_cmd(
        f"ip addr add {STA_IP}/24 dev {TEST_NIC}".split(), check=False
    )
    if rc != 0:
        _, out, _ = exec_cmd(f"ip addr show {TEST_NIC}".split(), check=False)
        assert f"{STA_IP}/24" in out


class TestOweWifi:
    def test_shulid_establishes_owe_connection(
        self, shulid_owe_connection
    ):
        assert shulid_owe_connection.poll() is None
        assert "connection established" in _read_log()

    def test_owe_data_path(self, shulid_owe_connection):
        exec_cmd(f"ip link set {TEST_NIC} up".split())
        _add_sta_ip()
        assert retry_till_true_or_timeout(5, ping_ap)
