# SPDX-License-Identifier: Apache-2.0

"""AP process backends for shuli-apd and hostapd."""

import os
import shutil
import subprocess
from pathlib import Path

from .hwsim import (
    AP_NIC,
    TEST_NET_NS,
    binary,
    ensure_run_dir,
    scan_contains,
    wait_for,
)
from .scenario import WifiScenario


class ApBackend:
    name = "ap"

    def __init__(self, scenario: WifiScenario):
        self.scenario = scenario
        self.proc: subprocess.Popen | None = None
        self.log_path: Path | None = None
        self.config_path: Path | None = None
        self.pid_path: Path | None = None
        self.control_dir: Path | None = None
        self.log_file = None

    def start(self) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.proc = None
        if self.log_file is not None:
            self.log_file.close()
            self.log_file = None

    def wait_ready(self, timeout: float = 10.0) -> None:
        if not wait_for(lambda: scan_contains(self.scenario.ssid), timeout):
            raise RuntimeError(
                f"{self.name} did not advertise {self.scenario.ssid}; "
                f"log: {self._read_log()}"
            )

    def _read_log(self) -> str:
        if self.log_path and self.log_path.exists():
            return self.log_path.read_text(errors="replace")
        return ""


class ShuliApdBackend(ApBackend):
    name = "shuli-apd"

    def start(self) -> None:
        out = ensure_run_dir()
        self.config_path = out / f"{self.scenario.key}-shuli-apd.yml"
        self.log_path = out / f"{self.scenario.key}-shuli-apd.log"
        self.control_dir = out / f"{self.scenario.key}-apd.sock"
        self.config_path.write_text(self._config())
        self.log_file = open(self.log_path, "w")
        env = {**os.environ, "RUST_LOG": "info"}
        self.proc = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                TEST_NET_NS,
                str(binary("shuli-apd", "shuli-apd")),
                "-c",
                str(self.config_path),
            ],
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            env=env,
            start_new_session=True,
        )
        self.wait_ready()

    def _config(self) -> str:
        security = ""
        if self.scenario.security == "wpa2-psk":
            security = """
        security:
          mode: wpa2-psk
          passphrase: "{}"
          pmf: {}
""".format(self.scenario.password, self.scenario.pmf)
        elif self.scenario.security == "sae":
            security = """
        security:
          mode: sae
          sae_password: "{}"
          pmf: required
          sae_pwe: h2e
""".format(self.scenario.password)
        elif self.scenario.security == "owe":
            security = """
        security:
          mode: owe
          pmf: required
"""
        return f"""---
control_socket: {self.control_dir}
radios:
  - interface: {AP_NIC}
    channel: {self.scenario.channel}
    hw_mode: {self.scenario.hw_mode}
    bss:
      - ssid: {self.scenario.ssid}
{security}"""


class HostapdBackend(ApBackend):
    name = "hostapd"

    def start(self) -> None:
        executable = shutil.which("hostapd")
        if not executable:
            import pytest

            pytest.skip("hostapd is not installed")
        out = ensure_run_dir()
        self.config_path = out / f"{self.scenario.key}-hostapd.conf"
        self.log_path = out / f"{self.scenario.key}-hostapd.log"
        self.config_path.write_text(self._config())
        self.log_file = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                TEST_NET_NS,
                executable,
                "-f",
                str(self.log_path),
                str(self.config_path),
            ],
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.wait_ready()

    def _config(self) -> str:
        base = f"""interface={AP_NIC}
driver=nl80211
hw_mode={self.scenario.hw_mode}
channel={self.scenario.channel}
ssid={self.scenario.ssid}
ignore_broadcast_ssid={1 if self.scenario.hidden else 0}
"""
        if self.scenario.security == "wpa2-psk":
            return base + f"""wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase={self.scenario.password}
ieee80211w={0 if self.scenario.pmf == "disabled" else 1}
"""
        if self.scenario.security == "sae":
            return base + f"""wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
ieee80211w=2
sae_pwe={self.scenario.sae_pwe}
sae_password={self.scenario.password}
"""
        if self.scenario.security == "owe":
            return base + """wpa=2
wpa_key_mgmt=OWE
rsn_pairwise=CCMP
ieee80211w=2
"""
        return base + """wpa=0
auth_algs=1
macaddr_acl=0
"""


def make_ap_backend(name: str, scenario: WifiScenario) -> ApBackend:
    if name == "shuli-apd":
        return ShuliApdBackend(scenario)
    if name == "hostapd":
        return HostapdBackend(scenario)
    raise ValueError(f"unknown AP backend: {name}")
