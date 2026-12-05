# SPDX-License-Identifier: Apache-2.0

"""AP process backends for shuli-apd and hostapd."""

import os
import shutil
import subprocess
from pathlib import Path

from .capabilities import require_scenario_capabilities
from .cmdlib import exec_cmd
from .hwsim import (
    AP_NIC,
    HWSIM1_PERM_MAC,
    TEST_NET_NS,
    binary,
    ensure_run_dir,
    scan_contains,
    scan_contains_bssid,
    wait_for,
)
from .scenario import WifiScenario, eap_credentials


PMF_HOSTAPD = {"disabled": 0, "optional": 1, "required": 2}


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
        require_scenario_capabilities(self.scenario, self.name)

    def deauthenticate(self, mac: str) -> None:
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

    def wait_ready(self, timeout: float = 20.0) -> None:
        if self.scenario.hidden:
            # A hidden AP has no SSID in scan results. Wait for its
            # BSSID so the test does not depend on the beacon contents.
            ready = lambda: scan_contains_bssid(HWSIM1_PERM_MAC)
            target = HWSIM1_PERM_MAC
        else:
            ready = lambda: scan_contains(self.scenario.ssid)
            target = self.scenario.ssid
        if not wait_for(ready, timeout):
            raise RuntimeError(
                f"{self.name} did not advertise {target}; "
                f"log: {self._read_log()}"
            )

    def _read_log(self) -> str:
        if self.log_path and self.log_path.exists():
            return self.log_path.read_text(errors="replace")
        return ""


class ShuliApdBackend(ApBackend):
    name = "shuli-apd"

    def start(self) -> None:
        super().start()
        out = ensure_run_dir()
        self.config_path = out / f"{self.scenario.key}-shuli-apd.yml"
        self.log_path = out / f"{self.scenario.key}-shuli-apd.log"
        self.control_dir = out / f"{self.scenario.key}-apd.sock"
        self.control_dir.unlink(missing_ok=True)
        self.config_path.write_text(self._config(out))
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

    def deauthenticate(self, mac: str) -> None:
        rc, out, err = exec_cmd(
            [
                "ip",
                "netns",
                "exec",
                TEST_NET_NS,
                str(binary("shuli-apctl", "shuli-apd")),
                "-p",
                str(self.control_dir),
                "disassociate",
                mac,
            ],
            check=False,
        )
        if rc != 0:
            raise RuntimeError(
                f"shuli-apctl failed to deauthenticate {mac}: {out}{err}"
            )

    def _security(self, out: Path) -> str:
        scenario = self.scenario
        if scenario.is_enterprise:
            creds = eap_credentials()
            users = out / f"{scenario.key}-eap-users"
            users.write_text(f'"{creds["identity"]}" TLS\n')
            return f"""
        security:
          mode: {scenario.security}
          pmf: {scenario.pmf}
          eap:
            ca_cert: "{creds["ca_cert"]}"
            server_cert: "{creds["server_cert"]}"
            private_key: "{creds["server_key"]}"
            users: "{users}"
"""
        if scenario.security in {"wpa2-psk", "wpa2-psk-sha256"}:
            return f"""
        security:
          mode: {scenario.security}
          passphrase: "{scenario.password}"
          pmf: {scenario.pmf}
"""
        if scenario.security == "sae":
            return f"""
        security:
          mode: sae
          sae_password: "{scenario.password}"
          pmf: required
          sae_pwe: {scenario.sae_pwe}
"""
        if scenario.security == "ft-psk":
            return f"""
        security:
          mode: ft-psk
          passphrase: "{scenario.password}"
          pmf: {scenario.pmf}
          ft:
            mobility_domain: a1b2
"""
        if scenario.security == "owe":
            return """
        security:
          mode: owe
          pmf: required
"""
        if scenario.security == "open":
            return ""
        raise ValueError(f"unsupported shuli-apd security: {scenario.security}")

    def _config(self, out: Path) -> str:
        hidden = (
            "\n        ignore_broadcast_ssid: 2"
            if self.scenario.hidden
            else ""
        )
        return f"""---
control_socket: {self.control_dir}
radios:
  - interface: {AP_NIC}
    channel: {self.scenario.channel}
    hw_mode: {self.scenario.hw_mode}
    bss:
      - ssid: {self.scenario.ssid}{hidden}
{self._security(out)}"""


class HostapdBackend(ApBackend):
    name = "hostapd"

    def start(self) -> None:
        super().start()
        executable = shutil.which("hostapd")
        out = ensure_run_dir()
        self.control_dir = out / f"{self.scenario.key}-hostapd-ctrl"
        shutil.rmtree(self.control_dir, ignore_errors=True)
        self.control_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = out / f"{self.scenario.key}-hostapd.conf"
        self.log_path = out / f"{self.scenario.key}-hostapd.log"
        self.config_path.write_text(self._config(out))
        self.log_file = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                TEST_NET_NS,
                executable,
                str(self.config_path),
            ],
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.wait_ready()

    def deauthenticate(self, mac: str) -> None:
        rc, out, err = exec_cmd(
            [
                "hostapd_cli",
                "-p",
                str(self.control_dir),
                "-i",
                AP_NIC,
                "deauthenticate",
                mac,
            ],
            check=False,
        )
        if rc != 0:
            raise RuntimeError(
                f"hostapd_cli failed to deauthenticate {mac}: {out}{err}"
            )

    def _security(self, out: Path) -> str:
        scenario = self.scenario
        ieee80211w = PMF_HOSTAPD[scenario.pmf]
        if scenario.security in {"wpa2-psk", "wpa2-psk-sha256"}:
            key_mgmt = (
                "WPA-PSK-SHA256"
                if scenario.security == "wpa2-psk-sha256"
                else "WPA-PSK"
            )
            return f"""wpa=2
wpa_key_mgmt={key_mgmt}
rsn_pairwise=CCMP
wpa_passphrase={scenario.password}
ieee80211w={ieee80211w}
"""
        if scenario.security == "sae":
            return f"""wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
ieee80211w=2
sae_pwe={scenario.hostapd_sae_pwe}
sae_password={scenario.password}
"""
        if scenario.security == "ft-psk":
            return f"""wpa=2
wpa_key_mgmt=FT-PSK
rsn_pairwise=CCMP
wpa_passphrase={scenario.password}
ieee80211w={ieee80211w}
mobility_domain=a1b2
nas_identifier=shuli-interop
"""
        if scenario.security == "owe":
            return """wpa=2
wpa_key_mgmt=OWE
rsn_pairwise=CCMP
ieee80211w=2
"""
        if scenario.is_enterprise:
            creds = eap_credentials()
            users = out / f"{scenario.key}-hostapd-eap-users"
            users.write_text(f'"{creds["identity"]}" TLS\n')
            key_mgmt = (
                "WPA-EAP-SHA256"
                if scenario.security == "wpa3-eap"
                else "WPA-EAP"
            )
            return f"""wpa=2
wpa_key_mgmt={key_mgmt}
rsn_pairwise=CCMP
ieee80211w={ieee80211w}
ieee8021x=1
eap_server=1
eap_user_file={users}
ca_cert={creds["ca_cert"]}
server_cert={creds["server_cert"]}
private_key={creds["server_key"]}
own_ip_addr=127.0.0.1
tls_flags=[ENABLE-TLSv1.3]
"""
        return """wpa=0
auth_algs=1
macaddr_acl=0
"""

    def _config(self, out: Path) -> str:
        base = f"""interface={AP_NIC}
driver=nl80211
ctrl_interface={self.control_dir}
hw_mode={self.scenario.hw_mode}
channel={self.scenario.channel}
ssid={self.scenario.ssid}
ignore_broadcast_ssid={2 if self.scenario.hidden else 0}
"""
        return base + self._security(out)


def make_ap_backend(name: str, scenario: WifiScenario) -> ApBackend:
    if name == "shuli-apd":
        return ShuliApdBackend(scenario)
    if name == "hostapd":
        return HostapdBackend(scenario)
    raise ValueError(f"unknown AP backend: {name}")
