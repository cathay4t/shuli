# SPDX-License-Identifier: Apache-2.0

"""Station process backends for shulid and wpa_supplicant."""

import os
import shutil
import subprocess
from pathlib import Path

from .capabilities import require_scenario_capabilities
from .cmdlib import exec_cmd
from .hwsim import TEST_NIC, binary, ensure_run_dir, wait_for
from .scenario import WifiScenario, eap_credentials


PMF_WPA = {"disabled": 0, "optional": 1, "required": 2}
SAE_PWE_WPA = {"auto": 2, "hnp": 0, "h2e": 1}


class StaBackend:
    name = "sta"

    def __init__(self, scenario: WifiScenario):
        self.scenario = scenario
        self.proc: subprocess.Popen | None = None
        self.log_path: Path | None = None
        self.config_path: Path | None = None
        self.log_file = None

    def start(self, *, wait: bool = True) -> None:
        require_scenario_capabilities(self.scenario, self.name)

    def wait_connected(self, timeout: float = 20.0, *, since: int = 0) -> None:
        raise NotImplementedError

    def wait_failure(self, timeout: float = 20.0) -> None:
        raise NotImplementedError

    def connection_count(self) -> int:
        return 0

    def is_connected(self) -> bool:
        return False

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

    def _read_log(self) -> str:
        if self.log_path and self.log_path.exists():
            return self.log_path.read_text(errors="replace")
        return ""


class ShulidBackend(StaBackend):
    name = "shulid"

    def start(self, *, wait: bool = True) -> None:
        super().start(wait=wait)
        out = ensure_run_dir()
        self.config_path = out / f"{self.scenario.key}-shulid.yml"
        self.log_path = out / f"{self.scenario.key}-shulid.log"
        self.config_path.write_text(self._config())
        self.log_file = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            [str(binary("shulid", "shulid")), str(self.config_path)],
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            env={**os.environ, "RUST_LOG": "info"},
            start_new_session=True,
        )
        if wait:
            self.wait_connected()

    def _config(self) -> str:
        scenario = self.scenario
        password = (
            f'    password: "{scenario.station_secret}"\n'
            if scenario.station_secret
            else ""
        )
        hidden = "    hidden: true\n" if scenario.hidden else ""
        sae_pwe = (
            f"    sae_pwe: {scenario.sae_pwe}\n"
            if scenario.security == "sae"
            else ""
        )
        eap = ""
        hints = ""
        if scenario.frequency_mhz is not None:
            hints = (
                "    hints:\n"
                f"      frequencies-mhz: [{scenario.frequency_mhz}]\n"
            )
        if scenario.is_enterprise:
            creds = eap_credentials()
            eap = f"""    eap:
      identity: {creds["identity"]}
      ca_cert: {creds["ca_cert"]}
      client_cert: {creds["client_cert"]}
      client_key: {creds["client_key"]}
      server_name: {creds["server_name"]}
"""
        return f"""---
version: 1
wifis:
  - ssid: {scenario.ssid}
    interface: {TEST_NIC}
{password}{hidden}{sae_pwe}{hints}{eap}"""

    def wait_connected(self, timeout: float = 20.0, *, since: int = 0) -> None:
        ok = wait_for(
            lambda: self.connection_count() > since, timeout
        )
        if not ok:
            raise RuntimeError(
                f"shulid did not connect; log:\n{self._read_log()}"
            )

    def wait_failure(self, timeout: float = 20.0) -> None:
        def failed() -> bool:
            log = self._read_log()
            return (
                "authentication failed on" in log
                or "connection failed on" in log
            )

        if not wait_for(failed, timeout):
            raise RuntimeError(
                f"shulid did not report the failed authentication; "
                f"log:\n{self._read_log()}"
            )

    def connection_count(self) -> int:
        return self._read_log().count("connection established")

    def is_connected(self) -> bool:
        return self.connection_count() > 0


class WpaSupplicantBackend(StaBackend):
    name = "wpa_supplicant"

    def start(self, *, wait: bool = True) -> None:
        super().start(wait=wait)
        executable = shutil.which("wpa_supplicant")
        out = ensure_run_dir()
        self.control_dir = out / f"{self.scenario.key}-wpa-ctrl"
        self.control_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = out / f"{self.scenario.key}-wpa.conf"
        self.log_path = out / f"{self.scenario.key}-wpa.log"
        self.config_path.write_text(self._config())
        self.log_file = open(self.log_path, "w")
        debug = ["-dd"] if os.environ.get("SHULI_WPA_DEBUG") == "1" else ["-d"]
        self.proc = subprocess.Popen(
            [
                executable,
                "-i",
                TEST_NIC,
                "-c",
                str(self.config_path),
                "-D",
                "nl80211",
                *debug,
            ],
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        if wait:
            self.wait_connected()

    def _network_security(self) -> str:
        scenario = self.scenario
        ieee80211w = PMF_WPA[scenario.pmf]
        if scenario.security in {"wpa2-psk", "wpa2-psk-sha256"}:
            key_mgmt = (
                "WPA-PSK-SHA256"
                if scenario.security == "wpa2-psk-sha256"
                else "WPA-PSK"
            )
            return f"""    key_mgmt={key_mgmt}
    psk="{scenario.station_secret}"
    ieee80211w={ieee80211w}
"""
        if scenario.security == "ft-psk":
            return f"""    key_mgmt=FT-PSK
    psk="{scenario.station_secret}"
    ieee80211w={ieee80211w}
"""
        if scenario.security == "sae":
            return f"""    key_mgmt=SAE
    sae_password="{scenario.station_secret}"
    ieee80211w=2
"""
        if scenario.security == "owe":
            return """    key_mgmt=OWE
    ieee80211w=2
"""
        if scenario.is_enterprise:
            creds = eap_credentials()
            key_mgmt = (
                "WPA-EAP-SHA256"
                if scenario.security == "wpa3-eap"
                else "WPA-EAP"
            )
            return f"""    key_mgmt={key_mgmt}
    eap=TLS
    identity="{creds["identity"]}"
    ca_cert="{creds["ca_cert"]}"
    client_cert="{creds["client_cert"]}"
    private_key="{creds["client_key"]}"
    domain_suffix_match="{creds["server_name"]}"
    ieee80211w={ieee80211w}
    phase1="tls_disable_tlsv1_3=0"
"""
        return "    key_mgmt=NONE\n"

    def _config(self) -> str:
        scenario = self.scenario
        sae_pwe = (
            f"sae_pwe={SAE_PWE_WPA[scenario.sae_pwe]}\n"
            if scenario.security == "sae"
            else ""
        )
        hidden = "    scan_ssid=1\n" if scenario.hidden else ""
        scan_freq = (
            f"    scan_freq={scenario.frequency_mhz}\n"
            if scenario.frequency_mhz is not None
            else ""
        )
        return f"""ctrl_interface={self.control_dir}
update_config=1
{sae_pwe}
network={{
    ssid="{scenario.ssid}"
{hidden}{scan_freq}{self._network_security()}}}
"""

    def _status(self) -> str:
        rc, out, err = exec_cmd(
            [
                "wpa_cli",
                "-p",
                str(self.control_dir),
                "-i",
                TEST_NIC,
                "status",
            ],
            check=False,
        )
        return out + err if rc == 0 else ""

    def wait_connected(self, timeout: float = 20.0, *, since: int = 0) -> None:
        def connected() -> bool:
            return "wpa_state=COMPLETED" in self._status()

        if not wait_for(connected, timeout):
            rc, networks, networks_err = exec_cmd(
                [
                    "wpa_cli",
                    "-p",
                    str(self.control_dir),
                    "-i",
                    TEST_NIC,
                    "list_networks",
                ],
                check=False,
            )
            raise RuntimeError(
                "wpa_supplicant did not connect; log:\n"
                + self._read_log()
                + f"\nwpa_cli status: {self._status()}"
                + f"\nwpa_cli list_networks rc={rc}: "
                + f"{networks}{networks_err}"
            )

    def wait_failure(self, timeout: float = 20.0) -> None:
        def failed() -> bool:
            log = self._read_log()
            return (
                "pre-shared key may be incorrect" in log
                or "4-Way Handshake failed" in log
            )

        if not wait_for(failed, timeout):
            raise RuntimeError(
                "wpa_supplicant did not report the failed authentication; "
                f"status: {self._status()}\nlog:\n{self._read_log()}"
            )

    def is_connected(self) -> bool:
        return "wpa_state=COMPLETED" in self._status()

    def stop(self) -> None:
        if self.proc is not None and self.control_dir:
            exec_cmd(
                [
                    "wpa_cli",
                    "-p",
                    str(self.control_dir),
                    "-i",
                    TEST_NIC,
                    "terminate",
                ],
                check=False,
            )
        super().stop()


def make_sta_backend(name: str, scenario: WifiScenario) -> StaBackend:
    if name == "shulid":
        return ShulidBackend(scenario)
    if name == "wpa_supplicant":
        return WpaSupplicantBackend(scenario)
    raise ValueError(f"unknown STA backend: {name}")
