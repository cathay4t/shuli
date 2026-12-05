# SPDX-License-Identifier: Apache-2.0

"""Station process backends for shulid and wpa_supplicant."""

import os
import shutil
import subprocess
from pathlib import Path

from .cmdlib import exec_cmd
from .capabilities import require_tools
from .hwsim import TEST_NIC, binary, ensure_run_dir, wait_for
from .scenario import WifiScenario


class StaBackend:
    name = "sta"

    def __init__(self, scenario: WifiScenario):
        self.scenario = scenario
        self.proc: subprocess.Popen | None = None
        self.log_path: Path | None = None
        self.config_path: Path | None = None
        self.log_file = None

    def start(self) -> None:
        raise NotImplementedError

    def wait_connected(self, timeout: float = 20.0) -> None:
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

    def _read_log(self) -> str:
        if self.log_path and self.log_path.exists():
            return self.log_path.read_text(errors="replace")
        return ""


class ShulidBackend(StaBackend):
    name = "shulid"

    def start(self) -> None:
        out = ensure_run_dir()
        self.config_path = out / f"{self.scenario.key}-shulid.yml"
        self.log_path = out / f"{self.scenario.key}-shulid.log"
        password = (
            f'    password: "{self.scenario.password}"\n'
            if self.scenario.password
            else ""
        )
        self.config_path.write_text(
            f"""---
version: 1
wifis:
  - ssid: {self.scenario.ssid}
    interface: {TEST_NIC}
{password}"""
        )
        self.log_file = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            [str(binary("shulid", "shulid")), str(self.config_path)],
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            env={**os.environ, "RUST_LOG": "info"},
            start_new_session=True,
        )
        self.wait_connected()

    def wait_connected(self, timeout: float = 20.0) -> None:
        ok = wait_for(
            lambda: "connection established" in self._read_log(), timeout
        )
        if not ok:
            raise RuntimeError(
                f"shulid did not connect; log:\n{self._read_log()}"
            )


class WpaSupplicantBackend(StaBackend):
    name = "wpa_supplicant"

    def start(self) -> None:
        require_tools("wpa_supplicant", "wpa_cli", module_level=False)
        executable = shutil.which("wpa_supplicant")
        out = ensure_run_dir()
        self.control_dir = out / f"{self.scenario.key}-wpa-ctrl"
        self.control_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = out / f"{self.scenario.key}-wpa.conf"
        self.log_path = out / f"{self.scenario.key}-wpa.log"
        self.config_path.write_text(self._config())
        self.log_file = open(self.log_path, "w")
        debug = ["-dd"] if os.environ.get("SHULI_WPA_DEBUG") == "1" else []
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
                "-f",
                str(self.log_path),
            ],
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.wait_connected()

    def _config(self) -> str:
        sae_pwe = (
            f"sae_pwe={self.scenario.sae_pwe}\n"
            if self.scenario.security == "sae"
            else ""
        )
        base = f"""ctrl_interface={self.control_dir}
update_config=1
{sae_pwe}"""
        if self.scenario.security == "wpa2-psk":
            return base + f"""
network={{
    ssid="{self.scenario.ssid}"
    key_mgmt=WPA-PSK
    psk="{self.scenario.password}"
}}
"""
        if self.scenario.security == "sae":
            return base + f"""
network={{
    ssid="{self.scenario.ssid}"
    key_mgmt=SAE
    sae_password="{self.scenario.password}"
    ieee80211w=2
}}
"""
        if self.scenario.security == "owe":
            return base + f"""
network={{
    ssid="{self.scenario.ssid}"
    key_mgmt=OWE
    ieee80211w=2
}}
"""
        return base + f"""
network={{
    ssid="{self.scenario.ssid}"
    key_mgmt=NONE
}}
"""

    def wait_connected(self, timeout: float = 20.0) -> None:
        def connected() -> bool:
            rc, out, _ = exec_cmd(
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
            return rc == 0 and "wpa_state=COMPLETED" in out

        if not wait_for(connected, timeout):
            rc, status, status_err = exec_cmd(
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
            rc2, networks, networks_err = exec_cmd(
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
                + f"\nwpa_cli status rc={rc}: {status}{status_err}"
                + f"\nwpa_cli list_networks rc={rc2}: "
                + f"{networks}{networks_err}"
            )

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
