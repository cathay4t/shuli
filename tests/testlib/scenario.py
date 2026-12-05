# SPDX-License-Identifier: Apache-2.0

"""Backend-neutral WiFi scenarios used by the interoperability tests."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class WifiScenario:
    key: str
    ssid: str
    security: str = "open"
    password: str | None = None
    station_password: str | None = None
    pmf: str = "disabled"
    sae_pwe: str = "h2e"
    channel: int = 1
    hw_mode: str = "g"
    hidden: bool = False
    expected_connect: bool = True

    @property
    def hostapd_sae_pwe(self) -> int:
        return {"auto": 2, "hnp": 0, "h2e": 1}[self.sae_pwe]

    @property
    def is_enterprise(self) -> bool:
        return self.security in {"wpa2-eap", "wpa3-eap"}

    @property
    def station_secret(self) -> str | None:
        return self.station_password or self.password

    @property
    def frequency_mhz(self) -> int | None:
        """Frequency hint for the configured channel, when known."""
        if self.hw_mode == "g" and 1 <= self.channel <= 13:
            return 2407 + 5 * self.channel
        if self.hw_mode == "g" and self.channel == 14:
            return 2484
        if self.hw_mode == "a" and 32 <= self.channel <= 177:
            return 5000 + 5 * self.channel
        return None


CERT_DIR = Path(__file__).resolve().parents[2] / "testdata" / "certs"
EAP_IDENTITY = "shuli-test"
EAP_SERVER_NAME = "eap-tls.test"


def eap_credentials() -> dict[str, Path | str]:
    return {
        "identity": EAP_IDENTITY,
        "server_name": EAP_SERVER_NAME,
        "ca_cert": CERT_DIR / "ca.pem",
        "client_cert": CERT_DIR / "client.pem",
        "client_key": CERT_DIR / "client.key",
        "server_cert": CERT_DIR / "server.pem",
        "server_key": CERT_DIR / "server.key",
    }


SCENARIOS = (
    WifiScenario("open", "Shuli-Interop-Open"),
    WifiScenario(
        "wpa2-psk",
        "Shuli-Interop-WPA2",
        security="wpa2-psk",
        password="12345678",
    ),
    WifiScenario(
        "wpa2-psk-sha256",
        "Shuli-Interop-WPA2-SHA256",
        security="wpa2-psk-sha256",
        password="12345678",
    ),
    WifiScenario(
        "wpa2-psk-pmf-optional",
        "Shuli-Interop-WPA2-PMF-Optional",
        security="wpa2-psk",
        password="12345678",
        pmf="optional",
    ),
    WifiScenario(
        "wpa2-psk-pmf-required",
        "Shuli-Interop-WPA2-PMF-Required",
        security="wpa2-psk",
        password="12345678",
        pmf="required",
    ),
    WifiScenario(
        "sae-h2e",
        "Shuli-Interop-SAE-H2E",
        security="sae",
        password="12345678",
        pmf="required",
        sae_pwe="h2e",
    ),
    WifiScenario(
        "sae-hnp",
        "Shuli-Interop-SAE-HnP",
        security="sae",
        password="12345678",
        pmf="required",
        sae_pwe="hnp",
    ),
    WifiScenario(
        "owe",
        "Shuli-Interop-OWE",
        security="owe",
        pmf="required",
    ),
    WifiScenario(
        "wpa2-enterprise",
        "Shuli-Interop-WPA2-EAP",
        security="wpa2-eap",
    ),
    WifiScenario(
        "wpa3-enterprise",
        "Shuli-Interop-WPA3-EAP",
        security="wpa3-eap",
        pmf="required",
    ),
    WifiScenario(
        "ft-psk",
        "Shuli-Interop-FT-PSK",
        security="ft-psk",
        password="12345678",
        pmf="optional",
    ),
    WifiScenario(
        "hidden-wpa2",
        "Shuli-Interop-Hidden-WPA2",
        security="wpa2-psk",
        password="12345678",
        hidden=True,
    ),
)

NEGATIVE_SCENARIOS = (
    WifiScenario(
        "wrong-password",
        "Shuli-Interop-Wrong-Password",
        security="wpa2-psk",
        password="12345678",
        station_password="wrong-password",
        expected_connect=False,
    ),
)
