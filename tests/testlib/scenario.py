# SPDX-License-Identifier: Apache-2.0

"""Backend-neutral WiFi scenarios used by the interoperability tests."""

from dataclasses import dataclass


@dataclass(frozen=True)
class WifiScenario:
    key: str
    ssid: str
    security: str = "open"
    password: str | None = None
    pmf: str = "disabled"
    sae_pwe: int = 2
    channel: int = 1
    hw_mode: str = "g"
    hidden: bool = False


SCENARIOS = (
    WifiScenario("open", "Shuli-Interop-Open"),
    WifiScenario(
        "wpa2-psk",
        "Shuli-Interop-WPA2",
        security="wpa2-psk",
        password="12345678",
    ),
    WifiScenario(
        "sae",
        "Shuli-Interop-SAE",
        security="sae",
        password="12345678",
        pmf="required",
    ),
)
