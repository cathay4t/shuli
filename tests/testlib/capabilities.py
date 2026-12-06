# SPDX-License-Identifier: Apache-2.0

"""Fail-closed test environment requirements.

Mandatory CI must never turn a missing kernel module, tool, or privilege
into a passing skipped test.  Local developers can opt into skips with
``SHULI_TEST_ALLOW_SKIPS=1``; the opt-in is ignored under CI.
"""

import os
import re
import shutil
import tempfile

import pytest

from .cmdlib import exec_cmd

ALLOW_SKIPS_ENV = "SHULI_TEST_ALLOW_SKIPS"


def _local_skips_allowed() -> bool:
    return (
        os.environ.get(ALLOW_SKIPS_ENV) == "1"
        and os.environ.get("CI") != "true"
    )


def require(
    condition: bool, reason: str, *, module_level: bool = False
) -> None:
    """Require ``condition`` or fail (CI) / explicitly skip (local opt-in)."""
    if condition:
        return
    if _local_skips_allowed():
        pytest.skip(
            f"{reason}; local skip enabled by {ALLOW_SKIPS_ENV}=1",
            allow_module_level=module_level,
        )
    pytest.fail(
        f"{reason}. Install the prerequisite or, for local development "
        f"only, set {ALLOW_SKIPS_ENV}=1 to skip explicitly",
        pytrace=False,
    )


def hostapd_supports_key_mgmt(key_mgmt: str) -> bool:
    """Whether this hostapd build parses ``wpa_key_mgmt`` values.

    ``hostapd -t`` reports interface errors even when the configuration
    is valid, so inspect only the parser diagnostics.
    """
    hostapd = shutil.which("hostapd")
    if hostapd is None:
        return False
    config = f"""interface=__shuli-test0
driver=nl80211
hw_mode=g
channel=1
ssid=shuli-test
wpa=2
wpa_key_mgmt={key_mgmt}
rsn_pairwise=CCMP
ieee80211w=2
"""
    if key_mgmt != "OWE":
        config += "wpa_passphrase=12345678\n"
    with tempfile.NamedTemporaryFile(
        "w", suffix=".conf", delete=False
    ) as config_file:
        config_file.write(config)
        path = config_file.name
    try:
        _, out, err = exec_cmd([hostapd, "-t", path], check=False)
    finally:
        os.unlink(path)
    return (
        "invalid key_mgmt" not in out + err
        and "errors found in configuration file" not in out + err
    )


def require_root(*, module_level: bool = True) -> None:
    require(
        os.geteuid() == 0,
        "root privileges are required",
        module_level=module_level,
    )


def require_tools(*tools: str, module_level: bool = True) -> None:
    missing = [tool for tool in tools if shutil.which(tool) is None]
    require(
        not missing,
        f"required tools are missing: {', '.join(missing)}",
        module_level=module_level,
    )


def require_hwsim(*, module_level: bool = True) -> None:
    """Require root and a loadable ``mac80211_hwsim`` module."""
    require_root(module_level=module_level)
    require_tools(
        "ip", "iw", "modprobe", "ping", "udevadm",
        module_level=module_level,
    )
    result = exec_cmd(["modprobe", "-n", "mac80211_hwsim"], check=False)
    require(
        result[0] == 0,
        "mac80211_hwsim is not available in the running kernel",
        module_level=module_level,
    )


def require_file(path: str, reason: str, *, module_level: bool = True) -> None:
    require(os.path.isfile(path), reason, module_level=module_level)


def require_first_wifi_interface(
    mac: str, *, module_level: bool = True
) -> None:
    """Require the hwsim interface to be the first WiFi interface.

    ``interface: any`` deliberately selects the first WiFi netdev. Tests
    for that behavior are only meaningful on hosts where no physical WiFi
    interface is enumerated before the hwsim radio.
    """
    from .hwsim import get_nic_name_by_perm_mac

    expected = get_nic_name_by_perm_mac(mac)
    if expected is None:
        pytest.skip(f"no hwsim interface with MAC {mac}")
    result = exec_cmd(["ip", "-o", "link", "show"], check=False)
    if result[0] != 0:
        pytest.skip("failed to enumerate WiFi interfaces")
    interfaces = []
    for line in result[1].splitlines():
        match = re.match(r"^(\d+):\s+([^:@]+)(?:@[^:]+)?:", line)
        if match is None:
            continue
        name = match.group(2)
        if os.path.isdir(f"/sys/class/net/{name}/phy80211"):
            interfaces.append((int(match.group(1)), name))
    first = min(interfaces, default=(0, None))[1]
    if first != expected:
        pytest.skip(
            f"first WiFi interface is {first}, expected hwsim {expected}"
        )


def userland_version(tool: str) -> tuple[int, int]:
    _, out, err = exec_cmd([tool, "-v"], check=False)
    text = out + err
    match = re.search(r"\bv(\d+)\.(\d+)", text)
    require(match is not None, f"cannot parse {tool} version: {text}")
    return int(match.group(1)), int(match.group(2))


def require_userland_version(
    tool: str,
    minimum: tuple[int, int],
    reason: str,
    *,
    module_level: bool = True,
) -> None:
    version = userland_version(tool)
    require(
        version >= minimum,
        f"{tool} {minimum[0]}.{minimum[1]}+ is required for {reason}; "
        f"found {version[0]}.{version[1]}",
        module_level=module_level,
    )


def require_interop_userland(*, module_level: bool = True) -> None:
    """Require the independent implementations and their feature baseline."""
    require_tools(
        "hostapd", "hostapd_cli", "wpa_supplicant", "wpa_cli",
        module_level=module_level,
    )
    # OWE needs 2.8; FT and 802.11k/v process coverage needs 2.10.
    for tool in ("hostapd", "wpa_supplicant"):
        require_userland_version(
            tool,
            (2, 10),
            "the OWE, EAP-TLS, PMF, FT, and 802.11k/v matrix",
            module_level=module_level,
        )


def require_scenario_capabilities(
    scenario, backend: str, *, module_level: bool = False
) -> None:
    """Fail closed when a backend cannot express a scenario's features."""
    if backend in {"hostapd", "wpa_supplicant"}:
        tool = backend
        require_tools(tool, module_level=module_level)
        minimum = {
            "sae": (2, 2),
            "owe": (2, 8),
        }.get(scenario.security, (2, 0))
        require_userland_version(
            tool,
            minimum,
            f"scenario {scenario.key}",
            module_level=module_level,
        )
    if backend == "hostapd" and scenario.security == "owe":
        if not hostapd_supports_key_mgmt("OWE"):
            pytest.skip("hostapd was built without OWE support")
    if scenario.is_enterprise:
        from .scenario import eap_credentials

        for name, path in eap_credentials().items():
            if name in {
                "ca_cert",
                "client_cert",
                "client_key",
                "server_cert",
                "server_key",
            }:
                require_file(
                    str(path),
                    f"EAP-TLS credential is missing: {path}",
                    module_level=module_level,
                )
