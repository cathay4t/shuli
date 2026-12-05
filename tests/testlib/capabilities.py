# SPDX-License-Identifier: Apache-2.0

"""Fail-closed test environment requirements.

Mandatory CI must never turn a missing kernel module, tool, or privilege
into a passing skipped test.  Local developers can opt into skips with
``SHULI_TEST_ALLOW_SKIPS=1``; the opt-in is ignored under CI.
"""

import os
import shutil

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
    require(
        expected is not None,
        f"no hwsim interface with MAC {mac}",
        module_level=module_level,
    )
    result = exec_cmd(["iw", "dev"], check=False)
    require(
        result[0] == 0,
        "failed to enumerate WiFi interfaces",
        module_level=module_level,
    )
    first = None
    for line in result[1].splitlines():
        line = line.strip()
        if line.startswith("Interface "):
            first = line.split(None, 1)[1]
            break
    require(
        first == expected,
        f"first WiFi interface is {first}, expected hwsim {expected}",
        module_level=module_level,
    )
