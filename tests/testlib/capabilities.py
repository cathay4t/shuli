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


def require(condition: bool, reason: str) -> None:
    """Require ``condition`` or fail (CI) / explicitly skip (local opt-in)."""
    if condition:
        return
    if _local_skips_allowed():
        pytest.skip(
            f"{reason}; local skip enabled by {ALLOW_SKIPS_ENV}=1"
        )
    pytest.fail(
        f"{reason}. Install the prerequisite or, for local development "
        f"only, set {ALLOW_SKIPS_ENV}=1 to skip explicitly",
        pytrace=False,
    )


def require_root() -> None:
    require(os.geteuid() == 0, "root privileges are required")


def require_tools(*tools: str) -> None:
    missing = [tool for tool in tools if shutil.which(tool) is None]
    require(not missing, f"required tools are missing: {', '.join(missing)}")


def require_hwsim() -> None:
    """Require root and a loadable ``mac80211_hwsim`` module."""
    require_root()
    require_tools("ip", "iw", "modprobe", "ping", "udevadm")
    result = exec_cmd(["modprobe", "-n", "mac80211_hwsim"], check=False)
    require(
        result[0] == 0,
        "mac80211_hwsim is not available in the running kernel",
    )


def require_file(path: str, reason: str) -> None:
    require(os.path.isfile(path), reason)
