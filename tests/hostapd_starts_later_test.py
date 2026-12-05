# SPDX-License-Identifier: Apache-2.0

"""shulid must back off (not hammer scans at 10 s) while the AP is
absent, then connect once hostapd starts later.

mac80211_hwsim does not implement sched_scan_start, so shulid falls back
to host-side exponential backoff here; that fallback path is what this
test exercises end-to-end.
"""

import os
import re
import subprocess
import time

import pytest

from .testlib.capabilities import require_hwsim, require_tools
from .testlib.cmdlib import exec_cmd
from .testlib.env import run_path
from .testlib.hwsim import binary
from .testlib.retry import retry_till_true_or_timeout
from .testlib.wifi import (
    AP_NIC,
    HWSIM0_PERM_MAC,
    HWSIM1_PERM_MAC,
    TEST_NET_NS,
    TEST_NIC,
    TEST_WIFI_PSK,
    TEST_WIFI_SSID,
    TIMEOUT_SECS_SIM_WIFI_NICS,
    prepare_hwsim_nic,
    has_sim_wifi_nics,
    start_hostapd,
    stop_hostapd,
    unload_wifi_sim_kernel_module,
)

require_hwsim()
require_tools("hostapd")


SHULI_CONFIG = run_path("later-config.yml")
SHULI_LOG = run_path("later-shulid.log")

# How many backoff retries to observe before starting the AP.  Each step
# costs ~3 s of scanning plus the backoff sleep (10, 20, 40, 80 s), so
# observing 4 retries takes ~80 s.
MIN_BACKOFF_STEPS = 4
PHASE1_TIMEOUT = 150
# After the last observed retry, the next scan can be up to the current
# backoff interval away, plus scan and auth time.
CONNECT_TIMEOUT = 150

RETRY_RE = re.compile(r"retrying in (\d+)s")


@pytest.fixture(scope="module")
def wifi_env_no_ap():
    """mac80211_hwsim + netns with the AP radio present but hostapd NOT
    running.  The AP phy is moved into the netns later by start_hostapd().
    """
    exec_cmd("modprobe -r mac80211_hwsim".split(), check=False)
    exec_cmd(f"ip netns del {TEST_NET_NS}".split(), check=False)
    exec_cmd(f"ip netns add {TEST_NET_NS}".split())

    exec_cmd("modprobe mac80211_hwsim radios=2".split())
    assert retry_till_true_or_timeout(
        TIMEOUT_SECS_SIM_WIFI_NICS, has_sim_wifi_nics
    )

    prepare_hwsim_nic(HWSIM0_PERM_MAC, TEST_NIC)
    prepare_hwsim_nic(HWSIM1_PERM_MAC, AP_NIC)
    exec_cmd(f"ip link set {TEST_NIC} up".split())

    yield

    stop_hostapd()
    exec_cmd(f"ip netns del {TEST_NET_NS}".split(), check=False)
    retry_till_true_or_timeout(10, unload_wifi_sim_kernel_module)


class TestHostapdStartsLater:
    def test_shulid_backs_off_then_connects(self, wifi_env_no_ap):
        shuli_bin = str(binary("shulid", "shulid"))

        with open(SHULI_CONFIG, "w") as fd:
            fd.write(f"""---
version: 1
wifis:
  - ssid: {TEST_WIFI_SSID}
    password: "{TEST_WIFI_PSK}"
    interface: {TEST_NIC}
""")

        log_f = open(SHULI_LOG, "w")
        daemon_proc = subprocess.Popen(
            [shuli_bin, SHULI_CONFIG],
            stdout=log_f,
            stderr=subprocess.STDOUT,
            env={**os.environ, "RUST_LOG": "info"},
            start_new_session=True,
        )
        try:
            # Phase 1: no AP present - shulid must retry with growing
            # backoff instead of hammering scans on a fixed 10 s cycle.
            values, first_ts, last_ts = _wait_for_retry_count(
                MIN_BACKOFF_STEPS, PHASE1_TIMEOUT
            )
            log = _read_log()
            assert len(values) >= MIN_BACKOFF_STEPS, (
                f"expected >= {MIN_BACKOFF_STEPS} retries, got "
                f"{values};\n{log}"
            )
            assert values[:MIN_BACKOFF_STEPS] == [10, 20, 40, 80], (
                f"expected exponential backoff 10,20,40,80..., got "
                f"{values};\n{log}"
            )
            # A fixed 10 s retry loop would span only ~39 s between the
            # 1st and 4th retry; exponential backoff needs ~79 s.  This
            # proves the scans are not hammering at 10 s.
            span = last_ts - first_ts
            assert span >= 60, (
                f"retries only spanned {span:.0f}s - looks like a fixed "
                f"10 s loop;\n{log}"
            )
            scans = len(re.findall(r"scanning for SSID", log))
            assert scans <= 5, (
                f"too many scans ({scans}) during the backoff window;\n{log}"
            )

            # Phase 2: the AP appears; shulid must find it on a later
            # periodic scan and connect.
            start_hostapd()
            assert retry_till_true_or_timeout(
                CONNECT_TIMEOUT, _shulid_connected
            ), "shulid did not connect after the AP appeared;\n" + _read_log()
        finally:
            daemon_proc.terminate()
            try:
                daemon_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon_proc.kill()
                daemon_proc.wait()
            log_f.close()


def _retry_values():
    # The first failure schedules a short 2 s retry; the backoff checks
    # the subsequent 10, 20, 40, 80 s retries.
    return [
        int(value)
        for value in RETRY_RE.findall(_read_log())
        if int(value) >= 10
    ]


def _wait_for_retry_count(n, timeout):
    deadline = time.time() + timeout
    first_ts = None
    last_ts = None
    while time.time() < deadline:
        values = _retry_values()
        if values and first_ts is None:
            first_ts = time.time()
        if len(values) >= n:
            last_ts = time.time()
            return values, first_ts, last_ts
        time.sleep(1)
    values = _retry_values()
    return values, first_ts, time.time()


def _shulid_connected():
    return "connection established" in _read_log()


def _read_log():
    with open(SHULI_LOG) as fd:
        return fd.read()
