# SPDX-License-Identifier: Apache-2.0

import pytest

from .testlib.capabilities import require_hwsim, require_tools
from .testlib.cmdlib import exec_cmd
from .testlib.env import run_path
from .testlib.retry import retry_till_true_or_timeout
from .testlib.wifi import AP_IP
from .testlib.wifi import STA_IP
from .testlib.wifi import TEST_NIC

SHULI_LOG = run_path("shulid.log")

require_hwsim()
require_tools("hostapd", "dnsmasq")


def _read_log():
    with open(SHULI_LOG) as fd:
        return fd.read()


def ping_ap():
    rc, _, _ = exec_cmd(f"ping -I {TEST_NIC} {AP_IP} -c 1 -w 2".split(), check=False)
    return rc == 0


def _add_sta_ip():
    rc, _, _ = exec_cmd(
        f"ip addr add {STA_IP}/24 dev {TEST_NIC}".split(), check=False
    )
    if rc != 0:
        # `ip addr add` fails with EEXIST if the address is already present.
        _, out, _ = exec_cmd(f"ip addr show {TEST_NIC}".split(), check=False)
        assert f"{STA_IP}/24" in out


class TestWpa3Sae:
    def test_shulid_establishes_wpa3_sae_connection(
        self, shulid_connection
    ):
        assert shulid_connection.poll() is None
        assert "connection established" in _read_log()

    def test_wpa3_sae_data_path(self, shulid_connection):
        exec_cmd(f"ip link set {TEST_NIC} up".split())
        _add_sta_ip()
        assert retry_till_true_or_timeout(5, ping_ap)
