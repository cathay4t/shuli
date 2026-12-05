# SPDX-License-Identifier: Apache-2.0

"""Cross-implementation WiFi interoperability tests on mac80211_hwsim."""

import os

import pytest

from .testlib.ap_backends import make_ap_backend
from .testlib.hwsim import (
    HwsimEnv,
    add_station_ip,
    build_shuli_binaries,
    ping_ap,
)
from .testlib.retry import retry_till_true_or_timeout
from .testlib.scenario import SCENARIOS
from .testlib.sta_backends import make_sta_backend

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0,
    reason="root required (mac80211_hwsim, netns and WiFi daemons)",
)


@pytest.fixture(scope="module")
def hwsim_env():
    build_shuli_binaries()
    env = HwsimEnv()
    env.setup()
    yield env
    env.cleanup()


@pytest.fixture
def clean_env(hwsim_env):
    hwsim_env.reset_station()
    yield hwsim_env
    hwsim_env.reset_station()


@pytest.mark.parametrize(
    "ap_backend", ["shuli-apd", "hostapd"], ids=["shuli-apd", "hostapd"]
)
@pytest.mark.parametrize(
    "scenario", SCENARIOS, ids=[scenario.key for scenario in SCENARIOS]
)
def test_shulid_against_ap(clean_env, ap_backend, scenario):
    ap = make_ap_backend(ap_backend, scenario)
    sta = make_sta_backend("shulid", scenario)
    try:
        ap.start()
        sta.start()
        add_station_ip()
        assert retry_till_true_or_timeout(5, ping_ap)
    finally:
        sta.stop()
        ap.stop()


@pytest.mark.parametrize(
    "scenario", SCENARIOS, ids=[scenario.key for scenario in SCENARIOS]
)
def test_wpa_supplicant_against_shuli_apd(clean_env, scenario):
    ap = make_ap_backend("shuli-apd", scenario)
    sta = make_sta_backend("wpa_supplicant", scenario)
    try:
        ap.start()
        sta.start()
        add_station_ip()
        assert retry_till_true_or_timeout(5, ping_ap)
    finally:
        sta.stop()
        ap.stop()
