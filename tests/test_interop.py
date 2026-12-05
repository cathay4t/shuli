# SPDX-License-Identifier: Apache-2.0

"""Cross-implementation WiFi interoperability tests on mac80211_hwsim."""

import pytest

from .testlib.ap_backends import make_ap_backend
from .testlib.capabilities import (
    require_hwsim,
    require_interop_userland,
)
from .testlib.hwsim import (
    HWSIM0_PERM_MAC,
    HwsimEnv,
    add_station_ip,
    build_shuli_binaries,
    ping_ap,
)
from .testlib.retry import retry_till_true_or_timeout
from .testlib.scenario import NEGATIVE_SCENARIOS, SCENARIOS
from .testlib.sta_backends import make_sta_backend

require_hwsim()
require_interop_userland()

AP_BACKENDS = ("shuli-apd", "hostapd")
STA_BACKENDS = ("shulid", "wpa_supplicant")
# The same-shuli pairing is a daemon wiring check, not a second copy of
# the protocol matrix. Keep one representative per core connection path.
SHULI_APD_SMOKE = {"open", "wpa2-psk", "sae-h2e"}
AP_CASES = tuple(
    pytest.param("shuli-apd", scenario, id=f"{scenario.key}-shuli-apd")
    for scenario in SCENARIOS
    if scenario.key in SHULI_APD_SMOKE
) + tuple(
    pytest.param("hostapd", scenario, id=f"{scenario.key}-hostapd")
    for scenario in SCENARIOS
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


def _assert_data_path() -> None:
    add_station_ip()
    assert retry_till_true_or_timeout(5, ping_ap)


@pytest.mark.parametrize("ap_backend,scenario", AP_CASES)
def test_shulid_against_ap(clean_env, ap_backend, scenario):
    ap = make_ap_backend(ap_backend, scenario)
    sta = make_sta_backend("shulid", scenario)
    try:
        ap.start()
        sta.start()
        _assert_data_path()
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
        _assert_data_path()
    finally:
        sta.stop()
        ap.stop()


@pytest.mark.parametrize(
    "ap_backend", AP_BACKENDS, ids=AP_BACKENDS
)
@pytest.mark.parametrize(
    "sta_backend", STA_BACKENDS, ids=STA_BACKENDS
)
def test_wrong_password_is_rejected(
    clean_env, ap_backend, sta_backend
):
    scenario = NEGATIVE_SCENARIOS[0]
    ap = make_ap_backend(ap_backend, scenario)
    sta = make_sta_backend(sta_backend, scenario)
    try:
        ap.start()
        sta.start(wait=False)
        sta.wait_failure()
        assert sta.proc is not None and sta.proc.poll() is None
        assert not sta.is_connected()
    finally:
        sta.stop()
        ap.stop()


@pytest.mark.parametrize(
    "ap_backend", AP_BACKENDS, ids=AP_BACKENDS
)
def test_shulid_recovers_after_deauthentication(clean_env, ap_backend):
    scenario = next(
        item for item in SCENARIOS if item.key == "wpa2-psk"
    )
    ap = make_ap_backend(ap_backend, scenario)
    sta = make_sta_backend("shulid", scenario)
    try:
        ap.start()
        sta.start()
        _assert_data_path()
        connected = sta.connection_count()
        ap.deauthenticate(HWSIM0_PERM_MAC)
        sta.wait_connected(since=connected)
        assert sta.connection_count() > connected
        _assert_data_path()
    finally:
        sta.stop()
        ap.stop()


@pytest.mark.parametrize(
    "ap_backend", AP_BACKENDS, ids=AP_BACKENDS
)
def test_shulid_recovers_when_ap_restarts(clean_env, ap_backend):
    scenario = next(
        item for item in SCENARIOS if item.key == "wpa2-psk"
    )
    ap = make_ap_backend(ap_backend, scenario)
    sta = make_sta_backend("shulid", scenario)
    try:
        ap.start()
        sta.start()
        _assert_data_path()
        connected = sta.connection_count()
        assert connected >= 1
        ap.stop()
        ap.start()
        sta.wait_connected(since=connected)
        assert sta.connection_count() >= 2
        _assert_data_path()
    finally:
        sta.stop()
        ap.stop()
