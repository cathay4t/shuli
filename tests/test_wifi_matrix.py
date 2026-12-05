# SPDX-License-Identifier: Apache-2.0

"""Hermetic checks for the WiFi scenario and test-bed matrices."""

import re
from pathlib import Path

from .testlib.ap_backends import make_ap_backend
from .testlib.scenario import NEGATIVE_SCENARIOS, SCENARIOS
from .testlib.sta_backends import make_sta_backend
from .testlib.test_bed_map import TEST_BED_EQUIVALENTS

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "src" / "wifi_test_bed" / "cases.rs"
HWSIM_TESTS = (
    ROOT / "src" / "wifi" / "integration_tests" / "wifi_integration.rs"
)


def _test_bed_cases() -> set[str]:
    source = CASES.read_text()
    start = source.index("fn all_cases()")
    end = source.index("\nfn named(", start)
    block = source[start:end]
    return set(re.findall(r'named\(\s*"([^"]+)"', block))


def _rust_test_names(path: Path) -> set[str]:
    source = path.read_text()
    return set(
        re.findall(
            r"(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(", source
        )
    )


def test_every_test_bed_case_has_an_automated_equivalent():
    cases = _test_bed_cases()
    assert cases
    assert set(TEST_BED_EQUIVALENTS) == cases
    for case, equivalent in TEST_BED_EQUIVALENTS.items():
        assert equivalent.hwsim or equivalent.unit, (
            f"test-bed case {case} has no automated equivalent"
        )


def test_mapped_hwsim_tests_exist_and_are_not_hardware_ignored():
    names = _rust_test_names(HWSIM_TESTS)
    source = HWSIM_TESTS.read_text()
    for case, equivalent in TEST_BED_EQUIVALENTS.items():
        for name in equivalent.hwsim:
            assert name in names, (
                f"test-bed case {case} maps to missing hwsim test {name}"
            )
            match = re.search(
                rf"((?:#\[[^\]]+\]\s*)*)(?:async\s+)?fn\s+{name}\s*\(",
                source,
            )
            assert match is not None
            assert "#[ignore" not in match.group(1), (
                f"test-bed case {case} maps to ignored test {name}"
            )


def test_pytest_scenarios_cover_the_m6_security_matrix():
    keys = {scenario.key for scenario in SCENARIOS}
    assert keys == {
        "open",
        "wpa2-psk",
        "wpa2-psk-sha256",
        "wpa2-psk-pmf-optional",
        "wpa2-psk-pmf-required",
        "sae-h2e",
        "sae-hnp",
        "owe",
        "wpa2-enterprise",
        "wpa3-enterprise",
        "hidden-wpa2",
        "ft-psk",
    }
    assert [scenario.key for scenario in NEGATIVE_SCENARIOS] == [
        "wrong-password"
    ]


def test_scenario_identity_and_credentials_are_unambiguous():
    scenarios = (*SCENARIOS, *NEGATIVE_SCENARIOS)
    assert len({scenario.key for scenario in scenarios}) == len(scenarios)
    assert len({scenario.ssid for scenario in scenarios}) == len(scenarios)
    for scenario in SCENARIOS:
        assert scenario.expected_connect
        assert scenario.station_secret == scenario.password
    negative = NEGATIVE_SCENARIOS[0]
    assert not negative.expected_connect
    assert negative.station_secret != negative.password


def test_backend_configs_express_the_selected_features(tmp_path):
    by_key = {scenario.key: scenario for scenario in SCENARIOS}

    sha256 = by_key["wpa2-psk-sha256"]
    shuli_ap = make_ap_backend("shuli-apd", sha256)
    shuli_ap.control_dir = tmp_path / "ap.sock"
    assert "mode: wpa2-psk-sha256" in shuli_ap._config(tmp_path)
    hostapd = make_ap_backend("hostapd", sha256)
    assert "wpa_key_mgmt=WPA-PSK-SHA256" in hostapd._config(tmp_path)
    sta = make_sta_backend("wpa_supplicant", sha256)
    sta.control_dir = tmp_path / "wpa-ctrl"
    assert "key_mgmt=WPA-PSK-SHA256" in sta._config()

    pmf = by_key["wpa2-psk-pmf-required"]
    shuli_ap = make_ap_backend("shuli-apd", pmf)
    shuli_ap.control_dir = tmp_path / "pmf.sock"
    assert "pmf: required" in shuli_ap._config(tmp_path)
    hostapd = make_ap_backend("hostapd", pmf)
    assert "ieee80211w=2" in hostapd._config(tmp_path)

    h2e = by_key["sae-h2e"]
    hostapd = make_ap_backend("hostapd", h2e)
    assert "sae_pwe=1" in hostapd._config(tmp_path)
    sta = make_sta_backend("wpa_supplicant", h2e)
    sta.control_dir = tmp_path / "h2e-ctrl"
    assert "sae_pwe=1" in sta._config()

    hnp = by_key["sae-hnp"]
    shuli_ap = make_ap_backend("shuli-apd", hnp)
    shuli_ap.control_dir = tmp_path / "hnp.sock"
    assert "sae_pwe: hnp" in shuli_ap._config(tmp_path)
    hostapd = make_ap_backend("hostapd", hnp)
    assert "sae_pwe=0" in hostapd._config(tmp_path)
    sta = make_sta_backend("wpa_supplicant", hnp)
    sta.control_dir = tmp_path / "hnp-ctrl"
    assert "sae_pwe=0" in sta._config()

    enterprise = by_key["wpa3-enterprise"]
    shuli_ap = make_ap_backend("shuli-apd", enterprise)
    shuli_ap.control_dir = tmp_path / "eap.sock"
    assert "eap:" in shuli_ap._config(tmp_path)
    hostapd = make_ap_backend("hostapd", enterprise)
    hostapd_config = hostapd._config(tmp_path)
    assert "eap_server=1" in hostapd_config
    assert "wpa_key_mgmt=WPA-EAP-SHA256" in hostapd_config
    sta = make_sta_backend("shulid", enterprise)
    assert "client_cert:" in sta._config()
    sta = make_sta_backend("wpa_supplicant", enterprise)
    sta.control_dir = tmp_path / "eap-ctrl"
    assert "eap=TLS" in sta._config()

    ft = by_key["ft-psk"]
    shuli_ap = make_ap_backend("shuli-apd", ft)
    shuli_ap.control_dir = tmp_path / "ft.sock"
    ft_config = shuli_ap._config(tmp_path)
    assert "mode: ft-psk" in ft_config
    assert "mobility_domain: a1b2" in ft_config
    hostapd = make_ap_backend("hostapd", ft)
    hostapd_config = hostapd._config(tmp_path)
    assert "wpa_key_mgmt=FT-PSK" in hostapd_config
    assert "mobility_domain=a1b2" in hostapd_config
    sta = make_sta_backend("wpa_supplicant", ft)
    sta.control_dir = tmp_path / "ft-ctrl"
    assert "key_mgmt=FT-PSK" in sta._config()

    hostapd = make_ap_backend("hostapd", by_key["open"])
    hostapd.control_dir = tmp_path / "hostapd-ctrl"
    assert f"ctrl_interface={hostapd.control_dir}" in hostapd._config(
        tmp_path
    )

    hidden = by_key["hidden-wpa2"]
    shuli_ap = make_ap_backend("shuli-apd", hidden)
    shuli_ap.control_dir = tmp_path / "hidden.sock"
    assert "ignore_broadcast_ssid: 2" in shuli_ap._config(tmp_path)
    sta = make_sta_backend("shulid", hidden)
    assert "hidden: true" in sta._config()
    sta = make_sta_backend("wpa_supplicant", hidden)
    sta.control_dir = tmp_path / "hidden-ctrl"
    assert "scan_ssid=1" in sta._config()
