// SPDX-License-Identifier: Apache-2.0

use super::*;

fn options() -> ApOptions {
    ApOptions {
        listen: "127.0.0.1:12384".parse().unwrap(),
        iface: None,
        cases: Vec::new(),
        channel: None,
        hw_mode: None,
        band: Default::default(),
        channel_width: None,
        secondary_channel: None,
        center_channel: None,
        ieee80211n: None,
        require_ht: None,
        ieee80211ac: None,
        require_vht: None,
        ieee80211ax: None,
        require_he: None,
        ieee80211be: None,
        require_eht: None,
        acs: None,
        ieee80211h: None,
        country: None,
        beacon_int: None,
        dtim_period: None,
        supported_rates: None,
        basic_rates: None,
        wmm: None,
        wmm_uapsd: None,
        max_num_sta: None,
        ap_max_inactivity: None,
        timeout_secs: 45,
        station_timeout_secs: 120,
        keep_going: true,
        output_dir: "/tmp/shuli-test".into(),
    }
}

#[test]
fn matrix_covers_expected_security_modes() {
    let all = all_cases();
    let names: Vec<&str> = all.iter().map(|case| case.name).collect();
    for expected in [
        "open",
        "ht20",
        "ht40",
        "vht80",
        "he40",
        "he80",
        "acs-5ghz",
        "wpa2-psk",
        "open-bridge",
        "open-isolate",
        "acl-allow",
        "acl-deny",
        "max-num-sta",
        "max-listen-interval",
        "ap-inactivity",
        "wpa2-psk-pmf-required",
        "wpa2-psk-sha256",
        "wpa2-psk-file",
        "sae-h2e",
        "sae-hnp",
        "sae-group-19",
        "owe",
        "wpa2-eap",
        "wpa3-eap",
        "ft-psk-roam",
        "ft-psk-file",
        "ft-sae-roam",
        "open-5ghz",
        "beacon-dtim",
        "custom-rates",
        "wmm",
        "wmm-uapsd",
        "group-rekey",
        "ptk-rekey",
        "pmksa-lifetime",
        "okc-roam",
        "hidden-zero-length",
        "hidden-zero-contents",
    ] {
        assert!(names.contains(&expected), "missing case {expected}");
    }
}

#[test]
fn ft_case_builds_two_bsses_and_key_holders() {
    let case = selected(&["ft-sae-roam".to_string()])
        .expect("select FT case")
        .remove(0);
    let paths = eap_paths(Path::new("/repo"));
    let config = case.ap_config(
        "wlan0",
        Some([0x02, 0, 0, 0, 1, 0]),
        &options(),
        Path::new("/tmp/ap.sock"),
        Path::new("/tmp/eap-users"),
        &paths,
    );
    let radio = &config.radios[0];
    assert_eq!(radio.bss.len(), 2);
    assert_eq!(radio.bss[0].security.mode, ApSecurityMode::FtSae);
    let ft = radio.bss[0].security.ft.as_ref().expect("FT config");
    assert_eq!(ft.r0kh.len(), 2);
    assert_eq!(ft.r1kh.len(), 2);
}

#[test]
fn cases_default_to_a_valid_group_management_cipher() {
    let paths = eap_paths(Path::new("/repo"));
    let options = options();
    for case in all_cases() {
        let config = case.ap_config(
            "wlan0",
            Some([0x02, 0, 0, 0, 1, 0]),
            &options,
            Path::new("/tmp/ap.sock"),
            Path::new("/tmp/eap-users"),
            &paths,
        );
        let expected = if case.name == "sae-bip-gmac256" {
            ApCipher::BipGmac256
        } else {
            ApCipher::BipCmac128
        };
        for bss in &config.radios[0].bss {
            assert_eq!(
                bss.security.group_mgmt_cipher, expected,
                "case {} SSID {}",
                case.name, bss.ssid
            );
        }
    }
}

#[test]
fn enterprise_station_payload_sets_the_certificate_server_name() {
    for name in ["wpa2-eap", "wpa3-eap"] {
        let case = selected(&[name.to_string()])
            .expect("select enterprise case")
            .remove(0);
        let payload =
            case.station_payload(&eap_paths(Path::new("/repo")), &options());
        let eap = payload.get("eap").expect("station EAP configuration");
        assert_eq!(
            eap.get("server_name").and_then(Value::as_str),
            Some(EAP_SERVER_NAME),
            "case {name}"
        );
    }
}

#[test]
fn base_cases_build_hostapd_compatibility_settings() {
    let paths = eap_paths(Path::new("/repo"));
    let options = options();
    for name in [
        "ht20",
        "ht40",
        "vht80",
        "he40",
        "he80",
        "acs-5ghz",
        "open-5ghz",
        "beacon-dtim",
        "custom-rates",
        "wmm",
        "wmm-uapsd",
        "group-rekey",
        "ptk-rekey",
        "pmksa-lifetime",
        "okc-roam",
        "acl-allow",
        "acl-deny",
    ] {
        let case = selected(&[name.to_string()])
            .expect("select case")
            .remove(0);
        let config = case.ap_config(
            "wlan0",
            Some([0x02, 0, 0, 0, 1, 0]),
            &options,
            Path::new("/tmp/ap.sock"),
            Path::new("/tmp/eap-users"),
            &paths,
        );
        let radio = &config.radios[0];
        match name {
            "ht20" | "ht40" => {
                assert!(radio.ieee80211n);
                assert!(radio.require_ht);
                assert!(radio.bss[0].wmm_enabled);
                let expected = if name == "ht40" {
                    ApChannelWidth::Mhz40
                } else {
                    ApChannelWidth::Mhz20
                };
                assert_eq!(radio.channel_width, expected);
                assert_eq!(
                    radio.secondary_channel,
                    (name == "ht40").then_some(1)
                );
            }
            "vht80" => {
                assert_eq!(radio.channel, 36);
                assert_eq!(radio.channel_width, ApChannelWidth::Mhz80);
                assert_eq!(radio.center_channel, Some(42));
                assert!(radio.ieee80211ac);
                assert!(radio.require_vht);
                assert!(radio.bss[0].wmm_enabled);
            }
            "he80" => {
                assert!(radio.ieee80211ax);
                assert!(radio.require_he);
                assert_eq!(radio.channel_width, ApChannelWidth::Mhz80);
                assert!(radio.bss[0].wmm_enabled);
            }
            "he40" => {
                assert!(radio.ieee80211ax);
                assert!(radio.require_he);
                assert_eq!(radio.channel_width, ApChannelWidth::Mhz40);
                assert_eq!(radio.secondary_channel, Some(1));
                assert!(radio.bss[0].wmm_enabled);
            }
            "open-5ghz" => {
                assert_eq!(radio.channel, 36);
                assert_eq!(radio.hw_mode, "a");
                assert_eq!(radio.country.as_deref(), Some("CN"));
                assert!(radio.ieee80211d);
            }
            "acs-5ghz" => {
                assert!(radio.acs);
                assert_eq!(radio.band, ApRadioBand::Ghz5);
            }
            "beacon-dtim" => {
                assert_eq!(radio.beacon_int, 200);
                assert_eq!(radio.bss[0].dtim_period, 3);
            }
            "custom-rates" => {
                assert_eq!(
                    radio.supported_rates,
                    Some(vec![10, 20, 60, 120, 240, 540])
                );
                assert_eq!(radio.basic_rates, Some(vec![10, 20, 60]));
            }
            "wmm" => assert!(radio.bss[0].wmm_enabled),
            "wmm-uapsd" => {
                assert!(radio.bss[0].wmm_enabled);
                assert!(radio.bss[0].wmm_uapsd);
            }
            "group-rekey" => {
                assert_eq!(radio.bss[0].wpa_group_rekey, 2);
                assert_eq!(radio.bss[0].wpa_ptk_rekey, 0);
            }
            "ptk-rekey" => {
                assert_eq!(radio.bss[0].wpa_group_rekey, 0);
                assert_eq!(radio.bss[0].wpa_ptk_rekey, 2);
            }
            "pmksa-lifetime" => {
                assert_eq!(radio.bss[0].security.pmksa_cache_lifetime, 2);
            }
            "okc-roam" => {
                assert_eq!(radio.bss.len(), 2);
                assert!(radio.bss.iter().all(|bss| bss.security.okc));
            }
            "open-isolate" => assert!(radio.bss[0].ap_isolate),
            "acl-allow" => assert_eq!(
                radio.bss[0].macaddr_acl,
                shuli_ap::ApMacAddrAcl::DenyUnlessAccepted
            ),
            "acl-deny" => assert_eq!(
                radio.bss[0].macaddr_acl,
                shuli_ap::ApMacAddrAcl::AcceptUnlessDenied
            ),
            _ => unreachable!(),
        }
    }
}

#[test]
fn remaining_single_station_cases_have_negative_and_timeout_behavior() {
    let max_sta = selected(&["max-num-sta".to_string()])
        .expect("select max station case")
        .remove(0);
    assert_eq!(max_sta.bsses[0].max_num_sta, 0);
    assert!(
        !max_sta.station.expect_rejection,
        "MT7921U reports an MLME timeout instead of the AP status"
    );

    let listen_interval = selected(&["max-listen-interval".to_string()])
        .expect("select listen interval case")
        .remove(0);
    assert!(listen_interval.station.expect_rejection);

    let inactivity = selected(&["ap-inactivity".to_string()])
        .expect("select inactivity case")
        .remove(0);
    assert_eq!(inactivity.bsses[0].ap_max_inactivity, 2);
    assert!(inactivity.expect_inactivity);
    let payload =
        inactivity.station_payload(&eap_paths(Path::new("/repo")), &options());
    assert_eq!(payload.get("expect_inactivity"), Some(&Value::Bool(true)));
}

#[test]
fn sae_group_case_builds_explicit_group_configuration() {
    let case = selected(&["sae-group-19".to_string()])
        .expect("select SAE group case")
        .remove(0);
    let config = case.ap_config(
        "wlan0",
        Some([0x02, 0, 0, 0, 1, 0]),
        &options(),
        Path::new("/tmp/ap.sock"),
        Path::new("/tmp/eap-users"),
        &eap_paths(Path::new("/repo")),
    );
    assert_eq!(config.radios[0].bss[0].security.sae_groups, vec![19]);
}

#[test]
fn psk_file_case_has_no_global_password_and_sets_the_case_file() {
    let case = selected(&["wpa2-psk-file".to_string()])
        .expect("select PSK file case")
        .remove(0);
    let mut config = case.ap_config(
        "wlan0",
        Some([0x02, 0, 0, 0, 1, 0]),
        &options(),
        Path::new("/tmp/ap.sock"),
        Path::new("/tmp/eap-users"),
        &eap_paths(Path::new("/repo")),
    );
    assert!(config.radios[0].bss[0].security.passphrase.is_none());
    case.configure_psk_file(&mut config, Path::new("/tmp/psk-file"));
    assert_eq!(
        config.radios[0].bss[0].security.wpa_psk_file.as_deref(),
        Some(Path::new("/tmp/psk-file"))
    );
}

#[test]
fn bridge_case_attaches_the_primary_bss() {
    let case = selected(&["open-bridge".to_string()])
        .expect("select bridge case")
        .remove(0);
    let mut config = case.ap_config(
        "wlan0",
        Some([0x02, 0, 0, 0, 1, 0]),
        &options(),
        Path::new("/tmp/ap.sock"),
        Path::new("/tmp/eap-users"),
        &eap_paths(Path::new("/repo")),
    );
    case.configure_bridge(&mut config, "br-test");
    assert_eq!(config.radios[0].bss[0].bridge.as_deref(), Some("br-test"));
}

#[test]
fn acl_cases_select_the_matching_file_and_policy() {
    for (name, expected_policy, accept) in [
        (
            "acl-allow",
            shuli_ap::ApMacAddrAcl::DenyUnlessAccepted,
            true,
        ),
        (
            "acl-deny",
            shuli_ap::ApMacAddrAcl::AcceptUnlessDenied,
            false,
        ),
    ] {
        let case = selected(&[name.to_string()])
            .expect("select ACL case")
            .remove(0);
        let mut config = case.ap_config(
            "wlan0",
            Some([0x02, 0, 0, 0, 1, 0]),
            &options(),
            Path::new("/tmp/ap.sock"),
            Path::new("/tmp/eap-users"),
            &eap_paths(Path::new("/repo")),
        );
        assert_eq!(config.radios[0].bss[0].macaddr_acl, expected_policy);
        case.configure_mac_acl(&mut config, Path::new("/tmp/macs"));
        assert_eq!(config.radios[0].bss[0].accept_mac_file.is_some(), accept);
        assert_eq!(config.radios[0].bss[0].deny_mac_file.is_some(), !accept);
    }
}

#[test]
fn parses_mac() {
    assert_eq!(parse_mac("02:00:00:00:01:03"), Some([0x02, 0, 0, 0, 1, 3]));
    assert_eq!(parse_mac("not-a-mac"), None);
}
