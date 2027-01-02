// SPDX-License-Identifier: Apache-2.0

use super::*;

fn bss(ssid: &str) -> ApBssConfig {
    ApBssConfig {
        ssid: ssid.to_string(),
        interface: None,
        bssid: Some([0x02, 0, 0, 0, 7, 0]),
        dtim_period: 2,
        ignore_broadcast_ssid: ApIgnoreBroadcastSsid::Visible,
        hidden: false,
        wmm_enabled: false,
        wmm_uapsd: false,
        max_num_sta: 2007,
        ap_max_inactivity: 300,
        max_listen_interval: u16::MAX,
        bridge: None,
        ap_isolate: false,
        macaddr_acl: ApMacAddrAcl::default(),
        accept_mac_file: None,
        deny_mac_file: None,
        wpa_group_rekey: default_wpa_group_rekey(),
        wpa_ptk_rekey: 0,
        bss_transition: true,
        rrm_neighbor_report: true,
        nas_identifier: None,
        security: ApSecurityConfig {
            mode: ApSecurityMode::Wpa2Psk,
            passphrase: Some("12345678".to_string()),
            ..Default::default()
        },
    }
}

#[test]
fn max_listen_interval_defaults_to_hostapd_limit() {
    let default: ApBssConfig =
        rmsd_yaml::from_str("ssid: test").expect("parse BSS");
    assert_eq!(default.max_listen_interval, u16::MAX);

    let limited: ApBssConfig =
        rmsd_yaml::from_str("ssid: test\nmax_listen_interval: 3")
            .expect("parse BSS");
    assert_eq!(limited.max_listen_interval, 3);
}

#[test]
fn yaml_roundtrip() {
    let config = ApConfig {
        control_socket: Some("/tmp/shuli-apd-test.sock".into()),
        radios: vec![ApRadioConfig {
            phy: Some("phy1".to_string()),
            interface: Some("wifi_ap".to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            beacon_int: 200,
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("Test-WIFI-PSK")],
        }],
    };
    let yaml = config.to_yaml().unwrap();
    let parsed: ApConfig = rmsd_yaml::from_str(&yaml).unwrap();
    assert_eq!(parsed.radios.len(), 1);
    assert_eq!(parsed.radios[0].bss[0].ssid, "Test-WIFI-PSK");
    assert_eq!(parsed.radios[0].bss[0].bssid, Some([0x02, 0, 0, 0, 7, 0]));
    assert_eq!(parsed.radios[0].beacon_int, 200);
    assert_eq!(parsed.radios[0].bss[0].dtim_period, 2);
    assert_eq!(
        parsed.radios[0].bss[0].security.mode,
        ApSecurityMode::Wpa2Psk
    );
}

#[test]
fn rejects_zero_beacon_interval_and_dtim_period() {
    let mut config = ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            beacon_int: 0,
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        }],
    };
    assert!(config.validate().is_err());

    config.radios[0].beacon_int = 100;
    config.radios[0].bss[0].dtim_period = 0;
    assert!(config.validate().is_err());
}

#[test]
fn rate_sets_validate_band_and_basic_subset() {
    let mut radio = ApRadioConfig {
        phy: None,
        interface: Some("wlan0".to_string()),
        channel: 36,
        hw_mode: "a".to_string(),
        band: Default::default(),
        beacon_int: 100,
        supported_rates: Some(vec![120, 240, 60]),
        basic_rates: Some(vec![120, 240]),
        country: None,
        ieee80211d: false,
        ieee80211n: false,
        require_ht: false,
        channel_width: Default::default(),
        secondary_channel: None,
        center_channel: None,
        ieee80211ac: false,
        require_vht: false,
        ieee80211ax: false,
        require_he: false,
        ieee80211be: false,
        require_eht: false,
        acs: false,
        ieee80211h: false,
        bss: vec![bss("test")],
    };
    let (supported, basic) = radio.rate_sets().unwrap();
    assert_eq!(supported, vec![60, 120, 240]);
    assert_eq!(basic, vec![120, 240]);

    radio.supported_rates = Some(vec![10, 60]);
    assert!(radio.rate_sets().is_err());

    radio.supported_rates = Some(vec![60, 120]);
    radio.basic_rates = Some(vec![240]);
    assert!(radio.rate_sets().is_err());
}

#[test]
fn rate_set_encoding_matches_each_nl80211_interface() {
    let radio = ApRadioConfig {
        phy: None,
        interface: Some("wlan0".to_string()),
        channel: 36,
        hw_mode: "a".to_string(),
        band: Default::default(),
        beacon_int: 100,
        supported_rates: Some(vec![60, 120, 240]),
        basic_rates: Some(vec![60, 240]),
        country: None,
        ieee80211d: false,
        ieee80211n: false,
        require_ht: false,
        channel_width: Default::default(),
        secondary_channel: None,
        center_channel: None,
        ieee80211ac: false,
        require_vht: false,
        ieee80211ax: false,
        require_he: false,
        ieee80211be: false,
        require_eht: false,
        acs: false,
        ieee80211h: false,
        bss: vec![bss("test")],
    };
    let (supported, basic) = radio.encoded_rate_sets().unwrap();
    assert_eq!(supported, vec![0x8c, 0x18, 0xb0]);
    assert_eq!(basic, vec![12, 48]);
}

#[test]
fn required_ht_adds_the_phy_selector_and_requires_wmm() {
    let mut radio = ApRadioConfig {
        channel: 6,
        hw_mode: "g".to_string(),
        band: Default::default(),
        ieee80211n: true,
        require_ht: true,
        channel_width: ApChannelWidth::Mhz20,
        bss: vec![bss("test")],
        ..Default::default()
    };
    assert_eq!(radio.encoded_rate_sets().unwrap().0.last(), Some(&0xff));

    let config = ApConfig {
        control_socket: None,
        radios: vec![radio.clone()],
    };
    assert!(config.validate().is_err());

    radio.bss[0].wmm_enabled = true;
    let config = ApConfig {
        control_socket: None,
        radios: vec![radio],
    };
    assert!(config.validate().is_ok());
}

#[test]
fn required_vht_validates_dependencies_and_80mhz_center() {
    let mut radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        band: Default::default(),
        ieee80211n: true,
        require_ht: true,
        ieee80211ac: true,
        require_vht: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(42),
        bss: vec![bss("vht")],
        ..Default::default()
    };
    radio.bss[0].wmm_enabled = true;
    let rates = radio.encoded_rate_sets().unwrap().0;
    assert!(rates.contains(&0xff));
    assert!(rates.contains(&0xfe));
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        }
        .validate()
        .is_ok()
    );

    radio.center_channel = None;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        }
        .validate()
        .is_err()
    );
    radio.center_channel = Some(42);
    radio.ieee80211ac = false;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio],
        }
        .validate()
        .is_err()
    );
}

#[test]
fn center_channel_must_be_valid_for_the_selected_band() {
    let mut radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        ieee80211n: true,
        ieee80211ac: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(999),
        bss: vec![bss("vht")],
        ..Default::default()
    };
    radio.bss[0].wmm_enabled = true;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        }
        .validate()
        .is_err()
    );
    radio.center_channel = Some(42);
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        }
        .validate()
        .is_ok()
    );

    let mut radio = ApRadioConfig {
        channel: 37,
        hw_mode: "a".to_string(),
        band: ApRadioBand::Ghz6,
        ieee80211ax: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(234),
        bss: vec![bss("6ghz")],
        ..Default::default()
    };
    radio.bss[0].wmm_enabled = true;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        }
        .validate()
        .is_err()
    );
    radio.center_channel = Some(47);
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio],
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn required_he_adds_its_selector_and_requires_ax() {
    let mut radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        band: Default::default(),
        ieee80211n: true,
        require_ht: true,
        ieee80211ac: true,
        require_vht: true,
        ieee80211ax: true,
        require_he: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(42),
        bss: vec![bss("he")],
        ..Default::default()
    };
    radio.bss[0].wmm_enabled = true;
    let rates = radio.encoded_rate_sets().unwrap().0;
    assert_eq!(rates.last(), Some(&0xfa));
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        }
        .validate()
        .is_ok()
    );

    radio.ieee80211ax = false;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio],
        }
        .validate()
        .is_err()
    );
}

#[test]
fn six_ghz_maps_channels_and_rejects_legacy_ht_vht() {
    let mut radio = ApRadioConfig {
        channel: 37,
        hw_mode: "a".to_string(),
        band: ApRadioBand::Ghz6,
        ieee80211ax: true,
        require_he: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(47),
        bss: vec![bss("6ghz")],
        ..Default::default()
    };
    radio.bss[0].wmm_enabled = true;
    assert_eq!(radio.frequency().unwrap(), 6135);
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        }
        .validate()
        .is_ok()
    );

    radio.ieee80211n = true;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio],
        }
        .validate()
        .is_err()
    );
}

#[test]
fn required_eht_requires_ieee80211be_and_he() {
    let mut radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        ieee80211n: true,
        ieee80211ac: true,
        ieee80211ax: true,
        ieee80211be: true,
        require_eht: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(42),
        bss: vec![bss("eht")],
        ..Default::default()
    };
    radio.bss[0].wmm_enabled = true;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        }
        .validate()
        .is_ok()
    );
    radio.ieee80211ax = false;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio],
        }
        .validate()
        .is_err()
    );
}

#[test]
fn dfs_requires_a_regulatory_country() {
    let mut radio = ApRadioConfig {
        channel: 52,
        hw_mode: "a".to_string(),
        country: Some("CN".to_string()),
        ieee80211h: true,
        bss: vec![bss("dfs")],
        ..Default::default()
    };
    radio.bss[0].wmm_enabled = true;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        }
        .validate()
        .is_ok()
    );
    radio.country = None;
    assert!(
        ApConfig {
            control_socket: None,
            radios: vec![radio],
        }
        .validate()
        .is_err()
    );
}

#[test]
fn hidden_ssid_modes_accept_hostapd_numbers_and_legacy_boolean() {
    let bss: ApBssConfig =
        rmsd_yaml::from_str("ssid: hidden\nignore_broadcast_ssid: 2\n")
            .unwrap();
    assert_eq!(bss.hidden_ssid_mode(), ApIgnoreBroadcastSsid::ZeroContents);

    let bss: ApBssConfig =
        rmsd_yaml::from_str("ssid: legacy\nhidden: true\n").unwrap();
    assert_eq!(bss.hidden_ssid_mode(), ApIgnoreBroadcastSsid::ZeroLength);
    assert!(
        rmsd_yaml::from_str::<ApBssConfig>(
            "ssid: invalid\nignore_broadcast_ssid: 3\n"
        )
        .is_err()
    );
}

#[test]
fn uapsd_requires_wmm() {
    let mut config = ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        }],
    };
    config.radios[0].bss[0].wmm_uapsd = true;
    assert!(config.validate().is_err());
    config.radios[0].bss[0].wmm_enabled = true;
    assert!(config.validate().is_ok());
}

#[test]
fn station_limit_must_fit_the_aid_space() {
    let mut config = ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        }],
    };
    config.radios[0].bss[0].max_num_sta = 0;
    assert!(config.validate().is_ok());
    config.radios[0].bss[0].max_num_sta = 2008;
    assert!(config.validate().is_err());
    config.radios[0].bss[0].max_num_sta = 2007;
    assert!(config.validate().is_ok());
}

#[test]
fn regulatory_country_is_validated_and_consistent() {
    let mut config = ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 36,
            hw_mode: "a".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: None,
            basic_rates: None,
            country: Some("cn".to_string()),
            ieee80211d: true,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        }],
    };
    assert_eq!(config.radios[0].country_code().unwrap(), Some(*b"CN"));
    assert!(config.validate().is_ok());

    config.radios[0].country = Some("C1".to_string());
    assert!(config.validate().is_err());
    config.radios[0].country = None;
    assert!(config.validate().is_err());
}

#[test]
fn validates_ssid_length_and_radio_channel() {
    let mut config = ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        }],
    };
    config.radios[0].bss[0].ssid.clear();
    assert!(config.validate().is_err());
    config.radios[0].bss[0].ssid = "x".repeat(33);
    assert!(config.validate().is_err());
    config.radios[0].bss[0].ssid = "x".repeat(32);
    assert!(config.validate().is_ok());

    config.radios[0].hw_mode = "a".to_string();
    config.radios[0].channel = 14;
    assert!(config.validate().is_err());
    config.radios[0].channel = 36;
    assert!(config.validate().is_ok());
}

#[test]
fn sae_groups_default_to_p256_and_validate_the_accepted_set() {
    let mut config = ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        }],
    };
    config.radios[0].bss[0].security.mode = ApSecurityMode::Sae;
    config.radios[0].bss[0].security.sae_password =
        Some("12345678".to_string());
    config.radios[0].bss[0].security.pmf = ApPmf::Required;
    assert_eq!(config.radios[0].bss[0].security.sae_groups, vec![19]);
    assert!(config.validate().is_ok());

    config.radios[0].bss[0].security.sae_groups = vec![19, 20, 21];
    assert!(config.validate().is_ok());
    config.radios[0].bss[0].security.sae_groups = vec![22];
    assert!(config.validate().is_err());
    config.radios[0].bss[0].security.sae_groups = vec![19, 19];
    assert!(config.validate().is_err());
    config.radios[0].bss[0].security.sae_groups.clear();
    assert!(config.validate().is_err());
}

#[test]
fn psk_file_is_limited_to_psk_modes_and_requires_a_path() {
    let mut config = ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        }],
    };
    config.radios[0].bss[0].security.wpa_psk_file =
        Some(PathBuf::from("station-psks"));
    assert!(config.validate().is_ok());
    config.radios[0].bss[0].security.mode = ApSecurityMode::FtPsk;
    config.radios[0].bss[0].security.ft = Some(ApFtConfig::new("a1b2"));
    assert!(config.validate().is_ok());

    config.radios[0].bss[0].security.wpa_psk_file = Some(PathBuf::new());
    assert!(config.validate().is_err());
    config.radios[0].bss[0].security.wpa_psk_file =
        Some(PathBuf::from("station-psks"));
    config.radios[0].bss[0].security.mode = ApSecurityMode::Sae;
    assert!(config.validate().is_err());
}

#[test]
fn okc_is_limited_to_wpa2_psk_modes() {
    let mut config = ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        }],
    };
    config.radios[0].bss[0].security.okc = true;
    assert!(config.validate().is_ok());
    config.radios[0].bss[0].security.mode = ApSecurityMode::Sae;
    assert!(config.validate().is_err());
}

#[test]
fn bridge_name_must_not_be_empty() {
    let mut config = ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        }],
    };
    config.radios[0].bss[0].bridge = Some("br0".to_string());
    assert!(config.validate().is_ok());
    config.radios[0].bss[0].bridge = Some(String::new());
    assert!(config.validate().is_err());
}

#[test]
fn mac_acl_policy_and_files_deserialize() {
    let bss: ApBssConfig = rmsd_yaml::from_str(
        "ssid: filtered\nmacaddr_acl: 1\naccept_mac_file: \
         /tmp/accept\ndeny_mac_file: /tmp/deny\n",
    )
    .unwrap();
    assert_eq!(bss.macaddr_acl, ApMacAddrAcl::DenyUnlessAccepted);
    assert_eq!(
        bss.accept_mac_file.as_deref(),
        Some(Path::new("/tmp/accept"))
    );
    assert!(
        rmsd_yaml::from_str::<ApBssConfig>("ssid: invalid\nmacaddr_acl: 2\n")
            .is_err()
    );
}

#[test]
fn group_mgmt_cipher_defaults_to_bip_cmac_128() {
    let security = ApSecurityConfig::default();
    assert_eq!(security.group_mgmt_cipher, ApCipher::BipCmac128);

    let config: ApConfig = rmsd_yaml::from_str(
        "---\nradios:\n  - interface: wifi_ap\n    bss:\n      - ssid: test\n",
    )
    .unwrap();
    assert_eq!(
        config.radios[0].bss[0].security.group_mgmt_cipher,
        ApCipher::BipCmac128
    );
}

#[test]
fn group_mgmt_cipher_rejects_non_bip_values() {
    let mut config: ApConfig = rmsd_yaml::from_str(
        "---\nradios:\n  - interface: wifi_ap\n    bss:\n      - ssid: test\n",
    )
    .unwrap();
    config.radios[0].bss[0].security.group_mgmt_cipher = ApCipher::Ccmp128;
    assert!(config.validate().is_err());
}

#[test]
fn ocv_and_beacon_protection_require_pmf() {
    let mut config: ApConfig = rmsd_yaml::from_str(
        "---\nradios:\n  - interface: wifi_ap\n    bss:\n      - ssid: test\n",
    )
    .unwrap();
    config.radios[0].bss[0].security.mode = ApSecurityMode::Wpa2Psk;
    config.radios[0].bss[0].security.passphrase = Some("12345678".to_string());
    config.radios[0].bss[0].security.ocv = true;
    assert!(config.validate().is_err());
    config.radios[0].bss[0].security.ocv = false;
    config.radios[0].bss[0].security.beacon_prot = true;
    assert!(config.validate().is_err());

    config.radios[0].bss[0].security.pmf = ApPmf::Optional;
    assert!(config.validate().is_ok());
}

#[test]
fn all_ieee_cipher_suite_names_roundtrip_and_validate() {
    for (name, cipher, pairwise, group, mgmt) in [
        ("ccmp", ApCipher::Ccmp128, true, true, false),
        ("ccmp-256", ApCipher::Ccmp256, true, true, false),
        ("gcmp-128", ApCipher::Gcmp128, true, true, false),
        ("gcmp-256", ApCipher::Gcmp256, true, true, false),
        ("tkip", ApCipher::Tkip, true, true, false),
        ("bip-cmac-128", ApCipher::BipCmac128, false, false, true),
        ("bip-cmac-256", ApCipher::BipCmac256, false, false, true),
        ("bip-gmac-128", ApCipher::BipGmac128, false, false, true),
        ("bip-gmac-256", ApCipher::BipGmac256, false, false, true),
    ] {
        let parsed: ApCipher = rmsd_yaml::from_str(&format!("{name}\n"))
            .unwrap_or_else(|e| panic!("parse {name}: {e}"));
        assert_eq!(parsed, cipher);
        assert_eq!(cipher.is_pairwise(), pairwise, "{name}");
        assert_eq!(cipher.is_group(), group, "{name}");
        assert_eq!(cipher.is_group_mgmt(), mgmt, "{name}");
        assert_eq!(
            cipher.key_len(),
            if name.contains("256") || name == "tkip" {
                32
            } else {
                16
            }
        );
    }

    let mut config: ApConfig = rmsd_yaml::from_str(
        "---\nradios:\n  - interface: wifi_ap\n    bss:\n      - ssid: test\n",
    )
    .unwrap();
    config.radios[0].bss[0].security.pairwise_cipher = ApCipher::BipGmac256;
    assert!(config.validate().is_err());
    config.radios[0].bss[0].security.pairwise_cipher = ApCipher::Ccmp256;
    config.radios[0].bss[0].security.group_cipher = ApCipher::Gcmp256;
    assert!(config.validate().is_ok());
    config.radios[0].bss[0].security.group_mgmt_cipher = ApCipher::Ccmp128;
    assert!(config.validate().is_err());
}

#[test]
fn eap_methods_are_validated() {
    let mut config: ApConfig = rmsd_yaml::from_str(
        "---\nradios:\n  - interface: wifi_ap\n    bss:\n      - ssid: test\n",
    )
    .unwrap();
    config.radios[0].bss[0].security.mode = ApSecurityMode::Wpa2Eap;
    config.radios[0].bss[0].security.eap = Some(ApEapServerConfig::default());
    assert!(config.validate().is_err(), "TLS needs certificate paths");

    config.radios[0].bss[0].security.eap = Some(ApEapServerConfig {
        method: ApEapMethod::Mschapv2,
        users: Some("/tmp/eap-users".to_string()),
        ..Default::default()
    });
    assert!(config.validate().is_ok());

    config.radios[0].bss[0].security.eap = Some(ApEapServerConfig {
        method: ApEapMethod::Md5,
        users: Some("/tmp/eap-users".to_string()),
        ..Default::default()
    });
    assert!(config.validate().is_err());
}

#[test]
fn example_apd_config_parses() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/examples/apd_config.yml");
    ApConfig::load(&path).expect("example AP config");
}

fn config_with_security(security: ApSecurityConfig) -> ApConfig {
    let mut bss = bss("test");
    bss.security = security;
    ApConfig {
        control_socket: None,
        radios: vec![ApRadioConfig {
            interface: Some("wlan0".to_string()),
            bss: vec![bss],
            ..Default::default()
        }],
    }
}

#[test]
fn security_credentials_are_validated_per_mode() {
    let mut security = ApSecurityConfig::new(ApSecurityMode::Wpa2Psk);
    assert!(config_with_security(security.clone()).validate().is_err());
    security.passphrase = Some("short".to_string());
    assert!(config_with_security(security.clone()).validate().is_err());
    security.passphrase = Some("12345678".to_string());
    assert!(config_with_security(security.clone()).validate().is_ok());
    security.passphrase = None;
    security.wpa_psk_file = Some(PathBuf::from("stations"));
    assert!(config_with_security(security).validate().is_ok());

    let mut security = ApSecurityConfig::new(ApSecurityMode::Sae);
    security.pmf = ApPmf::Required;
    assert!(config_with_security(security.clone()).validate().is_err());
    security.sae_password = Some(String::new());
    assert!(config_with_security(security.clone()).validate().is_err());
    security.sae_password = Some("12345678".to_string());
    assert!(config_with_security(security).validate().is_ok());

    let mut security = ApSecurityConfig::new(ApSecurityMode::FtPsk);
    security.passphrase = Some("12345678".to_string());
    security.pmf = ApPmf::Optional;
    assert!(config_with_security(security.clone()).validate().is_err());
    security.ft = Some(ApFtConfig::new("xyz"));
    assert!(config_with_security(security.clone()).validate().is_err());
    security.ft = Some(ApFtConfig::new("a1b2"));
    assert!(config_with_security(security).validate().is_ok());

    let mut security = ApSecurityConfig::new(ApSecurityMode::FtSae);
    security.sae_password = Some("12345678".to_string());
    security.pmf = ApPmf::Required;
    assert!(config_with_security(security.clone()).validate().is_err());
    security.ft = Some(ApFtConfig::new("a1:b2"));
    assert!(config_with_security(security).validate().is_ok());
}

#[test]
fn security_validation_rejects_every_invalid_hardening_combination() {
    let base = || ApSecurityConfig {
        mode: ApSecurityMode::Wpa2Psk,
        passphrase: Some("12345678".to_string()),
        pmf: ApPmf::Optional,
        ..Default::default()
    };

    let mut security = base();
    security.group_cipher = ApCipher::BipCmac128;
    assert!(config_with_security(security).validate().is_err());

    let mut security = base();
    security.pairwise_cipher = ApCipher::Tkip;
    assert!(config_with_security(security).validate().is_err());

    let mut security = base();
    security.mode = ApSecurityMode::Sae;
    security.sae_password = Some("12345678".to_string());
    security.pmf = ApPmf::Disabled;
    assert!(config_with_security(security).validate().is_err());

    let mut security = base();
    security.mode = ApSecurityMode::Wpa3Eap;
    security.pmf = ApPmf::Optional;
    assert!(config_with_security(security).validate().is_err());

    let mut security = base();
    security.mode = ApSecurityMode::FtSae;
    security.pmf = ApPmf::Optional;
    assert!(config_with_security(security).validate().is_err());

    let mut security = base();
    security.pmf = ApPmf::Disabled;
    security.ocv = true;
    assert!(config_with_security(security).validate().is_err());

    let mut security = base();
    security.pmf = ApPmf::Disabled;
    security.beacon_prot = true;
    assert!(config_with_security(security).validate().is_err());

    let mut security = ApSecurityConfig {
        mode: ApSecurityMode::Open,
        eap: Some(ApEapServerConfig::default()),
        ..Default::default()
    };
    assert!(config_with_security(security.clone()).validate().is_err());

    security = base();
    security.mode = ApSecurityMode::Wpa2Eap;
    assert!(config_with_security(security.clone()).validate().is_err());

    security.eap = Some(ApEapServerConfig::default());
    assert!(config_with_security(security.clone()).validate().is_err());

    security.eap = Some(ApEapServerConfig {
        method: ApEapMethod::Mschapv2,
        ..Default::default()
    });
    assert!(config_with_security(security.clone()).validate().is_err());

    security.eap = Some(ApEapServerConfig {
        method: ApEapMethod::Md5,
        users: Some("/tmp/eap-users".to_string()),
        ..Default::default()
    });
    assert!(config_with_security(security).validate().is_err());
}
