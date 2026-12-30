// SPDX-License-Identifier: Apache-2.0

use super::*;

const MINIMAL_YAML: &str = "\
---
version: 1
wifis:
  - ssid: Home
    password: secret
";

fn parse(yaml: &str) -> ShuliConfig {
    rmsd_yaml::from_str(yaml).expect("valid YAML")
}

#[test]
fn roaming_defaults_to_enabled_with_default_threshold() {
    let config = parse(MINIMAL_YAML);
    let entry = &config.wifis[0];
    assert!(entry.roaming);
    assert_eq!(entry.roaming_threshold, -70);

    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    let network = &wifi.networks[0];
    assert!(network.roaming);
    assert_eq!(network.roaming_threshold, -70);
}

#[test]
fn roaming_false_disables_signal_roam() {
    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    roaming: false
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert!(!wifi.networks[0].roaming);
}

#[test]
fn roaming_threshold_override() {
    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    roaming_threshold: -80
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    let network = &wifi.networks[0];
    assert!(network.roaming);
    assert_eq!(network.roaming_threshold, -80);
    // The critical threshold keeps its -80 default unless set.
    assert_eq!(
        network.switch_ssid_lower_than_dbm,
        shuli_wifi::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM
    );
}

#[test]
fn switch_ssid_lower_than_dbm_override() {
    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    switch_ssid_lower_than_dbm: -85
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert_eq!(wifi.networks[0].switch_ssid_lower_than_dbm, -85);
}

#[test]
fn wowlan_defaults_to_disabled_and_maps_true() {
    let config = parse(MINIMAL_YAML);
    assert!(!config.wifis[0].wowlan);

    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert!(!wifi.networks[0].wowlan);

    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    wowlan: true
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert!(wifi.networks[0].wowlan);
}

#[test]
fn hidden_defaults_to_false_and_maps_true() {
    let config = parse(MINIMAL_YAML);
    assert!(!config.wifis[0].hidden);

    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert!(!wifi.networks[0].hidden);

    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    hidden: true
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert!(wifi.networks[0].hidden);
}

#[test]
fn preferred_defaults_to_false_and_maps_true() {
    let config = parse(MINIMAL_YAML);
    assert!(!config.wifis[0].preferred);

    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert!(!wifi.networks[0].preferred);

    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    preferred: true
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert!(wifi.networks[0].preferred);
}

#[test]
fn bssid_pin_parses_and_maps_to_network() {
    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    bssid: 02:00:00:00:00:01
",
    );
    assert_eq!(
        config.wifis[0].bssid,
        Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert_eq!(
        wifi.networks[0].bssid,
        Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
    );
}

#[test]
fn scan_hints_parse_and_map_to_network() {
    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    hints:
      frequencies-mhz: [2412, 5180]
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert_eq!(wifi.networks[0].hints.frequencies_mhz, vec![2412, 5180]);
}

#[test]
fn absent_bssid_means_no_pin() {
    let config = parse(MINIMAL_YAML);
    assert_eq!(config.wifis[0].bssid, None);
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert_eq!(wifi.networks[0].bssid, None);
}

#[test]
fn malformed_bssid_is_rejected() {
    for bad in [
        "not-a-mac",
        "02:00:00:00:00",
        "02:00:00:00:00:0",
        "02:00:00:00:00:0g",
        "02:00:00:00:00:00:01",
    ] {
        let yaml = format!(
            "---\nversion: 1\nwifis:\n  - ssid: Home\n    bssid: {bad}\n"
        );
        assert!(
            rmsd_yaml::from_str::<ShuliConfig>(&yaml).is_err(),
            "{bad:?} must be rejected"
        );
    }
}

#[test]
fn eap_entry_maps_to_eap_config() {
    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Corp
    eap:
      identity: user@example.org
      ca_cert: /etc/shuli/ca.pem
      client_cert: /etc/shuli/client.pem
      client_key: /etc/shuli/client.key
      server_name: radius.example.org
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    let eap = wifi.networks[0].eap.as_ref().expect("EAP config");
    assert_eq!(eap.identity, "user@example.org");
    assert_eq!(
        eap.ca_cert.as_deref(),
        Some(std::path::Path::new("/etc/shuli/ca.pem"))
    );
    assert_eq!(eap.server_name.as_deref(), Some("radius.example.org"));
}

#[test]
fn ethernet_entry_defaults_and_eap_parse() {
    let config = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
    eap:
      identity: user@example.org
      server_name: radius.example.org
",
    );
    let entry = &config.ethernets[0];
    assert_eq!(entry.name, "eth0");
    assert_eq!(entry.eap.as_ref().unwrap().identity, "user@example.org");
    assert!(entry.dns.is_none());
}

#[test]
fn macsec_entry_parses_and_maps() {
    let config = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
    macsec:
      cak: \"00112233445566778899aabbccddeeff\"
      ckn: \"00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff\"
      key_server_priority: 16
      can_be_key_server: true
      macsec_iface: macsec-test
      replay_window: 32
",
    );
    let entry = &config.ethernets[0];
    let macsec = entry.macsec.as_ref().expect("macsec config");
    let lib = macsec.to_lib().expect("valid macsec config");
    let expected = vec![
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff,
    ];
    assert_eq!(lib.cak, expected);
    assert_eq!(lib.ckn, expected);
    assert_eq!(lib.key_server_priority, 16);
    assert!(lib.can_be_key_server);
    assert_eq!(lib.macsec_iface.as_deref(), Some("macsec-test"));
    assert_eq!(lib.replay_window, 32);
    assert!(lib.encrypt);
}

#[test]
fn example_configs_parse() {
    for (name, text) in [
        (
            "wifi_config.yml",
            include_str!("../../../docs/examples/wifi_config.yml"),
        ),
        (
            "eap_config.yml",
            include_str!("../../../docs/examples/eap_config.yml"),
        ),
        (
            "eap_macsec_config.yml",
            include_str!("../../../docs/examples/eap_macsec_config.yml"),
        ),
        (
            "macsec_config.yml",
            include_str!("../../../docs/examples/macsec_config.yml"),
        ),
        (
            "ipsec_config.yml",
            include_str!("../../../docs/examples/ipsec_config.yml"),
        ),
    ] {
        let config = parse(text);
        config.validate().unwrap_or_else(|e| panic!("{name}: {e}"));
        for entry in &config.ethernets {
            if let Some(macsec) = &entry.macsec {
                let result = if entry.eap.is_some() {
                    macsec.to_eap_lib().map(|_| ())
                } else {
                    macsec.to_lib().map(|_| ())
                };
                result.unwrap_or_else(|e| panic!("{name}: {e}"));
            }
        }
    }
}

#[test]
fn ipsec_entry_maps_to_library_config() {
    let config = parse(include_str!("../../../docs/examples/ipsec_config.yml"));
    let configs = config.ipsec_configs().expect("valid ipsec config");
    assert_eq!(configs.len(), 1);
    let entry = &configs[0];
    assert_eq!(entry.name, "office");
    assert_eq!(entry.topology, shuli_ipsec::IpsecTopology::SiteToSite);
    assert_eq!(entry.local.port, 500);
    assert_eq!(entry.peers.len(), 1);
    assert_eq!(entry.peers[0].remote.port, 500);
    assert_eq!(entry.peers[0].selectors.local.len(), 1);
    assert_eq!(
        entry.peers[0].selectors.local[0].start,
        "10.10.0.0".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(
        entry.peers[0].selectors.local[0].end,
        "10.10.0.255".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(entry.child.mode, shuli_ipsec::IpsecChildMode::Tunnel);
    assert!(matches!(
        entry.peers[0].auth,
        shuli_ipsec::IpsecAuthConfig::Psk(_)
    ));
}

#[test]
fn ipsec_entry_rejects_ambiguous_auth() {
    let config =
            parse(
                "---\nversion: 1\nipsecs:\n  - name: bad\n    local:\n      \
                 address: 192.0.2.1\n    peers:\n      - remote:\n          \
                 address: 192.0.2.2\n        selectors:\n          local: \
                 [10.0.0.0/24]\n          remote: [10.1.0.0/24]\n        \
                 auth:\n          psk: 0123456789abcdef\n          eap_tls:\n            \
                 identity: user\n",
            );
    assert!(config.validate().is_err());
}

#[test]
fn ipsec_selector_parsing() {
    let config = parse(
            "---\nversion: 1\nipsecs:\n  - name: p2p\n    local:\n      address: 192.0.2.1\n      identity: a.example\n    peers:\n      - remote:\n          address: 192.0.2.2\n          identity: b.example\n        selectors:\n          local: [10.0.0.1]\n          remote: [10.0.0.2]\n        auth:\n          psk: 0123456789abcdef\n",
        );
    let configs = config.ipsec_configs().expect("valid config");
    let selector = &configs[0].peers[0].selectors.local[0];
    assert_eq!(selector.start, selector.end);
}

#[test]
fn ipsec_entry_rejects_short_psk() {
    let config = parse(
            "---\nversion: 1\nipsecs:\n  - name: p2p\n    local:\n      address: 192.0.2.1\n      identity: a.example\n    peers:\n      - remote:\n          address: 192.0.2.2\n          identity: b.example\n        selectors:\n          local: [10.0.0.1]\n          remote: [10.0.0.2]\n        auth:\n          psk: 0123456789abcde\n",
        );
    assert!(config.validate().is_err());
    assert!(config.ipsec_configs().is_err());
}

#[test]
fn ethernet_requires_exactly_one_auth_mode() {
    let neither = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
",
    );
    assert!(neither.validate().is_err());

    let mut both = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
    eap:
      identity: user@example.org
    macsec:
      cak: \"00112233445566778899aabbccddeeff\"
      ckn: \"00112233445566778899aabbccddeeff\"
",
    );
    assert!(both.validate().is_err());
    both.ethernets[0].macsec = None;
    assert!(both.validate().is_ok());

    let mut eap_macsec = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
    eap:
      identity: user@example.org
    macsec:
      eap_cak_bits: 256
",
    );
    assert!(eap_macsec.validate().is_ok());
    let macsec = eap_macsec.ethernets[0].macsec.as_ref().unwrap();
    assert_eq!(macsec.to_eap_lib().unwrap().cak_bits, 256);

    eap_macsec.ethernets[0]
        .macsec
        .as_mut()
        .unwrap()
        .eap_cak_bits = 192;
    assert!(eap_macsec.validate().is_err());
}

#[test]
fn macsec_entry_rejects_keys_with_eap() {
    let config = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
    eap:
      identity: user@example.org
    macsec:
      cak: \"00112233445566778899aabbccddeeff\"
      ckn: \"00112233445566778899aabbccddeeff\"
",
    );
    let macsec = config.ethernets[0].macsec.as_ref().unwrap();
    assert!(macsec.to_eap_lib().is_err());
}

#[test]
fn macsec_entry_rejects_eap_cak_bits_without_eap() {
    let config = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
    macsec:
      cak: \"00112233445566778899aabbccddeeff\"
      ckn: \"00112233445566778899aabbccddeeff\"
      eap_cak_bits: 256
",
    );
    assert!(config.validate().is_err());
}

#[test]
fn macsec_entry_validates_key_lengths() {
    let config = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
    macsec:
      cak: \"00112233\"
      ckn: \"0011\"
",
    );
    let entry = &config.ethernets[0];
    assert!(entry.macsec.as_ref().unwrap().to_lib().is_err());
    assert!(config.validate().is_err());
}

#[test]
fn macsec_entry_debug_redacts_keys() {
    let config = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
    macsec:
      cak: \"00112233445566778899aabbccddeeff\"
      ckn: \"deadbeef\"
",
    );
    let text = format!("{:?}", config.ethernets[0].macsec.as_ref().unwrap());
    assert!(!text.contains("00112233"), "CAK leaked: {text}");
    assert!(!text.contains("deadbeef"), "CKN leaked: {text}");
    assert!(text.contains("cak_len"));
    assert!(text.contains("ckn_len"));
}

#[test]
fn parse_hex_rejects_non_ascii_and_signed_values() {
    assert!(parse_hex("macsec.cak", "🎉🎉").is_err());
    assert!(parse_hex("macsec.cak", &"+f".repeat(16)).is_err());
    assert_eq!(
        parse_hex("macsec.cak", "00:11:22:33").unwrap(),
        vec![0x00, 0x11, 0x22, 0x33]
    );
}

#[test]
fn macsec_entry_rejects_bad_hex() {
    let config = parse(
        "\
---
version: 1
ethernets:
  - name: eth0
    macsec:
      cak: \"xyz\"
      ckn: \"0011\"
",
    );
    assert!(
        config.ethernets[0]
            .macsec
            .as_ref()
            .unwrap()
            .to_lib()
            .is_err()
    );
}

#[test]
fn sae_password_id_maps_to_network() {
    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    sae_password_id: corp-id
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert_eq!(wifi.networks[0].sae_password_id.as_deref(), Some("corp-id"));
}

#[test]
fn ocv_maps_to_network() {
    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    ocv: true
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert!(wifi.networks[0].ocv);
}

#[test]
fn ext_key_id_maps_to_network() {
    let config = parse(
        "\
---
version: 1
wifis:
  - ssid: Home
    ext_key_id: true
",
    );
    let wifi = ShuliConfig::wifi_config_for_entries("wlan0", &config.wifis);
    assert!(wifi.networks[0].ext_key_id);
}
