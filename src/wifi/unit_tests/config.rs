// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "enterprise")]
use crate::EapConfig;
use crate::{
    Ieee80211CipherSuite, WifiSecurityType,
    config::{
        WifiConfig, WifiKnownBss, WifiNetworkConfig, WifiNetworkConfigHints,
    },
};

#[test]
fn wifi_config_requires_networks() {
    let config = WifiConfig::new("wlan0");
    assert_eq!(config.iface_name, "wlan0");
    assert!(config.networks.is_empty());
}

#[test]
fn wifi_config_multiple_networks() {
    let mut config = WifiConfig::new("wlan0");
    config
        .add_network("Home-WIFI", Some("secret"))
        .add_network("Coffee-Shop", None)
        .add_network("Office-WIFI", Some("12345678"));
    assert_eq!(config.networks.len(), 3);
    assert_eq!(config.networks[0].ssid, "Home-WIFI");
    assert_eq!(config.networks[0].password.as_deref(), Some("secret"));
    assert_eq!(config.networks[1].ssid, "Coffee-Shop");
    assert_eq!(config.networks[1].password, None);
    assert_eq!(config.networks[2].ssid, "Office-WIFI");
    assert_eq!(config.networks[2].password.as_deref(), Some("12345678"));
    assert_eq!(
        config.ssids().collect::<Vec<_>>(),
        vec!["Home-WIFI", "Coffee-Shop", "Office-WIFI"]
    );
}

#[test]
fn network_config_builder() {
    let mut network = WifiNetworkConfig::new("Test-WIFI");
    network.set_password("12345678");
    assert_eq!(network.ssid, "Test-WIFI");
    assert_eq!(network.password, Some("12345678".to_string()));
    assert!(!network.wowlan, "WoWLAN must be opt-in (off by default)");
}

#[test]
fn roaming_defaults_to_enabled_with_default_threshold() {
    let mut config = WifiConfig::new("wlan0");
    config.add_network("Home-WIFI", Some("secret"));
    let network = config.networks.first().expect("network");
    assert!(network.roaming, "roaming should be on by default");
    assert_eq!(network.roaming_threshold, -70);
}

#[test]
fn roaming_can_be_disabled_and_threshold_adjusted() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    network.roaming_threshold = -80;
    assert_eq!(network.roaming_threshold, -80);
    network.roaming = false;
    assert!(!network.roaming);
}

#[test]
fn wowlan_is_opt_in_and_can_be_enabled() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    assert!(!network.wowlan, "WoWLAN must default to disabled");
    network.set_wowlan(true);
    assert!(network.wowlan);
    network.set_wowlan(false);
    assert!(!network.wowlan);
}

#[test]
fn hidden_defaults_to_false_and_can_be_set() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    assert!(
        !network.hidden,
        "visible networks are found by the wildcard probe"
    );
    network.set_hidden(true);
    assert!(network.hidden);
    network.set_hidden(false);
    assert!(!network.hidden);
}

#[test]
fn preferred_defaults_to_false_and_can_be_set() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    assert!(
        !network.preferred,
        "all SSIDs are equal until one is marked preferred"
    );
    network.set_preferred(true);
    assert!(network.preferred);
    network.set_preferred(false);
    assert!(!network.preferred);
}

#[test]
fn bssid_pin_defaults_to_none_and_can_be_set() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    assert!(network.bssid.is_none(), "the BSSID pin must be opt-in");

    let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    network.set_bssid(Some(bssid));
    assert_eq!(network.bssid, Some(bssid));

    network.set_bssid(None);
    assert!(network.bssid.is_none());
}

#[test]
fn bssid_pin_only_matches_the_pinned_bssid() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    let pinned = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let other = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

    // Without a pin every BSS of the SSID is eligible.
    assert!(network.matches_bssid(&pinned));
    assert!(network.matches_bssid(&other));

    network.set_bssid(Some(pinned));
    assert!(network.matches_bssid(&pinned));
    assert!(
        !network.matches_bssid(&other),
        "a pinned network must reject its SSID's other BSSes"
    );
}

#[test]
fn scan_free_hints_respect_the_bssid_pin() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    network.set_password("secret");
    network.set_hints(complete_hints());
    assert!(network.scan_free_bss_info().is_some());

    // Pinned to the BSS the hints describe: the scan-free path stays
    // usable.
    network.set_bssid(Some([0x52, 0xc3, 0xa2, 0x3a, 0x61, 0xe4]));
    assert!(network.scan_free_bss_info().is_some());

    // Pinned to another BSS: the hints must not short-circuit the scan
    // to an AP the user did not pin.
    network.set_bssid(Some([0x52, 0xc3, 0xa2, 0x3a, 0x61, 0xe5]));
    assert!(network.scan_free_bss_info().is_none());
}

#[test]
fn network_hints_default_to_empty_and_can_be_set() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    assert!(
        network.hints.frequencies_mhz.is_empty(),
        "frequency hints must be opt-in"
    );

    network.set_hints(
        WifiNetworkConfigHints::new().with_frequencies_mhz(vec![5180, 5765]),
    );
    assert_eq!(network.hints.frequencies_mhz, vec![5180, 5765]);
}

#[test]
fn known_bss_hints_are_opt_in_and_do_not_enable_scan_free() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    assert!(network.hints.known_bss.is_empty());
    assert!(
        !network
            .hints
            .knows_bssid(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
    );

    let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    network.set_hints(
        WifiNetworkConfigHints::new()
            .with_known_bss(vec![WifiKnownBss::new(bssid, 2412)]),
    );

    assert_eq!(network.hints.known_bss.len(), 1);
    assert!(network.hints.knows_bssid(&bssid));
    assert!(
        !network
            .hints
            .knows_bssid(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02])
    );
    assert!(
        network.hints.bss_info().is_none(),
        "a known-BSS list alone must not enable the scan-free path"
    );
}

fn complete_hints() -> WifiNetworkConfigHints {
    WifiNetworkConfigHints {
        frequencies_mhz: vec![5765],
        known_bss: vec![WifiKnownBss::new(
            [0x52, 0xc3, 0xa2, 0x3a, 0x61, 0xe4],
            5765,
        )],
        bssid: Some([0x52, 0xc3, 0xa2, 0x3a, 0x61, 0xe4]),
        frequency_mhz: Some(5765),
        security: Some(WifiSecurityType::Wpa2Psk),
        ap_rsne: Some(vec![0x30, 0x02, 0x01, 0x00]),
        ap_rsnxe: Some(Vec::new()),
        group_mgmt_cipher: Some(Ieee80211CipherSuite::BipCmac128),
        btm_support: Some(true),
        rm_neighbor_report: Some(false),
        ..Default::default()
    }
}

#[test]
fn scan_free_hints_require_complete_bss_info() {
    let mut hints = complete_hints();
    assert!(
        hints.bss_info().is_some(),
        "complete hints must enable scan-free"
    );

    let bss = hints.bss_info().expect("complete hints build WifiBssInfo");
    assert_eq!(bss.bssid, [0x52, 0xc3, 0xa2, 0x3a, 0x61, 0xe4]);
    assert_eq!(bss.freq_mhz, 5765);
    assert_eq!(bss.security, WifiSecurityType::Wpa2Psk);
    assert_eq!(bss.ap_rsne, vec![0x30, 0x02, 0x01, 0x00]);
    assert!(bss.btm_support);
    assert!(!bss.rm_neighbor_report);

    // Dropping any scan-free property disables the direct path.
    hints.ap_rsnxe = None;
    assert!(hints.bss_info().is_none());

    // An unsupported security guess must never be used directly.
    hints.ap_rsnxe = Some(Vec::new());
    hints.security = Some(WifiSecurityType::Unsupported);
    assert!(hints.bss_info().is_none());
}

#[test]
fn network_hints_serde_roundtrip() {
    let hints = complete_hints();
    let json = serde_json::to_string(&hints).expect("serialize hints");
    let decoded: WifiNetworkConfigHints =
        serde_json::from_str(&json).expect("deserialize hints");
    assert_eq!(decoded, hints);
    assert!(
        json.contains("\"group-mgmt-cipher\":"),
        "cipher must use a stable kebab-case key: {json}"
    );
}

#[test]
fn security_type_serde_uses_stable_names() {
    let json = serde_json::to_string(&WifiSecurityType::Wpa2PskSha256)
        .expect("serialize security type");
    assert_eq!(json, "\"wpa2-psk-sha256\"");

    let decoded: WifiSecurityType =
        serde_json::from_str("\"wpa2-psk-sha256\"").expect("parse security");
    assert_eq!(decoded, WifiSecurityType::Wpa2PskSha256);
}

#[test]
#[cfg(feature = "enterprise")]
fn eap_config_defaults_to_none_and_can_be_set() {
    let mut network = WifiNetworkConfig::new("Enterprise-WIFI");
    assert!(network.eap.is_none(), "EAP credentials must be opt-in");
    let mut eap = EapConfig::default();
    eap.identity = "user@example.org".to_string();
    eap.ca_cert = Some("/etc/shuli/ca.pem".into());
    eap.client_cert = Some("/etc/shuli/client.pem".into());
    eap.client_key = Some("/etc/shuli/client.key".into());
    eap.server_name = Some("radius.example.org".to_string());
    network.set_eap(eap);
    let eap = network.eap.as_ref().expect("EAP config set");
    assert_eq!(eap.identity, "user@example.org");
    assert_eq!(
        eap.client_cert.as_deref(),
        Some(std::path::Path::new("/etc/shuli/client.pem"))
    );
}

#[test]
fn debug_redacts_wifi_secrets() {
    let mut network = WifiNetworkConfig::new("Home");
    network
        .set_password("super-secret")
        .set_sae_password_id(Some("secret-id"));
    let debug = format!("{network:?}");
    assert!(debug.contains("Home"));
    assert!(!debug.contains("super-secret"));
    assert!(!debug.contains("secret-id"));
}

#[test]
fn sae_password_id_defaults_to_none_and_can_be_set() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    assert!(
        network.sae_password_id.is_none(),
        "SAE password identifier must be opt-in"
    );
    network.set_sae_password_id(Some("corp-id"));
    assert_eq!(network.sae_password_id.as_deref(), Some("corp-id"));
    network.set_sae_password_id(None);
    assert!(network.sae_password_id.is_none());
}

#[test]
fn ocv_defaults_to_disabled_and_can_be_enabled() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    assert!(!network.ocv, "OCV must be opt-in");
    network.set_ocv(true);
    assert!(network.ocv);
    network.set_ocv(false);
    assert!(!network.ocv);
}

#[test]
fn ext_key_id_defaults_to_disabled_and_can_be_enabled() {
    let mut network = WifiNetworkConfig::new("Home-WIFI");
    assert!(!network.ext_key_id, "Extended Key ID must be opt-in");
    network.set_ext_key_id(true);
    assert!(network.ext_key_id);
    network.set_ext_key_id(false);
    assert!(!network.ext_key_id);
}

#[test]
fn network_accepts_only_matching_security() {
    use crate::scan::WifiSecurityType;

    let psk = WifiNetworkConfig::new("PSK").set_password("secret").clone();
    for security in [
        WifiSecurityType::Wpa2Psk,
        WifiSecurityType::Wpa2PskSha256,
        WifiSecurityType::Sae,
        WifiSecurityType::SaeExtKey,
        WifiSecurityType::FtPsk,
        WifiSecurityType::FtSae,
        WifiSecurityType::FtSaeExtKey,
    ] {
        assert!(psk.accepts_security(security), "{security:?}");
    }
    for security in [
        WifiSecurityType::Open,
        WifiSecurityType::Owe,
        WifiSecurityType::Wpa2Ent,
        WifiSecurityType::Wpa2EntSha256,
        WifiSecurityType::Unsupported,
    ] {
        assert!(!psk.accepts_security(security), "{security:?}");
    }

    #[cfg(feature = "enterprise")]
    {
        let mut ent = WifiNetworkConfig::new("ENT");
        ent.set_eap(crate::EapConfig::default());
        assert!(ent.accepts_security(WifiSecurityType::Wpa2Ent));
        assert!(ent.accepts_security(WifiSecurityType::Wpa2EntSha256));
        assert!(!ent.accepts_security(WifiSecurityType::Wpa2Psk));
        assert!(!ent.accepts_security(WifiSecurityType::Open));
    }

    #[cfg(not(feature = "enterprise"))]
    {
        let ent = WifiNetworkConfig::new("ENT");
        assert!(!ent.accepts_security(WifiSecurityType::Wpa2Ent));
        assert!(!ent.accepts_security(WifiSecurityType::Wpa2EntSha256));
    }

    let open = WifiNetworkConfig::new("OPEN");
    assert!(open.accepts_security(WifiSecurityType::Open));
    assert!(open.accepts_security(WifiSecurityType::Owe));
    assert!(!open.accepts_security(WifiSecurityType::Wpa2Psk));
    assert!(!open.accepts_security(WifiSecurityType::Wpa2Ent));
}

#[test]
fn sae_group_defaults_to_p256_and_can_be_changed() {
    let mut network = WifiNetworkConfig::new("SAE");
    assert_eq!(network.sae_group, 19);
    network.set_sae_group(20);
    assert_eq!(network.sae_group, 20);
    network.set_sae_group(21);
    assert_eq!(network.sae_group, 21);
}
