// SPDX-License-Identifier: Apache-2.0

use netlink_packet_core::Parseable;
use shuli_core::{
    ELEMENT_ID_FTIE, ELEMENT_ID_MDIE, ELEMENT_ID_RSN_EXT, ap_rsne_supports_ocv,
    find_ie_pos, ie_at,
};

use super::*;
use crate::config::ApSecurityConfig;

const G_RATES: [u8; 12] = [
    0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c,
];
const A_RATES: [u8; 8] = [0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c];

fn ie_ids(elements: &[u8]) -> Vec<u8> {
    let mut ids = Vec::new();
    let mut pos = 0;
    while pos + 2 <= elements.len() {
        let len = elements[pos + 1] as usize;
        let end = pos + 2 + len;
        assert!(end <= elements.len(), "truncated IE {}", elements[pos]);
        ids.push(elements[pos]);
        pos = end;
    }
    assert_eq!(pos, elements.len(), "trailing IE bytes");
    ids
}

#[test]
fn beacon_head_stops_before_tim_and_before_tail_elements() {
    let bss = ApBssConfig::new("shuli-order");
    let head = beacon_head(
        [2, 0, 0, 0, 0, 1],
        &bss,
        1,
        250,
        &G_RATES,
        LegacyBand::from_hw_mode("g"),
    );
    assert_eq!(u16::from_le_bytes([head[32], head[33]]), 250);
    let ies = &head[36..];
    assert_eq!(
        ie_ids(ies),
        vec![EID_SSID, EID_SUPPORTED_RATES, EID_DS_PARAM,]
    );

    let tail = beacon_tail(
        &bss,
        &G_RATES,
        LegacyBand::from_hw_mode("g"),
        None,
        &PhyIes::default(),
    );
    assert_eq!(ie_ids(&tail), vec![EID_ERP, EID_EXT_SUPPORTED_RATES]);
}

#[test]
fn probe_response_uses_standard_element_order() {
    let bss = ApBssConfig::new("shuli-order");
    let body = probe_resp_body(
        &bss,
        1,
        250,
        &G_RATES,
        LegacyBand::from_hw_mode("g"),
        None,
        &PhyIes::default(),
    );
    assert_eq!(u16::from_le_bytes([body[8], body[9]]), 250);
    assert_eq!(
        ie_ids(&body[12..]),
        vec![
            EID_SSID,
            EID_SUPPORTED_RATES,
            EID_DS_PARAM,
            EID_ERP,
            EID_EXT_SUPPORTED_RATES,
        ]
    );
}

#[test]
fn five_ghz_omits_two_ghz_legacy_elements_and_capabilities() {
    let bss = ApBssConfig::new("shuli-5g");
    let head = beacon_head(
        [2, 0, 0, 0, 0, 1],
        &bss,
        36,
        100,
        &A_RATES,
        LegacyBand::from_hw_mode("a"),
    );
    assert_eq!(ie_ids(&head[36..]), vec![EID_SSID, EID_SUPPORTED_RATES]);
    assert!(
        beacon_tail(
            &bss,
            &A_RATES,
            LegacyBand::from_hw_mode("a"),
            None,
            &PhyIes::default(),
        )
        .is_empty()
    );

    let body = probe_resp_body(
        &bss,
        36,
        100,
        &A_RATES,
        LegacyBand::from_hw_mode("a"),
        None,
        &PhyIes::default(),
    );
    assert_eq!(ie_ids(&body[12..]), vec![EID_SSID, EID_SUPPORTED_RATES]);
    assert_eq!(
        capability_info(&bss.security, LegacyBand::from_hw_mode("a")),
        CAPABILITY_ESS
    );
}

#[test]
fn eleven_b_omits_erp_and_short_slot_signaling() {
    let bss = ApBssConfig::new("shuli-11b");
    let band = LegacyBand::from_hw_mode("b");
    let b_rates = [0x82, 0x84, 0x8b, 0x96];
    let head = beacon_head([2, 0, 0, 0, 0, 1], &bss, 1, 100, &b_rates, band);
    assert_eq!(
        ie_ids(&head[36..]),
        vec![EID_SSID, EID_SUPPORTED_RATES, EID_DS_PARAM]
    );
    assert!(
        beacon_tail(&bss, &b_rates, band, None, &PhyIes::default()).is_empty()
    );

    let body =
        probe_resp_body(&bss, 1, 100, &b_rates, band, None, &PhyIes::default());
    assert_eq!(
        ie_ids(&body[12..]),
        vec![EID_SSID, EID_SUPPORTED_RATES, EID_DS_PARAM]
    );
    assert_eq!(
        capability_info(&bss.security, band),
        CAPABILITY_ESS | CAPABILITY_SHORT_PREAMBLE
    );
}

#[test]
fn country_element_covers_the_operating_subband() {
    assert_eq!(
        country_ie(*b"CN", 36),
        vec![EID_COUNTRY, 6, b'C', b'N', b' ', 36, 4, 20]
    );

    let bss = ApBssConfig::new("shuli-5g");
    let country = country_ie(*b"CN", 36);
    let body = probe_resp_body(
        &bss,
        36,
        100,
        &A_RATES,
        LegacyBand::from_hw_mode("a"),
        Some(&country),
        &PhyIes::default(),
    );
    assert_eq!(
        ie_ids(&body[12..]),
        vec![EID_SSID, EID_SUPPORTED_RATES, EID_COUNTRY]
    );
}

#[test]
fn country_element_uses_regulatory_rule_power() {
    let rules = [
        RegRule {
            start_freq_mhz: 5170,
            end_freq_mhz: 5250,
            max_bandwidth_mhz: 80,
            max_eirp_dbm: 23,
            flags: 0,
        },
        RegRule {
            start_freq_mhz: 5250,
            end_freq_mhz: 5330,
            max_bandwidth_mhz: 80,
            max_eirp_dbm: 17,
            flags: 0,
        },
    ];
    let radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        band: crate::config::ApRadioBand::Ghz5,
        ieee80211d: true,
        country: Some("US".to_string()),
        ..Default::default()
    };
    let element =
        country_ie_from_rules(*b"US", &rules, &radio, 36, &PhyIes::default());
    assert_eq!(
        element,
        vec![EID_COUNTRY, 10, b'U', b'S', b' ', 36, 4, 23, 52, 4, 17, 0]
    );
}

#[test]
fn country_element_includes_5ghz_unii3_channels() {
    let rules = [RegRule {
        start_freq_mhz: 5735,
        end_freq_mhz: 5850,
        max_bandwidth_mhz: 80,
        max_eirp_dbm: 20,
        flags: 0,
    }];
    let radio = ApRadioConfig {
        channel: 149,
        hw_mode: "a".to_string(),
        band: crate::config::ApRadioBand::Ghz5,
        ieee80211d: true,
        country: Some("US".to_string()),
        ..Default::default()
    };
    let element =
        country_ie_from_rules(*b"US", &rules, &radio, 149, &PhyIes::default());
    assert_eq!(element, vec![EID_COUNTRY, 6, b'U', b'S', b' ', 149, 6, 20]);
}

#[test]
fn six_ghz_country_element_uses_an_operating_triplet() {
    let rules = [RegRule {
        start_freq_mhz: 5950,
        end_freq_mhz: 7125,
        max_bandwidth_mhz: 160,
        max_eirp_dbm: 20,
        flags: 0,
    }];
    let radio = ApRadioConfig {
        channel: 33,
        hw_mode: "a".to_string(),
        band: crate::config::ApRadioBand::Ghz6,
        ieee80211d: true,
        country: Some("US".to_string()),
        ieee80211ax: true,
        ..Default::default()
    };
    let element =
        country_ie_from_rules(*b"US", &rules, &radio, 33, &PhyIes::default());
    assert_eq!(
        element,
        vec![EID_COUNTRY, 10, b'U', b'S', 0x04, 201, 131, 0, 1, 59, 0, 0]
    );
}

#[test]
fn rate_ies_split_at_eight_and_preserve_basic_bits() {
    let rates = [0x82, 0x84, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0xe0];
    let ies = supported_rates_ies(&rates);
    assert_eq!(
        ies,
        vec![
            EID_SUPPORTED_RATES,
            8,
            0x82,
            0x84,
            0x0c,
            0x12,
            0x18,
            0x24,
            0x30,
            0x48,
            EID_EXT_SUPPORTED_RATES,
            1,
            0xe0,
        ]
    );
}

#[test]
fn hidden_ssid_modes_change_only_the_beacon_ssid_element() {
    let mut bss = ApBssConfig::new("hidden");
    bss.ignore_broadcast_ssid = ApIgnoreBroadcastSsid::ZeroLength;
    let head = beacon_head(
        [2, 0, 0, 0, 0, 1],
        &bss,
        1,
        100,
        &G_RATES,
        LegacyBand::from_hw_mode("g"),
    );
    assert_eq!(&head[36..38], &[EID_SSID, 0]);

    bss.ignore_broadcast_ssid = ApIgnoreBroadcastSsid::ZeroContents;
    let head = beacon_head(
        [2, 0, 0, 0, 0, 1],
        &bss,
        1,
        100,
        &G_RATES,
        LegacyBand::from_hw_mode("g"),
    );
    assert_eq!(&head[36..44], &[EID_SSID, 6, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn wmm_parameter_element_encodes_default_ac_parameters_and_uapsd() {
    let plain = wmm_parameter_ie(false);
    assert_eq!(
        plain,
        vec![
            EID_VENDOR_SPECIFIC,
            24,
            0x00,
            0x50,
            0xf2,
            0x02,
            0x01,
            0x01,
            0x01,
            0x00,
            0x03,
            0xa4,
            0x00,
            0x00,
            0x27,
            0xa4,
            0x00,
            0x00,
            0x42,
            0x43,
            0x5e,
            0x00,
            0x62,
            0x32,
            0x2f,
            0x00,
        ]
    );
    assert_eq!(wmm_parameter_ie(true)[8], 0x81);
}

fn configured_order_bss() -> ApBssConfig {
    let mut bss = ApBssConfig::new("shuli-order");
    bss.wmm_enabled = true;
    bss.wmm_uapsd = true;
    bss.bss_transition = true;
    bss.rrm_neighbor_report = true;
    bss.security.mode = ApSecurityMode::FtSae;
    bss.security.sae_pwe = crate::config::ApSaePwe::H2E;
    bss.security.ft = Some(crate::config::ApFtConfig {
        mobility_domain: Some("a1b2".to_string()),
        ..Default::default()
    });
    bss
}

#[test]
fn beacon_tail_uses_hostapd_element_order() {
    let bss = configured_order_bss();
    let tail = beacon_tail(
        &bss,
        &G_RATES,
        LegacyBand::from_hw_mode("g"),
        None,
        &PhyIes::default(),
    );
    assert_eq!(
        ie_ids(&tail),
        vec![
            EID_ERP,
            EID_EXT_SUPPORTED_RATES,
            EID_RSN,
            EID_RM_ENABLED_CAPAB,
            ELEMENT_ID_MDIE,
            EID_EXT_CAPAB,
            ELEMENT_ID_RSN_EXT,
            EID_VENDOR_SPECIFIC,
        ]
    );
}

#[test]
fn probe_response_uses_hostapd_element_order() {
    let bss = configured_order_bss();
    let body = probe_resp_body(
        &bss,
        1,
        100,
        &G_RATES,
        LegacyBand::from_hw_mode("g"),
        None,
        &PhyIes::default(),
    );
    assert_eq!(
        ie_ids(&body[12..]),
        vec![
            EID_SSID,
            EID_SUPPORTED_RATES,
            EID_DS_PARAM,
            EID_ERP,
            EID_EXT_SUPPORTED_RATES,
            EID_RSN,
            EID_RM_ENABLED_CAPAB,
            ELEMENT_ID_MDIE,
            EID_EXT_CAPAB,
            ELEMENT_ID_RSN_EXT,
            EID_VENDOR_SPECIFIC,
        ]
    );
}

#[test]
fn association_response_puts_security_between_rm_and_extensions() {
    let bss = configured_order_bss();
    let mut security_ies = rsne(&bss).expect("RSNE");
    security_ies.extend_from_slice(&ft_mdie(&bss));
    security_ies.extend_from_slice(&ie(ELEMENT_ID_FTIE, &[0u8; 4]));
    let response_ies =
        association_tail(&bss, &security_ies, &PhyIes::default());
    let body = assoc_resp_body(1, 0, 1, &G_RATES, &response_ies);
    assert_eq!(&body[2..4], &[0, 0]);
    let failure = assoc_resp_body(1, 1, 0, &[], &[]);
    assert_eq!(failure, vec![1, 0, 1, 0, 0, 0xc0]);
    assert_eq!(
        ie_ids(&body[6..]),
        vec![
            EID_SUPPORTED_RATES,
            EID_EXT_SUPPORTED_RATES,
            EID_RM_ENABLED_CAPAB,
            EID_RSN,
            ELEMENT_ID_MDIE,
            ELEMENT_ID_FTIE,
            EID_EXT_CAPAB,
            ELEMENT_ID_RSN_EXT,
            EID_VENDOR_SPECIFIC,
        ]
    );
}

#[test]
fn generated_rsne_builders_parse_for_every_security_mode() {
    use wl_nl80211::Ieee80211ElementRsn;

    use crate::config::ApSecurityConfig;

    for mode in [
        ApSecurityMode::Wpa2Psk,
        ApSecurityMode::Wpa2PskSha256,
        ApSecurityMode::Sae,
        ApSecurityMode::Owe,
        ApSecurityMode::Wpa2Eap,
        ApSecurityMode::Wpa3Eap,
        ApSecurityMode::FtPsk,
        ApSecurityMode::FtSae,
    ] {
        for pmf in [ApPmf::Disabled, ApPmf::Optional, ApPmf::Required] {
            for group_mgmt_cipher in
                [ApCipher::BipCmac128, ApCipher::BipGmac256]
            {
                let mut bss = ApBssConfig::new("generated-rsne");
                bss.security = ApSecurityConfig {
                    mode,
                    pmf,
                    group_mgmt_cipher,
                    ..ApSecurityConfig::default()
                };
                let rsne = rsne(&bss).expect("secured mode builds an RSNE");
                assert_eq!(rsne[0], EID_RSN);
                assert_eq!(usize::from(rsne[1]) + 2, rsne.len());
                let parsed = Ieee80211ElementRsn::parse(&rsne[2..])
                    .expect("generated RSNE parses");
                assert_eq!(parsed.version, 1);
                assert!(!parsed.pairwise_ciphers.is_empty());
                assert!(!parsed.akm_suites.is_empty());
                let pmf_required = pmf != ApPmf::Disabled
                    || matches!(
                        mode,
                        ApSecurityMode::Sae
                            | ApSecurityMode::Owe
                            | ApSecurityMode::Wpa3Eap
                            | ApSecurityMode::FtSae
                    );
                assert_eq!(
                    parsed.group_mgmt_cipher.is_some(),
                    pmf_required,
                    "{mode:?} {pmf:?}"
                );
            }
        }
    }
}

#[test]
fn ocv_and_beacon_protection_are_advertised_in_rsne_and_ext_capabilities() {
    let mut bss = ApBssConfig::new("hardening");
    bss.security = ApSecurityConfig {
        mode: ApSecurityMode::Wpa2Psk,
        passphrase: Some("12345678".to_string()),
        pmf: ApPmf::Optional,
        ocv: true,
        beacon_prot: true,
        ..Default::default()
    };
    let rsne = rsne(&bss).expect("RSNE");
    assert!(ap_rsne_supports_ocv(&rsne));
    let tail = beacon_tail(
        &bss,
        &[0x82],
        LegacyBand::from_hw_mode("g"),
        None,
        &PhyIes::default(),
    );
    let pos = find_ie_pos(&tail, EID_EXT_CAPAB)
        .expect("Extended Capabilities element");
    let ext = ie_at(&tail, pos);
    assert_eq!(ext[1], 11);
    assert_ne!(ext[2 + 10] & (1 << 4), 0, "beacon protection bit 84");
}

#[test]
fn every_cipher_selector_matches_its_ieee_suite_type() {
    for (cipher, suite) in [
        (ApCipher::Ccmp128, 4),
        (ApCipher::Ccmp256, 10),
        (ApCipher::Gcmp128, 8),
        (ApCipher::Gcmp256, 9),
        (ApCipher::Tkip, 2),
        (ApCipher::BipCmac128, 6),
        (ApCipher::BipGmac128, 11),
        (ApCipher::BipGmac256, 12),
        (ApCipher::BipCmac256, 13),
    ] {
        assert_eq!(cipher_selector(cipher), [0x00, 0x0f, 0xac, suite]);
    }
}

#[test]
fn cipher_suite_maps_every_configured_cipher() {
    use wl_nl80211::Ieee80211CipherSuite as Suite;
    for (cipher, suite) in [
        (ApCipher::Ccmp128, Suite::Ccmp128),
        (ApCipher::Ccmp256, Suite::Ccmp256),
        (ApCipher::Gcmp128, Suite::Gcmp128),
        (ApCipher::Gcmp256, Suite::Gcmp256),
        (ApCipher::Tkip, Suite::Tkip),
        (ApCipher::BipCmac128, Suite::BipCmac128),
        (ApCipher::BipCmac256, Suite::BipCmac256),
        (ApCipher::BipGmac128, Suite::BipGmac128),
        (ApCipher::BipGmac256, Suite::BipGmac256),
    ] {
        assert_eq!(cipher_suite(cipher), suite, "{cipher:?}");
    }
}
