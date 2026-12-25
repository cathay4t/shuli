// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the scan-phase security classification.

use shuli_core::{
    parse_group_mgmt_cipher, wpa2_ent_ie_cipher, wpa2_ent_sha256_ie_cipher,
    wpa2_psk_ie_with_pmkid_cipher,
};
use wl_nl80211::{Ieee80211CipherSuite, Nl80211BssInfo};

use crate::{
    nl80211::extract_signal_dbm,
    scan::{
        WifiScanResult, WifiSecurityType, best_scan_candidate_filtered,
        detect_security, detect_security_with_privacy,
        negotiate_group_mgmt_cipher, scan_results_from_bss_list,
    },
};

/// SSID information element (ID 0) carrying `ssid`.
fn ssid_ie(ssid: &str) -> Vec<u8> {
    let mut ie = vec![0x00, ssid.len() as u8];
    ie.extend_from_slice(ssid.as_bytes());
    ie
}

/// A kernel scan-dump BSS entry.
fn bss_entry(
    bssid: [u8; 6],
    freq_mhz: u32,
    signal_mbm: i32,
    ies: Vec<u8>,
) -> Vec<Nl80211BssInfo> {
    vec![
        Nl80211BssInfo::Bssid(bssid),
        Nl80211BssInfo::Frequency(freq_mhz),
        Nl80211BssInfo::SignalMbm(signal_mbm),
        Nl80211BssInfo::RawInformationElements(ies.clone()),
        Nl80211BssInfo::RawBeaconInformationElements(ies),
    ]
}

#[test]
fn test_scan_dump_bss_list_parsing() {
    // `WifiClient::get_scan_result()` returns the parsed kernel dump
    // entries with the signal converted to dBm.
    let ies = ssid_ie("Home");
    let bss = bss_entry([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], 2412, -5500, ies);
    let results = scan_results_from_bss_list(&[bss]);
    assert_eq!(results.len(), 1);
    let WifiScanResult { bss, ies } = &results[0];
    assert_eq!(bss.bssid, [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(bss.freq_mhz, 2412);
    assert_eq!(bss.signal_dbm, -55);
    assert!(!bss.hidden);
    assert_eq!(bss.security, WifiSecurityType::Open);
    assert_eq!(ies, &ssid_ie("Home"));
}

#[test]
fn test_scan_dump_marks_hidden_bss() {
    // The cached probe response carries the SSID while the beacon has a
    // zero-length SSID: the entry must be flagged hidden.
    let mut bss = bss_entry(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        5180,
        -6000,
        ssid_ie("Hidden"),
    );
    for info in bss.iter_mut() {
        if let Nl80211BssInfo::RawBeaconInformationElements(ies) = info {
            *ies = vec![0x00, 0x00];
        }
    }
    let results = scan_results_from_bss_list(&[bss]);
    assert_eq!(results.len(), 1);
    assert!(results[0].bss.hidden);

    let mut zero_contents = bss_entry(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x07],
        5180,
        -6000,
        ssid_ie("Hidden"),
    );
    for info in zero_contents.iter_mut() {
        if let Nl80211BssInfo::RawBeaconInformationElements(ies) = info {
            *ies = vec![0, 6, 0, 0, 0, 0, 0, 0];
        }
    }
    let results = scan_results_from_bss_list(&[zero_contents]);
    assert!(results[0].bss.hidden);
}

#[test]
fn test_scan_dump_exposes_base_bss_metadata() {
    let mut ies = ssid_ie("Base");
    ies.extend_from_slice(&[1, 4, 0x82, 0x84, 0x0c, 0x12]);
    ies.extend_from_slice(&[5, 4, 0, 3, 0, 0]);
    ies.extend_from_slice(&[7, 6, b'C', b'N', b' ', 36, 1, 20]);
    ies.extend_from_slice(&[
        221, 24, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x01, 0x81, 0x00, 0x30, 0x4a, 0,
        0, 0x71, 0x4a, 0, 0, 0x22, 0x34, 0x5e, 0, 0x23, 0x23, 0x2f, 0,
    ]);
    let mut bss =
        bss_entry([0x02, 0x00, 0x00, 0x00, 0x00, 0x06], 5180, -4500, ies);
    bss.push(Nl80211BssInfo::BeaconInterval(250));

    let results = scan_results_from_bss_list(&[bss]);
    let info = &results[0].bss;
    assert_eq!(info.beacon_interval, 250);
    assert_eq!(info.dtim_period, 3);
    assert_eq!(info.supported_rates_100kbps, vec![10, 20, 60, 90]);
    assert_eq!(info.basic_rates_100kbps, vec![10, 20]);
    assert!(info.wmm);
    assert!(info.wmm_uapsd);
    assert_eq!(info.country_code, Some(*b"CN"));
}

#[test]
fn test_scan_dump_reads_dtim_from_beacon_ies() {
    let mut bss = bss_entry(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x08],
        2412,
        -4500,
        ssid_ie("Timed"),
    );
    bss.push(Nl80211BssInfo::RawInformationElements(
        [ssid_ie("Timed"), vec![5, 4, 0, 2, 0, 0]].concat(),
    ));
    for info in bss.iter_mut() {
        if let Nl80211BssInfo::RawBeaconInformationElements(ies) = info {
            *ies = [ssid_ie("Timed"), vec![5, 4, 0, 3, 0, 0]].concat();
        }
    }

    let results = scan_results_from_bss_list(&[bss]);
    assert_eq!(results[0].bss.dtim_period, 3);
}

#[test]
fn test_scan_dump_skips_incomplete_bss_entries() {
    // Missing BSSID, frequency or signal: the entry is skipped instead
    // of reported with bogus values.
    let without_signal = vec![
        Nl80211BssInfo::Bssid([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]),
        Nl80211BssInfo::Frequency(2412),
        Nl80211BssInfo::RawInformationElements(ssid_ie("NoSignal")),
    ];
    let without_ssid = vec![
        Nl80211BssInfo::Bssid([0x02, 0x00, 0x00, 0x00, 0x00, 0x04]),
        Nl80211BssInfo::Frequency(2412),
        Nl80211BssInfo::SignalMbm(-5500),
        Nl80211BssInfo::RawInformationElements(vec![0x00, 0x00]),
    ];
    assert!(
        scan_results_from_bss_list(&[without_signal, without_ssid]).is_empty()
    );
}

/// Build an RSNE element (ID 48 + length + body) advertising a single
/// AKM suite 00-0F-AC:`akm`, CCMP group + pairwise ciphers.
fn rsne_ie(akm: u8) -> Vec<u8> {
    let body = vec![
        0x01, 0x00, // version 1
        0x00, 0x0F, 0xAC, 0x04, // group cipher: CCMP
        0x01, 0x00, // pairwise cipher count
        0x00, 0x0F, 0xAC, 0x04, // pairwise cipher: CCMP
        0x01, 0x00, // AKM suite count
        0x00, 0x0F, 0xAC, akm, // AKM suite
    ];
    let mut ie = vec![48, body.len() as u8];
    ie.extend_from_slice(&body);
    ie
}

/// Build an RSNE with a TKIP group cipher (00-0F-AC:2) - the WPA1/WPA2
/// hybrid shape shuli must reject.
fn rsne_ie_tkip_group(akm: u8) -> Vec<u8> {
    let body = vec![
        0x01, 0x00, // version 1
        0x00, 0x0F, 0xAC, 0x02, // group cipher: TKIP
        0x01, 0x00, // pairwise cipher count
        0x00, 0x0F, 0xAC, 0x04, // pairwise cipher: CCMP
        0x01, 0x00, // AKM suite count
        0x00, 0x0F, 0xAC, akm, // AKM suite
    ];
    let mut ie = vec![48, body.len() as u8];
    ie.extend_from_slice(&body);
    ie
}

/// Build the vendor-specific WPA IE (element ID 0xDD, OUI 00:50:F2,
/// type 1) of a WPA1 AP - no RSNE.
fn wpa1_ie() -> Vec<u8> {
    let body = vec![
        0x00, 0x50, 0xF2, 0x01, // OUI + WPA type
        0x01, 0x00, // version
        0x00, 0x50, 0xF2, 0x02, // multicast cipher: TKIP
        0x01, 0x00, // unicast cipher count
        0x00, 0x50, 0xF2, 0x02, // unicast cipher: TKIP
        0x01, 0x00, // AKM count
        0x00, 0x50, 0xF2, 0x02, // AKM: PSK
    ];
    let mut ie = vec![0xDD, body.len() as u8];
    ie.extend_from_slice(&body);
    ie
}

#[test]
fn test_open_bss_without_security_ies() {
    // No RSNE, no WPA IE: open.
    let sec = detect_security(&[]);
    assert_eq!(sec.security, WifiSecurityType::Open);
    assert!(sec.ap_rsne.is_empty());
}

#[test]
fn test_extract_signal_dbm_converts_mbm_to_dbm() {
    // NL80211_BSS_SIGNAL_MBM is mBm (100 * dBm); the extracted value
    // must be dBm so WifiBssInfo::signal_dbm and its log lines match the
    // unit.
    let bss = vec![Nl80211BssInfo::SignalMbm(-5500)];
    assert_eq!(extract_signal_dbm(&bss), Some(-55));
    assert_eq!(extract_signal_dbm(&[]), None);
}

#[test]
fn test_supported_akms_are_recognized() {
    // Regression: every supported AKM keeps its type.
    for (akm, expected) in [
        (1, WifiSecurityType::Wpa2Ent),
        (2, WifiSecurityType::Wpa2Psk),
        (6, WifiSecurityType::Wpa2PskSha256),
        (5, WifiSecurityType::Wpa2EntSha256),
        (4, WifiSecurityType::FtPsk),
        (8, WifiSecurityType::Sae),
        (9, WifiSecurityType::FtSae),
        (24, WifiSecurityType::SaeExtKey),
        (25, WifiSecurityType::FtSaeExtKey),
        (18, WifiSecurityType::Owe),
    ] {
        let sec = detect_security(&rsne_ie(akm));
        assert_eq!(sec.security, expected, "AKM 00-0F-AC:{akm}");
        assert!(!sec.ap_rsne.is_empty(), "RSNE must be collected");
        assert!(
            sec.unsupported_reason.is_none(),
            "a joinable BSS must not carry an unsupported reason"
        );
    }
}

#[test]
fn test_unsupported_akm_is_not_open() {
    // Suite-B-192 (AKM 12) is not joinable yet; classifying it open
    // would associate without encryption.
    let sec = detect_security(&rsne_ie(12));
    assert_eq!(
        sec.security,
        WifiSecurityType::Unsupported,
        "AKM 00-0F-AC:12 must classify as Unsupported"
    );
}

#[test]
fn test_mixed_psk_and_psk_sha256_prefers_sha256() {
    // An RSNE advertising both WPA2-PSK (2) and PSK-SHA256 (6) must
    // pick the stronger SHA-256 AKM.
    let body = vec![
        0x01, 0x00, // version 1
        0x00, 0x0F, 0xAC, 0x04, // group cipher: CCMP
        0x01, 0x00, // pairwise cipher count
        0x00, 0x0F, 0xAC, 0x04, // pairwise cipher: CCMP
        0x02, 0x00, // AKM suite count: 2
        0x00, 0x0F, 0xAC, 0x02, // AKM: PSK
        0x00, 0x0F, 0xAC, 0x06, // AKM: PSK-SHA256
    ];
    let mut ies = vec![48, body.len() as u8];
    ies.extend_from_slice(&body);
    let sec = detect_security(&ies);
    assert_eq!(sec.security, WifiSecurityType::Wpa2PskSha256);
}

#[test]
fn test_unsupported_akm_alongside_supported_one_wins_supported() {
    // An RSNE advertising both PSK (2) and 802.1X (1): the supported
    // AKM wins (hostapd multi-AKM APs).
    let body = vec![
        0x01, 0x00, // version 1
        0x00, 0x0F, 0xAC, 0x04, // group cipher: CCMP
        0x01, 0x00, // pairwise cipher count
        0x00, 0x0F, 0xAC, 0x04, // pairwise cipher: CCMP
        0x02, 0x00, // AKM suite count: 2
        0x00, 0x0F, 0xAC, 0x02, // AKM: PSK
        0x00, 0x0F, 0xAC, 0x01, // AKM: 802.1X
    ];
    let mut ies = vec![48, body.len() as u8];
    ies.extend_from_slice(&body);
    let sec = detect_security(&ies);
    assert_eq!(sec.security, WifiSecurityType::Wpa2Psk);
}

#[test]
fn test_tkip_group_cipher_is_unsupported() {
    let sec = detect_security(&rsne_ie_tkip_group(2));
    assert_eq!(
        sec.security,
        WifiSecurityType::Unsupported,
        "TKIP group cipher must be rejected even with AKM PSK"
    );
    assert_eq!(
        sec.unsupported_reason.as_deref(),
        Some("TKIP WPA2 is deprecated and not supported by shuli"),
        "the reason must name the protocol for the API caller"
    );
}

#[test]
fn test_wpa1_ie_without_rsne_is_unsupported() {
    // A WPA1/TKIP AP has no RSNE; without this check it would be
    // classified open and shuli would associate without encryption.
    let sec = detect_security(&wpa1_ie());
    assert_eq!(sec.security, WifiSecurityType::Unsupported);
    assert_eq!(
        sec.unsupported_reason.as_deref(),
        Some("WPA1 is not supported")
    );
    assert!(sec.ap_rsne.is_empty());
}

#[test]
fn test_privacy_bit_without_rsne_is_not_open() {
    let sec = detect_security_with_privacy(&[], true);
    assert_eq!(sec.security, WifiSecurityType::Unsupported);
    assert!(
        sec.unsupported_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("WEP"))
    );
    assert_eq!(
        detect_security_with_privacy(&[], false).security,
        WifiSecurityType::Open
    );

    let mut bss = bss_entry(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x05],
        2412,
        -5000,
        ssid_ie("OldWep"),
    );
    bss.push(Nl80211BssInfo::Capability(
        wl_nl80211::Ieee80211CapabilityInfo::Ess
            | wl_nl80211::Ieee80211CapabilityInfo::Privacy,
    ));
    let results = scan_results_from_bss_list(&[bss]);
    assert_eq!(results[0].bss.security, WifiSecurityType::Unsupported);
}

#[test]
fn test_rsne_with_bogus_akm_suite_oid_is_unsupported() {
    // RSNE whose AKM OUI is not 00-0F-AC (e.g. a WAPI suite selector):
    // encrypted but unjoinable.
    let body = vec![
        0x01, 0x00, // version 1
        0x00, 0x0F, 0xAC, 0x04, // group cipher: CCMP
        0x01, 0x00, // pairwise cipher count
        0x00, 0x0F, 0xAC, 0x04, // pairwise cipher: CCMP
        0x01, 0x00, // AKM suite count
        0x00, 0x14, 0x72, 0x01, // WAPI AKM (not 00-0F-AC)
    ];
    let mut ies = vec![48, body.len() as u8];
    ies.extend_from_slice(&body);
    let sec = detect_security(&ies);
    assert_eq!(sec.security, WifiSecurityType::Unsupported);
}

/// The negotiated BIP cipher is parsed back from built RSNEs (with and
/// without a PMKID) and defaults to BIP-CMAC-128.
#[test]
fn group_mgmt_cipher_negotiation_roundtrip() {
    let gmac256 = wpa2_ent_sha256_ie_cipher(Ieee80211CipherSuite::BipGmac256);
    assert_eq!(
        parse_group_mgmt_cipher(&gmac256),
        Some(Ieee80211CipherSuite::BipGmac256)
    );
    assert_eq!(
        negotiate_group_mgmt_cipher(&gmac256),
        Ieee80211CipherSuite::BipGmac256
    );

    let cmac256 = wpa2_psk_ie_with_pmkid_cipher(
        Some([0xAB; 16]),
        Ieee80211CipherSuite::BipCmac256,
    );
    assert_eq!(
        parse_group_mgmt_cipher(&cmac256),
        Some(Ieee80211CipherSuite::BipCmac256),
        "parse must skip the PMKID list before the mgmt cipher"
    );
    assert_eq!(
        negotiate_group_mgmt_cipher(&cmac256),
        Ieee80211CipherSuite::BipCmac256
    );

    let cmac128 = wpa2_ent_ie_cipher(Ieee80211CipherSuite::BipCmac128);
    assert_eq!(
        negotiate_group_mgmt_cipher(&cmac128),
        Ieee80211CipherSuite::BipCmac128
    );
    assert_eq!(
        negotiate_group_mgmt_cipher(&[]),
        Ieee80211CipherSuite::BipCmac128,
        "missing group mgmt cipher defaults to BIP-CMAC-128"
    );
}

#[test]
fn scan_selection_rejects_bss_with_mismatched_credentials() {
    use crate::{WifiBssInfo, WifiNetworkConfig};

    let open = WifiBssInfo {
        bssid: [0x02, 0x00, 0x00, 0x00, 0x00, 0x10],
        freq_mhz: 2412,
        signal_dbm: -40,
        security: WifiSecurityType::Open,
        ..WifiBssInfo::default()
    };
    let mut secured = WifiNetworkConfig::new("Home");
    secured.set_password("secret");
    assert!(
        best_scan_candidate_filtered(
            &[(open.clone(), secured.clone())],
            |_| true
        )
        .is_none(),
        "a password network must not join an open BSS"
    );

    let psk = WifiBssInfo {
        security: WifiSecurityType::Wpa2Psk,
        ..open.clone()
    };
    assert!(
        best_scan_candidate_filtered(&[(psk, secured)], |_| true).is_some()
    );

    #[cfg(feature = "enterprise")]
    {
        let eap = WifiBssInfo {
            security: WifiSecurityType::Wpa2Ent,
            ..open.clone()
        };
        let mut enterprise = WifiNetworkConfig::new("Corp");
        enterprise.set_eap(crate::EapConfig::default());
        assert!(
            best_scan_candidate_filtered(&[(eap, enterprise)], |_| true)
                .is_some()
        );
    }
}
