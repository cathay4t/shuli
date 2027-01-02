// SPDX-License-Identifier: Apache-2.0

use rstest::rstest;
use wl_nl80211::{
    Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211Pmkid, Nl80211Attr,
    Nl80211AuthType, Nl80211Ssid, Nl80211UseMfp, Nl80211WpaVersions,
};

use super::*;
use crate::{ETH_ALEN, WifiErrorKind};

const SSID: &str = "Test-WIFI";
const BSSID: [u8; ETH_ALEN] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
const FREQ: u32 = 5180;
const PMKID: [u8; 16] = [0x11; 16];

const ALL_SECURITY: [WifiSecurityType; 12] = [
    WifiSecurityType::Open,
    WifiSecurityType::Wpa2Psk,
    WifiSecurityType::Wpa2PskSha256,
    WifiSecurityType::Wpa2Ent,
    WifiSecurityType::Wpa2EntSha256,
    WifiSecurityType::Owe,
    WifiSecurityType::Sae,
    WifiSecurityType::FtPsk,
    WifiSecurityType::FtSae,
    WifiSecurityType::SaeExtKey,
    WifiSecurityType::FtSaeExtKey,
    WifiSecurityType::Unsupported,
];

fn attr_count(attrs: &[Nl80211Attr], attr: &Nl80211Attr) -> usize {
    attrs.iter().filter(|candidate| *candidate == attr).count()
}

fn control_port_flag(attrs: &[Nl80211Attr]) -> bool {
    attrs.contains(&Nl80211Attr::ControlPort)
}

#[test]
fn connect_request_for_wpa2_psk_has_every_expected_attribute() {
    let plan = connect_request_plan(
        7,
        SSID,
        BSSID,
        FREQ,
        WifiSecurityType::Wpa2Psk,
        Ieee80211CipherSuite::BipCmac128,
        None,
        false,
        ControlPortMode::Nl80211,
    )
    .expect("WPA2-PSK is supported on FullMAC");
    let rsne = rsne_for_security(
        WifiSecurityType::Wpa2Psk,
        Ieee80211CipherSuite::BipCmac128,
        None,
    );
    let expected = [
        Nl80211Attr::IfIndex(7),
        Nl80211Attr::Ssid(Nl80211Ssid::new(SSID).expect("valid test SSID")),
        Nl80211Attr::Mac(BSSID),
        Nl80211Attr::WiphyFreq(FREQ),
        Nl80211Attr::AuthType(Nl80211AuthType::OpenSystem),
        Nl80211Attr::Privacy,
        Nl80211Attr::SocketOwner,
        Nl80211Attr::WpaVersions(Nl80211WpaVersions::Wpa2),
        Nl80211Attr::CipherSuitesPairwise(vec![Ieee80211CipherSuite::Ccmp128]),
        Nl80211Attr::CipherSuiteGroup(Ieee80211CipherSuite::Ccmp128),
        Nl80211Attr::AkmSuites(vec![Ieee80211AkmSuite::Psk]),
        Nl80211Attr::Ie(rsne.clone()),
        Nl80211Attr::ControlPortOverNl80211,
    ];
    assert_eq!(plan.attrs.len(), expected.len() + 1);
    for attr in expected {
        assert!(plan.attrs.contains(&attr), "missing {attr:?}");
    }
    assert!(control_port_flag(&plan.attrs));
    assert_eq!(plan.assoc_wpa_ie, rsne);
    assert!(plan.needs_control_port);
}

#[test]
fn connect_request_open_has_no_rsn_or_control_port_state() {
    let plan = connect_request_plan(
        3,
        SSID,
        BSSID,
        FREQ,
        WifiSecurityType::Open,
        Ieee80211CipherSuite::BipCmac128,
        Some(PMKID),
        true,
        ControlPortMode::Nl80211,
    )
    .expect("open is supported");
    let expected = [
        Nl80211Attr::IfIndex(3),
        Nl80211Attr::Ssid(Nl80211Ssid::new(SSID).expect("valid test SSID")),
        Nl80211Attr::Mac(BSSID),
        Nl80211Attr::WiphyFreq(FREQ),
        Nl80211Attr::AuthType(Nl80211AuthType::OpenSystem),
        Nl80211Attr::SocketOwner,
    ];
    assert_eq!(plan.attrs.len(), expected.len());
    for attr in expected {
        assert!(plan.attrs.contains(&attr), "missing {attr:?}");
    }
    assert!(!plan.attrs.contains(&Nl80211Attr::Privacy));
    assert!(
        !plan
            .attrs
            .contains(&Nl80211Attr::WpaVersions(Nl80211WpaVersions::Wpa2))
    );
    assert!(!plan.attrs.contains(&Nl80211Attr::ControlPortOverNl80211));
    assert!(!control_port_flag(&plan.attrs));
    assert!(plan.assoc_wpa_ie.is_empty());
    assert!(!plan.needs_control_port);
}

#[test]
fn connect_request_mfp_matrix_matches_the_security_mode() {
    for (security, capable, expected) in [
        (WifiSecurityType::Wpa2Psk, false, None),
        (
            WifiSecurityType::Wpa2Psk,
            true,
            Some(Nl80211UseMfp::Required),
        ),
        (
            WifiSecurityType::Wpa2Ent,
            true,
            Some(Nl80211UseMfp::Required),
        ),
        (
            WifiSecurityType::Wpa2EntSha256,
            false,
            Some(Nl80211UseMfp::Required),
        ),
    ] {
        let plan = connect_request_plan(
            1,
            SSID,
            BSSID,
            FREQ,
            security,
            Ieee80211CipherSuite::BipCmac128,
            None,
            capable,
            ControlPortMode::RawEapol,
        )
        .expect("FullMAC security mode");
        assert_eq!(
            plan.attrs.iter().find_map(|attr| match attr {
                Nl80211Attr::UseMfp(mfp) => Some(*mfp),
                _ => None,
            }),
            expected,
            "unexpected MFP for {security:?}, capable={capable}"
        );
    }
}

#[test]
fn fullmac_connect_uses_the_akm_for_each_supported_security_mode() {
    for (security, expected) in [
        (WifiSecurityType::Wpa2Psk, Ieee80211AkmSuite::Psk),
        (
            WifiSecurityType::Wpa2PskSha256,
            Ieee80211AkmSuite::PskSha256,
        ),
        (WifiSecurityType::Wpa2Ent, Ieee80211AkmSuite::Ieee8021x),
        (
            WifiSecurityType::Wpa2EntSha256,
            Ieee80211AkmSuite::Ieee8021xSha256,
        ),
    ] {
        let plan = connect_request_plan(
            1,
            SSID,
            BSSID,
            FREQ,
            security,
            Ieee80211CipherSuite::BipCmac128,
            None,
            false,
            ControlPortMode::RawEapol,
        )
        .expect("supported FullMAC security mode");
        assert!(plan.attrs.contains(&Nl80211Attr::Privacy), "{security:?}");
        assert!(
            plan.attrs.contains(&Nl80211Attr::AkmSuites(vec![expected])),
            "{security:?}"
        );
        assert!(
            plan.attrs.contains(&Nl80211Attr::CipherSuitesPairwise(vec![
                Ieee80211CipherSuite::Ccmp128,
            ])),
            "{security:?}"
        );
        assert!(
            plan.attrs.contains(&Nl80211Attr::CipherSuiteGroup(
                Ieee80211CipherSuite::Ccmp128
            )),
            "{security:?}"
        );
    }
}

#[rstest]
#[case(WifiSecurityType::Open, None)]
#[case(WifiSecurityType::Wpa2Psk, None)]
#[case(
    WifiSecurityType::FtPsk,
    Some("802.11r FT-PSK requires a SoftMAC driver")
)]
#[case(
    WifiSecurityType::Sae,
    Some("WPA3-SAE requires a SoftMAC driver (NL80211_CMD_AUTHENTICATE)")
)]
#[case(
    WifiSecurityType::SaeExtKey,
    Some("WPA3-SAE requires a SoftMAC driver (NL80211_CMD_AUTHENTICATE)")
)]
#[case(
    WifiSecurityType::FtSae,
    Some("WPA3-SAE requires a SoftMAC driver (NL80211_CMD_AUTHENTICATE)")
)]
#[case(
    WifiSecurityType::FtSaeExtKey,
    Some("WPA3-SAE requires a SoftMAC driver (NL80211_CMD_AUTHENTICATE)")
)]
#[case(
    WifiSecurityType::Owe,
    Some("OWE is not supported on FullMAC drivers yet")
)]
#[case(WifiSecurityType::Unsupported, Some("unsupported security mode"))]
fn fullmac_security_rejection_matches_the_connection_command(
    #[case] security: WifiSecurityType,
    #[case] expected: Option<&str>,
) {
    assert_eq!(fullmac_security_rejection(security), expected);
}

#[test]
fn every_security_type_has_a_direct_connection_entry() {
    for security in ALL_SECURITY {
        let fullmac = connection_entry(security, MlmeMode::FullMac, false);
        let softmac = connection_entry(security, MlmeMode::SoftMac, false);
        match security {
            WifiSecurityType::Open
            | WifiSecurityType::Wpa2Psk
            | WifiSecurityType::Wpa2PskSha256
            | WifiSecurityType::Wpa2Ent
            | WifiSecurityType::Wpa2EntSha256 => {
                assert_eq!(fullmac, Ok(ConnectionEntry::FullMacConnect));
                assert_eq!(
                    softmac,
                    Ok(ConnectionEntry::OpenSystemAuthenticate)
                );
            }
            WifiSecurityType::Sae
            | WifiSecurityType::SaeExtKey
            | WifiSecurityType::FtSae
            | WifiSecurityType::FtSaeExtKey => {
                assert!(fullmac.is_err(), "{security:?}");
                assert_eq!(
                    softmac,
                    Ok(ConnectionEntry::SaeAuthenticate),
                    "{security:?}"
                );
            }
            WifiSecurityType::Owe | WifiSecurityType::FtPsk => {
                assert!(fullmac.is_err(), "{security:?}");
                assert_eq!(
                    softmac,
                    Ok(ConnectionEntry::OpenSystemAuthenticate),
                    "{security:?}"
                );
            }
            WifiSecurityType::Unsupported => {
                assert!(fullmac.is_err());
                assert!(softmac.is_err());
            }
        }
    }
    // A cached PMKID always uses open-system authentication, including
    // for SAE: the association carries the PMKID and skips the SAE
    // exchange entirely.
    assert_eq!(
        connection_entry(WifiSecurityType::Sae, MlmeMode::SoftMac, true),
        Ok(ConnectionEntry::OpenSystemAuthenticate)
    );
}

#[test]
fn every_security_mode_builds_the_expected_rsne() {
    for security in ALL_SECURITY {
        let ie = rsne_for_security(
            security,
            Ieee80211CipherSuite::BipCmac128,
            Some(PMKID),
        );
        match security {
            WifiSecurityType::Open | WifiSecurityType::Unsupported => {
                assert!(ie.is_empty(), "{security:?}");
            }
            WifiSecurityType::Owe
            | WifiSecurityType::Wpa2Ent
            | WifiSecurityType::Wpa2EntSha256 => {
                assert!(!ie.is_empty(), "{security:?}");
                assert!(
                    !ie.windows(PMKID.len()).any(|window| window == PMKID),
                    "{security:?} RSNE must not carry a PMKID"
                );
            }
            _ => {
                assert!(!ie.is_empty(), "{security:?}");
                assert!(
                    ie.windows(PMKID.len()).any(|window| window == PMKID),
                    "{security:?} must carry the supplied PMKID"
                );
            }
        }
    }
}

#[test]
fn associate_request_echoes_only_the_rsn_part_of_the_ies() {
    let rsne = rsne_for_security(
        WifiSecurityType::Owe,
        Ieee80211CipherSuite::BipCmac128,
        None,
    );
    let mut ie = rsne.clone();
    ie.extend_from_slice(&[0xdd, 0x02, 0x00, 0x00]); // OWE DH element
    let plan = associate_request_plan(
        9,
        SSID,
        BSSID,
        FREQ,
        WifiSecurityType::Owe,
        ie.clone(),
        Some(Nl80211UseMfp::Required),
        ControlPortMode::Nl80211,
    )
    .expect("valid SSID");
    let expected = [
        Nl80211Attr::IfIndex(9),
        Nl80211Attr::Ssid(Nl80211Ssid::new(SSID).expect("valid test SSID")),
        Nl80211Attr::Mac(BSSID),
        Nl80211Attr::WiphyFreq(FREQ),
        Nl80211Attr::Ie(ie),
        Nl80211Attr::UseMfp(Nl80211UseMfp::Required),
        Nl80211Attr::SocketOwner,
        Nl80211Attr::ControlPortOverNl80211,
    ];
    assert_eq!(plan.attrs.len(), expected.len());
    for attr in expected {
        assert!(plan.attrs.contains(&attr), "missing {attr:?}");
    }
    assert_eq!(plan.assoc_wpa_ie, rsne);
}

#[test]
fn associate_request_open_never_requests_a_control_port() {
    let plan = associate_request_plan(
        4,
        SSID,
        BSSID,
        FREQ,
        WifiSecurityType::Open,
        Vec::new(),
        None,
        ControlPortMode::Nl80211,
    )
    .expect("valid SSID");
    assert!(plan.assoc_wpa_ie.is_empty());
    assert!(!plan.attrs.contains(&Nl80211Attr::Ie(Vec::new())));
    assert!(
        !plan
            .attrs
            .contains(&Nl80211Attr::UseMfp(Nl80211UseMfp::Required))
    );
    assert!(!plan.attrs.contains(&Nl80211Attr::ControlPortOverNl80211));
}

#[test]
fn associate_ft_starts_the_4way_from_the_ft_key_hierarchy() {
    let ie = rsne_for_security(
        WifiSecurityType::FtPsk,
        Ieee80211CipherSuite::BipCmac128,
        None,
    );
    let plan = associate_request_plan(
        5,
        SSID,
        BSSID,
        FREQ,
        WifiSecurityType::FtPsk,
        ie.clone(),
        None,
        ControlPortMode::RawEapol,
    )
    .expect("valid SSID");
    assert!(plan.assoc_wpa_ie.is_empty());
    assert_eq!(
        attr_count(&plan.attrs, &Nl80211Attr::Ie(ie)),
        1,
        "the FT association request still carries its RSNE"
    );
    assert!(!plan.attrs.contains(&Nl80211Attr::ControlPortOverNl80211));
}

#[test]
fn auth_attribute_builders_cover_both_authentication_paths() {
    let auth_data = vec![1, 0, 0, 0, 2, 0];
    let open =
        open_system_auth_attrs(8, SSID, BSSID, FREQ).expect("valid test SSID");
    let expected = [
        Nl80211Attr::IfIndex(8),
        Nl80211Attr::Ssid(Nl80211Ssid::new(SSID).expect("valid test SSID")),
        Nl80211Attr::Mac(BSSID),
        Nl80211Attr::WiphyFreq(FREQ),
        Nl80211Attr::AuthType(Nl80211AuthType::OpenSystem),
    ];
    assert_eq!(open.len(), expected.len());
    for attr in expected {
        assert!(open.contains(&attr), "missing {attr:?}");
    }
    let sae = sae_auth_attrs(8, SSID, BSSID, FREQ, auth_data.clone())
        .expect("valid test SSID");
    assert!(sae.contains(&Nl80211Attr::AuthType(Nl80211AuthType::Sae)));
    assert!(sae.contains(&Nl80211Attr::AuthData(auth_data)));
}

#[test]
fn pmksa_set_attributes_include_lifetime_and_reauth_threshold() {
    let attrs = pmksa_set_attrs(6, BSSID, PMKID, [0x22; 32], 1234, 70);
    let expected = [
        Nl80211Attr::IfIndex(6),
        Nl80211Attr::Mac(BSSID),
        Nl80211Attr::Pmkid(Ieee80211Pmkid(PMKID)),
        Nl80211Attr::Pmk(vec![0x22; 32]),
        Nl80211Attr::PmkLifetime(1234),
        Nl80211Attr::PmkReauthThreshold(70),
    ];
    assert_eq!(attrs.len(), expected.len());
    for attr in expected {
        assert!(attrs.contains(&attr), "missing {attr:?}");
    }
}

#[test]
fn rejected_fullmac_connect_preserves_the_ssid_context() {
    let err = connect_request_plan(
        1,
        SSID,
        BSSID,
        FREQ,
        WifiSecurityType::FtPsk,
        Ieee80211CipherSuite::BipCmac128,
        None,
        false,
        ControlPortMode::RawEapol,
    )
    .expect_err("FT-PSK is rejected on FullMAC");
    assert_eq!(err.kind, WifiErrorKind::NoSupport);
    assert_eq!(err.ssid.as_deref(), Some(SSID));
}
