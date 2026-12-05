// SPDX-License-Identifier: Apache-2.0

use shuli_core::eap::{CODE_REQUEST, EapPacket, TYPE_IDENTITY};

use super::*;

fn eapol(version: u8, packet_type: u8, body: &[u8]) -> Vec<u8> {
    let mut pdu = vec![version, packet_type];
    pdu.extend_from_slice(&(body.len() as u16).to_be_bytes());
    pdu.extend_from_slice(body);
    pdu
}

#[test]
fn eapol_versions_one_through_three_are_accepted() {
    let eap = EapPacket::build(CODE_REQUEST, 7, Some(TYPE_IDENTITY), b"user");
    for version in EAPOL_VERSION_MIN..=EAPOL_VERSION_MAX {
        let pdu = eapol(version, EAPOL_TYPE_EAP, &eap);
        let parsed = parse_pdu(&pdu).expect("valid EAPOL");
        assert_eq!(parsed.version, version);
        assert_eq!(parsed.packet_type, EapolPacketType::Eap);
        assert_eq!(parsed.body, eap.as_slice());
        assert_eq!(parse_eap(&pdu).unwrap(), EapPacket::parse(&eap).unwrap());
    }
}

#[test]
fn eapol_rejects_bad_headers_and_lengths() {
    assert_eq!(parse_pdu(&[2, 0, 0]), Err(EapolError::TooShort(3)));
    assert_eq!(
        parse_pdu(&eapol(0, EAPOL_TYPE_EAP, &[])),
        Err(EapolError::UnsupportedVersion(0))
    );
    assert_eq!(
        parse_pdu(&eapol(4, EAPOL_TYPE_EAP, &[])),
        Err(EapolError::UnsupportedVersion(4))
    );
    assert_eq!(
        parse_pdu(&eapol(2, 1, &[])),
        Err(EapolError::UnsupportedPacketType(1))
    );
    assert_eq!(
        parse_pdu(&[2, EAPOL_TYPE_EAP, 0x10, 0x01]),
        Err(EapolError::Oversized(MAX_EAPOL_FRAME_LEN + 1))
    );
    assert_eq!(
        parse_pdu(&[2, EAPOL_TYPE_EAP, 0, 8, 1, 2]),
        Err(EapolError::Truncated {
            declared: 8,
            actual: 2,
        })
    );
}

#[test]
fn eapol_ignores_ethernet_padding_after_the_declared_length() {
    let eap = EapPacket::build(CODE_REQUEST, 1, Some(TYPE_IDENTITY), b"");
    let mut pdu = eapol(2, EAPOL_TYPE_EAP, &eap);
    pdu.extend_from_slice(&[0; 26]);
    let parsed = parse_pdu(&pdu).expect("valid EAPOL with padding");
    assert_eq!(parsed.body.len(), eap.len());
    assert_eq!(parse_eap(&pdu).unwrap().body, b"");
}

#[test]
fn eapol_rejects_malformed_eap_and_non_eap_packets() {
    assert_eq!(
        parse_eap(&eapol(2, EAPOL_TYPE_EAP, &[CODE_REQUEST, 1, 0, 8])),
        Err(EapolError::MalformedEap)
    );
    let key = [0u8; 100];
    assert_eq!(
        parse_eap(&eapol(2, EAPOL_TYPE_KEY, &key)),
        Err(EapolError::UnsupportedPacketType(EAPOL_TYPE_KEY))
    );
}

#[test]
fn eapol_socket_filters_the_pae_ethertype() {
    assert!(is_eapol_ethertype(u16::to_be(ETH_P_PAE)));
    assert!(!is_eapol_ethertype(ETH_P_PAE));
    assert!(!is_eapol_ethertype(libc::ETH_P_ARP as u16));
}
