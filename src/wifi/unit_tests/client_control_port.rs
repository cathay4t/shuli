// SPDX-License-Identifier: Apache-2.0

use shuli_core::wifi_wire::EapolKeyFrameExt;
use wl_nl80211::Ieee80211EapolKeyFrame;

use super::*;
use crate::client::WifiState;

const AP: [u8; ETH_ALEN] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
const OTHER: [u8; ETH_ALEN] = [0x02, 0x00, 0x00, 0x00, 0x02, 0x00];

fn raw(src: [u8; ETH_ALEN], payload: &[u8]) -> RawEapolFrame {
    RawEapolFrame {
        src,
        payload: payload.to_vec(),
    }
}

#[test]
fn pae_datagram_keeps_the_source_and_strips_the_link_header() {
    let addr = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0xff, 0xff];
    let frame = decode_pae_datagram(
        &[1, 3, 0, 5, 1],
        ETH_P_PAE.to_be(),
        &addr,
        ETH_ALEN as u8,
    )
    .expect("valid PAE datagram");
    assert_eq!(frame.src, AP);
    assert_eq!(frame.payload, vec![1, 3, 0, 5, 1]);
}

#[test]
fn pae_datagram_rejects_wrong_protocol_address_length_and_empty_payload() {
    let addr = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0xff, 0xff];
    assert!(
        decode_pae_datagram(&[1, 3, 0, 0], 0x0800, &addr, ETH_ALEN as u8)
            .is_none()
    );
    assert!(
        decode_pae_datagram(
            &[1, 3, 0, 0],
            ETH_P_PAE.to_be(),
            &addr,
            ETH_ALEN as u8 - 1
        )
        .is_none()
    );
    assert!(
        decode_pae_datagram(&[], ETH_P_PAE.to_be(), &addr, ETH_ALEN as u8)
            .is_none()
    );
}

#[test]
fn receive_reports_socket_errors() {
    assert!(recv_eapol(-1).is_err());
}

#[test]
fn raw_eapol_is_filtered_by_source_and_attempt_state() {
    let frame = raw(AP, &[2, 0, 0, 0]);
    for state in [
        WifiState::Authenticating,
        WifiState::ConnectedWithoutOffloadRekey,
        WifiState::ConnectedWithOffloadRekey,
    ] {
        assert!(raw_eapol_applies(state, AP, &frame), "{state:?}");
    }
    for state in [
        WifiState::Init,
        WifiState::Scanning,
        WifiState::SchedScanWait,
        WifiState::Failed,
        WifiState::FailedAuthentication,
    ] {
        assert!(!raw_eapol_applies(state, AP, &frame), "{state:?}");
    }
    assert!(!raw_eapol_applies(
        WifiState::Authenticating,
        AP,
        &raw(OTHER, &[2, 0, 0, 0])
    ));
}

#[test]
fn control_port_payload_rejects_truncated_and_oversized_frames() {
    assert!(matches!(
        parse_control_port_payload(&[]),
        ParsedControlFrame::Malformed
    ));
    assert!(matches!(
        parse_control_port_payload(&[2]),
        ParsedControlFrame::Malformed
    ));
    assert!(matches!(
        parse_control_port_payload(&[2, 3, 0xff, 0xff]),
        ParsedControlFrame::Malformed
    ));
    // A complete EAPOL header claiming more data than the PDU carries.
    assert!(matches!(
        parse_control_port_payload(&[2, 0, 0xff, 0xff, 1]),
        ParsedControlFrame::Malformed
    ));
}

#[test]
fn control_port_payload_classifies_eapol_key_frames() {
    let pdu = Ieee80211EapolKeyFrame::build_message_2(
        &[0x33; 32],
        7,
        &[0x30, 0x02, 0x01, 0x00],
        0,
    );
    match parse_control_port_payload(&pdu) {
        ParsedControlFrame::Key(key) => {
            assert!(key.has_mic());
            assert!(key.is_pairwise());
            assert_eq!(key.key_nonce, [0x33; 32]);
            assert_eq!(key.replay_counter, 7);
        }
        other => panic!("expected EAPOL-Key, got {other:?}"),
    }
}

#[cfg(feature = "enterprise")]
#[test]
fn control_port_payload_classifies_eapol_eap_frames() {
    use shuli_core::{
        eap::{CODE_REQUEST, EapPacket, TYPE_IDENTITY},
        eapol::EapolEapFrame,
    };

    let eap = EapPacket::build(CODE_REQUEST, 1, Some(TYPE_IDENTITY), b"");
    let pdu = EapolEapFrame::build(&eap);
    match parse_control_port_payload(&pdu) {
        ParsedControlFrame::Eap(payload) => assert_eq!(payload, eap),
        other => panic!("expected EAPOL-EAP, got {other:?}"),
    }
}

#[cfg(not(feature = "enterprise"))]
#[test]
fn control_port_payload_classifies_eapol_eap_frames_without_enterprise() {
    assert!(matches!(
        parse_control_port_payload(&[2, 0, 0, 0]),
        ParsedControlFrame::Eap(payload) if payload.is_empty()
    ));
}

#[test]
fn control_port_selection_reports_the_eapol_transport() {
    assert!(!ControlPort::Nl80211.is_raw());
    assert!(ControlPort::Raw { port: None }.is_raw());
}
