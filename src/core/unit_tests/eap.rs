// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the EAP transport: EAP packet codec,
//! EAPOL type-0 framing, and the peer state machine.

use crate::{
    CoreError, CoreErrorKind,
    eap::{
        CODE_FAILURE, CODE_REQUEST, CODE_RESPONSE, CODE_SUCCESS, EapAction,
        EapMethod, EapPacket, EapPeer, MSK_LEN, TYPE_IDENTITY, TYPE_NAK,
        TYPE_NOTIFICATION, TYPE_TLS,
    },
    eapol::EapolEapFrame,
};

#[test]
fn test_eap_packet_roundtrip() {
    // Request and Response carry a Type.
    for (code, type_, body) in [
        (CODE_REQUEST, Some(TYPE_IDENTITY), b"".to_vec()),
        (CODE_RESPONSE, Some(TYPE_TLS), vec![1, 2, 3]),
    ] {
        let pdu = EapPacket::build(code, 7, type_, &body);
        let parsed = EapPacket::parse(&pdu).expect("parse");
        assert_eq!(
            parsed,
            EapPacket {
                code,
                identifier: 7,
                type_,
                body,
            }
        );
    }

    // Success / Failure carry no Type.
    for code in [CODE_SUCCESS, CODE_FAILURE] {
        let pdu = EapPacket::build(code, 3, None, b"");
        let parsed = EapPacket::parse(&pdu).expect("parse");
        assert_eq!(parsed.code, code);
        assert_eq!(parsed.type_, None);
        assert!(parsed.body.is_empty());
        assert_eq!(parsed.is_success(), code == CODE_SUCCESS);
        assert_eq!(parsed.is_failure(), code == CODE_FAILURE);
    }
}

#[test]
fn test_eap_packet_parse_rejects_bad_input() {
    // Too short.
    assert!(EapPacket::parse(&[1, 2]).is_none());
    // Length longer than the buffer.
    assert!(EapPacket::parse(&[1, 2, 0, 16, 1]).is_none());
    // Unknown code.
    assert!(EapPacket::parse(&[9, 1, 0, 4]).is_none());
    // Request without a Type field.
    assert!(EapPacket::parse(&[CODE_REQUEST, 1, 0, 4]).is_none());
}

#[test]
fn test_eapol_eap_frame_roundtrip() {
    let eap = EapPacket::build(CODE_REQUEST, 1, Some(TYPE_IDENTITY), b"");
    let frame = EapolEapFrame::build(&eap);
    assert_eq!(frame[0], 2, "EAPOL version");
    assert_eq!(frame[1], 0, "EAPOL type 0 = EAP");
    let parsed = EapolEapFrame::parse(&frame).expect("parse");
    assert_eq!(parsed.payload, eap);

    // Non-EAP EAPOL and truncated frames are rejected.
    assert!(EapolEapFrame::parse(&[2, 3, 0, 0]).is_none());
    assert!(EapolEapFrame::parse(&[2, 0, 0, 16, 1]).is_none());
}

#[test]
fn test_peer_identity_exchange() {
    let mut peer = EapPeer::new("user@example.org".to_string());
    let request = EapPacket::build(CODE_REQUEST, 1, Some(TYPE_IDENTITY), b"");
    let action = peer.handle_packet(&EapPacket::parse(&request).unwrap());
    let EapAction::Respond(response) = action.unwrap() else {
        panic!("expected a response");
    };
    let parsed = EapPacket::parse(&response).unwrap();
    assert_eq!(parsed.code, CODE_RESPONSE);
    assert_eq!(parsed.identifier, 1);
    assert_eq!(parsed.type_, Some(TYPE_IDENTITY));
    assert_eq!(parsed.body, b"user@example.org");
}

#[test]
fn test_peer_notification_acknowledged() {
    let mut peer = EapPeer::new("user".to_string());
    let request = EapPacket::build(
        CODE_REQUEST,
        2,
        Some(TYPE_NOTIFICATION),
        b"Password will expire",
    );
    let action = peer
        .handle_packet(&EapPacket::parse(&request).unwrap())
        .unwrap();
    let EapAction::Respond(response) = action else {
        panic!("expected a response");
    };
    let parsed = EapPacket::parse(&response).unwrap();
    assert_eq!(parsed.type_, Some(TYPE_NOTIFICATION));
    assert!(parsed.body.is_empty());
}

#[test]
fn test_peer_nak_unsupported_method() {
    let mut peer = EapPeer::new("user".to_string());
    // No method installed and no supported types configured: EAP-TLS is
    // answered with a Nak listing nothing.
    let request = EapPacket::build(CODE_REQUEST, 3, Some(TYPE_TLS), b"");
    let action = peer.handle_packet(&EapPacket::parse(&request).unwrap());
    let EapAction::Respond(response) = action.unwrap() else {
        panic!("expected a response");
    };
    let parsed = EapPacket::parse(&response).unwrap();
    assert_eq!(parsed.type_, Some(TYPE_NAK));
    assert!(parsed.body.is_empty());
}

/// A minimal EAP-TLS stand-in for state machine tests; the real
/// rustls-backed method lands.
struct FakeMethod {
    done: bool,
}

impl EapMethod for FakeMethod {
    fn method_type(&self) -> u8 {
        TYPE_TLS
    }

    fn handle_request(
        &mut self,
        identifier: u8,
        body: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        self.done = true;
        let mut response = vec![identifier];
        response.extend_from_slice(body);
        Ok(response)
    }

    fn msk(&self) -> Option<[u8; MSK_LEN]> {
        self.done.then_some([0x5A; MSK_LEN])
    }
}

#[test]
fn test_peer_delegates_to_method() {
    let mut peer = EapPeer::new("user".to_string());
    peer.set_method(Box::new(FakeMethod { done: false }));
    let request =
        EapPacket::build(CODE_REQUEST, 4, Some(TYPE_TLS), b"tls-data");
    let action = peer.handle_packet(&EapPacket::parse(&request).unwrap());
    let EapAction::Respond(response) = action.unwrap() else {
        panic!("expected a response");
    };
    let parsed = EapPacket::parse(&response).unwrap();
    assert_eq!(parsed.code, CODE_RESPONSE);
    assert_eq!(parsed.identifier, 4);
    assert_eq!(parsed.type_, Some(TYPE_TLS));
    assert_eq!(
        parsed.body.as_slice(),
        &[4, b't', b'l', b's', b'-', b'd', b'a', b't', b'a']
    );
    assert_eq!(peer.msk(), Some([0x5A; MSK_LEN]));
}

#[test]
fn test_peer_success_and_failure() {
    let mut peer = EapPeer::new("user".to_string());
    let success = EapPacket::build(CODE_SUCCESS, 5, None, b"");
    let action = peer
        .handle_packet(&EapPacket::parse(&success).unwrap())
        .unwrap();
    assert_eq!(action, EapAction::Success);

    let mut peer = EapPeer::new("user".to_string());
    let failure = EapPacket::build(CODE_FAILURE, 5, None, b"");
    let action = peer
        .handle_packet(&EapPacket::parse(&failure).unwrap())
        .unwrap();
    assert_eq!(action, EapAction::Failure);
}

#[test]
fn test_peer_ignores_authenticator_responses() {
    let mut peer = EapPeer::new("user".to_string());
    let response =
        EapPacket::build(CODE_RESPONSE, 1, Some(TYPE_IDENTITY), b"nobody");
    let action = peer
        .handle_packet(&EapPacket::parse(&response).unwrap())
        .unwrap();
    assert_eq!(action, EapAction::Wait);
}

#[test]
fn test_peer_rejects_request_without_type() {
    let mut peer = EapPeer::new("user".to_string());
    let malformed = EapPacket {
        code: CODE_REQUEST,
        identifier: 1,
        type_: None,
        body: Vec::new(),
    };
    let err = peer.handle_packet(&malformed);
    assert_eq!(err.unwrap_err().kind, CoreErrorKind::HandshakeFailed);
}

struct CountingMethod {
    calls: usize,
}

impl EapMethod for CountingMethod {
    fn method_type(&self) -> u8 {
        TYPE_TLS
    }

    fn handle_request(
        &mut self,
        identifier: u8,
        _body: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        self.calls += 1;
        Ok(vec![identifier, self.calls as u8])
    }

    fn msk(&self) -> Option<[u8; MSK_LEN]> {
        None
    }
}

#[test]
fn test_retransmitted_request_replays_the_cached_response() {
    let mut peer = EapPeer::new("user".to_string());
    peer.set_method(Box::new(CountingMethod { calls: 0 }));
    let request =
        EapPacket::build(CODE_REQUEST, 9, Some(TYPE_TLS), b"fragment");
    let parsed = EapPacket::parse(&request).unwrap();

    let first = peer.handle_packet(&parsed).unwrap();
    let EapAction::Respond(first) = first else {
        panic!("expected a response");
    };
    let second = peer.handle_packet(&parsed).unwrap();
    assert_eq!(second, EapAction::Respond(first));
}

#[test]
fn test_nak_lists_the_configured_method() {
    let mut peer = EapPeer::new("user".to_string());
    peer.set_method(Box::new(CountingMethod { calls: 0 }));
    let request = EapPacket::build(CODE_REQUEST, 3, Some(55), b"");
    let EapAction::Respond(response) = peer
        .handle_packet(&EapPacket::parse(&request).unwrap())
        .unwrap()
    else {
        panic!("expected a Nak");
    };
    let nak = EapPacket::parse(&response).unwrap();
    assert_eq!(nak.type_, Some(TYPE_NAK));
    assert_eq!(nak.body, vec![TYPE_TLS]);
}

#[test]
fn test_stale_eap_success_is_ignored() {
    let mut peer = EapPeer::new("user".to_string());
    peer.set_method(Box::new(CountingMethod { calls: 0 }));
    let request = EapPacket::build(CODE_REQUEST, 4, Some(TYPE_TLS), b"");
    let _ = peer.handle_packet(&EapPacket::parse(&request).unwrap());

    let stale = EapPacket::build(CODE_SUCCESS, 5, None, b"");
    assert_eq!(
        peer.handle_packet(&EapPacket::parse(&stale).unwrap())
            .unwrap(),
        EapAction::Wait
    );

    let current = EapPacket::build(CODE_SUCCESS, 4, None, b"");
    assert_eq!(
        peer.handle_packet(&EapPacket::parse(&current).unwrap())
            .unwrap(),
        EapAction::Success
    );
}

#[test]
fn test_success_with_trailing_data_is_malformed() {
    // code, identifier, length=5, one extra octet
    assert!(EapPacket::parse(&[CODE_SUCCESS, 1, 0, 5, 0]).is_none());
}

fn next_u64(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn generated_eap_and_eapol_frames_round_trip() {
    let mut state = 0x5eed_1234_abcd_ef01;
    for _ in 0..512 {
        let length = (next_u64(&mut state) % 513) as usize;
        let body: Vec<u8> =
            (0..length).map(|_| next_u64(&mut state) as u8).collect();
        let identifier = next_u64(&mut state) as u8;
        let code = match next_u64(&mut state) & 1 {
            0 => CODE_REQUEST,
            _ => CODE_RESPONSE,
        };
        let type_ = next_u64(&mut state) as u8;
        let packet = EapPacket::build(code, identifier, Some(type_), &body);
        let parsed = EapPacket::parse(&packet).expect("generated EAP packet");
        assert_eq!(parsed.code, code);
        assert_eq!(parsed.identifier, identifier);
        assert_eq!(parsed.type_, Some(type_));
        assert_eq!(parsed.body, body);

        let frame = EapolEapFrame::build(&packet);
        let parsed = EapolEapFrame::parse(&frame).expect("generated EAPOL");
        assert_eq!(parsed.payload, packet);
    }
}

#[test]
fn generated_eap_success_and_failure_frames_round_trip() {
    let mut state = 0x0bad_f00d_dead_beef;
    for _ in 0..256 {
        let identifier = next_u64(&mut state) as u8;
        for code in [CODE_SUCCESS, CODE_FAILURE] {
            let packet = EapPacket::build(code, identifier, None, &[]);
            let parsed =
                EapPacket::parse(&packet).expect("generated terminal EAP");
            assert_eq!(parsed.code, code);
            assert_eq!(parsed.identifier, identifier);
            assert_eq!(parsed.type_, None);
            assert!(parsed.body.is_empty());
        }
    }
}
