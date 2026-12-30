// SPDX-License-Identifier: Apache-2.0

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use shuli_core::{
    CODE_FAILURE, CODE_REQUEST, CODE_SUCCESS, CoreError, EapMethod, MSK_LEN,
    TYPE_IDENTITY, TYPE_TLS,
};

use super::*;

#[derive(Clone, Copy)]
struct FakeMethod {
    msk: bool,
    protected_success: bool,
}

impl EapMethod for FakeMethod {
    fn method_type(&self) -> u8 {
        TYPE_TLS
    }

    fn handle_request(
        &mut self,
        _identifier: u8,
        _body: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(vec![0x42])
    }

    fn msk(&self) -> Option<[u8; MSK_LEN]> {
        self.msk.then_some([0x5a; MSK_LEN])
    }

    fn success_indication_received(&self) -> bool {
        self.protected_success
    }
}

fn fake_session(
    method: FakeMethod,
    creations: Option<Arc<AtomicUsize>>,
) -> EapSession {
    EapSession::with_factory(Box::new(move || {
        if let Some(creations) = &creations {
            creations.fetch_add(1, Ordering::SeqCst);
        }
        let mut peer = EapPeer::new("shuli-test".to_string());
        peer.set_method(Box::new(method));
        Ok(peer)
    }))
    .expect("fake EAP session")
}

fn eapol(code: u8, identifier: u8, type_: Option<u8>, body: &[u8]) -> Vec<u8> {
    EapolEapFrame::build(&EapPacket::build(code, identifier, type_, body))
}

fn response_packet(handle: EapHandle) -> EapPacket {
    let EapHandle::Respond(response) = handle else {
        panic!("expected EAP response, got {handle:?}");
    };
    EapPacket::parse(&response).expect("EAP response")
}

fn tls_request(identifier: u8) -> Vec<u8> {
    eapol(CODE_REQUEST, identifier, Some(TYPE_TLS), b"tls")
}

fn identity_request(identifier: u8) -> Vec<u8> {
    eapol(CODE_REQUEST, identifier, Some(TYPE_IDENTITY), b"")
}

#[test]
fn eapol_frames_are_filtered_by_address() {
    let local = [0x02, 0, 0, 0, 0, 1];
    let authenticator = [0x02, 0, 0, 0, 0, 2];
    let other = [0x02, 0, 0, 0, 0, 3];
    let frame = |src, dst| EapolFrame {
        src,
        dst,
        payload: Vec::new(),
    };
    assert!(eapol_frame_allowed(
        local,
        None,
        &frame(authenticator, local)
    ));
    assert!(eapol_frame_allowed(
        local,
        None,
        &frame(authenticator, PAE_GROUP_ADDR)
    ));
    assert!(!eapol_frame_allowed(
        local,
        None,
        &frame(authenticator, other)
    ));
    assert!(!eapol_frame_allowed(local, None, &frame(local, local)));
    assert!(!eapol_frame_allowed(
        local,
        None,
        &frame([0x01, 0, 0, 0, 0, 3], local)
    ));
    assert!(!eapol_frame_allowed(
        local,
        Some(authenticator),
        &frame(other, local)
    ));
}

#[test]
fn eapol_start_is_retransmitted_with_a_bounded_budget() {
    let mut session = fake_session(
        FakeMethod {
            msk: false,
            protected_success: true,
        },
        None,
    );
    let now = Instant::now();
    assert_eq!(session.start(now), EAPOL_START);
    assert_eq!(session.retry_in(now), Some(Duration::from_secs(2)));
    assert_eq!(session.tick(now), EapTick::None);

    let mut sent_at = now;
    for _ in 0..EAP_MAX_RETRIES {
        sent_at += Duration::from_secs(EAP_RETRY_SECS);
        assert_eq!(session.tick(sent_at), EapTick::Send(EAPOL_START.to_vec()));
    }
    sent_at += Duration::from_secs(EAP_RETRY_SECS);
    assert_eq!(session.tick(sent_at), EapTick::Failed);
    assert_eq!(session.state(), EapState::Failed);
}

#[test]
fn retransmitted_request_replays_the_cached_response() {
    let mut session = fake_session(
        FakeMethod {
            msk: false,
            protected_success: true,
        },
        None,
    );
    let now = Instant::now();
    session.start(now);
    let request = identity_request(7);
    let first = response_packet(
        session
            .handle_payload(&request, now)
            .expect("identity request"),
    );
    let second = response_packet(
        session
            .handle_payload(&request, now + Duration::from_millis(1))
            .expect("retransmitted identity request"),
    );
    assert_eq!(first, second);
    assert_eq!(first.body, b"shuli-test");

    let retry_at =
        now + Duration::from_millis(1) + Duration::from_secs(EAP_RETRY_SECS);
    let expected = EapPacket::build(
        first.code,
        first.identifier,
        first.type_,
        &first.body,
    );
    assert_eq!(
        session.tick(retry_at),
        EapTick::Send(EapolEapFrame::build(&expected))
    );
    assert_eq!(
        session.tick(retry_at + Duration::from_millis(1)),
        EapTick::None,
        "consecutive retransmissions must wait a full interval"
    );
    assert_eq!(
        session.tick(retry_at + Duration::from_secs(EAP_RETRY_SECS)),
        EapTick::Send(EapolEapFrame::build(&expected))
    );
}

#[test]
fn eap_failure_marks_the_port_failed() {
    let mut session = fake_session(
        FakeMethod {
            msk: true,
            protected_success: true,
        },
        None,
    );
    let now = Instant::now();
    session.start(now);
    session
        .handle_payload(&tls_request(3), now)
        .expect("TLS request");
    session
        .handle_payload(
            &eapol(CODE_FAILURE, 3, None, b""),
            now + Duration::from_millis(1),
        )
        .expect("EAP-Failure");
    assert_eq!(session.state(), EapState::Failed);
    assert_eq!(session.tick(now + Duration::from_secs(30)), EapTick::None);
}

#[test]
fn eap_success_requires_a_protected_indication_and_an_msk() {
    let mut unprotected = fake_session(
        FakeMethod {
            msk: true,
            protected_success: false,
        },
        None,
    );
    let now = Instant::now();
    unprotected.start(now);
    unprotected
        .handle_payload(&tls_request(4), now)
        .expect("TLS request");
    unprotected
        .handle_payload(
            &eapol(CODE_SUCCESS, 4, None, b""),
            now + Duration::from_millis(1),
        )
        .expect("unprotected success is ignored");
    assert_eq!(unprotected.state(), EapState::Authenticating);

    let mut without_msk = fake_session(
        FakeMethod {
            msk: false,
            protected_success: true,
        },
        None,
    );
    without_msk.start(now);
    without_msk
        .handle_payload(&tls_request(5), now)
        .expect("TLS request");
    let error = without_msk
        .handle_payload(
            &eapol(CODE_SUCCESS, 5, None, b""),
            now + Duration::from_millis(1),
        )
        .expect_err("EAP-Success without an MSK");
    assert!(error.to_string().contains("without an MSK"), "{error}");
}

#[test]
fn connected_session_restarts_on_an_authenticator_request() {
    let creations = Arc::new(AtomicUsize::new(0));
    let mut session = fake_session(
        FakeMethod {
            msk: true,
            protected_success: true,
        },
        Some(creations.clone()),
    );
    let now = Instant::now();
    session.start(now);
    session
        .handle_payload(&tls_request(2), now)
        .expect("TLS request");
    session
        .handle_payload(
            &eapol(CODE_SUCCESS, 2, None, b""),
            now + Duration::from_millis(1),
        )
        .expect("EAP-Success");
    assert_eq!(session.state(), EapState::Connected);
    assert_eq!(creations.load(Ordering::SeqCst), 1);

    let response = response_packet(
        session
            .handle_payload(&identity_request(9), now + Duration::from_secs(1))
            .expect("reauthentication request"),
    );
    assert_eq!(response.body, b"shuli-test");
    assert_eq!(session.state(), EapState::Authenticating);
    assert_eq!(creations.load(Ordering::SeqCst), 2);
}

#[test]
fn link_flap_and_explicit_reauthentication_reset_the_peer() {
    let creations = Arc::new(AtomicUsize::new(0));
    let mut session = fake_session(
        FakeMethod {
            msk: true,
            protected_success: true,
        },
        Some(creations.clone()),
    );
    let now = Instant::now();
    session.start(now);
    session
        .handle_payload(&tls_request(2), now)
        .expect("TLS request");
    session
        .handle_payload(
            &eapol(CODE_SUCCESS, 2, None, b""),
            now + Duration::from_millis(1),
        )
        .expect("EAP-Success");
    assert_eq!(session.state(), EapState::Connected);

    session.link_down();
    assert_eq!(session.state(), EapState::Failed);
    session.link_up().expect("link up");
    assert_eq!(session.state(), EapState::Init);
    assert_eq!(creations.load(Ordering::SeqCst), 2);
    assert_eq!(session.start(now), EAPOL_START);

    session.reauthenticate().expect("reauthenticate");
    assert_eq!(session.state(), EapState::Init);
    assert_eq!(creations.load(Ordering::SeqCst), 3);
}
