// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the EAP authenticator and its EAP-TLS method: a full
//! in-process TLS 1.3 mutual-authentication exchange with matching MSKs.

use crate::{
    EapServer, EapServerAction, EapTlsServerConfig,
    eap::{
        CODE_RESPONSE, EapAction, EapPacket, EapPeer, TYPE_IDENTITY, TYPE_TLS,
    },
    eap_tls::{
        EapTlsMethod, cert_from_pem, client_config, crypto_provider,
        key_from_pem,
    },
};

const CA_PEM: &str = include_str!("../../../tests/testdata/certs/ca.pem");
const SERVER_PEM: &str =
    include_str!("../../../tests/testdata/certs/server.pem");
const SERVER_KEY_PEM: &str =
    include_str!("../../../tests/testdata/certs/server.key");
const CLIENT_PEM: &str =
    include_str!("../../../tests/testdata/certs/client.pem");
const CLIENT_KEY_PEM: &str =
    include_str!("../../../tests/testdata/certs/client.key");
const SERVER_NAME: &str = "eap-tls.test";

fn server_config(users: Option<Vec<String>>) -> EapTlsServerConfig {
    EapTlsServerConfig::from_pem(CA_PEM, SERVER_PEM, SERVER_KEY_PEM, users)
        .expect("EAP-TLS server config")
}

fn client_peer() -> EapPeer {
    let ca = cert_from_pem(CA_PEM).expect("CA PEM");
    let cert = cert_from_pem(CLIENT_PEM).expect("client PEM");
    let key = key_from_pem(CLIENT_KEY_PEM).expect("client key PEM");
    let config = client_config(&[ca], vec![cert], key).expect("client config");
    let mut peer = EapPeer::new("shuli-test".to_string());
    peer.set_method(Box::new(
        EapTlsMethod::new(config, SERVER_NAME).expect("method"),
    ));
    peer
}

/// Drive a complete EAP exchange and return the server MSK.
fn run_exchange(server: &mut EapServer, peer: &mut EapPeer) -> [u8; 64] {
    let mut request = EapPacket::parse(&server.start()).expect("identity");
    for _ in 0..30 {
        let action = peer.handle_packet(&request).expect("peer");
        let response = match action {
            EapAction::Respond(response) => {
                EapPacket::parse(&response).expect("peer response")
            }
            other => panic!("unexpected peer action {other:?}"),
        };
        match server.handle_packet(&response).expect("server") {
            EapServerAction::Respond(packet) => {
                request = EapPacket::parse(&packet).expect("server request");
            }
            EapServerAction::Success(packet) => {
                let success =
                    EapPacket::parse(&packet).expect("EAP-Success packet");
                assert_eq!(
                    peer.handle_packet(&success).expect("peer success"),
                    EapAction::Success
                );
                let msk = server.msk().expect("server MSK");
                let peer_msk = peer.msk().expect("peer MSK");
                assert_eq!(msk, peer_msk, "both sides derive the same MSK");
                assert_ne!(msk, [0u8; 64], "MSK must be non-zero");
                return msk;
            }
            EapServerAction::Failure(packet) => {
                panic!("server rejected the identity: {packet:02x?}")
            }
            EapServerAction::Wait => panic!("server made no progress"),
        }
    }
    panic!("EAP-TLS exchange did not converge");
}

#[test]
fn test_duplicate_responses_replay_the_previous_action() {
    // RFC 3748 section 4.1: a retransmitted supplicant Response must be
    // answered with the previous Request, not fed into the method again.
    // The EAP peer replays its cache when the authenticator retransmits a
    // Request, so duplicates reach the authenticator in normal operation.
    let config = server_config(None);
    let mut server =
        EapServer::new(Box::new(config.new_method().unwrap()), None);
    let mut peer = client_peer();
    let mut request = EapPacket::parse(&server.start()).expect("identity");
    for _ in 0..30 {
        let EapAction::Respond(response) =
            peer.handle_packet(&request).expect("peer")
        else {
            panic!("peer did not respond");
        };
        let response = EapPacket::parse(&response).expect("response");
        let action = server.handle_packet(&response).expect("server");
        let duplicate = server.handle_packet(&response).expect("duplicate");
        assert_eq!(action, duplicate, "duplicate must replay the action");
        match action {
            EapServerAction::Respond(packet) => {
                request = EapPacket::parse(&packet).expect("server request");
            }
            EapServerAction::Success(packet) => {
                let success =
                    EapPacket::parse(&packet).expect("EAP-Success packet");
                assert_eq!(
                    peer.handle_packet(&success).expect("peer success"),
                    EapAction::Success
                );
                assert_eq!(
                    server.msk().expect("server MSK"),
                    peer.msk().expect("peer MSK")
                );
                let late = EapPacket::parse(&EapPacket::build(
                    CODE_RESPONSE,
                    response.identifier.wrapping_add(1),
                    response.type_,
                    &response.body,
                ))
                .expect("late response");
                assert_eq!(
                    server.handle_packet(&late).expect("late response"),
                    EapServerAction::Wait
                );
                return;
            }
            EapServerAction::Failure(packet) => {
                panic!("server rejected the identity: {packet:02x?}")
            }
            EapServerAction::Wait => panic!("server made no progress"),
        }
    }
    panic!("EAP-TLS exchange did not converge");
}

#[test]
fn test_eap_tls_server_full_exchange() {
    let config = server_config(Some(vec!["shuli-test".to_string()]));
    let mut server =
        EapServer::new(Box::new(config.new_method().unwrap()), config.users());
    let mut peer = client_peer();
    let msk = run_exchange(&mut server, &mut peer);
    assert_eq!(server.identity(), Some("shuli-test"));
    assert_eq!(server.msk(), Some(msk));
}

#[test]
fn test_eap_tls_server_rejects_unknown_identity() {
    let config = server_config(Some(vec!["other-user".to_string()]));
    let mut server =
        EapServer::new(Box::new(config.new_method().unwrap()), config.users());
    let mut peer = client_peer();
    let identity_request =
        EapPacket::parse(&server.start()).expect("identity request");
    let action = peer
        .handle_packet(&identity_request)
        .expect("identity response");
    let EapAction::Respond(response) = action else {
        panic!("expected an identity response");
    };
    let response = EapPacket::parse(&response).expect("identity packet");
    match server.handle_packet(&response).expect("server") {
        EapServerAction::Failure(packet) => {
            let failure = EapPacket::parse(&packet).expect("failure packet");
            assert!(failure.is_failure());
        }
        other => panic!("unknown identity must be rejected, got {other:?}"),
    }
}

#[test]
fn test_eap_server_starts_with_identity_request() {
    let config = server_config(None);
    let mut server =
        EapServer::new(Box::new(config.new_method().unwrap()), None);
    let packet = EapPacket::parse(&server.start()).expect("identity request");
    assert_eq!(packet.type_, Some(crate::eap::TYPE_IDENTITY));
    assert_eq!(packet.code, crate::eap::CODE_REQUEST);
}

#[test]
fn test_response_before_identity_request_is_accepted() {
    let config = server_config(None);
    let mut server =
        EapServer::new(Box::new(config.new_method().unwrap()), None);
    let response = EapPacket::parse(&EapPacket::build(
        CODE_RESPONSE,
        7,
        Some(TYPE_IDENTITY),
        b"shuli-test",
    ))
    .expect("identity response");
    assert!(matches!(
        server.handle_packet(&response).expect("server"),
        EapServerAction::Respond(_)
    ));
    assert_eq!(server.identity(), Some("shuli-test"));
}

#[test]
fn test_eap_tls_server_requires_client_certificate() {
    // A client configuration with no client certificate must fail the
    // TLS handshake (the CA-signed supplicant cert is mandatory).
    let ca = cert_from_pem(CA_PEM).expect("CA PEM");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca).expect("CA root");
    let config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client config")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut peer = EapPeer::new("shuli-test".to_string());
    peer.set_method(Box::new(
        EapTlsMethod::new(std::sync::Arc::new(config), SERVER_NAME)
            .expect("client method"),
    ));
    let config = server_config(None);
    let mut server =
        EapServer::new(Box::new(config.new_method().unwrap()), None);

    let mut request = EapPacket::parse(&server.start()).expect("identity");
    for _ in 0..10 {
        let EapAction::Respond(response) =
            peer.handle_packet(&request).expect("peer")
        else {
            panic!("peer did not respond");
        };
        let response = EapPacket::parse(&response).expect("response");
        match server.handle_packet(&response) {
            Ok(EapServerAction::Failure(_)) => return,
            Ok(EapServerAction::Respond(packet)) => {
                request = EapPacket::parse(&packet).expect("request");
            }
            Ok(other) => panic!("unexpected server action {other:?}"),
            Err(_) => return,
        }
    }
    panic!("a client without a certificate must not authenticate");
}

#[test]
fn test_tls_method_type_is_tls() {
    use crate::eap_server::EapServerMethod;
    let config = server_config(None);
    assert_eq!(config.new_method().unwrap().method_type(), TYPE_TLS);
}

#[test]
fn eap_user_parser_selects_methods_and_passwords() {
    let text = "\
        \"tls-user\" TLS\n\"chap-user\" MD5 \"chap-pass\"\n\"mschap-user\" \
                MSCHAPV2 \"mschap-pass\"\n";
    let md5 = crate::eap_server::parse_eap_credentials(text, "MD5")
        .expect("MD5 users");
    assert_eq!(
        md5,
        vec![crate::eap_server::EapUser {
            identity: "chap-user".to_string(),
            password: Some("chap-pass".to_string()),
        }]
    );
    let mschap = crate::eap_server::parse_eap_credentials(text, "mschapv2")
        .expect("MSCHAPv2 users");
    assert_eq!(mschap[0].identity, "mschap-user");
    assert_eq!(mschap[0].password.as_deref(), Some("mschap-pass"));
    assert!(
        crate::eap_server::parse_eap_credentials(
            "\"missing-password\" MSCHAPV2\n",
            "MSCHAPV2"
        )
        .is_err()
    );
    let skipped = crate::eap_server::parse_eap_credentials(
        "\n# comment\n\"\" MD5 \"password\"\n",
        "MD5",
    )
    .expect("skipped users");
    assert!(skipped.is_empty());
}
