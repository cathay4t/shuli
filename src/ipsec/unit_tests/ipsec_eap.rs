// SPDX-License-Identifier: Apache-2.0

//! EAP-TLS bridge coverage for the IKEv2 authentication payload.

use std::path::PathBuf;

use shuli_core::{
    CODE_FAILURE, EapPacket, EapServer, EapServerAction, EapTlsServerConfig,
};

use super::EapSession;
use crate::{IpsecErrorKind, config::IpsecEapTlsConfig};

const CA_PEM: &str = include_str!("../../../tests/testdata/certs/ca.pem");
const SERVER_PEM: &str =
    include_str!("../../../tests/testdata/certs/server.pem");
const SERVER_KEY_PEM: &str =
    include_str!("../../../tests/testdata/certs/server.key");
const SERVER_NAME: &str = "eap-tls.test";

fn cert_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/testdata/certs")
        .join(name)
}

fn client_config() -> IpsecEapTlsConfig {
    IpsecEapTlsConfig {
        identity: "shuli-test".to_string(),
        ca_cert: Some(cert_path("ca.pem")),
        client_cert: Some(cert_path("client.pem")),
        client_key: Some(cert_path("client.key")),
        server_name: Some(SERVER_NAME.to_string()),
    }
}

fn server() -> EapServer {
    let config = EapTlsServerConfig::from_pem(
        CA_PEM,
        SERVER_PEM,
        SERVER_KEY_PEM,
        Some(vec!["shuli-test".to_string()]),
    )
    .unwrap();
    EapServer::new(Box::new(config.new_method().unwrap()), config.users())
}

#[test]
fn eap_tls_bridge_completes_and_exports_the_same_msk() {
    let config = client_config();
    let mut session = EapSession::new(&config).unwrap();
    assert!(session.msk().is_none());
    let mut server = server();
    let mut request = server.start();

    for _ in 0..30 {
        let (response, success) = session.handle(&request).unwrap();
        if success {
            assert_eq!(session.msk(), server.msk());
            assert_ne!(session.msk().unwrap(), [0u8; 64]);
            return;
        }
        let response = response.expect("EAP-TLS response");
        let response = EapPacket::parse(&response).unwrap();
        match server.handle_packet(&response).unwrap() {
            EapServerAction::Respond(packet) => request = packet,
            EapServerAction::Success(packet) => {
                let (response, success) = session.handle(&packet).unwrap();
                assert!(response.is_none());
                assert!(success);
                assert_eq!(session.msk(), server.msk());
                return;
            }
            EapServerAction::Failure(packet) => {
                panic!("EAP-TLS server rejected the client: {packet:02x?}")
            }
            EapServerAction::Wait => panic!("EAP-TLS server stalled"),
            _ => panic!("unexpected EAP server action"),
        }
    }
    panic!("EAP-TLS exchange did not converge");
}

#[test]
fn eap_failure_is_reported_as_an_authentication_error() {
    let config = client_config();
    let mut session = EapSession::new(&config).unwrap();
    let failure = EapPacket::build(CODE_FAILURE, 1, None, &[]);
    let error = session.handle(&failure).unwrap_err();
    assert_eq!(error.kind, IpsecErrorKind::Authentication);
}

#[test]
fn malformed_eap_packet_is_reported_as_eap_error() {
    let config = client_config();
    let mut session = EapSession::new(&config).unwrap();
    let error = session.handle(&[1, 2, 3]).unwrap_err();
    assert_eq!(error.kind, IpsecErrorKind::Eap);
}

#[test]
fn invalid_eap_tls_config_is_rejected_before_reading_files() {
    let error = match EapSession::new(&IpsecEapTlsConfig::default()) {
        Ok(_) => panic!("invalid EAP-TLS config was accepted"),
        Err(error) => error,
    };
    assert_eq!(error.kind, IpsecErrorKind::Config);
}

#[test]
fn retransmitted_identity_request_replays_the_cached_response() {
    let config = client_config();
    let mut session = EapSession::new(&config).unwrap();
    let mut server = server();
    let request = server.start();
    let (first, success) = session.handle(&request).unwrap();
    assert!(!success);
    let (second, success) = session.handle(&request).unwrap();
    assert!(!success);
    assert_eq!(first, second);
    assert!(first.is_some());
}
