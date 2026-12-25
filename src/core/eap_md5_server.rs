// SPDX-License-Identifier: Apache-2.0

//! EAP-MD5 authenticator method (RFC 3748 §5.4).
//!
//! EAP-MD5 does not derive keying material. It is intended for
//! deployments that use 802.1X without a link-layer cipher and is not
//! usable for WPA/WPA2/WPA3 key derivation.

use std::{collections::HashMap, sync::Arc};

use md5::{Digest, Md5};
use subtle::ConstantTimeEq;

use crate::{
    CoreError, CoreErrorKind,
    eap::{MSK_LEN, TYPE_MD5},
    eap_server::{EapServerMethod, EapServerMethodAction},
};

const CHALLENGE_LEN: usize = 16;

#[derive(Clone, Debug)]
pub struct EapMd5ServerConfig {
    users: Arc<HashMap<String, String>>,
}

impl EapMd5ServerConfig {
    pub fn from_users(
        users: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        Self {
            users: Arc::new(users.into_iter().collect()),
        }
    }

    pub fn identities(&self) -> Vec<String> {
        self.users.keys().cloned().collect()
    }

    pub fn new_method(&self) -> EapMd5Server {
        EapMd5Server {
            users: self.users.clone(),
            identity: None,
            challenge: [0u8; CHALLENGE_LEN],
            started: false,
            done: false,
        }
    }
}

pub struct EapMd5Server {
    users: Arc<HashMap<String, String>>,
    identity: Option<String>,
    challenge: [u8; CHALLENGE_LEN],
    started: bool,
    done: bool,
}

impl EapServerMethod for EapMd5Server {
    fn method_type(&self) -> u8 {
        TYPE_MD5
    }

    fn start_request(&mut self, _identifier: u8) -> Vec<u8> {
        getrandom::fill(&mut self.challenge).expect("RNG");
        self.started = true;
        let name = b"shuli";
        let mut body = Vec::with_capacity(1 + CHALLENGE_LEN + name.len());
        body.push(CHALLENGE_LEN as u8);
        body.extend_from_slice(&self.challenge);
        body.extend_from_slice(name);
        body
    }

    fn set_identity(&mut self, identity: &str) {
        self.identity = Some(identity.to_string());
    }

    fn handle_response(
        &mut self,
        identifier: u8,
        body: &[u8],
    ) -> Result<EapServerMethodAction, CoreError> {
        if !self.started || self.done {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "unexpected EAP-MD5 response",
            ));
        }
        if body.len() < 1 + CHALLENGE_LEN || body[0] as usize != CHALLENGE_LEN {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "malformed EAP-MD5 response",
            ));
        }
        let username = self.identity.as_deref().ok_or_else(|| {
            CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "EAP-MD5 response without an identity",
            )
        })?;
        let password = self.users.get(username).ok_or_else(|| {
            CoreError::new(
                CoreErrorKind::HandshakeFailed,
                format!("unknown EAP-MD5 user {username:?}"),
            )
        })?;
        let mut hash = Md5::new();
        hash.update([identifier]);
        hash.update(password.as_bytes());
        hash.update(self.challenge);
        let expected: [u8; CHALLENGE_LEN] = hash.finalize().into();
        if !bool::from(expected.ct_eq(&body[1..1 + CHALLENGE_LEN])) {
            return Err(CoreError::new(
                CoreErrorKind::WrongPassword,
                "EAP-MD5 challenge response mismatch",
            ));
        }
        self.done = true;
        Ok(EapServerMethodAction::Complete)
    }

    fn msk(&self) -> Option<[u8; MSK_LEN]> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap_server::{EapServer, EapServerAction};

    #[test]
    fn md5_challenge_accepts_the_matching_response() {
        let config = EapMd5ServerConfig::from_users([(
            "user".to_string(),
            "password".to_string(),
        )]);
        let mut server = EapServer::new(
            Box::new(config.new_method()),
            Some(config.identities()),
        );
        let identity = server.start();
        assert_eq!(identity[0], crate::eap::CODE_REQUEST);
        let identity_response = crate::eap::EapPacket::build(
            crate::eap::CODE_RESPONSE,
            1,
            Some(crate::eap::TYPE_IDENTITY),
            b"user",
        );
        let action = server
            .handle_packet(
                &crate::eap::EapPacket::parse(&identity_response).unwrap(),
            )
            .unwrap();
        let EapServerAction::Respond(request) = action else {
            panic!("expected MD5 challenge");
        };
        let request = crate::eap::EapPacket::parse(&request).unwrap();
        assert_eq!(request.type_, Some(crate::eap::TYPE_MD5));
        assert_eq!(request.body[0] as usize, CHALLENGE_LEN);
        let challenge = &request.body[1..1 + CHALLENGE_LEN];
        let mut hash = Md5::new();
        hash.update([request.identifier]);
        hash.update(b"password");
        hash.update(challenge);
        let digest: [u8; 16] = hash.finalize().into();
        let mut body = vec![CHALLENGE_LEN as u8];
        body.extend_from_slice(&digest);
        let response = crate::eap::EapPacket::build(
            crate::eap::CODE_RESPONSE,
            request.identifier,
            Some(crate::eap::TYPE_MD5),
            &body,
        );
        assert_eq!(
            server
                .handle_packet(
                    &crate::eap::EapPacket::parse(&response).unwrap()
                )
                .unwrap(),
            EapServerAction::Success(crate::eap::EapPacket::build(
                crate::eap::CODE_SUCCESS,
                request.identifier,
                None,
                b"",
            ))
        );
        assert!(server.msk().is_none(), "EAP-MD5 has no keying material");
    }
}

#[cfg(test)]
mod error_tests {
    use super::*;

    fn digest(identifier: u8, password: &[u8], challenge: &[u8]) -> [u8; 16] {
        let mut hash = Md5::new();
        hash.update([identifier]);
        hash.update(password);
        hash.update(challenge);
        hash.finalize().into()
    }

    #[test]
    fn md5_reports_state_size_and_credential_failures() {
        let config = EapMd5ServerConfig::from_users([(
            "user".to_string(),
            "password".to_string(),
        )]);
        let mut unstarted = config.new_method();
        assert!(
            unstarted
                .handle_response(1, &[])
                .unwrap_err()
                .msg
                .contains("unexpected")
        );

        let mut malformed = config.new_method();
        malformed.start_request(1);
        assert!(
            malformed
                .handle_response(1, &[])
                .unwrap_err()
                .msg
                .contains("malformed")
        );

        let mut anonymous = config.new_method();
        anonymous.start_request(1);
        let mut response = vec![CHALLENGE_LEN as u8];
        response.extend_from_slice(&[0u8; CHALLENGE_LEN]);
        assert!(
            anonymous
                .handle_response(1, &response)
                .unwrap_err()
                .msg
                .contains("without an identity")
        );

        let mut unknown = config.new_method();
        unknown.set_identity("unknown");
        unknown.start_request(1);
        assert!(
            unknown
                .handle_response(1, &response)
                .unwrap_err()
                .msg
                .contains("unknown EAP-MD5 user")
        );

        let mut wrong = config.new_method();
        wrong.set_identity("user");
        let request = wrong.start_request(3);
        let challenge = &request[1..1 + CHALLENGE_LEN];
        let mut response = vec![CHALLENGE_LEN as u8];
        response.extend_from_slice(&digest(3, b"wrong", challenge));
        let err = wrong.handle_response(3, &response).unwrap_err();
        assert_eq!(err.kind, CoreErrorKind::WrongPassword);
    }
}
