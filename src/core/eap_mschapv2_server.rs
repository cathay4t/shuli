// SPDX-License-Identifier: Apache-2.0

//! EAP-MSCHAPv2 authenticator method (RFC 2759).

use std::{collections::HashMap, sync::Arc};

use cipher::{Block, BlockCipherEncrypt, KeyInit};
use des::Des;
use md4::{Digest as Md4Digest, Md4};
use sha1::Sha1;
use subtle::ConstantTimeEq;

use crate::{
    CoreError, CoreErrorKind,
    eap::{MSK_LEN, TYPE_MSCHAPV2},
    eap_server::{EapServerMethod, EapServerMethodAction},
};

const OP_CHALLENGE: u8 = 1;
const OP_RESPONSE: u8 = 2;
const OP_SUCCESS: u8 = 3;
const CHALLENGE_LEN: usize = 16;
const NT_RESPONSE_LEN: usize = 24;
const AUTH_RESPONSE_LEN: usize = 20;

const MAGIC1_MASTER: &[u8] = b"This is the MPPE Master Key";
const MAGIC1_AUTH: &[u8] = b"Magic server to client signing constant";
const MAGIC2_AUTH: &[u8] = b"Pad to make it do more than one iteration";
const MAGIC_CLIENT_SEND_SERVER_RECV: &[u8] = b"On the client side, this is the send key; on the server side, it is the receive key.";
const MAGIC_CLIENT_RECV_SERVER_SEND: &[u8] = b"On the client side, this is the receive key; on the server side, it is the send key.";

/// Immutable EAP-MSCHAPv2 server configuration: username/password pairs.
#[derive(Clone, Debug)]
pub struct EapMschapv2ServerConfig {
    users: Arc<HashMap<String, String>>,
}

impl EapMschapv2ServerConfig {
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

    pub fn new_method(&self) -> EapMschapv2Server {
        EapMschapv2Server {
            users: self.users.clone(),
            identity: None,
            challenge: [0u8; CHALLENGE_LEN],
            challenge_id: 0,
            state: State::Initial,
            msk: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Initial,
    ChallengeSent,
    SuccessSent,
    Done,
}

/// One EAP-MSCHAPv2 exchange in the authenticator role.
pub struct EapMschapv2Server {
    users: Arc<HashMap<String, String>>,
    identity: Option<String>,
    challenge: [u8; CHALLENGE_LEN],
    challenge_id: u8,
    state: State,
    msk: Option<[u8; MSK_LEN]>,
}

impl EapServerMethod for EapMschapv2Server {
    fn method_type(&self) -> u8 {
        TYPE_MSCHAPV2
    }

    fn start_request(&mut self, identifier: u8) -> Vec<u8> {
        getrandom::fill(&mut self.challenge).expect("RNG");
        self.challenge_id = identifier;
        self.state = State::ChallengeSent;
        let name = b"shuli";
        let length = 4 + 1 + CHALLENGE_LEN + name.len();
        let mut body = Vec::with_capacity(length);
        body.push(OP_CHALLENGE);
        body.push(identifier);
        body.extend_from_slice(&(length as u16).to_be_bytes());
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
        match self.state {
            State::ChallengeSent => {
                self.handle_challenge_response(identifier, body)
            }
            State::SuccessSent => {
                if body.first() == Some(&OP_SUCCESS) {
                    self.state = State::Done;
                    Ok(EapServerMethodAction::Complete)
                } else {
                    Err(CoreError::new(
                        CoreErrorKind::HandshakeFailed,
                        "EAP-MSCHAPv2 peer rejected the success request",
                    ))
                }
            }
            _ => Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "unexpected EAP-MSCHAPv2 response",
            )),
        }
    }

    fn msk(&self) -> Option<[u8; MSK_LEN]> {
        self.msk
    }
}

impl EapMschapv2Server {
    fn handle_challenge_response(
        &mut self,
        identifier: u8,
        body: &[u8],
    ) -> Result<EapServerMethodAction, CoreError> {
        if body.len() < 54
            || body[0] != OP_RESPONSE
            || body[1] != self.challenge_id
            || body[4] != 49
        {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "malformed EAP-MSCHAPv2 response",
            ));
        }
        let peer_challenge: [u8; 16] = body[5..21].try_into().unwrap();
        let nt_response: [u8; NT_RESPONSE_LEN] =
            body[29..53].try_into().unwrap();
        let name = std::str::from_utf8(&body[54..]).unwrap_or_default();
        let username = if name.is_empty() {
            self.identity.as_deref().ok_or_else(|| {
                CoreError::new(
                    CoreErrorKind::HandshakeFailed,
                    "EAP-MSCHAPv2 response without an identity",
                )
            })?
        } else {
            name
        };
        let password = self.users.get(username).ok_or_else(|| {
            CoreError::new(
                CoreErrorKind::HandshakeFailed,
                format!("unknown EAP-MSCHAPv2 user {username:?}"),
            )
        })?;
        let nt_hash = nt_password_hash(password);
        let challenge = challenge_hash(
            &peer_challenge,
            &self.challenge,
            username.as_bytes(),
        );
        let expected = challenge_response(&challenge, &nt_hash);
        if !bool::from(expected.ct_eq(&nt_response)) {
            return Err(CoreError::new(
                CoreErrorKind::WrongPassword,
                "EAP-MSCHAPv2 challenge response mismatch",
            ));
        }

        let nt_hash_hash = md4_hash(&nt_hash);
        let auth_response = authenticator_response(
            &nt_hash_hash,
            &nt_response,
            &peer_challenge,
            &self.challenge,
            username.as_bytes(),
        );
        self.msk = Some(derive_msk(&nt_hash_hash, &nt_response));

        let message = format!("S={} M=OK", hex_upper(&auth_response));
        let length = 4 + message.len();
        let mut response = Vec::with_capacity(length);
        response.push(OP_SUCCESS);
        response.push(identifier);
        response.extend_from_slice(&(length as u16).to_be_bytes());
        response.extend_from_slice(message.as_bytes());
        self.state = State::SuccessSent;
        Ok(EapServerMethodAction::Respond(response))
    }
}

fn nt_password_hash(password: &str) -> [u8; 16] {
    let utf16: Vec<u8> = password
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    md4_hash(&utf16)
}

fn md4_hash(data: &[u8]) -> [u8; 16] {
    let mut hash = Md4::new();
    hash.update(data);
    hash.finalize().into()
}

fn challenge_hash(
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &[u8],
) -> [u8; 8] {
    let mut hash = Sha1::new();
    hash.update(peer_challenge);
    hash.update(auth_challenge);
    hash.update(username);
    let digest = hash.finalize();
    digest[..8].try_into().unwrap()
}

fn challenge_response(
    challenge: &[u8; 8],
    password_hash: &[u8; 16],
) -> [u8; 24] {
    let mut response = [0u8; 24];
    response[..8].copy_from_slice(&des_encrypt(challenge, &password_hash[..7]));
    response[8..16]
        .copy_from_slice(&des_encrypt(challenge, &password_hash[7..14]));
    let mut key = [0u8; 7];
    key[..2].copy_from_slice(&password_hash[14..16]);
    response[16..].copy_from_slice(&des_encrypt(challenge, &key));
    response
}

fn des_encrypt(clear: &[u8; 8], key7: &[u8]) -> [u8; 8] {
    let mut pkey = [0u8; 8];
    let mut next = 0u8;
    for i in 0..7 {
        let tmp = key7[i];
        pkey[i] = (tmp >> i) | next | 1;
        next = tmp << (7 - i);
    }
    pkey[7] = next | 1;
    let cipher = Des::new_from_slice(&pkey).expect("DES key length");
    let mut block =
        Block::<Des>::try_from(clear.as_slice()).expect("DES block length");
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 8];
    out.copy_from_slice(&block);
    out
}

fn authenticator_response(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &[u8],
) -> [u8; AUTH_RESPONSE_LEN] {
    let mut hash = Sha1::new();
    hash.update(password_hash_hash);
    hash.update(nt_response);
    hash.update(MAGIC1_AUTH);
    let first = hash.finalize();
    let challenge = challenge_hash(peer_challenge, auth_challenge, username);
    let mut hash = Sha1::new();
    hash.update(first);
    hash.update(challenge);
    hash.update(MAGIC2_AUTH);
    hash.finalize().into()
}

fn derive_master_key(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; 24],
) -> [u8; 16] {
    let mut hash = Sha1::new();
    hash.update(password_hash_hash);
    hash.update(nt_response);
    hash.update(MAGIC1_MASTER);
    let digest = hash.finalize();
    digest[..16].try_into().unwrap()
}

fn derive_msk(
    password_hash_hash: &[u8; 16],
    nt_response: &[u8; 24],
) -> [u8; MSK_LEN] {
    let master = derive_master_key(password_hash_hash, nt_response);
    let recv = server_start_key(&master, false);
    let send = server_start_key(&master, true);
    let mut msk = [0u8; MSK_LEN];
    msk[..16].copy_from_slice(&recv);
    msk[16..32].copy_from_slice(&send);
    msk
}

fn server_start_key(master_key: &[u8; 16], is_send: bool) -> [u8; 16] {
    let mut hash = Sha1::new();
    hash.update(master_key);
    hash.update([0u8; 40]);
    hash.update(if is_send {
        MAGIC_CLIENT_RECV_SERVER_SEND
    } else {
        MAGIC_CLIENT_SEND_SERVER_RECV
    });
    hash.update([0xf2u8; 40]);
    let digest = hash.finalize();
    digest[..16].try_into().unwrap()
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2759_vector_matches() {
        let auth_challenge = [
            0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60,
            0x21, 0x32, 0x26, 0x26, 0x28,
        ];
        let peer_challenge = [
            0x21, 0x40, 0x23, 0x24, 0x25, 0x5e, 0x26, 0x2a, 0x28, 0x29, 0x5f,
            0x2b, 0x3a, 0x33, 0x7c, 0x7e,
        ];
        let password = "clientPass";
        let username = b"User";
        let nt_hash = nt_password_hash(password);
        let nt_hash_hash = md4_hash(&nt_hash);
        let challenge =
            challenge_hash(&peer_challenge, &auth_challenge, username);
        let nt_response = challenge_response(&challenge, &nt_hash);
        assert_eq!(
            hex_upper(&nt_response),
            "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"
        );
        let auth_response = authenticator_response(
            &nt_hash_hash,
            &nt_response,
            &peer_challenge,
            &auth_challenge,
            username,
        );
        assert_eq!(
            hex_upper(&auth_response),
            "407A5589115FD0D6209F510FE9C04566932CDA56"
        );
        let master = derive_master_key(&nt_hash_hash, &nt_response);
        assert_eq!(hex_upper(&master), "FDECE3717A8C838CB388E527AE3CDD31");
        let send = server_start_key(&master, true);
        assert_eq!(hex_upper(&send), "8B7CDC149B993A1BA118CB153F56DCCB");
        let msk = derive_msk(&nt_hash_hash, &nt_response);
        assert_eq!(msk[16..32], send);
        assert!(msk[32..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn full_server_exchange_completes_with_msk() {
        let config = EapMschapv2ServerConfig::from_users([(
            "user".to_string(),
            "password".to_string(),
        )]);
        let mut server = config.new_method();
        server.set_identity("user");
        let challenge_request = server.start_request(7);
        assert_eq!(challenge_request[0], OP_CHALLENGE);
        assert_eq!(challenge_request[1], 7);
        let auth_challenge: [u8; 16] =
            challenge_request[5..21].try_into().unwrap();
        let peer_challenge = [0x42u8; 16];
        let nt_hash = nt_password_hash("password");
        let challenge =
            challenge_hash(&peer_challenge, &auth_challenge, b"user");
        let nt_response = challenge_response(&challenge, &nt_hash);
        let mut body = vec![OP_RESPONSE, 7, 0, 0, 49];
        body.extend_from_slice(&peer_challenge);
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(&nt_response);
        body.push(0);
        body.extend_from_slice(b"user");
        let length = body.len() as u16;
        body[2..4].copy_from_slice(&length.to_be_bytes());

        let EapServerMethodAction::Respond(success) =
            server.handle_response(7, &body).unwrap()
        else {
            panic!("expected the MSCHAPv2 success request");
        };
        assert_eq!(success[0], OP_SUCCESS);
        assert!(success.windows(2).any(|window| window == b"S="));
        let msk = server.msk().expect("MSK after successful challenge");
        assert!(msk[..32].iter().any(|byte| *byte != 0));
        assert_eq!(
            server.handle_response(7, &[OP_SUCCESS]).unwrap(),
            EapServerMethodAction::Complete
        );
    }
}

#[cfg(test)]
mod error_tests {
    use super::*;

    fn response_body(
        challenge_id: u8,
        peer_challenge: &[u8; 16],
        nt_response: &[u8; 24],
        name: &[u8],
    ) -> Vec<u8> {
        let mut body = vec![OP_RESPONSE, challenge_id, 0, 0, 49];
        body.extend_from_slice(peer_challenge);
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(nt_response);
        body.push(0);
        body.extend_from_slice(name);
        let length = body.len() as u16;
        body[2..4].copy_from_slice(&length.to_be_bytes());
        body
    }

    #[test]
    fn mschapv2_reports_state_size_and_credential_failures() {
        let config = EapMschapv2ServerConfig::from_users([(
            "user".to_string(),
            "password".to_string(),
        )]);
        let mut initial = config.new_method();
        assert!(
            initial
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
        let peer = [0x42u8; 16];
        let response = response_body(1, &peer, &[0u8; 24], b"");
        assert!(
            anonymous
                .handle_response(1, &response)
                .unwrap_err()
                .msg
                .contains("without an identity")
        );

        let mut unknown = config.new_method();
        unknown.start_request(1);
        let response = response_body(1, &peer, &[0u8; 24], b"unknown");
        assert!(
            unknown
                .handle_response(1, &response)
                .unwrap_err()
                .msg
                .contains("unknown EAP-MSCHAPv2 user")
        );

        let mut wrong = config.new_method();
        wrong.set_identity("user");
        let request = wrong.start_request(3);
        let auth_challenge: [u8; 16] = request[5..21].try_into().unwrap();
        let challenge = challenge_hash(&peer, &auth_challenge, b"user");
        let nt_response =
            challenge_response(&challenge, &nt_password_hash("wrong"));
        let response = response_body(3, &peer, &nt_response, b"user");
        let err = wrong.handle_response(3, &response).unwrap_err();
        assert_eq!(err.kind, CoreErrorKind::WrongPassword);
    }

    #[test]
    fn mschapv2_success_ack_must_use_the_success_opcode() {
        let config = EapMschapv2ServerConfig::from_users([(
            "user".to_string(),
            "password".to_string(),
        )]);
        let mut server = config.new_method();
        server.set_identity("user");
        let request = server.start_request(7);
        let auth_challenge: [u8; 16] = request[5..21].try_into().unwrap();
        let peer = [0x42u8; 16];
        let challenge = challenge_hash(&peer, &auth_challenge, b"user");
        let nt_response =
            challenge_response(&challenge, &nt_password_hash("password"));
        let response = response_body(7, &peer, &nt_response, b"user");
        assert!(matches!(
            server.handle_response(7, &response).unwrap(),
            EapServerMethodAction::Respond(_)
        ));
        assert!(
            server
                .handle_response(7, &[OP_RESPONSE])
                .unwrap_err()
                .msg
                .contains("rejected")
        );
    }
}
