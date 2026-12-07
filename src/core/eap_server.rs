// SPDX-License-Identifier: Apache-2.0

//! EAP authenticator state machine (RFC 3748) shared by the WiFi AP and
//! the wired 802.1X authenticator.
//!
//! The state machine handles the Identity exchange and delegates the
//! selected method (EAP-TLS, EAP-MSCHAPv2 or EAP-MD5) to an
//! [`EapServerMethod`].

use crate::{
    ErrorKind, WifiError,
    eap::{
        CODE_FAILURE, CODE_REQUEST, CODE_RESPONSE, CODE_SUCCESS, EapPacket,
        MSK_LEN, TYPE_IDENTITY, TYPE_NAK,
    },
    eap_tls::EAP_TLS_FLAG_START,
};

/// What the caller should do after feeding a packet to
/// [`EapServer::handle_packet`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EapServerAction {
    /// Send this EAP-Request packet (already framed).
    Respond(Vec<u8>),
    /// Authentication succeeded: send this EAP-Success packet, then
    /// authorize the port.
    Success(Vec<u8>),
    /// Authentication failed: send this EAP-Failure packet.
    Failure(Vec<u8>),
    /// Nothing to send; wait for the next supplicant packet.
    Wait,
}

/// One EAP method in the authenticator role (e.g. EAP-TLS).
pub trait EapServerMethod: Send {
    /// This method's EAP Type (e.g. [`TYPE_TLS`]).
    fn method_type(&self) -> u8;

    /// The initial method request body. The authenticator allocates the
    /// EAP identifier, so methods that mirror it in their own header
    /// (EAP-MSCHAPv2) receive it here.
    fn start_request(&mut self, _identifier: u8) -> Vec<u8> {
        vec![EAP_TLS_FLAG_START]
    }

    /// Notify the method of the EAP identity selected by the peer.
    fn set_identity(&mut self, _identity: &str) {}

    /// Handle an EAP-Response of this method's type.
    fn handle_response(
        &mut self,
        identifier: u8,
        body: &[u8],
    ) -> Result<EapServerMethodAction, WifiError>;

    /// The 64-octet MSK once the method completed, `None` before.
    fn msk(&self) -> Option<[u8; MSK_LEN]>;
}

/// The method's decision after processing one EAP-Response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EapServerMethodAction {
    /// Send this method body in an EAP-Request.
    Respond(Vec<u8>),
    /// The method completed; the authenticator sends EAP-Success.
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Init,
    Identity,
    Method,
    Done,
}

/// EAP authenticator state machine.
#[non_exhaustive]
pub struct EapServer {
    method: Box<dyn EapServerMethod>,
    users: Option<Vec<String>>,
    identity: Option<String>,
    state: State,
    next_identifier: u8,
    /// The last supplicant packet and the action returned for it. RFC
    /// 3748 section 4.1 requires a retransmitted Response to be answered
    /// by retransmitting the previous Request instead of processing the
    /// Response again: replaying an EAP-TLS flight into rustls would
    /// desynchronize the TLS handshake.
    last_response: Option<(EapPacket, EapServerAction)>,
}

impl EapServer {
    /// Create an authenticator with the given method. `users` limits the
    /// accepted EAP identities when it is `Some` (an empty list rejects
    /// every identity).
    pub fn new(
        method: Box<dyn EapServerMethod>,
        users: Option<Vec<String>>,
    ) -> Self {
        Self {
            method,
            users,
            identity: None,
            state: State::Init,
            next_identifier: 1,
            last_response: None,
        }
    }

    /// The identity supplied by the supplicant, once received.
    pub fn identity(&self) -> Option<&str> {
        self.identity.as_deref()
    }

    /// The method's MSK, once authentication completed.
    pub fn msk(&self) -> Option<[u8; MSK_LEN]> {
        self.method.msk()
    }

    fn request(&mut self, type_: u8, body: &[u8]) -> EapServerAction {
        let identifier = self.next_identifier;
        self.next_identifier = self.next_identifier.wrapping_add(1);
        EapServerAction::Respond(EapPacket::build(
            CODE_REQUEST,
            identifier,
            Some(type_),
            body,
        ))
    }

    /// Send the initial EAP-Request/Identity.
    pub fn start(&mut self) -> Vec<u8> {
        let identifier = self.next_identifier;
        self.next_identifier = self.next_identifier.wrapping_add(1);
        self.state = State::Identity;
        EapPacket::build(CODE_REQUEST, identifier, Some(TYPE_IDENTITY), b"")
    }

    /// Feed a supplicant packet into the state machine.
    pub fn handle_packet(
        &mut self,
        packet: &EapPacket,
    ) -> Result<EapServerAction, WifiError> {
        if packet.code != CODE_RESPONSE {
            return Ok(EapServerAction::Wait);
        }
        if let Some((last, action)) = &self.last_response
            && last == packet
        {
            log::debug!(
                "replaying the previous EAP packet for a duplicate Response"
            );
            return Ok(action.clone());
        }
        let action = match self.state {
            State::Init => {
                // A Response before our Identity request: treat it as
                // the identity response and continue.
                self.handle_identity(packet)?
            }
            State::Identity => self.handle_identity(packet)?,
            State::Method => self.handle_method(packet)?,
            State::Done => EapServerAction::Wait,
        };
        self.last_response = Some((packet.clone(), action.clone()));
        Ok(action)
    }

    fn handle_identity(
        &mut self,
        packet: &EapPacket,
    ) -> Result<EapServerAction, WifiError> {
        if packet.type_ != Some(TYPE_IDENTITY) {
            return Ok(self.failure(packet.identifier));
        }
        let identity = String::from_utf8_lossy(&packet.body).to_string();
        if let Some(users) = &self.users
            && !users.iter().any(|user| user == &identity)
        {
            log::warn!("EAP identity {identity:?} is not in the user file");
            return Ok(self.failure(packet.identifier));
        }
        self.identity = Some(identity.clone());
        self.method.set_identity(&identity);
        self.state = State::Method;
        let identifier = self.next_identifier;
        self.next_identifier = self.next_identifier.wrapping_add(1);
        let body = self.method.start_request(identifier);
        Ok(EapServerAction::Respond(EapPacket::build(
            CODE_REQUEST,
            identifier,
            Some(self.method.method_type()),
            &body,
        )))
    }

    fn handle_method(
        &mut self,
        packet: &EapPacket,
    ) -> Result<EapServerAction, WifiError> {
        let Some(type_) = packet.type_ else {
            return Ok(self.failure(packet.identifier));
        };
        if type_ == TYPE_NAK {
            log::warn!("supplicant NAKed the EAP method");
            return Ok(self.failure(packet.identifier));
        }
        if type_ != self.method.method_type() {
            return Ok(self.failure(packet.identifier));
        }
        match self
            .method
            .handle_response(packet.identifier, &packet.body)?
        {
            EapServerMethodAction::Respond(body) => {
                Ok(self.request(self.method.method_type(), &body))
            }
            EapServerMethodAction::Complete => {
                self.state = State::Done;
                Ok(EapServerAction::Success(EapPacket::build(
                    CODE_SUCCESS,
                    packet.identifier,
                    None,
                    b"",
                )))
            }
        }
    }

    fn failure(&mut self, identifier: u8) -> EapServerAction {
        self.state = State::Done;
        EapServerAction::Failure(EapPacket::build(
            CODE_FAILURE,
            identifier,
            None,
            b"",
        ))
    }
}

/// One EAP user entry with an optional plaintext password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EapUser {
    pub identity: String,
    pub password: Option<String>,
}

/// Parse hostapd-style EAP users for one method. The method field is
/// matched case-insensitively; password-bearing methods (`MD5`,
/// `MSCHAPV2`) require a quoted or unquoted password field.
pub fn parse_eap_credentials(
    text: &str,
    method: &str,
) -> Result<Vec<EapUser>, WifiError> {
    let mut users = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(raw_user) = fields.next() else {
            continue;
        };
        let line_method = fields.next().unwrap_or("TLS");
        if !line_method.eq_ignore_ascii_case(method) {
            continue;
        }
        let identity = raw_user.trim_matches('"');
        if identity.is_empty() {
            continue;
        }
        let password = fields
            .next()
            .map(|value| value.trim_matches('"').to_string());
        if matches!(method.to_ascii_uppercase().as_str(), "MD5" | "MSCHAPV2")
            && password.is_none()
        {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                format!(
                    "EAP user file line {} has no password for method {method}",
                    index + 1
                ),
            ));
        }
        users.push(EapUser {
            identity: identity.to_string(),
            password,
        });
    }
    Ok(users)
}

/// Parse a minimal hostapd-style EAP user file: one user per line,
/// optionally quoted, followed by the accepted method (`TLS`).
pub fn parse_eap_users(text: &str) -> Vec<String> {
    let mut users = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(raw_user) = fields.next() else {
            continue;
        };
        let method = fields.next().unwrap_or("TLS");
        if !method.eq_ignore_ascii_case("TLS") {
            continue;
        }
        let user = raw_user.trim_matches('"');
        if !user.is_empty() {
            users.push(user.to_string());
        }
    }
    users
}
