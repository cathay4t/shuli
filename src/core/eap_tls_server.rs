// SPDX-License-Identifier: Apache-2.0

//! EAP-TLS authenticator method (RFC 5216 framing, RFC 9190 TLS 1.3
//! key export).  TLS 1.3 with mandatory client-certificate
//! authentication is required so the RFC 9190 exporter can derive the
//! MSK and the EAP server can verify the supplicant certificate.

use std::{io::Cursor, path::Path, sync::Arc};

use rustls::{
    ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
};

use crate::{
    CoreError, CoreErrorKind,
    eap::{MSK_LEN, TYPE_TLS},
    eap_server::{EapServerMethod, EapServerMethodAction},
    eap_tls::{
        EAP_TLS_FLAG_L, EAP_TLS_FLAG_M, EAP_TLS_FLAG_START, build_tls_message,
        certs_from_pem, crypto_provider, key_from_pem, parse_tls_message,
    },
};

/// Immutable EAP-TLS server configuration, parsed once from the
/// certificate/key files.
///
/// The server requires a client certificate signed by `ca_cert`; EAP
/// identities are restricted to `users` when it is `Some`.
#[derive(Clone)]
pub struct EapTlsServerConfig {
    config: Arc<ServerConfig>,
    users: Option<Vec<String>>,
}

impl EapTlsServerConfig {
    /// Read the PEM files and build the rustls server configuration.
    pub fn from_files(
        ca_cert: &Path,
        server_cert: &Path,
        private_key: &Path,
        users: Option<Vec<String>>,
    ) -> Result<Self, CoreError> {
        let read = |path: &Path, what: &str| {
            std::fs::read_to_string(path).map_err(|e| {
                CoreError::new(
                    CoreErrorKind::InvalidConfig,
                    format!("read {what} {}: {e}", path.display()),
                )
            })
        };
        let ca = read(ca_cert, "EAP CA certificate")?;
        let cert = read(server_cert, "EAP server certificate")?;
        let key = read(private_key, "EAP server private key")?;
        Self::from_pem(&ca, &cert, &key, users)
    }

    /// Build the rustls server configuration from PEM strings.
    pub fn from_pem(
        ca_pem: &str,
        server_cert_pem: &str,
        private_key_pem: &str,
        users: Option<Vec<String>>,
    ) -> Result<Self, CoreError> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in certs_from_pem(ca_pem)? {
            roots.add(cert).map_err(tls_err)?;
        }
        let provider = crypto_provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .map_err(tls_err)?;
        let certs: Vec<CertificateDer<'static>> =
            certs_from_pem(server_cert_pem)?;
        let key: PrivateKeyDer<'static> = key_from_pem(private_key_pem)?;
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_err)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(tls_err)?;
        Ok(Self {
            config: Arc::new(config),
            users,
        })
    }

    /// The accepted EAP identities, or `None` to accept any identity.
    pub fn users(&self) -> Option<Vec<String>> {
        self.users.clone()
    }

    /// Create a fresh method (TLS connection state).
    pub fn new_method(&self) -> Result<EapTlsServer, CoreError> {
        EapTlsServer::new(self.config.clone())
    }
}

fn tls_err(e: impl std::fmt::Display) -> CoreError {
    CoreError::new(
        CoreErrorKind::HandshakeFailed,
        format!("EAP-TLS server: {e}"),
    )
}

/// The EAP-TLS authenticator method: drives a rustls server connection
/// over EAP fragments and exports the RFC 9190 MSK.
pub struct EapTlsServer {
    conn: ServerConnection,
    /// TLS bytes received but not yet consumed by rustls.
    rx_buf: Vec<u8>,
    /// TLS bytes of the current (possibly fragmented) EAP-TLS message.
    rx_fragments: Vec<u8>,
    /// Total TLS length announced by the L bit of the first fragment.
    rx_expected_len: Option<u32>,
    /// TLS bytes waiting to be sent, and how many were already sent.
    tx_queue: Vec<u8>,
    tx_offset: usize,
    tx_total: usize,
    max_tls_fragment: usize,
    msk: Option<[u8; MSK_LEN]>,
    /// TLS 1.3 protected success indication (application data 0x00)
    /// queued (RFC 9190 section 2.5).
    protected_success_sent: bool,
    /// Waiting for the supplicant to acknowledge the protected success
    /// indication before EAP-Success.
    awaiting_success_ack: bool,
}

impl EapTlsServer {
    fn new(config: Arc<ServerConfig>) -> Result<Self, CoreError> {
        let conn = ServerConnection::new(config).map_err(tls_err)?;
        Ok(Self {
            conn,
            rx_buf: Vec::new(),
            rx_fragments: Vec::new(),
            rx_expected_len: None,
            tx_queue: Vec::new(),
            tx_offset: 0,
            tx_total: 0,
            max_tls_fragment: 1200,
            msk: None,
            protected_success_sent: false,
            awaiting_success_ack: false,
        })
    }

    fn next_tx_fragment(&mut self) -> Vec<u8> {
        if self.tx_queue.is_empty() || self.tx_offset >= self.tx_queue.len() {
            return build_tls_message(&[]);
        }
        let remaining = self.tx_queue.len() - self.tx_offset;
        let take = remaining.min(self.max_tls_fragment);
        let first = self.tx_offset == 0;
        let more = take < remaining;
        let mut flags = 0u8;
        if first {
            flags |= EAP_TLS_FLAG_L;
        }
        if more {
            flags |= EAP_TLS_FLAG_M;
        }
        let mut body = Vec::with_capacity(1 + 4 + take);
        body.push(flags);
        if first {
            body.extend_from_slice(&(self.tx_total as u32).to_be_bytes());
        }
        body.extend_from_slice(
            &self.tx_queue[self.tx_offset..self.tx_offset + take],
        );
        self.tx_offset += take;
        if !more {
            self.tx_queue.clear();
            self.tx_offset = 0;
            self.tx_total = 0;
        }
        body
    }

    fn queue_tls_output(&mut self, output: Vec<u8>) {
        if output.is_empty() {
            return;
        }
        self.tx_queue = output;
        self.tx_offset = 0;
        self.tx_total = self.tx_queue.len();
    }

    fn derive_msk(&mut self) -> Result<(), CoreError> {
        let mut km = [0u8; MSK_LEN * 2];
        let km = self
            .conn
            .export_keying_material(
                &mut km,
                b"EXPORTER_EAP_TLS_Key_Material",
                Some(&[TYPE_TLS]),
            )
            .map_err(tls_err)?;
        let mut msk = [0u8; MSK_LEN];
        msk.copy_from_slice(&km[..MSK_LEN]);
        self.msk = Some(msk);
        Ok(())
    }

    fn process_response(
        &mut self,
        body: &[u8],
    ) -> Result<EapServerMethodAction, CoreError> {
        let (flags, data) = parse_tls_message(body)?;
        if flags & EAP_TLS_FLAG_START != 0 {
            return Err(tls_err("Start flag in a supplicant response"));
        }

        // A pure ACK (flags 0, no data) asks for the next fragment of
        // the TLS message we are sending, or acknowledges the TLS 1.3
        // protected success indication.
        if flags == 0 && data.is_empty() {
            if self.awaiting_success_ack && self.tx_queue.is_empty() {
                return Ok(EapServerMethodAction::Complete);
            }
            return Ok(EapServerMethodAction::Respond(self.next_tx_fragment()));
        }
        if self.awaiting_success_ack {
            return Err(tls_err(
                "EAP-TLS protected success requires an empty ACK",
            ));
        }

        // RFC 5216 receive-side fragmentation.
        if flags & EAP_TLS_FLAG_L != 0 {
            if body.len() < 5 {
                self.rx_fragments.clear();
                self.rx_expected_len = None;
                return Err(tls_err(
                    "EAP-TLS message with L bit but no length field",
                ));
            }
            let len =
                u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
            if len > 65_535 {
                self.rx_fragments.clear();
                self.rx_expected_len = None;
                return Err(tls_err(
                    "EAP-TLS message length exceeds the reassembly limit",
                ));
            }
            if let Some(expected) = self.rx_expected_len
                && expected as usize != len
            {
                self.rx_fragments.clear();
                self.rx_expected_len = None;
                return Err(tls_err(
                    "EAP-TLS fragments announce different lengths",
                ));
            }
            self.rx_expected_len = Some(len as u32);
        }
        let limit = self
            .rx_expected_len
            .map(|len| len as usize)
            .unwrap_or(65_535);
        if self.rx_fragments.len() + data.len() > limit {
            self.rx_fragments.clear();
            self.rx_expected_len = None;
            return Err(tls_err(
                "EAP-TLS fragment exceeds the announced message length",
            ));
        }
        if !data.is_empty() {
            self.rx_fragments.extend_from_slice(data);
        }
        let complete = flags & EAP_TLS_FLAG_M == 0
            && self
                .rx_expected_len
                .is_none_or(|len| self.rx_fragments.len() as u32 == len);
        if !complete {
            if flags & EAP_TLS_FLAG_M == 0 {
                self.rx_fragments.clear();
                self.rx_expected_len = None;
                return Err(tls_err(
                    "short EAP-TLS message did not reach its announced length",
                ));
            }
            return Ok(EapServerMethodAction::Respond(build_tls_message(&[])));
        }
        self.rx_expected_len = None;
        if !self.rx_fragments.is_empty() {
            self.rx_buf.append(&mut self.rx_fragments);
            while !self.rx_buf.is_empty() {
                let used = self
                    .conn
                    .read_tls(&mut Cursor::new(&self.rx_buf))
                    .map_err(tls_err)?;
                if used == 0 {
                    break;
                }
                self.rx_buf.drain(..used);
                self.conn.process_new_packets().map_err(tls_err)?;
            }
        } else {
            self.conn.process_new_packets().map_err(tls_err)?;
        }

        let handshaking = self.conn.is_handshaking();
        let mut out = Vec::new();
        self.conn.write_tls(&mut out).map_err(tls_err)?;
        if !handshaking && self.msk.is_none() {
            self.derive_msk()?;
        }
        if !handshaking && !self.protected_success_sent {
            std::io::Write::write_all(&mut self.conn.writer(), &[0])
                .map_err(tls_err)?;
            self.conn.write_tls(&mut out).map_err(tls_err)?;
            self.protected_success_sent = true;
            self.awaiting_success_ack = true;
        }
        self.queue_tls_output(out);
        if self.tx_queue.is_empty() {
            return Ok(EapServerMethodAction::Respond(build_tls_message(&[])));
        }
        Ok(EapServerMethodAction::Respond(self.next_tx_fragment()))
    }
}

impl EapServerMethod for EapTlsServer {
    fn method_type(&self) -> u8 {
        TYPE_TLS
    }

    fn handle_response(
        &mut self,
        _identifier: u8,
        body: &[u8],
    ) -> Result<EapServerMethodAction, CoreError> {
        self.process_response(body)
    }

    fn msk(&self) -> Option<[u8; MSK_LEN]> {
        self.msk
    }
}
