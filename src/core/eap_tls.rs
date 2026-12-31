// SPDX-License-Identifier: Apache-2.0

//! EAP-TLS method (RFC 5216 framing, RFC 9190 TLS 1.3 key export).
//!
//! TLS runs directly over EAP: each EAP-TLS message carries a flags
//! octet, an optional 4-octet TLS message length (L bit), and raw TLS
//! records (fragmented per RFC 5216).  TLS 1.3 is required so the MSK
//! can be derived with the RFC 9190 exporter
//! (`EXPORTER_EAP_TLS_Key_Material`, context = EAP type 13).

use std::{io::Cursor, sync::Arc};

use rustls::{
    ClientConfig, ClientConnection, ProtocolVersion, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};

use crate::{
    CoreError, CoreErrorKind,
    config::EapConfig,
    eap::{EapMethod, MSK_LEN, TYPE_TLS},
};

/// EAP-TLS flags (RFC 5216 §2.1).
pub(crate) const EAP_TLS_FLAG_L: u8 = 0x80;
pub(crate) const EAP_TLS_FLAG_M: u8 = 0x40;
pub const EAP_TLS_FLAG_START: u8 = 0x20;

/// Build an EAP-TLS message body from TLS data.  Empty data produces
/// the one-octet ACK (flags = 0, no TLS data; RFC 5216 §2.1,
/// `eap_peer_tls_build_ack` in wpa_supplicant).
pub fn build_tls_message(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return vec![0];
    }
    let mut msg = Vec::with_capacity(1 + 4 + data.len());
    msg.push(EAP_TLS_FLAG_L);
    msg.extend_from_slice(&(data.len() as u32).to_be_bytes());
    msg.extend_from_slice(data);
    msg
}

/// Parse an EAP-TLS message body into (flags, TLS data).
pub fn parse_tls_message(body: &[u8]) -> Result<(u8, &[u8]), CoreError> {
    if body.is_empty() {
        return Ok((0, &[]));
    }
    let flags = body[0];
    let data = if flags & EAP_TLS_FLAG_L != 0 {
        if body.len() < 5 {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "EAP-TLS message with L bit but no length field",
            ));
        }
        &body[5..]
    } else {
        &body[1..]
    };
    Ok((flags, data))
}

/// Return the explicit rustls crypto provider used by EAP-TLS.
///
/// rustls deprecates the ring provider because it lacks post-quantum key
/// exchange, but shuli deliberately uses ring rather than aws-lc-rs.
#[expect(
    deprecated,
    reason = "rustls offers no non-deprecated ring-backed provider"
)]
pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    log::warn!(
        "EAP-TLS uses the rustls ring provider, which has no post-quantum key \
         exchange and uses NIST-deprecated or soon-to-be-deprecated classical \
         algorithms"
    );
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build a TLS 1.3-only client config with mutual TLS (client
/// certificate required, as EAP-TLS deployments expect).
pub(crate) fn client_config(
    ca_der: &[CertificateDer<'static>],
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ClientConfig>, CoreError> {
    let mut roots = RootCertStore::empty();
    for cert in ca_der {
        roots.add(cert.clone()).map_err(tls_err)?;
    }
    let config = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, key)
        .map_err(tls_err)?;
    Ok(Arc::new(config))
}

/// Parse a PEM certificate (first certificate in the file).
#[cfg(test)]
pub(crate) fn cert_from_pem(
    pem: &str,
) -> Result<CertificateDer<'static>, CoreError> {
    CertificateDer::from_pem_slice(pem.as_bytes()).map_err(tls_err)
}

/// Parse every certificate in a PEM file (certificate chains and CA
/// bundles).
pub(crate) fn certs_from_pem(
    pem: &str,
) -> Result<Vec<CertificateDer<'static>>, CoreError> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .map(|certificate| certificate.map_err(tls_err))
        .collect()
}

/// Parse a PEM private key.
pub(crate) fn key_from_pem(
    pem: &str,
) -> Result<PrivateKeyDer<'static>, CoreError> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(tls_err)
}

fn tls_err(e: impl std::fmt::Display) -> CoreError {
    CoreError::new(CoreErrorKind::HandshakeFailed, format!("EAP-TLS: {e}"))
}

/// Immutable EAP-TLS client configuration, parsed once from the
/// certificate/key files.
///
/// Building the underlying TLS client configuration reads and parses the
/// CA, client certificate and private key, which is expensive enough that
/// a client should not repeat it on every authentication attempt. The
/// parsed configuration can create any number of [`EapTlsMethod`]
/// instances (one per connection).
#[derive(Clone)]
pub struct EapTlsConfig {
    config: Arc<ClientConfig>,
    server_name: String,
}

impl EapTlsConfig {
    /// Read the PEM files named by `config` and build the rustls client
    /// configuration.
    pub fn from_config(config: &EapConfig) -> Result<Self, CoreError> {
        let read_pem = |path: &std::path::Path, what: &str| {
            std::fs::read_to_string(path).map_err(|e| {
                CoreError::new(
                    CoreErrorKind::InvalidConfig,
                    format!("read {what} {}: {e}", path.display()),
                )
            })
        };
        let ca_path = config.ca_cert.as_ref().ok_or_else(|| {
            CoreError::new(
                CoreErrorKind::InvalidConfig,
                "EAP: ca_cert required",
            )
        })?;
        let client_cert = config.client_cert.as_ref().ok_or_else(|| {
            CoreError::new(
                CoreErrorKind::InvalidConfig,
                "EAP-TLS: client_cert required",
            )
        })?;
        let client_key = config.client_key.as_ref().ok_or_else(|| {
            CoreError::new(
                CoreErrorKind::InvalidConfig,
                "EAP-TLS: client_key required",
            )
        })?;
        let server_name = config.server_name.as_deref().ok_or_else(|| {
            CoreError::new(
                CoreErrorKind::InvalidConfig,
                "EAP-TLS: server_name required",
            )
        })?;

        let ca = certs_from_pem(&read_pem(ca_path, "CA certificate")?)?;
        let cert =
            certs_from_pem(&read_pem(client_cert, "client certificate")?)?;
        let key = key_from_pem(&read_pem(client_key, "client key")?)?;
        let config = client_config(&ca, cert, key)?;
        Self::new(config, server_name)
    }

    /// Build a reusable configuration from PEM certificate and key
    /// strings instead of files on disk.
    pub fn from_pem(
        ca_pem: &str,
        client_cert_pem: &str,
        client_key_pem: &str,
        server_name: &str,
    ) -> Result<Self, CoreError> {
        let ca = certs_from_pem(ca_pem)?;
        let cert = certs_from_pem(client_cert_pem)?;
        let key = key_from_pem(client_key_pem)?;
        let config = client_config(&ca, cert, key)?;
        Self::new(config, server_name)
    }

    /// Build a reusable configuration from an already parsed TLS client
    /// configuration.
    pub(crate) fn new(
        config: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<Self, CoreError> {
        ServerName::try_from(server_name.to_string()).map_err(tls_err)?;
        Ok(Self {
            config,
            server_name: server_name.to_string(),
        })
    }

    /// Create a fresh method (TLS connection state) from this
    /// configuration.
    pub fn new_method(&self) -> Result<EapTlsMethod, CoreError> {
        EapTlsMethod::new(self.config.clone(), &self.server_name)
    }
}

/// The EAP-TLS method: drives a rustls client connection over EAP
/// fragments and exports the RFC 9190 MSK.
pub struct EapTlsMethod {
    conn: Option<ClientConnection>,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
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
    /// EAP-Session-Id derived from the completed TLS session.
    session_id: Option<Vec<u8>>,
    /// TLS 1.3 protected success indication (application data 0x00)
    /// received (RFC 9190 section 2.5).
    protected_success: bool,
}

impl EapTlsMethod {
    pub(crate) fn new(
        config: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<Self, CoreError> {
        let server_name =
            ServerName::try_from(server_name.to_string()).map_err(tls_err)?;
        Ok(Self {
            conn: None,
            config,
            server_name,
            rx_buf: Vec::new(),
            rx_fragments: Vec::new(),
            rx_expected_len: None,
            tx_queue: Vec::new(),
            tx_offset: 0,
            tx_total: 0,
            max_tls_fragment: 1200,
            msk: None,
            session_id: None,
            protected_success: false,
        })
    }

    /// Set the maximum TLS payload per EAP-TLS fragment (tests use a
    /// small value to exercise fragmentation).
    #[cfg(test)]
    pub(crate) fn set_max_fragment_len(&mut self, len: usize) {
        self.max_tls_fragment = len.max(1);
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

    /// Build the method from an [`EapConfig`] (certificate PEM files on
    /// disk).  Identity is handled by the [`EapPeer`](crate::eap::EapPeer).
    ///
    /// Prefer [`EapTlsConfig::from_config`] when the same configuration
    /// is used for more than one connection: this convenience method
    /// re-reads and re-parses the files on every call.
    pub fn from_config(config: &EapConfig) -> Result<Self, CoreError> {
        EapTlsConfig::from_config(config)?.new_method()
    }
}

impl EapMethod for EapTlsMethod {
    fn method_type(&self) -> u8 {
        TYPE_TLS
    }

    fn handle_request(
        &mut self,
        _identifier: u8,
        body: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let (flags, data) = parse_tls_message(body)?;

        // The Start flag creates the TLS connection and answers with
        // the ClientHello.
        if flags & EAP_TLS_FLAG_START != 0 && self.conn.is_none() {
            self.conn = Some(
                ClientConnection::new(
                    self.config.clone(),
                    self.server_name.clone(),
                )
                .map_err(tls_err)?,
            );
        }
        let Some(conn) = self.conn.as_mut() else {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "EAP-TLS data received before Start",
            ));
        };

        // A pure ACK (flags 0, no data) asks for the next fragment of
        // the TLS message we are sending.
        let ack = flags == 0 && data.is_empty();
        if ack {
            return Ok(self.next_tx_fragment());
        }

        // RFC 5216 receive-side fragmentation: a message with the M
        // bit (or one whose L bit announced a longer total) is
        // acknowledged with an empty EAP-TLS response and only fed to
        // TLS once all fragments arrived.
        if flags & EAP_TLS_FLAG_L != 0 {
            if body.len() < 5 {
                self.rx_fragments.clear();
                self.rx_expected_len = None;
                return Err(CoreError::new(
                    CoreErrorKind::HandshakeFailed,
                    "EAP-TLS message with L bit but no length field",
                ));
            }
            let len =
                u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
            if len > 65_535 {
                self.rx_fragments.clear();
                self.rx_expected_len = None;
                return Err(CoreError::new(
                    CoreErrorKind::HandshakeFailed,
                    "EAP-TLS message length exceeds the reassembly limit",
                ));
            }
            if let Some(expected) = self.rx_expected_len
                && expected as usize != len
            {
                self.rx_fragments.clear();
                self.rx_expected_len = None;
                return Err(CoreError::new(
                    CoreErrorKind::HandshakeFailed,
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
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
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
                return Err(CoreError::new(
                    CoreErrorKind::HandshakeFailed,
                    "short EAP-TLS message did not reach its announced                      length",
                ));
            }
            // ACK this fragment; the rest of the message is coming.
            return Ok(build_tls_message(&[]));
        }
        self.rx_expected_len = None;
        if !self.rx_fragments.is_empty() {
            self.rx_buf.append(&mut self.rx_fragments);
            while !self.rx_buf.is_empty() {
                let used = conn
                    .read_tls(&mut Cursor::new(&self.rx_buf))
                    .map_err(tls_err)?;
                if used == 0 {
                    break;
                }
                self.rx_buf.drain(..used);
                // rustls requires process_new_packets() after every
                // successful read_tls() and before the next read: its
                // deframer buffer is bounded (MAX_WIRE_SIZE), so a
                // multi-record flight read in one go would otherwise
                // fail with "message buffer full".
                conn.process_new_packets().map_err(tls_err)?;
                // RFC 9190 section 2.5: TLS 1.3 sends a one-octet
                // protected success indication as application data.
                let mut plain = Vec::new();
                let mut reader = conn.reader();
                loop {
                    let mut buf = [0u8; 64];
                    match std::io::Read::read(&mut reader, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => plain.extend_from_slice(&buf[..n]),
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock =>
                        {
                            break;
                        }
                        Err(e) => return Err(tls_err(e)),
                    }
                }
                if plain == [0] {
                    log::debug!(
                        "received TLS 1.3 protected success indication"
                    );
                    self.protected_success = true;
                }
            }
        }

        // Collect the TLS records the connection wants to send.
        let mut out = Vec::new();
        conn.write_tls(&mut out).map_err(tls_err)?;

        // RFC 9190 §5.1: MSK = first 64 octets of
        // TLS-Exporter("EXPORTER_EAP_TLS_Key_Material", context =
        // EAP-Type, 128).
        if !conn.is_handshaking() {
            if self.msk.is_none() {
                let mut km = [0u8; MSK_LEN * 2];
                let km = conn
                    .export_keying_material(
                        &mut km,
                        b"EXPORTER_EAP_TLS_Key_Material",
                        Some(&[TYPE_TLS]),
                    )
                    .map_err(tls_err)?;
                let mut msk = [0u8; MSK_LEN];
                msk.copy_from_slice(&km[..MSK_LEN]);
                self.msk = Some(msk);
            }

            if self.session_id.is_none() {
                // RFC 9190 section 2.5:
                // Session-Id = EAP-Type || TLS-Exporter(
                //     "EXPORTER_EAP_TLS_Method-Id", Type-Code, 64).
                let mut method_id = [0u8; 64];
                let method_id = conn
                    .export_keying_material(
                        &mut method_id,
                        b"EXPORTER_EAP_TLS_Method-Id",
                        Some(&[TYPE_TLS]),
                    )
                    .map_err(tls_err)?;
                let mut session_id = Vec::with_capacity(1 + method_id.len());
                session_id.push(TYPE_TLS);
                session_id.extend_from_slice(method_id);
                self.session_id = Some(session_id);
            }
        }

        self.queue_tls_output(out);
        Ok(self.next_tx_fragment())
    }

    fn msk(&self) -> Option<[u8; MSK_LEN]> {
        self.msk
    }

    fn session_id(&self) -> Option<Vec<u8>> {
        self.session_id.clone()
    }

    fn success_indication_received(&self) -> bool {
        match self.conn.as_ref().and_then(|conn| conn.protocol_version()) {
            Some(ProtocolVersion::TLSv1_3) => self.protected_success,
            _ => true,
        }
    }
}
