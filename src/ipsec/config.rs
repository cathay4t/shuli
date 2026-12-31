// SPDX-License-Identifier: Apache-2.0

//! Public configuration types.
//!
//! Configuration uses `local` and `remote` endpoints throughout.  IKE
//! initiator/responder roles are protocol properties and are not part of
//! the configuration schema.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use zeroize::Zeroizing;

use crate::{error::IpsecError, identity::IpsecIdentity};

/// Network topology of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub enum IpsecTopology {
    /// One local endpoint and one remote endpoint.
    #[default]
    PointToPoint,
    /// A statically configured mesh of peers.
    AdHoc,
    /// Gateway-to-gateway tunnel between protected subnets.
    SiteToSite,
}

impl fmt::Display for IpsecTopology {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PointToPoint => f.write_str("point-to-point"),
            Self::AdHoc => f.write_str("ad-hoc"),
            Self::SiteToSite => f.write_str("site-to-site"),
        }
    }
}

/// Child SA packet mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub enum IpsecChildMode {
    /// ESP transport mode (host-to-host only).
    Transport,
    /// ESP tunnel mode, normally used with an XFRM interface.
    #[default]
    Tunnel,
}

/// IKE encryption transforms supported by this implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub enum EncryptionAlgorithm {
    AesCbc128,
    AesCbc192,
    AesCbc256,
    AesGcm16_128,
    AesGcm16_256,
}

impl EncryptionAlgorithm {
    /// IKEv2 transform ID (RFC 7296 and the IANA registry).
    pub fn transform_id(self) -> u16 {
        match self {
            Self::AesCbc128 | Self::AesCbc192 | Self::AesCbc256 => 12,
            Self::AesGcm16_128 | Self::AesGcm16_256 => 20,
        }
    }

    /// Encryption key length in octets.
    pub fn key_len(self) -> usize {
        match self {
            Self::AesCbc128 | Self::AesGcm16_128 => 16,
            Self::AesCbc192 => 24,
            Self::AesCbc256 | Self::AesGcm16_256 => 32,
        }
    }

    /// Key length attribute for transforms that carry one.
    pub fn key_len_bits(self) -> Option<u16> {
        match self {
            Self::AesCbc128 | Self::AesGcm16_128 => Some(128),
            Self::AesCbc192 => Some(192),
            Self::AesCbc256 | Self::AesGcm16_256 => Some(256),
        }
    }

    /// Whether this is a combined-mode (AEAD) cipher.
    pub fn is_aead(self) -> bool {
        matches!(self, Self::AesGcm16_128 | Self::AesGcm16_256)
    }

    /// Size in octets of the explicit IV/nonce prefix carried in the SK
    /// payload.
    pub fn iv_len(self) -> usize {
        if self.is_aead() { 8 } else { 16 }
    }

    /// AES-GCM salt length appended to the encryption key in SK_e.
    pub fn salt_len(self) -> usize {
        if self.is_aead() { 4 } else { 0 }
    }

    /// Size in octets of the padding block.
    pub fn block_len(self) -> usize {
        16
    }
}

/// PRF transforms supported by this implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub enum PrfAlgorithm {
    HmacSha1,
    HmacSha2_256,
}

impl PrfAlgorithm {
    pub fn transform_id(self) -> u16 {
        match self {
            Self::HmacSha1 => 2,
            Self::HmacSha2_256 => 5,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::HmacSha1 => 20,
            Self::HmacSha2_256 => 32,
        }
    }
}

/// Integrity transforms supported by this implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub enum IntegrityAlgorithm {
    None,
    HmacSha1_96,
    HmacSha2_256_128,
}

impl IntegrityAlgorithm {
    pub fn transform_id(self) -> u16 {
        match self {
            Self::None => 0,
            Self::HmacSha1_96 => 2,
            Self::HmacSha2_256_128 => 12,
        }
    }

    /// Length of the truncated ICV in octets.
    pub fn output_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::HmacSha1_96 => 12,
            Self::HmacSha2_256_128 => 16,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::HmacSha1_96 => 20,
            Self::HmacSha2_256_128 => 32,
        }
    }
}

/// Diffie-Hellman groups supported by this implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub enum DhGroup {
    None,
    Modp2048,
    Ecp256,
    Ecp384,
    X25519,
}

impl DhGroup {
    pub fn transform_id(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Modp2048 => 14,
            Self::Ecp256 => 19,
            Self::Ecp384 => 20,
            Self::X25519 => 31,
        }
    }

    pub fn from_transform_id(id: u16) -> Option<Self> {
        match id {
            0 => Some(Self::None),
            14 => Some(Self::Modp2048),
            19 => Some(Self::Ecp256),
            20 => Some(Self::Ecp384),
            31 => Some(Self::X25519),
            _ => None,
        }
    }
}

/// One complete IKE proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IkeProposal {
    pub encryption: EncryptionAlgorithm,
    pub prf: PrfAlgorithm,
    pub integrity: IntegrityAlgorithm,
    pub dh: DhGroup,
}

impl IkeProposal {
    /// Create one IKE proposal from its required transforms.
    pub fn new(
        encryption: EncryptionAlgorithm,
        prf: PrfAlgorithm,
        integrity: IntegrityAlgorithm,
        dh: DhGroup,
    ) -> Self {
        Self {
            encryption,
            prf,
            integrity,
            dh,
        }
    }

    pub fn with_encryption(mut self, encryption: EncryptionAlgorithm) -> Self {
        self.encryption = encryption;
        self
    }

    pub fn with_prf(mut self, prf: PrfAlgorithm) -> Self {
        self.prf = prf;
        self
    }

    pub fn with_integrity(mut self, integrity: IntegrityAlgorithm) -> Self {
        self.integrity = integrity;
        self
    }

    pub fn with_dh(mut self, dh: DhGroup) -> Self {
        self.dh = dh;
        self
    }

    /// Whether the transform combination is valid: AEAD ciphers carry
    /// their own integrity protection while other ciphers require an
    /// integrity transform (RFC 7296 section 3.3.3).
    pub fn is_valid(&self) -> bool {
        self.encryption.is_aead()
            == (self.integrity == IntegrityAlgorithm::None)
    }
}

/// One complete ESP proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct ChildProposal {
    pub encryption: EncryptionAlgorithm,
    pub integrity: IntegrityAlgorithm,
    /// Extended sequence numbers.
    pub esn: bool,
    /// Optional PFS group for CREATE_CHILD_SA rekey.
    pub dh: DhGroup,
}

impl ChildProposal {
    /// Create one ESP proposal from its required transforms.
    pub fn new(
        encryption: EncryptionAlgorithm,
        integrity: IntegrityAlgorithm,
        esn: bool,
        dh: DhGroup,
    ) -> Self {
        Self {
            encryption,
            integrity,
            esn,
            dh,
        }
    }

    pub fn with_encryption(mut self, encryption: EncryptionAlgorithm) -> Self {
        self.encryption = encryption;
        self
    }

    pub fn with_integrity(mut self, integrity: IntegrityAlgorithm) -> Self {
        self.integrity = integrity;
        self
    }

    pub fn with_esn(mut self, esn: bool) -> Self {
        self.esn = esn;
        self
    }

    pub fn with_dh(mut self, dh: DhGroup) -> Self {
        self.dh = dh;
        self
    }

    /// Whether the transform combination is valid: AEAD ciphers carry
    /// their own integrity protection while other ciphers require an
    /// integrity transform (RFC 7296 section 3.3.3).
    pub fn is_valid(&self) -> bool {
        self.encryption.is_aead()
            == (self.integrity == IntegrityAlgorithm::None)
    }
}

/// The proposal list used while negotiating one protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct ProposalSet<T> {
    pub proposals: Vec<T>,
}

impl<T> ProposalSet<T> {
    pub fn new(proposals: Vec<T>) -> Self {
        Self { proposals }
    }

    pub fn with_proposals(mut self, proposals: Vec<T>) -> Self {
        self.proposals = proposals;
        self
    }
}

impl<T: Copy> From<&[T]> for ProposalSet<T> {
    fn from(value: &[T]) -> Self {
        Self {
            proposals: value.to_vec(),
        }
    }
}

/// IKE SA negotiation and lifetime settings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecIkeConfig {
    pub proposals: ProposalSet<IkeProposal>,
    pub lifetime: Duration,
}

impl IpsecIkeConfig {
    /// Create an IKE configuration with explicit proposals and lifetime.
    pub fn new(
        proposals: ProposalSet<IkeProposal>,
        lifetime: Duration,
    ) -> Self {
        Self {
            proposals,
            lifetime,
        }
    }

    pub fn with_proposals(
        mut self,
        proposals: ProposalSet<IkeProposal>,
    ) -> Self {
        self.proposals = proposals;
        self
    }

    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }
}

impl Default for IpsecIkeConfig {
    fn default() -> Self {
        Self {
            proposals: ProposalSet::new(vec![
                IkeProposal {
                    encryption: EncryptionAlgorithm::AesGcm16_256,
                    prf: PrfAlgorithm::HmacSha2_256,
                    integrity: IntegrityAlgorithm::None,
                    dh: DhGroup::Ecp256,
                },
                IkeProposal {
                    encryption: EncryptionAlgorithm::AesGcm16_128,
                    prf: PrfAlgorithm::HmacSha2_256,
                    integrity: IntegrityAlgorithm::None,
                    dh: DhGroup::X25519,
                },
                IkeProposal {
                    encryption: EncryptionAlgorithm::AesCbc256,
                    prf: PrfAlgorithm::HmacSha2_256,
                    integrity: IntegrityAlgorithm::HmacSha2_256_128,
                    dh: DhGroup::Modp2048,
                },
                IkeProposal {
                    encryption: EncryptionAlgorithm::AesCbc128,
                    prf: PrfAlgorithm::HmacSha2_256,
                    integrity: IntegrityAlgorithm::HmacSha2_256_128,
                    dh: DhGroup::Ecp256,
                },
            ]),
            lifetime: Duration::from_secs(8 * 60 * 60),
        }
    }
}

/// Child SA negotiation and lifetime settings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecChildConfig {
    pub proposals: ProposalSet<ChildProposal>,
    pub mode: IpsecChildMode,
    pub lifetime: Duration,
    /// Replay window size in packets.
    pub replay_window: u32,
}

impl IpsecChildConfig {
    /// Create a Child SA configuration with explicit proposals, mode,
    /// lifetime, and replay window.
    pub fn new(
        proposals: ProposalSet<ChildProposal>,
        mode: IpsecChildMode,
        lifetime: Duration,
        replay_window: u32,
    ) -> Self {
        Self {
            proposals,
            mode,
            lifetime,
            replay_window,
        }
    }

    pub fn with_proposals(
        mut self,
        proposals: ProposalSet<ChildProposal>,
    ) -> Self {
        self.proposals = proposals;
        self
    }

    pub fn with_mode(mut self, mode: IpsecChildMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    pub fn with_replay_window(mut self, replay_window: u32) -> Self {
        self.replay_window = replay_window;
        self
    }
}

impl Default for IpsecChildConfig {
    fn default() -> Self {
        Self {
            proposals: ProposalSet::new(vec![
                ChildProposal {
                    encryption: EncryptionAlgorithm::AesGcm16_256,
                    integrity: IntegrityAlgorithm::None,
                    esn: false,
                    dh: DhGroup::Ecp256,
                },
                ChildProposal {
                    encryption: EncryptionAlgorithm::AesGcm16_128,
                    integrity: IntegrityAlgorithm::None,
                    esn: false,
                    dh: DhGroup::X25519,
                },
                ChildProposal {
                    encryption: EncryptionAlgorithm::AesCbc256,
                    integrity: IntegrityAlgorithm::HmacSha2_256_128,
                    esn: false,
                    dh: DhGroup::Modp2048,
                },
                ChildProposal {
                    encryption: EncryptionAlgorithm::AesCbc128,
                    integrity: IntegrityAlgorithm::HmacSha2_256_128,
                    esn: true,
                    dh: DhGroup::Ecp256,
                },
            ]),
            mode: IpsecChildMode::Tunnel,
            lifetime: Duration::from_secs(60 * 60),
            replay_window: 512,
        }
    }
}

/// Rekey timers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecRekeyConfig {
    /// Start IKE SA rekey after this fraction of the negotiated
    /// lifetime has elapsed, in percent.
    pub ike_margin_percent: u8,
    /// Start Child SA rekey after this fraction of the negotiated
    /// lifetime has elapsed, in percent.
    pub child_margin_percent: u8,
    /// Delay between installing a replacement Child SA and removing the
    /// old one.
    pub grace: Duration,
}

impl IpsecRekeyConfig {
    /// Create rekey timers with explicit margins and grace period.
    pub fn new(
        ike_margin_percent: u8,
        child_margin_percent: u8,
        grace: Duration,
    ) -> Self {
        Self {
            ike_margin_percent,
            child_margin_percent,
            grace,
        }
    }

    pub fn with_ike_margin_percent(mut self, percent: u8) -> Self {
        self.ike_margin_percent = percent;
        self
    }

    pub fn with_child_margin_percent(mut self, percent: u8) -> Self {
        self.child_margin_percent = percent;
        self
    }

    pub fn with_grace(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }
}

impl Default for IpsecRekeyConfig {
    fn default() -> Self {
        Self {
            ike_margin_percent: 90,
            child_margin_percent: 90,
            grace: Duration::from_secs(10),
        }
    }
}

/// Dead Peer Detection settings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecDpdConfig {
    /// Idle interval between liveness checks.
    pub interval: Duration,
    /// Time to wait for the response.
    pub timeout: Duration,
    /// Number of failed checks before the SA is declared dead.
    pub retries: u8,
    /// Whether DPD is enabled at all.
    pub enabled: bool,
}

impl IpsecDpdConfig {
    /// Create DPD settings with explicit timers and retry budget.
    pub fn new(
        interval: Duration,
        timeout: Duration,
        retries: u8,
        enabled: bool,
    ) -> Self {
        Self {
            interval,
            timeout,
            retries,
            enabled,
        }
    }

    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_retries(mut self, retries: u8) -> Self {
        self.retries = retries;
        self
    }

    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

impl Default for IpsecDpdConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(10),
            retries: 3,
            enabled: true,
        }
    }
}

/// XFRM interface and state settings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct XfrmConfig {
    /// Explicit XFRM interface name.  When absent, a stable name is
    /// derived from the connection name.
    pub interface: Option<String>,
    /// Explicit `if_id`.  When absent, an unused value is allocated.
    pub if_id: Option<u32>,
    /// Explicit `reqid`.  When absent, an unused value is allocated.
    pub reqid: Option<u32>,
    /// Policy priority.
    pub priority: u32,
    /// Optional XFRM mark value and mask.
    pub mark: Option<u32>,
    pub mark_mask: u32,
    /// Underlay interface used as the XFRM link base.
    pub underlay_interface: Option<String>,
    /// Whether to use ESN on the installed SAs.
    pub esn: bool,
}

impl XfrmConfig {
    /// Create an XFRM configuration with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_interface(
        mut self,
        interface: impl Into<Option<String>>,
    ) -> Self {
        self.interface = interface.into();
        self
    }

    pub fn with_if_id(mut self, if_id: impl Into<Option<u32>>) -> Self {
        self.if_id = if_id.into();
        self
    }

    pub fn with_reqid(mut self, reqid: impl Into<Option<u32>>) -> Self {
        self.reqid = reqid.into();
        self
    }

    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }

    pub fn with_mark(mut self, mark: impl Into<Option<u32>>) -> Self {
        self.mark = mark.into();
        self
    }

    pub fn with_mark_mask(mut self, mark_mask: u32) -> Self {
        self.mark_mask = mark_mask;
        self
    }

    pub fn with_underlay_interface(
        mut self,
        interface: impl Into<Option<String>>,
    ) -> Self {
        self.underlay_interface = interface.into();
        self
    }

    pub fn with_esn(mut self, esn: bool) -> Self {
        self.esn = esn;
        self
    }
}

/// Authentication material for one peer.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub enum IpsecAuthConfig {
    /// Pre-shared key, used with RFC 7296 PSK authentication.
    Psk(IpsecSecret),
    /// X.509 certificate authentication.
    Certificate(IpsecCertificateConfig),
    /// EAP-TLS client authentication.
    EapTls(IpsecEapTlsConfig),
}

impl fmt::Debug for IpsecAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Psk(_) => f.write_str("Psk(<redacted>)"),
            Self::Certificate(config) => {
                f.debug_tuple("Certificate").field(config).finish()
            }
            Self::EapTls(config) => {
                f.debug_tuple("EapTls").field(config).finish()
            }
        }
    }
}

/// X.509 credentials, encoded as PEM or DER.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecCertificateConfig {
    /// Trust anchors used to validate the peer certificate.
    pub ca_certificates: Vec<Vec<u8>>,
    /// Local certificate chain, leaf first.
    pub certificates: Vec<Vec<u8>>,
    /// Local PKCS#8 or SEC1 private key.
    pub private_key: IpsecSecret,
    /// Optional list of CA distinguished names acceptable to the peer.
    pub certificate_requests: Vec<Vec<u8>>,
}

impl fmt::Debug for IpsecCertificateConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpsecCertificateConfig")
            .field("ca_certificates", &self.ca_certificates.len())
            .field("certificates", &self.certificates.len())
            .field("private_key", &"<redacted>")
            .field("certificate_requests", &self.certificate_requests.len())
            .finish()
    }
}

impl IpsecCertificateConfig {
    pub fn new(
        ca_certificates: Vec<Vec<u8>>,
        certificates: Vec<Vec<u8>>,
        private_key: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            ca_certificates,
            certificates,
            private_key: IpsecSecret::new(private_key),
            certificate_requests: Vec::new(),
        }
    }

    pub fn with_ca_certificates(mut self, certs: Vec<Vec<u8>>) -> Self {
        self.ca_certificates = certs;
        self
    }

    pub fn with_certificates(mut self, certs: Vec<Vec<u8>>) -> Self {
        self.certificates = certs;
        self
    }

    pub fn with_private_key(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.private_key = IpsecSecret::new(key);
        self
    }

    pub fn with_certificate_requests(mut self, requests: Vec<Vec<u8>>) -> Self {
        self.certificate_requests = requests;
        self
    }
}

/// EAP-TLS client configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecEapTlsConfig {
    /// Outer EAP identity.
    pub identity: String,
    /// PEM CA certificate used to validate the EAP server.
    pub ca_cert: Option<PathBuf>,
    /// PEM client certificate.
    pub client_cert: Option<PathBuf>,
    /// PEM client private key.
    pub client_key: Option<PathBuf>,
    /// TLS server name used for certificate validation.
    pub server_name: Option<String>,
}

impl IpsecEapTlsConfig {
    /// Create an EAP-TLS configuration with the outer identity.
    pub fn new(identity: impl Into<String>) -> Self {
        Self {
            identity: identity.into(),
            ..Self::default()
        }
    }

    pub fn with_ca_cert(mut self, path: impl Into<Option<PathBuf>>) -> Self {
        self.ca_cert = path.into();
        self
    }

    pub fn with_client_cert(
        mut self,
        path: impl Into<Option<PathBuf>>,
    ) -> Self {
        self.client_cert = path.into();
        self
    }

    pub fn with_client_key(mut self, path: impl Into<Option<PathBuf>>) -> Self {
        self.client_key = path.into();
        self
    }

    pub fn with_server_name(mut self, name: impl Into<Option<String>>) -> Self {
        self.server_name = name.into();
        self
    }

    /// Validate required EAP-TLS fields.
    pub fn validate(&self) -> Result<(), IpsecError> {
        if self.identity.is_empty() {
            return Err(IpsecError::config("EAP-TLS identity is required"));
        }
        for (field, value) in [
            ("ca_cert", &self.ca_cert),
            ("client_cert", &self.client_cert),
            ("client_key", &self.client_key),
        ] {
            if value.is_none() {
                return Err(IpsecError::config(format!(
                    "EAP-TLS {field} is required"
                )));
            }
        }
        if self.server_name.as_deref().is_none_or(str::is_empty) {
            return Err(IpsecError::config("EAP-TLS server_name is required"));
        }
        Ok(())
    }

    /// Convert to the transport-neutral EAP core configuration.
    pub fn to_core(&self) -> shuli_core::EapConfig {
        let mut config = shuli_core::EapConfig::default();
        config.identity = self.identity.clone();
        config.ca_cert = self.ca_cert.clone();
        config.client_cert = self.client_cert.clone();
        config.client_key = self.client_key.clone();
        config.server_name = self.server_name.clone();
        config
    }
}

impl From<&IpsecEapTlsConfig> for shuli_core::EapConfig {
    fn from(value: &IpsecEapTlsConfig) -> Self {
        value.to_core()
    }
}

/// Local endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecLocalConfig {
    /// Local underlay address.  When absent, the kernel selects the
    /// source address for the outgoing IKE socket.
    pub address: Option<IpAddr>,
    /// Underlay interface reference.
    pub interface: Option<String>,
    /// IKE identity.
    pub identity: IpsecIdentity,
    /// Local UDP port.  Defaults to 500.
    pub port: u16,
    /// Enable NAT-T (UDP 4500 encapsulation) when the peer supports it.
    pub nat_t: bool,
    /// Request an inner address through the IKEv2 Configuration
    /// Payload (road-warrior mode).
    pub request_inner_address: bool,
    /// Request DNS servers through the Configuration Payload.
    pub request_dns: bool,
}

impl IpsecLocalConfig {
    /// Create a local endpoint configuration with the given IKE identity.
    pub fn new(identity: IpsecIdentity) -> Self {
        Self {
            identity,
            ..Self::default()
        }
    }

    pub fn with_address(mut self, address: impl Into<Option<IpAddr>>) -> Self {
        self.address = address.into();
        self
    }

    pub fn with_interface(
        mut self,
        interface: impl Into<Option<String>>,
    ) -> Self {
        self.interface = interface.into();
        self
    }

    pub fn with_identity(mut self, identity: IpsecIdentity) -> Self {
        self.identity = identity;
        self
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    pub fn with_nat_t(mut self, enabled: bool) -> Self {
        self.nat_t = enabled;
        self
    }

    pub fn with_request_inner_address(mut self, enabled: bool) -> Self {
        self.request_inner_address = enabled;
        self
    }

    pub fn with_request_dns(mut self, enabled: bool) -> Self {
        self.request_dns = enabled;
        self
    }
}

impl Default for IpsecLocalConfig {
    fn default() -> Self {
        Self {
            address: None,
            interface: None,
            identity: IpsecIdentity::Fqdn("localhost".to_string()),
            port: 500,
            nat_t: true,
            request_inner_address: false,
            request_dns: false,
        }
    }
}

/// Remote endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecRemoteConfig {
    /// Remote underlay address.  `None` for a responder that learns the
    /// address from the peer identity, or for a peer that only
    /// initiates.
    pub address: Option<IpAddr>,
    /// Remote IKE identity.
    pub identity: IpsecIdentity,
    /// Remote UDP port.  Defaults to 500.
    pub port: u16,
}

impl IpsecRemoteConfig {
    /// Create a remote endpoint configuration with the given IKE identity.
    pub fn new(identity: IpsecIdentity) -> Self {
        Self {
            identity,
            ..Self::default()
        }
    }

    pub fn with_address(mut self, address: impl Into<Option<IpAddr>>) -> Self {
        self.address = address.into();
        self
    }

    pub fn with_identity(mut self, identity: IpsecIdentity) -> Self {
        self.identity = identity;
        self
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }
}

impl Default for IpsecRemoteConfig {
    fn default() -> Self {
        Self {
            address: None,
            identity: IpsecIdentity::Fqdn("remote.example.org".to_string()),
            port: 500,
        }
    }
}

/// One peer in a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecPeerConfig {
    pub remote: IpsecRemoteConfig,
    pub selectors: IpsecTrafficSelectorPair,
    pub auth: IpsecAuthConfig,
}

impl IpsecPeerConfig {
    /// Create one peer configuration.
    pub fn new(
        remote: IpsecRemoteConfig,
        selectors: IpsecTrafficSelectorPair,
        auth: IpsecAuthConfig,
    ) -> Self {
        Self {
            remote,
            selectors,
            auth,
        }
    }

    pub fn with_remote(mut self, remote: IpsecRemoteConfig) -> Self {
        self.remote = remote;
        self
    }

    pub fn with_selectors(
        mut self,
        selectors: IpsecTrafficSelectorPair,
    ) -> Self {
        self.selectors = selectors;
        self
    }

    pub fn with_auth(mut self, auth: IpsecAuthConfig) -> Self {
        self.auth = auth;
        self
    }
}

/// A pair of local and remote traffic selectors.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecTrafficSelectorPair {
    pub local: Vec<IpsecTrafficSelector>,
    pub remote: Vec<IpsecTrafficSelector>,
}

impl IpsecTrafficSelectorPair {
    pub fn new(
        local: Vec<IpsecTrafficSelector>,
        remote: Vec<IpsecTrafficSelector>,
    ) -> Self {
        Self { local, remote }
    }

    pub fn with_local(mut self, local: Vec<IpsecTrafficSelector>) -> Self {
        self.local = local;
        self
    }

    pub fn with_remote(mut self, remote: Vec<IpsecTrafficSelector>) -> Self {
        self.remote = remote;
        self
    }

    /// Host-to-host selector pair for `local` and `remote`.
    pub fn hosts(local: IpAddr, remote: IpAddr) -> Self {
        Self {
            local: vec![IpsecTrafficSelector::host(local)],
            remote: vec![IpsecTrafficSelector::host(remote)],
        }
    }

    pub(crate) fn validate(&self) -> Result<(), IpsecError> {
        if self.local.is_empty() || self.remote.is_empty() {
            return Err(IpsecError::config(
                "traffic selectors must contain at least one local and one \
                 remote prefix",
            ));
        }
        for selector in self.local.iter().chain(self.remote.iter()) {
            selector.validate()?;
        }
        let local_family = self.local[0].start;
        if self
            .local
            .iter()
            .any(|s| s.family() != family(local_family))
        {
            return Err(IpsecError::config(
                "local traffic selectors mix address families",
            ));
        }
        if self
            .remote
            .iter()
            .any(|s| s.family() != family(local_family))
        {
            return Err(IpsecError::config(
                "local and remote traffic selectors must use the same address \
                 family",
            ));
        }
        Ok(())
    }
}

fn family(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 4 } else { 6 }
}

/// One IKEv2 traffic selector (RFC 7296 section 3.13.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecTrafficSelector {
    pub start: IpAddr,
    pub end: IpAddr,
    pub protocol: u8,
    pub start_port: u16,
    pub end_port: u16,
}

impl IpsecTrafficSelector {
    /// Create a traffic selector with explicit bounds and protocol.
    pub fn new(
        start: IpAddr,
        end: IpAddr,
        protocol: u8,
        start_port: u16,
        end_port: u16,
    ) -> Self {
        Self {
            start,
            end,
            protocol,
            start_port,
            end_port,
        }
    }

    pub fn with_start(mut self, start: IpAddr) -> Self {
        self.start = start;
        self
    }

    pub fn with_end(mut self, end: IpAddr) -> Self {
        self.end = end;
        self
    }

    pub fn with_protocol(mut self, protocol: u8) -> Self {
        self.protocol = protocol;
        self
    }

    pub fn with_ports(mut self, start_port: u16, end_port: u16) -> Self {
        self.start_port = start_port;
        self.end_port = end_port;
        self
    }

    /// A single host with any protocol and port.
    pub fn host(address: IpAddr) -> Self {
        Self {
            start: address,
            end: address,
            protocol: 0,
            start_port: 0,
            end_port: u16::MAX,
        }
    }

    /// A subnet with any protocol and port.
    pub fn net(network: IpsecIpNet) -> Self {
        Self {
            start: network.first(),
            end: network.last(),
            protocol: 0,
            start_port: 0,
            end_port: u16::MAX,
        }
    }

    pub fn family(&self) -> u8 {
        family(self.start)
    }

    fn validate(&self) -> Result<(), IpsecError> {
        if family(self.start) != family(self.end) {
            return Err(IpsecError::config(
                "traffic selector start and end use different address families",
            ));
        }
        if self.start > self.end {
            return Err(IpsecError::config(
                "traffic selector start is greater than its end",
            ));
        }
        if self.start_port > self.end_port {
            return Err(IpsecError::config(
                "traffic selector start port is greater than its end port",
            ));
        }
        Ok(())
    }

    /// Whether `address` falls inside this selector.
    pub fn contains(&self, address: IpAddr) -> bool {
        family(address) == family(self.start)
            && address >= self.start
            && address <= self.end
    }

    /// Intersect two selectors, if their protocol/port ranges overlap.
    ///
    /// Traffic selector protocol 0 means any protocol (RFC 7296 section
    /// 3.13.1), so it intersects any peer protocol.
    pub fn intersection(&self, other: &Self) -> Option<Self> {
        if self.family() != other.family() {
            return None;
        }
        let protocol = match (self.protocol, other.protocol) {
            (0, 0) => 0,
            (0, protocol) | (protocol, 0) => protocol,
            (left, right) if left == right => left,
            _ => return None,
        };
        let start = self.start.max(other.start);
        let end = self.end.min(other.end);
        if start > end {
            return None;
        }
        let start_port = self.start_port.max(other.start_port);
        let end_port = self.end_port.min(other.end_port);
        if start_port > end_port {
            return None;
        }
        Some(Self {
            start,
            end,
            protocol,
            start_port,
            end_port,
        })
    }

    /// Whether `self` is fully contained in `other`.
    ///
    /// A selector with protocol 0 is broader than one restricted to a
    /// specific protocol, so it is not a subset of the latter.
    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.family() == other.family()
            && (other.protocol == 0 || self.protocol == other.protocol)
            && self.start >= other.start
            && self.end <= other.end
            && self.start_port >= other.start_port
            && self.end_port <= other.end_port
    }
}

/// An IP address with a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct IpsecIpNet {
    address: IpAddr,
    prefix_len: u8,
}

impl IpsecIpNet {
    pub fn new(address: IpAddr, prefix_len: u8) -> Result<Self, IpsecError> {
        let max = if address.is_ipv4() { 32 } else { 128 };
        if prefix_len > max {
            return Err(IpsecError::config(format!(
                "prefix length {prefix_len} is invalid for {address}"
            )));
        }
        Ok(Self {
            address,
            prefix_len,
        })
    }

    /// Network address.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// Prefix length in bits.
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn first(&self) -> IpAddr {
        match self.address {
            IpAddr::V4(address) => {
                let value = if self.prefix_len == 0 {
                    0
                } else {
                    u32::from(address) & (!0u32 << (32 - self.prefix_len))
                };
                IpAddr::V4(Ipv4Addr::from(value))
            }
            IpAddr::V6(address) => {
                let value = if self.prefix_len == 0 {
                    0
                } else {
                    u128::from(address) & (!0u128 << (128 - self.prefix_len))
                };
                IpAddr::V6(Ipv6Addr::from(value))
            }
        }
    }

    pub fn last(&self) -> IpAddr {
        match self.address {
            IpAddr::V4(address) => {
                let host = if self.prefix_len == 0 {
                    u32::MAX
                } else {
                    (1u32 << (32 - self.prefix_len)) - 1
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(address) | host))
            }
            IpAddr::V6(address) => {
                let host = if self.prefix_len == 0 {
                    u128::MAX
                } else {
                    (1u128 << (128 - self.prefix_len)) - 1
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(address) | host))
            }
        }
    }
}

impl fmt::Display for IpsecIpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix_len)
    }
}

impl FromStr for IpsecIpNet {
    type Err = IpsecError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value.split_once('/').ok_or_else(|| {
            IpsecError::config(format!("invalid prefix {value}"))
        })?;
        let address = address.parse().map_err(|_| {
            IpsecError::config(format!("invalid address {address}"))
        })?;
        let prefix_len = prefix.parse().map_err(|_| {
            IpsecError::config(format!("invalid prefix length {prefix}"))
        })?;
        Self::new(address, prefix_len)
    }
}

impl From<IpsecTrafficSelector> for IpsecIpNet {
    fn from(value: IpsecTrafficSelector) -> Self {
        let prefix_len = common_prefix_len(&value.start, &value.end);
        Self {
            address: value.start,
            prefix_len,
        }
    }
}

fn common_prefix_len(start: &IpAddr, end: &IpAddr) -> u8 {
    match (start, end) {
        (IpAddr::V4(start), IpAddr::V4(end)) => {
            let xor = u32::from(*start) ^ u32::from(*end);
            xor.leading_zeros() as u8
        }
        (IpAddr::V6(start), IpAddr::V6(end)) => {
            let xor = u128::from(*start) ^ u128::from(*end);
            xor.leading_zeros() as u8
        }
        _ => 0,
    }
}

/// A zeroizing secret.
#[derive(Clone, PartialEq, Eq)]
pub struct IpsecSecret(Zeroizing<Vec<u8>>);

impl IpsecSecret {
    /// Minimum accepted pre-shared key length in octets (128 bits),
    /// matching libreswan's HMAC-SHA2-256 FIPS floor.
    pub const MIN_PSK_LEN: usize = 16;

    pub fn new(value: impl Into<Vec<u8>>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Expose the raw secret to the IKE implementation.
    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for IpsecSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IpsecSecret(<redacted>)")
    }
}

impl From<&str> for IpsecSecret {
    fn from(value: &str) -> Self {
        Self::new(value.as_bytes().to_vec())
    }
}

impl From<String> for IpsecSecret {
    fn from(value: String) -> Self {
        Self::new(value.into_bytes())
    }
}

impl From<&[u8]> for IpsecSecret {
    fn from(value: &[u8]) -> Self {
        Self::new(value.to_vec())
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for IpsecSecret {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("<redacted>")
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for IpsecSecret {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(Self::from(value))
    }
}

/// One configured IPsec connection.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
#[non_exhaustive]
pub struct IpsecConfig {
    pub name: String,
    pub topology: IpsecTopology,
    pub local: IpsecLocalConfig,
    pub peers: Vec<IpsecPeerConfig>,
    pub ike: IpsecIkeConfig,
    pub child: IpsecChildConfig,
    /// Permit legacy SHA-1 PRF and integrity transforms.  Disabled by
    /// default because RFC 8247 and RFC 8221 deprecate the SHA-1
    /// transforms; enable only for interoperability with legacy peers.
    #[cfg_attr(feature = "serde", serde(default))]
    pub allow_legacy_sha1: bool,
    pub xfrm: XfrmConfig,
    pub rekey: IpsecRekeyConfig,
    pub dpd: IpsecDpdConfig,
}

impl IpsecConfig {
    /// Create a connection with its name, local endpoint, and peers.
    pub fn new(
        name: impl Into<String>,
        local: IpsecLocalConfig,
        peers: Vec<IpsecPeerConfig>,
    ) -> Self {
        Self {
            name: name.into(),
            topology: IpsecTopology::default(),
            local,
            peers,
            ike: IpsecIkeConfig::default(),
            child: IpsecChildConfig::default(),
            allow_legacy_sha1: false,
            xfrm: XfrmConfig::default(),
            rekey: IpsecRekeyConfig::default(),
            dpd: IpsecDpdConfig::default(),
        }
    }

    pub fn with_topology(mut self, topology: IpsecTopology) -> Self {
        self.topology = topology;
        self
    }

    pub fn with_local(mut self, local: IpsecLocalConfig) -> Self {
        self.local = local;
        self
    }

    pub fn with_peers(mut self, peers: Vec<IpsecPeerConfig>) -> Self {
        self.peers = peers;
        self
    }

    pub fn with_ike(mut self, ike: IpsecIkeConfig) -> Self {
        self.ike = ike;
        self
    }

    pub fn with_child(mut self, child: IpsecChildConfig) -> Self {
        self.child = child;
        self
    }

    pub fn with_allow_legacy_sha1(mut self, allow: bool) -> Self {
        self.allow_legacy_sha1 = allow;
        self
    }

    pub fn with_xfrm(mut self, xfrm: XfrmConfig) -> Self {
        self.xfrm = xfrm;
        self
    }

    pub fn with_rekey(mut self, rekey: IpsecRekeyConfig) -> Self {
        self.rekey = rekey;
        self
    }

    pub fn with_dpd(mut self, dpd: IpsecDpdConfig) -> Self {
        self.dpd = dpd;
        self
    }

    /// Validate structural configuration.  Kernel-dependent checks
    /// (`if_id` collisions, interface existence) belong to
    /// [`crate::XfrmManager`].
    pub fn validate(&self) -> Result<(), IpsecError> {
        if self.name.trim().is_empty() {
            return Err(IpsecError::config("connection name is required"));
        }
        if self.peers.is_empty() {
            return Err(IpsecError::config(format!(
                "connection {} has no peers",
                self.name
            )));
        }
        if self.topology == IpsecTopology::PointToPoint && self.peers.len() != 1
        {
            return Err(IpsecError::config(
                "point-to-point connections require exactly one peer",
            ));
        }
        if self.ike.proposals.proposals.is_empty() {
            return Err(IpsecError::config(
                "at least one IKE proposal is required",
            ));
        }
        if self.child.proposals.proposals.is_empty() {
            return Err(IpsecError::config(
                "at least one Child SA proposal is required",
            ));
        }
        let mut warned_dh_groups = std::collections::HashSet::new();
        for proposal in &self.ike.proposals.proposals {
            if !proposal.is_valid() {
                return Err(IpsecError::config(
                    "IKE proposals require an integrity transform unless they \
                     use an AEAD cipher",
                ));
            }
            if proposal.dh == DhGroup::None {
                return Err(IpsecError::config(
                    "IKE proposals require a Diffie-Hellman group",
                ));
            }
            if !self.allow_legacy_sha1
                && (proposal.prf == PrfAlgorithm::HmacSha1
                    || proposal.integrity == IntegrityAlgorithm::HmacSha1_96)
            {
                return Err(IpsecError::config(
                    "SHA-1 IKE transforms are disabled; enable \
                     allow_legacy_sha1 only for legacy interoperability",
                ));
            }
            if warned_dh_groups.insert(proposal.dh) {
                warn_deprecated_dh_group(proposal.dh);
            }
        }
        for proposal in &self.child.proposals.proposals {
            if !proposal.is_valid() {
                return Err(IpsecError::config(
                    "ESP proposals require an integrity transform unless they \
                     use an AEAD cipher",
                ));
            }
            if !self.allow_legacy_sha1
                && proposal.integrity == IntegrityAlgorithm::HmacSha1_96
            {
                return Err(IpsecError::config(
                    "SHA-1 ESP integrity transforms are disabled; enable \
                     allow_legacy_sha1 only for legacy interoperability",
                ));
            }
            if warned_dh_groups.insert(proposal.dh) {
                warn_deprecated_dh_group(proposal.dh);
            }
        }
        if self.child.mode == IpsecChildMode::Transport
            && self.peers.iter().any(|peer| {
                peer.selectors.local.iter().any(|s| s.start != s.end)
            })
        {
            return Err(IpsecError::config(
                "transport mode requires host traffic selectors",
            ));
        }
        for peer in &self.peers {
            peer.selectors.validate()?;
            match &peer.auth {
                IpsecAuthConfig::Psk(secret) => {
                    if secret.is_empty() {
                        return Err(IpsecError::config(
                            "PSK must not be empty",
                        ));
                    }
                    if secret.len() < IpsecSecret::MIN_PSK_LEN {
                        return Err(IpsecError::config(format!(
                            "PSK must be at least {} bytes, got {}",
                            IpsecSecret::MIN_PSK_LEN,
                            secret.len()
                        )));
                    }
                }
                IpsecAuthConfig::Certificate(cert) => {
                    if cert.ca_certificates.is_empty() {
                        return Err(IpsecError::config(
                            "certificate authentication requires a CA \
                             certificate",
                        ));
                    }
                    if cert.certificates.is_empty() {
                        return Err(IpsecError::config(
                            "certificate authentication requires a local \
                             certificate",
                        ));
                    }
                    if cert.private_key.is_empty() {
                        return Err(IpsecError::config(
                            "certificate authentication requires a private key",
                        ));
                    }
                }
                IpsecAuthConfig::EapTls(eap) => eap.validate()?,
            }
        }
        Ok(())
    }
}

fn warn_deprecated_dh_group(group: DhGroup) {
    match group {
        DhGroup::Ecp256 => log::warn!(
            "IPsec DH group 19 (ECP-256 / NIST P-256) is deprecated by NIST \
             and disallowed for new key establishment after 2027-12-31; \
             migrate to ML-KEM (FIPS 203) or P-384 as an interim"
        ),
        DhGroup::Ecp384 => log::warn!(
            "IPsec DH group 20 (ECP-384 / NIST P-384) is quantum-vulnerable; \
             NIST deprecates it after 2028-12-31 and disallows it after \
             2032-12-31; migrate to ML-KEM (FIPS 203)"
        ),
        DhGroup::X25519 => log::warn!(
            "IPsec DH group 31 (X25519) is deprecated by NIST (<384-bit \
             curve) and disallowed for new key establishment after \
             2027-12-31; migrate to ML-KEM (FIPS 203)"
        ),
        DhGroup::Modp2048 => log::warn!(
            "IPsec DH group 14 (MODP-2048, RFC 3526 safe-prime) is \
             quantum-vulnerable; NIST deprecates it after 2028-12-31 and \
             disallows it after 2032-12-31; migrate to ML-KEM (FIPS 203)"
        ),
        DhGroup::None => {}
    }
}
