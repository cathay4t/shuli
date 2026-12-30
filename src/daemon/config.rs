// SPDX-License-Identifier: Apache-2.0

//! Daemon-level configuration with serde support.
//!
//! `ShuliConfig` is deserialized from the YAML config file
//! (`/etc/shuli/config.yml` or `$1`).  It targets small systems
//! that don't run zyri: full static or full dynamic (DHCP).

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::error::{DaemonError, DaemonErrorKind};

/// Top-level daemon configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ShuliConfig {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub wifis: Vec<WifiEntry>,
    /// Wired ports: each entry authenticates one Ethernet interface
    /// with 802.1X/EAP, MACsec/MKA, or EAP-derived MACsec and then
    /// applies its IP config.
    #[serde(default)]
    pub ethernets: Vec<EthernetEntry>,
    /// Native IKEv2/IPsec connections.  shulid creates the XFRM
    /// interfaces and applies addresses and routes; the shuli-ipsec
    /// library only negotiates SAs and installs XFRM state.
    #[serde(default)]
    pub ipsecs: Vec<IpsecEntry>,
}

/// SAE PWE derivation mode as configured in the YAML file. Kept as its
/// own serde type (the `shuli-wifi` library does not depend on serde); maps
/// onto `shuli_wifi::WifiSaePwe`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SaePweConfig {
    /// H2E first, hunting-and-pecking fallback when the AP rejects it.
    #[default]
    Auto,
    /// Hash-to-element only.
    H2e,
    /// Hunting-and-pecking only (RFC 7664).
    Hnp,
}

impl SaePweConfig {
    fn to_lib(self) -> shuli_wifi::WifiSaePwe {
        match self {
            SaePweConfig::Auto => shuli_wifi::WifiSaePwe::Auto,
            SaePweConfig::H2e => shuli_wifi::WifiSaePwe::H2E,
            SaePweConfig::Hnp => shuli_wifi::WifiSaePwe::HnP,
        }
    }
}

/// A single WiFi network entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WifiEntry {
    pub ssid: String,
    #[serde(default)]
    pub password: Option<String>,
    /// BSSID (AP MAC address) this network is pinned to. When set, the
    /// client only connects to that AP: it never fails over to another
    /// BSS of the same SSID and never roams to one. Absent (the
    /// default) allows any BSS of the SSID.
    #[serde(default, deserialize_with = "deserialize_bssid")]
    pub bssid: Option<[u8; 6]>,
    /// Optional scan hints. For example, `frequencies-mhz` restricts the
    /// first scan to the channels where this network is expected.
    #[serde(default)]
    pub hints: shuli_wifi::WifiNetworkConfigHints,
    /// Hidden SSID: probe for this network with an SSID-specific probe
    /// request (wpa_supplicant's `scan_ssid=1`). Visible networks
    /// (default) are found by the wildcard probe every scan carries.
    #[serde(default)]
    pub hidden: bool,
    /// Preferred SSID for scan-result selection: when found with a signal
    /// at or above `shuli_wifi::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM`, this
    /// network is chosen before a stronger BSS of another configured
    /// SSID. Defaults to `false`.
    #[serde(default)]
    pub preferred: bool,
    /// Signal-triggered roaming while connected to this SSID: `false`
    /// disables it (BTM / 802.11v Requests are still honoured).
    /// Defaults to `true`.
    #[serde(default = "default_roaming")]
    pub roaming: bool,
    /// Signal level (dBm) below which the client scans for roam
    /// candidates while connected. Defaults to -70 (iwd's
    /// `RoamThreshold`).
    #[serde(default = "default_roam_threshold")]
    pub roaming_threshold: i32,
    /// Signal level (dBm) below which the current link is critical and
    /// may be abandoned for a well-signalled BSS of another configured
    /// SSID (terminating the current session). Defaults to -80 (iwd's
    /// `CriticalRoamThreshold`).
    #[serde(default = "default_roam_critical_threshold")]
    pub switch_ssid_lower_than_dbm: i32,
    /// Wake-on-WLAN (WoWLAN): arm the wiphy's Disconnect / GTK-rekey
    /// failure triggers while connected, so the device can wake the
    /// host on suspend. Defaults to `false` (opt-in, like
    /// wpa_supplicant's `wowlan_triggers` config).
    #[serde(default)]
    pub wowlan: bool,
    /// EAP credentials for WPA2-Enterprise / 802.1X networks
    /// (EAP-TLS).  `None` for PSK/SAE/open networks.
    #[serde(default)]
    pub eap: Option<EapEntry>,
    /// SAE PWE derivation for WPA3-Personal networks: `auto` (default,
    /// H2E with hunting-and-pecking fallback), `h2e`, or `hnp`.
    #[serde(default)]
    pub sae_pwe: SaePweConfig,
    /// Optional SAE password identifier (WPA3-Personal, H2E-only).
    #[serde(default)]
    pub sae_password_id: Option<String>,
    /// Operating Channel Validation (OCV) for this network.
    #[serde(default)]
    pub ocv: bool,
    /// Extended Key ID (pairwise key id 0/1 rotation) for this
    /// network.  Requires driver support.
    #[serde(default)]
    pub ext_key_id: bool,
    /// Interface name to bind to.  `"any"` (or absent) picks the
    /// first available wifi interface.
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub ipv4: Option<IpConfig>,
    #[serde(default)]
    pub ipv6: Option<IpConfig>,
}

/// EAP credential settings as configured in the YAML file; mapped onto
/// `shuli_core::EapConfig`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct EapEntry {
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub ca_cert: Option<String>,
    #[serde(default)]
    pub client_cert: Option<String>,
    #[serde(default)]
    pub client_key: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
}

impl EapEntry {
    pub(crate) fn to_lib(&self) -> shuli_core::EapConfig {
        let mut eap = shuli_core::EapConfig::default();
        eap.identity = self.identity.clone();
        eap.ca_cert = self.ca_cert.as_ref().map(PathBuf::from);
        eap.client_cert = self.client_cert.as_ref().map(PathBuf::from);
        eap.client_key = self.client_key.as_ref().map(PathBuf::from);
        eap.server_name = self.server_name.clone();
        eap
    }
}

/// MACsec/MKA settings as configured in the YAML file; mapped onto
/// `shuli_wired::MacsecConfig`.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct MacsecEntry {
    /// Connectivity Association Key, hex encoded (16 or 32 octets).
    /// Omitted for EAP-derived keys.
    #[serde(default)]
    pub cak: Option<String>,
    /// Connectivity Association Key Name, hex encoded (1..=32 octets).
    /// Omitted for EAP-derived keys.
    #[serde(default)]
    pub ckn: Option<String>,
    /// EAP-derived CAK length in bits: 128 (default) or 256.
    #[serde(default = "default_eap_cak_bits")]
    pub eap_cak_bits: u16,
    /// Key Server Priority: lower wins. Defaults to 255; use 255 when
    /// `can_be_key_server` is false.
    #[serde(default = "default_mka_priority")]
    pub key_server_priority: u8,
    /// Whether this participant may be elected Key Server.
    #[serde(default)]
    pub can_be_key_server: bool,
    /// MACsec netdev name. Defaults to `macsec0`.
    #[serde(default)]
    pub macsec_iface: Option<String>,
    /// Replay protection window; 0 disables replay protection.
    #[serde(default)]
    pub replay_window: u32,
    /// Encrypt frames (false = integrity-only MACsec).
    #[serde(default = "default_true")]
    pub encrypt: bool,
}

impl std::fmt::Debug for MacsecEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacsecEntry")
            .field("cak_len", &self.cak.as_ref().map(String::len))
            .field("ckn_len", &self.ckn.as_ref().map(String::len))
            .field("eap_cak_bits", &self.eap_cak_bits)
            .field("key_server_priority", &self.key_server_priority)
            .field("can_be_key_server", &self.can_be_key_server)
            .field("macsec_iface", &self.macsec_iface)
            .field("replay_window", &self.replay_window)
            .field("encrypt", &self.encrypt)
            .finish()
    }
}

fn default_mka_priority() -> u8 {
    0xff
}

fn default_eap_cak_bits() -> u16 {
    128
}

fn default_true() -> bool {
    true
}

fn parse_hex(field: &str, value: &str) -> Result<Vec<u8>, DaemonError> {
    let cleaned: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':')
        .collect();
    let digits = cleaned.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return Err(DaemonError::new(
            DaemonErrorKind::InvalidConfig,
            format!("{field} must contain an even number of hex digits"),
        ));
    }
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(DaemonError::new(
            DaemonErrorKind::InvalidConfig,
            format!("invalid hex in {field}"),
        ));
    }
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair)
                .expect("ASCII hex digits are valid UTF-8");
            u8::from_str_radix(pair, 16).map_err(|e| {
                DaemonError::new(
                    DaemonErrorKind::InvalidConfig,
                    format!("invalid hex in {field}: {e}"),
                )
            })
        })
        .collect()
}

impl MacsecEntry {
    pub(crate) fn to_lib(
        &self,
    ) -> Result<shuli_wired::MacsecConfig, DaemonError> {
        if self.eap_cak_bits != 128 {
            return Err(DaemonError::new(
                DaemonErrorKind::InvalidConfig,
                "macsec.eap_cak_bits is only valid with 'eap'",
            ));
        }
        let cak = self.cak.as_deref().ok_or_else(|| {
            DaemonError::new(
                DaemonErrorKind::InvalidConfig,
                "macsec.cak is required without 'eap'",
            )
        })?;
        let ckn = self.ckn.as_deref().ok_or_else(|| {
            DaemonError::new(
                DaemonErrorKind::InvalidConfig,
                "macsec.ckn is required without 'eap'",
            )
        })?;
        let config = shuli_wired::MacsecConfig::new(
            parse_hex("macsec.cak", cak)?,
            parse_hex("macsec.ckn", ckn)?,
        )
        .with_key_server_priority(self.key_server_priority)
        .with_can_be_key_server(self.can_be_key_server)
        .with_macsec_iface(self.macsec_iface.clone())
        .with_replay_window(self.replay_window)
        .with_encrypt(self.encrypt);
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn to_eap_lib(
        &self,
    ) -> Result<shuli_wired::MacsecEapConfig, DaemonError> {
        if self.cak.is_some() || self.ckn.is_some() {
            return Err(DaemonError::new(
                DaemonErrorKind::InvalidConfig,
                "macsec.cak and macsec.ckn must be omitted with 'eap'",
            ));
        }
        let config = shuli_wired::MacsecEapConfig::new()
            .with_cak_bits(self.eap_cak_bits)
            .with_key_server_priority(self.key_server_priority)
            .with_can_be_key_server(self.can_be_key_server)
            .with_macsec_iface(self.macsec_iface.clone())
            .with_replay_window(self.replay_window)
            .with_encrypt(self.encrypt);
        config.validate()?;
        Ok(config)
    }
}

/// A wired 802.1X, MACsec, or EAP-derived MACsec port entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct EthernetEntry {
    pub name: String,
    #[serde(default)]
    pub eap: Option<EapEntry>,
    #[serde(default)]
    pub macsec: Option<MacsecEntry>,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub ipv4: Option<IpConfig>,
    #[serde(default)]
    pub ipv6: Option<IpConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DnsConfig {
    #[serde(default)]
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub searches: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IpConfig {
    /// `true` = DHCP / auto-config, `false` = full static.
    #[serde(default)]
    pub auto: bool,
    #[serde(default)]
    pub address: Vec<IpAddress>,
    #[serde(default)]
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IpAddress {
    pub ip: String,
    #[serde(rename = "prefix-length")]
    pub prefix_length: u8,
}

/// One IKEv2/IPsec connection from the daemon configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IpsecEntry {
    pub name: String,
    /// `point-to-point`, `ad-hoc`, or `site-to-site`.
    #[serde(default = "default_ipsec_topology")]
    pub topology: String,
    pub local: IpsecLocalEntry,
    #[serde(default)]
    pub peers: Vec<IpsecPeerEntry>,
    /// Child SA mode: `tunnel` (default) or `transport`.
    #[serde(default = "default_ipsec_child_mode")]
    pub child_mode: String,
    /// Child SA lifetime in seconds (default 3600).
    #[serde(default = "default_ipsec_child_lifetime")]
    pub child_lifetime: u64,
    #[serde(default)]
    pub xfrm: IpsecXfrmEntry,
    #[serde(default)]
    pub dpd: IpsecDpdEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IpsecLocalEntry {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub identity: Option<String>,
    #[serde(default = "default_ipsec_port")]
    pub port: u16,
    #[serde(default = "default_true")]
    pub nat_t: bool,
    /// Request an inner address and DNS servers through IKEv2
    /// Configuration Payload (road-warrior).
    #[serde(default)]
    pub request_inner_address: bool,
    #[serde(default)]
    pub request_dns: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IpsecPeerEntry {
    pub remote: IpsecRemoteEntry,
    #[serde(default)]
    pub selectors: IpsecSelectorPairEntry,
    pub auth: IpsecAuthEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IpsecRemoteEntry {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub identity: Option<String>,
    #[serde(default = "default_ipsec_port")]
    pub port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct IpsecSelectorPairEntry {
    #[serde(default)]
    pub local: Vec<String>,
    #[serde(default)]
    pub remote: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct IpsecAuthEntry {
    #[serde(default)]
    pub psk: Option<String>,
    #[serde(default)]
    pub certificate: Option<IpsecCertificateEntry>,
    #[serde(default)]
    pub eap_tls: Option<EapEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IpsecCertificateEntry {
    /// PEM CA certificate paths.
    #[serde(default)]
    pub ca_certificates: Vec<String>,
    /// PEM local certificate chain paths.
    pub certificates: Vec<String>,
    /// PEM private key path.
    pub private_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IpsecXfrmEntry {
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub underlay_interface: Option<String>,
    #[serde(default)]
    pub if_id: Option<u32>,
    #[serde(default)]
    pub reqid: Option<u32>,
    #[serde(default = "default_ipsec_priority")]
    pub priority: u32,
    #[serde(default)]
    pub mark: Option<u32>,
    #[serde(default)]
    pub mark_mask: u32,
}

impl Default for IpsecXfrmEntry {
    fn default() -> Self {
        Self {
            interface: None,
            underlay_interface: None,
            if_id: None,
            reqid: None,
            priority: default_ipsec_priority(),
            mark: None,
            mark_mask: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IpsecDpdEntry {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_dpd_interval")]
    pub interval: u64,
    #[serde(default = "default_dpd_timeout")]
    pub timeout: u64,
    #[serde(default = "default_dpd_retries")]
    pub retries: u8,
}

impl Default for IpsecDpdEntry {
    fn default() -> Self {
        Self {
            enabled: true,
            interval: default_dpd_interval(),
            timeout: default_dpd_timeout(),
            retries: default_dpd_retries(),
        }
    }
}

fn default_ipsec_topology() -> String {
    "point-to-point".to_string()
}

fn default_ipsec_child_mode() -> String {
    "tunnel".to_string()
}

fn default_ipsec_child_lifetime() -> u64 {
    3600
}

fn default_ipsec_port() -> u16 {
    500
}

fn default_ipsec_priority() -> u32 {
    1000
}

fn default_dpd_interval() -> u64 {
    30
}

fn default_dpd_timeout() -> u64 {
    10
}

fn default_dpd_retries() -> u8 {
    3
}

impl IpsecEntry {
    fn validate_entry(&self) -> Result<(), DaemonError> {
        if self.name.trim().is_empty() {
            return Err(ipsec_config_error("ipsec name is required"));
        }
        if self.peers.is_empty() {
            return Err(ipsec_config_error(format!(
                "ipsec {}: at least one peer is required",
                self.name
            )));
        }
        let topology = parse_topology(&self.topology)?;
        if topology == shuli_ipsec::IpsecTopology::PointToPoint
            && self.peers.len() != 1
        {
            return Err(ipsec_config_error(format!(
                "ipsec {}: point-to-point requires exactly one peer",
                self.name
            )));
        }
        self.local_ip()?;
        self.child_mode()?;
        parse_child_lifetime(self.child_lifetime)?;
        for peer in &self.peers {
            peer.remote_ip()?;
            peer.auth.validate()?;
            peer.selector_pair()?;
        }
        Ok(())
    }

    fn local_ip(&self) -> Result<Option<std::net::IpAddr>, DaemonError> {
        parse_optional_ip("ipsec.local.address", self.local.address.as_deref())
    }

    fn child_mode(&self) -> Result<shuli_ipsec::IpsecChildMode, DaemonError> {
        match self.child_mode.as_str() {
            "tunnel" => Ok(shuli_ipsec::IpsecChildMode::Tunnel),
            "transport" => Ok(shuli_ipsec::IpsecChildMode::Transport),
            other => Err(ipsec_config_error(format!(
                "ipsec {}: invalid child mode {other:?}",
                self.name
            ))),
        }
    }

    pub(crate) fn to_lib(
        &self,
    ) -> Result<shuli_ipsec::IpsecConfig, DaemonError> {
        self.validate_entry()?;
        let local_ip = self.local_ip()?;
        let local_identity = match self.local.identity.as_deref() {
            Some(identity) => identity.parse().map_err(ipsec_error)?,
            None => match local_ip {
                Some(address) => shuli_ipsec::IpsecIdentity::Ip(address),
                None => {
                    shuli_ipsec::IpsecIdentity::Fqdn("localhost".to_string())
                }
            },
        };
        let peers = self
            .peers
            .iter()
            .map(|peer| peer.to_lib(local_ip))
            .collect::<Result<Vec<_>, _>>()?;
        let local = shuli_ipsec::IpsecLocalConfig::new(local_identity)
            .with_address(local_ip)
            .with_interface(self.local.interface.clone())
            .with_port(self.local.port)
            .with_nat_t(self.local.nat_t)
            .with_request_inner_address(self.local.request_inner_address)
            .with_request_dns(self.local.request_dns);
        let config =
            shuli_ipsec::IpsecConfig::new(self.name.clone(), local, peers)
                .with_topology(parse_topology(&self.topology)?)
                .with_ike(shuli_ipsec::IpsecIkeConfig::default())
                .with_child(
                    shuli_ipsec::IpsecChildConfig::default()
                        .with_mode(self.child_mode()?)
                        .with_lifetime(std::time::Duration::from_secs(
                            self.child_lifetime,
                        )),
                )
                .with_xfrm(
                    shuli_ipsec::XfrmConfig::new()
                        .with_interface(self.xfrm.interface.clone())
                        .with_if_id(self.xfrm.if_id)
                        .with_reqid(self.xfrm.reqid)
                        .with_priority(self.xfrm.priority)
                        .with_mark(self.xfrm.mark)
                        .with_mark_mask(self.xfrm.mark_mask)
                        .with_underlay_interface(
                            self.xfrm.underlay_interface.clone(),
                        )
                        .with_esn(false),
                )
                .with_rekey(shuli_ipsec::IpsecRekeyConfig::default())
                .with_dpd(shuli_ipsec::IpsecDpdConfig::new(
                    std::time::Duration::from_secs(self.dpd.interval),
                    std::time::Duration::from_secs(self.dpd.timeout),
                    self.dpd.retries,
                    self.dpd.enabled,
                ));
        config.validate().map_err(ipsec_error)?;
        Ok(config)
    }
}

impl IpsecPeerEntry {
    fn remote_ip(&self) -> Result<Option<std::net::IpAddr>, DaemonError> {
        parse_optional_ip(
            "ipsec.remote.address",
            self.remote.address.as_deref(),
        )
    }

    fn selector_pair(
        &self,
    ) -> Result<shuli_ipsec::IpsecTrafficSelectorPair, DaemonError> {
        let local = self
            .selectors
            .local
            .iter()
            .map(|value| parse_selector(value))
            .collect::<Result<Vec<_>, _>>()?;
        let remote = self
            .selectors
            .remote
            .iter()
            .map(|value| parse_selector(value))
            .collect::<Result<Vec<_>, _>>()?;
        if local.is_empty() || remote.is_empty() {
            return Err(ipsec_config_error(
                "ipsec peer requires local and remote selectors",
            ));
        }
        Ok(shuli_ipsec::IpsecTrafficSelectorPair::new(local, remote))
    }

    fn to_lib(
        &self,
        _local_ip: Option<std::net::IpAddr>,
    ) -> Result<shuli_ipsec::IpsecPeerConfig, DaemonError> {
        let remote_ip = self.remote_ip()?;
        let remote_identity = match self.remote.identity.as_deref() {
            Some(identity) => identity.parse().map_err(ipsec_error)?,
            None => match remote_ip {
                Some(address) => shuli_ipsec::IpsecIdentity::Ip(address),
                None => shuli_ipsec::IpsecIdentity::Any,
            },
        };
        Ok(shuli_ipsec::IpsecPeerConfig::new(
            shuli_ipsec::IpsecRemoteConfig::new(remote_identity)
                .with_address(remote_ip)
                .with_port(self.remote.port),
            self.selector_pair()?,
            self.auth.to_lib()?,
        ))
    }
}

impl IpsecAuthEntry {
    fn validate(&self) -> Result<(), DaemonError> {
        let count = usize::from(self.psk.is_some())
            + usize::from(self.certificate.is_some())
            + usize::from(self.eap_tls.is_some());
        if count != 1 {
            return Err(ipsec_config_error(
                "ipsec auth must specify exactly one of psk, certificate, or \
                 eap_tls",
            ));
        }
        if let Some(psk) = &self.psk {
            if psk.is_empty() {
                return Err(ipsec_config_error("ipsec psk must not be empty"));
            }
            if psk.len() < shuli_ipsec::IpsecSecret::MIN_PSK_LEN {
                return Err(ipsec_config_error(format!(
                    "ipsec psk must be at least {} bytes",
                    shuli_ipsec::IpsecSecret::MIN_PSK_LEN
                )));
            }
        }
        if let Some(eap) = &self.eap_tls
            && eap.identity.is_empty()
        {
            return Err(ipsec_config_error(
                "ipsec eap_tls identity is required",
            ));
        }
        Ok(())
    }

    fn to_lib(&self) -> Result<shuli_ipsec::IpsecAuthConfig, DaemonError> {
        self.validate()?;
        if let Some(psk) = &self.psk {
            return Ok(shuli_ipsec::IpsecAuthConfig::Psk(
                shuli_ipsec::IpsecSecret::from(psk.as_str()),
            ));
        }
        if let Some(eap) = &self.eap_tls {
            return Ok(shuli_ipsec::IpsecAuthConfig::EapTls(
                shuli_ipsec::IpsecEapTlsConfig::new(eap.identity.clone())
                    .with_ca_cert(eap.ca_cert.as_ref().map(PathBuf::from))
                    .with_client_cert(
                        eap.client_cert.as_ref().map(PathBuf::from),
                    )
                    .with_client_key(eap.client_key.as_ref().map(PathBuf::from))
                    .with_server_name(eap.server_name.clone()),
            ));
        }
        let certificate = self.certificate.as_ref().unwrap();
        let read = |path: &str| {
            fs::read(path)
                .map_err(|e| ipsec_config_error(format!("read {path}: {e}")))
        };
        let mut ca_certificates = Vec::new();
        for path in &certificate.ca_certificates {
            ca_certificates.push(read(path)?);
        }
        let mut certificates = Vec::new();
        for path in &certificate.certificates {
            certificates.push(read(path)?);
        }
        let private_key = read(&certificate.private_key)?;
        Ok(shuli_ipsec::IpsecAuthConfig::Certificate(
            shuli_ipsec::IpsecCertificateConfig::new(
                ca_certificates,
                certificates,
                private_key,
            ),
        ))
    }
}

fn parse_topology(
    value: &str,
) -> Result<shuli_ipsec::IpsecTopology, DaemonError> {
    match value {
        "point-to-point" => Ok(shuli_ipsec::IpsecTopology::PointToPoint),
        "ad-hoc" => Ok(shuli_ipsec::IpsecTopology::AdHoc),
        "site-to-site" => Ok(shuli_ipsec::IpsecTopology::SiteToSite),
        other => Err(ipsec_config_error(format!(
            "invalid ipsec topology {other:?}"
        ))),
    }
}

fn parse_child_lifetime(
    value: u64,
) -> Result<std::time::Duration, DaemonError> {
    if value == 0 {
        return Err(ipsec_config_error(
            "ipsec child_lifetime must be greater than zero",
        ));
    }
    Ok(std::time::Duration::from_secs(value))
}

fn parse_optional_ip(
    field: &str,
    value: Option<&str>,
) -> Result<Option<std::net::IpAddr>, DaemonError> {
    value
        .map(|value| {
            value.parse().map_err(|e| {
                ipsec_config_error(format!("invalid {field} {value:?}: {e}"))
            })
        })
        .transpose()
}

fn parse_selector(
    value: &str,
) -> Result<shuli_ipsec::IpsecTrafficSelector, DaemonError> {
    let value = value.trim();
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => {
            let address: std::net::IpAddr = address.parse().map_err(|e| {
                ipsec_config_error(format!("invalid selector {value:?}: {e}"))
            })?;
            let prefix: u8 = prefix.parse().map_err(|e| {
                ipsec_config_error(format!("invalid selector {value:?}: {e}"))
            })?;
            (address, prefix)
        }
        None => {
            let address: std::net::IpAddr = value.parse().map_err(|e| {
                ipsec_config_error(format!("invalid selector {value:?}: {e}"))
            })?;
            let prefix = if address.is_ipv4() { 32 } else { 128 };
            (address, prefix)
        }
    };
    let network =
        shuli_ipsec::IpsecIpNet::new(address, prefix).map_err(ipsec_error)?;
    Ok(shuli_ipsec::IpsecTrafficSelector::net(network))
}

fn ipsec_config_error(message: impl Into<String>) -> DaemonError {
    DaemonError::new(DaemonErrorKind::InvalidConfig, message.into())
}

fn ipsec_error(error: shuli_ipsec::IpsecError) -> DaemonError {
    DaemonError::new(DaemonErrorKind::InvalidConfig, error.to_string())
}

impl ShuliConfig {
    pub(crate) fn load(path: &Path) -> Result<Self, DaemonError> {
        if !path.exists() {
            return Err(DaemonError::new(
                DaemonErrorKind::ConfigNotFound,
                path.display().to_string(),
            ));
        }
        let content = fs::read_to_string(path)?;
        let config: ShuliConfig =
            rmsd_yaml::from_str(&content).map_err(|e| {
                DaemonError::new(DaemonErrorKind::InvalidConfig, e.to_string())
            })?;
        config.validate()?;
        Ok(config)
    }

    /// Reject invalid wired configuration at load time instead of
    /// failing every reconnect attempt.
    fn validate(&self) -> Result<(), DaemonError> {
        for entry in &self.ipsecs {
            entry.validate_entry()?;
        }
        for entry in &self.ethernets {
            match (&entry.eap, &entry.macsec) {
                (Some(_), Some(macsec)) => {
                    macsec.to_eap_lib()?;
                }
                (None, None) => {
                    return Err(DaemonError::new(
                        DaemonErrorKind::InvalidConfig,
                        format!(
                            "ethernet {}: 'eap' or 'macsec' is required",
                            entry.name
                        ),
                    ));
                }
                (None, Some(macsec)) => {
                    macsec.to_lib()?;
                }
                (Some(_), None) => {}
            }
        }
        Ok(())
    }

    /// Build the library configuration for all IPsec connections.
    pub(crate) fn ipsec_configs(
        &self,
    ) -> Result<Vec<shuli_ipsec::IpsecConfig>, DaemonError> {
        self.ipsecs.iter().map(IpsecEntry::to_lib).collect()
    }

    /// Convert `entries` - the configured networks bound to
    /// `iface_name` (one interface can carry several SSIDs) - into
    /// the lib's `WifiConfig`. Each entry keeps its own roaming policy.
    pub(crate) fn wifi_config_for_entries(
        iface_name: &str,
        entries: &[WifiEntry],
    ) -> shuli_wifi::WifiConfig {
        let mut config = shuli_wifi::WifiConfig::new(iface_name);
        for entry in entries {
            let mut network = shuli_wifi::WifiNetworkConfig::new(&entry.ssid);
            if let Some(password) = entry.password.as_deref() {
                network.set_password(password);
            }
            network.bssid = entry.bssid;
            network.hints = entry.hints.clone();
            network.hidden = entry.hidden;
            network.preferred = entry.preferred;
            network.roaming = entry.roaming;
            network.roaming_threshold = entry.roaming_threshold;
            network.switch_ssid_lower_than_dbm =
                entry.switch_ssid_lower_than_dbm;
            network.wowlan = entry.wowlan;
            network.sae_password_id = entry.sae_password_id.clone();
            network.ocv = entry.ocv;
            network.ext_key_id = entry.ext_key_id;
            if let Some(eap) = entry.eap.as_ref() {
                network.eap = Some(eap.to_lib());
            }
            network.sae_pwe = entry.sae_pwe.to_lib();
            config.networks.push(network);
        }
        config
    }
}

fn default_roaming() -> bool {
    true
}

fn default_roam_threshold() -> i32 {
    shuli_wifi::DEFAULT_ROAM_THRESHOLD_DBM
}

fn default_roam_critical_threshold() -> i32 {
    shuli_wifi::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM
}

/// Deserialize an optional colon-separated MAC address
/// (`aa:bb:cc:dd:ee:ff`), rejecting malformed values at config-load time.
fn deserialize_bssid<'de, D>(
    deserializer: D,
) -> Result<Option<[u8; 6]>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .map(|value| parse_mac(&value).map_err(serde::de::Error::custom))
        .transpose()
}

/// Parse a colon-separated MAC address into its six octets. Each octet
/// must be exactly two hex digits so a truncated value (e.g.
/// `aa:bb:cc:dd:ee:0`) cannot accidentally match.
fn parse_mac(value: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = value.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(format!(
            "invalid BSSID {value:?}: expected six colon-separated octets"
        ));
    }
    let mut mac = [0u8; 6];
    for (index, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(format!(
                "invalid BSSID octet {part:?} in {value:?}: expected exactly \
                 two hex digits"
            ));
        }
        mac[index] = u8::from_str_radix(part, 16)
            .map_err(|e| format!("invalid BSSID octet {part:?}: {e}"))?;
    }
    Ok(mac)
}

#[cfg(test)]
#[path = "unit_tests/config.rs"]
mod unit_tests;
