// SPDX-License-Identifier: Apache-2.0

//! `shuli-apd` configuration.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use shuli_core::{ErrorKind, WifiError};

/// Legacy rates in 100 kbit/s units, in the order used by hostapd.
const LEGACY_RATES: [u16; 12] =
    [10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540];
const SUPPORTED_SAE_GROUPS: [u16; 1] = [19];
const HT_PHY_RATE: u8 = 0xff;
const VHT_PHY_RATE: u8 = 0xfe;
const HE_PHY_RATE: u8 = 0xfa;

/// Top-level daemon configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApConfig {
    /// Unix domain socket used by `shuli-apctl`.
    #[serde(default)]
    pub control_socket: Option<PathBuf>,
    /// One entry per wiphy AP radio.
    #[serde(default)]
    pub radios: Vec<RadioConfig>,
}

/// One AP radio (wiphy) and its BSSes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadioConfig {
    /// Wiphy name, e.g. `phy1`.
    #[serde(default)]
    pub phy: Option<String>,
    /// Primary interface name. Created on the wiphy when it does not exist.
    #[serde(default)]
    pub interface: Option<String>,
    /// Primary channel number.
    #[serde(default = "default_channel")]
    pub channel: u32,
    /// `a`, `b`, or `g`.
    #[serde(default = "default_hw_mode")]
    pub hw_mode: String,
    /// Explicit operating band. `auto` infers 2.4/5 GHz from `hw_mode`.
    #[serde(default)]
    pub band: RadioBand,
    /// Beacon interval in time units (1024 microseconds).
    #[serde(default = "default_beacon_interval")]
    pub beacon_int: u16,
    /// Supported legacy rates in 100 kbit/s units. When omitted, the
    /// default set for `hw_mode` is used.
    #[serde(default)]
    pub supported_rates: Option<Vec<u16>>,
    /// Basic legacy rates in 100 kbit/s units. They must be a subset of
    /// `supported_rates`. When omitted, the default basic set for
    /// `hw_mode` is used.
    #[serde(default)]
    pub basic_rates: Option<Vec<u16>>,
    /// Regulatory country code (optional).
    #[serde(default)]
    pub country: Option<String>,
    /// Include the IEEE 802.11d Country element in beacons and probe
    /// responses. Requires `country`.
    #[serde(default)]
    pub ieee80211d: bool,
    /// Enable IEEE 802.11n (HT).
    #[serde(default)]
    pub ieee80211n: bool,
    /// Reject associations from stations without HT capabilities.
    #[serde(default)]
    pub require_ht: bool,
    /// Operating channel width in MHz.
    #[serde(default)]
    pub channel_width: ChannelWidth,
    /// Secondary channel position for 40 MHz operation: `-1` below or
    /// `1` above the primary channel.
    #[serde(default)]
    pub secondary_channel: Option<i8>,
    /// Center channel for 80 MHz operation.
    #[serde(default)]
    pub center_channel: Option<u32>,
    /// Enable IEEE 802.11ac (VHT).
    #[serde(default)]
    pub ieee80211ac: bool,
    /// Reject associations from stations without VHT capabilities.
    #[serde(default)]
    pub require_vht: bool,
    /// Enable IEEE 802.11ax (HE).
    #[serde(default)]
    pub ieee80211ax: bool,
    /// Reject associations from stations without HE capabilities.
    #[serde(default)]
    pub require_he: bool,
    /// Enable IEEE 802.11be (EHT).
    #[serde(default)]
    pub ieee80211be: bool,
    /// Reject associations from stations without EHT capabilities.
    #[serde(default)]
    pub require_eht: bool,
    /// Automatically select a usable channel in the configured band, ranked
    /// by survey interference when survey data is available.
    #[serde(default)]
    pub acs: bool,
    /// Enable DFS channel availability checks.
    #[serde(default)]
    pub ieee80211h: bool,
    /// BSSes served by this radio.
    #[serde(default)]
    pub bss: Vec<BssConfig>,
}

impl Default for RadioConfig {
    fn default() -> Self {
        Self {
            phy: None,
            interface: None,
            channel: default_channel(),
            hw_mode: default_hw_mode(),
            band: RadioBand::Auto,
            beacon_int: default_beacon_interval(),
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: ChannelWidth::Mhz20,
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: Vec::new(),
        }
    }
}

impl RadioConfig {
    pub(crate) fn is_6ghz(&self) -> bool {
        self.band == RadioBand::Ghz6
    }

    pub(crate) fn frequency(&self) -> Result<u32, WifiError> {
        match self.band {
            RadioBand::Auto => {
                crate::nl::channel_frequency(self.channel, &self.hw_mode)
            }
            RadioBand::Ghz2 => {
                if !matches!(self.hw_mode.as_str(), "b" | "g") {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        "2.4 GHz band requires hw_mode b or g",
                    ));
                }
                crate::nl::channel_frequency(self.channel, &self.hw_mode)
            }
            RadioBand::Ghz5 => {
                if self.hw_mode != "a" {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        "5 GHz band requires hw_mode a",
                    ));
                }
                crate::nl::channel_frequency(self.channel, &self.hw_mode)
            }
            RadioBand::Ghz6 => {
                if self.hw_mode != "a" {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        "6 GHz band requires hw_mode a",
                    ));
                }
                if !(1..=233).contains(&self.channel) {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!("invalid 6 GHz channel {}", self.channel),
                    ));
                }
                Ok(5950 + 5 * self.channel)
            }
        }
    }

    /// Normalized two-letter regulatory country code.
    pub(crate) fn country_code(&self) -> Result<Option<[u8; 2]>, WifiError> {
        let Some(country) = self.country.as_deref() else {
            return Ok(None);
        };
        let bytes = country.as_bytes();
        if bytes.len() != 2 || !bytes.iter().all(u8::is_ascii_alphabetic) {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                format!("invalid country code {country:?}"),
            ));
        }
        Ok(Some([
            bytes[0].to_ascii_uppercase(),
            bytes[1].to_ascii_uppercase(),
        ]))
    }

    /// Effective supported and basic rate sets in 100 kbit/s units.
    pub(crate) fn rate_sets(&self) -> Result<(Vec<u16>, Vec<u16>), WifiError> {
        let default_supported: &[u16] = match self.hw_mode.as_str() {
            "a" => &LEGACY_RATES[4..],
            "b" => &LEGACY_RATES[..4],
            "g" => &LEGACY_RATES,
            other => {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    format!("unsupported hw_mode {other}"),
                ));
            }
        };
        let default_basic: &[u16] = match self.hw_mode.as_str() {
            "a" => &[60, 120, 240],
            "b" => &[10, 20],
            "g" => &[10, 20, 55, 110],
            _ => unreachable!("hw_mode validated above"),
        };
        let supported = normalize_rates(
            self.supported_rates.as_deref().unwrap_or(default_supported),
            &self.hw_mode,
            "supported_rates",
        )?;
        let basic = normalize_rates(
            self.basic_rates.as_deref().unwrap_or(default_basic),
            &self.hw_mode,
            "basic_rates",
        )?;
        if basic.iter().any(|rate| !supported.contains(rate)) {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                "basic_rates must be a subset of supported_rates",
            ));
        }
        Ok((supported, basic))
    }

    /// Rate bytes for management IEs and the basic-rate nl80211 attr.
    ///
    /// IEEE 802.11 rate IEs use 500 kbit/s units and set bit 7 for basic
    /// rates. `NL80211_ATTR_BSS_BASIC_RATES` uses 100 kbit/s units without
    /// the basic bit.
    pub(crate) fn encoded_rate_sets(
        &self,
    ) -> Result<(Vec<u8>, Vec<u8>), WifiError> {
        let (supported_100kbps, basic_100kbps) = self.rate_sets()?;
        let mut supported = supported_100kbps
            .into_iter()
            .map(|rate| {
                let encoded = (rate / 5) as u8;
                if basic_100kbps.contains(&rate) {
                    encoded | 0x80
                } else {
                    encoded
                }
            })
            .collect::<Vec<_>>();
        if self.require_ht {
            supported.push(HT_PHY_RATE);
        }
        if self.require_vht {
            supported.push(VHT_PHY_RATE);
        }
        if self.require_he {
            supported.push(HE_PHY_RATE);
        }
        let basic = basic_100kbps
            .into_iter()
            .map(|rate| (rate / 5) as u8)
            .collect();
        Ok((supported, basic))
    }
}

/// Operating channel width.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(try_from = "u16", into = "u16")]
pub enum ChannelWidth {
    #[default]
    Mhz20 = 20,
    Mhz40 = 40,
    Mhz80 = 80,
    Mhz160 = 160,
    Mhz320 = 320,
}

impl TryFrom<u16> for ChannelWidth {
    type Error = String;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            20 => Ok(Self::Mhz20),
            40 => Ok(Self::Mhz40),
            80 => Ok(Self::Mhz80),
            160 => Ok(Self::Mhz160),
            320 => Ok(Self::Mhz320),
            _ => Err(format!("unsupported channel width {value} MHz")),
        }
    }
}

impl From<ChannelWidth> for u16 {
    fn from(value: ChannelWidth) -> Self {
        value as u16
    }
}

/// Configured radio band.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum RadioBand {
    #[default]
    Auto,
    Ghz2,
    Ghz5,
    Ghz6,
}

fn normalize_rates(
    rates: &[u16],
    hw_mode: &str,
    field: &str,
) -> Result<Vec<u16>, WifiError> {
    if rates.is_empty() {
        return Err(WifiError::new(
            ErrorKind::InvalidConfig,
            format!("{field} must not be empty"),
        ));
    }
    let mut seen = [false; LEGACY_RATES.len()];
    for rate in rates {
        let Some(index) =
            LEGACY_RATES.iter().position(|candidate| candidate == rate)
        else {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                format!("invalid legacy rate {rate} in {field}"),
            ));
        };
        if seen[index] {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                format!("duplicate rate {rate} in {field}"),
            ));
        }
        seen[index] = true;
        if !rate_allowed_in_mode(*rate, hw_mode) {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                format!(
                    "rate {rate} in {field} is not valid for hw_mode {hw_mode}"
                ),
            ));
        }
    }
    Ok(LEGACY_RATES
        .iter()
        .copied()
        .filter(|rate| rates.contains(rate))
        .collect())
}

fn rate_allowed_in_mode(rate: u16, hw_mode: &str) -> bool {
    match hw_mode {
        "a" => !matches!(rate, 10 | 20 | 55 | 110),
        "b" => matches!(rate, 10 | 20 | 55 | 110),
        "g" => true,
        _ => false,
    }
}

/// One BSS (SSID) on a radio.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BssConfig {
    pub ssid: String,
    /// Interface name. The primary BSS uses the radio interface; secondary
    /// BSSes get a generated name when this is absent.
    #[serde(default)]
    pub interface: Option<String>,
    /// BSSID (AP MAC address). Required for secondary BSSes.
    #[serde(
        default,
        serialize_with = "serialize_opt_mac",
        deserialize_with = "deserialize_opt_mac"
    )]
    pub bssid: Option<[u8; 6]>,
    /// Delivery Traffic Indication Message period.
    #[serde(default = "default_dtim_period")]
    pub dtim_period: u8,
    /// Hostapd-compatible hidden SSID mode: 0 visible, 1 zero-length
    /// SSID, or 2 zero-filled SSID contents.
    #[serde(default)]
    pub ignore_broadcast_ssid: IgnoreBroadcastSsid,
    /// Legacy boolean hidden-SSID option. It selects mode 1 unless
    /// `ignore_broadcast_ssid` explicitly selects a nonzero mode.
    #[serde(default)]
    pub hidden: bool,
    /// Advertise Wi-Fi Multimedia (WMM) QoS capabilities.
    #[serde(default)]
    pub wmm_enabled: bool,
    /// Advertise U-APSD support in the WMM QoS Information field. This
    /// requires `wmm_enabled` and wiphy support.
    #[serde(default)]
    pub wmm_uapsd: bool,
    /// Maximum number of associated stations. Hostapd's default and the
    /// AID-space limit are 2007; zero rejects every new association.
    #[serde(default = "default_max_num_sta")]
    pub max_num_sta: u16,
    /// Inactivity timeout in seconds. Zero disables the kernel timer.
    #[serde(default = "default_ap_max_inactivity")]
    pub ap_max_inactivity: u16,
    /// Maximum accepted association listen interval. Hostapd's default
    /// of 65535 accepts every 16-bit value; smaller limits reject
    /// associations with status 51.
    #[serde(default = "default_max_listen_interval")]
    pub max_listen_interval: u16,
    /// Linux bridge master to which the AP interface is attached.
    #[serde(default)]
    pub bridge: Option<String>,
    /// Prevent direct station-to-station forwarding inside the BSS.
    #[serde(default)]
    pub ap_isolate: bool,
    /// Hostapd-compatible MAC filtering policy.
    #[serde(default)]
    pub macaddr_acl: MacAddrAcl,
    /// File containing one accepted station MAC address per line.
    #[serde(default)]
    pub accept_mac_file: Option<PathBuf>,
    /// File containing one denied station MAC address per line.
    #[serde(default)]
    pub deny_mac_file: Option<PathBuf>,
    /// GTK/IGTK rekey interval in seconds. Zero disables group rekeying.
    #[serde(default = "default_wpa_group_rekey")]
    pub wpa_group_rekey: u32,
    /// PTK rekey interval in seconds. Zero disables PTK rekeying.
    #[serde(default)]
    pub wpa_ptk_rekey: u32,
    #[serde(default)]
    pub bss_transition: bool,
    #[serde(default)]
    pub rrm_neighbor_report: bool,
    #[serde(default)]
    pub nas_identifier: Option<String>,
    #[serde(default)]
    pub security: SecurityConfig,
}

impl BssConfig {
    /// A visible, open BSS with the given SSID.
    pub fn new(ssid: &str) -> Self {
        Self {
            ssid: ssid.to_string(),
            interface: None,
            bssid: None,
            dtim_period: default_dtim_period(),
            ignore_broadcast_ssid: IgnoreBroadcastSsid::Visible,
            hidden: false,
            wmm_enabled: false,
            wmm_uapsd: false,
            max_num_sta: default_max_num_sta(),
            ap_max_inactivity: default_ap_max_inactivity(),
            max_listen_interval: default_max_listen_interval(),
            bridge: None,
            ap_isolate: false,
            macaddr_acl: MacAddrAcl::default(),
            accept_mac_file: None,
            deny_mac_file: None,
            wpa_group_rekey: default_wpa_group_rekey(),
            wpa_ptk_rekey: 0,
            bss_transition: false,
            rrm_neighbor_report: false,
            nas_identifier: None,
            security: SecurityConfig::default(),
        }
    }

    /// Enable 802.11v BSS Transition Management.
    pub fn with_bss_transition(mut self) -> Self {
        self.bss_transition = true;
        self
    }

    /// Enable 802.11k Radio Measurement / neighbor reports.
    pub fn with_rrm_neighbor_report(mut self) -> Self {
        self.rrm_neighbor_report = true;
        self
    }

    /// Effective hidden-SSID mode, honoring the legacy `hidden` flag.
    pub(crate) fn hidden_ssid_mode(&self) -> IgnoreBroadcastSsid {
        if self.ignore_broadcast_ssid != IgnoreBroadcastSsid::Visible {
            self.ignore_broadcast_ssid
        } else if self.hidden {
            IgnoreBroadcastSsid::ZeroLength
        } else {
            IgnoreBroadcastSsid::Visible
        }
    }
}

/// Hostapd-compatible `macaddr_acl` policy.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(try_from = "u8", into = "u8")]
pub enum MacAddrAcl {
    /// Accept stations unless they are in the deny list.
    #[default]
    AcceptUnlessDenied,
    /// Reject stations unless they are in the accept list.
    DenyUnlessAccepted,
}

impl TryFrom<u8> for MacAddrAcl {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::AcceptUnlessDenied),
            1 => Ok(Self::DenyUnlessAccepted),
            _ => Err(format!("invalid macaddr_acl mode {value}")),
        }
    }
}

impl From<MacAddrAcl> for u8 {
    fn from(value: MacAddrAcl) -> Self {
        match value {
            MacAddrAcl::AcceptUnlessDenied => 0,
            MacAddrAcl::DenyUnlessAccepted => 1,
        }
    }
}

/// Hostapd-compatible `ignore_broadcast_ssid` mode.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(try_from = "u8", into = "u8")]
pub enum IgnoreBroadcastSsid {
    /// Advertise the SSID normally (mode 0).
    #[default]
    Visible,
    /// Advertise a zero-length SSID (mode 1).
    ZeroLength,
    /// Advertise an SSID element with the same length and zero contents
    /// (mode 2).
    ZeroContents,
}

impl TryFrom<u8> for IgnoreBroadcastSsid {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Visible),
            1 => Ok(Self::ZeroLength),
            2 => Ok(Self::ZeroContents),
            _ => Err(format!("invalid ignore_broadcast_ssid mode {value}")),
        }
    }
}

impl From<IgnoreBroadcastSsid> for u8 {
    fn from(value: IgnoreBroadcastSsid) -> Self {
        match value {
            IgnoreBroadcastSsid::Visible => 0,
            IgnoreBroadcastSsid::ZeroLength => 1,
            IgnoreBroadcastSsid::ZeroContents => 2,
        }
    }
}

impl SecurityConfig {
    /// WPA2-PSK with a passphrase.
    pub fn wpa2_psk(passphrase: &str) -> Self {
        Self {
            mode: SecurityMode::Wpa2Psk,
            passphrase: Some(passphrase.to_string()),
            ..Default::default()
        }
    }

    /// WPA3-SAE with a password.
    pub fn sae(password: &str) -> Self {
        Self {
            mode: SecurityMode::Sae,
            sae_password: Some(password.to_string()),
            pmf: Pmf::Required,
            ..Default::default()
        }
    }
}

/// Security configuration of a BSS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default)]
    pub mode: SecurityMode,
    /// WPA-PSK passphrase (8..=63 ASCII characters) or 64 hex digits.
    #[serde(default)]
    pub passphrase: Option<String>,
    /// Hostapd-style per-station PSK file. Each non-comment line contains
    /// `MAC PSK`; a zero MAC acts as the wildcard entry.
    #[serde(default)]
    pub wpa_psk_file: Option<PathBuf>,
    /// SAE password (or SAE password identifier password).
    #[serde(default)]
    pub sae_password: Option<String>,
    /// SAE password identifier.
    #[serde(default)]
    pub sae_password_id: Option<String>,
    #[serde(default)]
    pub sae_pwe: SaePwe,
    /// Accepted SAE finite-cyclic groups in preference order.
    #[serde(default = "default_sae_groups")]
    pub sae_groups: Vec<u16>,
    #[serde(default)]
    pub pmf: Pmf,
    #[serde(default)]
    pub pairwise_cipher: Cipher,
    #[serde(default)]
    pub group_cipher: Cipher,
    #[serde(default)]
    pub group_mgmt_cipher: Cipher,
    /// Transition Disable KDE bitmap, e.g. `0x08`.
    #[serde(default)]
    pub transition_disable: Option<u8>,
    #[serde(default)]
    pub extended_key_id: bool,
    /// `anti_clogging_threshold`: 0 requires an anti-clogging token for
    /// every SAE commit.
    #[serde(default)]
    pub anti_clogging_threshold: Option<u32>,
    /// PMKSA cache lifetime in seconds. Zero disables PMKSA caching.
    #[serde(default = "default_pmksa_cache_lifetime")]
    pub pmksa_cache_lifetime: u32,
    /// Opportunistic Key Caching across BSSes of the same PSK ESS.
    #[serde(default)]
    pub okc: bool,
    #[serde(default)]
    pub ft: Option<FtConfig>,
    #[serde(default)]
    pub eap: Option<EapServerConfig>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            mode: SecurityMode::default(),
            passphrase: None,
            wpa_psk_file: None,
            sae_password: None,
            sae_password_id: None,
            sae_pwe: SaePwe::default(),
            sae_groups: default_sae_groups(),
            pmf: Pmf::default(),
            pairwise_cipher: Cipher::default(),
            group_cipher: Cipher::default(),
            group_mgmt_cipher: Cipher::default(),
            transition_disable: None,
            extended_key_id: false,
            anti_clogging_threshold: None,
            pmksa_cache_lifetime: default_pmksa_cache_lifetime(),
            okc: false,
            ft: None,
            eap: None,
        }
    }
}

/// Security mode of a BSS.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityMode {
    #[default]
    Open,
    Wpa2Psk,
    Wpa2PskSha256,
    Sae,
    Owe,
    Wpa2Eap,
    Wpa3Eap,
    FtPsk,
    FtSae,
}

/// SAE PWE derivation mode of the AP.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum SaePwe {
    #[default]
    Auto,
    H2e,
    Hnp,
}

/// Management frame protection policy.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Pmf {
    #[default]
    Disabled,
    Optional,
    Required,
}

/// Cipher suite names used in the YAML configuration.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub enum Cipher {
    #[default]
    #[serde(rename = "ccmp")]
    Ccmp128,
    #[serde(rename = "tkip")]
    Tkip,
    #[serde(rename = "bip-cmac-128")]
    BipCmac128,
    #[serde(rename = "bip-gmac-256")]
    BipGmac256,
}

/// Fast BSS Transition AP configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FtConfig {
    /// Mobility domain, 2 octets hex (e.g. `a1b2`).
    #[serde(default)]
    pub mobility_domain: Option<String>,
    #[serde(default)]
    pub r0_key_lifetime: Option<u32>,
    #[serde(default)]
    pub pmk_r1_push: bool,
    #[serde(default)]
    pub r0kh: Vec<R0khEntry>,
    #[serde(default)]
    pub r1kh: Vec<R1khEntry>,
}

/// R0KH key entry (`r0kh=<bssid> <nas-id> <key>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R0khEntry {
    pub bssid: String,
    pub nas_id: String,
    pub key: String,
}

/// R1KH key entry (`r1kh=<bssid> <key>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R1khEntry {
    pub bssid: String,
    pub key: String,
}

/// Internal EAP-TLS server configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EapServerConfig {
    pub ca_cert: String,
    pub server_cert: String,
    pub private_key: String,
    /// EAP user file (only EAP-TLS users are accepted).
    #[serde(default)]
    pub users: Option<String>,
}

impl ApConfig {
    /// Load and deserialize a YAML configuration file.
    pub fn load(path: &Path) -> Result<Self, WifiError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            WifiError::new(
                ErrorKind::InvalidConfig,
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
        let config: Self = rmsd_yaml::from_str(&content).map_err(|e| {
            WifiError::new(
                ErrorKind::InvalidConfig,
                format!("invalid YAML in {}: {e}", path.display()),
            )
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Serialize this configuration to YAML (used by the tests).
    pub fn to_yaml(&self) -> Result<String, WifiError> {
        rmsd_yaml::to_string(self).map_err(|e| {
            WifiError::new(
                ErrorKind::InvalidConfig,
                format!("failed to serialize AP config: {e}"),
            )
        })
    }

    pub(crate) fn validate(&self) -> Result<(), WifiError> {
        if self.radios.is_empty() {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                "no radios configured",
            ));
        }
        let mut regulatory_country = None;
        for radio in &self.radios {
            if radio.beacon_int == 0 {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "beacon_int must be greater than zero",
                ));
            }
            radio.frequency()?;
            if radio.require_ht && !radio.ieee80211n {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "require_ht requires ieee80211n",
                ));
            }
            if radio.require_vht && !radio.ieee80211ac {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "require_vht requires ieee80211ac",
                ));
            }
            if radio.require_he && !radio.ieee80211ax {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "require_he requires ieee80211ax",
                ));
            }
            if radio.require_eht && !radio.ieee80211be {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "require_eht requires ieee80211be",
                ));
            }
            if radio.ieee80211ac && !radio.ieee80211n {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "ieee80211ac requires ieee80211n",
                ));
            }
            if radio.ieee80211ax && !radio.ieee80211n && !radio.is_6ghz() {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "ieee80211ax requires ieee80211n",
                ));
            }
            if radio.is_6ghz() && !radio.ieee80211ax {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "6 GHz operation requires ieee80211ax",
                ));
            }
            if radio.is_6ghz() && (radio.ieee80211n || radio.ieee80211ac) {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "6 GHz operation does not use HT or VHT",
                ));
            }
            if radio.ieee80211be && !radio.ieee80211ax {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "ieee80211be requires ieee80211ax",
                ));
            }
            if radio.ieee80211n && radio.hw_mode == "b" {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "ieee80211n is not valid with hw_mode b",
                ));
            }
            if radio.ieee80211ac && radio.hw_mode != "a" {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "ieee80211ac requires hw_mode a",
                ));
            }
            if radio.ieee80211ax
                && radio.channel_width == ChannelWidth::Mhz80
                && !radio.ieee80211ac
                && !radio.is_6ghz()
            {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "80 MHz HE operation requires ieee80211ac",
                ));
            }
            match radio.channel_width {
                ChannelWidth::Mhz20 => {
                    if radio.secondary_channel.is_some() {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            "secondary_channel requires 40 MHz operation",
                        ));
                    }
                    if radio.center_channel.is_some() {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            "center_channel requires 80 MHz operation",
                        ));
                    }
                }
                ChannelWidth::Mhz40 => {
                    if !radio.ieee80211n && !radio.is_6ghz() {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            "40 MHz operation requires ieee80211n",
                        ));
                    }
                    if !matches!(radio.secondary_channel, Some(-1 | 1)) {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            "40 MHz operation requires secondary_channel -1 \
                             or 1",
                        ));
                    }
                    if radio.center_channel.is_some() {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            "center_channel requires 80 MHz operation",
                        ));
                    }
                }
                ChannelWidth::Mhz80 => {
                    if !radio.ieee80211ac && !radio.is_6ghz() {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            "80 MHz operation requires ieee80211ac",
                        ));
                    }
                    if radio.secondary_channel.is_some() {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            "80 MHz operation does not use secondary_channel",
                        ));
                    }
                    if radio.center_channel.is_none() {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            "80 MHz operation requires center_channel",
                        ));
                    }
                }
                ChannelWidth::Mhz160 | ChannelWidth::Mhz320 => {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!(
                            "{} MHz operation is not supported",
                            u16::from(radio.channel_width)
                        ),
                    ));
                }
            }
            if radio.bss.is_empty() {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "a radio has no BSS configured",
                ));
            }
            radio.rate_sets()?;
            let country = radio.country_code()?;
            if country.is_some_and(|country| {
                regulatory_country
                    .is_some_and(|configured| configured != country)
            }) {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "all radios must use the same regulatory country",
                ));
            }
            if country.is_some() {
                regulatory_country = country;
            }
            if radio.ieee80211d && country.is_none() {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "ieee80211d requires country",
                ));
            }
            if radio.ieee80211h && country.is_none() {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "ieee80211h requires country",
                ));
            }
            for (i, bss) in radio.bss.iter().enumerate() {
                if bss.ssid.is_empty() || bss.ssid.len() > 32 {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!(
                            "SSID {:?} must contain between 1 and 32 bytes",
                            bss.ssid
                        ),
                    ));
                }
                if bss.dtim_period == 0 {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!("SSID {} has dtim_period zero", bss.ssid),
                    ));
                }
                if bss.wmm_uapsd && !bss.wmm_enabled {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!(
                            "SSID {} enables wmm_uapsd without wmm_enabled",
                            bss.ssid
                        ),
                    ));
                }
                if (radio.ieee80211n || radio.ieee80211ax) && !bss.wmm_enabled {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!(
                            "SSID {} enables HT or HE without WMM",
                            bss.ssid
                        ),
                    ));
                }
                if bss.bridge.as_ref().is_some_and(String::is_empty) {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!("SSID {} has an empty bridge name", bss.ssid),
                    ));
                }
                for (field, path) in [
                    ("accept_mac_file", bss.accept_mac_file.as_ref()),
                    ("deny_mac_file", bss.deny_mac_file.as_ref()),
                ] {
                    if path.is_some_and(|path| path.as_os_str().is_empty()) {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            format!("SSID {} has an empty {field}", bss.ssid),
                        ));
                    }
                }
                if let Some(path) = &bss.security.wpa_psk_file {
                    if path.as_os_str().is_empty() {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            format!(
                                "SSID {} has an empty wpa_psk_file",
                                bss.ssid
                            ),
                        ));
                    }
                    if !matches!(
                        bss.security.mode,
                        SecurityMode::Wpa2Psk
                            | SecurityMode::Wpa2PskSha256
                            | SecurityMode::FtPsk
                    ) {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            format!(
                                "SSID {} configures wpa_psk_file for non-PSK \
                                 security",
                                bss.ssid
                            ),
                        ));
                    }
                }
                if bss.security.okc
                    && !matches!(
                        bss.security.mode,
                        SecurityMode::Wpa2Psk | SecurityMode::Wpa2PskSha256
                    )
                {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!(
                            "SSID {} enables okc outside a WPA2-PSK mode",
                            bss.ssid
                        ),
                    ));
                }
                if bss.max_num_sta > 2007 {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!(
                            "SSID {} has max_num_sta {} outside 0..=2007",
                            bss.ssid, bss.max_num_sta
                        ),
                    ));
                }
                if bss.security.sae_groups.is_empty() {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!("SSID {} has no SAE groups", bss.ssid),
                    ));
                }
                let mut seen_sae_groups = std::collections::HashSet::new();
                for group in &bss.security.sae_groups {
                    if !seen_sae_groups.insert(*group) {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            format!(
                                "SSID {} has duplicate SAE group {group}",
                                bss.ssid
                            ),
                        ));
                    }
                    if !SUPPORTED_SAE_GROUPS.contains(group) {
                        return Err(WifiError::new(
                            ErrorKind::InvalidConfig,
                            format!(
                                "SSID {} configures unsupported SAE group \
                                 {group}; supported groups: {}",
                                bss.ssid,
                                SUPPORTED_SAE_GROUPS
                                    .iter()
                                    .map(u16::to_string)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                        ));
                    }
                }
                if i > 0 && bss.bssid.is_none() && bss.interface.is_none() {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        format!(
                            "secondary BSS {} on SSID {} needs a BSSID or \
                             interface",
                            i, bss.ssid
                        ),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn default_channel() -> u32 {
    1
}

fn default_hw_mode() -> String {
    "g".to_string()
}

fn default_beacon_interval() -> u16 {
    100
}

fn default_dtim_period() -> u8 {
    2
}

fn default_max_num_sta() -> u16 {
    2007
}

fn default_ap_max_inactivity() -> u16 {
    300
}

fn default_max_listen_interval() -> u16 {
    u16::MAX
}

fn default_pmksa_cache_lifetime() -> u32 {
    43200
}

fn default_wpa_group_rekey() -> u32 {
    600
}

fn default_sae_groups() -> Vec<u16> {
    SUPPORTED_SAE_GROUPS.to_vec()
}

fn serialize_opt_mac<S>(
    mac: &Option<[u8; 6]>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match mac {
        Some(mac) => serializer.serialize_some(&format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        )),
        None => serializer.serialize_none(),
    }
}

fn deserialize_opt_mac<'de, D>(
    deserializer: D,
) -> Result<Option<[u8; 6]>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    match value {
        None => Ok(None),
        Some(value) => parse_mac(&value)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn parse_mac(value: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address {value}"));
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16)
            .map_err(|e| format!("invalid MAC address {value}: {e}"))?;
    }
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bss(ssid: &str) -> BssConfig {
        BssConfig {
            ssid: ssid.to_string(),
            interface: None,
            bssid: Some([0x02, 0, 0, 0, 7, 0]),
            dtim_period: 2,
            ignore_broadcast_ssid: IgnoreBroadcastSsid::Visible,
            hidden: false,
            wmm_enabled: false,
            wmm_uapsd: false,
            max_num_sta: 2007,
            ap_max_inactivity: 300,
            max_listen_interval: u16::MAX,
            bridge: None,
            ap_isolate: false,
            macaddr_acl: MacAddrAcl::default(),
            accept_mac_file: None,
            deny_mac_file: None,
            wpa_group_rekey: default_wpa_group_rekey(),
            wpa_ptk_rekey: 0,
            bss_transition: true,
            rrm_neighbor_report: true,
            nas_identifier: None,
            security: SecurityConfig {
                mode: SecurityMode::Wpa2Psk,
                passphrase: Some("12345678".to_string()),
                ..Default::default()
            },
        }
    }

    #[test]
    fn max_listen_interval_defaults_to_hostapd_limit() {
        let default: BssConfig =
            rmsd_yaml::from_str("ssid: test").expect("parse BSS");
        assert_eq!(default.max_listen_interval, u16::MAX);

        let limited: BssConfig =
            rmsd_yaml::from_str("ssid: test\nmax_listen_interval: 3")
                .expect("parse BSS");
        assert_eq!(limited.max_listen_interval, 3);
    }

    #[test]
    fn yaml_roundtrip() {
        let config = ApConfig {
            control_socket: Some("/tmp/shuli-apd-test.sock".into()),
            radios: vec![RadioConfig {
                phy: Some("phy1".to_string()),
                interface: Some("wifi_ap".to_string()),
                channel: 1,
                hw_mode: "g".to_string(),
                band: Default::default(),
                beacon_int: 200,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("Test-WIFI-PSK")],
            }],
        };
        let yaml = config.to_yaml().unwrap();
        let parsed: ApConfig = rmsd_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed.radios.len(), 1);
        assert_eq!(parsed.radios[0].bss[0].ssid, "Test-WIFI-PSK");
        assert_eq!(parsed.radios[0].bss[0].bssid, Some([0x02, 0, 0, 0, 7, 0]));
        assert_eq!(parsed.radios[0].beacon_int, 200);
        assert_eq!(parsed.radios[0].bss[0].dtim_period, 2);
        assert_eq!(
            parsed.radios[0].bss[0].security.mode,
            SecurityMode::Wpa2Psk
        );
    }

    #[test]
    fn rejects_zero_beacon_interval_and_dtim_period() {
        let mut config = ApConfig {
            control_socket: None,
            radios: vec![RadioConfig {
                phy: None,
                interface: Some("wlan0".to_string()),
                channel: 1,
                hw_mode: "g".to_string(),
                band: Default::default(),
                beacon_int: 0,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("test")],
            }],
        };
        assert!(config.validate().is_err());

        config.radios[0].beacon_int = 100;
        config.radios[0].bss[0].dtim_period = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rate_sets_validate_band_and_basic_subset() {
        let mut radio = RadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 36,
            hw_mode: "a".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: Some(vec![120, 240, 60]),
            basic_rates: Some(vec![120, 240]),
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        };
        let (supported, basic) = radio.rate_sets().unwrap();
        assert_eq!(supported, vec![60, 120, 240]);
        assert_eq!(basic, vec![120, 240]);

        radio.supported_rates = Some(vec![10, 60]);
        assert!(radio.rate_sets().is_err());

        radio.supported_rates = Some(vec![60, 120]);
        radio.basic_rates = Some(vec![240]);
        assert!(radio.rate_sets().is_err());
    }

    #[test]
    fn rate_set_encoding_matches_each_nl80211_interface() {
        let radio = RadioConfig {
            phy: None,
            interface: Some("wlan0".to_string()),
            channel: 36,
            hw_mode: "a".to_string(),
            band: Default::default(),
            beacon_int: 100,
            supported_rates: Some(vec![60, 120, 240]),
            basic_rates: Some(vec![60, 240]),
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: Default::default(),
            secondary_channel: None,
            center_channel: None,
            ieee80211ac: false,
            require_vht: false,
            ieee80211ax: false,
            require_he: false,
            ieee80211be: false,
            require_eht: false,
            acs: false,
            ieee80211h: false,
            bss: vec![bss("test")],
        };
        let (supported, basic) = radio.encoded_rate_sets().unwrap();
        assert_eq!(supported, vec![0x8c, 0x18, 0xb0]);
        assert_eq!(basic, vec![12, 48]);
    }

    #[test]
    fn required_ht_adds_the_phy_selector_and_requires_wmm() {
        let mut radio = RadioConfig {
            channel: 6,
            hw_mode: "g".to_string(),
            band: Default::default(),
            ieee80211n: true,
            require_ht: true,
            channel_width: ChannelWidth::Mhz20,
            bss: vec![bss("test")],
            ..Default::default()
        };
        assert_eq!(radio.encoded_rate_sets().unwrap().0.last(), Some(&0xff));

        let config = ApConfig {
            control_socket: None,
            radios: vec![radio.clone()],
        };
        assert!(config.validate().is_err());

        radio.bss[0].wmm_enabled = true;
        let config = ApConfig {
            control_socket: None,
            radios: vec![radio],
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn required_vht_validates_dependencies_and_80mhz_center() {
        let mut radio = RadioConfig {
            channel: 36,
            hw_mode: "a".to_string(),
            band: Default::default(),
            ieee80211n: true,
            require_ht: true,
            ieee80211ac: true,
            require_vht: true,
            channel_width: ChannelWidth::Mhz80,
            center_channel: Some(42),
            bss: vec![bss("vht")],
            ..Default::default()
        };
        radio.bss[0].wmm_enabled = true;
        let rates = radio.encoded_rate_sets().unwrap().0;
        assert!(rates.contains(&0xff));
        assert!(rates.contains(&0xfe));
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio.clone()],
            }
            .validate()
            .is_ok()
        );

        radio.center_channel = None;
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio.clone()],
            }
            .validate()
            .is_err()
        );
        radio.center_channel = Some(42);
        radio.ieee80211ac = false;
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio],
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn required_he_adds_its_selector_and_requires_ax() {
        let mut radio = RadioConfig {
            channel: 36,
            hw_mode: "a".to_string(),
            band: Default::default(),
            ieee80211n: true,
            require_ht: true,
            ieee80211ac: true,
            require_vht: true,
            ieee80211ax: true,
            require_he: true,
            channel_width: ChannelWidth::Mhz80,
            center_channel: Some(42),
            bss: vec![bss("he")],
            ..Default::default()
        };
        radio.bss[0].wmm_enabled = true;
        let rates = radio.encoded_rate_sets().unwrap().0;
        assert_eq!(rates.last(), Some(&0xfa));
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio.clone()],
            }
            .validate()
            .is_ok()
        );

        radio.ieee80211ax = false;
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio],
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn six_ghz_maps_channels_and_rejects_legacy_ht_vht() {
        let mut radio = RadioConfig {
            channel: 37,
            hw_mode: "a".to_string(),
            band: RadioBand::Ghz6,
            ieee80211ax: true,
            require_he: true,
            channel_width: ChannelWidth::Mhz80,
            center_channel: Some(47),
            bss: vec![bss("6ghz")],
            ..Default::default()
        };
        radio.bss[0].wmm_enabled = true;
        assert_eq!(radio.frequency().unwrap(), 6135);
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio.clone()],
            }
            .validate()
            .is_ok()
        );

        radio.ieee80211n = true;
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio],
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn required_eht_requires_ieee80211be_and_he() {
        let mut radio = RadioConfig {
            channel: 36,
            hw_mode: "a".to_string(),
            ieee80211n: true,
            ieee80211ac: true,
            ieee80211ax: true,
            ieee80211be: true,
            require_eht: true,
            channel_width: ChannelWidth::Mhz80,
            center_channel: Some(42),
            bss: vec![bss("eht")],
            ..Default::default()
        };
        radio.bss[0].wmm_enabled = true;
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio.clone()],
            }
            .validate()
            .is_ok()
        );
        radio.ieee80211ax = false;
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio],
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn dfs_requires_a_regulatory_country() {
        let mut radio = RadioConfig {
            channel: 52,
            hw_mode: "a".to_string(),
            country: Some("CN".to_string()),
            ieee80211h: true,
            bss: vec![bss("dfs")],
            ..Default::default()
        };
        radio.bss[0].wmm_enabled = true;
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio.clone()],
            }
            .validate()
            .is_ok()
        );
        radio.country = None;
        assert!(
            ApConfig {
                control_socket: None,
                radios: vec![radio],
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn hidden_ssid_modes_accept_hostapd_numbers_and_legacy_boolean() {
        let bss: BssConfig =
            rmsd_yaml::from_str("ssid: hidden\nignore_broadcast_ssid: 2\n")
                .unwrap();
        assert_eq!(bss.hidden_ssid_mode(), IgnoreBroadcastSsid::ZeroContents);

        let bss: BssConfig =
            rmsd_yaml::from_str("ssid: legacy\nhidden: true\n").unwrap();
        assert_eq!(bss.hidden_ssid_mode(), IgnoreBroadcastSsid::ZeroLength);
        assert!(
            rmsd_yaml::from_str::<BssConfig>(
                "ssid: invalid\nignore_broadcast_ssid: 3\n"
            )
            .is_err()
        );
    }

    #[test]
    fn uapsd_requires_wmm() {
        let mut config = ApConfig {
            control_socket: None,
            radios: vec![RadioConfig {
                phy: None,
                interface: Some("wlan0".to_string()),
                channel: 1,
                hw_mode: "g".to_string(),
                band: Default::default(),
                beacon_int: 100,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("test")],
            }],
        };
        config.radios[0].bss[0].wmm_uapsd = true;
        assert!(config.validate().is_err());
        config.radios[0].bss[0].wmm_enabled = true;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn station_limit_must_fit_the_aid_space() {
        let mut config = ApConfig {
            control_socket: None,
            radios: vec![RadioConfig {
                phy: None,
                interface: Some("wlan0".to_string()),
                channel: 1,
                hw_mode: "g".to_string(),
                band: Default::default(),
                beacon_int: 100,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("test")],
            }],
        };
        config.radios[0].bss[0].max_num_sta = 0;
        assert!(config.validate().is_ok());
        config.radios[0].bss[0].max_num_sta = 2008;
        assert!(config.validate().is_err());
        config.radios[0].bss[0].max_num_sta = 2007;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn regulatory_country_is_validated_and_consistent() {
        let mut config = ApConfig {
            control_socket: None,
            radios: vec![RadioConfig {
                phy: None,
                interface: Some("wlan0".to_string()),
                channel: 36,
                hw_mode: "a".to_string(),
                band: Default::default(),
                beacon_int: 100,
                supported_rates: None,
                basic_rates: None,
                country: Some("cn".to_string()),
                ieee80211d: true,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("test")],
            }],
        };
        assert_eq!(config.radios[0].country_code().unwrap(), Some(*b"CN"));
        assert!(config.validate().is_ok());

        config.radios[0].country = Some("C1".to_string());
        assert!(config.validate().is_err());
        config.radios[0].country = None;
        assert!(config.validate().is_err());
    }

    #[test]
    fn validates_ssid_length_and_radio_channel() {
        let mut config = ApConfig {
            control_socket: None,
            radios: vec![RadioConfig {
                phy: None,
                interface: Some("wlan0".to_string()),
                channel: 1,
                hw_mode: "g".to_string(),
                band: Default::default(),
                beacon_int: 100,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("test")],
            }],
        };
        config.radios[0].bss[0].ssid.clear();
        assert!(config.validate().is_err());
        config.radios[0].bss[0].ssid = "x".repeat(33);
        assert!(config.validate().is_err());
        config.radios[0].bss[0].ssid = "x".repeat(32);
        assert!(config.validate().is_ok());

        config.radios[0].hw_mode = "a".to_string();
        config.radios[0].channel = 14;
        assert!(config.validate().is_err());
        config.radios[0].channel = 36;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn sae_groups_default_to_p256_and_validate_the_accepted_set() {
        let mut config = ApConfig {
            control_socket: None,
            radios: vec![RadioConfig {
                phy: None,
                interface: Some("wlan0".to_string()),
                channel: 1,
                hw_mode: "g".to_string(),
                band: Default::default(),
                beacon_int: 100,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("test")],
            }],
        };
        config.radios[0].bss[0].security.mode = SecurityMode::Sae;
        config.radios[0].bss[0].security.sae_password =
            Some("12345678".to_string());
        assert_eq!(config.radios[0].bss[0].security.sae_groups, vec![19]);
        assert!(config.validate().is_ok());

        config.radios[0].bss[0].security.sae_groups = vec![20];
        assert!(config.validate().is_err());
        config.radios[0].bss[0].security.sae_groups = vec![19, 19];
        assert!(config.validate().is_err());
        config.radios[0].bss[0].security.sae_groups.clear();
        assert!(config.validate().is_err());
    }

    #[test]
    fn psk_file_is_limited_to_psk_modes_and_requires_a_path() {
        let mut config = ApConfig {
            control_socket: None,
            radios: vec![RadioConfig {
                phy: None,
                interface: Some("wlan0".to_string()),
                channel: 1,
                hw_mode: "g".to_string(),
                band: Default::default(),
                beacon_int: 100,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("test")],
            }],
        };
        config.radios[0].bss[0].security.wpa_psk_file =
            Some(PathBuf::from("station-psks"));
        assert!(config.validate().is_ok());
        config.radios[0].bss[0].security.mode = SecurityMode::FtPsk;
        assert!(config.validate().is_ok());

        config.radios[0].bss[0].security.wpa_psk_file = Some(PathBuf::new());
        assert!(config.validate().is_err());
        config.radios[0].bss[0].security.wpa_psk_file =
            Some(PathBuf::from("station-psks"));
        config.radios[0].bss[0].security.mode = SecurityMode::Sae;
        assert!(config.validate().is_err());
    }

    #[test]
    fn okc_is_limited_to_wpa2_psk_modes() {
        let mut config = ApConfig {
            control_socket: None,
            radios: vec![RadioConfig {
                phy: None,
                interface: Some("wlan0".to_string()),
                channel: 1,
                hw_mode: "g".to_string(),
                band: Default::default(),
                beacon_int: 100,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("test")],
            }],
        };
        config.radios[0].bss[0].security.okc = true;
        assert!(config.validate().is_ok());
        config.radios[0].bss[0].security.mode = SecurityMode::Sae;
        assert!(config.validate().is_err());
    }

    #[test]
    fn bridge_name_must_not_be_empty() {
        let mut config = ApConfig {
            control_socket: None,
            radios: vec![RadioConfig {
                phy: None,
                interface: Some("wlan0".to_string()),
                channel: 1,
                hw_mode: "g".to_string(),
                band: Default::default(),
                beacon_int: 100,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                ieee80211n: false,
                require_ht: false,
                channel_width: Default::default(),
                secondary_channel: None,
                center_channel: None,
                ieee80211ac: false,
                require_vht: false,
                ieee80211ax: false,
                require_he: false,
                ieee80211be: false,
                require_eht: false,
                acs: false,
                ieee80211h: false,
                bss: vec![bss("test")],
            }],
        };
        config.radios[0].bss[0].bridge = Some("br0".to_string());
        assert!(config.validate().is_ok());
        config.radios[0].bss[0].bridge = Some(String::new());
        assert!(config.validate().is_err());
    }

    #[test]
    fn mac_acl_policy_and_files_deserialize() {
        let bss: BssConfig = rmsd_yaml::from_str(
            "ssid: filtered\nmacaddr_acl: 1\naccept_mac_file: \
             /tmp/accept\ndeny_mac_file: /tmp/deny\n",
        )
        .unwrap();
        assert_eq!(bss.macaddr_acl, MacAddrAcl::DenyUnlessAccepted);
        assert_eq!(
            bss.accept_mac_file.as_deref(),
            Some(Path::new("/tmp/accept"))
        );
        assert!(
            rmsd_yaml::from_str::<BssConfig>("ssid: invalid\nmacaddr_acl: 2\n")
                .is_err()
        );
    }
}
