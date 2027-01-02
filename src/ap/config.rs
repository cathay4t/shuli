// SPDX-License-Identifier: Apache-2.0

//! `shuli-apd` configuration.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{ApError, ApErrorKind};

/// Legacy rates in 100 kbit/s units, in the order used by hostapd.
const LEGACY_RATES: [u16; 12] =
    [10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540];
const SUPPORTED_SAE_GROUPS: [u16; 3] = shuli_core::SAE_SUPPORTED_GROUPS;
const HT_PHY_RATE: u8 = 0xff;
const VHT_PHY_RATE: u8 = 0xfe;
const HE_PHY_RATE: u8 = 0xfa;

/// Top-level daemon configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApConfig {
    /// Unix domain socket used by `shuli-apctl`.
    #[serde(default)]
    pub control_socket: Option<PathBuf>,
    /// One entry per wiphy AP radio.
    #[serde(default)]
    pub radios: Vec<ApRadioConfig>,
}

/// One AP radio (wiphy) and its BSSes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApRadioConfig {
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
    pub band: ApRadioBand,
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
    pub channel_width: ApChannelWidth,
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
    pub bss: Vec<ApBssConfig>,
}

impl Default for ApRadioConfig {
    fn default() -> Self {
        Self {
            phy: None,
            interface: None,
            channel: default_channel(),
            hw_mode: default_hw_mode(),
            band: ApRadioBand::Auto,
            beacon_int: default_beacon_interval(),
            supported_rates: None,
            basic_rates: None,
            country: None,
            ieee80211d: false,
            ieee80211n: false,
            require_ht: false,
            channel_width: ApChannelWidth::Mhz20,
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

impl ApRadioConfig {
    /// Create a radio configuration for a channel and legacy mode.
    pub fn new(channel: u32, hw_mode: impl Into<String>) -> Self {
        Self {
            channel,
            hw_mode: hw_mode.into(),
            ..Self::default()
        }
    }

    pub fn with_phy(mut self, phy: impl Into<Option<String>>) -> Self {
        self.phy = phy.into();
        self
    }

    pub fn with_interface(
        mut self,
        interface: impl Into<Option<String>>,
    ) -> Self {
        self.interface = interface.into();
        self
    }

    pub fn with_channel(mut self, channel: u32) -> Self {
        self.channel = channel;
        self
    }

    pub fn with_hw_mode(mut self, hw_mode: impl Into<String>) -> Self {
        self.hw_mode = hw_mode.into();
        self
    }

    pub fn with_band(mut self, band: ApRadioBand) -> Self {
        self.band = band;
        self
    }

    pub fn with_beacon_int(mut self, beacon_int: u16) -> Self {
        self.beacon_int = beacon_int;
        self
    }

    pub fn with_supported_rates(
        mut self,
        rates: impl Into<Option<Vec<u16>>>,
    ) -> Self {
        self.supported_rates = rates.into();
        self
    }

    pub fn with_basic_rates(
        mut self,
        rates: impl Into<Option<Vec<u16>>>,
    ) -> Self {
        self.basic_rates = rates.into();
        self
    }

    pub fn with_country(mut self, country: impl Into<Option<String>>) -> Self {
        self.country = country.into();
        self
    }

    pub fn with_ieee80211d(mut self, enabled: bool) -> Self {
        self.ieee80211d = enabled;
        self
    }

    pub fn with_ieee80211n(mut self, enabled: bool) -> Self {
        self.ieee80211n = enabled;
        self
    }

    pub fn with_require_ht(mut self, required: bool) -> Self {
        self.require_ht = required;
        self
    }

    pub fn with_channel_width(mut self, width: ApChannelWidth) -> Self {
        self.channel_width = width;
        self
    }

    pub fn with_secondary_channel(
        mut self,
        channel: impl Into<Option<i8>>,
    ) -> Self {
        self.secondary_channel = channel.into();
        self
    }

    pub fn with_center_channel(
        mut self,
        channel: impl Into<Option<u32>>,
    ) -> Self {
        self.center_channel = channel.into();
        self
    }

    pub fn with_ieee80211ac(mut self, enabled: bool) -> Self {
        self.ieee80211ac = enabled;
        self
    }

    pub fn with_require_vht(mut self, required: bool) -> Self {
        self.require_vht = required;
        self
    }

    pub fn with_ieee80211ax(mut self, enabled: bool) -> Self {
        self.ieee80211ax = enabled;
        self
    }

    pub fn with_require_he(mut self, required: bool) -> Self {
        self.require_he = required;
        self
    }

    pub fn with_ieee80211be(mut self, enabled: bool) -> Self {
        self.ieee80211be = enabled;
        self
    }

    pub fn with_require_eht(mut self, required: bool) -> Self {
        self.require_eht = required;
        self
    }

    pub fn with_acs(mut self, enabled: bool) -> Self {
        self.acs = enabled;
        self
    }

    pub fn with_ieee80211h(mut self, enabled: bool) -> Self {
        self.ieee80211h = enabled;
        self
    }

    pub fn with_bss(mut self, bss: Vec<ApBssConfig>) -> Self {
        self.bss = bss;
        self
    }

    pub(crate) fn is_6ghz(&self) -> bool {
        self.band == ApRadioBand::Ghz6
    }

    /// Validate and return the configured 80 MHz center channel for this
    /// radio's band and hardware mode.
    pub(crate) fn validated_center_channel(&self) -> Result<u32, ApError> {
        let center = self.center_channel.ok_or_else(|| {
            ApError::new(
                ApErrorKind::InvalidConfig,
                "80 MHz operation requires center_channel",
            )
        })?;
        if self.is_6ghz() {
            if !(1..=233).contains(&center) {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    format!("invalid 6 GHz center_channel {center}"),
                ));
            }
        } else {
            crate::nl::channel_frequency(center, &self.hw_mode)?;
        }
        Ok(center)
    }

    pub(crate) fn frequency(&self) -> Result<u32, ApError> {
        match self.band {
            ApRadioBand::Auto => {
                crate::nl::channel_frequency(self.channel, &self.hw_mode)
            }
            ApRadioBand::Ghz2 => {
                if !matches!(self.hw_mode.as_str(), "b" | "g") {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        "2.4 GHz band requires hw_mode b or g",
                    ));
                }
                crate::nl::channel_frequency(self.channel, &self.hw_mode)
            }
            ApRadioBand::Ghz5 => {
                if self.hw_mode != "a" {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        "5 GHz band requires hw_mode a",
                    ));
                }
                crate::nl::channel_frequency(self.channel, &self.hw_mode)
            }
            ApRadioBand::Ghz6 => {
                if self.hw_mode != "a" {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        "6 GHz band requires hw_mode a",
                    ));
                }
                if !(1..=233).contains(&self.channel) {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!("invalid 6 GHz channel {}", self.channel),
                    ));
                }
                Ok(5950 + 5 * self.channel)
            }
        }
    }

    /// Normalized two-letter regulatory country code.
    pub(crate) fn country_code(&self) -> Result<Option<[u8; 2]>, ApError> {
        let Some(country) = self.country.as_deref() else {
            return Ok(None);
        };
        let bytes = country.as_bytes();
        if bytes.len() != 2 || !bytes.iter().all(u8::is_ascii_alphabetic) {
            return Err(ApError::new(
                ApErrorKind::InvalidConfig,
                format!("invalid country code {country:?}"),
            ));
        }
        Ok(Some([
            bytes[0].to_ascii_uppercase(),
            bytes[1].to_ascii_uppercase(),
        ]))
    }

    /// Effective supported and basic rate sets in 100 kbit/s units.
    pub(crate) fn rate_sets(&self) -> Result<(Vec<u16>, Vec<u16>), ApError> {
        let default_supported: &[u16] = match self.hw_mode.as_str() {
            "a" => &LEGACY_RATES[4..],
            "b" => &LEGACY_RATES[..4],
            "g" => &LEGACY_RATES,
            other => {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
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
            return Err(ApError::new(
                ApErrorKind::InvalidConfig,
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
    ) -> Result<(Vec<u8>, Vec<u8>), ApError> {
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
#[non_exhaustive]
pub enum ApChannelWidth {
    #[default]
    Mhz20 = 20,
    Mhz40 = 40,
    Mhz80 = 80,
    Mhz160 = 160,
    Mhz320 = 320,
}

impl TryFrom<u16> for ApChannelWidth {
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

impl From<ApChannelWidth> for u16 {
    fn from(value: ApChannelWidth) -> Self {
        value as u16
    }
}

/// Configured radio band.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ApRadioBand {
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
) -> Result<Vec<u16>, ApError> {
    if rates.is_empty() {
        return Err(ApError::new(
            ApErrorKind::InvalidConfig,
            format!("{field} must not be empty"),
        ));
    }
    let mut seen = [false; LEGACY_RATES.len()];
    for rate in rates {
        let Some(index) =
            LEGACY_RATES.iter().position(|candidate| candidate == rate)
        else {
            return Err(ApError::new(
                ApErrorKind::InvalidConfig,
                format!("invalid legacy rate {rate} in {field}"),
            ));
        };
        if seen[index] {
            return Err(ApError::new(
                ApErrorKind::InvalidConfig,
                format!("duplicate rate {rate} in {field}"),
            ));
        }
        seen[index] = true;
        if !rate_allowed_in_mode(*rate, hw_mode) {
            return Err(ApError::new(
                ApErrorKind::InvalidConfig,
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
#[non_exhaustive]
pub struct ApBssConfig {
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
    pub ignore_broadcast_ssid: ApIgnoreBroadcastSsid,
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
    pub macaddr_acl: ApMacAddrAcl,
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
    pub security: ApSecurityConfig,
}

impl ApBssConfig {
    /// A visible, open BSS with the given SSID.
    pub fn new(ssid: &str) -> Self {
        Self {
            ssid: ssid.to_string(),
            interface: None,
            bssid: None,
            dtim_period: default_dtim_period(),
            ignore_broadcast_ssid: ApIgnoreBroadcastSsid::Visible,
            hidden: false,
            wmm_enabled: false,
            wmm_uapsd: false,
            max_num_sta: default_max_num_sta(),
            ap_max_inactivity: default_ap_max_inactivity(),
            max_listen_interval: default_max_listen_interval(),
            bridge: None,
            ap_isolate: false,
            macaddr_acl: ApMacAddrAcl::default(),
            accept_mac_file: None,
            deny_mac_file: None,
            wpa_group_rekey: default_wpa_group_rekey(),
            wpa_ptk_rekey: 0,
            bss_transition: false,
            rrm_neighbor_report: false,
            nas_identifier: None,
            security: ApSecurityConfig::default(),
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

    pub fn with_interface(
        mut self,
        interface: impl Into<Option<String>>,
    ) -> Self {
        self.interface = interface.into();
        self
    }

    pub fn with_bssid(mut self, bssid: impl Into<Option<[u8; 6]>>) -> Self {
        self.bssid = bssid.into();
        self
    }

    pub fn with_dtim_period(mut self, dtim_period: u8) -> Self {
        self.dtim_period = dtim_period;
        self
    }

    pub fn with_ignore_broadcast_ssid(
        mut self,
        mode: ApIgnoreBroadcastSsid,
    ) -> Self {
        self.ignore_broadcast_ssid = mode;
        self
    }

    pub fn with_hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }

    pub fn with_wmm_enabled(mut self, enabled: bool) -> Self {
        self.wmm_enabled = enabled;
        self
    }

    pub fn with_wmm_uapsd(mut self, enabled: bool) -> Self {
        self.wmm_uapsd = enabled;
        self
    }

    pub fn with_max_num_sta(mut self, limit: u16) -> Self {
        self.max_num_sta = limit;
        self
    }

    pub fn with_ap_max_inactivity(mut self, seconds: u16) -> Self {
        self.ap_max_inactivity = seconds;
        self
    }

    pub fn with_max_listen_interval(mut self, interval: u16) -> Self {
        self.max_listen_interval = interval;
        self
    }

    pub fn with_bridge(mut self, bridge: impl Into<Option<String>>) -> Self {
        self.bridge = bridge.into();
        self
    }

    pub fn with_ap_isolate(mut self, isolate: bool) -> Self {
        self.ap_isolate = isolate;
        self
    }

    pub fn with_macaddr_acl(mut self, acl: ApMacAddrAcl) -> Self {
        self.macaddr_acl = acl;
        self
    }

    pub fn with_accept_mac_file(
        mut self,
        path: impl Into<Option<PathBuf>>,
    ) -> Self {
        self.accept_mac_file = path.into();
        self
    }

    pub fn with_deny_mac_file(
        mut self,
        path: impl Into<Option<PathBuf>>,
    ) -> Self {
        self.deny_mac_file = path.into();
        self
    }

    pub fn with_wpa_group_rekey(mut self, seconds: u32) -> Self {
        self.wpa_group_rekey = seconds;
        self
    }

    pub fn with_wpa_ptk_rekey(mut self, seconds: u32) -> Self {
        self.wpa_ptk_rekey = seconds;
        self
    }

    pub fn with_nas_identifier(
        mut self,
        identifier: impl Into<Option<String>>,
    ) -> Self {
        self.nas_identifier = identifier.into();
        self
    }

    pub fn with_security(mut self, security: ApSecurityConfig) -> Self {
        self.security = security;
        self
    }

    /// Effective hidden-SSID mode, honoring the legacy `hidden` flag.
    pub(crate) fn hidden_ssid_mode(&self) -> ApIgnoreBroadcastSsid {
        if self.ignore_broadcast_ssid != ApIgnoreBroadcastSsid::Visible {
            self.ignore_broadcast_ssid
        } else if self.hidden {
            ApIgnoreBroadcastSsid::ZeroLength
        } else {
            ApIgnoreBroadcastSsid::Visible
        }
    }
}

/// Hostapd-compatible `macaddr_acl` policy.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(try_from = "u8", into = "u8")]
#[non_exhaustive]
pub enum ApMacAddrAcl {
    /// Accept stations unless they are in the deny list.
    #[default]
    AcceptUnlessDenied,
    /// Reject stations unless they are in the accept list.
    DenyUnlessAccepted,
}

impl TryFrom<u8> for ApMacAddrAcl {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::AcceptUnlessDenied),
            1 => Ok(Self::DenyUnlessAccepted),
            _ => Err(format!("invalid macaddr_acl mode {value}")),
        }
    }
}

impl From<ApMacAddrAcl> for u8 {
    fn from(value: ApMacAddrAcl) -> Self {
        match value {
            ApMacAddrAcl::AcceptUnlessDenied => 0,
            ApMacAddrAcl::DenyUnlessAccepted => 1,
        }
    }
}

/// Hostapd-compatible `ignore_broadcast_ssid` mode.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(try_from = "u8", into = "u8")]
#[non_exhaustive]
pub enum ApIgnoreBroadcastSsid {
    /// Advertise the SSID normally (mode 0).
    #[default]
    Visible,
    /// Advertise a zero-length SSID (mode 1).
    ZeroLength,
    /// Advertise an SSID element with the same length and zero contents
    /// (mode 2).
    ZeroContents,
}

impl TryFrom<u8> for ApIgnoreBroadcastSsid {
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

impl From<ApIgnoreBroadcastSsid> for u8 {
    fn from(value: ApIgnoreBroadcastSsid) -> Self {
        match value {
            ApIgnoreBroadcastSsid::Visible => 0,
            ApIgnoreBroadcastSsid::ZeroLength => 1,
            ApIgnoreBroadcastSsid::ZeroContents => 2,
        }
    }
}

impl ApSecurityConfig {
    /// Create a security configuration with the given mode and defaults.
    pub fn new(mode: ApSecurityMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    pub fn with_mode(mut self, mode: ApSecurityMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_passphrase(
        mut self,
        passphrase: impl Into<Option<String>>,
    ) -> Self {
        self.passphrase = passphrase.into();
        self
    }

    pub fn with_wpa_psk_file(
        mut self,
        path: impl Into<Option<PathBuf>>,
    ) -> Self {
        self.wpa_psk_file = path.into();
        self
    }

    pub fn with_sae_password(
        mut self,
        password: impl Into<Option<String>>,
    ) -> Self {
        self.sae_password = password.into();
        self
    }

    pub fn with_sae_password_id(
        mut self,
        identifier: impl Into<Option<String>>,
    ) -> Self {
        self.sae_password_id = identifier.into();
        self
    }

    pub fn with_sae_pwe(mut self, pwe: ApSaePwe) -> Self {
        self.sae_pwe = pwe;
        self
    }

    pub fn with_sae_groups(mut self, groups: Vec<u16>) -> Self {
        self.sae_groups = groups;
        self
    }

    pub fn with_pmf(mut self, pmf: ApPmf) -> Self {
        self.pmf = pmf;
        self
    }

    pub fn with_ocv(mut self, enabled: bool) -> Self {
        self.ocv = enabled;
        self
    }

    pub fn with_beacon_prot(mut self, enabled: bool) -> Self {
        self.beacon_prot = enabled;
        self
    }

    pub fn with_pairwise_cipher(mut self, cipher: ApCipher) -> Self {
        self.pairwise_cipher = cipher;
        self
    }

    pub fn with_group_cipher(mut self, cipher: ApCipher) -> Self {
        self.group_cipher = cipher;
        self
    }

    pub fn with_group_mgmt_cipher(mut self, cipher: ApCipher) -> Self {
        self.group_mgmt_cipher = cipher;
        self
    }

    pub fn with_transition_disable(
        mut self,
        bitmap: impl Into<Option<u8>>,
    ) -> Self {
        self.transition_disable = bitmap.into();
        self
    }

    pub fn with_extended_key_id(mut self, enabled: bool) -> Self {
        self.extended_key_id = enabled;
        self
    }

    pub fn with_anti_clogging_threshold(
        mut self,
        threshold: impl Into<Option<u32>>,
    ) -> Self {
        self.anti_clogging_threshold = threshold.into();
        self
    }

    pub fn with_pmksa_cache_lifetime(mut self, seconds: u32) -> Self {
        self.pmksa_cache_lifetime = seconds;
        self
    }

    pub fn with_okc(mut self, enabled: bool) -> Self {
        self.okc = enabled;
        self
    }

    pub fn with_ft(mut self, ft: impl Into<Option<ApFtConfig>>) -> Self {
        self.ft = ft.into();
        self
    }

    pub fn with_eap(
        mut self,
        eap: impl Into<Option<ApEapServerConfig>>,
    ) -> Self {
        self.eap = eap.into();
        self
    }

    /// WPA2-PSK with a passphrase.
    pub fn wpa2_psk(passphrase: &str) -> Self {
        Self {
            mode: ApSecurityMode::Wpa2Psk,
            passphrase: Some(passphrase.to_string()),
            ..Default::default()
        }
    }

    /// WPA3-SAE with a password.
    pub fn sae(password: &str) -> Self {
        Self {
            mode: ApSecurityMode::Sae,
            sae_password: Some(password.to_string()),
            pmf: ApPmf::Required,
            ..Default::default()
        }
    }
}

/// Security configuration of a BSS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApSecurityConfig {
    #[serde(default)]
    pub mode: ApSecurityMode,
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
    pub sae_pwe: ApSaePwe,
    /// Accepted SAE finite-cyclic groups in preference order.
    #[serde(default = "default_sae_groups")]
    pub sae_groups: Vec<u16>,
    #[serde(default)]
    pub pmf: ApPmf,
    /// Operating Channel Validation: advertise OCVC support and require
    /// the peer to include an OCI KDE in the 4-way handshake. OCV requires
    /// management frame protection.
    #[serde(default)]
    pub ocv: bool,
    /// Beacon protection: derive and deliver a BIGTK and mark beacons as
    /// protected. Requires management frame protection.
    #[serde(default)]
    pub beacon_prot: bool,
    #[serde(default)]
    pub pairwise_cipher: ApCipher,
    #[serde(default)]
    pub group_cipher: ApCipher,
    #[serde(default = "default_group_mgmt_cipher")]
    pub group_mgmt_cipher: ApCipher,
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
    pub ft: Option<ApFtConfig>,
    #[serde(default)]
    pub eap: Option<ApEapServerConfig>,
}

impl Default for ApSecurityConfig {
    fn default() -> Self {
        Self {
            mode: ApSecurityMode::default(),
            passphrase: None,
            wpa_psk_file: None,
            sae_password: None,
            sae_password_id: None,
            sae_pwe: ApSaePwe::default(),
            sae_groups: default_sae_groups(),
            pmf: ApPmf::default(),
            ocv: false,
            beacon_prot: false,
            pairwise_cipher: ApCipher::default(),
            group_cipher: ApCipher::default(),
            group_mgmt_cipher: default_group_mgmt_cipher(),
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
#[non_exhaustive]
pub enum ApSecurityMode {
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
#[non_exhaustive]
pub enum ApSaePwe {
    #[default]
    Auto,
    #[serde(rename = "h2e")]
    H2E,
    #[serde(rename = "hnp")]
    HnP,
}

/// Management frame protection policy.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ApPmf {
    #[default]
    Disabled,
    Optional,
    Required,
}

/// ApCipher suite names used in the YAML configuration.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[non_exhaustive]
pub enum ApCipher {
    #[default]
    #[serde(rename = "ccmp")]
    Ccmp128,
    #[serde(rename = "ccmp-256")]
    Ccmp256,
    #[serde(rename = "gcmp-128")]
    Gcmp128,
    #[serde(rename = "gcmp-256")]
    Gcmp256,
    #[serde(rename = "tkip")]
    Tkip,
    #[serde(rename = "bip-cmac-128")]
    BipCmac128,
    #[serde(rename = "bip-cmac-256")]
    BipCmac256,
    #[serde(rename = "bip-gmac-128")]
    BipGmac128,
    #[serde(rename = "bip-gmac-256")]
    BipGmac256,
}

impl ApCipher {
    /// Key length in octets (IEEE 802.11-2024 Table 9-188).
    pub fn key_len(self) -> u16 {
        match self {
            Self::Ccmp128
            | Self::Gcmp128
            | Self::BipCmac128
            | Self::BipGmac128 => 16,
            Self::Tkip => 32,
            Self::Ccmp256
            | Self::Gcmp256
            | Self::BipCmac256
            | Self::BipGmac256 => 32,
        }
    }

    /// Whether this is a pairwise data cipher suite.
    pub fn is_pairwise(self) -> bool {
        matches!(
            self,
            Self::Ccmp128
                | Self::Ccmp256
                | Self::Gcmp128
                | Self::Gcmp256
                | Self::Tkip
        )
    }

    /// Whether this is a group data cipher suite.
    pub fn is_group(self) -> bool {
        self.is_pairwise()
    }

    /// Whether this is a group management (BIP) cipher suite.
    pub fn is_group_mgmt(self) -> bool {
        matches!(
            self,
            Self::BipCmac128
                | Self::BipCmac256
                | Self::BipGmac128
                | Self::BipGmac256
        )
    }
}

/// Fast BSS Transition AP configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApFtConfig {
    /// Mobility domain, 2 octets hex (e.g. `a1b2`).
    #[serde(default)]
    pub mobility_domain: Option<String>,
    #[serde(default)]
    pub r0_key_lifetime: Option<u32>,
    #[serde(default)]
    pub pmk_r1_push: bool,
    #[serde(default)]
    pub r0kh: Vec<ApR0khEntry>,
    #[serde(default)]
    pub r1kh: Vec<ApR1khEntry>,
}

impl ApFtConfig {
    /// Create an FT configuration with a mobility domain.
    pub fn new(mobility_domain: impl Into<String>) -> Self {
        Self {
            mobility_domain: Some(mobility_domain.into()),
            ..Self::default()
        }
    }

    pub fn with_mobility_domain(
        mut self,
        domain: impl Into<Option<String>>,
    ) -> Self {
        self.mobility_domain = domain.into();
        self
    }

    pub fn with_r0_key_lifetime(
        mut self,
        lifetime: impl Into<Option<u32>>,
    ) -> Self {
        self.r0_key_lifetime = lifetime.into();
        self
    }

    pub fn with_pmk_r1_push(mut self, enabled: bool) -> Self {
        self.pmk_r1_push = enabled;
        self
    }

    pub fn with_r0kh(mut self, entries: Vec<ApR0khEntry>) -> Self {
        self.r0kh = entries;
        self
    }

    pub fn with_r1kh(mut self, entries: Vec<ApR1khEntry>) -> Self {
        self.r1kh = entries;
        self
    }
}

/// R0KH key entry (`r0kh=<bssid> <nas-id> <key>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApR0khEntry {
    pub bssid: String,
    pub nas_id: String,
    pub key: String,
}

impl ApR0khEntry {
    /// Create an R0KH key entry.
    pub fn new(
        bssid: impl Into<String>,
        nas_id: impl Into<String>,
        key: impl Into<String>,
    ) -> Self {
        Self {
            bssid: bssid.into(),
            nas_id: nas_id.into(),
            key: key.into(),
        }
    }

    pub fn with_bssid(mut self, bssid: impl Into<String>) -> Self {
        self.bssid = bssid.into();
        self
    }

    pub fn with_nas_id(mut self, nas_id: impl Into<String>) -> Self {
        self.nas_id = nas_id.into();
        self
    }

    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = key.into();
        self
    }
}

/// R1KH key entry (`r1kh=<bssid> <key>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApR1khEntry {
    pub bssid: String,
    pub key: String,
}

impl ApR1khEntry {
    /// Create an R1KH key entry.
    pub fn new(bssid: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            bssid: bssid.into(),
            key: key.into(),
        }
    }

    pub fn with_bssid(mut self, bssid: impl Into<String>) -> Self {
        self.bssid = bssid.into();
        self
    }

    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = key.into();
        self
    }
}

/// EAP method implemented by the built-in authenticator.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ApEapMethod {
    #[default]
    Tls,
    Mschapv2,
    Md5,
}

/// Internal EAP server configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApEapServerConfig {
    #[serde(default)]
    pub method: ApEapMethod,
    #[serde(default)]
    pub ca_cert: String,
    #[serde(default)]
    pub server_cert: String,
    #[serde(default)]
    pub private_key: String,
    /// Hostapd-style EAP user file.
    #[serde(default)]
    pub users: Option<String>,
}

impl ApEapServerConfig {
    /// Create an EAP server configuration with the selected method.
    pub fn new(method: ApEapMethod) -> Self {
        Self {
            method,
            ..Self::default()
        }
    }

    pub fn with_method(mut self, method: ApEapMethod) -> Self {
        self.method = method;
        self
    }

    pub fn with_ca_cert(mut self, path: impl Into<String>) -> Self {
        self.ca_cert = path.into();
        self
    }

    pub fn with_server_cert(mut self, path: impl Into<String>) -> Self {
        self.server_cert = path.into();
        self
    }

    pub fn with_private_key(mut self, path: impl Into<String>) -> Self {
        self.private_key = path.into();
        self
    }

    pub fn with_users(mut self, users: impl Into<Option<String>>) -> Self {
        self.users = users.into();
        self
    }
}

impl ApConfig {
    /// Create an AP configuration with the given radios.
    pub fn new(radios: Vec<ApRadioConfig>) -> Self {
        Self {
            control_socket: None,
            radios,
        }
    }

    /// Set the control socket path.
    pub fn with_control_socket(
        mut self,
        socket: impl Into<Option<PathBuf>>,
    ) -> Self {
        self.control_socket = socket.into();
        self
    }

    pub fn with_radios(mut self, radios: Vec<ApRadioConfig>) -> Self {
        self.radios = radios;
        self
    }

    /// Load and deserialize a YAML configuration file.
    pub fn load(path: &Path) -> Result<Self, ApError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            ApError::new(
                ApErrorKind::InvalidConfig,
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
        let config: Self = rmsd_yaml::from_str(&content).map_err(|e| {
            ApError::new(
                ApErrorKind::InvalidConfig,
                format!("invalid YAML in {}: {e}", path.display()),
            )
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Serialize this configuration to YAML (used by the tests).
    pub fn to_yaml(&self) -> Result<String, ApError> {
        rmsd_yaml::to_string(self).map_err(|e| {
            ApError::new(
                ApErrorKind::InvalidConfig,
                format!("failed to serialize AP config: {e}"),
            )
        })
    }

    /// Validate configuration semantics and cross-field constraints.
    pub fn validate(&self) -> Result<(), ApError> {
        if self.radios.is_empty() {
            return Err(ApError::new(
                ApErrorKind::InvalidConfig,
                "no radios configured",
            ));
        }
        let mut regulatory_country = None;
        for radio in &self.radios {
            if radio.beacon_int == 0 {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "beacon_int must be greater than zero",
                ));
            }
            radio.frequency()?;
            if radio.require_ht && !radio.ieee80211n {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "require_ht requires ieee80211n",
                ));
            }
            if radio.require_vht && !radio.ieee80211ac {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "require_vht requires ieee80211ac",
                ));
            }
            if radio.require_he && !radio.ieee80211ax {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "require_he requires ieee80211ax",
                ));
            }
            if radio.require_eht && !radio.ieee80211be {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "require_eht requires ieee80211be",
                ));
            }
            if radio.ieee80211ac && !radio.ieee80211n {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "ieee80211ac requires ieee80211n",
                ));
            }
            if radio.ieee80211ax && !radio.ieee80211n && !radio.is_6ghz() {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "ieee80211ax requires ieee80211n",
                ));
            }
            if radio.is_6ghz() && !radio.ieee80211ax {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "6 GHz operation requires ieee80211ax",
                ));
            }
            if radio.is_6ghz() && (radio.ieee80211n || radio.ieee80211ac) {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "6 GHz operation does not use HT or VHT",
                ));
            }
            if radio.ieee80211be && !radio.ieee80211ax {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "ieee80211be requires ieee80211ax",
                ));
            }
            if radio.ieee80211n && radio.hw_mode == "b" {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "ieee80211n is not valid with hw_mode b",
                ));
            }
            if radio.ieee80211ac && radio.hw_mode != "a" {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "ieee80211ac requires hw_mode a",
                ));
            }
            if radio.ieee80211ax
                && radio.channel_width == ApChannelWidth::Mhz80
                && !radio.ieee80211ac
                && !radio.is_6ghz()
            {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "80 MHz HE operation requires ieee80211ac",
                ));
            }
            match radio.channel_width {
                ApChannelWidth::Mhz20 => {
                    if radio.secondary_channel.is_some() {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            "secondary_channel requires 40 MHz operation",
                        ));
                    }
                    if radio.center_channel.is_some() {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            "center_channel requires 80 MHz operation",
                        ));
                    }
                }
                ApChannelWidth::Mhz40 => {
                    if !radio.ieee80211n && !radio.is_6ghz() {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            "40 MHz operation requires ieee80211n",
                        ));
                    }
                    if !matches!(radio.secondary_channel, Some(-1 | 1)) {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            "40 MHz operation requires secondary_channel -1 \
                             or 1",
                        ));
                    }
                    if radio.center_channel.is_some() {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            "center_channel requires 80 MHz operation",
                        ));
                    }
                }
                ApChannelWidth::Mhz80 => {
                    if !radio.ieee80211ac && !radio.is_6ghz() {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            "80 MHz operation requires ieee80211ac",
                        ));
                    }
                    if radio.secondary_channel.is_some() {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            "80 MHz operation does not use secondary_channel",
                        ));
                    }
                    radio.validated_center_channel()?;
                }
                ApChannelWidth::Mhz160 | ApChannelWidth::Mhz320 => {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "{} MHz operation is not supported",
                            u16::from(radio.channel_width)
                        ),
                    ));
                }
            }
            if radio.bss.is_empty() {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "a radio has no BSS configured",
                ));
            }
            radio.rate_sets()?;
            let country = radio.country_code()?;
            if country.is_some_and(|country| {
                regulatory_country
                    .is_some_and(|configured| configured != country)
            }) {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "all radios must use the same regulatory country",
                ));
            }
            if country.is_some() {
                regulatory_country = country;
            }
            if radio.ieee80211d && country.is_none() {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "ieee80211d requires country",
                ));
            }
            if radio.ieee80211h && country.is_none() {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    "ieee80211h requires country",
                ));
            }
            for (i, bss) in radio.bss.iter().enumerate() {
                if bss.ssid.is_empty() || bss.ssid.len() > 32 {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {:?} must contain between 1 and 32 bytes",
                            bss.ssid
                        ),
                    ));
                }
                if bss.dtim_period == 0 {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!("SSID {} has dtim_period zero", bss.ssid),
                    ));
                }
                if bss.wmm_uapsd && !bss.wmm_enabled {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} enables wmm_uapsd without wmm_enabled",
                            bss.ssid
                        ),
                    ));
                }
                if (radio.ieee80211n || radio.ieee80211ax) && !bss.wmm_enabled {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} enables HT or HE without WMM",
                            bss.ssid
                        ),
                    ));
                }
                if bss.bridge.as_ref().is_some_and(String::is_empty) {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!("SSID {} has an empty bridge name", bss.ssid),
                    ));
                }
                for (field, path) in [
                    ("accept_mac_file", bss.accept_mac_file.as_ref()),
                    ("deny_mac_file", bss.deny_mac_file.as_ref()),
                ] {
                    if path.is_some_and(|path| path.as_os_str().is_empty()) {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            format!("SSID {} has an empty {field}", bss.ssid),
                        ));
                    }
                }
                if let Some(path) = &bss.security.wpa_psk_file {
                    if path.as_os_str().is_empty() {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            format!(
                                "SSID {} has an empty wpa_psk_file",
                                bss.ssid
                            ),
                        ));
                    }
                    if !matches!(
                        bss.security.mode,
                        ApSecurityMode::Wpa2Psk
                            | ApSecurityMode::Wpa2PskSha256
                            | ApSecurityMode::FtPsk
                    ) {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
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
                        ApSecurityMode::Wpa2Psk | ApSecurityMode::Wpa2PskSha256
                    )
                {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} enables okc outside a WPA2-PSK mode",
                            bss.ssid
                        ),
                    ));
                }
                let security = &bss.security;
                match security.mode {
                    ApSecurityMode::Wpa2Psk
                    | ApSecurityMode::Wpa2PskSha256
                    | ApSecurityMode::FtPsk => {
                        if security.passphrase.is_none()
                            && security.wpa_psk_file.is_none()
                        {
                            return Err(ApError::new(
                                ApErrorKind::InvalidConfig,
                                format!(
                                    "SSID {} security mode {:?} requires a \
                                     passphrase or wpa_psk_file",
                                    bss.ssid, security.mode
                                ),
                            ));
                        }
                        if let Some(passphrase) = &security.passphrase {
                            crate::wpa::psk_to_pmk(passphrase, &bss.ssid)
                                .map_err(|error| {
                                    ApError::new(
                                        ApErrorKind::InvalidConfig,
                                        format!(
                                            "SSID {} has invalid PSK \
                                             passphrase: {}",
                                            bss.ssid, error.msg
                                        ),
                                    )
                                })?;
                        }
                    }
                    ApSecurityMode::Sae | ApSecurityMode::FtSae => {
                        let password = security
                            .sae_password
                            .as_deref()
                            .or(security.passphrase.as_deref());
                        if password.is_none_or(str::is_empty) {
                            return Err(ApError::new(
                                ApErrorKind::InvalidConfig,
                                format!(
                                    "SSID {} security mode {:?} requires a \
                                     non-empty SAE password",
                                    bss.ssid, security.mode
                                ),
                            ));
                        }
                    }
                    _ => {}
                }
                if matches!(
                    security.mode,
                    ApSecurityMode::FtPsk | ApSecurityMode::FtSae
                ) {
                    let valid_domain = security
                        .ft
                        .as_ref()
                        .and_then(|ft| ft.mobility_domain.as_deref())
                        .is_some_and(|domain| {
                            domain
                                .chars()
                                .filter(|c| c.is_ascii_hexdigit())
                                .count()
                                == 4
                        });
                    if !valid_domain {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            format!(
                                "SSID {} FT security mode requires an ft \
                                 section with a two-octet hex mobility_domain",
                                bss.ssid
                            ),
                        ));
                    }
                }
                if !security.pairwise_cipher.is_pairwise() {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} has invalid pairwise_cipher {:?}",
                            bss.ssid, security.pairwise_cipher
                        ),
                    ));
                }
                if !security.group_cipher.is_group() {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} has invalid group_cipher {:?}",
                            bss.ssid, security.group_cipher
                        ),
                    ));
                }
                if !security.group_mgmt_cipher.is_group_mgmt() {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} has invalid group_mgmt_cipher {:?}",
                            bss.ssid, security.group_mgmt_cipher
                        ),
                    ));
                }
                if security.mode != ApSecurityMode::Open
                    && security.pmf != ApPmf::Disabled
                    && (security.pairwise_cipher == ApCipher::Tkip
                        || security.group_cipher == ApCipher::Tkip)
                {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} cannot combine TKIP with management \
                             frame protection",
                            bss.ssid
                        ),
                    ));
                }
                if matches!(
                    security.mode,
                    ApSecurityMode::Sae
                        | ApSecurityMode::Owe
                        | ApSecurityMode::Wpa3Eap
                        | ApSecurityMode::FtSae
                ) && security.pmf == ApPmf::Disabled
                {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} security mode {:?} requires PMF",
                            bss.ssid, security.mode
                        ),
                    ));
                }
                if security.mode == ApSecurityMode::Wpa3Eap
                    && security.pmf != ApPmf::Required
                {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} WPA3-Enterprise requires PMF required",
                            bss.ssid
                        ),
                    ));
                }
                if security.mode == ApSecurityMode::FtSae
                    && security.pmf != ApPmf::Required
                {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} FT-SAE requires PMF required",
                            bss.ssid
                        ),
                    ));
                }
                if security.ocv && security.pmf == ApPmf::Disabled {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} enables OCV without management frame \
                             protection",
                            bss.ssid
                        ),
                    ));
                }
                if security.beacon_prot && security.pmf == ApPmf::Disabled {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} enables beacon protection without \
                             management frame protection",
                            bss.ssid
                        ),
                    ));
                }
                if bss.max_num_sta > 2007 {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} has max_num_sta {} outside 0..=2007",
                            bss.ssid, bss.max_num_sta
                        ),
                    ));
                }
                if bss.security.sae_groups.is_empty() {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!("SSID {} has no SAE groups", bss.ssid),
                    ));
                }
                let mut seen_sae_groups = std::collections::HashSet::new();
                for group in &bss.security.sae_groups {
                    if !seen_sae_groups.insert(*group) {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            format!(
                                "SSID {} has duplicate SAE group {group}",
                                bss.ssid
                            ),
                        ));
                    }
                    if !SUPPORTED_SAE_GROUPS.contains(group) {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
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
                    if *group == 19 {
                        log::warn!(
                            "SSID {} configures SAE group 19 (NIST P-256), \
                             which is deprecated by NIST and disallowed for \
                             new key establishment after 2027-12-31; prefer \
                             group 20 (P-384) or group 21 (P-521)",
                            bss.ssid
                        );
                    }
                }
                if bss.security.mode == ApSecurityMode::Owe {
                    log::warn!(
                        "SSID {} uses OWE, which requires NIST P-256 (group \
                         19), deprecated by NIST and disallowed after \
                         2027-12-31; RFC 8110 has no post-quantum alternative",
                        bss.ssid
                    );
                }
                if bss.security.mode == ApSecurityMode::Open
                    && bss.security.eap.is_some()
                {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!(
                            "SSID {} configures eap on an open BSS",
                            bss.ssid
                        ),
                    ));
                }
                if matches!(
                    bss.security.mode,
                    ApSecurityMode::Wpa2Eap | ApSecurityMode::Wpa3Eap
                ) {
                    let Some(eap) = bss.security.eap.as_ref() else {
                        return Err(ApError::new(
                            ApErrorKind::InvalidConfig,
                            format!(
                                "SSID {} uses an EAP AKM without an eap \
                                 section",
                                bss.ssid
                            ),
                        ));
                    };
                    match eap.method {
                        ApEapMethod::Tls => {
                            for (field, value) in [
                                ("ca_cert", eap.ca_cert.as_str()),
                                ("server_cert", eap.server_cert.as_str()),
                                ("private_key", eap.private_key.as_str()),
                            ] {
                                if value.is_empty() {
                                    return Err(ApError::new(
                                        ApErrorKind::InvalidConfig,
                                        format!(
                                            "SSID {} EAP-TLS needs {field}",
                                            bss.ssid
                                        ),
                                    ));
                                }
                            }
                        }
                        ApEapMethod::Mschapv2 => {
                            if eap.users.is_none() {
                                return Err(ApError::new(
                                    ApErrorKind::InvalidConfig,
                                    format!(
                                        "SSID {} EAP-MSCHAPv2 needs a user \
                                         file",
                                        bss.ssid
                                    ),
                                ));
                            }
                        }
                        ApEapMethod::Md5 => {
                            return Err(ApError::new(
                                ApErrorKind::InvalidConfig,
                                format!(
                                    "SSID {} cannot use EAP-MD5 with a WPA \
                                     key-derivation AKM; use EAP-TLS or \
                                     EAP-MSCHAPv2",
                                    bss.ssid
                                ),
                            ));
                        }
                    }
                }
                if i > 0 && bss.bssid.is_none() && bss.interface.is_none() {
                    return Err(ApError::new(
                        ApErrorKind::InvalidConfig,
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
    vec![19]
}

fn default_group_mgmt_cipher() -> ApCipher {
    ApCipher::BipCmac128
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
#[path = "unit_tests/config.rs"]
mod unit_tests;
