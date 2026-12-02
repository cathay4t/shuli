// SPDX-License-Identifier: Apache-2.0

//! Per-wiphy PHY capability discovery and management IE construction.

use std::collections::HashMap;

use futures_util::TryStreamExt;
use netlink_packet_core::Emitable;
use shuli_core::{ErrorKind, WifiError};
use wl_nl80211::{
    Ieee80211EhtMacCapInfo, Ieee80211EhtMcsNssSupp, Ieee80211EhtPhyCapInfo,
    Ieee80211EhtPpeThres, Ieee80211He6GhzCapa, Ieee80211HeMacCapInfo,
    Ieee80211HeMcsNssSupp, Ieee80211HePhyCapInfo, Ieee80211HePpeThreshold,
    Ieee80211HtCaps, Ieee80211HtMcsInfo, Ieee80211VhtCapInfo,
    Ieee80211VhtMcsInfo, Nl80211Attr, Nl80211Band, Nl80211BandIftypeAttr,
    Nl80211BandInfo, Nl80211BandType, Nl80211ChannelWidth, Nl80211Command,
    Nl80211FrequencyInfo, Nl80211Handle, Nl80211HtWiphyChannelType,
    Nl80211InterfaceType, Nl80211Survey, Nl80211SurveyInfo,
};

use crate::{
    config::{ChannelWidth, RadioBand, RadioConfig},
    ies, nl,
};

pub(crate) const EID_HT_CAPABILITY: u8 = 45;
const EID_HT_OPERATION: u8 = 61;
pub(crate) const EID_VHT_CAPABILITY: u8 = 191;
const EID_VHT_OPERATION: u8 = 192;
pub(crate) const EXT_ID_HE_CAPABILITY: u8 = 35;
const EXT_ID_HE_OPERATION: u8 = 36;
const EXT_ID_HE_6GHZ_CAPABILITY: u8 = 59;
const EXT_ID_EHT_OPERATION: u8 = 106;
pub(crate) const EXT_ID_EHT_CAPABILITY: u8 = 108;
const EID_EXTENSION: u8 = 255;

#[derive(Debug, Clone)]
pub(crate) struct HtCapability {
    pub(crate) caps: Ieee80211HtCaps,
    pub(crate) mcs: Ieee80211HtMcsInfo,
    pub(crate) ampdu_factor: u8,
    pub(crate) ampdu_density: u8,
}

#[derive(Debug, Clone)]
pub(crate) struct VhtCapability {
    pub(crate) caps: Ieee80211VhtCapInfo,
    pub(crate) mcs: Ieee80211VhtMcsInfo,
}

#[derive(Debug, Clone)]
pub(crate) struct HeCapability {
    pub(crate) mac: Ieee80211HeMacCapInfo,
    pub(crate) phy: Ieee80211HePhyCapInfo,
    pub(crate) mcs: Ieee80211HeMcsNssSupp,
    pub(crate) ppe: Option<Ieee80211HePpeThreshold>,
}

#[derive(Debug, Clone)]
pub(crate) struct EhtCapability {
    pub(crate) mac: Ieee80211EhtMacCapInfo,
    pub(crate) phy: Ieee80211EhtPhyCapInfo,
    pub(crate) mcs: Ieee80211EhtMcsNssSupp,
    pub(crate) ppe: Option<Ieee80211EhtPpeThres>,
}

impl EhtCapability {
    fn body(
        &self,
        he_phy: &Ieee80211HePhyCapInfo,
    ) -> Result<Vec<u8>, WifiError> {
        let mut out = Vec::new();
        self.mac.emit_value(&mut out).map_err(encode_error)?;
        self.phy.emit_value(&mut out).map_err(encode_error)?;
        let mut mcs = Vec::new();
        self.mcs.emit_value(&mut mcs).map_err(encode_error)?;
        let mcs_len = eht_mcs_len(he_phy, &self.phy);
        out.extend_from_slice(&mcs[..mcs.len().min(mcs_len)]);
        out.resize(11 + mcs_len, 0);
        if self.phy.0[5] & 0x08 != 0
            && let Some(ppe) = &self.ppe
        {
            let header = u16::from_le_bytes([ppe.0[0], ppe.0[1]]);
            let len = eht_ppe_len(header);
            out.extend_from_slice(&ppe.0[..len]);
        }
        Ok(out)
    }
}

fn eht_mcs_len(
    he_phy: &Ieee80211HePhyCapInfo,
    eht_phy: &Ieee80211EhtPhyCapInfo,
) -> usize {
    if he_phy.0[0] & 0x02 != 0 {
        return 3;
    }
    let mut len = 0;
    if he_phy.0[0] & 0x04 != 0 {
        len += 3;
    }
    if he_phy.0[0] & 0x08 != 0 {
        len += 3;
    }
    if eht_phy.0[0] & 0x02 != 0 {
        len += 3;
    }
    if len == 0 { 3 } else { len }
}

fn eht_ppe_len(header: u16) -> usize {
    let ru_count = (header & 0x01f0).count_ones() as usize;
    let nss = usize::from(header & 0x000f) + 1;
    let padded = ru_count * nss * 3 * 2 + 9;
    padded.div_ceil(8).clamp(1, 32)
}

impl HeCapability {
    fn body(&self) -> Result<Vec<u8>, WifiError> {
        let mut out = Vec::new();
        self.mac.emit_value(&mut out).map_err(encode_error)?;
        self.phy.emit_value(&mut out).map_err(encode_error)?;
        let mut mcs = Vec::new();
        self.mcs.emit_value(&mut mcs).map_err(encode_error)?;
        let phy = self.phy.0[0];
        let mcs_len = 4
            + if phy & (1 << 3) != 0 { 4 } else { 0 }
            + if phy & (1 << 4) != 0 { 4 } else { 0 };
        out.extend_from_slice(&mcs[..mcs_len]);
        if self.phy.0[6] & 0x80 != 0
            && let Some(ppe) = &self.ppe
        {
            out.extend_from_slice(&ppe.0[..he_ppe_len(ppe.0[0])]);
        }
        Ok(out)
    }
}

fn he_ppe_len(header: u8) -> usize {
    let ru_count = (header & 0x78).count_ones() as usize;
    let nss = usize::from(header & 0x07) + 1;
    let padded = ru_count * nss * 3 * 2 + 7;
    padded.div_ceil(8).clamp(1, 25)
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FrequencyCapability {
    pub(crate) disabled: bool,
    pub(crate) no_ir: bool,
    pub(crate) radar: bool,
    pub(crate) no_ht40_minus: bool,
    pub(crate) no_ht40_plus: bool,
    pub(crate) no_80mhz: bool,
    pub(crate) no_160mhz: bool,
    pub(crate) no_320mhz: bool,
    pub(crate) no_he: bool,
    pub(crate) no_eht: bool,
    pub(crate) no_20mhz: bool,
    pub(crate) dfs_cac_time_ms: u32,
    pub(crate) dfs_unavailable: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct BandCapabilities {
    pub(crate) ht: Option<HtCapability>,
    pub(crate) vht: Option<VhtCapability>,
    pub(crate) he: Option<HeCapability>,
    pub(crate) he_6ghz: Option<Ieee80211He6GhzCapa>,
    pub(crate) eht: Option<EhtCapability>,
    pub(crate) frequency: FrequencyCapability,
}

/// Management IEs shared by a radio's BSSes.
#[derive(Debug, Clone, Default)]
pub(crate) struct PhyIes {
    pub(crate) ht_capability: Vec<u8>,
    pub(crate) ht_operation: Vec<u8>,
    pub(crate) vht_capability: Vec<u8>,
    pub(crate) vht_operation: Vec<u8>,
    pub(crate) he_capability: Vec<u8>,
    pub(crate) he_operation: Vec<u8>,
    pub(crate) he_6ghz_capability: Vec<u8>,
    pub(crate) eht_capability: Vec<u8>,
    pub(crate) eht_operation: Vec<u8>,
    channel_type: Option<Nl80211HtWiphyChannelType>,
    channel_width: Option<Nl80211ChannelWidth>,
    center_frequency_mhz: Option<u32>,
}

impl PhyIes {
    pub(crate) fn new(
        radio: &RadioConfig,
        frequency_mhz: u32,
        capabilities: &BandCapabilities,
    ) -> Result<Self, WifiError> {
        if radio.is_6ghz() {
            return Self::new_6ghz(radio, frequency_mhz, capabilities);
        }
        if !radio.ieee80211n {
            return Ok(Self::default());
        }
        let ht = capabilities.ht.as_ref().ok_or_else(|| {
            WifiError::new(
                ErrorKind::NoSupport,
                format!(
                    "the selected wiphy band does not support HT: {:?}",
                    capabilities
                ),
            )
        })?;
        if capabilities.frequency.disabled || capabilities.frequency.no_ir {
            return Err(WifiError::new(
                ErrorKind::NoSupport,
                "the selected channel does not permit AP beaconing",
            ));
        }
        if capabilities.frequency.radar && !radio.ieee80211h {
            return Err(WifiError::new(
                ErrorKind::NoSupport,
                "the selected channel requires DFS; enable ieee80211h",
            ));
        }
        match (radio.channel_width, radio.secondary_channel) {
            (ChannelWidth::Mhz40, Some(-1))
                if capabilities.frequency.no_ht40_minus =>
            {
                return Err(WifiError::new(
                    ErrorKind::NoSupport,
                    "the selected channel does not support HT40-",
                ));
            }
            (ChannelWidth::Mhz40, Some(1))
                if capabilities.frequency.no_ht40_plus =>
            {
                return Err(WifiError::new(
                    ErrorKind::NoSupport,
                    "the selected channel does not support HT40+",
                ));
            }
            (ChannelWidth::Mhz80, _) if capabilities.frequency.no_80mhz => {
                return Err(WifiError::new(
                    ErrorKind::NoSupport,
                    "the selected channel does not support 80 MHz",
                ));
            }
            _ => {}
        }
        if radio.ieee80211ax && capabilities.frequency.no_he {
            return Err(WifiError::new(
                ErrorKind::NoSupport,
                "the selected channel does not support HE",
            ));
        }
        let mut ht_capability = Vec::with_capacity(26);
        ht.caps
            .emit_value(&mut ht_capability)
            .map_err(encode_error)?;
        ht_capability
            .push((ht.ampdu_factor & 0x03) | ((ht.ampdu_density & 0x07) << 2));
        ht.mcs
            .emit_value(&mut ht_capability)
            .map_err(encode_error)?;
        ht_capability.resize(26, 0);
        let secondary = radio.secondary_channel.unwrap_or_else(|| {
            if radio.channel_width == ChannelWidth::Mhz80 {
                match radio.center_channel {
                    Some(center) if radio.channel < center => 1,
                    Some(center) if radio.channel > center => -1,
                    _ => 0,
                }
            } else {
                0
            }
        });
        let ht_param = match secondary {
            1 => 0x01 | 0x04,
            -1 => 0x03 | 0x04,
            _ => 0,
        };
        let mut operation = vec![radio.channel as u8, ht_param, 0, 0, 0, 0];
        operation.resize(22, 0); // Basic HT-MCS set.
        let ht_operation = ies::ie(EID_HT_OPERATION, &operation);
        let (vht_capability, vht_operation, channel_type, channel_width) =
            if radio.ieee80211ac {
                let vht = capabilities.vht.as_ref().ok_or_else(|| {
                    WifiError::new(
                        ErrorKind::NoSupport,
                        "the selected wiphy band does not support VHT",
                    )
                })?;
                let mut capability = Vec::with_capacity(12);
                vht.caps.emit_value(&mut capability).map_err(encode_error)?;
                vht.mcs.emit_value(&mut capability).map_err(encode_error)?;
                let channel_width = match radio.channel_width {
                    ChannelWidth::Mhz20 => Nl80211ChannelWidth::Mhz(20),
                    ChannelWidth::Mhz40 => Nl80211ChannelWidth::Mhz(40),
                    ChannelWidth::Mhz80 => Nl80211ChannelWidth::Mhz(80),
                    _ => unreachable!("validated VHT channel width"),
                };
                let vht_width = if radio.channel_width == ChannelWidth::Mhz80 {
                    1
                } else {
                    0
                };
                let center_channel = match radio.channel_width {
                    ChannelWidth::Mhz20 => radio.channel,
                    ChannelWidth::Mhz40 => {
                        radio.center_channel.unwrap_or_else(|| {
                            radio
                                .channel
                                .saturating_add_signed(i32::from(secondary) * 4)
                        })
                    }
                    ChannelWidth::Mhz80 => {
                        radio.center_channel.expect("validated center channel")
                    }
                    _ => unreachable!("validated VHT channel width"),
                } as u8;
                (
                    ies::ie(EID_VHT_CAPABILITY, &capability),
                    ies::ie(
                        EID_VHT_OPERATION,
                        &[vht_width, center_channel, 0, 0xfc, 0xff],
                    ),
                    None,
                    Some(channel_width),
                )
            } else {
                let channel_type =
                    match (radio.channel_width, radio.secondary_channel) {
                        (ChannelWidth::Mhz40, Some(-1)) => {
                            Some(Nl80211HtWiphyChannelType::Ht40Minus)
                        }
                        (ChannelWidth::Mhz40, Some(1)) => {
                            Some(Nl80211HtWiphyChannelType::Ht40Plus)
                        }
                        _ => None,
                    };
                (Vec::new(), Vec::new(), channel_type, None)
            };
        let (he_capability, he_operation) = if radio.ieee80211ax {
            let he = capabilities.he.as_ref().ok_or_else(|| {
                WifiError::new(
                    ErrorKind::NoSupport,
                    "the selected wiphy band does not support HE AP mode",
                )
            })?;
            (he_capability_ie(he)?, he_operation_ie(radio, false))
        } else {
            (Vec::new(), Vec::new())
        };
        let (eht_capability, eht_operation) = if radio.ieee80211be {
            let he = capabilities.he.as_ref().ok_or_else(|| {
                WifiError::new(
                    ErrorKind::NoSupport,
                    "EHT requires HE AP capabilities",
                )
            })?;
            let eht = capabilities.eht.as_ref().ok_or_else(|| {
                WifiError::new(
                    ErrorKind::NoSupport,
                    format!(
                        "the selected wiphy band does not support EHT AP \
                         mode: {capabilities:?}"
                    ),
                )
            })?;
            (
                extended_ie(EXT_ID_EHT_CAPABILITY, &eht.body(&he.phy)?),
                extended_ie(EXT_ID_EHT_OPERATION, &[0, 0x11, 0, 0, 0]),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let center_frequency_mhz =
            channel_width.map(|_| match radio.channel_width {
                ChannelWidth::Mhz20 => frequency_mhz,
                ChannelWidth::Mhz40 => frequency_mhz.saturating_add_signed(
                    i32::from(radio.secondary_channel.unwrap_or(0) * 10),
                ),
                ChannelWidth::Mhz80 => nl::channel_frequency(
                    radio.center_channel.expect("validated center channel"),
                    &radio.hw_mode,
                )
                .expect("validated center channel"),
                _ => unreachable!("validated VHT channel width"),
            });
        Ok(Self {
            ht_capability: ies::ie(EID_HT_CAPABILITY, &ht_capability),
            ht_operation,
            vht_capability,
            vht_operation,
            he_capability,
            he_operation,
            he_6ghz_capability: Vec::new(),
            eht_capability,
            eht_operation,
            channel_type,
            channel_width,
            center_frequency_mhz,
        })
    }

    fn new_6ghz(
        radio: &RadioConfig,
        frequency_mhz: u32,
        capabilities: &BandCapabilities,
    ) -> Result<Self, WifiError> {
        if capabilities.frequency.disabled
            || capabilities.frequency.no_ir
            || capabilities.frequency.no_he
        {
            return Err(WifiError::new(
                ErrorKind::NoSupport,
                "the selected 6 GHz channel does not permit HE beaconing",
            ));
        }
        if capabilities.frequency.radar && !radio.ieee80211h {
            return Err(WifiError::new(
                ErrorKind::NoSupport,
                "the selected 6 GHz channel unexpectedly requires DFS",
            ));
        }
        if radio.channel_width == ChannelWidth::Mhz80
            && capabilities.frequency.no_80mhz
        {
            return Err(WifiError::new(
                ErrorKind::NoSupport,
                "the selected 6 GHz channel does not support 80 MHz",
            ));
        }
        let he = capabilities.he.as_ref().ok_or_else(|| {
            WifiError::new(
                ErrorKind::NoSupport,
                "the selected 6 GHz band has no HE AP capabilities",
            )
        })?;
        let band_capability =
            capabilities.he_6ghz.as_ref().ok_or_else(|| {
                WifiError::new(
                    ErrorKind::NoSupport,
                    "the selected wiphy has no HE 6 GHz capability",
                )
            })?;
        let mut band_body = Vec::new();
        band_capability
            .emit_value(&mut band_body)
            .map_err(encode_error)?;
        let channel_width = match radio.channel_width {
            ChannelWidth::Mhz20 => Nl80211ChannelWidth::Mhz(20),
            ChannelWidth::Mhz40 => Nl80211ChannelWidth::Mhz(40),
            ChannelWidth::Mhz80 => Nl80211ChannelWidth::Mhz(80),
            _ => unreachable!("validated 6 GHz channel width"),
        };
        let (eht_capability, eht_operation) = if radio.ieee80211be {
            let eht = capabilities.eht.as_ref().ok_or_else(|| {
                WifiError::new(
                    ErrorKind::NoSupport,
                    "the selected 6 GHz band has no EHT AP capabilities",
                )
            })?;
            (
                extended_ie(EXT_ID_EHT_CAPABILITY, &eht.body(&he.phy)?),
                extended_ie(EXT_ID_EHT_OPERATION, &[0, 0x11, 0, 0, 0]),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        Ok(Self {
            he_capability: he_capability_ie(he)?,
            he_operation: he_operation_ie(radio, true),
            he_6ghz_capability: extended_ie(
                EXT_ID_HE_6GHZ_CAPABILITY,
                &band_body,
            ),
            eht_capability,
            eht_operation,
            channel_width: Some(channel_width),
            center_frequency_mhz: Some(match radio.channel_width {
                ChannelWidth::Mhz20 => frequency_mhz,
                ChannelWidth::Mhz40 => frequency_mhz.saturating_add_signed(
                    i32::from(radio.secondary_channel.unwrap_or(0) * 10),
                ),
                ChannelWidth::Mhz80 => {
                    5950 + 5 * radio.center_channel.expect("validated center")
                }
                _ => unreachable!("validated 6 GHz channel width"),
            }),
            ..Default::default()
        })
    }

    pub(crate) fn channel_type(&self) -> Option<Nl80211HtWiphyChannelType> {
        self.channel_type
    }

    pub(crate) fn channel_width(&self) -> Option<Nl80211ChannelWidth> {
        self.channel_width
    }

    pub(crate) fn center_frequency_mhz(&self) -> Option<u32> {
        self.center_frequency_mhz
    }

    pub(crate) fn append_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ht_capability);
        out.extend_from_slice(&self.ht_operation);
        out.extend_from_slice(&self.vht_capability);
        out.extend_from_slice(&self.vht_operation);
        out.extend_from_slice(&self.he_capability);
        out.extend_from_slice(&self.he_operation);
        out.extend_from_slice(&self.he_6ghz_capability);
        out.extend_from_slice(&self.eht_capability);
        out.extend_from_slice(&self.eht_operation);
    }
}

/// A selected ACS primary channel and the center channel needed by wide
/// operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AcsSelection {
    pub(crate) channel: u32,
    pub(crate) center_channel: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct AcsCandidate {
    channel: u32,
    freq: u32,
    center_channel: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct SurveySample {
    freq: u32,
    active_time: u64,
    busy_time: Option<u64>,
    extension_busy_time: Option<u64>,
    time_rx: Option<u64>,
    time_tx: Option<u64>,
    noise: Option<i8>,
}

/// Select an ACS channel using available per-channel survey data.
pub(crate) async fn select_acs_channel(
    handle: &mut Nl80211Handle,
    wiphy: u32,
    radio: &RadioConfig,
    interface: Option<&str>,
    excluded_freqs: &[u32],
) -> Result<AcsSelection, WifiError> {
    let target_kind = match radio.band {
        RadioBand::Ghz2 => Nl80211BandType::Band2GHz,
        RadioBand::Ghz5 => Nl80211BandType::Band5GHz,
        RadioBand::Ghz6 => Nl80211BandType::Band6GHz,
        RadioBand::Auto if radio.hw_mode == "a" => Nl80211BandType::Band5GHz,
        RadioBand::Auto => Nl80211BandType::Band2GHz,
    };
    let mut dump = handle.wiphy().get().execute().await;
    let mut matching_wiphy = false;
    let mut bands: Vec<Nl80211Band> = Vec::new();
    while let Some(message) = dump.try_next().await? {
        if message.payload.cmd != Nl80211Command::NewWiphy {
            continue;
        }
        let attrs = &message.payload.attributes;
        if let Some(index) = attrs.iter().find_map(|attr| match attr {
            Nl80211Attr::Wiphy(index) => Some(index),
            _ => None,
        }) {
            matching_wiphy = *index == wiphy;
        }
        if !matching_wiphy {
            continue;
        }
        for attr in attrs {
            if let Nl80211Attr::WiphyBands(message_bands) = attr {
                bands.extend(message_bands.iter().cloned());
            }
        }
    }

    let mut candidates = Vec::new();
    for band in bands.iter().filter(|band| band.kind == target_kind) {
        for info in &band.info {
            let Nl80211BandInfo::Freqs(entries) = info else {
                continue;
            };
            for entry in entries {
                let Some(freq) =
                    entry.info.iter().find_map(|info| match info {
                        Nl80211FrequencyInfo::Freq(freq) => Some(*freq),
                        _ => None,
                    })
                else {
                    continue;
                };
                let mut flags = FrequencyCapability::default();
                for info in &entry.info {
                    apply_frequency_flag(&mut flags, info);
                }
                if flags.disabled
                    || flags.no_ir
                    || flags.dfs_unavailable
                    || (flags.radar && !radio.ieee80211h)
                    || excluded_freqs.contains(&freq)
                {
                    continue;
                }
                if radio.ieee80211ax && flags.no_he
                    || radio.ieee80211be && flags.no_eht
                    || radio.channel_width == ChannelWidth::Mhz20
                        && flags.no_20mhz
                    || radio.channel_width == ChannelWidth::Mhz40
                        && match radio.secondary_channel {
                            Some(-1) => flags.no_ht40_minus,
                            Some(1) => flags.no_ht40_plus,
                            _ => true,
                        }
                    || radio.channel_width == ChannelWidth::Mhz80
                        && flags.no_80mhz
                {
                    continue;
                }
                let Some(channel) = frequency_channel(freq, target_kind) else {
                    continue;
                };
                let center_channel = acs_center_channel(
                    channel,
                    target_kind,
                    radio.channel_width,
                );
                if radio.channel_width == ChannelWidth::Mhz80
                    && center_channel.is_none()
                {
                    continue;
                }
                candidates.push(AcsCandidate {
                    channel,
                    freq,
                    center_channel,
                });
            }
        }
    }
    let surveys = match interface {
        Some(interface) if nl::interface_exists(interface) => {
            match survey_interference(handle, interface).await {
                Ok(surveys) => surveys,
                Err(error) => {
                    log::warn!(
                        "ACS survey unavailable on {interface}; falling back \
                         to channel order: {error}"
                    );
                    HashMap::new()
                }
            }
        }
        _ => HashMap::new(),
    };
    let selected =
        preferred_acs_candidate(&candidates, &surveys).ok_or_else(|| {
            WifiError::new(
                ErrorKind::NoSupport,
                format!(
                    "ACS found no usable channel in {:?} for {:?}",
                    target_kind, radio.channel_width
                ),
            )
        })?;
    if let Some(factor) = surveys.get(&selected.freq) {
        log::debug!(
            "ACS selected channel {} interference factor {factor:.6}",
            selected.channel
        );
    } else if !surveys.is_empty() {
        log::debug!(
            "ACS selected channel {} from channel order; no survey data was \
             available for it",
            selected.channel
        );
    } else {
        log::debug!(
            "ACS selected channel {} from channel order; survey data was \
             unavailable",
            selected.channel
        );
    }
    Ok(AcsSelection {
        channel: selected.channel,
        center_channel: selected.center_channel,
    })
}

fn preferred_acs_candidate(
    candidates: &[AcsCandidate],
    surveys: &HashMap<u32, f64>,
) -> Option<AcsCandidate> {
    candidates
        .iter()
        .filter_map(|candidate| {
            surveys
                .get(&candidate.freq)
                .map(|factor| (*candidate, *factor))
        })
        .min_by(|(left, left_factor), (right, right_factor)| {
            left_factor
                .total_cmp(right_factor)
                .then_with(|| left.channel.cmp(&right.channel))
        })
        .map(|(candidate, _)| candidate)
        .or_else(|| {
            candidates
                .iter()
                .min_by_key(|candidate| candidate.channel)
                .copied()
        })
}

async fn survey_interference(
    handle: &mut Nl80211Handle,
    interface: &str,
) -> Result<HashMap<u32, f64>, WifiError> {
    let if_index = nl::if_index(interface)?;
    let mut dump = handle
        .survey()
        .dump(Nl80211Survey::new(if_index).radio(false).build())
        .execute()
        .await;
    let mut samples = Vec::new();
    while let Some(message) = dump.try_next().await? {
        if message.payload.cmd != Nl80211Command::NewSurveyResults {
            continue;
        }
        for attr in &message.payload.attributes {
            let Nl80211Attr::SurveyInfo(info) = attr else {
                continue;
            };
            if let Some(sample) = parse_survey_sample(info) {
                samples.push(sample);
            }
        }
    }
    let lowest_noise = samples
        .iter()
        .filter_map(|sample| sample.noise)
        .min()
        .unwrap_or(0);
    let mut totals = HashMap::<u32, (f64, usize)>::new();
    for sample in samples {
        let Some(factor) = survey_interference_factor(&sample, lowest_noise)
        else {
            continue;
        };
        let total = totals.entry(sample.freq).or_default();
        total.0 += factor;
        total.1 += 1;
    }
    Ok(totals
        .into_iter()
        .map(|(freq, (total, count))| (freq, total / count as f64))
        .collect())
}

fn parse_survey_sample(info: &[Nl80211SurveyInfo]) -> Option<SurveySample> {
    let mut sample = SurveySample {
        freq: 0,
        active_time: 0,
        busy_time: None,
        extension_busy_time: None,
        time_rx: None,
        time_tx: None,
        noise: None,
    };
    for value in info {
        match value {
            Nl80211SurveyInfo::Frequency(freq) => sample.freq = *freq,
            Nl80211SurveyInfo::ActiveTime(time) => sample.active_time = *time,
            Nl80211SurveyInfo::BusyTime(time) => sample.busy_time = Some(*time),
            Nl80211SurveyInfo::ExtensionBusyTime(time) => {
                sample.extension_busy_time = Some(*time);
            }
            Nl80211SurveyInfo::TimeRx(time) => sample.time_rx = Some(*time),
            Nl80211SurveyInfo::TimeTx(time) => sample.time_tx = Some(*time),
            Nl80211SurveyInfo::Noise(noise) => sample.noise = Some(*noise),
            _ => {}
        }
    }
    (sample.freq != 0).then_some(sample)
}

fn survey_interference_factor(
    sample: &SurveySample,
    lowest_noise: i8,
) -> Option<f64> {
    let noise = sample.noise?;
    let mut busy = sample.busy_time.or(sample.time_rx)?;
    if let Some(extension) = sample.extension_busy_time {
        busy = busy.saturating_add(extension);
    }
    let mut total = sample.active_time;
    if let Some(tx) = sample.time_tx {
        busy = busy.saturating_sub(tx);
        total = total.saturating_sub(tx);
    }
    let busy_fraction = if total == 0 {
        0.0
    } else {
        busy as f64 / total as f64
    };
    let noise_floor = 10f64.powf(f64::from(noise) / 5.0);
    let noise_power = 10f64.powf(f64::from(noise) / 10.0);
    let lowest_noise_power = 10f64.powf(f64::from(lowest_noise) / 10.0);
    let noise_penalty = 2f64.powf(noise_power - lowest_noise_power);
    Some(noise_floor + busy_fraction * noise_penalty)
}

fn acs_center_channel(
    channel: u32,
    band: Nl80211BandType,
    width: ChannelWidth,
) -> Option<u32> {
    if width != ChannelWidth::Mhz80 {
        return None;
    }
    match band {
        Nl80211BandType::Band5GHz => match channel {
            36..=48 => Some(42),
            52..=64 => Some(58),
            100..=112 => Some(106),
            116..=128 => Some(122),
            132..=144 => Some(138),
            149..=161 => Some(155),
            _ => None,
        },
        Nl80211BandType::Band6GHz => {
            let first = ((channel.saturating_sub(1)) / 16) * 16 + 1;
            let center = first + 6;
            (center <= 233).then_some(center)
        }
        _ => None,
    }
}

fn frequency_channel(freq: u32, band: Nl80211BandType) -> Option<u32> {
    match band {
        Nl80211BandType::Band2GHz if freq == 2484 => Some(14),
        Nl80211BandType::Band2GHz if (2412..=2472).contains(&freq) => {
            Some((freq - 2407) / 5)
        }
        Nl80211BandType::Band5GHz if (5000..6000).contains(&freq) => {
            Some((freq - 5000) / 5)
        }
        Nl80211BandType::Band6GHz if (5950..=7115).contains(&freq) => {
            Some((freq - 5950) / 5)
        }
        _ => None,
    }
}

pub(crate) async fn read_band_capabilities(
    handle: &mut Nl80211Handle,
    wiphy: u32,
    freq: u32,
) -> Result<BandCapabilities, WifiError> {
    let mut dump = handle.wiphy().get().execute().await;
    let mut matching_wiphy = false;
    let mut bands: Vec<Nl80211Band> = Vec::new();
    while let Some(message) = dump.try_next().await? {
        if message.payload.cmd != Nl80211Command::NewWiphy {
            continue;
        }
        let attrs = &message.payload.attributes;
        if let Some(index) = attrs.iter().find_map(|attr| match attr {
            Nl80211Attr::Wiphy(index) => Some(index),
            _ => None,
        }) {
            matching_wiphy = *index == wiphy;
        }
        if !matching_wiphy {
            continue;
        }
        for attr in attrs {
            let Nl80211Attr::WiphyBands(message_bands) = attr else {
                continue;
            };
            bands.extend(message_bands.iter().cloned());
        }
    }
    let selected_kind = bands
        .iter()
        .find(|band| band_supports_frequency(band, freq))
        .map(|band| band.kind);
    if let Some(kind) = selected_kind {
        let mut capabilities = BandCapabilities::default();
        for band in &bands {
            if band.kind != kind {
                continue;
            }
            merge_band_capabilities(
                &mut capabilities,
                band_capabilities(band, freq)?,
            );
        }
        return Ok(capabilities);
    }
    if !bands.is_empty() {
        return Err(WifiError::new(
            ErrorKind::NoSupport,
            format!("wiphy {wiphy} does not support {freq} MHz"),
        ));
    }
    Err(WifiError::new(
        ErrorKind::InterfaceNotFound,
        format!("wiphy {wiphy} has no band capabilities"),
    ))
}

fn merge_band_capabilities(
    target: &mut BandCapabilities,
    source: BandCapabilities,
) {
    if target.ht.is_none() {
        target.ht = source.ht;
    }
    if target.vht.is_none() {
        target.vht = source.vht;
    }
    if target.he.is_none() {
        target.he = source.he;
    }
    if target.he_6ghz.is_none() {
        target.he_6ghz = source.he_6ghz;
    }
    if target.eht.is_none() {
        target.eht = source.eht;
    }
    target.frequency.disabled |= source.frequency.disabled;
    target.frequency.no_ir |= source.frequency.no_ir;
    target.frequency.radar |= source.frequency.radar;
    target.frequency.no_ht40_minus |= source.frequency.no_ht40_minus;
    target.frequency.no_ht40_plus |= source.frequency.no_ht40_plus;
    target.frequency.no_80mhz |= source.frequency.no_80mhz;
    target.frequency.no_160mhz |= source.frequency.no_160mhz;
    target.frequency.no_320mhz |= source.frequency.no_320mhz;
    target.frequency.no_he |= source.frequency.no_he;
    target.frequency.no_eht |= source.frequency.no_eht;
    target.frequency.no_20mhz |= source.frequency.no_20mhz;
    target.frequency.dfs_cac_time_ms = target
        .frequency
        .dfs_cac_time_ms
        .max(source.frequency.dfs_cac_time_ms);
}

fn band_supports_frequency(band: &wl_nl80211::Nl80211Band, freq: u32) -> bool {
    band.info.iter().any(|info| match info {
        Nl80211BandInfo::Freqs(freqs) => freqs.iter().any(|candidate| {
            candidate
                .info
                .iter()
                .any(|info| matches!(info, Nl80211FrequencyInfo::Freq(f) if *f == freq))
        }),
        _ => false,
    })
}

fn band_capabilities(
    band: &wl_nl80211::Nl80211Band,
    freq: u32,
) -> Result<BandCapabilities, WifiError> {
    let mut capabilities = BandCapabilities::default();
    let mut ht_caps = None;
    let mut ht_mcs = None;
    let mut ampdu_factor = 0;
    let mut ampdu_density = 0;
    let mut vht_caps = None;
    let mut vht_mcs = None;
    let mut he_mac = None;
    let mut he_phy = None;
    let mut he_mcs = None;
    let mut he_ppe = None;
    let mut he_6ghz = None;
    let mut eht_mac = None;
    let mut eht_phy = None;
    let mut eht_mcs = None;
    let mut eht_ppe = None;
    for info in &band.info {
        match info {
            Nl80211BandInfo::Freqs(freqs) => {
                for entry in freqs {
                    let selected = entry.info.iter().any(|info| {
                        matches!(
                            info,
                            Nl80211FrequencyInfo::Freq(value)
                                if *value == freq
                        )
                    });
                    if !selected {
                        continue;
                    }
                    for info in &entry.info {
                        apply_frequency_flag(&mut capabilities.frequency, info);
                    }
                }
            }
            Nl80211BandInfo::HtCapa(caps) => ht_caps = Some(*caps),
            Nl80211BandInfo::HtMcsSet(mcs) => ht_mcs = Some(*mcs),
            Nl80211BandInfo::HtAmpduFactor(value) => {
                ampdu_factor = *value;
            }
            Nl80211BandInfo::HtAmpduDensity(value) => {
                ampdu_density = *value;
            }
            Nl80211BandInfo::VhtCap(caps) => vht_caps = Some(*caps),
            Nl80211BandInfo::VhtMcsSet(mcs) => vht_mcs = Some(*mcs),
            Nl80211BandInfo::IftypeData(entries) => {
                for entry in entries.iter().filter(|entry| {
                    entry.attributes.iter().any(|attr| {
                        matches!(
                            attr,
                            Nl80211BandIftypeAttr::IfTypes(types)
                                if types.contains(&Nl80211InterfaceType::Ap)
                        )
                    })
                }) {
                    for attr in &entry.attributes {
                        match attr {
                            Nl80211BandIftypeAttr::HeCapMac(value) => {
                                he_mac = Some(*value);
                            }
                            Nl80211BandIftypeAttr::HeCapPhy(value) => {
                                he_phy = Some(*value);
                            }
                            Nl80211BandIftypeAttr::HeCapMcsSet(value) => {
                                he_mcs = Some(*value);
                            }
                            Nl80211BandIftypeAttr::HeCapPpeThreshold(value) => {
                                he_ppe = Some(value.clone())
                            }
                            Nl80211BandIftypeAttr::He6ghzCapa(value) => {
                                he_6ghz = Some(value.clone());
                            }
                            Nl80211BandIftypeAttr::EhtCapMac(value) => {
                                eht_mac = Some(value.clone());
                            }
                            Nl80211BandIftypeAttr::EhtCapPhy(value) => {
                                eht_phy = Some(value.clone());
                            }
                            Nl80211BandIftypeAttr::EhtCapMcsSet(value) => {
                                eht_mcs = Some(value.clone());
                            }
                            Nl80211BandIftypeAttr::EhtCapPpe(value) => {
                                eht_ppe = Some(value.clone());
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if let (Some(caps), Some(mcs)) = (ht_caps, ht_mcs) {
        capabilities.ht = Some(HtCapability {
            caps,
            mcs,
            ampdu_factor,
            ampdu_density,
        });
    }
    if let (Some(caps), Some(mcs)) = (vht_caps, vht_mcs) {
        capabilities.vht = Some(VhtCapability { caps, mcs });
    }
    if let (Some(mac), Some(phy), Some(mcs)) = (he_mac, he_phy, he_mcs) {
        capabilities.he = Some(HeCapability {
            mac,
            phy,
            mcs,
            ppe: he_ppe,
        });
    }
    capabilities.he_6ghz = he_6ghz;
    if let (Some(mac), Some(phy), Some(mcs)) = (eht_mac, eht_phy, eht_mcs) {
        capabilities.eht = Some(EhtCapability {
            mac,
            phy,
            mcs,
            ppe: eht_ppe,
        });
    }
    Ok(capabilities)
}

fn encode_error(error: netlink_packet_core::EncodeError) -> WifiError {
    WifiError::new(
        ErrorKind::Nl80211,
        format!("failed to encode PHY capability: {error}"),
    )
}

fn extended_ie(extension_id: u8, body: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(body.len() + 1);
    value.push(extension_id);
    value.extend_from_slice(body);
    ies::ie(EID_EXTENSION, &value)
}

fn he_capability_ie(capability: &HeCapability) -> Result<Vec<u8>, WifiError> {
    Ok(extended_ie(EXT_ID_HE_CAPABILITY, &capability.body()?))
}

fn he_operation_ie(radio: &RadioConfig, six_ghz: bool) -> Vec<u8> {
    let mut operation = Vec::with_capacity(if six_ghz { 11 } else { 6 });
    let parameters = if six_ghz { 1u32 << 17 } else { 0x8000_3ff0 };
    operation.extend_from_slice(&parameters.to_le_bytes());
    operation.extend_from_slice(&0xfffcu16.to_le_bytes());
    if six_ghz {
        let center_channel = match radio.channel_width {
            ChannelWidth::Mhz20 => radio.channel as i32,
            ChannelWidth::Mhz40 => {
                radio.channel as i32
                    + i32::from(radio.secondary_channel.unwrap_or(0) * 4)
            }
            ChannelWidth::Mhz80 => {
                radio.center_channel.expect("validated center channel") as i32
            }
            _ => unreachable!("validated 6 GHz channel width"),
        };
        let width = match radio.channel_width {
            ChannelWidth::Mhz20 => 0,
            ChannelWidth::Mhz40 => 1,
            ChannelWidth::Mhz80 => 2,
            _ => unreachable!("validated 6 GHz channel width"),
        };
        operation.extend_from_slice(&[
            radio.channel as u8,
            width,
            center_channel as u8,
            0,
            6,
        ]);
    }
    extended_ie(EXT_ID_HE_OPERATION, &operation)
}

fn apply_frequency_flag(
    capability: &mut FrequencyCapability,
    info: &Nl80211FrequencyInfo,
) {
    match info {
        Nl80211FrequencyInfo::Disabled => capability.disabled = true,
        Nl80211FrequencyInfo::NoIr | Nl80211FrequencyInfo::NoIbss => {
            capability.no_ir = true;
        }
        Nl80211FrequencyInfo::Radar => capability.radar = true,
        Nl80211FrequencyInfo::NoHt40Minus => {
            capability.no_ht40_minus = true;
        }
        Nl80211FrequencyInfo::NoHt40Plus => {
            capability.no_ht40_plus = true;
        }
        Nl80211FrequencyInfo::No80Mhz => capability.no_80mhz = true,
        Nl80211FrequencyInfo::No160Mhz => capability.no_160mhz = true,
        Nl80211FrequencyInfo::No320Mhz => capability.no_320mhz = true,
        Nl80211FrequencyInfo::NoHe => capability.no_he = true,
        Nl80211FrequencyInfo::NoEht => capability.no_eht = true,
        Nl80211FrequencyInfo::No20Mhz => capability.no_20mhz = true,
        Nl80211FrequencyInfo::DfsCacTime(value) => {
            capability.dfs_cac_time_ms = capability.dfs_cac_time_ms.max(*value);
        }
        Nl80211FrequencyInfo::DfsState(state) if u32::from(state) == 1 => {
            capability.dfs_unavailable = true;
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::Parseable;
    use wl_nl80211::{
        Ieee80211HtCaps, Ieee80211HtMcsInfo, Ieee80211HtTxParameter,
    };

    use super::*;

    fn ht_capabilities() -> BandCapabilities {
        BandCapabilities {
            ht: Some(HtCapability {
                caps: Ieee80211HtCaps::LdpcCoding
                    | Ieee80211HtCaps::SupWidth2040
                    | Ieee80211HtCaps::Sgi20
                    | Ieee80211HtCaps::Sgi40,
                mcs: Ieee80211HtMcsInfo {
                    rx_mask: [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    rx_highest: 0,
                    tx_params: Ieee80211HtTxParameter::from(1),
                },
                ampdu_factor: 3,
                ampdu_density: 0,
            }),
            vht: None,
            he: None,
            he_6ghz: None,
            eht: None,
            frequency: FrequencyCapability::default(),
        }
    }

    fn radio(width: ChannelWidth, secondary: Option<i8>) -> RadioConfig {
        RadioConfig {
            channel: 6,
            hw_mode: "g".to_string(),
            ieee80211n: true,
            require_ht: true,
            channel_width: width,
            secondary_channel: secondary,
            ..Default::default()
        }
    }

    #[test]
    fn ppe_threshold_length_counts_one_based_nss() {
        assert_eq!(he_ppe_len(0x79), 7);
        assert_eq!(eht_ppe_len(0x0011), 3);
    }

    #[test]
    fn ht40_elements_encode_width_and_secondary_channel() {
        let phy = PhyIes::new(
            &radio(ChannelWidth::Mhz40, Some(1)),
            2437,
            &ht_capabilities(),
        )
        .unwrap();
        assert_eq!(phy.ht_capability[0], EID_HT_CAPABILITY);
        assert_eq!(phy.ht_capability[1], 26);
        assert_ne!(phy.ht_capability[2] & 0x02, 0);
        assert_eq!(phy.ht_operation[0], EID_HT_OPERATION);
        assert_eq!(phy.ht_operation[1], 22);
        assert_eq!(phy.ht_operation[2], 6);
        assert_eq!(phy.ht_operation[3], 0x05);
        assert_eq!(
            phy.channel_type(),
            Some(Nl80211HtWiphyChannelType::Ht40Plus)
        );
    }

    #[test]
    fn ht40_rejects_a_disabled_secondary_channel() {
        let mut capabilities = ht_capabilities();
        capabilities.frequency.no_ht40_minus = true;
        let error = PhyIes::new(
            &radio(ChannelWidth::Mhz40, Some(-1)),
            2437,
            &capabilities,
        )
        .unwrap_err();
        assert!(error.msg.contains("HT40-"));
    }

    #[test]
    fn radar_channel_requires_dfs_policy() {
        let mut capabilities = ht_capabilities();
        capabilities.frequency.radar = true;
        let radio = RadioConfig {
            channel: 52,
            hw_mode: "a".to_string(),
            ieee80211n: true,
            ..Default::default()
        };
        let error = PhyIes::new(&radio, 5260, &capabilities).unwrap_err();
        assert!(error.msg.contains("ieee80211h"));
    }

    #[test]
    fn unavailable_dfs_state_is_decoded() {
        let mut capabilities = FrequencyCapability::default();
        apply_frequency_flag(
            &mut capabilities,
            &Nl80211FrequencyInfo::DfsState(1.into()),
        );
        assert!(capabilities.dfs_unavailable);
    }

    #[test]
    fn acs_survey_ranking_prefers_a_quiet_channel() {
        let candidates = [
            AcsCandidate {
                channel: 36,
                freq: 5180,
                center_channel: Some(42),
            },
            AcsCandidate {
                channel: 40,
                freq: 5200,
                center_channel: Some(42),
            },
        ];
        let surveys = HashMap::from([(5180, 0.75), (5200, 0.1)]);
        let selected = preferred_acs_candidate(&candidates, &surveys).unwrap();
        assert_eq!(selected.channel, 40);
    }

    #[test]
    fn acs_without_survey_data_keeps_the_lowest_usable_channel() {
        let candidates = [
            AcsCandidate {
                channel: 40,
                freq: 5200,
                center_channel: Some(42),
            },
            AcsCandidate {
                channel: 36,
                freq: 5180,
                center_channel: Some(42),
            },
        ];
        let selected =
            preferred_acs_candidate(&candidates, &HashMap::new()).unwrap();
        assert_eq!(selected.channel, 36);
    }

    #[test]
    fn acs_survey_factor_ignores_our_own_transmit_time() {
        let sample = SurveySample {
            freq: 5180,
            active_time: 1000,
            busy_time: Some(800),
            extension_busy_time: None,
            time_rx: None,
            time_tx: Some(600),
            noise: Some(-95),
        };
        let factor = survey_interference_factor(&sample, -95).unwrap();
        assert!((factor - 0.5).abs() < 1e-12);
    }

    #[test]
    fn acs_center_channel_tracks_the_selected_primary_group() {
        assert_eq!(
            acs_center_channel(
                36,
                Nl80211BandType::Band5GHz,
                ChannelWidth::Mhz80
            ),
            Some(42)
        );
        assert_eq!(
            acs_center_channel(
                48,
                Nl80211BandType::Band5GHz,
                ChannelWidth::Mhz80
            ),
            Some(42)
        );
        assert_eq!(
            acs_center_channel(
                52,
                Nl80211BandType::Band5GHz,
                ChannelWidth::Mhz80
            ),
            Some(58)
        );
        assert_eq!(
            acs_center_channel(
                165,
                Nl80211BandType::Band5GHz,
                ChannelWidth::Mhz80
            ),
            None
        );
    }

    #[test]
    fn vht80_elements_and_start_channel_are_encoded() {
        let mut capabilities = ht_capabilities();
        capabilities.vht = Some(VhtCapability {
            caps: Ieee80211VhtCapInfo::ShortGi80
                | Ieee80211VhtCapInfo::MaxMpduLength11454,
            mcs: Ieee80211VhtMcsInfo {
                rx_mcs_map: 0xfffc,
                rx_highest: 0,
                tx_mcs_map: 0xfffc,
                tx_highest: 0,
            },
        });
        let radio = RadioConfig {
            channel: 36,
            hw_mode: "a".to_string(),
            ieee80211n: true,
            require_ht: true,
            ieee80211ac: true,
            require_vht: true,
            channel_width: ChannelWidth::Mhz80,
            center_channel: Some(42),
            ..Default::default()
        };
        let phy = PhyIes::new(&radio, 5180, &capabilities).unwrap();
        assert_eq!(phy.vht_capability[0], EID_VHT_CAPABILITY);
        assert_eq!(phy.vht_capability[1], 12);
        assert_eq!(phy.vht_operation[0], EID_VHT_OPERATION);
        assert_eq!(phy.vht_operation[1], 5);
        assert_eq!(phy.vht_operation[2], 1);
        assert_eq!(phy.vht_operation[3], 42);
        assert_eq!(&phy.vht_operation[5..7], &[0xfc, 0xff]);
        assert_eq!(phy.ht_operation[3], 5); // 40 MHz subchannel above.
        assert_eq!(phy.channel_width(), Some(Nl80211ChannelWidth::Mhz(80)));
        assert_eq!(phy.center_frequency_mhz(), Some(5210));
        assert!(phy.channel_type().is_none());
    }

    #[test]
    fn vht40_derives_the_secondary_center_channel() {
        let mut capabilities = ht_capabilities();
        capabilities.vht = Some(VhtCapability {
            caps: Ieee80211VhtCapInfo::ShortGi80,
            mcs: Ieee80211VhtMcsInfo {
                rx_mcs_map: 0xfffc,
                rx_highest: 0,
                tx_mcs_map: 0xfffc,
                tx_highest: 0,
            },
        });
        let radio = RadioConfig {
            channel: 36,
            hw_mode: "a".to_string(),
            ieee80211n: true,
            ieee80211ac: true,
            channel_width: ChannelWidth::Mhz40,
            secondary_channel: Some(1),
            ..Default::default()
        };
        let phy = PhyIes::new(&radio, 5180, &capabilities).unwrap();
        assert_eq!(phy.ht_operation[3], 5);
        assert_eq!(phy.vht_operation[2], 0);
        assert_eq!(phy.vht_operation[3], 40);
        assert_eq!(phy.channel_width(), Some(Nl80211ChannelWidth::Mhz(40)));
    }

    #[test]
    fn he80_capability_and_operation_elements_are_encoded() {
        let mut capabilities = ht_capabilities();
        capabilities.vht = Some(VhtCapability {
            caps: Ieee80211VhtCapInfo::ShortGi80,
            mcs: Ieee80211VhtMcsInfo {
                rx_mcs_map: 0xfffc,
                rx_highest: 0,
                tx_mcs_map: 0xfffc,
                tx_highest: 0,
            },
        });
        capabilities.he = Some(HeCapability {
            mac: Ieee80211HeMacCapInfo::new(&[1, 0, 0, 0, 0, 0]),
            phy: Ieee80211HePhyCapInfo::new(&[
                0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]),
            mcs: Ieee80211HeMcsNssSupp::parse(&[
                0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff,
                0xfc, 0xff,
            ])
            .unwrap(),
            ppe: None,
        });
        let radio = RadioConfig {
            channel: 36,
            hw_mode: "a".to_string(),
            ieee80211n: true,
            require_ht: true,
            ieee80211ac: true,
            require_vht: true,
            ieee80211ax: true,
            require_he: true,
            channel_width: ChannelWidth::Mhz80,
            center_channel: Some(42),
            ..Default::default()
        };
        let phy = PhyIes::new(&radio, 5180, &capabilities).unwrap();
        assert_eq!(phy.he_capability[0], EID_EXTENSION);
        assert_eq!(phy.he_capability[2], EXT_ID_HE_CAPABILITY);
        assert_eq!(
            phy.he_capability[1] as usize,
            capabilities.he.as_ref().unwrap().body().unwrap().len() + 1
        );
        assert_eq!(phy.he_operation[0], EID_EXTENSION);
        assert_eq!(phy.he_operation[2], EXT_ID_HE_OPERATION);
        assert_eq!(phy.he_operation[1], 7);
        assert_eq!(&phy.he_operation[3..7], &[0xf0, 0x3f, 0x00, 0x80]);
        assert_eq!(&phy.he_operation[7..9], &[0xfc, 0xff]);
    }

    #[test]
    fn six_ghz_uses_he_operation_info_without_ht_or_vht() {
        let capabilities = BandCapabilities {
            ht: None,
            vht: None,
            he: Some(HeCapability {
                mac: Ieee80211HeMacCapInfo::new(&[1, 0, 0, 0, 0, 0]),
                phy: Ieee80211HePhyCapInfo::new(&[
                    0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ]),
                mcs: Ieee80211HeMcsNssSupp::parse(&[
                    0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff,
                    0xfc, 0xff,
                ])
                .unwrap(),
                ppe: None,
            }),
            he_6ghz: Some(Ieee80211He6GhzCapa::new(&[0x18, 0x38])),
            eht: None,
            frequency: FrequencyCapability::default(),
        };
        let radio = RadioConfig {
            channel: 37,
            hw_mode: "a".to_string(),
            band: crate::config::RadioBand::Ghz6,
            ieee80211ax: true,
            require_he: true,
            channel_width: ChannelWidth::Mhz80,
            center_channel: Some(47),
            ..Default::default()
        };
        let phy = PhyIes::new(&radio, 6135, &capabilities).unwrap();
        assert!(phy.ht_capability.is_empty());
        assert!(phy.vht_capability.is_empty());
        assert_eq!(phy.he_operation[1], 12);
        assert_eq!(phy.he_operation[2], EXT_ID_HE_OPERATION);
        assert_eq!(&phy.he_operation[9..14], &[37, 2, 47, 0, 6]);
        assert_eq!(
            phy.he_6ghz_capability,
            vec![EID_EXTENSION, 3, EXT_ID_HE_6GHZ_CAPABILITY, 0x18, 0x38,]
        );
        assert_eq!(phy.channel_width(), Some(Nl80211ChannelWidth::Mhz(80)));
        assert_eq!(phy.center_frequency_mhz(), Some(6185));
    }

    #[test]
    fn eht_capability_and_operation_elements_are_encoded() {
        let mut capabilities = ht_capabilities();
        capabilities.vht = Some(VhtCapability {
            caps: Ieee80211VhtCapInfo::ShortGi80,
            mcs: Ieee80211VhtMcsInfo {
                rx_mcs_map: 0xfffc,
                rx_highest: 0,
                tx_mcs_map: 0xfffc,
                tx_highest: 0,
            },
        });
        capabilities.he = Some(HeCapability {
            mac: Ieee80211HeMacCapInfo::new(&[1, 0, 0, 0, 0, 0]),
            phy: Ieee80211HePhyCapInfo::new(&[
                0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]),
            mcs: Ieee80211HeMcsNssSupp::parse(&[
                0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff,
                0xfc, 0xff,
            ])
            .unwrap(),
            ppe: None,
        });
        capabilities.eht = Some(EhtCapability {
            mac: Ieee80211EhtMacCapInfo::new(&[0, 0]),
            phy: Ieee80211EhtPhyCapInfo::new(&[0; 9]),
            mcs: Ieee80211EhtMcsNssSupp::parse(&[0; 3]).unwrap(),
            ppe: None,
        });
        let radio = RadioConfig {
            channel: 36,
            hw_mode: "a".to_string(),
            ieee80211n: true,
            ieee80211ac: true,
            ieee80211ax: true,
            ieee80211be: true,
            require_eht: true,
            channel_width: ChannelWidth::Mhz80,
            center_channel: Some(42),
            ..Default::default()
        };
        let phy = PhyIes::new(&radio, 5180, &capabilities).unwrap();
        assert_eq!(phy.eht_capability[0], EID_EXTENSION);
        assert_eq!(phy.eht_capability[2], EXT_ID_EHT_CAPABILITY);
        assert_eq!(phy.eht_capability[1], 15);
        assert_eq!(phy.eht_operation[0], EID_EXTENSION);
        assert_eq!(phy.eht_operation[2], EXT_ID_EHT_OPERATION);
        assert_eq!(&phy.eht_operation[3..], &[0, 0x11, 0, 0, 0]);
    }
}
