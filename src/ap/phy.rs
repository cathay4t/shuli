// SPDX-License-Identifier: Apache-2.0

//! Per-wiphy PHY capability discovery and management IE construction.

use futures_util::TryStreamExt;
use netlink_packet_core::Emitable;
use shuli_core::{ErrorKind, WifiError};
use wl_nl80211::{
    Ieee80211HtCaps, Ieee80211HtMcsInfo, Nl80211Attr, Nl80211BandInfo,
    Nl80211Command, Nl80211FrequencyInfo, Nl80211Handle,
    Nl80211HtWiphyChannelType,
};

use crate::{
    config::{ChannelWidth, RadioConfig},
    ies,
};

pub(crate) const EID_HT_CAPABILITY: u8 = 45;
const EID_HT_OPERATION: u8 = 61;

#[derive(Debug, Clone)]
pub(crate) struct HtCapability {
    pub(crate) caps: Ieee80211HtCaps,
    pub(crate) mcs: Ieee80211HtMcsInfo,
    pub(crate) ampdu_factor: u8,
    pub(crate) ampdu_density: u8,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FrequencyCapability {
    pub(crate) disabled: bool,
    pub(crate) no_ir: bool,
    pub(crate) radar: bool,
    pub(crate) no_ht40_minus: bool,
    pub(crate) no_ht40_plus: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct BandCapabilities {
    pub(crate) ht: Option<HtCapability>,
    pub(crate) frequency: FrequencyCapability,
}

/// Management IEs shared by a radio's BSSes.
#[derive(Debug, Clone, Default)]
pub(crate) struct PhyIes {
    pub(crate) ht_capability: Vec<u8>,
    pub(crate) ht_operation: Vec<u8>,
    channel_type: Option<Nl80211HtWiphyChannelType>,
}

impl PhyIes {
    pub(crate) fn new(
        radio: &RadioConfig,
        capabilities: &BandCapabilities,
    ) -> Result<Self, WifiError> {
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
        if capabilities.frequency.disabled
            || capabilities.frequency.no_ir
        {
            return Err(WifiError::new(
                ErrorKind::NoSupport,
                "the selected channel does not permit AP beaconing",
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
            _ => {}
        }
        let mut ht_capability = Vec::with_capacity(26);
        ht.caps.emit_value(&mut ht_capability).map_err(encode_error)?;
        ht_capability.push(
            (ht.ampdu_factor & 0x03) | ((ht.ampdu_density & 0x07) << 2),
        );
        ht.mcs.emit_value(&mut ht_capability).map_err(encode_error)?;
        ht_capability.resize(26, 0);
        let secondary = radio.secondary_channel.unwrap_or(0);
        let ht_param = match secondary {
            1 => 0x01 | 0x04,
            -1 => 0x03 | 0x04,
            _ => 0,
        };
        let mut operation = vec![radio.channel as u8, ht_param, 0, 0, 0, 0];
        operation.resize(22, 0); // Basic HT-MCS set.
        let ht_operation = ies::ie(EID_HT_OPERATION, &operation);
        let channel_type = match (radio.channel_width, radio.secondary_channel) {
            (ChannelWidth::Mhz40, Some(-1)) => {
                Some(Nl80211HtWiphyChannelType::Ht40Minus)
            }
            (ChannelWidth::Mhz40, Some(1)) => {
                Some(Nl80211HtWiphyChannelType::Ht40Plus)
            }
            _ => None,
        };
        Ok(Self {
            ht_capability: ies::ie(EID_HT_CAPABILITY, &ht_capability),
            ht_operation,
            channel_type,
        })
    }

    pub(crate) fn channel_type(&self) -> Option<Nl80211HtWiphyChannelType> {
        self.channel_type
    }

    pub(crate) fn append_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ht_capability);
        out.extend_from_slice(&self.ht_operation);
    }
}

/// Read the selected frequency's HT capabilities and regulatory flags.
pub(crate) async fn read_band_capabilities(
    handle: &mut Nl80211Handle,
    wiphy: u32,
    freq: u32,
) -> Result<BandCapabilities, WifiError> {
    let mut dump = handle.wireless_physic().get().execute().await;
    let mut matching_wiphy = false;
    let mut bands = Vec::new();
    while let Some(message) = dump.try_next().await? {
        if message.payload.cmd != Nl80211Command::NewWiphy {
            continue;
        }
        let attrs = &message.payload.attributes;
        if let Some(index) = attrs.iter().find_map(|attr| match attr {
            Nl80211Attr::Wiphy(index) => Some(*index),
            _ => None,
        }) {
            matching_wiphy = index == wiphy;
        }
        if !matching_wiphy {
            continue;
        }
        for attr in attrs {
            let Nl80211Attr::WiphyBands(message_bands) = attr else {
                continue;
            };
            bands.extend_from_slice(message_bands);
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
    target.frequency.disabled |= source.frequency.disabled;
    target.frequency.no_ir |= source.frequency.no_ir;
    target.frequency.radar |= source.frequency.radar;
    target.frequency.no_ht40_minus |= source.frequency.no_ht40_minus;
    target.frequency.no_ht40_plus |= source.frequency.no_ht40_plus;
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
    for info in &band.info {
        match info {
            Nl80211BandInfo::Freqs(freqs) => {
                for entry in freqs {
                    let selected = entry
                        .info
                        .iter()
                        .any(|info| {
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
    Ok(capabilities)
}

fn encode_error(error: netlink_packet_core::EncodeError) -> WifiError {
    WifiError::new(
        ErrorKind::Nl80211,
        format!("failed to encode PHY capability: {error}"),
    )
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
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wl_nl80211::{
        Ieee80211HtCaps, Ieee80211HtMcsInfo, Ieee80211HtTxParameter,
    };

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
    fn ht40_elements_encode_width_and_secondary_channel() {
        let phy = PhyIes::new(
            &radio(ChannelWidth::Mhz40, Some(1)),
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
            &capabilities,
        )
        .unwrap_err();
        assert!(error.msg.contains("HT40-"));
    }
}
