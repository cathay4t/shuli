// SPDX-License-Identifier: Apache-2.0

//! Beacon/probe/association information element construction.

use crate::{
    config::{
        BssConfig, Cipher, IgnoreBroadcastSsid, Pmf, RadioConfig, SecurityMode,
    },
    nl::RegRule,
    phy::PhyIes,
};

pub(crate) const EID_SSID: u8 = 0;
pub(crate) const EID_SUPPORTED_RATES: u8 = 1;
pub(crate) const EID_DS_PARAM: u8 = 3;
pub(crate) const EID_COUNTRY: u8 = 7;
pub(crate) const EID_ERP: u8 = 42;
pub(crate) const EID_RM_ENABLED_CAPAB: u8 = 70;
pub(crate) const EID_RSN: u8 = 48;
pub(crate) const EID_EXT_SUPPORTED_RATES: u8 = 50;
pub(crate) const EID_EXT_CAPAB: u8 = 127;
pub(crate) const EID_VENDOR_SPECIFIC: u8 = 221;

pub(crate) const CAPABILITY_ESS: u16 = 0x0001;
pub(crate) const CAPABILITY_PRIVACY: u16 = 0x0010;
pub(crate) const CAPABILITY_SHORT_PREAMBLE: u16 = 0x0020;
pub(crate) const CAPABILITY_SHORT_SLOT_TIME: u16 = 0x0400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LegacyBand {
    is_24ghz: bool,
    uses_erp: bool,
}

impl LegacyBand {
    pub(crate) fn from_hw_mode(hw_mode: &str) -> Self {
        match hw_mode {
            "b" => Self {
                is_24ghz: true,
                uses_erp: false,
            },
            "g" => Self {
                is_24ghz: true,
                uses_erp: true,
            },
            _ => Self {
                is_24ghz: false,
                uses_erp: false,
            },
        }
    }

    pub(crate) fn is_24ghz(self) -> bool {
        self.is_24ghz
    }

    pub(crate) fn uses_erp(self) -> bool {
        self.uses_erp
    }
}

pub(crate) fn ie(element_id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(element_id);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
    out
}

pub(crate) fn ds_ie(channel: u32) -> Vec<u8> {
    ie(EID_DS_PARAM, &[channel as u8])
}

/// Country element with the regulatory subband containing the operating
/// channel.
pub(crate) fn country_ie(country: [u8; 2], channel: u32) -> Vec<u8> {
    let (first_channel, channel_count) = match channel {
        1..=13 => (1, 13),
        36..=48 => (36, 4),
        52..=64 => (52, 4),
        100..=116 if channel.is_multiple_of(4) => (100, 5),
        120..=128 if channel.is_multiple_of(4) => (120, 3),
        132..=144 if channel.is_multiple_of(4) => (132, 4),
        149..=161 => (149, 4),
        _ => (channel, 1),
    };
    ie(
        EID_COUNTRY,
        &[
            country[0],
            country[1],
            b' ',
            first_channel as u8,
            channel_count,
            20, // Conservatively cap the advertised EIRP at 20 dBm.
        ],
    )
}

/// Build a Country element from the active regulatory rules for the
/// radio's operating band. Falls back to the single operating subband when
/// the kernel did not report any rules.
pub(crate) fn country_ie_from_rules(
    country: [u8; 2],
    rules: &[RegRule],
    radio: &RadioConfig,
    channel: u32,
    phy: &PhyIes,
) -> Vec<u8> {
    let band = if radio.is_6ghz() {
        6
    } else if radio.hw_mode == "a" {
        5
    } else {
        2
    };
    let spacing = if band == 2 { 1 } else { 4 };
    let channels: Vec<u32> = match band {
        2 => (1..=13).collect(),
        5 => (36..=177).step_by(spacing as usize).collect(),
        6 => (1..=233).step_by(spacing as usize).collect(),
        _ => unreachable!(),
    };
    let six_ghz_op_class =
        (band == 6).then(|| six_ghz_operating_class(channel, phy));
    let include_subbands =
        six_ghz_op_class.is_none_or(|class| matches!(class, 131 | 136));
    let mut triplets = Vec::new();
    let mut group: Option<(u32, u32, u8)> = None;
    if include_subbands {
        for channel in channels {
            let freq = band_frequency(band, channel);
            let Some(rule) = rules.iter().find(|rule| {
                rule.start_freq_mhz <= freq && freq <= rule.end_freq_mhz
            }) else {
                if let Some((start, last, power)) = group.take() {
                    push_country_triplet(
                        &mut triplets,
                        start,
                        last,
                        spacing,
                        power,
                    );
                }
                continue;
            };
            let power = if band == 6 {
                0
            } else {
                rule.max_eirp_dbm.clamp(0, i32::from(u8::MAX)) as u8
            };
            match group {
                Some((start, last, current))
                    if channel == last + spacing && power == current =>
                {
                    group = Some((start, channel, power));
                }
                Some((start, last, current)) => {
                    push_country_triplet(
                        &mut triplets,
                        start,
                        last,
                        spacing,
                        current,
                    );
                    group = Some((channel, channel, power));
                }
                None => group = Some((channel, channel, power)),
            }
        }
    }
    if let Some((start, last, power)) = group {
        push_country_triplet(&mut triplets, start, last, spacing, power);
    }
    if triplets.is_empty() && six_ghz_op_class.is_none() {
        return country_ie(country, channel);
    }
    let environment = if band == 6 { 0x04 } else { b' ' };
    let mut body = vec![country[0], country[1], environment];
    if let Some(class) = six_ghz_op_class {
        // 6 GHz Operating Triplet: extension identifier, operating class,
        // coverage class.
        body.extend_from_slice(&[201, class, 0]);
    }
    body.extend_from_slice(&triplets);
    if !body.len().is_multiple_of(2) {
        body.push(0); // pad for 16-bit alignment
    }
    ie(EID_COUNTRY, &body)
}

fn band_frequency(band: u8, channel: u32) -> u32 {
    match band {
        2 => 2407 + 5 * channel,
        5 => 5000 + 5 * channel,
        6 => 5950 + 5 * channel,
        _ => unreachable!("validated country band"),
    }
}

fn six_ghz_operating_class(channel: u32, phy: &PhyIes) -> u8 {
    match phy.channel_width() {
        Some(wl_nl80211::Nl80211ChannelWidth::Mhz(40)) => 132,
        Some(wl_nl80211::Nl80211ChannelWidth::Mhz(80)) => 133,
        Some(wl_nl80211::Nl80211ChannelWidth::Mhz(160)) => 134,
        _ if channel == 2 => 136,
        _ => 131,
    }
}

fn push_country_triplet(
    triplets: &mut Vec<u8>,
    first: u32,
    last: u32,
    spacing: u32,
    power: u8,
) {
    let count = (last - first) / spacing + 1;
    triplets.push(first as u8);
    triplets.push(count as u8);
    triplets.push(power);
}

pub(crate) fn supported_rates_ies(rates: &[u8]) -> Vec<u8> {
    let mut out = supported_rates_ie(rates);
    out.extend_from_slice(&extended_supported_rates_ie(rates));
    out
}

pub(crate) fn supported_rates_ie(rates: &[u8]) -> Vec<u8> {
    ie(EID_SUPPORTED_RATES, &rates[..rates.len().min(8)])
}

pub(crate) fn extended_supported_rates_ie(rates: &[u8]) -> Vec<u8> {
    if rates.len() <= 8 {
        return Vec::new();
    }
    ie(EID_EXT_SUPPORTED_RATES, &rates[8..])
}

fn beacon_head_ies(
    channel: u32,
    ssid: &[u8],
    rates: &[u8],
    legacy_band: LegacyBand,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&ie(EID_SSID, ssid));
    out.extend_from_slice(&supported_rates_ie(rates));
    if legacy_band.is_24ghz {
        out.extend_from_slice(&ds_ie(channel));
    }
    out
}

pub(crate) fn erp_ie() -> Vec<u8> {
    // Non-ERP present is not set; this is a plain 802.11g BSS.
    ie(EID_ERP, &[0x00])
}

/// Wi-Fi Alliance WMM Parameter element.
pub(crate) fn wmm_parameter_ie(uapsd: bool) -> Vec<u8> {
    let body = vec![
        0x00,
        0x50,
        0xf2,                            // Wi-Fi Alliance OUI
        0x02,                            // WMM OUI type
        0x01,                            // WMM Parameter element subtype
        0x01,                            // WMM version
        if uapsd { 0x81 } else { 0x01 }, // QoS info, parameter set 1
        0x00,                            // reserved
        0x03,
        0xa4,
        0x00,
        0x00, // Best Effort
        0x27,
        0xa4,
        0x00,
        0x00, // Background
        0x42,
        0x43,
        0x5e,
        0x00, // Video
        0x62,
        0x32,
        0x2f,
        0x00, // Voice
    ];
    ie(EID_VENDOR_SPECIFIC, &body)
}

pub(crate) fn capability_info(
    security: &crate::config::SecurityConfig,
    legacy_band: LegacyBand,
) -> u16 {
    let mut capability = CAPABILITY_ESS;
    if legacy_band.is_24ghz {
        capability |= CAPABILITY_SHORT_PREAMBLE;
    }
    if legacy_band.uses_erp {
        capability |= CAPABILITY_SHORT_SLOT_TIME;
    }
    if security.mode != SecurityMode::Open {
        capability |= CAPABILITY_PRIVACY;
    }
    capability
}

/// Beacon head: 802.11 header, fixed beacon fields and the IEs before the
/// TIM element (the kernel inserts the TIM itself).
pub(crate) fn beacon_head(
    bssid: [u8; 6],
    bss: &BssConfig,
    channel: u32,
    beacon_interval: u16,
    rates: &[u8],
    legacy_band: LegacyBand,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&0x0080u16.to_le_bytes()); // Beacon
    out.extend_from_slice(&0u16.to_le_bytes()); // Duration
    out.extend_from_slice(&[0xff; 6]); // DA: broadcast
    out.extend_from_slice(&bssid); // SA
    out.extend_from_slice(&bssid); // BSSID
    out.extend_from_slice(&0u16.to_le_bytes()); // Sequence control
    out.extend_from_slice(&[0u8; 8]); // Timestamp
    out.extend_from_slice(&beacon_interval.to_le_bytes());
    out.extend_from_slice(
        &capability_info(&bss.security, legacy_band).to_le_bytes(),
    );
    let ssid = match bss.hidden_ssid_mode() {
        IgnoreBroadcastSsid::Visible => bss.ssid.as_bytes().to_vec(),
        IgnoreBroadcastSsid::ZeroLength => Vec::new(),
        IgnoreBroadcastSsid::ZeroContents => vec![0; bss.ssid.len()],
    };
    out.extend_from_slice(&beacon_head_ies(channel, &ssid, rates, legacy_band));
    out
}

/// Beacon elements after the kernel-generated TIM element.
pub(crate) fn beacon_tail(
    bss: &BssConfig,
    rates: &[u8],
    legacy_band: LegacyBand,
    country_ie: Option<&[u8]>,
    phy: &PhyIes,
) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(country_ie) = country_ie {
        out.extend_from_slice(country_ie);
    }
    if legacy_band.uses_erp {
        out.extend_from_slice(&erp_ie());
    }
    out.extend_from_slice(&extended_supported_rates_ie(rates));
    if let Some(rsne) = rsne(bss) {
        out.extend_from_slice(&rsne);
    }
    if bss.rrm_neighbor_report {
        out.extend_from_slice(&ie(EID_RM_ENABLED_CAPAB, &[0x02, 0, 0, 0, 0]));
    }
    out.extend_from_slice(&ft_mdie(bss));
    phy.append_to(&mut out);
    if bss.bss_transition {
        out.extend_from_slice(&extended_capabilities(true));
    }
    out.extend_from_slice(&rsnxe(bss));
    if bss.wmm_enabled {
        out.extend_from_slice(&wmm_parameter_ie(bss.wmm_uapsd));
    }
    out
}

/// Probe response body: timestamp, beacon interval, capability and IEs.
pub(crate) fn probe_resp_body(
    bss: &BssConfig,
    channel: u32,
    beacon_interval: u16,
    rates: &[u8],
    legacy_band: LegacyBand,
    country_ie: Option<&[u8]>,
    phy: &PhyIes,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(256);
    body.extend_from_slice(&[0u8; 8]); // Timestamp
    body.extend_from_slice(&beacon_interval.to_le_bytes());
    body.extend_from_slice(
        &capability_info(&bss.security, legacy_band).to_le_bytes(),
    );
    body.extend_from_slice(&management_ies(
        bss,
        channel,
        rates,
        legacy_band,
        country_ie,
        phy,
    ));
    body
}

fn cipher_selector(cipher: Cipher) -> [u8; 4] {
    let suite = match cipher {
        Cipher::Ccmp128 => 4,
        Cipher::Tkip => 2,
        Cipher::BipCmac128 => 6,
        Cipher::BipGmac256 => 12,
    };
    [0x00, 0x0f, 0xac, suite]
}

fn akm_selector(mode: SecurityMode) -> [u8; 4] {
    let suite = match mode {
        SecurityMode::Open => 0,
        SecurityMode::Wpa2Psk => 2,
        SecurityMode::Wpa2PskSha256 => 6,
        SecurityMode::Sae => 8,
        SecurityMode::Owe => 18,
        SecurityMode::Wpa2Eap => 1,
        SecurityMode::Wpa3Eap => 5,
        SecurityMode::FtPsk => 4,
        SecurityMode::FtSae => 9,
    };
    [0x00, 0x0f, 0xac, suite]
}

/// RSN element for the BSS, or `None` for an open network.
pub(crate) fn rsne(bss: &BssConfig) -> Option<Vec<u8>> {
    rsne_with_pmkid(bss, None)
}

/// RSN element with an optional PMKID (FT PMKR1Name / PMKSA caching).
pub(crate) fn rsne_with_pmkid(
    bss: &BssConfig,
    pmkid: Option<[u8; 16]>,
) -> Option<Vec<u8>> {
    let security = &bss.security;
    if security.mode == SecurityMode::Open {
        return None;
    }
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_le_bytes()); // RSN version 1
    body.extend_from_slice(&cipher_selector(security.group_cipher));
    body.extend_from_slice(&1u16.to_le_bytes()); // pairwise count
    body.extend_from_slice(&cipher_selector(security.pairwise_cipher));
    body.extend_from_slice(&1u16.to_le_bytes()); // AKM count
    body.extend_from_slice(&akm_selector(security.mode));
    let mut capabilities = 0u16;
    if security.pmf != Pmf::Disabled
        || security.mode == SecurityMode::Sae
        || security.mode == SecurityMode::Owe
    {
        capabilities |= 0x0080; // MFPC
    }
    if security.pmf == Pmf::Required
        || security.mode == SecurityMode::Sae
        || security.mode == SecurityMode::Owe
    {
        capabilities |= 0x0040; // MFPR
    }
    body.extend_from_slice(&capabilities.to_le_bytes());
    body.extend_from_slice(&u16::from(pmkid.is_some()).to_le_bytes());
    if let Some(pmkid) = pmkid {
        body.extend_from_slice(&pmkid);
    }
    if capabilities & 0x0080 != 0 {
        body.extend_from_slice(&cipher_selector(security.group_mgmt_cipher));
    }
    Some(ie(EID_RSN, &body))
}

/// RSNXE element for the BSS (SAE H2E capability), or empty.
pub(crate) fn rsnxe(bss: &BssConfig) -> Vec<u8> {
    if matches!(bss.security.mode, SecurityMode::Sae | SecurityMode::FtSae)
        && bss.security.sae_pwe != crate::config::SaePwe::Hnp
    {
        wl_nl80211::sae_rsnxe()
    } else {
        Vec::new()
    }
}

/// Mobility Domain element for a Fast BSS Transition BSS, or empty.
pub(crate) fn ft_mdie(bss: &BssConfig) -> Vec<u8> {
    if !matches!(bss.security.mode, SecurityMode::FtPsk | SecurityMode::FtSae) {
        return Vec::new();
    }
    let Some(ft) = bss.security.ft.as_ref() else {
        return Vec::new();
    };
    let Some(text) = ft.mobility_domain.as_deref() else {
        return Vec::new();
    };
    let digits: String =
        text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if digits.len() != 4 {
        return Vec::new();
    }
    let (Ok(first), Ok(second)) = (
        u8::from_str_radix(&digits[..2], 16),
        u8::from_str_radix(&digits[2..], 16),
    ) else {
        return Vec::new();
    };
    wl_nl80211::mdie([first, second], 1)
}

/// IEs shared by beacon, probe response and association response frames.
pub(crate) fn management_ies(
    bss: &BssConfig,
    channel: u32,
    rates: &[u8],
    legacy_band: LegacyBand,
    country_ie: Option<&[u8]>,
    phy: &PhyIes,
) -> Vec<u8> {
    management_ies_for(
        bss,
        channel,
        bss.ssid.as_bytes(),
        rates,
        legacy_band,
        country_ie,
        phy,
    )
}

/// Like [`management_ies`] but with an explicit SSID (an empty slice for
/// the hidden-SSID beacon/probe template).
pub(crate) fn management_ies_for(
    bss: &BssConfig,
    channel: u32,
    ssid: &[u8],
    rates: &[u8],
    legacy_band: LegacyBand,
    country_ie: Option<&[u8]>,
    phy: &PhyIes,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&ie(EID_SSID, ssid));
    out.extend_from_slice(&supported_rates_ie(rates));
    if legacy_band.is_24ghz {
        out.extend_from_slice(&ds_ie(channel));
    }
    if let Some(country_ie) = country_ie {
        out.extend_from_slice(country_ie);
    }
    if legacy_band.uses_erp {
        out.extend_from_slice(&erp_ie());
    }
    out.extend_from_slice(&extended_supported_rates_ie(rates));
    if let Some(rsne) = rsne(bss) {
        out.extend_from_slice(&rsne);
    }
    if bss.rrm_neighbor_report {
        // RM Enabled Capabilities: Neighbor Report (bit 1).
        out.extend_from_slice(&ie(EID_RM_ENABLED_CAPAB, &[0x02, 0, 0, 0, 0]));
    }
    out.extend_from_slice(&ft_mdie(bss));
    phy.append_to(&mut out);
    if bss.bss_transition {
        out.extend_from_slice(&extended_capabilities(true));
    }
    out.extend_from_slice(&rsnxe(bss));
    if bss.wmm_enabled {
        out.extend_from_slice(&wmm_parameter_ie(bss.wmm_uapsd));
    }
    out
}

/// Response-specific IEs appended after the rates in an association
/// response. Hostapd emits RM capabilities before the security and Fast
/// BSS Transition IEs, followed by Extended Capabilities and RSNXE.
pub(crate) fn association_tail(
    bss: &BssConfig,
    security_ies: &[u8],
    phy: &PhyIes,
) -> Vec<u8> {
    let mut out = Vec::new();
    if bss.rrm_neighbor_report {
        out.extend_from_slice(&ie(EID_RM_ENABLED_CAPAB, &[0x02, 0, 0, 0, 0]));
    }
    out.extend_from_slice(security_ies);
    phy.append_to(&mut out);
    if bss.bss_transition {
        out.extend_from_slice(&extended_capabilities(true));
    }
    out.extend_from_slice(&rsnxe(bss));
    if bss.wmm_enabled {
        out.extend_from_slice(&wmm_parameter_ie(bss.wmm_uapsd));
    }
    out
}

fn extended_capabilities(btm: bool) -> Vec<u8> {
    // 802.11-2020 Extended Capabilities element: bit 19 is BSS
    // Transition. Radio Measurement is advertised in the separate RM
    // Enabled Capabilities element (ID 70), not here.
    let mut bits = [0u8; 3];
    if btm {
        bits[2] |= 1 << 3; // bit 19
    }
    ie(EID_EXT_CAPAB, &bits)
}

/// Association response frame body: capability, status, AID, rates.
pub(crate) fn assoc_resp_body(
    capability: u16,
    aid: u16,
    rates: &[u8],
    extra_ies: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&capability.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // status: success
    body.extend_from_slice(&(aid | 0xc000).to_le_bytes());
    body.extend_from_slice(&supported_rates_ies(rates));
    body.extend_from_slice(extra_ies);
    body
}

/// Build an Action management frame to a station.
pub(crate) fn action_frame(
    da: [u8; 6],
    bssid: [u8; 6],
    body: &[u8],
) -> Vec<u8> {
    let mut frame = mgmt_header(0x00d0, da, bssid, bssid);
    frame.extend_from_slice(body);
    frame
}

/// Build a management frame header for an AP-to-STA unicast frame.
pub(crate) fn mgmt_header(
    frame_control: u16,
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&frame_control.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&da);
    out.extend_from_slice(&sa);
    out.extend_from_slice(&bssid);
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const G_RATES: [u8; 12] = [
        0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c,
    ];
    const A_RATES: [u8; 8] = [0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c];

    fn ie_ids(elements: &[u8]) -> Vec<u8> {
        let mut ids = Vec::new();
        let mut pos = 0;
        while pos + 2 <= elements.len() {
            let len = elements[pos + 1] as usize;
            let end = pos + 2 + len;
            assert!(end <= elements.len(), "truncated IE {}", elements[pos]);
            ids.push(elements[pos]);
            pos = end;
        }
        assert_eq!(pos, elements.len(), "trailing IE bytes");
        ids
    }

    #[test]
    fn beacon_head_stops_before_tim_and_before_tail_elements() {
        let bss = BssConfig::new("shuli-order");
        let head = beacon_head(
            [2, 0, 0, 0, 0, 1],
            &bss,
            1,
            250,
            &G_RATES,
            LegacyBand::from_hw_mode("g"),
        );
        assert_eq!(u16::from_le_bytes([head[32], head[33]]), 250);
        let ies = &head[36..];
        assert_eq!(
            ie_ids(ies),
            vec![EID_SSID, EID_SUPPORTED_RATES, EID_DS_PARAM,]
        );

        let tail = beacon_tail(
            &bss,
            &G_RATES,
            LegacyBand::from_hw_mode("g"),
            None,
            &PhyIes::default(),
        );
        assert_eq!(ie_ids(&tail), vec![EID_ERP, EID_EXT_SUPPORTED_RATES]);
    }

    #[test]
    fn probe_response_uses_standard_element_order() {
        let bss = BssConfig::new("shuli-order");
        let body = probe_resp_body(
            &bss,
            1,
            250,
            &G_RATES,
            LegacyBand::from_hw_mode("g"),
            None,
            &PhyIes::default(),
        );
        assert_eq!(u16::from_le_bytes([body[8], body[9]]), 250);
        assert_eq!(
            ie_ids(&body[12..]),
            vec![
                EID_SSID,
                EID_SUPPORTED_RATES,
                EID_DS_PARAM,
                EID_ERP,
                EID_EXT_SUPPORTED_RATES,
            ]
        );
    }

    #[test]
    fn five_ghz_omits_two_ghz_legacy_elements_and_capabilities() {
        let bss = BssConfig::new("shuli-5g");
        let head = beacon_head(
            [2, 0, 0, 0, 0, 1],
            &bss,
            36,
            100,
            &A_RATES,
            LegacyBand::from_hw_mode("a"),
        );
        assert_eq!(ie_ids(&head[36..]), vec![EID_SSID, EID_SUPPORTED_RATES]);
        assert!(
            beacon_tail(
                &bss,
                &A_RATES,
                LegacyBand::from_hw_mode("a"),
                None,
                &PhyIes::default(),
            )
            .is_empty()
        );

        let body = probe_resp_body(
            &bss,
            36,
            100,
            &A_RATES,
            LegacyBand::from_hw_mode("a"),
            None,
            &PhyIes::default(),
        );
        assert_eq!(ie_ids(&body[12..]), vec![EID_SSID, EID_SUPPORTED_RATES]);
        assert_eq!(
            capability_info(&bss.security, LegacyBand::from_hw_mode("a")),
            CAPABILITY_ESS
        );
    }

    #[test]
    fn eleven_b_omits_erp_and_short_slot_signaling() {
        let bss = BssConfig::new("shuli-11b");
        let band = LegacyBand::from_hw_mode("b");
        let b_rates = [0x82, 0x84, 0x8b, 0x96];
        let head =
            beacon_head([2, 0, 0, 0, 0, 1], &bss, 1, 100, &b_rates, band);
        assert_eq!(
            ie_ids(&head[36..]),
            vec![EID_SSID, EID_SUPPORTED_RATES, EID_DS_PARAM]
        );
        assert!(
            beacon_tail(&bss, &b_rates, band, None, &PhyIes::default())
                .is_empty()
        );

        let body = probe_resp_body(
            &bss,
            1,
            100,
            &b_rates,
            band,
            None,
            &PhyIes::default(),
        );
        assert_eq!(
            ie_ids(&body[12..]),
            vec![EID_SSID, EID_SUPPORTED_RATES, EID_DS_PARAM]
        );
        assert_eq!(
            capability_info(&bss.security, band),
            CAPABILITY_ESS | CAPABILITY_SHORT_PREAMBLE
        );
    }

    #[test]
    fn country_element_covers_the_operating_subband() {
        assert_eq!(
            country_ie(*b"CN", 36),
            vec![EID_COUNTRY, 6, b'C', b'N', b' ', 36, 4, 20]
        );

        let bss = BssConfig::new("shuli-5g");
        let country = country_ie(*b"CN", 36);
        let body = probe_resp_body(
            &bss,
            36,
            100,
            &A_RATES,
            LegacyBand::from_hw_mode("a"),
            Some(&country),
            &PhyIes::default(),
        );
        assert_eq!(
            ie_ids(&body[12..]),
            vec![EID_SSID, EID_SUPPORTED_RATES, EID_COUNTRY]
        );
    }

    #[test]
    fn country_element_uses_regulatory_rule_power() {
        let rules = [
            RegRule {
                start_freq_mhz: 5170,
                end_freq_mhz: 5250,
                max_bandwidth_mhz: 80,
                max_eirp_dbm: 23,
                flags: 0,
            },
            RegRule {
                start_freq_mhz: 5250,
                end_freq_mhz: 5330,
                max_bandwidth_mhz: 80,
                max_eirp_dbm: 17,
                flags: 0,
            },
        ];
        let radio = RadioConfig {
            channel: 36,
            hw_mode: "a".to_string(),
            band: crate::config::RadioBand::Ghz5,
            ieee80211d: true,
            country: Some("US".to_string()),
            ..Default::default()
        };
        let element = country_ie_from_rules(
            *b"US",
            &rules,
            &radio,
            36,
            &PhyIes::default(),
        );
        assert_eq!(
            element,
            vec![EID_COUNTRY, 10, b'U', b'S', b' ', 36, 4, 23, 52, 4, 17, 0]
        );
    }

    #[test]
    fn six_ghz_country_element_uses_an_operating_triplet() {
        let rules = [RegRule {
            start_freq_mhz: 5950,
            end_freq_mhz: 7125,
            max_bandwidth_mhz: 160,
            max_eirp_dbm: 20,
            flags: 0,
        }];
        let radio = RadioConfig {
            channel: 33,
            hw_mode: "a".to_string(),
            band: crate::config::RadioBand::Ghz6,
            ieee80211d: true,
            country: Some("US".to_string()),
            ieee80211ax: true,
            ..Default::default()
        };
        let element = country_ie_from_rules(
            *b"US",
            &rules,
            &radio,
            33,
            &PhyIes::default(),
        );
        assert_eq!(
            element,
            vec![EID_COUNTRY, 10, b'U', b'S', 0x04, 201, 131, 0, 1, 59, 0, 0]
        );
    }

    #[test]
    fn rate_ies_split_at_eight_and_preserve_basic_bits() {
        let rates = [0x82, 0x84, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0xe0];
        let ies = supported_rates_ies(&rates);
        assert_eq!(
            ies,
            vec![
                EID_SUPPORTED_RATES,
                8,
                0x82,
                0x84,
                0x0c,
                0x12,
                0x18,
                0x24,
                0x30,
                0x48,
                EID_EXT_SUPPORTED_RATES,
                1,
                0xe0,
            ]
        );
    }

    #[test]
    fn hidden_ssid_modes_change_only_the_beacon_ssid_element() {
        let mut bss = BssConfig::new("hidden");
        bss.ignore_broadcast_ssid = IgnoreBroadcastSsid::ZeroLength;
        let head = beacon_head(
            [2, 0, 0, 0, 0, 1],
            &bss,
            1,
            100,
            &G_RATES,
            LegacyBand::from_hw_mode("g"),
        );
        assert_eq!(&head[36..38], &[EID_SSID, 0]);

        bss.ignore_broadcast_ssid = IgnoreBroadcastSsid::ZeroContents;
        let head = beacon_head(
            [2, 0, 0, 0, 0, 1],
            &bss,
            1,
            100,
            &G_RATES,
            LegacyBand::from_hw_mode("g"),
        );
        assert_eq!(&head[36..44], &[EID_SSID, 6, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn wmm_parameter_element_encodes_default_ac_parameters_and_uapsd() {
        let plain = wmm_parameter_ie(false);
        assert_eq!(
            plain,
            vec![
                EID_VENDOR_SPECIFIC,
                24,
                0x00,
                0x50,
                0xf2,
                0x02,
                0x01,
                0x01,
                0x01,
                0x00,
                0x03,
                0xa4,
                0x00,
                0x00,
                0x27,
                0xa4,
                0x00,
                0x00,
                0x42,
                0x43,
                0x5e,
                0x00,
                0x62,
                0x32,
                0x2f,
                0x00,
            ]
        );
        assert_eq!(wmm_parameter_ie(true)[8], 0x81);
    }

    fn configured_order_bss() -> BssConfig {
        let mut bss = BssConfig::new("shuli-order");
        bss.wmm_enabled = true;
        bss.wmm_uapsd = true;
        bss.bss_transition = true;
        bss.rrm_neighbor_report = true;
        bss.security.mode = SecurityMode::FtSae;
        bss.security.sae_pwe = crate::config::SaePwe::H2e;
        bss.security.ft = Some(crate::config::FtConfig {
            mobility_domain: Some("a1b2".to_string()),
            ..Default::default()
        });
        bss
    }

    #[test]
    fn beacon_tail_uses_hostapd_element_order() {
        let bss = configured_order_bss();
        let tail = beacon_tail(
            &bss,
            &G_RATES,
            LegacyBand::from_hw_mode("g"),
            None,
            &PhyIes::default(),
        );
        assert_eq!(
            ie_ids(&tail),
            vec![
                EID_ERP,
                EID_EXT_SUPPORTED_RATES,
                EID_RSN,
                EID_RM_ENABLED_CAPAB,
                wl_nl80211::ELEMENT_ID_MDIE,
                EID_EXT_CAPAB,
                wl_nl80211::ELEMENT_ID_RSN_EXT,
                EID_VENDOR_SPECIFIC,
            ]
        );
    }

    #[test]
    fn probe_response_uses_hostapd_element_order() {
        let bss = configured_order_bss();
        let body = probe_resp_body(
            &bss,
            1,
            100,
            &G_RATES,
            LegacyBand::from_hw_mode("g"),
            None,
            &PhyIes::default(),
        );
        assert_eq!(
            ie_ids(&body[12..]),
            vec![
                EID_SSID,
                EID_SUPPORTED_RATES,
                EID_DS_PARAM,
                EID_ERP,
                EID_EXT_SUPPORTED_RATES,
                EID_RSN,
                EID_RM_ENABLED_CAPAB,
                wl_nl80211::ELEMENT_ID_MDIE,
                EID_EXT_CAPAB,
                wl_nl80211::ELEMENT_ID_RSN_EXT,
                EID_VENDOR_SPECIFIC,
            ]
        );
    }

    #[test]
    fn association_response_puts_security_between_rm_and_extensions() {
        let bss = configured_order_bss();
        let mut security_ies = rsne(&bss).expect("RSNE");
        security_ies.extend_from_slice(&ft_mdie(&bss));
        security_ies
            .extend_from_slice(&ie(wl_nl80211::ELEMENT_ID_FTIE, &[0u8; 4]));
        let response_ies =
            association_tail(&bss, &security_ies, &PhyIes::default());
        let body = assoc_resp_body(1, 1, &G_RATES, &response_ies);
        assert_eq!(
            ie_ids(&body[6..]),
            vec![
                EID_SUPPORTED_RATES,
                EID_EXT_SUPPORTED_RATES,
                EID_RM_ENABLED_CAPAB,
                EID_RSN,
                wl_nl80211::ELEMENT_ID_MDIE,
                wl_nl80211::ELEMENT_ID_FTIE,
                EID_EXT_CAPAB,
                wl_nl80211::ELEMENT_ID_RSN_EXT,
                EID_VENDOR_SPECIFIC,
            ]
        );
    }
}
