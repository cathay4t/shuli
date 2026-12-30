// SPDX-License-Identifier: Apache-2.0

//! Beacon/probe/association information element construction.

use crate::{
    config::{
        ApBssConfig, ApCipher, ApIgnoreBroadcastSsid, ApPmf, ApRadioConfig,
        ApSecurityMode,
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
    radio: &ApRadioConfig,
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
        5 => (36..=144)
            .step_by(spacing as usize)
            .chain((149..=177).step_by(spacing as usize))
            .collect(),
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
    security: &crate::config::ApSecurityConfig,
    legacy_band: LegacyBand,
) -> u16 {
    let mut capability = CAPABILITY_ESS;
    if legacy_band.is_24ghz {
        capability |= CAPABILITY_SHORT_PREAMBLE;
    }
    if legacy_band.uses_erp {
        capability |= CAPABILITY_SHORT_SLOT_TIME;
    }
    if security.mode != ApSecurityMode::Open {
        capability |= CAPABILITY_PRIVACY;
    }
    capability
}

/// Beacon head: 802.11 header, fixed beacon fields and the IEs before the
/// TIM element (the kernel inserts the TIM itself).
pub(crate) fn beacon_head(
    bssid: [u8; 6],
    bss: &ApBssConfig,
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
        ApIgnoreBroadcastSsid::Visible => bss.ssid.as_bytes().to_vec(),
        ApIgnoreBroadcastSsid::ZeroLength => Vec::new(),
        ApIgnoreBroadcastSsid::ZeroContents => vec![0; bss.ssid.len()],
    };
    out.extend_from_slice(&beacon_head_ies(channel, &ssid, rates, legacy_band));
    out
}

/// Beacon elements after the kernel-generated TIM element.
pub(crate) fn beacon_tail(
    bss: &ApBssConfig,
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
    if bss.bss_transition || bss.security.beacon_prot {
        out.extend_from_slice(&extended_capabilities(
            bss.bss_transition,
            bss.security.beacon_prot,
        ));
    }
    out.extend_from_slice(&rsnxe(bss));
    if bss.wmm_enabled {
        out.extend_from_slice(&wmm_parameter_ie(bss.wmm_uapsd));
    }
    out
}

/// Probe response body: timestamp, beacon interval, capability and IEs.
pub(crate) fn probe_resp_body(
    bss: &ApBssConfig,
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

pub(crate) fn cipher_suite(
    cipher: ApCipher,
) -> wl_nl80211::Ieee80211CipherSuite {
    match cipher {
        ApCipher::Ccmp128 => wl_nl80211::Ieee80211CipherSuite::Ccmp128,
        ApCipher::Ccmp256 => wl_nl80211::Ieee80211CipherSuite::Ccmp256,
        ApCipher::Gcmp128 => wl_nl80211::Ieee80211CipherSuite::Gcmp128,
        ApCipher::Gcmp256 => wl_nl80211::Ieee80211CipherSuite::Gcmp256,
        ApCipher::Tkip => wl_nl80211::Ieee80211CipherSuite::Tkip,
        ApCipher::BipCmac128 => wl_nl80211::Ieee80211CipherSuite::BipCmac128,
        ApCipher::BipCmac256 => wl_nl80211::Ieee80211CipherSuite::BipCmac256,
        ApCipher::BipGmac128 => wl_nl80211::Ieee80211CipherSuite::BipGmac128,
        ApCipher::BipGmac256 => wl_nl80211::Ieee80211CipherSuite::BipGmac256,
    }
}

pub(crate) fn cipher_selector(cipher: ApCipher) -> [u8; 4] {
    let suite = match cipher {
        ApCipher::Ccmp128 => 4,
        ApCipher::Ccmp256 => 10,
        ApCipher::Gcmp128 => 8,
        ApCipher::Gcmp256 => 9,
        ApCipher::Tkip => 2,
        ApCipher::BipCmac128 => 6,
        ApCipher::BipGmac128 => 11,
        ApCipher::BipGmac256 => 12,
        ApCipher::BipCmac256 => 13,
    };
    [0x00, 0x0f, 0xac, suite]
}

fn akm_selector(mode: ApSecurityMode) -> [u8; 4] {
    let suite = match mode {
        ApSecurityMode::Open => 0,
        ApSecurityMode::Wpa2Psk => 2,
        ApSecurityMode::Wpa2PskSha256 => 6,
        ApSecurityMode::Sae => 8,
        ApSecurityMode::Owe => 18,
        ApSecurityMode::Wpa2Eap => 1,
        ApSecurityMode::Wpa3Eap => 5,
        ApSecurityMode::FtPsk => 4,
        ApSecurityMode::FtSae => 9,
    };
    [0x00, 0x0f, 0xac, suite]
}

/// RSN element for the BSS, or `None` for an open network.
pub(crate) fn rsne(bss: &ApBssConfig) -> Option<Vec<u8>> {
    rsne_with_pmkid(bss, None)
}

/// RSN element with an optional PMKID (FT PMKR1Name / PMKSA caching).
pub(crate) fn rsne_with_pmkid(
    bss: &ApBssConfig,
    pmkid: Option<[u8; 16]>,
) -> Option<Vec<u8>> {
    let security = &bss.security;
    if security.mode == ApSecurityMode::Open {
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
    if security.pmf != ApPmf::Disabled
        || matches!(
            security.mode,
            ApSecurityMode::Sae
                | ApSecurityMode::Owe
                | ApSecurityMode::Wpa3Eap
                | ApSecurityMode::FtSae
        )
    {
        capabilities |= 0x0080; // MFPC
    }
    if security.pmf == ApPmf::Required
        || matches!(
            security.mode,
            ApSecurityMode::Sae
                | ApSecurityMode::Owe
                | ApSecurityMode::Wpa3Eap
                | ApSecurityMode::FtSae
        )
    {
        capabilities |= 0x0040; // MFPR
    }
    if security.ocv {
        capabilities |= 0x4000; // OCVC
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
pub(crate) fn rsnxe(bss: &ApBssConfig) -> Vec<u8> {
    if matches!(
        bss.security.mode,
        ApSecurityMode::Sae | ApSecurityMode::FtSae
    ) && bss.security.sae_pwe != crate::config::ApSaePwe::HnP
    {
        shuli_core::sae_rsnxe()
    } else {
        Vec::new()
    }
}

/// Mobility Domain element for a Fast BSS Transition BSS, or empty.
pub(crate) fn ft_mdie(bss: &ApBssConfig) -> Vec<u8> {
    if !matches!(
        bss.security.mode,
        ApSecurityMode::FtPsk | ApSecurityMode::FtSae
    ) {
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
    shuli_core::mdie([first, second], 1)
}

/// IEs shared by beacon, probe response and association response frames.
pub(crate) fn management_ies(
    bss: &ApBssConfig,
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
    bss: &ApBssConfig,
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
    if bss.bss_transition || bss.security.beacon_prot {
        out.extend_from_slice(&extended_capabilities(
            bss.bss_transition,
            bss.security.beacon_prot,
        ));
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
    bss: &ApBssConfig,
    security_ies: &[u8],
    phy: &PhyIes,
) -> Vec<u8> {
    let mut out = Vec::new();
    if bss.rrm_neighbor_report {
        out.extend_from_slice(&ie(EID_RM_ENABLED_CAPAB, &[0x02, 0, 0, 0, 0]));
    }
    out.extend_from_slice(security_ies);
    phy.append_to(&mut out);
    if bss.bss_transition || bss.security.beacon_prot {
        out.extend_from_slice(&extended_capabilities(
            bss.bss_transition,
            bss.security.beacon_prot,
        ));
    }
    out.extend_from_slice(&rsnxe(bss));
    if bss.wmm_enabled {
        out.extend_from_slice(&wmm_parameter_ie(bss.wmm_uapsd));
    }
    out
}

fn extended_capabilities(btm: bool, beacon_prot: bool) -> Vec<u8> {
    // 802.11-2020 Extended Capabilities element: bit 19 is BSS
    // Transition; bit 84 is beacon protection. Radio Measurement is
    // advertised in the separate RM Enabled Capabilities element (ID
    // 70), not here.
    let mut bits = [0u8; 11];
    if btm {
        bits[2] |= 1 << 3; // bit 19
    }
    if beacon_prot {
        bits[10] |= 1 << 4; // bit 84
    }
    ie(EID_EXT_CAPAB, &bits)
}

/// Association response frame body: capability, status, AID, rates.
pub(crate) fn assoc_resp_body(
    capability: u16,
    status: u16,
    aid: u16,
    rates: &[u8],
    extra_ies: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&capability.to_le_bytes());
    body.extend_from_slice(&status.to_le_bytes());
    body.extend_from_slice(&(aid | 0xc000).to_le_bytes());
    if !rates.is_empty() {
        body.extend_from_slice(&supported_rates_ies(rates));
    }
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
#[path = "unit_tests/ies.rs"]
mod unit_tests;
