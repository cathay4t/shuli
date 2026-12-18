// SPDX-License-Identifier: Apache-2.0

//! Pure AP MLME parsing and admission decisions.

use netlink_packet_core::Parseable;
use shuli_core::wifi_wire::{
    ELEMENT_ID_RSN, Ieee80211FtIe, find_ie_pos, ie_at, parse_mdie,
};

use crate::{config::SaePwe, nl::StationPhyCapabilities};

/// Fixed fields of an authentication frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthRequest<'a> {
    pub(crate) algorithm: u16,
    pub(crate) transaction: u16,
    pub(crate) status: u16,
    pub(crate) payload: &'a [u8],
}

impl<'a> AuthRequest<'a> {
    pub(crate) fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < 30 {
            return None;
        }
        Some(Self {
            algorithm: u16::from_le_bytes([raw[24], raw[25]]),
            transaction: u16::from_le_bytes([raw[26], raw[27]]),
            status: u16::from_le_bytes([raw[28], raw[29]]),
            payload: &raw[30..],
        })
    }
}

/// Fixed fields and information elements of an association request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AssocRequest<'a> {
    pub(crate) reassoc: bool,
    pub(crate) capability: u16,
    pub(crate) listen_interval: u16,
    pub(crate) ies: &'a [u8],
}

impl<'a> AssocRequest<'a> {
    pub(crate) fn parse(raw: &'a [u8], reassoc: bool) -> Option<Self> {
        let fixed_len = if reassoc { 10 } else { 4 };
        if raw.len() < 24 + fixed_len {
            return None;
        }
        let fixed = 24 + if reassoc { 6 } else { 0 };
        Some(Self {
            reassoc,
            capability: u16::from_le_bytes([raw[fixed], raw[fixed + 1]]),
            listen_interval: u16::from_le_bytes([
                raw[fixed + 2],
                raw[fixed + 3],
            ]),
            ies: &raw[24 + fixed_len..],
        })
    }
}

/// Common authentication/association admission result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionReject {
    Acl,
    Capacity,
}

pub(crate) fn admission(
    acl_allowed: bool,
    station_count: usize,
    station_present: bool,
    max_num_sta: u16,
) -> Result<(), AdmissionReject> {
    if !acl_allowed {
        return Err(AdmissionReject::Acl);
    }
    if !station_present && station_count >= usize::from(max_num_sta) {
        return Err(AdmissionReject::Capacity);
    }
    Ok(())
}

/// Association policy extracted from a BSS configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AssocPolicy {
    pub(crate) acl_allowed: bool,
    pub(crate) station_count: usize,
    pub(crate) station_present: bool,
    pub(crate) max_num_sta: u16,
    pub(crate) max_listen_interval: u16,
    pub(crate) require_ht: bool,
    pub(crate) require_vht: bool,
    pub(crate) require_he: bool,
    pub(crate) require_eht: bool,
}

/// The first association check that rejects the station.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AssocReject {
    ListenInterval,
    Ht,
    Vht,
    He,
    Eht,
    Acl,
    Capacity,
}

pub(crate) fn check_assoc(
    policy: AssocPolicy,
    request: &AssocRequest<'_>,
    phy: &StationPhyCapabilities,
) -> Result<(), AssocReject> {
    if request.listen_interval > policy.max_listen_interval {
        return Err(AssocReject::ListenInterval);
    }
    if policy.require_ht && phy.ht.is_none() {
        return Err(AssocReject::Ht);
    }
    if policy.require_vht && phy.vht.is_none() {
        return Err(AssocReject::Vht);
    }
    if policy.require_he && phy.he.is_none() {
        return Err(AssocReject::He);
    }
    if policy.require_eht && phy.eht.is_none() {
        return Err(AssocReject::Eht);
    }
    admission(
        policy.acl_allowed,
        policy.station_count,
        policy.station_present,
        policy.max_num_sta,
    )
    .map_err(|reject| match reject {
        AdmissionReject::Acl => AssocReject::Acl,
        AdmissionReject::Capacity => AssocReject::Capacity,
    })
}

/// Allocate an AID in the 1..=2007 range, wrapping and skipping slots
/// already used by another station.
pub(crate) fn allocate_aid(
    next_aid: &mut u16,
    max_aid: u16,
    mut in_use: impl FnMut(u16) -> bool,
) -> u16 {
    let mut aid = (*next_aid).clamp(1, max_aid);
    loop {
        if !in_use(aid) {
            *next_aid = if aid == max_aid { 1 } else { aid + 1 };
            return aid;
        }
        aid = if aid == max_aid { 1 } else { aid + 1 };
    }
}

pub(crate) fn sae_pwe_allowed(pwe: SaePwe, h2e: bool) -> bool {
    match pwe {
        SaePwe::H2e => h2e,
        SaePwe::Hnp => !h2e,
        SaePwe::Auto => true,
    }
}

pub(crate) fn sae_group_allowed(groups: &[u16], group: u16) -> bool {
    groups.contains(&group)
}

/// PMF/OCV capabilities and negotiated suites from a station RSNE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PeerSecurity {
    pub(crate) mfp: bool,
    pub(crate) pmf_required: bool,
    pub(crate) ocv: bool,
    pub(crate) group_cipher: Option<wl_nl80211::Ieee80211CipherSuite>,
    pub(crate) pairwise_ciphers: Vec<wl_nl80211::Ieee80211CipherSuite>,
    pub(crate) akm_suites: Vec<wl_nl80211::Ieee80211AkmSuite>,
    pub(crate) group_mgmt_cipher: Option<wl_nl80211::Ieee80211CipherSuite>,
}

/// Parse the station's RSNE from an association request. Returns `None`
/// for an open association without an RSNE or a malformed element.
pub(crate) fn peer_security(ies: &[u8]) -> Option<PeerSecurity> {
    let pos = find_ie_pos(ies, ELEMENT_ID_RSN)?;
    let element = ie_at(ies, pos);
    if element.len() < 2 {
        return None;
    }
    let rsn = wl_nl80211::Ieee80211ElementRsn::parse(&element[2..]).ok()?;
    let caps = rsn.rsn_capabilities.unwrap_or_default();
    Some(PeerSecurity {
        mfp: caps.contains(wl_nl80211::Ieee80211RsnCapabilities::Mfpc),
        pmf_required: caps.contains(wl_nl80211::Ieee80211RsnCapabilities::Mfpr),
        ocv: caps.contains(wl_nl80211::Ieee80211RsnCapabilities::Ocvc),
        group_cipher: rsn.group_cipher,
        pairwise_ciphers: rsn.pairwise_ciphers,
        akm_suites: rsn.akm_suites,
        group_mgmt_cipher: rsn.group_mgmt_cipher,
    })
}

/// Validate the key holders named by an FT reassociation request.
pub(crate) fn ft_key_holders_match(
    ftie: &Ieee80211FtIe,
    bssid: [u8; 6],
    r0kh_id: &[u8],
) -> bool {
    ftie.r1kh_id.is_none_or(|holder| holder == bssid)
        && ftie
            .r0kh_id
            .as_deref()
            .is_none_or(|holder| holder == r0kh_id)
}

pub(crate) fn ft_mdie_matches(mdie: &[u8], expected: [u8; 2]) -> bool {
    mdie.len() >= 3
        && parse_mdie(&mdie[2..]).is_some_and(|(mdid, _)| mdid == expected)
}

pub(crate) fn inactivity_expired(inactive_ms: u32, timeout_secs: u16) -> bool {
    timeout_secs > 0 && inactive_ms >= u32::from(timeout_secs) * 1000
}

#[cfg(test)]
#[path = "unit_tests/mlme.rs"]
mod unit_tests;
