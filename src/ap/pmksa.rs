// SPDX-License-Identifier: Apache-2.0

//! AP-side PMKSA cache with PMKID validation and OKC lookup.

use std::time::{Duration, Instant};

use shuli_core::wifi_crypto::{
    handshake4::MicAlg,
    kdf::{pmkid_sha1, pmkid_sha256},
};
use subtle::ConstantTimeEq;

use crate::config::SecurityMode;

const MAX_ENTRIES: usize = 1024;

#[derive(Clone)]
pub(crate) struct PmkCacheEntry {
    pub(crate) ssid: String,
    pub(crate) bssid: [u8; 6],
    pub(crate) station: [u8; 6],
    pub(crate) mode: SecurityMode,
    pub(crate) pmk: [u8; 32],
    pub(crate) pmkid: [u8; 16],
    pub(crate) mic_alg: MicAlg,
    pub(crate) expires: Instant,
    pub(crate) fresh: bool,
}

impl PmkCacheEntry {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        ssid: String,
        bssid: [u8; 6],
        station: [u8; 6],
        mode: SecurityMode,
        pmk: [u8; 32],
        pmkid: [u8; 16],
        mic_alg: MicAlg,
        lifetime_secs: u32,
        fresh: bool,
    ) -> Self {
        Self {
            ssid,
            bssid,
            station,
            mode,
            pmk,
            pmkid,
            mic_alg,
            expires: Instant::now() + Duration::from_secs(lifetime_secs.into()),
            fresh,
        }
    }

    fn matches(
        &self,
        ssid: &str,
        bssid: [u8; 6],
        station: [u8; 6],
        mode: SecurityMode,
    ) -> bool {
        self.ssid == ssid
            && self.bssid == bssid
            && self.station == station
            && self.mode == mode
    }
}

#[derive(Default)]
pub(crate) struct PmkCache {
    entries: Vec<PmkCacheEntry>,
}

pub(crate) enum PmkCacheHit {
    Exact(PmkCacheEntry),
    Okc(PmkCacheEntry),
}

impl PmkCache {
    pub(crate) fn insert(&mut self, mut entry: PmkCacheEntry) {
        self.remove_expired();
        if let Some(existing) = self.entries.iter_mut().find(|existing| {
            existing.matches(
                &entry.ssid,
                entry.bssid,
                entry.station,
                entry.mode,
            )
        }) {
            entry.fresh |= existing.fresh;
            *existing = entry;
        } else {
            if self.entries.len() >= MAX_ENTRIES
                && let Some((index, _)) = self
                    .entries
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, entry)| entry.expires)
            {
                self.entries.swap_remove(index);
            }
            self.entries.push(entry);
        }
    }

    /// Look up either an exact PMKSA or, when enabled for a PSK AKM, an
    /// OKC entry whose PMK derives the PMKID presented for this BSS.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lookup(
        &mut self,
        ssid: &str,
        bssid: [u8; 6],
        station: [u8; 6],
        mode: SecurityMode,
        requested_pmkid: Option<[u8; 16]>,
        okc: bool,
        expected_pmk: Option<[u8; 32]>,
    ) -> Option<PmkCacheHit> {
        self.remove_expired();
        if let Some(existing) = self.entries.iter_mut().find(|existing| {
            existing.matches(ssid, bssid, station, mode)
                && (existing.fresh
                    || requested_pmkid
                        .is_some_and(|pmkid| pmkid == existing.pmkid))
        }) {
            existing.fresh = false;
            return Some(PmkCacheHit::Exact(existing.clone()));
        }

        let requested_pmkid = requested_pmkid?;
        if !okc
            || !matches!(
                mode,
                SecurityMode::Wpa2Psk | SecurityMode::Wpa2PskSha256
            )
        {
            return None;
        }
        let expected_pmk = expected_pmk?;
        let original = self
            .entries
            .iter()
            .find(|existing| {
                existing.ssid == ssid
                    && existing.station == station
                    && existing.mode == mode
                    && bool::from(existing.pmk.ct_eq(&expected_pmk))
                    && existing
                        .expected_pmkid_for(bssid)
                        .is_some_and(|pmkid| pmkid == requested_pmkid)
            })?
            .clone();
        let entry = PmkCacheEntry {
            bssid,
            pmkid: requested_pmkid,
            fresh: false,
            ..original
        };
        self.insert(entry.clone());
        Some(PmkCacheHit::Okc(entry))
    }

    pub(crate) fn next_expiry(&self) -> Option<Instant> {
        self.entries.iter().map(|entry| entry.expires).min()
    }

    pub(crate) fn remove_expired(&mut self) {
        let now = Instant::now();
        self.entries.retain(|entry| entry.expires > now);
    }

    pub(crate) fn remove_ssids(&mut self, ssids: &[String]) {
        self.entries.retain(|entry| !ssids.contains(&entry.ssid));
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

impl PmkCacheEntry {
    fn expected_pmkid_for(&self, bssid: [u8; 6]) -> Option<[u8; 16]> {
        match self.mode {
            SecurityMode::Wpa2Psk => {
                Some(pmkid_sha1(&self.pmk, &bssid, &self.station))
            }
            SecurityMode::Wpa2PskSha256 => {
                Some(pmkid_sha256(&self.pmk, &bssid, &self.station))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/pmksa.rs"]
mod unit_tests;
