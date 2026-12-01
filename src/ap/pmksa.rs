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
mod tests {
    use super::*;

    const SSID: &str = "Test-PMKSA";
    const STA: [u8; 6] = [0x02, 0, 0, 0, 0, 9];
    const AP1: [u8; 6] = [0x02, 0, 0, 0, 1, 0];
    const AP2: [u8; 6] = [0x02, 0, 0, 0, 2, 0];

    fn psk_entry() -> PmkCacheEntry {
        PmkCacheEntry::new(
            SSID.to_string(),
            AP1,
            STA,
            SecurityMode::Wpa2Psk,
            [0x42; 32],
            pmkid_sha1(&[0x42; 32], &AP1, &STA),
            MicAlg::HmacSha1,
            60,
            false,
        )
    }

    #[test]
    fn exact_pmkid_and_okc_require_the_derived_pmkid() {
        let mut cache = PmkCache::default();
        let entry = psk_entry();
        assert!(
            cache
                .lookup(
                    SSID,
                    AP1,
                    STA,
                    SecurityMode::Wpa2Psk,
                    Some([0xff; 16]),
                    false,
                    None,
                )
                .is_none()
        );
        cache.insert(entry.clone());
        assert!(
            cache
                .lookup(
                    SSID,
                    AP1,
                    STA,
                    SecurityMode::Wpa2Psk,
                    Some(entry.pmkid),
                    false,
                    None,
                )
                .is_some()
        );

        let okc_pmkid = pmkid_sha1(&entry.pmk, &AP2, &STA);
        let PmkCacheHit::Okc(hit) = cache
            .lookup(
                SSID,
                AP2,
                STA,
                SecurityMode::Wpa2Psk,
                Some(okc_pmkid),
                true,
                Some(entry.pmk),
            )
            .expect("OKC hit")
        else {
            panic!("expected an OKC hit");
        };
        assert_eq!(hit.bssid, AP2);
        assert_eq!(hit.pmkid, okc_pmkid);
        assert!(
            cache
                .lookup(
                    SSID,
                    AP2,
                    STA,
                    SecurityMode::Wpa2Psk,
                    Some(okc_pmkid),
                    false,
                    None,
                )
                .is_some()
        );
    }

    #[test]
    fn expired_entries_are_removed_before_lookup() {
        let mut cache = PmkCache::default();
        let mut entry = psk_entry();
        entry.expires = Instant::now() - Duration::from_secs(1);
        cache.entries.push(entry);
        assert!(
            cache
                .lookup(
                    SSID,
                    AP1,
                    STA,
                    SecurityMode::Wpa2Psk,
                    None,
                    false,
                    None,
                )
                .is_none()
        );
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn fresh_sae_entry_is_consumed_once_without_a_pmkid() {
        let mut cache = PmkCache::default();
        cache.insert(PmkCacheEntry::new(
            SSID.to_string(),
            AP1,
            STA,
            SecurityMode::Sae,
            [0x42; 32],
            [0x11; 16],
            MicAlg::AesCmac,
            60,
            true,
        ));
        assert!(matches!(
            cache.lookup(SSID, AP1, STA, SecurityMode::Sae, None, false, None),
            Some(PmkCacheHit::Exact(_))
        ));
        assert!(
            cache
                .lookup(SSID, AP1, STA, SecurityMode::Sae, None, false, None)
                .is_none()
        );
    }

    #[test]
    fn okc_requires_the_target_bss_psk() {
        let mut cache = PmkCache::default();
        let entry = psk_entry();
        cache.insert(entry.clone());

        let target_pmk = [0x24; 32];
        let target_pmkid = pmkid_sha1(&target_pmk, &AP2, &STA);
        assert!(
            cache
                .lookup(
                    SSID,
                    AP2,
                    STA,
                    SecurityMode::Wpa2Psk,
                    Some(target_pmkid),
                    true,
                    Some(target_pmk),
                )
                .is_none()
        );
        assert!(
            cache
                .lookup(
                    SSID,
                    AP2,
                    STA,
                    SecurityMode::Wpa2Psk,
                    Some(pmkid_sha1(&entry.pmk, &AP2, &STA)),
                    true,
                    Some(entry.pmk),
                )
                .is_some()
        );
    }

    #[test]
    fn okc_entries_respect_the_cache_bound() {
        let mut cache = PmkCache::default();
        let entry = psk_entry();
        cache.insert(entry.clone());
        while cache.entries.len() < MAX_ENTRIES {
            let index = cache.entries.len() as u32;
            let mut extra = entry.clone();
            extra.bssid = [0x02, 0, 0, index.to_be_bytes()[1], 0, 1];
            cache.entries.push(extra);
        }

        let target_pmkid = pmkid_sha1(&entry.pmk, &AP2, &STA);
        assert!(
            cache
                .lookup(
                    SSID,
                    AP2,
                    STA,
                    SecurityMode::Wpa2Psk,
                    Some(target_pmkid),
                    true,
                    Some(entry.pmk),
                )
                .is_some()
        );
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
    }
}
