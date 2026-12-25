// SPDX-License-Identifier: Apache-2.0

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
        ApSecurityMode::Wpa2Psk,
        [0x42; 32],
        pmkid_sha1(&[0x42; 32], &AP1, &STA),
        WifiMicAlg::HmacSha1,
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
                ApSecurityMode::Wpa2Psk,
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
                ApSecurityMode::Wpa2Psk,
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
            ApSecurityMode::Wpa2Psk,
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
                ApSecurityMode::Wpa2Psk,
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
            .lookup(SSID, AP1, STA, ApSecurityMode::Wpa2Psk, None, false, None,)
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
        ApSecurityMode::Sae,
        [0x42; 32],
        [0x11; 16],
        WifiMicAlg::AesCmac,
        60,
        true,
    ));
    assert!(matches!(
        cache.lookup(SSID, AP1, STA, ApSecurityMode::Sae, None, false, None),
        Some(PmkCacheHit::Exact(_))
    ));
    assert!(
        cache
            .lookup(SSID, AP1, STA, ApSecurityMode::Sae, None, false, None)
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
                ApSecurityMode::Wpa2Psk,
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
                ApSecurityMode::Wpa2Psk,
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
                ApSecurityMode::Wpa2Psk,
                Some(target_pmkid),
                true,
                Some(entry.pmk),
            )
            .is_some()
    );
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
}

#[test]
fn next_expiry_tracks_the_earliest_cache_entry() {
    let mut cache = PmkCache::default();
    assert_eq!(cache.next_expiry(), None);
    let mut first = psk_entry();
    first.expires = Instant::now() + Duration::from_secs(30);
    let mut second = psk_entry();
    second.station = [0x02, 0, 0, 0, 0, 10];
    second.expires = Instant::now() + Duration::from_secs(10);
    cache.insert(first);
    let expected = second.expires;
    cache.insert(second);
    assert_eq!(cache.next_expiry(), Some(expected));
}
