// SPDX-License-Identifier: Apache-2.0

use futures_util::future::{BoxFuture, ready};

use super::{
    MAX_SCAN_SSIDS, WifiBssInfo, WifiSecurityType,
    best_hinted_candidate_filtered, best_preferred_candidate_filtered,
    best_retry_candidate, best_scan_candidate, configured_hint_frequencies,
    extract_phy_metadata, extract_rates, next_scan_ssids, retry_scan_request,
    scan_trigger_is_retryable,
};
use crate::{WifiError, WifiErrorKind, WifiKnownBss, WifiNetworkConfig};

fn ssids(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

#[test]
fn legacy_ssid_without_phy_operation_is_twenty_mhz() {
    let ies = [0, 4, b't', b'e', b's', b't', 1, 1, 6];
    let phy = extract_phy_metadata(&ies);
    assert!(!phy.ht);
    assert!(!phy.vht);
    assert!(!phy.he);
    assert!(!phy.eht);
    assert_eq!(phy.channel_width_mhz, 20);
}

#[test]
fn vht_operation_width_zero_preserves_ht40() {
    let mut ies = vec![61, 22, 36, 5];
    ies.resize(2 + 22, 0);
    ies.extend_from_slice(&[191, 12]);
    ies.resize(ies.len() + 12, 0);
    ies.extend_from_slice(&[192, 5, 0, 40, 0, 0xfc, 0xff]);
    let phy = extract_phy_metadata(&ies);
    assert!(phy.vht);
    assert_eq!(phy.channel_width_mhz, 40);
}

#[test]
fn phy_membership_selectors_are_not_legacy_rates() {
    let ies = [
        1, 4, 0x82, 0x84, 0x0b, 0x16, // 1, 2, 5.5, 11 Mbps
        50, 3, 0xff, 0xfe, 0xfa, // HT, VHT, HE membership selectors
    ];
    let (supported, basic) = extract_rates(&ies);
    assert_eq!(supported, vec![10, 20, 55, 110]);
    assert_eq!(basic, vec![10, 20]);
}

#[test]
fn parses_six_ghz_he_operation_width() {
    let ies = [
        255, 18, 35, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255,
        12, 36, 0, 0, 2, 0, 0xfc, 0xff, 37, 2, 47, 0, 6,
    ];
    let phy = extract_phy_metadata(&ies);
    assert!(phy.he);
    assert_eq!(phy.channel_width_mhz, 80);
}

#[test]
fn wildcard_only_when_no_hidden_networks() {
    let hidden = Vec::new();
    let mut cursor = 0;
    let mut wildcard_next = true;
    assert_eq!(
        next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 4),
        ssids(&[""])
    );
    assert_eq!(cursor, 0);
}

#[test]
fn rotates_hidden_ssids_with_wildcard_reserved() {
    let hidden = ssids(&["A", "B", "C", "D"]);
    let mut cursor = 0;
    let mut wildcard_next = true;
    assert_eq!(
        next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 4),
        ssids(&["A", "B", "C", ""])
    );
    assert_eq!(cursor, 3);
    assert_eq!(
        next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 4),
        ssids(&["D", "A", "B", ""])
    );
    assert_eq!(cursor, 2);
}

#[test]
fn all_hidden_ssids_fit_in_one_scan() {
    let hidden = ssids(&["A", "B"]);
    let mut cursor = 0;
    let mut wildcard_next = true;
    assert_eq!(
        next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 4),
        ssids(&["A", "B", ""])
    );
    assert_eq!(cursor, 0);
}

#[test]
fn one_ssid_driver_interleaves_wildcard() {
    let hidden = ssids(&["A", "B"]);
    let mut cursor = 0;
    let mut wildcard_next = true;
    assert_eq!(
        next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 1),
        ssids(&[""])
    );
    assert_eq!(
        next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 1),
        ssids(&["A"])
    );
    assert_eq!(
        next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 1),
        ssids(&[""])
    );
    assert_eq!(
        next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 1),
        ssids(&["B"])
    );
    assert_eq!(cursor, 0);
    assert!(wildcard_next);
}

#[test]
fn caps_at_wpa_supplicant_max() {
    let hidden = (0..20).map(|i| format!("S{i:02}")).collect::<Vec<_>>();
    let mut cursor = 0;
    let mut wildcard_next = true;
    let round = next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 255);
    assert_eq!(round.len(), MAX_SCAN_SSIDS);
    assert_eq!(round.last().map(String::as_str), Some(""));
    assert_eq!(round[0], "S00");
    assert_eq!(round[14], "S14");
    assert_eq!(cursor, 15);
}

#[test]
fn hint_frequencies_are_union_sorted_deduped_and_drop_zero() {
    let mut a = WifiNetworkConfig::new("A");
    a.hints.frequencies_mhz = vec![5765, 5180, 0, 5765];
    let mut b = WifiNetworkConfig::new("B");
    b.hints.frequencies_mhz = vec![2412];
    // Known-BSS frequencies participate in the union even when no
    // explicit frequency hint is set.
    let mut c = WifiNetworkConfig::new("C");
    c.hints.known_bss = vec![WifiKnownBss::new(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x0c],
        5745,
    )];
    let d = WifiNetworkConfig::new("D");

    assert_eq!(
        configured_hint_frequencies(&[a, b, c, d]),
        vec![2412, 5180, 5745, 5765]
    );
}

fn candidate(
    ssid: &str,
    signal_dbm: i32,
    bssid_last: u8,
    preferred: bool,
) -> (WifiBssInfo, WifiNetworkConfig) {
    let mut network = WifiNetworkConfig::new(ssid);
    network.preferred = preferred;
    (
        WifiBssInfo {
            bssid: [0x02, 0x00, 0x00, 0x00, 0x01, bssid_last],
            signal_dbm,
            ..Default::default()
        },
        network,
    )
}

#[test]
fn preferred_ssid_beats_stronger_non_preferred_signal() {
    let candidates = vec![
        candidate("Strong", -50, 1, false),
        candidate("Preferred", -70, 2, true),
    ];
    let (bss, network) =
        best_scan_candidate(&candidates).expect("candidate selected");
    assert_eq!(network.ssid, "Preferred");
    assert_eq!(bss.signal_dbm, -70);
}

/// Like [`candidate`], with the BSSID also recorded in the
/// network's known-BSS hints.
fn known_candidate(
    ssid: &str,
    signal_dbm: i32,
    bssid_last: u8,
    preferred: bool,
) -> (WifiBssInfo, WifiNetworkConfig) {
    let (bss, mut network) = candidate(ssid, signal_dbm, bssid_last, preferred);
    network.hints.known_bss = vec![WifiKnownBss::new(bss.bssid, 2412)];
    (bss, network)
}

#[test]
fn hinted_selection_prefers_a_known_bss_over_a_stronger_unknown() {
    let candidates = vec![
        candidate("Home-SSID", -40, 2, false),
        known_candidate("Home-SSID", -60, 1, false),
    ];
    let (bss, _) = best_hinted_candidate_filtered(&candidates, |_| true)
        .expect("the known BSS must be selected");
    assert_eq!(bss.bssid, [0x02, 0x00, 0x00, 0x00, 0x01, 1]);
    assert_eq!(bss.signal_dbm, -60);
}

#[test]
fn hinted_selection_picks_the_strongest_known_bss() {
    let candidates = vec![
        known_candidate("Home-SSID", -70, 1, false),
        known_candidate("Office-SSID", -50, 2, false),
        candidate("Other-SSID", -30, 3, false),
    ];
    let (bss, network) = best_hinted_candidate_filtered(&candidates, |_| true)
        .expect("a known BSS must be selected");
    assert_eq!(network.ssid, "Office-SSID");
    assert_eq!(bss.signal_dbm, -50);
}

#[test]
fn hinted_selection_honors_preferred_within_known_bss() {
    let candidates = vec![
        known_candidate("Home-SSID", -50, 1, false),
        known_candidate("Office-SSID", -70, 2, true),
    ];
    let (bss, network) = best_hinted_candidate_filtered(&candidates, |_| true)
        .expect("a known BSS must be selected");
    assert_eq!(network.ssid, "Office-SSID");
    assert_eq!(bss.signal_dbm, -70);
}

#[test]
fn hinted_selection_returns_none_without_a_visible_known_bss() {
    let candidates = vec![candidate("Home-SSID", -40, 1, false)];
    assert!(
        best_hinted_candidate_filtered(&candidates, |_| true).is_none(),
        "an unknown BSS must not be selected as a hinted candidate"
    );
}

#[test]
fn preferred_selection_outranks_a_known_bss_of_another_network() {
    let candidates = vec![
        known_candidate("Home-SSID", -40, 1, false),
        candidate("Requested-SSID", -80, 2, true),
    ];
    let (bss, network) =
        best_preferred_candidate_filtered(&candidates, |_| true)
            .expect("the preferred network must be selected");
    assert_eq!(network.ssid, "Requested-SSID");
    assert_eq!(bss.bssid, [0x02, 0x00, 0x00, 0x00, 0x01, 2]);
}

#[test]
fn preferred_selection_prefers_the_requested_networks_known_bss() {
    let candidates = vec![
        known_candidate("Requested-SSID", -70, 1, true),
        candidate("Requested-SSID", -40, 2, true),
    ];
    let (bss, network) =
        best_preferred_candidate_filtered(&candidates, |_| true)
            .expect("the preferred known BSS must be selected");
    assert_eq!(network.ssid, "Requested-SSID");
    assert_eq!(bss.bssid, [0x02, 0x00, 0x00, 0x00, 0x01, 1]);
}

#[test]
fn preferred_selection_returns_none_without_a_visible_preferred_bss() {
    let candidates = vec![known_candidate("Home-SSID", -40, 1, false)];
    assert!(
        best_preferred_candidate_filtered(&candidates, |_| true).is_none(),
        "another network's BSS must not satisfy an explicit request"
    );
}

#[test]
fn weak_preferred_ssid_is_ignored() {
    let candidates = vec![
        candidate("Strong", -50, 1, false),
        candidate(
            "Preferred",
            crate::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM - 1,
            2,
            true,
        ),
    ];
    let (bss, network) =
        best_scan_candidate(&candidates).expect("candidate selected");
    assert_eq!(network.ssid, "Strong");
    assert_eq!(bss.signal_dbm, -50);
}

#[test]
fn preferred_ssid_at_critical_threshold_still_wins() {
    let candidates = vec![
        candidate("Strong", -50, 1, false),
        candidate(
            "Preferred",
            crate::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM,
            2,
            true,
        ),
    ];
    let (bss, network) =
        best_scan_candidate(&candidates).expect("candidate selected");
    assert_eq!(network.ssid, "Preferred");
    assert_eq!(bss.signal_dbm, -80);
}

#[test]
fn strongest_bss_wins_when_no_preferred_ssid_is_found() {
    let candidates = vec![
        candidate("Weak", -80, 1, false),
        candidate("Strong", -40, 2, false),
    ];
    let (bss, network) =
        best_scan_candidate(&candidates).expect("candidate selected");
    assert_eq!(network.ssid, "Strong");
    assert_eq!(bss.signal_dbm, -40);
}

#[test]
fn weak_preferred_ssid_does_not_block_stronger_preferred_ssid() {
    let candidates = vec![
        candidate(
            "Preferred-Weak",
            crate::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM - 5,
            1,
            true,
        ),
        candidate("Preferred-Strong", -75, 2, true),
        candidate("Non-Preferred", -40, 3, false),
    ];
    let (bss, network) =
        best_scan_candidate(&candidates).expect("candidate selected");
    assert_eq!(network.ssid, "Preferred-Strong");
    assert_eq!(bss.signal_dbm, -75);
}

#[test]
fn strongest_bss_of_preferred_ssids_wins() {
    let candidates = vec![
        candidate("Preferred-A", -70, 1, true),
        candidate("Preferred-B", -60, 2, true),
        candidate("Strong", -40, 3, false),
    ];
    let (bss, network) =
        best_scan_candidate(&candidates).expect("candidate selected");
    assert_eq!(network.ssid, "Preferred-B");
    assert_eq!(bss.signal_dbm, -60);
}

#[test]
fn best_scan_candidate_returns_none_for_empty_results() {
    assert!(best_scan_candidate(&[]).is_none());
}

#[test]
fn pinned_network_selects_only_the_pinned_bss() {
    let (strong, _) = candidate("Home-SSID", -40, 2, false);
    let (weak, mut network) = candidate("Home-SSID", -60, 1, false);
    let pinned_bssid = weak.bssid;
    network.set_bssid(Some(pinned_bssid));
    let candidates =
        vec![(strong.clone(), network.clone()), (weak, network.clone())];

    // The pinned (weaker) BSS wins over the stronger one of the
    // same network even when `preferred` would not.
    let (bss, _) = best_scan_candidate(&candidates)
        .expect("the pinned BSS must be selected");
    assert_eq!(bss.bssid, pinned_bssid);
    assert_eq!(bss.signal_dbm, -60);

    // Pinned to a BSS missing from the scan: the network
    // contributes no candidate at all, however strong the visible
    // BSS of the same SSID is.
    let mut missing = WifiNetworkConfig::new("Home-SSID");
    missing.set_bssid(Some([0x02, 0x00, 0x00, 0x00, 0x01, 9]));
    let candidates = vec![(strong, missing)];
    assert!(best_scan_candidate(&candidates).is_none());
}

#[test]
fn pinned_network_never_fails_over_to_another_bss() {
    let (failed, mut network) = candidate("Home-SSID", -40, 1, false);
    let failed_bssid = failed.bssid;
    network.set_bssid(Some(failed_bssid));
    let (other, _) = candidate("Home-SSID", -50, 2, false);
    let candidates = vec![(failed, network.clone()), (other, network)];

    assert!(
        best_retry_candidate(
            &candidates,
            failed_bssid,
            "Home-SSID",
            WifiSecurityType::Open,
            |_| false,
        )
        .is_none(),
        "a pinned network must not fail over to another BSS of the SSID"
    );
}

#[test]
fn retry_candidate_skips_failed_bssid() {
    let candidates = vec![
        candidate("Same", -40, 1, false),
        candidate("Same", -50, 2, false),
        candidate("Same", -60, 3, false),
    ];
    let failed = candidates[0].0.bssid;
    let (bss, network) = best_retry_candidate(
        &candidates,
        failed,
        "Same",
        WifiSecurityType::Open,
        |_| false,
    )
    .expect("alternative selected");
    assert_eq!(network.ssid, "Same");
    assert_eq!(bss.signal_dbm, -50);
}

#[test]
fn retry_candidate_skips_other_ignored_bsses() {
    let candidates = vec![
        candidate("Same", -40, 1, false),
        candidate("Same", -50, 2, false),
        candidate("Same", -60, 3, false),
    ];
    let failed = candidates[0].0.bssid;
    let ignored_second = candidates[1].0.bssid;
    let (bss, _) = best_retry_candidate(
        &candidates,
        failed,
        "Same",
        WifiSecurityType::Open,
        |bssid| *bssid == ignored_second,
    )
    .expect("alternative selected");
    assert_eq!(bss.signal_dbm, -60);
}

#[test]
fn retry_candidate_requires_same_ssid_and_security() {
    let mut candidates = vec![
        candidate("Same", -50, 1, false),
        candidate("Other", -40, 2, false),
        candidate("Same", -55, 3, true),
    ];
    let mut strong_wpa2 = candidate("Same", -45, 4, false);
    strong_wpa2.0.security = WifiSecurityType::Wpa2Psk;
    candidates.push(strong_wpa2);

    let failed = candidates[0].0.bssid;
    let (bss, network) = best_retry_candidate(
        &candidates,
        failed,
        "Same",
        WifiSecurityType::Open,
        |_| false,
    )
    .expect("open alternative selected");
    assert_eq!(network.ssid, "Same");
    assert_eq!(bss.signal_dbm, -55);
    assert_eq!(bss.security, WifiSecurityType::Open);
}

#[test]
fn retry_candidate_matches_ft_bsses_of_the_same_ess() {
    let mut first = candidate("FT", -40, 1, false);
    first.0.security = WifiSecurityType::FtPsk;
    let failed = first.0.bssid;
    let mut second = candidate("FT", -55, 2, false);
    second.0.security = WifiSecurityType::FtPsk;
    let candidates = vec![first, second];

    let (bss, _) = best_retry_candidate(
        &candidates,
        failed,
        "FT",
        WifiSecurityType::FtPsk,
        |_| false,
    )
    .expect("FT alternative selected");
    assert_eq!(bss.signal_dbm, -55);
    assert_eq!(bss.security, WifiSecurityType::FtPsk);
}

#[test]
fn retry_candidate_returns_none_when_all_bsses_tried() {
    let candidates = vec![candidate("Same", -40, 1, false)];
    let failed = candidates[0].0.bssid;
    assert!(
        best_retry_candidate(
            &candidates,
            failed,
            "Same",
            WifiSecurityType::Open,
            |_| false,
        )
        .is_none()
    );
}

#[test]
fn scan_retry_classifier_accepts_only_transient_nl80211_errors() {
    assert!(scan_trigger_is_retryable(&WifiError::new(
        WifiErrorKind::Nl80211,
        "Received a netlink error message Device or resource busy (os error \
         16)",
    )));
    assert!(scan_trigger_is_retryable(&WifiError::new(
        WifiErrorKind::Nl80211,
        "device is busy",
    )));
    assert!(scan_trigger_is_retryable(&WifiError::new(
        WifiErrorKind::Nl80211,
        "Network is down (os error 100)",
    )));
    assert!(!scan_trigger_is_retryable(&WifiError::new(
        WifiErrorKind::ScanFailed,
        "device is busy",
    )));
    assert!(!scan_trigger_is_retryable(&WifiError::new(
        WifiErrorKind::Nl80211,
        "permission denied",
    )));
}

struct BusyThenReady {
    attempts: usize,
    calls: usize,
}

impl super::ScanTrigger for BusyThenReady {
    fn trigger<'a>(
        &'a mut self,
        _ssids: &'a [String],
        _freqs: Option<&'a [u32]>,
    ) -> BoxFuture<'a, Result<(), WifiError>> {
        self.calls += 1;
        if self.calls < self.attempts {
            Box::pin(ready(Err(WifiError::new(
                WifiErrorKind::Nl80211,
                "device busy (os error 16)",
            ))))
        } else {
            Box::pin(ready(Ok(())))
        }
    }
}

#[tokio::test]
async fn retry_scan_request_retries_transient_nl80211_errors() {
    let mut trigger = BusyThenReady {
        attempts: 3,
        calls: 0,
    };
    retry_scan_request(&mut trigger, &[], None)
        .await
        .expect("scripted busy errors should be retried");
    assert_eq!(trigger.calls, 3);
}
