// SPDX-License-Identifier: Apache-2.0

use super::{
    BssidIgnoreList, CqmState, Link, NetworkUpdate, ResumeAction, RoamEngine,
    SignalPollInterval, WaitDeadline, WifiState, bssid_ignore_timeout_secs,
    connection_is_live, failure_retry_delay, network_update_action,
    next_scan_retry_interval, pmksa_stale_ssids, resume_action,
};
#[cfg(feature = "enterprise")]
use crate::EapConfig;
use crate::{WifiBssInfo, WifiNetworkConfig};

#[test]
fn reset_for_update_clears_the_ptk_rekey_marker() {
    let mut link = Link {
        network: network("A"),
        bss_info: WifiBssInfo::default(),
        assoc_wpa_ie: Vec::new(),
        assoc_done: false,
        fourway: None,
        pmksa_in_use: None,
        ft: None,
        pending_msg1: None,
        pending_eap: None,
        pending_connect_failures: 0,
        ptk_rekey: true,
        pending_fourway: None,
    };
    link.reset_for_update(network("B"));
    assert!(!link.ptk_rekey);
}

#[test]
fn association_results_only_apply_while_authenticating() {
    assert!(super::association_result_applies(WifiState::Authenticating));
    for state in [
        WifiState::Init,
        WifiState::Scanning,
        WifiState::Failed,
        WifiState::ConnectedWithOffloadRekey,
    ] {
        assert!(!super::association_result_applies(state), "{state:?}");
    }
}

#[test]
fn wait_deadline_reuses_only_the_same_wait() {
    use std::time::{Duration, Instant};

    let start = Instant::now();
    let mut deadline = WaitDeadline::default();
    let backoff = Duration::from_secs(300);
    assert_eq!(
        deadline.remaining(start, WifiState::Failed, backoff),
        backoff
    );
    // A cancelled and resumed identical wait keeps its remaining time.
    assert_eq!(
        deadline.remaining(
            start + Duration::from_secs(2),
            WifiState::Failed,
            backoff
        ),
        Duration::from_secs(298)
    );
    // A resume fast-retry is a different wait: it must not inherit
    // the long backoff.
    let fast = Duration::from_millis(100);
    assert_eq!(
        deadline.remaining(
            start + Duration::from_secs(2),
            WifiState::Failed,
            fast
        ),
        fast
    );
    // Same duration, different state: fresh arm.
    assert_eq!(
        deadline.remaining(
            start + Duration::from_secs(2),
            WifiState::Authenticating,
            fast
        ),
        fast
    );
    deadline.clear();
    assert_eq!(
        deadline.remaining(
            start + Duration::from_secs(2),
            WifiState::Authenticating,
            fast
        ),
        fast
    );
}

fn network(ssid: &str) -> WifiNetworkConfig {
    WifiNetworkConfig::new(ssid)
}

#[test]
fn connection_is_live_covers_the_roam_scan_window() {
    for state in [
        WifiState::ConnectedWithoutOffloadRekey,
        WifiState::ConnectedWithOffloadRekey,
    ] {
        assert!(connection_is_live(state, None));
        // A roam scan in flight (`Scanning` + pre-roam state) keeps
        // the association: dropping the SSID must disconnect.
        assert!(connection_is_live(WifiState::Scanning, Some(state)));
    }
    assert!(!connection_is_live(WifiState::Scanning, None));
    assert!(!connection_is_live(WifiState::Init, None));
    assert!(!connection_is_live(
        WifiState::Scanning,
        Some(WifiState::Init)
    ));
}

#[test]
fn roam_reset_clears_runtime_cqm_and_post_connect_flags() {
    let mut roam = RoamEngine {
        cqm: CqmState::Armed,
        signal_poll_interval: SignalPollInterval::Idle,
        last_roam_attempt: Some(std::time::Instant::now()),
        post_connect_scan: true,
        post_connect_scan_at: Some(std::time::Instant::now()),
        ..RoamEngine::default()
    };
    roam.reset();
    assert_eq!(roam.cqm, CqmState::Untried);
    assert_eq!(roam.signal_poll_interval, SignalPollInterval::NearEdge);
    assert!(roam.last_roam_attempt.is_none());
    assert!(!roam.post_connect_scan);
}

#[test]
fn resume_reset_clears_stale_cooldowns_and_cqm() {
    let now = std::time::Instant::now();
    let mut roam = RoamEngine {
        cqm: CqmState::Armed,
        signal_poll_interval: SignalPollInterval::Idle,
        last_roam: Some(now),
        last_roam_attempt: Some(now),
        ..RoamEngine::default()
    };
    roam.reset_after_resume();
    assert_eq!(roam.cqm, CqmState::Untried);
    assert_eq!(roam.signal_poll_interval, SignalPollInterval::NearEdge);
    assert!(roam.last_roam.is_none());
    assert!(roam.last_roam_attempt.is_none());
}

#[test]
fn cqm_setup_is_attempted_once_per_association() {
    let mut roam = RoamEngine::default();
    assert!(roam.cqm.needs_setup());
    assert!(!roam.cqm.is_armed());

    roam.cqm = CqmState::Unavailable;
    assert!(!roam.cqm.needs_setup());
    assert!(!roam.cqm.is_armed());

    roam.cqm = CqmState::Armed;
    assert!(!roam.cqm.needs_setup());
    assert!(roam.cqm.is_armed());

    roam.reset();
    assert!(roam.cqm.needs_setup());
}

#[test]
fn network_update_reordered_list_is_the_same_set() {
    let a = network("A");
    let b = network("B");
    let current = [a.clone(), b.clone()];
    // The list content is order-independent: a re-ordered re-apply
    // (e.g. the daemon hand-off re-sending the saved profiles) must
    // not be mistaken for a configuration change.
    assert_eq!(
        network_update_action(
            &current,
            &[b.clone(), a.clone()],
            WifiState::Authenticating,
            &a,
        ),
        NetworkUpdate::SameSet
    );
    // A different content (add/remove/change) is a real change.
    assert_eq!(
        network_update_action(
            &current,
            std::slice::from_ref(&a),
            WifiState::Init,
            &a
        ),
        NetworkUpdate::Restart
    );
    assert_eq!(
        network_update_action(
            &current,
            &[a.clone(), a.clone()],
            WifiState::Init,
            &a,
        ),
        NetworkUpdate::Restart
    );
}

#[test]
fn network_update_keeps_in_flight_attempt_when_target_is_kept() {
    let target = network("Home");
    let other = network("Office");
    let current = [target.clone(), other.clone()];
    for state in [WifiState::Scanning, WifiState::Authenticating] {
        assert_eq!(
            network_update_action(
                &current,
                &[other.clone(), target.clone(), network("Cafe")],
                state,
                &target,
            ),
            NetworkUpdate::KeepCurrentAttempt,
            "{state:?} must keep its in-flight attempt when another network \
             is added",
        );
        assert_eq!(
            network_update_action(
                &current,
                std::slice::from_ref(&target),
                state,
                &target,
            ),
            NetworkUpdate::KeepCurrentAttempt,
            "{state:?} must keep its in-flight attempt when other networks \
             are dropped",
        );
    }
}

#[test]
fn network_update_restarts_when_target_is_gone_or_changed() {
    let target = network("Home");
    let mut changed_target = target.clone();
    changed_target.set_password("new-secret");
    let other = network("Office");
    let current = [target.clone(), other.clone()];
    for state in [
        WifiState::Scanning,
        WifiState::Authenticating,
        WifiState::Init,
        WifiState::Failed,
    ] {
        // Target SSID removed.
        assert_eq!(
            network_update_action(
                &current,
                std::slice::from_ref(&other),
                state,
                &target,
            ),
            NetworkUpdate::Restart,
            "{state:?}: dropped target must restart",
        );
        // Target SSID kept but with different settings (password).
        assert_eq!(
            network_update_action(
                &current,
                &[other.clone(), changed_target.clone()],
                state,
                &target,
            ),
            NetworkUpdate::Restart,
            "{state:?}: changed target must restart",
        );
        // No attempt in flight: a changed list always restarts.
        if !matches!(state, WifiState::Scanning | WifiState::Authenticating) {
            assert_eq!(
                network_update_action(
                    &current,
                    &[other.clone(), target.clone(), network("Cafe")],
                    state,
                    &target,
                ),
                NetworkUpdate::Restart,
                "{state:?}: no in-flight attempt to keep",
            );
        }
    }
}

#[test]
fn bssid_ignore_timeout_escalates_like_wpa_supplicant() {
    assert_eq!(bssid_ignore_timeout_secs(1), 10);
    assert_eq!(bssid_ignore_timeout_secs(2), 10);
    assert_eq!(bssid_ignore_timeout_secs(3), 60);
    assert_eq!(bssid_ignore_timeout_secs(4), 120);
    assert_eq!(bssid_ignore_timeout_secs(5), 600);
    assert_eq!(bssid_ignore_timeout_secs(6), 1800);
}

#[test]
fn bssid_ignore_tracks_count_and_clears() {
    let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let mut list = BssidIgnoreList::default();
    assert_eq!(list.add(bssid), 1);
    assert!(list.is_ignored(&bssid));
    assert_eq!(list.add(bssid), 2);
    assert!(list.is_ignored(&bssid));
    list.clear();
    assert!(!list.is_ignored(&bssid));
}

#[test]
fn resume_keeps_a_live_association() {
    assert_eq!(
        resume_action(WifiState::ConnectedWithoutOffloadRekey, Some(true)),
        ResumeAction::KeepConnected
    );
}

#[test]
fn resume_reconnects_after_stale_association() {
    assert_eq!(
        resume_action(WifiState::ConnectedWithOffloadRekey, Some(false)),
        ResumeAction::RetryNow
    );
    assert_eq!(
        resume_action(WifiState::Failed, None),
        ResumeAction::RetryNow
    );
    assert_eq!(
        resume_action(WifiState::SchedScanWait, None),
        ResumeAction::RetryNow
    );
}

#[test]
fn pmksa_cache_survives_unrelated_network_updates() {
    let mut a = network("A");
    a.set_password("secret");
    let b = network("B");

    // Reordering, adding a network, and changing scan/roam-only
    // settings keep the PMKSA derived from unchanged credentials.
    let mut tuned = a.clone();
    tuned.roaming = false;
    tuned.roaming_threshold = -75;
    tuned.hidden = true;
    assert!(pmksa_stale_ssids(&[a.clone()], &[a.clone()]).is_empty());
    assert!(
        pmksa_stale_ssids(&[a.clone()], &[b.clone(), a.clone()]).is_empty()
    );
    assert!(pmksa_stale_ssids(&[a.clone()], &[tuned]).is_empty());
}

#[test]
fn pmksa_cache_drops_entries_on_credential_change_or_removal() {
    let mut old = network("A");
    old.set_password("old-secret");
    let mut new = old.clone();
    new.set_password("new-secret");
    assert_eq!(
        pmksa_stale_ssids(&[old.clone()], &[new]),
        vec!["A".to_string()]
    );

    let mut sae = network("S");
    sae.set_password("secret");
    sae.set_sae_password_id(Some("old-id"));
    let mut sae_new = sae.clone();
    sae_new.set_sae_password_id(Some("new-id"));
    assert_eq!(pmksa_stale_ssids(&[sae], &[sae_new]), vec!["S".to_string()]);

    assert_eq!(
        pmksa_stale_ssids(&[old], &[]),
        vec!["A".to_string()],
        "removing a network drops its cache"
    );
}

#[cfg(feature = "enterprise")]
#[test]
fn pmksa_cache_drops_entries_on_eap_credential_change() {
    let mut old_eap_config = EapConfig::default();
    old_eap_config.identity = "old".to_string();
    let mut eap_old = network("E");
    eap_old.set_eap(old_eap_config);
    let mut new_eap_config = EapConfig::default();
    new_eap_config.identity = "new".to_string();
    let mut eap_new = eap_old.clone();
    eap_new.set_eap(new_eap_config);
    assert_eq!(
        pmksa_stale_ssids(&[eap_old], &[eap_new]),
        vec!["E".to_string()]
    );
}

#[test]
fn resume_does_not_bypass_auth_backoff() {
    assert_eq!(
        resume_action(WifiState::FailedAuthentication, None),
        ResumeAction::IgnoreAuthBackoff
    );
    assert_eq!(
        resume_action(WifiState::Authenticating, None),
        ResumeAction::None
    );
    assert_eq!(
        resume_action(WifiState::ConnectedWithoutOffloadRekey, None),
        ResumeAction::None
    );
}

#[test]
fn failure_retry_delay_prefers_the_narrowest_scheduled_wait() {
    use std::time::Duration;

    let comeback = Duration::from_millis(1350);
    assert_eq!(
        failure_retry_delay(
            WifiState::Failed,
            Some(super::FastReconnect::SameBss),
            Some(comeback),
            true,
            300,
        ),
        comeback
    );
    assert_eq!(
        failure_retry_delay(
            WifiState::Failed,
            Some(super::FastReconnect::ScanNow),
            None,
            true,
            300,
        ),
        Duration::from_millis(super::FAST_RECONNECT_DELAY_MS)
    );
    assert_eq!(
        failure_retry_delay(
            WifiState::FailedAuthentication,
            None,
            Some(comeback),
            true,
            300,
        ),
        Duration::from_secs(super::RETRY_AUTH_SEC)
    );
    assert_eq!(
        failure_retry_delay(WifiState::Failed, None, None, true, 300),
        Duration::from_secs(super::STARTUP_RETRY_SEC)
    );
    assert_eq!(
        failure_retry_delay(WifiState::Failed, None, None, false, 40),
        Duration::from_secs(40)
    );
}

#[test]
fn scan_retry_backoff_doubles_and_caps() {
    let mut interval = 10;
    for expected in [20, 40, 80, 160, 300, 300] {
        interval = next_scan_retry_interval(interval);
        assert_eq!(interval, expected);
    }
    assert_eq!(next_scan_retry_interval(u64::MAX), 300);
}

#[test]
fn bssid_ignore_uses_injected_time_for_expiry_and_escalation() {
    use std::time::{Duration, Instant};

    let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let start = Instant::now();
    let mut list = BssidIgnoreList::default();
    assert_eq!(list.add_at(bssid, start), 1);
    assert!(list.is_ignored_at(&bssid, start + Duration::from_secs(9)));
    assert!(!list.is_ignored_at(&bssid, start + Duration::from_secs(10)));

    // Re-adding before expiry escalates the next timeout.
    assert_eq!(list.add_at(bssid, start), 2);
    assert!(list.is_ignored_at(&bssid, start + Duration::from_secs(9)));
    assert!(!list.is_ignored_at(&bssid, start + Duration::from_secs(10)));

    let third = start + Duration::from_secs(30);
    assert_eq!(list.add_at(bssid, third), 3);
    assert!(list.is_ignored_at(&bssid, third + Duration::from_secs(59)));
    assert!(!list.is_ignored_at(&bssid, third + Duration::from_secs(60)));
}
