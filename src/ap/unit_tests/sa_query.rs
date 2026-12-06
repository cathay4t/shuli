// SPDX-License-Identifier: Apache-2.0

use super::*;

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];

#[test]
fn matching_response_removes_the_query_and_wrong_ids_do_not() {
    let mut tracker = SaQueryTracker::default();
    let now = Instant::now();
    tracker.start(MAC, 0x1122, now);
    assert!(!tracker.answered(MAC, 0x3344));
    assert!(!tracker.due(now).iter().any(|due| matches!(
        due,
        SaQueryDue::Expire(mac) | SaQueryDue::Retry(mac) if *mac == MAC
    )));
    assert!(tracker.answered(MAC, 0x1122));
    assert!(!tracker.answered(MAC, 0x1122));
}

#[test]
fn retries_use_fresh_ids_and_expire_after_the_attempt_limit() {
    let mut tracker = SaQueryTracker::default();
    let now = Instant::now();
    tracker.start(MAC, 1, now);
    assert!(tracker.due(now + SA_QUERY_RETRY_INTERVAL / 2).is_empty());
    assert_eq!(
        tracker.due(now + SA_QUERY_RETRY_INTERVAL),
        vec![SaQueryDue::Retry(MAC)]
    );
    let retry_at = now + SA_QUERY_RETRY_INTERVAL;
    assert!(tracker.retry(MAC, 2, retry_at));
    assert!(tracker.answered(MAC, 2));

    tracker.start(MAC, 3, now);
    assert!(tracker.retry(MAC, 4, now));
    assert!(tracker.retry(MAC, 5, now));
    assert!(!tracker.retry(MAC, 6, now));
    assert_eq!(
        tracker.due(now + SA_QUERY_RETRY_INTERVAL),
        vec![SaQueryDue::Expire(MAC)]
    );
    assert!(tracker.remove(MAC));
    assert!(tracker.due(now + SA_QUERY_RETRY_INTERVAL).is_empty());
}

#[test]
fn restart_and_clear_replace_all_pending_ids() {
    let mut tracker = SaQueryTracker::default();
    let now = Instant::now();
    tracker.start(MAC, 1, now);
    tracker.start(MAC, 2, now);
    assert!(!tracker.answered(MAC, 1));
    assert!(tracker.answered(MAC, 2));
    tracker.start(MAC, 3, now);
    tracker.clear();
    assert!(!tracker.answered(MAC, 3));
}

#[test]
fn next_deadline_tracks_the_earliest_outstanding_query() {
    let mut tracker = SaQueryTracker::default();
    let now = Instant::now();
    assert_eq!(tracker.next_deadline(), None);
    tracker.start(MAC, 1, now);
    let first = tracker.next_deadline().expect("first deadline");
    assert_eq!(first, now + SA_QUERY_RETRY_INTERVAL);

    let other = [0x02, 0, 0, 0, 0, 2];
    tracker.start(other, 1, now + Duration::from_millis(500));
    assert_eq!(tracker.next_deadline(), Some(first));

    tracker.answered(MAC, 1);
    assert_eq!(
        tracker.next_deadline(),
        Some(now + Duration::from_millis(500) + SA_QUERY_RETRY_INTERVAL)
    );
}
