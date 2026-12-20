// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use super::*;

fn sample(boottime: Duration, monotonic: Instant) -> ClockSample {
    ClockSample {
        boottime,
        monotonic,
    }
}

#[tokio::test]
async fn timerfd_accepts_cancel_on_set() {
    let timer = ResumeTimer::new().expect("create resume timerfd");
    timer.arm().expect("arm resume timerfd");
}

#[test]
fn equal_clock_advance_is_not_a_resume() {
    let base = Instant::now();
    let previous = sample(Duration::from_secs(100), base);
    let current =
        sample(Duration::from_secs(130), base + Duration::from_secs(30));
    assert_eq!(current.suspend_since(previous), None);
}

#[test]
fn boottime_jump_is_reported_as_suspend() {
    let base = Instant::now();
    let previous = sample(Duration::from_secs(100), base);
    let current =
        sample(Duration::from_secs(190), base + Duration::from_secs(30));
    assert_eq!(
        current.suspend_since(previous),
        Some(Duration::from_secs(60))
    );
}

#[test]
fn small_boottime_jump_is_ignored() {
    let base = Instant::now();
    let previous = sample(Duration::from_secs(100), base);
    let current = sample(
        Duration::from_secs(130) + RESUME_JUMP_THRESHOLD
            - Duration::from_millis(1),
        base + Duration::from_secs(30),
    );
    assert_eq!(current.suspend_since(previous), None);
}

#[test]
fn exact_threshold_jump_is_reported() {
    let base = Instant::now();
    let previous = sample(Duration::from_secs(100), base);
    let current = sample(
        Duration::from_secs(130) + RESUME_JUMP_THRESHOLD,
        base + Duration::from_secs(30),
    );
    assert_eq!(current.suspend_since(previous), Some(RESUME_JUMP_THRESHOLD));
}
