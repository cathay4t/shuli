// SPDX-License-Identifier: Apache-2.0

//! System resume detection.
//!
//! Suspend is a platform event, not an nl80211 event. The kernel does not
//! promise a netlink notification when the host resumes, and driver
//! behaviour differs: some drivers deliver a disconnect event on resume,
//! others keep a stale association until userspace checks it.
//!
//! `shuli-wifi` therefore exposes [`shuli_wifi::WifiClient::notify_resume`]
//! as an explicit API. `shulid` supplies the platform signal by comparing
//! `CLOCK_BOOTTIME` (which advances during suspend) with `Instant`
//! (`CLOCK_MONOTONIC`, which stops during suspend). A large difference
//! between the two clocks means the host slept.
//!
//! The check runs once per [`RESUME_CHECK_INTERVAL`]. Resume detection is
//! therefore delayed by at most one interval; `SIGUSR1` can force an
//! immediate check when needed.

use std::{
    io,
    time::{Duration, Instant},
};

use tokio::{sync::watch, time::MissedTickBehavior};

/// How often the daemon compares CLOCK_BOOTTIME with CLOCK_MONOTONIC.
pub(crate) const RESUME_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Ignore clock deltas below this size. Reading the two clocks at slightly
/// different instants and scheduler jitter produce tiny differences; an
/// actual suspend is much larger.
const RESUME_JUMP_THRESHOLD: Duration = Duration::from_secs(1);

/// Fan-in point for every source that can detect a system resume.
///
/// The WiFi client must be told first: its interface workers then re-check
/// the kernel association and cancel any retry backoff. The generation
/// channel wakes the daemon's IP-config reconciler as well, so retries that
/// were waiting while the host slept are re-evaluated immediately.
#[derive(Clone)]
pub(crate) struct ResumeSignal {
    client: shuli_wifi::WifiClient,
    generation: watch::Sender<u64>,
}

impl ResumeSignal {
    pub(crate) fn new(
        client: shuli_wifi::WifiClient,
    ) -> (Self, watch::Receiver<u64>) {
        let (generation, receiver) = watch::channel(0_u64);
        (Self { client, generation }, receiver)
    }

    /// Notify the WiFi client and the daemon reconciler that the host
    /// resumed from suspend.
    pub(crate) fn notify(&self) {
        self.client.notify_resume();
        self.generation.send_modify(|generation| {
            *generation = generation.wrapping_add(1);
        });
    }
}

/// Watch for a CLOCK_BOOTTIME jump until daemon shutdown.
pub(crate) fn spawn_clock_watcher(
    signal: ResumeSignal,
    shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(watch_clock(signal, shutdown_rx));
}

#[derive(Debug, Clone, Copy)]
struct ClockSample {
    boottime: Duration,
    monotonic: Instant,
}

impl ClockSample {
    fn now() -> io::Result<Self> {
        let boottime = boottime()?;
        let monotonic = Instant::now();
        Ok(Self {
            boottime,
            monotonic,
        })
    }

    /// Return how long the host was suspended between two samples.
    fn suspend_since(self, previous: Self) -> Option<Duration> {
        let boot_elapsed = self.boottime.checked_sub(previous.boottime)?;
        let monotonic_elapsed =
            self.monotonic.checked_duration_since(previous.monotonic)?;
        let jump = boot_elapsed.checked_sub(monotonic_elapsed)?;
        (jump >= RESUME_JUMP_THRESHOLD).then_some(jump)
    }
}

fn boottime() -> io::Result<Duration> {
    let mut timespec = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `clock_gettime` writes to the valid `timespec` pointer below.
    let result =
        unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut timespec) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Duration::new(
        timespec.tv_sec as u64,
        timespec.tv_nsec as u32,
    ))
}

async fn watch_clock(
    signal: ResumeSignal,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(RESUME_CHECK_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker.tick().await; // consume the immediate first tick

    let mut reported_error = false;
    let mut previous = match ClockSample::now() {
        Ok(sample) => Some(sample),
        Err(error) => {
            log::warn!(
                "failed to read CLOCK_BOOTTIME: {error}; resume detection \
                 will retry"
            );
            reported_error = true;
            None
        }
    };
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            _ = ticker.tick() => {
                let sample = match ClockSample::now() {
                    Ok(sample) => sample,
                    Err(error) => {
                        if !reported_error {
                            log::warn!(
                                "failed to read CLOCK_BOOTTIME: {error}; \
                                 resume detection will retry"
                            );
                            reported_error = true;
                        }
                        continue;
                    }
                };
                reported_error = false;
                if let Some(previous) = previous
                    && let Some(slept) = sample.suspend_since(previous)
                {
                    log::info!(
                        "system resume detected after sleeping {slept:?}; \
                         re-checking WiFi state"
                    );
                    signal.notify();
                }
                previous = Some(sample);
            }
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/resume.rs"]
mod unit_tests;
