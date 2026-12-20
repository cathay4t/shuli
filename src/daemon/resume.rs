// SPDX-License-Identifier: Apache-2.0

//! System resume detection.
//!
//! Suspend is a platform event, not an nl80211 event. The kernel does not
//! promise a netlink notification when the host resumes, and driver
//! behaviour differs: some drivers deliver a disconnect event on resume,
//! others keep a stale association until userspace checks it.
//!
//! `shuli-wifi` therefore exposes [`shuli_wifi::WifiClient::notify_resume`]
//! as an explicit API. `shulid` uses a `CLOCK_REALTIME` timerfd with
//! `TFD_TIMER_CANCEL_ON_SET`: the kernel cancels it on clock changes and
//! explicitly on resume, so reading the timerfd returns `ECANCELED`
//! without periodic polling.
//!
//! Other clock changes (for example an NTP step) produce the same timerfd
//! event. After every event, compare `CLOCK_BOOTTIME` with `Instant`
//! (`CLOCK_MONOTONIC`) and only notify when the boottime clock advanced by
//! more than the monotonic clock. That distinguishes an actual suspend
//! from an ordinary wall-clock change.

use std::{
    io, mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    time::{Duration, Instant},
};

use tokio::{io::unix::AsyncFd, sync::watch};

/// Ignore clock deltas below this size. Reading the two clocks at slightly
/// different instants and scheduler jitter produce tiny differences; an
/// actual suspend is much larger.
const RESUME_JUMP_THRESHOLD: Duration = Duration::from_secs(1);

/// Arm the timer far enough into the future that normal expiry is rare.
/// The timer is re-armed after every event anyway.
const TIMERFD_ARM_WINDOW: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Retry delay after a timerfd creation or setup error.
const TIMERFD_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Fan-in point for every source that can detect a system resume.
///
/// The WiFi client must be told first: its interface workers then re-check
/// the kernel association and cancel any retry backoff. The generation
/// channel wakes the daemon's IP-config reconciler as well, so retries that
/// were waiting while the host slept are re-evaluated immediately.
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

/// Watch for a timerfd clock change / resume event until daemon shutdown.
pub(crate) fn spawn_resume_watcher(
    signal: ResumeSignal,
    shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(watch_resume(signal, shutdown_rx));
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
    let mut timespec = zero_timespec();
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

fn realtime() -> io::Result<libc::timespec> {
    let mut timespec = zero_timespec();
    let result =
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut timespec) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(timespec)
}

fn zero_timespec() -> libc::timespec {
    libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    }
}

fn observe_clock(signal: &ResumeSignal, previous: &mut Option<ClockSample>) {
    let sample = match ClockSample::now() {
        Ok(sample) => sample,
        Err(error) => {
            log::warn!("failed to read CLOCK_BOOTTIME: {error}");
            return;
        }
    };
    if let Some(previous) = *previous
        && let Some(slept) = sample.suspend_since(previous)
    {
        log::info!(
            "system resume detected after sleeping {slept:?}; re-checking \
             WiFi state"
        );
        signal.notify();
    }
    *previous = Some(sample);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimerEvent {
    Expired,
    ClockChanged,
}

struct ResumeTimer {
    fd: AsyncFd<OwnedFd>,
}

impl ResumeTimer {
    fn new() -> io::Result<Self> {
        let raw = unsafe {
            libc::timerfd_create(
                libc::CLOCK_REALTIME,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh timerfd owned by this function.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `OwnedFd` keeps the descriptor open and unchanged while
        // `AsyncFd` owns it.
        let fd = unsafe { AsyncFd::register(fd) }?;
        Ok(Self { fd })
    }

    /// Arm an absolute timer far in the future with
    /// `TFD_TIMER_CANCEL_ON_SET`. The kernel wakes the timerfd when the
    /// realtime clock is set or when the system resumes.
    fn arm(&self) -> io::Result<()> {
        let mut deadline = realtime()?;
        let window = libc::time_t::try_from(TIMERFD_ARM_WINDOW.as_secs())
            .unwrap_or(libc::time_t::MAX);
        deadline.tv_sec = deadline.tv_sec.saturating_add(window);
        let spec = libc::itimerspec {
            it_interval: zero_timespec(),
            it_value: deadline,
        };
        let result = unsafe {
            libc::timerfd_settime(
                self.fd.as_raw_fd(),
                libc::TFD_TIMER_ABSTIME | libc::TFD_TIMER_CANCEL_ON_SET,
                &spec,
                std::ptr::null_mut(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    async fn wait(&self) -> io::Result<TimerEvent> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| read_timerfd(inner.as_raw_fd())) {
                Ok(Ok(_)) => {
                    guard.clear_ready();
                    return Ok(TimerEvent::Expired);
                }
                Ok(Err(error))
                    if error.raw_os_error() == Some(libc::ECANCELED) =>
                {
                    guard.clear_ready();
                    return Ok(TimerEvent::ClockChanged);
                }
                Ok(Err(error)) => {
                    guard.clear_ready();
                    return Err(error);
                }
                Err(_would_block) => {}
            }
        }
    }
}

fn read_timerfd(fd: RawFd) -> io::Result<u64> {
    let mut ticks = 0_u64;
    let result = unsafe {
        libc::read(
            fd,
            &mut ticks as *mut u64 as *mut libc::c_void,
            mem::size_of::<u64>(),
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ticks)
}

async fn watch_resume(
    signal: ResumeSignal,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let timer = match ResumeTimer::new() {
            Ok(timer) => timer,
            Err(error) => {
                log::warn!(
                    "cannot create resume timerfd: {error}; retrying in \
                     {TIMERFD_RETRY_DELAY:?}"
                );
                if wait_retry(&mut shutdown_rx).await {
                    return;
                }
                continue;
            }
        };
        log::info!(
            "watching timerfd CLOCK_REALTIME for clock changes and resume"
        );

        let mut previous = ClockSample::now().ok();
        loop {
            match timer.arm() {
                Ok(()) => {
                    // Close the race where a resume happens between the
                    // previous sample and the timer being armed.
                    observe_clock(&signal, &mut previous);
                }
                Err(error) if error.raw_os_error() == Some(libc::ECANCELED) => {
                    log::debug!("clock changed while arming resume timerfd");
                    observe_clock(&signal, &mut previous);
                    continue;
                }
                Err(error) => {
                    log::warn!(
                        "cannot arm resume timerfd: {error}; restarting \
                         watcher"
                    );
                    break;
                }
            }

            let event = tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                    continue;
                }
                event = timer.wait() => event,
            };
            match event {
                Ok(TimerEvent::Expired) => {
                    log::debug!(
                        "resume timerfd expired without a clock-change \
                         cancel; rearming"
                    );
                    observe_clock(&signal, &mut previous);
                }
                Ok(TimerEvent::ClockChanged) => {
                    observe_clock(&signal, &mut previous);
                }
                Err(error) => {
                    log::warn!(
                        "resume timerfd wait failed: {error}; restarting \
                         watcher"
                    );
                    break;
                }
            }
        }

        if wait_retry(&mut shutdown_rx).await {
            return;
        }
    }
}

/// Wait before retrying timerfd setup; returns true on shutdown.
async fn wait_retry(shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(TIMERFD_RETRY_DELAY) => false,
        changed = shutdown_rx.changed() => {
            changed.is_err() || *shutdown_rx.borrow()
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/resume.rs"]
mod unit_tests;
