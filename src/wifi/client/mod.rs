// SPDX-License-Identifier: Apache-2.0

//! WPA client core: one persistent `WifiIface` worker per wifi-phy,
//! multiplexed by the shared `WifiClient` event dispatcher.
//!
//! The flow is a simple linear walk over [`WifiState`] - Init -> Scanning ->
//! Authenticating -> Connected - driven by repeated calls to
//! [`WifiIface::run`]. There is no internal transition table; events
//! (SAE frames, association results, EAPOL-Key messages) advance the
//! current state directly. Scan specifics live in `scan.rs`,
//! pre-association authentication (SAE today, WPA2/EAP later) in
//! `auth.rs`, and nl80211 details in `nl80211.rs`.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use netlink_packet_core::NetlinkMessage;
#[cfg(feature = "enterprise")]
use shuli_core::{EapAction, EapPacket, EapPeer};
use shuli_core::{WifiFourWayState, WifiMicAlg, WifiOweAuth};
use wl_nl80211::{
    Ieee80211ReasonCode, Ieee80211StatusCode, Nl80211Attr, Nl80211Disconnect,
    Nl80211Event, Nl80211EventKind, Nl80211Key, Nl80211KeyDefaultType,
    Nl80211RekeyOffload, Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr,
    Nl80211SchedScanPlan, Nl80211SchedScanPlanAttr, Nl80211Wowlan,
    Nl80211WowlanTriggerSupport,
};

use crate::{
    ShuliNl80211Connection, WifiError, WifiErrorKind, WifiNetworkConfig,
    auth::{AuthAction, AuthMethod},
    config::WifiConfig,
    pmksa::{PmksaCache, PmksaEntry},
    scan::{WifiSecurityType, best_retry_candidate, format_ssids},
};

type Nl80211EventMsg = NetlinkMessage<genetlink::RawGenlMessage>;
pub(crate) type WifiEventReceiver =
    futures_channel::mpsc::UnboundedReceiver<WifiEvent>;

/// Monotonic generation of one connection attempt.
///
/// Events are stamped with the generation current when they enter the
/// interface queue. A result queued before a retry, PMKSA fallback, FT
/// roam, or failed attempt can therefore be ignored even when it reaches
/// the state machine after the next attempt started.
#[derive(Debug, Clone, Default)]
pub(crate) struct AttemptGeneration(Arc<AtomicU64>);

impl AttemptGeneration {
    pub(crate) fn bump(&self) -> u64 {
        self.0.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }

    pub(crate) fn current(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

/// Per-interface event sender that stamps kernel and EAPOL events with
/// the attempt generation at enqueue time.
#[derive(Debug, Clone)]
pub(crate) struct WifiEventSender {
    tx: futures_channel::mpsc::UnboundedSender<WifiEvent>,
    attempt: AttemptGeneration,
}

impl WifiEventSender {
    pub(crate) fn new(
        tx: futures_channel::mpsc::UnboundedSender<WifiEvent>,
        attempt: AttemptGeneration,
    ) -> Self {
        Self { tx, attempt }
    }

    pub(crate) fn attempt(&self) -> AttemptGeneration {
        self.attempt.clone()
    }

    pub(crate) fn send(&self, event: WifiEvent) -> bool {
        self.tx.unbounded_send(event).is_ok()
    }

    pub(crate) fn kernel(&self, message: Nl80211EventMsg) -> bool {
        self.send(WifiEvent::Kernel {
            message,
            generation: self.attempt.current(),
        })
    }

    pub(crate) fn eapol(&self, frame: control_port::RawEapolFrame) -> bool {
        self.send(WifiEvent::Eapol {
            frame,
            generation: self.attempt.current(),
        })
    }

    pub(crate) fn control(&self, control: IfaceControl) -> bool {
        self.send(WifiEvent::Control(control))
    }
}

/// One event delivered to a [`WifiIface`].
///
/// Kernel multicast events come from the shared dispatcher; raw EAPOL
/// frames come from the interface's own PAE reader task when the wiphy
/// cannot use `NL80211_CMD_CONTROL_PORT_FRAME`.
#[derive(Debug)]
pub(crate) enum WifiEvent {
    Kernel {
        message: Nl80211EventMsg,
        generation: u64,
    },
    Eapol {
        frame: control_port::RawEapolFrame,
        generation: u64,
    },
    Control(IfaceControl),
}

/// Initial scan-retry backoff (seconds) used while hunting for the
/// configured SSID. Doubles after each failed scan, capped at
/// [`RETRY_BACKOFF_MAX_SEC`].
pub(crate) const RETRY_BACKOFF_INIT_SEC: u64 = 10;
/// One-shot retry delay (seconds) for the first connection-attempt
/// failure after client start.
///
/// A freshly started client (OS boot) races the WiFi driver/firmware
/// initialization: the first scan can complete before the 5/6 GHz band is
/// usable, and the first authentication can be dropped while the radio is
/// still settling. Waiting the full scan-retry backoff for that first
/// transient failure would stall the boot connection for no reason. The
/// shortcut is consumed once; every later failure uses the normal
/// [`RETRY_BACKOFF_INIT_SEC`] cadence.
const STARTUP_RETRY_SEC: u64 = 2;
/// Cap (seconds) for the scan-retry backoff; mirrors iwd's
/// `MaximumPeriodicScanInterval` default.
const RETRY_BACKOFF_MAX_SEC: u64 = 300;
/// Delay (milliseconds) before the first retry after an established
/// connection is lost.
///
/// This is not a scan-retry backoff: the disconnect event is often
/// delivered immediately after a system resume, and wpa_supplicant
/// likewise schedules its first recovery attempt within ~100 ms.
pub(crate) const FAST_RECONNECT_DELAY_MS: u64 = 100;
/// Interval (seconds) between hardware scheduled scan (PNO) iterations
/// while hunting for the configured SSID. The firmware scans this often
/// while the host sleeps; shuli only wakes on
/// `NL80211_CMD_SCHED_SCAN_RESULTS`.
const SCHED_SCAN_INTERVAL_SEC: u32 = 10;
/// Cap on specific-SSID probes in one scheduled-scan request, matching
/// wpa_supplicant's `WPAS_MAX_SCAN_SSIDS` (16).
const MAX_SCHED_SCAN_SSIDS: usize = 16;
/// Watchdog (seconds) for [`WifiState::SchedScanWait`]: with an SSID
/// match set the firmware only reports on a match, so an absent AP
/// produces no results events at all. If none arrives this long, the
/// scan is re-armed via the host fallback (the firmware may have
/// silently stopped). Longer than the firmware's scan interval, so a
/// match (present AP) always wakes us first.
const SCHED_SCAN_WATCHDOG_SECS: u64 = 60;
/// How long to wait for our own `SCHED_SCAN_STOPPED` echo while
/// rotating a PNO chunk before force-starting the next chunk.
const SCHED_SCAN_STOP_ECHO_TIMEOUT_SECS: u64 = 5;
/// Backoff (seconds) after a fatal authentication failure (wrong
/// password, unknown SAE password identifier, SAE-PK required, ...):
/// retrying is futile, but the wait must stay short enough that the
/// connection recovers without operator intervention when the AP-side
/// state changes. Transient rejections (e.g. status 30) do not use
/// this; they retry on the short `Failed` backoff.
const RETRY_AUTH_SEC: u64 = 120;
/// Max time to wait for the next authentication event (SAE frame, association
/// result, 4-way handshake message) before giving up and retrying.
const AUTH_EVENT_TIMEOUT_SECS: u64 = 15;
/// Fallback wait before retrying the same BSS after the AP rejected the
/// association temporarily (status 30, "SA Query in progress") without a
/// usable association comeback interval. Covers hostapd's default
/// `assoc_sa_query_max_timeout` of 1000 TU (~1.024 s).
pub(crate) const ASSOC_COMEBACK_FALLBACK_MS: u64 = 1200;
/// Maximum consecutive same-BSS retries after a temporary association
/// rejection before falling back to the normal BSS ignore/scan path.
pub(crate) const ASSOC_COMEBACK_MAX_RETRIES: u8 = 3;
/// Interval (seconds) at which the connected state polls the AP's signal
/// when the driver has no kernel connection quality monitor (CQM) support
/// and the signal is near the roam threshold: the fallback to the CQM
/// event-driven roam trigger.
pub(crate) const ROAM_SIGNAL_CHECK_SECS: u64 = 5;
/// Interval (seconds) between fallback signal polls while the signal is
/// comfortably above the roam threshold, so a healthy link does not wake
/// the daemon every few seconds.
pub(crate) const ROAM_SIGNAL_IDLE_CHECK_SECS: u64 = 30;
/// Distance (dBm) above the roam threshold within which the fallback
/// signal poll uses the short interval.
pub(crate) const ROAM_SIGNAL_NEAR_EDGE_DB: i32 = 10;
/// Interval (seconds) before retrying a signal-triggered roam scan that
/// found no candidate. Matches iwd's `roam_retry_interval`.
pub(crate) const ROAM_RETRY_SEC: u64 = 60;
/// SAE retransmission period (seconds): 802.11-2020 §12.4.8.6.2 sets
/// the t0 (retransmission) timer to `dot11RSNASAERetransPeriod`, whose
/// MIB default is 2000 ms (iwd uses the same 2 s). While an SAE commit
/// or confirm is in flight, a lost frame - or a rejection with a
/// temporary status (see §12.4.8.6.4) - is answered with a
/// retransmission after this period instead of the full
/// `AUTH_EVENT_TIMEOUT_SECS` + rescan.
const SAE_COMMIT_RETRANSMIT_TIMEOUT_SECS: u64 = 2;
/// maximum SAE Sync counter (commit retransmissions), matching
/// iwd's `SAE_SYNC_MAX` of 3.
const SAE_SYNC_MAX: u8 = 3;

mod associate;
mod connect;
mod control_port;
mod events;
mod manager;
pub(crate) mod request;
mod state;
mod wifi_client;
mod wifi_iface;
mod wiphy;

pub(crate) use control_port::ControlPort;
pub use manager::{
    WifiClient, WifiEventLag, WifiInterface, WifiInterfaceId,
    WifiInterfaceState, WifiLinkInfo, WifiLinkStatus, WifiScanOperation,
    WifiSubscription, WifiSubscriptionEvent,
};
pub(crate) use state::{
    AuthSession, BssidIgnoreList, ControlPortMode, CqmState, FastReconnect,
    FourWayCompletion, IfaceCore, Link, MlmeMode, NetworkUpdate, ResumeAction,
    RoamEngine, ScanEngine, SignalPollInterval, WifiIface, WifiState,
    WiphyCaps, WowlanState, association_result_applies, connection_is_live,
    failure_retry_delay, network_update_action, next_scan_retry_interval,
    pmksa_stale_ssids, resume_action,
};
pub use wifi_client::WifiStationBssParameters;
#[cfg(test)]
pub(crate) use wifi_client::{WifiDriver, WifiIfaceState};
pub(crate) use wifi_client::{
    run_event_dispatcher, station_bss_parameters_from_message,
};
#[cfg(test)]
pub(crate) use wifi_iface::desired_wowlan_triggers;
pub(crate) use wifi_iface::{
    fatal_disconnect_error, fmt_transition_disable, is_fatal_ap_disconnect,
    wowlan_wakeup_requires_reconnect,
};
pub(crate) use wiphy::{
    is_enoent, is_eopnotsupp, next_sched_scan_ssids, wiphy_mlme_caps,
    wiphy_sched_scan_caps, wiphy_wowlan_support,
};

/// A control operation delivered through the interface's normal event
/// queue. Keeping controls on the same queue as kernel and EAPOL events
/// means the interface state machine owns them; a caller cancelling a
/// command future cannot cancel the operation halfway through.
#[derive(Debug)]
pub(crate) enum IfaceControl {
    UpdateNetworks {
        networks: Vec<WifiNetworkConfig>,
        revision: u64,
        reply: tokio::sync::oneshot::Sender<Result<(), WifiError>>,
    },
    ArmWowlan {
        reply: tokio::sync::oneshot::Sender<Result<bool, WifiError>>,
    },
    DisarmWowlan {
        reply: tokio::sync::oneshot::Sender<Result<(), WifiError>>,
    },
    Shutdown {
        reply: tokio::sync::oneshot::Sender<()>,
    },
}

impl IfaceControl {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::UpdateNetworks { .. } => "update-networks",
            Self::ArmWowlan { .. } => "arm-wowlan",
            Self::DisarmWowlan { .. } => "disarm-wowlan",
            Self::Shutdown { .. } => "shutdown",
        }
    }
}

pub(crate) use crate::nl80211::drain_request;
#[cfg(test)]
#[path = "../unit_tests/client_mod.rs"]
mod unit_tests;

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_parse_control_port(data: &[u8]) {
    let _ = control_port::parse_control_port_payload(data);
}
