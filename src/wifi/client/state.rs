// SPDX-License-Identifier: Apache-2.0

use wl_nl80211::Nl80211WowlanTriggersSupport;

#[cfg(feature = "enterprise")]
use super::EapPeer;
use super::{
    AuthMethod, ControlPort, FourWayState, OweAuth, PmksaCache, PmksaEntry,
    SCHED_SCAN_INTERVAL_SEC, SCHED_SCAN_WATCHDOG_SECS, WifiEventReceiver,
    WifiEventSender,
};
use crate::{
    BssInfo, ETH_ALEN, NetworkConfig, ShuliNl80211Connection, WifiConfig,
    WifiError,
};
#[cfg(feature = "enterprise")]
use crate::{EapConfig, eap_tls::EapTlsConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub(crate) enum WifiState {
    /// Initial state; the next `process()` call triggers a scan.
    #[default]
    Init,
    /// Scan in flight / waiting for results.
    Scanning,
    /// Hardware scheduled scan (PNO) active: the firmware scans
    /// periodically and the host sleeps until the configured SSID shows
    /// up (`NL80211_CMD_SCHED_SCAN_RESULTS`).
    SchedScanWait,
    /// SAE + association + 4-way handshake in progress.
    Authenticating,
    /// Ready for communication, but shuli must stay running to follow up
    /// group rekeys.
    ConnectedWithoutOffloadRekey,
    /// Ready for communication; the GTK rekey material has been handed to
    /// the driver/firmware. Shuli must still keep running: group rekeys may
    /// continue to arrive in userspace, and roaming/disconnect events still
    /// need follow-up.
    ConnectedWithOffloadRekey,
    /// Connection failed; retried after a short delay.
    Failed,
    /// Connection failed during authentication; retried after a long delay.
    FailedAuthentication,
}

/// One-shot retry path used after an established connection is lost,
/// mirroring wpa_supplicant's `wpa_supplicant_event_disassoc_finish()`.
///
/// A lost connection is different from "the configured SSID was not
/// found": there is no reason to wait out the scan-retry backoff before
/// the first recovery attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FastReconnect {
    /// Start a host scan immediately instead of waiting out the
    /// scan-retry backoff. Used for every transient disconnect except
    /// the AP-reported recoverable reasons (see
    /// [`FastReconnect::SameBss`]) and for locally generated ones.
    ScanNow,
    /// Re-authenticate directly to the BSS that was just lost; the
    /// normal scan is only used when this fails (wpa_supplicant's
    /// "reconnect to the same BSS without a full scan").
    SameBss,
}

/// What a system-resume notification should do in the current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResumeAction {
    /// Nothing to do (already scanning/authenticating, or the kernel
    /// state could not be determined).
    None,
    /// The association survived; keep it.
    KeepConnected,
    /// The link is gone or the state machine is waiting out a
    /// backoff: retry now.
    RetryNow,
    /// Credentials are known to be wrong; do not bypass the long
    /// authentication backoff.
    IgnoreAuthBackoff,
}

/// What [`WifiIface::update_networks`] should do with a new network list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkUpdate {
    /// The same networks arrived in a different order. Adopt the new
    /// order but keep every bit of runtime state, including an in-flight
    /// scan or authentication.
    SameSet,
    /// The list changed, but the network the client is currently working
    /// toward is still configured with identical settings: finish the
    /// in-flight scan/authentication, then use the new list for the next
    /// selection.
    KeepCurrentAttempt,
    /// The current target is gone (or its settings changed), or no
    /// connection attempt is in flight: reset with the new list.
    Restart,
}

/// Whether two network lists carry the same entries regardless of their
/// order.
///
/// Order is not part of a network's identity: scan-result selection is
/// signal- and `prefered`-based, not position-based. A re-order therefore
/// must not be mistaken for a configuration change, or an idempotent
/// re-apply (e.g. the boot hand-off re-sending the same profiles) would
/// tear down an in-flight association.
fn same_network_contents(
    current: &[NetworkConfig],
    new: &[NetworkConfig],
) -> bool {
    if current.len() != new.len() {
        return false;
    }
    // Match as a multiset: a list with duplicate entries must not compare
    // equal to one with different multiplicities.
    let mut matched = vec![false; new.len()];
    current.iter().all(|network| {
        let Some(index) = new
            .iter()
            .enumerate()
            .position(|(index, other)| !matched[index] && other == network)
        else {
            return false;
        };
        matched[index] = true;
        true
    })
}

/// Decide how [`WifiIface::update_networks`] treats `new` while in
/// `state` with `current_target` being the network the client is working
/// toward (or is connected to).
pub(crate) fn network_update_action(
    current: &[NetworkConfig],
    new: &[NetworkConfig],
    state: WifiState,
    current_target: &NetworkConfig,
) -> NetworkUpdate {
    if same_network_contents(current, new) {
        return NetworkUpdate::SameSet;
    }
    // A scan or an authentication already committed to `current_target`
    // may finish as long as that exact network is still configured.
    // Adding/removing other networks, or changing their order, does not
    // invalidate the attempt.
    if matches!(state, WifiState::Scanning | WifiState::Authenticating)
        && new.iter().any(|network| network == current_target)
    {
        return NetworkUpdate::KeepCurrentAttempt;
    }
    NetworkUpdate::Restart
}

/// SSIDs whose cached PMKSAs must be dropped after a network-list
/// update because the credentials that derived the PMK changed, or the
/// network was removed entirely.
///
/// Only PMK-relevant settings are compared: reordering the list, or
/// changing scan/roam/WoWLAN settings, keeps the cache. A changed
/// password, EAP configuration or SAE password identifier, or a
/// removed network, could otherwise resurrect a PMKSA derived from the
/// old credentials (wpa_supplicant flushes its PMKSA cache on network
/// removal and on almost every network setting change too).
pub(crate) fn pmksa_stale_ssids(
    current: &[NetworkConfig],
    new: &[NetworkConfig],
) -> Vec<String> {
    let mut stale = Vec::new();
    for network in current {
        let still_valid = new.iter().any(|candidate| {
            candidate.ssid == network.ssid
                && candidate.password == network.password
                && {
                    #[cfg(feature = "enterprise")]
                    {
                        candidate.eap == network.eap
                    }
                    #[cfg(not(feature = "enterprise"))]
                    {
                        true
                    }
                }
                && candidate.sae_password_id == network.sae_password_id
        });
        if !still_valid && !stale.iter().any(|ssid| ssid == &network.ssid) {
            stale.push(network.ssid.clone());
        }
    }
    stale
}

/// Whether the client still holds a live association.
///
/// Besides the connected states this includes a roam scan that is in
/// flight from the connected state (`pre_roam_state`): the station is
/// still associated while the scan runs. [`WifiIface::update_networks`]
/// must treat that case as connected, otherwise dropping the current
/// SSID resets the state machine without sending `CMD_DISCONNECT`, and
/// every later `CMD_AUTHENTICATE` fails with `-EALREADY` while cfg80211
/// keeps its connection state.
pub(crate) fn connection_is_live(
    state: WifiState,
    pre_roam_state: Option<WifiState>,
) -> bool {
    let connected = |state: WifiState| {
        matches!(
            state,
            WifiState::ConnectedWithoutOffloadRekey
                | WifiState::ConnectedWithOffloadRekey
        )
    };
    connected(state) || pre_roam_state.is_some_and(connected)
}

/// Decide how to react to a system resume without touching the kernel.
///
/// `kernel_associated` is `Some(true)` when the kernel still has a
/// station entry, `Some(false)` when it does not, and `None` when the
/// state could not be queried.
/// Whether a kernel association/connect success applies to the current
/// attempt. A result that arrives after the attempt was abandoned (e.g.
/// a network update reset the state machine) must not be applied to the
/// new link.
pub(crate) fn association_result_applies(state: WifiState) -> bool {
    state == WifiState::Authenticating
}

pub(crate) fn resume_action(
    state: WifiState,
    kernel_associated: Option<bool>,
) -> ResumeAction {
    match state {
        WifiState::ConnectedWithoutOffloadRekey
        | WifiState::ConnectedWithOffloadRekey => match kernel_associated {
            Some(true) => ResumeAction::KeepConnected,
            Some(false) => ResumeAction::RetryNow,
            None => ResumeAction::None,
        },
        WifiState::Failed | WifiState::SchedScanWait => ResumeAction::RetryNow,
        WifiState::FailedAuthentication => ResumeAction::IgnoreAuthBackoff,
        _ => ResumeAction::None,
    }
}

pub(crate) struct IfaceCore {
    pub(crate) nl: ShuliNl80211Connection,
    pub(crate) event_receiver: WifiEventReceiver,
    pub(crate) config: WifiConfig,
}

/// Which MLME implementation the wiphy expects shuli to drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MlmeMode {
    /// `NL80211_CMD_AUTHENTICATE` + `NL80211_CMD_ASSOCIATE`: mac80211 /
    /// SoftMAC. shuli performs the pre-association exchange and
    /// association itself.
    SoftMac,
    /// `NL80211_CMD_CONNECT` without the userspace-SME commands: the
    /// driver/firmware performs authentication and association (FullMAC).
    FullMac,
}

/// How EAPOL frames are exchanged with the driver/firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlPortMode {
    /// `NL80211_CMD_CONTROL_PORT_FRAME` (mac80211).
    Nl80211,
    /// Raw `AF_PACKET` / `ETH_P_PAE` (in-tree FullMAC drivers).
    RawEapol,
}

/// Capabilities probed once from the wiphy and shared by every scan,
/// PNO and WoWLAN operation on this interface.
pub(crate) struct WiphyCaps {
    /// MLME ownership detected from `NL80211_ATTR_SUPPORTED_COMMANDS`.
    pub(crate) mlme: MlmeMode,
    /// EAPOL transport detected from the wiphy extension features.
    pub(crate) control_port: ControlPortMode,
    /// Whether the driver advertises hardware scheduled scan (PNO)
    /// support.
    pub(crate) sched_scan_supported: bool,
    /// Maximum number of SSIDs the wiphy accepts in one scheduled-scan
    /// request (`NL80211_ATTR_MAX_NUM_SCHED_SCAN_SSIDS`).
    pub(crate) max_sched_scan_ssids: usize,
    /// Maximum number of match sets the wiphy accepts in one scheduled
    /// scan (`NL80211_ATTR_MAX_MATCH_SETS`); 0 means no filtering.
    pub(crate) max_match_sets: usize,
    /// Maximum number of SSIDs the wiphy accepts in one scan request
    /// (`NL80211_ATTR_MAX_NUM_SCAN_SSIDS`). Hidden SSIDs are rotated
    /// through this cap with a wildcard entry reserved, exactly like
    /// wpa_supplicant.
    pub(crate) max_scan_ssids: usize,
    /// The WoWLAN triggers the wiphy advertises (e.g.
    /// `GtkRekeyFailure`), as reported by
    /// `NL80211_ATTR_WOWLAN_TRIGGERS_SUPPORTED`. Empty when the driver
    /// has no WoWLAN support.
    pub(crate) wowlan_supported_triggers: Vec<Nl80211WowlanTriggersSupport>,
}

/// Host scan and hardware scheduled-scan (PNO) state, including the
/// per-cycle backoff and SSID rotation cursors.
pub(crate) struct ScanEngine {
    /// Current scan-retry backoff in seconds; doubles after each scan
    /// that fails to find the SSID (capped at `RETRY_BACKOFF_MAX_SEC`)
    /// and resets to `RETRY_BACKOFF_INIT_SEC` once the SSID is found or
    /// a connection is established.
    pub(crate) scan_retry_interval: u64,
    /// Whether a scheduled scan is currently running in the firmware.
    pub(crate) sched_scan_active: bool,
    /// A stop was requested and the kernel's `SCHED_SCAN_STOPPED` echo
    /// has not been consumed yet. The kernel multicasts that event for
    /// every stop - including our own - so this flag lets
    /// [`WifiState::SchedScanWait`] tell our own echo from a genuine
    /// firmware abort.
    pub(crate) sched_scan_stop_pending: bool,
    /// Index of the next hidden SSID for the next PNO chunk
    /// (wpa_supplicant's `prev_sched_ssid`).
    pub(crate) sched_scan_cursor: usize,
    /// Whether the current PNO chunk did not cover every hidden SSID,
    /// so it must be rotated to the next chunk after
    /// `sched_scan_timeout_secs`.
    pub(crate) sched_scan_more: bool,
    /// A stop in flight was requested to rotate to the next PNO chunk.
    pub(crate) sched_scan_rotate: bool,
    /// Current PNO plan interval; doubles as chunks rotate and resets
    /// with the timeout (wpa_supplicant behaviour).
    pub(crate) sched_scan_interval_sec: u32,
    /// How long (seconds) the current PNO chunk runs before rotating.
    pub(crate) sched_scan_timeout_secs: u64,
    /// Whether the next PNO start begins a fresh rotation cycle (and
    /// resets interval/timeout).
    pub(crate) sched_scan_first: bool,
    /// Index of the next hidden SSID to probe (wpa_supplicant-style
    /// rotation across scans).
    pub(crate) scan_ssid_cursor: usize,
    /// Drivers accepting only one SSID per scan get wildcard and
    /// specific-SSID scans interleaved (wpa_supplicant's
    /// `prev_scan_wildcard`); true when the next round should be the
    /// wildcard probe.
    pub(crate) scan_wildcard_next: bool,
    /// Whether the next connection attempt may use the configured
    /// network hints: a complete hint set is tried scan-free, otherwise
    /// the first host scan is restricted to hinted frequencies. Cleared
    /// once either path has been tried.
    pub(crate) hint_scan: bool,
    /// The scan in flight is the immediate full scan started after a
    /// connection attempt failed and the target ESS had no untried BSS
    /// left (`WifiIface::retry_with_next_bss()`). Such a scan exists to
    /// find the next best configured SSID right away instead of waiting
    /// out the scan-retry backoff. `process_scan_results()` therefore
    /// never falls back to a BSSID on the ignore list (the AP that just
    /// rejected the attempt), since that would hammer it without any
    /// backoff, and a scan finding nothing joinable resumes the normal
    /// backoff instead of surfacing a scan error.
    pub(crate) retry_scan: bool,
    /// One-shot shortcut armed at client start: the first connection
    /// failure retries after [`super::STARTUP_RETRY_SEC`] instead of the
    /// full scan-retry backoff, covering the driver/firmware
    /// initialization race of an OS boot. Cleared by the first use or by
    /// a successful connection.
    pub(crate) startup_fast_retry: bool,
    /// First configured SSID seen in the last scan dump whose BSS was
    /// encrypted in a way shuli cannot join, with a user-facing reason
    /// (e.g. `("my_old_wifi", "TKIP WPA2 is deprecated and not
    /// supported by shuli")`). Set by
    /// `collect_scan_candidates()`; when the scan finds no joinable
    /// candidate, `process_scan_results()` surfaces it as
    /// [`crate::ErrorKind::NoSupport`] instead of `SsidNotFound` so the
    /// API user can tell "AP present but unsupported" from "AP absent".
    pub(crate) unsupported_security: Option<(String, String)>,
}

/// State that lives with the current target/association: the selected
/// network and BSS, plus the 4-way/FT state that survives until the
/// next disconnect.
pub(crate) struct Link {
    /// The configured network whose BSS the scan phase selected; carries
    /// the passphrase used for authentication.
    pub(crate) network: NetworkConfig,
    /// Best BSS found by the scan phase.
    pub(crate) bss_info: BssInfo,
    /// WPA/RSN information elements actually sent in the association or
    /// connect request.  The 4-way Message 2 must echo them (SAE also
    /// sends an RSNXE); FullMAC drivers are allowed to rewrite the
    /// request IEs, so the value is refreshed from
    /// `NL80211_ATTR_REQ_IE` when the CONNECT result arrives.
    pub(crate) assoc_wpa_ie: Vec<u8>,
    /// Whether the current attempt received a successful association (or
    /// FullMAC CONNECT) response and is now waiting for the 4-way
    /// handshake. A disconnect in that window means the handshake can
    /// never complete, so it must abort the attempt instead of being
    /// treated as a stale event from the previous link.
    pub(crate) assoc_done: bool,
    /// 4-way handshake state (shared by all auth methods).
    pub(crate) fourway: Option<FourWayState>,
    /// The PMKSA entry of the connection attempt in flight, when the
    /// association is (to be) done with a cached PMKID.
    pub(crate) pmksa_in_use: Option<PmksaEntry>,
    /// FT key context of the current connection (802.11r roaming).
    pub(crate) ft: Option<crate::roam::FtContext>,
    /// A 4-way Message 1 that arrived before the association-success
    /// event (or, for FT, before the FT context was built from it). The
    /// two race: the AP sends Message 1 right after the association
    /// response, while the nl80211 control port still rejects frames with
    /// `-ENOTCONN` until the connection result has been processed.
    pub(crate) pending_msg1: Option<Vec<u8>>,
    /// Number of association-response failures that were already handled
    /// by continuing the attempt (PMKSA fallback or a transient status
    /// retry). The kernel reports every association response twice - the
    /// `ASSOCIATE` event and the trailing `CONNECT` result - so the
    /// CONNECT failure of an already-handled response must not tear down
    /// the recovery attempt it started. A counter (rather than a bool)
    /// keeps the suppression correct when a late duplicate arrives after
    /// the retry has already started.
    pub(crate) pending_connect_failures: u8,
    /// The 4-way handshake in flight is an AP-initiated PTK rekey of the
    /// established link (the existing 4-way state already has an
    /// installed PTK), not a new authentication. Its Message 3 must not
    /// refresh the PMKSA lifetime.
    pub(crate) ptk_rekey: bool,
    /// Remaining work of a 4-way handshake whose Message 3 was accepted
    /// but whose completion was interrupted by a dropped `run()` future.
    pub(crate) pending_fourway: Option<FourWayCompletion>,
}

/// Work left after a 4-way Message 3 was accepted and Message 4 was
/// built, but before the connection was finalized.
///
/// A transient test driver may drop
/// [`WifiIface::run`](super::WifiIface::run) at an await. Storing the
/// remaining work on the interface lets the next `run()` call finish the
/// connection instead of waiting for the authentication timeout and
/// blacklisting a healthy AP.
///
/// The steps run in order and each step flips its `*_done` flag only
/// after it succeeded, so a cancellation resumes at the interrupted
/// step.
#[derive(Debug, Clone)]
pub(crate) struct FourWayCompletion {
    /// The Message 4 PDU to transmit. Re-sent when a cancellation
    /// happened before `msg4_sent`.
    pub(crate) msg4: Vec<u8>,
    /// Message 3 KDEs (GTK, IGTK, BIGTK) that still need installing.
    pub(crate) kdes: wl_nl80211::Ieee80211KeyDataKdes,
    /// GTK receive sequence counter from Message 3.
    pub(crate) key_rsc: Vec<u8>,
    /// Extended Key ID selected by the AP, when negotiated.
    pub(crate) ext_key_id: Option<u8>,
    /// The 4-way is an AP-initiated PTK rekey: keep the PMKSA lifetime.
    pub(crate) ptk_rekey: bool,
    /// Extended-Key-ID RX-only PTK phase finished (before Message 4).
    pub(crate) ptk_rx_done: bool,
    /// Message 4 transmitted.
    pub(crate) msg4_sent: bool,
    /// PTK installed/activated.
    pub(crate) ptk_done: bool,
    /// GTK installed.
    pub(crate) gtk_done: bool,
    /// IGTK installation attempted (non-fatal).
    pub(crate) igtk_done: bool,
    /// BIGTK installation attempted (non-fatal).
    pub(crate) bigtk_done: bool,
    /// PMKSA cached.
    pub(crate) pmksa_done: bool,
    /// FullMAC station authorization attempted.
    pub(crate) authorize_done: bool,
    /// GTK rekey offload attempted; `offloaded` is its result.
    pub(crate) offload_done: bool,
    /// Whether the rekey offload attempt succeeded.
    pub(crate) offloaded: bool,
}

/// Per-attempt pre-association and key-derivation state. Reset at the
/// start of every new connection attempt.
#[derive(Default)]
pub(crate) struct AuthSession {
    /// Active pre-association authentication method.
    pub(crate) method: Option<AuthMethod>,
    /// OWE DH exchange state (only for OWE networks).
    pub(crate) owe: Option<OweAuth>,
    /// WPA2-PSK PMK derived via PBKDF2 (only for WPA2-PSK networks).
    pub(crate) psk_pmk: Option<[u8; 32]>,
    /// EAP peer state machine for 802.1X networks
    /// (WPA2-Enterprise / later wired 802.1X).
    #[cfg(feature = "enterprise")]
    pub(crate) eap_peer: Option<EapPeer>,
    /// PMK derived from the EAP MSK after EAP-Success (enterprise).
    pub(crate) eap_pmk: Option<[u8; 32]>,
    /// SAE commit retransmission state. `sae_commit_sent` is true
    /// while we await the AP's commit; on a timeout the same commit is
    /// re-sent (the 802.11 SAE Sync counter, max 3) instead of paying a
    /// full rescan cycle for one lost frame.
    pub(crate) sae_commit_sent: bool,
    /// SAE Sync counter: number of commit retransmissions so far.
    pub(crate) sae_sync: u8,
    /// The last SAE commit auth_data, re-sent verbatim on a timeout.
    pub(crate) sae_commit_auth_data: Vec<u8>,
    /// SAE confirm retransmission state. `sae_confirm_sent` is true while
    /// we await the AP's confirm; on a timeout the same confirm is
    /// re-sent (the t0 retransmission timer of the Confirmed state,
    /// 802.11-2020 §12.4.8.6.5) instead of failing the whole connection.
    pub(crate) sae_confirm_sent: bool,
    /// The last SAE confirm auth_data, re-sent verbatim on a timeout.
    pub(crate) sae_confirm_auth_data: Vec<u8>,
    /// An H2E commit was rejected and the exchange restarted with
    /// hunting-and-pecking (never retried a second time).
    pub(crate) sae_hnp_attempted: bool,
}

/// Setup state of the kernel connection quality monitor (CQM) for the
/// current association.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CqmState {
    /// CQM has not been attempted for this association yet.
    #[default]
    Untried,
    /// `SET_CQM` succeeded and notifications are expected.
    Armed,
    /// `SET_CQM` failed or is unsupported; poll the signal for this
    /// association instead of retrying the request every poll tick.
    Unavailable,
}

impl CqmState {
    pub(crate) fn needs_setup(self) -> bool {
        self == Self::Untried
    }

    pub(crate) fn is_armed(self) -> bool {
        self == Self::Armed
    }
}

/// Roaming state: in-flight FT roams, roam scans, BTM/RRM bookkeeping
/// and the CQM/background-scan triggers.
#[derive(Default)]
pub(crate) struct RoamEngine {
    /// FT roam in flight (target BSS, nonces, derived keys).
    pub(crate) ft_roam: Option<crate::roam::FtRoam>,
    /// The scan in progress was triggered to find roam candidates (not
    /// to connect); its results go through the roam decision instead of
    /// the normal authentication flow.
    pub(crate) roam_scan: bool,
    /// The connected state the client was in when the roam scan started;
    /// restored when the roam scan decides to stay on the current BSS
    /// (otherwise the state machine would fall through into a fresh
    /// authentication to the AP it is already connected to).
    pub(crate) pre_roam_state: Option<WifiState>,
    /// BSSID the next connection attempt should prefer (set before a
    /// roam-induced disconnect steers the retry loop to the target).
    pub(crate) roam_target: Option<[u8; ETH_ALEN]>,
    /// Every BSS matching a configured network from the last scan (with
    /// the matched network) - the roam decision picks among these.
    pub(crate) last_scan_candidates: Vec<(BssInfo, NetworkConfig)>,
    /// Frequencies where the connected ESS (or its BTM neighbor-report
    /// entries) has been seen. The first roam scan of a signal-triggered
    /// episode is restricted to these; only the fallback sweeps all
    /// channels.
    pub(crate) roam_freqs: Vec<u32>,
    /// Whether the current roam episode has already started a full
    /// all-channel scan (quick-scan-first is the normal path; the full
    /// scan runs once per episode as the fallback).
    pub(crate) roam_scan_full: bool,
    /// Dialog token of the 802.11k Neighbor Report Request in flight,
    /// if any. Cleared when the matching response arrives or the wait
    /// times out.
    pub(crate) pending_nr_dialog: Option<u8>,
    /// Number of 802.11k Neighbor Report Responses received and parsed.
    /// Test-observable proof that the active neighbor-report path ran.
    pub(crate) neighbor_report_responses: u64,
    /// When the last roam finished: signal-triggered roaming pauses for
    /// `ROAM_COOLDOWN_SECS` afterwards so equal-signal BSSes do not
    /// ping-pong the client.
    pub(crate) last_roam: Option<std::time::Instant>,
    /// Setup state of the kernel connection quality monitor (CQM) for
    /// this association. Only `Armed` waits for
    /// `NL80211_CMD_NOTIFY_CQM`; the other states poll the signal.
    pub(crate) cqm: CqmState,
    /// Whether the scan in flight was started by the low-frequency
    /// proactive background scan: only a strictly stronger BSS qualifies
    /// for a same-ESS roam (an equal-signal one would ping-pong on every
    /// scan interval), whereas a signal-degraded roam (CQM / poll)
    /// accepts an equal-signal peer. The background scan may also switch
    /// to a different configured SSID when the current link is critical.
    pub(crate) background_scan: bool,
    /// When the one-shot post-connect best-BSS scan is due. Armed when a
    /// fresh connection to a BSS that advertises managed-roaming support
    /// (802.11v BTM / 802.11k neighbor report) is established.
    pub(crate) post_connect_scan_at: Option<std::time::Instant>,
    /// Whether the roam scan currently being processed is the
    /// post-connect best-BSS scan: a healthy live signal must not cancel
    /// it (only a strictly stronger BSS of the same ESS is selected).
    pub(crate) post_connect_scan: bool,
    /// Whether the one-shot post-connect scan already ran for this
    /// client run, so a later reconnect does not scan again.
    pub(crate) post_connect_scan_done: bool,
    /// Number of roam scans whose candidate dump was collected. Used by
    /// the integration tests to observe scans that `run()` now keeps
    /// internal (no `Scanning` state is surfaced when the scan stays).
    pub(crate) roam_scan_count: u64,
}

/// WoWLAN state that changes at runtime. The supported trigger set is
/// part of [`WiphyCaps`].
#[derive(Default)]
pub(crate) struct WowlanState {
    /// Whether WoWLAN triggers are currently armed on the device.
    pub(crate) armed: bool,
}

impl ScanEngine {
    /// Start a fresh SSID rotation cycle for both host scans and PNO.
    pub(crate) fn reset_rotation(&mut self) {
        self.scan_ssid_cursor = 0;
        self.scan_wildcard_next = true;
        self.sched_scan_cursor = 0;
        self.sched_scan_more = false;
        self.sched_scan_rotate = false;
        self.sched_scan_first = true;
        self.sched_scan_interval_sec = SCHED_SCAN_INTERVAL_SEC;
        self.sched_scan_timeout_secs = SCHED_SCAN_WATCHDOG_SECS;
        self.hint_scan = true;
        self.retry_scan = false;
        self.unsupported_security = None;
    }
}

impl Link {
    /// Reset every per-association field, keeping the interface core and
    /// PMKSA cache intact.
    pub(crate) fn reset_for_update(&mut self, network: NetworkConfig) {
        self.network = network;
        self.bss_info = BssInfo::default();
        self.assoc_wpa_ie.clear();
        self.assoc_done = false;
        self.fourway = None;
        self.pmksa_in_use = None;
        self.ft = None;
        self.pending_msg1 = None;
        self.pending_connect_failures = 0;
        self.ptk_rekey = false;
        self.pending_fourway = None;
    }
}

impl AuthSession {
    /// Drop all per-attempt key and EAP/SAE state.
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }
}

impl RoamEngine {
    /// CQM is scoped to one association. Every new authentication
    /// attempt and every lost link starts from an untried monitor.
    pub(crate) fn reset_cqm(&mut self) {
        self.cqm = CqmState::Untried;
    }

    /// Drop the per-attempt roam, BTM/RRM and cooldown bookkeeping that
    /// must not survive a network-list update. Runtime CQM and
    /// background-scan flags keep their previous reset scope.
    pub(crate) fn reset(&mut self) {
        self.ft_roam = None;
        self.roam_scan = false;
        self.pre_roam_state = None;
        self.roam_target = None;
        self.last_scan_candidates.clear();
        self.roam_freqs.clear();
        self.roam_scan_full = false;
        self.pending_nr_dialog = None;
        self.neighbor_report_responses = 0;
        self.last_roam = None;
        self.reset_cqm();
        self.post_connect_scan = false;
    }
}

/// How long a rejected BSSID stays out of the connection-candidate order
/// after `count` failures (wpa_supplicant's `bssid_ignore` escalation).
fn bssid_ignore_timeout_secs(count: u32) -> u64 {
    match count {
        1 | 2 => 10,
        3 => 60,
        4 => 120,
        5 => 600,
        _ => 1800,
    }
}

/// A BSSID that rejected a connection attempt. While an entry is active,
/// scan-result selection and the fast-retry path prefer every other BSS;
/// after the timeout the BSS becomes eligible again so a single bad AP
/// cannot permanently exclude an ESS.
#[derive(Debug, Default)]
pub(crate) struct BssidIgnoreList {
    entries: Vec<BssidIgnoreEntry>,
}

#[derive(Debug)]
struct BssidIgnoreEntry {
    bssid: [u8; ETH_ALEN],
    count: u32,
    deadline: std::time::Instant,
}

impl BssidIgnoreList {
    /// Record a failed attempt against `bssid` and return the new failure
    /// count. Re-adding an already listed BSSID restarts its timeout and
    /// escalates the next expiry like wpa_supplicant.
    pub(crate) fn add(&mut self, bssid: [u8; ETH_ALEN]) -> u32 {
        let now = std::time::Instant::now();
        if let Some(entry) =
            self.entries.iter_mut().find(|entry| entry.bssid == bssid)
        {
            entry.count = entry.count.saturating_add(1);
            entry.deadline = now
                + std::time::Duration::from_secs(bssid_ignore_timeout_secs(
                    entry.count,
                ));
            entry.count
        } else {
            self.entries.push(BssidIgnoreEntry {
                bssid,
                count: 1,
                deadline: now
                    + std::time::Duration::from_secs(
                        bssid_ignore_timeout_secs(1),
                    ),
            });
            1
        }
    }

    /// Whether `bssid` is currently in the ignore list.
    pub(crate) fn is_ignored(&self, bssid: &[u8; ETH_ALEN]) -> bool {
        let now = std::time::Instant::now();
        self.entries
            .iter()
            .any(|entry| entry.bssid == *bssid && entry.deadline > now)
    }

    /// Drop all entries (after a successful connection or a network-list
    /// update).
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}

pub(crate) struct WifiIface {
    pub(crate) core: IfaceCore,
    pub(crate) caps: WiphyCaps,
    /// EAPOL transport selected for this interface.  Raw sockets are
    /// opened lazily by [`WifiIface`] when a connection needs them.
    pub(crate) control_port: ControlPort,
    /// Event queue sender used by the raw EAPOL reader task.
    pub(crate) event_tx: WifiEventSender,
    /// Reader task lifetime for the raw EAPOL socket.
    pub(crate) raw_task: Option<tokio::task::JoinHandle<()>>,
    pub(crate) scan: ScanEngine,
    pub(crate) link: Link,
    pub(crate) auth: AuthSession,
    pub(crate) roam: RoamEngine,
    pub(crate) wowlan: WowlanState,
    pub(crate) state: WifiState,
    /// One-shot retry path after an established link was lost: the next
    /// `Init` either scans immediately for an alternative BSS/SSID or
    /// re-authenticates to the BSS that was just lost (wpa_supplicant
    /// parity, see [`FastReconnect`]).
    pub(crate) fast_reconnect: Option<FastReconnect>,
    /// Wait before retrying the same BSS after a temporary association
    /// rejection (status 30). `Some` while the `Failed` state is waiting
    /// out the AP's association comeback interval; consumed by the
    /// same-BSS fast reconnect in `Init`.
    pub(crate) assoc_comeback_delay: Option<std::time::Duration>,
    /// Consecutive same-BSS retries after temporary association
    /// rejections; bounded by `ASSOC_COMEBACK_MAX_RETRIES`.
    pub(crate) assoc_comeback_retries: u8,
    /// System-resume notification generation receiver. The value is
    /// changed by [`crate::WifiClient::notify_resume`].
    pub(crate) resume_rx: tokio::sync::watch::Receiver<u64>,
    /// Resume generation consumed by this interface.
    pub(crate) last_resume: u64,
    /// BSSIDs that recently rejected a connection attempt; scan-result
    /// selection and the fast-retry path try other BSSes first.
    pub(crate) bssid_ignore: BssidIgnoreList,
    /// PMKSA cache: reconnects and roams to a cached BSS
    /// skip the full authentication.
    pub(crate) pmksa_cache: PmksaCache,
    /// The most recent connection/auth error attached to a state
    /// change, surfaced once to the caller by `run()` (e.g. a
    /// wrong-password rejection). Cleared when reported.
    pub(crate) last_error: Option<WifiError>,
    /// Surface an explicit AP rejection before trying another BSS or
    /// starting a fresh scan.
    pub(crate) retry_after_rejection: bool,
    /// Parsed EAP-TLS configuration of the current network, keyed by the
    /// `EapConfig` it was built from. Re-reading the certificate files
    /// and rebuilding the rustls client configuration on every
    /// authentication attempt is expensive; the parsed result is reused
    /// until the configured EAP settings change.
    #[cfg(feature = "enterprise")]
    pub(crate) eap_tls_config: Option<(EapConfig, EapTlsConfig)>,
    /// Absolute deadline of the wait currently in flight, tagged with the
    /// state and duration that armed it.
    ///
    /// The worker owns the state machine, but a transient test driver may
    /// still cancel a `run()` future. Keeping the deadline on the
    /// interface (rather than in a local of `_run`) lets a resumed wait
    /// use the remaining time instead of restarting the timer.
    pub(crate) wait_deadline: WaitDeadline,
    /// Set when a control event must make the outer `run()` loop return
    /// even if the protocol state itself did not change.
    pub(crate) force_surface: bool,
    /// Set by an interface shutdown command. The manager worker exits
    /// after the current `run()` call surfaces.
    pub(crate) shutdown_requested: bool,
    /// Revision of the most recently applied network configuration.
    pub(crate) config_revision: u64,
}

/// The deadline of the wait a `run()` future is currently blocked on.
///
/// The deadline is only reused when the same state asks for the same
/// duration again (i.e. the cancelled future was waiting on the same
/// logical timer). A different wait in the same state - for example a
/// resume shortening a retry backoff, or a SAE retransmit timer
/// replacing the generic authentication timeout - arms a fresh one.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WaitDeadline(Option<WaitArm>);

#[derive(Debug, Clone, Copy)]
struct WaitArm {
    state: WifiState,
    duration: std::time::Duration,
    deadline: std::time::Instant,
}

impl WaitDeadline {
    /// Remaining time until the armed deadline, arming `wait` when this
    /// is a different wait.
    pub(crate) fn remaining(
        &mut self,
        now: std::time::Instant,
        state: WifiState,
        wait: std::time::Duration,
    ) -> std::time::Duration {
        if let Some(arm) = self.0
            && arm.state == state
            && arm.duration == wait
        {
            return arm.deadline.saturating_duration_since(now);
        }
        self.0 = Some(WaitArm {
            state,
            duration: wait,
            deadline: now + wait,
        });
        wait
    }

    /// Drop the current deadline so the next wait arms a fresh one.
    pub(crate) fn clear(&mut self) {
        self.0 = None;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BssidIgnoreList, CqmState, Link, NetworkUpdate, ResumeAction,
        RoamEngine, WaitDeadline, WifiState, bssid_ignore_timeout_secs,
        connection_is_live, network_update_action, pmksa_stale_ssids,
        resume_action,
    };
    #[cfg(feature = "enterprise")]
    use crate::EapConfig;
    use crate::{BssInfo, NetworkConfig};

    #[test]
    fn reset_for_update_clears_the_ptk_rekey_marker() {
        let mut link = Link {
            network: network("A"),
            bss_info: BssInfo::default(),
            assoc_wpa_ie: Vec::new(),
            assoc_done: false,
            fourway: None,
            pmksa_in_use: None,
            ft: None,
            pending_msg1: None,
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

    fn network(ssid: &str) -> NetworkConfig {
        NetworkConfig::new(ssid)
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
            post_connect_scan: true,
            post_connect_scan_at: Some(std::time::Instant::now()),
            ..RoamEngine::default()
        };
        roam.reset();
        assert_eq!(roam.cqm, CqmState::Untried);
        assert!(!roam.post_connect_scan);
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
                "{state:?} must keep its in-flight attempt when another \
                 network is added",
            );
            assert_eq!(
                network_update_action(
                    &current,
                    std::slice::from_ref(&target),
                    state,
                    &target,
                ),
                NetworkUpdate::KeepCurrentAttempt,
                "{state:?} must keep its in-flight attempt when other \
                 networks are dropped",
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
            if !matches!(state, WifiState::Scanning | WifiState::Authenticating)
            {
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
        assert_eq!(
            pmksa_stale_ssids(&[sae], &[sae_new]),
            vec!["S".to_string()]
        );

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
}
