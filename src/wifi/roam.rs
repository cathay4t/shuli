// SPDX-License-Identifier: Apache-2.0

//! Roaming: IEEE 802.11r Fast BSS Transition (over the
//! air), IEEE 802.11v BSS Transition Management and the roam decision
//! engine (signal-threshold triggered scans + candidate selection).
//!
//! Flow of an FT roam:
//!  1. pick a target BSS (BTM candidate list or scan results),
//!  2. FT Authentication: send MDIE + FTIE{SNonce, R0KH-ID} with
//!     `NL80211_AUTHTYPE_FT`,
//!  3. validate the response (MDID / SNonce / R0KH-ID / PMKR0Name, get ANonce +
//!     R1KH-ID), derive PMK-R1 and the PTK,
//!  4. reassociate to the target with RSNE(PMKID=PMKR1Name) + MDIE + FTIE(MIC)
//!     and `NL80211_ATTR_PREV_BSSID`,
//!  5. validate the response FTIE MIC and install PTK/GTK/IGTK/BIGTK from the
//!     FTIE subelements - no 4-way handshake follows.

use futures_util::StreamExt;
use netlink_packet_core::{Emitable, Parseable};
use shuli_core::{
    ELEMENT_ID_FTIE, ELEMENT_ID_MDIE, ELEMENT_ID_RSN, ELEMENT_ID_RSN_EXT,
    FT_PTK_LEN, WifiFourWayState, WifiPmkR0, WifiPmkR1, derive_ft_ptk,
    derive_pmk_r0, derive_pmk_r1, find_ie, find_ie_pos, ft_psk_ie_cipher,
    ft_psk_rsne_cipher, ft_sae_ext_key_ie_cipher, ft_sae_ext_key_rsne_cipher,
    ft_sae_ie_cipher, ft_sae_rsne_cipher, ftie_auth_request,
    ftie_reassoc_request, ie_at, mdie, parse_ftie, parse_mdie,
    rsne_first_pmkid, rsne_match_ignore_pmkid, rsne_set_ext_key_id,
    rsne_set_ocvc, sae_rsnxe, unwrap_ft_key,
};
use wl_nl80211::{
    Ieee80211ActionFrame, Ieee80211ActionFrameBtmRequest,
    Ieee80211ActionFrameBtmResponse, Ieee80211ActionFrameNeighborReportRequest,
    Ieee80211ActionFrameNeighborReportResponse,
    Ieee80211AuthFrameFastBssTransition, Ieee80211BtmRequest,
    Ieee80211BtmRequestMode, Ieee80211BtmResponse, Ieee80211BtmStatusCode,
    Ieee80211CipherSuite, Ieee80211Frame, Ieee80211FrameTypeMgmt,
    Ieee80211MgmtHeader, Ieee80211NeighborReportRequest,
    Ieee80211NeighborReportResponse, Ieee80211StatusCode, Nl80211Associate,
    Nl80211Attr, Nl80211AuthType, Nl80211Authenticate, Nl80211Cqm,
    Nl80211CqmAttr, Nl80211CqmRssiThresholdEvent, Nl80211Event,
    Nl80211EventCqmRssi, Nl80211EventKind, Nl80211Key, Nl80211Ssid,
    Nl80211UseMfp,
};

use crate::{
    ETH_ALEN, WifiError, WifiErrorKind, WifiIface, WifiNetworkConfig,
    client::{
        CqmState, MlmeMode, ROAM_RETRY_SEC, ROAM_SIGNAL_NEAR_EDGE_DB,
        SignalPollInterval, WifiEvent, WifiState, is_enoent,
    },
    config::WifiSaePwe,
    scan::{WifiBssInfo, WifiSecurityType},
};

/// Pause signal-triggered roaming for this long after a completed roam.
const ROAM_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30);

/// Delay before retrying a signal-triggered roam scan that found no
/// candidate. Matches iwd's `roam_retry_interval`.
const ROAM_RETRY_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(ROAM_RETRY_SEC);

/// Hysteresis (dBm) for the kernel connection quality monitor (CQM):
/// after a LOW RSSI event the kernel only re-arms the HIGH event once
/// the signal moved this far above the roam threshold, and vice versa.
/// Matches iwd's `CQM_RSSI_HYST`.
const CQM_RSSI_HYST_DBM: u32 = 5;

/// Interval (seconds) between low-frequency proactive background roam
/// scans in the connected state. These are a fallback safety net: the
/// kernel CQM handles signal-degraded roaming, and BTM handles AP-directed
/// roaming, so this periodic scan only needs to catch cases both missed
/// (e.g. a better BSS appearing while the current signal is still healthy).
/// Matches wpa_supplicant's long bgscan interval rather than its 30-second
/// short interval.
pub(crate) const BACKGROUND_SCAN_SECS: u64 = 300;

/// Delay (seconds) after a fresh connection before the one-shot
/// post-connect best-BSS scan runs, so the scan does not race the DHCP
/// exchange and the first traffic. Matches the "connect fast now,
/// optimize slightly later" goal of the quick-start hints.
pub(crate) const POST_CONNECT_SCAN_DELAY_SECS: u64 = 5;

/// Upper bound on the known-frequency set of a quick roam scan. A few
/// ESS channels are enough; bounding the list keeps the quick scan fast
/// even with many configured networks.
pub(crate) const ROAM_QUICK_SCAN_MAX_FREQS: usize = 16;

/// How long to wait for the 802.11k Neighbor Report Response before
/// falling back to the frequencies already known. Matches iwd's 3-second
/// neighbor report timeout (`netdev_neighbor_report_timeout`).
const NEIGHBOR_REPORT_TIMEOUT_SECS: u64 = 3;

/// FT key material of the current connection (802.11-2020 §12.8.2).
#[derive(Debug)]
pub(crate) struct FtContext {
    pub mdid: [u8; 2],
    pub ft_capab: u8,
    pub r0kh_id: Vec<u8>,
    pub pmk_r0: WifiPmkR0,
    /// PMK-R1 shared with the AP of the current association (its R1KH);
    /// kept for the 4-way handshake of the initial FT association.
    pub pmk_r1: WifiPmkR1,
    /// MDIE + FTIE of the (Re)Association Response, echoed in the
    /// 4-way Message 2 key data for FT AKMs.
    pub assoc_resp_ft_ies: Vec<u8>,
}

/// State of an FT roam in flight.
#[derive(Debug)]
pub(crate) struct FtRoam {
    pub target: WifiBssInfo,
    pub snonce: [u8; 32],
    pub pmk_r1: Option<WifiPmkR1>,
    pub r1kh_id: Option<[u8; 6]>,
    pub ptk: Option<[u8; FT_PTK_LEN]>,
}

/// Whether the FT Reassociation Request must carry the SAE-H2E RSNXE
/// (and mark it in the FTIE MIC control). The RSNXE is only meaningful
/// when the SAE exchange actually used hash-to-element: an explicit
/// `H2E` setting, an H2E-advertising AP under `Auto`, or an SAE password
/// identifier (which forces H2E). Sending it on an HnP exchange makes
/// strict APs reject the FT reassociation; wpa_supplicant omits it when
/// the AP has no RSNXE (`wpa_ft_gen_req_ies(..., !sm->ap_rsnxe)`).
fn ft_reassoc_uses_rsnxe(
    security: WifiSecurityType,
    sae_pwe: WifiSaePwe,
    ap_supports_h2e: bool,
    sae_password_id: Option<&str>,
) -> bool {
    matches!(
        security,
        WifiSecurityType::FtSae | WifiSecurityType::FtSaeExtKey
    ) && (sae_password_id.is_some() || sae_pwe.starts_h2e(ap_supports_h2e))
}

/// FTIE MIC algorithm selected by the roaming AKM: FT-SAE-EXT-KEY uses
/// HMAC-SHA-256 (802.11-2024 Table 12-11), the other FT AKMs use
/// AES-128-CMAC.
fn ft_mic_alg(security: WifiSecurityType) -> shuli_core::WifiMicAlg {
    match security {
        WifiSecurityType::FtSaeExtKey => shuli_core::WifiMicAlg::HmacSha256,
        _ => shuli_core::WifiMicAlg::AesCmac,
    }
}

/// Duration to wait in the connected state before the next housekeeping
/// event, or `None` for an unbounded (event-driven) wait.
///
/// The base wait is the CQM/background-scan cadence when the AP supports
/// managed roaming, or the adaptive signal-poll cadence when CQM is not
/// armed; an armed one-shot post-connect scan bounds the wait so it
/// fires on time.
pub(crate) fn connected_wait_duration(
    now: std::time::Instant,
    ap_supports_roam: bool,
    cqm_armed: bool,
    signal_poll_interval: SignalPollInterval,
    post_connect_deadline: Option<std::time::Instant>,
) -> Option<std::time::Duration> {
    let background_wait = if ap_supports_roam {
        Some(std::time::Duration::from_secs(if cqm_armed {
            BACKGROUND_SCAN_SECS
        } else {
            signal_poll_interval.secs()
        }))
    } else {
        None
    };
    match post_connect_deadline {
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(now);
            Some(background_wait.map_or(remaining, |wait| wait.min(remaining)))
        }
        None => background_wait,
    }
}

/// Pick the fallback signal-poll cadence from the current signal.
fn signal_poll_interval(threshold: i32, signal: i32) -> SignalPollInterval {
    if signal < threshold + ROAM_SIGNAL_NEAR_EDGE_DB {
        SignalPollInterval::NearEdge
    } else {
        SignalPollInterval::Idle
    }
}

fn management_frame_from_current_ap(
    header: &Ieee80211MgmtHeader,
    bssid: [u8; 6],
) -> bool {
    header.sa == bssid && header.bssid == bssid
}

impl WifiIface {
    /// Register for the action frames roaming needs: WNM (category 10)
    /// so BTM Requests reach us (802.11-2020 §11.11.9), and the 802.11k
    /// Radio Measurement Neighbor Report Response (category 5, action 5)
    /// so the active neighbor-report path sees the AP's answer.
    pub(crate) async fn register_roam_frames(&mut self) {
        if self.caps.mlme == MlmeMode::FullMac {
            return;
        }
        let attrs =
            wl_nl80211::Nl80211RegisterFrame::new(self.core.nl.if_index)
                .frame_type(Ieee80211ActionFrame::FRAME_TYPE)
                .frame_match(vec![Ieee80211BtmRequest::CATEGORY])
                .build();
        if let Err(e) = self.core.nl.register_frame(attrs).await {
            log::debug!("register WNM action frames failed: {e}");
        }
        let attrs =
            wl_nl80211::Nl80211RegisterFrame::new(self.core.nl.if_index)
                .frame_type(Ieee80211ActionFrame::FRAME_TYPE)
                .frame_match(vec![
                    Ieee80211NeighborReportRequest::CATEGORY,
                    Ieee80211NeighborReportResponse::ACTION,
                ])
                .build();
        if let Err(e) = self.core.nl.register_frame(attrs).await {
            log::debug!("register RRM neighbor report frames failed: {e}");
        }
    }

    /// The roam threshold, or `None` when signal-triggered roaming is
    /// disabled for the connected network.
    pub(crate) fn roam_threshold(&self) -> Option<i32> {
        self.link
            .network
            .roaming
            .then_some(self.link.network.roaming_threshold)
    }

    /// Append the Mobility Domain element to the association request IEs
    /// of an initial FT association; the AP answers with MDIE + FTIE
    /// only when the request carries the MDIE (802.11-2020 §12.8.1).
    pub(crate) fn append_ft_mdie(
        &self,
        ies: &mut Vec<u8>,
    ) -> Result<(), WifiError> {
        let Some(mdie_info) = self.link.bss_info.mdie else {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "FT BSS without MDIE in scan results",
            ));
        };
        ies.extend_from_slice(&mdie(mdie_info.mdid, mdie_info.ft_capab));
        Ok(())
    }

    /// Initial association with an FT AKM completed: parse MDIE/FTIE
    /// from the (Re)Association Response IEs and derive PMK-R0/PMK-R1
    /// (802.11-2020 §12.8.2). The PMK (XXKey) comes from the just
    /// completed authentication: SAE PMK for FT-SAE, PBKDF2 PMK for
    /// FT-PSK.
    pub(crate) async fn setup_ft_context(
        &mut self,
        ies: &[u8],
    ) -> Result<(), WifiError> {
        let (mdid, ft_capab) = find_ie(ies, ELEMENT_ID_MDIE)
            .and_then(parse_mdie)
            .ok_or_else(|| {
                WifiError::new(
                    WifiErrorKind::Roaming,
                    "no MDIE in FT association response",
                )
            })?;
        let ftie_body = find_ie(ies, ELEMENT_ID_FTIE).ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::Roaming,
                "no FTIE in FT association response",
            )
        })?;
        let ftie = parse_ftie(ftie_body).ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::Roaming,
                "malformed FTIE in FT association response",
            )
        })?;
        let r0kh_id = ftie.r0kh_id.ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::Roaming,
                "no R0KH-ID in FT association response FTIE",
            )
        })?;
        let r1kh_id = ftie.r1kh_id.ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::Roaming,
                "no R1KH-ID in FT association response FTIE",
            )
        })?;

        let xxkey = match self.link.bss_info.security {
            WifiSecurityType::FtSae | WifiSecurityType::FtSaeExtKey => self
                .auth
                .method
                .as_ref()
                .and_then(|a| a.pmk())
                .ok_or_else(|| {
                    WifiError::new(WifiErrorKind::Roaming, "no SAE PMK for FT")
                })?,
            WifiSecurityType::FtPsk => self.auth.psk_pmk.ok_or_else(|| {
                WifiError::new(WifiErrorKind::Roaming, "no PSK PMK for FT")
            })?,
            other => {
                return Err(WifiError::new(
                    WifiErrorKind::Roaming,
                    format!("FT context for non-FT security {other:?}"),
                ));
            }
        };

        let pmk_r0 = derive_pmk_r0(
            &xxkey,
            &self.link.network.ssid,
            mdid,
            &r0kh_id,
            self.core.nl.mac,
        );
        let pmk_r1 = derive_pmk_r1(&pmk_r0, r1kh_id, self.core.nl.mac);

        // MDIE + FTIE of the response are echoed in the 4-way Message 2
        // key data for FT AKMs.
        let mut assoc_resp_ft_ies = Vec::new();
        if let Some(pos) = find_ie_pos(ies, ELEMENT_ID_MDIE) {
            assoc_resp_ft_ies.extend_from_slice(ie_at(ies, pos));
        }
        if let Some(pos) = find_ie_pos(ies, ELEMENT_ID_FTIE) {
            assoc_resp_ft_ies.extend_from_slice(ie_at(ies, pos));
        }

        log::debug!(
            "FT context: mdid={mdid:02x?} r0kh-id={r0kh_id:?} \
             r1kh-id={r1kh_id:02x?} pmkr0name={:02x?}",
            pmk_r0.name
        );
        self.link.ft = Some(FtContext {
            mdid,
            ft_capab,
            r0kh_id,
            pmk_r0,
            pmk_r1,
            assoc_resp_ft_ies,
        });
        Ok(())
    }

    /// Connected-state tick: poll the current AP's signal level and
    /// start a roam scan when it drops below the threshold. This is the
    /// fallback used when the driver has no kernel connection quality
    /// monitor (see [`Self::arm_cqm`]). The sample also selects the next
    /// poll cadence: short near the threshold, long when the signal is
    /// comfortably above it.
    pub(crate) async fn check_roam_conditions(&mut self) {
        let Some(threshold) = self.roam_threshold() else {
            return;
        };
        if !self.link.bss_info.ap_supports_signal_roam() {
            return;
        }
        if self.roam.ft_roam.is_some() || self.roam.roam_scan {
            return;
        }
        let signal = match self.current_signal_dbm().await {
            Ok(Some(signal)) => signal,
            Ok(None) => return,
            Err(e) => {
                log::debug!("station signal query failed: {e}");
                return;
            }
        };
        self.roam.signal_poll_interval =
            signal_poll_interval(threshold, signal);
        if signal >= threshold + CQM_RSSI_HYST_DBM as i32 {
            // The low-signal episode is over: the next drop starts a
            // fresh quick-scan-first episode, and a failed-scan retry
            // backoff no longer applies.
            self.roam.roam_scan_full = false;
            self.roam.last_roam_attempt = None;
            return;
        }
        if signal >= threshold {
            return;
        }
        // Cooldown after the previous roam: with equal-signal BSSes the
        // threshold check alone would ping-pong the client forever.
        if let Some(last) = self.roam.last_roam
            && last.elapsed() < ROAM_COOLDOWN
        {
            return;
        }
        // A scan that found no candidate is not repeated on every poll.
        if let Some(last) = self.roam.last_roam_attempt
            && last.elapsed() < ROAM_RETRY_INTERVAL
        {
            return;
        }
        log::trace!(
            "signal {signal} dBm below roam threshold {threshold} dBm; \
             scanning for roam candidates"
        );
        self.roam.last_roam_attempt = Some(std::time::Instant::now());
        self.roam.background_scan = false;
        self.trigger_roam_scan(false).await;
    }

    /// Low-frequency proactive background roam check (Connected state):
    /// fallback safety net that looks for a better BSS - the same network
    /// with a strictly stronger signal, or (when the current link is
    /// critical) a well-signalled BSS of another configured SSID. The
    /// caller only invokes this on a managed-roaming AP, so no additional
    /// capability gate is needed; the same in-flight / cooldown gates as
    /// the CQM path apply.
    pub(crate) async fn check_background_roam(&mut self) {
        if self.roam_threshold().is_none() {
            return;
        }
        if !self.link.bss_info.ap_supports_signal_roam() {
            return;
        }
        if self.roam.ft_roam.is_some() || self.roam.roam_scan {
            return;
        }
        if let Some(last) = self.roam.last_roam
            && last.elapsed() < ROAM_COOLDOWN
        {
            return;
        }
        self.roam.background_scan = true;
        log::trace!("background roam scan: looking for a better BSS");
        // The background safety net is low-frequency (every
        // `BACKGROUND_SCAN_SECS`), so it keeps the full scan: a quick
        // scan would never discover a new BSS on a channel not seen
        // before, which is exactly what the safety net is for.
        self.trigger_roam_scan(true).await;
    }

    /// Run a full all-channel best-BSS scan immediately after a system
    /// resume.
    ///
    /// The kernel may preserve the association across suspend even when
    /// the host moved into range of a better AP while asleep. Do not
    /// wait for CQM or the periodic background scan: scan every channel
    /// now with the proactive best-BSS rules (a healthy live signal
    /// does not cancel the scan, and only a strictly stronger BSS of the
    /// same ESS - or a critical cross-SSID switch - qualifies). Finding
    /// no better BSS leaves the current association untouched.
    pub(crate) async fn resume_best_bss_scan(&mut self) {
        if self.caps.mlme != MlmeMode::SoftMac
            || !self.link.network.roaming
            || !self.link.bss_info.ap_supports_signal_roam()
            || self.roam.ft_roam.is_some()
            || self.roam.roam_scan
        {
            return;
        }
        self.roam.post_connect_scan = true;
        self.roam.background_scan = true;
        log::info!(
            "resume scan: looking for a better BSS of SSID {}",
            self.link.network.ssid
        );
        self.trigger_roam_scan(true).await;
    }

    /// Arm the one-shot post-connect best-BSS scan.
    ///
    /// Called when a fresh connection is established. Only a network
    /// with roaming enabled whose BSS advertises managed-roaming
    /// support (802.11v BTM or 802.11k neighbor report) qualifies; the
    /// scan then runs once per client run, shortly after the link is up.
    pub(crate) fn arm_post_connect_scan(&mut self) {
        if self.caps.mlme == MlmeMode::FullMac {
            return;
        }
        if self.roam.post_connect_scan_done
            || self.roam.post_connect_scan_at.is_some()
        {
            return;
        }
        if !self.link.network.roaming
            || !self.link.bss_info.ap_supports_signal_roam()
        {
            return;
        }
        self.roam.post_connect_scan_at = Some(
            std::time::Instant::now()
                + std::time::Duration::from_secs(POST_CONNECT_SCAN_DELAY_SECS),
        );
    }

    /// Run the one-shot post-connect best-BSS scan.
    ///
    /// A full scan is used because the connect scan already covered the
    /// hinted channels; only a strictly stronger BSS of the same ESS is
    /// selected (`background_scan` strict comparison), and a different
    /// configured SSID only when the current link is critical.
    pub(crate) async fn post_connect_best_bss_scan(&mut self) {
        self.roam.post_connect_scan_at = None;
        self.roam.post_connect_scan_done = true;
        if self.roam.ft_roam.is_some() || self.roam.roam_scan {
            return;
        }
        self.roam.post_connect_scan = true;
        self.roam.background_scan = true;
        log::info!(
            "post-connect scan: looking for a better BSS of SSID {}",
            self.link.network.ssid
        );
        self.trigger_roam_scan(true).await;
    }

    /// Disarm a pending post-connect scan (link lost before it ran).
    pub(crate) fn disarm_post_connect_scan(&mut self) {
        self.roam.post_connect_scan_at = None;
        self.roam.post_connect_scan = false;
    }

    /// A `NL80211_CMD_NOTIFY_CQM` event from the kernel. On a LOW
    /// crossing (the connected AP's signal dropped below the armed roam
    /// threshold) start a roam scan, honoring the same gates as the
    /// polling path: only on a managed-roaming AP, and never while
    /// another roam / scan is already in flight. A HIGH crossing means
    /// the signal recovered; when a roam scan triggered by the earlier
    /// LOW is still in flight, that recovery cancels the pending roam so
    /// the client stays on its (now healthy) current BSS instead of
    /// switching to a possibly weaker one.
    pub(crate) async fn handle_cqm_rssi(&mut self, cqm: Nl80211EventCqmRssi) {
        let in_roam_scan = self.roam.roam_scan;
        if !matches!(
            self.state,
            WifiState::ConnectedWithoutOffloadRekey
                | WifiState::ConnectedWithOffloadRekey
        ) && !in_roam_scan
        {
            return;
        }
        let mut threshold_event = None;
        let mut rssi = 0;
        for attr in &cqm.events {
            match attr {
                Nl80211CqmAttr::RssiThresholdEvent(ev) => {
                    threshold_event = Some(*ev);
                }
                Nl80211CqmAttr::RssiLevel(level) => rssi = *level,
                _ => {}
            }
        }
        match threshold_event.unwrap_or(Nl80211CqmRssiThresholdEvent::Other(0))
        {
            Nl80211CqmRssiThresholdEvent::Low => {
                if self.roam_threshold().is_none() {
                    return;
                }
                if !self.link.bss_info.ap_supports_signal_roam() {
                    log::debug!(
                        "CQM LOW but AP {:02x?} advertises no BSS Transition \
                         / Neighbor Report capability; staying",
                        self.link.bss_info.bssid
                    );
                    return;
                }
                if self.roam.ft_roam.is_some() || self.roam.roam_scan {
                    return;
                }
                if let Some(last) = self.roam.last_roam
                    && last.elapsed() < ROAM_COOLDOWN
                {
                    return;
                }
                if let Some(last) = self.roam.last_roam_attempt
                    && last.elapsed() < ROAM_RETRY_INTERVAL
                {
                    return;
                }
                log::trace!(
                    "kernel CQM: signal {rssi} dBm below the roam threshold; \
                     scanning for roam candidates"
                );
                self.roam.last_roam_attempt = Some(std::time::Instant::now());
                self.roam.background_scan = false;
                self.trigger_roam_scan(false).await;
            }
            Nl80211CqmRssiThresholdEvent::High => {
                log::debug!("kernel CQM: signal {rssi} dBm recovered");
                // The low-signal episode is over: the next LOW starts a
                // fresh quick scan again and a failed-scan backoff no
                // longer applies.
                self.roam.roam_scan_full = false;
                self.roam.last_roam_attempt = None;
                // The signal recovered above the roam threshold while a
                // roam scan started by the earlier LOW crossing is still
                // in flight: the current BSS is healthy again, so cancel
                // the pending roam scan and stay on it (iwd does the same
                // in `station_ok_rssi`). Proactive best-BSS scans
                // (post-connect, background, resume) deliberately ignore
                // a healthy signal and must not be cancelled.
                if self.roam.roam_scan {
                    if self.roam.background_scan || self.roam.post_connect_scan
                    {
                        log::debug!(
                            "kernel CQM: signal {rssi} dBm recovered during \
                             proactive roam scan; keeping scan"
                        );
                    } else {
                        log::info!(
                            "kernel CQM: signal {rssi} dBm recovered during \
                             roam scan; cancelling roam"
                        );
                        self.roam.roam_scan = false;
                        self.roam.background_scan = false;
                        self.roam.post_connect_scan = false;
                        if let Some(prev) = self.roam.pre_roam_state.take() {
                            self.state = prev;
                        }
                    }
                }
            }
            Nl80211CqmRssiThresholdEvent::Other(_) => {}
            _ => {}
        }
    }

    /// Arm the kernel connection quality monitor (`NL80211_CMD_SET_CQM`)
    /// with the connected network's roam threshold, so the kernel
    /// reports a `NL80211_CMD_NOTIFY_CQM` event when the AP's signal
    /// drops. Returns `Unavailable` when the driver has no CQM support
    /// (mac80211 with beacon filtering and no hardware CQM), in which
    /// case the caller keeps polling the signal for this association.
    pub(crate) async fn arm_cqm(&mut self) -> CqmState {
        let Some(threshold) = self.roam_threshold() else {
            return CqmState::Unavailable;
        };
        let attrs = Nl80211Cqm::new(self.core.nl.if_index)
            .rssi_thold(threshold)
            .rssi_hyst(CQM_RSSI_HYST_DBM)
            .build();
        match self.core.nl.set_cqm(attrs).await {
            Ok(()) => {
                log::info!(
                    "kernel CQM armed: roam below {threshold} dBm (hysteresis \
                     {CQM_RSSI_HYST_DBM} dBm)"
                );
                CqmState::Armed
            }
            Err(e) if crate::client::is_eopnotsupp(&e) => {
                log::debug!(
                    "kernel CQM not supported ({e}); polling the signal every \
                     {}s instead",
                    crate::client::ROAM_SIGNAL_CHECK_SECS
                );
                CqmState::Unavailable
            }
            Err(e) => {
                log::warn!(
                    "kernel CQM setup failed ({e}); polling the signal every \
                     {}s until the next association",
                    crate::client::ROAM_SIGNAL_CHECK_SECS
                );
                CqmState::Unavailable
            }
        }
    }

    /// Start a roam scan from the connected state. With `full == false`
    /// this is the *quick* path: an active scan restricted to
    /// frequencies where the ESS has been seen (last scan results + BTM
    /// neighbor-report entries), which completes in a fraction of the
    /// time a full sweep takes. With `full == true` it is the
    /// all-channel scan - the one-shot fallback when the quick scan
    /// finds no candidate while the signal is still low. The caller has
    /// already decided the signal is below the roam threshold; this
    /// records the pre-scan state so a scan that decides to stay put can
    /// restore the connection.
    pub(crate) async fn trigger_roam_scan(&mut self, full: bool) {
        // Any roam scan (signal-triggered, background or the post-connect
        // one itself) supersedes a still-pending post-connect scan: the
        // episode already looks for a better BSS.
        self.roam.post_connect_scan_at = None;
        // Before the quick scan, ask the connected AP for its neighbor
        // list (802.11k) so the scan covers the channels the AP itself
        // considers part of the ESS. Bounded by a 3-second timeout; the
        // quick scan then runs on the known + reported frequencies.
        if !full {
            self.request_neighbor_report_freqs().await;
        }
        self.roam.roam_scan = true;
        self.roam.roam_scan_full = full;
        // Remember the connected state so a roam scan that decides to
        // stay can restore it instead of leaving the state machine in
        // Scanning (which would re-authenticate the already-connected
        // AP and fail with -EALREADY).
        // The fallback scan is triggered while the quick scan's results
        // are being processed (state is still Scanning): keep the
        // originally recorded pre-roam state instead of overwriting it.
        if self.roam.pre_roam_state.is_none() {
            self.roam.pre_roam_state = Some(self.state);
        }
        if let Err(e) = self.send_out_scan_request().await {
            if !full {
                log::warn!(
                    "roam quick scan trigger failed: {e}; trying full scan"
                );
            } else {
                log::warn!("roam scan trigger failed: {e}");
            }
            let prev = self.roam.pre_roam_state.take();
            self.roam.roam_scan = false;
            self.roam.post_connect_scan = false;
            self.roam.background_scan = false;
            if let Some(prev) = prev {
                self.state = prev;
            }
            if !full {
                Box::pin(self.trigger_roam_scan(true)).await;
            }
            return;
        }
        self.state = WifiState::Scanning;
    }

    /// Signal level (dBm) of the station entry for the current BSSID via
    /// a targeted `NL80211_CMD_GET_STATION`, without a station dump.
    pub(crate) async fn current_signal_dbm(
        &mut self,
    ) -> Result<Option<i32>, WifiError> {
        use futures_util::TryStreamExt;
        use wl_nl80211::{Nl80211Attr, Nl80211StaInfo};

        let mut stream = self
            .core
            .nl
            .handle
            .station()
            .get(self.core.nl.if_index, self.link.bss_info.bssid)
            .execute()
            .await;
        loop {
            let msg = match stream.try_next().await {
                Ok(Some(msg)) => msg,
                Ok(None) => return Ok(None),
                Err(e) if is_enoent(&e) => return Ok(None),
                Err(e) => {
                    return Err(WifiError::new(
                        WifiErrorKind::Nl80211,
                        e.to_string(),
                    ));
                }
            };
            for attr in &msg.payload.attributes {
                let Nl80211Attr::StaInfo(infos) = attr else {
                    continue;
                };
                for info in infos {
                    if let Nl80211StaInfo::Signal(dbm) = info {
                        return Ok(Some(*dbm as i32));
                    }
                }
            }
        }
    }

    /// Handle a received WNM action frame (registered via
    /// [`register_roam_frames`]).
    pub(crate) async fn handle_wnm_frame(
        &mut self,
        frame: &Ieee80211ActionFrameBtmRequest,
    ) {
        if self.caps.mlme == MlmeMode::FullMac {
            log::debug!("BTM Request ignored: FullMAC firmware owns roaming");
            return;
        }
        if !management_frame_from_current_ap(
            &frame.header,
            self.link.bss_info.bssid,
        ) {
            log::debug!(
                "BTM Request ignored: sender {:02x?} BSSID {:02x?} does not \
                 match {:02x?}",
                frame.header.sa,
                frame.header.bssid,
                self.link.bss_info.bssid
            );
            return;
        }
        if !matches!(
            self.state,
            WifiState::ConnectedWithoutOffloadRekey
                | WifiState::ConnectedWithOffloadRekey
        ) {
            return;
        }
        let btm = &frame.request;
        log::info!(
            "BTM Request: dialog={} candidates={} preferred={}",
            btm.dialog_token,
            btm.candidates().count(),
            btm.request_mode.contains(
                Ieee80211BtmRequestMode::PreferredCandidateListIncluded
            )
        );

        // Cache the neighbor-report channels for future quick roam
        // scans: the frequencies the AP itself considers part of the
        // ESS are the best starting point for a signal-triggered roam.
        for candidate in btm.candidates() {
            if self.roam.roam_freqs.len() >= ROAM_QUICK_SCAN_MAX_FREQS {
                break;
            }
            let Some(freq) =
                candidate.operating_class.channel_to_freq(candidate.channel)
            else {
                continue;
            };
            if !self.roam.roam_freqs.contains(&freq) {
                log::trace!(
                    "BTM candidate {:02x?} adds freq {freq} MHz to roam \
                     quick-scan set",
                    candidate.bssid
                );
                self.roam.roam_freqs.push(freq);
            }
        }

        let target = self.pick_btm_target(btm);
        match target {
            Some((target, target_network)) => {
                self.send_btm_response(
                    btm.dialog_token,
                    Ieee80211BtmStatusCode::Accept,
                    Some(target.bssid),
                )
                .await;
                self.start_roam(target, target_network).await;
            }
            None => {
                log::info!("no usable BTM candidate; rejecting");
                self.send_btm_response(
                    btm.dialog_token,
                    Ieee80211BtmStatusCode::RejectUnspecified,
                    None,
                )
                .await;
            }
        }
    }

    /// Handle a received Radio Measurement action frame (registered via
    /// [`register_roam_frames`]): the 802.11k Neighbor Report Response
    /// answers our outstanding request. Its entries widen the quick-scan
    /// frequency set with the channels the AP reports as ESS neighbors.
    pub(crate) async fn handle_rrm_frame(
        &mut self,
        frame: &Ieee80211ActionFrameNeighborReportResponse,
    ) {
        if !management_frame_from_current_ap(
            &frame.header,
            self.link.bss_info.bssid,
        ) {
            log::debug!(
                "802.11k response ignored: sender {:02x?} BSSID {:02x?} does \
                 not match {:02x?}",
                frame.header.sa,
                frame.header.bssid,
                self.link.bss_info.bssid
            );
            return;
        }
        let Some(dialog) = self.roam.pending_nr_dialog else {
            log::trace!(
                "802.11k Neighbor Report Response without pending request"
            );
            return;
        };
        let response = &frame.response;
        if response.dialog_token != dialog {
            log::debug!(
                "802.11k response dialog {} != pending {}; ignored",
                response.dialog_token,
                dialog
            );
            return;
        }
        self.roam.pending_nr_dialog = None;
        self.roam.neighbor_report_responses += 1;

        let mut added = 0;
        for entry in response.neighbor_reports() {
            if self.roam.roam_freqs.len() >= ROAM_QUICK_SCAN_MAX_FREQS {
                break;
            }
            let Some(freq) =
                entry.operating_class.channel_to_freq(entry.channel)
            else {
                continue;
            };
            if !self.roam.roam_freqs.contains(&freq) {
                log::trace!(
                    "802.11k neighbor {:02x?} adds freq {freq} MHz to roam \
                     quick-scan set",
                    entry.bssid
                );
                self.roam.roam_freqs.push(freq);
                added += 1;
            }
        }
        log::info!(
            "802.11k neighbor report: {} entries (dialog {}), {} new \
             quick-scan frequency(ies)",
            response.neighbor_reports().count(),
            dialog,
            added
        );
    }

    /// Actively request the connected AP's 802.11k Neighbor Report and
    /// wait (bounded) for the response, merging the reported channels
    /// into [`Self::roam_freqs`]. Runs before every quick roam scan when
    /// the AP advertises the capability; on failure or timeout the quick
    /// scan proceeds with the frequencies already known. Events that
    /// arrive while waiting are dispatched to the regular state machine
    /// instead of being dropped.
    async fn request_neighbor_report_freqs(&mut self) {
        if !self.link.bss_info.rm_neighbor_report {
            return;
        }
        if self.roam.pending_nr_dialog.is_some() {
            return;
        }
        // iwd uses a constant non-zero dialog token: at most one request
        // is outstanding and we match the response by token.
        let dialog = 1;
        let header = Ieee80211MgmtHeader::new(
            Ieee80211FrameTypeMgmt::Action,
            self.link.bss_info.bssid,
            self.core.nl.mac,
            self.link.bss_info.bssid,
        );
        let action_frame: Ieee80211ActionFrame =
            Ieee80211ActionFrameNeighborReportRequest::new(
                header,
                Ieee80211NeighborReportRequest::new(dialog),
            )
            .into();
        let mut frame = Vec::new();
        if let Err(e) = action_frame.emit(&mut frame) {
            log::debug!("802.11k neighbor report request encode failed: {e}");
            return;
        }
        let attrs = wl_nl80211::Nl80211Frame::new(self.core.nl.if_index)
            .frame(frame)
            .frequency(self.link.bss_info.freq_mhz)
            .build();
        if let Err(e) = self.core.nl.send_frame(attrs).await {
            log::debug!("802.11k neighbor report request failed: {e}");
            return;
        }
        self.roam.pending_nr_dialog = Some(dialog);
        log::debug!("802.11k neighbor report request sent (dialog {dialog})");

        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_secs(NEIGHBOR_REPORT_TIMEOUT_SECS);
        loop {
            let remaining =
                deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(
                remaining,
                self.core.event_receiver.next(),
            )
            .await
            {
                Ok(Some(event @ WifiEvent::Eapol { .. })) => {
                    let _ = Box::pin(self.handle_wifi_event(event)).await;
                }
                Ok(Some(event @ WifiEvent::Control(_))) => {
                    let _ = Box::pin(self.handle_wifi_event(event)).await;
                    return;
                }
                Ok(Some(WifiEvent::Kernel {
                    message: raw_msg,
                    generation,
                })) => {
                    if generation != self.attempt_generation.current() {
                        log::debug!(
                            "ignoring stale neighbor-report event                              generation {generation}"
                        );
                        continue;
                    }
                    let info = self.disconnect_info(&raw_msg);
                    if let Ok(event) = Nl80211Event::parse(raw_msg) {
                        match event.kind {
                            Nl80211EventKind::Frame(Ieee80211Frame::Action(
                                Ieee80211ActionFrame::NeighborReportResponse(
                                    frame,
                                ),
                            )) => {
                                self.handle_rrm_frame(&frame).await;
                                if self.roam.pending_nr_dialog.is_none() {
                                    return;
                                }
                            }
                            Nl80211EventKind::RekeyOffload(rekey) => {
                                self.handle_rekey_offload_event(
                                    rekey.bssid,
                                    rekey.replay_ctr,
                                )
                                .await;
                            }
                            other => {
                                Box::pin(self.handle_client_event(other, info))
                                    .await;
                            }
                        }
                    }
                }
                Ok(None) => {
                    log::warn!(
                        "event channel closed while waiting for the 802.11k \
                         neighbor report"
                    );
                    break;
                }
                Err(_) => break, // timeout
            }
        }
        self.roam.pending_nr_dialog = None;
        log::debug!(
            "802.11k neighbor report request timed out; using known \
             frequencies"
        );
    }

    /// Choose a roam target from a BTM candidate list: candidates are in
    /// preference order; each must match the last scan results and the
    /// network's security family, differ from the current BSS, and
    /// satisfy the network's BSSID pin.
    fn pick_btm_target(
        &mut self,
        btm: &Ieee80211BtmRequest,
    ) -> Option<(WifiBssInfo, WifiNetworkConfig)> {
        for candidate in btm.candidates() {
            if candidate.bssid == self.link.bss_info.bssid {
                continue;
            }
            let Some((bss, network)) =
                self.roam.last_scan_candidates.iter().find(|(b, network)| {
                    b.bssid == candidate.bssid
                        && network.matches_bssid(&b.bssid)
                })
            else {
                log::debug!(
                    "BTM candidate {:02x?} not in scan results",
                    candidate.bssid
                );
                continue;
            };
            if bss.security.base() != self.link.bss_info.security.base() {
                log::debug!(
                    "BTM candidate {:02x?} security {:?} incompatible with \
                     current {:?}",
                    candidate.bssid,
                    bss.security,
                    self.link.bss_info.security
                );
                continue;
            }
            return Some((bss.clone(), network.clone()));
        }
        None
    }

    /// Transmit a BTM Response action frame to the current AP.
    async fn send_btm_response(
        &mut self,
        dialog_token: u8,
        status: Ieee80211BtmStatusCode,
        target_bssid: Option<[u8; ETH_ALEN]>,
    ) {
        let header = Ieee80211MgmtHeader::new(
            Ieee80211FrameTypeMgmt::Action,
            self.link.bss_info.bssid,
            self.core.nl.mac,
            self.link.bss_info.bssid,
        );
        let action_frame: Ieee80211ActionFrame =
            Ieee80211ActionFrameBtmResponse::new(
                header,
                Ieee80211BtmResponse::new(dialog_token, status, target_bssid),
            )
            .into();
        let mut frame = Vec::new();
        if let Err(e) = action_frame.emit(&mut frame) {
            log::warn!("encode BTM Response failed: {e}");
            return;
        }

        let attrs = wl_nl80211::Nl80211Frame::new(self.core.nl.if_index)
            .frame(frame)
            .frequency(self.link.bss_info.freq_mhz)
            .build();
        if let Err(e) = self.core.nl.send_frame(attrs).await {
            log::warn!("send BTM Response failed: {e}");
        }
    }

    /// Start roaming to `target`: FT within the mobility domain when
    /// possible, otherwise disconnect and reconnect through the normal
    /// flow (PMKSA cache first, full authentication otherwise), steered
    /// to the target BSSID. `target_network` is the configuration of the
    /// target's SSID; when it differs from the connected network the
    /// client switches SSID, terminating the current session.
    pub(crate) async fn start_roam(
        &mut self,
        target: WifiBssInfo,
        target_network: WifiNetworkConfig,
    ) {
        // A roam already selects the best known BSS; no further
        // post-connect scan is needed for this client run.
        self.roam.post_connect_scan_at = None;
        self.roam.post_connect_scan_done = true;
        // The target association must arm CQM with its own threshold.
        self.roam.reset_cqm();
        // An FT roam only applies within the connected network (the FT
        // context is bound to the current SSID); a different configured
        // SSID always goes through a full reconnection.
        let switching_network = target_network.ssid != self.link.network.ssid;
        if switching_network
            && !target_network.can_roam_to_security(target.security)
        {
            log::warn!(
                "refusing cross-SSID roam to {} via BSSID {:02x?}: \
                 incompatible security {:?}",
                target_network.ssid,
                target.bssid,
                target.security
            );
            return;
        }
        if !switching_network
            && self.link.ft.is_some()
            && target.security.is_ft()
            && target.mdie.map(|m| m.mdid)
                == self.link.ft.as_ref().map(|ft| ft.mdid)
        {
            if let Err(e) = self.start_ft_roam(target.clone()).await {
                log::warn!("FT roam start failed: {e}");
            }
            return;
        }

        if switching_network {
            log::info!(
                "switching to configured SSID {} (bssid {:02x?}) - the \
                 current session is terminated",
                target_network.ssid,
                target.bssid
            );
            self.link.network = target_network;
        }
        // No FT path: leave the current BSS and let the retry loop
        // reconnect to the target. An exact PMKSA cache hit skips the
        // full authentication; without one, OKC clones the current PMK's
        // PMKID onto the target BSSID and tries that first (the
        // association is rejected when the AP has no matching PMKSA, and
        // the existing fallback then runs the full authentication). OKC
        // is meaningless across an SSID switch (different PMK), so it is
        // skipped there.
        if !switching_network
            && !self.pmksa_cache.contains(
                &self.link.network.ssid,
                target.bssid,
                target.security,
            )
        {
            self.synthesize_okc_entry(&target);
        }
        log::info!("roam to {:02x?} via full reconnection", target.bssid);
        self.roam.roam_target = Some(target.bssid);
        // Cooldown from the roam decision so equal-signal BSSes do not
        // ping-pong through repeated full reconnections.
        self.roam.last_roam = Some(std::time::Instant::now());
        self.roam.roam_scan_full = false;
        if let Err(e) = self.core.nl.disconnect().await {
            log::debug!("disconnect for roam failed: {e}");
        }
        self.state = WifiState::Failed;
    }

    /// Opportunistic Key Caching for a roam target: derive the PMKID the
    /// target BSS *would* use for the current PMK and cache it, so the
    /// reconnecting state machine offers it in the (Re)Association RSNE.
    /// Only meaningful for PSK-family PMKIDs (WPA2-PSK / PSK-SHA256);
    /// SAE PMKIDs come from the SAE exchange itself and cannot be
    /// cloned.
    fn synthesize_okc_entry(&mut self, target: &WifiBssInfo) {
        let Some(pmk) = self.auth.psk_pmk else {
            return;
        };
        // OKC only applies to non-FT AKMs: an FT association needs
        // PMKR0/PMKR1Name in the PMKID field and the FT protocol, so a
        // plain PMKID here would just be rejected by the target AP.
        let (pmkid, mic_alg) = match target.security {
            WifiSecurityType::Wpa2Psk => (
                shuli_core::pmkid_sha1(&pmk, &target.bssid, &self.core.nl.mac),
                shuli_core::WifiMicAlg::HmacSha1,
            ),
            WifiSecurityType::Wpa2PskSha256 => (
                shuli_core::pmkid_sha256(
                    &pmk,
                    &target.bssid,
                    &self.core.nl.mac,
                ),
                shuli_core::WifiMicAlg::AesCmac,
            ),
            _ => return,
        };
        log::debug!(
            "OKC: offering cloned PMKID {pmkid:02x?} to {:02x?}",
            target.bssid
        );
        self.pmksa_cache.insert(crate::pmksa::PmksaEntry::new(
            self.link.network.ssid.clone(),
            target.bssid,
            target.security,
            pmkid,
            pmk,
            mic_alg,
        ));
    }

    /// FT roam step 1: FT Authentication request to the target AP.
    async fn start_ft_roam(
        &mut self,
        target: WifiBssInfo,
    ) -> Result<(), WifiError> {
        let attempt = self.attempt_generation.bump();
        log::debug!("starting FT roam generation {attempt}");
        let ft = self.link.ft.as_ref().ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "no FT context")
        })?;
        let Some(target_mdie) = target.mdie else {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "roam target has no MDIE",
            ));
        };

        let mut snonce = [0u8; 32];
        getrandom::fill(&mut snonce).expect("RNG");

        // FT Authentication request IEs: RSNE with PMKR0Name as PMKID,
        // then MDIE and FTIE (SNonce + R0KH-ID). hostapd rejects the
        // request with INVALID_PMKID when the RSNE / PMKR0Name is
        // missing.
        let rsne = match self.link.bss_info.security {
            WifiSecurityType::FtSae => ft_sae_rsne_cipher(
                Some(ft.pmk_r0.name),
                self.link.bss_info.group_mgmt_cipher,
            ),
            WifiSecurityType::FtSaeExtKey => ft_sae_ext_key_rsne_cipher(
                Some(ft.pmk_r0.name),
                self.link.bss_info.group_mgmt_cipher,
            ),
            _ => ft_psk_rsne_cipher(
                Some(ft.pmk_r0.name),
                self.link.bss_info.group_mgmt_cipher,
            ),
        };
        let mut ft_ies = rsne;
        ft_ies.extend_from_slice(&mdie(target_mdie.mdid, target_mdie.ft_capab));
        ft_ies.extend_from_slice(&ftie_auth_request(&snonce, &ft.r0kh_id));

        log::info!(
            "FT roam to {:02x?} (freq {} MHz): sending FT AUTHENTICATE",
            target.bssid,
            target.freq_mhz
        );
        self.roam.reset_cqm();
        // FT authentication carries the MDIE + FTIE in NL80211_ATTR_IE;
        // NL80211_ATTR_AUTH_DATA is rejected for AUTHTYPE_FT.
        let ssid = Nl80211Ssid::new(&self.link.network.ssid)?;
        let attrs = Nl80211Authenticate::new(self.core.nl.if_index)
            .ssid(ssid)
            .mac(target.bssid)
            .frequency(target.freq_mhz)
            .auth_type(Nl80211AuthType::Ft)
            .ie(ft_ies)
            .build();
        if let Err(e) = self.core.nl.authenticate(attrs).await {
            // CMD_AUTHENTICATE disconnects the old AP even when it
            // fails, so the connection is gone either way; the retry
            // loop reconnects.
            log::warn!("FT AUTHENTICATE failed: {e}");
            self.state = WifiState::Failed;
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                format!("FT AUTHENTICATE failed: {e}"),
            ));
        }

        // The FT Authentication response arrives as a regular
        // Authenticated event; handle_ft_auth_response continues the
        // roam. Moving out of Scanning/Connected keeps the state
        // machine from restarting the normal connection flow.
        self.state = WifiState::Authenticating;
        self.roam.ft_roam = Some(FtRoam {
            target,
            snonce,
            pmk_r1: None,
            r1kh_id: None,
            ptk: None,
        });
        Ok(())
    }

    /// FT roam step 2: the target AP answered the FT Authentication
    /// (transaction 2). Validate MDID / SNonce / R0KH-ID / PMKR0Name,
    /// derive PMK-R1 + PTK, then send the FT Reassociation Request.
    pub(crate) async fn handle_ft_auth_response(&mut self, frame: &[u8]) {
        let result = self.handle_ft_auth_response_inner(frame).await;
        if let Err(e) = result {
            // CMD_AUTHENTICATE already disconnected the old AP, so the
            // roam cannot fall back to it; the retry loop reconnects.
            log::warn!("FT roam authentication failed: {e}; reconnecting");
            self.roam.ft_roam = None;
            self.state = WifiState::Failed;
        }
    }

    async fn handle_ft_auth_response_inner(
        &mut self,
        frame: &[u8],
    ) -> Result<(), WifiError> {
        let roam = self.roam.ft_roam.as_mut().ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "no FT roam in progress")
        })?;
        let ft = self.link.ft.as_ref().ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "no FT context")
        })?;

        let auth =
            Ieee80211AuthFrameFastBssTransition::parse(frame).map_err(|e| {
                WifiError::new(
                    WifiErrorKind::Roaming,
                    format!("malformed FT authentication frame: {e}"),
                )
            })?;
        if auth.transaction != 2 {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                format!("unexpected FT auth frame seq={}", auth.transaction),
            ));
        }
        if auth.status_code != Ieee80211StatusCode::Success {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                format!(
                    "FT authentication rejected: status={}",
                    u16::from(auth.status_code)
                ),
            ));
        }
        let ies = auth.body();

        let mdie = find_ie(ies, ELEMENT_ID_MDIE)
            .and_then(parse_mdie)
            .ok_or_else(|| {
                WifiError::new(
                    WifiErrorKind::Roaming,
                    "no MDIE in FT auth response",
                )
            })?;
        if mdie.0 != ft.mdid {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "MDID mismatch in FT auth response",
            ));
        }

        let ftie_body = find_ie(ies, ELEMENT_ID_FTIE).ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::Roaming,
                "no FTIE in FT auth response",
            )
        })?;
        let ftie = parse_ftie(ftie_body).ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::Roaming,
                "malformed FTIE in FT auth response",
            )
        })?;
        if ftie.snonce != roam.snonce {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "SNonce mismatch in FT auth response",
            ));
        }
        match &ftie.r0kh_id {
            Some(r0kh_id) if *r0kh_id == ft.r0kh_id => {}
            _ => {
                return Err(WifiError::new(
                    WifiErrorKind::Roaming,
                    "R0KH-ID mismatch in FT auth response",
                ));
            }
        }
        let Some(r1kh_id) = ftie.r1kh_id else {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "no R1KH-ID in FT auth response FTIE",
            ));
        };

        // The response RSNE carries PMKR0Name as its PMKID.
        if let Some(rsne_body) = find_ie(ies, ELEMENT_ID_RSN)
            && let Some(pmkid) = rsne_first_pmkid(rsne_body)
            && pmkid != ft.pmk_r0.name
        {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "PMKR0Name mismatch in FT auth response RSNE",
            ));
        }

        let pmk_r1 = derive_pmk_r1(&ft.pmk_r0, r1kh_id, self.core.nl.mac);
        let ptk = derive_ft_ptk(
            &pmk_r1,
            &roam.snonce,
            &ftie.anonce,
            roam.target.bssid,
            self.core.nl.mac,
        );
        log::debug!(
            "FT roam: PMK-R1/PTK derived for {:02x?}",
            roam.target.bssid
        );

        let target = roam.target.clone();
        let snonce = roam.snonce;
        roam.pmk_r1 = Some(pmk_r1.clone());
        roam.r1kh_id = Some(r1kh_id);
        roam.ptk = Some(ptk);

        self.send_ft_reassoc(
            &target,
            &ptk,
            &pmk_r1,
            r1kh_id,
            &snonce,
            &ftie.anonce,
        )
        .await
    }

    /// FT roam step 2b: the Reassociation Request - RSNE(PMKR1Name) +
    /// MDIE + FTIE(MIC), with `PREV_BSSID` pointing at the current AP.
    async fn send_ft_reassoc(
        &mut self,
        target: &WifiBssInfo,
        ptk: &[u8; FT_PTK_LEN],
        pmk_r1: &WifiPmkR1,
        r1kh_id: [u8; 6],
        snonce: &[u8; 32],
        anonce: &[u8; 32],
    ) -> Result<(), WifiError> {
        let ft = self.link.ft.as_ref().ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "no FT context")
        })?;
        let target_mdie = target.mdie.ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "roam target has no MDIE")
        })?;

        let rsne = match target.security {
            WifiSecurityType::FtSae => ft_sae_rsne_cipher(
                Some(pmk_r1.name),
                self.link.bss_info.group_mgmt_cipher,
            ),
            WifiSecurityType::FtSaeExtKey => ft_sae_ext_key_rsne_cipher(
                Some(pmk_r1.name),
                self.link.bss_info.group_mgmt_cipher,
            ),
            _ => ft_psk_rsne_cipher(
                Some(pmk_r1.name),
                self.link.bss_info.group_mgmt_cipher,
            ),
        };
        let mdie = mdie(target_mdie.mdid, target_mdie.ft_capab);
        // The RSNXE participates in the FTIE MIC (after the FTIE,
        // 802.11-2020 §12.8.4) and is included only when SAE H2E was
        // actually used for the exchange.
        let rsnxe = ft_reassoc_uses_rsnxe(
            target.security,
            self.link.network.sae_pwe,
            target.ap_supports_sae_h2e(),
            self.link.network.sae_password_id.as_deref(),
        )
        .then(sae_rsnxe);

        let kck: [u8; 16] = ptk[..16].try_into().unwrap();
        let ftie = ftie_reassoc_request(
            &kck,
            self.core.nl.mac,
            target.bssid,
            anonce,
            snonce,
            &ft.r0kh_id,
            &r1kh_id,
            &rsne,
            &mdie,
            rsnxe.as_deref(),
            ft_mic_alg(target.security),
        )?;

        let mut ies =
            Vec::with_capacity(rsne.len() + mdie.len() + ftie.len() + 8);
        ies.extend_from_slice(&rsne);
        ies.extend_from_slice(&mdie);
        ies.extend_from_slice(&ftie);
        if let Some(rsnxe) = rsnxe {
            ies.extend_from_slice(&rsnxe);
        }

        let mfp = match target.security {
            WifiSecurityType::FtSae | WifiSecurityType::FtSaeExtKey => {
                Some(Nl80211UseMfp::Required)
            }
            _ => target.ap_mfp_capable().then_some(Nl80211UseMfp::Required),
        };
        let ssid = Nl80211Ssid::new(&self.link.network.ssid)?;
        let mut builder = Nl80211Associate::new(self.core.nl.if_index)
            .ssid(ssid)
            .mac(target.bssid)
            .prev_bssid(self.link.bss_info.bssid)
            .frequency(target.freq_mhz)
            .ie(ies)
            .control_port_over_nl80211(true)
            .socket_owner(true);
        if let Some(mfp) = mfp {
            builder = builder.use_mfp(mfp);
        }

        log::info!("FT roam: sending REASSOCIATE to {:02x?}", target.bssid);
        self.core.nl.associate(builder.build()).await
    }

    /// FT roam step 3: the target AP accepted the reassociation. Validate
    /// the response (R1KH-ID, PMKR1Name, FTIE MIC with sequence number
    /// 6, RSNE against the target's beacon copy), then install the keys
    /// from the FTIE subelements - the 4-way handshake does not run for
    /// FT.
    pub(crate) async fn handle_ft_assoc_response(
        &mut self,
        ies: &[u8],
    ) -> Result<(), WifiError> {
        let result = self.handle_ft_assoc_response_inner(ies).await;
        match result {
            Ok(()) => Ok(()),
            Err(e) => {
                log::warn!("FT roam reassociation failed: {e}");
                self.roam.ft_roam = None;
                Err(e)
            }
        }
    }

    async fn handle_ft_assoc_response_inner(
        &mut self,
        ies: &[u8],
    ) -> Result<(), WifiError> {
        let roam = self.roam.ft_roam.as_ref().ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "no FT roam in progress")
        })?;
        let ft = self.link.ft.as_ref().ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "no FT context")
        })?;
        let ptk = roam.ptk.ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "FT roam PTK missing")
        })?;
        let r1kh_id = roam.r1kh_id.ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "FT roam R1KH-ID missing")
        })?;
        let pmk_r1 = roam.pmk_r1.clone().ok_or_else(|| {
            WifiError::new(WifiErrorKind::Roaming, "FT roam PMK-R1 missing")
        })?;
        let target = roam.target.clone();
        // Clone what the final FtContext update needs before any &mut
        // self calls below.
        let ft_mdid = ft.mdid;
        let ft_capab = ft.ft_capab;
        let ft_r0kh_id = ft.r0kh_id.clone();
        let ft_pmk_r0 = ft.pmk_r0.clone();

        let ftie_body = find_ie(ies, ELEMENT_ID_FTIE).ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::Roaming,
                "no FTIE in reassoc response",
            )
        })?;
        let ftie = parse_ftie(ftie_body).ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::Roaming,
                "malformed reassoc response FTIE",
            )
        })?;
        if ftie.r1kh_id != Some(r1kh_id) {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "R1KH-ID mismatch in reassoc response",
            ));
        }

        // RSNE: PMKID must be PMKR1Name and the body must match the
        // target's beacon RSNE (ignoring the PMKID).
        let rsne_elem = find_ie_pos(ies, ELEMENT_ID_RSN)
            .map(|pos| ie_at(ies, pos))
            .ok_or_else(|| {
                WifiError::new(
                    WifiErrorKind::Roaming,
                    "no RSNE in reassoc response",
                )
            })?;
        if let Some(pmkid) = rsne_first_pmkid(&rsne_elem[2..])
            && let Some(ref pmk_r1) = roam.pmk_r1
            && pmkid != pmk_r1.name
        {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "PMKR1Name mismatch in reassoc response RSNE",
            ));
        }
        if !target.ap_rsne.is_empty()
            && !rsne_match_ignore_pmkid(rsne_elem, &target.ap_rsne)
        {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "RSNE downgrade detected in reassoc response",
            ));
        }

        // FTIE MIC: STA || target AP || 6 || RSNE || MDIE ||
        // FTIE(MIC=0) || [RSNXE].
        let mdie_elem =
            find_ie_pos(ies, ELEMENT_ID_MDIE).map(|pos| ie_at(ies, pos));
        let rsnxe_elem =
            find_ie_pos(ies, ELEMENT_ID_RSN_EXT).map(|pos| ie_at(ies, pos));
        let mut ftie_zmic = Vec::with_capacity(2 + ftie_body.len());
        ftie_zmic.push(ELEMENT_ID_FTIE);
        ftie_zmic.push(ftie_body.len() as u8);
        ftie_zmic.extend_from_slice(&ftie_body[..2]); // mic_control
        ftie_zmic.extend_from_slice(&[0u8; 16]); // zeroed MIC
        ftie_zmic.extend_from_slice(&ftie_body[18..]);

        let mut mic_data = Vec::new();
        mic_data.extend_from_slice(rsne_elem);
        if let Some(mdie_elem) = mdie_elem {
            mic_data.extend_from_slice(mdie_elem);
        }
        mic_data.extend_from_slice(&ftie_zmic);
        if let Some(rsnxe_elem) = rsnxe_elem {
            mic_data.extend_from_slice(rsnxe_elem);
        }
        let kck: [u8; 16] = ptk[..16].try_into().unwrap();
        let expected_mic = shuli_core::ft_mic(
            &kck,
            self.core.nl.mac,
            target.bssid,
            6,
            &mic_data,
            ft_mic_alg(target.security),
        )?;
        if expected_mic != ftie.mic {
            return Err(WifiError::new(
                WifiErrorKind::Roaming,
                "FTIE MIC mismatch in reassoc response",
            ));
        }

        // Install the PTK, then GTK / IGTK / BIGTK from the FTIE
        // subelements (unwrapped with the KEK).
        self.install_ft_ptk(&target, &ptk).await?;
        let kek: [u8; 16] = ptk[16..32].try_into().unwrap();
        if let Some(ref gtk) = ftie.gtk {
            let key = unwrap_ft_key(&kek, gtk)?;
            let attrs = wl_nl80211::Nl80211Key::new_gtk(
                self.core.nl.if_index,
                key,
                gtk.key_index,
            )
            .seq(gtk.rsc.clone())
            .build();
            self.core.nl.new_key(attrs).await.map_err(|e| {
                WifiError::new(
                    WifiErrorKind::Roaming,
                    format!("FT GTK install failed: {e}"),
                )
            })?;
            log::info!("FT roam: GTK[{}] installed", gtk.key_index);
        }
        if let Some(ref igtk) = ftie.igtk {
            let key = unwrap_ft_key(&kek, igtk)?;
            let attrs = ft_igtk_attrs(
                self.core.nl.if_index,
                key,
                igtk.key_index,
                igtk.rsc.clone(),
                target.group_mgmt_cipher,
            );
            if let Err(e) = self.core.nl.new_key(attrs).await {
                log::warn!("FT roam: IGTK install failed: {e}");
            } else {
                log::info!("FT roam: IGTK[{}] installed", igtk.key_index);
            }
        }
        if let Some(ref bigtk) = ftie.bigtk {
            let key = unwrap_ft_key(&kek, bigtk)?;
            let attrs = ft_bigtk_attrs(
                self.core.nl.if_index,
                key,
                bigtk.key_index,
                bigtk.rsc.clone(),
                target.group_mgmt_cipher,
            );
            if let Err(e) = self.core.nl.new_key(attrs).await {
                log::warn!("FT roam: BIGTK install failed: {e}");
            } else {
                log::info!("FT roam: BIGTK[{}] installed", bigtk.key_index);
            }
        }

        // Roam complete: the connection now lives on the target BSS.
        // Echo MDIE + FTIE of this response in a later 4-way Message 2
        // (group rekeys use the FT AKM too).
        let mut assoc_resp_ft_ies = Vec::new();
        if let Some(pos) = find_ie_pos(ies, ELEMENT_ID_MDIE) {
            assoc_resp_ft_ies.extend_from_slice(ie_at(ies, pos));
        }
        if let Some(pos) = find_ie_pos(ies, ELEMENT_ID_FTIE) {
            assoc_resp_ft_ies.extend_from_slice(ie_at(ies, pos));
        }
        self.link.bss_info = target.clone();

        // Rebuild the 4-way state for the target BSS: FT roams skip the
        // 4-way handshake, but group rekeys still need the new PTK's
        // KCK/KEK and a replay counter (wpa_supplicant clears its replay
        // counter on every association, including FT reassociation).
        let mut rsne = match target.security {
            WifiSecurityType::FtSae => {
                ft_sae_ie_cipher(Some(pmk_r1.name), target.group_mgmt_cipher)
            }
            WifiSecurityType::FtSaeExtKey => ft_sae_ext_key_ie_cipher(
                Some(pmk_r1.name),
                target.group_mgmt_cipher,
            ),
            _ => ft_psk_ie_cipher(Some(pmk_r1.name), target.group_mgmt_cipher),
        };
        rsne.extend_from_slice(&assoc_resp_ft_ies);
        if self.link.network.ocv {
            rsne_set_ocvc(&mut rsne, true);
        }
        if self.link.network.ext_key_id {
            rsne_set_ext_key_id(&mut rsne, true);
        }
        let ft_mic_alg = match target.security {
            WifiSecurityType::FtSaeExtKey => shuli_core::WifiMicAlg::HmacSha256,
            _ => shuli_core::WifiMicAlg::AesCmac,
        };
        let mut fw = WifiFourWayState::new_ft(
            pmk_r1.clone(),
            ft_mic_alg,
            self.core.nl.mac,
            target.bssid,
            rsne,
            target.ap_rsne.clone(),
            target.ap_rsnxe.clone(),
        );
        if !self.enable_ocv(&mut fw) {
            log::warn!("FT roam: could not enable OCV on the rekey state");
        }
        fw.set_ext_key_id(self.ext_key_id_enabled());
        fw.set_ptk(ptk);
        self.link.fourway = Some(fw);

        self.link.ft = Some(FtContext {
            mdid: ft_mdid,
            ft_capab,
            r0kh_id: ft_r0kh_id,
            pmk_r0: ft_pmk_r0,
            pmk_r1,
            assoc_resp_ft_ies,
        });
        self.roam.ft_roam = None;
        self.roam.last_roam = Some(std::time::Instant::now());
        self.roam.roam_scan_full = false;
        self.auth.method = None;
        self.scan.scan_retry_interval = crate::client::RETRY_BACKOFF_INIT_SEC;
        let offloaded = self.try_offload_rekey().await;
        self.state = if offloaded {
            WifiState::ConnectedWithOffloadRekey
        } else {
            WifiState::ConnectedWithoutOffloadRekey
        };
        log::info!(
            "FT roam complete: connected to {:02x?} (freq {} MHz)",
            target.bssid,
            target.freq_mhz
        );
        // a roam is still a connected state - keep WoWLAN armed
        // (wpa_supplicant model: triggers stay set for the interface).
        self.arm_wowlan_if_enabled().await;
        Ok(())
    }

    async fn install_ft_ptk(
        &mut self,
        target: &WifiBssInfo,
        ptk: &[u8; FT_PTK_LEN],
    ) -> Result<(), WifiError> {
        use shuli_core::{FT_KCK_LEN, FT_KEK_LEN, FT_TK_LEN};
        let tk = ptk[FT_KCK_LEN + FT_KEK_LEN..][..FT_TK_LEN].to_vec();
        let attrs = wl_nl80211::Nl80211Key::new(self.core.nl.if_index)
            .mac(target.bssid)
            .key_data(tk)
            .key_index(0)
            .key_type(wl_nl80211::Nl80211KeyType::Pairwise)
            .build();
        self.core.nl.new_key(attrs).await.map_err(|e| {
            WifiError::new(
                WifiErrorKind::Roaming,
                format!("FT PTK install failed: {e}"),
            )
        })?;
        log::info!("FT roam: PTK installed");
        Ok(())
    }
}
fn ft_igtk_attrs(
    if_index: u32,
    key: Vec<u8>,
    key_index: u8,
    rsc: Vec<u8>,
    cipher: Ieee80211CipherSuite,
) -> Vec<Nl80211Attr> {
    Nl80211Key::new_igtk(if_index, key, key_index, rsc)
        .cipher(cipher)
        .build()
}

fn ft_bigtk_attrs(
    if_index: u32,
    key: Vec<u8>,
    key_index: u8,
    rsc: Vec<u8>,
    cipher: Ieee80211CipherSuite,
) -> Vec<Nl80211Attr> {
    Nl80211Key::new_bigtk(if_index, key, key_index, rsc)
        .cipher(cipher)
        .build()
}

#[cfg(test)]
#[path = "unit_tests/roam.rs"]
mod unit_tests;
