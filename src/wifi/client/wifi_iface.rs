// SPDX-License-Identifier: Apache-2.0

use futures_util::StreamExt;
use wl_nl80211::{Ieee80211ReasonCode, Nl80211Ssid, Nl80211WowlanTrigger};

use super::{
    AUTH_EVENT_TIMEOUT_SECS, AuthMethod, AuthSession, BssidIgnoreList,
    ControlPort, ControlPortMode, FastReconnect, IfaceCore, Link,
    MAX_SCHED_SCAN_SSIDS, MlmeMode, NetworkUpdate, Nl80211Attr,
    Nl80211Disconnect, Nl80211Event, Nl80211EventKind, Nl80211SchedScanMatch,
    Nl80211SchedScanMatchAttr, Nl80211SchedScanPlan, Nl80211SchedScanPlanAttr,
    Nl80211Wowlan, Nl80211WowlanTriggerSupport, PmksaCache,
    RETRY_BACKOFF_INIT_SEC, RETRY_BACKOFF_MAX_SEC, ResumeAction, RoamEngine,
    SAE_COMMIT_RETRANSMIT_TIMEOUT_SECS, SAE_SYNC_MAX, SCHED_SCAN_INTERVAL_SEC,
    SCHED_SCAN_STOP_ECHO_TIMEOUT_SECS, SCHED_SCAN_WATCHDOG_SECS, ScanEngine,
    ShuliNl80211Connection, WifiConfig, WifiError, WifiErrorKind, WifiEvent,
    WifiEventReceiver, WifiEventSender, WifiIface, WifiNetworkConfig,
    WifiState, WiphyCaps, WowlanState, best_retry_candidate,
    connection_is_live, drain_request, failure_retry_delay, format_ssids,
    is_eopnotsupp, network_update_action, next_scan_retry_interval,
    next_sched_scan_ssids, pmksa_stale_ssids, resume_action, wiphy_mlme_caps,
    wiphy_sched_scan_caps, wiphy_wowlan_support,
};
use crate::{ETH_ALEN, WifiBssInfo};

impl WifiIface {
    /// Remaining time until the current state's wait expires, arming it
    /// with `wait` when this state has no deadline yet.
    ///
    /// The deadline lives on the interface so a cancelled and re-polled
    /// `run()` future resumes the same timer instead of restarting it.
    pub(crate) fn wait_remaining(
        &mut self,
        wait: std::time::Duration,
    ) -> std::time::Duration {
        self.wait_deadline.remaining(
            std::time::Instant::now(),
            self.state,
            wait,
        )
    }

    /// Drop the current wait deadline so the next wait arms a fresh one.
    pub(crate) fn clear_wait_deadline(&mut self) {
        self.wait_deadline.clear();
    }

    /// Pick the first configured network whose hints are complete
    /// enough for a scan-free connection attempt (and, when the network
    /// is pinned to a BSSID, describe that pinned BSS).
    fn scan_free_target(&self) -> Option<(WifiNetworkConfig, WifiBssInfo)> {
        self.core.config.networks.iter().find_map(|network| {
            let bss_info = network.scan_free_bss_info()?;
            if self.mlme_security_unsupported(bss_info.security).is_some() {
                return None;
            }
            Some((network.clone(), bss_info))
        })
    }

    /// Validate the configuration and prepare one interface state machine.
    /// The nl80211 connection is shared with every other interface in the
    /// parent [`WifiClient`].
    pub(crate) async fn init(
        mut nl: ShuliNl80211Connection,
        event_receiver: WifiEventReceiver,
        event_tx: WifiEventSender,
        resume_rx: tokio::sync::watch::Receiver<u64>,
        config: WifiConfig,
    ) -> Result<Self, WifiError> {
        let if_index = nl.if_index;
        let mac = nl.mac;
        let wiphy_idx = nl.wiphy_index;

        log::info!(
            "interface {} if_index={}, mac={mac:02x?}, wiphy={wiphy_idx}",
            config.iface_name,
            if_index
        );
        crate::nl80211::bring_link_up(if_index, &config.iface_name).await?;
        log::debug!("ensured interface {} is up", config.iface_name);

        // Decide whether the MLME lives in userspace (SoftMAC) or in the
        // driver/firmware (FullMAC), and how EAPOL is transported.  This
        // must be probed before the first connection attempt: the
        // commands are mutually exclusive in practice and picking the
        // wrong one merely loops on -EOPNOTSUPP.
        let mlme_caps = wiphy_mlme_caps(&nl.handle, wiphy_idx).await?;
        #[allow(unused_mut)]
        let mut mlme = mlme_caps.mlme;
        #[allow(unused_mut)]
        let mut control_port_mode = mlme_caps.control_port;
        #[cfg(test)]
        if let Some(test_override) = config.test_mode_override {
            if let Some(forced_mlme) = test_override.mlme {
                mlme = forced_mlme;
                log::warn!("test override: forcing MLME mode {mlme:?}");
            }
            if let Some(forced_port) = test_override.control_port {
                control_port_mode = forced_port;
                log::warn!(
                    "test override: forcing EAPOL control port \
                     {control_port_mode:?}"
                );
            }
        }
        log::info!(
            "MLME mode: {}; EAPOL transport: {}",
            match mlme {
                MlmeMode::SoftMac => "SoftMAC (userspace SME)",
                MlmeMode::FullMac => "FullMAC (driver SME)",
            },
            match control_port_mode {
                ControlPortMode::Nl80211 => "nl80211 control port",
                ControlPortMode::RawEapol => "raw AF_PACKET EAPOL",
            }
        );

        // Detect hardware scheduled scan (PNO) support and its caps
        // once: when available, the firmware keeps scanning while the
        // host sleeps. The caps bound each PNO chunk, which shuli
        // rotates through like wpa_supplicant.
        let (sched_scan_supported, max_sched_scan_ssids, max_match_sets) =
            match wiphy_sched_scan_caps(&nl.handle, wiphy_idx).await {
                Ok(caps) => {
                    if caps.supported {
                        log::info!(
                            "wiphy {wiphy_idx} supports scheduled scan (PNO): \
                             max_ssids={}, max_match_sets={}",
                            caps.max_ssids,
                            caps.max_match_sets
                        );
                    } else {
                        log::info!(
                            "wiphy {wiphy_idx} has no scheduled scan support; \
                             using host-side scan backoff"
                        );
                    }
                    (caps.supported, caps.max_ssids, caps.max_match_sets)
                }
                Err(e) => {
                    log::debug!("could not query sched scan support: {e}");
                    (false, 0, 0)
                }
            };

        // Query the per-scan SSID cap once. Hidden networks are rotated
        // through it (wpa_supplicant reserves one slot for the wildcard
        // entry); when the kernel advertises no cap, fall back to
        // wildcard-only scans so a request can never be rejected for
        // asking the driver to probe too many SSIDs.
        let max_scan_ssids = if nl.wiphy_max_scan_count > 0 {
            nl.wiphy_max_scan_count as usize
        } else {
            log::debug!(
                "wiphy {wiphy_idx} advertises no per-scan SSID cap; using \
                 wildcard-only scans"
            );
            1
        };

        // detect WoWLAN trigger support once, so arming a
        // `wowlan: true` network is a no-op (and clearly logged) on
        // drivers without it.
        let wowlan_supported_triggers =
            match wiphy_wowlan_support(&nl.handle, wiphy_idx).await {
                Ok(triggers) if !triggers.is_empty() => {
                    log::info!(
                        "wiphy {wiphy_idx} supports WoWLAN: {triggers:?}"
                    );
                    triggers
                }
                Ok(_) => {
                    log::info!(
                        "wiphy {wiphy_idx} has no WoWLAN trigger support; \
                         triggers will not be armed"
                    );
                    Vec::new()
                }
                Err(e) => {
                    log::debug!("could not query WoWLAN support: {e}");
                    Vec::new()
                }
            };

        // clear any WoWLAN triggers a previous (possibly crashed)
        // run left armed. The daemon arms them again right before the
        // next suspend; a leftover configuration would keep the device
        // in WoWLAN mode with nobody handling the wake.
        if !wowlan_supported_triggers.is_empty() {
            let attrs =
                Nl80211Wowlan::new(if_index).triggers(Vec::new()).build();
            match nl.set_wowlan(attrs).await {
                Ok(()) => log::info!(
                    "cleared stale WoWLAN triggers from a previous run"
                ),
                Err(e) => {
                    log::debug!("clear stale WoWLAN triggers failed: {e}")
                }
            }
        }

        let network = config.networks.first().cloned().ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::InvalidConfig,
                "WifiConfig: no networks configured",
            )
        })?;

        let mut core = IfaceCore {
            nl,
            event_receiver,
            config,
        };

        // A previous daemon (or one killed without a clean shutdown) may
        // have left the device associated. cfg80211 keeps its connection
        // state until userspace sends CMD_DISCONNECT, and rejects a fresh
        // CMD_AUTHENTICATE with -EALREADY while that state remains. Clear
        // it before the first scan so the client cannot spin in a
        // scan -> authenticate -> EALREADY retry loop. Best-effort: a
        // clean interface returns -ENOTCONN here.
        if let Err(e) = core.nl.disconnect().await {
            log::debug!("clear stale connection state failed: {e}");
        }

        let caps = WiphyCaps {
            mlme,
            control_port: control_port_mode,
            sched_scan_supported,
            max_sched_scan_ssids,
            max_match_sets,
            max_scan_ssids,
            wowlan_supported_triggers,
        };
        let control_port = match control_port_mode {
            ControlPortMode::Nl80211 => ControlPort::Nl80211,
            ControlPortMode::RawEapol => ControlPort::Raw { port: None },
        };
        let scan = ScanEngine {
            scan_retry_interval: RETRY_BACKOFF_INIT_SEC,
            sched_scan_active: false,
            sched_scan_stop_pending: false,
            sched_scan_cursor: 0,
            sched_scan_more: false,
            sched_scan_rotate: false,
            sched_scan_interval_sec: SCHED_SCAN_INTERVAL_SEC,
            sched_scan_timeout_secs: SCHED_SCAN_WATCHDOG_SECS,
            sched_scan_first: true,
            scan_ssid_cursor: 0,
            scan_wildcard_next: true,
            hint_scan: true,
            retry_scan: false,
            startup_fast_retry: true,
            unsupported_security: None,
        };
        let link = Link {
            network,
            bss_info: WifiBssInfo::default(),
            assoc_wpa_ie: Vec::new(),
            assoc_done: false,
            fourway: None,
            pmksa_in_use: None,
            ft: None,
            pending_msg1: None,
            pending_eap: None,
            pending_connect_failures: 0,
            ptk_rekey: false,
            pending_fourway: None,
        };
        let last_resume = *resume_rx.borrow();

        let mut client = WifiIface {
            core,
            caps,
            control_port,
            attempt_generation: event_tx.attempt(),
            event_tx,
            raw_task: None,
            scan,
            link,
            auth: AuthSession::default(),
            roam: RoamEngine::default(),
            wowlan: WowlanState::default(),
            state: WifiState::Init,
            fast_reconnect: None,
            assoc_comeback_delay: None,
            assoc_comeback_retries: 0,
            resume_rx,
            last_resume,
            bssid_ignore: BssidIgnoreList::default(),
            pmksa_cache: PmksaCache::default(),
            last_error: None,
            retry_after_rejection: false,
            #[cfg(feature = "enterprise")]
            eap_tls_config: None,
            wait_deadline: Default::default(),
            force_surface: false,
            shutdown_requested: false,
            config_revision: 0,
        };

        // Receive WNM action frames (BTM Requests) for roaming.  FullMAC
        // firmware owns roaming; shuli never drives it to another BSS.
        if client.caps.mlme == MlmeMode::SoftMac {
            client.register_roam_frames().await;
        }

        Ok(client)
    }

    /// Open the raw EAPOL socket on first use.
    ///
    /// Open networks and (eventually) firmware-offloaded handshakes do not
    /// need it, so the socket is only created when a connection actually
    /// requires userspace EAPOL/4-way.
    pub(crate) fn ensure_control_port(&mut self) -> Result<(), WifiError> {
        match &mut self.control_port {
            ControlPort::Nl80211 => Ok(()),
            ControlPort::Raw { port: Some(_) } => Ok(()),
            ControlPort::Raw { port } => {
                let raw = super::control_port::RawControlPort::open(
                    self.core.nl.if_index,
                )?;
                self.raw_task = Some(raw.spawn_reader(self.event_tx.clone()));
                *port = Some(raw);
                log::debug!("raw EAPOL control port opened and reader started");
                Ok(())
            }
        }
    }

    /// Send an EAPOL frame over the interface's selected control port.
    pub(crate) async fn send_control_port_frame(
        &mut self,
        bssid: [u8; ETH_ALEN],
        frame: &[u8],
    ) -> Result<(), WifiError> {
        if !self.control_port.is_raw() {
            return self.core.nl.send_ctrl_port_frame(bssid, frame).await;
        }
        match &self.control_port {
            ControlPort::Raw { port: Some(port) } => port.send(bssid, frame),
            ControlPort::Raw { port: None } => Err(WifiError::new(
                WifiErrorKind::NoSupport,
                "raw EAPOL control port is not initialized",
            )),
            ControlPort::Nl80211 => unreachable!(),
        }
    }

    /// Drive the connection flow until a state change worth reporting
    /// happens and return it.  On transient errors the client falls back
    /// to a retry state instead of failing hard.
    ///
    /// Roam scans started from the connected state (CQM event or the
    /// low-frequency background safety net) are internal housekeeping:
    /// when they find no better BSS the client stays connected, so
    /// [`WifiIface::run`] keeps driving without surfacing the
    /// `Connected -> Scanning -> Connected` round trip to the caller.
    pub async fn run(&mut self) -> Result<WifiState, WifiError> {
        // The state to which an in-flight roam scan will return. A scan
        // that decides to stay is invisible to callers, so remember the
        // connected state (or the pre-scan state when this call starts
        // mid-scan) and suppress every transition back to it.
        let baseline = if self.state == WifiState::Scanning {
            self.roam.pre_roam_state.unwrap_or(self.state)
        } else {
            self.state
        };
        loop {
            if self.retry_after_rejection {
                self.retry_after_rejection = false;
                if self.retry_with_next_bss().await? {
                    continue;
                }
                return Ok(self.state);
            }
            let prev_state = self.state;
            if let Err(e) = self._run().await {
                log::warn!("WPA process error: {e}");
                self.last_error = None;
                self.state = if self.state == WifiState::Authenticating {
                    WifiState::FailedAuthentication
                } else {
                    WifiState::Failed
                };
                return Err(e);
            }
            if self.force_surface {
                self.force_surface = false;
                return Ok(self.state);
            }
            let roaming_scan = self.state == WifiState::Scanning
                && self.roam.pre_roam_state.is_some();
            if self.state != prev_state
                && self.state != baseline
                && !roaming_scan
            {
                if matches!(
                    self.state,
                    WifiState::ConnectedWithoutOffloadRekey
                        | WifiState::ConnectedWithOffloadRekey
                ) {
                    // A successful connection resets the failure history
                    // so stale rejections do not steer future roaming,
                    // and ends the client-startup window: later failures
                    // use the normal retry backoff.
                    self.bssid_ignore.clear();
                    self.scan.startup_fast_retry = false;
                    self.assoc_comeback_retries = 0;
                    self.assoc_comeback_delay = None;
                    self.retry_after_rejection = false;
                    // Connect fast first, optimize slightly later: when
                    // the BSS supports managed roaming, arm the one-shot
                    // best-BSS scan.
                    self.arm_post_connect_scan();
                }
                if prev_state == WifiState::Authenticating
                    && self.state == WifiState::Failed
                    && self.last_error.is_none()
                    && self.assoc_comeback_delay.is_none()
                    && self.retry_with_next_bss().await?
                {
                    // Another BSS of the same ESS is available: try it
                    // immediately (wpa_supplicant fast associate) instead
                    // of surfacing the failure and waiting out the scan
                    // backoff on the AP that just rejected us.
                    continue;
                }
                return Ok(self.state);
            }
        }
    }

    /// Record the failed BSSID and start authentication with the next
    /// strongest untried BSS of the same SSID/security family.
    ///
    /// Returns `Ok(true)` when another BSS of the ESS was started (the
    /// state moved to `Authenticating`, invisible to the caller).
    ///
    /// When no BSS of the ESS is left, do not sit out the scan-retry
    /// backoff: start a full scan right away so the next best configured
    /// SSID can be picked up immediately (the previous scan may have
    /// been restricted to hints, and the AP that just failed may have
    /// disappeared). The state then moves to `Scanning`, which the
    /// caller surfaces and drives like any other scan; the scan is
    /// flagged so its result selection never falls back to a BSSID on
    /// the ignore list. When the fallback scan cannot even start,
    /// `Ok(false)` is returned with the state still `Failed`, so the
    /// normal retry path applies.
    pub(crate) async fn retry_with_next_bss(
        &mut self,
    ) -> Result<bool, WifiError> {
        // The same-BSS retries are exhausted (or this is a hard
        // failure): the next episode starts with a fresh transient
        // retry budget.
        self.assoc_comeback_retries = 0;
        self.assoc_comeback_delay = None;
        let failed_bssid = self.link.bss_info.bssid;
        if failed_bssid == [0; ETH_ALEN] {
            return Ok(false);
        }
        // A failed attempt that still holds a cached PMKID leaves the
        // entry stale. Do not retry this BSS immediately: when the failure
        // was an MLME timeout, mac80211 has removed the BSS from
        // cfg80211's scan cache, so CMD_AUTHENTICATE would fail with
        // -ENOENT. Drop the PMKSA and scan first; the scan re-adds the BSS
        // and the normal selection path can then run full authentication.
        if self.link.pmksa_in_use.is_some() {
            log::warn!(
                "BSS {:02x?} failed while using a cached PMKID; dropping the \
                 PMKSA and rescanning before full authentication",
                failed_bssid
            );
            self.pmksa_fallback_after_timeout().await;
            return Ok(false);
        }
        let count = self.bssid_ignore.add(failed_bssid);
        log::warn!(
            "connection to BSS {:02x?} failed; added to ignore list (failure \
             count {count})",
            failed_bssid
        );
        let next = {
            let candidates = &self.roam.last_scan_candidates;
            let bssid_ignore = &self.bssid_ignore;
            best_retry_candidate(
                candidates,
                failed_bssid,
                &self.link.network.ssid,
                self.link.bss_info.security,
                |bssid| bssid_ignore.is_ignored(bssid),
            )
        };
        let Some((bss_info, network)) = next else {
            // Every BSS of this ESS has been tried and rejected.  Scan
            // every channel immediately for the next best configured
            // SSID instead of waiting out the scan-retry backoff; a
            // fresh full scan is needed because the candidates behind
            // the failed attempt may be stale or hint-restricted.  The
            // scan is flagged so its result selection never falls back
            // to a BSSID on the ignore list: that would hammer the AP
            // that just rejected the attempt with no backoff.
            log::warn!(
                "no untried BSS of SSID {} available; scanning immediately \
                 for another configured SSID",
                self.link.network.ssid
            );
            self.scan.retry_scan = true;
            self.scan.hint_scan = false;
            // Guarantee the wildcard probe on drivers accepting one
            // SSID per scan, so every visible network is discovered.
            self.scan.scan_wildcard_next = true;
            if let Err(e) = self.send_out_scan_request().await {
                log::warn!("immediate fallback scan failed to start: {e}");
                self.scan.retry_scan = false;
                return Ok(false);
            }
            self.state = WifiState::Scanning;
            return Ok(false);
        };
        log::info!(
            "trying next BSS of SSID {}: bssid={:02x?}, freq={} MHz, \
             signal={} dBm",
            network.ssid,
            bss_info.bssid,
            bss_info.freq_mhz,
            bss_info.signal_dbm
        );
        self.link.bss_info = bss_info;
        self.link.network = network;
        // Clear kernel-side connection state left by the failed attempt
        // before authenticating with the replacement AP.
        if let Err(e) = self.core.nl.disconnect().await {
            log::debug!("disconnect before retry failed: {e}");
        }
        // The kernel can deliver the disconnect/auth-failure multicast
        // events with a delay. Consume them while still in `Failed` so a
        // stale event cannot be mistaken for a failure of the replacement
        // connection (e.g. a PSK 4-way disconnect classified as a wrong
        // password).
        let drain_deadline =
            tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        loop {
            let remaining = drain_deadline
                .saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(
                remaining,
                self.core.event_receiver.next(),
            )
            .await
            {
                Ok(Some(event)) => {
                    self.handle_wifi_event(event).await;
                }
                Ok(None) | Err(_) => break,
            }
        }
        self.send_out_auth_request().await?;
        self.state = WifiState::Authenticating;
        Ok(true)
    }

    /// Move into [`WifiState::FailedAuthentication`] and record the
    /// error for the caller.
    pub(crate) fn fail_auth(&mut self, error: WifiError) {
        self.attempt_generation.bump();
        self.last_error = Some(error);
        self.fast_reconnect = None;
        self.assoc_comeback_delay = None;
        self.assoc_comeback_retries = 0;
        self.retry_after_rejection = false;
        self.link.pending_fourway = None;
        self.roam.reset_cqm();
        self.state = WifiState::FailedAuthentication;
    }

    /// Record an explicit AP rejection, publish it to the caller, then retry
    /// another BSS or scan on the next drive cycle.
    pub(crate) fn fail_rejected_connection(&mut self, error: WifiError) {
        self.attempt_generation.bump();
        self.last_error = Some(error);
        self.fast_reconnect = None;
        self.assoc_comeback_delay = None;
        self.assoc_comeback_retries = 0;
        self.link.pending_fourway = None;
        self.retry_after_rejection = true;
        self.roam.reset_cqm();
        self.state = WifiState::Failed;
    }

    pub(crate) async fn _run(&mut self) -> Result<(), WifiError> {
        // With no configured networks the client idles: never start a
        // scan with an empty SSID list. The wait still consumes control
        // and resume events so a later `set_networks()` can wake the
        // state machine immediately instead of waiting on a blind sleep.
        if self.core.config.networks.is_empty() {
            self.state = WifiState::Init;
            tokio::select! {
                event = self.core.event_receiver.next() => {
                    if let Some(event) = event {
                        let _ =
                            Box::pin(self.handle_wifi_event(event)).await;
                    }
                }
                changed = self.resume_rx.changed() => {
                    if changed.is_err() {
                        log::debug!("resume channel closed");
                    }
                    self.consume_resume();
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
            return Ok(());
        }
        if self.resume_pending() {
            self.consume_resume();
            self.handle_resume().await;
        }
        match self.state {
            WifiState::Init => {
                // Established link was lost: run the one-shot fast
                // recovery armed by the disconnect instead of waiting
                // out the scan-retry backoff.
                if let Some(fast) = self.fast_reconnect.take() {
                    match fast {
                        // wpa_supplicant parity: retry the same BSS
                        // directly for the recoverable AP-reported
                        // reasons; only scan when this fails.
                        FastReconnect::SameBss
                            if self.link.bss_info.bssid != [0; ETH_ALEN]
                                && self.link.bss_info.freq_mhz != 0
                                && !self
                                    .bssid_ignore
                                    .is_ignored(&self.link.bss_info.bssid) =>
                        {
                            log::info!(
                                "fast reconnect to last BSS: ssid={}, \
                                 bssid={:02x?}, freq={} MHz",
                                self.link.network.ssid,
                                self.link.bss_info.bssid,
                                self.link.bss_info.freq_mhz
                            );
                            // wpa_supplicant falls back to a full scan
                            // when `wpa_supplicant_connect()` fails;
                            // arm that scan for the retry loop before
                            // the attempt, so a failed direct reconnect
                            // lands in a scan instead of the
                            // scan-retry backoff.
                            self.fast_reconnect = Some(FastReconnect::ScanNow);
                            // This attempt was armed after a transient
                            // association rejection; the wait is over.
                            self.assoc_comeback_delay = None;
                            self.send_out_auth_request().await?;
                            self.state = WifiState::Authenticating;
                            return Ok(());
                        }
                        FastReconnect::ScanNow => {
                            log::info!(
                                "fast reconnect: scanning immediately for an \
                                 alternative BSS or SSID"
                            );
                            self.assoc_comeback_delay = None;
                            self.scan.hint_scan = false;
                            self.send_out_scan_request().await?;
                            self.state = WifiState::Scanning;
                            return Ok(());
                        }
                        // No usable last BSS: fall through to the
                        // normal hinted/scan path.
                        FastReconnect::SameBss => {
                            self.assoc_comeback_delay = None;
                        }
                    }
                }
                // A transient-retry wait only makes sense together with
                // the same-BSS fast path; never leak it into a scan.
                self.assoc_comeback_delay = None;
                if self.scan.hint_scan
                    && let Some((network, bss_info)) = self.scan_free_target()
                {
                    self.scan.hint_scan = false;
                    self.link.network = network;
                    self.link.bss_info = bss_info;
                    log::info!(
                        "scan-free connect: ssid={}, bssid={:02x?}, freq={} \
                         MHz",
                        self.link.network.ssid,
                        self.link.bss_info.bssid,
                        self.link.bss_info.freq_mhz
                    );
                    self.send_out_auth_request().await?;
                    self.state = WifiState::Authenticating;
                } else {
                    self.send_out_scan_request().await?;
                    self.state = WifiState::Scanning;
                }
            }
            WifiState::Scanning => {
                self.wait_scan_finish().await;
                if self.state != WifiState::Scanning {
                    // An event observed while the scan was running (e.g. a
                    // disconnect during a roam scan) advanced the state
                    // machine; honor it instead of running the scan-results
                    // flow on top.
                    self.scan.retry_scan = false;
                    return Ok(());
                }
                if self.roam.roam_scan {
                    // Roam scan: evaluate candidates while staying on the
                    // current BSS.
                    self.roam.roam_scan = false;
                    self.process_roam_scan_results().await;
                    // The roam scan fell back to a full scan and it is
                    // already in flight: keep Scanning (and the recorded
                    // pre-roam state) for the next iteration.
                    if self.roam.roam_scan {
                        return Ok(());
                    }
                    // When the roam scan stays on the current BSS (or
                    // failed to gather candidates), restore the connected
                    // state recorded before the scan. Otherwise the next
                    // `run()` iteration would treat the scan results as a
                    // fresh connection attempt and re-authenticate to the
                    // AP the client is already connected to, which the
                    // kernel rejects with -EALREADY.
                    if self.state == WifiState::Scanning
                        && let Some(prev) = self.roam.pre_roam_state.take()
                    {
                        self.state = prev;
                    }
                    self.roam.pre_roam_state = None;
                    return Ok(());
                }
                if let Err(e) = self.process_scan_results().await {
                    // This scan was started because a connection attempt
                    // failed and the target ESS had no untried BSS left
                    // (`retry_with_next_bss()`). When it cannot find any
                    // joinable BSS either - the only visible candidate
                    // is the BSSID on the ignore list that just failed -
                    // resume the normal retry-backoff cadence instead of
                    // entering scheduled scan or surfacing an error.
                    if self.scan.retry_scan
                        && e.kind == WifiErrorKind::SsidNotFound
                    {
                        self.scan.retry_scan = false;
                        log::warn!(
                            "no alternative configured SSID found; keeping \
                             retry backoff"
                        );
                        self.state = WifiState::Failed;
                        return Ok(());
                    }
                    self.scan.retry_scan = false;
                    // A hinted-frequency scan missed: retry once with a
                    // full scan before handing the periodic search over
                    // to PNO / host-side backoff. An unsupported-security
                    // result is treated the same way: the full scan may
                    // still find a joinable BSS of another configured
                    // SSID (or of the same SSID on another band).
                    if (e.kind == WifiErrorKind::SsidNotFound
                        || e.kind == WifiErrorKind::NoSupport)
                        && self.scan.hint_scan
                    {
                        self.scan.hint_scan = false;
                        log::debug!(
                            "no configured SSID found on hinted frequencies; \
                             falling back to full scan"
                        );
                        self.send_out_scan_request().await?;
                        return Ok(());
                    }
                    // SSID not found: hand the periodic scanning over to
                    // the firmware (PNO) when supported, otherwise fall
                    // back to host-side scans with exponential backoff.
                    if e.kind == WifiErrorKind::SsidNotFound {
                        // A fresh PNO session starts from the first
                        // hidden SSID with reset rotation timing
                        // (wpa_supplicant resets `prev_sched_ssid`).
                        self.scan.sched_scan_cursor = 0;
                        self.scan.sched_scan_more = false;
                        self.scan.sched_scan_rotate = false;
                        self.scan.sched_scan_first = true;
                        if self.start_sched_scan().await? {
                            log::info!(
                                "no configured SSID ([{}]) found; entering \
                                 scheduled scan mode",
                                self.core
                                    .config
                                    .ssids()
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            );
                            self.state = WifiState::SchedScanWait;
                            return Ok(());
                        }
                    }
                    return Err(e);
                }
                self.scan.retry_scan = false;
                // SSID found - reset the scan-retry backoff.
                self.scan.scan_retry_interval = RETRY_BACKOFF_INIT_SEC;
                self.send_out_auth_request().await?;
                self.state = WifiState::Authenticating;
            }
            WifiState::SchedScanWait => {
                // The firmware scans on the configured interval while the
                // host sleeps here; only sched-scan events wake us. The
                // watchdog catches a firmware that silently stopped, and
                // a shorter chunk timeout rotates to the next SSID chunk
                // when more hidden SSIDs are configured than fit in one
                // PNO request (wpa_supplicant behaviour).
                let wait_secs = if self.scan.sched_scan_stop_pending {
                    SCHED_SCAN_STOP_ECHO_TIMEOUT_SECS
                } else if self.scan.sched_scan_more {
                    self.scan.sched_scan_timeout_secs
                } else {
                    SCHED_SCAN_WATCHDOG_SECS
                };
                let wait = self
                    .wait_remaining(std::time::Duration::from_secs(wait_secs));
                let step = tokio::select! {
                    result = tokio::time::timeout(
                        wait,
                        self.core.event_receiver.next(),
                    ) => Some(result),
                    changed = self.resume_rx.changed() => {
                        if changed.is_err() {
                            log::debug!("resume channel closed");
                        }
                        None
                    }
                };
                let timed = match step {
                    Some(timed) => timed,
                    None => {
                        self.clear_wait_deadline();
                        self.consume_resume();
                        self.handle_resume().await;
                        return Ok(());
                    }
                };
                // The wait completed (event or timeout): the next wait in
                // this state starts with a fresh deadline.
                self.clear_wait_deadline();
                match timed {
                    Ok(Some(event @ WifiEvent::Eapol { .. })) => {
                        let _ = self.handle_wifi_event(event).await;
                    }
                    Ok(Some(event @ WifiEvent::Control(_))) => {
                        let _ = self.handle_wifi_event(event).await;
                        return Ok(());
                    }
                    Ok(Some(WifiEvent::Kernel {
                        message: raw_msg,
                        generation,
                    })) => {
                        if generation != self.attempt_generation.current() {
                            log::debug!(
                                "ignoring stale scheduled-scan event \
                                 generation {generation}"
                            );
                            return Ok(());
                        }
                        let info = self.disconnect_info(&raw_msg);
                        if let Ok(event) = Nl80211Event::parse(raw_msg) {
                            match event.kind {
                                Nl80211EventKind::SchedScanResults(_) => {
                                    self.handle_sched_scan_results().await?;
                                }
                                Nl80211EventKind::SchedScanStopped(_) => {
                                    if self.scan.sched_scan_stop_pending {
                                        // Echo of our own stop request
                                        // (rotation or watchdog fallback);
                                        // the firmware scan is gone.
                                        self.scan.sched_scan_stop_pending =
                                            false;
                                        if self.scan.sched_scan_rotate {
                                            self.scan.sched_scan_rotate = false;
                                            log::info!(
                                                "rotating scheduled scan to \
                                                 the next SSID chunk"
                                            );
                                            if !self.start_sched_scan().await? {
                                                self.state = WifiState::Failed;
                                            }
                                        }
                                    } else {
                                        // The kernel/firmware aborted the
                                        // scan on its own (e.g. regulatory
                                        // change); restart it or fall back
                                        // to host-side backoff.
                                        log::warn!(
                                            "scheduled scan stopped by \
                                             kernel; restarting"
                                        );
                                        self.scan.sched_scan_active = false;
                                        if !self.start_sched_scan().await? {
                                            self.state = WifiState::Failed;
                                        }
                                    }
                                }
                                other => {
                                    self.handle_client_event(other, info).await
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        return Err(WifiError::new(
                            WifiErrorKind::Nl80211,
                            "event channel closed",
                        ));
                    }
                    Err(_) => {
                        if self.scan.sched_scan_stop_pending {
                            // The stop echo was lost; force the rotation
                            // (or restart) that was in flight.
                            self.scan.sched_scan_stop_pending = false;
                            if self.scan.sched_scan_rotate {
                                self.scan.sched_scan_rotate = false;
                                log::info!(
                                    "scheduled scan stop echo lost; rotating \
                                     to the next SSID chunk"
                                );
                                if !self.start_sched_scan().await? {
                                    self.state = WifiState::Failed;
                                }
                            }
                        } else if self.scan.sched_scan_more {
                            // This chunk ran long enough: stop it and let
                            // the STOPPED echo start the next chunk.
                            log::info!(
                                "scheduled scan chunk timed out after {}s; \
                                 rotating to the next SSID chunk",
                                self.scan.sched_scan_timeout_secs
                            );
                            self.scan.sched_scan_rotate = true;
                            self.stop_sched_scan().await?;
                        } else {
                            log::warn!(
                                "no scheduled scan results for {}s; falling \
                                 back to host scans",
                                SCHED_SCAN_WATCHDOG_SECS
                            );
                            self.state = WifiState::Failed;
                        }
                    }
                }
            }
            WifiState::Authenticating => {
                // Wait for the next authentication event. While the SAE
                // commit is in flight a timeout means the frame was
                // lost: re-send the same commit (SAE Sync counter, max 3)
                // instead of failing over to a full rescan cycle.
                loop {
                    // A previous `run()` may have been dropped after the
                    // 4-way Message 3 was accepted. Finish the connection
                    // now instead of waiting for the authentication
                    // timeout and blacklisting a healthy AP.
                    if self.link.pending_fourway.is_some() {
                        self.finish_fourway().await;
                        if self.state != WifiState::Authenticating {
                            break;
                        }
                    }
                    let sae_pending =
                        self.auth.sae_commit_sent || self.auth.sae_confirm_sent;
                    let wait_secs = if sae_pending {
                        // Keep the retransmission cadence for the last
                        // pending frame too, so exhausting Sync is detected
                        // after one final t0 period instead of the generic
                        // 15 s authentication timeout.
                        SAE_COMMIT_RETRANSMIT_TIMEOUT_SECS
                    } else {
                        AUTH_EVENT_TIMEOUT_SECS
                    };
                    let wait = self.wait_remaining(
                        std::time::Duration::from_secs(wait_secs),
                    );
                    let timed = tokio::time::timeout(
                        wait,
                        self.core.event_receiver.next(),
                    )
                    .await;
                    match timed {
                        Ok(Some(event)) => {
                            let auth_progress =
                                self.handle_wifi_event(event).await;
                            // Only authentication progress restarts the
                            // timeout. Unrelated events (notably PNO scan
                            // results from before the link was lost) must
                            // not postpone a stalled handshake forever.
                            if auth_progress {
                                self.clear_wait_deadline();
                            }
                            break;
                        }
                        Ok(None) => {
                            return Err(WifiError::new(
                                WifiErrorKind::Nl80211,
                                "event channel closed",
                            ));
                        }
                        Err(_) => {
                            // A new wait (retransmission, fallback or
                            // failure) starts with a fresh deadline.
                            self.clear_wait_deadline();
                            if (self.auth.sae_commit_sent
                                || self.auth.sae_confirm_sent)
                                && self.auth.sae_sync < SAE_SYNC_MAX
                            {
                                // Retransmit the pending SAE frame: the
                                // commit while awaiting the AP's commit,
                                // the confirm while awaiting the AP's
                                // confirm (802.11-2020 §12.4.8.6.5).
                                self.auth.sae_sync += 1;
                                if self.auth.sae_commit_sent {
                                    log::info!(
                                        "SAE commit timed out - \
                                         retransmitting (sync {}/{})",
                                        self.auth.sae_sync,
                                        SAE_SYNC_MAX
                                    );
                                    // Clone instead of take: if this
                                    // future is dropped while the
                                    // netlink send is in flight, the
                                    // buffer must survive for the next
                                    // retransmission.
                                    let auth_data =
                                        self.auth.sae_commit_auth_data.clone();
                                    self.send_sae_commit(auth_data).await;
                                } else {
                                    log::info!(
                                        "SAE confirm timed out - \
                                         retransmitting (sync {}/{})",
                                        self.auth.sae_sync,
                                        SAE_SYNC_MAX
                                    );
                                    // Rebuild the Confirm with an
                                    // incremented Send-Confirm: an AP
                                    // enforcing the replay check drops
                                    // a resent identical value.
                                    let rebuilt =
                                        match self.auth.method.as_mut() {
                                            Some(AuthMethod::Sae(sae)) => sae
                                                .retransmit_confirm()
                                                .map_err(WifiError::from),
                                            None => Err(WifiError::new(
                                                WifiErrorKind::SaeFailed,
                                                "no SAE state for confirm \
                                                 retransmit",
                                            )),
                                        };
                                    match rebuilt {
                                        Ok((send_confirm, hash)) => {
                                            let mut auth_data =
                                                Vec::with_capacity(6 + 32);
                                            auth_data.extend_from_slice(
                                                &2u16.to_le_bytes(),
                                            );
                                            auth_data.extend_from_slice(
                                                &0u16.to_le_bytes(),
                                            );
                                            auth_data.extend_from_slice(
                                                &send_confirm.to_le_bytes(),
                                            );
                                            auth_data.extend_from_slice(&hash);
                                            self.send_sae_confirm(auth_data)
                                                .await;
                                        }
                                        Err(e) => {
                                            log::warn!(
                                                "SAE confirm retransmit \
                                                 failed: {e}"
                                            );
                                            self.fail_auth(e);
                                            break;
                                        }
                                    }
                                }
                                // The retransmission latches
                                // `WifiState::Failed` when the kernel rejects
                                // the frame, e.g. `-ENOENT` because mac80211
                                // removed the BSS after the authentication
                                // timeout. Retransmitting would keep failing
                                // until the auth timeout: abort the attempt
                                // now so the retry loop rescans and
                                // re-discovers the BSS.
                                if self.state != WifiState::Authenticating {
                                    break;
                                }
                                continue;
                            }
                            // Some APs silently drop the H2E commit
                            // instead of answering with a rejection
                            // status.  Retry once with
                            // hunting-and-pecking before giving up. A
                            // confirm timeout is not an H2E problem, so
                            // only fall back while the commit is pending.
                            if self.auth.sae_commit_sent
                                && let Some(AuthMethod::Sae(sae)) =
                                    self.auth.method.as_ref()
                                && sae.is_h2e()
                                && sae.hnp_fallback_allowed()
                                && !self.auth.sae_hnp_attempted
                            {
                                log::info!(
                                    "SAE commit timed out with no AP \
                                     response; retrying with \
                                     hunting-and-pecking"
                                );
                                self.restart_sae_with_hnp().await;
                                // `restart_sae_with_hnp()` fails the
                                // attempt when generating or sending the
                                // HnP commit fails: abort now instead of
                                // waiting out the authentication timeout.
                                if self.state != WifiState::Authenticating {
                                    break;
                                }
                                continue;
                            }
                            if self.is_psk_4way_in_progress()
                                && self.link.fourway.is_some()
                            {
                                let err = WifiError::wrong_password(
                                    &self.link.network.ssid,
                                );
                                log::warn!(
                                    "WPA2-PSK 4-way handshake timed out; \
                                     treating as wrong password"
                                );
                                self.fail_auth(err);
                                break;
                            }
                            // The AP did not complete the PMKID-based
                            // association in time (some APs silently
                            // drop an association request whose PMKID
                            // they no longer know): the cached entry is
                            // stale, so drop it and retry with full
                            // authentication instead of repeating the
                            // same PMKID attempt.
                            if self.link.pmksa_in_use.is_some() {
                                log::warn!(
                                    "PMKID-based association timed out; \
                                     dropping the cached PMKSA and rescanning \
                                     before full authentication"
                                );
                                self.pmksa_fallback_after_timeout().await;
                                break;
                            }
                            log::warn!("authentication timed out; will retry");
                            self.state = WifiState::Failed;
                            break;
                        }
                    }
                }
            }
            WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey => {
                // Keep draining events so group rekeys, disconnects and
                // BTM Requests are handled while the connection stays up.
                // Signal-triggered roaming runs only against an AP that
                // advertises a managed-roaming capability (802.11v BSS
                // Transition / 802.11k Neighbor Report): for such APs the
                // kernel CQM reports `NL80211_CMD_NOTIFY_CQM` events when
                // the beacon signal drops below the roam threshold (a
                // stable, beacon-only measurement - not the last-frame
                // station signal that dips under power save). A
                // low-frequency background scan is kept as a fallback
                // safety net for cases CQM cannot catch. Drivers without
                // CQM support fall back to polling the signal. Neither
                // runs for an AP that does not advertise a managed-roaming
                // capability (the wait is unbounded).
                let ap_roams = self.caps.mlme == MlmeMode::SoftMac
                    && self.link.network.roaming
                    && self.link.bss_info.ap_supports_signal_roam();
                if ap_roams && self.roam.cqm.needs_setup() {
                    self.roam.cqm = self.arm_cqm().await;
                }
                // The armed one-shot post-connect best-BSS scan bounds
                // the wait so it fires shortly after the link is up.
                let wait = crate::roam::connected_wait_duration(
                    std::time::Instant::now(),
                    ap_roams,
                    self.roam.cqm.is_armed(),
                    self.roam.signal_poll_interval,
                    self.roam.post_connect_scan_at,
                );
                let mut resumed = false;
                let next = if let Some(wait) = wait {
                    let wait = self.wait_remaining(wait);
                    tokio::select! {
                        result = tokio::time::timeout(
                            wait,
                            self.core.event_receiver.next(),
                        ) => result,
                        changed = self.resume_rx.changed() => {
                            if changed.is_err() {
                                log::debug!("resume channel closed");
                            }
                            resumed = true;
                            Ok(None)
                        }
                    }
                } else {
                    self.clear_wait_deadline();
                    tokio::select! {
                        message = self.core.event_receiver.next() => Ok(message),
                        changed = self.resume_rx.changed() => {
                            if changed.is_err() {
                                log::debug!("resume channel closed");
                            }
                            resumed = true;
                            Ok(None)
                        }
                    }
                };
                self.clear_wait_deadline();
                if resumed {
                    self.consume_resume();
                    self.handle_resume().await;
                    return Ok(());
                }
                match next {
                    Ok(Some(event)) => {
                        self.handle_wifi_event(event).await;
                    }
                    Ok(None) => {
                        return Err(WifiError::new(
                            WifiErrorKind::Nl80211,
                            "event channel closed",
                        ));
                    }
                    // Roam engine tick: the one-shot post-connect
                    // best-BSS scan when its deadline is reached, else
                    // the low-frequency background scan (CQM armed) or,
                    // without CQM support, the signal poll.
                    Err(_) => {
                        let post_connect_due = self
                            .roam
                            .post_connect_scan_at
                            .is_some_and(|deadline| {
                                std::time::Instant::now() >= deadline
                            });
                        if post_connect_due {
                            self.post_connect_best_bss_scan().await;
                        } else if self.roam.cqm.is_armed() {
                            self.check_background_roam().await;
                        } else {
                            self.check_roam_conditions().await;
                        }
                    }
                }
            }
            WifiState::Failed | WifiState::FailedAuthentication => {
                // Ensure no firmware scheduled scan keeps running when we
                // leave scan-wait mode (e.g. after an error).
                if self.scan.sched_scan_active {
                    let _ = self.stop_sched_scan().await;
                }
                let fast = if self.state == WifiState::Failed {
                    self.fast_reconnect
                } else {
                    None
                };
                // The first failure after client start retries quickly:
                // a boot-time client races the WiFi driver/firmware
                // initialization, so a transient first failure usually
                // clears within a second or two. Consumed once; later
                // failures use the normal scan-retry backoff.
                let startup_retry = self.state == WifiState::Failed
                    && fast.is_none()
                    && self.scan.startup_fast_retry;
                if startup_retry {
                    self.scan.startup_fast_retry = false;
                }
                let wait = failure_retry_delay(
                    self.state,
                    fast,
                    self.assoc_comeback_delay,
                    startup_retry,
                    self.scan.scan_retry_interval,
                );
                log::info!("{:?}; retrying in {:?}", self.state, wait);
                let remaining = self.wait_remaining(wait);
                // Pump events instead of sleeping blindly: the kernel
                // delivers MLME notifications with considerable lag
                // (AP deauth/disassoc and the reply to our own
                // CMD_DISCONNECT can trail seconds behind). Consuming
                // them here, before the next attempt starts, is what
                // keeps the reconnect flow from tripping over stale
                // events.
                let deadline = tokio::time::Instant::now() + remaining;
                let mut resumed = false;
                loop {
                    let remaining = deadline
                        .saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let step = tokio::select! {
                        result = tokio::time::timeout(
                            remaining,
                            self.core.event_receiver.next(),
                        ) => Some(result),
                        changed = self.resume_rx.changed(),
                            if self.state == WifiState::Failed =>
                        {
                            if changed.is_err() {
                                log::debug!("resume channel closed");
                            }
                            resumed = true;
                            None
                        }
                    };
                    let timed = match step {
                        Some(timed) => timed,
                        None => break,
                    };
                    match timed {
                        Ok(Some(event)) => {
                            self.handle_wifi_event(event).await;
                            if self.force_surface {
                                self.clear_wait_deadline();
                                return Ok(());
                            }
                            if !matches!(
                                self.state,
                                WifiState::Failed
                                    | WifiState::FailedAuthentication
                            ) {
                                // An event advanced the state machine
                                // (e.g. a scheduled-scan result); honour
                                // it instead of running the retry path.
                                self.clear_wait_deadline();
                                return Ok(());
                            }
                        }
                        Ok(None) => {
                            return Err(WifiError::new(
                                WifiErrorKind::Nl80211,
                                "event channel closed",
                            ));
                        }
                        Err(_) => break, // backoff elapsed
                    }
                }
                if resumed {
                    self.consume_resume();
                    self.handle_resume().await;
                }
                if self.state == WifiState::Failed && fast.is_none() && !resumed
                {
                    // Exponential backoff: 10 -> 20 -> 40 -> ... -> 300.
                    // The one-shot startup retry does not consume a
                    // backoff step, so the normal cadence starts at
                    // `RETRY_BACKOFF_INIT_SEC` on the next failure.
                    if !startup_retry {
                        self.scan.scan_retry_interval =
                            next_scan_retry_interval(
                                self.scan.scan_retry_interval,
                            );
                    }
                }
                // The retry wait is over; the next state arms its own.
                self.clear_wait_deadline();
                self.state = WifiState::Init;
            }
        }
        Ok(())
    }

    /// Whether a resume notification arrived since the last time it was
    /// consumed.
    fn resume_pending(&self) -> bool {
        *self.resume_rx.borrow() != self.last_resume
    }

    /// Mark the current resume generation as consumed.
    fn consume_resume(&mut self) {
        self.last_resume = *self.resume_rx.borrow();
    }

    /// Re-check the kernel association after the host resumed from
    /// suspend.
    ///
    /// A resume is not a command to reconnect: when the kernel still has
    /// the association it is kept, but the RF environment may have
    /// changed while the host slept, so a full all-channel best-BSS scan
    /// runs immediately. When the link is gone (or the state machine is
    /// waiting out a retry backoff), recover with an immediate fast
    /// reconnect instead.
    pub(crate) async fn handle_resume(&mut self) {
        let kernel_associated = match self.state {
            WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey => {
                match self.core.nl.is_associated().await {
                    Ok(associated) => Some(associated),
                    Err(e) => {
                        log::warn!(
                            "resume: failed to query association state on {}: \
                             {e}",
                            self.core.config.iface_name
                        );
                        None
                    }
                }
            }
            _ => None,
        };

        match resume_action(self.state, kernel_associated) {
            ResumeAction::None => {}
            ResumeAction::KeepConnected => {
                log::debug!(
                    "resume: kernel association preserved on {}",
                    self.core.config.iface_name
                );
                self.roam.reset_after_resume();
                self.arm_wowlan_if_enabled().await;
                self.resume_best_bss_scan().await;
            }
            ResumeAction::RetryNow => match self.state {
                WifiState::SchedScanWait => {
                    log::info!(
                        "resume: restarting host scan on {}",
                        self.core.config.iface_name
                    );
                    let _ = self.stop_sched_scan().await;
                    self.scan.hint_scan = false;
                    self.fast_reconnect = Some(FastReconnect::ScanNow);
                    self.state = WifiState::Init;
                }
                WifiState::Failed => {
                    log::info!(
                        "resume: retrying WIFI on {}",
                        self.core.config.iface_name
                    );
                    self.assoc_comeback_delay = None;
                    self.assoc_comeback_retries = 0;
                    self.fast_reconnect = Some(FastReconnect::ScanNow);
                }
                _ => {
                    log::warn!(
                        "resume: association lost on {}; reconnecting",
                        self.core.config.iface_name
                    );
                    self.mark_link_lost(FastReconnect::ScanNow).await;
                }
            },
            ResumeAction::IgnoreAuthBackoff => {
                log::debug!(
                    "resume: keeping authentication backoff on {}",
                    self.core.config.iface_name
                );
            }
        }
    }

    /// Hand the periodic scanning over to the firmware (PNO): ask it to
    /// scan for a chunk of the configured SSIDs on a fixed interval
    /// while the host sleeps. Like wpa_supplicant, the chunk reserves
    /// one slot for the wildcard probe when visible networks exist and
    /// rotates through hidden SSIDs within the driver's
    /// `max_sched_scan_ssids` cap. Returns true when a scheduled scan
    /// is now running.
    pub(crate) async fn start_sched_scan(&mut self) -> Result<bool, WifiError> {
        // A (re)started scheduled scan begins a fresh watchdog/chunk wait.
        self.clear_wait_deadline();
        if !self.caps.sched_scan_supported {
            return Ok(false);
        }
        let cap = self.caps.max_sched_scan_ssids.min(MAX_SCHED_SCAN_SSIDS);
        if cap == 0 {
            return Ok(false);
        }

        let hidden_ssids: Vec<String> = self
            .core
            .config
            .hidden_ssids()
            .map(str::to_string)
            .collect();
        let wildcard = self.core.config.networks.iter().any(|n| !n.hidden);
        let specific_cap = cap - if wildcard { 1 } else { 0 };
        if !hidden_ssids.is_empty() && specific_cap == 0 {
            // A one-SSID PNO driver cannot probe hidden networks while
            // reserving the wildcard slot; fall back to host scans.
            log::debug!(
                "sched scan cap {cap} leaves no slot for hidden SSIDs; using \
                 host scan backoff"
            );
            return Ok(false);
        }

        // Fresh rotation cycle: reset interval and chunk timeout
        // (wpa_supplicant starts with `max_sched_scan_ssids * 2`).
        if self.scan.sched_scan_first {
            self.scan.sched_scan_interval_sec = SCHED_SCAN_INTERVAL_SEC;
            self.scan.sched_scan_timeout_secs = (cap as u64) * 2;
            self.scan.sched_scan_first = false;
        }

        let (ssids, more) = next_sched_scan_ssids(
            &hidden_ssids,
            wildcard,
            &mut self.scan.sched_scan_cursor,
            cap,
        );
        self.scan.sched_scan_more = more;

        // Match sets wake the host only for configured SSIDs; when more
        // are configured than the driver can filter, drop the filter
        // entirely (wpa_supplicant does the same) so every scan result
        // is reported instead of silently missing networks.
        let match_sets = if self.caps.max_match_sets > 0
            && self.core.config.networks.len() <= self.caps.max_match_sets
        {
            Some(
                self.core
                    .config
                    .networks
                    .iter()
                    .map(|network| {
                        Ok(Nl80211SchedScanMatch(vec![
                            Nl80211SchedScanMatchAttr::Ssid(Nl80211Ssid::new(
                                &network.ssid,
                            )?),
                        ]))
                    })
                    .collect::<Result<Vec<_>, WifiError>>()?,
            )
        } else {
            None
        };

        let hidden_probe = ssids.iter().any(|ssid| !ssid.is_empty());
        let mut attrs = vec![
            Nl80211Attr::IfIndex(self.core.nl.if_index),
            // Active probe for this chunk's hidden SSIDs plus the
            // wildcard entry for visible networks...
            Nl80211Attr::ScanSsids(
                ssids
                    .iter()
                    .map(|ssid| Nl80211Ssid::new(ssid.as_str()))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            Nl80211Attr::SchedScanPlans(vec![Nl80211SchedScanPlan(vec![
                Nl80211SchedScanPlanAttr::Interval(
                    self.scan.sched_scan_interval_sec,
                ),
            ])]),
            // Tie the scan to this socket so the kernel stops it if shuli
            // dies without a chance to clean up.
            Nl80211Attr::SocketOwner,
        ];
        if hidden_probe {
            attrs.insert(1, crate::nl80211::hidden_scan_ies_attr());
        }
        if let Some(match_sets) = match_sets {
            attrs.insert(2, Nl80211Attr::SchedScanMatch(match_sets));
        }

        // Drive the request manually so a permanent "not supported"
        // (-EOPNOTSUPP) can be told apart from transient failures; the
        // errno is lost once the error is converted into `WifiError`.
        let result = self.core.nl.start_sched_scan(attrs).await;
        match result {
            Ok(()) => {
                self.scan.sched_scan_active = true;
                log::info!(
                    "scheduled scan started: ssids=[{}], interval={}s, \
                     chunk_timeout={}s{}",
                    format_ssids(&ssids),
                    self.scan.sched_scan_interval_sec,
                    self.scan.sched_scan_timeout_secs,
                    if more { ", more SSIDs pending" } else { "" }
                );
                if more {
                    // Throttle the rotation like wpa_supplicant: each
                    // subsequent chunk runs for a shorter timeout with a
                    // longer scan interval, resetting when the interval
                    // grows too large.
                    self.scan.sched_scan_timeout_secs =
                        (self.scan.sched_scan_timeout_secs / 2).max(2);
                    self.scan.sched_scan_interval_sec =
                        (self.scan.sched_scan_interval_sec * 2)
                            .min(RETRY_BACKOFF_MAX_SEC as u32);
                    if self.scan.sched_scan_timeout_secs
                        < self.scan.sched_scan_interval_sec as u64
                    {
                        self.scan.sched_scan_interval_sec =
                            SCHED_SCAN_INTERVAL_SEC;
                        self.scan.sched_scan_timeout_secs = (cap as u64) * 2;
                    }
                } else {
                    // Full coverage in one chunk: the next start begins a
                    // fresh cycle with reset timing.
                    self.scan.sched_scan_first = true;
                }
                Ok(true)
            }
            Err(e) => {
                if is_eopnotsupp(&e) {
                    // Driver has no sched_scan_start op: fall back to
                    // host-side scans with exponential backoff for good.
                    log::debug!(
                        "scheduled scan unsupported; using host scan backoff: \
                         {e}"
                    );
                    self.caps.sched_scan_supported = false;
                } else {
                    // Transient failure (e.g. -EBUSY): keep PNO enabled
                    // and retry on the next scan cycle.
                    log::debug!("scheduled scan start failed: {e}");
                }
                Ok(false)
            }
        }
    }

    /// Stop the firmware scheduled scan. Best-effort: failures are only
    /// logged since a lingering scan is not fatal.
    pub(crate) async fn stop_sched_scan(&mut self) -> Result<(), WifiError> {
        if !self.scan.sched_scan_active {
            return Ok(());
        }
        self.scan.sched_scan_active = false;
        self.scan.sched_scan_stop_pending = true;
        match self.core.nl.stop_sched_scan().await {
            Ok(()) => {
                log::info!("scheduled scan stopped");
                Ok(())
            }
            Err(e) => {
                log::debug!("stop scheduled scan failed: {e}");
                Ok(())
            }
        }
    }

    /// A `NL80211_CMD_SCHED_SCAN_RESULTS` event arrived: dump the
    /// firmware's results and check whether the configured SSID is there.
    pub(crate) async fn handle_sched_scan_results(
        &mut self,
    ) -> Result<(), WifiError> {
        log::debug!("scheduled scan results event");
        match self.process_scan_results().await {
            Ok(()) => {
                // SSID found - stop the firmware scan and connect.
                self.scan.sched_scan_rotate = false;
                self.stop_sched_scan().await?;
                self.scan.scan_retry_interval = RETRY_BACKOFF_INIT_SEC;
                self.send_out_auth_request().await?;
                self.state = WifiState::Authenticating;
                Ok(())
            }
            Err(e) if e.kind == WifiErrorKind::SsidNotFound => {
                // No match in this round; the firmware keeps scanning and
                // wakes us again with the next results event.
                log::debug!("SSID not in scheduled scan results; continuing");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

impl WifiIface {
    /// SSID of the network the client is currently working toward.
    /// Before the first scan selects a BSS this is the first configured
    /// network; after a successful scan it is the network whose BSS was
    /// selected (and whose passphrase is used for authentication).
    #[cfg(test)]
    pub fn current_ssid(&self) -> &str {
        &self.link.network.ssid
    }

    /// BSSID of the BSS the client is currently working toward.
    /// Before the first scan selects a BSS this is all-zero; after a
    /// successful scan it is the selected BSS's BSSID.
    #[cfg(test)]
    pub fn current_bssid(&self) -> [u8; ETH_ALEN] {
        self.link.bss_info.bssid
    }

    /// Replace the configured network list at runtime, reusing the same
    /// client (nl80211 socket, wiphy capability probes and PMKSA cache).
    ///
    /// * An unchanged list is a no-op: idempotent re-apply keeps the current
    ///   connection.
    /// * Order is not part of a network's identity: a list carrying the same
    ///   entries in a different order is also a no-op, so a caller that
    ///   re-sends the saved profiles from hash-map-backed state cannot disturb
    ///   an in-flight attempt.
    /// * If the list changes while a scan or authentication is in flight and
    ///   the current target is still configured unchanged, the in-flight
    ///   attempt is kept and the new list applies to the next selection.
    /// * If the update must restart while a host scan is already in flight, it
    ///   first waits for the kernel's scan-completion event. Resetting to
    ///   `Init` while the kernel scan is still running would make the next
    ///   `run()` trigger a second scan and fail with `-EBUSY`.
    /// * If the currently connected network is dropped from the list (or the
    ///   list becomes empty), the client disconnects cleanly, stops any
    ///   scheduled scan and resets to `Init` so the next `run()` starts a fresh
    ///   scan for the new SSIDs.
    /// * If the list changes while not connected, the same reset makes the next
    ///   `run()` probe the new SSIDs immediately.
    /// * If the connected network is still in the new list and still allows the
    ///   connected BSSID (a pinned network only allows its pinned BSSID), the
    ///   connection is kept; only the scan/match list changes. Otherwise the
    ///   client disconnects and reselects.
    pub async fn update_networks(
        &mut self,
        networks: Vec<WifiNetworkConfig>,
    ) -> Result<(), WifiError> {
        let current_target = self.link.network.clone();
        // A PMKSA is bound to the credentials that derived it. Drop the
        // entries of removed networks and of networks whose
        // password/EAP settings changed before the new list is adopted;
        // unchanged networks (and mere reordering) keep their cache.
        for ssid in pmksa_stale_ssids(&self.core.config.networks, &networks) {
            self.invalidate_pmksa_for_ssid(&ssid).await;
        }
        match network_update_action(
            &self.core.config.networks,
            &networks,
            self.state,
            &current_target,
        ) {
            NetworkUpdate::SameSet => {
                // The same networks arrived (possibly in a different
                // order): adopt the new list without touching any runtime
                // state, so an in-flight scan or authentication is not
                // disturbed.
                if self.core.config.networks == networks {
                    log::debug!("network list unchanged");
                } else {
                    log::debug!(
                        "network list reordered; keeping current state"
                    );
                }
                self.core.config.networks = networks;
                return Ok(());
            }
            NetworkUpdate::KeepCurrentAttempt => {
                // The list changed, but the network this client is
                // scanning/authenticating toward is still configured
                // unchanged: finish that attempt (a mid-handshake reset
                // would make it fail and pay the retry backoff), then the
                // new list applies to the next selection.
                log::info!(
                    "network list updated, keeping in-flight attempt toward \
                     {}: [{}]",
                    current_target.ssid,
                    networks
                        .iter()
                        .map(|network| network.ssid.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                self.core.config.networks = networks;
                self.scan.reset_rotation();
                return Ok(());
            }
            NetworkUpdate::Restart => {}
        }

        // The list changed and the in-flight attempt (if any) cannot be
        // kept: drain a running scan before resetting so the next `run()`
        // does not race it with a second scan (`-EBUSY`).
        if self.state == WifiState::Scanning {
            self.wait_scan_finish().await;
        }

        let old_ssid = self.link.network.ssid.clone();
        // A roam scan in flight does not end the association: treat it
        // as connected so dropping the current SSID disconnects the
        // kernel state instead of leaving a stale association that
        // rejects the next AUTHENTICATE with -EALREADY.
        let connected =
            connection_is_live(self.state, self.roam.pre_roam_state);
        let kept_network = if connected {
            networks
                .iter()
                .find(|network| {
                    network.ssid == old_ssid
                        && network.matches_bssid(&self.link.bss_info.bssid)
                })
                .cloned()
        } else {
            None
        };

        if let Some(network) = kept_network {
            let disable_wowlan = self.link.network.wowlan && !network.wowlan;
            self.link.network = network;
            self.core.config.networks = networks;
            self.scan.reset_rotation();
            self.roam.reset_cqm();
            if disable_wowlan && self.wowlan.armed {
                self.disarm_wowlan().await?;
            }
            log::info!(
                "network list updated, keeping connection to {old_ssid}: [{}]",
                self.core.config.ssids().collect::<Vec<_>>().join(", ")
            );
            return Ok(());
        }

        self.core.config.networks = networks;
        self.scan.reset_rotation();
        // The in-flight attempt is being abandoned; do not let its wait
        // deadline survive into the next attempt.
        self.clear_wait_deadline();

        if connected {
            log::info!(
                "network list update drops current SSID {old_ssid}; \
                 disconnecting"
            );
            self.stop_sched_scan().await?;
            if self.wowlan.armed {
                self.disarm_wowlan().await?;
            }
            if let Err(e) = self.core.nl.disconnect().await {
                log::debug!("disconnect on network update: {e}");
            }
        } else {
            // A scheduled scan's match set can only be changed by
            // restarting it; stop it so the next host scan probes the
            // new list.
            self.stop_sched_scan().await?;
        }

        // Reset every per-attempt field; keep the PMKSA cache so a later
        // return to a known network can skip full authentication. The
        // generation bump invalidates events from the abandoned attempt.
        self.attempt_generation.bump();
        self.link.reset_for_update(
            self.core
                .config
                .networks
                .first()
                .cloned()
                .unwrap_or_else(|| WifiNetworkConfig::new("")),
        );
        self.auth.reset();
        self.roam.reset();
        self.bssid_ignore.clear();
        self.fast_reconnect = None;
        self.assoc_comeback_delay = None;
        self.assoc_comeback_retries = 0;
        self.retry_after_rejection = false;
        self.scan.scan_retry_interval = RETRY_BACKOFF_INIT_SEC;
        self.state = WifiState::Init;
        log::info!(
            "network list updated: [{}]",
            self.core.config.ssids().collect::<Vec<_>>().join(", ")
        );
        Ok(())
    }

    /// Whether the wiphy advertises WoWLAN triggers shuli can arm
    /// (disconnect and/or GTK rekey failure).
    pub fn wowlan_supported(&self) -> bool {
        !desired_wowlan_triggers(&self.caps.wowlan_supported_triggers)
            .is_empty()
    }

    /// arm WoWLAN triggers (`NL80211_CMD_SET_WOWLAN`) so the device
    /// can wake the host while it is suspended. Arms `Disconnect` and
    /// `GtkRekeyFailure` when the wiphy advertises them; returns `true`
    /// when triggers were armed and `false` when the wiphy has no
    /// usable WoWLAN support. Best-effort: failures are logged, not
    /// fatal (a suspend must not be blocked on WoWLAN).
    pub async fn arm_wowlan(&mut self) -> Result<bool, WifiError> {
        if self.wowlan.armed {
            return Ok(true);
        }
        let triggers =
            desired_wowlan_triggers(&self.caps.wowlan_supported_triggers);
        if triggers.is_empty() {
            log::debug!("WoWLAN unsupported; not arming triggers");
            return Ok(false);
        }
        let attrs = Nl80211Wowlan::new(self.core.nl.if_index)
            .triggers(triggers)
            .build();
        match self.core.nl.set_wowlan(attrs).await {
            Ok(()) => {
                self.wowlan.armed = true;
                log::info!(
                    "WoWLAN triggers armed (disconnect, GTK rekey failure)"
                );
                Ok(true)
            }
            Err(e) => {
                log::warn!("arm WoWLAN failed: {e}");
                Ok(false)
            }
        }
    }

    /// clear WoWLAN triggers (`NL80211_CMD_SET_WOWLAN` with an
    /// empty trigger set), e.g. after a WoWLAN wake or before
    /// shutdown. Best-effort.
    pub async fn disarm_wowlan(&mut self) -> Result<(), WifiError> {
        if !self.wowlan.armed {
            return Ok(());
        }
        let attrs = Nl80211Wowlan::new(self.core.nl.if_index)
            .triggers(Vec::new())
            .build();
        match self.core.nl.set_wowlan(attrs).await {
            Ok(()) => {
                self.wowlan.armed = false;
                log::info!("WoWLAN triggers cleared");
                Ok(())
            }
            Err(e) => {
                self.wowlan.armed = false;
                log::warn!("disarm WoWLAN failed: {e}");
                Ok(())
            }
        }
    }

    /// Cleanly disconnect from the AP.  Call this before dropping the
    /// client so the AP receives a proper deauthentication.
    pub async fn shutdown(&mut self) {
        // Stop any running firmware scheduled scan before disconnecting.
        let _ = self.stop_sched_scan().await;
        if self.wowlan.armed
            && let Err(e) = self.disarm_wowlan().await
        {
            log::debug!("disarm WoWLAN on shutdown failed: {e}");
        }
        if let Err(e) = self.core.nl.disconnect().await {
            log::debug!("disconnect on shutdown: {e}");
        }
        if let Some(task) = self.raw_task.take() {
            task.abort();
        }
    }
}

impl Drop for WifiIface {
    fn drop(&mut self) {
        if let Some(task) = self.raw_task.take() {
            task.abort();
        }
        let conn_handle = self.core.nl.conn_handle.clone();
        let handle = self.core.nl.handle.clone();
        let if_index = self.core.nl.if_index;
        let sched_scan_active = self.scan.sched_scan_active;
        let wowlan_armed = self.wowlan.armed;
        // Best-effort: run the cleanup on a dedicated thread with its own
        // runtime so we never panic outside a tokio context.  The thread
        // is detached; if the process exits first the cleanup is simply
        // lost (same as the old tokio::spawn approach, but without the
        // panic risk).  When the process does exit, the kernel also stops
        // a socket-owned scheduled scan by itself (nl80211_netlink_notify).
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            if let Ok(rt) = rt {
                rt.block_on(async {
                    if sched_scan_active {
                        let _ = drain_request(
                            handle
                                .scan()
                                .schedule_stop_all(if_index)
                                .execute()
                                .await,
                        )
                        .await;
                    }
                    if wowlan_armed {
                        let _ = drain_request(
                            conn_handle
                                .set_wowlan(
                                    Nl80211Wowlan::new(if_index)
                                        .triggers(Vec::new())
                                        .build(),
                                )
                                .execute()
                                .await,
                        )
                        .await;
                    }
                    let _ = drain_request(
                        conn_handle
                            .disconnect(
                                Nl80211Disconnect::new(if_index).build(),
                            )
                            .execute()
                            .await,
                    )
                    .await;
                });
            }
        });
    }
}

/// the WoWLAN triggers shuli wants to arm, filtered down to what
/// the wiphy advertises. GTK-rekey-failure is the motivating trigger:
/// while the host is suspended the device must wake it when the AP
/// rekeys the group key (otherwise the association silently loses the
/// new GTK). Disconnect wakes on link loss.
pub(crate) fn desired_wowlan_triggers(
    supported: &[Nl80211WowlanTriggerSupport],
) -> Vec<Nl80211WowlanTrigger> {
    let mut triggers = Vec::new();
    for (support, trigger) in [
        (
            Nl80211WowlanTriggerSupport::Disconnect,
            Nl80211WowlanTrigger::Disconnect,
        ),
        (
            Nl80211WowlanTriggerSupport::GtkRekeyFailure,
            Nl80211WowlanTrigger::GtkRekeyFailure,
        ),
    ] {
        if supported.contains(&support) {
            triggers.push(trigger);
        }
    }
    triggers
}

/// a WoWLAN wake that invalidates the current connection: the GTK
/// rekey failed while the host was suspended (the group key is unknown,
/// so the old association must be rebuilt) or the device woke on a
/// disconnect.
pub(crate) fn wowlan_wakeup_requires_reconnect(
    reasons: &[Nl80211WowlanTrigger],
) -> bool {
    reasons.iter().any(|reason| {
        matches!(
            reason,
            Nl80211WowlanTrigger::GtkRekeyFailure
                | Nl80211WowlanTrigger::Disconnect
        )
    })
}

/// The error reported to callers when the AP rejects the current
/// credentials/PMKSA with a fatal disconnect reason.
pub(crate) fn fatal_disconnect_error(
    reason: Option<Ieee80211ReasonCode>,
) -> WifiError {
    match reason {
        Some(Ieee80211ReasonCode::PrevAuthNotValid) => WifiError::new(
            WifiErrorKind::WrongPassword,
            "AP rejected authentication (prev_auth_not_valid): the configured \
             password is wrong or the PMKSA is stale",
        ),
        Some(Ieee80211ReasonCode::Ieee8021xFailed) => WifiError::new(
            WifiErrorKind::AuthFailed,
            "AP rejected 802.1X authentication (ieee8021x_failed): check the \
             configured EAP credentials",
        ),
        _ => WifiError::new(
            WifiErrorKind::AuthFailed,
            "AP rejected authentication; check the configured credentials",
        ),
    }
}

/// Whether an AP-initiated disconnect is a fatal credential problem
/// (retry with the long authentication backoff) instead of a transient
/// link loss (short backoff).
///
/// Reason 2 (`PrevAuthNotValid`) is only fatal during a WPA2-PSK/FT-PSK
/// 4-way handshake, where it can mean the passphrase is wrong. Once the
/// link is established the same reason is how an AP reports an explicit
/// deauthentication or a restart, and the client must reconnect.
pub(crate) fn is_fatal_ap_disconnect(
    state: WifiState,
    reason: Option<Ieee80211ReasonCode>,
    psk_4way_in_progress: bool,
) -> bool {
    match reason {
        Some(Ieee80211ReasonCode::Ieee8021xFailed) => true,
        Some(Ieee80211ReasonCode::PrevAuthNotValid) => {
            state == WifiState::Authenticating && psk_4way_in_progress
        }
        _ => false,
    }
}

/// human-readable names for the Transition Disable KDE
/// bitmap bits (bit 0 = WPA3-Personal, 1 = SAE-PK, 2 = WPA3-Enterprise,
/// 3 = Enhanced Open).
pub(crate) fn fmt_transition_disable(bitmap: u8) -> String {
    let mut flags = Vec::new();
    if bitmap & 0x01 != 0 {
        flags.push("WPA3-Personal");
    }
    if bitmap & 0x02 != 0 {
        flags.push("SAE-PK");
    }
    if bitmap & 0x04 != 0 {
        flags.push("WPA3-Enterprise");
    }
    if bitmap & 0x08 != 0 {
        flags.push("Enhanced Open");
    }
    if flags.is_empty() {
        "none".to_string()
    } else {
        flags.join(", ")
    }
}
