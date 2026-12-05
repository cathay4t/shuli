// SPDX-License-Identifier: Apache-2.0

use netlink_packet_core::{NetlinkPayload, Nla};
#[cfg(feature = "enterprise")]
use shuli_core::eapol::EapolEapFrame;
use wl_nl80211::{
    Ieee80211ActionFrame, Ieee80211AkmSuite, Ieee80211AuthFrame,
    Ieee80211EapolFrame, Ieee80211EapolKeyFrame, Ieee80211Frame, Nl80211Attr,
    Nl80211AuthType, Nl80211Command, Nl80211Message, Nl80211UseMfp,
    Nl80211WowlanWakeup, ft_psk_ie_cipher, ft_sae_ext_key_ie_cipher,
    ft_sae_ie_cipher, owe_ie_cipher, rsne_set_ext_key_id, rsne_set_ocvc,
    sae_ext_key_ie_cipher, sae_ie_cipher, wpa2_ent_ie_cipher,
    wpa2_ent_sha256_ie_cipher, wpa2_psk_ie_cipher, wpa2_psk_sha256_ie_cipher,
};

use super::{
    ASSOC_COMEBACK_FALLBACK_MS, ASSOC_COMEBACK_MAX_RETRIES, AuthAction,
    AuthMethod, ErrorKind, FastReconnect, FourWayCompletion,
    Ieee80211ReasonCode, Ieee80211StatusCode, IfaceControl, MicAlg, MlmeMode,
    Nl80211Authenticate, Nl80211Event, Nl80211EventMsg, Nl80211Key,
    Nl80211KeyDefaultType, Nl80211RekeyOffload, OweAuth,
    RETRY_BACKOFF_INIT_SEC, SAE_SYNC_MAX, SecurityType, WifiError, WifiEvent,
    WifiIface, WifiState, association_result_applies, fatal_disconnect_error,
    fmt_transition_disable, is_fatal_disconnect_reason, owe,
    wowlan_wakeup_requires_reconnect,
};
#[cfg(feature = "enterprise")]
use super::{EapAction, EapPacket};
use crate::{
    ETH_ALEN, auth::is_temporary_reject_status,
    crypto::handshake4::FourWayState, nl80211::extract_rsn_from_ies,
};

/// `NL80211_ATTR_DISCONNECTED_BY_AP`: present on a `NL80211_CMD_DISCONNECT`
/// event when the AP initiated the disconnect. wl-nl80211 does not model
/// the flag yet, so it is read from the raw message.
const NL80211_ATTR_DISCONNECTED_BY_AP: u16 = 71;

/// Extra information carried by a connection-terminating raw event that
/// the typed [`Nl80211Event`] does not model: the reason code of an
/// unprotected deauth/disassoc frame (the `UNPROT_*` commands) and
/// whether the kernel reported the AP as the originator.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DisconnectInfo {
    /// Reason code parsed from the event's management frame; only set
    /// for the `UNPROT_*` commands, whose reason wl-nl80211 leaves
    /// unparsed.
    pub(crate) reason: Option<Ieee80211ReasonCode>,
    /// `Some(true)` for an AP-initiated disconnect, `Some(false)` for a
    /// locally generated one, `None` when the event does not say.
    /// Mirrors wpa_supplicant's `locally_generated`.
    pub(crate) from_ap: Option<bool>,
}

/// The reasons an AP uses when it dropped a station it considers stale
/// but would accept back, matching wpa_supplicant's
/// `disconnect_reason_recoverable()`: reason 4 (disassoc due to
/// inactivity), 6 (class-2 frame from a nonassociated STA) and 7
/// (class-3 frame from a nonassociated STA).
fn is_recoverable_disconnect_reason(
    reason: Option<Ieee80211ReasonCode>,
) -> bool {
    matches!(
        reason,
        Some(Ieee80211ReasonCode::DisassocDueToInactivity)
            | Some(Ieee80211ReasonCode::Class2FrameFromNonAuthSta)
            | Some(Ieee80211ReasonCode::Class3FrameFromNonAssocSta)
    )
}

/// Pick the one-shot retry path after a transient link loss, mirroring
/// wpa_supplicant's `wpa_supplicant_event_disassoc_finish()`:
///
/// * an AP-initiated disconnect with a recoverable reason retries the same BSS
///   directly ("Try to reconnect to the same BSS without a full scan to save
///   time for some common cases");
/// * every other transient disconnect - including a locally generated reason 4,
///   which mac80211 uses when the AP stops replying - starts a host scan right
///   away so a different BSS or configured SSID can be found.
fn classify_fast_reconnect(
    reason: Option<Ieee80211ReasonCode>,
    from_ap: Option<bool>,
    has_last_bss: bool,
) -> FastReconnect {
    if from_ap == Some(true)
        && has_last_bss
        && is_recoverable_disconnect_reason(reason)
    {
        FastReconnect::SameBss
    } else {
        FastReconnect::ScanNow
    }
}

/// The association comeback interval carried by the Timeout Interval
/// element of a (Re)Association Response (802.11-2020 §9.4.2.55).
///
/// Returns `None` when the element is absent, malformed, of a different
/// timeout type, or longer than the 60 000 TU bound wpa_supplicant
/// applies to this unprotected value.
fn assoc_comeback_delay(ies: Option<&[u8]>) -> Option<std::time::Duration> {
    const TIMEOUT_INTERVAL_EID: u8 = 56;
    const ASSOC_COMEBACK_TYPE: u8 = 3;
    const MAX_TIMEOUT_TU: u32 = 60_000;

    let mut pos = 0;
    let ies = ies?;
    while pos + 2 <= ies.len() {
        let eid = ies[pos];
        let len = ies[pos + 1] as usize;
        let body_start = pos + 2;
        let body_end = body_start + len;
        if body_end > ies.len() {
            break;
        }
        let body = &ies[body_start..body_end];
        if eid == TIMEOUT_INTERVAL_EID && body.len() >= 5 {
            let timeout_type = body[0];
            let timeout_tu =
                u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
            if timeout_type == ASSOC_COMEBACK_TYPE
                && timeout_tu <= MAX_TIMEOUT_TU
            {
                return Some(std::time::Duration::from_micros(
                    u64::from(timeout_tu) * 1024,
                ));
            }
        }
        pos = body_end;
    }
    None
}

/// Wait before retrying a BSS that temporarily rejected the association
/// (status 30 and the other transient statuses). Uses the AP's comeback
/// interval when it is usable, otherwise a short fallback long enough
/// for hostapd's default SA Query timeout.
fn assoc_transient_retry_delay(
    status: Ieee80211StatusCode,
    ies: Option<&[u8]>,
) -> std::time::Duration {
    if status == Ieee80211StatusCode::AssocRejectedTemporarily
        && let Some(delay) = assoc_comeback_delay(ies)
    {
        return delay;
    }
    std::time::Duration::from_millis(ASSOC_COMEBACK_FALLBACK_MS)
}

/// Whether the link was lost after a successful association/connect
/// response but before the 4-way handshake could complete. In that
/// window the AP can never start the handshake on the current kernel
/// association, so the disconnect must abort the attempt rather than be
/// mistaken for a delayed event of the previous connection.
fn association_lost_before_handshake(
    state: WifiState,
    assoc_done: bool,
) -> bool {
    state == WifiState::Authenticating && assoc_done
}

/// Whether a Message 1 that found an existing 4-way state belongs to an
/// AP-initiated PTK rekey of the live link.
///
/// An existing state alone is not enough: a Message 1 retransmitted
/// after our Message 2 failed to reach the AP (e.g. the control port was
/// momentarily disconnected) also finds the state of the *unfinished*
/// handshake. The installed PTK is the invariant that distinguishes a
/// live link from such a retransmission. Treating the recovery as a
/// rekey would skip [`WifiIface::cache_pmksa`] and leave the
/// successfully proved PMK out of the cache, forcing the next reconnect
/// through full SAE again.
fn is_ptk_rekey(fourway: Option<&FourWayState>) -> bool {
    fourway.is_some_and(|fw| fw.ptk_is_installed())
}

/// Whether handling `event` is authentication progress and should re-arm
/// the authentication timeout.
///
/// Scan notifications do not count: a PNO session armed before the link
/// was lost keeps delivering `SCHED_SCAN_RESULTS` every few seconds, and
/// resetting the timeout on those would mask a stalled handshake forever.
fn is_authentication_progress(event: &Nl80211Event) -> bool {
    matches!(
        event,
        Nl80211Event::Authenticated(_)
            | Nl80211Event::Associated(_)
            | Nl80211Event::ConnectResult(_)
            | Nl80211Event::Frame(Ieee80211Frame::Auth(_))
            | Nl80211Event::ControlPortFrame(_)
            | Nl80211Event::PortAuthorized
    )
}

/// Whether a key installation failed only because the kernel already
/// holds that key.
///
/// [`WifiIface::finish_fourway`] may retry a step whose await was
/// cancelled after the kernel had already applied the request; treating
/// `-EALREADY` / `-EEXIST` as success keeps the completion idempotent.
fn key_already_installed(e: &WifiError) -> bool {
    e.msg.contains("already in progress")
        || e.msg.contains("File exists")
        || e.msg.contains("-EALREADY")
        || e.msg.contains("-EEXIST")
}

/// Whether an AP-originated deauth/disassoc that arrived while a
/// PMKID-based association is in flight is the AP refusing the cached
/// PMKSA.
///
/// Some APs reject a (Re)Association Request that carries a PMKID by
/// deauthenticating the station with reason 9
/// (`STA_REQ_ASSOC_WITHOUT_AUTH`) instead of answering with a failure
/// status. wpa_supplicant's `sme_event_deauth()` drops the PMKSA cache
/// entry for the AP in that case so the next attempt runs a full SAE
/// exchange instead of fetching the same stale entry again. The same
/// conditions apply here: only a SAE-family association that has not
/// reached the 4-way handshake, and a frame the AP really sent, count -
/// a locally generated teardown or any other reason keeps its existing
/// handling.
fn pmksa_rejected_by_deauth(
    state: WifiState,
    security: SecurityType,
    pmksa_in_use: bool,
    fourway_started: bool,
    reason: Option<Ieee80211ReasonCode>,
    from_ap: Option<bool>,
) -> bool {
    state == WifiState::Authenticating
        && matches!(
            security,
            SecurityType::Sae
                | SecurityType::SaeExtKey
                | SecurityType::FtSae
                | SecurityType::FtSaeExtKey
        )
        && pmksa_in_use
        && !fourway_started
        && reason == Some(Ieee80211ReasonCode::StaReqAssocWithoutAuth)
        && from_ap == Some(true)
}

fn authentication_rejection_error(status: Ieee80211StatusCode) -> WifiError {
    WifiError::new(
        ErrorKind::AuthFailed,
        format!("authentication rejected by AP: status={status}"),
    )
}

fn association_rejection_error(status: Ieee80211StatusCode) -> WifiError {
    WifiError::new(
        ErrorKind::ConnectFailed,
        format!("association rejected by AP: status={status}"),
    )
}

impl WifiIface {
    /// Handle an association rejection. Transient statuses retry the
    /// same BSS instead of blacklisting it: an MFP SA Query answer
    /// (status 30) is not a failure of the AP or the credentials.
    /// Returns true when a same-BSS retry was scheduled.
    fn schedule_transient_assoc_retry(
        &mut self,
        status: Ieee80211StatusCode,
        ies: Option<&[u8]>,
    ) -> bool {
        if !is_temporary_reject_status(u16::from(status))
            || self.assoc_comeback_retries >= ASSOC_COMEBACK_MAX_RETRIES
        {
            return false;
        }
        let delay = assoc_transient_retry_delay(status, ies);
        self.assoc_comeback_retries += 1;
        self.assoc_comeback_delay = Some(delay);
        self.fast_reconnect = Some(FastReconnect::SameBss);
        self.roam.reset_cqm();
        self.state = WifiState::Failed;
        log::warn!(
            "ASSOCIATE temporarily rejected by BSS {:02x?} (status={status}); \
             retrying the same BSS in {:?} (attempt {}/{})",
            self.link.bss_info.bssid,
            delay,
            self.assoc_comeback_retries,
            ASSOC_COMEBACK_MAX_RETRIES
        );
        true
    }

    /// Extract [`DisconnectInfo`] from a raw event before
    /// [`Nl80211Event::parse`] consumes it.
    ///
    /// The origin follows wpa_supplicant's driver: a
    /// `NL80211_CMD_DISCONNECT` is AP-initiated when
    /// `NL80211_ATTR_DISCONNECTED_BY_AP` is present, and a
    /// deauth/disassoc management frame is locally generated when its
    /// source address is our own MAC.
    pub(crate) fn disconnect_info(
        &self,
        msg: &Nl80211EventMsg,
    ) -> DisconnectInfo {
        let NetlinkPayload::InnerMessage(raw) = &msg.payload else {
            return DisconnectInfo::default();
        };
        match Nl80211Command::from(raw.header.cmd) {
            Nl80211Command::Disconnect => {
                let Ok(genl) = raw.parse_into_genlmsg::<Nl80211Message>()
                else {
                    return DisconnectInfo::default();
                };
                let from_ap = genl.payload.attributes.iter().any(|attr| {
                    matches!(
                        attr,
                        Nl80211Attr::Other(nla)
                            if nla.kind()
                                == NL80211_ATTR_DISCONNECTED_BY_AP
                    )
                });
                DisconnectInfo {
                    reason: None,
                    from_ap: Some(from_ap),
                }
            }
            Nl80211Command::Deauthenticate
            | Nl80211Command::Disassociate
            | Nl80211Command::UnprotDeauthenticate
            | Nl80211Command::UnprotDisassociate => {
                let Ok(genl) = raw.parse_into_genlmsg::<Nl80211Message>()
                else {
                    return DisconnectInfo::default();
                };
                let Some(frame) = genl.payload.attributes.iter().find_map(
                    |attr| match attr {
                        Nl80211Attr::Frame(frame) => Some(frame.as_slice()),
                        _ => None,
                    },
                ) else {
                    return DisconnectInfo::default();
                };
                // 802.11 management header: SA at offset 10; deauth
                // and disassoc frames carry their reason code at
                // offset 24.
                let from_ap = (frame.len() >= 16)
                    .then(|| frame[10..16] != self.core.nl.mac);
                let reason = (frame.len() >= 26).then(|| {
                    Ieee80211ReasonCode::from(u16::from_le_bytes([
                        frame[24], frame[25],
                    ]))
                });
                DisconnectInfo { reason, from_ap }
            }
            _ => DisconnectInfo::default(),
        }
    }

    pub(crate) async fn handle_client_event(
        &mut self,
        event: Nl80211Event,
        info: DisconnectInfo,
    ) {
        match event {
            Nl80211Event::RekeyOffload(rekey) => {
                self.handle_rekey_offload_event(rekey.bssid, rekey.replay_ctr)
                    .await
            }
            event => self.handle_event(event, info).await,
        }
    }

    /// Dispatch one item from the interface event queue.
    ///
    /// Returns whether the event is authentication progress (an
    /// authentication/association/handshake event) and should therefore
    /// re-arm the per-attempt authentication timeout. Unrelated events -
    /// notably the `SCHED_SCAN_RESULTS` notifications of a PNO session
    /// that was armed before the link was lost - must not keep resetting
    /// that timeout, or a stalled handshake would never time out.
    pub(crate) async fn handle_wifi_event(&mut self, event: WifiEvent) -> bool {
        match event {
            WifiEvent::Kernel(raw_msg) => {
                let info = self.disconnect_info(&raw_msg);
                if let Ok(event) = Nl80211Event::parse(raw_msg) {
                    let auth_progress = is_authentication_progress(&event);
                    self.handle_client_event(event, info).await;
                    auth_progress
                } else {
                    false
                }
            }
            WifiEvent::Eapol(frame) => {
                self.handle_raw_eapol(frame).await;
                true
            }
            WifiEvent::Control(control) => {
                self.handle_control(control).await;
                false
            }
        }
    }

    async fn handle_control(&mut self, control: IfaceControl) {
        self.force_surface = true;
        log::debug!("handling interface control: {:?}", control.kind());
        match control {
            IfaceControl::UpdateNetworks {
                networks,
                revision,
                reply,
            } => {
                let result = self.update_networks(networks).await;
                if result.is_ok() {
                    self.config_revision = revision;
                }
                log::debug!("interface control update complete: {result:?}");
                let _ = reply.send(result);
            }
            IfaceControl::ArmWowlan { reply } => {
                let result = self.arm_wowlan().await;
                let _ = reply.send(result);
            }
            IfaceControl::DisarmWowlan { reply } => {
                let result = self.disarm_wowlan().await;
                let _ = reply.send(result);
            }
            IfaceControl::Shutdown { reply } => {
                self.shutdown_requested = true;
                self.shutdown().await;
                let _ = reply.send(());
            }
        }
    }

    /// Feed a raw PAE frame into the 4-way/EAP state machine.
    ///
    /// The socket sees every EAPOL frame on the interface, including
    /// our own transmissions; only frames from the AP we are currently
    /// working with belong to this attempt.
    pub(crate) async fn handle_raw_eapol(
        &mut self,
        frame: super::control_port::RawEapolFrame,
    ) {
        if frame.src != self.link.bss_info.bssid {
            log::trace!(
                "ignoring raw EAPOL from {:02x?} (expected BSSID {:02x?})",
                frame.src,
                self.link.bss_info.bssid
            );
            return;
        }
        if !matches!(
            self.state,
            WifiState::Authenticating
                | WifiState::ConnectedWithoutOffloadRekey
                | WifiState::ConnectedWithOffloadRekey
        ) {
            log::debug!(
                "ignoring raw EAPOL in state {:?} ({} bytes)",
                self.state,
                frame.payload.len()
            );
            return;
        }
        self.handle_control_port_frame(&frame.payload).await;
    }

    /// The driver completed a GTK rekey (typically while the host was
    /// suspended) and reports the replay counter it used. Keep the
    /// userspace 4-way state in sync so the next rekey is not rejected as
    /// a replay.
    pub(crate) async fn handle_rekey_offload_event(
        &mut self,
        bssid: [u8; crate::ETH_ALEN],
        replay_ctr: [u8; 8],
    ) {
        if bssid != self.link.bss_info.bssid {
            log::debug!(
                "rekey offload event for BSSID {:02x?} != connected {:02x?}; \
                 ignored",
                bssid,
                self.link.bss_info.bssid
            );
            return;
        }
        let Some(fw) = self.link.fourway.as_mut() else {
            log::debug!("rekey offload event without 4-way state; ignored");
            return;
        };
        fw.update_replay_counter(replay_ctr);
        log::info!("driver GTK rekey: replay counter updated");
    }

    pub(crate) async fn handle_event(
        &mut self,
        event: Nl80211Event,
        info: DisconnectInfo,
    ) {
        match event {
            Nl80211Event::Frame(Ieee80211Frame::Auth(auth)) => {
                self.handle_auth_frame(&auth).await;
            }
            Nl80211Event::Frame(Ieee80211Frame::Action(action)) => match action
            {
                Ieee80211ActionFrame::BtmRequest(frame) => {
                    self.handle_wnm_frame(&frame).await;
                }
                Ieee80211ActionFrame::NeighborReportResponse(frame) => {
                    self.handle_rrm_frame(&frame).await;
                }
                other => log::debug!(
                    "unhandled Action frame: category={} action={}",
                    other.category(),
                    other.action()
                ),
            },
            Nl80211Event::Frame(Ieee80211Frame::Other(frame)) => {
                log::debug!(
                    "unhandled management frame: {} bytes",
                    frame.raw.len()
                );
            }

            Nl80211Event::Authenticated(event) => {
                if self.caps.mlme == MlmeMode::FullMac {
                    log::debug!("AUTHENTICATE event ignored in FullMAC mode");
                    return;
                }
                // cfg80211 reports a kernel-side MLME timeout with
                // NL80211_ATTR_TIMED_OUT instead of a status/frame. It is
                // a transient failure, not an authentication success.
                if event.timed_out {
                    log::warn!("authentication timed out (kernel MLME)");
                    if self.roam.ft_roam.is_some() {
                        self.roam.ft_roam = None;
                    }
                    self.state = WifiState::Failed;
                    return;
                }
                let status = event.status;
                let frame = event.frame;
                if self.roam.ft_roam.is_some() {
                    // FT roam: the target AP's FT Authentication response
                    // (transaction 2).
                    let auth_bytes =
                        frame.as_ref().map(Ieee80211AuthFrame::to_bytes);
                    self.handle_ft_auth_response(
                        auth_bytes.as_deref().unwrap_or(&[]),
                    )
                    .await;
                } else if self.link.pmksa_in_use.is_some() {
                    // PMKSA caching: the open-system authentication
                    // already succeeded; associate with the cached PMKID in
                    // the RSNE. An AP without the matching PMKSA rejects
                    // the association, which triggers the full-auth
                    // fallback.
                    if status == Ieee80211StatusCode::Success {
                        self.associate_with_pmksa().await;
                    } else {
                        log::warn!(
                            "AUTHENTICATE failed (cached PMKSA): \
                             status={status}"
                        );
                        self.pmksa_fallback().await;
                    }
                } else if !matches!(
                    self.link.bss_info.security,
                    SecurityType::Sae | SecurityType::FtSae
                ) {
                    // Open-system auth (open + OWE): no frame, just
                    // a status.
                    if status == Ieee80211StatusCode::Success {
                        if self.link.bss_info.security == SecurityType::Owe {
                            // OWE: associate with DH element.
                            let owe_auth = OweAuth::new();
                            let dh_elem = owe_auth.build_dh_element();
                            self.auth.owe = Some(owe_auth);
                            log::info!(
                                "open-system AUTHENTICATE ok - sending OWE \
                                 ASSOCIATE"
                            );
                            let mut ie_buf = owe_ie_cipher(
                                self.link.bss_info.group_mgmt_cipher,
                            );
                            ie_buf.extend_from_slice(&dh_elem);
                            log::debug!("associate OWE IE: {ie_buf:02x?}");
                            if let Err(e) = self
                                .associate(
                                    ie_buf,
                                    Some(Nl80211UseMfp::Required),
                                )
                                .await
                            {
                                log::warn!("OWE ASSOCIATE failed: {e}");
                                self.state = WifiState::Failed;
                            }
                        } else if self.link.bss_info.security
                            == SecurityType::Wpa2Psk
                        {
                            // WPA2-PSK: associate with PSK RSNE. PMF is
                            // negotiated as optional (MFPC in the RSNE);
                            // when the AP supports it, request MFP - the
                            // kernel's ASSOCIATE command only takes
                            // REQUIRED or none.
                            log::info!(
                                "open-system AUTHENTICATE ok - sending \
                                 WPA2-PSK ASSOCIATE"
                            );
                            let mfp = self
                                .link
                                .bss_info
                                .ap_mfp_capable()
                                .then_some(Nl80211UseMfp::Required);
                            if let Err(e) = self
                                .associate(
                                    wpa2_psk_ie_cipher(
                                        self.link.bss_info.group_mgmt_cipher,
                                    ),
                                    mfp,
                                )
                                .await
                            {
                                log::warn!("ASSOCIATE failed: {e}");
                                self.state = WifiState::Failed;
                            }
                        } else if self.link.bss_info.security
                            == SecurityType::Wpa2PskSha256
                        {
                            // WPA2-PSK-SHA256 (AKM 6): same association
                            // shape as WPA2-PSK, different RSNE.
                            log::info!(
                                "open-system AUTHENTICATE ok - sending \
                                 WPA2-PSK-SHA256 ASSOCIATE"
                            );
                            let mfp = self
                                .link
                                .bss_info
                                .ap_mfp_capable()
                                .then_some(Nl80211UseMfp::Required);
                            if let Err(e) = self
                                .associate(
                                    wpa2_psk_sha256_ie_cipher(
                                        self.link.bss_info.group_mgmt_cipher,
                                    ),
                                    mfp,
                                )
                                .await
                            {
                                log::warn!("ASSOCIATE failed: {e}");
                                self.state = WifiState::Failed;
                            }
                        } else if self.link.bss_info.security
                            == SecurityType::Wpa2Ent
                        {
                            // WPA2-Enterprise (AKM 1): open-system
                            // auth, associate, then run EAP over the
                            // control port.
                            log::info!(
                                "open-system AUTHENTICATE ok - sending \
                                 WPA2-Enterprise ASSOCIATE"
                            );
                            let mfp = self
                                .link
                                .bss_info
                                .ap_mfp_capable()
                                .then_some(Nl80211UseMfp::Required);
                            if let Err(e) = self
                                .associate(
                                    wpa2_ent_ie_cipher(
                                        self.link.bss_info.group_mgmt_cipher,
                                    ),
                                    mfp,
                                )
                                .await
                            {
                                log::warn!("ASSOCIATE failed: {e}");
                                self.state = WifiState::Failed;
                            }
                        } else if self.link.bss_info.security
                            == SecurityType::Wpa2EntSha256
                        {
                            log::info!(
                                "open-system AUTHENTICATE ok - sending \
                                 WPA3-Enterprise ASSOCIATE"
                            );
                            // WPA3-Enterprise baseline: PMF is
                            // mandatory for the SHA-256 AKM.
                            let mfp = Some(Nl80211UseMfp::Required);
                            if let Err(e) = self
                                .associate(
                                    wpa2_ent_sha256_ie_cipher(
                                        self.link.bss_info.group_mgmt_cipher,
                                    ),
                                    mfp,
                                )
                                .await
                            {
                                log::warn!("ASSOCIATE failed: {e}");
                                self.state = WifiState::Failed;
                            }
                        } else if self.link.bss_info.security
                            == SecurityType::FtPsk
                        {
                            // FT-PSK: open-system auth, then associate
                            // with the FT-PSK RSNE and the MDIE.
                            log::info!(
                                "open-system AUTHENTICATE ok - sending FT-PSK \
                                 ASSOCIATE"
                            );
                            let mut ies = ft_psk_ie_cipher(
                                None,
                                self.link.bss_info.group_mgmt_cipher,
                            );
                            if let Err(e) = self.append_ft_mdie(&mut ies) {
                                log::warn!("FT-PSK ASSOCIATE failed: {e}");
                                self.state = WifiState::Failed;
                                return;
                            }
                            let mfp = self
                                .link
                                .bss_info
                                .ap_mfp_capable()
                                .then_some(Nl80211UseMfp::Required);
                            if let Err(e) = self.associate(ies, mfp).await {
                                log::warn!("FT-PSK ASSOCIATE failed: {e}");
                                self.state = WifiState::Failed;
                            }
                        } else {
                            // Plain open: associate without DH.
                            log::info!(
                                "open-system AUTHENTICATE ok - sending \
                                 ASSOCIATE"
                            );
                            if let Err(e) =
                                self.associate(Vec::new(), None).await
                            {
                                log::warn!("ASSOCIATE failed: {e}");
                                self.state = WifiState::Failed;
                            }
                        }
                    } else {
                        log::warn!(
                            "open-system AUTHENTICATE failed: status={status}"
                        );
                        self.fail_rejected_connection(
                            authentication_rejection_error(status),
                        );
                    }
                } else if let Some(auth) = frame {
                    // SAE: the auth frame carries the AP's commit
                    // (transaction 1) or confirm (transaction 2),
                    // already parsed by wl-nl80211.
                    self.handle_auth_frame(&auth).await;
                } else if status != Ieee80211StatusCode::Success {
                    log::warn!("AUTHENTICATE failed: status={status}");
                    let err = if status == Ieee80211StatusCode::ChallengeFail {
                        WifiError::new(
                            ErrorKind::WrongPassword,
                            "wrong password (SAE confirm rejected by AP)",
                        )
                    } else {
                        WifiError::new(
                            ErrorKind::AuthFailed,
                            format!(
                                "SAE authentication failed: status={status}"
                            ),
                        )
                    };
                    self.fail_auth(err);
                } else {
                    log::debug!("AUTHENTICATE event without frame (status=0)");
                }
            }

            Nl80211Event::Associated(event) => {
                if self.caps.mlme == MlmeMode::FullMac {
                    log::debug!("ASSOCIATE event ignored in FullMAC mode");
                    return;
                }
                if !association_result_applies(self.state) {
                    log::debug!(
                        "stale ASSOCIATE result in state {:?}; ignored",
                        self.state
                    );
                    return;
                }
                // cfg80211 reports a kernel-side MLME timeout with
                // NL80211_ATTR_TIMED_OUT instead of an association
                // response. Never mistake it for a successful
                // association and wait for a 4-way handshake that can
                // never start.
                if event.timed_out {
                    log::warn!("association timed out (kernel MLME)");
                    self.link.assoc_done = false;
                    // A previous status-30 comeback no longer applies:
                    // the retry already ran and the AP did not answer.
                    self.assoc_comeback_delay = None;
                    self.assoc_comeback_retries = 0;
                    self.state = WifiState::Failed;
                    return;
                }
                let status = event.status;
                let ies = event.ies;
                if self.roam.ft_roam.is_some() {
                    // FT roam: (Re)Association Response from the target
                    // AP - validate the FTIE MIC and install the keys.
                    // On failure the old AP is already disconnected
                    // (CMD_AUTHENTICATE did that), so the retry loop
                    // reconnects.
                    if status == Ieee80211StatusCode::Success {
                        if let Err(e) = self
                            .handle_ft_assoc_response(
                                ies.as_deref().unwrap_or(&[]),
                            )
                            .await
                        {
                            log::warn!("FT roam aborted: {e}; reconnecting");
                            self.state = WifiState::Failed;
                        }
                    } else {
                        log::warn!(
                            "FT REASSOCIATE rejected: status={status}; \
                             reconnecting"
                        );
                        self.roam.ft_roam = None;
                        self.fail_rejected_connection(
                            association_rejection_error(status),
                        );
                        self.link.pending_connect_failures = self
                            .link
                            .pending_connect_failures
                            .saturating_add(1);
                    }
                } else if status == Ieee80211StatusCode::Success {
                    self.handle_association_success(ies.as_deref()).await;
                } else if self
                    .schedule_transient_assoc_retry(status, ies.as_deref())
                {
                    // A temporary rejection (e.g. status 30 while the AP
                    // runs its MFP SA Query) is not caused by the cached
                    // PMKID: keep the PMKSA and retry the same BSS after
                    // the comeback interval. Suppress the trailing CONNECT
                    // duplicate of this response so it cannot tear down the
                    // retry.
                    self.link.pending_connect_failures =
                        self.link.pending_connect_failures.saturating_add(1);
                } else if self.link.pmksa_in_use.is_some() {
                    // The AP rejected the association with the cached
                    // PMKID (no matching PMKSA on the AP side): fall back
                    // to full authentication right away.
                    log::warn!(
                        "ASSOCIATE with cached PMKID failed: status={status} \
                         - retrying with full authentication"
                    );
                    self.pmksa_fallback().await;
                    // The kernel reports every association response twice
                    // - this `ASSOCIATE` event and the trailing `CONNECT`
                    // result: suppress the latter so it cannot tear down
                    // the full-authentication attempt started above.
                    self.link.pending_connect_failures =
                        self.link.pending_connect_failures.saturating_add(1);
                } else {
                    log::warn!("ASSOCIATE failed: status={status}");
                    self.fail_rejected_connection(association_rejection_error(
                        status,
                    ));
                    // cfg80211 repeats every association response as a
                    // trailing CONNECT result. The error above already
                    // belongs to that association attempt.
                    self.link.pending_connect_failures =
                        self.link.pending_connect_failures.saturating_add(1);
                }
            }

            Nl80211Event::ConnectResult(event) => {
                let status = event.status;
                // The kernel sends a CONNECT result for every association
                // response, right after the `ASSOCIATE` event (and for an
                // association timeout, without one). Consume one pending
                // duplicate marker here so it can never leak into a later
                // attempt.
                let stale = if self.link.pending_connect_failures > 0 {
                    self.link.pending_connect_failures -= 1;
                    true
                } else {
                    false
                };
                if self.caps.mlme == MlmeMode::FullMac {
                    if status == Ieee80211StatusCode::Success {
                        if !association_result_applies(self.state) {
                            log::debug!(
                                "stale CONNECT result in state {:?}; ignored",
                                self.state
                            );
                            return;
                        }
                        // The driver may rewrite the association request
                        // IEs; use the actual RSNE in the 4-way Message 2.
                        if let Some(req_ie) = event.req_ie.as_deref()
                            && let Some(rsne) = extract_rsn_from_ies(req_ie)
                        {
                            if !self.link.assoc_wpa_ie.is_empty()
                                && self.link.assoc_wpa_ie != rsne
                            {
                                log::debug!(
                                    "driver rewrote the RSNE in the CONNECT \
                                     request; using the reported element for \
                                     the 4-way handshake"
                                );
                            }
                            self.link.assoc_wpa_ie = rsne;
                        }
                        self.handle_association_success(
                            event.resp_ie.as_deref(),
                        )
                        .await;
                    } else if stale {
                        log::debug!(
                            "stale CONNECT failure (status={status}) ignored"
                        );
                    } else if self.schedule_transient_assoc_retry(
                        status,
                        event.resp_ie.as_deref(),
                    ) {
                        // A temporary rejection is not a stale PMKSA:
                        // keep it and retry the same BSS. This is a
                        // firmware/driver denial, so no duplicate CONNECT
                        // result follows.
                    } else if self.link.pmksa_in_use.is_some() {
                        log::warn!(
                            "CONNECT with cached PMKID failed: \
                             status={status}; retrying with full \
                             authentication"
                        );
                        self.pmksa_fallback().await;
                    } else {
                        log::warn!("CONNECT failed: status={status}");
                        self.fail_rejected_connection(
                            association_rejection_error(status),
                        );
                    }
                } else if status == Ieee80211StatusCode::Success {
                    log::debug!(
                        "CONNECT event (associated); awaiting 4-way handshake"
                    );
                } else if stale {
                    // The `ASSOCIATE` failure was already handled by
                    // continuing the attempt (PMKSA fallback); acting on
                    // this duplicate would tear down the recovery attempt
                    // it started.
                    log::debug!(
                        "stale CONNECT failure (status={status}) for an \
                         already-handled association response; ignored"
                    );
                } else if self.schedule_transient_assoc_retry(
                    status,
                    event.resp_ie.as_deref(),
                ) {
                    // A same-BSS retry is scheduled.
                } else {
                    log::warn!("CONNECT failed: status={status}");
                    self.fail_rejected_connection(association_rejection_error(
                        status,
                    ));
                }
            }

            Nl80211Event::ControlPortFrame(frame) => match frame {
                #[cfg(feature = "enterprise")]
                Ieee80211EapolFrame::Eap(eap) => {
                    self.handle_eap_frame(&eap.payload).await;
                }
                #[cfg(not(feature = "enterprise"))]
                Ieee80211EapolFrame::Eap(_) => {
                    log::debug!(
                        "ignoring EAPOL-EAP frame without the enterprise \
                         feature"
                    );
                }
                Ieee80211EapolFrame::Key(key) => {
                    self.handle_control_port_frame(&key.raw).await;
                }
                _ => {
                    log::debug!("unparseable control port frame");
                }
            },

            Nl80211Event::PortAuthorized => {
                if self.caps.mlme == MlmeMode::FullMac {
                    // Firmware 4-way offload is not enabled in this
                    // implementation; a userspace handshake marks the
                    // connection ready itself via SET_STATION.
                    log::debug!(
                        "PORT_AUTHORIZED ignored in FullMac mode (offload not \
                         requested)"
                    );
                    return;
                }
                if port_authorized_applies(self.state) {
                    log::info!("PORT_AUTHORIZED - connection ready");
                    self.fast_reconnect = None;
                    self.scan.scan_retry_interval = RETRY_BACKOFF_INIT_SEC;
                    self.state = WifiState::ConnectedWithoutOffloadRekey;
                    self.arm_wowlan_if_enabled().await;
                } else {
                    log::debug!(
                        "stale PORT_AUTHORIZED in state {:?}; ignored",
                        self.state
                    );
                }
            }

            Nl80211Event::WowlanWakeup(reasons) => {
                self.handle_wowlan_wakeup(reasons).await;
            }

            Nl80211Event::CqmRssi(cqm) => {
                self.handle_cqm_rssi(cqm).await;
            }

            Nl80211Event::Disconnect(reason) => {
                // During an FT roam this is the expected side effect of
                // CMD_AUTHENTICATE disconnecting the old AP - the roam
                // continues; acting on it would tear the roam down.
                if self.roam.ft_roam.is_some() {
                    log::debug!("DISCONNECT during FT roam ignored (expected)");
                } else if matches!(
                    self.state,
                    WifiState::ConnectedWithoutOffloadRekey
                        | WifiState::ConnectedWithOffloadRekey
                ) || (self.state == WifiState::Authenticating
                    && (self.is_psk_4way_in_progress() || self.link.assoc_done))
                    || (self.state == WifiState::Scanning
                        && self.roam.pre_roam_state.is_some())
                {
                    // cfg80211-style drivers (e.g. brcmfmac) report the
                    // AP-initiated disconnect through CMD_DISCONNECT
                    // with the same IEEE 802.11 reason code; classify
                    // it like the deauth/disassoc events.
                    self.handle_ap_disconnect(Some(reason), info.from_ap).await;
                } else {
                    // The kernel can trail a CMD_DISCONNECT behind the
                    // deauth/disassoc event (or a previous disconnect)
                    // by seconds; acting on a stale one would tear down
                    // the reconnection already in flight - and would
                    // downgrade a fatal backoff back to a short one.
                    log::debug!(
                        "stale DISCONNECT (reason={reason}) in state {:?}; \
                         ignored",
                        self.state
                    );
                }
            }

            // AP-initiated deauth/disassoc with the IEEE 802.11
            // reason code parsed out of the management frame by
            // wl-nl80211. The reason tells a fatal credential problem
            // (retry with the long authentication backoff) apart from a
            // transient disconnect (short backoff).
            Nl80211Event::Deauthenticated(reason) => {
                self.handle_ap_disconnect(Some(reason), info.from_ap).await;
            }
            Nl80211Event::Disassociated(reason) => {
                self.handle_ap_disconnect(Some(reason), info.from_ap).await;
            }

            Nl80211Event::ScanStart | Nl80211Event::NewScanResults => {
                if self.roam.roam_scan {
                    log::trace!("scan event: {event:?}");
                } else {
                    log::debug!("scan event: {event:?}");
                }
            }
            Nl80211Event::ExternalAuth(_) => {
                log::debug!("EXTERNAL_AUTH event (unsupported in this mode)");
            }
            Nl80211Event::Unknown(message) => {
                let cmd = message.cmd;
                if cmd == Nl80211Command::SchedScanStopped
                    && self.scan.sched_scan_stop_pending
                {
                    // Consume the echo of our own stop request when it
                    // lands outside SchedScanWait (e.g. while
                    // authenticating).
                    self.scan.sched_scan_stop_pending = false;
                } else if cmd == Nl80211Command::Roam {
                    if self.caps.mlme == MlmeMode::FullMac {
                        // Firmware roaming is not driven or tracked by
                        // shuli yet. Rebuild the link instead of letting
                        // userspace keep keys/BSSID state for the old AP.
                        log::warn!(
                            "firmware ROAM event; reconnecting to resync \
                             userspace state"
                        );
                        self.mark_link_lost(FastReconnect::ScanNow).await;
                    } else {
                        log::debug!("ROAM event ignored in SoftMAC mode");
                    }
                } else if matches!(
                    cmd,
                    Nl80211Command::Deauthenticate
                        | Nl80211Command::Disassociate
                ) {
                    // Fallback: the kernel did not deliver a parseable
                    // management frame, so no reason code is available.
                    // Treat it like any transient AP disconnect.
                    self.handle_ap_disconnect(None, info.from_ap).await;
                } else if matches!(
                    cmd,
                    Nl80211Command::UnprotDeauthenticate
                        | Nl80211Command::UnprotDisassociate
                ) {
                    // Unprotected deauth/disassoc frames carry their
                    // reason code only in the raw frame (wl-nl80211
                    // does not model these commands). wpa_supplicant
                    // only runs an SA Query for them on PMF
                    // associations; shuli has no SA Query originator,
                    // so treat the frame like a normal AP disconnect -
                    // with the parsed reason, which keeps the same-BSS
                    // fast path intact.
                    self.handle_ap_disconnect(info.reason, info.from_ap).await;
                } else if cmd == Nl80211Command::DelStation {
                    // Station-entry removal: mac80211 reports this
                    // alongside the deauth/disassoc event that carries
                    // the reason, and wpa_supplicant ignores it in
                    // station mode (`nl80211_del_station_event()`).
                    // Acting on it here would preempt the same-BSS
                    // fast path of the following event.
                    log::debug!(
                        "DEL_STATION event ignored (no reason attached)"
                    );
                } else {
                    log::debug!("event: {message:?}");
                }
            }
            // `Nl80211Event` is #[non_exhaustive]; keep future variants
            // from silently wedging the state machine.
            _ => {
                log::debug!("unhandled nl80211 event: {event:?}");
            }
        }
    }

    /// Common association-success path for both the userspace-SME
    /// `ASSOCIATE` event and the FullMAC `CONNECT` result.
    pub(crate) async fn handle_association_success(
        &mut self,
        ies: Option<&[u8]>,
    ) {
        // From here on the attempt is committed to this association: a
        // disconnect now means the 4-way handshake can never complete.
        self.link.assoc_done = true;
        if self.link.bss_info.security == SecurityType::Open {
            log::info!("ASSOCIATED - open network, connection established");
            self.fast_reconnect = None;
            self.scan.scan_retry_interval = RETRY_BACKOFF_INIT_SEC;
            self.state = WifiState::ConnectedWithoutOffloadRekey;
            self.arm_wowlan_if_enabled().await;
        } else if self.link.bss_info.security == SecurityType::Owe {
            if self.process_owe_assoc_response(ies) {
                log::info!(
                    "ASSOCIATED - OWE PMK derived, waiting for 4-way handshake"
                );
            } else {
                self.state = WifiState::Failed;
            }
        } else if self.link.bss_info.security.is_ft() {
            // Initial association with an FT AKM: record the mobility
            // domain and R0/R1 key holders from the response IEs and
            // derive the FT key hierarchy; the 4-way handshake that
            // follows runs with the PMK-R1-derived PTK.
            if let Err(e) = self.setup_ft_context(ies.unwrap_or(&[])).await {
                log::warn!("FT setup failed: {e}");
                self.state = WifiState::Failed;
            } else {
                log::info!("ASSOCIATED (FT) - waiting for 4-way handshake");
            }
        } else if self.link.pmksa_in_use.is_some() {
            log::info!(
                "ASSOCIATED with cached PMKID - the AP accepted the PMKSA; \
                 awaiting 4-way handshake"
            );
        } else {
            log::info!("ASSOCIATED - waiting for 4-way handshake");
        }

        // Answer a Message 1 that raced ahead of this event only now:
        // the association result has reached userspace (so the nl80211
        // control port is connected) and any FT/OWE context is ready.
        if self.state == WifiState::Authenticating
            && let Some(frame) = self.link.pending_msg1.take()
        {
            log::debug!("processing the buffered 4-way Message 1");
            self.handle_control_port_frame(&frame).await;
        }
    }

    /// An AP-initiated disconnect (deauth/disassoc, protected or not)
    /// during a connection attempt or while connected: clean up the
    /// kernel connection state and schedule a reconnect.
    ///
    /// Reason codes 2 (`PrevAuthNotValid`) and 23 (`Ieee8021xFailed`)
    /// mean the AP no longer accepts the current credentials/PMKSA -
    /// retrying soon is futile, so the client backs off for the long
    /// authentication-retry interval (`FailedAuthentication`). Every
    /// other reason is transient (`Failed`, short backoff). `None`
    /// means no reason was available (missing frame); treat it as
    /// transient.
    /// A transient disconnect of an established link arms the one-shot
    /// fast recovery: mirroring wpa_supplicant, an AP-generated
    /// recoverable reason (4/6/7) re-authenticates to the same BSS
    /// directly, everything else scans immediately so an alternative
    /// BSS or configured SSID can be found.
    pub(crate) async fn handle_ap_disconnect(
        &mut self,
        reason: Option<Ieee80211ReasonCode>,
        from_ap: Option<bool>,
    ) {
        // During an FT roam these events are the expected consequence of
        // CMD_AUTHENTICATE disconnecting the old AP - let the roam
        // continue. While connected, classify credential failures. An
        // initial WPA2-PSK handshake also counts as a credential
        // failure: the passphrase is only verified by that handshake,
        // so an AP disconnect there means the configured key is wrong.
        // A disconnect during a roam scan means the link the scan was
        // meant to preserve is gone: abandon the roam and recover.
        // Stale events in every other state are ignored: the kernel
        // delivers the same disconnect as several events with a long
        // delay between them, and acting on a stale one would tear down
        // the reconnection already in flight.
        if self.roam.ft_roam.is_some() {
            log::debug!("AP disconnect during FT roam ignored (expected)");
        } else if matches!(
            self.state,
            WifiState::ConnectedWithoutOffloadRekey
                | WifiState::ConnectedWithOffloadRekey
        ) {
            let fatal = is_fatal_disconnect_reason(reason);
            let backoff = if fatal {
                " with long authentication backoff"
            } else {
                ""
            };
            if from_ap == Some(false) {
                // mac80211 generates the teardown locally when the
                // driver or firmware reported the connection lost
                // (e.g. the mt7925 firmware's beacon-loss event ->
                // `ieee80211_connection_loss()`); the AP sent no frame.
                // The reason code is a local placeholder - reason 4 in
                // particular does NOT mean the AP kicked an inactive
                // station - so name the origin to keep triage honest.
                log::warn!(
                    "connection lost locally (driver/firmware, \
                     reason={reason:?}); retrying{backoff}"
                );
            } else {
                log::warn!(
                    "AP disconnect (reason={reason:?}, from_ap={from_ap:?}); \
                     retrying{backoff}"
                );
            }
            // For a socket-owned connection the kernel keeps its
            // connection state (wdev->connected) until userspace cleans
            // up, and rejects the next ASSOCIATE with -EALREADY
            // otherwise. wpa_supplicant sends CMD_DEAUTHENTICATE here;
            // CMD_DISCONNECT clears the same state.
            if fatal {
                if let Err(e) = self.core.nl.disconnect().await {
                    log::debug!("disconnect cleanup failed: {e}");
                }
                self.fail_auth(fatal_disconnect_error(reason));
            } else {
                let has_last_bss = self.link.bss_info.bssid != [0; ETH_ALEN]
                    && self.link.bss_info.freq_mhz != 0
                    && !self.bssid_ignore.is_ignored(&self.link.bss_info.bssid);
                let fast =
                    classify_fast_reconnect(reason, from_ap, has_last_bss);
                self.mark_link_lost(fast).await;
            }
        } else if self.state == WifiState::Scanning
            && self.roam.pre_roam_state.is_some()
        {
            // The AP dropped us while a roam scan was in flight: the
            // connection the scan was meant to preserve is gone, so
            // abandon the roam and recover like any other lost link -
            // the retry path scans for a replacement BSS or SSID.
            log::warn!(
                "AP disconnect during a roam scan (reason={reason:?}); \
                 reconnecting"
            );
            self.roam.roam_scan = false;
            self.roam.pre_roam_state = None;
            self.roam.roam_target = None;
            self.mark_link_lost(FastReconnect::ScanNow).await;
        } else if could_be_psk_mismatch(
            self.state,
            self.link.bss_info.security,
            self.link.pmksa_in_use.is_some(),
            self.link.fourway.is_some(),
            from_ap,
        ) {
            // wpa_supplicant's `could_be_psk_mismatch()` treats an AP
            // disconnect during the initial PSK 4-way handshake as a
            // wrong passphrase. Surface it as `WrongPassword` instead of
            // silently retrying on the short backoff.
            log::warn!(
                "AP disconnect during WPA2-PSK/FT-PSK 4-way handshake \
                 (reason={reason:?}); treating as wrong password"
            );
            if let Err(e) = self.core.nl.disconnect().await {
                log::debug!("disconnect cleanup failed: {e}");
            }
            self.fail_auth(WifiError::wrong_password(&self.link.network.ssid));
        } else if pmksa_rejected_by_deauth(
            self.state,
            self.link.bss_info.security,
            self.link.pmksa_in_use.is_some(),
            self.link.fourway.is_some(),
            reason,
            from_ap,
        ) {
            // wpa_supplicant's `sme_event_deauth()`: some APs reject a
            // (Re)Association Request that carries a PMKID by
            // deauthenticating with reason 9 instead of answering with a
            // failure status. Drop the stale entry and retry with full
            // authentication now, instead of waiting out the attempt
            // timeout and fetching the same PMKID again.
            log::warn!(
                "PMKSA caching attempt rejected with deauthentication \
                 (reason={reason:?}); dropping the cached PMKSA and falling \
                 back to full authentication"
            );
            self.pmksa_fallback().await;
        } else if association_lost_before_handshake(
            self.state,
            self.link.assoc_done,
        ) {
            // The AP tore down the association after its success response
            // but before the 4-way handshake completed. No handshake
            // message will arrive for this kernel association, so waiting
            // for the authentication timeout only delays the recovery -
            // and unrelated events (e.g. PNO results) could postpone it
            // forever. Treat it as transient, like wpa_supplicant's
            // `wpa_supplicant_event_disassoc_finish()`, and reconnect.
            log::warn!(
                "AP disconnected after association before the 4-way handshake \
                 (reason={reason:?}); reconnecting"
            );
            self.mark_link_lost(FastReconnect::ScanNow).await;
        } else {
            log::debug!(
                "stale AP disconnect (reason={reason:?}) in state {:?}; \
                 ignored",
                self.state
            );
        }
    }

    /// Clean up the kernel connection state, then enter the retry path
    /// with a one-shot fast reconnect action.
    pub(crate) async fn mark_link_lost(&mut self, fast: FastReconnect) {
        // The connection is gone: disarm a pending one-shot
        // post-connect scan so the next connection arms a fresh one.
        self.disarm_post_connect_scan();
        self.roam.reset_cqm();
        self.link.assoc_done = false;
        self.link.pending_fourway = None;
        // For a socket-owned connection the kernel keeps its connection
        // state (wdev->connected) until userspace cleans up, and rejects
        // the next ASSOCIATE with -EALREADY otherwise. wpa_supplicant
        // sends CMD_DEAUTHENTICATE here; CMD_DISCONNECT clears the same
        // state.
        if let Err(e) = self.core.nl.disconnect().await {
            log::debug!("disconnect cleanup failed: {e}");
        }
        self.fast_reconnect = Some(fast);
        self.state = WifiState::Failed;
    }

    /// Whether the current connection attempt is an initial WPA2-PSK /
    /// FT-PSK 4-way handshake (i.e. the passphrase is verified by the
    /// handshake, not by an earlier SAE/PMKSA exchange).
    pub(crate) fn is_psk_4way_in_progress(&self) -> bool {
        self.link.fourway.is_some()
            && self.link.pmksa_in_use.is_none()
            && matches!(
                self.link.bss_info.security,
                SecurityType::Wpa2Psk
                    | SecurityType::Wpa2PskSha256
                    | SecurityType::FtPsk
            )
    }

    /// the device woke the host while it was suspended. Clear the
    /// per-suspend triggers; when the wake means the connection is no
    /// longer trustworthy (GTK rekey failure / disconnect) tear it down
    /// so the retry loop rebuilds it, otherwise re-arm the triggers so
    /// the next suspend is covered.
    pub(crate) async fn handle_wowlan_wakeup(
        &mut self,
        reasons: Vec<Nl80211WowlanWakeup>,
    ) {
        if reasons.is_empty() {
            log::debug!("WoWLAN wake event without reasons");
        } else {
            log::warn!("WoWLAN wake: {reasons:?}");
        }

        // Triggers stay armed while connected; clear them after a wake
        // so they cannot fire again before the next connection (which
        // re-arms when `wowlan: true`) or the next suspend on a wake
        // that kept the connection.
        if self.wowlan.armed
            && let Err(e) = self.disarm_wowlan().await
        {
            log::warn!("clear WoWLAN triggers after wake failed: {e}");
        }

        if !matches!(
            self.state,
            WifiState::ConnectedWithoutOffloadRekey
                | WifiState::ConnectedWithOffloadRekey
        ) {
            log::debug!("stale WoWLAN wake in state {:?}; ignored", self.state);
            return;
        }

        if wowlan_wakeup_requires_reconnect(&reasons) {
            log::warn!("WoWLAN wake invalidated the connection; reconnecting");
            self.mark_link_lost(FastReconnect::ScanNow).await;
        } else {
            // The wake (magic packet, packet pattern, rfkill, ...) kept
            // the association valid: re-arm the triggers so the next
            // suspend is covered again.
            self.arm_wowlan_if_enabled().await;
        }
    }

    /// arm WoWLAN when the connected network opted in
    /// (`NetworkConfig::wowlan`). WoWLAN is off by default; this keeps
    /// the feature opt-in per network.
    pub(crate) async fn arm_wowlan_if_enabled(&mut self) {
        if self.link.network.wowlan {
            let _ = self.arm_wowlan().await;
        }
    }

    /// Feed an 802.11 management frame (or the auth frame embedded in an
    /// AUTHENTICATE event) into the active auth method.
    pub(crate) async fn handle_auth_frame(
        &mut self,
        auth: &Ieee80211AuthFrame,
    ) {
        let Some(sae) = auth.sae() else {
            log::debug!("received non-SAE auth frame");
            return;
        };
        // Only frames from the AP we are authenticating with belong to
        // this exchange. On a shared medium (and in the wild: two STAs
        // of neighbouring APs hear each other) the SAE frames of a
        // parallel exchange would otherwise corrupt ours - e.g. the
        // peer's confirm fails its own send-confirm check and the
        // handshake aborts. wpa_supplicant filters the same way.
        if sae.bssid != self.link.bss_info.bssid {
            log::debug!(
                "ignoring auth frame from {:02x?} (expecting {:02x?})",
                sae.sa,
                self.link.bss_info.bssid
            );
            return;
        }
        let auth_seq = sae.transaction;
        let status_code = u16::from(sae.status_code);
        log::debug!("auth frame: seq={auth_seq}, status={status_code}");

        let action = match self.auth.method.as_mut() {
            Some(auth) => {
                match auth.process_frame(auth_seq, status_code, sae.body()) {
                    Ok(action) => action,
                    Err(e) => {
                        // SAE crypto failure (wrong password / confirm
                        // mismatch): use the long retry backoff.
                        log::warn!("{e}");
                        self.fail_auth(e);
                        return;
                    }
                }
            }
            None => {
                log::warn!("auth frame before auth was started");
                return;
            }
        };

        match action {
            AuthAction::Continue => {}
            AuthAction::SendConfirm(confirm) => {
                // auth_data = trans(2 LE=2) || status(2 LE=0)
                //             || send_confirm(2 LE=1) || confirm_hash(32)
                let mut auth_data = Vec::with_capacity(6 + confirm.len());
                auth_data.extend_from_slice(&2u16.to_le_bytes());
                auth_data.extend_from_slice(&0u16.to_le_bytes());
                auth_data.extend_from_slice(&1u16.to_le_bytes());
                auth_data.extend_from_slice(&confirm);

                // The SAE exchange moved to the Confirmed state: restart
                // the Sync counter for the confirm's own retransmissions.
                self.auth.sae_sync = 0;
                self.send_sae_confirm(auth_data).await;
            }
            AuthAction::SendCommitWithToken(token) => {
                // the AP demanded an anti-clogging token - re-send
                // the commit (fresh scalar/element) with the token.
                let auth_data = match self.auth.method.as_mut() {
                    Some(auth) => match auth.commit_with_token(&token) {
                        Ok(data) => data,
                        Err(e) => {
                            log::warn!("SAE token commit failed: {e}");
                            self.fail_auth(e);
                            return;
                        }
                    },
                    None => {
                        log::warn!("no SAE auth for token retry");
                        return;
                    }
                };
                self.auth.sae_sync = 0;
                self.send_sae_commit(auth_data).await;
            }
            AuthAction::RetryWithHnp => {
                // the AP rejected the H2E commit; restart the
                // exchange with hunting-and-pecking.
                self.restart_sae_with_hnp().await;
            }
            AuthAction::RetryTemporarily => {
                // 802.11-2020 §12.4.8.6.4 (Committed state): a nonzero
                // status is silently discarded and the t0
                // (retransmission) timer set - the Authenticating wait
                // loop re-sends the same commit on expiry and
                // increments the Sync counter. Only once Sync is
                // exhausted does the protocol instance give up (Del),
                // which the retry loop turns into a short-backoff
                // reconnect.
                if self.auth.sae_sync < SAE_SYNC_MAX {
                    log::debug!(
                        "SAE commit temporarily rejected; waiting for the \
                         retransmission timer"
                    );
                } else {
                    log::warn!(
                        "SAE commit temporarily rejected {} times; giving up, \
                         will reconnect",
                        self.auth.sae_sync
                    );
                    self.state = WifiState::Failed;
                }
            }
            AuthAction::Complete => {
                log::info!("SAE completed - sending ASSOCIATE");
                self.auth.sae_confirm_sent = false;
                self.auth.sae_confirm_auth_data.clear();
                let rsne = match self.link.bss_info.security {
                    SecurityType::FtSae => ft_sae_ie_cipher(
                        None,
                        self.link.bss_info.group_mgmt_cipher,
                    ),
                    SecurityType::FtSaeExtKey => ft_sae_ext_key_ie_cipher(
                        None,
                        self.link.bss_info.group_mgmt_cipher,
                    ),
                    SecurityType::SaeExtKey => sae_ext_key_ie_cipher(
                        self.link.bss_info.group_mgmt_cipher,
                    ),
                    _ => sae_ie_cipher(self.link.bss_info.group_mgmt_cipher),
                };
                let mut ies = rsne;
                // FT initial mobility domain association: the request
                // carries the MDIE, which prompts the AP to answer with
                // MDIE + FTIE (R0KH-ID / R1KH-ID).
                if matches!(
                    self.link.bss_info.security,
                    SecurityType::FtSae | SecurityType::FtSaeExtKey
                ) && let Err(e) = self.append_ft_mdie(&mut ies)
                {
                    log::warn!("FT ASSOCIATE failed: {e}");
                    self.state = WifiState::Failed;
                    return;
                }
                if let Err(e) =
                    self.associate(ies, Some(Nl80211UseMfp::Required)).await
                {
                    log::warn!("ASSOCIATE failed: {e}");
                    self.state = WifiState::Failed;
                }
            }
        }
    }

    /// Send an SAE commit auth_data via `NL80211_CMD_AUTHENTICATE` and
    /// record it for retransmission (SAE Sync). The commit being
    /// (re)sent stays in flight until the AP's commit arrives.
    pub(crate) async fn send_sae_commit(&mut self, auth_data: Vec<u8>) {
        let attrs = Nl80211Authenticate::new(self.core.nl.if_index)
            .ssid(self.link.network.ssid.as_str())
            .mac(self.link.bss_info.bssid)
            .frequency(self.link.bss_info.freq_mhz)
            .auth_type(Nl80211AuthType::Sae)
            .auth_data(auth_data.clone())
            .build();
        if let Err(e) = self.core.nl.authenticate(attrs).await {
            log::warn!("send SAE commit failed: {e}");
            self.state = WifiState::Failed;
            return;
        }
        self.auth.sae_confirm_sent = false;
        self.auth.sae_confirm_auth_data.clear();
        self.auth.sae_commit_sent = true;
        self.auth.sae_commit_auth_data = auth_data;
        log::info!("SAE commit sent");
    }

    /// Send an SAE confirm via `NL80211_CMD_AUTHENTICATE` and record it so
    /// a lost confirm can be re-sent on the SAE retransmission timer.
    /// The caller owns the Sync counter (a first send resets it, a
    /// retransmission has already incremented it).
    pub(crate) async fn send_sae_confirm(&mut self, auth_data: Vec<u8>) {
        let attrs = Nl80211Authenticate::new(self.core.nl.if_index)
            .ssid(self.link.network.ssid.as_str())
            .mac(self.link.bss_info.bssid)
            .frequency(self.link.bss_info.freq_mhz)
            .auth_type(Nl80211AuthType::Sae)
            .auth_data(auth_data.clone())
            .build();
        if let Err(e) = self.core.nl.authenticate(attrs).await {
            log::warn!("send SAE confirm failed: {e}");
            self.state = WifiState::Failed;
            return;
        }
        self.auth.sae_commit_sent = false;
        self.auth.sae_commit_auth_data.clear();
        self.auth.sae_confirm_sent = true;
        self.auth.sae_confirm_auth_data = auth_data;
        log::info!("SAE confirm sent");
    }

    /// the AP rejected the H2E commit (an HnP-only AP); restart the
    /// SAE exchange with a hunting-and-pecking commit. Only attempted
    /// once per connection attempt (`sae_hnp_attempted`).
    pub(crate) async fn restart_sae_with_hnp(&mut self) {
        let Some(password) = self.link.network.password.as_deref() else {
            log::warn!("no password for HnP SAE restart");
            self.fail_auth(WifiError::new(
                ErrorKind::InvalidConfig,
                "no password for HnP SAE restart",
            ));
            return;
        };
        let auth = match AuthMethod::new_sae(
            password,
            &self.link.network.ssid,
            self.core.nl.mac,
            self.link.bss_info.bssid,
            false, // h2e
            false, // no further fallback
            None,  // HnP restart never carries a password identifier
        ) {
            Ok(auth) => auth,
            Err(e) => {
                log::warn!("HnP SAE restart failed: {e}");
                self.fail_auth(e);
                return;
            }
        };
        self.auth.method = Some(auth);
        self.auth.sae_hnp_attempted = true;
        let auth_data = match self.auth.method.as_mut().unwrap().initial_frame()
        {
            Ok(data) => data,
            Err(e) => {
                log::warn!("HnP SAE commit failed: {e}");
                self.fail_auth(e);
                return;
            }
        };
        log::info!("SAE restarted with hunting-and-pecking");
        self.auth.sae_sync = 0;
        self.send_sae_commit(auth_data).await;
    }

    /// Hand the current KEK/KCK/replay counter to the driver/firmware via
    /// `NL80211_CMD_SET_REKEY_OFFLOAD`. Returns `true` when the driver
    /// accepted the offload, `false` when it is unsupported (e.g.
    /// mac80211_hwsim) or no 4-way state exists yet.
    pub(crate) async fn try_offload_rekey(&mut self) -> bool {
        let Some(fw) = self.link.fourway.as_ref() else {
            return false;
        };
        let (Some(kck), Some(kek)) = (fw.kck(), fw.kek()) else {
            return false;
        };
        let attrs = Nl80211RekeyOffload::new(self.core.nl.if_index)
            .kek(kek.to_vec())
            .kck(kck.to_vec())
            .replay_ctr(fw.replay_counter_bytes())
            .akm(rekey_akm(self.link.bss_info.security))
            .build();
        match self.core.nl.set_rekey_offload(attrs).await {
            Ok(()) => {
                log::info!("GTK rekey offloaded to driver");
                true
            }
            Err(e) => {
                log::debug!("rekey offload not available: {e}");
                false
            }
        }
    }

    /// Finish a 4-way handshake whose Message 3 was accepted.
    ///
    /// Resumable by design: every step records its progress in
    /// [`FourWayCompletion`] before its first await, so a `run()` future
    /// dropped mid-way (a daemon multiplexing requests with `select!`
    /// does that) continues here on the next call instead of sitting out
    /// the authentication timeout and blacklisting a healthy AP.
    pub(crate) async fn finish_fourway(&mut self) {
        let Some(mut pending) = self.link.pending_fourway.take() else {
            return;
        };
        let bssid = self.link.bss_info.bssid;

        // Extended Key ID installs the PTK RX-only before Message 4 so
        // frames protected with the new key id can be decrypted.
        if let Some(key_id) = pending.ext_key_id
            && !pending.ptk_rx_done
        {
            if let Some(tk) = self.link.fourway.as_ref().and_then(|fw| fw.tk())
            {
                let attrs = Nl80211Key::new_ptk(
                    self.core.nl.if_index,
                    bssid,
                    tk.to_vec(),
                )
                .key_index(key_id)
                .build();
                self.link.pending_fourway = Some(pending.clone());
                match self.core.nl.new_key(attrs).await {
                    Ok(()) => {}
                    Err(e) if key_already_installed(&e) => {}
                    Err(e) => {
                        log::warn!("install PTK (RX) failed: {e}");
                        self.link.pending_fourway = None;
                        self.state = WifiState::Failed;
                        return;
                    }
                }
                log::info!("PTK installed for RX (key id {key_id})");
            }
            pending.ptk_rx_done = true;
            self.link.pending_fourway = Some(pending.clone());
        }

        if !pending.msg4_sent {
            self.link.pending_fourway = Some(pending.clone());
            if let Err(e) =
                self.send_control_port_frame(bssid, &pending.msg4).await
            {
                log::warn!("send msg4 failed: {e}");
                self.link.pending_fourway = None;
                self.state = WifiState::Failed;
                return;
            }
            pending.msg4_sent = true;
            log::info!("4-way: Message 4 sent");
            self.link.pending_fourway = Some(pending.clone());
        }

        if !pending.ptk_done {
            if let Some(tk) = self.link.fourway.as_ref().and_then(|fw| fw.tk())
            {
                let mut builder = Nl80211Key::new_ptk(
                    self.core.nl.if_index,
                    bssid,
                    tk.to_vec(),
                );
                if let Some(key_id) = pending.ext_key_id {
                    // Activate the RX-installed key as the default
                    // unicast TX key.
                    builder = builder
                        .key_index(key_id)
                        .default_types(vec![Nl80211KeyDefaultType::Unicast]);
                }
                self.link.pending_fourway = Some(pending.clone());
                match self.core.nl.new_key(builder.build()).await {
                    Ok(()) => {
                        if let Some(key_id) = pending.ext_key_id {
                            log::info!("PTK activated (key id {key_id})");
                        } else {
                            log::info!("PTK installed");
                        }
                    }
                    Err(e) if key_already_installed(&e) => {}
                    Err(e) => {
                        log::warn!("install PTK failed: {e}");
                        self.link.pending_fourway = None;
                        self.state = WifiState::Failed;
                        return;
                    }
                }
            }
            pending.ptk_done = true;
            self.link.pending_fourway = Some(pending.clone());
        }

        if !pending.gtk_done {
            if let Some((gtk_idx, gtk_data)) = &pending.kdes.gtk {
                let attrs = Nl80211Key::new_gtk(
                    self.core.nl.if_index,
                    gtk_data.to_vec(),
                    *gtk_idx,
                )
                .seq(pending.key_rsc.clone())
                .build();
                self.link.pending_fourway = Some(pending.clone());
                match self.core.nl.new_key(attrs).await {
                    Ok(()) => log::info!("GTK[{gtk_idx}] installed"),
                    Err(e) if key_already_installed(&e) => {}
                    Err(e) => {
                        log::warn!("install GTK failed: {e}");
                        self.link.pending_fourway = None;
                        self.state = WifiState::Failed;
                        return;
                    }
                }
            }
            pending.gtk_done = true;
            self.link.pending_fourway = Some(pending.clone());
        }

        // Without the IGTK, mac80211 drops every protected management
        // frame (SA Query, BTM, channel switch announcements) the AP
        // sends. Failures are logged but not fatal.
        if !pending.igtk_done {
            if let Some(ref igtk) = pending.kdes.igtk {
                let attrs = Nl80211Key::new_igtk(
                    self.core.nl.if_index,
                    igtk.key.clone(),
                    igtk.key_index,
                    igtk.ipn.to_vec(),
                )
                .cipher(self.link.bss_info.group_mgmt_cipher)
                .build();
                self.link.pending_fourway = Some(pending.clone());
                match self.core.nl.new_key(attrs).await {
                    Ok(()) => log::info!("IGTK[{}] installed", igtk.key_index),
                    Err(e) => log::warn!("install IGTK failed: {e}"),
                }
            }
            pending.igtk_done = true;
            self.link.pending_fourway = Some(pending.clone());
        }
        if !pending.bigtk_done {
            if let Some(ref bigtk) = pending.kdes.bigtk {
                let attrs = Nl80211Key::new_bigtk(
                    self.core.nl.if_index,
                    bigtk.key.clone(),
                    bigtk.key_index,
                    bigtk.ipn.to_vec(),
                )
                .cipher(self.link.bss_info.group_mgmt_cipher)
                .build();
                self.link.pending_fourway = Some(pending.clone());
                match self.core.nl.new_key(attrs).await {
                    Ok(()) => {
                        log::info!("BIGTK[{}] installed", bigtk.key_index)
                    }
                    Err(e) => log::warn!("install BIGTK failed: {e}"),
                }
            }
            pending.bigtk_done = true;
            self.link.pending_fourway = Some(pending.clone());
        }

        // The handshake proved the PMK - cache the PMKSA for the next
        // reconnect/roam. A PTK rekey of the live link must not extend
        // its lifetime.
        if !pending.pmksa_done {
            if pending.ptk_rekey {
                log::debug!("PTK rekey: keeping the existing PMKSA lifetime");
            } else {
                self.link.pending_fourway = Some(pending.clone());
                self.cache_pmksa().await;
            }
            pending.pmksa_done = true;
            self.link.pending_fourway = Some(pending.clone());
        }

        // FullMAC CONNECT requests carry NL80211_ATTR_CONTROL_PORT,
        // which keeps the data port closed until userspace authorizes
        // the station after the 4-way handshake.
        if !pending.authorize_done {
            if self.caps.mlme == MlmeMode::FullMac {
                self.link.pending_fourway = Some(pending.clone());
                match self.core.nl.set_station_authorized(bssid).await {
                    Ok(()) => {
                        log::info!("station authorized for the data path")
                    }
                    Err(e) => log::warn!(
                        "authorizing the station after the 4-way handshake \
                         failed: {e}"
                    ),
                }
            }
            pending.authorize_done = true;
            self.link.pending_fourway = Some(pending.clone());
        }

        // Try to offload GTK rekey to the driver/firmware. Falls back to
        // userspace rekey when unsupported (e.g. mac80211_hwsim returns
        // -EOPNOTSUPP).
        if !pending.offload_done {
            self.link.pending_fourway = Some(pending.clone());
            pending.offloaded = self.try_offload_rekey().await;
            pending.offload_done = true;
            self.link.pending_fourway = Some(pending.clone());
        }

        if pending.offloaded {
            log::info!("keys installed - connection established");
            self.state = WifiState::ConnectedWithOffloadRekey;
        } else {
            log::info!(
                "keys installed - connection established (userspace rekey)"
            );
            self.state = WifiState::ConnectedWithoutOffloadRekey;
        }
        self.fast_reconnect = None;
        self.scan.scan_retry_interval = RETRY_BACKOFF_INIT_SEC;
        self.link.pending_fourway = None;
        // (wpa_supplicant model): arm WoWLAN triggers when the connection
        // lands and leave them armed.
        self.arm_wowlan_if_enabled().await;
    }

    /// Handle an EAPOL-Key frame (4-way handshake / group rekey).
    pub(crate) async fn handle_control_port_frame(&mut self, frame: &[u8]) {
        // 802.1X EAP frames (EAPOL type 0) arrive on the
        // same control port as EAPOL-Key frames.
        #[cfg(feature = "enterprise")]
        if let Some(eap) = EapolEapFrame::parse(frame) {
            self.handle_eap_frame(&eap.payload).await;
            return;
        }
        #[cfg(not(feature = "enterprise"))]
        if frame.get(1) == Some(&0u8) {
            log::debug!(
                "ignoring EAPOL-EAP frame without the enterprise feature"
            );
            return;
        }

        let Some(parsed) = Ieee80211EapolKeyFrame::parse(frame) else {
            log::debug!("unparseable control port frame");
            return;
        };

        log::debug!(
            "EAPOL-Key: info={} replay={}",
            parsed.fmt_key_info(),
            parsed.replay_counter
        );

        // EAPOL-Key with the Request bit asks the supplicant to start a
        // handshake; both reference supplicants drop it, and so does
        // shuli (handshakes here are AP-driven only).
        if parsed.is_request() {
            log::debug!("EAPOL-Key with Request bit - dropped");
            return;
        }

        if !parsed.has_mic() && parsed.has_ack() {
            // 4-way handshake Message 1 (ANonce).
            log::info!("4-way handshake: Message 1 (ANonce)");

            // The AP sends Message 1 as soon as it has sent the
            // association response, but the nl80211 control port rejects
            // EAPOL with -ENOTCONN until cfg80211 has processed that
            // response. An FT PTK also needs the FT context built from
            // the response. Buffer the frame until the
            // association-success event has run.
            if !self.link.assoc_done
                || (self.link.bss_info.security.is_ft()
                    && self.link.ft.is_none())
            {
                log::debug!(
                    "buffered 4-way Message 1 until association completes"
                );
                self.link.pending_msg1 = Some(frame.to_vec());
                return;
            }

            // A Message 1 that finds a 4-way state with an installed PTK
            // is an AP-initiated PTK rekey. The same shape without a PTK
            // is a retransmitted Message 1 of the unfinished handshake
            // whose Message 2 we failed to send; the completed handshake
            // must still cache the PMKSA.
            self.link.ptk_rekey = is_ptk_rekey(self.link.fourway.as_ref());
            if self.link.fourway.is_none() {
                if self.link.bss_info.security.is_ft() {
                    // Initial association with an FT AKM: the 4-way
                    // handshake runs with the PTK derived from PMK-R1
                    // (802.11-2020 §12.8); Message 2's RSNE must carry
                    // PMKR1Name as its PMKID (the AP verifies that for
                    // FT AKMs), matching the association's FT context.
                    let Some(ft) = self.link.ft.as_ref() else {
                        log::warn!("no FT context for 4-way handshake");
                        self.state = WifiState::Failed;
                        return;
                    };
                    let mut rsne = match self.link.bss_info.security {
                        SecurityType::FtSae => ft_sae_ie_cipher(
                            Some(ft.pmk_r1.name),
                            self.link.bss_info.group_mgmt_cipher,
                        ),
                        SecurityType::FtSaeExtKey => ft_sae_ext_key_ie_cipher(
                            Some(ft.pmk_r1.name),
                            self.link.bss_info.group_mgmt_cipher,
                        ),
                        _ => ft_psk_ie_cipher(
                            Some(ft.pmk_r1.name),
                            self.link.bss_info.group_mgmt_cipher,
                        ),
                    };
                    // MDIE + FTIE from the association response join the
                    // RSNE in the Message 2 key data.
                    rsne.extend_from_slice(&ft.assoc_resp_ft_ies);
                    if self.link.network.ocv {
                        rsne_set_ocvc(&mut rsne, true);
                    }
                    if self.link.network.ext_key_id {
                        rsne_set_ext_key_id(&mut rsne, true);
                    }
                    let ft_mic_alg = match self.link.bss_info.security {
                        SecurityType::FtSaeExtKey => MicAlg::HmacSha256,
                        _ => MicAlg::AesCmac,
                    };
                    let mut fw = FourWayState::new_ft(
                        ft.pmk_r1.clone(),
                        ft_mic_alg,
                        self.core.nl.mac,
                        self.link.bss_info.bssid,
                        rsne,
                        self.link.bss_info.ap_rsne.clone(),
                        self.link.bss_info.ap_rsnxe.clone(),
                    );
                    if !self.enable_ocv(&mut fw) {
                        self.state = WifiState::Failed;
                        return;
                    }
                    fw.set_ext_key_id(self.ext_key_id_enabled());
                    self.link.fourway = Some(fw);
                } else {
                    // The RSNE must be byte-identical to the one the
                    // association/connect request carried: the AP verifies
                    // it in Message 2.  FullMAC drivers may rewrite the
                    // request IEs, so the stored value wins over a locally
                    // rebuilt element.
                    let assoc_wpa_ie = if self.link.assoc_wpa_ie.is_empty() {
                        None
                    } else {
                        Some(self.link.assoc_wpa_ie.clone())
                    };
                    let (pmk, mut rsne, mic_alg) = if let Some(entry) =
                        self.link.pmksa_in_use.as_ref()
                    {
                        // 4-way over a cached PMK. The RSNE must be
                        // the same one the association request carried
                        // (with the PMKID) - the AP verifies that.
                        let rsne = assoc_wpa_ie.clone().unwrap_or_else(|| {
                            self.rsne_with_pmkid(Some(entry.pmkid))
                        });
                        (entry.pmk, rsne, entry.mic_alg)
                    } else {
                        match self.link.bss_info.security {
                            SecurityType::Owe => {
                                let Some(ref owe_auth) = self.auth.owe else {
                                    log::warn!(
                                        "no OWE state for 4-way handshake"
                                    );
                                    self.state = WifiState::Failed;
                                    return;
                                };
                                let Some(pmk) = owe_auth.pmk() else {
                                    log::warn!("OWE PMK not derived");
                                    self.state = WifiState::Failed;
                                    return;
                                };
                                (
                                    pmk,
                                    assoc_wpa_ie.clone().unwrap_or_else(|| {
                                        owe_ie_cipher(
                                            self.link
                                                .bss_info
                                                .group_mgmt_cipher,
                                        )
                                    }),
                                    MicAlg::HmacSha256,
                                )
                            }
                            SecurityType::Wpa2Psk => {
                                let Some(pmk) = self.auth.psk_pmk else {
                                    log::warn!(
                                        "no PSK PMK for 4-way handshake"
                                    );
                                    self.state = WifiState::Failed;
                                    return;
                                };
                                (
                                    pmk,
                                    assoc_wpa_ie.clone().unwrap_or_else(|| {
                                        wpa2_psk_ie_cipher(
                                            self.link
                                                .bss_info
                                                .group_mgmt_cipher,
                                        )
                                    }),
                                    MicAlg::HmacSha1,
                                )
                            }
                            SecurityType::Wpa2PskSha256 => {
                                let Some(pmk) = self.auth.psk_pmk else {
                                    log::warn!(
                                        "no PSK PMK for 4-way handshake"
                                    );
                                    self.state = WifiState::Failed;
                                    return;
                                };
                                (
                                    pmk,
                                    assoc_wpa_ie.clone().unwrap_or_else(|| {
                                        wpa2_psk_sha256_ie_cipher(
                                            self.link
                                                .bss_info
                                                .group_mgmt_cipher,
                                        )
                                    }),
                                    MicAlg::AesCmac,
                                )
                            }
                            SecurityType::Wpa2Ent => {
                                let Some(pmk) = self.auth.eap_pmk else {
                                    log::warn!(
                                        "no EAP PMK for 4-way handshake"
                                    );
                                    self.state = WifiState::Failed;
                                    return;
                                };
                                (
                                    pmk,
                                    assoc_wpa_ie.clone().unwrap_or_else(|| {
                                        wpa2_ent_ie_cipher(
                                            self.link
                                                .bss_info
                                                .group_mgmt_cipher,
                                        )
                                    }),
                                    MicAlg::HmacSha1,
                                )
                            }
                            SecurityType::Wpa2EntSha256 => {
                                let Some(pmk) = self.auth.eap_pmk else {
                                    log::warn!(
                                        "no EAP PMK for 4-way handshake"
                                    );
                                    self.state = WifiState::Failed;
                                    return;
                                };
                                (
                                    pmk,
                                    assoc_wpa_ie.clone().unwrap_or_else(|| {
                                        wpa2_ent_sha256_ie_cipher(
                                            self.link
                                                .bss_info
                                                .group_mgmt_cipher,
                                        )
                                    }),
                                    MicAlg::AesCmac,
                                )
                            }
                            SecurityType::SaeExtKey => {
                                let Some(pmk) = self
                                    .auth
                                    .method
                                    .as_ref()
                                    .and_then(|a| a.pmk())
                                else {
                                    log::warn!(
                                        "no SAE-EXT-KEY PMK for 4-way \
                                         handshake"
                                    );
                                    self.state = WifiState::Failed;
                                    return;
                                };
                                (
                                    pmk,
                                    assoc_wpa_ie.clone().unwrap_or_else(|| {
                                        sae_ext_key_ie_cipher(
                                            self.link
                                                .bss_info
                                                .group_mgmt_cipher,
                                        )
                                    }),
                                    MicAlg::HmacSha256,
                                )
                            }
                            _ => {
                                // SAE
                                let Some(pmk) = self
                                    .auth
                                    .method
                                    .as_ref()
                                    .and_then(|a| a.pmk())
                                else {
                                    log::warn!("no PMK for 4-way handshake");
                                    self.state = WifiState::Failed;
                                    return;
                                };
                                (
                                    pmk,
                                    assoc_wpa_ie.clone().unwrap_or_else(|| {
                                        sae_ie_cipher(
                                            self.link
                                                .bss_info
                                                .group_mgmt_cipher,
                                        )
                                    }),
                                    MicAlg::AesCmac,
                                )
                            }
                        }
                    };
                    if self.link.network.ocv {
                        rsne_set_ocvc(&mut rsne, true);
                    }
                    if self.link.network.ext_key_id {
                        rsne_set_ext_key_id(&mut rsne, true);
                    }
                    let mut fw = FourWayState::new_with_ap_ies(
                        &pmk,
                        mic_alg,
                        self.core.nl.mac,
                        self.link.bss_info.bssid,
                        rsne,
                        self.link.bss_info.ap_rsne.clone(),
                        self.link.bss_info.ap_rsnxe.clone(),
                    );
                    if !self.enable_ocv(&mut fw) {
                        self.state = WifiState::Failed;
                        return;
                    }
                    fw.set_ext_key_id(self.ext_key_id_enabled());
                    self.link.fourway = Some(fw);
                }
            }

            let msg2 = {
                let fw = self.link.fourway.as_mut().unwrap();
                match fw.process_message_1(
                    &parsed.key_nonce,
                    parsed.replay_counter,
                    parsed.desc_version(),
                ) {
                    Ok(msg2) => msg2,
                    Err(e) => {
                        log::warn!("process_message_1 failed: {e}");
                        self.state = WifiState::Failed;
                        return;
                    }
                }
            };
            if let Err(e) = self
                .send_control_port_frame(self.link.bss_info.bssid, &msg2)
                .await
            {
                log::warn!("send msg2 failed: {e}");
                self.state = WifiState::Failed;
                return;
            }
            log::info!("4-way: Message 2 sent");
        } else if parsed.has_mic() && parsed.is_secure() && parsed.is_pairwise()
        {
            // 4-way handshake Message 3 (GTK + MIC).
            if self.link.pending_fourway.is_some() {
                // The AP retransmitted Message 3 while the previous
                // copy is still being completed (the completion can be
                // resumed across a dropped `run()` future): the work is
                // already recorded, do not restart it.
                log::debug!(
                    "4-way Message 3 retransmitted while completing the \
                     handshake; ignored"
                );
                return;
            }
            log::info!("4-way handshake: Message 3");

            let (msg4, kdes) = {
                let fw = match self.link.fourway.as_mut() {
                    Some(fw) => fw,
                    None => {
                        log::warn!("no 4-way state for Message 3");
                        self.state = WifiState::Failed;
                        return;
                    }
                };
                match fw.process_message_3(&parsed) {
                    Ok(result) => result,
                    Err(e) => {
                        // SAE already proved the passphrase, so a Message 3
                        // MIC mismatch here is a transient frame/AP issue:
                        // retry on the short backoff. With a cached PMK it
                        // means the cache entry is stale: drop it and fall
                        // back to full authentication right away.
                        log::warn!("process_message_3 failed: {e}");
                        if self.link.pmksa_in_use.is_some() {
                            self.pmksa_fallback().await;
                        } else if matches!(
                            self.link.bss_info.security,
                            SecurityType::Wpa2Psk
                                | SecurityType::Wpa2PskSha256
                                | SecurityType::FtPsk
                        ) && e.msg == "MIC mismatch"
                        {
                            // WPA2-PSK/FT-PSK verifies the passphrase
                            // only in the 4-way handshake; a Message 3
                            // MIC mismatch is the wrong-password signal.
                            let err = WifiError::wrong_password(
                                &self.link.network.ssid,
                            );
                            log::warn!("{err}");
                            self.fail_auth(err);
                        } else {
                            self.state = WifiState::Failed;
                        }
                        return;
                    }
                }
            };

            // the AP can tell the STA to stop using legacy
            // AKMs via the Transition Disable KDE.  shuli's config is
            // file-driven (no runtime profile update), so record it in
            // the log; future reconnects pick up a config change.
            if let Some(bitmap) = kdes.transition_disable {
                log::info!(
                    "AP Transition Disable KDE: 0x{bitmap:02x} ({})",
                    fmt_transition_disable(bitmap)
                );
            }

            let ext_key_id =
                self.link.fourway.as_ref().and_then(|fw| fw.key_id());
            // Record everything the completion needs before the first
            // await: a caller may drop this `run()` future at any await
            // (nipart multiplexes requests with `select!`), and the
            // Message 3 event has already been consumed. `finish_fourway`
            // then resumes from the interrupted step on the next call.
            self.link.pending_fourway = Some(FourWayCompletion {
                msg4,
                kdes,
                key_rsc: parsed.key_rsc[..6].to_vec(),
                ext_key_id,
                ptk_rekey: self.link.ptk_rekey,
                ptk_rx_done: false,
                msg4_sent: false,
                ptk_done: false,
                gtk_done: false,
                igtk_done: false,
                bigtk_done: false,
                pmksa_done: false,
                authorize_done: false,
                offload_done: false,
                offloaded: false,
            });
            self.finish_fourway().await;
        } else if parsed.has_mic()
            && parsed.is_secure()
            && parsed.has_ack()
            && !parsed.is_pairwise()
        {
            // Group key handshake: GTK rekey while connected.
            log::info!("group key handshake: rekey (Message 1)");

            let (msg2, kdes) = {
                let fw = match self.link.fourway.as_mut() {
                    Some(fw) => fw,
                    None => {
                        log::warn!(
                            "group rekey before 4-way handshake; ignoring"
                        );
                        return;
                    }
                };
                match fw.process_group_rekey(&parsed) {
                    Ok(result) => result,
                    Err(e) => {
                        log::warn!("process_group_rekey failed: {e}");
                        return;
                    }
                }
            };

            if let Err(e) = self
                .send_control_port_frame(self.link.bss_info.bssid, &msg2)
                .await
            {
                log::warn!("send group rekey reply failed: {e}");
                return;
            }
            log::info!("group key handshake: Message 2 sent");

            if let Some((gtk_idx, gtk_data)) = &kdes.gtk {
                // Start the new GTK's replay window at the AP's RSC.
                let seq = parsed.key_rsc[..6].to_vec();
                if let Err(e) = self
                    .core
                    .nl
                    .new_key(
                        Nl80211Key::new_gtk(
                            self.core.nl.if_index,
                            gtk_data.to_vec(),
                            *gtk_idx,
                        )
                        .seq(seq)
                        .build(),
                    )
                    .await
                {
                    log::warn!("install rekeyed GTK failed: {e}");
                } else {
                    log::info!("GTK[{gtk_idx}] rekeyed");
                }
            }

            // A group rekey may also rotate the management keys.
            if let Some(ref igtk) = kdes.igtk {
                match self
                    .core
                    .nl
                    .new_key(
                        Nl80211Key::new_igtk(
                            self.core.nl.if_index,
                            igtk.key.clone(),
                            igtk.key_index,
                            igtk.ipn.to_vec(),
                        )
                        .cipher(self.link.bss_info.group_mgmt_cipher)
                        .build(),
                    )
                    .await
                {
                    Ok(()) => {
                        log::info!("IGTK[{}] rekeyed", igtk.key_index)
                    }
                    Err(e) => log::warn!("install rekeyed IGTK failed: {e}"),
                }
            }
            if let Some(ref bigtk) = kdes.bigtk {
                match self
                    .core
                    .nl
                    .new_key(
                        Nl80211Key::new_bigtk(
                            self.core.nl.if_index,
                            bigtk.key.clone(),
                            bigtk.key_index,
                            bigtk.ipn.to_vec(),
                        )
                        .cipher(self.link.bss_info.group_mgmt_cipher)
                        .build(),
                    )
                    .await
                {
                    Ok(()) => {
                        log::info!("BIGTK[{}] rekeyed", bigtk.key_index)
                    }
                    Err(e) => log::warn!("install rekeyed BIGTK failed: {e}"),
                }
            }

            // The replay counter advanced with this rekey; hand the new
            // counter back to the driver so a later suspend starts from
            // the current value (wpa_supplicant refreshes offload after
            // every group rekey too).
            self.try_offload_rekey().await;
        } else {
            log::debug!("unhandled EAPOL-Key frame type");
        }
    }

    /// feed an EAP packet into the 802.1X peer state
    /// machine and act on its output (response / Success / Failure).
    #[cfg(feature = "enterprise")]
    pub(crate) async fn handle_eap_frame(&mut self, eap_pdu: &[u8]) {
        let Some(packet) = EapPacket::parse(eap_pdu) else {
            log::warn!("unparseable EAP packet ({} bytes)", eap_pdu.len());
            return;
        };
        let Some(peer) = self.auth.eap_peer.as_mut() else {
            log::warn!("EAP frame without an active EAP peer");
            return;
        };
        match peer.handle_packet(&packet) {
            Ok(EapAction::Respond(response)) => {
                let frame = EapolEapFrame::build(&response);
                if let Err(e) = self
                    .send_control_port_frame(self.link.bss_info.bssid, &frame)
                    .await
                {
                    log::warn!("send EAP response failed: {e}");
                    self.state = WifiState::Failed;
                }
            }
            Ok(EapAction::Success) => {
                let Some(msk) = peer.msk() else {
                    log::warn!("EAP-Success without an MSK");
                    self.fail_auth(WifiError::new(
                        ErrorKind::AuthFailed,
                        "EAP-Success without an MSK",
                    ));
                    return;
                };
                let mut pmk = [0u8; 32];
                pmk.copy_from_slice(&msk[..32]);
                self.auth.eap_pmk = Some(pmk);
                log::info!(
                    "EAP success - PMK derived from MSK; awaiting 4-way \
                     handshake"
                );
            }
            Ok(EapAction::Failure) => {
                log::warn!("EAP failure");
                self.fail_auth(WifiError::new(
                    ErrorKind::AuthFailed,
                    "EAP authentication failed: check the configured EAP \
                     credentials",
                ));
            }
            Ok(EapAction::Wait) => {}
            Ok(_) => {}
            Err(e) => {
                log::warn!("EAP error: {e}");
                self.fail_auth(WifiError::new(
                    ErrorKind::AuthFailed,
                    format!("EAP authentication failed: {e}"),
                ));
            }
        }
    }
}

impl WifiIface {
    /// Process the Association Response IEs for OWE: find the AP's
    /// DH Parameter Element and derive PMK/PMKID (RFC 8110 §4.4).
    /// Returns true on success.
    pub(crate) fn process_owe_assoc_response(
        &mut self,
        ies: Option<&[u8]>,
    ) -> bool {
        let Some(ies) = ies else {
            log::warn!("OWE: no IEs in association response");
            return false;
        };
        let Some(dh_data) = owe::find_owe_dh_element(ies) else {
            log::warn!("OWE: no DH Parameter Element in assoc response");
            return false;
        };
        let Some(ref mut owe_auth) = self.auth.owe else {
            log::warn!("OWE: no OWE state for assoc response");
            return false;
        };
        if let Err(e) = owe_auth.process_ap_dh_element(dh_data) {
            log::warn!("OWE DH processing failed: {e}");
            return false;
        }
        true
    }
}

/// The AKM suite used for the current security type, reported with
/// `NL80211_CMD_SET_REKEY_OFFLOAD`. The driver/firmware uses it to select
/// the correct group-key-handshake MIC algorithm while the host is
/// suspended.
fn rekey_akm(security: SecurityType) -> Ieee80211AkmSuite {
    match security {
        SecurityType::Wpa2Psk => Ieee80211AkmSuite::Psk,
        SecurityType::Wpa2PskSha256 => Ieee80211AkmSuite::PskSha256,
        SecurityType::Wpa2Ent => Ieee80211AkmSuite::Ieee8021x,
        SecurityType::Wpa2EntSha256 => Ieee80211AkmSuite::Ieee8021xSha256,
        SecurityType::Owe => Ieee80211AkmSuite::Owe,
        SecurityType::Sae => Ieee80211AkmSuite::Sae,
        SecurityType::SaeExtKey => Ieee80211AkmSuite::SaeGroupDependentHash,
        SecurityType::FtPsk => Ieee80211AkmSuite::FtPsk,
        SecurityType::FtSae => Ieee80211AkmSuite::FtSae,
        SecurityType::FtSaeExtKey => Ieee80211AkmSuite::FtSaeGroupDependentHash,
        // Never reached: open/unsupported BSSes have no 4-way handshake.
        SecurityType::Open | SecurityType::Unsupported => {
            Ieee80211AkmSuite::Sae
        }
    }
}

/// Whether a PORT_AUTHORIZED event belongs to the attempt in flight.
/// A delayed event from an old association must not mark a scanning or
/// failed interface as connected.
fn port_authorized_applies(state: WifiState) -> bool {
    matches!(
        state,
        WifiState::Authenticating
            | WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    )
}

fn could_be_psk_mismatch(
    state: WifiState,
    security: SecurityType,
    pmksa_in_use: bool,
    fourway_started: bool,
    from_ap: Option<bool>,
) -> bool {
    state == WifiState::Authenticating
        && from_ap == Some(true)
        && !pmksa_in_use
        && fourway_started
        && matches!(
            security,
            SecurityType::Wpa2Psk
                | SecurityType::Wpa2PskSha256
                | SecurityType::FtPsk
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timeout_interval_ie(kind: u8, tu: u32) -> Vec<u8> {
        let mut ie = vec![56, 5, kind];
        ie.extend_from_slice(&tu.to_le_bytes());
        ie
    }

    #[test]
    fn assoc_comeback_parses_the_timeout_interval_element() {
        let ies = [
            // A vendor IE before the one we care about.
            &[221, 3, 1, 2, 3][..],
            &timeout_interval_ie(3, 1000),
        ]
        .concat();
        assert_eq!(
            assoc_comeback_delay(Some(&ies)),
            Some(std::time::Duration::from_millis(1024))
        );
    }

    #[test]
    fn assoc_comeback_ignores_other_timeout_types_and_malformed_ies() {
        // Type 1 is the reassociation deadline, not the association
        // comeback interval.
        assert_eq!(
            assoc_comeback_delay(Some(&timeout_interval_ie(1, 1000))),
            None
        );
        // Truncated element.
        assert_eq!(assoc_comeback_delay(Some(&[56, 5, 3, 0])), None);
        // Truncated length runs off the end.
        assert_eq!(assoc_comeback_delay(Some(&[56, 9, 3, 0, 0, 0])), None);
        // wpa_supplicant ignores unusually long unprotected intervals.
        assert_eq!(
            assoc_comeback_delay(Some(&timeout_interval_ie(3, 60_001))),
            None
        );
        assert_eq!(assoc_comeback_delay(None), None);
    }

    #[test]
    fn explicit_rejection_errors_preserve_the_status_code() {
        let status = Ieee80211StatusCode::AssocDeniedListenIntervalTooLarge;
        let auth = authentication_rejection_error(status);
        assert_eq!(auth.kind, ErrorKind::AuthFailed);
        assert!(auth.msg.contains("assoc_denied_listen_interval_too_large"));

        let assoc = association_rejection_error(status);
        assert_eq!(assoc.kind, ErrorKind::ConnectFailed);
        assert!(assoc.msg.contains("assoc_denied_listen_interval_too_large"));
    }

    #[test]
    fn transient_assoc_reject_uses_comeback_or_a_short_fallback() {
        assert_eq!(
            assoc_transient_retry_delay(
                Ieee80211StatusCode::AssocRejectedTemporarily,
                Some(&timeout_interval_ie(3, 1000))
            ),
            std::time::Duration::from_millis(1024)
        );
        // No usable comeback element: wait long enough for hostapd's
        // default 1000 TU SA Query timeout.
        assert_eq!(
            assoc_transient_retry_delay(
                Ieee80211StatusCode::AssocRejectedTemporarily,
                None
            ),
            std::time::Duration::from_millis(ASSOC_COMEBACK_FALLBACK_MS)
        );
        // Other transient statuses do not carry a comeback interval.
        assert_eq!(
            assoc_transient_retry_delay(
                Ieee80211StatusCode::ApUnableToHandleNewSta,
                Some(&timeout_interval_ie(3, 1000))
            ),
            std::time::Duration::from_millis(ASSOC_COMEBACK_FALLBACK_MS)
        );
    }

    /// wpa_supplicant's `disconnect_reason_recoverable()`: only the
    /// AP-generated reasons 4/6/7 take the same-BSS fast path.
    #[test]
    fn recoverable_ap_disconnect_retries_same_bss() {
        for reason in [
            Ieee80211ReasonCode::DisassocDueToInactivity,
            Ieee80211ReasonCode::Class2FrameFromNonAuthSta,
            Ieee80211ReasonCode::Class3FrameFromNonAssocSta,
        ] {
            assert_eq!(
                classify_fast_reconnect(Some(reason), Some(true), true),
                FastReconnect::SameBss,
                "{reason:?} must retry the same BSS"
            );
        }
    }

    #[test]
    fn non_recoverable_or_local_disconnect_scans() {
        // A locally generated reason 4 (mac80211 uses it when the AP
        // stops replying) must scan, like wpa_supplicant's
        // `locally_generated` check.
        assert_eq!(
            classify_fast_reconnect(
                Some(Ieee80211ReasonCode::DisassocDueToInactivity),
                Some(false),
                true
            ),
            FastReconnect::ScanNow
        );
        // No origin information: never risk a pointless direct retry.
        assert_eq!(
            classify_fast_reconnect(
                Some(Ieee80211ReasonCode::DisassocDueToInactivity),
                None,
                true
            ),
            FastReconnect::ScanNow
        );
        // Other AP-generated reasons scan (wpa_supplicant's default).
        for reason in [
            Ieee80211ReasonCode::Unspecified,
            Ieee80211ReasonCode::DeauthLeaving,
            Ieee80211ReasonCode::MicFailure,
            Ieee80211ReasonCode::FourWayHandshakeTimeout,
        ] {
            assert_eq!(
                classify_fast_reconnect(Some(reason), Some(true), true),
                FastReconnect::ScanNow,
                "{reason:?} must scan"
            );
        }
        // No usable last BSS and a missing reason: scan.
        assert_eq!(
            classify_fast_reconnect(
                Some(Ieee80211ReasonCode::DisassocDueToInactivity),
                Some(true),
                false
            ),
            FastReconnect::ScanNow
        );
        assert_eq!(
            classify_fast_reconnect(None, Some(true), true),
            FastReconnect::ScanNow
        );
    }

    /// wpa_supplicant's `sme_event_deauth()`: an AP that answers a
    /// PMKID-bearing association with a deauth reason 9
    /// (`STA_REQ_ASSOC_WITHOUT_AUTH`) is refusing the cached PMKSA, so
    /// the entry must be dropped before the next attempt.
    #[test]
    fn pmksa_deauth_rejection_requires_association_phase() {
        let reason = Some(Ieee80211ReasonCode::StaReqAssocWithoutAuth);
        let pmksa = |security, fourway, reason, from_ap| {
            pmksa_rejected_by_deauth(
                WifiState::Authenticating,
                security,
                true,
                fourway,
                reason,
                from_ap,
            )
        };

        // The canonical rejection: an AP-generated reason 9 during the
        // SAE PMKID association, before the 4-way handshake.
        for security in [
            SecurityType::Sae,
            SecurityType::SaeExtKey,
            SecurityType::FtSae,
            SecurityType::FtSaeExtKey,
        ] {
            assert!(
                pmksa(security, false, reason, Some(true)),
                "{security:?} must drop the rejected PMKSA"
            );
        }
        // wpa_supplicant gates this fallback on SAE key management.
        assert!(!pmksa(SecurityType::Wpa2Psk, false, reason, Some(true)));
        // Once the 4-way handshake started, the handshake-failure paths
        // own the stale-PMKSA handling.
        assert!(!pmksa(SecurityType::Sae, true, reason, Some(true)));
        // No cached PMKID in the attempt: nothing to reject.
        assert!(!pmksa_rejected_by_deauth(
            WifiState::Authenticating,
            SecurityType::Sae,
            false,
            false,
            reason,
            Some(true)
        ));
        // A locally generated teardown or a missing origin is not the
        // AP refusing the PMKSA.
        assert!(!pmksa(SecurityType::Sae, false, reason, Some(false)));
        assert!(!pmksa(SecurityType::Sae, false, reason, None));
        // Other reasons keep their existing handling.
        for other in [
            Ieee80211ReasonCode::Unspecified,
            Ieee80211ReasonCode::DisassocDueToInactivity,
            Ieee80211ReasonCode::DeauthLeaving,
            Ieee80211ReasonCode::FourWayHandshakeTimeout,
        ] {
            assert!(
                !pmksa(SecurityType::Sae, false, Some(other), Some(true)),
                "{other:?} is not a PMKSA rejection"
            );
        }
        // Only an attempt in flight qualifies.
        assert!(!pmksa_rejected_by_deauth(
            WifiState::ConnectedWithoutOffloadRekey,
            SecurityType::Sae,
            true,
            false,
            reason,
            Some(true)
        ));
    }

    #[test]
    fn rekey_offload_akm_matches_security() {
        assert_eq!(rekey_akm(SecurityType::Wpa2Psk), Ieee80211AkmSuite::Psk);
        assert_eq!(
            rekey_akm(SecurityType::Wpa2PskSha256),
            Ieee80211AkmSuite::PskSha256
        );
        assert_eq!(
            rekey_akm(SecurityType::Wpa2Ent),
            Ieee80211AkmSuite::Ieee8021x
        );
        assert_eq!(
            rekey_akm(SecurityType::Wpa2EntSha256),
            Ieee80211AkmSuite::Ieee8021xSha256
        );
        assert_eq!(rekey_akm(SecurityType::Owe), Ieee80211AkmSuite::Owe);
        assert_eq!(rekey_akm(SecurityType::Sae), Ieee80211AkmSuite::Sae);
        assert_eq!(
            rekey_akm(SecurityType::SaeExtKey),
            Ieee80211AkmSuite::SaeGroupDependentHash
        );
        assert_eq!(rekey_akm(SecurityType::FtPsk), Ieee80211AkmSuite::FtPsk);
        assert_eq!(rekey_akm(SecurityType::FtSae), Ieee80211AkmSuite::FtSae);
        assert_eq!(
            rekey_akm(SecurityType::FtSaeExtKey),
            Ieee80211AkmSuite::FtSaeGroupDependentHash
        );
    }

    #[test]
    fn psk_mismatch_requires_fourway_and_ap_origin() {
        let psk = SecurityType::Wpa2Psk;
        assert!(could_be_psk_mismatch(
            WifiState::Authenticating,
            psk,
            false,
            true,
            Some(true)
        ));
        assert!(!could_be_psk_mismatch(
            WifiState::Authenticating,
            psk,
            false,
            false,
            Some(true)
        ));
        assert!(!could_be_psk_mismatch(
            WifiState::Authenticating,
            psk,
            false,
            true,
            Some(false)
        ));
        assert!(!could_be_psk_mismatch(
            WifiState::Authenticating,
            psk,
            true,
            true,
            Some(true)
        ));
        assert!(!could_be_psk_mismatch(
            WifiState::Scanning,
            psk,
            false,
            true,
            Some(true)
        ));
        assert!(!could_be_psk_mismatch(
            WifiState::Authenticating,
            SecurityType::Sae,
            false,
            true,
            Some(true)
        ));
    }

    #[test]
    fn scan_events_do_not_rearm_the_authentication_timeout() {
        assert!(!is_authentication_progress(&Nl80211Event::ScanStart));
        assert!(!is_authentication_progress(&Nl80211Event::NewScanResults));
        assert!(!is_authentication_progress(&Nl80211Event::Unknown(
            Nl80211Message {
                cmd: Nl80211Command::SchedScanResults,
                attributes: Vec::new(),
            }
        )));
        assert!(!is_authentication_progress(&Nl80211Event::Unknown(
            Nl80211Message {
                cmd: Nl80211Command::DelStation,
                attributes: Vec::new(),
            }
        )));
        // Authentication/4-way progress must still restart the timer.
        assert!(is_authentication_progress(&Nl80211Event::PortAuthorized));
    }

    #[test]
    fn association_loss_before_handshake_aborts_the_attempt() {
        assert!(association_lost_before_handshake(
            WifiState::Authenticating,
            true
        ));
        // Before the association response the event may be a delayed
        // teardown of the previous link, so it stays ignored.
        assert!(!association_lost_before_handshake(
            WifiState::Authenticating,
            false
        ));
        assert!(!association_lost_before_handshake(
            WifiState::ConnectedWithoutOffloadRekey,
            true
        ));
        assert!(!association_lost_before_handshake(
            WifiState::Scanning,
            true
        ));
    }

    #[test]
    fn only_an_installed_ptk_makes_message_1_a_rekey() {
        let mut fw = FourWayState::new_with_ap_ies(
            &[0u8; 32],
            MicAlg::AesCmac,
            [0x03; 6],
            [0x04; 6],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        assert!(!is_ptk_rekey(None));
        // A Message 2 send failure leaves this unfinished state behind;
        // the retransmitted Message 1 must still cache the PMKSA.
        assert!(
            !is_ptk_rekey(Some(&fw)),
            "an unfinished handshake is not a live-link rekey"
        );
        // Once Message 3 installed the PTK, the same state is a rekey.
        fw.set_ptk([0x33; 48]);
        assert!(
            is_ptk_rekey(Some(&fw)),
            "an installed PTK means a live-link rekey"
        );
    }

    #[test]
    fn port_authorized_only_applies_to_live_attempts() {
        assert!(port_authorized_applies(WifiState::Authenticating));
        assert!(port_authorized_applies(
            WifiState::ConnectedWithoutOffloadRekey
        ));
        assert!(!port_authorized_applies(WifiState::Scanning));
        assert!(!port_authorized_applies(WifiState::Failed));
        assert!(!port_authorized_applies(WifiState::FailedAuthentication));
        assert!(!port_authorized_applies(WifiState::Init));
    }
}
