// SPDX-License-Identifier: Apache-2.0

//! Authentication method abstraction.
//!
//! The connection flow in `client.rs` only knows [`AuthMethod`]: build the
//! initial AUTHENTICATE payload, feed in incoming authentication frames, and
//! collect PMK/PMKID once authenticated. SAE (WPA3-Personal) is implemented
//! today; WPA2-PSK (no pre-association exchange, PMK derived from the
//! passphrase) and EAP/802.1X plug in here without touching the client flow.

use crate::{
    ETH_ALEN, ErrorKind, WifiError, WifiIface,
    client::{
        ControlPortMode,
        request::{
            ConnectionEntry, connection_entry, open_system_auth_attrs,
            sae_auth_attrs,
        },
    },
    crypto::sae::SaeAuth,
    scan::SecurityType,
};
#[cfg(feature = "enterprise")]
use crate::{
    EapConfig,
    eap::EapPeer,
    eap_tls::{EapTlsConfig, EapTlsMethod},
};

/// What the client should do after processing an authentication frame.
#[derive(Debug)]
pub(crate) enum AuthAction {
    /// Keep waiting for more authentication frames.
    Continue,
    /// Send this confirmation frame back to the AP.
    SendConfirm(Vec<u8>),
    /// The AP demanded an anti-clogging token (status 76): re-send the
    /// SAE commit with the carried token bytes.
    SendCommitWithToken(Vec<u8>),
    /// The H2E commit was rejected (e.g. by an HnP-only AP) and the
    /// network allows it: restart the SAE exchange with
    /// hunting-and-pecking.
    RetryWithHnp,
    /// The AP rejected the SAE commit with a transient status (e.g. 30
    /// "refused temporarily"). Per 802.11-2020 §12.4.8.6.4 (Committed
    /// state) the rejection is silently discarded and the commit is
    /// retransmitted on the SAE retransmission timer; only after the
    /// Sync counter is exhausted does the instance give up and the
    /// client restart the connection on the short backoff.
    RetryTemporarily,
    /// Authentication succeeded; proceed to association.
    Complete,
}

/// The pre-association authentication method in use.
/// Enterprise EAP runs after association and does not need a
/// pre-association [`AuthMethod`].
pub(crate) enum AuthMethod {
    Sae(SaeAuth),
}

impl AuthMethod {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new_sae(
        password: &str,
        ssid: &str,
        sta_mac: [u8; ETH_ALEN],
        bssid: [u8; ETH_ALEN],
        h2e: bool,
        hnp_fallback: bool,
        password_id: Option<&str>,
    ) -> Result<Self, WifiError> {
        Self::new_sae_group(
            19,
            password,
            ssid,
            sta_mac,
            bssid,
            h2e,
            hnp_fallback,
            password_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_sae_group(
        group: u16,
        password: &str,
        ssid: &str,
        sta_mac: [u8; ETH_ALEN],
        bssid: [u8; ETH_ALEN],
        h2e: bool,
        hnp_fallback: bool,
        password_id: Option<&str>,
    ) -> Result<Self, WifiError> {
        Ok(AuthMethod::Sae(SaeAuth::new_with_group(
            group,
            password,
            ssid,
            sta_mac,
            bssid,
            h2e,
            hnp_fallback,
            password_id,
        )?))
    }

    /// Set the AKM Suite Selector for SAE-EXT-KEY commits.
    pub(crate) fn set_akm_selector(&mut self, selector: Option<[u8; 4]>) {
        match self {
            AuthMethod::Sae(sae) => sae.set_akm_selector(selector),
        }
    }

    /// Build the initial AUTHENTICATE payload (SAE commit for WPA3).
    pub(crate) fn initial_frame(&mut self) -> Result<Vec<u8>, WifiError> {
        match self {
            AuthMethod::Sae(sae) => Ok(sae.build_init_auth_msg()),
        }
    }

    /// Re-run the SAE commit with the AP's anti-clogging token appended
    /// (status 76 retry).
    pub(crate) fn commit_with_token(
        &mut self,
        token: &[u8],
    ) -> Result<Vec<u8>, WifiError> {
        match self {
            AuthMethod::Sae(sae) => sae.build_commit_with_token(token),
        }
    }

    /// Process an authentication frame received from the AP.
    pub(crate) fn process_frame(
        &mut self,
        auth_seq: u16,
        status: u16,
        payload: &[u8],
    ) -> Result<AuthAction, WifiError> {
        match self {
            AuthMethod::Sae(sae) => {
                process_sae_frame(sae, auth_seq, status, payload)
            }
        }
    }

    pub(crate) fn pmk(&self) -> Option<[u8; 32]> {
        match self {
            AuthMethod::Sae(sae) => sae.pmk(),
        }
    }

    /// PMKID of the completed authentication; consumed by the PMKSA
    /// cache.
    #[allow(dead_code)]
    pub(crate) fn pmkid(&self) -> Option<[u8; 16]> {
        match self {
            AuthMethod::Sae(sae) => sae.pmkid(),
        }
    }
}

/// SAE exchange: commit (transaction 1) then confirm (transaction 2).
fn process_sae_frame(
    sae: &mut SaeAuth,
    auth_seq: u16,
    status: u16,
    payload: &[u8],
) -> Result<AuthAction, WifiError> {
    // Once SAE has completed we may already have sent ASSOCIATE; ignore any
    // further (retransmitted) SAE frames instead of re-firing association.
    if sae.confirmed() {
        return Ok(AuthAction::Continue);
    }

    // anti-clogging token required (status 76): re-send the commit
    // with the token, which sits after the group in the payload (in the
    // Anti-Clogging Token Container element for H2E).
    if auth_seq == 1 && status == crate::crypto::sae::SAE_STATUS_ANTI_CLOGGING {
        let token = crate::crypto::sae::parse_anti_clogging_token(
            sae.is_h2e(),
            payload,
        )?;
        return Ok(AuthAction::SendCommitWithToken(token));
    }

    // status 123 = unknown password identifier (missing or
    // wrong).  Fail cleanly instead of retrying: the identifier is
    // included in every commit when configured, so a 123 here means the
    // AP does not accept our identifier.
    if auth_seq == 1
        && status == crate::crypto::sae::SAE_STATUS_UNKNOWN_PASSWORD_IDENTIFIER
    {
        return Err(WifiError::new(
            ErrorKind::AuthFailed,
            "SAE auth failed: unknown password identifier",
        ));
    }

    // status 15 = challenge failure. hostapd answers the STA's SAE
    // confirm with this status when the confirm verification failed,
    // which for a password-protected network means the configured
    // passphrase is wrong.
    if auth_seq == 2 && status == 15 {
        return Err(WifiError::new(
            ErrorKind::WrongPassword,
            "wrong password (SAE confirm rejected by AP)",
        ));
    }

    // status 127 = SAE-PK required.  shuli does not
    // implement the SAE-PK crypto (PWE + ECDSA confirm signature) yet,
    // so fail cleanly instead of looping with regular SAE.
    if auth_seq == 1 && status == 127 {
        return Err(WifiError::new(
            ErrorKind::AuthFailed,
            "SAE-PK required by AP but shuli does not implement SAE-PK",
        ));
    }

    // Some APs answer the SAE commit with a status that only means
    // "try again shortly" - e.g. 30 (refused temporarily), 17 (no more
    // STAs), or 802.11e channel-condition refusals. 802.11-2020
    // §12.4.8.6.4: "If the Status is some other nonzero value, the
    // frame shall be silently discarded and the t0 (retransmission)
    // timer shall be set" - the SAE layer re-sends the same commit on
    // the retransmission timer (dot11RSNASAERetransPeriod, 2 s) up to
    // `dot11RSNASAESync` times, it does not fail the whole connection
    // on the first rejection. The previous behavior instead backed off
    // for the long `RETRY_AUTH_SEC` interval, which made the client
    // look hung until the daemon was restarted.
    if auth_seq == 1 && is_temporary_reject_status(status) {
        log::info!(
            "SAE commit temporarily rejected (status {status}); \
             retransmitting on the SAE retransmission timer"
        );
        return Ok(AuthAction::RetryTemporarily);
    }

    const SAE_STATUS_H2E: u16 = 126;
    let status_ok = match auth_seq {
        1 => status == 0 || status == SAE_STATUS_H2E,
        _ => status == 0,
    };
    if !status_ok {
        // an HnP-only AP rejects the H2E commit with a failure
        // status; fall back to hunting-and-pecking when allowed.
        if auth_seq == 1 && sae.is_h2e() && sae.hnp_fallback_allowed() {
            log::info!(
                "SAE H2E commit rejected (status {status}); retrying with \
                 hunting-and-pecking"
            );
            return Ok(AuthAction::RetryWithHnp);
        }
        return Err(WifiError::new(
            ErrorKind::AuthFailed,
            format!("SAE auth failed: seq={auth_seq} status={status}"),
        ));
    }

    match auth_seq {
        // AP commit: body is group(2 LE) || scalar || element.
        1 => {
            if payload.len() < 2 {
                return Err(WifiError::new(
                    ErrorKind::AuthFailed,
                    format!("SAE commit too short: {} bytes", payload.len()),
                ));
            }
            let group = u16::from_le_bytes([payload[0], payload[1]]);
            if group != sae.group_id() {
                return Err(WifiError::new(
                    ErrorKind::AuthFailed,
                    format!("unsupported SAE group {group}"),
                ));
            }
            let Some((scalar_len, element_len)) =
                crate::crypto::sae::sae_group_lengths(group)
            else {
                return Err(WifiError::new(
                    ErrorKind::AuthFailed,
                    format!("unsupported SAE group {group}"),
                ));
            };
            if payload.len() < 2 + scalar_len + element_len {
                return Err(WifiError::new(
                    ErrorKind::AuthFailed,
                    format!("SAE commit too short: {} bytes", payload.len()),
                ));
            }
            let scalar_end = 2 + scalar_len;
            let element_end = scalar_end + element_len;
            let confirm = sae.process_commit_with_elements(
                &payload[2..scalar_end],
                &payload[scalar_end..element_end],
                &payload[element_end..],
            )?;
            Ok(AuthAction::SendConfirm(confirm))
        }
        // AP confirm: send_confirm(2 LE) || CN(32). SAE is done.
        2 => {
            sae.process_confirm(payload)?;
            Ok(AuthAction::Complete)
        }
        _ => Ok(AuthAction::Continue),
    }
}

/// Statuses an AP uses to refuse authentication/association
/// temporarily; the client should retry after a short backoff instead
/// of treating them as fatal credential failures.
pub(crate) fn is_temporary_reject_status(status: u16) -> bool {
    matches!(
        status,
        17  // AP unable to handle additional STAs
        | 30 // refused temporarily / association rejected temporarily
        | 32 // unspecified QoS failure
        | 33 // denied due to insufficient bandwidth
        | 34 // denied due to poor channel conditions
        | 35 // denied because QoS is not supported
    )
}
// coverage: integration-only-start
impl WifiIface {
    /// Build an EAP-TLS method, reusing the parsed rustls client
    /// configuration until the network's EAP settings change.
    ///
    /// Reading and parsing the CA, client certificate and private key is
    /// expensive, and a reconnect loop would otherwise repeat it on
    /// every attempt. The cached value is keyed by the full
    /// [`EapConfig`], so an identity, path or server-name change rebuilds
    /// it; a change to the *content* of an unchanged certificate file is
    /// picked up on the next client start or network update.
    #[cfg(feature = "enterprise")]
    fn eap_tls_method(
        &mut self,
        eap_cfg: &EapConfig,
    ) -> Result<EapTlsMethod, WifiError> {
        if !self
            .eap_tls_config
            .as_ref()
            .is_some_and(|(cached, _)| cached == eap_cfg)
        {
            let parsed = EapTlsConfig::from_config(eap_cfg)?;
            self.eap_tls_config = Some((eap_cfg.clone(), parsed));
        }
        self.eap_tls_config
            .as_ref()
            .expect("EAP-TLS config was just cached")
            .1
            .new_method()
    }

    /// Start authentication with the selected BSS.
    ///
    /// PMKSA cache hit: send open-system AUTHENTICATE and
    /// associate with the cached PMKID, skipping the full SAE exchange.
    ///
    /// Open networks: send open-system AUTHENTICATE (no auth method, no
    /// SAE).  The `Authenticated` event handler proceeds to associate.
    ///
    /// SAE networks: create a fresh SAE auth method and send the commit.
    pub(crate) async fn send_out_auth_request(
        &mut self,
    ) -> Result<(), WifiError> {
        let attempt = self.attempt_generation.bump();
        log::debug!("starting connection attempt generation {attempt}");
        // The kernel connection quality monitor is armed for one
        // association only. Reset here so every direct authentication
        // path, including same-BSS fast reconnect, re-arms it after the
        // new association completes.
        self.roam.reset_cqm();
        self.auth.method = None;
        self.link.assoc_done = false;
        self.link.fourway = None;
        self.link.ptk_rekey = false;
        // A new connection attempt starts a fresh SAE/PSK exchange, so the
        // previous attempt's FT key hierarchy (PMK-R0/R1, derived from the
        // old PMK) is invalid. Keeping it would let an early 4-way Message 1
        // (arriving before the association response) answer with a stale
        // PMK-R1 and stall the handshake.
        self.link.ft = None;
        self.auth.psk_pmk = None;
        self.link.pmksa_in_use = None;
        self.link.pending_msg1 = None;
        self.link.pending_eap = None;
        self.roam.ft_roam = None;
        self.auth.sae_commit_sent = false;
        self.auth.sae_sync = 0;
        self.auth.sae_commit_auth_data.clear();
        self.auth.sae_confirm_sent = false;
        self.auth.sae_confirm_auth_data.clear();
        self.auth.sae_hnp_attempted = false;
        #[cfg(feature = "enterprise")]
        {
            self.auth.eap_peer = None;
        }
        self.auth.eap_pmk = None;
        // Do not clear `pending_connect_failures`: a duplicate CONNECT
        // failure of the previous association response may still be in
        // flight and must stay suppressed even though this attempt has
        // already started.
        self.link.assoc_wpa_ie.clear();

        #[cfg(feature = "enterprise")]
        {
            // WPA-Enterprise runs EAP over the control port after
            // association. Prepare the peer now so the first
            // EAP-Request/Identity finds it ready.
            if matches!(
                self.link.bss_info.security,
                SecurityType::Wpa2Ent | SecurityType::Wpa2EntSha256
            ) {
                let eap_cfg =
                    self.link.network.eap.clone().ok_or_else(|| {
                        WifiError::new(
                            ErrorKind::InvalidConfig,
                            format!(
                                "{:?} network requires EAP credentials",
                                self.link.bss_info.security
                            ),
                        )
                    })?;
                let method = self.eap_tls_method(&eap_cfg)?;
                let mut peer = EapPeer::new(eap_cfg.identity.clone());
                peer.set_method(Box::new(method));
                self.auth.eap_peer = Some(peer);
            }
        }

        // a cached PMKSA for the selected BSS replaces the full
        // authentication (SAE) with open-system auth + a PMKID-bearing
        // RSNE at association time.
        if matches!(
            self.link.bss_info.security,
            SecurityType::Sae
                | SecurityType::SaeExtKey
                | SecurityType::Wpa2Psk
                | SecurityType::Wpa2PskSha256
                | SecurityType::FtSae
                | SecurityType::FtSaeExtKey
                | SecurityType::FtPsk
        ) && let Some(entry) = self.pmksa_cache.lookup(
            &self.link.network.ssid,
            self.link.bss_info.bssid,
            self.link.bss_info.security,
        ) {
            log::info!(
                "PMKSA cache hit for BSSID {:02x?} (pmkid {:02x?}); skipping \
                 full authentication",
                self.link.bss_info.bssid,
                entry.pmkid
            );
            self.link.pmksa_in_use = Some(entry);
        } else if let Some(entry) = self.pmksa_cache.lookup_past_reauth(
            &self.link.network.ssid,
            self.link.bss_info.bssid,
            self.link.bss_info.security,
        ) {
            // wpa_supplicant withdraws the PMKID from the driver once
            // the reauthentication threshold passed; the userspace
            // entry is kept until it expires so its original lifetime
            // is never extended.
            log::info!(
                "PMKSA for BSSID {:02x?} passed its 70% reauthentication \
                 threshold; running full authentication",
                self.link.bss_info.bssid
            );
            self.driver_del_pmksa(&entry).await;
        }

        // PSK/FT-PSK derive the PMK from the passphrase before the
        // association so the 4-way handshake can start immediately (and
        // so FullMAC CONNECT can pass it to firmware when offload is
        // enabled).
        if self.link.pmksa_in_use.is_none()
            && matches!(
                self.link.bss_info.security,
                SecurityType::Wpa2Psk
                    | SecurityType::Wpa2PskSha256
                    | SecurityType::FtPsk
            )
        {
            let password =
                self.link.network.password.as_deref().ok_or_else(|| {
                    WifiError::new(
                        ErrorKind::InvalidConfig,
                        "password required for WPA2-PSK",
                    )
                })?;
            self.auth.psk_pmk = Some(crate::crypto::kdf::pbkdf2_pmk(
                password,
                &self.link.network.ssid,
            ));
        }

        if self.link.bss_info.security != SecurityType::Open
            && self.caps.control_port == ControlPortMode::RawEapol
        {
            // A SoftMAC wiphy without CONTROL_PORT_OVER_NL80211 also
            // needs the raw PAE socket; open it before the first frame.
            self.ensure_control_port()?;
        }

        let entry = connection_entry(
            self.link.bss_info.security,
            self.caps.mlme,
            self.link.pmksa_in_use.is_some(),
        )
        .map_err(|reason| {
            WifiError::new(ErrorKind::NoSupport, reason.to_string())
                .with_ssid(self.link.network.ssid.clone())
        })?;
        match entry {
            ConnectionEntry::FullMacConnect => {
                return self.send_out_connect_request().await;
            }
            ConnectionEntry::OpenSystemAuthenticate => {
                // Open-system authentication: open, OWE, WPA2-PSK,
                // FT-PSK, and cached-PMKSA connections. OWE's DH
                // exchange happens in the association
                // request/response; the PSK AKMs derive the PMK from
                // the passphrase via PBKDF2.
                log::info!(
                    "open-system AUTHENTICATE ({:?} network)",
                    self.link.bss_info.security
                );
                let attrs = open_system_auth_attrs(
                    self.core.nl.if_index,
                    &self.link.network.ssid,
                    self.link.bss_info.bssid,
                    self.link.bss_info.freq_mhz,
                );
                return self.core.nl.authenticate(attrs).await;
            }
            ConnectionEntry::SaeAuthenticate => {}
        }

        let password =
            self.link.network.password.as_deref().ok_or_else(|| {
                WifiError::new(
                    ErrorKind::InvalidConfig,
                    "password required for encrypted network",
                )
            })?;
        // `Auto` follows the AP's RSNXE from the scan instead of
        // guessing H2E first - an AP that never advertises H2E support
        // (or advertises none at all) gets hunting-and-pecking on the
        // very first commit, instead of one shuli discovers only after
        // the H2E commit is silently dropped and times out.
        let ap_supports_h2e = self.link.bss_info.ap_supports_sae_h2e();
        log::debug!(
            "AP RSNXE advertises SAE H2E: {ap_supports_h2e} (sae_pwe={:?})",
            self.link.network.sae_pwe
        );
        let ext_key = matches!(
            self.link.bss_info.security,
            SecurityType::SaeExtKey | SecurityType::FtSaeExtKey
        );
        let mut method = AuthMethod::new_sae_group(
            self.link.network.sae_group,
            password,
            &self.link.network.ssid,
            self.core.nl.mac,
            self.link.bss_info.bssid,
            ext_key
                || self.link.network.sae_pwe.starts_h2e(ap_supports_h2e)
                || self.link.network.sae_password_id.is_some(),
            !ext_key
                && self.link.network.sae_pwe.allows_hnp_fallback()
                && self.link.network.sae_password_id.is_none(),
            self.link.network.sae_password_id.as_deref(),
        )?;
        if ext_key {
            // AKM 24/25 require hash-to-element and an AKM Suite
            // Selector in every commit (802.11-2024 §12.4.5.1).
            method.set_akm_selector(Some(match self.link.bss_info.security {
                SecurityType::SaeExtKey => [0x00, 0x0f, 0xac, 0x18],
                _ => [0x00, 0x0f, 0xac, 0x19],
            }));
        }
        self.auth.method = Some(method);

        let auth_data = self.auth.method.as_mut().unwrap().initial_frame()?;
        // NL80211_ATTR_AUTH_DATA: SAE commit (trans||status||body).
        let attrs = sae_auth_attrs(
            self.core.nl.if_index,
            &self.link.network.ssid,
            self.link.bss_info.bssid,
            self.link.bss_info.freq_mhz,
            auth_data.clone(),
        );
        self.core.nl.authenticate(attrs).await?;
        // remember the commit so a lost frame is answered with a
        // retransmission (SAE Sync) instead of a full rescan cycle.
        self.auth.sae_commit_sent = true;
        self.auth.sae_sync = 0;
        self.auth.sae_commit_auth_data = auth_data;
        Ok(())
    }
}
// coverage: integration-only-end
