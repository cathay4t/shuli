// SPDX-License-Identifier: Apache-2.0

use shuli_core::{
    WifiFourWayState, pmkid_sha1, pmkid_sha256, rsne_set_ext_key_id,
    rsne_set_ocvc,
};
use wl_nl80211::{Ieee80211Pmkid, Nl80211Pmksa, Nl80211UseMfp};

use super::{
    FastReconnect, PmksaEntry, WifiIface, WifiMicAlg, WifiState,
    request::{associate_request_plan, pmksa_set_attrs, rsne_for_security},
};
use crate::{WifiError, WifiSecurityType};

impl WifiIface {
    /// enable OCV on the 4-way state with our OCI derived
    /// from the BSS frequency, but only when the AP's RSNE actually
    /// advertises OCVC support. Otherwise Message 3 will never carry an
    /// OCI KDE and `verify_oci()` would unconditionally fail the
    /// handshake, so proceed without OCV instead (matches
    /// wpa_supplicant's `wpa_sm_ocv_enabled()`, which requires both the
    /// local config and the AP's OCVC bit). Returns false (and logs)
    /// only when OCV is otherwise usable but the frequency cannot be
    /// mapped to an OCI.
    pub(crate) fn enable_ocv(&self, fw: &mut WifiFourWayState) -> bool {
        if !self.link.network.ocv {
            return true;
        }
        if !self.link.bss_info.ap_ocv_capable() {
            log::warn!(
                "OCV requested but AP does not advertise OCVC support; \
                 proceeding without OCV"
            );
            return true;
        }
        match wl_nl80211::Ieee80211Oci::from_freq(self.link.bss_info.freq_mhz) {
            Some(oci) => {
                fw.set_ocv(true, oci, self.link.bss_info.freq_mhz);
                true
            }
            None => {
                log::warn!(
                    "OCV: cannot map BSS freq {} MHz to an OCI",
                    self.link.bss_info.freq_mhz
                );
                false
            }
        }
    }

    /// whether Extended Key ID should be requested for
    /// this 4-way handshake - both the network config and the AP's
    /// advertised RSN capability (bit 13) must agree, otherwise Message
    /// 3 will never carry a Key ID KDE and the handshake would
    /// unconditionally fail. Proceed without it (with a warning)
    /// instead, matching the same opportunistic gating as OCV.
    pub(crate) fn ext_key_id_enabled(&self) -> bool {
        if !self.link.network.ext_key_id {
            return false;
        }
        if !self.link.bss_info.ap_ext_key_id_capable() {
            log::warn!(
                "Extended Key ID requested but AP does not advertise support \
                 for it; proceeding without it"
            );
            return false;
        }
        true
    }

    /// Send `NL80211_CMD_ASSOCIATE` for the selected BSS.
    ///
    /// `ie` carries the RSN element built for the network's security mode
    /// (plus e.g. the OWE DH Parameter Element); empty for open networks.
    /// `mfp` requests management frame protection (IEEE 802.11w): required
    /// for SAE and OWE, optional for WPA2-PSK (MFPC), absent for open.
    pub(crate) async fn associate(
        &mut self,
        mut ie: Vec<u8>,
        mfp: Option<Nl80211UseMfp>,
    ) -> Result<(), WifiError> {
        // advertise the OCVC RSN capability when OCV is
        // enabled for this network.
        if self.link.network.ocv {
            rsne_set_ocvc(&mut ie, true);
        }
        if self.link.network.ext_key_id {
            rsne_set_ext_key_id(&mut ie, true);
        }
        let plan = associate_request_plan(
            self.core.nl.if_index,
            &self.link.network.ssid,
            self.link.bss_info.bssid,
            self.link.bss_info.freq_mhz,
            self.link.bss_info.security,
            ie,
            mfp,
            self.caps.control_port,
        )?;
        // The 4-way Message 2 must echo the WPA/RSN element sent in
        // the association request. SAE also sends an RSNXE, and OWE
        // sends a DH element that must not appear in Message 2.
        self.link.assoc_wpa_ie = plan.assoc_wpa_ie;
        self.core.nl.associate(plan.attrs).await
    }
}

impl WifiIface {
    /// The RSNE sent in the association request / 4-way Message 2 for the
    /// current security type, optionally carrying a PMKID (PMKSA caching).
    /// Both sites must stay byte-identical - the AP verifies that.
    pub(crate) fn rsne_with_pmkid(&self, pmkid: Option<[u8; 16]>) -> Vec<u8> {
        rsne_for_security(
            self.link.bss_info.security,
            self.link.bss_info.group_mgmt_cipher,
            pmkid,
        )
    }

    /// associate with the cached PMKID in the RSNE so the AP can
    /// skip the full authentication. MFP stays required for SAE and is
    /// requested on MFP-capable WPA2-PSK APs, matching the full-auth
    /// association.
    pub(crate) async fn associate_with_pmksa(&mut self) {
        let Some(entry) = self.link.pmksa_in_use.clone() else {
            return;
        };
        log::info!(
            "open-system AUTHENTICATE ok - sending ASSOCIATE with cached PMKID"
        );
        let ie = self.rsne_with_pmkid(Some(entry.pmkid));
        let mfp = match self.link.bss_info.security {
            WifiSecurityType::Sae
            | WifiSecurityType::SaeExtKey
            | WifiSecurityType::FtSaeExtKey => Some(Nl80211UseMfp::Required),
            _ => self
                .link
                .bss_info
                .ap_mfp_capable()
                .then_some(Nl80211UseMfp::Required),
        };
        if let Err(e) = self.associate(ie, mfp).await {
            log::warn!("ASSOCIATE with cached PMKID failed: {e}");
            self.pmksa_fallback().await;
        }
    }

    /// fallback: the AP rejected the cached PMKID (association
    /// rejected) or the handshake over the cached PMK failed (stale
    /// entry). Drop the entry from both caches and retry immediately
    /// with full authentication.
    pub(crate) async fn pmksa_fallback(&mut self) {
        if let Some(entry) = self.link.pmksa_in_use.take() {
            self.pmksa_cache.invalidate(
                &entry.ssid,
                entry.bssid,
                entry.security,
            );
            self.driver_del_pmksa(&entry).await;
        }
        if let Err(e) = self.send_out_auth_request().await {
            log::warn!("PMKSA fallback authentication failed: {e}");
            self.state = WifiState::Failed;
        } else {
            self.state = WifiState::Authenticating;
        }
    }

    /// Drop a cached PMKSA after an MLME timeout and request a fresh scan
    /// before attempting full authentication.
    ///
    /// mac80211 removes the BSS from cfg80211's scan cache when
    /// authentication or association times out. A direct
    /// `NL80211_CMD_AUTHENTICATE` to the same BSSID then fails with
    /// `-ENOENT`. Rescanning first re-adds the BSS so the normal selection
    /// path can retry it with full SAE/PSK authentication.
    pub(crate) async fn pmksa_fallback_after_timeout(&mut self) {
        if let Some(entry) = self.link.pmksa_in_use.take() {
            self.pmksa_cache.invalidate(
                &entry.ssid,
                entry.bssid,
                entry.security,
            );
            self.driver_del_pmksa(&entry).await;
        }
        self.fast_reconnect = Some(FastReconnect::ScanNow);
        self.state = WifiState::Failed;
    }

    /// the 4-way handshake proved the PMK - remember the PMKSA for
    /// the next reconnect/roam and hand it to the driver's PMKSA cache.
    /// A reused entry keeps its original lifetime (wpa_supplicant
    /// behaviour): only a full authentication refreshes it.
    pub(crate) async fn cache_pmksa(&mut self) {
        let reused = self.link.pmksa_in_use.is_some();
        let entry = match self.link.pmksa_in_use.take() {
            Some(entry) => entry,
            None => {
                let (pmk, pmkid, mic_alg) = match self.link.bss_info.security {
                    // SAE: the PMKID is derived by the SAE exchange
                    // itself (L(val, 0, 128)); the AP caches that one.
                    WifiSecurityType::Sae => {
                        let Some((pmk, pmkid)) = self
                            .auth
                            .method
                            .as_ref()
                            .and_then(|a| a.pmk().zip(a.pmkid()))
                        else {
                            return;
                        };
                        (pmk, pmkid, WifiMicAlg::AesCmac)
                    }
                    // SAE-EXT-KEY: same SAE PMK/PMKID derivation; the
                    // 4-way MIC is HMAC-SHA256 (AKM-defined).
                    WifiSecurityType::SaeExtKey => {
                        let Some((pmk, pmkid)) = self
                            .auth
                            .method
                            .as_ref()
                            .and_then(|a| a.pmk().zip(a.pmkid()))
                        else {
                            return;
                        };
                        (pmk, pmkid, WifiMicAlg::HmacSha256)
                    }
                    // WPA2-PSK: PMKID = Truncate-128(HMAC-SHA1(PMK,
                    // "PMK Name" || AA || SPA)), 802.11-2020 §9.4.2.25.3.
                    WifiSecurityType::Wpa2Psk => {
                        let Some(pmk) = self.auth.psk_pmk else {
                            return;
                        };
                        (
                            pmk,
                            pmkid_sha1(
                                &pmk,
                                &self.link.bss_info.bssid,
                                &self.core.nl.mac,
                            ),
                            WifiMicAlg::HmacSha1,
                        )
                    }
                    // PSK-SHA256: PMKID = Truncate-128(HMAC-SHA256(PMK,
                    // "PMK Name" || AA || SPA)).
                    WifiSecurityType::Wpa2PskSha256 => {
                        let Some(pmk) = self.auth.psk_pmk else {
                            return;
                        };
                        (
                            pmk,
                            pmkid_sha256(
                                &pmk,
                                &self.link.bss_info.bssid,
                                &self.core.nl.mac,
                            ),
                            WifiMicAlg::AesCmac,
                        )
                    }
                    _ => return,
                };
                PmksaEntry::new(
                    self.link.network.ssid.clone(),
                    self.link.bss_info.bssid,
                    self.link.bss_info.security,
                    pmkid,
                    pmk,
                    mic_alg,
                )
            }
        };
        // Offload with the *remaining* lifetime so a reused entry (e.g.
        // one synthesized for OKC and never given to the driver) cannot
        // outlive its userspace expiry in the driver cache.
        self.driver_set_pmksa(&entry).await;
        if reused {
            log::info!(
                "PMKSA reused: ssid={}, bssid={:02x?} (lifetime kept)",
                entry.ssid,
                entry.bssid
            );
        } else {
            log::info!(
                "PMKSA cached: ssid={}, bssid={:02x?}",
                entry.ssid,
                entry.bssid
            );
        }
        self.pmksa_cache.insert(entry);
    }

    /// Hand a PMKSA entry to the driver/firmware cache
    /// (`NL80211_CMD_SET_PMKSA`). Best effort: mac80211-based drivers
    /// (including mac80211_hwsim) return `-EOPNOTSUPP`, and the
    /// userspace cache works without them.
    pub(crate) async fn driver_set_pmksa(&mut self, entry: &PmksaEntry) {
        let attrs = pmksa_set_attrs(
            self.core.nl.if_index,
            entry.bssid,
            entry.pmkid,
            entry.pmk,
            entry.remaining_lifetime_secs(),
            entry.remaining_reauth_percent(),
        );
        match self.core.nl.set_pmksa(attrs).await {
            Ok(()) => log::info!("PMKSA offloaded to driver"),
            Err(e) => log::debug!("driver PMKSA cache not available: {e}"),
        }
    }

    /// Drop every cached PMKSA for `ssid` from both the userspace and
    /// the driver/firmware cache, e.g. because the network's password or
    /// EAP credentials changed (or the network was removed). Keeping an
    /// entry derived from the old credentials could otherwise be offered
    /// to the AP on the next connection.
    pub(crate) async fn invalidate_pmksa_for_ssid(&mut self, ssid: &str) {
        let removed = self.pmksa_cache.remove_ssid(ssid);
        if self
            .link
            .pmksa_in_use
            .as_ref()
            .is_some_and(|entry| entry.ssid == ssid)
        {
            self.link.pmksa_in_use = None;
        }
        for entry in removed {
            log::info!(
                "dropping cached PMKSA for ssid={}, bssid={:02x?}",
                entry.ssid,
                entry.bssid
            );
            self.driver_del_pmksa(&entry).await;
        }
    }

    /// Drop a PMKSA entry from the driver/firmware cache
    /// (`NL80211_CMD_DEL_PMKSA`), best effort.
    pub(crate) async fn driver_del_pmksa(&mut self, entry: &PmksaEntry) {
        let attrs = Nl80211Pmksa::new(self.core.nl.if_index)
            .pmkid(Ieee80211Pmkid(entry.pmkid))
            .mac(entry.bssid)
            .build();
        if let Err(e) = self.core.nl.del_pmksa(attrs).await {
            log::debug!("driver del_pmksa not available: {e}");
        }
    }
}
