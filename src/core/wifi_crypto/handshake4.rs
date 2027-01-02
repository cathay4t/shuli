// SPDX-License-Identifier: Apache-2.0

//! 4-Way Handshake state machine and crypto operations (IEEE 802.11-2020
//! §12.7). Supports SAE AKM (00-0F-AC:8) and OWE AKM (00-0F-AC:18)
//! with CCMP-128:
//!   - PMK: 32 bytes
//!   - KCK: 16 bytes
//!   - KEK: 16 bytes
//!   - TK: 16 bytes (CCMP-128 temporal key)
//!
//! SAE uses KDF-Hash-Length + AES-CMAC MIC; OWE uses PRF + HMAC-SHA256
//! MIC (RFC 8110 Table 2).

use aes::Aes128;
use aes_kw::KwAes128;
use cmac::{Cmac, KeyInit, Mac};
use subtle::ConstantTimeEq;
use wl_nl80211::{Ieee80211EapolKeyFrame, Ieee80211Oci};

use crate::{
    CoreError, CoreErrorKind,
    wifi_crypto::kdf,
    wifi_wire::{
        EapolKeyFrameExt, Ieee80211KeyDataKdes, build_oci_kde,
        parse_key_data_kdes, rsne_match_ignore_pmkid,
    },
};

pub const KCK_LEN: usize = 16;
pub const KEK_LEN: usize = 16;
const TK_LEN: usize = 16;
const PTK_LEN: usize = KCK_LEN + KEK_LEN + TK_LEN;

pub const EAPOL_MIC_LEN: usize = 16;

/// MIC / KDF algorithm selection, determined by the AKM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WifiMicAlg {
    /// SAE (00-0F-AC:8): AES-CMAC MIC, KDF-Hash-Length PTK.
    AesCmac,
    /// OWE (00-0F-AC:18): HMAC-SHA256 MIC, KDF-Hash-Length PTK.
    HmacSha256,
    /// WPA2-PSK (00-0F-AC:2): HMAC-SHA1 MIC, PRF-SHA1 PTK.
    HmacSha1,
}

/// 4-Way Handshake state (supplicant side).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WifiFourWayState {
    pmk: [u8; 32],
    mac_sta: [u8; 6],
    mac_ap: [u8; 6],
    pub anonce: Option<[u8; 32]>,
    snonce: [u8; 32],
    pub ptk: Option<[u8; PTK_LEN]>,
    /// PTK derived from the Message 1 being negotiated. It becomes the
    /// live `ptk` only after Message 3's MIC proves the AP knows the
    /// PMK, so an unauthenticated/spoofed Message 1 cannot replace the
    /// keys of an established connection.
    pub tptk: Option<[u8; PTK_LEN]>,
    replay_counter: u64,
    replay_counter_set: bool,
    /// Replay counter of the Message 1 currently being negotiated.
    pending_replay_counter: Option<u64>,
    rsne: Vec<u8>,
    /// The AP's RSNE as seen in the beacon/probe response, for the
    /// Message 3 downgrade check (802.11-2020 §12.7.6.4; empty when the
    /// caller has none, which disables the check - unit tests).
    ap_rsne: Vec<u8>,
    /// The AP's RSNXE as seen in the beacon/probe response (empty when
    /// the AP advertises none).
    ap_rsnxe: Vec<u8>,
    gtk: Option<Vec<u8>>,
    gtk_index: u8,
    mic_alg: WifiMicAlg,
    /// Key Descriptor Version echoed from Message 1 (0 = AKM-defined,
    /// 2 = HMAC-SHA1 MIC, 3 = AES-128-CMAC MIC).
    desc_version: u16,
    /// FT key hierarchy input: when set (initial association with an FT
    /// AKM), the PTK comes from PMK-R1 instead of the PMK
    /// (802.11-2020 §12.8.2.3).
    ft_pmk_r1: Option<super::ft::WifiPmkR1>,
    /// OCV enabled (verify the AP's OCI in Messages 3 and
    /// group rekeys, and send our OCI in Message 2).
    ocv: bool,
    /// Our OCI (operating class, channel, segment) for OCV.
    oci: Option<Ieee80211Oci>,
    /// BSS frequency (MHz) the OCI must match.
    freq_mhz: u32,
    /// Extended Key ID for pairwise keys (driver must
    /// support it; enabled per network).
    ext_key_id: bool,
    /// The active pairwise key id (0/1) selected by the AP's Key ID
    /// KDE in Message 3, when Extended Key ID is in use.
    key_id: Option<u8>,
}

impl WifiFourWayState {
    /// Create the 4-way handshake state, recording the AP's RSNE/RSNXE
    /// from the beacon/probe response so Message 3 can be validated
    /// against them (RSNE downgrade protection, 802.11-2020 §12.7.6.4).
    /// Empty `ap_rsne` disables the downgrade check (unit tests building
    /// handshakes by hand).
    pub fn new_with_ap_ies(
        pmk: &[u8; 32],
        mic_alg: WifiMicAlg,
        mac_sta: [u8; 6],
        mac_ap: [u8; 6],
        rsne: Vec<u8>,
        ap_rsne: Vec<u8>,
        ap_rsnxe: Vec<u8>,
    ) -> Self {
        let mut snonce = [0u8; 32];
        getrandom::fill(&mut snonce).expect("RNG");
        Self {
            pmk: *pmk,
            mac_sta,
            mac_ap,
            anonce: None,
            snonce,
            ptk: None,
            tptk: None,
            replay_counter: 0,
            replay_counter_set: false,
            pending_replay_counter: None,
            rsne,
            ap_rsne,
            ap_rsnxe,
            gtk: None,
            gtk_index: 0,
            mic_alg,
            desc_version: 0,
            ft_pmk_r1: None,
            ocv: false,
            oci: None,
            freq_mhz: 0,
            ext_key_id: false,
            key_id: None,
        }
    }

    /// 4-way state for an initial association with an FT AKM (FT-PSK /
    /// FT-SAE / FT-SAE-EXT-KEY): the PTK is derived from PMK-R1 (which
    /// itself comes from PMK-R0 over the R1KH of the associated AP).  The
    /// MIC algorithm follows the AKM: AES-CMAC for FT-PSK and FT-SAE,
    /// HMAC-SHA-256 for FT-SAE-EXT-KEY (802.11-2024 Table 12-11).
    pub fn new_ft(
        ft_pmk_r1: super::ft::WifiPmkR1,
        mic_alg: WifiMicAlg,
        mac_sta: [u8; 6],
        mac_ap: [u8; 6],
        rsne: Vec<u8>,
        ap_rsne: Vec<u8>,
        ap_rsnxe: Vec<u8>,
    ) -> Self {
        let mut snonce = [0u8; 32];
        getrandom::fill(&mut snonce).expect("RNG");
        Self {
            pmk: [0u8; 32],
            mac_sta,
            mac_ap,
            anonce: None,
            snonce,
            ptk: None,
            tptk: None,
            replay_counter: 0,
            replay_counter_set: false,
            pending_replay_counter: None,
            rsne,
            ap_rsne,
            ap_rsnxe,
            gtk: None,
            gtk_index: 0,
            mic_alg,
            desc_version: 0,
            ft_pmk_r1: Some(ft_pmk_r1),
            ocv: false,
            oci: None,
            freq_mhz: 0,
            ext_key_id: false,
            key_id: None,
        }
    }

    /// enable OCV for this handshake with our OCI and the
    /// BSS frequency to validate against.
    pub fn set_ocv(&mut self, enabled: bool, oci: Ieee80211Oci, freq_mhz: u32) {
        self.ocv = enabled;
        self.oci = Some(oci);
        self.freq_mhz = freq_mhz;
    }

    /// enable Extended Key ID handling for this
    /// handshake.
    pub fn set_ext_key_id(&mut self, enabled: bool) {
        self.ext_key_id = enabled;
    }

    /// The pairwise key id (0/1) selected by the AP's Key ID KDE.
    pub fn key_id(&self) -> Option<u8> {
        self.key_id
    }

    pub fn derive_ptk(&self) -> [u8; PTK_LEN] {
        let anonce = self.anonce.expect("ANonce must be set");

        // FT: PTK = KDF-SHA256(PMK-R1, "FT-PTK", SNonce || ANonce ||
        // BSSID || STA-ADDR); the operand order is fixed by the spec.
        if let Some(ref pmk_r1) = self.ft_pmk_r1 {
            return super::ft::derive_ft_ptk(
                pmk_r1,
                &self.snonce,
                &anonce,
                self.mac_ap,
                self.mac_sta,
            );
        }

        let (mac1, mac2) =
            if u64_from_mac(&self.mac_ap) < u64_from_mac(&self.mac_sta) {
                (self.mac_ap, self.mac_sta)
            } else {
                (self.mac_sta, self.mac_ap)
            };

        let (nonce1, nonce2) = if anonce < self.snonce {
            (anonce, self.snonce)
        } else {
            (self.snonce, anonce)
        };

        let mut context = Vec::with_capacity(12 + 64);
        context.extend_from_slice(&mac1);
        context.extend_from_slice(&mac2);
        context.extend_from_slice(&nonce1);
        context.extend_from_slice(&nonce2);

        let result = match self.mic_alg {
            WifiMicAlg::HmacSha1 => kdf::prf_sha1(
                &self.pmk,
                "Pairwise key expansion",
                &context,
                PTK_LEN,
            ),
            _ => {
                kdf::kdf(&self.pmk, "Pairwise key expansion", &context, PTK_LEN)
            }
        };
        let mut ptk = [0u8; PTK_LEN];
        ptk.copy_from_slice(&result);
        ptk
    }

    /// Compute the EAPOL-Key MIC using the AKM-appropriate algorithm.
    fn compute_mic(
        &self,
        kck: &[u8; KCK_LEN],
        data: &[u8],
    ) -> Result<[u8; EAPOL_MIC_LEN], CoreError> {
        match self.mic_alg {
            WifiMicAlg::AesCmac => aes_cmac(kck, data),
            WifiMicAlg::HmacSha256 => Ok(kdf::hmac_sha256_mic(kck, data)),
            WifiMicAlg::HmacSha1 => Ok(kdf::hmac_sha1_mic(kck, data)),
        }
    }

    /// The key of the handshake currently in progress (staged PTK) or,
    /// when none is pending, the live PTK.
    fn handshake_ptk(&self) -> Option<[u8; PTK_LEN]> {
        self.tptk.or(self.ptk)
    }

    pub fn kck(&self) -> Option<[u8; KCK_LEN]> {
        self.handshake_ptk().map(|p| {
            let mut k = [0u8; KCK_LEN];
            k.copy_from_slice(&p[..KCK_LEN]);
            k
        })
    }

    pub fn kek(&self) -> Option<[u8; KEK_LEN]> {
        self.handshake_ptk().map(|p| {
            let mut k = [0u8; KEK_LEN];
            k.copy_from_slice(&p[KCK_LEN..KCK_LEN + KEK_LEN]);
            k
        })
    }

    /// KCK of the established PTK (ignores an unverified staged rekey).
    fn committed_kck(&self) -> Option<[u8; KCK_LEN]> {
        self.ptk.map(|p| {
            let mut k = [0u8; KCK_LEN];
            k.copy_from_slice(&p[..KCK_LEN]);
            k
        })
    }

    /// KEK of the established PTK (ignores an unverified staged rekey).
    fn committed_kek(&self) -> Option<[u8; KEK_LEN]> {
        self.ptk.map(|p| {
            let mut k = [0u8; KEK_LEN];
            k.copy_from_slice(&p[KCK_LEN..KCK_LEN + KEK_LEN]);
            k
        })
    }

    pub fn replay_counter_bytes(&self) -> [u8; 8] {
        self.replay_counter.to_be_bytes()
    }

    /// Overwrite the EAPOL replay counter with the value reported by the
    /// driver after it completed a GTK rekey while the host was suspended
    /// (`NL80211_CMD_SET_REKEY_OFFLOAD` MLME event).
    pub fn update_replay_counter(&mut self, replay_ctr: [u8; 8]) {
        self.replay_counter = u64::from_be_bytes(replay_ctr);
        self.replay_counter_set = true;
    }

    /// Install a pre-computed PTK. Used after an FT roam, where the PTK
    /// comes from the FT protocol instead of a 4-way Message 1/3 exchange;
    /// the group key handshake still needs the KCK/KEK from it.
    pub fn set_ptk(&mut self, ptk: [u8; PTK_LEN]) {
        self.ptk = Some(ptk);
        self.tptk = None;
    }

    /// Whether a PTK is already installed from a completed handshake (or
    /// an FT roam). A Message 1 that arrives while this is true is an
    /// AP-initiated PTK rekey of the live link; while it is false, the
    /// same Message 1 is a retransmission of the unfinished handshake.
    pub fn ptk_is_installed(&self) -> bool {
        self.ptk.is_some()
    }

    pub fn tk(&self) -> Option<[u8; TK_LEN]> {
        self.ptk.map(|p| {
            let mut k = [0u8; TK_LEN];
            k.copy_from_slice(&p[KCK_LEN + KEK_LEN..]);
            k
        })
    }

    pub fn gtk(&self) -> Option<&[u8]> {
        self.gtk.as_deref()
    }

    pub fn gtk_index(&self) -> u8 {
        self.gtk_index
    }

    /// Process Message 1 of the 4-way handshake (from AP, contains ANonce).
    /// Returns the serialized Message 2 PDU to send back. Message 2 echoes the
    /// AP's replay counter (802.11-2020 §12.7.6.2).
    ///
    /// A retransmitted Message 1 with the same ANonce and replay counter
    /// reuses the SNonce and returns the same Message 2.  A new Message 1
    /// (AP-initiated PTK rekey) starts a fresh handshake with a new
    /// SNonce/PTK (802.11-2024 §12.7.6.2).
    pub fn process_message_1(
        &mut self,
        anonce: &[u8; 32],
        replay_counter: u64,
        desc_version: u16,
    ) -> Result<Vec<u8>, CoreError> {
        if self.replay_counter_set && replay_counter <= self.replay_counter {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                format!(
                    "Message 1 replay counter {replay_counter} <= last                      accepted {}",
                    self.replay_counter
                ),
            ));
        }
        let duplicate = self.pending_replay_counter == Some(replay_counter)
            && self.anonce == Some(*anonce);
        if self.pending_replay_counter == Some(replay_counter) && !duplicate {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "Message 1 reused a replay counter with a new ANonce",
            ));
        }
        if !duplicate {
            getrandom::fill(&mut self.snonce).expect("RNG");
        }
        self.anonce = Some(*anonce);
        self.pending_replay_counter = Some(replay_counter);
        // Echo the Key Descriptor Version the AP negotiated in Message 1:
        // 0 (AKM-defined) for SAE/OWE, 2 (HMAC-SHA1) for WPA2-PSK and
        // 3 (AES-128-CMAC) for FT-PSK (802.11-2020 §12.7.2); hostapd
        // rejects a Message 2 that uses another version.
        self.desc_version = desc_version;
        // Stage the new PTK; Message 3's MIC is verified with it before
        // it replaces the live key.
        self.tptk = Some(self.derive_ptk());

        let kck = self.kck().unwrap();

        // Build Message 2 with a zeroed MIC, compute the MIC (AES-CMAC over the
        // entire EAPOL-Key PDU), then patch it in.
        let mut key_data = self.rsne.clone();
        if self.ocv
            && let Some(oci) = self.oci
        {
            key_data.extend_from_slice(&build_oci_kde(oci));
        }
        let mut msg2 = Ieee80211EapolKeyFrame::build_message_2(
            &self.snonce,
            replay_counter,
            &key_data,
            self.desc_version,
        );
        let mic = self.compute_mic(
            &kck,
            &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2),
        )?;
        Ieee80211EapolKeyFrame::set_mic(&mut msg2, &mic);

        Ok(msg2)
    }

    /// Process Message 3 of the 4-way handshake.
    /// Returns the Message 4 PDU and the KDEs parsed from the (decrypted)
    /// key data: the GTK plus, on PMF-enabled APs, the IGTK / BIGTK and
    /// the AP's RSNE / RSNXE (validated against the beacon copy for
    /// downgrade protection before returning).
    pub fn process_message_3(
        &mut self,
        frame: &Ieee80211EapolKeyFrame,
    ) -> Result<(Vec<u8>, Ieee80211KeyDataKdes), CoreError> {
        let pending_counter = self.pending_replay_counter.ok_or_else(|| {
            CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "Message 3 without a preceding Message 1",
            )
        })?;
        // 802.11-2020 §12.7.6.4: the replay counter must be at least the
        // pending Message 1 counter, and an already accepted Message 3 is
        // discarded.
        if frame.replay_counter < pending_counter
            || (self.replay_counter_set
                && frame.replay_counter <= self.replay_counter)
        {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                format!(
                    "Message 3 replay counter {} is not newer than the                      handshake counter {pending_counter}",
                    frame.replay_counter
                ),
            ));
        }
        if self.anonce != Some(frame.key_nonce) {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "Message 3 Key Nonce does not match the ANonce from                  Message 1",
            ));
        }

        let kck = self.kck().ok_or_else(|| {
            CoreError::new(CoreErrorKind::HandshakeFailed, "PTK not derived")
        })?;

        // Verify MIC over the received PDU with the MIC field zeroed.
        let expected = self.compute_mic(&kck, &frame.pdu_zero_mic())?;
        if !bool::from(expected.as_slice().ct_eq(frame.key_mic.as_slice())) {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "MIC mismatch",
            ));
        }
        // Unwrap the key data and parse its KDEs: GTK plus (with PMF) the
        // IGTK / BIGTK and the AP's RSNE / RSNXE.
        let mut kdes = Ieee80211KeyDataKdes::default();
        let plain = if !frame.key_data.is_empty() {
            let kek = self.kek().ok_or_else(|| {
                CoreError::new(
                    CoreErrorKind::HandshakeFailed,
                    "KEK not derived",
                )
            })?;
            if !frame.is_encrypted_data() {
                return Err(CoreError::new(
                    CoreErrorKind::HandshakeFailed,
                    "Message 3 key data is not encrypted",
                ));
            }
            let plain = aes_key_unwrap(&kek, &frame.key_data)?;
            kdes = parse_key_data_kdes(&plain);
            Some(plain)
        } else {
            None
        };
        // Every security check below must also apply to an empty Key
        // Data field, which otherwise bypasses OCV, Extended Key ID, and
        // RSNE/RSNXE downgrade protection.
        if self.ocv {
            crate::wifi_crypto::ocv::verify_oci(
                plain.as_deref().unwrap_or(&[]),
                self.freq_mhz,
            )?;
        }
        // Extended Key ID - the AP must send a Key ID
        // KDE (0/1) when it negotiated the feature; anything else
        // fails the handshake.
        if self.ext_key_id {
            let key_id = kdes.key_id.ok_or_else(|| {
                CoreError::new(
                    CoreErrorKind::HandshakeFailed,
                    "Extended Key ID handshake without a Key ID KDE",
                )
            })?;
            if key_id > 1 {
                return Err(CoreError::new(
                    CoreErrorKind::HandshakeFailed,
                    format!("invalid Extended Key ID {key_id}"),
                ));
            }
            self.key_id = Some(key_id);
        } else {
            self.key_id = None;
        }
        // fail the handshake when the AP's RSNE / RSNXE in
        // Message 3 differ from the beacon/probe response copies
        // (802.11-2020 §12.7.6.4 downgrade protection).
        self.validate_ap_ies(&kdes)?;
        if let Some((idx, gtk)) = &kdes.gtk {
            self.gtk_index = *idx;
            self.gtk = Some(gtk.clone());
        }
        // Commit replay and pending counters only after all validation
        // succeeded.
        self.replay_counter = frame.replay_counter;
        self.replay_counter_set = true;
        self.pending_replay_counter = None;

        // Message 3 is authentic: promote the staged PTK.
        if let Some(tptk) = self.tptk.take() {
            self.ptk = Some(tptk);
        }

        // Build Message 4 (zeroed MIC) and compute its MIC.
        let mut msg4 = Ieee80211EapolKeyFrame::build_message_4(
            &self.snonce,
            self.replay_counter,
            self.desc_version,
        );
        let mic = self.compute_mic(
            &kck,
            &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg4),
        )?;
        Ieee80211EapolKeyFrame::set_mic(&mut msg4, &mic);

        Ok((msg4, kdes))
    }

    /// RSNE / RSNXE downgrade check for Message 3. Skipped when no
    /// AP RSNE was recorded (e.g. unit tests building handshakes by hand).
    fn validate_ap_ies(
        &self,
        kdes: &Ieee80211KeyDataKdes,
    ) -> Result<(), CoreError> {
        if self.ap_rsne.is_empty() {
            return Ok(());
        }
        let Some(rsne) = &kdes.rsne else {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "Message 3 key data carries no RSNE",
            ));
        };
        // FT AKMs append PMKR1Name as the RSNE's PMKID in Message 3,
        // which the beacon RSNE lacks; compare while ignoring the PMKID
        // list there (wpa_supplicant compares strictly otherwise).
        let rsne_ok = if self.ft_pmk_r1.is_some() {
            rsne_match_ignore_pmkid(rsne, &self.ap_rsne)
        } else {
            rsne == &self.ap_rsne
        };
        if !rsne_ok {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                format!(
                    "RSNE downgrade detected: Message 3 RSNE {rsne:02x?} \
                     differs from beacon RSNE {:02x?}",
                    self.ap_rsne
                ),
            ));
        }
        if !self.ap_rsnxe.is_empty()
            && kdes.rsnxe.as_deref() != Some(&self.ap_rsnxe[..])
        {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                format!(
                    "RSNXE downgrade detected: Message 3 RSNXE {:02x?} \
                     differs from beacon RSNXE {:02x?}",
                    kdes.rsnxe, self.ap_rsnxe
                ),
            ));
        }
        Ok(())
    }

    /// Process a Group Key Handshake Message 1 (a GTK rekey initiated by the
    /// AP after the connection is up). Verifies the MIC with the existing KCK,
    /// unwraps the new GTK with the KEK, updates the stored GTK/index, and
    /// returns the Group Message 2 PDU to send back.
    pub fn process_group_rekey(
        &mut self,
        frame: &Ieee80211EapolKeyFrame,
    ) -> Result<(Vec<u8>, Ieee80211KeyDataKdes), CoreError> {
        // 802.11-2020 §12.7.7.1: replay counter must be strictly greater
        // than the last accepted value.
        if frame.replay_counter <= self.replay_counter {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                format!(
                    "group rekey replay counter {} <= last accepted {}",
                    frame.replay_counter, self.replay_counter
                ),
            ));
        }

        let kck = self.committed_kck().ok_or_else(|| {
            CoreError::new(CoreErrorKind::HandshakeFailed, "PTK not derived")
        })?;

        // Verify MIC over the received PDU with the MIC field zeroed.
        let expected = self.compute_mic(&kck, &frame.pdu_zero_mic())?;
        if !bool::from(expected.as_slice().ct_eq(frame.key_mic.as_slice())) {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "group rekey MIC mismatch",
            ));
        }
        self.replay_counter = frame.replay_counter;
        self.replay_counter_set = true;

        // Decrypt/extract the new GTK from the key data KDEs.
        if frame.key_data.is_empty() {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "group rekey carries no key data",
            ));
        }
        let kek = self.committed_kek().ok_or_else(|| {
            CoreError::new(CoreErrorKind::HandshakeFailed, "KEK not derived")
        })?;
        if !frame.is_encrypted_data() {
            return Err(CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "group rekey key data is not encrypted",
            ));
        }
        let plain = aes_key_unwrap(&kek, &frame.key_data)?;
        // verify the AP's OCI in the group rekey too.
        if self.ocv {
            crate::wifi_crypto::ocv::verify_oci(&plain, self.freq_mhz)?;
        }
        let kdes = parse_key_data_kdes(&plain);
        let (idx, gtk) = kdes.gtk.as_ref().ok_or_else(|| {
            CoreError::new(
                CoreErrorKind::HandshakeFailed,
                "no GTK KDE in group rekey",
            )
        })?;
        self.gtk_index = *idx;
        self.gtk = Some(gtk.clone());

        // Build Group Message 2 (zeroed MIC) and compute its MIC. Under
        // OCV the supplicant includes its OCI KDE in Key Data just like
        // the 4-way handshake messages.
        let mut key_data = Vec::new();
        if self.ocv
            && let Some(oci) = self.oci
        {
            key_data.extend_from_slice(&build_oci_kde(oci));
        }
        let mut msg2 = Ieee80211EapolKeyFrame::build_group_message_2(
            self.replay_counter,
            &key_data,
            frame.desc_version(),
        );
        let mic = self.compute_mic(
            &kck,
            &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2),
        )?;
        Ieee80211EapolKeyFrame::set_mic(&mut msg2, &mic);

        Ok((msg2, kdes))
    }
}

/// Compute AES-128-CMAC over arbitrary bytes (the EAPOL-Key MIC for the SAE
/// AKM with CCMP-128).
pub fn aes_cmac(
    kck: &[u8; KCK_LEN],
    data: &[u8],
) -> Result<[u8; EAPOL_MIC_LEN], CoreError> {
    let mut mac =
        <Cmac<Aes128> as KeyInit>::new_from_slice(kck).map_err(|e| {
            CoreError::new(CoreErrorKind::HandshakeFailed, e.to_string())
        })?;
    mac.update(data);
    let tag = mac.finalize().into_bytes();
    let mut mic = [0u8; EAPOL_MIC_LEN];
    mic.copy_from_slice(&tag);
    Ok(mic)
}

/// AES Key Wrap (RFC 3394 / NIST SP 800-38F) for GTK delivery in the
/// AP's 4-way handshake Message 3. The plaintext must be a multiple of 8
/// octets (callers pad with `0xdd` first, like hostapd).
pub fn aes_key_wrap(
    kek_bytes: &[u8; KEK_LEN],
    plain: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if plain.is_empty() || !plain.len().is_multiple_of(8) {
        return Err(CoreError::new(
            CoreErrorKind::HandshakeFailed,
            "invalid key-wrap plaintext length",
        ));
    }
    let mut out = vec![0u8; plain.len() + 8];
    let kek = KwAes128::new(&(*kek_bytes).into());
    kek.wrap_key(plain, &mut out).map_err(|e| {
        CoreError::new(CoreErrorKind::HandshakeFailed, format!("key wrap: {e}"))
    })?;
    Ok(out)
}

/// AES Key Unwrap (RFC 3394 / NIST SP 800-38F) for GTK extraction.
pub fn aes_key_unwrap(
    kek_bytes: &[u8; KEK_LEN],
    wrapped: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if wrapped.len() < 16 || !wrapped.len().is_multiple_of(8) {
        return Err(CoreError::new(
            CoreErrorKind::HandshakeFailed,
            "invalid wrapped key length",
        ));
    }
    let out_len = wrapped.len() - 8;
    let mut out = vec![0u8; out_len];
    let kek = KwAes128::new(&(*kek_bytes).into());
    kek.unwrap_key(wrapped, &mut out).map_err(|e| {
        CoreError::new(
            CoreErrorKind::HandshakeFailed,
            format!("key unwrap: {e}"),
        )
    })?;
    Ok(out)
}

fn u64_from_mac(mac: &[u8; 6]) -> u64 {
    let mut buf = [0u8; 8];
    buf[2..8].copy_from_slice(mac);
    u64::from_be_bytes(buf)
}
