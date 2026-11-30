// SPDX-License-Identifier: Apache-2.0

//! AP-side WPA2-PSK / WPA2-PSK-SHA256 authenticator (4-way handshake).

use std::{collections::HashMap, path::Path};

use shuli_core::{
    ErrorKind, WifiError,
    wifi_crypto::{
        ft::{PmkR1, derive_ft_ptk},
        handshake4::{MicAlg, aes_cmac, aes_key_wrap},
        kdf,
    },
};
use subtle::ConstantTimeEq;
use wl_nl80211::Ieee80211EapolKeyFrame;

use crate::config::{BssConfig, Cipher, SecurityMode};

const KEY_INFO_PAIRWISE: u16 = 0x0008;
const KEY_INFO_INSTALL: u16 = 0x0040;
const KEY_INFO_ACK: u16 = 0x0080;
const KEY_INFO_MIC: u16 = 0x0100;
const KEY_INFO_SECURE: u16 = 0x0200;
const KEY_INFO_ENCRYPTED_DATA: u16 = 0x1000;

const KCK_LEN: usize = 16;
const KEK_LEN: usize = 16;
const TK_LEN: usize = 16;
const PTK_LEN: usize = KCK_LEN + KEK_LEN + TK_LEN;

const KDE_OUI_IEEE: [u8; 3] = [0x00, 0x0f, 0xac];
const KDE_OUI_WFA: [u8; 3] = [0x50, 0x6f, 0x9a];
const KDE_TYPE_GTK: u8 = 1;
const KDE_TYPE_IGTK: u8 = 9;
const KDE_TYPE_KEY_ID: u8 = 10;
const WFA_KDE_TYPE_TRANSITION_DISABLE: u8 = 0x20;

/// Group keys installed for every station of a BSS.
#[derive(Debug, Clone)]
pub(crate) struct GroupKeys {
    pub(crate) gtk: Vec<u8>,
    pub(crate) gtk_index: u8,
    pub(crate) igtk: Vec<u8>,
    pub(crate) igtk_index: u8,
}

impl GroupKeys {
    /// Generate the GTK/IGTK once per BSS. Every station that associates
    /// with the BSS must receive these same keys: generating them per
    /// station would install a new default key on the interface and
    /// silently break the group traffic of the stations already joined.
    pub(crate) fn new(security: &crate::config::SecurityConfig) -> Self {
        let igtk_len = match security.group_mgmt_cipher {
            Cipher::BipGmac256 => 32,
            _ => 16,
        };
        let mut gtk = vec![0u8; 16];
        let mut igtk = vec![0u8; igtk_len];
        getrandom::fill(&mut gtk).expect("RNG");
        getrandom::fill(&mut igtk).expect("RNG");
        Self {
            gtk,
            gtk_index: 1,
            igtk,
            igtk_index: 4,
        }
    }

    /// Generate replacement keys while alternating key indices so stations
    /// can keep receiving with the previous key until they install the new
    /// one.
    pub(crate) fn rotate(
        &self,
        security: &crate::config::SecurityConfig,
    ) -> Self {
        let mut next = Self::new(security);
        next.gtk_index = if self.gtk_index == 1 { 2 } else { 1 };
        next.igtk_index = if self.igtk_index == 4 { 5 } else { 4 };
        next
    }
}

/// Per-BSS PSK authentication parameters.
#[derive(Debug, Clone)]
pub(crate) struct PskAuth {
    pub(crate) pmk: [u8; 32],
    pub(crate) mic_alg: MicAlg,
    pub(crate) desc_version: u16,
    pub(crate) mfp: bool,
    pub(crate) group: GroupKeys,
    pub(crate) transition_disable: Option<u8>,
    pub(crate) extended_key_id: bool,
    pub(crate) rsne: Vec<u8>,
    pub(crate) rsnxe: Vec<u8>,
    pub(crate) ft_pmk_r1: Option<PmkR1>,
}

/// Derive the WPA2-PSK PMK from the configured passphrase, or decode
/// the 64-hex-digit raw PMK form.
pub(crate) fn psk_pmk(
    security: &crate::config::SecurityConfig,
    ssid: &str,
) -> Option<[u8; 32]> {
    let passphrase = security.passphrase.as_deref()?;
    psk_to_pmk(passphrase, ssid).ok()
}

fn psk_to_pmk(psk: &str, ssid: &str) -> Result<[u8; 32], WifiError> {
    if psk.len() == 64 && psk.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut pmk = [0u8; 32];
        for (i, chunk) in psk.as_bytes().chunks_exact(2).enumerate() {
            let text = std::str::from_utf8(chunk).map_err(|e| {
                WifiError::new(ErrorKind::InvalidConfig, e.to_string())
            })?;
            pmk[i] = u8::from_str_radix(text, 16).map_err(|e| {
                WifiError::new(
                    ErrorKind::InvalidConfig,
                    format!("invalid hexadecimal PSK: {e}"),
                )
            })?;
        }
        Ok(pmk)
    } else if (8..=63).contains(&psk.len())
        && psk.bytes().all(|b| b.is_ascii() && !b.is_ascii_control())
    {
        Ok(kdf::pbkdf2_pmk(psk, ssid))
    } else {
        Err(WifiError::new(
            ErrorKind::InvalidConfig,
            "PSK must be 8..=63 printable ASCII characters or 64 hex digits",
        ))
    }
}

/// File-backed per-station PSKs resolved to PMKs at startup.
pub(crate) struct PskFile {
    entries: HashMap<[u8; 6], [u8; 32]>,
}

impl PskFile {
    pub(crate) fn load(path: &Path, ssid: &str) -> Result<Self, WifiError> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            WifiError::new(
                ErrorKind::InvalidConfig,
                format!("failed to read wpa_psk_file {}: {e}", path.display()),
            )
        })?;
        let mut entries = HashMap::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() != 2 {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    format!(
                        "{}:{}: expected `MAC PSK`",
                        path.display(),
                        index + 1
                    ),
                ));
            }
            let mac = parse_mac(fields[0]).map_err(|e| {
                WifiError::new(
                    ErrorKind::InvalidConfig,
                    format!("{}:{}: {e}", path.display(), index + 1),
                )
            })?;
            let pmk = psk_to_pmk(fields[1], ssid).map_err(|e| {
                WifiError::new(
                    e.kind,
                    format!("{}:{}: {}", path.display(), index + 1, e.msg),
                )
            })?;
            if entries.insert(mac, pmk).is_some() {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    format!(
                        "{}:{}: duplicate MAC {}",
                        path.display(),
                        index + 1,
                        fields[0]
                    ),
                ));
            }
        }
        if entries.is_empty() {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                format!("wpa_psk_file {} has no entries", path.display()),
            ));
        }
        Ok(Self { entries })
    }

    pub(crate) fn lookup(&self, mac: [u8; 6]) -> Option<[u8; 32]> {
        self.entries
            .get(&mac)
            .or_else(|| self.entries.get(&[0u8; 6]))
            .copied()
    }
}

fn parse_mac(value: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address {value}"));
    }
    let mut mac = [0u8; 6];
    for (index, part) in parts.iter().enumerate() {
        mac[index] = u8::from_str_radix(part, 16)
            .map_err(|e| format!("invalid MAC address {value}: {e}"))?;
    }
    Ok(mac)
}

impl PskAuth {
    /// Build the PSK authenticator for a BSS, or `None` for non-PSK modes.
    pub(crate) fn from_bss(bss: &BssConfig, group: GroupKeys) -> Option<Self> {
        let security = &bss.security;
        let (desc_version, mic_alg) = match security.mode {
            SecurityMode::Wpa2Psk => (2, MicAlg::HmacSha1),
            SecurityMode::Wpa2PskSha256 => (3, MicAlg::AesCmac),
            _ => return None,
        };
        let pmk = psk_pmk(security, &bss.ssid)?;
        let mfp = security.pmf != crate::config::Pmf::Disabled;
        Some(Self {
            pmk,
            mic_alg,
            desc_version,
            mfp,
            group,
            transition_disable: security.transition_disable,
            extended_key_id: security.extended_key_id,
            rsne: super::ies::rsne(bss).unwrap_or_default(),
            rsnxe: super::ies::rsnxe(bss),
            ft_pmk_r1: None,
        })
    }

    /// Build the 4-way parameters from an already-derived PMK (SAE,
    /// OWE, EAP, or a cached PMKSA).
    pub(crate) fn from_parts(
        bss: &BssConfig,
        pmk: [u8; 32],
        mic_alg: MicAlg,
        desc_version: u16,
        mfp: bool,
        group: &GroupKeys,
    ) -> Self {
        let security = &bss.security;
        Self {
            pmk,
            mic_alg,
            desc_version,
            mfp,
            group: group.clone(),
            transition_disable: security.transition_disable,
            extended_key_id: security.extended_key_id,
            rsne: super::ies::rsne(bss).unwrap_or_default(),
            rsnxe: super::ies::rsnxe(bss),
            ft_pmk_r1: None,
        }
    }

    pub(crate) fn from_pmk(
        bss: &BssConfig,
        pmk: [u8; 32],
        group: &GroupKeys,
    ) -> Option<Self> {
        let security = &bss.security;
        let (desc_version, mic_alg) = match security.mode {
            SecurityMode::Wpa2Psk => (2, MicAlg::HmacSha1),
            SecurityMode::Wpa2PskSha256 => (3, MicAlg::AesCmac),
            _ => return None,
        };
        Some(Self {
            pmk,
            mic_alg,
            desc_version,
            mfp: security.pmf != crate::config::Pmf::Disabled,
            group: group.clone(),
            transition_disable: security.transition_disable,
            extended_key_id: security.extended_key_id,
            rsne: super::ies::rsne(bss).unwrap_or_default(),
            rsnxe: super::ies::rsnxe(bss),
            ft_pmk_r1: None,
        })
    }

    /// Build the 4-way parameters for an FT AKM: the PTK comes from the
    /// PMK-R1 hierarchy instead of a plain PMK.
    pub(crate) fn from_ft(
        bss: &BssConfig,
        pmk_r1: PmkR1,
        mic_alg: MicAlg,
        desc_version: u16,
        group: &GroupKeys,
    ) -> Self {
        let security = &bss.security;
        Self {
            pmk: [0u8; 32],
            mic_alg,
            desc_version,
            mfp: true,
            group: group.clone(),
            transition_disable: security.transition_disable,
            extended_key_id: security.extended_key_id,
            rsne: super::ies::rsne(bss).unwrap_or_default(),
            rsnxe: super::ies::rsnxe(bss),
            ft_pmk_r1: Some(pmk_r1),
        }
    }
}

/// Per-station 4-way handshake state.
#[derive(Debug, Clone)]
pub(crate) struct StaHandshake {
    pub(crate) anonce: [u8; 32],
    pub(crate) snonce: Option<[u8; 32]>,
    pub(crate) replay: u64,
    pub(crate) ptk: Option<Vec<u8>>,
    pub(crate) msg1: Vec<u8>,
    pub(crate) msg3: Option<Vec<u8>>,
    pub(crate) authorized: bool,
    pub(crate) keys_installed: bool,
}

impl StaHandshake {
    pub(crate) fn new(
        auth: &PskAuth,
        bssid: [u8; 6],
        sta: [u8; 6],
    ) -> Result<Self, WifiError> {
        Self::new_with_replay(auth, bssid, sta, 1)
    }

    pub(crate) fn new_with_replay(
        auth: &PskAuth,
        bssid: [u8; 6],
        sta: [u8; 6],
        replay: u64,
    ) -> Result<Self, WifiError> {
        let _ = (bssid, sta);
        let mut anonce = [0u8; 32];
        getrandom::fill(&mut anonce).expect("RNG");
        let msg1 = Ieee80211EapolKeyFrame::build(
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | auth.desc_version,
            0,
            replay,
            &anonce,
            &[0u8; 16],
            &[0u8; 8],
            &[0u8; 8],
            &[0u8; 16],
            &[],
        );
        Ok(Self {
            anonce,
            snonce: None,
            replay,
            ptk: None,
            msg1,
            msg3: None,
            authorized: false,
            keys_installed: false,
        })
    }

    pub(crate) fn kck(&self) -> Option<&[u8]> {
        self.ptk.as_ref().map(|ptk| &ptk[..KCK_LEN])
    }

    fn kek(&self) -> Option<[u8; KEK_LEN]> {
        let ptk = self.ptk.as_ref()?;
        let mut kek = [0u8; KEK_LEN];
        kek.copy_from_slice(&ptk[KCK_LEN..KCK_LEN + KEK_LEN]);
        Some(kek)
    }

    pub(crate) fn tk(&self) -> Option<[u8; TK_LEN]> {
        let ptk = self.ptk.as_ref()?;
        let mut tk = [0u8; TK_LEN];
        tk.copy_from_slice(&ptk[KCK_LEN + KEK_LEN..]);
        Some(tk)
    }
}

pub(crate) fn derive_ptk(
    pmk: &[u8; 32],
    ft_pmk_r1: Option<&PmkR1>,
    bssid: [u8; 6],
    sta: [u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    mic_alg: MicAlg,
) -> Vec<u8> {
    if let Some(pmk_r1) = ft_pmk_r1 {
        return derive_ft_ptk(pmk_r1, snonce, anonce, bssid, sta).to_vec();
    }
    let (mac1, mac2) = if bssid < sta {
        (bssid, sta)
    } else {
        (sta, bssid)
    };
    let (nonce1, nonce2) = if anonce < snonce {
        (*anonce, *snonce)
    } else {
        (*snonce, *anonce)
    };
    let mut context = Vec::with_capacity(76);
    context.extend_from_slice(&mac1);
    context.extend_from_slice(&mac2);
    context.extend_from_slice(&nonce1);
    context.extend_from_slice(&nonce2);
    match mic_alg {
        MicAlg::HmacSha1 => {
            kdf::prf_sha1(pmk, "Pairwise key expansion", &context, PTK_LEN)
        }
        _ => kdf::kdf(pmk, "Pairwise key expansion", &context, PTK_LEN),
    }
}

fn compute_mic(
    alg: MicAlg,
    kck: &[u8; 16],
    pdu: &[u8],
) -> Result<[u8; 16], WifiError> {
    match alg {
        MicAlg::AesCmac => aes_cmac(kck, pdu),
        MicAlg::HmacSha1 => Ok(kdf::hmac_sha1_mic(kck, pdu)),
        MicAlg::HmacSha256 => Ok(kdf::hmac_sha256_mic(kck, pdu)),
    }
}

fn add_kde(out: &mut Vec<u8>, oui: [u8; 3], kde_type: u8, data: &[u8]) {
    out.push(221);
    out.push((4 + data.len()) as u8);
    out.extend_from_slice(&oui);
    out.push(kde_type);
    out.extend_from_slice(data);
}

fn gtk_kde(gtk: &[u8], index: u8) -> Vec<u8> {
    let mut data = Vec::with_capacity(2 + gtk.len());
    data.push(index & 0x03);
    data.push(0);
    data.extend_from_slice(gtk);
    let mut out = Vec::new();
    add_kde(&mut out, KDE_OUI_IEEE, KDE_TYPE_GTK, &data);
    out
}

fn igtk_kde(igtk: &[u8], index: u8) -> Vec<u8> {
    let mut data = Vec::with_capacity(8 + igtk.len());
    data.push(index);
    data.push(0);
    data.extend_from_slice(&[0u8; 6]); // IPN
    data.extend_from_slice(igtk);
    let mut out = Vec::new();
    add_kde(&mut out, KDE_OUI_IEEE, KDE_TYPE_IGTK, &data);
    out
}

fn key_id_kde(key_id: u8) -> Vec<u8> {
    let mut out = Vec::new();
    add_kde(&mut out, KDE_OUI_IEEE, KDE_TYPE_KEY_ID, &[key_id, 0]);
    out
}

fn transition_disable_kde(bitmap: u8) -> Vec<u8> {
    let mut out = Vec::new();
    add_kde(
        &mut out,
        KDE_OUI_WFA,
        WFA_KDE_TYPE_TRANSITION_DISABLE,
        &[bitmap],
    );
    out
}

fn build_key_data(auth: &PskAuth, sta_mfp: bool) -> Vec<u8> {
    let mut plain = auth.rsne.clone();
    plain.extend_from_slice(&auth.rsnxe);
    plain.extend_from_slice(&gtk_kde(&auth.group.gtk, auth.group.gtk_index));
    if sta_mfp {
        plain.extend_from_slice(&igtk_kde(
            &auth.group.igtk,
            auth.group.igtk_index,
        ));
    }
    if let Some(bitmap) = auth.transition_disable {
        plain.extend_from_slice(&transition_disable_kde(bitmap));
    }
    if auth.extended_key_id {
        plain.extend_from_slice(&key_id_kde(0));
    }
    while plain.len() % 8 != 0 {
        plain.push(0xdd);
    }
    plain
}

fn group_key_data(auth: &PskAuth) -> Vec<u8> {
    let mut plain = gtk_kde(&auth.group.gtk, auth.group.gtk_index);
    if auth.mfp {
        plain.extend_from_slice(&igtk_kde(
            &auth.group.igtk,
            auth.group.igtk_index,
        ));
    }
    while plain.len() % 8 != 0 {
        plain.push(0xdd);
    }
    plain
}

fn ptk_parts(ptk: &[u8]) -> Result<([u8; KCK_LEN], [u8; KEK_LEN]), WifiError> {
    if ptk.len() < KCK_LEN + KEK_LEN {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "installed PTK is too short",
        ));
    }
    let mut kck = [0u8; KCK_LEN];
    kck.copy_from_slice(&ptk[..KCK_LEN]);
    let mut kek = [0u8; KEK_LEN];
    kek.copy_from_slice(&ptk[KCK_LEN..KCK_LEN + KEK_LEN]);
    Ok((kck, kek))
}

/// Build Group Key Handshake Message 1 with a rotated GTK/IGTK.
pub(crate) fn build_group_msg1(
    auth: &PskAuth,
    ptk: &[u8],
    replay: u64,
) -> Result<Vec<u8>, WifiError> {
    let (kck, kek) = ptk_parts(ptk)?;
    let key_data = aes_key_wrap(&kek, &group_key_data(auth))?;
    let key_info = KEY_INFO_ACK
        | KEY_INFO_MIC
        | KEY_INFO_SECURE
        | KEY_INFO_ENCRYPTED_DATA
        | auth.desc_version;
    let mut msg1 = Ieee80211EapolKeyFrame::build(
        key_info,
        0,
        replay,
        &[0u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        &key_data,
    );
    let mic = compute_mic(
        auth.mic_alg,
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg1),
    )?;
    Ieee80211EapolKeyFrame::set_mic(&mut msg1, &mic);
    Ok(msg1)
}

/// Verify a station's Group Key Handshake Message 2.
pub(crate) fn process_group_msg2(
    auth: &PskAuth,
    ptk: &[u8],
    replay: u64,
    frame: &Ieee80211EapolKeyFrame,
) -> Result<(), WifiError> {
    if frame.is_pairwise()
        || !frame.has_mic()
        || !frame.is_secure()
        || frame.has_ack()
        || frame.is_encrypted_data()
    {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "Group Message 2 has invalid key info",
        ));
    }
    if frame.replay_counter != replay {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            format!(
                "Group Message 2 replay counter {} does not match {replay}",
                frame.replay_counter
            ),
        ));
    }
    let (kck, _) = ptk_parts(ptk)?;
    let expected = compute_mic(
        auth.mic_alg,
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&frame.raw),
    )?;
    if !bool::from(expected.ct_eq(&frame.key_mic)) {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "Group Message 2 MIC mismatch",
        ));
    }
    Ok(())
}

/// Process Message 2 and return Message 3 (MIC applied).
pub(crate) fn process_msg2(
    auth: &PskAuth,
    state: &mut StaHandshake,
    bssid: [u8; 6],
    sta: [u8; 6],
    frame: &Ieee80211EapolKeyFrame,
) -> Result<Vec<u8>, WifiError> {
    if !frame.is_pairwise() || !frame.has_mic() || frame.has_ack() {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "Message 2 has invalid key info",
        ));
    }
    if frame.replay_counter != state.replay
        && state.snonce != Some(frame.key_nonce)
    {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            format!(
                "Message 2 replay counter {} does not match {}",
                frame.replay_counter, state.replay
            ),
        ));
    }
    if frame.desc_version() != auth.desc_version {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            format!(
                "Message 2 descriptor version {} does not match {}",
                frame.desc_version(),
                auth.desc_version
            ),
        ));
    }
    state.snonce = Some(frame.key_nonce);
    let ptk = derive_ptk(
        &auth.pmk,
        auth.ft_pmk_r1.as_ref(),
        bssid,
        sta,
        &state.anonce,
        &frame.key_nonce,
        auth.mic_alg,
    );
    state.ptk = Some(ptk);
    let kck: [u8; 16] = state
        .kck()
        .ok_or_else(|| {
            WifiError::new(ErrorKind::HandshakeFailed, "PTK not derived")
        })?
        .try_into()
        .expect("KCK is 16 octets");
    let expected = compute_mic(
        auth.mic_alg,
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&frame.raw),
    )?;
    if !bool::from(expected.ct_eq(&frame.key_mic)) {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "Message 2 MIC mismatch",
        ));
    }

    let kek = state.kek().ok_or_else(|| {
        WifiError::new(ErrorKind::HandshakeFailed, "KEK not derived")
    })?;
    let plain = build_key_data(auth, auth.mfp);
    let encrypted = aes_key_wrap(&kek, &plain)?;

    state.replay += 1;
    let key_info = KEY_INFO_PAIRWISE
        | KEY_INFO_INSTALL
        | KEY_INFO_ACK
        | KEY_INFO_MIC
        | KEY_INFO_SECURE
        | KEY_INFO_ENCRYPTED_DATA
        | auth.desc_version;
    let mut msg3 = Ieee80211EapolKeyFrame::build(
        key_info,
        0,
        state.replay,
        &state.anonce,
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        &encrypted,
    );
    let mic = compute_mic(
        auth.mic_alg,
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3),
    )?;
    Ieee80211EapolKeyFrame::set_mic(&mut msg3, &mic);
    state.msg3 = Some(msg3.clone());
    Ok(msg3)
}

/// Process Message 4. Returns true when the station becomes authorized.
pub(crate) fn process_msg4(
    auth: &PskAuth,
    state: &mut StaHandshake,
    frame: &Ieee80211EapolKeyFrame,
) -> Result<bool, WifiError> {
    if !frame.is_pairwise() || !frame.has_mic() || frame.has_ack() {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "Message 4 has invalid key info",
        ));
    }
    if state.authorized {
        return Ok(false);
    }
    let kck: [u8; 16] = state
        .kck()
        .ok_or_else(|| {
            WifiError::new(ErrorKind::HandshakeFailed, "PTK not derived")
        })?
        .try_into()
        .expect("KCK is 16 octets");
    let expected = compute_mic(
        auth.mic_alg,
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&frame.raw),
    )?;
    if !bool::from(expected.ct_eq(&frame.key_mic)) {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "Message 4 MIC mismatch",
        ));
    }
    state.authorized = true;
    Ok(true)
}

/// Parse a client Message 2/4 control-port frame.
pub(crate) fn parse_key_frame(
    payload: &[u8],
) -> Option<Ieee80211EapolKeyFrame> {
    Ieee80211EapolKeyFrame::parse(payload)
}

/// Whether the key info denotes Message 2 (MIC, no ACK, pairwise).
pub(crate) fn is_msg2(frame: &Ieee80211EapolKeyFrame) -> bool {
    frame.is_pairwise()
        && frame.has_mic()
        && !frame.has_ack()
        && !frame.is_secure()
}

/// Whether the key info denotes Message 4 (MIC, secure, no ACK).
pub(crate) fn is_msg4(frame: &Ieee80211EapolKeyFrame) -> bool {
    frame.is_pairwise()
        && frame.has_mic()
        && !frame.has_ack()
        && frame.is_secure()
}

pub(crate) fn is_group_msg2(frame: &Ieee80211EapolKeyFrame) -> bool {
    !frame.is_pairwise()
        && frame.has_mic()
        && !frame.has_ack()
        && frame.is_secure()
        && !frame.is_encrypted_data()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shuli_core::wifi_crypto::handshake4::aes_key_unwrap;
    use wl_nl80211::parse_key_data_kdes;

    use crate::config::{BssConfig, SecurityConfig};

    fn setup() -> (PskAuth, Vec<u8>) {
        let mut bss = BssConfig::new("Test-GTK-Rekey");
        bss.security = SecurityConfig {
            mode: SecurityMode::Wpa2PskSha256,
            passphrase: Some("12345678".to_string()),
            pmf: crate::config::Pmf::Optional,
            ..Default::default()
        };
        let mut group = GroupKeys::new(&bss.security);
        group.gtk = vec![0x11; 16];
        group.gtk_index = 1;
        group.igtk = vec![0x22; 16];
        group.igtk_index = 4;
        let auth = PskAuth::from_bss(&bss, group).unwrap();
        let mut ptk = vec![0u8; PTK_LEN];
        ptk[..KCK_LEN].fill(0x33);
        ptk[KCK_LEN..KCK_LEN + KEK_LEN].fill(0x44);
        ptk[KCK_LEN + KEK_LEN..].fill(0x55);
        (auth, ptk)
    }

    #[test]
    fn group_rekey_encrypts_rotated_keys_and_validates_message_2() {
        let (mut auth, ptk) = setup();
        auth.group = auth.group.rotate(&SecurityConfig {
            group_mgmt_cipher: Cipher::BipCmac128,
            ..Default::default()
        });
        let msg1 = build_group_msg1(&auth, &ptk, 7).unwrap();
        let parsed = Ieee80211EapolKeyFrame::parse(&msg1).unwrap();
        assert!(!parsed.is_pairwise());
        assert!(parsed.has_ack());
        assert!(parsed.has_mic());
        assert!(parsed.is_secure());
        assert!(parsed.is_encrypted_data());
        assert_eq!(parsed.replay_counter, 7);

        let mut kek = [0u8; KEK_LEN];
        kek.copy_from_slice(&ptk[KCK_LEN..KCK_LEN + KEK_LEN]);
        let plain = aes_key_unwrap(&kek, &parsed.key_data).unwrap();
        let kdes = parse_key_data_kdes(&plain);
        assert_eq!(kdes.gtk, Some((2, auth.group.gtk.clone())));
        assert_eq!(kdes.igtk.as_ref().map(|key| key.key_index), Some(5));

        let mut msg2 =
            Ieee80211EapolKeyFrame::build_group_message_2(7, &[0u8; 8], 3);
        let (kck, _) = ptk_parts(&ptk).unwrap();
        let mic = compute_mic(
            auth.mic_alg,
            &kck,
            &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2),
        )
        .unwrap();
        Ieee80211EapolKeyFrame::set_mic(&mut msg2, &mic);
        let parsed = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
        process_group_msg2(&auth, &ptk, 7, &parsed).unwrap();
    }

    #[test]
    fn per_station_psk_file_prefers_station_and_falls_back_to_wildcard() {
        let path = std::env::temp_dir().join(format!(
            "shuli-psk-file-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        std::fs::write(
            &path,
            "# station-specific\n\
             02:00:00:00:00:09 12345678\n\
             00:00:00:00:00:00 \
             000102030405060708090a0b0c0d0e0f\
             000102030405060708090a0b0c0d0e0f\n",
        )
        .unwrap();
        let file = PskFile::load(&path, "Test-PSK-File").unwrap();
        let station = [0x02, 0, 0, 0, 0, 9];
        assert_eq!(
            file.lookup(station),
            Some(kdf::pbkdf2_pmk("12345678", "Test-PSK-File"))
        );
        assert_eq!(
            file.lookup([0x02, 0, 0, 0, 0, 10]),
            Some([
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
                0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x00, 0x01, 0x02, 0x03,
                0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ])
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn per_station_psk_file_rejects_attributes_and_duplicates() {
        let path = std::env::temp_dir().join(format!(
            "shuli-invalid-psk-file-{}",
            std::process::id()
        ));
        std::fs::write(
            &path,
            "vlanid=7 02:00:00:00:00:09 12345678\n",
        )
        .unwrap();
        assert!(PskFile::load(&path, "Test").is_err());
        std::fs::write(
            &path,
            "02:00:00:00:00:09 12345678\n\
             02:00:00:00:00:09 87654321\n",
        )
        .unwrap();
        assert!(PskFile::load(&path, "Test").is_err());
        let _ = std::fs::remove_file(&path);
    }
}
