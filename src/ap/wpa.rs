// SPDX-License-Identifier: Apache-2.0

//! AP-side WPA2-PSK / WPA2-PSK-SHA256 authenticator (4-way handshake).

use std::{collections::HashMap, path::Path};

use netlink_packet_core::Parseable;
use shuli_core::{
    EapolKeyFrameExt, ErrorKind, WifiError, WifiMicAlg, WifiPmkR1, aes_cmac,
    aes_key_wrap, build_oci_kde, derive_ft_ptk, hmac_sha1_mic, hmac_sha256_mic,
    kdf, pbkdf2_pmk, prf_sha1, verify_oci,
};
use subtle::ConstantTimeEq;
use wl_nl80211::{Ieee80211EapolKeyFrame, Ieee80211Oci};

use crate::config::{ApBssConfig, ApCipher, ApSecurityMode};

const KEY_INFO_PAIRWISE: u16 = 0x0008;
const KEY_INFO_INSTALL: u16 = 0x0040;
const KEY_INFO_ACK: u16 = 0x0080;
const KEY_INFO_MIC: u16 = 0x0100;
const KEY_INFO_SECURE: u16 = 0x0200;
const KEY_INFO_ENCRYPTED_DATA: u16 = 0x1000;

const KCK_LEN: usize = 16;
const KEK_LEN: usize = 16;

const KDE_OUI_IEEE: [u8; 3] = [0x00, 0x0f, 0xac];
const KDE_OUI_WFA: [u8; 3] = [0x50, 0x6f, 0x9a];
const KDE_TYPE_GTK: u8 = 1;
const KDE_TYPE_IGTK: u8 = 9;
const KDE_TYPE_KEY_ID: u8 = 10;
const KDE_TYPE_BIGTK: u8 = 14;
const WFA_KDE_TYPE_TRANSITION_DISABLE: u8 = 0x20;

/// Group keys installed for every station of a BSS.
#[derive(Debug, Clone)]
pub(crate) struct GroupKeys {
    pub(crate) gtk: Vec<u8>,
    pub(crate) gtk_index: u8,
    pub(crate) igtk: Vec<u8>,
    pub(crate) igtk_index: u8,
    pub(crate) bigtk: Vec<u8>,
    pub(crate) bigtk_index: u8,
}

impl GroupKeys {
    /// Generate the GTK/IGTK once per BSS. Every station that associates
    /// with the BSS must receive these same keys: generating them per
    /// station would install a new default key on the interface and
    /// silently break the group traffic of the stations already joined.
    pub(crate) fn new(security: &crate::config::ApSecurityConfig) -> Self {
        let gtk_len = security.group_cipher.key_len() as usize;
        let igtk_len = security.group_mgmt_cipher.key_len() as usize;
        let mut gtk = vec![0u8; gtk_len];
        let mut igtk = vec![0u8; igtk_len];
        let mut bigtk = vec![0u8; igtk_len];
        getrandom::fill(&mut gtk).expect("RNG");
        getrandom::fill(&mut igtk).expect("RNG");
        getrandom::fill(&mut bigtk).expect("RNG");
        Self {
            gtk,
            gtk_index: 1,
            igtk,
            igtk_index: 4,
            bigtk,
            bigtk_index: 6,
        }
    }

    /// Generate replacement keys while alternating key indices so stations
    /// can keep receiving with the previous key until they install the new
    /// one.
    pub(crate) fn rotate(
        &self,
        security: &crate::config::ApSecurityConfig,
    ) -> Self {
        let mut next = Self::new(security);
        next.gtk_index = if self.gtk_index == 1 { 2 } else { 1 };
        next.igtk_index = if self.igtk_index == 4 { 5 } else { 4 };
        next.bigtk_index = if self.bigtk_index == 6 { 7 } else { 6 };
        next
    }
}

/// Per-BSS PSK authentication parameters.
#[derive(Debug, Clone)]
pub(crate) struct PskAuth {
    pub(crate) pmk: [u8; 32],
    pub(crate) mic_alg: WifiMicAlg,
    pub(crate) desc_version: u16,
    pub(crate) mfp: bool,
    pub(crate) group: GroupKeys,
    pub(crate) transition_disable: Option<u8>,
    pub(crate) extended_key_id: bool,
    pub(crate) rsne: Vec<u8>,
    pub(crate) ft_mdie: Vec<u8>,
    pub(crate) ft_ftie: Vec<u8>,
    pub(crate) rsnxe: Vec<u8>,
    pub(crate) ft_pmk_r1: Option<WifiPmkR1>,
    pub(crate) pairwise_key_len: u16,
    /// Whether the peer negotiated management frame protection.
    pub(crate) ocv: bool,
    /// Our OCI, when OCV is active for this station.
    pub(crate) oci: Option<Ieee80211Oci>,
    /// BSS frequency used to validate the peer's OCI.
    pub(crate) freq_mhz: u32,
    /// Whether this BSS enables beacon protection.
    pub(crate) beacon_prot: bool,
}

fn cipher_key_len(cipher: ApCipher) -> u16 {
    cipher.key_len()
}

/// Derive the WPA2-PSK PMK from the configured passphrase, or decode
/// the 64-hex-digit raw PMK form.
pub(crate) fn psk_pmk(
    security: &crate::config::ApSecurityConfig,
    ssid: &str,
) -> Option<[u8; 32]> {
    let passphrase = security.passphrase.as_deref()?;
    psk_to_pmk(passphrase, ssid).ok()
}

fn psk_to_pmk(psk: &str, ssid: &str) -> Result<[u8; 32], WifiError> {
    if psk.len() == 64 && psk.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut pmk = [0u8; 32];
        for (i, chunk) in psk.as_bytes().as_chunks::<2>().0.iter().enumerate() {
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
        Ok(pbkdf2_pmk(psk, ssid))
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
    pub(crate) fn from_bss(
        bss: &ApBssConfig,
        group: GroupKeys,
    ) -> Option<Self> {
        let security = &bss.security;
        let (desc_version, mic_alg) = match security.mode {
            ApSecurityMode::Wpa2Psk => (2, WifiMicAlg::HmacSha1),
            ApSecurityMode::Wpa2PskSha256 => (3, WifiMicAlg::AesCmac),
            _ => return None,
        };
        let pmk = psk_pmk(security, &bss.ssid)?;
        let mfp = security.pmf != crate::config::ApPmf::Disabled;
        Some(Self {
            pmk,
            mic_alg,
            desc_version,
            mfp,
            group,
            transition_disable: security.transition_disable,
            extended_key_id: security.extended_key_id,
            rsne: super::ies::rsne(bss).unwrap_or_default(),
            ft_mdie: super::ies::ft_mdie(bss),
            ft_ftie: Vec::new(),
            rsnxe: super::ies::rsnxe(bss),
            ft_pmk_r1: None,
            pairwise_key_len: cipher_key_len(security.pairwise_cipher),
            ocv: false,
            oci: None,
            freq_mhz: 0,
            beacon_prot: security.beacon_prot,
        })
    }

    /// Build the 4-way parameters from an already-derived PMK (SAE,
    /// OWE, EAP, or a cached PMKSA).
    pub(crate) fn from_parts(
        bss: &ApBssConfig,
        pmk: [u8; 32],
        mic_alg: WifiMicAlg,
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
            ft_mdie: super::ies::ft_mdie(bss),
            ft_ftie: Vec::new(),
            rsnxe: super::ies::rsnxe(bss),
            ft_pmk_r1: None,
            pairwise_key_len: cipher_key_len(security.pairwise_cipher),
            ocv: false,
            oci: None,
            freq_mhz: 0,
            beacon_prot: security.beacon_prot,
        }
    }

    /// Apply the peer's negotiated PMF/OCV capabilities to this
    /// station. `oci` is `Some` only when the peer advertised OCVC.
    pub(crate) fn configure_peer(
        &mut self,
        peer_mfp: bool,
        peer_ocv: bool,
        freq_mhz: u32,
    ) {
        self.mfp = peer_mfp;
        self.freq_mhz = freq_mhz;
        let oci = peer_ocv
            .then(|| Ieee80211Oci::from_freq(freq_mhz))
            .flatten();
        if peer_ocv && oci.is_none() {
            log::warn!(
                "OCV: cannot map BSS frequency {freq_mhz} MHz to an OCI; \
                 proceeding without OCV"
            );
        }
        self.ocv = oci.is_some();
        self.oci = oci;
    }

    pub(crate) fn from_pmk(
        bss: &ApBssConfig,
        pmk: [u8; 32],
        group: &GroupKeys,
    ) -> Option<Self> {
        let security = &bss.security;
        let (desc_version, mic_alg) = match security.mode {
            ApSecurityMode::Wpa2Psk => (2, WifiMicAlg::HmacSha1),
            ApSecurityMode::Wpa2PskSha256 => (3, WifiMicAlg::AesCmac),
            _ => return None,
        };
        Some(Self {
            pmk,
            mic_alg,
            desc_version,
            mfp: security.pmf != crate::config::ApPmf::Disabled,
            group: group.clone(),
            transition_disable: security.transition_disable,
            extended_key_id: security.extended_key_id,
            rsne: super::ies::rsne(bss).unwrap_or_default(),
            ft_mdie: super::ies::ft_mdie(bss),
            ft_ftie: Vec::new(),
            rsnxe: super::ies::rsnxe(bss),
            ft_pmk_r1: None,
            pairwise_key_len: cipher_key_len(security.pairwise_cipher),
            ocv: false,
            oci: None,
            freq_mhz: 0,
            beacon_prot: security.beacon_prot,
        })
    }

    /// Build the 4-way parameters for an FT AKM: the PTK comes from the
    /// PMK-R1 hierarchy instead of a plain PMK.
    pub(crate) fn from_ft(
        bss: &ApBssConfig,
        pmk_r1: WifiPmkR1,
        mic_alg: WifiMicAlg,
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
            rsne: super::ies::rsne_with_pmkid(bss, Some(pmk_r1.name))
                .unwrap_or_default(),
            ft_mdie: super::ies::ft_mdie(bss),
            ft_ftie: Vec::new(),
            rsnxe: super::ies::rsnxe(bss),
            ft_pmk_r1: Some(pmk_r1),
            pairwise_key_len: cipher_key_len(security.pairwise_cipher),
            ocv: false,
            oci: None,
            freq_mhz: 0,
            beacon_prot: security.beacon_prot,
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
            auth.pairwise_key_len,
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

    pub(crate) fn tk(&self) -> Option<Vec<u8>> {
        self.ptk
            .as_ref()
            .map(|ptk| ptk[KCK_LEN + KEK_LEN..].to_vec())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn derive_ptk(
    pmk: &[u8; 32],
    ft_pmk_r1: Option<&WifiPmkR1>,
    bssid: [u8; 6],
    sta: [u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    mic_alg: WifiMicAlg,
    tk_len: usize,
) -> Vec<u8> {
    if let Some(pmk_r1) = ft_pmk_r1 {
        let mut ptk =
            derive_ft_ptk(pmk_r1, snonce, anonce, bssid, sta).to_vec();
        if tk_len > 16 {
            // FT-PTK is derived with the same KDF; extend it for 256-bit
            // pairwise ciphers instead of truncating a 48-octet key.
            let (mac1, mac2) = if bssid < sta {
                (bssid, sta)
            } else {
                (sta, bssid)
            };
            let mut context = Vec::with_capacity(76);
            context.extend_from_slice(&mac1);
            context.extend_from_slice(&mac2);
            context.extend_from_slice(snonce);
            context.extend_from_slice(anonce);
            ptk = kdf(&pmk_r1.key, "FT-PTK", &context, 16 + 16 + tk_len);
        }
        return ptk;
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
        WifiMicAlg::HmacSha1 => {
            prf_sha1(pmk, "Pairwise key expansion", &context, 16 + 16 + tk_len)
        }
        _ => kdf(pmk, "Pairwise key expansion", &context, 16 + 16 + tk_len),
    }
}

fn compute_mic(
    alg: WifiMicAlg,
    kck: &[u8; 16],
    pdu: &[u8],
) -> Result<[u8; 16], WifiError> {
    match alg {
        WifiMicAlg::AesCmac => aes_cmac(kck, pdu),
        WifiMicAlg::HmacSha1 => Ok(hmac_sha1_mic(kck, pdu)),
        WifiMicAlg::HmacSha256 => Ok(hmac_sha256_mic(kck, pdu)),
        _ => Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "unsupported MIC algorithm",
        )),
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

fn bigtk_kde(bigtk: &[u8], index: u8) -> Vec<u8> {
    let mut data = Vec::with_capacity(8 + bigtk.len());
    data.push(index);
    data.push(0);
    data.extend_from_slice(&[0u8; 6]); // BIPN
    data.extend_from_slice(bigtk);
    let mut out = Vec::new();
    add_kde(&mut out, KDE_OUI_IEEE, KDE_TYPE_BIGTK, &data);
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

fn pad_key_data(mut plain: Vec<u8>) -> Vec<u8> {
    if !plain.len().is_multiple_of(8) {
        // IEEE 802.11-2020 hostapd-compatible padding: a single 0xdd
        // end-of-IE marker followed by zero bytes.  Repeating 0xdd would
        // be parsed as an element with length 0xdd by wpa_supplicant.
        plain.push(0xdd);
        while !plain.len().is_multiple_of(8) {
            plain.push(0);
        }
    }
    plain
}

fn build_key_data(auth: &PskAuth, sta_mfp: bool) -> Vec<u8> {
    let mut plain = auth.rsne.clone();
    plain.extend_from_slice(&auth.ft_mdie);
    plain.extend_from_slice(&auth.ft_ftie);
    plain.extend_from_slice(&auth.rsnxe);
    plain.extend_from_slice(&gtk_kde(&auth.group.gtk, auth.group.gtk_index));
    if sta_mfp {
        plain.extend_from_slice(&igtk_kde(
            &auth.group.igtk,
            auth.group.igtk_index,
        ));
        if auth.beacon_prot {
            plain.extend_from_slice(&bigtk_kde(
                &auth.group.bigtk,
                auth.group.bigtk_index,
            ));
        }
    }
    if let Some(bitmap) = auth.transition_disable {
        plain.extend_from_slice(&transition_disable_kde(bitmap));
    }
    if auth.extended_key_id {
        plain.extend_from_slice(&key_id_kde(0));
    }
    if auth.ocv
        && let Some(oci) = auth.oci
    {
        plain.extend_from_slice(&build_oci_kde(oci));
    }
    pad_key_data(plain)
}

fn group_key_data(auth: &PskAuth) -> Vec<u8> {
    let mut plain = gtk_kde(&auth.group.gtk, auth.group.gtk_index);
    if auth.mfp {
        plain.extend_from_slice(&igtk_kde(
            &auth.group.igtk,
            auth.group.igtk_index,
        ));
        if auth.beacon_prot {
            plain.extend_from_slice(&bigtk_kde(
                &auth.group.bigtk,
                auth.group.bigtk_index,
            ));
        }
    }
    if auth.ocv
        && let Some(oci) = auth.oci
    {
        plain.extend_from_slice(&build_oci_kde(oci));
    }
    pad_key_data(plain)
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
        key_info, 0, replay, &[0u8; 32], &[0u8; 16], &[0u8; 8], &[0u8; 8],
        &[0u8; 16], &key_data,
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
    if auth.ocv {
        verify_oci(&frame.key_data, auth.freq_mhz)?;
    }
    let (kck, _) = ptk_parts(ptk)?;
    let expected = compute_mic(auth.mic_alg, &kck, &frame.pdu_zero_mic())?;
    if !bool::from(expected.as_slice().ct_eq(frame.key_mic.as_slice())) {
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
    // A retransmitted Message 2 with the same SNonce is answered with the
    // cached Message 3. Any other Message 2 must use the replay counter
    // from our Message 1.
    let duplicate =
        state.snonce == Some(frame.key_nonce) && state.msg3.is_some();
    if !duplicate && frame.replay_counter != state.replay {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            format!(
                "Message 2 replay counter {} does not match {}",
                frame.replay_counter, state.replay
            ),
        ));
    }
    let ptk = derive_ptk(
        &auth.pmk,
        auth.ft_pmk_r1.as_ref(),
        bssid,
        sta,
        &state.anonce,
        &frame.key_nonce,
        auth.mic_alg,
        auth.pairwise_key_len as usize,
    );
    let (kck, kek) = ptk_parts(&ptk)?;
    let expected = compute_mic(auth.mic_alg, &kck, &frame.pdu_zero_mic())?;
    if !bool::from(expected.as_slice().ct_eq(frame.key_mic.as_slice())) {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "Message 2 MIC mismatch",
        ));
    }
    if duplicate {
        return Ok(state.msg3.clone().expect("checked above"));
    }
    if auth.ocv {
        verify_oci(&frame.key_data, auth.freq_mhz)?;
    }

    state.snonce = Some(frame.key_nonce);
    state.ptk = Some(ptk);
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
        auth.pairwise_key_len,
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
    if frame.replay_counter != state.replay {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            format!(
                "Message 4 replay counter {} does not match {}",
                frame.replay_counter, state.replay
            ),
        ));
    }
    let kck: [u8; 16] = state
        .kck()
        .ok_or_else(|| {
            WifiError::new(ErrorKind::HandshakeFailed, "PTK not derived")
        })?
        .try_into()
        .expect("KCK is 16 octets");
    let expected = compute_mic(auth.mic_alg, &kck, &frame.pdu_zero_mic())?;
    if !bool::from(expected.as_slice().ct_eq(frame.key_mic.as_slice())) {
        return Err(WifiError::new(
            ErrorKind::HandshakeFailed,
            "Message 4 MIC mismatch",
        ));
    }
    if state.authorized {
        return Ok(false);
    }
    state.authorized = true;
    Ok(true)
}

/// Parse a client Message 2/4 control-port frame.
pub(crate) fn parse_key_frame(
    payload: &[u8],
) -> Option<Ieee80211EapolKeyFrame> {
    let pdu = super::eapol::parse_pdu(payload).ok()?;
    if pdu.packet_type != super::eapol::EapolPacketType::Key {
        return None;
    }
    Ieee80211EapolKeyFrame::parse(payload).ok()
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
#[path = "unit_tests/wpa.rs"]
mod unit_tests;
