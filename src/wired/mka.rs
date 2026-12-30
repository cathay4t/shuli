// SPDX-License-Identifier: Apache-2.0

//! MACsec Key Agreement (MKA, IEEE 802.1X-2020 Clause 9).
//!
//! This module implements the MKA key hierarchy, MKPDU framing, and the
//! participant/key-server state machine for MACsec.

use std::{
    os::fd::{AsRawFd, OwnedFd},
    time::{Duration, Instant},
};

use aes::{Aes128, Aes256};
use aes_kw::{KwAes128, KwAes256};
use cmac::{Cmac, KeyInit, Mac};
use tokio::io::unix::AsyncFd;

use crate::{
    WiredError, WiredErrorKind,
    eap::{
        EapolFrame, PAE_GROUP_ADDR, open_eapol_socket, recv_eapol_frame_full,
        send_eapol_frame,
    },
    macsec::MacsecDevice,
};

/// Default name of the MACsec netdev created on top of the physical port.
pub const DEFAULT_MACSEC_IFACE: &str = "macsec0";

pub(crate) const MKA_VERSION: u8 = 3;
pub(crate) const EAPOL_TYPE_MKA: u8 = 5;
pub(crate) const EAPOL_VERSION: u8 = 3;
pub(crate) const ICV_LEN: usize = 16;
pub(crate) const MI_LEN: usize = 12;
pub(crate) const MKA_HELLO_SECS: u64 = 2;
pub(crate) const MKA_LIFE_SECS: u64 = 6;
pub(crate) const ALGO_AGILITY: [u8; 4] = [0x00, 0x80, 0xc2, 0x01];
pub(crate) const MACSEC_CAP_NOT_IMPLEMENTED: u8 = 0;
pub(crate) const MACSEC_CAP_INTEGRITY_CONFIDENTIALITY: u8 = 2;
/// PendingPNExhaustion for 32-bit packet numbers (802.1X-2020 9.8).
pub(crate) const PN_EXHAUSTION: u32 = 0xC000_0000;

/// Key Identifier: the Key Server's MI plus its Key Number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct KeyId {
    pub(crate) mi: [u8; MI_LEN],
    pub(crate) kn: u32,
}

/// An (MI, MN) tuple advertised in the peer lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerId {
    pub(crate) mi: [u8; MI_LEN],
    pub(crate) mn: u32,
}

/// Basic Parameter Set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MkaBasic {
    pub(crate) version: u8,
    pub(crate) priority: u8,
    pub(crate) key_server: bool,
    pub(crate) macsec_desired: bool,
    pub(crate) macsec_capability: u8,
    pub(crate) sci: [u8; 8],
    pub(crate) mi: [u8; MI_LEN],
    pub(crate) mn: u32,
    pub(crate) algo_agility: [u8; 4],
    pub(crate) ckn: Vec<u8>,
}

/// MACsec SAK Use Parameter Set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SakUse {
    pub(crate) latest_an: u8,
    pub(crate) latest_tx: bool,
    pub(crate) latest_rx: bool,
    pub(crate) old_an: u8,
    pub(crate) old_tx: bool,
    pub(crate) old_rx: bool,
    pub(crate) plain_tx: bool,
    pub(crate) plain_rx: bool,
    pub(crate) delay_protect: bool,
    pub(crate) latest_ki: KeyId,
    pub(crate) latest_llpn: u32,
    pub(crate) old_ki: KeyId,
    pub(crate) old_llpn: u32,
}

/// Distributed SAK Parameter Set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DistSak {
    pub(crate) an: u8,
    pub(crate) confidentiality_offset: u8,
    pub(crate) kn: u32,
    /// Explicit cipher suite ID when the body is 36+ octets; `None`
    /// means the default GCM-AES-128 suite.
    pub(crate) cipher_suite: Option<[u8; 8]>,
    pub(crate) wrapped_sak: Vec<u8>,
}

/// A decoded MKPDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MkaPdu {
    pub(crate) basic: MkaBasic,
    pub(crate) live_peers: Vec<PeerId>,
    pub(crate) potential_peers: Vec<PeerId>,
    pub(crate) sak_use: Option<SakUse>,
    pub(crate) dist_sak: Option<DistSak>,
}

fn mka_err(msg: impl Into<String>) -> WiredError {
    WiredError::new(WiredErrorKind::HandshakeFailed, msg)
}

fn cmac_aes(key: &[u8], msg: &[u8]) -> Result<[u8; 16], WiredError> {
    let tag = match key.len() {
        16 => {
            let mut mac = <Cmac<Aes128> as KeyInit>::new_from_slice(key)
                .map_err(|e| mka_err(format!("AES-CMAC-128: {e}")))?;
            mac.update(msg);
            mac.finalize().into_bytes()
        }
        32 => {
            let mut mac = <Cmac<Aes256> as KeyInit>::new_from_slice(key)
                .map_err(|e| mka_err(format!("AES-CMAC-256: {e}")))?;
            mac.update(msg);
            mac.finalize().into_bytes()
        }
        n => return Err(mka_err(format!("invalid CMAC key length {n}"))),
    };
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag);
    Ok(out)
}

/// IEEE 802.1X-2020 6.2.1 KDF (NIST SP 800-108 counter mode,
/// AES-CMAC PRF).
pub(crate) fn aes_kdf(
    key: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), WiredError> {
    let length_bits = u16::try_from(out.len() * 8)
        .map_err(|_| mka_err("KDF output too long"))?;
    let mut offset = 0;
    let mut counter = 1u8;
    while offset < out.len() {
        let mut msg =
            Vec::with_capacity(1 + label.len() + 1 + context.len() + 2);
        msg.push(counter);
        msg.extend_from_slice(label);
        msg.push(0);
        msg.extend_from_slice(context);
        msg.extend_from_slice(&length_bits.to_be_bytes());
        let tag = cmac_aes(key, &msg)
            .map_err(|e| mka_err(format!("KDF AES-CMAC: {e}")))?;
        let take = (out.len() - offset).min(tag.len());
        out[offset..offset + take].copy_from_slice(&tag[..take]);
        offset += take;
        counter = counter
            .checked_add(1)
            .ok_or_else(|| mka_err("KDF counter overflow"))?;
    }
    Ok(())
}

fn keyid_from_ckn(ckn: &[u8]) -> [u8; 16] {
    let mut keyid = [0u8; 16];
    let n = ckn.len().min(16);
    keyid[..n].copy_from_slice(&ckn[..n]);
    keyid
}

/// KEK = KDF(CAK, "IEEE8021 KEK", CKN[0..16], CAK length).
pub(crate) fn derive_kek(
    cak: &[u8],
    ckn: &[u8],
) -> Result<Vec<u8>, WiredError> {
    let mut out = vec![0u8; cak.len()];
    aes_kdf(cak, b"IEEE8021 KEK", &keyid_from_ckn(ckn), &mut out)?;
    Ok(out)
}

/// ICK = KDF(CAK, "IEEE8021 ICK", CKN[0..16], CAK length).
pub(crate) fn derive_ick(
    cak: &[u8],
    ckn: &[u8],
) -> Result<Vec<u8>, WiredError> {
    let mut out = vec![0u8; cak.len()];
    aes_kdf(cak, b"IEEE8021 ICK", &keyid_from_ckn(ckn), &mut out)?;
    Ok(out)
}

/// CAK = KDF(MSK[0..16], "IEEE8021 EAP CAK", mac1 | mac2, 128).
#[cfg(test)]
pub(crate) fn derive_eap_cak(
    msk: &[u8],
    mac1: &[u8; 6],
    mac2: &[u8; 6],
) -> Result<Vec<u8>, WiredError> {
    derive_eap_cak_len(msk, mac1, mac2, 16)
}

/// Derive an EAP CAK of `cak_len` octets (16 or 32).
pub(crate) fn derive_eap_cak_len(
    msk: &[u8],
    mac1: &[u8; 6],
    mac2: &[u8; 6],
    cak_len: usize,
) -> Result<Vec<u8>, WiredError> {
    if !matches!(cak_len, 16 | 32) {
        return Err(mka_err(format!(
            "EAP CAK must be 16 or 32 octets, got {cak_len}"
        )));
    }
    if msk.len() < cak_len {
        return Err(mka_err(format!("EAP MSK shorter than {cak_len} octets")));
    }
    let (lo, hi) = if mac1 <= mac2 {
        (mac1, mac2)
    } else {
        (mac2, mac1)
    };
    let mut context = [0u8; 12];
    context[..6].copy_from_slice(lo);
    context[6..].copy_from_slice(hi);
    let mut out = vec![0u8; cak_len];
    aes_kdf(&msk[..cak_len], b"IEEE8021 EAP CAK", &context, &mut out)?;
    Ok(out)
}

/// CKN = KDF(MSK[0..16], "IEEE8021 EAP CKN",
///           EAP-Session-Id | mac1 | mac2, 128).
pub(crate) fn derive_eap_ckn(
    msk: &[u8],
    session_id: &[u8],
    mac1: &[u8; 6],
    mac2: &[u8; 6],
) -> Result<Vec<u8>, WiredError> {
    if msk.len() < 16 {
        return Err(mka_err("EAP MSK shorter than 16 octets"));
    }
    let (lo, hi) = if mac1 <= mac2 {
        (mac1, mac2)
    } else {
        (mac2, mac1)
    };
    let mut context = Vec::with_capacity(session_id.len() + 12);
    context.extend_from_slice(session_id);
    context.extend_from_slice(lo);
    context.extend_from_slice(hi);
    let mut out = vec![0u8; 16];
    aes_kdf(&msk[..16], b"IEEE8021 EAP CKN", &context, &mut out)?;
    Ok(out)
}

/// AES Key Wrap (RFC 3394) with the default IV.
pub(crate) fn wrap_key(
    kek: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, WiredError> {
    let mut out = vec![0u8; plaintext.len() + 8];
    match kek.len() {
        16 => {
            let key: [u8; 16] = kek.try_into().expect("checked length");
            KwAes128::new(&key.into()).wrap_key(plaintext, &mut out)
        }
        32 => {
            let key: [u8; 32] = kek.try_into().expect("checked length");
            KwAes256::new(&key.into()).wrap_key(plaintext, &mut out)
        }
        n => return Err(mka_err(format!("invalid KEK length {n}"))),
    }
    .map_err(|e| mka_err(format!("AES key wrap: {e}")))?;
    Ok(out)
}

/// AES Key Unwrap (RFC 3394).
pub(crate) fn unwrap_key(
    kek: &[u8],
    wrapped: &[u8],
) -> Result<Vec<u8>, WiredError> {
    if wrapped.len() < 16 || !wrapped.len().is_multiple_of(8) {
        return Err(mka_err("invalid wrapped key length"));
    }
    let mut out = vec![0u8; wrapped.len() - 8];
    match kek.len() {
        16 => {
            let key: [u8; 16] = kek.try_into().expect("checked length");
            KwAes128::new(&key.into()).unwrap_key(wrapped, &mut out)
        }
        32 => {
            let key: [u8; 32] = kek.try_into().expect("checked length");
            KwAes256::new(&key.into()).unwrap_key(wrapped, &mut out)
        }
        n => return Err(mka_err(format!("invalid KEK length {n}"))),
    }
    .map_err(|e| mka_err(format!("AES key unwrap: {e}")))?;
    Ok(out)
}

/// ICV over DA | SA | Ethertype | EAPOL PDU (without the ICV).
pub(crate) fn compute_icv(
    ick: &[u8],
    da: &[u8; 6],
    sa: &[u8; 6],
    eapol: &[u8],
) -> Result<[u8; ICV_LEN], WiredError> {
    let mut msg = Vec::with_capacity(12 + 2 + eapol.len());
    msg.extend_from_slice(da);
    msg.extend_from_slice(sa);
    msg.extend_from_slice(&0x888eu16.to_be_bytes());
    msg.extend_from_slice(eapol);
    cmac_aes(ick, &msg).map_err(|e| mka_err(format!("ICV AES-CMAC: {e}")))
}

fn verify_icv(
    ick: &[u8],
    da: &[u8; 6],
    sa: &[u8; 6],
    eapol: &[u8],
    icv: &[u8],
) -> bool {
    let Ok(expected) = compute_icv(ick, da, sa, eapol) else {
        return false;
    };
    // Constant-time comparison of one 16-octet tag.
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(icv) {
        diff |= a ^ b;
    }
    diff == 0
}

fn read_peers(data: &[u8], offset: usize, count: usize) -> Vec<PeerId> {
    let mut peers = Vec::with_capacity(count);
    for i in 0..count {
        let start = offset + i * 16;
        let Some(chunk) = data.get(start..start + 16) else {
            break;
        };
        let mut mi = [0u8; MI_LEN];
        mi.copy_from_slice(&chunk[..MI_LEN]);
        let mn = u32::from_be_bytes(chunk[MI_LEN..16].try_into().unwrap());
        peers.push(PeerId { mi, mn });
    }
    peers
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

impl MkaPdu {
    /// Parse an EAPOL-MKA payload (`eapol` includes the 4-octet EAPOL
    /// header), verifying the ICV with `ick`.
    pub(crate) fn parse(
        eapol: &[u8],
        da: &[u8; 6],
        sa: &[u8; 6],
        ick: &[u8],
    ) -> Result<Option<Self>, WiredError> {
        if eapol.len() < 4 || eapol[1] != EAPOL_TYPE_MKA {
            return Ok(None);
        }
        let body_len = u16::from_be_bytes([eapol[2], eapol[3]]) as usize;
        if body_len < ICV_LEN + 4 || eapol.len() < 4 + body_len {
            return Err(mka_err("truncated EAPOL-MKA frame"));
        }
        if !body_len.is_multiple_of(4) {
            return Err(mka_err(
                "EAPOL-MKA body length is not a multiple of 4",
            ));
        }
        let icv_start = 4 + body_len - ICV_LEN;
        if !verify_icv(ick, da, sa, &eapol[..icv_start], &eapol[icv_start..]) {
            return Err(mka_err("invalid MKPDU ICV"));
        }
        Self::parse_body(&eapol[4..icv_start]).map(Some)
    }

    #[cfg(feature = "fuzzing")]
    pub(crate) fn fuzz_parse_body(body: &[u8]) {
        let _ = Self::parse_body(body);
    }

    fn parse_body(body: &[u8]) -> Result<Self, WiredError> {
        if body.len() < 32 {
            return Err(mka_err("MKPDU too short"));
        }
        let version = body[0];
        let priority = body[1];
        let flags = body[2];
        let basic_len = (((flags & 0x0f) as usize) << 8) | body[3] as usize;
        if basic_len < 28 || 4 + basic_len > body.len() {
            return Err(mka_err("invalid Basic Parameter Set length"));
        }
        let mut sci = [0u8; 8];
        sci.copy_from_slice(&body[4..12]);
        let mut mi = [0u8; MI_LEN];
        mi.copy_from_slice(&body[12..24]);
        let mn = u32::from_be_bytes(body[24..28].try_into().unwrap());
        let mut algo_agility = [0u8; 4];
        algo_agility.copy_from_slice(&body[28..32]);
        let basic = MkaBasic {
            version,
            priority,
            key_server: flags & 0x80 != 0,
            macsec_desired: flags & 0x40 != 0,
            macsec_capability: (flags >> 4) & 0x03,
            sci,
            mi,
            mn,
            algo_agility,
            ckn: body[32..4 + basic_len].to_vec(),
        };

        let mut pos = 4 + align4(basic_len);
        let mut live_peers = Vec::new();
        let mut potential_peers = Vec::new();
        let mut sak_use = None;
        let mut dist_sak = None;

        while pos + 4 <= body.len() {
            let type_ = body[pos];
            let octet2 = body[pos + 1];
            let length = (((body[pos + 2] & 0x0f) as usize) << 8)
                | body[pos + 3] as usize;
            let start = pos + 4;
            let end = start + length;
            if end > body.len() {
                return Err(mka_err("truncated MKPDU parameter set"));
            }
            let data = &body[start..end];
            match type_ {
                1 => {
                    if !length.is_multiple_of(16) {
                        return Err(mka_err("invalid Live Peer List length"));
                    }
                    let _ = octet2; // Key Server SSCI (XPN only)
                    live_peers = read_peers(data, 0, length / 16);
                }
                2 => {
                    if !length.is_multiple_of(16) {
                        return Err(mka_err(
                            "invalid Potential Peer List length",
                        ));
                    }
                    potential_peers = read_peers(data, 0, length / 16);
                }
                3 => {
                    if length >= 40 {
                        let latest_ki = KeyId {
                            mi: data[0..12].try_into().unwrap(),
                            kn: u32::from_be_bytes(
                                data[12..16].try_into().unwrap(),
                            ),
                        };
                        let old_ki = KeyId {
                            mi: data[20..32].try_into().unwrap(),
                            kn: u32::from_be_bytes(
                                data[32..36].try_into().unwrap(),
                            ),
                        };
                        sak_use = Some(SakUse {
                            latest_an: (octet2 >> 6) & 0x03,
                            latest_tx: octet2 & 0x20 != 0,
                            latest_rx: octet2 & 0x10 != 0,
                            old_an: (octet2 >> 2) & 0x03,
                            old_tx: octet2 & 0x02 != 0,
                            old_rx: octet2 & 0x01 != 0,
                            plain_tx: body[pos + 2] & 0x80 != 0,
                            plain_rx: body[pos + 2] & 0x40 != 0,
                            delay_protect: body[pos + 2] & 0x10 != 0,
                            latest_ki,
                            latest_llpn: u32::from_be_bytes(
                                data[16..20].try_into().unwrap(),
                            ),
                            old_ki,
                            old_llpn: u32::from_be_bytes(
                                data[36..40].try_into().unwrap(),
                            ),
                        });
                    }
                }
                4 => {
                    let (cipher_suite, kn) = if length >= 4 {
                        let kn =
                            u32::from_be_bytes(data[..4].try_into().unwrap());
                        let cipher_suite = if length >= 36 {
                            Some(data[4..12].try_into().unwrap())
                        } else {
                            None
                        };
                        (cipher_suite, kn)
                    } else {
                        (None, 0)
                    };
                    let wrapped_start = 4 + cipher_suite.map_or(0, |_| 8);
                    let wrapped_sak = if length == 0 {
                        Vec::new()
                    } else if data.len() >= wrapped_start {
                        data[wrapped_start..].to_vec()
                    } else {
                        Vec::new()
                    };
                    dist_sak = Some(DistSak {
                        an: (octet2 >> 6) & 0x03,
                        confidentiality_offset: (octet2 >> 4) & 0x03,
                        kn,
                        cipher_suite,
                        wrapped_sak,
                    });
                }
                _ => {}
            }
            pos = start + align4(length);
        }

        Ok(Self {
            basic,
            live_peers,
            potential_peers,
            sak_use,
            dist_sak,
        })
    }

    /// Encode an EAPOL-MKA PDU, computing its ICV.
    pub(crate) fn build_eapol(
        &self,
        da: &[u8; 6],
        sa: &[u8; 6],
        ick: &[u8],
    ) -> Result<Vec<u8>, WiredError> {
        let mut body = Vec::new();
        let ckn_len = self.basic.ckn.len();
        let basic_len = 28 + ckn_len;
        let flags = (u8::from(self.basic.key_server) << 7)
            | (u8::from(self.basic.macsec_desired) << 6)
            | ((self.basic.macsec_capability & 0x03) << 4)
            | (((basic_len >> 8) & 0x0f) as u8);
        body.push(self.basic.version);
        body.push(self.basic.priority);
        body.push(flags);
        body.push(basic_len as u8);
        body.extend_from_slice(&self.basic.sci);
        body.extend_from_slice(&self.basic.mi);
        body.extend_from_slice(&self.basic.mn.to_be_bytes());
        body.extend_from_slice(&self.basic.algo_agility);
        body.extend_from_slice(&self.basic.ckn);
        while body.len() % 4 != 0 {
            body.push(0);
        }

        if !self.live_peers.is_empty() {
            // IEEE 802.1X-2020 Figure 11-9: the Key Server SSCI is
            // octet 2 of the parameter set header and is not part of
            // the body, so the body is exactly 16 octets per peer.
            let length = self.live_peers.len() * 16;
            body.push(1);
            body.push(0); // Key Server SSCI (XPN only)
            body.push(((length >> 8) & 0x0f) as u8);
            body.push(length as u8);
            for peer in &self.live_peers {
                body.extend_from_slice(&peer.mi);
                body.extend_from_slice(&peer.mn.to_be_bytes());
            }
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }

        if !self.potential_peers.is_empty() {
            let length = self.potential_peers.len() * 16;
            body.push(2);
            body.push(0);
            body.push(((length >> 8) & 0x0f) as u8);
            body.push(length as u8);
            for peer in &self.potential_peers {
                body.extend_from_slice(&peer.mi);
                body.extend_from_slice(&peer.mn.to_be_bytes());
            }
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }

        if let Some(use_) = &self.sak_use {
            let length = 40usize;
            let octet2 = ((use_.latest_an & 0x03) << 6)
                | (u8::from(use_.latest_tx) << 5)
                | (u8::from(use_.latest_rx) << 4)
                | ((use_.old_an & 0x03) << 2)
                | (u8::from(use_.old_tx) << 1)
                | u8::from(use_.old_rx);
            let octet3 = (u8::from(use_.plain_tx) << 7)
                | (u8::from(use_.plain_rx) << 6)
                | (u8::from(use_.delay_protect) << 4)
                | (((length >> 8) & 0x0f) as u8);
            body.push(3);
            body.push(octet2);
            body.push(octet3);
            body.push(length as u8);
            body.extend_from_slice(&use_.latest_ki.mi);
            body.extend_from_slice(&use_.latest_ki.kn.to_be_bytes());
            body.extend_from_slice(&use_.latest_llpn.to_be_bytes());
            body.extend_from_slice(&use_.old_ki.mi);
            body.extend_from_slice(&use_.old_ki.kn.to_be_bytes());
            body.extend_from_slice(&use_.old_llpn.to_be_bytes());
        }

        if let Some(dist) = &self.dist_sak {
            let length = 4 + dist.wrapped_sak.len();
            let octet2 = ((dist.an & 0x03) << 6)
                | ((dist.confidentiality_offset & 0x03) << 4);
            let octet3 = ((length >> 8) & 0x0f) as u8;
            body.push(4);
            body.push(octet2);
            body.push(octet3);
            body.push(length as u8);
            body.extend_from_slice(&dist.kn.to_be_bytes());
            body.extend_from_slice(&dist.wrapped_sak);
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }

        let mut eapol = Vec::with_capacity(4 + body.len() + ICV_LEN);
        eapol.push(EAPOL_VERSION);
        eapol.push(EAPOL_TYPE_MKA);
        eapol.extend_from_slice(
            &u16::try_from(body.len() + ICV_LEN)
                .map_err(|_| mka_err("MKPDU too long"))?
                .to_be_bytes(),
        );
        eapol.extend_from_slice(&body);
        let icv = compute_icv(ick, da, sa, &eapol)?;
        eapol.extend_from_slice(&icv);
        Ok(eapol)
    }
}

/// MACsec/MKA configuration for one wired port.
#[derive(Clone)]
#[non_exhaustive]
pub struct MacsecConfig {
    /// Connectivity Association Key: 16 or 32 octets.
    pub cak: Vec<u8>,
    /// Connectivity Association Key Name: 1..=32 octets.
    pub ckn: Vec<u8>,
    /// Key Server Priority (lower wins). Use 0xFF when
    /// `can_be_key_server` is false.
    pub key_server_priority: u8,
    /// Whether this participant may be elected Key Server.
    pub can_be_key_server: bool,
    /// Name of the MACsec netdev to create. Defaults to `macsec0`.
    pub macsec_iface: Option<String>,
    /// Replay protection window; 0 disables replay protection.
    pub replay_window: u32,
    /// Encrypt frames (false = integrity-only MACsec).
    pub encrypt: bool,
}

impl MacsecConfig {
    pub fn new(cak: Vec<u8>, ckn: Vec<u8>) -> Self {
        Self {
            cak,
            ckn,
            key_server_priority: 0xff,
            can_be_key_server: false,
            macsec_iface: None,
            replay_window: 0,
            encrypt: true,
        }
    }

    /// Name of the MACsec netdev, defaulting to
    /// [`DEFAULT_MACSEC_IFACE`].
    pub fn macsec_iface_name(&self) -> &str {
        self.macsec_iface.as_deref().unwrap_or(DEFAULT_MACSEC_IFACE)
    }

    /// Set the Key Server Priority (lower wins).
    pub fn with_key_server_priority(mut self, priority: u8) -> Self {
        self.key_server_priority = priority;
        self
    }

    /// Allow this participant to be elected Key Server.
    pub fn with_can_be_key_server(mut self, enabled: bool) -> Self {
        self.can_be_key_server = enabled;
        self
    }

    /// Set the MACsec netdev name.
    pub fn with_macsec_iface(
        mut self,
        iface: impl Into<Option<String>>,
    ) -> Self {
        self.macsec_iface = iface.into();
        self
    }

    /// Set the replay protection window.
    pub fn with_replay_window(mut self, window: u32) -> Self {
        self.replay_window = window;
        self
    }

    /// Enable or disable frame encryption.
    pub fn with_encrypt(mut self, enabled: bool) -> Self {
        self.encrypt = enabled;
        self
    }

    /// Validate the CAK/CKN sizes.
    pub fn validate(&self) -> Result<(), WiredError> {
        if !matches!(self.cak.len(), 16 | 32) {
            return Err(mka_err(format!(
                "MKA CAK must be 16 or 32 octets, got {}",
                self.cak.len()
            )));
        }
        if self.ckn.is_empty() || self.ckn.len() > 32 {
            return Err(mka_err(format!(
                "MKA CKN must be 1..=32 octets, got {}",
                self.ckn.len()
            )));
        }
        Ok(())
    }
}

impl Default for MacsecConfig {
    fn default() -> Self {
        Self {
            cak: Vec::new(),
            ckn: Vec::new(),
            key_server_priority: 0xff,
            can_be_key_server: false,
            macsec_iface: None,
            replay_window: 0,
            encrypt: true,
        }
    }
}

impl std::fmt::Debug for MacsecConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacsecConfig")
            .field("cak_len", &self.cak.len())
            .field("ckn_len", &self.ckn.len())
            .field("key_server_priority", &self.key_server_priority)
            .field("can_be_key_server", &self.can_be_key_server)
            .field("macsec_iface", &self.macsec_iface)
            .field("replay_window", &self.replay_window)
            .field("encrypt", &self.encrypt)
            .finish()
    }
}

/// MACsec/MKA settings for keys derived from a completed EAP exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacsecEapConfig {
    /// EAP-derived CAK length in bits: 128 (default) or 256.
    pub cak_bits: u16,
    /// Key Server Priority (lower wins). Use 0xFF when
    /// `can_be_key_server` is false.
    pub key_server_priority: u8,
    /// Whether this participant may be elected Key Server.
    pub can_be_key_server: bool,
    /// Name of the MACsec netdev to create. Defaults to `macsec0`.
    pub macsec_iface: Option<String>,
    /// Replay protection window; 0 disables replay protection.
    pub replay_window: u32,
    /// Encrypt frames (false = integrity-only MACsec).
    pub encrypt: bool,
}

impl Default for MacsecEapConfig {
    fn default() -> Self {
        Self {
            cak_bits: 128,
            key_server_priority: 0xff,
            can_be_key_server: false,
            macsec_iface: None,
            replay_window: 0,
            encrypt: true,
        }
    }
}

impl MacsecEapConfig {
    /// Create a configuration with the default EAP-derived MACsec settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the EAP-derived CAK length in bits (128 or 256).
    pub fn with_cak_bits(mut self, bits: u16) -> Self {
        self.cak_bits = bits;
        self
    }

    /// Set the Key Server Priority (lower wins).
    pub fn with_key_server_priority(mut self, priority: u8) -> Self {
        self.key_server_priority = priority;
        self
    }

    /// Allow this participant to be elected Key Server.
    pub fn with_can_be_key_server(mut self, enabled: bool) -> Self {
        self.can_be_key_server = enabled;
        self
    }

    /// Set the MACsec netdev name.
    pub fn with_macsec_iface(
        mut self,
        iface: impl Into<Option<String>>,
    ) -> Self {
        self.macsec_iface = iface.into();
        self
    }

    /// Set the replay protection window.
    pub fn with_replay_window(mut self, window: u32) -> Self {
        self.replay_window = window;
        self
    }

    /// Enable or disable frame encryption.
    pub fn with_encrypt(mut self, enabled: bool) -> Self {
        self.encrypt = enabled;
        self
    }

    /// Name of the MACsec netdev, defaulting to
    /// [`DEFAULT_MACSEC_IFACE`].
    pub fn macsec_iface_name(&self) -> &str {
        self.macsec_iface.as_deref().unwrap_or(DEFAULT_MACSEC_IFACE)
    }

    /// Validate the EAP-derived CAK length.
    pub fn validate(&self) -> Result<(), WiredError> {
        if !matches!(self.cak_bits, 128 | 256) {
            return Err(mka_err(format!(
                "EAP-derived MACsec CAK must be 128 or 256 bits, got {}",
                self.cak_bits
            )));
        }
        Ok(())
    }

    pub(crate) fn to_macsec_config(
        &self,
        cak: Vec<u8>,
        ckn: Vec<u8>,
    ) -> MacsecConfig {
        MacsecConfig {
            cak,
            ckn,
            key_server_priority: self.key_server_priority,
            can_be_key_server: self.can_be_key_server,
            macsec_iface: self.macsec_iface.clone(),
            replay_window: self.replay_window,
            encrypt: self.encrypt,
        }
    }
}

#[derive(Debug, Clone)]
struct Peer {
    mi: [u8; MI_LEN],
    mn: u32,
    sci: [u8; 8],
    priority: u8,
    key_server: bool,
    macsec_desired: bool,
    macsec_capability: u8,
    live: bool,
    last_seen: Instant,
    rx_ready: bool,
    /// An RX SA for the current SAK is installed for this peer's SCI.
    rx_installed: bool,
}

/// External effects used by an MKA participant.
///
/// Keeping the EAPOL transport, clock, randomness, and MACsec netlink
/// operations behind one boundary lets the protocol state machine run
/// hermetically while production uses [`MkaNetIo`].
#[allow(async_fn_in_trait)]
pub(crate) trait MkaIo {
    fn mac(&self) -> [u8; 6];
    fn now(&self) -> Instant;
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), WiredError>;
    fn send(&mut self, payload: &[u8]) -> Result<(), WiredError>;
    async fn receive(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<EapolFrame>, WiredError>;
    async fn ensure_macsec(
        &mut self,
        base_iface: &str,
        name: &str,
        sci: [u8; 8],
        replay_window: u32,
        encrypt: bool,
    ) -> Result<(), WiredError>;
    async fn remove_rx_sc(&mut self, sci: &[u8; 8]) -> Result<(), WiredError>;
    async fn clear_sas(&mut self) -> Result<(), WiredError>;
    async fn install_tx_sa(
        &mut self,
        an: u8,
        ki: &KeyId,
        sak: &[u8],
        active: bool,
    ) -> Result<(), WiredError>;
    async fn install_rx_sa(
        &mut self,
        sci: &[u8; 8],
        an: u8,
        ki: &KeyId,
        sak: &[u8],
    ) -> Result<(), WiredError>;
    async fn set_tx_sa_active(&mut self, an: u8) -> Result<(), WiredError>;
    async fn remove_tx_sa(&mut self, an: u8) -> Result<(), WiredError>;
    async fn remove_rx_sa(
        &mut self,
        sci: &[u8; 8],
        an: u8,
    ) -> Result<(), WiredError>;
    async fn shutdown(&mut self) -> Result<(), WiredError>;
}

/// Production MKA I/O: a raw EAPOL socket and the kernel MACsec device.
pub(crate) struct MkaNetIo {
    fd: OwnedFd,
    async_fd: AsyncFd<OwnedFd>,
    if_index: u32,
    mac: [u8; 6],
    macsec: Option<MacsecDevice>,
}
impl MkaNetIo {
    pub(crate) fn open(iface_name: &str) -> Result<Self, WiredError> {
        let (fd, if_index, mac) = open_eapol_socket(iface_name)?;
        let cloned_fd = fd
            .try_clone()
            .map_err(|e| mka_err(format!("EAPOL socket: {e}")))?;
        // SAFETY: the cloned `OwnedFd` stays open and keeps the same
        // descriptor for the entire lifetime of the `AsyncFd`.
        let async_fd = unsafe { AsyncFd::register(cloned_fd) }
            .map_err(|e| mka_err(format!("EAPOL socket: {e}")))?;
        Ok(Self {
            fd,
            async_fd,
            if_index,
            mac,
            macsec: None,
        })
    }
}
impl MkaIo for MkaNetIo {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), WiredError> {
        getrandom::fill(out).map_err(|e| mka_err(format!("random bytes: {e}")))
    }

    fn send(&mut self, payload: &[u8]) -> Result<(), WiredError> {
        send_eapol_frame(self.fd.as_raw_fd(), self.if_index, &self.mac, payload)
    }

    async fn receive(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<EapolFrame>, WiredError> {
        let readable =
            tokio::time::timeout(timeout, self.async_fd.readable()).await;
        let mut guard = match readable {
            Ok(Ok(guard)) => guard,
            Ok(Err(e)) => {
                return Err(mka_err(format!("EAPOL socket: {e:?}")));
            }
            Err(_) => return Ok(None),
        };
        match guard
            .try_io(|inner| recv_eapol_frame_full(inner.get_ref().as_raw_fd()))
        {
            Ok(Ok(frame)) => Ok(frame),
            Ok(Err(e)) => Err(mka_err(format!("EAPOL socket: {e}"))),
            Err(_) => Ok(None),
        }
    }

    async fn ensure_macsec(
        &mut self,
        base_iface: &str,
        name: &str,
        sci: [u8; 8],
        replay_window: u32,
        encrypt: bool,
    ) -> Result<(), WiredError> {
        if self.macsec.is_some() {
            return Ok(());
        }
        let dev =
            MacsecDevice::create(base_iface, name, sci, replay_window, encrypt)
                .await?;
        log::info!("MACsec device {} ready", dev.name());
        self.macsec = Some(dev);
        Ok(())
    }

    async fn remove_rx_sc(&mut self, sci: &[u8; 8]) -> Result<(), WiredError> {
        if let Some(dev) = self.macsec.as_mut() {
            dev.remove_rx_sc(sci).await?;
        }
        Ok(())
    }

    async fn clear_sas(&mut self) -> Result<(), WiredError> {
        if let Some(dev) = self.macsec.as_mut() {
            dev.clear_sas().await?;
        }
        Ok(())
    }

    async fn install_tx_sa(
        &mut self,
        an: u8,
        ki: &KeyId,
        sak: &[u8],
        active: bool,
    ) -> Result<(), WiredError> {
        if let Some(dev) = self.macsec.as_mut() {
            dev.install_tx_sa(an, ki, sak, active).await?;
        }
        Ok(())
    }

    async fn install_rx_sa(
        &mut self,
        sci: &[u8; 8],
        an: u8,
        ki: &KeyId,
        sak: &[u8],
    ) -> Result<(), WiredError> {
        if let Some(dev) = self.macsec.as_mut() {
            dev.install_rx_sa(sci, an, ki, sak).await?;
        }
        Ok(())
    }

    async fn set_tx_sa_active(&mut self, an: u8) -> Result<(), WiredError> {
        if let Some(dev) = self.macsec.as_mut() {
            dev.set_tx_sa_active(an).await?;
        }
        Ok(())
    }

    async fn remove_tx_sa(&mut self, an: u8) -> Result<(), WiredError> {
        if let Some(dev) = self.macsec.as_mut() {
            dev.remove_tx_sa(an).await?;
        }
        Ok(())
    }

    async fn remove_rx_sa(
        &mut self,
        sci: &[u8; 8],
        an: u8,
    ) -> Result<(), WiredError> {
        if let Some(dev) = self.macsec.as_mut() {
            dev.remove_rx_sa(sci, an).await?;
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), WiredError> {
        if let Some(dev) = self.macsec.take() {
            dev.remove().await?;
        }
        Ok(())
    }
}
/// One MKA participant for a wired port.
pub(crate) struct MkaSession<I = MkaNetIo> {
    iface_name: String,
    io: I,
    ckn: Vec<u8>,
    kek: Vec<u8>,
    ick: Vec<u8>,
    priority: u8,
    can_be_key_server: bool,
    macsec_iface: String,
    replay_window: u32,
    encrypt: bool,
    mi: [u8; MI_LEN],
    mn: u32,
    peers: Vec<Peer>,
    is_key_server: bool,
    key_server_sci: [u8; 8],
    lki: Option<KeyId>,
    lan: u8,
    ltx: bool,
    lrx: bool,
    oki: Option<KeyId>,
    oan: u8,
    otx: bool,
    orx: bool,
    sak: Option<Vec<u8>>,
    dist_sak: Option<DistSak>,
    next_kn: u32,
    last_hello: Instant,
    last_sak_time: Option<Instant>,
    need_send: bool,
    need_new_sak: bool,
}

/// SCIs of all live peers that have advertised one.
fn live_peer_scis(peers: &[Peer]) -> Vec<[u8; 8]> {
    peers
        .iter()
        .filter(|peer| peer.live && peer.sci != [0u8; 8])
        .map(|peer| peer.sci)
        .collect()
}

/// Live peers whose SCI does not have an RX SA for the current SAK yet.
fn pending_rx_scis(peers: &[Peer]) -> Vec<[u8; 8]> {
    peers
        .iter()
        .filter(|peer| peer.live && peer.sci != [0u8; 8] && !peer.rx_installed)
        .map(|peer| peer.sci)
        .collect()
}

/// Live Peer List entries ordered as MKA version 3 requires: the MI
/// with the numerically greatest SCI first.
fn ordered_live_peers(peers: &[Peer]) -> Vec<PeerId> {
    let mut live: Vec<(PeerId, [u8; 8])> = peers
        .iter()
        .filter(|peer| peer.live)
        .map(|peer| {
            (
                PeerId {
                    mi: peer.mi,
                    mn: peer.mn,
                },
                peer.sci,
            )
        })
        .collect();
    live.sort_by_key(|(peer, sci)| {
        (std::cmp::Reverse(*sci), std::cmp::Reverse(peer.mi))
    });
    live.into_iter().map(|(peer, _)| peer).collect()
}

fn sak_use_matches(local: Option<KeyId>, peer: KeyId) -> bool {
    local == Some(peer)
}

const CS_ID_GCM_AES_128: [u8; 8] =
    [0x00, 0x80, 0x02, 0x00, 0x01, 0x00, 0x00, 0x01];

fn dist_sak_supported(encrypt: bool, dist: &DistSak) -> bool {
    if dist.confidentiality_offset > 1 {
        return false;
    }
    if encrypt != (dist.confidentiality_offset == 1) {
        return false;
    }
    dist.cipher_suite
        .is_none_or(|suite| suite == CS_ID_GCM_AES_128)
}

fn confidentiality_offset(encrypt: bool) -> u8 {
    if encrypt { 1 } else { 0 }
}

/// Whether a peer-list MN is one of the last two MN values we sent.
/// `own_next_mn` is the counter for the next MKPDU, so the last sent
/// values are `own_next_mn - 1` and `own_next_mn - 2`.
fn mn_is_recent(own_next_mn: u32, peer_mn: u32) -> bool {
    peer_mn == own_next_mn.wrapping_sub(1)
        || peer_mn == own_next_mn.wrapping_sub(2)
}

/// An SCI identifies one MKA participant. Ignore an MKPDU whose SCI
/// is already used by another live participant or by this actor.
fn duplicate_sci(
    peers: &[Peer],
    own_sci: [u8; 8],
    sender_mi: [u8; MI_LEN],
    sender_sci: [u8; 8],
) -> bool {
    sender_sci == [0u8; 8]
        || sender_sci == own_sci
        || peers
            .iter()
            .any(|peer| peer.sci == sender_sci && peer.mi != sender_mi)
}
impl MkaSession<MkaNetIo> {
    pub(crate) fn new(
        iface_name: &str,
        config: &MacsecConfig,
    ) -> Result<Self, WiredError> {
        let io = MkaNetIo::open(iface_name)?;
        Self::new_with_io(iface_name, config, io)
    }
}
impl<I: MkaIo> MkaSession<I> {
    pub(crate) fn new_with_io(
        iface_name: &str,
        config: &MacsecConfig,
        mut io: I,
    ) -> Result<Self, WiredError> {
        config.validate()?;
        let kek = derive_kek(&config.cak, &config.ckn)?;
        let ick = derive_ick(&config.cak, &config.ckn)?;
        let mut mi = [0u8; MI_LEN];
        io.fill_random(&mut mi)?;
        let now = io.now();
        let mut session = Self {
            iface_name: iface_name.to_string(),
            io,
            ckn: config.ckn.clone(),
            kek,
            ick,
            priority: config.key_server_priority,
            can_be_key_server: config.can_be_key_server,
            macsec_iface: config.macsec_iface_name().to_string(),
            replay_window: config.replay_window,
            encrypt: config.encrypt,
            mi,
            mn: 1,
            peers: Vec::new(),
            is_key_server: config.can_be_key_server,
            key_server_sci: [0u8; 8],
            lki: None,
            lan: 0,
            ltx: false,
            lrx: false,
            oki: None,
            oan: 0,
            otx: false,
            orx: false,
            sak: None,
            dist_sak: None,
            next_kn: 1,
            last_hello: now
                .checked_sub(Duration::from_secs(MKA_HELLO_SECS))
                .unwrap_or(now),
            last_sak_time: None,
            need_send: true,
            need_new_sak: false,
        };
        session.elect_key_server();
        Ok(session)
    }

    fn actor_sci(&self) -> [u8; 8] {
        let mut sci = [0u8; 8];
        sci[..6].copy_from_slice(&self.io.mac());
        sci[6..].copy_from_slice(&1u16.to_be_bytes());
        sci
    }

    pub(crate) async fn run(&mut self) -> Result<bool, WiredError> {
        self.ensure_macsec().await?;
        self.remove_expired_peers().await?;
        self.drop_unsecure_sak().await?;

        let now = self.io.now();
        let next_hello = self.last_hello + Duration::from_secs(MKA_HELLO_SECS);
        if self.need_send || now >= next_hello {
            self.send_mkpdu().await?;
        }

        let next_hello = self.last_hello + Duration::from_secs(MKA_HELLO_SECS);
        let wait = next_hello.saturating_duration_since(self.io.now());
        if let Some(frame) = self.io.receive(wait).await? {
            self.handle_frame(frame).await?;
        }

        self.remove_expired_peers().await?;
        self.drop_unsecure_sak().await?;
        if self.is_key_server {
            self.ensure_sak().await?;
        }
        if self.need_send {
            self.send_mkpdu().await?;
        }
        Ok(self.secured())
    }

    async fn ensure_macsec(&mut self) -> Result<(), WiredError> {
        let sci = self.actor_sci();
        self.io
            .ensure_macsec(
                &self.iface_name,
                &self.macsec_iface,
                sci,
                self.replay_window,
                self.encrypt,
            )
            .await
    }

    fn find_peer(&self, mi: &[u8; MI_LEN]) -> Option<usize> {
        self.peers.iter().position(|p| &p.mi == mi)
    }

    async fn handle_frame(
        &mut self,
        frame: crate::eap::EapolFrame,
    ) -> Result<(), WiredError> {
        if frame.payload.len() < 4 || frame.payload[1] != EAPOL_TYPE_MKA {
            return Ok(());
        }
        if frame.dst != PAE_GROUP_ADDR || frame.src[0] & 1 != 0 {
            return Ok(());
        }
        // Packet sockets may echo our own transmitted frame back.
        if frame.src == self.io.mac() {
            return Ok(());
        }
        let pdu = match MkaPdu::parse(
            &frame.payload,
            &frame.dst,
            &frame.src,
            &self.ick,
        ) {
            Ok(Some(pdu)) => pdu,
            Ok(None) => return Ok(()),
            Err(e) => {
                // Another CA or an attacker can send EAPOL-MKA on
                // the same segment; a bad ICV must not tear down
                // the session.
                log::debug!("ignoring invalid MKPDU: {e}");
                return Ok(());
            }
        };
        if pdu.basic.ckn != self.ckn {
            return Ok(());
        }
        if pdu.basic.mi == self.mi {
            // Another participant randomly selected our MI: choose a
            // new one instead of ignoring each other forever.
            log::warn!("MKA MI collision detected; choosing a new MI");
            self.reset_mi();
            self.io.clear_sas().await?;
            self.need_send = true;
            return Ok(());
        }
        if pdu.basic.version > MKA_VERSION {
            log::debug!(
                "ignoring MKA version {} MKPDU (we speak {})",
                pdu.basic.version,
                MKA_VERSION
            );
            return Ok(());
        }
        if pdu.basic.algo_agility != ALGO_AGILITY {
            log::debug!(
                "ignoring MKPDU with unsupported algorithm agility {:02x?}",
                pdu.basic.algo_agility
            );
            return Ok(());
        }

        if duplicate_sci(
            &self.peers,
            self.actor_sci(),
            pdu.basic.mi,
            pdu.basic.sci,
        ) {
            log::warn!(
                "ignoring MKA peer {:02x?} with duplicate SCI {:02x?}",
                pdu.basic.mi,
                pdu.basic.sci
            );
            return Ok(());
        }

        let now = self.io.now();
        let peer_idx = self.find_peer(&pdu.basic.mi);
        let is_new = peer_idx.is_none();
        let idx = match peer_idx {
            Some(idx) => idx,
            None => {
                self.peers.push(Peer {
                    mi: pdu.basic.mi,
                    mn: 0,
                    sci: pdu.basic.sci,
                    priority: pdu.basic.priority,
                    key_server: pdu.basic.key_server,
                    macsec_desired: pdu.basic.macsec_desired,
                    macsec_capability: pdu.basic.macsec_capability,
                    live: false,
                    last_seen: now,
                    rx_ready: false,
                    rx_installed: false,
                });
                self.peers.len() - 1
            }
        };
        if !is_new && self.peers[idx].mn >= pdu.basic.mn {
            return Ok(());
        }
        let old_sci = self.peers[idx].sci;
        let sci_changed = old_sci != pdu.basic.sci;
        let peer = &mut self.peers[idx];
        let changed = peer.mn != pdu.basic.mn
            || sci_changed
            || peer.priority != pdu.basic.priority
            || peer.key_server != pdu.basic.key_server
            || peer.macsec_desired != pdu.basic.macsec_desired
            || peer.macsec_capability != pdu.basic.macsec_capability
            || !peer.live;
        peer.mn = pdu.basic.mn;
        peer.sci = pdu.basic.sci;
        peer.priority = pdu.basic.priority;
        peer.key_server = pdu.basic.key_server;
        peer.macsec_desired = pdu.basic.macsec_desired;
        peer.macsec_capability = pdu.basic.macsec_capability;
        peer.last_seen = now;
        if sci_changed {
            peer.rx_installed = false;
            peer.rx_ready = false;
        }
        if changed {
            self.need_send = true;
        }
        if sci_changed && old_sci != [0u8; 8] {
            self.io.remove_rx_sc(&old_sci).await?;
        }

        // MI collision: our MI was used with an MN we have not sent yet.
        let collision = pdu
            .live_peers
            .iter()
            .chain(pdu.potential_peers.iter())
            .any(|p| p.mi == self.mi && p.mn >= self.mn);
        if collision {
            log::warn!("MKA MI collision detected; choosing a new MI");
            self.reset_mi();
            self.io.clear_sas().await?;
            self.need_send = true;
            return Ok(());
        }

        let knows_us = pdu
            .live_peers
            .iter()
            .chain(pdu.potential_peers.iter())
            .any(|p| p.mi == self.mi && mn_is_recent(self.mn, p.mn));
        if knows_us && !self.peers[idx].live {
            self.peers[idx].live = true;
            self.peers[idx].last_seen = now;
            self.need_send = true;
            if self.is_key_server && self.lki.is_some() {
                // A member joined the CA: distribute a fresh SAK once
                // MKA Life Time allows it.
                self.need_new_sak = true;
            }
            log::debug!("MKA peer {:02x?} is live", self.peers[idx].mi);
        }
        if self.peers[idx].live {
            // Live peers learn about the sender's other peers.
            for id in &pdu.live_peers {
                if id.mi == self.mi || self.find_peer(&id.mi).is_some() {
                    continue;
                }
                self.peers.push(Peer {
                    mi: id.mi,
                    mn: id.mn,
                    sci: [0u8; 8],
                    priority: 0xff,
                    key_server: false,
                    macsec_desired: false,
                    macsec_capability: MACSEC_CAP_NOT_IMPLEMENTED,
                    live: false,
                    last_seen: now,
                    rx_ready: false,
                    rx_installed: false,
                });
                self.need_send = true;
            }
        }

        let sender_is_live = self.peers[idx].live;
        let sender_is_key_server = self.peers[idx].key_server;
        let sender_sci = self.peers[idx].sci;
        let sender_mi = self.peers[idx].mi;

        self.elect_key_server();

        if let Some(use_) = &pdu.sak_use
            && sak_use_matches(self.lki, use_.latest_ki)
        {
            if self.is_key_server && sender_is_live {
                self.peers[idx].rx_ready = use_.latest_rx;
                if use_.latest_llpn >= PN_EXHAUSTION {
                    log::warn!("MKA: peer LPN exhausted; scheduling rekey");
                    self.need_new_sak = true;
                }
                if self.peers.iter().filter(|p| p.live).all(|p| p.rx_ready)
                    && !self.ltx
                {
                    self.ltx = true;
                    self.activate_tx_sa().await?;
                    self.need_send = true;
                }
                if self.all_live_peers_rx_ready() {
                    self.retire_old_sak().await?;
                    self.dist_sak = None;
                }
            } else if !self.is_key_server
                && sender_is_key_server
                && self.is_elected_key_server(&sender_sci)
                && use_.latest_tx
                && !self.ltx
            {
                self.ltx = true;
                self.activate_tx_sa().await?;
                self.retire_old_sak().await?;
                self.need_send = true;
            }
        }

        if let Some(dist) = &pdu.dist_sak
            && sender_is_live
            && sender_is_key_server
            && self.is_elected_key_server(&sender_sci)
            && !self.is_key_server
            && !dist.wrapped_sak.is_empty()
        {
            if !dist_sak_supported(self.encrypt, dist) {
                log::warn!(
                    "ignoring Distributed SAK with unsupported cipher suite \
                     or confidentiality offset"
                );
                return Ok(());
            }
            let ki = KeyId {
                mi: sender_mi,
                kn: dist.kn,
            };
            if self.lki != Some(ki) {
                let sak = match unwrap_key(&self.kek, &dist.wrapped_sak) {
                    Ok(sak) => sak,
                    Err(e) => {
                        log::warn!("ignoring invalid distributed SAK: {e}");
                        return Ok(());
                    }
                };
                if sak.len() != 16 {
                    log::warn!(
                        "ignoring distributed SAK with unsupported length {}",
                        sak.len()
                    );
                    return Ok(());
                }
                self.oki = self.lki;
                self.oan = self.lan;
                self.otx = self.ltx;
                self.orx = self.lrx;
                self.lki = Some(ki);
                self.lan = dist.an;
                self.lrx = true;
                self.ltx = false;
                self.sak = Some(sak);
                // Every participant transmits with its own SCI, so
                // install an RX SA for every live group member, not
                // just the key server.
                let mut scis = live_peer_scis(&self.peers);
                if !scis.contains(&sender_sci) {
                    scis.push(sender_sci);
                }
                for sci in &scis {
                    self.io
                        .install_rx_sa(
                            sci,
                            dist.an,
                            &ki,
                            self.sak.as_ref().unwrap(),
                        )
                        .await?;
                }
                self.io
                    .install_tx_sa(
                        dist.an,
                        &ki,
                        self.sak.as_ref().unwrap(),
                        false,
                    )
                    .await?;
                for peer in &mut self.peers {
                    if peer.live && scis.contains(&peer.sci) {
                        peer.rx_installed = true;
                    }
                }
                self.need_send = true;
                log::info!(
                    "MKA: installed SAK KN={} from key server {:02x?}",
                    dist.kn,
                    sender_mi
                );
            }
        }

        if self.is_key_server {
            self.ensure_sak().await?;
        }
        // A peer can become live (or reveal its SCI) after the SAK was
        // installed. Give it an RX SA for the current SAK now instead of
        // waiting for the next rekey.
        self.install_rx_sas_for_live_peers().await?;
        Ok(())
    }

    /// Install the current SAK's RX SA for every live peer missing one.
    async fn install_rx_sas_for_live_peers(
        &mut self,
    ) -> Result<(), WiredError> {
        let (Some(ki), Some(sak)) = (self.lki, self.sak.clone()) else {
            return Ok(());
        };
        let pending = pending_rx_scis(&self.peers);
        if pending.is_empty() {
            return Ok(());
        }
        let an = self.lan;
        for sci in &pending {
            self.io.install_rx_sa(sci, an, &ki, &sak).await?;
        }
        for peer in &mut self.peers {
            if pending.contains(&peer.sci) {
                peer.rx_installed = true;
            }
        }
        Ok(())
    }

    fn reset_mi(&mut self) {
        let mut mi = [0u8; MI_LEN];
        if self.io.fill_random(&mut mi).is_err() {
            mi = [0x5a; MI_LEN];
        }
        self.mi = mi;
        self.mn = 1;
        self.peers.clear();
        self.is_key_server = self.can_be_key_server;
        self.key_server_sci = [0u8; 8];
        self.lki = None;
        self.oki = None;
        self.lan = 0;
        self.oan = 0;
        self.sak = None;
        self.dist_sak = None;
        self.next_kn = 1;
        self.last_sak_time = None;
        self.ltx = false;
        self.lrx = false;
        self.otx = false;
        self.orx = false;
        self.need_new_sak = false;
    }

    /// Drop peers that stopped sending MKPDUs and return the SCIs whose
    /// RX secure channels must be removed from the kernel.
    fn expire_peers(&mut self) -> Vec<[u8; 8]> {
        let now = self.io.now();
        let before = self.peers.len();
        let mut expired_scis = Vec::new();
        self.peers.retain(|p| {
            let keep = now.duration_since(p.last_seen)
                < Duration::from_secs(MKA_LIFE_SECS);
            if !keep && p.sci != [0u8; 8] {
                expired_scis.push(p.sci);
            }
            keep
        });
        if self.peers.len() != before {
            self.need_send = true;
            if self.is_key_server && self.lki.is_some() && self.has_live_peer()
            {
                // Membership changed: distribute a fresh SAK.
                self.need_new_sak = true;
            }
            self.elect_key_server();
        }
        expired_scis
    }

    /// Drop expired peers and remove their RX secure channels.
    async fn remove_expired_peers(&mut self) -> Result<(), WiredError> {
        for sci in self.expire_peers() {
            self.io.remove_rx_sc(&sci).await?;
        }
        Ok(())
    }

    fn has_live_peer(&self) -> bool {
        self.peers.iter().any(|p| p.live)
    }

    fn all_live_peers_rx_ready(&self) -> bool {
        self.has_live_peer()
            && self.peers.iter().filter(|p| p.live).all(|p| p.rx_ready)
    }

    /// Remove the previous SAK once every live peer uses the latest one.
    async fn retire_old_sak(&mut self) -> Result<(), WiredError> {
        if self.is_key_server && !self.all_live_peers_rx_ready() {
            return Ok(());
        }
        let Some(old_ki) = self.oki else {
            return Ok(());
        };
        let old_an = self.oan;
        self.io.remove_tx_sa(old_an).await?;
        let scis: Vec<[u8; 8]> = self
            .peers
            .iter()
            .filter(|peer| peer.sci != [0u8; 8])
            .map(|peer| peer.sci)
            .collect();
        for sci in &scis {
            self.io.remove_rx_sa(sci, old_an).await?;
        }
        self.oki = None;
        self.oan = 0;
        self.otx = false;
        self.orx = false;
        log::info!("MKA: retired old SAK KN={} AN={old_an}", old_ki.kn);
        Ok(())
    }

    fn is_elected_key_server(&self, sci: &[u8; 8]) -> bool {
        self.key_server_sci != [0u8; 8] && sci == &self.key_server_sci
    }

    /// 802.1X-2020 9.6: MACsec is only used when the Key Server and
    /// every live participant are MACsec capable.
    fn peers_support_macsec(&self) -> bool {
        self.peers
            .iter()
            .filter(|peer| peer.live)
            .all(|peer| peer.macsec_capability != MACSEC_CAP_NOT_IMPLEMENTED)
    }

    /// Once the last live peer is gone the association is no longer
    /// alive: stop claiming Connected and drop the installed SAs.
    async fn drop_unsecure_sak(&mut self) -> Result<(), WiredError> {
        if self.lki.is_none() || self.has_live_peer() {
            return Ok(());
        }
        log::info!("MKA: no live peers left; dropping SAs");
        self.io.clear_sas().await?;
        self.lki = None;
        self.oki = None;
        self.lan = 0;
        self.oan = 0;
        self.ltx = false;
        self.lrx = false;
        self.otx = false;
        self.orx = false;
        self.sak = None;
        self.dist_sak = None;
        self.last_sak_time = None;
        self.need_new_sak = false;
        for peer in &mut self.peers {
            peer.rx_ready = false;
        }
        self.need_send = true;
        Ok(())
    }

    /// Remove the MACsec netdev and its SAs.
    pub(crate) async fn shutdown(&mut self) -> Result<(), WiredError> {
        self.io.shutdown().await
    }

    fn elect_key_server(&mut self) {
        let was_key_server = self.is_key_server;
        let self_sci = self.actor_sci();
        let mut best: Option<(u8, [u8; 8], bool)> = None;
        if self.can_be_key_server {
            best = Some((self.priority, self_sci, true));
        }
        for peer in self.peers.iter().filter(|p| p.live && p.key_server) {
            let candidate = (peer.priority, peer.sci, false);
            let replace = match best {
                None => true,
                Some(current) => {
                    (candidate.0, candidate.1) < (current.0, current.1)
                }
            };
            if replace {
                best = Some(candidate);
            }
        }
        match best {
            Some((_, sci, true)) => {
                if !self.is_key_server {
                    self.need_send = true;
                }
                self.is_key_server = true;
                self.key_server_sci = sci;
            }
            Some((_, sci, false)) => {
                if self.is_key_server {
                    self.need_send = true;
                    self.dist_sak = None;
                }
                self.is_key_server = false;
                self.key_server_sci = sci;
            }
            None => {
                if self.is_key_server {
                    self.need_send = true;
                }
                self.is_key_server = false;
                self.key_server_sci = [0u8; 8];
            }
        }
        if self.is_key_server != was_key_server {
            self.need_send = true;
            if self.is_key_server {
                // A new Key Server must distribute its own SAK.
                self.need_new_sak = true;
            } else {
                self.need_new_sak = false;
                self.dist_sak = None;
            }
        }
    }

    async fn ensure_sak(&mut self) -> Result<(), WiredError> {
        if !self.is_key_server || !self.has_live_peer() {
            return Ok(());
        }
        if !self.peers_support_macsec() {
            log::debug!(
                "MKA: a live peer does not support MACsec; no SAK will be \
                 distributed"
            );
            return Ok(());
        }
        let current_is_ours = self.lki.is_some_and(|ki| ki.mi == self.mi);
        if current_is_ours && !self.need_new_sak {
            return Ok(());
        }
        if current_is_ours {
            // IEEE 802.1X-2020 9.8: a fresh SAK is not distributed
            // until MKA Life Time has elapsed since the previous one.
            let elapsed = self
                .last_sak_time
                .map(|time| self.io.now().saturating_duration_since(time))
                .unwrap_or(Duration::MAX);
            if elapsed < Duration::from_secs(MKA_LIFE_SECS) {
                return Ok(());
            }
        }
        let mut sak = vec![0u8; 16];
        self.io.fill_random(&mut sak)?;
        let kn = self.next_kn;
        self.next_kn = self.next_kn.wrapping_add(1).max(1);
        let an = (self.lan + 1) & 0x03;
        let ki = KeyId { mi: self.mi, kn };
        let wrapped = wrap_key(&self.kek, &sak)?;
        self.oki = self.lki;
        self.oan = self.lan;
        self.otx = self.ltx;
        self.orx = self.lrx;
        self.lki = Some(ki);
        self.lan = an;
        self.ltx = false;
        self.lrx = true;
        self.sak = Some(sak.clone());
        self.last_sak_time = Some(self.io.now());
        self.need_new_sak = false;
        for peer in &mut self.peers {
            peer.rx_ready = false;
            peer.rx_installed = false;
        }
        self.dist_sak = Some(DistSak {
            an,
            confidentiality_offset: confidentiality_offset(self.encrypt),
            kn,
            cipher_suite: None,
            wrapped_sak: wrapped,
        });

        let peer_scis = live_peer_scis(&self.peers);
        self.io.install_tx_sa(an, &ki, &sak, false).await?;
        for sci in &peer_scis {
            self.io.install_rx_sa(sci, an, &ki, &sak).await?;
        }
        for peer in &mut self.peers {
            if peer.live && peer_scis.contains(&peer.sci) {
                peer.rx_installed = true;
            }
        }
        self.need_send = true;
        log::info!("MKA: generated SAK KN={kn} AN={an}");
        Ok(())
    }

    async fn activate_tx_sa(&mut self) -> Result<(), WiredError> {
        self.io.set_tx_sa_active(self.lan).await
    }

    async fn send_mkpdu(&mut self) -> Result<(), WiredError> {
        let live_peers = ordered_live_peers(&self.peers);
        let mut potential_peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|p| !p.live)
            .map(|p| PeerId { mi: p.mi, mn: p.mn })
            .collect();
        potential_peers.sort_by_key(|a| std::cmp::Reverse(a.mi));

        let sak_use = self.lki.map(|ki| SakUse {
            latest_an: self.lan,
            latest_tx: self.ltx,
            latest_rx: self.lrx,
            old_an: self.oan,
            old_tx: self.otx,
            old_rx: self.orx,
            plain_tx: false,
            plain_rx: false,
            delay_protect: false,
            latest_ki: ki,
            latest_llpn: 0,
            old_ki: self.oki.unwrap_or_default(),
            old_llpn: 0,
        });

        let pdu = MkaPdu {
            basic: MkaBasic {
                version: MKA_VERSION,
                priority: self.priority,
                key_server: self.is_key_server,
                macsec_desired: true,
                macsec_capability: MACSEC_CAP_INTEGRITY_CONFIDENTIALITY,
                sci: self.actor_sci(),
                mi: self.mi,
                mn: self.mn,
                algo_agility: ALGO_AGILITY,
                ckn: self.ckn.clone(),
            },
            live_peers,
            potential_peers,
            sak_use,
            dist_sak: if self.is_key_server {
                self.dist_sak.clone()
            } else {
                None
            },
        };
        let mac = self.io.mac();
        let frame = pdu.build_eapol(&PAE_GROUP_ADDR, &mac, &self.ick)?;
        self.io.send(&frame)?;
        self.mn = self.mn.wrapping_add(1).max(1);
        self.last_hello = self.io.now();
        self.need_send = false;
        Ok(())
    }

    /// Whether both directions have an installed SAK and at least one
    /// peer is still live.
    pub(crate) fn secured(&self) -> bool {
        self.lki.is_some() && self.lrx && self.ltx && self.has_live_peer()
    }
}

#[cfg(test)]
#[path = "unit_tests/mka.rs"]
mod unit_tests;

#[cfg(all(test, feature = "wired-integration-tests"))]
#[path = "integration_tests/mka.rs"]
mod integration_tests;
