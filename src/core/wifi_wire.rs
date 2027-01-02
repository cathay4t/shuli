// SPDX-License-Identifier: Apache-2.0

//! Local wire-format helpers shared by the WiFi client and AP.
//!
//! The packet crates keep the typed models of the information elements,
//! EAPOL-Key frames and key-data KDEs. The small helpers used by shuli to
//! build and inspect those formats live here so the application does not
//! depend on unstable convenience APIs of the packet crates.

use wl_nl80211::{
    Ieee80211AkmSuite, Ieee80211CipherSuite,
    Ieee80211EapolKeyDescriptorVersion, Ieee80211EapolKeyFrame,
    Ieee80211EapolKeyInfoFlags, Ieee80211Element, Ieee80211ElementRsn,
    Ieee80211ElementRsnExt, Ieee80211Elements, Ieee80211Oci, Ieee80211Pmkid,
    Ieee80211RsnCapabilities, Ieee80211RsnExtCapabilities,
    packet_core::{Emitable, Parseable},
};

pub const ELEMENT_ID_RSN: u8 = 48;
pub const ELEMENT_ID_MDIE: u8 = 54;
pub const ELEMENT_ID_FTIE: u8 = 55;
pub const ELEMENT_ID_RM_ENABLED_CAPAB: u8 = 70;
pub const ELEMENT_ID_EXT_CAPAB: u8 = 127;
pub const ELEMENT_ID_VENDOR: u8 = 221;
pub const ELEMENT_ID_RSN_EXT: u8 = 244;
pub const ELEMENT_ID_EXTENSION: u8 = 255;

const EXT_CAP_BSS_TRANSITION: usize = 19;
const RM_CAP_NEIGHBOR_REPORT: u8 = 1 << 1;

const KDE_OUI: [u8; 3] = [0x00, 0x0f, 0xac];
const WFA_OUI: [u8; 3] = [0x50, 0x6f, 0x9a];
const KDE_TYPE_GTK: u8 = 1;
const KDE_TYPE_IGTK: u8 = 9;
const KDE_TYPE_KEY_ID: u8 = 10;
const KDE_TYPE_OCI: u8 = 13;
const KDE_TYPE_BIGTK: u8 = 14;
const WFA_KDE_TYPE_TRANSITION_DISABLE: u8 = 0x20;

const FTIE_SUBELEM_R1KH_ID: u8 = 1;
const FTIE_SUBELEM_GTK: u8 = 2;
const FTIE_SUBELEM_R0KH_ID: u8 = 3;
const FTIE_SUBELEM_IGTK: u8 = 4;
const FTIE_SUBELEM_BIGTK: u8 = 6;

const RSN_CAP_EXTENDED_KEY_ID_PTKSA: u16 = 1 << 13;
const RSN_CAP_OCVC: u16 = 1 << 14;

/// The two-octet header of an IEEE 802.11 information element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ieee80211ElementBuffer {
    pub element_id: u8,
    pub length: u8,
}

impl Ieee80211ElementBuffer {
    pub const LEN: usize = 2;

    pub fn buffer_len(&self) -> usize {
        Self::LEN + self.length as usize
    }

    pub fn has_element_id_ext(&self) -> bool {
        self.element_id == ELEMENT_ID_EXTENSION
    }

    pub fn element_id_ext(&self, body: &[u8]) -> Option<u8> {
        if self.has_element_id_ext() {
            body.first().copied()
        } else {
            None
        }
    }
}

/// Split one complete information element from the start of `buf`.
///
/// Malformed trailing data returns `None`, matching the tolerant parsers
/// used by scan and association paths.
pub fn split_element(buf: &[u8]) -> Option<(Ieee80211ElementBuffer, &[u8])> {
    let (prefix, body) = buf.split_first_chunk::<2>()?;
    let header = Ieee80211ElementBuffer {
        element_id: prefix[0],
        length: prefix[1],
    };
    let length = header.length as usize;
    if body.len() < length {
        return None;
    }
    Some((header, &body[..length]))
}

pub fn find_ie_pos(ies: &[u8], id: u8) -> Option<usize> {
    let mut pos = 0;
    while let Some((header, _)) = split_element(&ies[pos..]) {
        if header.element_id == id {
            return Some(pos);
        }
        pos += header.buffer_len();
    }
    None
}

pub fn find_ie(ies: &[u8], id: u8) -> Option<&[u8]> {
    let pos = find_ie_pos(ies, id)?;
    let (_, body) = split_element(&ies[pos..])?;
    Some(body)
}

/// The full element starting at a position returned by [`find_ie_pos`].
pub fn ie_at(ies: &[u8], pos: usize) -> &[u8] {
    let (header, _) = split_element(&ies[pos..])
        .expect("ie_at() position does not hold a complete element");
    &ies[pos..pos + header.buffer_len()]
}

pub fn ap_supports_btm(ies: &[u8]) -> bool {
    find_ie(ies, ELEMENT_ID_EXT_CAPAB).is_some_and(|body| {
        body.get(EXT_CAP_BSS_TRANSITION / 8).is_some_and(|octet| {
            octet & (1 << (EXT_CAP_BSS_TRANSITION % 8)) != 0
        })
    })
}

pub fn ap_supports_rm_neighbor_report(ies: &[u8]) -> bool {
    find_ie(ies, ELEMENT_ID_RM_ENABLED_CAPAB).is_some_and(|body| {
        body.first()
            .is_some_and(|octet| octet & RM_CAP_NEIGHBOR_REPORT != 0)
    })
}

fn parse_rsne_body(body: &[u8]) -> Option<Ieee80211ElementRsn> {
    Ieee80211ElementRsn::parse(body).ok()
}

/// First PMKID of an RSNE body (after the element header), if any.
pub fn rsne_first_pmkid(body: &[u8]) -> Option<[u8; 16]> {
    parse_rsne_body(body)?.pmkids.first().map(|pmkid| pmkid.0)
}

/// The group management (BIP) cipher advertised by the RSNE.
pub fn parse_group_mgmt_cipher(rsne: &[u8]) -> Option<Ieee80211CipherSuite> {
    let (_, body) = split_element(rsne)?;
    parse_rsne_body(body)?.group_mgmt_cipher
}

pub fn ap_rsnxe_supports_sae_h2e(ap_rsnxe: &[u8]) -> bool {
    let Some((header, body)) = split_element(ap_rsnxe) else {
        return false;
    };
    if header.element_id != ELEMENT_ID_RSN_EXT {
        return false;
    }
    Ieee80211ElementRsnExt::parse(body).is_ok_and(|rsnxe| {
        rsnxe
            .capabilities
            .contains(Ieee80211RsnExtCapabilities::SaeH2e)
    })
}

fn rsne_capabilities_offset(rsne: &[u8]) -> Option<usize> {
    let (header, body) = split_element(rsne)?;
    if header.element_id != ELEMENT_ID_RSN || body.len() < 8 {
        return None;
    }
    let pairwise_count = u16::from_le_bytes([body[6], body[7]]) as usize;
    let akm_off = 8 + pairwise_count * 4;
    let akm_count = body.get(akm_off..akm_off + 2)?;
    let akm_count = u16::from_le_bytes([akm_count[0], akm_count[1]]) as usize;
    let capab_off = akm_off + 2 + akm_count * 4;
    body.get(capab_off..capab_off + 2)?;
    Some(capab_off + Ieee80211ElementBuffer::LEN)
}

fn rsne_has_capability(rsne: &[u8], capability: u16) -> bool {
    let Some(offset) = rsne_capabilities_offset(rsne) else {
        return false;
    };
    let capab = u16::from_le_bytes([rsne[offset], rsne[offset + 1]]);
    capab & capability != 0
}

pub fn ap_rsne_supports_ocv(ap_rsne: &[u8]) -> bool {
    rsne_has_capability(ap_rsne, RSN_CAP_OCVC)
}

pub fn ap_rsne_supports_ext_key_id(ap_rsne: &[u8]) -> bool {
    rsne_has_capability(ap_rsne, RSN_CAP_EXTENDED_KEY_ID_PTKSA)
}

fn rsne_set_capability(rsne: &mut [u8], capability: u16, enabled: bool) {
    let Some(offset) = rsne_capabilities_offset(rsne) else {
        return;
    };
    let capab = u16::from_le_bytes([rsne[offset], rsne[offset + 1]]);
    let capab = if enabled {
        capab | capability
    } else {
        capab & !capability
    };
    rsne[offset..offset + 2].copy_from_slice(&capab.to_le_bytes());
}

pub fn rsne_set_ocvc(rsne: &mut [u8], enabled: bool) {
    rsne_set_capability(rsne, RSN_CAP_OCVC, enabled);
}

pub fn rsne_set_ext_key_id(rsne: &mut [u8], enabled: bool) {
    rsne_set_capability(rsne, RSN_CAP_EXTENDED_KEY_ID_PTKSA, enabled);
}

fn element_bytes(elements: Ieee80211Elements) -> Vec<u8> {
    let mut buf = Vec::new();
    elements
        .emit(&mut buf)
        .expect("built information elements must be emittable");
    buf
}

fn rsnxe_sae_h2e() -> Ieee80211Element {
    Ieee80211Element::RsnExt(Ieee80211ElementRsnExt {
        capabilities: Ieee80211RsnExtCapabilities::SaeH2e,
    })
}

/// RSNXE advertising SAE Hash-to-Element support.
pub fn sae_rsnxe() -> Vec<u8> {
    element_bytes(Ieee80211Elements(vec![rsnxe_sae_h2e()]))
}

fn rsn_ie(
    akm: Ieee80211AkmSuite,
    capabilities: Ieee80211RsnCapabilities,
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Ieee80211Element {
    Ieee80211Element::Rsn(Ieee80211ElementRsn {
        version: 1,
        group_cipher: Some(Ieee80211CipherSuite::Ccmp128),
        pairwise_ciphers: vec![Ieee80211CipherSuite::Ccmp128],
        akm_suites: vec![akm],
        rsn_capabilities: Some(capabilities),
        pmkids: pmkid.into_iter().map(Ieee80211Pmkid).collect(),
        group_mgmt_cipher: Some(mgmt_cipher),
    })
}

fn sae_rsn_caps() -> Ieee80211RsnCapabilities {
    Ieee80211RsnCapabilities::Mfpr | Ieee80211RsnCapabilities::Mfpc
}

fn rsn_ie_bytes(
    akm: Ieee80211AkmSuite,
    capabilities: Ieee80211RsnCapabilities,
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    element_bytes(Ieee80211Elements(vec![rsn_ie(
        akm,
        capabilities,
        pmkid,
        mgmt_cipher,
    )]))
}

pub fn sae_ie_cipher(mgmt_cipher: Ieee80211CipherSuite) -> Vec<u8> {
    sae_ie_with_pmkid_cipher(None, mgmt_cipher)
}

pub fn sae_ie_with_pmkid_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    let mut buf = rsn_ie_bytes(
        Ieee80211AkmSuite::Sae,
        sae_rsn_caps(),
        pmkid,
        mgmt_cipher,
    );
    buf.extend_from_slice(&sae_rsnxe());
    buf
}

pub fn sae_ext_key_ie_cipher(mgmt_cipher: Ieee80211CipherSuite) -> Vec<u8> {
    sae_ext_key_ie_with_pmkid_cipher(None, mgmt_cipher)
}

pub fn sae_ext_key_ie_with_pmkid_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    let mut buf = rsn_ie_bytes(
        Ieee80211AkmSuite::SaeGroupDependentHash,
        sae_rsn_caps(),
        pmkid,
        mgmt_cipher,
    );
    buf.extend_from_slice(&sae_rsnxe());
    buf
}

pub fn ft_sae_ext_key_rsne_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    rsn_ie_bytes(
        Ieee80211AkmSuite::FtSaeGroupDependentHash,
        sae_rsn_caps(),
        pmkid,
        mgmt_cipher,
    )
}

pub fn ft_sae_ext_key_ie_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    let mut buf = ft_sae_ext_key_rsne_cipher(pmkid, mgmt_cipher);
    buf.extend_from_slice(&sae_rsnxe());
    buf
}

pub fn owe_ie_cipher(mgmt_cipher: Ieee80211CipherSuite) -> Vec<u8> {
    rsn_ie_bytes(Ieee80211AkmSuite::Owe, sae_rsn_caps(), None, mgmt_cipher)
}

pub fn wpa2_psk_ie_cipher(mgmt_cipher: Ieee80211CipherSuite) -> Vec<u8> {
    wpa2_psk_ie_with_pmkid_cipher(None, mgmt_cipher)
}

pub fn wpa2_psk_ie_with_pmkid_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    rsn_ie_bytes(
        Ieee80211AkmSuite::Psk,
        Ieee80211RsnCapabilities::Mfpc,
        pmkid,
        mgmt_cipher,
    )
}

pub fn wpa2_psk_sha256_ie_cipher(mgmt_cipher: Ieee80211CipherSuite) -> Vec<u8> {
    wpa2_psk_sha256_ie_with_pmkid_cipher(None, mgmt_cipher)
}

pub fn wpa2_psk_sha256_ie_with_pmkid_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    rsn_ie_bytes(
        Ieee80211AkmSuite::PskSha256,
        Ieee80211RsnCapabilities::Mfpc,
        pmkid,
        mgmt_cipher,
    )
}

pub fn wpa2_ent_ie_cipher(mgmt_cipher: Ieee80211CipherSuite) -> Vec<u8> {
    rsn_ie_bytes(
        Ieee80211AkmSuite::Ieee8021x,
        Ieee80211RsnCapabilities::Mfpc,
        None,
        mgmt_cipher,
    )
}

pub fn wpa2_ent_sha256_ie_cipher(mgmt_cipher: Ieee80211CipherSuite) -> Vec<u8> {
    rsn_ie_bytes(
        Ieee80211AkmSuite::Ieee8021xSha256,
        sae_rsn_caps(),
        None,
        mgmt_cipher,
    )
}

pub fn ft_sae_rsne_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    rsn_ie_bytes(Ieee80211AkmSuite::FtSae, sae_rsn_caps(), pmkid, mgmt_cipher)
}

pub fn ft_psk_rsne_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    rsn_ie_bytes(
        Ieee80211AkmSuite::FtPsk,
        Ieee80211RsnCapabilities::Mfpc,
        pmkid,
        mgmt_cipher,
    )
}

pub fn ft_sae_ie_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    let mut buf = ft_sae_rsne_cipher(pmkid, mgmt_cipher);
    buf.extend_from_slice(&sae_rsnxe());
    buf
}

pub fn ft_psk_ie_cipher(
    pmkid: Option<[u8; 16]>,
    mgmt_cipher: Ieee80211CipherSuite,
) -> Vec<u8> {
    ft_psk_rsne_cipher(pmkid, mgmt_cipher)
}

pub fn mdie(mdid: [u8; 2], ft_capab: u8) -> Vec<u8> {
    vec![ELEMENT_ID_MDIE, 3, mdid[0], mdid[1], ft_capab]
}

pub fn parse_mdie(body: &[u8]) -> Option<([u8; 2], u8)> {
    if body.len() < 3 {
        return None;
    }
    Some(([body[0], body[1]], body[2]))
}

pub fn ftie_auth_request(snonce: &[u8; 32], r0kh_id: &[u8]) -> Vec<u8> {
    let body_len = 2 + 16 + 32 + 32 + 2 + r0kh_id.len();
    let mut e = Vec::with_capacity(2 + body_len);
    e.push(ELEMENT_ID_FTIE);
    e.push(body_len as u8);
    e.extend_from_slice(&[0, 0]);
    e.extend_from_slice(&[0u8; 16]);
    e.extend_from_slice(&[0u8; 32]);
    e.extend_from_slice(snonce);
    e.push(FTIE_SUBELEM_R0KH_ID);
    e.push(r0kh_id.len() as u8);
    e.extend_from_slice(r0kh_id);
    e
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ieee80211FtKeySubelem {
    pub key_index: u8,
    pub rsc: Vec<u8>,
    pub wrapped_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ieee80211FtIe {
    pub mic_control: [u8; 2],
    pub mic: [u8; 16],
    pub anonce: [u8; 32],
    pub snonce: [u8; 32],
    pub r0kh_id: Option<Vec<u8>>,
    pub r1kh_id: Option<[u8; 6]>,
    pub gtk: Option<Ieee80211FtKeySubelem>,
    pub igtk: Option<Ieee80211FtKeySubelem>,
    pub bigtk: Option<Ieee80211FtKeySubelem>,
}

fn parse_ft_key_subelem(
    body: &[u8],
    rsc_len: usize,
) -> Option<Ieee80211FtKeySubelem> {
    if rsc_len == 8 {
        if body.len() < 11 {
            return None;
        }
        let key_index = u16::from_le_bytes([body[0], body[1]]) & 0x03;
        Some(Ieee80211FtKeySubelem {
            key_index: key_index as u8,
            rsc: body[3..9].to_vec(),
            wrapped_key: body[11..].to_vec(),
        })
    } else {
        if body.len() < 9 {
            return None;
        }
        let key_index = u16::from_le_bytes([body[0], body[1]]) as u8;
        Some(Ieee80211FtKeySubelem {
            key_index,
            rsc: body[2..8].to_vec(),
            wrapped_key: body[9..].to_vec(),
        })
    }
}

pub fn parse_ftie(body: &[u8]) -> Option<Ieee80211FtIe> {
    if body.len() < 2 + 16 + 32 + 32 {
        return None;
    }
    let mut ftie = Ieee80211FtIe {
        mic_control: [body[0], body[1]],
        mic: body[2..18].try_into().ok()?,
        anonce: body[18..50].try_into().ok()?,
        snonce: body[50..82].try_into().ok()?,
        r0kh_id: None,
        r1kh_id: None,
        gtk: None,
        igtk: None,
        bigtk: None,
    };
    let mut pos = 82;
    while pos + 2 <= body.len() {
        let id = body[pos];
        let len = body[pos + 1] as usize;
        let start = pos + 2;
        let end = start + len;
        if end > body.len() {
            break;
        }
        let sub = &body[start..end];
        match id {
            FTIE_SUBELEM_R0KH_ID => ftie.r0kh_id = Some(sub.to_vec()),
            FTIE_SUBELEM_R1KH_ID if len == 6 => {
                ftie.r1kh_id = Some(sub.try_into().ok()?);
            }
            FTIE_SUBELEM_GTK => ftie.gtk = parse_ft_key_subelem(sub, 8),
            FTIE_SUBELEM_IGTK => ftie.igtk = parse_ft_key_subelem(sub, 6),
            FTIE_SUBELEM_BIGTK => ftie.bigtk = parse_ft_key_subelem(sub, 6),
            _ => {}
        }
        pos = end;
    }
    Some(ftie)
}

pub fn rsne_match_ignore_pmkid(a: &[u8], b: &[u8]) -> bool {
    let body_a = find_ie(a, ELEMENT_ID_RSN).unwrap_or(a);
    let body_b = find_ie(b, ELEMENT_ID_RSN).unwrap_or(b);
    match (parse_rsne_body(body_a), parse_rsne_body(body_b)) {
        (Some(mut rsn_a), Some(mut rsn_b)) => {
            rsn_a.pmkids.clear();
            rsn_b.pmkids.clear();
            rsn_a == rsn_b
        }
        _ => body_a == body_b,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ieee80211MgmtKeyKde {
    pub key_index: u8,
    pub ipn: [u8; 6],
    pub key: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ieee80211KeyDataKdes {
    pub gtk: Option<(u8, Vec<u8>)>,
    pub igtk: Option<Ieee80211MgmtKeyKde>,
    pub bigtk: Option<Ieee80211MgmtKeyKde>,
    pub rsne: Option<Vec<u8>>,
    pub rsnxe: Option<Vec<u8>>,
    pub key_id: Option<u8>,
    pub transition_disable: Option<u8>,
}

pub fn parse_key_data_kdes(key_data: &[u8]) -> Ieee80211KeyDataKdes {
    let mut kdes = Ieee80211KeyDataKdes::default();
    let mut pos = 0;
    while pos + 2 <= key_data.len() {
        let id = key_data[pos];
        let len = key_data[pos + 1] as usize;
        let body_start = pos + 2;
        let body_end = body_start + len;
        if body_end > key_data.len() {
            break;
        }
        let body = &key_data[body_start..body_end];
        match id {
            ELEMENT_ID_VENDOR if body.len() >= 4 && body[..3] == WFA_OUI => {
                if body[3] == WFA_KDE_TYPE_TRANSITION_DISABLE && body.len() >= 5
                {
                    kdes.transition_disable = Some(body[4]);
                }
            }
            ELEMENT_ID_VENDOR if body.len() >= 4 && body[..3] == KDE_OUI => {
                match body[3] {
                    KDE_TYPE_GTK => {
                        if body.len() >= 7 {
                            let key_id = body[4] & 0x03;
                            let gtk = body[6..].to_vec();
                            if !gtk.is_empty() {
                                kdes.gtk = Some((key_id, gtk));
                            }
                        }
                    }
                    KDE_TYPE_IGTK | KDE_TYPE_BIGTK
                        if body.len() >= 4 + 8 + 16 =>
                    {
                        let mgmt_key = Ieee80211MgmtKeyKde {
                            key_index: u16::from_le_bytes([body[4], body[5]])
                                as u8,
                            ipn: [
                                body[6], body[7], body[8], body[9], body[10],
                                body[11],
                            ],
                            key: body[12..].to_vec(),
                        };
                        if body[3] == KDE_TYPE_IGTK {
                            kdes.igtk = Some(mgmt_key);
                        } else {
                            kdes.bigtk = Some(mgmt_key);
                        }
                    }
                    KDE_TYPE_KEY_ID if body.len() >= 5 => {
                        kdes.key_id = Some(body[4] & 0x03);
                    }
                    _ => {}
                }
            }
            ELEMENT_ID_RSN => {
                kdes.rsne = Some(key_data[pos..body_end].to_vec());
            }
            ELEMENT_ID_RSN_EXT => {
                kdes.rsnxe = Some(key_data[pos..body_end].to_vec());
            }
            _ => {}
        }
        pos = body_end;
    }
    kdes
}

pub fn parse_gtk_kde(key_data: &[u8]) -> Option<(u8, Vec<u8>)> {
    parse_key_data_kdes(key_data).gtk
}

pub fn oci_bytes(oci: Ieee80211Oci) -> [u8; 3] {
    [oci.operating_class, oci.channel, oci.segment]
}

pub fn build_oci_kde(oci: Ieee80211Oci) -> Vec<u8> {
    let mut kde = vec![ELEMENT_ID_VENDOR, 7];
    kde.extend_from_slice(&KDE_OUI);
    kde.push(KDE_TYPE_OCI);
    kde.extend_from_slice(&oci_bytes(oci));
    kde
}

pub fn parse_oci_kde(key_data: &[u8]) -> Option<Ieee80211Oci> {
    let mut pos = 0;
    while let Some((header, body)) = split_element(&key_data[pos..]) {
        if header.element_id == ELEMENT_ID_VENDOR
            && body.len() >= 7
            && body[..3] == KDE_OUI
            && body[3] == KDE_TYPE_OCI
        {
            return Some(Ieee80211Oci::new(body[4], body[5], body[6]));
        }
        pos += header.buffer_len();
    }
    None
}

const KEY_INFO_DESCRIPTOR_VERSION_MASK: u16 = 0x0007;
const KEY_INFO_PAIRWISE: u16 = 0x0008;
const KEY_INFO_MIC: u16 = 0x0100;
const KEY_INFO_SECURE: u16 = 0x0200;

/// EAPOL-Key construction and inspection helpers used by the 4-way and
/// group-key handshakes.
pub trait EapolKeyFrameExt {
    fn is_pairwise(&self) -> bool;
    fn has_ack(&self) -> bool;
    fn has_mic(&self) -> bool;
    fn is_secure(&self) -> bool;
    fn is_request(&self) -> bool;
    fn is_encrypted_data(&self) -> bool;
    fn desc_version(&self) -> u16;
    fn pdu_zero_mic(&self) -> Vec<u8>;
    fn fmt_key_info(&self) -> String;

    #[allow(clippy::too_many_arguments)]
    fn build(
        key_info: u16,
        key_len: u16,
        replay_counter: u64,
        key_nonce: &[u8; 32],
        key_iv: &[u8; 16],
        key_rsc: &[u8; 8],
        reserved: &[u8; 8],
        key_mic: &[u8; 16],
        key_data: &[u8],
    ) -> Vec<u8>;

    fn build_message_2(
        snonce: &[u8; 32],
        replay_counter: u64,
        rsne: &[u8],
        desc_version: u16,
    ) -> Vec<u8>;

    fn build_message_4(
        snonce: &[u8; 32],
        replay_counter: u64,
        desc_version: u16,
    ) -> Vec<u8>;

    fn build_group_message_2(
        replay_counter: u64,
        key_data: &[u8],
        desc_version: u16,
    ) -> Vec<u8>;

    fn pdu_with_zeroed_mic(pdu: &[u8]) -> Vec<u8>;
    fn set_mic(pdu: &mut [u8], mic: &[u8; 16]);
}

fn emit_key_frame(frame: &Ieee80211EapolKeyFrame) -> Vec<u8> {
    let mut buf = Vec::new();
    frame
        .emit(&mut buf)
        .expect("built EAPOL-Key frame must be emittable");
    buf
}

impl EapolKeyFrameExt for Ieee80211EapolKeyFrame {
    fn is_pairwise(&self) -> bool {
        self.key_info.contains(Ieee80211EapolKeyInfoFlags::Pairwise)
    }

    fn has_ack(&self) -> bool {
        self.key_info.contains(Ieee80211EapolKeyInfoFlags::KeyAck)
    }

    fn has_mic(&self) -> bool {
        self.key_info
            .contains(Ieee80211EapolKeyInfoFlags::KeyMicPresent)
    }

    fn is_secure(&self) -> bool {
        self.key_info.contains(Ieee80211EapolKeyInfoFlags::Secure)
    }

    fn is_request(&self) -> bool {
        self.key_info.contains(Ieee80211EapolKeyInfoFlags::Request)
    }

    fn is_encrypted_data(&self) -> bool {
        self.key_info
            .contains(Ieee80211EapolKeyInfoFlags::EncryptedKeyData)
    }

    fn desc_version(&self) -> u16 {
        u16::from(u8::from(self.descriptor_version))
    }

    fn pdu_zero_mic(&self) -> Vec<u8> {
        let mut frame = self.clone();
        frame.key_mic.fill(0);
        emit_key_frame(&frame)
    }

    fn fmt_key_info(&self) -> String {
        let mut s = format!("desc={}", self.desc_version());
        for (flag, name) in [
            (Ieee80211EapolKeyInfoFlags::Pairwise, "pairwise"),
            (Ieee80211EapolKeyInfoFlags::Install, "install"),
            (Ieee80211EapolKeyInfoFlags::KeyAck, "ack"),
            (Ieee80211EapolKeyInfoFlags::KeyMicPresent, "mic"),
            (Ieee80211EapolKeyInfoFlags::Secure, "secure"),
            (Ieee80211EapolKeyInfoFlags::Request, "request"),
            (Ieee80211EapolKeyInfoFlags::EncryptedKeyData, "enc-data"),
        ] {
            if self.key_info.contains(flag) {
                s.push(' ');
                s.push_str(name);
            }
        }
        s
    }

    fn build(
        key_info: u16,
        key_len: u16,
        replay_counter: u64,
        key_nonce: &[u8; 32],
        key_iv: &[u8; 16],
        key_rsc: &[u8; 8],
        reserved: &[u8; 8],
        key_mic: &[u8; 16],
        key_data: &[u8],
    ) -> Vec<u8> {
        let mut frame = Ieee80211EapolKeyFrame::new();
        frame.descriptor_version = Ieee80211EapolKeyDescriptorVersion::from(
            (key_info & KEY_INFO_DESCRIPTOR_VERSION_MASK) as u8,
        );
        frame.key_info = Ieee80211EapolKeyInfoFlags::from_bits_retain(
            key_info & !KEY_INFO_DESCRIPTOR_VERSION_MASK,
        );
        frame.key_length = key_len;
        frame.replay_counter = replay_counter;
        frame.key_nonce = *key_nonce;
        frame.key_iv = *key_iv;
        frame.key_rsc = *key_rsc;
        frame.reserved = *reserved;
        frame.key_mic = key_mic.to_vec();
        frame.key_data = key_data.to_vec();
        emit_key_frame(&frame)
    }

    fn build_message_2(
        snonce: &[u8; 32],
        replay_counter: u64,
        rsne: &[u8],
        desc_version: u16,
    ) -> Vec<u8> {
        Self::build(
            KEY_INFO_PAIRWISE
                | KEY_INFO_MIC
                | (desc_version & KEY_INFO_DESCRIPTOR_VERSION_MASK),
            0,
            replay_counter,
            snonce,
            &[0u8; 16],
            &[0u8; 8],
            &[0u8; 8],
            &[0u8; 16],
            rsne,
        )
    }

    fn build_message_4(
        snonce: &[u8; 32],
        replay_counter: u64,
        desc_version: u16,
    ) -> Vec<u8> {
        Self::build(
            KEY_INFO_PAIRWISE
                | KEY_INFO_MIC
                | KEY_INFO_SECURE
                | (desc_version & KEY_INFO_DESCRIPTOR_VERSION_MASK),
            0,
            replay_counter,
            snonce,
            &[0u8; 16],
            &[0u8; 8],
            &[0u8; 8],
            &[0u8; 16],
            b"",
        )
    }

    fn build_group_message_2(
        replay_counter: u64,
        key_data: &[u8],
        desc_version: u16,
    ) -> Vec<u8> {
        // 802.11-2020 §12.7.7.3: Group Message 2 carries Key RSC = 0.
        Self::build(
            KEY_INFO_MIC
                | KEY_INFO_SECURE
                | (desc_version & KEY_INFO_DESCRIPTOR_VERSION_MASK),
            0,
            replay_counter,
            &[0u8; 32],
            &[0u8; 16],
            &[0u8; 8],
            &[0u8; 8],
            &[0u8; 16],
            key_data,
        )
    }

    fn pdu_with_zeroed_mic(pdu: &[u8]) -> Vec<u8> {
        let mut buf = pdu.to_vec();
        if buf.len() >= 81 + 16 {
            buf[81..81 + 16].fill(0);
        }
        buf
    }

    fn set_mic(pdu: &mut [u8], mic: &[u8; 16]) {
        if pdu.len() >= 81 + 16 {
            pdu[81..81 + 16].copy_from_slice(mic);
        }
    }
}
