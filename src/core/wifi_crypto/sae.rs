// SPDX-License-Identifier: Apache-2.0

// Simultaneous Authentication of Equals (SAE) / Dragonfly handshake.
// Implements H2E (Hash-to-Element) and hunting-and-pecking for the NIST
// P-256, P-384 and P-521 groups (SAE groups 19, 20 and 21).
//
// Reference: IEEE 802.11-2020 §12.4, RFC 7664, RFC 9380 (SSWU), and the
// wpa_supplicant / iwd reference implementations (src/common/sae.c).

use core::ops::Neg;

use p256::elliptic_curve::{
    Curve, Field, Group, PrimeField,
    array::Array,
    bigint::NonZero,
    hazmat::FieldArithmetic,
    ops::Reduce,
    point::AffineCoordinates,
    rand_core::TryRng,
    sec1::{FromSec1Point, ToSec1Point},
};
use subtle::ConstantTimeEq;

use crate::{
    CoreError, CoreErrorKind,
    wifi_crypto::kdf::{hkdf_expand, hkdf_extract_sha256, kdf, sae_confirm},
};

const SAE_GROUP19_ID: u16 = 19;
const SAE_GROUP20_ID: u16 = 20;
const SAE_GROUP21_ID: u16 = 21;
const SAE_KCK_LEN: usize = 32;
const SAE_PMK_LEN: usize = 32;
/// IEEE 802.11 status code for an H2E SAE commit (802.11-2020 §12.4.4.4).
const SAE_STATUS_H2E: u16 = 126;
/// IEEE 802.11 status code 76: anti-clogging token required.
pub const SAE_STATUS_ANTI_CLOGGING: u16 = 76;
/// IEEE 802.11 status code 123: the AP does not know the SAE password
/// identifier (missing when one was required, or wrong).
pub const SAE_STATUS_UNKNOWN_PASSWORD_IDENTIFIER: u16 = 123;
/// Element ID extension of the Anti-Clogging Token Container element
/// (inside the `WLAN_EID_EXTENSION` = 255 element, 802.11-2020 §9.4.2.47.4).
const EXT_ANTI_CLOGGING_TOKEN: u8 = 93;
/// Element ID extension of the Password Identifier element (inside the
/// `WLAN_EID_EXTENSION` = 255 element, 802.11-2020 §9.4.2.47.2).
const EXT_PASSWORD_IDENTIFIER: u8 = 33;
/// Element ID extension of the AKM Suite Selector element (inside the
/// `WLAN_EID_EXTENSION` = 255 element, 802.11-2024 §9.4.2.47.3).
const EXT_AKM_SUITE_SELECTOR: u8 = 114;
/// Number of hunting-and-pecking iterations before giving up (both
/// reference implementations cap at 200; the PWE is found within a few).
const HNP_MAX_ITER: u16 = 200;

/// SAE groups supported by this implementation.
pub const SAE_SUPPORTED_GROUPS: [u16; 3] = [19, 20, 21];

/// P-256 field prime `p` (big-endian), the KDF context of the
/// hunting-and-pecking pwd-value derivation (RFC 7664 §3.2.1).
const P256_PRIME: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// P-256 curve constant `b` (big-endian).
const P256_B: [u8; 32] = [
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55,
    0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6,
    0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
];

/// P-384 field prime `p` (big-endian).
const P384_PRIME: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];

/// P-384 curve constant `b` (big-endian).
const P384_B: [u8; 48] = [
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b,
    0xe3, 0xf8, 0x2d, 0x19, 0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12,
    0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a, 0xc6, 0x56, 0x39, 0x8d,
    0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef,
];

/// P-521 field prime `p` (big-endian).
const P521_PRIME: [u8; 66] = [
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// P-521 curve constant `b` (big-endian).
const P521_B: [u8; 66] = [
    0x00, 0x51, 0x95, 0x3e, 0xb9, 0x61, 0x8e, 0x1c, 0x9a, 0x1f, 0x92, 0x9a,
    0x21, 0xa0, 0xb6, 0x85, 0x40, 0xee, 0xa2, 0xda, 0x72, 0x5b, 0x99, 0xb3,
    0x15, 0xf3, 0xb8, 0xb4, 0x89, 0x91, 0x8e, 0xf1, 0x09, 0xe1, 0x56, 0x19,
    0x39, 0x51, 0xec, 0x7e, 0x93, 0x7b, 0x16, 0x52, 0xc0, 0xbd, 0x3b, 0xb1,
    0xbf, 0x07, 0x35, 0x73, 0xdf, 0x88, 0x3d, 0x2c, 0x34, 0xf1, 0xef, 0x45,
    0x1f, 0xd4, 0x6b, 0x50, 0x3f, 0x00,
];

macro_rules! define_sae_group {
    (
        $name:ident,
        $group_id:expr,
        $curve:ty,
        $map:path,
        $scalar:ty,
        $point:ty,
        $affine:ty,
        $sec1:ty,
        $scalar_len:expr,
        $element_len:expr,
        $field_len:expr,
        $sswu_len:expr,
        $uint_len:expr,
        $prime:expr,
        $curve_b:expr
    ) => {
        #[derive(Clone, Debug)]
        struct $name {
            pwe: $point,
            rand: $scalar,
            scalar: $scalar,
            elem: $point,
            peer_scalar: Option<$scalar>,
            peer_elem: Option<$point>,
            kck: Option<[u8; SAE_KCK_LEN]>,
            pmk: Option<[u8; SAE_PMK_LEN]>,
            pmkid: Option<[u8; 16]>,
            own_scalar_bytes: Vec<u8>,
            own_elem_bytes: Vec<u8>,
        }

        impl $name {
            const SCALAR_LEN: usize = $scalar_len;
            const ELEMENT_LEN: usize = $element_len;
            const FIELD_LEN: usize = $field_len;

            fn new(
                password: &str,
                ssid: &str,
                mac_sta: &[u8; 6],
                mac_ap: &[u8; 6],
                h2e: bool,
                password_id: Option<&str>,
            ) -> Result<Self, CoreError> {
                let pwe = if h2e {
                    Self::compute_pwe_h2e(
                        password,
                        ssid,
                        mac_sta,
                        mac_ap,
                        password_id,
                    )?
                } else {
                    Self::compute_pwe_hnp(password, mac_sta, mac_ap)?
                };
                Ok(Self {
                    pwe,
                    rand: <$scalar>::ZERO,
                    scalar: <$scalar>::ZERO,
                    elem: <$point>::IDENTITY,
                    peer_scalar: None,
                    peer_elem: None,
                    kck: None,
                    pmk: None,
                    pmkid: None,
                    own_scalar_bytes: Vec::new(),
                    own_elem_bytes: Vec::new(),
                })
            }

            fn group_id(&self) -> u16 {
                $group_id
            }

            fn pwe_public_key(&self) -> Vec<u8> {
                Self::point_to_x_y(&self.pwe)
            }

            fn own_scalar_bytes(&self) -> &[u8] {
                &self.own_scalar_bytes
            }

            fn own_elem_bytes(&self) -> &[u8] {
                &self.own_elem_bytes
            }

            fn scalar_len(&self) -> usize {
                Self::SCALAR_LEN
            }

            fn element_len(&self) -> usize {
                Self::ELEMENT_LEN
            }

            fn generate_commit(
                &mut self,
                rng: &mut impl TryRng,
            ) -> Result<(), CoreError> {
                let mut rand =
                    <$scalar>::try_random(&mut *rng).map_err(|e| {
                        CoreError::new(
                            CoreErrorKind::SaeFailed,
                            format!("rng failure: {e}"),
                        )
                    })?;
                while bool::from(rand.is_zero()) {
                    rand = <$scalar>::try_random(&mut *rng).map_err(|e| {
                        CoreError::new(
                            CoreErrorKind::SaeFailed,
                            format!("rng failure: {e}"),
                        )
                    })?;
                }
                let mut mask =
                    <$scalar>::try_random(&mut *rng).map_err(|e| {
                        CoreError::new(
                            CoreErrorKind::SaeFailed,
                            format!("rng failure: {e}"),
                        )
                    })?;
                while bool::from(mask.is_zero()) {
                    mask = <$scalar>::try_random(&mut *rng).map_err(|e| {
                        CoreError::new(
                            CoreErrorKind::SaeFailed,
                            format!("rng failure: {e}"),
                        )
                    })?;
                }

                let scalar = rand + mask;
                let elem = (self.pwe * mask).neg();
                let scalar_bytes = scalar.to_bytes();
                let scalar_bytes: &[u8] = scalar_bytes.as_ref();
                self.own_scalar_bytes = scalar_bytes.to_vec();
                self.own_elem_bytes = Self::point_to_x_y(&elem);
                self.rand = rand;
                self.scalar = scalar;
                self.elem = elem;
                Ok(())
            }

            fn build_commit(
                &mut self,
                rng: &mut impl TryRng,
            ) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
                self.generate_commit(rng)?;
                Ok((self.own_scalar_bytes.clone(), self.own_elem_bytes.clone()))
            }

            fn process_commit(
                &mut self,
                peer_scalar_bytes: &[u8],
                peer_elem_bytes: &[u8],
            ) -> Result<Vec<u8>, CoreError> {
                let peer_scalar = Self::scalar_from_bytes(peer_scalar_bytes)?;
                let peer_elem = Self::projective_from_elem(peer_elem_bytes)
                    .ok_or_else(|| {
                        CoreError::new(
                            CoreErrorKind::SaeFailed,
                            "failed to reconstruct peer element",
                        )
                    })?;

                let k_point = (self.pwe * peer_scalar + peer_elem) * self.rand;
                if bool::from(k_point.is_identity()) {
                    return Err(CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "shared secret is identity",
                    ));
                }
                let k_affine = k_point.to_affine();
                let keyseed =
                    hkdf_extract_sha256(&[0u8; 32], k_affine.x().as_ref());

                let scalar_sum = self.scalar + peer_scalar;
                let val_bytes = scalar_sum.to_bytes();
                let val_slice: &[u8] = val_bytes.as_ref();
                let keys = kdf(
                    &keyseed,
                    "SAE KCK and PMK",
                    val_slice,
                    SAE_KCK_LEN + SAE_PMK_LEN,
                );

                let mut kck = [0u8; SAE_KCK_LEN];
                kck.copy_from_slice(&keys[..SAE_KCK_LEN]);
                let mut pmk = [0u8; SAE_PMK_LEN];
                pmk.copy_from_slice(&keys[SAE_KCK_LEN..]);
                let mut pmkid = [0u8; 16];
                pmkid.copy_from_slice(&val_slice[..16]);

                self.peer_scalar = Some(peer_scalar);
                self.peer_elem = Some(peer_elem);
                self.kck = Some(kck);
                self.pmk = Some(pmk);
                self.pmkid = Some(pmkid);
                self.confirm_hash(1, false)
            }

            fn confirm_hash(
                &self,
                send_confirm: u16,
                peer_first: bool,
            ) -> Result<Vec<u8>, CoreError> {
                let kck = self.kck.ok_or_else(|| {
                    CoreError::new(CoreErrorKind::SaeFailed, "no KCK derived")
                })?;
                let peer_scalar = self.peer_scalar.ok_or_else(|| {
                    CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "no peer commit processed",
                    )
                })?;
                let peer_elem = self.peer_elem.ok_or_else(|| {
                    CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "no peer commit processed",
                    )
                })?;
                let peer_scalar_bytes = peer_scalar.to_bytes();
                let peer_scalar_bytes: &[u8] = peer_scalar_bytes.as_ref();
                let peer_elem_bytes = Self::point_to_x_y(&peer_elem);
                let result = if peer_first {
                    sae_confirm(
                        &kck,
                        send_confirm,
                        peer_scalar_bytes,
                        &peer_elem_bytes,
                        &self.own_scalar_bytes,
                        &self.own_elem_bytes,
                    )
                } else {
                    sae_confirm(
                        &kck,
                        send_confirm,
                        &self.own_scalar_bytes,
                        &self.own_elem_bytes,
                        peer_scalar_bytes,
                        &peer_elem_bytes,
                    )
                };
                Ok(result)
            }

            fn pmk(&self) -> Option<[u8; 32]> {
                self.pmk
            }

            fn pmkid(&self) -> Option<[u8; 16]> {
                self.pmkid
            }

            fn scalar_from_bytes(bytes: &[u8]) -> Result<$scalar, CoreError> {
                if bytes.len() < Self::SCALAR_LEN {
                    return Err(CoreError::new(
                        CoreErrorKind::SaeFailed,
                        format!("peer scalar too short: {} bytes", bytes.len()),
                    ));
                }
                let opt = <$scalar>::from_repr(
                    Array::try_from(&bytes[..Self::SCALAR_LEN])
                        .expect("peer scalar length was checked"),
                );
                if bool::from(opt.is_none()) {
                    return Err(CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "peer scalar out of range",
                    ));
                }
                let scalar = opt.unwrap();
                if bool::from(scalar.is_zero()) {
                    return Err(CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "peer scalar is zero",
                    ));
                }
                Ok(scalar)
            }

            fn projective_from_elem(bytes: &[u8]) -> Option<$point> {
                if bytes.len() < Self::ELEMENT_LEN {
                    return None;
                }
                let ep = <$sec1>::from_affine_coordinates(
                    &Array::try_from(&bytes[..Self::FIELD_LEN]).ok()?,
                    &Array::try_from(
                        &bytes[Self::FIELD_LEN..Self::ELEMENT_LEN],
                    )
                    .ok()?,
                    false,
                );
                let affine = <$affine>::from_sec1_point(&ep);
                if bool::from(affine.is_some()) {
                    let affine = affine.unwrap();
                    if bool::from(!affine.is_identity()) {
                        return Some(<$point>::from(&affine));
                    }
                }
                None
            }

            fn point_to_x_y(point: &$point) -> Vec<u8> {
                let affine = point.to_affine();
                let encoded = affine.to_sec1_point(false);
                let mut out = vec![0u8; Self::ELEMENT_LEN];
                if let (Some(x), Some(y)) = (encoded.x(), encoded.y()) {
                    out[..Self::FIELD_LEN].copy_from_slice(x.as_ref());
                    out[Self::FIELD_LEN..].copy_from_slice(y.as_ref());
                }
                out
            }

            fn compute_pwe_h2e(
                password: &str,
                ssid: &str,
                mac_sta: &[u8; 6],
                mac_ap: &[u8; 6],
                password_id: Option<&str>,
            ) -> Result<$point, CoreError> {
                let mut ikm = password.as_bytes().to_vec();
                if let Some(id) = password_id {
                    ikm.extend_from_slice(id.as_bytes());
                }
                let pwd_seed = hkdf_extract_sha256(ssid.as_bytes(), &ikm);
                let p1 = Self::sswu_from_label(
                    &pwd_seed,
                    b"SAE Hash to Element u1 P1",
                )?;
                let p2 = Self::sswu_from_label(
                    &pwd_seed,
                    b"SAE Hash to Element u2 P2",
                )?;
                let pt = p1 + p2;
                if bool::from(pt.is_identity()) {
                    return Err(CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "PT is identity",
                    ));
                }
                Self::derive_pwe_from_pt(&pt, mac_sta, mac_ap)
            }

            fn sswu_from_label(
                pwd_seed: &[u8; 32],
                label: &[u8],
            ) -> Result<$point, CoreError> {
                let mut okm = vec![0u8; $sswu_len];
                hkdf_expand(pwd_seed, label, &mut okm);
                let u = <$curve as $map>::FieldElement::reduce(
                    &Array::try_from(&okm[..])
                        .expect("SSWU okm length is field_len + field_len/2"),
                );
                Ok(<$curve as $map>::map_to_curve(u))
            }

            fn derive_pwe_from_pt(
                pt: &$point,
                mac_sta: &[u8; 6],
                mac_ap: &[u8; 6],
            ) -> Result<$point, CoreError> {
                type Uint = <$curve as Curve>::Uint;
                let (max_mac, min_mac) =
                    if u64_from_mac(mac_sta) > u64_from_mac(mac_ap) {
                        (mac_sta, mac_ap)
                    } else {
                        (mac_ap, mac_sta)
                    };
                let mut ikm = [0u8; 12];
                ikm[..6].copy_from_slice(max_mac);
                ikm[6..].copy_from_slice(min_mac);
                let val_hash = hkdf_extract_sha256(&[0u8; 32], &ikm);
                let order_m1 =
                    <$curve as Curve>::ORDER.wrapping_sub(&Uint::ONE);
                let nz = NonZero::new(order_m1).unwrap();
                let mut val_hash_padded = vec![0u8; $uint_len];
                val_hash_padded[$uint_len - val_hash.len()..]
                    .copy_from_slice(&val_hash);
                let val_int = Uint::from_be_slice(&val_hash_padded) % nz;
                let val_int = val_int.wrapping_add(&Uint::ONE);
                let val_bytes = val_int.to_be_bytes();
                let scalar_bytes = &val_bytes[($uint_len - Self::SCALAR_LEN)..];
                let scalar_opt = <$scalar>::from_repr(
                    Array::try_from(scalar_bytes)
                        .expect("scalar length was normalized"),
                );
                let Some(val_scalar) = Option::<$scalar>::from(scalar_opt)
                else {
                    return Err(CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "val out of range",
                    ));
                };
                let pwe = *pt * val_scalar;
                if bool::from(pwe.is_identity()) {
                    return Err(CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "PWE is identity",
                    ));
                }
                Ok(pwe)
            }

            fn compute_pwe_hnp(
                password: &str,
                mac_sta: &[u8; 6],
                mac_ap: &[u8; 6],
            ) -> Result<$point, CoreError> {
                type FieldElement = <$curve as FieldArithmetic>::FieldElement;
                let (max_mac, min_mac) =
                    if u64_from_mac(mac_sta) > u64_from_mac(mac_ap) {
                        (mac_sta, mac_ap)
                    } else {
                        (mac_ap, mac_sta)
                    };
                let mut addrs = [0u8; 12];
                addrs[..6].copy_from_slice(max_mac);
                addrs[6..].copy_from_slice(min_mac);
                let b = FieldElement::from_repr(
                    Array::try_from(&$curve_b[..])
                        .expect("curve constant b length"),
                )
                .expect("curve constant b < p");
                let password_bytes = password.as_bytes();
                for counter in 1..=HNP_MAX_ITER {
                    let mut ikm = Vec::with_capacity(password_bytes.len() + 1);
                    ikm.extend_from_slice(password_bytes);
                    ikm.push(counter as u8);
                    let pwd_seed = hkdf_extract_sha256(&addrs, &ikm);
                    let pwd_value = kdf(
                        &pwd_seed,
                        "SAE Hunting and Pecking",
                        &$prime,
                        Self::FIELD_LEN,
                    );
                    let x_cand = FieldElement::from_repr(
                        Array::try_from(&pwd_value[..])
                            .expect("pwd-value length"),
                    );
                    let Some(x) = Option::<FieldElement>::from(x_cand) else {
                        continue;
                    };
                    let y_sqr = x.cube() - (x * FieldElement::from_u64(3)) + b;
                    let Some(y0) = Option::<FieldElement>::from(y_sqr.sqrt())
                    else {
                        continue;
                    };
                    let y = if y0.to_bytes()[Self::FIELD_LEN - 1] & 1
                        == pwd_seed[31] & 1
                    {
                        y0
                    } else {
                        -y0
                    };
                    let x_bytes = x.to_bytes();
                    let y_bytes = y.to_bytes();
                    let mut elem = vec![0u8; Self::ELEMENT_LEN];
                    elem[..Self::FIELD_LEN].copy_from_slice(x_bytes.as_ref());
                    elem[Self::FIELD_LEN..].copy_from_slice(y_bytes.as_ref());
                    let Some(pwe) = Self::projective_from_elem(&elem) else {
                        return Err(CoreError::new(
                            CoreErrorKind::SaeFailed,
                            "PWE derivation produced an invalid point",
                        ));
                    };
                    log::debug!(
                        "SAE group {} HnP: PWE found at counter {counter}",
                        $group_id
                    );
                    return Ok(pwe);
                }
                Err(CoreError::new(
                    CoreErrorKind::SaeFailed,
                    format!(
                        "could not derive PWE within {HNP_MAX_ITER} iterations"
                    ),
                ))
            }
        }
    };
}

define_sae_group!(
    P256State,
    SAE_GROUP19_ID,
    p256::NistP256,
    p256::hash2curve::MapToCurve,
    p256::Scalar,
    p256::ProjectivePoint,
    p256::AffinePoint,
    p256::Sec1Point,
    32,
    64,
    32,
    48,
    32,
    P256_PRIME,
    P256_B
);
define_sae_group!(
    P384State,
    SAE_GROUP20_ID,
    p384::NistP384,
    p384::hash2curve::MapToCurve,
    p384::Scalar,
    p384::ProjectivePoint,
    p384::AffinePoint,
    p384::Sec1Point,
    48,
    96,
    48,
    72,
    48,
    P384_PRIME,
    P384_B
);
define_sae_group!(
    P521State,
    SAE_GROUP21_ID,
    p521::NistP521,
    p521::hash2curve::MapToCurve,
    p521::Scalar,
    p521::ProjectivePoint,
    p521::AffinePoint,
    p521::Sec1Point,
    66,
    132,
    66,
    98,
    72,
    P521_PRIME,
    P521_B
);

#[derive(Clone, Debug)]
enum SaeGroupState {
    P256(Box<P256State>),
    P384(Box<P384State>),
    P521(Box<P521State>),
}

impl SaeGroupState {
    fn group_id(&self) -> u16 {
        match self {
            Self::P256(state) => state.group_id(),
            Self::P384(state) => state.group_id(),
            Self::P521(state) => state.group_id(),
        }
    }

    fn pwe_public_key(&self) -> Vec<u8> {
        match self {
            Self::P256(state) => state.pwe_public_key(),
            Self::P384(state) => state.pwe_public_key(),
            Self::P521(state) => state.pwe_public_key(),
        }
    }

    fn own_scalar_bytes(&self) -> &[u8] {
        match self {
            Self::P256(state) => state.own_scalar_bytes(),
            Self::P384(state) => state.own_scalar_bytes(),
            Self::P521(state) => state.own_scalar_bytes(),
        }
    }

    fn own_elem_bytes(&self) -> &[u8] {
        match self {
            Self::P256(state) => state.own_elem_bytes(),
            Self::P384(state) => state.own_elem_bytes(),
            Self::P521(state) => state.own_elem_bytes(),
        }
    }

    fn scalar_len(&self) -> usize {
        match self {
            Self::P256(state) => state.scalar_len(),
            Self::P384(state) => state.scalar_len(),
            Self::P521(state) => state.scalar_len(),
        }
    }

    fn element_len(&self) -> usize {
        match self {
            Self::P256(state) => state.element_len(),
            Self::P384(state) => state.element_len(),
            Self::P521(state) => state.element_len(),
        }
    }

    fn build_commit(
        &mut self,
        rng: &mut impl TryRng,
    ) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
        match self {
            Self::P256(state) => state.build_commit(rng),
            Self::P384(state) => state.build_commit(rng),
            Self::P521(state) => state.build_commit(rng),
        }
    }

    fn generate_commit(
        &mut self,
        rng: &mut impl TryRng,
    ) -> Result<(), CoreError> {
        match self {
            Self::P256(state) => state.generate_commit(rng),
            Self::P384(state) => state.generate_commit(rng),
            Self::P521(state) => state.generate_commit(rng),
        }
    }

    fn process_commit(
        &mut self,
        peer_scalar_bytes: &[u8],
        peer_elem_bytes: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        match self {
            Self::P256(state) => {
                state.process_commit(peer_scalar_bytes, peer_elem_bytes)
            }
            Self::P384(state) => {
                state.process_commit(peer_scalar_bytes, peer_elem_bytes)
            }
            Self::P521(state) => {
                state.process_commit(peer_scalar_bytes, peer_elem_bytes)
            }
        }
    }

    fn confirm_hash(
        &self,
        send_confirm: u16,
        peer_first: bool,
    ) -> Result<Vec<u8>, CoreError> {
        match self {
            Self::P256(state) => state.confirm_hash(send_confirm, peer_first),
            Self::P384(state) => state.confirm_hash(send_confirm, peer_first),
            Self::P521(state) => state.confirm_hash(send_confirm, peer_first),
        }
    }

    fn pmk(&self) -> Option<[u8; 32]> {
        match self {
            Self::P256(state) => state.pmk(),
            Self::P384(state) => state.pmk(),
            Self::P521(state) => state.pmk(),
        }
    }

    fn pmkid(&self) -> Option<[u8; 16]> {
        match self {
            Self::P256(state) => state.pmkid(),
            Self::P384(state) => state.pmkid(),
            Self::P521(state) => state.pmkid(),
        }
    }
}

/// SAE handshake
///
/// Supports NIST P-256 (group 19), P-384 (group 20) and P-521 (group
/// 21), with hash-to-element and hunting-and-pecking PWE derivation.
#[derive(Clone, Debug)]
pub struct WifiSaeAuth {
    state: SaeGroupState,
    h2e: bool,
    hnp_fallback: bool,
    send_confirm: u16,
    peer_send_confirm: Option<u16>,
    confirmed: bool,
    /// Optional SAE password identifier: included in the H2E PWE
    /// derivation and in the commit's Password Identifier element.
    password_id: Option<String>,
    /// AKM Suite Selector carried in the commit for SAE-EXT-KEY /
    /// FT-SAE-EXT-KEY (00-0F-AC:24 / 25); `None` for plain SAE.
    akm_selector: Option<[u8; 4]>,
}

impl WifiSaeAuth {
    /// Convenience constructor without a password identifier (group 19).
    #[allow(dead_code)]
    pub fn new(
        password: &str,
        ssid: &str,
        mac_sta: [u8; 6],
        mac_ap: [u8; 6],
        h2e: bool,
        hnp_fallback: bool,
    ) -> Result<Self, CoreError> {
        Self::new_with_password_id(
            password,
            ssid,
            mac_sta,
            mac_ap,
            h2e,
            hnp_fallback,
            None,
        )
    }

    /// Group-19 constructor with an optional SAE password identifier.
    pub fn new_with_password_id(
        password: &str,
        ssid: &str,
        mac_sta: [u8; 6],
        mac_ap: [u8; 6],
        h2e: bool,
        hnp_fallback: bool,
        password_id: Option<&str>,
    ) -> Result<Self, CoreError> {
        Self::new_with_group(
            SAE_GROUP19_ID,
            password,
            ssid,
            mac_sta,
            mac_ap,
            h2e,
            hnp_fallback,
            password_id,
        )
    }

    /// Construct an SAE handshake for a specific finite-cyclic group.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_group(
        group: u16,
        password: &str,
        ssid: &str,
        mac_sta: [u8; 6],
        mac_ap: [u8; 6],
        h2e: bool,
        hnp_fallback: bool,
        password_id: Option<&str>,
    ) -> Result<Self, CoreError> {
        if group == SAE_GROUP19_ID {
            log::warn!(
                "SAE group 19 (NIST P-256) is deprecated by NIST and \
                 disallowed for new key establishment after 2027-12-31; \
                 prefer group 20 (P-384) or group 21 (P-521)"
            );
        }
        let state = match group {
            SAE_GROUP19_ID => SaeGroupState::P256(Box::new(P256State::new(
                password,
                ssid,
                &mac_sta,
                &mac_ap,
                h2e,
                password_id,
            )?)),
            SAE_GROUP20_ID => SaeGroupState::P384(Box::new(P384State::new(
                password,
                ssid,
                &mac_sta,
                &mac_ap,
                h2e,
                password_id,
            )?)),
            SAE_GROUP21_ID => SaeGroupState::P521(Box::new(P521State::new(
                password,
                ssid,
                &mac_sta,
                &mac_ap,
                h2e,
                password_id,
            )?)),
            other => {
                return Err(CoreError::new(
                    CoreErrorKind::InvalidConfig,
                    format!("unsupported SAE group {other}"),
                ));
            }
        };
        Ok(Self {
            state,
            h2e,
            hnp_fallback,
            send_confirm: 0,
            peer_send_confirm: None,
            confirmed: false,
            password_id: password_id.map(str::to_string),
            akm_selector: None,
        })
    }

    /// SAE group identifier.
    pub fn group_id(&self) -> u16 {
        self.state.group_id()
    }

    /// The PWE public key as x || y (without the SEC1 prefix).
    pub fn pwe_public_key(&self) -> Vec<u8> {
        self.state.pwe_public_key()
    }

    /// Whether the PWE was derived with hash-to-element.
    pub fn is_h2e(&self) -> bool {
        self.h2e
    }

    /// Set the AKM Suite Selector advertised in the SAE commit.
    pub fn set_akm_selector(&mut self, selector: Option<[u8; 4]>) {
        self.akm_selector = selector;
    }

    /// Whether a rejected H2E commit may fall back to hunting-and-pecking.
    pub fn hnp_fallback_allowed(&self) -> bool {
        self.hnp_fallback
    }

    /// Generate our commit (scalar + element) using the given RNG.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn build_commit(
        &mut self,
        rng: &mut impl TryRng,
    ) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
        self.state.build_commit(rng)
    }

    /// Process peer's commit (scalar + element). Derives KCK/PMK/PMKID and
    /// returns our confirm value (32-byte CN output).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn process_commit(
        &mut self,
        peer_scalar_bytes: &[u8],
        peer_elem_bytes: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        self.process_commit_with_elements(
            peer_scalar_bytes,
            peer_elem_bytes,
            &[],
        )
    }

    /// Like [`process_commit`](Self::process_commit) but also validates
    /// the extended elements that follow the commit-element (AKM Suite
    /// Selector and Password Identifier).
    pub fn process_commit_with_elements(
        &mut self,
        peer_scalar_bytes: &[u8],
        peer_elem_bytes: &[u8],
        elements: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let parsed = parse_commit_elements(elements)?;
        if let Some(expected) = self.akm_selector {
            let peer = parsed
                .iter()
                .find(|(id, _)| *id == EXT_AKM_SUITE_SELECTOR)
                .map(|(_, data)| data)
                .ok_or_else(|| {
                    CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "peer SAE commit has no AKM Suite Selector",
                    )
                })?;
            if peer.len() != 4 || peer[..4] != expected[..] {
                return Err(CoreError::new(
                    CoreErrorKind::SaeFailed,
                    "SAE AKM Suite Selector mismatch",
                ));
            }
        }
        if let Some(own_id) = &self.password_id {
            let peer = parsed
                .iter()
                .find(|(id, _)| *id == EXT_PASSWORD_IDENTIFIER)
                .map(|(_, data)| *data)
                .ok_or_else(|| {
                    CoreError::new(
                        CoreErrorKind::SaeFailed,
                        "peer SAE commit has no password identifier",
                    )
                })?;
            if peer != own_id.as_bytes() {
                return Err(CoreError::new(
                    CoreErrorKind::SaeFailed,
                    "SAE password identifier mismatch",
                ));
            }
        }

        let scalar_len = self.state.scalar_len();
        let elem_len = self.state.element_len();
        if peer_scalar_bytes.get(..scalar_len)
            == Some(self.state.own_scalar_bytes())
            && peer_elem_bytes.get(..elem_len)
                == Some(self.state.own_elem_bytes())
        {
            return Err(CoreError::new(
                CoreErrorKind::SaeFailed,
                "peer commit reflects our own commit",
            ));
        }

        self.send_confirm = 1;
        self.state
            .process_commit(peer_scalar_bytes, peer_elem_bytes)
    }

    /// Build the next Confirm hash after a retransmission timeout.
    /// Returns the incremented Send-Confirm value and the new CN.
    pub fn retransmit_confirm(&mut self) -> Result<(u16, Vec<u8>), CoreError> {
        let next = self
            .send_confirm
            .checked_add(1)
            .filter(|value| *value != 0xffff)
            .ok_or_else(|| {
                CoreError::new(
                    CoreErrorKind::SaeFailed,
                    "SAE Send-Confirm exhausted",
                )
            })?;
        let confirm = self.state.confirm_hash(next, false)?;
        self.send_confirm = next;
        Ok((next, confirm))
    }

    /// Process peer's confirm message body: `send_confirm(2 LE) || CN(32)`.
    pub fn process_confirm(
        &mut self,
        peer_confirm_body: &[u8],
    ) -> Result<[u8; 32], CoreError> {
        if peer_confirm_body.len() < 2 + 32 {
            return Err(CoreError::new(
                CoreErrorKind::SaeFailed,
                "confirm too short",
            ));
        }
        let peer_send_confirm =
            u16::from_le_bytes([peer_confirm_body[0], peer_confirm_body[1]]);
        if self
            .peer_send_confirm
            .is_some_and(|last| peer_send_confirm <= last)
        {
            if self.confirmed
                && let Some(pmk) = self.state.pmk()
            {
                return Ok(pmk);
            }
            return Err(CoreError::new(
                CoreErrorKind::SaeFailed,
                format!(
                    "SAE Send-Confirm {peer_send_confirm} did not increase"
                ),
            ));
        }
        let peer_hash = &peer_confirm_body[2..34];
        let expected = self.state.confirm_hash(peer_send_confirm, true)?;
        if !bool::from(expected.as_slice().ct_eq(peer_hash)) {
            return Err(CoreError::new(
                CoreErrorKind::WrongPassword,
                "wrong password (SAE confirm mismatch)",
            ));
        }
        let pmk = self.state.pmk().ok_or_else(|| {
            CoreError::new(CoreErrorKind::SaeFailed, "no PMK derived")
        })?;
        self.peer_send_confirm = Some(peer_send_confirm);
        self.confirmed = true;
        Ok(pmk)
    }

    pub fn pmk(&self) -> Option<[u8; 32]> {
        self.state.pmk()
    }

    pub fn pmkid(&self) -> Option<[u8; 16]> {
        self.state.pmkid()
    }

    /// Whether the peer's confirm has been validated (SAE completed).
    pub fn confirmed(&self) -> bool {
        self.confirmed
    }

    /// Build the initial SAE commit auth_data for `NL80211_ATTR_AUTH_DATA`.
    pub fn build_init_auth_msg(&mut self) -> Vec<u8> {
        self.state
            .generate_commit(&mut getrandom::SysRng)
            .expect("OS random number generator failure");
        build_commit_auth_data(
            self.h2e,
            self.group_id(),
            self.state.own_scalar_bytes(),
            self.state.own_elem_bytes(),
            None,
            self.password_id.as_deref().map(str::as_bytes),
            self.akm_selector,
        )
    }

    /// Return the auth_data for a retry that must echo the AP's
    /// anti-clogging token (status 76 response).
    pub fn build_commit_with_token(
        &mut self,
        token: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if self.state.own_scalar_bytes().is_empty() {
            self.state.generate_commit(&mut getrandom::SysRng)?;
        }
        Ok(build_commit_auth_data(
            self.h2e,
            self.group_id(),
            self.state.own_scalar_bytes(),
            self.state.own_elem_bytes(),
            Some(token),
            self.password_id.as_deref().map(str::as_bytes),
            self.akm_selector,
        ))
    }
}

/// Scalar and element lengths (in octets) for a supported SAE group.
pub fn sae_group_lengths(group: u16) -> Option<(usize, usize)> {
    match group {
        SAE_GROUP19_ID => Some((32, 64)),
        SAE_GROUP20_ID => Some((48, 96)),
        SAE_GROUP21_ID => Some((66, 132)),
        _ => None,
    }
}

/// Serialize a SAE commit as auth_data: transaction(2 LE) || status(2 LE)
/// Serialize a SAE commit as auth_data: transaction(2 LE) || status(2 LE)
/// || group(2 LE) || scalar || element [|| anti-clogging token].
fn build_commit_auth_data(
    h2e: bool,
    group: u16,
    scalar: &[u8],
    element: &[u8],
    token: Option<&[u8]>,
    password_id: Option<&[u8]>,
    akm_selector: Option<[u8; 4]>,
) -> Vec<u8> {
    let token_len = token.map_or(0, |t| t.len());
    let id_len = password_id.map_or(0, |id| 3 + id.len());
    let akm_len = akm_selector.map_or(0, |_| 3 + 4);
    let mut auth_data = Vec::with_capacity(
        6 + scalar.len() + element.len() + token_len + id_len + akm_len + 3,
    );
    auth_data.extend_from_slice(&1u16.to_le_bytes()); // transaction = commit
    auth_data.extend_from_slice(
        &(if h2e { SAE_STATUS_H2E } else { 0 }).to_le_bytes(),
    );
    auth_data.extend_from_slice(&group.to_le_bytes());
    if let Some(token) = token
        && !h2e
    {
        auth_data.extend_from_slice(token);
    }
    auth_data.extend_from_slice(scalar);
    auth_data.extend_from_slice(element);
    if let Some(id) = password_id {
        auth_data.push(255);
        auth_data.push(1 + id.len() as u8);
        auth_data.push(EXT_PASSWORD_IDENTIFIER);
        auth_data.extend_from_slice(id);
    }
    if let Some(token) = token
        && h2e
    {
        auth_data.push(255);
        auth_data.push(1 + token.len() as u8);
        auth_data.push(EXT_ANTI_CLOGGING_TOKEN);
        auth_data.extend_from_slice(token);
    }
    if let Some(selector) = akm_selector {
        auth_data.push(255);
        auth_data.push(1 + selector.len() as u8);
        auth_data.push(EXT_AKM_SUITE_SELECTOR);
        auth_data.extend_from_slice(&selector);
    }
    auth_data
}

fn parse_commit_elements(
    elements: &[u8],
) -> Result<Vec<(u8, &[u8])>, CoreError> {
    let mut parsed = Vec::new();
    let mut offset = 0;
    while offset < elements.len() {
        if elements.len() - offset < 2 {
            return Err(CoreError::new(
                CoreErrorKind::SaeFailed,
                "truncated SAE commit element",
            ));
        }
        let id = elements[offset];
        let len = elements[offset + 1] as usize;
        if len == 0 || offset + 2 + len > elements.len() {
            return Err(CoreError::new(
                CoreErrorKind::SaeFailed,
                "invalid SAE commit element length",
            ));
        }
        if id == 255 {
            if len < 1 {
                return Err(CoreError::new(
                    CoreErrorKind::SaeFailed,
                    "invalid extended SAE commit element",
                ));
            }
            parsed.push((
                elements[offset + 2],
                &elements[offset + 3..offset + 2 + len],
            ));
        }
        offset += 2 + len;
    }
    Ok(parsed)
}

/// Parse the anti-clogging token from a status-76 commit response.
pub fn parse_anti_clogging_token(
    h2e: bool,
    payload: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if payload.len() < 2 {
        return Err(CoreError::new(
            CoreErrorKind::SaeFailed,
            "anti-clogging response too short",
        ));
    }
    let rest = &payload[2..];
    if h2e {
        if rest.len() < 3
            || rest[0] != 255
            || rest[2] != EXT_ANTI_CLOGGING_TOKEN
        {
            return Err(CoreError::new(
                CoreErrorKind::SaeFailed,
                "malformed anti-clogging token container",
            ));
        }
        let elen = rest[1] as usize;
        if elen == 0 || elen > rest.len() - 2 {
            return Err(CoreError::new(
                CoreErrorKind::SaeFailed,
                "bad anti-clogging token container length",
            ));
        }
        Ok(rest[3..3 + elen - 1].to_vec())
    } else {
        Ok(rest.to_vec())
    }
}

/// Serialize group-19 H2E PWE for callers that only need the point.
pub fn compute_pwe_h2e(
    password: &str,
    ssid: &str,
    mac_sta: &[u8; 6],
    mac_ap: &[u8; 6],
) -> Result<p256::ProjectivePoint, CoreError> {
    compute_pwe_h2e_with_id(password, ssid, mac_sta, mac_ap, None)
}

/// H2E PWE derivation for group 19 with an optional SAE password
/// identifier. `pwd-seed = HKDF-Extract(ssid, password || id)`.
pub fn compute_pwe_h2e_with_id(
    password: &str,
    ssid: &str,
    mac_sta: &[u8; 6],
    mac_ap: &[u8; 6],
    password_id: Option<&str>,
) -> Result<p256::ProjectivePoint, CoreError> {
    P256State::compute_pwe_h2e(password, ssid, mac_sta, mac_ap, password_id)
}

/// Hunting-and-pecking PWE derivation for group 19.
pub fn compute_pwe_hnp(
    password: &str,
    _ssid: &str,
    mac_sta: &[u8; 6],
    mac_ap: &[u8; 6],
) -> Result<p256::ProjectivePoint, CoreError> {
    P256State::compute_pwe_hnp(password, mac_sta, mac_ap)
}

fn u64_from_mac(mac: &[u8; 6]) -> u64 {
    let mut buf = [0u8; 8];
    buf[2..8].copy_from_slice(mac);
    u64::from_be_bytes(buf)
}

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub(crate) mod fuzzing {
    /// Parse a SAE Commit element chain without running the handshake.
    pub fn commit_elements(data: &[u8]) {
        let _ = super::parse_commit_elements(data);
    }
}
