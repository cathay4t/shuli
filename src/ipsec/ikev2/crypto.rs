// SPDX-License-Identifier: Apache-2.0

//! Cryptographic primitives used by IKEv2.
//!
//! All secret material is held in ordinary vectors only for the duration of
//! a primitive call; callers wrap long-lived material in `zeroize` types.

use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::{
    BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::NoPadding,
};
use crypto_bigint::{U2048, modular::ConstMontyForm};
use ring::{
    aead,
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey},
    hmac,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    config::{DhGroup, EncryptionAlgorithm, IntegrityAlgorithm, PrfAlgorithm},
    error::{IpsecError, IpsecErrorKind},
};

/// Fill `output` with cryptographically secure random bytes.
pub fn random_bytes(output: &mut [u8]) -> Result<(), IpsecError> {
    getrandom::fill(output).map_err(|e| {
        IpsecError::new(IpsecErrorKind::Internal, format!("random: {e}"))
    })
}

pub fn random_u64() -> Result<u64, IpsecError> {
    let mut bytes = [0u8; 8];
    random_bytes(&mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

pub fn random_u32() -> Result<u32, IpsecError> {
    let mut bytes = [0u8; 4];
    random_bytes(&mut bytes)?;
    Ok(u32::from_be_bytes(bytes))
}

fn hmac_algorithm(prf: PrfAlgorithm) -> hmac::Algorithm {
    match prf {
        PrfAlgorithm::HmacSha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        PrfAlgorithm::HmacSha2_256 => hmac::HMAC_SHA256,
    }
}

/// The negotiated PRF.
pub fn prf(algorithm: PrfAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac_algorithm(algorithm), key);
    hmac::sign(&key, data).as_ref().to_vec()
}

/// IKEv2 prf+ (RFC 7296 section 2.13).
pub fn prf_plus(
    algorithm: PrfAlgorithm,
    key: &[u8],
    seed: &[u8],
    output_len: usize,
) -> Vec<u8> {
    let mut output = Vec::with_capacity(output_len);
    let mut previous = Vec::new();
    let mut counter: u8 = 1;
    while output.len() < output_len {
        let mut input = Vec::with_capacity(previous.len() + seed.len() + 1);
        input.extend_from_slice(&previous);
        input.extend_from_slice(seed);
        input.push(counter);
        let block = prf(algorithm, key, &input);
        let take = (output_len - output.len()).min(block.len());
        output.extend_from_slice(&block[..take]);
        previous = block;
        counter = counter.wrapping_add(1);
    }
    output
}

/// Compute the truncated ICV for an integrity algorithm.
pub fn integrity(
    algorithm: IntegrityAlgorithm,
    key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, IpsecError> {
    let algorithm = match algorithm {
        IntegrityAlgorithm::HmacSha1_96 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        IntegrityAlgorithm::HmacSha2_256_128 => hmac::HMAC_SHA256,
        IntegrityAlgorithm::None => {
            return Err(IpsecError::internal(
                "cannot compute integrity with the NONE algorithm",
            ));
        }
    };
    let key = hmac::Key::new(algorithm, key);
    let tag = hmac::sign(&key, data);
    let length = match algorithm.digest_algorithm().output_len() {
        20 => 12,
        _ => 16,
    };
    Ok(tag.as_ref()[..length.min(tag.as_ref().len())].to_vec())
}

/// Verify a truncated ICV in constant time.
pub fn verify_integrity(
    algorithm: IntegrityAlgorithm,
    key: &[u8],
    data: &[u8],
    expected: &[u8],
) -> Result<(), IpsecError> {
    let actual = integrity(algorithm, key, data)?;
    if actual.len() == expected.len() && bool::from(actual.ct_eq(expected)) {
        Ok(())
    } else {
        Err(IpsecError::authentication("IKE integrity check failed"))
    }
}

/// Encrypt a plaintext, returning ciphertext followed by the ICV tag.
/// The IV is supplied by the caller and is not included in the result.
pub fn encrypt(
    algorithm: EncryptionAlgorithm,
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, IpsecError> {
    if algorithm.is_aead() {
        encrypt_gcm(algorithm, key, iv, plaintext, aad)
    } else {
        encrypt_cbc(algorithm, key, iv, plaintext)
    }
}

/// Decrypt ciphertext (with trailing ICV tag for AEAD).
pub fn decrypt(
    algorithm: EncryptionAlgorithm,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, IpsecError> {
    if algorithm.is_aead() {
        decrypt_gcm(algorithm, key, iv, ciphertext, aad)
    } else {
        decrypt_cbc(algorithm, key, iv, ciphertext)
    }
}

fn encrypt_gcm(
    algorithm: EncryptionAlgorithm,
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, IpsecError> {
    let (key, salt) = key.split_at(algorithm.key_len());
    if salt.len() != 4 || iv.len() != 8 {
        return Err(IpsecError::internal("invalid IKE AEAD key or IV length"));
    }
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(salt);
    nonce[4..].copy_from_slice(iv);
    let algorithm = match algorithm {
        EncryptionAlgorithm::AesGcm16_128 => &aead::AES_128_GCM,
        EncryptionAlgorithm::AesGcm16_256 => &aead::AES_256_GCM,
        _ => return Err(IpsecError::internal("not an AEAD algorithm")),
    };
    let unbound = aead::UnboundKey::new(algorithm, key)
        .map_err(|_| IpsecError::internal("invalid AEAD key"))?;
    let key = aead::LessSafeKey::new(unbound);
    let mut output = plaintext.to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(aad),
        &mut output,
    )
    .map_err(|_| IpsecError::internal("AEAD encryption failed"))?;
    Ok(output)
}

fn decrypt_gcm(
    algorithm: EncryptionAlgorithm,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, IpsecError> {
    let (key, salt) = key.split_at(algorithm.key_len());
    if salt.len() != 4 || iv.len() != 8 {
        return Err(IpsecError::internal("invalid IKE AEAD key or IV length"));
    }
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(salt);
    nonce[4..].copy_from_slice(iv);
    let algorithm = match algorithm {
        EncryptionAlgorithm::AesGcm16_128 => &aead::AES_128_GCM,
        EncryptionAlgorithm::AesGcm16_256 => &aead::AES_256_GCM,
        _ => return Err(IpsecError::internal("not an AEAD algorithm")),
    };
    let unbound = aead::UnboundKey::new(algorithm, key)
        .map_err(|_| IpsecError::internal("invalid AEAD key"))?;
    let key = aead::LessSafeKey::new(unbound);
    let mut output = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad),
            &mut output,
        )
        .map_err(|_| {
            IpsecError::authentication("IKE AEAD authentication failed")
        })?;
    Ok(plaintext.to_vec())
}

fn encrypt_cbc(
    algorithm: EncryptionAlgorithm,
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, IpsecError> {
    if !plaintext.len().is_multiple_of(16) {
        return Err(IpsecError::internal(
            "AES-CBC plaintext is not block aligned",
        ));
    }
    let iv: [u8; 16] = iv
        .try_into()
        .map_err(|_| IpsecError::internal("invalid AES-CBC IV length"))?;
    let mut output = plaintext.to_vec();
    match algorithm {
        EncryptionAlgorithm::AesCbc128 => {
            let key: [u8; 16] = key
                .try_into()
                .map_err(|_| IpsecError::internal("invalid AES key"))?;
            cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into())
                .encrypt_padded::<NoPadding>(&mut output, plaintext.len())
        }
        EncryptionAlgorithm::AesCbc192 => {
            let key: [u8; 24] = key
                .try_into()
                .map_err(|_| IpsecError::internal("invalid AES key"))?;
            cbc::Encryptor::<Aes192>::new(&key.into(), &iv.into())
                .encrypt_padded::<NoPadding>(&mut output, plaintext.len())
        }
        EncryptionAlgorithm::AesCbc256 => {
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| IpsecError::internal("invalid AES key"))?;
            cbc::Encryptor::<Aes256>::new(&key.into(), &iv.into())
                .encrypt_padded::<NoPadding>(&mut output, plaintext.len())
        }
        _ => return Err(IpsecError::internal("not an AES-CBC algorithm")),
    }
    .map_err(|_| IpsecError::internal("AES-CBC encryption failed"))?;
    Ok(output)
}

fn decrypt_cbc(
    algorithm: EncryptionAlgorithm,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, IpsecError> {
    if !ciphertext.len().is_multiple_of(16) || ciphertext.is_empty() {
        return Err(IpsecError::ike("invalid AES-CBC ciphertext length"));
    }
    let iv: [u8; 16] = iv
        .try_into()
        .map_err(|_| IpsecError::internal("invalid AES-CBC IV length"))?;
    let mut output = ciphertext.to_vec();
    match algorithm {
        EncryptionAlgorithm::AesCbc128 => {
            let key: [u8; 16] = key
                .try_into()
                .map_err(|_| IpsecError::internal("invalid AES key"))?;
            cbc::Decryptor::<Aes128>::new(&key.into(), &iv.into())
                .decrypt_padded::<NoPadding>(&mut output)
        }
        EncryptionAlgorithm::AesCbc192 => {
            let key: [u8; 24] = key
                .try_into()
                .map_err(|_| IpsecError::internal("invalid AES key"))?;
            cbc::Decryptor::<Aes192>::new(&key.into(), &iv.into())
                .decrypt_padded::<NoPadding>(&mut output)
        }
        EncryptionAlgorithm::AesCbc256 => {
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| IpsecError::internal("invalid AES key"))?;
            cbc::Decryptor::<Aes256>::new(&key.into(), &iv.into())
                .decrypt_padded::<NoPadding>(&mut output)
        }
        _ => return Err(IpsecError::internal("not an AES-CBC algorithm")),
    }
    .map_err(|_| IpsecError::authentication("AES-CBC decryption failed"))?;
    Ok(output)
}

/// A Diffie-Hellman private/public key pair.
pub struct DhKeyPair {
    group: DhGroup,
    public: Vec<u8>,
    private: DhPrivate,
}

enum DhPrivate {
    Ephemeral(EphemeralPrivateKey),
    Modp(Zeroizing<U2048>),
}

impl DhKeyPair {
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    pub fn agree(
        self,
        peer_public: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, IpsecError> {
        match self.private {
            DhPrivate::Ephemeral(private) => {
                let algorithm = agreement_algorithm(self.group)?;
                // RFC 5903 encodes ECDH points as x | y without the
                // SEC1 uncompressed-point prefix expected by ring.
                let encoded_peer;
                let peer_bytes = match self.group {
                    DhGroup::Ecp256 | DhGroup::Ecp384
                        if matches!(peer_public.len(), 64 | 96) =>
                    {
                        encoded_peer = [&[4u8], peer_public].concat();
                        encoded_peer.as_slice()
                    }
                    _ => peer_public,
                };
                let peer = UnparsedPublicKey::new(algorithm, peer_bytes);
                let shared =
                    agreement::agree_ephemeral(private, &peer, |secret| {
                        secret.to_vec()
                    })
                    .map_err(|_| {
                        IpsecError::ike("Diffie-Hellman key agreement failed")
                    })?;
                Ok(Zeroizing::new(shared))
            }
            DhPrivate::Modp(private) => {
                let prime = modp_prime();
                let peer = modp_peer_public(peer_public)?;
                if peer <= U2048::ONE || peer >= prime.wrapping_sub(&U2048::ONE)
                {
                    return Err(IpsecError::ike(
                        "peer MODP public value is out of range",
                    ));
                }
                let shared =
                    Modp2048Element::new(&peer).pow(&private).retrieve();
                Ok(Zeroizing::new(shared.to_be_bytes().as_slice().to_vec()))
            }
        }
    }

    pub fn generate(group: DhGroup) -> Result<Self, IpsecError> {
        match group {
            DhGroup::Ecp256 | DhGroup::Ecp384 | DhGroup::X25519 => {
                let algorithm = agreement_algorithm(group)?;
                let private = EphemeralPrivateKey::generate(
                    algorithm,
                    &ring::rand::SystemRandom::new(),
                )
                .map_err(|_| {
                    IpsecError::internal("DH key generation failed")
                })?;
                let raw_public =
                    private.compute_public_key().map_err(|_| {
                        IpsecError::internal("DH public key generation failed")
                    })?;
                let raw_public = raw_public.as_ref();
                let public = match group {
                    DhGroup::Ecp256 | DhGroup::Ecp384 => raw_public
                        .strip_prefix(&[4u8])
                        .ok_or_else(|| {
                            IpsecError::internal(
                                "ECDH public key is not an uncompressed point",
                            )
                        })?
                        .to_vec(),
                    _ => raw_public.to_vec(),
                };
                Ok(Self {
                    group,
                    public,
                    private: DhPrivate::Ephemeral(private),
                })
            }
            DhGroup::Modp2048 => {
                let prime = modp_prime();
                let mut random = Zeroizing::new([0u8; MODP2048_BYTES]);
                random_bytes(&mut *random)?;
                let exponent = U2048::from_be_slice(&*random)
                    % prime.wrapping_sub(&U2048::from_u8(2))
                    + U2048::from_u8(2);
                let public = Modp2048Element::new(&U2048::from_u8(2))
                    .pow(&exponent)
                    .retrieve()
                    .to_be_bytes()
                    .as_slice()
                    .to_vec();
                Ok(Self {
                    group,
                    public,
                    private: DhPrivate::Modp(Zeroizing::new(exponent)),
                })
            }
            DhGroup::None => Err(IpsecError::ike(
                "cannot generate a key pair for DH group NONE",
            )),
        }
    }
}

fn agreement_algorithm(
    group: DhGroup,
) -> Result<&'static agreement::Algorithm, IpsecError> {
    match group {
        DhGroup::Ecp256 => Ok(&agreement::ECDH_P256),
        DhGroup::Ecp384 => Ok(&agreement::ECDH_P384),
        DhGroup::X25519 => Ok(&agreement::X25519),
        _ => Err(IpsecError::new(
            IpsecErrorKind::NoSupport,
            format!("unsupported DH group {group:?}"),
        )),
    }
}

const MODP2048_BYTES: usize = 256;

crypto_bigint::const_monty_params!(
    Modp2048,
    U2048,
    concat!(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
    ),
    "RFC 3526 group 14 (2048-bit MODP) modulus"
);

type Modp2048Element = ConstMontyForm<Modp2048, { U2048::LIMBS }>;

/// RFC 3526 group 14 (2048-bit MODP) prime.
fn modp_prime() -> U2048 {
    Modp2048Element::MODULUS.get_copy()
}

fn modp_peer_public(peer_public: &[u8]) -> Result<U2048, IpsecError> {
    if peer_public.len() > MODP2048_BYTES {
        return Err(IpsecError::ike(
            "peer MODP public value is longer than the group modulus",
        ));
    }
    let mut padded = [0u8; MODP2048_BYTES];
    padded[MODP2048_BYTES - peer_public.len()..].copy_from_slice(peer_public);
    Ok(U2048::from_be_slice(&padded))
}

/// RFC 7383 fragment payload body.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    pub fragment_number: u16,
    pub total_fragments: u16,
    pub data: Vec<u8>,
}

#[allow(dead_code)]
pub fn encode_fragment(fragment: &Fragment) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + fragment.data.len());
    body.extend_from_slice(&fragment.fragment_number.to_be_bytes());
    body.extend_from_slice(&fragment.total_fragments.to_be_bytes());
    body.extend_from_slice(&fragment.data);
    body
}

#[allow(dead_code)]
pub fn decode_fragment(body: &[u8]) -> Result<Fragment, IpsecError> {
    if body.len() < 4 {
        return Err(IpsecError::ike("truncated IKE fragment payload"));
    }
    Ok(Fragment {
        fragment_number: u16::from_be_bytes([body[0], body[1]]),
        total_fragments: u16::from_be_bytes([body[2], body[3]]),
        data: body[4..].to_vec(),
    })
}
