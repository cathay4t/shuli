// SPDX-License-Identifier: Apache-2.0

//! X.509 certificate authentication.

use std::time::SystemTime;

use ring::{
    rand::SystemRandom,
    signature::{
        self, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING,
        EcdsaKeyPair, Ed25519KeyPair, RsaKeyPair,
    },
};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject,
};
use webpki::{EndEntityCert, anchor_from_trusted_cert};

use crate::{
    config::IpsecCertificateConfig,
    error::{IpsecError, IpsecErrorKind},
    identity::IpsecIdentity,
};

const CERT_ENCODING_X509: u8 = 4;

/// Which side of the IKE exchange sent a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerRole {
    Initiator,
    Responder,
}

const EKU_SERVER_AUTH: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 1];
const EKU_CLIENT_AUTH: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 2];
const EKU_IPSEC_IKE: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 17];
const EKU_ANY_EXTENDED_KEY_USAGE: &[u8] = &[85, 29, 37, 0];

const OID_SUBJECT_KEY_IDENTIFIER: &[u8] = &[85, 29, 14];
const OID_KEY_USAGE: &[u8] = &[85, 29, 15];
const OID_SUBJECT_ALT_NAME: &[u8] = &[85, 29, 17];
const OID_EXTENDED_KEY_USAGE: &[u8] = &[85, 29, 37];

struct PeerKeyUsage {
    role: PeerRole,
}

impl webpki::ExtendedKeyUsageValidator for PeerKeyUsage {
    fn validate(
        &self,
        iter: webpki::KeyPurposeIdIter<'_, '_>,
    ) -> Result<(), webpki::Error> {
        let role_eku = match self.role {
            PeerRole::Initiator => EKU_CLIENT_AUTH,
            PeerRole::Responder => EKU_SERVER_AUTH,
        };
        let mut present = false;
        for oid in iter {
            present = true;
            let oid = oid?;
            if oid == webpki::KeyPurposeId::new(EKU_IPSEC_IKE)
                || oid == webpki::KeyPurposeId::new(EKU_ANY_EXTENDED_KEY_USAGE)
                || oid == webpki::KeyPurposeId::new(role_eku)
            {
                return Ok(());
            }
        }
        if present {
            #[allow(deprecated)]
            return Err(webpki::Error::RequiredEkuNotFound);
        }
        Ok(())
    }
}

struct DerTlv<'a> {
    tag: u8,
    content: &'a [u8],
    full: &'a [u8],
}

struct DerReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.input.len()
    }

    fn read_tlv(&mut self) -> Result<DerTlv<'a>, &'static str> {
        let start = self.pos;
        let tag = *self.input.get(self.pos).ok_or("truncated DER")?;
        if tag & 0x1f == 0x1f {
            return Err("unsupported high-tag-number DER");
        }
        self.pos += 1;
        let first = *self.input.get(self.pos).ok_or("truncated DER")?;
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > std::mem::size_of::<usize>() {
                return Err("invalid DER length");
            }
            if self.input.len() - self.pos < count {
                return Err("truncated DER length");
            }
            if self.input[self.pos] == 0 {
                return Err("non-minimal DER length");
            }
            let mut len = 0usize;
            for _ in 0..count {
                len = len
                    .checked_mul(256)
                    .and_then(|len| {
                        len.checked_add(usize::from(self.input[self.pos]))
                    })
                    .ok_or("DER length overflow")?;
                self.pos += 1;
            }
            if len < 0x80 {
                return Err("non-minimal DER length");
            }
            len
        };
        let content_start = self.pos;
        let end = content_start
            .checked_add(len)
            .ok_or("DER length overflow")?;
        if end > self.input.len() {
            return Err("truncated DER content");
        }
        self.pos = end;
        Ok(DerTlv {
            tag,
            content: &self.input[content_start..end],
            full: &self.input[start..end],
        })
    }
}

struct ParsedLeafCert<'a> {
    cert_der: &'a [u8],
    subject_der: &'a [u8],
    emails: Vec<&'a [u8]>,
    directory_names: Vec<&'a [u8]>,
    subject_key_identifier: Option<&'a [u8]>,
    key_usage_ok: bool,
}

fn parse_leaf_certificate(
    der: &[u8],
) -> Result<ParsedLeafCert<'_>, IpsecError> {
    parse_leaf_certificate_inner(der).map_err(|message| {
        IpsecError::new(
            IpsecErrorKind::Certificate,
            format!("invalid peer certificate: {message}"),
        )
    })
}

fn parse_leaf_certificate_inner(
    der: &[u8],
) -> Result<ParsedLeafCert<'_>, &'static str> {
    let mut cert_reader = DerReader::new(der);
    let cert = cert_reader.read_tlv()?;
    if cert.tag != 0x30 || !cert_reader.is_empty() {
        return Err("malformed certificate sequence");
    }
    let mut cert_fields = DerReader::new(cert.content);
    let tbs = cert_fields.read_tlv()?;
    if tbs.tag != 0x30 {
        return Err("missing TBSCertificate");
    }
    let _signature_algorithm = cert_fields.read_tlv()?;
    let _signature = cert_fields.read_tlv()?;
    if !cert_fields.is_empty() {
        return Err("trailing certificate fields");
    }

    let mut tbs_fields = DerReader::new(tbs.content);
    let mut next = tbs_fields.read_tlv()?;
    if next.tag == 0xa0 {
        next = tbs_fields.read_tlv()?;
    }
    if next.tag != 0x02 {
        return Err("missing certificate serial number");
    }
    let _serial_number = next;
    let _signature_algorithm = tbs_fields.read_tlv()?;
    let _issuer = tbs_fields.read_tlv()?;
    let _validity = tbs_fields.read_tlv()?;
    let subject = tbs_fields.read_tlv()?;
    if subject.tag != 0x30 {
        return Err("malformed certificate subject");
    }
    let _subject_public_key_info = tbs_fields.read_tlv()?;

    let mut parsed = ParsedLeafCert {
        cert_der: der,
        subject_der: subject.full,
        emails: Vec::new(),
        directory_names: Vec::new(),
        subject_key_identifier: None,
        key_usage_ok: true,
    };
    let mut san_seen = false;
    let mut ski_seen = false;
    let mut ku_seen = false;
    let mut eku_seen = false;
    while !tbs_fields.is_empty() {
        let optional = tbs_fields.read_tlv()?;
        match optional.tag {
            // issuerUniqueID / subjectUniqueID (IMPLICIT BIT STRING)
            0x81 | 0x82 => {}
            0xa3 => {
                let mut wrapper = DerReader::new(optional.content);
                let extensions = wrapper.read_tlv()?;
                if extensions.tag != 0x30 || !wrapper.is_empty() {
                    return Err("malformed certificate extensions");
                }
                parse_extensions(
                    extensions.content,
                    &mut parsed,
                    &mut san_seen,
                    &mut ski_seen,
                    &mut ku_seen,
                    &mut eku_seen,
                )?;
            }
            _ => return Err("unexpected TBSCertificate field"),
        }
    }
    Ok(parsed)
}

fn parse_extensions<'a>(
    content: &'a [u8],
    parsed: &mut ParsedLeafCert<'a>,
    san_seen: &mut bool,
    ski_seen: &mut bool,
    ku_seen: &mut bool,
    eku_seen: &mut bool,
) -> Result<(), &'static str> {
    let mut reader = DerReader::new(content);
    while !reader.is_empty() {
        let extension = reader.read_tlv()?;
        if extension.tag != 0x30 {
            return Err("malformed certificate extension");
        }
        let mut fields = DerReader::new(extension.content);
        let oid = fields.read_tlv()?;
        if oid.tag != 0x06 {
            return Err("extension is missing an OID");
        }
        let mut value = fields.read_tlv()?;
        if value.tag == 0x01 {
            if value.content.len() != 1 || !matches!(value.content[0], 0 | 0xff)
            {
                return Err("malformed extension critical flag");
            }
            value = fields.read_tlv()?;
        }
        if value.tag != 0x04 || !fields.is_empty() {
            return Err("malformed extension value");
        }
        match oid.content {
            OID_SUBJECT_ALT_NAME => {
                if *san_seen {
                    return Err("duplicate subjectAltName extension");
                }
                *san_seen = true;
                parse_subject_alt_name(value.content, parsed)?;
            }
            OID_SUBJECT_KEY_IDENTIFIER => {
                if *ski_seen {
                    return Err("duplicate subjectKeyIdentifier extension");
                }
                *ski_seen = true;
                let mut inner = DerReader::new(value.content);
                let ski = inner.read_tlv()?;
                if ski.tag != 0x04 || !inner.is_empty() {
                    return Err("malformed subjectKeyIdentifier extension");
                }
                parsed.subject_key_identifier = Some(ski.content);
            }
            OID_KEY_USAGE => {
                if *ku_seen {
                    return Err("duplicate keyUsage extension");
                }
                *ku_seen = true;
                parsed.key_usage_ok = parse_key_usage(value.content)?;
            }
            OID_EXTENDED_KEY_USAGE => {
                if *eku_seen {
                    return Err("duplicate extendedKeyUsage extension");
                }
                *eku_seen = true;
                parse_nonempty_oid_sequence(value.content)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_subject_alt_name<'a>(
    content: &'a [u8],
    parsed: &mut ParsedLeafCert<'a>,
) -> Result<(), &'static str> {
    let mut reader = DerReader::new(content);
    let names = reader.read_tlv()?;
    if names.tag != 0x30 || !reader.is_empty() {
        return Err("malformed subjectAltName extension");
    }
    let mut names = DerReader::new(names.content);
    while !names.is_empty() {
        let name = names.read_tlv()?;
        match name.tag {
            // GeneralName: rfc822Name [1] IA5String
            0x81 => parsed.emails.push(name.content),
            // GeneralName: directoryName [4] Name
            0xa4 => parsed.directory_names.push(name.content),
            _ => {}
        }
    }
    Ok(())
}

fn parse_key_usage(content: &[u8]) -> Result<bool, &'static str> {
    let mut reader = DerReader::new(content);
    let bits = reader.read_tlv()?;
    if bits.tag != 0x03 || !reader.is_empty() || bits.content.is_empty() {
        return Err("malformed keyUsage extension");
    }
    let unused = bits.content[0];
    if unused > 7 {
        return Err("malformed keyUsage bit string");
    }
    if unused != 0
        && bits
            .content
            .last()
            .is_some_and(|byte| byte & ((1u8 << unused) - 1) != 0)
    {
        return Err("malformed keyUsage bit string");
    }
    // digitalSignature (bit 0) or nonRepudiation (bit 1), per RFC 4945.
    Ok(bits.content.get(1).is_some_and(|byte| byte & 0xc0 != 0))
}

fn parse_nonempty_oid_sequence(content: &[u8]) -> Result<(), &'static str> {
    let mut reader = DerReader::new(content);
    let sequence = reader.read_tlv()?;
    if sequence.tag != 0x30 || !reader.is_empty() {
        return Err("malformed extendedKeyUsage extension");
    }
    let mut oids = DerReader::new(sequence.content);
    if oids.is_empty() {
        return Err("empty extendedKeyUsage extension");
    }
    while !oids.is_empty() {
        let oid = oids.read_tlv()?;
        if oid.tag != 0x06 {
            return Err("malformed extendedKeyUsage OID");
        }
    }
    Ok(())
}

fn verify_certificate_identity(
    leaf: &EndEntityCert<'_>,
    parsed: &ParsedLeafCert<'_>,
    configured_identity: &IpsecIdentity,
    claimed_identity: &IpsecIdentity,
) -> Result<(), IpsecError> {
    if claimed_identity.is_wildcard() {
        if configured_identity.is_wildcard() {
            return Ok(());
        }
        return Err(IpsecError::new(
            IpsecErrorKind::Identity,
            "the wildcard identity cannot be used as a peer identity",
        ));
    }
    if !configured_identity.is_wildcard()
        && !configured_identity.matches(claimed_identity)
    {
        return Err(IpsecError::new(
            IpsecErrorKind::Identity,
            format!(
                "peer identity {claimed_identity} does not match configured \
                 identity {configured_identity}"
            ),
        ));
    }

    match claimed_identity {
        IpsecIdentity::Ip(address) => {
            let name = rustls::pki_types::ServerName::from(*address);
            leaf.verify_is_valid_for_subject_name(&name).map_err(|e| {
                IpsecError::new(
                    IpsecErrorKind::Identity,
                    format!(
                        "certificate does not match identity {address}: {e}"
                    ),
                )
            })?;
        }
        IpsecIdentity::Fqdn(name) => {
            let name = rustls::pki_types::ServerName::try_from(name.clone())
                .map_err(|e| {
                    IpsecError::new(
                        IpsecErrorKind::Identity,
                        format!("invalid peer identity {name}: {e}"),
                    )
                })?;
            leaf.verify_is_valid_for_subject_name(&name).map_err(|e| {
                IpsecError::new(
                    IpsecErrorKind::Identity,
                    format!(
                        "certificate does not match identity {name:?}: {e}"
                    ),
                )
            })?;
        }
        IpsecIdentity::Email(email) => {
            let expected = email.as_bytes();
            if !parsed
                .emails
                .iter()
                .any(|name| name.eq_ignore_ascii_case(expected))
            {
                return Err(IpsecError::new(
                    IpsecErrorKind::Identity,
                    format!(
                        "certificate does not match identity {email}: no \
                         matching subjectAltName rfc822Name"
                    ),
                ));
            }
        }
        IpsecIdentity::DerAsn1Dn(dn) => {
            let expected = dn.as_slice();
            let subject_matches = expected == parsed.subject_der;
            let san_matches = parsed.directory_names.contains(&expected);
            if !subject_matches && !san_matches {
                return Err(IpsecError::new(
                    IpsecErrorKind::Identity,
                    "certificate does not match the claimed distinguished name",
                ));
            }
        }
        IpsecIdentity::KeyId(key_id) => {
            let expected = key_id.as_slice();
            let ski_matches = parsed
                .subject_key_identifier
                .is_some_and(|ski| ski == expected);
            let cert_hash_matches = ring::digest::digest(
                &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
                parsed.cert_der,
            )
            .as_ref()
                == expected;
            if !ski_matches && !cert_hash_matches {
                return Err(IpsecError::new(
                    IpsecErrorKind::Identity,
                    "certificate does not match the claimed key identifier",
                ));
            }
        }
        IpsecIdentity::Any => {
            return Err(IpsecError::new(
                IpsecErrorKind::Identity,
                "the wildcard identity cannot be used as a peer identity",
            ));
        }
    }
    Ok(())
}

/// Extract the DER-encoded subject name from a DER certificate for tests.
#[cfg(test)]
pub(crate) fn certificate_subject_der(
    der: &[u8],
) -> Result<Vec<u8>, IpsecError> {
    Ok(parse_leaf_certificate(der)?.subject_der.to_vec())
}

/// Local signing credentials.
pub(crate) enum LocalCredentials {
    Rsa(RsaKeyPair),
    Ecdsa { key: EcdsaKeyPair, method: u8 },
    Ed25519(Ed25519KeyPair),
}

pub(crate) struct LocalAuth {
    pub chain: Vec<Vec<u8>>,
    pub credentials: LocalCredentials,
}

impl LocalAuth {
    pub(crate) fn load(
        config: &IpsecCertificateConfig,
    ) -> Result<Self, IpsecError> {
        let mut chain = Vec::new();
        for certificate in &config.certificates {
            chain.extend(parse_certificates(certificate)?);
        }
        if chain.is_empty() {
            return Err(IpsecError::config(
                "certificate authentication requires a local certificate",
            ));
        }
        let key = parse_private_key(config.private_key.expose())?;
        let key = key.as_slice();
        let rng = SystemRandom::new();
        let credentials = if let Ok(key) = RsaKeyPair::from_pkcs8(key) {
            log::warn!(
                "IPsec certificate authentication signs with RSA, which is \
                 quantum-vulnerable; NIST deprecates it after 2028-12-31 and \
                 disallows it after 2032-12-31; migrate to ML-DSA (FIPS 204)"
            );
            LocalCredentials::Rsa(key)
        } else if let Ok(key) =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key, &rng)
        {
            log::warn!(
                "IPsec certificate authentication signs with ECDSA P-256, \
                 which is deprecated by NIST and disallowed for new \
                 signatures after 2027-12-31; migrate to ML-DSA (FIPS 204)"
            );
            LocalCredentials::Ecdsa {
                key,
                method: super::AUTH_ECDSA_P256_SHA256,
            }
        } else if let Ok(key) =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, key, &rng)
        {
            log::warn!(
                "IPsec certificate authentication signs with ECDSA P-384, \
                 which NIST deprecates after 2028-12-31 and disallows after \
                 2032-12-31; migrate to ML-DSA (FIPS 204)"
            );
            LocalCredentials::Ecdsa {
                key,
                method: super::AUTH_ECDSA_P384_SHA384,
            }
        } else if let Ok(key) = Ed25519KeyPair::from_pkcs8(key) {
            log::warn!(
                "IPsec certificate authentication signs with Ed25519, which \
                 is deprecated by NIST and disallowed for new signatures \
                 after 2027-12-31; migrate to ML-DSA (FIPS 204)"
            );
            LocalCredentials::Ed25519(key)
        } else {
            return Err(IpsecError::new(
                IpsecErrorKind::Certificate,
                "unsupported private key format",
            ));
        };
        Ok(Self { chain, credentials })
    }

    /// Sign the AUTH signed octets and return the auth method and value.
    pub(crate) fn sign(
        &self,
        signed: &[u8],
    ) -> Result<(u8, Vec<u8>), IpsecError> {
        let rng = SystemRandom::new();
        match &self.credentials {
            LocalCredentials::Rsa(key) => {
                let mut signature = vec![0u8; key.public().modulus_len()];
                key.sign(
                    &signature::RSA_PKCS1_SHA256,
                    &rng,
                    signed,
                    &mut signature,
                )
                .map_err(|_| {
                    IpsecError::new(
                        IpsecErrorKind::Certificate,
                        "RSA signing failed",
                    )
                })?;
                Ok((super::AUTH_RSA, signature))
            }
            LocalCredentials::Ecdsa { key, method } => {
                let signature = key.sign(&rng, signed).map_err(|_| {
                    IpsecError::new(
                        IpsecErrorKind::Certificate,
                        "ECDSA signing failed",
                    )
                })?;
                Ok((*method, signature.as_ref().to_vec()))
            }
            LocalCredentials::Ed25519(key) => {
                let signature = key.sign(signed);
                // RFC 8420 assigns EdDSA the value 13.
                Ok((13, signature.as_ref().to_vec()))
            }
        }
    }

    pub(crate) fn certificates(&self) -> &[Vec<u8>] {
        &self.chain
    }
}

/// Verify a peer certificate chain and bind it to the configured and claimed
/// identities.
pub(crate) fn verify_peer(
    ca_certificates: &[Vec<u8>],
    peer_chain: &[Vec<u8>],
    configured_identity: &IpsecIdentity,
    claimed_identity: &IpsecIdentity,
    role: PeerRole,
) -> Result<(), IpsecError> {
    if peer_chain.is_empty() {
        return Err(IpsecError::new(
            IpsecErrorKind::Certificate,
            "peer did not send a certificate",
        ));
    }
    let mut anchor_certs: Vec<CertificateDer<'static>> = Vec::new();
    for certificate in ca_certificates {
        for der in parse_certificates(certificate)? {
            anchor_certs.push(CertificateDer::from(der));
        }
    }
    if anchor_certs.is_empty() {
        return Err(IpsecError::new(
            IpsecErrorKind::Certificate,
            "no trust anchors configured",
        ));
    }
    let anchors: Vec<rustls::pki_types::TrustAnchor<'_>> = anchor_certs
        .iter()
        .map(|certificate| {
            anchor_from_trusted_cert(certificate).map_err(|e| {
                IpsecError::new(
                    IpsecErrorKind::Certificate,
                    format!("invalid CA certificate: {e}"),
                )
            })
        })
        .collect::<Result<_, _>>()?;
    let leaf_der = CertificateDer::from(peer_chain[0].clone());
    let leaf = EndEntityCert::try_from(&leaf_der).map_err(|e| {
        IpsecError::new(
            IpsecErrorKind::Certificate,
            format!("invalid peer certificate: {e}"),
        )
    })?;
    let intermediates: Vec<CertificateDer<'static>> = peer_chain[1..]
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect();
    let time = UnixTime::since_unix_epoch(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default(),
    );
    leaf.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &intermediates,
        time,
        PeerKeyUsage { role },
        None,
        None,
    )
    .map_err(|error| {
        IpsecError::new(
            IpsecErrorKind::Certificate,
            format!("peer certificate validation failed: {error}"),
        )
    })?;

    let parsed = parse_leaf_certificate(leaf_der.as_ref())?;
    if !parsed.key_usage_ok {
        return Err(IpsecError::new(
            IpsecErrorKind::Certificate,
            "peer certificate keyUsage does not allow digitalSignature or \
             nonRepudiation",
        ));
    }
    verify_certificate_identity(
        &leaf,
        &parsed,
        configured_identity,
        claimed_identity,
    )?;
    Ok(())
}

/// Verify a signature from a peer certificate.
pub(crate) fn verify_signature(
    peer_chain: &[Vec<u8>],
    method: u8,
    signed: &[u8],
    auth: &[u8],
) -> Result<(), IpsecError> {
    if peer_chain.is_empty() {
        return Err(IpsecError::new(
            IpsecErrorKind::Certificate,
            "peer did not send a certificate",
        ));
    }
    let leaf_der = CertificateDer::from(peer_chain[0].clone());
    let leaf = EndEntityCert::try_from(&leaf_der).map_err(|e| {
        IpsecError::new(
            IpsecErrorKind::Certificate,
            format!("invalid peer certificate: {e}"),
        )
    })?;
    let algorithms: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] = match method {
        super::AUTH_RSA => {
            log::warn!(
                "peer authenticated with RSA, which is quantum-vulnerable; \
                 NIST deprecates it after 2028-12-31 and disallows new \
                 signatures after 2032-12-31"
            );
            &[
                webpki::ring::RSA_PKCS1_2048_8192_SHA256,
                webpki::ring::RSA_PKCS1_2048_8192_SHA384,
                webpki::ring::RSA_PKCS1_2048_8192_SHA512,
            ]
        }
        super::AUTH_ECDSA_P256_SHA256 => {
            log::warn!(
                "peer authenticated with ECDSA P-256, which is deprecated by \
                 NIST; legacy verification only after 2027-12-31"
            );
            &[webpki::ring::ECDSA_P256_SHA256]
        }
        super::AUTH_ECDSA_P384_SHA384 => {
            log::warn!(
                "peer authenticated with ECDSA P-384, which NIST deprecates \
                 after 2028-12-31; legacy verification only after \
                 2032-12-31"
            );
            &[webpki::ring::ECDSA_P384_SHA384]
        }
        13 => {
            log::warn!(
                "peer authenticated with Ed25519, which is deprecated by NIST; \
                 legacy verification only after 2027-12-31"
            );
            &[webpki::ring::ED25519]
        }
        _ => {
            return Err(IpsecError::new(
                IpsecErrorKind::NoSupport,
                format!("unsupported AUTH method {method}"),
            ));
        }
    };
    let mut last_error = None;
    for algorithm in algorithms {
        match leaf.verify_signature(*algorithm, signed, auth) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(IpsecError::new(
        IpsecErrorKind::Authentication,
        format!(
            "peer AUTH signature verification failed: {}",
            last_error.map_or_else(
                || "no signature algorithm".to_string(),
                |e| e.to_string()
            )
        ),
    ))
}

pub(crate) fn certificate_payloads(
    chain: &[Vec<u8>],
) -> Vec<crate::ikev2::codec::Payload> {
    use crate::ikev2::codec::Payload;
    chain
        .iter()
        .map(|certificate| Payload::Cert {
            encoding: CERT_ENCODING_X509,
            data: certificate.clone(),
        })
        .collect()
}

/// Parse PEM or DER data into one or more DER certificates.
pub(crate) fn parse_certificates(
    data: &[u8],
) -> Result<Vec<Vec<u8>>, IpsecError> {
    if data.starts_with(b"-----BEGIN") {
        parse_pem(data)
    } else {
        Ok(vec![data.to_vec()])
    }
}

fn parse_pem(data: &[u8]) -> Result<Vec<Vec<u8>>, IpsecError> {
    let text = std::str::from_utf8(data).map_err(|_| {
        IpsecError::new(IpsecErrorKind::Certificate, "PEM data is not UTF-8")
    })?;
    let mut certificates = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else {
            return Err(IpsecError::new(
                IpsecErrorKind::Certificate,
                "unterminated PEM certificate",
            ));
        };
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        certificates.push(base64_decode(&body)?);
        rest = &after[end + "-----END CERTIFICATE-----".len()..];
    }
    if certificates.is_empty() {
        return Err(IpsecError::new(
            IpsecErrorKind::Certificate,
            "no PEM certificate found",
        ));
    }
    Ok(certificates)
}

fn base64_decode(value: &str) -> Result<Vec<u8>, IpsecError> {
    fn digit(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(IpsecError::new(
            IpsecErrorKind::Certificate,
            "invalid base64 length",
        ));
    }
    let mut output = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let a = digit(chunk[0]).ok_or_else(|| {
            IpsecError::new(IpsecErrorKind::Certificate, "invalid base64")
        })? as u32;
        let b = digit(chunk[1]).ok_or_else(|| {
            IpsecError::new(IpsecErrorKind::Certificate, "invalid base64")
        })? as u32;
        let c = if chunk[2] == b'=' {
            0
        } else {
            digit(chunk[2]).ok_or_else(|| {
                IpsecError::new(IpsecErrorKind::Certificate, "invalid base64")
            })? as u32
        };
        let d = if chunk[3] == b'=' {
            0
        } else {
            digit(chunk[3]).ok_or_else(|| {
                IpsecError::new(IpsecErrorKind::Certificate, "invalid base64")
            })? as u32
        };
        let value = (a << 18) | (b << 12) | (c << 6) | d;
        output.push((value >> 16) as u8);
        if chunk[2] != b'=' {
            output.push((value >> 8) as u8);
        }
        if chunk[3] != b'=' {
            output.push(value as u8);
        }
    }
    Ok(output)
}

/// Read a PEM key and return PKCS#8 DER.
pub(crate) fn parse_private_key(data: &[u8]) -> Result<Vec<u8>, IpsecError> {
    let key = PrivateKeyDer::from_pem_slice(data).map_err(|e| {
        IpsecError::new(
            IpsecErrorKind::Certificate,
            format!("invalid private key: {e}"),
        )
    })?;
    Ok(key.secret_der().to_vec())
}
