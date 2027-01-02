// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

#[cfg(feature = "xfrm-integration-tests")]
use crate::IpsecChildSaHandle;
use crate::{
    IpsecIdentity,
    config::{
        IpsecAuthConfig, IpsecChildConfig, IpsecConfig, IpsecDpdConfig,
        IpsecIkeConfig, IpsecLocalConfig, IpsecPeerConfig, IpsecRekeyConfig,
        IpsecRemoteConfig, IpsecSecret, IpsecTopology,
        IpsecTrafficSelectorPair, XfrmConfig,
    },
    ikev2::{
        codec::{self, ExchangeType, IkeHeader, Payload},
        crypto,
    },
};

fn psk_config(
    name: &str,
    local_port: u16,
    remote_port: Option<u16>,
    local_identity: IpsecIdentity,
    remote_identity: IpsecIdentity,
) -> IpsecConfig {
    let local_inner = Ipv4Addr::new(10, 0, 0, 1);
    let remote_inner = Ipv4Addr::new(10, 0, 0, 2);
    let (local_selector, remote_selector) = if name.ends_with('b') {
        (remote_inner, local_inner)
    } else {
        (local_inner, remote_inner)
    };
    IpsecConfig {
        name: name.to_string(),
        topology: IpsecTopology::PointToPoint,
        local: IpsecLocalConfig {
            address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            interface: None,
            identity: local_identity,
            port: local_port,
            nat_t: false,
            request_inner_address: false,
            request_dns: false,
        },
        peers: vec![IpsecPeerConfig {
            remote: IpsecRemoteConfig {
                address: remote_port.map(|_| IpAddr::V4(Ipv4Addr::LOCALHOST)),
                identity: remote_identity,
                port: remote_port.unwrap_or(0),
            },
            selectors: IpsecTrafficSelectorPair::hosts(
                IpAddr::V4(local_selector),
                IpAddr::V4(remote_selector),
            ),
            auth: IpsecAuthConfig::Psk(IpsecSecret::from(
                "correct horse battery staple",
            )),
        }],
        ike: IpsecIkeConfig::default(),
        child: IpsecChildConfig::default(),
        allow_legacy_sha1: false,
        xfrm: XfrmConfig::default(),
        rekey: IpsecRekeyConfig::default(),
        dpd: IpsecDpdConfig {
            enabled: false,
            ..IpsecDpdConfig::default()
        },
    }
}

#[test]
fn codec_round_trip() {
    let header = IkeHeader::new(1, 2, ExchangeType::IkeSaInit, 0x08, 0);
    let message = codec::Message::new(
        header,
        vec![
            Payload::Sa(vec![codec::Proposal {
                number: 1,
                protocol: codec::protocol_id::IKE,
                spi: Vec::new(),
                transforms: codec::ike_transforms(
                    crate::config::EncryptionAlgorithm::AesGcm16_256,
                    crate::config::PrfAlgorithm::HmacSha2_256,
                    crate::config::IntegrityAlgorithm::None,
                    crate::config::DhGroup::Ecp256,
                ),
            }]),
            Payload::Ke {
                group: 19,
                data: vec![4; 65],
            },
            Payload::Nonce(vec![7; 32]),
            Payload::Id {
                initiator: true,
                id_type: 2,
                data: b"peer.example.org".to_vec(),
            },
            Payload::Ts {
                initiator: true,
                selectors: vec![codec::TsSelector {
                    ts_type: 7,
                    protocol: 0,
                    start_port: 0,
                    end_port: u16::MAX,
                    start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                    end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255)),
                }],
            },
        ],
    );
    let encoded = message.encode().unwrap();
    let decoded = codec::Message::decode(&encoded).unwrap();
    assert_eq!(message.payloads, decoded.payloads);
    assert_eq!(message.header.initiator_spi, decoded.header.initiator_spi);
    assert_eq!(message.header.responder_spi, decoded.header.responder_spi);
    assert_eq!(decoded.header.length as usize, encoded.len());
}

#[test]
fn codec_round_trips_ipv6_traffic_selectors() {
    use std::net::Ipv6Addr;

    let header = IkeHeader::new(1, 2, ExchangeType::IkeAuth, 0x08, 0);
    let selectors = vec![codec::TsSelector {
        ts_type: 8,
        protocol: 6,
        start_port: 1000,
        end_port: 2000,
        start: IpAddr::V6(Ipv6Addr::LOCALHOST),
        end: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1)),
    }];
    let message = codec::Message::new(
        header,
        vec![Payload::Ts {
            initiator: true,
            selectors: selectors.clone(),
        }],
    );
    let encoded = message.encode().unwrap();
    let decoded = codec::Message::decode(&encoded).unwrap();
    assert_eq!(
        decoded.payloads,
        vec![Payload::Ts {
            initiator: true,
            selectors,
        }]
    );
}

fn payload_boundary_samples() -> Vec<Payload> {
    use std::net::Ipv6Addr;

    vec![
        Payload::Sa(vec![codec::Proposal {
            number: 1,
            protocol: codec::protocol_id::IKE,
            spi: vec![0x11, 0x22],
            transforms: codec::ike_transforms(
                crate::config::EncryptionAlgorithm::AesGcm16_256,
                crate::config::PrfAlgorithm::HmacSha2_256,
                crate::config::IntegrityAlgorithm::None,
                crate::config::DhGroup::Ecp256,
            ),
        }]),
        Payload::Ke {
            group: 19,
            data: vec![4; 65],
        },
        Payload::Id {
            initiator: true,
            id_type: 2,
            data: b"peer.example.org".to_vec(),
        },
        Payload::Cert {
            encoding: 4,
            data: vec![7; 8],
        },
        Payload::CertReq {
            encoding: 4,
            data: vec![8; 8],
        },
        Payload::Auth {
            method: 2,
            data: vec![9; 16],
        },
        Payload::Nonce(vec![1, 2, 3, 4]),
        Payload::Notify {
            protocol: codec::protocol_id::ESP,
            spi: vec![0xaa, 0xbb, 0xcc, 0xdd],
            notify_type: codec::notify_type::REKEY_SA,
            data: vec![5, 6],
        },
        Payload::Delete {
            protocol: codec::protocol_id::ESP,
            spi_size: 4,
            spis: vec![0x0102_0304],
        },
        Payload::Ts {
            initiator: true,
            selectors: vec![codec::TsSelector {
                ts_type: 8,
                protocol: 6,
                start_port: 1000,
                end_port: 2000,
                start: IpAddr::V6(Ipv6Addr::LOCALHOST),
                end: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1)),
            }],
        },
        Payload::Config {
            cfg_type: codec::config_type::CFG_REQUEST,
            attributes: vec![codec::ConfigAttribute {
                type_: 1,
                value: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))
                    .to_string()
                    .into_bytes(),
            }],
        },
        Payload::Eap(vec![0x02, 0x01, 0x00, 0x05, 0x01]),
        Payload::Encrypted {
            next: codec::payload_type::NONE,
            data: vec![0x42; 16],
        },
        Payload::Other {
            payload_type: codec::payload_type::VENDOR_ID,
            data: b"shuli-test".to_vec(),
        },
    ]
}

fn set_message_length(message: &mut [u8], length: usize) {
    message[24..28].copy_from_slice(&(length as u32).to_be_bytes());
}

#[test]
fn codec_rejects_truncated_payloads() {
    let header = IkeHeader::new(1, 2, ExchangeType::IkeSaInit, 0x08, 0);
    let message =
        codec::Message::new(header, vec![Payload::Nonce(vec![1, 2, 3, 4])])
            .encode()
            .unwrap();
    for length in 0..message.len() {
        let truncated = &message[..length];
        assert!(
            codec::Message::decode(truncated).is_err(),
            "accepted {length}/{} bytes with the original length field",
            message.len()
        );
        if length >= codec::IKE_HEADER_LEN {
            let mut adjusted = truncated.to_vec();
            set_message_length(&mut adjusted, length);
            assert!(
                codec::Message::decode(&adjusted).is_err(),
                "accepted {length}/{} bytes after fixing the length field",
                message.len()
            );
        }
    }
    assert!(codec::Message::decode(&message).is_ok());
}

#[test]
fn codec_rejects_truncated_payload_boundaries() {
    for payload in payload_boundary_samples() {
        let kind = payload.payload_type();
        let message = codec::Message::new(
            IkeHeader::new(1, 2, ExchangeType::IkeAuth, 0x08, 0),
            vec![payload.clone()],
        )
        .encode()
        .unwrap();
        assert_eq!(
            codec::Message::decode(&message).unwrap().payloads,
            vec![payload],
            "full payload type {kind} must decode"
        );
        for length in codec::IKE_HEADER_LEN..message.len() {
            let mut truncated = message[..length].to_vec();
            set_message_length(&mut truncated, length);
            assert!(
                codec::Message::decode(&truncated).is_err(),
                "payload type {kind} accepted truncation at {length}/{} bytes",
                message.len()
            );
        }
    }
}

#[test]
fn encrypted_message_round_trip() {
    use crate::ikev2::sa::{open_message, seal_message};
    let header = IkeHeader::new(1, 2, ExchangeType::IkeAuth, 0x08, 1);
    let payloads = vec![
        Payload::Id {
            initiator: true,
            id_type: 2,
            data: b"a.example".to_vec(),
        },
        Payload::Nonce(vec![9; 32]),
        Payload::Ts {
            initiator: true,
            selectors: vec![codec::TsSelector {
                ts_type: 7,
                protocol: 0,
                start_port: 0,
                end_port: u16::MAX,
                start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            }],
        },
    ];
    let key = vec![3u8; 36];
    let message = seal_message(
        &header,
        &payloads,
        crate::config::EncryptionAlgorithm::AesGcm16_256,
        crate::config::IntegrityAlgorithm::None,
        &key,
        &[],
    )
    .unwrap();
    eprintln!(
        "message len={} header={:?} sk_next={} sk_len={}",
        message.len(),
        &message[..28],
        message[28],
        u16::from_be_bytes([message[30], message[31]])
    );
    let decoded = codec::Message::decode(&message).unwrap();
    let encrypted = &decoded.payloads[0];
    let opened = open_message(
        &decoded.header,
        encrypted,
        crate::config::EncryptionAlgorithm::AesGcm16_256,
        crate::config::IntegrityAlgorithm::None,
        &key,
        &[],
    )
    .unwrap();
    assert_eq!(payloads, opened);
}

#[test]
fn encrypted_payload_uses_rfc_7296_padding() {
    use crate::{
        config::EncryptionAlgorithm,
        ikev2::{
            codec::payload_type,
            sa::{open_message, seal_message},
        },
    };

    let header = IkeHeader::new(1, 2, ExchangeType::IkeAuth, 0x08, 1);
    let payloads = vec![
        Payload::Nonce(vec![0x33; 32]),
        Payload::Id {
            initiator: true,
            id_type: 2,
            data: b"a.example".to_vec(),
        },
    ];
    let encoded = codec::encode_chain(&payloads).unwrap();

    for (encryption, padding) in [
        (
            EncryptionAlgorithm::AesCbc128,
            (16 - ((encoded.len() + 1) % 16)) % 16,
        ),
        (EncryptionAlgorithm::AesGcm16_256, 3),
    ] {
        let mut plaintext = encoded.clone();
        plaintext.extend(std::iter::repeat_n(0xa5, padding));
        plaintext.push(padding as u8);
        let key = vec![0x42; encryption.key_len() + encryption.salt_len()];
        let iv = vec![0x24; encryption.iv_len()];
        let tag_len = if encryption.is_aead() { 16 } else { 0 };
        let sk_len = 4 + iv.len() + plaintext.len() + tag_len;
        let mut wire_header = header.clone();
        wire_header.next_payload = payload_type::SK;
        wire_header.length = (28 + sk_len) as u32;
        let mut aad = wire_header.encode();
        aad.push(payload_type::NONCE);
        aad.push(0);
        aad.extend_from_slice(&(sk_len as u16).to_be_bytes());
        let ciphertext =
            crypto::encrypt(encryption, &key, &iv, &plaintext, &aad).unwrap();
        let mut data = iv.clone();
        data.extend_from_slice(&ciphertext);
        let opened = open_message(
            &wire_header,
            &Payload::Encrypted {
                next: payload_type::NONCE,
                data,
            },
            encryption,
            crate::config::IntegrityAlgorithm::None,
            &key,
            &[],
        )
        .unwrap_or_else(|error| panic!("{encryption:?}: {error}"));
        assert_eq!(opened, payloads, "{encryption:?}");
    }

    let sealed = seal_message(
        &header,
        &payloads,
        EncryptionAlgorithm::AesCbc128,
        crate::config::IntegrityAlgorithm::None,
        &[0x42; 16],
        &[],
    )
    .unwrap();
    let decoded = codec::Message::decode(&sealed).unwrap();
    let Payload::Encrypted { next, data } = &decoded.payloads[0] else {
        panic!("expected an encrypted payload");
    };
    let raw = crypto::decrypt(
        EncryptionAlgorithm::AesCbc128,
        &[0x42; 16],
        &data[..16],
        &data[16..],
        &decoded.header.encode(),
    )
    .unwrap();
    assert_eq!(raw.len() % 16, 0);
    let padding = *raw.last().unwrap() as usize;
    assert_eq!(raw.len() - 1 - encoded.len(), padding);
    assert_eq!(
        codec::decode_chain(*next, &raw[..raw.len() - padding - 1]).unwrap(),
        payloads
    );
}

#[test]
fn encrypted_payload_icv_covers_the_sk_header() {
    use crate::{
        config::{EncryptionAlgorithm, IntegrityAlgorithm},
        ikev2::sa::{open_message, seal_message},
    };

    let header = IkeHeader::new(1, 2, ExchangeType::IkeAuth, 0x08, 1);
    let payloads = vec![Payload::Nonce(vec![0x33; 32])];
    let encryption = EncryptionAlgorithm::AesCbc128;
    let integrity = IntegrityAlgorithm::HmacSha2_256_128;
    let key_e = vec![0x42; encryption.key_len() + encryption.salt_len()];
    let key_a = vec![0x24; integrity.output_len()];

    let sealed =
        seal_message(&header, &payloads, encryption, integrity, &key_e, &key_a)
            .unwrap();
    let decoded = codec::Message::decode(&sealed).unwrap();
    let Payload::Encrypted { next, data } = &decoded.payloads[0] else {
        panic!("expected an encrypted payload");
    };
    let opened = open_message(
        &decoded.header,
        &Payload::Encrypted {
            next: *next,
            data: data.clone(),
        },
        encryption,
        integrity,
        &key_e,
        &key_a,
    )
    .unwrap();
    assert_eq!(opened, payloads);

    // A changed ciphertext byte must invalidate the ICV.
    let mut tampered = sealed;
    tampered[48] ^= 1;
    let decoded = codec::Message::decode(&tampered).unwrap();
    let Payload::Encrypted { next, data } = &decoded.payloads[0] else {
        panic!("expected an encrypted payload");
    };
    assert!(
        open_message(
            &decoded.header,
            &Payload::Encrypted {
                next: *next,
                data: data.clone(),
            },
            encryption,
            integrity,
            &key_e,
            &key_a,
        )
        .is_err()
    );
}

#[test]
fn crypto_round_trip_cbc_and_gcm() {
    for algorithm in [
        crate::config::EncryptionAlgorithm::AesCbc128,
        crate::config::EncryptionAlgorithm::AesCbc256,
        crate::config::EncryptionAlgorithm::AesGcm16_128,
        crate::config::EncryptionAlgorithm::AesGcm16_256,
    ] {
        let key = vec![0x42; algorithm.key_len() + algorithm.salt_len()];
        let iv = vec![0x24; algorithm.iv_len()];
        let plaintext = vec![0x5a; 32];
        let ciphertext =
            crypto::encrypt(algorithm, &key, &iv, &plaintext, b"aad").unwrap();
        let decrypted =
            crypto::decrypt(algorithm, &key, &iv, &ciphertext, b"aad").unwrap();
        assert_eq!(decrypted, plaintext, "{algorithm:?}");
    }
}

#[test]
fn prf_plus_is_deterministic_and_long_enough() {
    let key = [1u8; 32];
    let seed = [2u8; 40];
    let first = crypto::prf_plus(
        crate::config::PrfAlgorithm::HmacSha2_256,
        &key,
        &seed,
        100,
    );
    let second = crypto::prf_plus(
        crate::config::PrfAlgorithm::HmacSha2_256,
        &key,
        &seed,
        100,
    );
    assert_eq!(first, second);
    assert_eq!(first.len(), 100);
}

#[test]
fn ike_fragments_round_trip() {
    let fragment = crypto::Fragment {
        fragment_number: 2,
        total_fragments: 3,
        data: vec![0xaa; 40],
    };
    let encoded = crypto::encode_fragment(&fragment);
    assert_eq!(crypto::decode_fragment(&encoded).unwrap(), fragment);
}

#[test]
fn dh_groups_agree() {
    for group in [
        crate::config::DhGroup::Ecp256,
        crate::config::DhGroup::Ecp384,
        crate::config::DhGroup::X25519,
        crate::config::DhGroup::Modp2048,
    ] {
        let left = crypto::DhKeyPair::generate(group).unwrap();
        let right = crypto::DhKeyPair::generate(group).unwrap();
        let left_public = left.public().to_vec();
        let right_public = right.public().to_vec();
        let left_shared = left.agree(&right_public).unwrap();
        let right_shared = right.agree(&left_public).unwrap();
        assert_eq!(left_shared, right_shared, "{group:?}");
    }
}

#[test]
fn modp_public_values_are_fixed_width_and_reject_invalid_peers() {
    let pair =
        crypto::DhKeyPair::generate(crate::config::DhGroup::Modp2048).unwrap();
    assert_eq!(pair.public().len(), 256);

    for peer_public in [vec![0u8; 256], vec![0u8; 257]] {
        let pair =
            crypto::DhKeyPair::generate(crate::config::DhGroup::Modp2048)
                .unwrap();
        let error = pair.agree(&peer_public).unwrap_err();
        assert_eq!(error.kind, crate::IpsecErrorKind::Ike);
    }
}

#[test]
fn ipnet_handles_default_prefix() {
    let network = crate::config::IpsecIpNet::new(
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        0,
    )
    .unwrap();
    assert_eq!(network.first(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(network.last(), IpAddr::V4(Ipv4Addr::BROADCAST));
}

#[test]
fn child_keys_follow_rfc_7296_pfs_order() {
    use crate::ikev2::sa::{Role, derive_child_keys};

    let sk_d: Vec<u8> = (1..=32).collect();
    let nonce_i: Vec<u8> = (33..=64).collect();
    let nonce_r: Vec<u8> = (65..=96).collect();
    let shared = vec![0x5a; 32];
    let local = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let remote = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let child = derive_child_keys(
        crate::config::PrfAlgorithm::HmacSha2_256,
        &sk_d,
        &nonce_i,
        &nonce_r,
        Some(&shared),
        Role::Initiator,
        crate::config::EncryptionAlgorithm::AesGcm16_256,
        crate::config::IntegrityAlgorithm::HmacSha2_256_128,
        0x0102_0304,
        0x0506_0708,
        crate::config::IpsecChildMode::Tunnel,
        vec![crate::config::IpsecTrafficSelector::host(local)],
        vec![crate::config::IpsecTrafficSelector::host(remote)],
        false,
    );
    // KEYMAT = prf+(SK_d, g^ir | Ni | Nr) per RFC 7296 section 2.17.
    assert_eq!(
        child.outbound_key.as_slice(),
        hex_bytes("890a0ee861a6983a66cb9dc442ce1631b8da9b133129392be39cef90525d3b1b515d38a1")
    );
    assert_eq!(
        child.inbound_key.as_slice(),
        hex_bytes("253ccfeade5319f4773264a2178ec8a7a2866040a9d625742ecd45c4e86ee1e3dbeee051")
    );
    assert_eq!(
        child.outbound_integrity_key.as_ref().unwrap().as_slice(),
        hex_bytes(
            "351a38ee7ec38cfdb02e96cdd80277c818f736300bfda51ed1096aa8bb780530"
        )
    );
    assert_eq!(
        child.inbound_integrity_key.as_ref().unwrap().as_slice(),
        hex_bytes(
            "ec938eeae1fb04f1a760263edb1b48bb5fbb6694ff9d066bbdc807bed54c8855"
        )
    );
}

#[test]
fn ike_keys_follow_rfc_7296_skeyseed() {
    use crate::{
        config::{EncryptionAlgorithm, IntegrityAlgorithm, PrfAlgorithm},
        ikev2::sa::{IkeKeys, Role},
    };

    let nonce_i: Vec<u8> = (1..=32).collect();
    let nonce_r: Vec<u8> = (33..=64).collect();
    let shared = vec![0x5a; 32];
    let keys = IkeKeys::derive(
        PrfAlgorithm::HmacSha2_256,
        &shared,
        &nonce_i,
        &nonce_r,
        0x1122_3344_5566_7788,
        0x8877_6655_4433_2211,
        EncryptionAlgorithm::AesGcm16_256,
        IntegrityAlgorithm::HmacSha2_256_128,
    );
    // Expected values were produced independently with
    // SKEYSEED = prf(Ni | Nr, g^ir) per RFC 7296 section 2.14.
    assert_eq!(
        keys.sk_d.as_slice(),
        hex_bytes(
            "8bfd98e2b8add5d8036166e2c4c406a900fda72ae71550c2753f85b5761b6213"
        )
    );
    assert_eq!(
        keys.sk_ai.as_slice(),
        hex_bytes(
            "f21aab0e94311308c72416ed94d555230272459b300fb6dbe751a701be460c55"
        )
    );
    assert_eq!(
        keys.sk_ei.as_slice(),
        hex_bytes("4551604f68b637015f19de2c74befcc47e08dcfd2903eccabbad623fc951f454d8164142")
    );
    assert_eq!(
        keys.sk_er.as_slice(),
        hex_bytes("93f7f3ac21722dc1141966da0fd3df690f63614e6cba0e0cb79c4ad160e65d714e1be7c1")
    );
    assert_eq!(keys.outbound_encryption(Role::Initiator), &keys.sk_ei[..]);
    assert_eq!(keys.inbound_encryption(Role::Responder), &keys.sk_ei[..]);
}

fn hex_bytes(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn certificate_eku_depends_on_peer_role() {
    use crate::ikev2::auth::cert::{PeerRole, parse_certificates, verify_peer};

    let ca = parse_certificates(include_bytes!(
        "../../../tests/testdata/certs/ca.pem"
    ))
    .unwrap();
    let server = parse_certificates(include_bytes!(
        "../../../tests/testdata/certs/server.pem"
    ))
    .unwrap();
    let client = parse_certificates(include_bytes!(
        "../../../tests/testdata/certs/client.pem"
    ))
    .unwrap();

    let server_id = IpsecIdentity::Fqdn("eap-tls.test".to_string());
    let client_id = IpsecIdentity::KeyId(vec![
        0x85, 0x58, 0xd8, 0xdd, 0xdf, 0xb4, 0xab, 0x82, 0xb3, 0xc0, 0xaf, 0x8a,
        0x17, 0x8e, 0x72, 0x1f, 0xf4, 0x20, 0x0b, 0xb8,
    ]);
    verify_peer(
        &ca,
        &server,
        &IpsecIdentity::Any,
        &server_id,
        PeerRole::Responder,
    )
    .unwrap();
    verify_peer(
        &ca,
        &client,
        &IpsecIdentity::Any,
        &client_id,
        PeerRole::Initiator,
    )
    .unwrap();

    assert!(
        verify_peer(
            &ca,
            &server,
            &IpsecIdentity::Any,
            &server_id,
            PeerRole::Initiator,
        )
        .is_err()
    );
    assert!(
        verify_peer(
            &ca,
            &client,
            &IpsecIdentity::Any,
            &client_id,
            PeerRole::Responder,
        )
        .is_err()
    );
}

#[test]
fn certificate_identity_matches_the_claimed_identity() {
    use crate::ikev2::auth::cert::{
        PeerRole, certificate_subject_der, parse_certificates, verify_peer,
    };

    let dir = std::env::temp_dir()
        .join(format!("shuli-ipsec-certid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.pem");
    let ok = openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=shuli-identity-test-ca",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert.to_str().unwrap(),
    ]);
    if !ok {
        eprintln!("skipping certificate identity test: openssl unavailable");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }

    let issue = |name: &str, cn: &str, extension: &str| -> Vec<u8> {
        let key = dir.join(format!("{name}.key"));
        let csr = dir.join(format!("{name}.csr"));
        let cert = dir.join(format!("{name}.pem"));
        let ext = dir.join(format!("{name}.ext"));
        std::fs::write(&ext, extension).unwrap();
        assert!(openssl(&[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={cn}"),
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
        ]));
        assert!(openssl(&[
            "x509",
            "-req",
            "-days",
            "1",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-extfile",
            ext.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
        ]));
        std::fs::read(cert).unwrap()
    };

    let alice_pem = issue(
        "alice",
        "alice",
        "subjectAltName=email:alice@example.test,DNS:alice.example.test\\
         nextendedKeyUsage=1.3.6.1.5.5.7.3.17\nkeyUsage=critical,\
         digitalSignature\nsubjectKeyIdentifier=hash\n",
    );
    let bob_pem = issue(
        "bob",
        "bob",
        "subjectAltName=email:bob@example.test,DNS:bob.example.test\\
         nextendedKeyUsage=1.3.6.1.5.5.7.3.17\nkeyUsage=critical,\
         digitalSignature\nsubjectKeyIdentifier=hash\n",
    );
    let code_signing_pem = issue(
        "mallory",
        "mallory",
        "subjectAltName=email:mallory@example.test\\
         nextendedKeyUsage=codeSigning\nkeyUsage=critical,digitalSignature\n",
    );
    let bad_ku_pem = issue(
        "badku",
        "badku",
        "subjectAltName=email:badku@example.test\nextendedKeyUsage=1.3.6.1.5.\
         5.7.3.17\nkeyUsage=keyAgreement\n",
    );

    let ca = parse_certificates(&std::fs::read(&ca_cert).unwrap()).unwrap();
    let alice = parse_certificates(&alice_pem).unwrap();
    let bob = parse_certificates(&bob_pem).unwrap();
    let code_signing = parse_certificates(&code_signing_pem).unwrap();
    let bad_ku = parse_certificates(&bad_ku_pem).unwrap();

    let alice_email = IpsecIdentity::Email("alice@example.test".into());
    let bob_email = IpsecIdentity::Email("bob@example.test".into());
    verify_peer(&ca, &alice, &alice_email, &alice_email, PeerRole::Initiator)
        .unwrap();
    verify_peer(&ca, &alice, &alice_email, &alice_email, PeerRole::Responder)
        .unwrap();
    assert!(
        verify_peer(
            &ca,
            &bob,
            &alice_email,
            &alice_email,
            PeerRole::Initiator,
        )
        .is_err()
    );
    assert!(
        verify_peer(
            &ca,
            &bob,
            &IpsecIdentity::Any,
            &alice_email,
            PeerRole::Initiator
        )
        .is_err()
    );
    assert!(
        verify_peer(
            &ca,
            &bob,
            &IpsecIdentity::Any,
            &bob_email,
            PeerRole::Initiator
        )
        .is_ok()
    );
    assert!(
        verify_peer(&ca, &bob, &alice_email, &bob_email, PeerRole::Initiator,)
            .is_err()
    );

    let alice_dn =
        IpsecIdentity::DerAsn1Dn(certificate_subject_der(&alice[0]).unwrap());
    let bob_dn =
        IpsecIdentity::DerAsn1Dn(certificate_subject_der(&bob[0]).unwrap());
    verify_peer(&ca, &alice, &alice_dn, &alice_dn, PeerRole::Initiator)
        .unwrap();
    assert!(
        verify_peer(&ca, &bob, &alice_dn, &alice_dn, PeerRole::Initiator)
            .is_err()
    );
    verify_peer(&ca, &bob, &bob_dn, &bob_dn, PeerRole::Initiator).unwrap();

    let alice_hash = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        &alice[0],
    )
    .as_ref()
    .to_vec();
    let alice_key = IpsecIdentity::KeyId(alice_hash);
    verify_peer(&ca, &alice, &alice_key, &alice_key, PeerRole::Initiator)
        .unwrap();
    assert!(
        verify_peer(&ca, &bob, &alice_key, &alice_key, PeerRole::Initiator)
            .is_err()
    );

    let mallory_email = IpsecIdentity::Email("mallory@example.test".into());
    assert!(
        verify_peer(
            &ca,
            &code_signing,
            &mallory_email,
            &mallory_email,
            PeerRole::Initiator,
        )
        .is_err()
    );
    assert!(
        verify_peer(
            &ca,
            &code_signing,
            &mallory_email,
            &mallory_email,
            PeerRole::Responder,
        )
        .is_err()
    );

    let bad_ku_email = IpsecIdentity::Email("badku@example.test".into());
    assert!(
        verify_peer(
            &ca,
            &bad_ku,
            &bad_ku_email,
            &bad_ku_email,
            PeerRole::Initiator,
        )
        .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn identity_hex_rejects_non_ascii_without_panicking() {
    assert!("keyid:€a".parse::<IpsecIdentity>().is_err());
    assert!("keyid:+f".parse::<IpsecIdentity>().is_err());
    assert!("keyid:0f".parse::<IpsecIdentity>().is_ok());
}

#[test]
fn identity_uses_rfc_7296_id_types() {
    use std::net::Ipv6Addr;

    let ipv4 = IpsecIdentity::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(ipv4.id_type(), Some(1));
    assert_eq!(
        IpsecIdentity::decode(1, &ipv4.encode().unwrap()).unwrap(),
        ipv4
    );

    let ipv6 = IpsecIdentity::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(ipv6.id_type(), Some(5));
    assert_eq!(
        IpsecIdentity::decode(5, &ipv6.encode().unwrap()).unwrap(),
        ipv6
    );

    let key_id = IpsecIdentity::KeyId(b"shuli".to_vec());
    assert_eq!(key_id.id_type(), Some(11));
    assert_eq!(
        IpsecIdentity::decode(11, &key_id.encode().unwrap()).unwrap(),
        key_id
    );

    let dn = IpsecIdentity::DerAsn1Dn(vec![0x30, 0x00]);
    assert_eq!(dn.id_type(), Some(9));
    assert_eq!(IpsecIdentity::decode(9, &dn.encode().unwrap()).unwrap(), dn);
}

#[test]
fn esp_selection_returns_the_matching_proposal_number() {
    use crate::{
        config::{
            ChildProposal, DhGroup, EncryptionAlgorithm, IntegrityAlgorithm,
        },
        ikev2::{
            codec::{self, Proposal},
            proposal,
        },
    };

    let configured = vec![
        ChildProposal {
            encryption: EncryptionAlgorithm::AesGcm16_256,
            integrity: IntegrityAlgorithm::None,
            esn: false,
            dh: DhGroup::None,
        },
        ChildProposal {
            encryption: EncryptionAlgorithm::AesCbc128,
            integrity: IntegrityAlgorithm::HmacSha2_256_128,
            esn: false,
            dh: DhGroup::None,
        },
    ];
    let received = vec![
        Proposal {
            number: 1,
            protocol: codec::protocol_id::ESP,
            spi: 0x0102_0304u32.to_be_bytes().to_vec(),
            transforms: codec::esp_transforms(
                EncryptionAlgorithm::AesCbc256,
                IntegrityAlgorithm::HmacSha2_256_128,
                false,
                DhGroup::None,
            ),
        },
        Proposal {
            number: 2,
            protocol: codec::protocol_id::ESP,
            spi: 0x0102_0304u32.to_be_bytes().to_vec(),
            transforms: codec::esp_transforms(
                EncryptionAlgorithm::AesCbc128,
                IntegrityAlgorithm::HmacSha2_256_128,
                false,
                DhGroup::None,
            ),
        },
    ];
    let (suite, number) =
        proposal::select_esp_initial(&configured, &received).unwrap();
    assert_eq!(number, 2);
    assert_eq!(suite.encryption, EncryptionAlgorithm::AesCbc128);
}

#[test]
fn esp_selection_matches_esn_transform() {
    use crate::{
        config::{
            ChildProposal, DhGroup, EncryptionAlgorithm, IntegrityAlgorithm,
        },
        ikev2::{
            codec::{self, Proposal},
            proposal,
        },
    };

    let make_received = |esn: bool| {
        vec![Proposal {
            number: 1,
            protocol: codec::protocol_id::ESP,
            spi: 0x0102_0304u32.to_be_bytes().to_vec(),
            transforms: codec::esp_transforms(
                EncryptionAlgorithm::AesGcm16_256,
                IntegrityAlgorithm::None,
                esn,
                DhGroup::None,
            ),
        }]
    };
    let make_configured = |esn: bool| {
        vec![ChildProposal {
            encryption: EncryptionAlgorithm::AesGcm16_256,
            integrity: IntegrityAlgorithm::None,
            esn,
            dh: DhGroup::None,
        }]
    };

    assert!(
        proposal::select_esp(&make_configured(true), &make_received(true))
            .is_ok()
    );
    assert!(
        proposal::select_esp(&make_configured(false), &make_received(false))
            .is_ok()
    );
    assert!(
        proposal::select_esp(&make_configured(true), &make_received(false))
            .is_err()
    );
    assert!(
        proposal::select_esp(&make_configured(false), &make_received(true))
            .is_err()
    );
}

#[test]
fn config_rejects_non_aead_proposals_without_integrity() {
    use crate::config::{
        EncryptionAlgorithm, IkeProposal, IntegrityAlgorithm, PrfAlgorithm,
    };

    assert!(
        !IkeProposal {
            encryption: EncryptionAlgorithm::AesCbc128,
            prf: PrfAlgorithm::HmacSha2_256,
            integrity: IntegrityAlgorithm::None,
            dh: crate::config::DhGroup::Ecp256,
        }
        .is_valid()
    );
    assert!(
        !crate::config::ChildProposal {
            encryption: EncryptionAlgorithm::AesCbc128,
            integrity: IntegrityAlgorithm::None,
            esn: false,
            dh: crate::config::DhGroup::None,
        }
        .is_valid()
    );

    let mut config = psk_config(
        "a",
        500,
        Some(500),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    config.ike.proposals.proposals[0].integrity = IntegrityAlgorithm::None;
    config.ike.proposals.proposals[0].encryption =
        EncryptionAlgorithm::AesCbc128;
    assert!(config.validate().is_err());

    let mut config = psk_config(
        "a",
        500,
        Some(500),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    config.child.proposals.proposals[0].integrity = IntegrityAlgorithm::None;
    config.child.proposals.proposals[0].encryption =
        EncryptionAlgorithm::AesCbc128;
    assert!(config.validate().is_err());
}

#[test]
fn traffic_selector_protocol_zero_matches_any_protocol() {
    use crate::config::IpsecTrafficSelector;

    let local = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let remote = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let any = IpsecTrafficSelector::host(local);
    let tcp = IpsecTrafficSelector {
        protocol: 6,
        start_port: 443,
        end_port: 443,
        ..IpsecTrafficSelector::host(local)
    };
    let intersection = any.intersection(&tcp).unwrap();
    assert_eq!(intersection.protocol, 6);
    assert_eq!(intersection.start_port, 443);
    assert!(tcp.is_subset_of(&any));
    assert!(!any.is_subset_of(&tcp));

    let udp = IpsecTrafficSelector {
        protocol: 17,
        ..IpsecTrafficSelector::host(remote)
    };
    assert!(tcp.intersection(&udp).is_none());
}

#[test]
fn config_validation_rejects_bad_selectors() {
    let mut config = psk_config(
        "a",
        500,
        Some(500),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    config.peers[0].selectors.local.clear();
    assert!(config.validate().is_err());

    let mut config = psk_config(
        "a",
        500,
        Some(500),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    config.peers[0].auth = IpsecAuthConfig::Psk(IpsecSecret::from(""));
    assert!(config.validate().is_err());
}

#[test]
fn config_validation_enforces_psk_minimum_length() {
    for psk in ["", "short", "0123456789abcde"] {
        let mut config = psk_config(
            "a",
            500,
            Some(500),
            IpsecIdentity::Fqdn("a.example".into()),
            IpsecIdentity::Fqdn("b.example".into()),
        );
        config.peers[0].auth = IpsecAuthConfig::Psk(IpsecSecret::from(psk));
        assert!(
            config.validate().is_err(),
            "accepted PSK of {} bytes",
            psk.len()
        );
    }

    let mut config = psk_config(
        "a",
        500,
        Some(500),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    config.peers[0].auth =
        IpsecAuthConfig::Psk(IpsecSecret::from("0123456789abcdef"));
    assert!(config.validate().is_ok());
}

#[test]
fn config_validation_rejects_sha1_transforms_by_default() {
    use crate::config::{
        EncryptionAlgorithm, IntegrityAlgorithm, PrfAlgorithm,
    };

    let make_config = || {
        psk_config(
            "a",
            500,
            Some(500),
            IpsecIdentity::Fqdn("a.example".into()),
            IpsecIdentity::Fqdn("b.example".into()),
        )
    };

    let mut config = make_config();
    config.ike.proposals.proposals[0].prf = PrfAlgorithm::HmacSha1;
    assert!(config.validate().is_err());
    config.allow_legacy_sha1 = true;
    assert!(config.validate().is_ok());

    let mut config = make_config();
    config.ike.proposals.proposals[0].encryption =
        EncryptionAlgorithm::AesCbc128;
    config.ike.proposals.proposals[0].integrity =
        IntegrityAlgorithm::HmacSha1_96;
    assert!(config.validate().is_err());
    config.allow_legacy_sha1 = true;
    assert!(config.validate().is_ok());

    let mut config = make_config();
    config.child.proposals.proposals[0].encryption =
        EncryptionAlgorithm::AesCbc128;
    config.child.proposals.proposals[0].integrity =
        IntegrityAlgorithm::HmacSha1_96;
    assert!(config.validate().is_err());
    config.allow_legacy_sha1 = true;
    assert!(config.validate().is_ok());
}

#[test]
fn config_validation_rejects_ike_proposal_without_dh() {
    let mut config = psk_config(
        "a",
        500,
        Some(500),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    config.ike.proposals.proposals[0].dh = crate::config::DhGroup::None;
    assert!(config.validate().is_err());
}

#[cfg(feature = "xfrm-integration-tests")]
#[tokio::test]
async fn xfrm_install_and_remove_owned_state() {
    let mut manager = crate::XfrmManager::new().await.unwrap();
    let if_id = 20_000 + (std::process::id() % 10_000);
    let name = format!("shulitest{if_id}");
    let spec = crate::XfrmInterfaceSpec {
        name: Some(name.clone()),
        if_id: Some(if_id),
        underlay_interface: Some("lo".to_string()),
    };
    let interface = manager.ensure_interface(&spec).await.unwrap();

    let key = vec![0x11u8; 32 + 4];
    let child = IpsecChildSaHandle {
        local_spi: 0x1122_3344,
        remote_spi: 0x5566_7788,
        encryption: crate::config::EncryptionAlgorithm::AesGcm16_256,
        integrity: None,
        esn: true,
        mode: crate::config::IpsecChildMode::Tunnel,
        local_selectors: vec![crate::config::IpsecTrafficSelector::net(
            crate::config::IpsecIpNet::new(
                IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
                32,
            )
            .unwrap(),
        )],
        remote_selectors: vec![crate::config::IpsecTrafficSelector::net(
            crate::config::IpsecIpNet::new(
                IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)),
                32,
            )
            .unwrap(),
        )],
        outbound_key: zeroize::Zeroizing::new(key.clone()),
        outbound_integrity_key: None,
        inbound_key: zeroize::Zeroizing::new(key),
        inbound_integrity_key: None,
    };
    let install = crate::XfrmInstallSpec {
        interface: Some(interface.clone()),
        if_id,
        reqid: if_id,
        local_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        remote_address: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        mode: crate::config::IpsecChildMode::Tunnel,
        lifetime: std::time::Duration::from_secs(60),
        priority: 1000,
        replay_window: 32,
        mark: None,
        mark_mask: 0,
        forward: true,
        nat_t: false,
    };
    let unrelated_name = format!("unrelated{if_id}");
    let _ = std::process::Command::new("ip")
        .args(["link", "del", &unrelated_name])
        .output();
    let unrelated_ok = std::process::Command::new("ip")
        .args([
            "link",
            "add",
            &unrelated_name,
            "type",
            "xfrm",
            "if_id",
            &(if_id + 1).to_string(),
            "dev",
            "lo",
        ])
        .output()
        .is_ok_and(|output| output.status.success());
    assert!(unrelated_ok, "failed to create unrelated XFRM interface");

    let installed = manager.install(&child, &install).await.unwrap();
    let state_before = std::process::Command::new("ip")
        .args(["xfrm", "state", "list"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&state_before.stdout).contains("0x11223344")
    );
    manager.remove(&installed).await.unwrap();
    manager.remove_interface(&interface).await.unwrap();
    manager.cleanup_owned().await.unwrap();
    let state_after = std::process::Command::new("ip")
        .args(["xfrm", "state", "list"])
        .output()
        .unwrap();
    if String::from_utf8_lossy(&state_after.stdout).contains("0x11223344") {
        eprintln!("{}", String::from_utf8_lossy(&state_after.stdout));
    }
    assert!(
        !String::from_utf8_lossy(&state_after.stdout).contains("0x11223344")
    );
    let unrelated = std::process::Command::new("ip")
        .args(["link", "show", &unrelated_name])
        .output()
        .unwrap();
    assert!(
        unrelated.status.success(),
        "cleanup removed unrelated XFRM interface"
    );
    let _ = std::process::Command::new("ip")
        .args(["link", "del", &unrelated_name])
        .output();
}

fn openssl(args: &[&str]) -> bool {
    std::process::Command::new("openssl")
        .args(args)
        .output()
        .is_ok_and(|output| output.status.success())
}

#[tokio::test]
async fn certificate_point_to_point_self_connection() {
    let dir = std::env::temp_dir()
        .join(format!("shuli-ipsec-cert-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.pem");
    let ok = openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=shuli-test-ca",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert.to_str().unwrap(),
    ]);
    if !ok {
        eprintln!("skipping certificate test: openssl unavailable");
        return;
    }
    let mut material = Vec::new();
    for name in ["a.example", "b.example"] {
        let key = dir.join(format!("{name}.key"));
        let csr = dir.join(format!("{name}.csr"));
        let cert = dir.join(format!("{name}.pem"));
        let ext = dir.join(format!("{name}.ext"));
        std::fs::write(&ext, format!("subjectAltName=DNS:{name}\n")).unwrap();
        let ok = openssl(&[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
        ]) && openssl(&[
            "x509",
            "-req",
            "-days",
            "1",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-extfile",
            ext.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
        ]);
        assert!(ok, "openssl certificate generation failed");
        material.push((
            std::fs::read(&cert).unwrap(),
            std::fs::read(&key).unwrap(),
        ));
    }
    let ca = std::fs::read(&ca_cert).unwrap();
    let mut a = psk_config(
        "a",
        15300,
        Some(15301),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    let mut b = psk_config(
        "b",
        15301,
        None,
        IpsecIdentity::Fqdn("b.example".into()),
        IpsecIdentity::Fqdn("a.example".into()),
    );
    a.peers[0].auth =
        IpsecAuthConfig::Certificate(crate::IpsecCertificateConfig::new(
            vec![ca.clone()],
            vec![material[0].0.clone()],
            material[0].1.clone(),
        ));
    b.peers[0].auth =
        IpsecAuthConfig::Certificate(crate::IpsecCertificateConfig::new(
            vec![ca],
            vec![material[1].0.clone()],
            material[1].1.clone(),
        ));
    let mut client_a = crate::IpsecClient::init(vec![a]).await.unwrap();
    let mut client_b = crate::IpsecClient::init(vec![b]).await.unwrap();
    let mut ready = false;
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        tokio::select! {
            event = client_a.run() => {
                match event {
                    Ok(crate::IpsecEvent::ChildSaReady { .. }) => { ready = true; break; }
                    Ok(crate::IpsecEvent::Error { error, .. }) => eprintln!("A: {error}"),
                    _ => {}
                }
            }
            event = client_b.run() => {
                match event {
                    Ok(crate::IpsecEvent::ChildSaReady { .. }) => {}
                    Ok(crate::IpsecEvent::Error { error, .. }) => eprintln!("B: {error}"),
                    _ => {}
                }
            }
        }
    }
    client_a.shutdown().await;
    client_b.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ready,
        "certificate authentication did not establish a Child SA"
    );
}

#[tokio::test]
async fn nat_t_does_not_false_positive_on_loopback() {
    let mut a = psk_config(
        "a",
        15500,
        Some(15501),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    let mut b = psk_config(
        "b",
        15501,
        None,
        IpsecIdentity::Fqdn("b.example".into()),
        IpsecIdentity::Fqdn("a.example".into()),
    );
    a.local.address = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    a.local.nat_t = true;
    a.peers[0].remote.address = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    b.local.address = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    b.local.nat_t = true;

    let mut client_a = crate::IpsecClient::init(vec![a]).await.unwrap();
    let mut client_b = crate::IpsecClient::init(vec![b]).await.unwrap();
    let mut ready = false;
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline && !ready {
        tokio::select! {
            event = client_a.run() => {
                if let Ok(crate::IpsecEvent::ChildSaReady { .. }) = event {
                    ready = true;
                }
            }
            event = client_b.run() => {
                if let Ok(crate::IpsecEvent::ChildSaReady { .. }) = event {
                    ready = true;
                }
            }
        }
    }
    client_a.shutdown().await;
    client_b.shutdown().await;
    assert!(ready, "NAT-T loopback connection did not establish");
}

#[tokio::test]
async fn peer_delete_removes_child_sa() {
    let _ = env_logger::builder().is_test(true).try_init();
    let a = psk_config(
        "a",
        15400,
        Some(15401),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    let b = psk_config(
        "b",
        15401,
        None,
        IpsecIdentity::Fqdn("b.example".into()),
        IpsecIdentity::Fqdn("a.example".into()),
    );
    let mut client_a = crate::IpsecClient::init(vec![a]).await.unwrap();
    let mut client_b = crate::IpsecClient::init(vec![b]).await.unwrap();
    let mut a_ready = false;
    let mut b_ready = false;
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline && !(a_ready && b_ready) {
        tokio::select! {
            event = client_a.run() => {
                if let Ok(crate::IpsecEvent::ChildSaReady { .. }) = event {
                    a_ready = true;
                }
            }
            event = client_b.run() => {
                if let Ok(crate::IpsecEvent::ChildSaReady { .. }) = event {
                    b_ready = true;
                }
            }
        }
    }
    assert!(a_ready && b_ready, "Child SA was not established");

    client_a.shutdown().await;
    let mut removed = false;
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline && !removed {
        if let Ok(crate::IpsecEvent::ChildSaRemoved { reason, .. }) =
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                client_b.run(),
            )
            .await
            .unwrap_or(Ok(crate::IpsecEvent::State {
                connection: String::new(),
                state: crate::IpsecState::Closed,
            }))
            && reason == crate::IpsecChildSaRemovalReason::PeerDelete
        {
            removed = true;
        }
    }
    client_b.shutdown().await;
    assert!(removed, "peer Delete did not remove the Child SA");
}

#[tokio::test]
async fn child_sa_rekey_self_connection() {
    let mut a = psk_config(
        "a",
        15200,
        Some(15201),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    let mut b = psk_config(
        "b",
        15201,
        None,
        IpsecIdentity::Fqdn("b.example".into()),
        IpsecIdentity::Fqdn("a.example".into()),
    );
    for config in [&mut a, &mut b] {
        config.child.lifetime = std::time::Duration::from_secs(2);
        config.rekey.child_margin_percent = 50;
    }
    let mut client_a = crate::IpsecClient::init(vec![a]).await.unwrap();
    let mut client_b = crate::IpsecClient::init(vec![b]).await.unwrap();
    let mut a_refreshed = false;
    let mut b_refreshed = false;
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline
        && !(a_refreshed && b_refreshed)
    {
        tokio::select! {
            event = client_a.run() => {
                if let Ok(crate::IpsecEvent::ChildSaRefreshed { .. }) = event {
                    a_refreshed = true;
                }
            }
            event = client_b.run() => {
                if let Ok(crate::IpsecEvent::ChildSaRefreshed { .. }) = event {
                    b_refreshed = true;
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
        }
    }
    assert!(a_refreshed, "initiator did not report a rekey");
    assert!(b_refreshed, "responder did not report a rekey");
    client_a.shutdown().await;
    client_b.shutdown().await;
}

#[tokio::test]
async fn psk_point_to_point_self_connection() {
    let a = psk_config(
        "a",
        15100,
        Some(15101),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    let b = psk_config(
        "b",
        15101,
        None,
        IpsecIdentity::Fqdn("b.example".into()),
        IpsecIdentity::Fqdn("a.example".into()),
    );
    let _ = env_logger::builder().is_test(true).try_init();
    let mut client_a = crate::IpsecClient::init(vec![a]).await.unwrap();
    let mut client_b = crate::IpsecClient::init(vec![b]).await.unwrap();

    let mut a_ready = false;
    let mut b_ready = false;
    for _ in 0..50 {
        if !a_ready {
            match tokio::time::timeout(
                std::time::Duration::from_millis(200),
                client_a.run(),
            )
            .await
            {
                Ok(Ok(crate::IpsecEvent::ChildSaReady {
                    child,
                    lease,
                    ..
                })) => {
                    assert_eq!(lease.connection, "a");
                    assert_ne!(child.local_spi(), child.remote_spi());
                    assert_eq!(child.local_selectors().len(), 1);
                    a_ready = true;
                }
                Ok(Ok(crate::IpsecEvent::Error { error, .. })) => {
                    eprintln!("client A error: {error}");
                }
                Ok(Ok(_)) | Err(_) => {}
                Ok(Err(error)) => eprintln!("client A run error: {error}"),
            }
        }
        if !b_ready {
            match tokio::time::timeout(
                std::time::Duration::from_millis(200),
                client_b.run(),
            )
            .await
            {
                Ok(Ok(crate::IpsecEvent::ChildSaReady {
                    child,
                    lease,
                    ..
                })) => {
                    assert_eq!(lease.connection, "b");
                    assert_ne!(child.local_spi(), child.remote_spi());
                    b_ready = true;
                }
                Ok(Ok(crate::IpsecEvent::Error { error, .. })) => {
                    eprintln!("client B error: {error}");
                }
                Ok(Ok(_)) | Err(_) => {}
                Ok(Err(error)) => eprintln!("client B run error: {error}"),
            }
        }
        if a_ready && b_ready {
            break;
        }
    }
    assert!(a_ready, "initiator did not establish a Child SA");
    assert!(b_ready, "responder did not establish a Child SA");
    client_a.shutdown().await;
    client_b.shutdown().await;
}

#[test]
fn configuration_payload_encodes_cfg_type_and_reserved_header() {
    let payload = Payload::Config {
        cfg_type: codec::config_type::CFG_REQUEST,
        attributes: vec![codec::ConfigAttribute {
            type_: 1,
            value: vec![10, 0, 0, 9],
        }],
    };
    let body = payload.encode_body().unwrap();
    assert_eq!(&body[..4], &[1, 0, 0, 0]);
    assert_eq!(&body[4..8], &[0, 1, 0, 4]);
    assert_eq!(&body[8..], &[10, 0, 0, 9]);

    let message = codec::Message::new(
        IkeHeader::new(1, 2, ExchangeType::IkeAuth, 0x08, 1),
        vec![payload.clone()],
    )
    .encode()
    .unwrap();
    assert_eq!(
        codec::Message::decode(&message).unwrap().payloads,
        vec![payload]
    );
}

#[test]
fn configuration_payload_rejects_truncated_header() {
    let header = IkeHeader::new(1, 2, ExchangeType::IkeAuth, 0x08, 1);
    let mut message = codec::Message::new(header, vec![Payload::Eap(vec![1])])
        .encode()
        .unwrap();
    // Replace the EAP payload type with CP and body with 3 bytes.
    let payload_start = crate::ikev2::codec::IKE_HEADER_LEN;
    message[payload_start] = codec::payload_type::CP;
    message.truncate(payload_start + 3);
    let length = message.len() as u32;
    message[24..28].copy_from_slice(&length.to_be_bytes());
    assert!(codec::Message::decode(&message).is_err());
}

#[test]
fn ike_delete_payload_uses_zero_spi_and_rejects_spis() {
    let payload = Payload::Delete {
        protocol: crate::ikev2::codec::protocol_id::IKE,
        spi_size: 0,
        spis: Vec::new(),
    };
    let message = codec::Message::new(
        IkeHeader::new(1, 2, ExchangeType::Informational, 0x08, 3),
        vec![payload.clone()],
    )
    .encode()
    .unwrap();
    assert_eq!(
        codec::Message::decode(&message).unwrap().payloads,
        vec![payload]
    );

    let invalid = Payload::Delete {
        protocol: crate::ikev2::codec::protocol_id::IKE,
        spi_size: 8,
        spis: vec![0xffee_ddcc_bbaa_9988],
    };
    assert!(
        codec::Message::new(
            IkeHeader::new(1, 2, ExchangeType::Informational, 0x08, 3),
            vec![invalid],
        )
        .encode()
        .is_err()
    );
}

#[test]
fn codec_rejects_truncated_notify_boundaries() {
    for (spi_len, data_len, notify_type) in [
        (0, 0, codec::notify_type::COOKIE),
        (4, 2, codec::notify_type::INVALID_KE_PAYLOAD),
        (0, 20, codec::notify_type::NAT_DETECTION_SOURCE_IP),
        (4, 8, codec::notify_type::REKEY_SA),
    ] {
        let payload = Payload::Notify {
            protocol: if spi_len == 4 {
                codec::protocol_id::ESP
            } else {
                codec::protocol_id::IKE
            },
            spi: vec![0xaa; spi_len],
            notify_type,
            data: vec![0x55; data_len],
        };
        let message = codec::Message::new(
            IkeHeader::new(1, 2, ExchangeType::Informational, 0x08, 1),
            vec![payload],
        )
        .encode()
        .unwrap();
        for length in codec::IKE_HEADER_LEN..message.len() {
            let mut truncated = message[..length].to_vec();
            set_message_length(&mut truncated, length);
            assert!(
                codec::Message::decode(&truncated).is_err(),
                "notify {notify_type} accepted truncation at {length}/{} bytes",
                message.len()
            );
        }
    }
}

#[test]
fn traffic_selector_intersection_is_symmetric_and_bounded() {
    use crate::config::IpsecTrafficSelector;

    let base = Ipv4Addr::new(10, 20, 0, 0);
    let selectors = [
        IpsecTrafficSelector::net(
            crate::config::IpsecIpNet::new(IpAddr::V4(base), 16).unwrap(),
        ),
        IpsecTrafficSelector::net(
            crate::config::IpsecIpNet::new(
                IpAddr::V4(Ipv4Addr::new(10, 20, 5, 0)),
                24,
            )
            .unwrap(),
        ),
        IpsecTrafficSelector {
            protocol: 6,
            start_port: 443,
            end_port: 443,
            ..IpsecTrafficSelector::net(
                crate::config::IpsecIpNet::new(
                    IpAddr::V4(Ipv4Addr::new(10, 20, 5, 0)),
                    24,
                )
                .unwrap(),
            )
        },
        IpsecTrafficSelector {
            protocol: 17,
            start_port: 1000,
            end_port: 2000,
            ..IpsecTrafficSelector::net(
                crate::config::IpsecIpNet::new(
                    IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)),
                    12,
                )
                .unwrap(),
            )
        },
    ];
    for left in &selectors {
        for right in &selectors {
            assert_eq!(left.intersection(right), right.intersection(left));
            if let Some(intersection) = left.intersection(right) {
                assert!(intersection.is_subset_of(left));
                assert!(intersection.is_subset_of(right));
            }
        }
    }
}

fn generated_u64(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn generated_traffic_selectors_preserve_intersection_invariants() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::config::{IpsecIpNet, IpsecTrafficSelector};

    fn selector(state: &mut u64) -> IpsecTrafficSelector {
        if generated_u64(state) & 1 == 0 {
            let address = Ipv4Addr::from(generated_u64(state) as u32);
            let prefix = (generated_u64(state) % 33) as u8;
            let network = IpsecIpNet::new(IpAddr::V4(address), prefix).unwrap();
            let mut selector = IpsecTrafficSelector::net(network);
            selector.protocol = (generated_u64(state) % 3) as u8 * 17;
            let start = (generated_u64(state) % 65_536) as u16;
            let end =
                start.saturating_add((generated_u64(state) % 65_536) as u16);
            selector.start_port = start;
            selector.end_port = end;
            selector
        } else {
            let address = Ipv6Addr::from(generated_u64(state) as u128);
            let mut high = generated_u64(state) as u128;
            high <<= 64;
            let address = Ipv6Addr::from(high | u128::from(address));
            let prefix = (generated_u64(state) % 129) as u8;
            let network = IpsecIpNet::new(IpAddr::V6(address), prefix).unwrap();
            IpsecTrafficSelector::net(network)
        }
    }

    let mut state = 0x5a17_c0de_1234_5678;
    for _ in 0..512 {
        let left = selector(&mut state);
        let right = selector(&mut state);
        assert_eq!(
            left.intersection(&right),
            right.intersection(&left),
            "intersection must be symmetric"
        );
        if let Some(intersection) = left.intersection(&right) {
            assert!(intersection.is_subset_of(&left));
            assert!(intersection.is_subset_of(&right));
        }
    }
}

#[test]
fn generated_prefixes_are_closed_between_first_and_last_address() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::config::IpsecIpNet;

    let mut state = 0x0ddc_0ffe_e15e_beef;
    for _ in 0..512 {
        let (network, address) = if generated_u64(&mut state) & 1 == 0 {
            let network_address =
                Ipv4Addr::from(generated_u64(&mut state) as u32);
            let prefix = (generated_u64(&mut state) % 33) as u8;
            let address = Ipv4Addr::from(generated_u64(&mut state) as u32);
            (
                IpsecIpNet::new(IpAddr::V4(network_address), prefix).unwrap(),
                IpAddr::V4(address),
            )
        } else {
            let high = (generated_u64(&mut state) as u128) << 64;
            let low = generated_u64(&mut state) as u128;
            let network_address = Ipv6Addr::from(high | low);
            let prefix = (generated_u64(&mut state) % 129) as u8;
            let high = (generated_u64(&mut state) as u128) << 64;
            let low = generated_u64(&mut state) as u128;
            (
                IpsecIpNet::new(IpAddr::V6(network_address), prefix).unwrap(),
                IpAddr::V6(Ipv6Addr::from(high | low)),
            )
        };
        let first = network.first();
        let last = network.last();
        assert!(
            ip_addr_value(first) <= ip_addr_value(last),
            "{network} has an inverted range"
        );
        let inside = ip_addr_value(address) >= ip_addr_value(first)
            && ip_addr_value(address) <= ip_addr_value(last);
        let prefix_matches = ip_addr_value(address)
            & prefix_mask(address, network.prefix_len())
            == ip_addr_value(first);
        assert_eq!(
            inside, prefix_matches,
            "{address} containment mismatch for {network}"
        );
    }
}

fn ip_addr_value(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u128::from(u32::from(address)),
        IpAddr::V6(address) => u128::from(address),
    }
}

fn prefix_mask(address: IpAddr, prefix_len: u8) -> u128 {
    let width = if address.is_ipv4() { 32 } else { 128 };
    if prefix_len == 0 {
        0
    } else {
        (!0u128) << (width - u32::from(prefix_len))
    }
}

#[test]
fn ecdh_wire_public_values_use_rfc5903_encoding() {
    for (group, length) in [
        (crate::config::DhGroup::Ecp256, 64),
        (crate::config::DhGroup::Ecp384, 96),
        (crate::config::DhGroup::X25519, 32),
    ] {
        let pair = crypto::DhKeyPair::generate(group).unwrap();
        // RFC 5903 encodes EC points as x | y without the SEC1 0x04
        // uncompressed-point prefix. The fixed coordinate length is what
        // catches a leaked prefix; the x coordinate itself may start with 0x04.
        assert_eq!(pair.public().len(), length, "{group:?}");
    }
}
