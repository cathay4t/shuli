// SPDX-License-Identifier: Apache-2.0

use super::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn live_peer(mi: u8, sci: [u8; 8]) -> Peer {
    Peer {
        mi: [mi; MI_LEN],
        mn: 1,
        sci,
        priority: 0xff,
        key_server: false,
        macsec_desired: true,
        macsec_capability: MACSEC_CAP_INTEGRITY_CONFIDENTIALITY,
        live: true,
        last_seen: Instant::now(),
        rx_ready: true,
        rx_installed: false,
    }
}

#[test]
fn pending_rx_scis_lists_late_live_peers_only() {
    let mut installed = live_peer(0x11, [0x11; 8]);
    installed.rx_installed = true;
    let mut pending = live_peer(0x22, [0x22; 8]);
    pending.live = false;
    let mut missing = live_peer(0x33, [0x33; 8]);
    missing.rx_installed = false;
    let mut done = live_peer(0x44, [0x44; 8]);
    done.rx_installed = true;
    let no_sci = live_peer(0x55, [0u8; 8]);
    let peers = vec![installed, pending, missing, done, no_sci];
    assert_eq!(pending_rx_scis(&peers), vec![[0x33; 8]]);
}

#[test]
fn test_live_peers_ordered_by_sci() {
    let peers = vec![
        live_peer(1, [0x01, 0, 0, 0, 0, 1, 0, 1]),
        live_peer(2, [0x03, 0, 0, 0, 0, 1, 0, 1]),
        live_peer(3, [0x02, 0, 0, 0, 0, 1, 0, 1]),
    ];
    let ordered = ordered_live_peers(&peers);
    assert_eq!(
        ordered.iter().map(|peer| peer.mi[0]).collect::<Vec<_>>(),
        [2, 3, 1]
    );
}

#[test]
fn test_live_peer_scis_includes_group_members() {
    let sci_a = [1, 0, 0, 0, 0, 1, 0, 1];
    let sci_b = [2, 0, 0, 0, 0, 1, 0, 1];
    let mut dead = live_peer(3, [3, 0, 0, 0, 0, 1, 0, 1]);
    dead.live = false;
    let peers = vec![live_peer(1, sci_a), live_peer(2, sci_b), dead];
    let scis = live_peer_scis(&peers);
    assert_eq!(scis, vec![sci_a, sci_b]);
}

#[test]
fn test_kdf_128_vector() {
    let key = hex("1ab9024fa04a03feb9024fa04a03fe11");
    let mut out = [0u8; 16];
    aes_kdf(&key, b"HI THERE", &hex("01020104"), &mut out).unwrap();
    assert_eq!(out, hex("b57a0b05f43e9600c3c4d15c1e3c26e8").as_slice());
}

#[test]
fn test_kdf_256_vector() {
    let key =
        hex("3946ec36f59017f1267e914abed2dbf6633f52ae7e20309d3eefdda4073adfad");
    let mut out = [0u8; 32];
    aes_kdf(&key, b"HI THERE", &hex("01020104"), &mut out).unwrap();
    assert_eq!(
        out,
        hex("0efd01e5b03a0951a6df9bbffe419016ee40fdbfc3335ebf92ea03802214a307")
            .as_slice()
    );
}

#[test]
fn test_kek_ick_vectors() {
    let cak = hex("135bd758b0ee5c11c55ff6ab19fdb199");
    let ckn = hex("96437a93ccf10d9dfe347846cce52c7d");
    assert_eq!(
        derive_kek(&cak, &ckn).unwrap(),
        hex("8f5a384c15d6ae9302b462e363d03ca6")
    );
    assert_eq!(
        derive_ick(&cak, &ckn).unwrap(),
        hex("8f1c5cb1c8ed2e5f047906e0473aad4d")
    );
}

#[test]
fn test_eap_cak_vector() {
    let msk = hex("e68a1ab90313024fda7a04a03fea010f");
    let mac1 = [0x00, 0x1b, 0x63, 0x93, 0xfc, 0xbc];
    let mac2 = [0x00, 0xd0, 0xb7, 0x1a, 0x77, 0x17];
    assert_eq!(
        derive_eap_cak(&msk, &mac1, &mac2).unwrap(),
        hex("135bd758b0ee5c11c55ff6ab19fdb199")
    );
}

#[test]
fn test_eap_ckn_vector() {
    let msk = hex("e68a1ab90313024fda7a04a03fea010f");
    let session_id = hex(
            "0d\
             d075693f54b2b2eb01da61f0af5d429b\
             65b1ebcaf536fba350777598571728f6\
             30c5c8da5475489ad47b6e3489a97372\
             e5a8fd550617972c020d42a3b13a4eae",
        );
    let mac1 = [0x00, 0x1b, 0x63, 0x93, 0xfc, 0xbc];
    let mac2 = [0x00, 0xd0, 0xb7, 0x1a, 0x77, 0x17];
    assert_eq!(
        derive_eap_ckn(&msk, &session_id, &mac1, &mac2).unwrap(),
        hex("96437a93ccf10d9dfe347846cce52c7d")
    );
}

#[test]
fn test_key_wrap_roundtrip() {
    let kek = hex("8f5a384c15d6ae9302b462e363d03ca6");
    let sak = [0x11u8; 16];
    let wrapped = wrap_key(&kek, &sak).unwrap();
    assert_eq!(wrapped.len(), 24);
    assert_eq!(unwrap_key(&kek, &wrapped).unwrap(), sak);
}

#[test]
fn test_macsec_config_debug_redacts_keys() {
    let config = MacsecConfig::new(vec![0xab; 16], vec![0xcd; 4]);
    let text = format!("{config:?}");
    assert!(!text.contains("171"), "CAK bytes leaked: {text}");
    assert!(!text.contains("205"), "CKN bytes leaked: {text}");
    assert!(text.contains("cak_len"));
    assert!(text.contains("ckn_len"));
}

#[test]
fn test_macsec_iface_name() {
    let mut config = MacsecConfig::new(vec![0x11; 16], vec![0x22; 16]);
    assert_eq!(config.macsec_iface_name(), DEFAULT_MACSEC_IFACE);
    config.macsec_iface = Some("ms1".to_string());
    assert_eq!(config.macsec_iface_name(), "ms1");
}

#[test]
fn test_mkpdu_roundtrip() {
    let ick = [0x42u8; 16];
    let pdu = MkaPdu {
        basic: MkaBasic {
            version: MKA_VERSION,
            priority: 0x10,
            key_server: true,
            macsec_desired: true,
            macsec_capability: MACSEC_CAP_INTEGRITY_CONFIDENTIALITY,
            sci: [1, 2, 3, 4, 5, 6, 0, 1],
            mi: [7u8; MI_LEN],
            mn: 3,
            algo_agility: ALGO_AGILITY,
            ckn: b"test-ckn".to_vec(),
        },
        live_peers: vec![PeerId {
            mi: [8u8; MI_LEN],
            mn: 9,
        }],
        potential_peers: vec![PeerId {
            mi: [9u8; MI_LEN],
            mn: 10,
        }],
        sak_use: Some(SakUse {
            latest_an: 1,
            latest_tx: true,
            latest_rx: true,
            old_an: 0,
            old_tx: false,
            old_rx: true,
            plain_tx: false,
            plain_rx: false,
            delay_protect: false,
            latest_ki: KeyId {
                mi: [7u8; MI_LEN],
                kn: 4,
            },
            latest_llpn: 0,
            old_ki: KeyId {
                mi: [7u8; MI_LEN],
                kn: 3,
            },
            old_llpn: 0,
        }),
        dist_sak: Some(DistSak {
            an: 1,
            confidentiality_offset: 1,
            kn: 4,
            cipher_suite: None,
            wrapped_sak: vec![0xa5; 24],
        }),
    };
    let da = PAE_GROUP_ADDR;
    let sa = [0x02, 0, 0, 0, 0, 1];
    let frame = pdu.build_eapol(&da, &sa, &ick).unwrap();
    let parsed = MkaPdu::parse(&frame, &da, &sa, &ick)
        .unwrap()
        .expect("MKA frame");
    assert_eq!(parsed, pdu);
}

#[test]
fn liveness_requires_a_recent_mn() {
    assert!(mn_is_recent(10, 9));
    assert!(mn_is_recent(10, 8));
    assert!(!mn_is_recent(10, 7));
    assert!(!mn_is_recent(10, 10));
}

#[test]
fn distributed_sak_rejects_unsupported_cipher_or_offset() {
    let mut dist = DistSak {
        an: 1,
        confidentiality_offset: 1,
        kn: 1,
        cipher_suite: None,
        wrapped_sak: vec![0; 24],
    };
    assert!(dist_sak_supported(true, &dist));
    dist.cipher_suite = Some(CS_ID_GCM_AES_128);
    assert!(dist_sak_supported(true, &dist));
    dist.cipher_suite = Some([0, 0x80, 0xc2, 0, 1, 0, 0, 3]);
    assert!(!dist_sak_supported(true, &dist));
    dist.cipher_suite = None;
    dist.confidentiality_offset = 2;
    assert!(!dist_sak_supported(true, &dist));
    dist.confidentiality_offset = 0;
    assert!(!dist_sak_supported(true, &dist));
    assert!(dist_sak_supported(false, &dist));
}

#[test]
fn sak_use_parameter_set_accepts_trailing_extension_bytes() {
    let mut body = vec![0u8; 36];
    body[0] = MKA_VERSION;
    body[2] = 0x00;
    body[3] = 32;
    let mut sak_use = vec![3u8, 0, 0, 44];
    sak_use.extend_from_slice(&[0u8; 44]);
    body.extend_from_slice(&sak_use);
    let pdu = MkaPdu::parse_body(&body).expect("parse body");
    assert!(pdu.sak_use.is_some());
}

#[test]
fn sak_use_with_zero_key_id_does_not_match_without_a_sak() {
    let zero = KeyId::default();
    assert!(!sak_use_matches(None, zero));
    let ki = KeyId {
        mi: [1; MI_LEN],
        kn: 1,
    };
    assert!(sak_use_matches(Some(ki), ki));
    assert!(!sak_use_matches(Some(ki), zero));
}

#[test]
fn key_server_distributes_the_negotiated_confidentiality_offset() {
    // The Distributed SAK offset is 1 when confidentiality is used
    // and 0 for integrity-only operation (802.1X-2020 Table 11-6).
    assert_eq!(confidentiality_offset(true), 1);
    assert_eq!(confidentiality_offset(false), 0);
}

#[test]
fn test_live_peer_list_encoding() {
    // IEEE 802.1X-2020 Figure 11-9: the Live Peer List body is
    // exactly 16 octets per peer; the Key Server SSCI is octet 2
    // of the parameter set header, not part of the body.
    let ick = [0x42u8; 16];
    let peer = PeerId {
        mi: [0x11; MI_LEN],
        mn: 7,
    };
    let pdu = MkaPdu {
        basic: MkaBasic {
            version: MKA_VERSION,
            priority: 0x10,
            key_server: true,
            macsec_desired: true,
            macsec_capability: MACSEC_CAP_INTEGRITY_CONFIDENTIALITY,
            sci: [1, 2, 3, 4, 5, 6, 0, 1],
            mi: [7u8; MI_LEN],
            mn: 1,
            algo_agility: ALGO_AGILITY,
            ckn: b"ckn".to_vec(),
        },
        live_peers: vec![peer],
        potential_peers: Vec::new(),
        sak_use: None,
        dist_sak: None,
    };
    let frame = pdu
        .build_eapol(&PAE_GROUP_ADDR, &[2, 0, 0, 0, 0, 1], &ick)
        .unwrap();
    let body = &frame[4..];
    let basic_len = (((body[2] & 0x0f) as usize) << 8) | body[3] as usize;
    let pos = 4 + align4(basic_len);
    assert_eq!(body[pos], 1, "Live Peer List type");
    assert_eq!(body[pos + 1], 0, "Key Server SSCI");
    let length =
        (((body[pos + 2] & 0x0f) as usize) << 8) | body[pos + 3] as usize;
    assert_eq!(length, 16, "body length must be 16 * peer count");
    assert_eq!(&body[pos + 4..pos + 16], &peer.mi);
    assert_eq!(&body[pos + 16..pos + 20], &peer.mn.to_be_bytes());
}

#[test]
fn test_mkpdu_rejects_bad_icv() {
    let ick = [0x42u8; 16];
    let pdu = MkaPdu {
        basic: MkaBasic {
            version: MKA_VERSION,
            priority: 0x10,
            key_server: false,
            macsec_desired: true,
            macsec_capability: 2,
            sci: [1, 2, 3, 4, 5, 6, 0, 1],
            mi: [7u8; MI_LEN],
            mn: 1,
            algo_agility: ALGO_AGILITY,
            ckn: b"test-ckn".to_vec(),
        },
        live_peers: Vec::new(),
        potential_peers: Vec::new(),
        sak_use: None,
        dist_sak: None,
    };
    let da = PAE_GROUP_ADDR;
    let sa = [0x02, 0, 0, 0, 0, 1];
    let mut frame = pdu.build_eapol(&da, &sa, &ick).unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 1;
    assert!(MkaPdu::parse(&frame, &da, &sa, &ick).is_err());
}
