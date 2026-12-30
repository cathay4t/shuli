// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;

use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
enum MacsecOp {
    Ensure {
        base: String,
        name: String,
        sci: [u8; 8],
        replay_window: u32,
        encrypt: bool,
    },
    RemoveRxSc([u8; 8]),
    ClearSas,
    InstallTxSa {
        an: u8,
        ki: KeyId,
        sak_len: usize,
        active: bool,
    },
    InstallRxSa {
        sci: [u8; 8],
        an: u8,
        ki: KeyId,
        sak_len: usize,
    },
    SetTxSaActive(u8),
    RemoveTxSa(u8),
    RemoveRxSa {
        sci: [u8; 8],
        an: u8,
    },
    Shutdown,
}

struct FakeMkaIo {
    mac: [u8; 6],
    now: Instant,
    random_seed: u8,
    fail_random: bool,
    sent: Vec<Vec<u8>>,
    incoming: VecDeque<crate::eap::EapolFrame>,
    receive_advance: Option<Duration>,
    ops: Vec<MacsecOp>,
}

impl FakeMkaIo {
    fn new(now: Instant) -> Self {
        Self {
            mac: [0x02, 0, 0, 0, 0, 1],
            now,
            random_seed: 1,
            fail_random: false,
            sent: Vec::new(),
            incoming: VecDeque::new(),
            receive_advance: None,
            ops: Vec::new(),
        }
    }

    fn advance(&mut self, duration: Duration) {
        self.now += duration;
    }
}

impl MkaIo for FakeMkaIo {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn now(&self) -> Instant {
        self.now
    }

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), WiredError> {
        if self.fail_random {
            return Err(mka_err("fake random failure"));
        }
        for (offset, byte) in out.iter_mut().enumerate() {
            *byte = self.random_seed.wrapping_add(offset as u8);
        }
        self.random_seed = self.random_seed.wrapping_add(1);
        Ok(())
    }

    fn send(&mut self, payload: &[u8]) -> Result<(), WiredError> {
        self.sent.push(payload.to_vec());
        Ok(())
    }

    async fn receive(
        &mut self,
        _timeout: Duration,
    ) -> Result<Option<crate::eap::EapolFrame>, WiredError> {
        if let Some(duration) = self.receive_advance.take() {
            self.now += duration;
        }
        Ok(self.incoming.pop_front())
    }

    async fn ensure_macsec(
        &mut self,
        base_iface: &str,
        name: &str,
        sci: [u8; 8],
        replay_window: u32,
        encrypt: bool,
    ) -> Result<(), WiredError> {
        self.ops.push(MacsecOp::Ensure {
            base: base_iface.to_string(),
            name: name.to_string(),
            sci,
            replay_window,
            encrypt,
        });
        Ok(())
    }

    async fn remove_rx_sc(&mut self, sci: &[u8; 8]) -> Result<(), WiredError> {
        self.ops.push(MacsecOp::RemoveRxSc(*sci));
        Ok(())
    }

    async fn clear_sas(&mut self) -> Result<(), WiredError> {
        self.ops.push(MacsecOp::ClearSas);
        Ok(())
    }

    async fn install_tx_sa(
        &mut self,
        an: u8,
        ki: &KeyId,
        sak: &[u8],
        active: bool,
    ) -> Result<(), WiredError> {
        self.ops.push(MacsecOp::InstallTxSa {
            an,
            ki: *ki,
            sak_len: sak.len(),
            active,
        });
        Ok(())
    }

    async fn install_rx_sa(
        &mut self,
        sci: &[u8; 8],
        an: u8,
        ki: &KeyId,
        sak: &[u8],
    ) -> Result<(), WiredError> {
        self.ops.push(MacsecOp::InstallRxSa {
            sci: *sci,
            an,
            ki: *ki,
            sak_len: sak.len(),
        });
        Ok(())
    }

    async fn set_tx_sa_active(&mut self, an: u8) -> Result<(), WiredError> {
        self.ops.push(MacsecOp::SetTxSaActive(an));
        Ok(())
    }

    async fn remove_tx_sa(&mut self, an: u8) -> Result<(), WiredError> {
        self.ops.push(MacsecOp::RemoveTxSa(an));
        Ok(())
    }

    async fn remove_rx_sa(
        &mut self,
        sci: &[u8; 8],
        an: u8,
    ) -> Result<(), WiredError> {
        self.ops.push(MacsecOp::RemoveRxSa { sci: *sci, an });
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), WiredError> {
        self.ops.push(MacsecOp::Shutdown);
        Ok(())
    }
}

fn test_config(can_be_key_server: bool, priority: u8) -> MacsecConfig {
    MacsecConfig {
        cak: vec![0x11; 16],
        ckn: vec![0x22; 16],
        key_server_priority: priority,
        can_be_key_server,
        macsec_iface: Some("fake-macsec".to_string()),
        replay_window: 32,
        encrypt: true,
    }
}

fn test_session(config: &MacsecConfig) -> MkaSession<FakeMkaIo> {
    MkaSession::new_with_io("fake0", config, FakeMkaIo::new(Instant::now()))
        .expect("fake MKA session")
}

fn pdu_from(
    session: &MkaSession<FakeMkaIo>,
    mi: [u8; MI_LEN],
    sci: [u8; 8],
    mn: u32,
    key_server: bool,
    priority: u8,
) -> MkaPdu {
    MkaPdu {
        basic: MkaBasic {
            version: MKA_VERSION,
            priority,
            key_server,
            macsec_desired: true,
            macsec_capability: MACSEC_CAP_INTEGRITY_CONFIDENTIALITY,
            sci,
            mi,
            mn,
            algo_agility: ALGO_AGILITY,
            ckn: session.ckn.clone(),
        },
        live_peers: vec![PeerId {
            mi: session.mi,
            mn: session.mn.wrapping_sub(1),
        }],
        potential_peers: Vec::new(),
        sak_use: None,
        dist_sak: None,
    }
}

fn incoming(
    session: &MkaSession<FakeMkaIo>,
    src: [u8; 6],
    pdu: &MkaPdu,
) -> crate::eap::EapolFrame {
    let payload = pdu
        .build_eapol(&PAE_GROUP_ADDR, &src, &session.ick)
        .expect("build MKPDU");
    crate::eap::EapolFrame {
        src,
        dst: PAE_GROUP_ADDR,
        payload,
    }
}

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
fn test_eap_cak_256_vector() {
    let msk = hex("e68a1ab90313024fda7a04a03fea010f         \
                   00112233445566778899aabbccddeeff");
    let mac1 = [0x00, 0x1b, 0x63, 0x93, 0xfc, 0xbc];
    let mac2 = [0x00, 0xd0, 0xb7, 0x1a, 0x77, 0x17];
    assert_eq!(
        derive_eap_cak_len(&msk, &mac1, &mac2, 32).unwrap(),
        hex("d193c204cb024592c5eb979711b6a621             \
             aa6dfb71b4c92cda555344c1b926ec88")
    );
    assert!(derive_eap_cak_len(&msk, &mac1, &mac2, 20).is_err());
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
fn test_macsec_eap_config_defaults_and_validation() {
    let config = MacsecEapConfig::default();
    assert_eq!(config.cak_bits, 128);
    assert!(config.validate().is_ok());

    let config = MacsecEapConfig {
        cak_bits: 256,
        ..MacsecEapConfig::default()
    };
    assert!(config.validate().is_ok());

    let config = MacsecEapConfig {
        cak_bits: 192,
        ..MacsecEapConfig::default()
    };
    assert!(config.validate().is_err());
}

#[test]
fn test_mka_accepts_a_256_bit_cak() {
    let config = MacsecConfig::new(vec![0x11; 32], vec![0x22; 16]);
    let session = test_session(&config);
    assert_eq!(session.kek.len(), 32);
    assert_eq!(session.ick.len(), 32);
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

#[tokio::test]
async fn duplicate_sci_from_another_participant_is_ignored() {
    let session = test_config(false, 0xff);
    let mut session = test_session(&session);
    let sci = [0x33, 0, 0, 0, 0, 1, 0, 1];
    session.peers.push(live_peer(0x33, sci));
    session.need_send = false;

    let src = [0x02, 0, 0, 0, 0, 2];
    let pdu = pdu_from(&session, [0x44; MI_LEN], sci, 2, false, 0xff);
    session
        .handle_frame(incoming(&session, src, &pdu))
        .await
        .unwrap();

    assert_eq!(session.peers.len(), 1);
    assert!(!session.need_send);
    assert!(session.io.sent.is_empty());
}

#[tokio::test]
async fn duplicate_own_sci_with_a_different_mi_is_ignored() {
    let config = test_config(false, 0xff);
    let mut session = test_session(&config);
    let pdu = pdu_from(
        &session,
        [0x44; MI_LEN],
        session.actor_sci(),
        1,
        false,
        0xff,
    );
    let src = [0x02, 0, 0, 0, 0, 2];
    session
        .handle_frame(incoming(&session, src, &pdu))
        .await
        .unwrap();
    assert!(session.peers.is_empty());
}

#[tokio::test]
async fn peer_sci_change_removes_the_stale_rx_sc() {
    let config = test_config(false, 0xff);
    let mut session = test_session(&config);
    let old_sci = [0x51, 0, 0, 0, 0, 1, 0, 1];
    let new_sci = [0x52, 0, 0, 0, 0, 2, 0, 1];
    let mut peer = live_peer(0x51, old_sci);
    peer.mn = 1;
    peer.rx_installed = true;
    session.peers.push(peer);
    let pdu = pdu_from(&session, [0x51; MI_LEN], new_sci, 2, false, 0xff);
    let src = [0x02, 0, 0, 0, 0, 2];
    session
        .handle_frame(incoming(&session, src, &pdu))
        .await
        .unwrap();
    assert_eq!(session.peers[0].sci, new_sci);
    assert!(!session.peers[0].rx_installed);
    assert!(session.io.ops.contains(&MacsecOp::RemoveRxSc(old_sci)));
}

#[tokio::test]
async fn mi_collision_clears_installed_macsec_sas() {
    let config = test_config(false, 0xff);
    let mut session = test_session(&config);
    let old_mi = session.mi;
    let pdu = pdu_from(
        &session,
        old_mi,
        [0x03, 0, 0, 0, 0, 2, 0, 1],
        2,
        false,
        0xff,
    );
    let src = [0x02, 0, 0, 0, 0, 2];
    session
        .handle_frame(incoming(&session, src, &pdu))
        .await
        .unwrap();
    assert_ne!(session.mi, old_mi);
    assert!(session.io.ops.contains(&MacsecOp::ClearSas));
    assert!(session.need_send);
}

#[tokio::test]
async fn key_server_election_uses_priority_then_sci() {
    let config = test_config(true, 0x10);
    let mut session = test_session(&config);
    let mut preferred = live_peer(0x11, [0x01, 0, 0, 0, 0, 1, 0, 1]);
    preferred.key_server = true;
    preferred.priority = 0x05;
    let mut other = live_peer(0x22, [0x02, 0, 0, 0, 0, 2, 0, 1]);
    other.key_server = true;
    other.priority = 0x20;
    session.peers.push(preferred);
    session.peers.push(other);

    session.elect_key_server();
    assert!(!session.is_key_server);
    assert_eq!(session.key_server_sci, [0x01, 0, 0, 0, 0, 1, 0, 1]);

    session.peers[0].priority = 0x10;
    session.elect_key_server();
    assert!(!session.is_key_server, "lower peer SCI wins a priority tie");

    session.peers[0].sci = [0x03, 0, 0, 0, 0, 1, 0, 1];
    session.elect_key_server();
    assert!(session.is_key_server, "local SCI wins a priority tie");
    assert_eq!(session.key_server_sci, session.actor_sci());
}

#[tokio::test]
async fn expired_peer_removal_is_applied_to_macsec() {
    let config = test_config(false, 0xff);
    let mut session = test_session(&config);
    let sci = [0x51, 0, 0, 0, 0, 1, 0, 1];
    let mut peer = live_peer(0x51, sci);
    peer.last_seen = session.io.now() - Duration::from_secs(MKA_LIFE_SECS + 1);
    session.peers.push(peer);

    session.run().await.unwrap();

    assert!(session.peers.is_empty());
    assert!(session.io.ops.contains(&MacsecOp::RemoveRxSc(sci)));
}

#[tokio::test]
async fn peer_expiring_during_receive_wait_is_removed_from_macsec() {
    let config = test_config(false, 0xff);
    let mut session = test_session(&config);
    let sci = [0x52, 0, 0, 0, 0, 1, 0, 1];
    let mut peer = live_peer(0x52, sci);
    peer.last_seen = session.io.now() - Duration::from_secs(MKA_LIFE_SECS - 1);
    session.peers.push(peer);
    session.io.receive_advance = Some(Duration::from_secs(2));

    session.run().await.unwrap();

    assert!(session.peers.is_empty());
    assert!(session.io.ops.contains(&MacsecOp::RemoveRxSc(sci)));
}

#[tokio::test]
async fn sak_rotation_retires_the_previous_association() {
    let config = test_config(true, 0x10);
    let mut session = test_session(&config);
    session
        .peers
        .push(live_peer(0x66, [0x66, 0, 0, 0, 0, 1, 0, 1]));

    session.ensure_sak().await.unwrap();
    let first = session.lki.expect("first SAK");
    let first_an = session.lan;
    session.io.advance(Duration::from_secs(MKA_LIFE_SECS + 1));
    session.need_new_sak = true;
    session.ensure_sak().await.unwrap();
    let second = session.lki.expect("second SAK");
    assert_eq!(second.kn, first.kn + 1);
    assert_ne!(session.lan, first_an);

    session.peers[0].rx_ready = true;
    session.retire_old_sak().await.unwrap();

    assert!(session.oki.is_none());
    assert_eq!(session.oan, 0);
    assert!(session.io.ops.contains(&MacsecOp::RemoveTxSa(first_an)));
    assert!(session.io.ops.contains(&MacsecOp::RemoveRxSa {
        sci: session.peers[0].sci,
        an: first_an,
    }));
}

#[tokio::test]
async fn old_sak_is_kept_until_all_live_peers_report_rx_ready() {
    let config = test_config(true, 0x10);
    let mut session = test_session(&config);
    let peer_sci = [0x67, 0, 0, 0, 0, 1, 0, 1];
    session.peers.push(live_peer(0x67, peer_sci));
    session.ensure_sak().await.unwrap();
    let first_an = session.lan;
    session.io.advance(Duration::from_secs(MKA_LIFE_SECS + 1));
    session.need_new_sak = true;
    session.ensure_sak().await.unwrap();

    session.peers[0].rx_ready = false;
    assert!(!session.all_live_peers_rx_ready());
    session.retire_old_sak().await.unwrap();
    assert_eq!(session.oan, first_an);

    session.peers[0].rx_ready = true;
    assert!(session.all_live_peers_rx_ready());
    session.retire_old_sak().await.unwrap();
    assert_eq!(session.oan, 0);
}

#[tokio::test]
async fn liveness_requires_the_peer_to_echo_a_recent_mn() {
    let config = test_config(false, 0xff);
    let mut session = test_session(&config);
    let src = [0x02, 0, 0, 0, 0, 3];
    let pdu = pdu_from(
        &session,
        [0x77; MI_LEN],
        [0x77, 0, 0, 0, 0, 1, 0, 1],
        1,
        false,
        0xff,
    );

    session
        .handle_frame(incoming(&session, src, &pdu))
        .await
        .unwrap();
    assert!(session.peers[0].live);

    session.need_send = false;
    session
        .handle_frame(incoming(&session, src, &pdu))
        .await
        .unwrap();
    assert!(!session.need_send, "duplicate MN must not trigger a send");

    let mut newer = pdu.clone();
    newer.basic.mn = 2;
    newer.basic.priority = 0x20;
    session
        .handle_frame(incoming(&session, src, &newer))
        .await
        .unwrap();
    assert_eq!(session.peers[0].mn, 2);
    assert_eq!(session.peers[0].priority, 0x20);
    assert!(session.need_send);

    let mut stale = newer.clone();
    stale.basic.mn = 1;
    stale.basic.priority = 0x01;
    session.need_send = false;
    session
        .handle_frame(incoming(&session, src, &stale))
        .await
        .unwrap();
    assert_eq!(session.peers[0].mn, 2);
    assert_eq!(session.peers[0].priority, 0x20);
    assert!(!session.need_send);
}

#[tokio::test]
async fn bad_icv_and_truncated_mkpdu_are_ignored() {
    let config = test_config(false, 0xff);
    let mut session = test_session(&config);
    let src = [0x02, 0, 0, 0, 0, 4];
    let pdu = pdu_from(
        &session,
        [0x88; MI_LEN],
        [0x88, 0, 0, 0, 0, 1, 0, 1],
        1,
        false,
        0xff,
    );
    let mut frame = incoming(&session, src, &pdu);
    let last = frame.payload.len() - 1;
    frame.payload[last] ^= 0x80;
    session.handle_frame(frame).await.unwrap();
    assert!(session.peers.is_empty());

    let short = crate::eap::EapolFrame {
        src,
        dst: PAE_GROUP_ADDR,
        payload: vec![EAPOL_VERSION, EAPOL_TYPE_MKA, 0, 20, 0, 0, 0, 0],
    };
    session.handle_frame(short).await.unwrap();
    assert!(session.peers.is_empty());

    let wrong_type = crate::eap::EapolFrame {
        src,
        dst: PAE_GROUP_ADDR,
        payload: vec![EAPOL_VERSION, 0, 0, 0],
    };
    session.handle_frame(wrong_type).await.unwrap();
    assert!(session.peers.is_empty());
}

#[tokio::test]
async fn unsupported_distributed_sak_is_not_installed() {
    for (cipher_suite, confidentiality_offset) in [
        (Some([0, 0x80, 0xc2, 0, 1, 0, 0, 3]), 1),
        (None, 2),
        (None, 0),
    ] {
        let config = test_config(false, 0xff);
        let mut session = test_session(&config);
        let peer_sci = [0x99, 0, 0, 0, 0, 1, 0, 1];
        let mut peer = live_peer(0x99, peer_sci);
        peer.key_server = true;
        session.peers.push(peer);
        session.key_server_sci = peer_sci;

        let mut pdu =
            pdu_from(&session, [0x99; MI_LEN], peer_sci, 2, true, 0xff);
        pdu.dist_sak = Some(DistSak {
            an: 1,
            confidentiality_offset,
            kn: 1,
            cipher_suite,
            wrapped_sak: vec![0xa5; 24],
        });
        let src = [0x02, 0, 0, 0, 0, 5];
        session
            .handle_frame(incoming(&session, src, &pdu))
            .await
            .unwrap();

        assert!(session.lki.is_none());
        assert!(!session.io.ops.iter().any(|op| matches!(
            op,
            MacsecOp::InstallTxSa { .. } | MacsecOp::InstallRxSa { .. }
        )));
    }
}

#[tokio::test]
async fn key_server_skips_non_macsec_peers() {
    let config = test_config(true, 0x10);
    let mut session = test_session(&config);
    let mut peer = live_peer(0xab, [0xab, 0, 0, 0, 0, 1, 0, 1]);
    peer.macsec_capability = MACSEC_CAP_NOT_IMPLEMENTED;
    session.peers.push(peer);

    session.ensure_sak().await.unwrap();

    assert!(session.lki.is_none());
    assert!(!session.io.ops.iter().any(|op| matches!(
        op,
        MacsecOp::InstallTxSa { .. } | MacsecOp::InstallRxSa { .. }
    )));
}

#[tokio::test]
async fn losing_the_last_live_peer_clears_sas() {
    let config = test_config(false, 0xff);
    let mut session = test_session(&config);
    session.lki = Some(KeyId {
        mi: [1; MI_LEN],
        kn: 1,
    });
    session.lrx = true;
    session.ltx = true;

    session.drop_unsecure_sak().await.unwrap();

    assert!(session.io.ops.contains(&MacsecOp::ClearSas));
    assert!(session.lki.is_none());
    assert!(!session.secured());
}

#[test]
fn eap_cak_and_ckn_require_an_msk_and_ignore_mac_order() {
    let mac1 = [0x00, 0x1b, 0x63, 0x93, 0xfc, 0xbc];
    let mac2 = [0x00, 0xd0, 0xb7, 0x1a, 0x77, 0x17];
    assert!(derive_eap_cak(&[0u8; 15], &mac1, &mac2).is_err());
    assert!(derive_eap_ckn(&[0u8; 15], b"session", &mac1, &mac2).is_err());

    let msk = [0x42u8; 16];
    assert_eq!(
        derive_eap_cak(&msk, &mac1, &mac2).unwrap(),
        derive_eap_cak(&msk, &mac2, &mac1).unwrap()
    );
    assert_eq!(
        derive_eap_ckn(&msk, b"session", &mac1, &mac2).unwrap(),
        derive_eap_ckn(&msk, b"session", &mac2, &mac1).unwrap()
    );
}

#[test]
fn malformed_parameter_sets_are_rejected() {
    let ick = [0x42u8; 16];
    let da = PAE_GROUP_ADDR;
    let sa = [0x02, 0, 0, 0, 0, 1];
    assert!(MkaPdu::parse(&[3, 5, 0, 4, 0, 0, 0, 0], &da, &sa, &ick).is_err());
    assert!(MkaPdu::parse(&[3, 5, 0, 19, 0, 0, 0], &da, &sa, &ick).is_err());

    let mut body = vec![0u8; 32];
    body[0] = MKA_VERSION;
    body[3] = 28;
    let mut pdu = vec![EAPOL_VERSION, EAPOL_TYPE_MKA, 0, 0];
    pdu.extend_from_slice(&body);
    let mut frame = pdu.clone();
    frame[2..4].copy_from_slice(&((body.len() + ICV_LEN) as u16).to_be_bytes());
    let icv = compute_icv(&ick, &da, &sa, &frame).unwrap();
    frame.extend_from_slice(&icv);
    assert!(MkaPdu::parse(&frame, &da, &sa, &ick).is_ok());

    let mut truncated = frame.clone();
    truncated[2..4].copy_from_slice(&24u16.to_be_bytes());
    truncated.truncate(4 + 24);
    assert!(MkaPdu::parse(&truncated, &da, &sa, &ick).is_err());

    let mut bad_length = body.clone();
    bad_length[3] = 31;
    let mut frame = vec![EAPOL_VERSION, EAPOL_TYPE_MKA, 0, 0];
    frame.extend_from_slice(&bad_length);
    frame[2..4]
        .copy_from_slice(&((bad_length.len() + ICV_LEN) as u16).to_be_bytes());
    let icv = compute_icv(&ick, &da, &sa, &frame).unwrap();
    frame.extend_from_slice(&icv);
    assert!(MkaPdu::parse(&frame, &da, &sa, &ick).is_err());
}

fn generated_u64(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn generated_bytes(state: &mut u64, length: usize) -> Vec<u8> {
    (0..length).map(|_| generated_u64(state) as u8).collect()
}

#[test]
fn generated_mka_pdus_round_trip_through_eapol_icv() {
    let ick = [0x5a; 16];
    let mut state = 0xa11c_e5a5_1234_5678;
    for _ in 0..256 {
        let ckn_len = 1 + (generated_u64(&mut state) % 32) as usize;
        let live_count = (generated_u64(&mut state) % 5) as usize;
        let potential_count = (generated_u64(&mut state) % 4) as usize;
        let live_peers = (0..live_count)
            .map(|_| PeerId {
                mi: generated_bytes(&mut state, MI_LEN).try_into().unwrap(),
                mn: generated_u64(&mut state) as u32,
            })
            .collect();
        let potential_peers = (0..potential_count)
            .map(|_| PeerId {
                mi: generated_bytes(&mut state, MI_LEN).try_into().unwrap(),
                mn: generated_u64(&mut state) as u32,
            })
            .collect();
        let sak_use = (generated_u64(&mut state) & 1 != 0).then(|| SakUse {
            latest_an: (generated_u64(&mut state) % 4) as u8,
            latest_tx: generated_u64(&mut state) & 1 != 0,
            latest_rx: generated_u64(&mut state) & 1 != 0,
            old_an: (generated_u64(&mut state) % 4) as u8,
            old_tx: generated_u64(&mut state) & 1 != 0,
            old_rx: generated_u64(&mut state) & 1 != 0,
            plain_tx: generated_u64(&mut state) & 1 != 0,
            plain_rx: generated_u64(&mut state) & 1 != 0,
            delay_protect: generated_u64(&mut state) & 1 != 0,
            latest_ki: KeyId {
                mi: generated_bytes(&mut state, MI_LEN).try_into().unwrap(),
                kn: generated_u64(&mut state) as u32,
            },
            latest_llpn: generated_u64(&mut state) as u32,
            old_ki: KeyId {
                mi: generated_bytes(&mut state, MI_LEN).try_into().unwrap(),
                kn: generated_u64(&mut state) as u32,
            },
            old_llpn: generated_u64(&mut state) as u32,
        });
        let dist_sak = (generated_u64(&mut state) & 1 != 0).then(|| DistSak {
            an: (generated_u64(&mut state) % 4) as u8,
            confidentiality_offset: (generated_u64(&mut state) % 3) as u8,
            kn: generated_u64(&mut state) as u32,
            cipher_suite: None,
            wrapped_sak: generated_bytes(&mut state, 16),
        });
        let pdu = MkaPdu {
            basic: MkaBasic {
                version: 3,
                priority: generated_u64(&mut state) as u8,
                key_server: generated_u64(&mut state) & 1 != 0,
                macsec_desired: generated_u64(&mut state) & 1 != 0,
                macsec_capability: (generated_u64(&mut state) % 3) as u8,
                sci: generated_bytes(&mut state, 8).try_into().unwrap(),
                mi: generated_bytes(&mut state, MI_LEN).try_into().unwrap(),
                mn: generated_u64(&mut state) as u32,
                algo_agility: ALGO_AGILITY,
                ckn: generated_bytes(&mut state, ckn_len),
            },
            live_peers,
            potential_peers,
            sak_use,
            dist_sak,
        };
        let eapol = pdu
            .build_eapol(&PAE_GROUP_ADDR, &[0x02, 0, 0, 0, 0, 1], &ick)
            .expect("build generated MKPDU");
        let parsed = MkaPdu::parse(
            &eapol,
            &PAE_GROUP_ADDR,
            &[0x02, 0, 0, 0, 0, 1],
            &ick,
        )
        .expect("parse generated MKPDU")
        .expect("MKA packet type");
        assert_eq!(parsed, pdu);
    }
}

#[tokio::test]
async fn sak_rotation_soak_retires_every_previous_key() {
    let config = test_config(true, 0x10);
    let mut session = test_session(&config);
    session
        .peers
        .push(live_peer(0x68, [0x68, 0, 0, 0, 0, 1, 0, 1]));
    session.ensure_sak().await.unwrap();
    let mut previous = session.lki.expect("initial SAK");
    for cycle in 0..128 {
        session.io.advance(Duration::from_secs(MKA_LIFE_SECS + 1));
        session.need_new_sak = true;
        session.ensure_sak().await.unwrap();
        let current = session.lki.expect("rotated SAK");
        assert_eq!(current.kn, previous.kn + 1, "cycle {cycle}");
        assert_ne!(current, previous);
        session.peers[0].rx_ready = true;
        session.retire_old_sak().await.unwrap();
        assert!(session.oki.is_none(), "cycle {cycle}");
        assert_eq!(session.oan, 0, "cycle {cycle}");
        previous = current;
    }
    session.ltx = true;
    assert!(session.secured());
    assert!(
        session
            .io
            .ops
            .iter()
            .filter(|op| matches!(op, MacsecOp::RemoveTxSa(_)))
            .count()
            >= 128
    );
}
