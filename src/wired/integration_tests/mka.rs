// SPDX-License-Identifier: Apache-2.0

//! Netlink and EAPOL integration tests for MKA.

use super::*;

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

#[tokio::test]
async fn expire_peers_returns_the_scis_to_remove() {
    let config = MacsecConfig::new(vec![0x11; 16], vec![0x22; 16]);
    let mut session = MkaSession::new("lo", &config).unwrap();
    let mut live = live_peer(0x11, [0x11; 8]);
    live.last_seen = Instant::now()
        .checked_sub(Duration::from_secs(MKA_LIFE_SECS + 1))
        .unwrap();
    let mut no_sci = live_peer(0x22, [0u8; 8]);
    no_sci.last_seen = live.last_seen;
    session.peers.push(live);
    session.peers.push(no_sci);
    assert_eq!(session.expire_peers(), vec![[0x11; 8]]);
    assert!(session.peers.is_empty());
}

#[tokio::test]
async fn test_key_server_rekeys_on_life_time_and_takeover() {
    let config = MacsecConfig::new(vec![0x11; 16], vec![0x22; 16]);
    let mut session = MkaSession::new("lo", &config).unwrap();
    session.is_key_server = true;
    session
        .peers
        .push(live_peer(0x33, [0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0, 1]));

    session.ensure_sak().await.unwrap();
    let ki1 = session.lki.expect("initial SAK");
    assert_eq!(ki1.mi, session.mi);
    assert!(session.last_sak_time.is_some());
    assert!(!session.need_new_sak);

    // A membership change requests a rekey but must wait MKA Life
    // Time since the previous SAK.
    session.need_new_sak = true;
    session.ensure_sak().await.unwrap();
    assert_eq!(session.lki.unwrap().kn, ki1.kn);

    session.last_sak_time =
        Some(Instant::now() - Duration::from_secs(MKA_LIFE_SECS + 1));
    session.ensure_sak().await.unwrap();
    let ki2 = session.lki.unwrap();
    assert_eq!(ki2.kn, ki1.kn + 1);
    assert_eq!(ki2.mi, session.mi);

    // A SAK distributed by a previous Key Server is replaced
    // immediately after taking over.
    session.lki = Some(KeyId {
        mi: [0x99; MI_LEN],
        kn: 7,
    });
    session.last_sak_time = Some(Instant::now());
    session.need_new_sak = false;
    session.ensure_sak().await.unwrap();
    let ki3 = session.lki.unwrap();
    assert_eq!(ki3.mi, session.mi);
    assert_eq!(ki3.kn, ki2.kn + 1);
}

#[tokio::test]
async fn test_mi_collision_picks_new_mi() {
    let config = MacsecConfig::new(vec![0x11; 16], vec![0x22; 16]);
    let mut session = MkaSession::new("lo", &config).unwrap();
    let old_mi = session.mi;
    let src = [0x02, 0, 0, 0, 0, 2];
    let pdu = MkaPdu {
        basic: MkaBasic {
            version: MKA_VERSION,
            priority: 0xff,
            key_server: false,
            macsec_desired: true,
            macsec_capability: MACSEC_CAP_INTEGRITY_CONFIDENTIALITY,
            sci: [0xde, 0xad, 0xbe, 0xef, 0, 1, 0, 1],
            mi: old_mi,
            mn: 5,
            algo_agility: ALGO_AGILITY,
            ckn: session.ckn.clone(),
        },
        live_peers: Vec::new(),
        potential_peers: Vec::new(),
        sak_use: None,
        dist_sak: None,
    };
    let payload = pdu
        .build_eapol(&PAE_GROUP_ADDR, &src, &session.ick)
        .unwrap();
    session
        .handle_frame(crate::eap::EapolFrame {
            src,
            dst: PAE_GROUP_ADDR,
            payload,
        })
        .await
        .unwrap();
    assert_ne!(session.mi, old_mi);
    assert_eq!(session.mn, 1);
}

#[tokio::test]
async fn test_key_server_requires_macsec_capable_peers() {
    let config = MacsecConfig::new(vec![0x11; 16], vec![0x22; 16]);
    let mut session = MkaSession::new("lo", &config).unwrap();
    session.is_key_server = true;
    let mut peer = live_peer(0x44, [0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0, 1]);
    peer.macsec_capability = MACSEC_CAP_NOT_IMPLEMENTED;
    session.peers.push(peer);
    session.ensure_sak().await.unwrap();
    assert!(
        session.lki.is_none(),
        "must not distribute a SAK to a non-MACsec peer"
    );

    session.peers[0].macsec_capability = MACSEC_CAP_INTEGRITY_CONFIDENTIALITY;
    session.ensure_sak().await.unwrap();
    assert!(session.lki.is_some());
}

#[tokio::test]
async fn test_unknown_algorithm_agility_is_ignored() {
    let config = MacsecConfig::new(vec![0x11; 16], vec![0x22; 16]);
    let mut session = MkaSession::new("lo", &config).unwrap();
    let src = [0x02, 0, 0, 0, 0, 3];
    let pdu = MkaPdu {
        basic: MkaBasic {
            version: MKA_VERSION,
            priority: 0xff,
            key_server: false,
            macsec_desired: true,
            macsec_capability: MACSEC_CAP_INTEGRITY_CONFIDENTIALITY,
            sci: [0xde, 0xad, 0xbe, 0xef, 0, 1, 0, 1],
            mi: [0x55; MI_LEN],
            mn: 1,
            algo_agility: [0, 0, 0, 0],
            ckn: session.ckn.clone(),
        },
        live_peers: Vec::new(),
        potential_peers: Vec::new(),
        sak_use: None,
        dist_sak: None,
    };
    let payload = pdu
        .build_eapol(&PAE_GROUP_ADDR, &src, &session.ick)
        .unwrap();
    session
        .handle_frame(crate::eap::EapolFrame {
            src,
            dst: PAE_GROUP_ADDR,
            payload,
        })
        .await
        .unwrap();
    assert!(session.peers.is_empty());
}

#[tokio::test]
async fn test_elected_key_server_identity() {
    let config = MacsecConfig::new(vec![0x11; 16], vec![0x22; 16]);
    let mut session = MkaSession::new("lo", &config).unwrap();
    assert!(!session.is_elected_key_server(&[1; 8]));
    session.key_server_sci = [1; 8];
    assert!(session.is_elected_key_server(&[1; 8]));
    assert!(!session.is_elected_key_server(&[2; 8]));
}

#[tokio::test]
async fn test_secured_requires_live_peer() {
    let config = MacsecConfig::new(vec![0x11; 16], vec![0x22; 16]);
    let mut session = MkaSession::new("lo", &config).unwrap();
    session.lki = Some(KeyId {
        mi: [1; MI_LEN],
        kn: 1,
    });
    session.lrx = true;
    session.ltx = true;
    assert!(!session.secured(), "no live peer means not secured");

    session.peers.push(live_peer(2, [2, 0, 0, 0, 0, 1, 0, 1]));
    assert!(session.secured());

    session.peers.clear();
    session.drop_unsecure_sak().await.unwrap();
    assert!(session.lki.is_none());
    assert!(!session.secured());
}
