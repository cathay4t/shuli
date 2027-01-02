// SPDX-License-Identifier: Apache-2.0

use aes_kw::{KeyInit, KwAes128};
use netlink_packet_core::Parseable;
use shuli_core::{
    EapolKeyFrameExt, Ieee80211KeyDataKdes, KEK_LEN, WifiFourWayState,
    WifiMicAlg, WifiPmkR1, aes_cmac, aes_key_unwrap, build_oci_kde,
    hmac_sha256_mic, parse_oci_kde,
};
use wl_nl80211::{Ieee80211EapolKeyFrame, Ieee80211Oci};

use crate::{WifiError, WifiErrorKind};

/// The OCI of a 20 MHz STA: operating class, channel, segment 0.
fn oci(operating_class: u8, channel: u8) -> Ieee80211Oci {
    Ieee80211Oci::new(operating_class, channel, 0)
}

fn aes_key_wrap(
    kek_bytes: &[u8; KEK_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, WifiError> {
    let out_len = plaintext.len() + 8;
    let mut out = vec![0u8; out_len];
    let kek = KwAes128::new(&(*kek_bytes).into());
    kek.wrap_key(plaintext, &mut out).map_err(|e| {
        WifiError::new(WifiErrorKind::HandshakeFailed, format!("key wrap: {e}"))
    })?;
    Ok(out)
}

#[test]
fn test_ptk_derivation() {
    let pmk = [0x01u8; 32];
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );
    let anonce = [0x05u8; 32];

    state.anonce = Some(anonce);
    state.ptk = Some(state.derive_ptk());

    let ptk = state.ptk.unwrap();
    assert_eq!(ptk.len(), 48);
    assert_eq!(state.kck().unwrap().len(), 16);
    assert_eq!(state.kek().unwrap().len(), 16);
    assert_eq!(state.tk().unwrap().len(), 16);
}

/// PSK-SHA256 (AKM 00-0F-AC:6) uses KDF-Hash-Length for
/// the PTK and AES-CMAC MIC with Key Descriptor Version 3, and echoes
/// KDV 3 in Messages 2 and 4.
#[test]
fn test_psk_sha256_kdv3_handshake() {
    let pmk = [0x01u8; 32];
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );

    // Message 1 with Key Descriptor Version 3 (AES-128-CMAC), as sent
    // by a PSK-SHA256 AP.
    let msg1_key_info = 0x0080 | 0x0008 | 0x0003; // ack + pairwise + KDV 3
    let msg1 = Ieee80211EapolKeyFrame::build(
        msg1_key_info,
        16,
        1,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        b"",
    );
    let parsed1 = Ieee80211EapolKeyFrame::parse(&msg1).unwrap();
    let msg2 = state
        .process_message_1(
            &parsed1.key_nonce,
            parsed1.replay_counter,
            parsed1.desc_version(),
        )
        .unwrap();
    let m2 = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
    assert_eq!(m2.desc_version(), 3);
    let kck = state.kck().unwrap();
    let m2_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2))
            .unwrap();
    assert_eq!(m2.key_mic, m2_mic);

    // Message 3 with an encrypted GTK; MIC verified with AES-CMAC.
    let kek = state.kek().unwrap();
    let gtk = [0x77u8; 16];
    let mut kde = vec![
        0xDD,
        (6 + gtk.len()) as u8,
        0x00,
        0x0F,
        0xAC,
        0x01,
        0x01,
        0x00,
    ];
    kde.extend_from_slice(&gtk);
    let mut padded = kde.clone();
    while padded.len() < 16 || !padded.len().is_multiple_of(8) {
        padded.push(0);
    }
    let wrapped = aes_key_wrap(&kek, &padded).unwrap();
    let msg3_key_info =
        0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x1000 | 0x0003;
    let mut msg3 = Ieee80211EapolKeyFrame::build(
        msg3_key_info,
        16,
        2,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        &wrapped,
    );
    let msg3_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3))
            .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut msg3, &msg3_mic);
    let parsed3 = Ieee80211EapolKeyFrame::parse(&msg3).unwrap();
    let (msg4, kdes) = state.process_message_3(&parsed3).unwrap();
    assert_eq!(kdes.gtk, Some((1, gtk.to_vec())));
    let m4 = Ieee80211EapolKeyFrame::parse(&msg4).unwrap();
    assert_eq!(m4.desc_version(), 3);
    let m4_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg4))
            .unwrap();
    assert_eq!(m4.key_mic, m4_mic);
}

#[test]
fn test_mic_roundtrip() {
    let kck = [0xAAu8; 16];
    let data = b"some eapol pdu bytes";
    let mic = aes_cmac(&kck, data).unwrap();
    assert_eq!(mic.len(), 16);
    let mic2 = aes_cmac(&kck, data).unwrap();
    assert_eq!(mic, mic2);
}

#[test]
fn test_gtk_unwrap() {
    let kek = [0xCCu8; 16];
    let gtk = [0xDDu8; 16];
    let wrapped = aes_key_wrap(&kek, &gtk).unwrap();
    assert_eq!(wrapped.len(), 24);
    let unwrapped = aes_key_unwrap(&kek, &wrapped).unwrap();
    assert_eq!(unwrapped, gtk.to_vec());
}

#[test]
fn test_ft_sae_ext_key_uses_hmac_sha256_mic() {
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];
    let mut state = WifiFourWayState::new_ft(
        WifiPmkR1 {
            key: [0x11u8; 32],
            name: [0x22u8; 16],
        },
        WifiMicAlg::HmacSha256,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );

    let anonce = [0x55u8; 32];
    let msg1 = Ieee80211EapolKeyFrame::build(
        0x0080 | 0x0008,
        16,
        1,
        &anonce,
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        b"",
    );
    let msg1 = Ieee80211EapolKeyFrame::parse(&msg1).unwrap();
    let msg2 = state
        .process_message_1(
            &msg1.key_nonce,
            msg1.replay_counter,
            msg1.desc_version(),
        )
        .unwrap();
    let kck = state.kck().unwrap();
    let m2 = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
    let expected = hmac_sha256_mic(
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2),
    );
    assert_eq!(m2.key_mic, expected);
    assert_ne!(
        m2.key_mic,
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2))
            .unwrap()
    );

    let key_info = 0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x1000;
    let mut msg3 = Ieee80211EapolKeyFrame::build(
        key_info, 16, 2, &anonce, &[0u8; 16], &[0u8; 8], &[0u8; 8], &[0u8; 16],
        b"",
    );
    let mic = hmac_sha256_mic(
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3),
    );
    Ieee80211EapolKeyFrame::set_mic(&mut msg3, &mic);
    let msg3 = Ieee80211EapolKeyFrame::parse(&msg3).unwrap();
    state.process_message_3(&msg3).unwrap();
}

#[test]
fn test_group_rekey() {
    let pmk = [0x11u8; 32];
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );
    state.anonce = Some([0x05u8; 32]);
    state.ptk = Some(state.derive_ptk());
    let kck = state.kck().unwrap();
    let kek = state.kek().unwrap();

    let new_gtk = [0x99u8; 16];
    let mut kde = vec![
        0xDD,
        (6 + new_gtk.len()) as u8,
        0x00,
        0x0F,
        0xAC,
        0x01,
        0x02,
        0x00,
    ];
    kde.extend_from_slice(&new_gtk);
    let wrapped = aes_key_wrap(&kek, &kde).unwrap();
    let key_info = 0x0100 | 0x0080 | 0x0200 | 0x1000;
    let mut g1 = Ieee80211EapolKeyFrame::build(
        key_info, 16, 5, &[0u8; 32], &[0u8; 16], &[0u8; 8], &[0u8; 8],
        &[0u8; 16], &wrapped,
    );
    let g1_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&g1))
            .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut g1, &g1_mic);

    let parsed = Ieee80211EapolKeyFrame::parse(&g1).unwrap();
    let (msg2, _kdes) = state.process_group_rekey(&parsed).unwrap();

    assert_eq!(state.gtk(), Some(new_gtk.as_slice()));
    assert_eq!(state.gtk_index(), 2);

    let m2 = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
    assert!(m2.has_mic() && m2.is_secure() && !m2.is_pairwise());
    let m2_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2))
            .unwrap();
    assert_eq!(m2.key_mic, m2_mic);
}

#[test]
fn test_group_rekey_ocv_carries_oci_and_zero_key_rsc() {
    let pmk = [0x11u8; 32];
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );
    state.anonce = Some([0x05u8; 32]);
    state.ptk = Some(state.derive_ptk());
    state.set_ocv(true, oci(81, 1), 2412);
    let kck = state.kck().unwrap();
    let kek = state.kek().unwrap();

    let new_gtk = [0x99u8; 16];
    let mut plain = vec![
        0xDD,
        (6 + new_gtk.len()) as u8,
        0x00,
        0x0F,
        0xAC,
        0x01,
        0x02,
        0x00,
    ];
    plain.extend_from_slice(&new_gtk);
    plain.extend_from_slice(&build_oci_kde(oci(81, 1)));
    while !plain.len().is_multiple_of(8) {
        plain.push(0);
    }
    let wrapped = aes_key_wrap(&kek, &plain).unwrap();
    let key_info = 0x0100 | 0x0080 | 0x0200 | 0x1000;
    let mut g1 = Ieee80211EapolKeyFrame::build(
        key_info,
        16,
        5,
        &[0u8; 32],
        &[0u8; 16],
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &[0u8; 8],
        &[0u8; 16],
        &wrapped,
    );
    let g1_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&g1))
            .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut g1, &g1_mic);

    let parsed = Ieee80211EapolKeyFrame::parse(&g1).unwrap();
    let (msg2, _) = state.process_group_rekey(&parsed).unwrap();
    let m2 = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
    assert_eq!(
        m2.key_rsc, [0u8; 8],
        "Group Message 2 must carry Key RSC = 0"
    );
    assert_eq!(
        parse_oci_kde(&m2.key_data),
        Some(oci(81, 1)),
        "Group Message 2 must carry the STA OCI KDE"
    );
}

#[test]
fn test_group_rekey_returns_management_keys() {
    let pmk = [0x11u8; 32];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        vec![],
        vec![],
        vec![],
    );
    state.anonce = Some([0x05u8; 32]);
    state.ptk = Some(state.derive_ptk());
    let kck = state.kck().unwrap();
    let kek = state.kek().unwrap();

    let gtk = [0x99u8; 16];
    let igtk = [0x77u8; 16];
    let bigtk = [0x66u8; 16];
    let ipn = [1, 2, 3, 4, 5, 6];
    let mut plain = vec![
        0xDD,
        (6 + gtk.len()) as u8,
        0x00,
        0x0F,
        0xAC,
        0x01,
        0x02,
        0x00,
    ];
    plain.extend_from_slice(&gtk);
    plain.extend_from_slice(&build_mgmt_key_kde(9, 5, &ipn, &igtk));
    plain.extend_from_slice(&build_mgmt_key_kde(14, 6, &ipn, &bigtk));
    while !plain.len().is_multiple_of(8) {
        plain.push(0);
    }
    let wrapped = aes_key_wrap(&kek, &plain).unwrap();
    let key_info = 0x0100 | 0x0080 | 0x0200 | 0x1000;
    let mut g1 = Ieee80211EapolKeyFrame::build(
        key_info, 16, 5, &[0u8; 32], &[0u8; 16], &[0u8; 8], &[0u8; 8],
        &[0u8; 16], &wrapped,
    );
    let g1_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&g1))
            .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut g1, &g1_mic);
    let parsed = Ieee80211EapolKeyFrame::parse(&g1).unwrap();

    let (_, kdes) = state.process_group_rekey(&parsed).unwrap();
    assert_eq!(kdes.igtk.as_ref().unwrap().key, igtk.to_vec());
    assert_eq!(kdes.igtk.as_ref().unwrap().key_index, 5);
    assert_eq!(kdes.bigtk.as_ref().unwrap().key, bigtk.to_vec());
    assert_eq!(kdes.bigtk.as_ref().unwrap().key_index, 6);
}

#[test]
fn test_update_replay_counter_from_driver() {
    let pmk = [0x11u8; 32];
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );
    state.anonce = Some([0x05u8; 32]);
    state.ptk = Some(state.derive_ptk());

    let counter = [0, 0, 0, 0, 0, 0, 0x12, 0x34];
    state.update_replay_counter(counter);
    assert_eq!(state.replay_counter_bytes(), counter);
}

#[test]
fn test_ft_state_with_precomputed_ptk_processes_group_rekey() {
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];
    let mut state = WifiFourWayState::new_ft(
        WifiPmkR1 {
            key: [0x11u8; 32],
            name: [0x22u8; 16],
        },
        WifiMicAlg::AesCmac,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );
    state.set_ptk([0x33u8; 48]);
    let kck = state.kck().unwrap();
    let kek = state.kek().unwrap();

    let new_gtk = [0x99u8; 16];
    let mut kde = vec![
        0xDD,
        (6 + new_gtk.len()) as u8,
        0x00,
        0x0F,
        0xAC,
        0x01,
        0x02,
        0x00,
    ];
    kde.extend_from_slice(&new_gtk);
    let wrapped = aes_key_wrap(&kek, &kde).unwrap();
    let key_info = 0x0100 | 0x0080 | 0x0200 | 0x1000;
    let mut g1 = Ieee80211EapolKeyFrame::build(
        key_info, 16, 7, &[0u8; 32], &[0u8; 16], &[0u8; 8], &[0u8; 8],
        &[0u8; 16], &wrapped,
    );
    let g1_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&g1))
            .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut g1, &g1_mic);

    let parsed = Ieee80211EapolKeyFrame::parse(&g1).unwrap();
    let (msg2, _kdes) = state.process_group_rekey(&parsed).unwrap();

    assert_eq!(state.gtk(), Some(new_gtk.as_slice()));
    assert_eq!(state.gtk_index(), 2);
    let m2 = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
    assert!(m2.has_mic() && m2.is_secure() && !m2.is_pairwise());
}

// --- tests ---

/// Build an IGTK or BIGTK KDE: OUI 00-0F-AC, type 9 / 10, KeyID (2 LE),
/// IPN (6), key (16).
fn build_mgmt_key_kde(
    kde_type: u8,
    key_id: u16,
    ipn: &[u8; 6],
    key: &[u8; 16],
) -> Vec<u8> {
    let mut kde = vec![0xDD, 4 + 2 + 6 + 16, 0x00, 0x0F, 0xAC, kde_type];
    kde.extend_from_slice(&key_id.to_le_bytes());
    kde.extend_from_slice(ipn);
    kde.extend_from_slice(key);
    kde
}

/// Run Message 1 then a wrapped Message 3 against `state`, returning the
/// parsed Message 4 and the Message 3 KDEs.
fn run_msg1_msg3(
    state: &mut WifiFourWayState,
    key_data_plain: &[u8],
) -> Result<(Vec<u8>, Ieee80211KeyDataKdes), WifiError> {
    let msg1 = Ieee80211EapolKeyFrame::build(
        0x0080 | 0x0008, // ack + pairwise
        16,
        1,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        b"",
    );
    let msg1 = Ieee80211EapolKeyFrame::parse(&msg1).unwrap();
    state.process_message_1(
        &msg1.key_nonce,
        msg1.replay_counter,
        msg1.desc_version(),
    )?;

    let kck = state.kck().unwrap();
    let kek = state.kek().unwrap();
    // RFC 3394 wraps multiples of 64 bits (at least two blocks); real
    // EAPOL-Key senders zero-pad the key data accordingly.
    let mut padded = key_data_plain.to_vec();
    while padded.len() < 16 || !padded.len().is_multiple_of(8) {
        padded.push(0);
    }
    let wrapped = aes_key_wrap(&kek, &padded)?;
    let key_info = 0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x1000;
    let mut msg3 = Ieee80211EapolKeyFrame::build(
        key_info,
        16,
        2,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        &wrapped,
    );
    let msg3_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3))
            .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut msg3, &msg3_mic);

    let parsed = Ieee80211EapolKeyFrame::parse(&msg3).unwrap();
    Ok(state.process_message_3(&parsed)?)
}

#[test]
fn test_msg3_igtk_kde_and_rsne_check() {
    let pmk = [0x01u8; 32];
    let ap_rsne = vec![0x30, 0x02, 0x01, 0x00];
    let ap_rsnxe = vec![0xF4, 0x01, 0x20];
    let igtk = [0x88u8; 16];
    let ipn = [9, 8, 7, 6, 5, 4];

    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        ap_rsne.clone(),
        ap_rsne.clone(),
        ap_rsnxe.clone(),
    );

    let mut key_data = ap_rsne.clone();
    key_data.extend_from_slice(ap_rsnxe.as_slice());
    key_data.extend_from_slice(&build_mgmt_key_kde(9, 5, &ipn, &igtk));

    let (msg4, kdes) = run_msg1_msg3(&mut state, &key_data).unwrap();
    assert_eq!(
        kdes.igtk
            .as_ref()
            .map(|k| (k.key_index, k.ipn, k.key.clone())),
        Some((5, ipn, igtk.to_vec()))
    );
    // Message 4: valid MIC, pairwise + secure.
    let m4 = Ieee80211EapolKeyFrame::parse(&msg4).unwrap();
    assert!(m4.has_mic() && m4.is_secure() && m4.is_pairwise());
    let kck = state.kck().unwrap();
    let m4_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg4))
            .unwrap();
    assert_eq!(m4.key_mic, m4_mic);
}

#[test]
fn test_msg3_rsne_downgrade_rejected() {
    let pmk = [0x01u8; 32];
    let ap_rsne = vec![0x30, 0x02, 0x01, 0x00];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        ap_rsne.clone(),
        ap_rsne,
        vec![],
    );
    // The attacker downgraded the RSNE in Message 3 (no MFP bits).
    let downgraded = vec![0x30, 0x02, 0x00, 0x00];
    let err = run_msg1_msg3(&mut state, &downgraded).unwrap_err();
    assert_eq!(err.kind, WifiErrorKind::HandshakeFailed);
    assert!(err.to_string().contains("RSNE downgrade"));
}

#[test]
fn test_msg3_rsnxe_downgrade_rejected() {
    let pmk = [0x01u8; 32];
    let ap_rsne = vec![0x30, 0x02, 0x01, 0x00];
    let ap_rsnxe = vec![0xF4, 0x01, 0x20];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        ap_rsne.clone(),
        ap_rsne.clone(),
        ap_rsnxe,
    );
    // Message 3 carries the beacon RSNE but drops the RSNXE.
    let err = run_msg1_msg3(&mut state, &ap_rsne).unwrap_err();
    assert_eq!(err.kind, WifiErrorKind::HandshakeFailed);
    assert!(err.to_string().contains("RSNXE downgrade"));
}

/// an AP-initiated PTK rekey arrives as a fresh Message 1
/// mid-connection; the supplicant must derive a fresh SNonce/PTK and
/// answer with a valid Message 2.
#[test]
fn test_ptk_rekey_fresh_snonce() {
    let pmk = [0x01u8; 32];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        vec![],
        vec![],
        vec![],
    );

    // Initial handshake Message 1.
    let msg2_1 = state.process_message_1(&[0x11u8; 32], 1, 0).unwrap();
    let ptk_1 = state.tptk.unwrap();

    // PTK rekey: new ANonce, new replay counter.
    let msg2_2 = state.process_message_1(&[0x22u8; 32], 2, 0).unwrap();
    let ptk_2 = state.tptk.unwrap();

    assert_ne!(ptk_1, ptk_2, "rekey must derive a fresh PTK");

    // Both Message 2 PDUs carry valid MICs and echo the AP's replay
    // counter.
    let kck = state.kck().unwrap();
    let m2 = Ieee80211EapolKeyFrame::parse(&msg2_2).unwrap();
    assert_eq!(m2.replay_counter, 2);
    let mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2_2))
            .unwrap();
    assert_eq!(m2.key_mic, mic);
    let m2_1 = Ieee80211EapolKeyFrame::parse(&msg2_1).unwrap();
    assert_eq!(m2_1.replay_counter, 1);
}

#[test]
fn test_unverified_msg1_does_not_replace_live_ptk() {
    let pmk = [0x01u8; 32];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        vec![],
        vec![],
        vec![],
    );

    let anonce = [0x11u8; 32];
    state.process_message_1(&anonce, 1, 0).unwrap();
    let valid = build_msg3(&state, 1, &anonce, false);
    state.process_message_3(&valid).unwrap();
    let live_ptk = state.ptk.unwrap();
    let live_tk = state.tk().unwrap();

    // An unauthenticated Message 1 must not touch the live keys.
    state.process_message_1(&[0x22u8; 32], 2, 0).unwrap();
    assert_eq!(state.ptk.unwrap(), live_ptk);
    assert_eq!(state.tk().unwrap(), live_tk);

    // A Message 3 with a bad MIC must not promote the staged PTK either.
    let bad = build_msg3(&state, 2, &[0x22u8; 32], true);
    assert!(state.process_message_3(&bad).is_err());
    assert_eq!(state.ptk.unwrap(), live_ptk);
    assert_eq!(state.tk().unwrap(), live_tk);

    // The authentic Message 3 finally promotes it.
    let good = build_msg3(&state, 2, &[0x22u8; 32], false);
    state.process_message_3(&good).unwrap();
    assert_ne!(state.ptk.unwrap(), live_ptk);
}

/// with OCV enabled, Message 2 carries our OCI KDE and
/// Message 3 is accepted only when the AP's OCI matches the BSS
/// frequency.
fn build_msg3(
    state: &WifiFourWayState,
    replay_counter: u64,
    nonce: &[u8; 32],
    corrupt_mic: bool,
) -> Ieee80211EapolKeyFrame {
    let key_info = 0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x1000;
    let mut msg3 = Ieee80211EapolKeyFrame::build(
        key_info,
        16,
        replay_counter,
        nonce,
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        b"",
    );
    let kck = state.kck().unwrap();
    let mut mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3))
            .unwrap();
    if corrupt_mic {
        mic[0] ^= 1;
    }
    Ieee80211EapolKeyFrame::set_mic(&mut msg3, &mic);
    Ieee80211EapolKeyFrame::parse(&msg3).unwrap()
}

#[test]
fn test_duplicate_msg1_reuses_snonce_and_msg2() {
    let pmk = [0x01u8; 32];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        vec![],
        vec![],
        vec![],
    );
    let first = state.process_message_1(&[0x11u8; 32], 1, 0).unwrap();
    let second = state.process_message_1(&[0x11u8; 32], 1, 0).unwrap();
    assert_eq!(first, second, "retransmitted Message 1 changed Message 2");

    let valid = build_msg3(&state, 1, &[0x11u8; 32], false);
    state.process_message_3(&valid).unwrap();
    let err = state.process_message_1(&[0x11u8; 32], 1, 0).unwrap_err();
    assert_eq!(err.kind, shuli_core::CoreErrorKind::HandshakeFailed);
}

#[test]
fn test_bad_msg3_mic_does_not_advance_replay_counter() {
    let pmk = [0x01u8; 32];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        vec![],
        vec![],
        vec![],
    );
    let anonce = [0x11u8; 32];
    state.process_message_1(&anonce, 1, 0).unwrap();

    let wrong_nonce = build_msg3(&state, 10, &[0x22u8; 32], false);
    let err = state.process_message_3(&wrong_nonce).unwrap_err();
    assert!(err.to_string().contains("Key Nonce"), "{err}");

    let bad_mic = build_msg3(&state, 10, &anonce, true);
    let err = state.process_message_3(&bad_mic).unwrap_err();
    assert!(err.to_string().contains("MIC mismatch"), "{err}");

    let valid = build_msg3(&state, 2, &anonce, false);
    state.process_message_3(&valid).unwrap();
    let err = state.process_message_3(&valid).unwrap_err();
    assert_eq!(err.kind, shuli_core::CoreErrorKind::HandshakeFailed);
}

#[test]
fn test_unencrypted_key_data_is_rejected() {
    let pmk = [0x01u8; 32];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        vec![],
        vec![],
        vec![],
    );
    let anonce = [0x11u8; 32];
    state.process_message_1(&anonce, 1, 0).unwrap();
    let kck = state.kck().unwrap();
    let gtk = [0x77u8; 16];
    let mut kde = vec![
        0xDD,
        (6 + gtk.len()) as u8,
        0x00,
        0x0F,
        0xAC,
        0x01,
        0x01,
        0x00,
    ];
    kde.extend_from_slice(&gtk);
    // No encrypted-key-data bit: Message 3 must be rejected. The Key MIC
    // Present bit is required so the parser can locate the Key Data field.
    let key_info = 0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200;
    let mut msg3 = Ieee80211EapolKeyFrame::build(
        key_info, 16, 2, &anonce, &[0u8; 16], &[0u8; 8], &[0u8; 8], &[0u8; 16],
        &kde,
    );
    let mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3))
            .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut msg3, &mic);
    let msg3 = Ieee80211EapolKeyFrame::parse(&msg3).unwrap();
    let err = state.process_message_3(&msg3).unwrap_err();
    assert!(err.to_string().contains("not encrypted"), "{err}");
}

#[test]
fn test_empty_msg3_key_data_cannot_bypass_ocv() {
    let pmk = [0x01u8; 32];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        vec![],
        vec![],
        vec![],
    );
    state.set_ocv(true, oci(81, 1), 2412);
    state.process_message_1(&[0x55u8; 32], 1, 0).unwrap();
    let msg3 = build_msg3(&state, 2, &[0x55u8; 32], false);
    let err = state.process_message_3(&msg3).unwrap_err();
    assert!(err.to_string().to_lowercase().contains("oci"), "{err}");
}

#[test]
fn test_bad_group_rekey_mic_does_not_advance_replay_counter() {
    let pmk = [0x11u8; 32];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        [0x03u8; 6],
        [0x04u8; 6],
        vec![],
        vec![],
        vec![],
    );
    state.anonce = Some([0x05u8; 32]);
    state.ptk = Some(state.derive_ptk());
    let kck = state.kck().unwrap();
    let kek = state.kek().unwrap();
    let new_gtk = [0x99u8; 16];
    let mut kde = vec![
        0xDD,
        (6 + new_gtk.len()) as u8,
        0x00,
        0x0F,
        0xAC,
        0x01,
        0x02,
        0x00,
    ];
    kde.extend_from_slice(&new_gtk);
    let wrapped = aes_key_wrap(&kek, &kde).unwrap();
    let key_info = 0x0100 | 0x0080 | 0x0200 | 0x1000;
    let build = |counter: u64, corrupt_mic: bool| {
        let mut g1 = Ieee80211EapolKeyFrame::build(
            key_info, 16, counter, &[0u8; 32], &[0u8; 16], &[0u8; 8],
            &[0u8; 8], &[0u8; 16], &wrapped,
        );
        let mut mic =
            aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&g1))
                .unwrap();
        if corrupt_mic {
            mic[0] ^= 1;
        }
        Ieee80211EapolKeyFrame::set_mic(&mut g1, &mic);
        Ieee80211EapolKeyFrame::parse(&g1).unwrap()
    };

    let bad = build(10, true);
    let err = state.process_group_rekey(&bad).unwrap_err();
    assert!(err.to_string().contains("MIC mismatch"), "{err}");
    let valid = build(2, true);
    assert!(state.process_group_rekey(&valid).is_err());
    let valid = build(2, false);
    state.process_group_rekey(&valid).unwrap();
}

#[test]
fn test_ocv_oci_in_msg2_and_msg3_verification() {
    let pmk = [0x01u8; 32];
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );
    state.set_ocv(true, oci(81, 1), 2412);

    let msg1 = Ieee80211EapolKeyFrame::build(
        0x0080 | 0x0008,
        16,
        1,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        b"",
    );
    let parsed1 = Ieee80211EapolKeyFrame::parse(&msg1).unwrap();
    let msg2 = state
        .process_message_1(
            &parsed1.key_nonce,
            parsed1.replay_counter,
            parsed1.desc_version(),
        )
        .unwrap();
    let m2 = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
    assert_eq!(
        parse_oci_kde(&m2.key_data),
        Some(oci(81, 1)),
        "Message 2 must carry the STA OCI KDE"
    );

    // Message 3 with a matching OCI: accepted.
    let kck = state.kck().unwrap();
    let kek = state.kek().unwrap();
    let mut key_data = build_oci_kde(oci(81, 1));
    while key_data.len() < 16 || !key_data.len().is_multiple_of(8) {
        key_data.push(0);
    }
    let wrapped = aes_key_wrap(&kek, &key_data).unwrap();
    let msg3_key_info = 0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x1000;
    let mut msg3 = Ieee80211EapolKeyFrame::build(
        msg3_key_info,
        16,
        2,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        &wrapped,
    );
    let msg3_mic =
        aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3))
            .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut msg3, &msg3_mic);
    let parsed3 = Ieee80211EapolKeyFrame::parse(&msg3).unwrap();
    state.process_message_3(&parsed3).unwrap();

    // Message 3 without an OCI KDE: rejected under OCV.
    let mut state2 = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::AesCmac,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );
    state2.set_ocv(true, oci(81, 1), 2412);
    let msg1 = Ieee80211EapolKeyFrame::build(
        0x0080 | 0x0008,
        16,
        1,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        b"",
    );
    let parsed1 = Ieee80211EapolKeyFrame::parse(&msg1).unwrap();
    state2
        .process_message_1(
            &parsed1.key_nonce,
            parsed1.replay_counter,
            parsed1.desc_version(),
        )
        .unwrap();
    let kck2 = state2.kck().unwrap();
    let kek2 = state2.kek().unwrap();
    let mut empty = Vec::new();
    while empty.len() < 16 || !empty.len().is_multiple_of(8) {
        empty.push(0);
    }
    let wrapped = aes_key_wrap(&kek2, &empty).unwrap();
    let mut msg3 = Ieee80211EapolKeyFrame::build(
        msg3_key_info,
        16,
        2,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        &wrapped,
    );
    let msg3_mic =
        aes_cmac(&kck2, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3))
            .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut msg3, &msg3_mic);
    let parsed3 = Ieee80211EapolKeyFrame::parse(&msg3).unwrap();
    let err = state2.process_message_3(&parsed3).unwrap_err();
    assert_eq!(err.kind, shuli_core::CoreErrorKind::HandshakeFailed);
    assert!(
        err.to_string().contains("no OCI"),
        "unexpected error: {err}"
    );
}

/// with Extended Key ID enabled, Message 3 must carry a
/// valid Key ID KDE (0/1); the active key id is recorded and invalid
/// values fail the handshake.
#[test]
fn test_extended_key_id_handshake() {
    let pmk = [0x01u8; 32];
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];

    let run = |key_data: Vec<u8>| -> Result<
        (WifiFourWayState, Ieee80211KeyDataKdes),
        WifiError,
    > {
        let mut state = WifiFourWayState::new_with_ap_ies(
            &pmk,
            WifiMicAlg::AesCmac,
            sta,
            ap,
            vec![],
            vec![],
            vec![],
        );
        state.set_ext_key_id(true);
        let msg1 = Ieee80211EapolKeyFrame::build(
            0x0080 | 0x0008,
            16,
            1,
            &[0x55u8; 32],
            &[0u8; 16],
            &[0u8; 8],
            &[0u8; 8],
            &[0u8; 16],
            b"",
        );
        let parsed1 = Ieee80211EapolKeyFrame::parse(&msg1).unwrap();
        state
            .process_message_1(
                &parsed1.key_nonce,
                parsed1.replay_counter,
                parsed1.desc_version(),
            )
            .unwrap();
        let kck = state.kck().unwrap();
        let kek = state.kek().unwrap();
        let mut padded = key_data;
        while padded.len() < 16 || !padded.len().is_multiple_of(8) {
            padded.push(0);
        }
        let wrapped = aes_key_wrap(&kek, &padded).unwrap();
        let msg3_key_info = 0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x1000;
        let mut msg3 = Ieee80211EapolKeyFrame::build(
            msg3_key_info,
            16,
            2,
            &[0x55u8; 32],
            &[0u8; 16],
            &[0u8; 8],
            &[0u8; 8],
            &[0u8; 16],
            &wrapped,
        );
        let msg3_mic =
            aes_cmac(&kck, &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3))
                .unwrap();
        Ieee80211EapolKeyFrame::set_mic(&mut msg3, &msg3_mic);
        let parsed3 = Ieee80211EapolKeyFrame::parse(&msg3).unwrap();
        let (_, kdes) = state.process_message_3(&parsed3)?;
        Ok((state, kdes))
    };

    // Valid Key ID 1: accepted and recorded.
    let key_data = vec![0xDD, 6, 0x00, 0x0F, 0xAC, 10, 1, 0];
    let (state, _kdes) = run(key_data).unwrap();
    assert_eq!(state.key_id(), Some(1));

    // Invalid Key ID 2: rejected.
    let key_data = vec![0xDD, 6, 0x00, 0x0F, 0xAC, 10, 2, 0];
    let err = run(key_data).unwrap_err();
    assert_eq!(err.kind, WifiErrorKind::HandshakeFailed);
    assert!(err.to_string().contains("invalid Extended Key ID"));

    // Missing Key ID KDE: rejected under Extended Key ID.
    let err = run(Vec::new()).unwrap_err();
    assert_eq!(err.kind, WifiErrorKind::HandshakeFailed);
    assert!(err.to_string().contains("without a Key ID KDE"));
}

/// SAE-EXT-KEY (AKM 24) uses the AKM-defined 4-way
/// hierarchy - KDF-Hash-Length PTK with HMAC-SHA256 MIC and Key
/// Descriptor Version 0.
#[test]
fn test_sae_ext_key_handshake() {
    let pmk = [0x01u8; 32];
    let sta = [0x03u8; 6];
    let ap = [0x04u8; 6];
    let mut state = WifiFourWayState::new_with_ap_ies(
        &pmk,
        WifiMicAlg::HmacSha256,
        sta,
        ap,
        vec![],
        vec![],
        vec![],
    );

    let msg1 = Ieee80211EapolKeyFrame::build(
        0x0080 | 0x0008, // ack + pairwise, KDV 0 (AKM-defined)
        16,
        1,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        b"",
    );
    let parsed1 = Ieee80211EapolKeyFrame::parse(&msg1).unwrap();
    let msg2 = state
        .process_message_1(
            &parsed1.key_nonce,
            parsed1.replay_counter,
            parsed1.desc_version(),
        )
        .unwrap();
    let m2 = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
    assert_eq!(m2.desc_version(), 0);
    let kck = state.kck().unwrap();
    let mic = hmac_sha256_mic(
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2),
    );
    assert_eq!(m2.key_mic, mic);

    // Message 3 with HMAC-SHA256 MIC.
    let mut empty = Vec::new();
    while empty.len() < 16 || !empty.len().is_multiple_of(8) {
        empty.push(0);
    }
    let kek = state.kek().unwrap();
    let wrapped = aes_key_wrap(&kek, &empty).unwrap();
    let msg3_key_info = 0x0008 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x1000;
    let mut msg3 = Ieee80211EapolKeyFrame::build(
        msg3_key_info,
        16,
        2,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        &wrapped,
    );
    let msg3_mic = hmac_sha256_mic(
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg3),
    );
    Ieee80211EapolKeyFrame::set_mic(&mut msg3, &msg3_mic);
    let parsed3 = Ieee80211EapolKeyFrame::parse(&msg3).unwrap();
    state.process_message_3(&parsed3).unwrap();
}

/// EAPOL-Key frames with the Request bit set are dropped by
/// supplicants; shuli must recognise them so the client can drop them
/// before any handshake processing.
#[test]
fn test_request_bit_detection() {
    let key_info = 0x0800 | 0x0080; // request + ack
    let pdu = Ieee80211EapolKeyFrame::build(
        key_info, 16, 1, &[0u8; 32], &[0u8; 16], &[0u8; 8], &[0u8; 8],
        &[0u8; 16], b"",
    );
    let parsed = Ieee80211EapolKeyFrame::parse(&pdu).unwrap();
    assert!(parsed.is_request());
    assert!(parsed.fmt_key_info().contains("request"));
}
