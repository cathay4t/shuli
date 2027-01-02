// SPDX-License-Identifier: Apache-2.0

use netlink_packet_core::{Emitable, Parseable};
use shuli_core::{
    EapolKeyFrameExt, aes_key_unwrap, mdie, parse_key_data_kdes, parse_oci_kde,
};

use super::*;
use crate::config::{ApBssConfig, ApSecurityConfig};

fn frame_pdu(frame: &Ieee80211EapolKeyFrame) -> Vec<u8> {
    let mut pdu = Vec::new();
    frame.emit(&mut pdu).expect("emit EAPOL-Key frame");
    pdu
}

fn setup() -> (PskAuth, Vec<u8>) {
    let mut bss = ApBssConfig::new("Test-GTK-Rekey");
    bss.security = ApSecurityConfig {
        mode: ApSecurityMode::Wpa2PskSha256,
        passphrase: Some("12345678".to_string()),
        pmf: crate::config::ApPmf::Optional,
        ..Default::default()
    };
    let mut group = GroupKeys::new(&bss.security);
    group.gtk = vec![0x11; 16];
    group.gtk_index = 1;
    group.igtk = vec![0x22; 16];
    group.igtk_index = 4;
    let auth = PskAuth::from_bss(&bss, group).unwrap();
    let mut ptk = vec![0u8; KCK_LEN + KEK_LEN + 16];
    ptk[..KCK_LEN].fill(0x33);
    ptk[KCK_LEN..KCK_LEN + KEK_LEN].fill(0x44);
    ptk[KCK_LEN + KEK_LEN..].fill(0x55);
    (auth, ptk)
}

#[test]
fn ft_key_data_includes_the_mobility_domain() {
    let (mut auth, _) = setup();
    auth.ft_mdie = mdie([0xa1, 0xb2], 1);
    auth.ft_ftie = vec![0x37, 0x02, 0xaa, 0xbb];
    let key_data = build_key_data(&auth, false);
    assert!(
        key_data
            .windows(5)
            .any(|window| window == [0x36, 0x03, 0xa1, 0xb2, 0x01]),
        "FT MDIE missing from EAPOL key data: {key_data:02x?}"
    );
    assert!(
        key_data
            .windows(4)
            .any(|window| window == [0x37, 0x02, 0xaa, 0xbb]),
        "FT FTIE missing from EAPOL key data: {key_data:02x?}"
    );
}

fn handshake(auth: &PskAuth) -> (StaHandshake, [u8; 6], [u8; 6]) {
    let bssid = [0x02, 0, 0, 0, 1, 0];
    let sta = [0x02, 0, 0, 0, 0, 1];
    let handshake = StaHandshake::new(auth, bssid, sta).unwrap();
    (handshake, bssid, sta)
}

fn signed_msg2(
    auth: &PskAuth,
    state: &StaHandshake,
    bssid: [u8; 6],
    sta: [u8; 6],
    snonce: [u8; 32],
    replay: u64,
    desc_version: u16,
) -> Ieee80211EapolKeyFrame {
    let ptk = derive_ptk(
        &auth.pmk,
        auth.ft_pmk_r1.as_ref(),
        bssid,
        sta,
        &state.anonce,
        &snonce,
        auth.mic_alg,
        auth.pairwise_key_len as usize,
    );
    let mut pdu = Ieee80211EapolKeyFrame::build_message_2(
        &snonce,
        replay,
        &auth.rsne,
        desc_version,
    );
    let (kck, _) = ptk_parts(&ptk).unwrap();
    let mic = compute_mic(
        auth.mic_alg,
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&pdu),
    )
    .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut pdu, &mic);
    Ieee80211EapolKeyFrame::parse(&pdu).unwrap()
}

fn signed_msg4(
    auth: &PskAuth,
    state: &StaHandshake,
    snonce: [u8; 32],
    replay: u64,
) -> Ieee80211EapolKeyFrame {
    let mut pdu = Ieee80211EapolKeyFrame::build_message_4(
        &snonce,
        replay,
        auth.desc_version,
    );
    let kck = state.kck().expect("PTK derived");
    let mic = compute_mic(
        auth.mic_alg,
        kck.try_into().unwrap(),
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&pdu),
    )
    .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut pdu, &mic);
    Ieee80211EapolKeyFrame::parse(&pdu).unwrap()
}

#[test]
fn group_rekey_encrypts_rotated_keys_and_validates_message_2() {
    let (mut auth, ptk) = setup();
    auth.group = auth.group.rotate(&ApSecurityConfig {
        group_mgmt_cipher: ApCipher::BipCmac128,
        ..Default::default()
    });
    let msg1 = build_group_msg1(&auth, &ptk, 7).unwrap();
    let parsed = Ieee80211EapolKeyFrame::parse(&msg1).unwrap();
    assert!(!parsed.is_pairwise());
    assert!(parsed.has_ack());
    assert!(parsed.has_mic());
    assert!(parsed.is_secure());
    assert!(parsed.is_encrypted_data());
    assert_eq!(parsed.replay_counter, 7);

    let mut kek = [0u8; KEK_LEN];
    kek.copy_from_slice(&ptk[KCK_LEN..KCK_LEN + KEK_LEN]);
    let plain = aes_key_unwrap(&kek, &parsed.key_data).unwrap();
    let kdes = parse_key_data_kdes(&plain);
    assert_eq!(kdes.gtk, Some((2, auth.group.gtk.clone())));
    assert_eq!(kdes.igtk.as_ref().map(|key| key.key_index), Some(5));

    let mut msg2 = Ieee80211EapolKeyFrame::build_group_message_2(7, &[], 3);
    let (kck, _) = ptk_parts(&ptk).unwrap();
    let mic = compute_mic(
        auth.mic_alg,
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2),
    )
    .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut msg2, &mic);
    let parsed = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
    process_group_msg2(&auth, &ptk, 7, &parsed).unwrap();
}

#[test]
fn per_station_psk_file_prefers_station_and_falls_back_to_wildcard() {
    let path = std::env::temp_dir().join(format!(
        "shuli-psk-file-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    std::fs::write(
        &path,
        "# station-specific
02:00:00:00:00:09 12345678
00:00:00:00:00:00 \
         000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f
",
    )
    .unwrap();
    let file = PskFile::load(&path, "Test-PSK-File").unwrap();
    let station = [0x02, 0, 0, 0, 0, 9];
    assert_eq!(
        file.lookup(station),
        Some(pbkdf2_pmk("12345678", "Test-PSK-File"))
    );
    assert_eq!(
        file.lookup([0x02, 0, 0, 0, 0, 10]),
        Some([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
            0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
            0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ])
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn per_station_psk_file_rejects_attributes_and_duplicates() {
    let path = std::env::temp_dir()
        .join(format!("shuli-invalid-psk-file-{}", std::process::id()));
    std::fs::write(&path, "vlanid=7 02:00:00:00:00:09 12345678\n").unwrap();
    assert!(PskFile::load(&path, "Test").is_err());
    std::fs::write(
        &path,
        "02:00:00:00:00:09 12345678\n02:00:00:00:00:09 87654321\n",
    )
    .unwrap();
    assert!(PskFile::load(&path, "Test").is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn eapol_key_data_padding_matches_hostapd() {
    let padded = pad_key_data(vec![0u8; 5]);
    assert_eq!(padded.len(), 8);
    assert_eq!(&padded[5..], &[0xdd, 0, 0]);

    let exact = pad_key_data(vec![0u8; 8]);
    assert_eq!(exact, vec![0u8; 8]);
}

#[test]
fn pairwise_messages_advertise_the_ccmp_key_length() {
    let mut bss = ApBssConfig::new("Test-Key-Length");
    bss.security = ApSecurityConfig {
        mode: ApSecurityMode::Wpa2Psk,
        passphrase: Some("12345678".to_string()),
        ..Default::default()
    };
    let group = GroupKeys::new(&bss.security);
    let auth = PskAuth::from_bss(&bss, group).unwrap();
    assert_eq!(auth.pairwise_key_len, 16);

    let mut state =
        StaHandshake::new(&auth, [0x02, 0, 0, 0, 1, 0], [0x02, 0, 0, 0, 0, 0])
            .unwrap();
    assert_eq!(u16::from_be_bytes([state.msg1[7], state.msg1[8]]), 16);

    let snonce = [0x55u8; 32];
    let ptk = derive_ptk(
        &auth.pmk,
        None,
        [0x02, 0, 0, 0, 1, 0],
        [0x02, 0, 0, 0, 0, 0],
        &state.anonce,
        &snonce,
        auth.mic_alg,
        auth.pairwise_key_len as usize,
    );
    let mut msg2 = Ieee80211EapolKeyFrame::build_message_2(
        &snonce,
        state.replay,
        &auth.rsne,
        auth.desc_version,
    );
    let mut kck = [0u8; KCK_LEN];
    kck.copy_from_slice(&ptk[..KCK_LEN]);
    let mic = compute_mic(
        auth.mic_alg,
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&msg2),
    )
    .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut msg2, &mic);
    let msg2 = Ieee80211EapolKeyFrame::parse(&msg2).unwrap();
    let msg3 = process_msg2(
        &auth,
        &mut state,
        [0x02, 0, 0, 0, 1, 0],
        [0x02, 0, 0, 0, 0, 0],
        &msg2,
    )
    .unwrap();
    assert_eq!(u16::from_be_bytes([msg3[7], msg3[8]]), 16);
}

#[test]
fn key_frame_parser_rejects_bad_eapol_framing() {
    let (auth, _) = setup();
    let (state, bssid, sta) = handshake(&auth);
    let frame = signed_msg2(
        &auth,
        &state,
        bssid,
        sta,
        [0x55; 32],
        state.replay,
        auth.desc_version,
    );
    let raw = frame_pdu(&frame);
    assert!(parse_key_frame(&raw).is_some());

    let mut truncated = raw.clone();
    truncated.pop();
    assert!(parse_key_frame(&truncated).is_none());

    let eap = shuli_core::EapolEapFrame::build(&[2, 1, 0, 5, 1]);
    assert!(parse_key_frame(&eap).is_none());

    let mut bad_version = raw.clone();
    bad_version[0] = 9;
    assert!(parse_key_frame(&bad_version).is_none());
}

#[test]
fn message_2_rejects_invalid_key_info_descriptor_and_replay() {
    let (auth, _) = setup();
    let (mut state, bssid, sta) = handshake(&auth);
    let snonce = [0x55; 32];

    let invalid_info =
        Ieee80211EapolKeyFrame::parse(&Ieee80211EapolKeyFrame::build(
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | auth.desc_version,
            0,
            state.replay,
            &snonce,
            &[0u8; 16],
            &[0u8; 8],
            &[0u8; 8],
            &[0u8; 16],
            &[],
        ))
        .unwrap();
    assert!(
        process_msg2(&auth, &mut state, bssid, sta, &invalid_info).is_err()
    );

    let wrong_descriptor = signed_msg2(
        &auth,
        &state,
        bssid,
        sta,
        snonce,
        state.replay,
        auth.desc_version + 1,
    );
    assert!(
        process_msg2(&auth, &mut state, bssid, sta, &wrong_descriptor).is_err()
    );

    let wrong_replay = signed_msg2(
        &auth,
        &state,
        bssid,
        sta,
        snonce,
        state.replay + 1,
        auth.desc_version,
    );
    assert!(
        process_msg2(&auth, &mut state, bssid, sta, &wrong_replay).is_err()
    );
    assert_eq!(state.snonce, None);
    assert!(state.ptk.is_none());
}

#[test]
fn message_2_mic_failure_leaves_handshake_state_unchanged() {
    let (auth, _) = setup();
    let (mut state, bssid, sta) = handshake(&auth);
    let mut frame = signed_msg2(
        &auth,
        &state,
        bssid,
        sta,
        [0x55; 32],
        state.replay,
        auth.desc_version,
    );
    frame.key_mic[0] ^= 0xff;
    let err = process_msg2(&auth, &mut state, bssid, sta, &frame).unwrap_err();
    assert!(err.msg.contains("MIC mismatch"));
    assert_eq!(state.snonce, None);
    assert!(state.ptk.is_none());
    assert!(state.msg3.is_none());
}

#[test]
fn duplicate_message_2_replays_the_cached_message_3() {
    let (auth, _) = setup();
    let (mut state, bssid, sta) = handshake(&auth);
    let frame = signed_msg2(
        &auth,
        &state,
        bssid,
        sta,
        [0x55; 32],
        state.replay,
        auth.desc_version,
    );
    let msg3 = process_msg2(&auth, &mut state, bssid, sta, &frame).unwrap();
    let replay = state.replay;
    let duplicate =
        process_msg2(&auth, &mut state, bssid, sta, &frame).unwrap();
    assert_eq!(duplicate, msg3);
    assert_eq!(state.replay, replay);
}

#[test]
fn message_4_rejects_replay_and_mic_failures_and_is_idempotent() {
    let (auth, _) = setup();
    let (mut state, bssid, sta) = handshake(&auth);
    let snonce = [0x55; 32];
    let msg2 = signed_msg2(
        &auth,
        &state,
        bssid,
        sta,
        snonce,
        state.replay,
        auth.desc_version,
    );
    process_msg2(&auth, &mut state, bssid, sta, &msg2).unwrap();

    let wrong_replay = signed_msg4(&auth, &state, snonce, state.replay + 1);
    assert!(process_msg4(&auth, &mut state, &wrong_replay).is_err());
    assert!(!state.authorized);

    let mut bad_mic = signed_msg4(&auth, &state, snonce, state.replay);
    bad_mic.key_mic[0] ^= 0xff;
    assert!(process_msg4(&auth, &mut state, &bad_mic).is_err());
    assert!(!state.authorized);

    let msg4 = signed_msg4(&auth, &state, snonce, state.replay);
    assert!(process_msg4(&auth, &mut state, &msg4).unwrap());
    assert!(!process_msg4(&auth, &mut state, &msg4).unwrap());
}

#[test]
fn group_message_2_rejects_replay_and_mic_failures() {
    let (auth, ptk) = setup();
    let mut pdu = Ieee80211EapolKeyFrame::build_group_message_2(
        7,
        &[],
        auth.desc_version,
    );
    let (kck, _) = ptk_parts(&ptk).unwrap();
    let mic = compute_mic(
        auth.mic_alg,
        &kck,
        &Ieee80211EapolKeyFrame::pdu_with_zeroed_mic(&pdu),
    )
    .unwrap();
    Ieee80211EapolKeyFrame::set_mic(&mut pdu, &mic);
    let frame = Ieee80211EapolKeyFrame::parse(&pdu).unwrap();
    assert!(process_group_msg2(&auth, &ptk, 7, &frame).is_ok());
    assert!(process_group_msg2(&auth, &ptk, 8, &frame).is_err());

    let mut bad_mic = frame.clone();
    bad_mic.key_mic[0] ^= 0xff;
    assert!(process_group_msg2(&auth, &ptk, 7, &bad_mic).is_err());
}

#[test]
fn group_message_1_rejects_a_truncated_ptk() {
    let (auth, _) = setup();
    let err = build_group_msg1(&auth, &[0u8; 16], 3).unwrap_err();
    assert!(err.msg.contains("PTK is too short"));
}

#[test]
fn cipher_suites_use_the_ieee_key_lengths() {
    for (cipher, len) in [
        (ApCipher::Ccmp128, 16),
        (ApCipher::Gcmp128, 16),
        (ApCipher::BipCmac128, 16),
        (ApCipher::BipGmac128, 16),
        (ApCipher::Tkip, 32),
        (ApCipher::Ccmp256, 32),
        (ApCipher::Gcmp256, 32),
        (ApCipher::BipCmac256, 32),
        (ApCipher::BipGmac256, 32),
    ] {
        assert_eq!(cipher.key_len(), len, "{cipher:?}");
    }

    let mut bss = ApBssConfig::new("Test-256");
    bss.security = ApSecurityConfig {
        mode: ApSecurityMode::Wpa2Psk,
        passphrase: Some("12345678".to_string()),
        pmf: crate::config::ApPmf::Optional,
        pairwise_cipher: ApCipher::Ccmp256,
        group_cipher: ApCipher::Gcmp256,
        group_mgmt_cipher: ApCipher::BipGmac256,
        ..Default::default()
    };
    let group = GroupKeys::new(&bss.security);
    assert_eq!(group.gtk.len(), 32);
    assert_eq!(group.igtk.len(), 32);
    assert_eq!(group.bigtk.len(), 32);
    let auth = PskAuth::from_bss(&bss, group).unwrap();
    assert_eq!(auth.pairwise_key_len, 32);
    let state =
        StaHandshake::new(&auth, [0x02, 0, 0, 0, 1, 0], [0x02, 0, 0, 0, 0, 1])
            .unwrap();
    assert_eq!(u16::from_be_bytes([state.msg1[7], state.msg1[8]]), 32);
}

#[test]
fn beacon_protection_key_data_contains_the_bigtk() {
    let mut bss = ApBssConfig::new("Test-BIGTK");
    bss.security = ApSecurityConfig {
        mode: ApSecurityMode::Wpa2Psk,
        passphrase: Some("12345678".to_string()),
        pmf: crate::config::ApPmf::Optional,
        beacon_prot: true,
        ..Default::default()
    };
    let group = GroupKeys::new(&bss.security);
    let auth = PskAuth::from_bss(&bss, group).unwrap();
    let key_data = build_key_data(&auth, true);
    let kdes = parse_key_data_kdes(&key_data);
    let bigtk = kdes.bigtk.expect("BIGTK KDE");
    assert_eq!(bigtk.key_index, 6);
    assert_eq!(bigtk.key, auth.group.bigtk);
    assert_eq!(kdes.igtk.expect("IGTK KDE").key, auth.group.igtk);

    let no_igtk = build_key_data(&auth, false);
    assert!(parse_key_data_kdes(&no_igtk).bigtk.is_none());
}

#[test]
fn ocv_adds_an_oci_kde_and_rejects_message_2_without_one() {
    let (mut auth, _) = setup();
    auth.configure_peer(true, true, 2412);
    let key_data = build_key_data(&auth, true);
    let oci = parse_oci_kde(&key_data).expect("OCI KDE");
    assert_eq!(oci.channel, 1);

    let (mut state, bssid, sta) = handshake(&auth);
    let msg2 = signed_msg2(
        &auth,
        &state,
        bssid,
        sta,
        [0x55; 32],
        state.replay,
        auth.desc_version,
    );
    let err = process_msg2(&auth, &mut state, bssid, sta, &msg2).unwrap_err();
    assert!(err.to_string().contains("OCI"), "{err}");
}

#[test]
fn pairwise_256_cipher_derives_and_delivers_a_256_bit_tk() {
    let mut bss = ApBssConfig::new("Test-CCMP-256");
    bss.security = ApSecurityConfig {
        mode: ApSecurityMode::Wpa2PskSha256,
        passphrase: Some("12345678".to_string()),
        pmf: crate::config::ApPmf::Optional,
        pairwise_cipher: ApCipher::Ccmp256,
        group_cipher: ApCipher::Ccmp256,
        group_mgmt_cipher: ApCipher::BipCmac256,
        ..Default::default()
    };
    let group = GroupKeys::new(&bss.security);
    let auth = PskAuth::from_bss(&bss, group).unwrap();
    let (mut state, bssid, sta) = handshake(&auth);
    let msg2 = signed_msg2(
        &auth,
        &state,
        bssid,
        sta,
        [0x55; 32],
        state.replay,
        auth.desc_version,
    );
    let msg3 = process_msg2(&auth, &mut state, bssid, sta, &msg2).unwrap();
    let tk = state.tk().expect("TK");
    assert_eq!(tk.len(), 32);
    let ptk = state.ptk.as_ref().unwrap();
    assert_eq!(ptk.len(), 64);
    let kek: [u8; KEK_LEN] =
        ptk[KCK_LEN..KCK_LEN + KEK_LEN].try_into().unwrap();
    let frame = parse_key_frame(&msg3).unwrap();
    let plain = aes_key_unwrap(&kek, &frame.key_data).unwrap();
    let kdes = parse_key_data_kdes(&plain);
    let (_, gtk) = kdes.gtk.expect("GTK");
    assert_eq!(gtk.len(), 32);
    assert_eq!(kdes.igtk.expect("IGTK").key.len(), 32);
}

#[test]
fn peer_configuration_without_an_oci_mapping_falls_back_to_no_ocv() {
    let (mut auth, _) = setup();
    auth.configure_peer(true, true, 6000);
    assert!(!auth.ocv);
    assert!(auth.oci.is_none());
}

#[test]
fn cached_pmk_and_ft_constructors_keep_the_configured_security() {
    let mut bss = ApBssConfig::new("Cached");
    bss.security = ApSecurityConfig {
        mode: ApSecurityMode::Wpa2Psk,
        passphrase: Some("12345678".to_string()),
        pmf: crate::config::ApPmf::Optional,
        beacon_prot: true,
        pairwise_cipher: ApCipher::Ccmp256,
        ..Default::default()
    };
    let group = GroupKeys::new(&bss.security);
    let cached = PskAuth::from_pmk(&bss, [0x11; 32], &group).expect("PSK auth");
    assert_eq!(cached.pmk, [0x11; 32]);
    assert_eq!(cached.desc_version, 2);
    assert_eq!(cached.pairwise_key_len, 32);
    assert!(cached.beacon_prot);

    bss.security.mode = ApSecurityMode::Wpa2Eap;
    assert!(PskAuth::from_pmk(&bss, [0x11; 32], &group).is_none());

    bss.security.mode = ApSecurityMode::FtSae;
    let pmk_r1 = WifiPmkR1 {
        key: [0x22; 32],
        name: [0x33; 16],
    };
    let ft = PskAuth::from_ft(&bss, pmk_r1, WifiMicAlg::AesCmac, 0, &group);
    assert!(ft.mfp);
    assert!(ft.ft_pmk_r1.is_some());
    assert_eq!(ft.pairwise_key_len, 32);
}

#[test]
fn ft_ptk_derivation_extends_to_256_bit_ciphers() {
    let pmk_r1 = WifiPmkR1 {
        key: [0x22; 32],
        name: [0x33; 16],
    };
    let bssid = [0x02, 0, 0, 0, 1, 0];
    let sta = [0x02, 0, 0, 0, 0, 1];
    let anonce = [0x44; 32];
    let snonce = [0x55; 32];
    let ptk = derive_ptk(
        &[0u8; 32],
        Some(&pmk_r1),
        bssid,
        sta,
        &anonce,
        &snonce,
        WifiMicAlg::AesCmac,
        32,
    );
    assert_eq!(ptk.len(), 64);
    let mut context = Vec::new();
    context.extend_from_slice(&snonce);
    context.extend_from_slice(&anonce);
    context.extend_from_slice(&bssid);
    context.extend_from_slice(&sta);
    assert_eq!(
        ptk,
        kdf(&pmk_r1.key, "FT-PTK", &context, 64),
        "FT-PTK must use the SNonce || ANonce || BSSID || STA-ADDR context"
    );
}

#[test]
fn group_rekey_delivers_bigtk_and_oci_and_rejects_missing_oci() {
    let (mut auth, ptk) = setup();
    auth.beacon_prot = true;
    auth.configure_peer(true, true, 2412);
    let msg1 = build_group_msg1(&auth, &ptk, 3).unwrap();
    let frame = parse_key_frame(&msg1).unwrap();
    let kek: [u8; KEK_LEN] =
        ptk[KCK_LEN..KCK_LEN + KEK_LEN].try_into().unwrap();
    let plain = aes_key_unwrap(&kek, &frame.key_data).unwrap();
    let kdes = parse_key_data_kdes(&plain);
    assert_eq!(kdes.bigtk.expect("BIGTK").key, auth.group.bigtk);
    assert_eq!(parse_oci_kde(&plain).expect("OCI").channel, 1);
    assert!(
        build_group_msg1(&auth, &[0u8; 16], 3)
            .unwrap_err()
            .msg
            .contains("PTK is too short")
    );

    let mut pdu = Ieee80211EapolKeyFrame::build_group_message_2(
        4,
        &[],
        auth.desc_version,
    );
    Ieee80211EapolKeyFrame::set_mic(&mut pdu, &[0u8; 16]);
    let msg2 = Ieee80211EapolKeyFrame::parse(&pdu).unwrap();
    let err = process_group_msg2(&auth, &ptk, 4, &msg2).unwrap_err();
    assert!(err.to_string().contains("OCI"), "{err}");
}
