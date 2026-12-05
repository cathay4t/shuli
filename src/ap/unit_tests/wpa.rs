// SPDX-License-Identifier: Apache-2.0

use shuli_core::wifi_crypto::handshake4::aes_key_unwrap;
use wl_nl80211::parse_key_data_kdes;

use super::*;
use crate::config::{BssConfig, SecurityConfig};

fn setup() -> (PskAuth, Vec<u8>) {
    let mut bss = BssConfig::new("Test-GTK-Rekey");
    bss.security = SecurityConfig {
        mode: SecurityMode::Wpa2PskSha256,
        passphrase: Some("12345678".to_string()),
        pmf: crate::config::Pmf::Optional,
        ..Default::default()
    };
    let mut group = GroupKeys::new(&bss.security);
    group.gtk = vec![0x11; 16];
    group.gtk_index = 1;
    group.igtk = vec![0x22; 16];
    group.igtk_index = 4;
    let auth = PskAuth::from_bss(&bss, group).unwrap();
    let mut ptk = vec![0u8; PTK_LEN];
    ptk[..KCK_LEN].fill(0x33);
    ptk[KCK_LEN..KCK_LEN + KEK_LEN].fill(0x44);
    ptk[KCK_LEN + KEK_LEN..].fill(0x55);
    (auth, ptk)
}

#[test]
fn group_rekey_encrypts_rotated_keys_and_validates_message_2() {
    let (mut auth, ptk) = setup();
    auth.group = auth.group.rotate(&SecurityConfig {
        group_mgmt_cipher: Cipher::BipCmac128,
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

    let mut msg2 =
        Ieee80211EapolKeyFrame::build_group_message_2(7, &[0u8; 8], 3);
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
        Some(kdf::pbkdf2_pmk("12345678", "Test-PSK-File"))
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
    let mut bss = BssConfig::new("Test-Key-Length");
    bss.security = SecurityConfig {
        mode: SecurityMode::Wpa2Psk,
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
