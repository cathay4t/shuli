// SPDX-License-Identifier: Apache-2.0

use p256::{
    AffinePoint,
    elliptic_curve::{Group, point::AffineCoordinates},
};
use shuli_core::{
    WifiSaeAuth, compute_pwe_h2e, compute_pwe_h2e_with_id, compute_pwe_hnp,
    parse_anti_clogging_token,
};

use crate::{
    WifiErrorKind,
    auth::{AuthAction, AuthMethod},
};

fn affine_x_bytes(point: &AffinePoint) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(point.x().as_ref());
    bytes
}

fn test_macs() -> ([u8; 6], [u8; 6]) {
    let mac_sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00];
    let mac_ap = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    (mac_sta, mac_ap)
}

#[test]
fn test_pwe_derivation() {
    let (mac_sta, mac_ap) = test_macs();
    let pwe = compute_pwe_h2e("12345678", "Test-WIFI", &mac_sta, &mac_ap);
    assert!(pwe.is_ok());
    assert!(!bool::from(pwe.unwrap().is_identity()));
}

/// the hunting-and-pecking PWE derivation must be deterministic,
/// land on a real curve point, and differ from the H2E point (the two
/// methods deliberately pick different password elements).
#[test]
fn test_hnp_pwe_derivation() {
    let (mac_sta, mac_ap) = test_macs();
    let pwe1 = compute_pwe_hnp("12345678", "Test-WIFI", &mac_sta, &mac_ap)
        .expect("hnp pwe");
    let pwe2 = compute_pwe_hnp("12345678", "Test-WIFI", &mac_sta, &mac_ap)
        .expect("hnp pwe");
    assert!(!bool::from(pwe1.is_identity()));
    assert_eq!(
        affine_x_bytes(&pwe1.to_affine()),
        affine_x_bytes(&pwe2.to_affine()),
        "HnP PWE must be deterministic"
    );
    let h2e = compute_pwe_h2e("12345678", "Test-WIFI", &mac_sta, &mac_ap)
        .expect("h2e pwe");
    assert_ne!(
        affine_x_bytes(&pwe1.to_affine()),
        affine_x_bytes(&h2e.to_affine()),
        "HnP and H2E PWE must differ"
    );
}

/// an SAE password identifier changes the H2E PWE (it is
/// mixed into `pwd-seed`), is carried in the commit's Password
/// Identifier element, and must produce matching PMKs on both sides.
#[test]
fn test_sae_password_identifier() {
    let (mac_sta, mac_ap) = test_macs();
    let password = "12345678";
    let ssid = "Test-WIFI";

    let plain =
        compute_pwe_h2e(password, ssid, &mac_sta, &mac_ap).expect("plain");
    let with_id = compute_pwe_h2e_with_id(
        password,
        ssid,
        &mac_sta,
        &mac_ap,
        Some("corp-id"),
    )
    .expect("with id");
    assert_ne!(
        affine_x_bytes(&plain.to_affine()),
        affine_x_bytes(&with_id.to_affine()),
        "password identifier must change the H2E PWE"
    );

    // Commit payload: group(2) || scalar(32) || element(64) ||
    // FF || 1+len || 33 || id
    let mut sae = WifiSaeAuth::new_with_password_id(
        password,
        ssid,
        mac_sta,
        mac_ap,
        true,
        false,
        Some("corp-id"),
    )
    .unwrap();
    let auth_data = sae.build_init_auth_msg();
    let body = &auth_data[4..];
    let id = b"corp-id";
    assert_eq!(
        &body[98..101],
        &[0xff, 1 + id.len() as u8, 33],
        "Password Identifier element header"
    );
    assert_eq!(&body[101..101 + id.len()], id, "identifier bytes");

    // Same identifier on both sides -> matching PMK.
    let mut rng = getrandom::SysRng;
    let mut supp = WifiSaeAuth::new_with_password_id(
        password,
        ssid,
        mac_sta,
        mac_ap,
        true,
        false,
        Some("corp-id"),
    )
    .unwrap();
    let (supp_scalar, supp_elem) = supp.build_commit(&mut rng).unwrap();
    let mut ap = WifiSaeAuth::new_with_password_id(
        password,
        ssid,
        mac_ap,
        mac_sta,
        true,
        false,
        Some("corp-id"),
    )
    .unwrap();
    let (ap_scalar, ap_elem) = ap.build_commit(&mut rng).unwrap();
    let mut id_elem = vec![0xff, 1 + 7, 33];
    id_elem.extend_from_slice(b"corp-id");
    supp.process_commit_with_elements(&ap_scalar, &ap_elem, &id_elem)
        .unwrap();
    ap.process_commit_with_elements(&supp_scalar, &supp_elem, &id_elem)
        .unwrap();
    assert_eq!(supp.pmk(), ap.pmk(), "PMK must match with the same id");
}

#[test]
fn test_sae_ext_key_commit_carries_and_validates_akm_selector() {
    let mut rng = getrandom::SysRng;
    let (mac_sta, mac_ap) = test_macs();
    let ssid = "Test-WIFI";
    let selector = [0x00, 0x0f, 0xac, 0x18];

    let mut supp =
        WifiSaeAuth::new("12345678", ssid, mac_sta, mac_ap, true, false)
            .unwrap();
    supp.set_akm_selector(Some(selector));
    let auth_data = supp.build_init_auth_msg();
    assert_eq!(
        &auth_data[auth_data.len() - 7..],
        &[0xff, 5, 114, 0x00, 0x0f, 0xac, 0x18],
        "commit must end with the AKM Suite Selector element"
    );
    let body = &auth_data[4..];
    let supp_scalar = &body[2..34];
    let supp_elem = &body[34..98];

    let mut ap =
        WifiSaeAuth::new("12345678", ssid, mac_ap, mac_sta, true, false)
            .unwrap();
    ap.set_akm_selector(Some(selector));
    let ap_auth = ap.build_init_auth_msg();
    let ap_body = &ap_auth[4..];
    let ap_scalar = &ap_body[2..34];
    let ap_elem = &ap_body[34..98];
    let akm_elem = [0xff, 5, 114, 0x00, 0x0f, 0xac, 0x18];

    supp.process_commit_with_elements(ap_scalar, ap_elem, &akm_elem)
        .unwrap();
    ap.process_commit_with_elements(supp_scalar, supp_elem, &akm_elem)
        .unwrap();
    assert_eq!(supp.pmk(), ap.pmk());

    let mut missing =
        WifiSaeAuth::new("12345678", ssid, mac_sta, mac_ap, true, false)
            .unwrap();
    missing.set_akm_selector(Some(selector));
    missing.build_commit(&mut rng).unwrap();
    let err = missing
        .process_commit_with_elements(ap_scalar, ap_elem, &[])
        .unwrap_err();
    assert!(err.to_string().contains("AKM Suite Selector"), "{err}");

    let mut wrong =
        WifiSaeAuth::new("12345678", ssid, mac_sta, mac_ap, true, false)
            .unwrap();
    wrong.set_akm_selector(Some([0x00, 0x0f, 0xac, 0x19]));
    wrong.build_commit(&mut rng).unwrap();
    let err = wrong
        .process_commit_with_elements(ap_scalar, ap_elem, &akm_elem)
        .unwrap_err();
    assert!(err.to_string().contains("mismatch"), "{err}");
}

/// an AP that requires SAE-PK (status 127) fails cleanly
/// with a clear error - the SAE-PK crypto itself is not implemented.
#[test]
fn test_sae_pk_status_127_fails_cleanly() {
    let (mac_sta, mac_ap) = test_macs();
    let mut auth = AuthMethod::new_sae(
        "12345678",
        "Test-WIFI",
        mac_sta,
        mac_ap,
        true,
        false,
        None,
    )
    .unwrap();
    let err = match auth.process_frame(1, 127, &[0u8; 2]) {
        Err(e) => e,
        Ok(_) => panic!("expected a SAE-PK failure"),
    };
    assert_eq!(err.kind, WifiErrorKind::AuthFailed);
    assert!(err.to_string().contains("SAE-PK"));
}

/// hostapd rejects a wrong-password SAE confirm with IEEE status 15
/// (challenge failure); that must be reported as
/// `WifiErrorKind::WrongPassword`, not a generic auth failure.
#[test]
fn test_sae_status_15_reports_wrong_password() {
    let (mac_sta, mac_ap) = test_macs();
    let mut auth = AuthMethod::new_sae(
        "12345678",
        "Test-WIFI",
        mac_sta,
        mac_ap,
        true,
        false,
        None,
    )
    .unwrap();
    let err = match auth.process_frame(2, 15, &[]) {
        Err(e) => e,
        Ok(_) => panic!("expected a wrong-password failure"),
    };
    assert_eq!(err.kind, WifiErrorKind::WrongPassword);
    assert!(err.to_string().contains("wrong password"));
}

/// A transient SAE commit rejection (status 30 "refused temporarily")
/// must not be treated as a fatal credential failure: 802.11-2020
/// §12.4.8.6.4 discards the frame and retransmits the commit on the
/// SAE retransmission timer. Regression: a home AP answered the commit
/// with status 30 and shuli backed off for 10 minutes, so the
/// connection only came up after a daemon restart.
#[test]
fn test_sae_status_30_retries_temporarily() {
    let (mac_sta, mac_ap) = test_macs();
    let mut auth = AuthMethod::new_sae(
        "12345678",
        "Test-WIFI",
        mac_sta,
        mac_ap,
        true,
        false,
        None,
    )
    .unwrap();
    let action = auth
        .process_frame(1, 30, &[])
        .expect("status 30 must be retryable, not fatal");
    assert!(
        matches!(action, AuthAction::RetryTemporarily),
        "status 30 must map to RetryTemporarily"
    );
}

/// a full SAE exchange where both sides derive the PWE with
/// hunting-and-pecking must yield the same PMK (RFC 7664 interop path).
#[test]
fn test_hnp_full_exchange() {
    let mut rng = getrandom::SysRng;
    let (mac_sta, mac_ap) = test_macs();
    let password = "12345678";
    let ssid = "Test-WIFI";

    let mut supp =
        WifiSaeAuth::new(password, ssid, mac_sta, mac_ap, false, false)
            .unwrap();
    let (supp_scalar, supp_elem) = supp.build_commit(&mut rng).unwrap();

    let mut ap =
        WifiSaeAuth::new(password, ssid, mac_ap, mac_sta, false, false)
            .unwrap();
    let (ap_scalar, ap_elem) = ap.build_commit(&mut rng).unwrap();

    let _supp_confirm = supp.process_commit(&ap_scalar, &ap_elem).unwrap();
    let ap_confirm = ap.process_commit(&supp_scalar, &supp_elem).unwrap();
    assert_eq!(supp.pmk(), ap.pmk(), "HnP PMK must match");
    assert_eq!(supp.pmkid(), ap.pmkid(), "HnP PMKID must match");

    let mut ap_confirm_body = vec![1u8, 0u8];
    ap_confirm_body.extend_from_slice(&ap_confirm);
    supp.process_confirm(&ap_confirm_body).unwrap();
}

/// the anti-clogging token container format - an extended element
/// `FF || 1+len || 0x5D || token` after the commit element (matching
/// hostapd's `auth_build_token_req` / wpa_supplicant `sae_write_commit`),
/// and the raw-token form for hunting-and-pecking.
#[test]
fn test_commit_with_token_format() {
    let (mac_sta, mac_ap) = test_macs();
    let mut sae =
        WifiSaeAuth::new("12345678", "Test-WIFI", mac_sta, mac_ap, true, false)
            .unwrap();
    let initial = sae.build_init_auth_msg();
    assert_eq!(initial.len(), 6 + 32 + 64);

    // A hostapd-style 32-byte anti-clogging token.
    let token: Vec<u8> = (0u8..32).collect();
    let auth_data = sae
        .build_commit_with_token(&token)
        .expect("commit with token");
    assert!(auth_data.len() > initial.len());
    assert_eq!(&auth_data[..6], &initial[..6], "trans/status/group prefix");
    assert_eq!(
        &auth_data[6..102],
        &initial[6..102],
        "the retry must reuse the original scalar and element"
    );

    // Payload: group(2) || scalar(32) || element(64) || FF || 1+32 || 5D ||
    // token
    let body = &auth_data[4..];
    assert_eq!(body.len(), 2 + 32 + 64 + 3 + 32);
    assert_eq!(&body[98..101], &[0xff, 33, 0x5d], "token container header");
    assert_eq!(&body[101..], &token[..], "token bytes");
}

#[test]
fn test_hnp_commit_with_token_reuses_commit_and_prefixes_token() {
    let (mac_sta, mac_ap) = test_macs();
    let mut sae = WifiSaeAuth::new(
        "12345678",
        "Test-WIFI",
        mac_sta,
        mac_ap,
        false,
        false,
    )
    .unwrap();
    let initial = sae.build_init_auth_msg();
    let token: Vec<u8> = (0u8..32).collect();
    let auth_data = sae
        .build_commit_with_token(&token)
        .expect("commit with token");

    let body = &auth_data[4..];
    let initial_body = &initial[4..];
    assert_eq!(&body[..2], &initial_body[..2], "group");
    assert_eq!(&body[2..2 + token.len()], &token[..], "raw token");
    assert_eq!(
        &body[2 + token.len()..],
        &initial_body[2..],
        "scalar and element must be reused after the token"
    );
}

#[test]
fn test_reflected_commit_is_rejected() {
    let mut rng = getrandom::SysRng;
    let (mac_sta, mac_ap) = test_macs();
    let mut sae =
        WifiSaeAuth::new("12345678", "Test-WIFI", mac_sta, mac_ap, true, false)
            .unwrap();
    let (scalar, element) = sae.build_commit(&mut rng).unwrap();
    let err = sae
        .process_commit(&scalar, &element)
        .expect_err("reflected commit must be rejected");
    assert_eq!(err.kind, shuli_core::CoreErrorKind::SaeFailed);
    assert_eq!(sae.pmk(), None);
}

/// parse the AP's status-76 response payload back into the token.
#[test]
fn test_parse_anti_clogging_token() {
    let _ = test_macs();
    let group = 19u16.to_le_bytes();
    let token: Vec<u8> = (0xab..0xcb).collect(); // 32 bytes

    // H2E: group || FF || 1+32 || 0x5D || token
    let mut h2e_payload = vec![group[0], group[1], 0xff, 33, 0x5d];
    h2e_payload.extend_from_slice(&token);
    let parsed =
        parse_anti_clogging_token(true, &h2e_payload).expect("parse h2e");
    assert_eq!(parsed, token);

    // HnP: group || token (raw)
    let mut hnp_payload = vec![group[0], group[1]];
    hnp_payload.extend_from_slice(&token);
    let parsed =
        parse_anti_clogging_token(false, &hnp_payload).expect("parse hnp");
    assert_eq!(parsed, token);

    // Malformed containers must be rejected, not mis-parsed.
    assert!(parse_anti_clogging_token(true, &h2e_payload[..4]).is_err());
    assert!(
        parse_anti_clogging_token(true, &[group[0], group[1], 0xfe]).is_err()
    );
    assert!(parse_anti_clogging_token(true, &[]).is_err());
    assert!(parse_anti_clogging_token(false, &[]).is_err());
}

#[test]
fn test_full_sae_exchange() {
    let mut rng = getrandom::SysRng;
    let (mac_sta, mac_ap) = test_macs();
    let password = "12345678";
    let ssid = "Test-WIFI";

    let mut supp =
        WifiSaeAuth::new(password, ssid, mac_sta, mac_ap, true, false).unwrap();
    let (supp_scalar, supp_elem) = supp.build_commit(&mut rng).unwrap();

    let mut ap =
        WifiSaeAuth::new(password, ssid, mac_ap, mac_sta, true, false).unwrap();
    let (ap_scalar, ap_elem) = ap.build_commit(&mut rng).unwrap();

    let supp_pwe_x = supp.pwe_public_key();
    let ap_pwe_x = ap.pwe_public_key();
    assert_eq!(supp_pwe_x, ap_pwe_x, "PWE x must match");

    let supp_confirm = supp.process_commit(&ap_scalar, &ap_elem).unwrap();
    let ap_confirm = ap.process_commit(&supp_scalar, &supp_elem).unwrap();

    assert_eq!(supp.pmk(), ap.pmk(), "PMK must match");
    assert_eq!(supp.pmkid(), ap.pmkid(), "PMKID must match");

    let mut ap_confirm_body = vec![1u8, 0u8];
    ap_confirm_body.extend_from_slice(&ap_confirm);
    supp.process_confirm(&ap_confirm_body).unwrap();

    let mut supp_confirm_body = vec![1u8, 0u8];
    supp_confirm_body.extend_from_slice(&supp_confirm);
    ap.process_confirm(&supp_confirm_body).unwrap();
}

#[test]
fn test_sae_confirm_retransmission_increments_send_confirm() {
    let mut rng = getrandom::SysRng;
    let (mac_sta, mac_ap) = test_macs();
    let mut supp =
        WifiSaeAuth::new("12345678", "Test-WIFI", mac_sta, mac_ap, true, false)
            .unwrap();
    let mut ap =
        WifiSaeAuth::new("12345678", "Test-WIFI", mac_ap, mac_sta, true, false)
            .unwrap();
    let (supp_scalar, supp_elem) = supp.build_commit(&mut rng).unwrap();
    let (ap_scalar, ap_elem) = ap.build_commit(&mut rng).unwrap();
    let first = supp.process_commit(&ap_scalar, &ap_elem).unwrap();
    let _ = ap.process_commit(&supp_scalar, &supp_elem).unwrap();

    let (sc1, hash1) = supp.retransmit_confirm().unwrap();
    assert_eq!(sc1, 2);
    assert_ne!(hash1, first, "retransmission must change the CN");
    let (sc2, hash2) = supp.retransmit_confirm().unwrap();
    assert_eq!(sc2, 3);
    assert_ne!(hash2, hash1);
}

#[test]
fn test_duplicate_sae_confirm_is_idempotent() {
    let mut rng = getrandom::SysRng;
    let (mac_sta, mac_ap) = test_macs();
    let mut supp =
        WifiSaeAuth::new("12345678", "Test-WIFI", mac_sta, mac_ap, true, false)
            .unwrap();
    let mut ap =
        WifiSaeAuth::new("12345678", "Test-WIFI", mac_ap, mac_sta, true, false)
            .unwrap();
    let (supp_scalar, supp_elem) = supp.build_commit(&mut rng).unwrap();
    let (ap_scalar, ap_elem) = ap.build_commit(&mut rng).unwrap();
    let _ = supp.process_commit(&ap_scalar, &ap_elem).unwrap();
    let ap_confirm = ap.process_commit(&supp_scalar, &supp_elem).unwrap();

    let mut body = vec![1u8, 0u8];
    body.extend_from_slice(&ap_confirm);
    supp.process_confirm(&body).unwrap();
    // A retransmitted Confirm after completion is harmless.
    supp.process_confirm(&body).unwrap();
}

#[test]
fn test_sae_different_passwords() {
    let mut rng = getrandom::SysRng;
    let (mac_sta, mac_ap) = test_macs();
    let ssid = "Test-WIFI";

    let mut supp =
        WifiSaeAuth::new("12345678", ssid, mac_sta, mac_ap, true, false)
            .unwrap();
    let (supp_scalar, supp_elem) = supp.build_commit(&mut rng).unwrap();

    let mut ap =
        WifiSaeAuth::new("wrong_password", ssid, mac_ap, mac_sta, true, false)
            .unwrap();
    let (ap_scalar, ap_elem) = ap.build_commit(&mut rng).unwrap();

    supp.process_commit(&ap_scalar, &ap_elem).unwrap();
    ap.process_commit(&supp_scalar, &supp_elem).unwrap();

    assert_ne!(supp.pmk(), ap.pmk(), "PMK must differ");
}

/// When the AP and the STA use different passphrases, the SAE confirm
/// verification must fail with an explicit wrong-password error (not a
/// generic crypto failure) so callers know what went wrong.
#[test]
fn test_sae_wrong_password_confirm_mismatch() {
    let mut rng = getrandom::SysRng;
    let (mac_sta, mac_ap) = test_macs();
    let ssid = "Test-WIFI";

    let mut supp =
        WifiSaeAuth::new("12345678", ssid, mac_sta, mac_ap, true, false)
            .unwrap();
    let (supp_scalar, supp_elem) = supp.build_commit(&mut rng).unwrap();

    let mut ap =
        WifiSaeAuth::new("wrong_password", ssid, mac_ap, mac_sta, true, false)
            .unwrap();
    let (ap_scalar, ap_elem) = ap.build_commit(&mut rng).unwrap();

    supp.process_commit(&ap_scalar, &ap_elem).unwrap();
    let ap_confirm = ap.process_commit(&supp_scalar, &supp_elem).unwrap();

    let mut ap_confirm_body = vec![1u8, 0u8];
    ap_confirm_body.extend_from_slice(&ap_confirm);

    let err = supp
        .process_confirm(&ap_confirm_body)
        .expect_err("wrong password must fail the SAE confirm");
    assert_eq!(err.kind, shuli_core::CoreErrorKind::WrongPassword);
    assert!(
        err.to_string().contains("wrong password"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_sae_groups_20_and_21_complete_h2e_and_hnp() {
    let mut rng = getrandom::SysRng;
    let (mac_sta, mac_ap) = test_macs();
    let password = "12345678";
    let ssid = "Test-WIFI";
    for group in [19, 20, 21] {
        let (scalar_len, element_len) =
            shuli_core::sae_group_lengths(group).unwrap();
        for h2e in [true, false] {
            let mut supp = WifiSaeAuth::new_with_group(
                group, password, ssid, mac_sta, mac_ap, h2e, false, None,
            )
            .unwrap();
            let mut ap = WifiSaeAuth::new_with_group(
                group, password, ssid, mac_ap, mac_sta, h2e, false, None,
            )
            .unwrap();
            assert_eq!(supp.group_id(), group);
            assert_eq!(supp.pwe_public_key().len(), element_len);
            let (supp_scalar, supp_elem) = supp.build_commit(&mut rng).unwrap();
            let (ap_scalar, ap_elem) = ap.build_commit(&mut rng).unwrap();
            assert_eq!(supp_scalar.len(), scalar_len);
            assert_eq!(supp_elem.len(), element_len);
            assert_eq!(supp.pwe_public_key(), ap.pwe_public_key());

            let supp_confirm =
                supp.process_commit(&ap_scalar, &ap_elem).unwrap();
            let ap_confirm =
                ap.process_commit(&supp_scalar, &supp_elem).unwrap();
            assert_eq!(supp.pmk(), ap.pmk(), "group {group} h2e={h2e}");
            assert_eq!(supp.pmkid(), ap.pmkid(), "group {group} h2e={h2e}");

            let mut body = vec![1u8, 0u8];
            body.extend_from_slice(&ap_confirm);
            supp.process_confirm(&body).unwrap();
            body.truncate(2);
            body.extend_from_slice(&supp_confirm);
            ap.process_confirm(&body).unwrap();
        }
    }
}

#[test]
fn test_sae_rejects_unsupported_groups_and_bad_peer_values() {
    let (mac_sta, mac_ap) = test_macs();
    let err = WifiSaeAuth::new_with_group(
        99,
        "12345678",
        "Test-WIFI",
        mac_sta,
        mac_ap,
        true,
        false,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("unsupported SAE group"));
    assert!(shuli_core::sae_group_lengths(99).is_none());

    let new = || {
        WifiSaeAuth::new("12345678", "Test-WIFI", mac_sta, mac_ap, true, false)
            .unwrap()
    };

    let mut auth = new();
    assert!(
        auth.process_commit(&[], &[])
            .unwrap_err()
            .to_string()
            .contains("too short")
    );
    assert!(
        auth.process_commit(&[0xff; 32], &[0u8; 64])
            .unwrap_err()
            .to_string()
            .contains("out of range")
    );
    assert!(
        auth.process_commit(&[0u8; 32], &[0u8; 64])
            .unwrap_err()
            .to_string()
            .contains("zero")
    );
    let mut scalar = [0u8; 32];
    scalar[31] = 1;
    assert!(
        auth.process_commit(&scalar, &[0x99; 64])
            .unwrap_err()
            .to_string()
            .contains("reconstruct peer element")
    );
    let confirm = [1u8, 0u8];
    let mut confirm_body = confirm.to_vec();
    confirm_body.extend_from_slice(&[0u8; 32]);
    assert!(
        auth.process_confirm(&confirm_body)
            .unwrap_err()
            .to_string()
            .contains("no KCK")
    );
    assert!(
        auth.retransmit_confirm()
            .unwrap_err()
            .to_string()
            .contains("no KCK")
    );
    assert!(auth.pmk().is_none());
    assert!(auth.pmkid().is_none());
}

#[test]
fn test_commit_with_token_generates_a_commit_when_none_was_sent() {
    let (mac_sta, mac_ap) = test_macs();
    let mut auth =
        WifiSaeAuth::new("12345678", "Test-WIFI", mac_sta, mac_ap, true, false)
            .unwrap();
    let token = [0x55u8; 16];
    let auth_data = auth.build_commit_with_token(&token).unwrap();
    let body = &auth_data[4..];
    assert_eq!(&body[..2], &19u16.to_le_bytes());
    assert_eq!(body.len(), 2 + 32 + 64 + 3 + token.len());
    assert_eq!(&body[98..101], &[0xff, 1 + token.len() as u8, 0x5d]);
}

#[test]
fn test_auth_method_rejects_bad_commit_payloads() {
    let (mac_sta, mac_ap) = test_macs();
    let mut auth = AuthMethod::new_sae(
        "12345678",
        "Test-WIFI",
        mac_sta,
        mac_ap,
        true,
        false,
        None,
    )
    .unwrap();
    assert!(
        auth.process_frame(1, 0, &[])
            .unwrap_err()
            .to_string()
            .contains("too short")
    );
    assert!(
        auth.process_frame(1, 0, &20u16.to_le_bytes())
            .unwrap_err()
            .to_string()
            .contains("unsupported SAE group")
    );
    assert!(
        auth.process_frame(1, 0, &19u16.to_le_bytes())
            .unwrap_err()
            .to_string()
            .contains("too short")
    );
}
