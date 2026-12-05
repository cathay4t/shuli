// SPDX-License-Identifier: Apache-2.0

use wl_nl80211::{
    Ieee80211ReasonCode, Nl80211WowlanTriggersSupport, Nl80211WowlanWakeup,
};

use super::{
    MAX_SCHED_SCAN_SSIDS, desired_wowlan_triggers, fatal_disconnect_error,
    fmt_transition_disable, is_fatal_disconnect_reason, next_sched_scan_ssids,
    wowlan_wakeup_requires_reconnect,
};

/// reasons 2 (PREV_AUTH_NOT_VALID) and 23
/// (IEEE_802_1X_AUTH_FAILED) mean a fatal credential/PMKSA problem
/// and must use the long authentication backoff; every other
/// reason (and a missing one) is transient.
#[test]
fn fatal_disconnect_reasons_are_2_and_23() {
    assert!(is_fatal_disconnect_reason(Some(
        Ieee80211ReasonCode::PrevAuthNotValid
    )));
    assert!(is_fatal_disconnect_reason(Some(
        Ieee80211ReasonCode::Ieee8021xFailed
    )));
}

#[test]
fn fatal_disconnect_error_reports_wrong_password() {
    let err =
        fatal_disconnect_error(Some(Ieee80211ReasonCode::PrevAuthNotValid));
    assert_eq!(err.kind, crate::ErrorKind::WrongPassword);
    assert!(
        err.to_string().contains("password is wrong"),
        "unexpected error: {err}"
    );

    let err =
        fatal_disconnect_error(Some(Ieee80211ReasonCode::Ieee8021xFailed));
    assert_eq!(err.kind, crate::ErrorKind::AuthFailed);
}

#[test]
fn transient_disconnect_reasons() {
    for reason in [
        Ieee80211ReasonCode::Unspecified,
        Ieee80211ReasonCode::DeauthLeaving,
        Ieee80211ReasonCode::DisassocDueToInactivity,
        Ieee80211ReasonCode::MicFailure,
        Ieee80211ReasonCode::GroupKeyHandshakeTimeout,
    ] {
        assert!(
            !is_fatal_disconnect_reason(Some(reason)),
            "{reason:?} must be transient"
        );
    }
    // A disconnect without a parseable reason is transient.
    assert!(!is_fatal_disconnect_reason(None));
}

/// only triggers the wiphy actually advertises are armed, and
/// GTK-rekey-failure alone is enough to enable WoWLAN.
#[test]
fn wowlan_desired_triggers_filtered_by_support() {
    let all = vec![
        Nl80211WowlanTriggersSupport::Disconnect,
        Nl80211WowlanTriggersSupport::GtkRekeyFailure,
    ];
    assert_eq!(desired_wowlan_triggers(&all), all);

    let rekey_only = vec![Nl80211WowlanTriggersSupport::GtkRekeyFailure];
    assert_eq!(
        desired_wowlan_triggers(&rekey_only),
        vec![Nl80211WowlanTriggersSupport::GtkRekeyFailure]
    );

    let none = vec![Nl80211WowlanTriggersSupport::MagicPkt];
    assert!(desired_wowlan_triggers(&none).is_empty());
}

/// a GTK-rekey-failure or disconnect wake must rebuild the
/// connection; any other wake (magic packet, rfkill, ...) does not
/// invalidate it.
#[test]
fn wowlan_wakeup_reconnect_reasons() {
    assert!(wowlan_wakeup_requires_reconnect(&[
        Nl80211WowlanWakeup::GtkRekeyFailure
    ]));
    assert!(wowlan_wakeup_requires_reconnect(&[
        Nl80211WowlanWakeup::Disconnect
    ]));
    assert!(!wowlan_wakeup_requires_reconnect(&[
        Nl80211WowlanWakeup::MagicPkt
    ]));
    assert!(!wowlan_wakeup_requires_reconnect(&[
        Nl80211WowlanWakeup::Any
    ]));
    assert!(!wowlan_wakeup_requires_reconnect(&[]));
}

/// the Transition Disable bitmap maps to the AKM group
/// names (bit 0 = WPA3-Personal, 1 = SAE-PK, 2 = WPA3-Enterprise,
/// 3 = Enhanced Open).
#[test]
fn transition_disable_bitmap_names() {
    let s = fmt_transition_disable(0x01);
    assert!(s.contains("WPA3-Personal"));
    assert!(!s.contains("Enhanced Open"));
    let s = fmt_transition_disable(0x08);
    assert!(s.contains("Enhanced Open"));
    assert!(!s.contains("WPA3-Personal"));
    let s = fmt_transition_disable(0x0F);
    assert_eq!(s, "WPA3-Personal, SAE-PK, WPA3-Enterprise, Enhanced Open");
    assert_eq!(fmt_transition_disable(0), "none");
}

#[test]
fn sched_scan_chunk_reserves_wildcard_and_rotates() {
    let hidden: Vec<String> =
        ["A", "B", "C", "D"].iter().map(|s| s.to_string()).collect();
    let mut cursor = 0;
    let (round, more) = next_sched_scan_ssids(&hidden, true, &mut cursor, 4);
    assert_eq!(round, vec!["", "A", "B", "C"]);
    assert!(more);
    assert_eq!(cursor, 3);

    let (round, more) = next_sched_scan_ssids(&hidden, true, &mut cursor, 4);
    assert_eq!(round, vec!["", "D"]);
    assert!(!more);
    assert_eq!(cursor, 0);
}

#[test]
fn sched_scan_chunk_fits_all_hidden_ssids() {
    let hidden: Vec<String> =
        ["A", "B"].iter().map(|s| s.to_string()).collect();
    let mut cursor = 0;
    let (round, more) = next_sched_scan_ssids(&hidden, false, &mut cursor, 4);
    assert_eq!(round, vec!["A", "B"]);
    assert!(!more);
    assert_eq!(cursor, 0);
}

#[test]
fn sched_scan_chunk_caps_at_wpa_supplicant_max() {
    let hidden: Vec<String> = (0..20).map(|i| format!("S{i:02}")).collect();
    let mut cursor = 0;
    let (round, more) = next_sched_scan_ssids(&hidden, true, &mut cursor, 255);
    assert_eq!(round.len(), MAX_SCHED_SCAN_SSIDS);
    assert_eq!(round[0], "");
    assert_eq!(round[1], "S00");
    assert_eq!(round[15], "S14");
    assert!(more);
    assert_eq!(cursor, 15);

    let (round, more) = next_sched_scan_ssids(&hidden, true, &mut cursor, 255);
    assert_eq!(round, vec!["", "S15", "S16", "S17", "S18", "S19"]);
    assert!(!more);
    assert_eq!(cursor, 0);
}
