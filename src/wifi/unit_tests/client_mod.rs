// SPDX-License-Identifier: Apache-2.0

use wl_nl80211::{
    Ieee80211ReasonCode, Nl80211WowlanTrigger, Nl80211WowlanTriggerSupport,
};

use super::{
    MAX_SCHED_SCAN_SSIDS, WifiState, desired_wowlan_triggers,
    fatal_disconnect_error, fmt_transition_disable, is_fatal_ap_disconnect,
    next_sched_scan_ssids, wowlan_wakeup_requires_reconnect,
};

/// Reason 2 is fatal only while a PSK 4-way handshake can still reveal
/// a wrong passphrase. On an established link it is a normal AP
/// deauthentication and must reconnect. Reason 23 is always fatal.
#[test]
fn prev_auth_deauth_is_fatal_only_during_psk_4way() {
    assert!(is_fatal_ap_disconnect(
        WifiState::Authenticating,
        Some(Ieee80211ReasonCode::PrevAuthNotValid),
        true,
    ));
    assert!(!is_fatal_ap_disconnect(
        WifiState::Authenticating,
        Some(Ieee80211ReasonCode::PrevAuthNotValid),
        false,
    ));
    assert!(!is_fatal_ap_disconnect(
        WifiState::ConnectedWithoutOffloadRekey,
        Some(Ieee80211ReasonCode::PrevAuthNotValid),
        false,
    ));
    assert!(is_fatal_ap_disconnect(
        WifiState::ConnectedWithoutOffloadRekey,
        Some(Ieee80211ReasonCode::Ieee8021xFailed),
        false,
    ));
    assert!(is_fatal_ap_disconnect(
        WifiState::Authenticating,
        Some(Ieee80211ReasonCode::Ieee8021xFailed),
        false,
    ));
}

#[test]
fn fatal_disconnect_error_reports_wrong_password() {
    let err =
        fatal_disconnect_error(Some(Ieee80211ReasonCode::PrevAuthNotValid));
    assert_eq!(err.kind, crate::WifiErrorKind::WrongPassword);
    assert!(
        err.to_string().contains("password is wrong"),
        "unexpected error: {err}"
    );

    let err =
        fatal_disconnect_error(Some(Ieee80211ReasonCode::Ieee8021xFailed));
    assert_eq!(err.kind, crate::WifiErrorKind::AuthFailed);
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
            !is_fatal_ap_disconnect(
                WifiState::ConnectedWithoutOffloadRekey,
                Some(reason),
                false,
            ),
            "{reason:?} must be transient"
        );
    }
    // A disconnect without a parseable reason is transient.
    assert!(!is_fatal_ap_disconnect(
        WifiState::ConnectedWithoutOffloadRekey,
        None,
        false,
    ));
}

/// only triggers the wiphy actually advertises are armed, and
/// GTK-rekey-failure alone is enough to enable WoWLAN.
#[test]
fn wowlan_desired_triggers_filtered_by_support() {
    let all = vec![
        Nl80211WowlanTriggerSupport::Disconnect,
        Nl80211WowlanTriggerSupport::GtkRekeyFailure,
    ];
    assert_eq!(
        desired_wowlan_triggers(&all),
        vec![
            Nl80211WowlanTrigger::Disconnect,
            Nl80211WowlanTrigger::GtkRekeyFailure,
        ]
    );

    let rekey_only = vec![Nl80211WowlanTriggerSupport::GtkRekeyFailure];
    assert_eq!(
        desired_wowlan_triggers(&rekey_only),
        vec![Nl80211WowlanTrigger::GtkRekeyFailure]
    );

    let none = vec![Nl80211WowlanTriggerSupport::MagicPkt];
    assert!(desired_wowlan_triggers(&none).is_empty());
}

/// a GTK-rekey-failure or disconnect wake must rebuild the
/// connection; any other wake (magic packet, rfkill, ...) does not
/// invalidate it.
#[test]
fn wowlan_wakeup_reconnect_reasons() {
    assert!(wowlan_wakeup_requires_reconnect(&[
        Nl80211WowlanTrigger::GtkRekeyFailure
    ]));
    assert!(wowlan_wakeup_requires_reconnect(&[
        Nl80211WowlanTrigger::Disconnect
    ]));
    assert!(!wowlan_wakeup_requires_reconnect(&[
        Nl80211WowlanTrigger::MagicPkt
    ]));
    assert!(!wowlan_wakeup_requires_reconnect(&[
        Nl80211WowlanTrigger::Any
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

#[test]
fn event_sender_stamps_events_with_the_current_attempt_generation() {
    use super::{
        AttemptGeneration, WifiEvent, WifiEventSender,
        control_port::RawEapolFrame,
    };

    let (tx, mut rx) = futures_channel::mpsc::unbounded();
    let attempt = AttemptGeneration::default();
    let sender = WifiEventSender::new(tx, attempt.clone());
    let frame = RawEapolFrame {
        src: [0x02, 0x00, 0x00, 0x00, 0x01, 0x00],
        payload: vec![2, 0, 0, 0],
    };

    assert_eq!(attempt.current(), 0);
    assert!(sender.eapol(frame.clone()));
    let stale_generation = match rx.try_recv().expect("event") {
        WifiEvent::Eapol { generation, .. } => generation,
        other => panic!("expected EAPOL event, got {other:?}"),
    };
    assert_eq!(stale_generation, 0);

    assert_eq!(attempt.bump(), 1);
    assert_ne!(stale_generation, attempt.current());
    assert!(sender.eapol(frame));
    match rx.try_recv().expect("event") {
        WifiEvent::Eapol { generation, .. } => assert_eq!(generation, 1),
        other => panic!("expected EAPOL event, got {other:?}"),
    }
}

#[test]
fn closed_event_sender_reports_delivery_failure() {
    use super::{AttemptGeneration, WifiEventSender};

    let (tx, rx) = futures_channel::mpsc::unbounded();
    drop(rx);
    let sender = WifiEventSender::new(tx, AttemptGeneration::default());
    let frame = super::control_port::RawEapolFrame {
        src: [0; 6],
        payload: vec![1, 3, 0, 0],
    };
    assert!(!sender.eapol(frame));
}

#[test]
fn stale_associate_and_connect_results_keep_the_old_generation() {
    use genetlink::RawGenlMessage;
    use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
    use netlink_packet_generic::GenlMessage;
    use wl_nl80211::{Nl80211Command, Nl80211Message};

    use super::{AttemptGeneration, WifiEvent, WifiEventSender};

    fn message(
        cmd: Nl80211Command,
    ) -> netlink_packet_core::NetlinkMessage<RawGenlMessage> {
        let mut genl =
            GenlMessage::from_payload(Nl80211Message::new(cmd, Vec::new()));
        genl.set_resolved_family_id(0x32);
        NetlinkMessage::new(
            netlink_packet_core::NetlinkHeader::default(),
            netlink_packet_core::NetlinkPayload::InnerMessage(
                RawGenlMessage::from_genlmsg(genl).expect("serialize"),
            ),
        )
    }

    let (tx, mut rx) = futures_channel::mpsc::unbounded();
    let attempt = AttemptGeneration::default();
    let sender = WifiEventSender::new(tx, attempt.clone());
    let expected = [Nl80211Command::Associate, Nl80211Command::Connect];
    for cmd in expected {
        assert!(sender.kernel(message(cmd)));
    }

    assert_eq!(attempt.bump(), 1);
    for expected in expected {
        let WifiEvent::Kernel {
            message,
            generation,
        } = rx.try_recv().expect("queued event")
        else {
            panic!("expected kernel event");
        };
        assert_eq!(generation, 0);
        assert_ne!(generation, attempt.current());
        let NetlinkPayload::InnerMessage(raw) = message.payload else {
            panic!("expected generic netlink payload");
        };
        assert_eq!(Nl80211Command::from(raw.header.cmd), expected);
    }
}

#[test]
fn generated_attempts_stamp_events_with_the_generation_at_send_time() {
    use super::{
        AttemptGeneration, WifiEvent, WifiEventSender,
        control_port::RawEapolFrame,
    };

    let (tx, mut rx) = futures_channel::mpsc::unbounded();
    let attempt = AttemptGeneration::default();
    let sender = WifiEventSender::new(tx, attempt.clone());
    let frame = RawEapolFrame {
        src: [0x02, 0x00, 0x00, 0x00, 0x01, 0x00],
        payload: vec![2, 0, 0, 0],
    };

    for expected in 0..1024u64 {
        assert_eq!(attempt.current(), expected);
        assert!(sender.eapol(frame.clone()));
        let WifiEvent::Eapol { generation, .. } =
            rx.try_recv().expect("generated event")
        else {
            panic!("expected EAPOL event");
        };
        assert_eq!(generation, expected);
        assert_eq!(attempt.bump(), expected.wrapping_add(1));
        assert_ne!(generation, attempt.current());
    }
}
