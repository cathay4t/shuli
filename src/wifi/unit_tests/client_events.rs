// SPDX-License-Identifier: Apache-2.0

use super::*;

fn timeout_interval_ie(kind: u8, tu: u32) -> Vec<u8> {
    let mut ie = vec![56, 5, kind];
    ie.extend_from_slice(&tu.to_le_bytes());
    ie
}

#[test]
fn assoc_comeback_parses_the_timeout_interval_element() {
    let ies = [
        // A vendor IE before the one we care about.
        &[221, 3, 1, 2, 3][..],
        &timeout_interval_ie(3, 1000),
    ]
    .concat();
    assert_eq!(
        assoc_comeback_delay(Some(&ies)),
        Some(std::time::Duration::from_millis(1024))
    );
}

#[test]
fn assoc_comeback_ignores_other_timeout_types_and_malformed_ies() {
    // Type 1 is the reassociation deadline, not the association
    // comeback interval.
    assert_eq!(
        assoc_comeback_delay(Some(&timeout_interval_ie(1, 1000))),
        None
    );
    // Truncated element.
    assert_eq!(assoc_comeback_delay(Some(&[56, 5, 3, 0])), None);
    // Truncated length runs off the end.
    assert_eq!(assoc_comeback_delay(Some(&[56, 9, 3, 0, 0, 0])), None);
    // wpa_supplicant ignores unusually long unprotected intervals.
    assert_eq!(
        assoc_comeback_delay(Some(&timeout_interval_ie(3, 60_001))),
        None
    );
    assert_eq!(assoc_comeback_delay(None), None);
}

#[cfg(feature = "enterprise")]
#[test]
fn eap_requests_wait_until_association_reaches_userspace() {
    assert!(eap_request_waits_for_association(
        WifiState::Authenticating,
        false
    ));
    assert!(!eap_request_waits_for_association(
        WifiState::Authenticating,
        true
    ));
    assert!(!eap_request_waits_for_association(
        WifiState::ConnectedWithoutOffloadRekey,
        false
    ));
}

#[test]
fn sae_family_security_uses_the_sae_auth_path() {
    for security in [
        WifiSecurityType::Sae,
        WifiSecurityType::SaeExtKey,
        WifiSecurityType::FtSae,
        WifiSecurityType::FtSaeExtKey,
    ] {
        assert!(is_sae_security(security), "{security:?}");
    }
    for security in [
        WifiSecurityType::Open,
        WifiSecurityType::Wpa2Psk,
        WifiSecurityType::Wpa2PskSha256,
        WifiSecurityType::Wpa2Ent,
        WifiSecurityType::Wpa2EntSha256,
        WifiSecurityType::Owe,
        WifiSecurityType::FtPsk,
        WifiSecurityType::Unsupported,
    ] {
        assert!(!is_sae_security(security), "{security:?}");
    }
}

#[test]
fn explicit_rejection_errors_preserve_the_status_code() {
    let status = Ieee80211StatusCode::AssocDeniedListenIntervalTooLarge;
    let auth = authentication_rejection_error(status);
    assert_eq!(auth.kind, WifiErrorKind::AuthFailed);
    assert!(auth.msg.contains("assoc_denied_listen_interval_too_large"));

    let assoc = association_rejection_error(status);
    assert_eq!(assoc.kind, WifiErrorKind::ConnectFailed);
    assert!(assoc.msg.contains("assoc_denied_listen_interval_too_large"));
}

#[test]
fn transient_assoc_reject_uses_comeback_or_a_short_fallback() {
    assert_eq!(
        assoc_transient_retry_delay(
            Ieee80211StatusCode::AssocRejectedTemporarily,
            Some(&timeout_interval_ie(3, 1000))
        ),
        std::time::Duration::from_millis(1024)
    );
    // No usable comeback element: wait long enough for hostapd's
    // default 1000 TU SA Query timeout.
    assert_eq!(
        assoc_transient_retry_delay(
            Ieee80211StatusCode::AssocRejectedTemporarily,
            None
        ),
        std::time::Duration::from_millis(ASSOC_COMEBACK_FALLBACK_MS)
    );
    // Other transient statuses do not carry a comeback interval.
    assert_eq!(
        assoc_transient_retry_delay(
            Ieee80211StatusCode::ApUnableToHandleNewSta,
            Some(&timeout_interval_ie(3, 1000))
        ),
        std::time::Duration::from_millis(ASSOC_COMEBACK_FALLBACK_MS)
    );
}

/// wpa_supplicant's `disconnect_reason_recoverable()`: only the
/// AP-generated reasons 4/6/7 take the same-BSS fast path.
#[test]
fn recoverable_ap_disconnect_retries_same_bss() {
    for reason in [
        Ieee80211ReasonCode::DisassocDueToInactivity,
        Ieee80211ReasonCode::Class2FrameFromNonAuthSta,
        Ieee80211ReasonCode::Class3FrameFromNonAssocSta,
    ] {
        assert_eq!(
            classify_fast_reconnect(Some(reason), Some(true), true),
            FastReconnect::SameBss,
            "{reason:?} must retry the same BSS"
        );
    }
}

#[test]
fn non_recoverable_or_local_disconnect_scans() {
    // A locally generated reason 4 (mac80211 uses it when the AP
    // stops replying) must scan, like wpa_supplicant's
    // `locally_generated` check.
    assert_eq!(
        classify_fast_reconnect(
            Some(Ieee80211ReasonCode::DisassocDueToInactivity),
            Some(false),
            true
        ),
        FastReconnect::ScanNow
    );
    // No origin information: never risk a pointless direct retry.
    assert_eq!(
        classify_fast_reconnect(
            Some(Ieee80211ReasonCode::DisassocDueToInactivity),
            None,
            true
        ),
        FastReconnect::ScanNow
    );
    // Other AP-generated reasons scan (wpa_supplicant's default).
    for reason in [
        Ieee80211ReasonCode::Unspecified,
        Ieee80211ReasonCode::DeauthLeaving,
        Ieee80211ReasonCode::MicFailure,
        Ieee80211ReasonCode::FourWayHandshakeTimeout,
    ] {
        assert_eq!(
            classify_fast_reconnect(Some(reason), Some(true), true),
            FastReconnect::ScanNow,
            "{reason:?} must scan"
        );
    }
    // No usable last BSS and a missing reason: scan.
    assert_eq!(
        classify_fast_reconnect(
            Some(Ieee80211ReasonCode::DisassocDueToInactivity),
            Some(true),
            false
        ),
        FastReconnect::ScanNow
    );
    assert_eq!(
        classify_fast_reconnect(None, Some(true), true),
        FastReconnect::ScanNow
    );
}

/// wpa_supplicant's `sme_event_deauth()`: an AP that answers a
/// PMKID-bearing association with a deauth reason 9
/// (`STA_REQ_ASSOC_WITHOUT_AUTH`) is refusing the cached PMKSA, so
/// the entry must be dropped before the next attempt.
#[test]
fn pmksa_deauth_rejection_requires_association_phase() {
    let reason = Some(Ieee80211ReasonCode::StaReqAssocWithoutAuth);
    let pmksa = |security, fourway, reason, from_ap| {
        pmksa_rejected_by_deauth(
            WifiState::Authenticating,
            security,
            true,
            fourway,
            reason,
            from_ap,
        )
    };

    // The canonical rejection: an AP-generated reason 9 during the
    // SAE PMKID association, before the 4-way handshake.
    for security in [
        WifiSecurityType::Sae,
        WifiSecurityType::SaeExtKey,
        WifiSecurityType::FtSae,
        WifiSecurityType::FtSaeExtKey,
    ] {
        assert!(
            pmksa(security, false, reason, Some(true)),
            "{security:?} must drop the rejected PMKSA"
        );
    }
    // wpa_supplicant gates this fallback on SAE key management.
    assert!(!pmksa(WifiSecurityType::Wpa2Psk, false, reason, Some(true)));
    // Once the 4-way handshake started, the handshake-failure paths
    // own the stale-PMKSA handling.
    assert!(!pmksa(WifiSecurityType::Sae, true, reason, Some(true)));
    // No cached PMKID in the attempt: nothing to reject.
    assert!(!pmksa_rejected_by_deauth(
        WifiState::Authenticating,
        WifiSecurityType::Sae,
        false,
        false,
        reason,
        Some(true)
    ));
    // A locally generated teardown or a missing origin is not the
    // AP refusing the PMKSA.
    assert!(!pmksa(WifiSecurityType::Sae, false, reason, Some(false)));
    assert!(!pmksa(WifiSecurityType::Sae, false, reason, None));
    // Other reasons keep their existing handling.
    for other in [
        Ieee80211ReasonCode::Unspecified,
        Ieee80211ReasonCode::DisassocDueToInactivity,
        Ieee80211ReasonCode::DeauthLeaving,
        Ieee80211ReasonCode::FourWayHandshakeTimeout,
    ] {
        assert!(
            !pmksa(WifiSecurityType::Sae, false, Some(other), Some(true)),
            "{other:?} is not a PMKSA rejection"
        );
    }
    // Only an attempt in flight qualifies.
    assert!(!pmksa_rejected_by_deauth(
        WifiState::ConnectedWithoutOffloadRekey,
        WifiSecurityType::Sae,
        true,
        false,
        reason,
        Some(true)
    ));
}

#[test]
fn rekey_offload_akm_matches_security() {
    assert_eq!(rekey_akm(WifiSecurityType::Wpa2Psk), Ieee80211AkmSuite::Psk);
    assert_eq!(
        rekey_akm(WifiSecurityType::Wpa2PskSha256),
        Ieee80211AkmSuite::PskSha256
    );
    assert_eq!(
        rekey_akm(WifiSecurityType::Wpa2Ent),
        Ieee80211AkmSuite::Ieee8021x
    );
    assert_eq!(
        rekey_akm(WifiSecurityType::Wpa2EntSha256),
        Ieee80211AkmSuite::Ieee8021xSha256
    );
    assert_eq!(rekey_akm(WifiSecurityType::Owe), Ieee80211AkmSuite::Owe);
    assert_eq!(rekey_akm(WifiSecurityType::Sae), Ieee80211AkmSuite::Sae);
    assert_eq!(
        rekey_akm(WifiSecurityType::SaeExtKey),
        Ieee80211AkmSuite::SaeGroupDependentHash
    );
    assert_eq!(rekey_akm(WifiSecurityType::FtPsk), Ieee80211AkmSuite::FtPsk);
    assert_eq!(rekey_akm(WifiSecurityType::FtSae), Ieee80211AkmSuite::FtSae);
    assert_eq!(
        rekey_akm(WifiSecurityType::FtSaeExtKey),
        Ieee80211AkmSuite::FtSaeGroupDependentHash
    );
}

#[test]
fn psk_mismatch_requires_fourway_and_ap_origin() {
    let psk = WifiSecurityType::Wpa2Psk;
    assert!(could_be_psk_mismatch(
        WifiState::Authenticating,
        psk,
        false,
        true,
        Some(true)
    ));
    assert!(!could_be_psk_mismatch(
        WifiState::Authenticating,
        psk,
        false,
        false,
        Some(true)
    ));
    assert!(!could_be_psk_mismatch(
        WifiState::Authenticating,
        psk,
        false,
        true,
        Some(false)
    ));
    assert!(!could_be_psk_mismatch(
        WifiState::Authenticating,
        psk,
        true,
        true,
        Some(true)
    ));
    assert!(!could_be_psk_mismatch(
        WifiState::Scanning,
        psk,
        false,
        true,
        Some(true)
    ));
    assert!(!could_be_psk_mismatch(
        WifiState::Authenticating,
        WifiSecurityType::Sae,
        false,
        true,
        Some(true)
    ));
}

#[test]
fn scan_events_do_not_rearm_the_authentication_timeout() {
    assert!(!is_authentication_progress(&Nl80211EventKind::ScanStart));
    assert!(!is_authentication_progress(
        &Nl80211EventKind::NewScanResults
    ));
    assert!(!is_authentication_progress(&Nl80211EventKind::Unknown(
        Nl80211Message::new(Nl80211Command::SchedScanResults, Vec::new())
    )));
    assert!(!is_authentication_progress(&Nl80211EventKind::Unknown(
        Nl80211Message::new(Nl80211Command::DelStation, Vec::new())
    )));
    // Authentication/4-way progress must still restart the timer.
    assert!(is_authentication_progress(
        &Nl80211EventKind::PortAuthorized
    ));
}

#[test]
fn association_loss_before_handshake_aborts_the_attempt() {
    assert!(association_lost_before_handshake(
        WifiState::Authenticating,
        true
    ));
    // Before the association response the event may be a delayed
    // teardown of the previous link, so it stays ignored.
    assert!(!association_lost_before_handshake(
        WifiState::Authenticating,
        false
    ));
    assert!(!association_lost_before_handshake(
        WifiState::ConnectedWithoutOffloadRekey,
        true
    ));
    assert!(!association_lost_before_handshake(
        WifiState::Scanning,
        true
    ));
}

#[test]
fn only_an_installed_ptk_makes_message_1_a_rekey() {
    let mut fw = WifiFourWayState::new_with_ap_ies(
        &[0u8; 32],
        WifiMicAlg::AesCmac,
        [0x03; 6],
        [0x04; 6],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert!(!is_ptk_rekey(None));
    // A Message 2 send failure leaves this unfinished state behind;
    // the retransmitted Message 1 must still cache the PMKSA.
    assert!(
        !is_ptk_rekey(Some(&fw)),
        "an unfinished handshake is not a live-link rekey"
    );
    // Once Message 3 installed the PTK, the same state is a rekey.
    fw.set_ptk([0x33; 48]);
    assert!(
        is_ptk_rekey(Some(&fw)),
        "an installed PTK means a live-link rekey"
    );
}

#[test]
fn port_authorized_only_applies_to_live_attempts() {
    assert!(port_authorized_applies(WifiState::Authenticating));
    assert!(port_authorized_applies(
        WifiState::ConnectedWithoutOffloadRekey
    ));
    assert!(!port_authorized_applies(WifiState::Scanning));
    assert!(!port_authorized_applies(WifiState::Failed));
    assert!(!port_authorized_applies(WifiState::FailedAuthentication));
    assert!(!port_authorized_applies(WifiState::Init));
}

fn raw_message(message: Nl80211Message) -> Nl80211EventMsg {
    use genetlink::RawGenlMessage;
    use netlink_packet_core::NetlinkMessage;
    use netlink_packet_generic::GenlMessage;

    let mut genl = GenlMessage::from_payload(message);
    genl.set_resolved_family_id(0x32);
    let raw =
        RawGenlMessage::from_genlmsg(genl).expect("serialize nl80211 message");
    NetlinkMessage::new(
        netlink_packet_core::NetlinkHeader::default(),
        NetlinkPayload::InnerMessage(raw),
    )
}

// Test scaffolding only: netlink wire-format parsing and serialization
// are owned by netlink-packet-nl80211. This helper exercises shuli's
// raw fallback when the typed message is malformed.
fn raw_message_with_payload(
    cmd: Nl80211Command,
    payload: Vec<u8>,
) -> Nl80211EventMsg {
    use genetlink::RawGenlMessage;
    use netlink_packet_core::NetlinkMessage;
    use netlink_packet_generic::GenlHeader;

    let raw = RawGenlMessage::new(
        GenlHeader {
            cmd: cmd.into(),
            version: 0,
        },
        payload,
        0,
    );
    NetlinkMessage::new(
        netlink_packet_core::NetlinkHeader::default(),
        NetlinkPayload::InnerMessage(raw),
    )
}

#[test]
fn disconnect_origin_uses_the_kernel_flag() {
    let local = [0xaa; ETH_ALEN];
    let without_flag = raw_message(Nl80211Message::new(
        Nl80211Command::Disconnect,
        Vec::new(),
    ));
    assert_eq!(
        disconnect_info_from_message(&without_flag, local).from_ap,
        Some(false)
    );

    let with_flag = raw_message(Nl80211Message::new(
        Nl80211Command::Disconnect,
        vec![Nl80211Attr::DisconnectedByAp],
    ));
    assert_eq!(
        disconnect_info_from_message(&with_flag, local).from_ap,
        Some(true)
    );
}

#[test]
fn management_disconnect_extracts_source_and_reason() {
    let local = [0xaa; ETH_ALEN];
    let ap = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let reason = 4u16;
    let mut frame = vec![0u8; 26];
    frame[10..16].copy_from_slice(&ap);
    frame[24..26].copy_from_slice(&reason.to_le_bytes());

    let msg = raw_message(Nl80211Message::new(
        Nl80211Command::UnprotDisassociate,
        vec![Nl80211Attr::Frame(frame.clone())],
    ));
    let info = disconnect_info_from_message(&msg, local);
    assert_eq!(info.from_ap, Some(true));
    assert_eq!(
        info.reason,
        Some(Ieee80211ReasonCode::DisassocDueToInactivity)
    );

    // A locally generated teardown has our own source address.
    frame[10..16].copy_from_slice(&local);
    let msg = raw_message(Nl80211Message::new(
        Nl80211Command::Disassociate,
        vec![Nl80211Attr::Frame(frame)],
    ));
    let info = disconnect_info_from_message(&msg, local);
    assert_eq!(info.from_ap, Some(false));
    assert_eq!(
        info.reason,
        Some(Ieee80211ReasonCode::DisassocDueToInactivity)
    );
}

#[test]
fn management_disconnect_rejects_truncated_frames() {
    let local = [0xaa; ETH_ALEN];
    for (len, from_ap, reason) in [
        (0, None, None),
        (15, None, None),
        (16, Some(true), None),
        (25, Some(true), None),
    ] {
        let msg = raw_message(Nl80211Message::new(
            Nl80211Command::Deauthenticate,
            vec![Nl80211Attr::Frame(vec![0; len])],
        ));
        let info = disconnect_info_from_message(&msg, local);
        assert_eq!(info.from_ap, from_ap, "frame length {len}");
        assert_eq!(info.reason, reason, "frame length {len}");
    }
}

#[test]
fn malformed_disconnect_messages_keep_the_default_info() {
    let local = [0xaa; ETH_ALEN];
    // An attribute with a length larger than the buffer.
    let msg = raw_message_with_payload(
        Nl80211Command::Deauthenticate,
        vec![0x00, 0x40, 0x00, 0x00],
    );
    let info = disconnect_info_from_message(&msg, local);
    assert_eq!(info.reason, None);
    assert_eq!(info.from_ap, None);
}

#[test]
fn port_authorized_decisions_separate_fullmac_and_stale_events() {
    for state in [
        WifiState::Authenticating,
        WifiState::ConnectedWithoutOffloadRekey,
        WifiState::ConnectedWithOffloadRekey,
    ] {
        assert_eq!(
            port_authorized_action(MlmeMode::SoftMac, state),
            PortAuthorizedAction::MarkConnected,
            "{state:?}"
        );
        assert_eq!(
            port_authorized_action(MlmeMode::FullMac, state),
            PortAuthorizedAction::IgnoreFullMac,
            "{state:?}"
        );
    }
    for state in [
        WifiState::Init,
        WifiState::Scanning,
        WifiState::SchedScanWait,
        WifiState::Failed,
        WifiState::FailedAuthentication,
    ] {
        assert_eq!(
            port_authorized_action(MlmeMode::SoftMac, state),
            PortAuthorizedAction::IgnoreStale,
            "{state:?}"
        );
    }
}

#[test]
fn firmware_roam_only_requires_a_reconnect_on_fullmac() {
    assert!(firmware_roam_requires_reconnect(MlmeMode::FullMac));
    assert!(!firmware_roam_requires_reconnect(MlmeMode::SoftMac));
}

#[test]
fn msg4_tx_status_requires_ack_and_matching_frame() {
    let msg4 = vec![0x02, 0x03, 0x00, 0x5f, 0x02, 0x03, 0x0a];
    let mut frame = vec![
        0xe8, 0x4e, 0x06, 0xaf, 0xd8, 0x53, // destination
        0xe8, 0x4e, 0x06, 0xad, 0x15, 0xb6, // source
        0x88, 0x8e, // EtherType PAE
    ];
    frame.extend_from_slice(&msg4);
    let status = Nl80211Message::new(
        Nl80211Command::ControlPortFrameTxStatus,
        vec![Nl80211Attr::Frame(frame), Nl80211Attr::Ack],
    );
    assert!(msg4_tx_status_matches(&status, &msg4));

    let no_ack = Nl80211Message::new(
        Nl80211Command::ControlPortFrameTxStatus,
        vec![Nl80211Attr::Frame({
            let mut frame = vec![0u8; 14];
            frame.extend_from_slice(&msg4);
            frame
        })],
    );
    assert!(!msg4_tx_status_matches(&no_ack, &msg4));

    let other_msg4 = Nl80211Message::new(
        Nl80211Command::ControlPortFrameTxStatus,
        vec![
            Nl80211Attr::Frame({
                let mut frame = vec![0u8; 14];
                frame.extend_from_slice(&[0x02, 0x03, 0x00, 0x5f]);
                frame
            }),
            Nl80211Attr::Ack,
        ],
    );
    assert!(!msg4_tx_status_matches(&other_msg4, &msg4));

    assert_eq!(
        control_port_tx_status(&Nl80211Message::new(
            Nl80211Command::ControlPortFrame,
            vec![],
        )),
        None
    );
}
