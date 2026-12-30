// SPDX-License-Identifier: Apache-2.0

use wl_nl80211::Nl80211KeyAttr;

use super::*;
use crate::config::WifiSaePwe;

#[test]
fn management_frames_must_come_from_the_connected_bss() {
    let ap = [0x02, 0, 0, 0, 0, 0x11];
    let other = [0x02, 0, 0, 0, 0, 0x22];
    let sta = [0x02, 0, 0, 0, 0, 0x33];
    let valid =
        Ieee80211MgmtHeader::new(Ieee80211FrameTypeMgmt::Action, sta, ap, ap);
    assert!(management_frame_from_current_ap(&valid, ap));

    let spoofed_sa = Ieee80211MgmtHeader::new(
        Ieee80211FrameTypeMgmt::Action,
        sta,
        other,
        ap,
    );
    assert!(!management_frame_from_current_ap(&spoofed_sa, ap));

    let wrong_bssid = Ieee80211MgmtHeader::new(
        Ieee80211FrameTypeMgmt::Action,
        sta,
        ap,
        other,
    );
    assert!(!management_frame_from_current_ap(&wrong_bssid, ap));
}

#[test]
fn connected_wait_is_bounded_by_the_post_connect_deadline() {
    let now = std::time::Instant::now();
    let delay = std::time::Duration::from_secs(POST_CONNECT_SCAN_DELAY_SECS);

    // A post-connect deadline sooner than the background cadence
    // bounds the wait.
    assert_eq!(
        connected_wait_duration(
            now,
            true,
            true,
            SignalPollInterval::Idle,
            Some(now + delay)
        ),
        Some(delay)
    );
    // The signal poll (no CQM) is shorter than the deadline: the
    // poll still wins. The near-edge cadence is the short one.
    assert_eq!(
        connected_wait_duration(
            now,
            true,
            false,
            SignalPollInterval::NearEdge,
            Some(now + std::time::Duration::from_secs(60))
        ),
        Some(std::time::Duration::from_secs(
            crate::client::ROAM_SIGNAL_CHECK_SECS
        ))
    );
    // A deadline in the past fires immediately.
    assert_eq!(
        connected_wait_duration(
            now,
            true,
            true,
            SignalPollInterval::NearEdge,
            Some(now - std::time::Duration::from_secs(1))
        ),
        Some(std::time::Duration::ZERO)
    );
    // No post-connect scan and no managed roaming: event-driven.
    assert_eq!(
        connected_wait_duration(
            now,
            false,
            false,
            SignalPollInterval::NearEdge,
            None
        ),
        None
    );
}

#[test]
fn signal_poll_interval_switches_at_the_near_edge_boundary() {
    let threshold = -70;
    let boundary = threshold + crate::client::ROAM_SIGNAL_NEAR_EDGE_DB;

    assert_eq!(
        signal_poll_interval(threshold, boundary - 1),
        SignalPollInterval::NearEdge
    );
    assert_eq!(
        signal_poll_interval(threshold, boundary),
        SignalPollInterval::Idle
    );
    assert_eq!(
        signal_poll_interval(threshold, threshold - 5),
        SignalPollInterval::NearEdge
    );
    assert_eq!(
        signal_poll_interval(threshold, threshold + 20),
        SignalPollInterval::Idle
    );
    assert_eq!(
        SignalPollInterval::NearEdge.secs(),
        crate::client::ROAM_SIGNAL_CHECK_SECS
    );
    assert_eq!(
        SignalPollInterval::Idle.secs(),
        crate::client::ROAM_SIGNAL_IDLE_CHECK_SECS
    );
}

#[test]
fn ft_reassoc_rsnxe_follows_sae_pwe_mode() {
    let cases = [
        (
            WifiSecurityType::FtSae,
            WifiSaePwe::Auto,
            false,
            None,
            false,
        ),
        (WifiSecurityType::FtSae, WifiSaePwe::Auto, true, None, true),
        (WifiSecurityType::FtSae, WifiSaePwe::H2E, false, None, true),
        (WifiSecurityType::FtSae, WifiSaePwe::HnP, true, None, false),
        (
            WifiSecurityType::FtSaeExtKey,
            WifiSaePwe::Auto,
            true,
            None,
            true,
        ),
        (
            WifiSecurityType::FtSae,
            WifiSaePwe::Auto,
            false,
            Some("corp"),
            true,
        ),
        (WifiSecurityType::FtPsk, WifiSaePwe::Auto, true, None, false),
    ];
    for (security, sae_pwe, ap_h2e, password_id, expected) in cases {
        assert_eq!(
            ft_reassoc_uses_rsnxe(security, sae_pwe, ap_h2e, password_id),
            expected,
            "security={security:?} sae_pwe={sae_pwe:?} ap_h2e={ap_h2e} \
             password_id={password_id:?}"
        );
    }
}

#[test]
fn ft_mgmt_keys_use_the_negotiated_bip_cipher() {
    let attrs = ft_igtk_attrs(
        1,
        vec![0x11; 32],
        4,
        vec![0; 6],
        Ieee80211CipherSuite::BipGmac256,
    );
    assert_eq!(
        key_cipher(&attrs),
        Some(u32::from(Ieee80211CipherSuite::BipGmac256))
    );

    let attrs = ft_bigtk_attrs(
        1,
        vec![0x22; 32],
        6,
        vec![0; 6],
        Ieee80211CipherSuite::BipCmac256,
    );
    assert_eq!(
        key_cipher(&attrs),
        Some(u32::from(Ieee80211CipherSuite::BipCmac256))
    );
}

fn key_cipher(attrs: &[Nl80211Attr]) -> Option<u32> {
    attrs.iter().find_map(|attr| {
        let Nl80211Attr::Key(key) = attr else {
            return None;
        };
        key.iter().find_map(|attr| match attr {
            Nl80211KeyAttr::Cipher(cipher) => Some(*cipher),
            _ => None,
        })
    })
}
