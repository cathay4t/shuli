// SPDX-License-Identifier: Apache-2.0

use wl_nl80211::Nl80211KeyAttr;

use super::*;
use crate::config::SaePwe;

#[test]
fn connected_wait_is_bounded_by_the_post_connect_deadline() {
    let now = std::time::Instant::now();
    let delay = std::time::Duration::from_secs(POST_CONNECT_SCAN_DELAY_SECS);

    // A post-connect deadline sooner than the background cadence
    // bounds the wait.
    assert_eq!(
        connected_wait_duration(now, true, true, Some(now + delay)),
        Some(delay)
    );
    // The signal poll (no CQM) is shorter than the deadline: the
    // poll still wins.
    assert_eq!(
        connected_wait_duration(
            now,
            true,
            false,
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
            Some(now - std::time::Duration::from_secs(1))
        ),
        Some(std::time::Duration::ZERO)
    );
    // No post-connect scan and no managed roaming: event-driven.
    assert_eq!(connected_wait_duration(now, false, false, None), None);
}

#[test]
fn ft_reassoc_rsnxe_follows_sae_pwe_mode() {
    let cases = [
        (SecurityType::FtSae, SaePwe::Auto, false, None, false),
        (SecurityType::FtSae, SaePwe::Auto, true, None, true),
        (SecurityType::FtSae, SaePwe::H2E, false, None, true),
        (SecurityType::FtSae, SaePwe::HnP, true, None, false),
        (SecurityType::FtSaeExtKey, SaePwe::Auto, true, None, true),
        (SecurityType::FtSae, SaePwe::Auto, false, Some("corp"), true),
        (SecurityType::FtPsk, SaePwe::Auto, true, None, false),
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
