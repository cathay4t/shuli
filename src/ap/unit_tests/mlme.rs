// SPDX-License-Identifier: Apache-2.0

use shuli_core::{Ieee80211FtIe, mdie, parse_ftie};

use super::*;

fn assoc_frame(
    reassoc: bool,
    capability: u16,
    listen_interval: u16,
    ies: &[u8],
) -> Vec<u8> {
    let mut raw = vec![0u8; 24];
    raw.extend_from_slice(&capability.to_le_bytes());
    raw.extend_from_slice(&listen_interval.to_le_bytes());
    if reassoc {
        raw.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
    }
    raw.extend_from_slice(ies);
    raw
}

fn phy(ht: bool, vht: bool, he: bool, eht: bool) -> StationPhyCapabilities {
    StationPhyCapabilities {
        ht: ht.then_some(vec![0; 26]),
        vht: vht.then_some(vec![0; 12]),
        he: he.then_some(vec![0; 17]),
        eht: eht.then_some(vec![0; 11]),
        wmm: false,
    }
}

fn policy() -> AssocPolicy {
    AssocPolicy {
        acl_allowed: true,
        station_count: 0,
        station_present: false,
        max_num_sta: 8,
        max_listen_interval: 10,
        require_ht: false,
        require_vht: false,
        require_he: false,
        require_eht: false,
    }
}

#[test]
fn authentication_request_parsing_is_bounds_checked() {
    let mut raw = vec![0u8; 30];
    raw[24..26].copy_from_slice(&3u16.to_le_bytes());
    raw[26..28].copy_from_slice(&1u16.to_le_bytes());
    raw[28..30].copy_from_slice(&0u16.to_le_bytes());
    raw.extend_from_slice(&[9, 8, 7]);
    let request = AuthRequest::parse(&raw).expect("parse authentication");
    assert_eq!(request.algorithm, 3);
    assert_eq!(request.transaction, 1);
    assert_eq!(request.status, 0);
    assert_eq!(request.payload, &[9, 8, 7]);
    assert_eq!(AuthRequest::parse(&raw[..29]), None);
}

#[test]
fn association_request_parsing_handles_assoc_and_reassoc_layouts() {
    let ies = [1, 0, 2, 4, 3, 4];
    let assoc_raw = assoc_frame(false, 0x1234, 7, &ies);
    let assoc =
        AssocRequest::parse(&assoc_raw, false).expect("parse association");
    assert!(!assoc.reassoc);
    assert_eq!(assoc.capability, 0x1234);
    assert_eq!(assoc.listen_interval, 7);
    assert_eq!(assoc.ies, ies);

    let reassoc_raw = assoc_frame(true, 0x5678, 11, &ies);
    let reassoc =
        AssocRequest::parse(&reassoc_raw, true).expect("parse reassociation");
    assert!(reassoc.reassoc);
    assert_eq!(reassoc.capability, 0x5678);
    assert_eq!(reassoc.listen_interval, 11);
    assert_eq!(reassoc.ies, ies);

    assert!(
        AssocRequest::parse(&assoc_frame(false, 0, 0, &[])[..27], false)
            .is_none()
    );
    assert!(
        AssocRequest::parse(&assoc_frame(true, 0, 0, &[])[..33], true)
            .is_none()
    );
}

#[test]
fn common_admission_rejects_acl_and_capacity_but_allows_reassociation() {
    assert_eq!(admission(true, 0, false, 1), Ok(()));
    assert_eq!(admission(false, 0, false, 1), Err(AdmissionReject::Acl));
    assert_eq!(admission(true, 1, false, 1), Err(AdmissionReject::Capacity));
    assert_eq!(admission(true, 1, true, 1), Ok(()));
}

#[test]
fn association_checks_each_rejection_in_protocol_order() {
    let no_phy = phy(false, false, false, false);
    let request = AssocRequest {
        reassoc: false,
        capability: 0,
        listen_interval: 11,
        ies: &[],
    };
    assert_eq!(
        check_assoc(policy(), &request, &no_phy),
        Err(AssocReject::ListenInterval)
    );

    let request = AssocRequest {
        listen_interval: 10,
        ..request
    };
    for (required, expected) in [
        ("ht", AssocReject::Ht),
        ("vht", AssocReject::Vht),
        ("he", AssocReject::He),
        ("eht", AssocReject::Eht),
    ] {
        let mut policy = policy();
        match required {
            "ht" => policy.require_ht = true,
            "vht" => policy.require_vht = true,
            "he" => policy.require_he = true,
            _ => policy.require_eht = true,
        }
        assert_eq!(check_assoc(policy, &request, &no_phy), Err(expected));
    }

    let mut policy = policy();
    policy.acl_allowed = false;
    assert_eq!(
        check_assoc(policy, &request, &no_phy),
        Err(AssocReject::Acl)
    );
    policy.acl_allowed = true;
    policy.station_count = policy.max_num_sta as usize;
    assert_eq!(
        check_assoc(policy, &request, &no_phy),
        Err(AssocReject::Capacity)
    );
    policy.station_present = true;
    assert_eq!(check_assoc(policy, &request, &no_phy), Ok(()));
}

#[test]
fn aid_allocation_wraps_and_skips_used_slots() {
    let mut next = 2006;
    let used = |aid| aid >= 2006;
    assert_eq!(allocate_aid(&mut next, 2007, used), Some(1));
    assert_eq!(next, 2);

    let mut next = 1;
    let used = |aid| aid == 1 || aid == 2;
    assert_eq!(allocate_aid(&mut next, 2007, used), Some(3));
    assert_eq!(next, 4);

    let mut next = 1;
    assert_eq!(allocate_aid(&mut next, 3, |_| true), None);
    assert_eq!(next, 1);
}

#[test]
fn sae_commit_checks_pwe_and_group() {
    assert!(!sae_pwe_allowed(ApSaePwe::H2E, false));
    assert!(!sae_pwe_allowed(ApSaePwe::HnP, true));
    assert!(sae_pwe_allowed(ApSaePwe::Auto, true));
    assert!(sae_pwe_allowed(ApSaePwe::Auto, false));
    assert!(!sae_group_allowed(&[19], 20));
    assert!(sae_group_allowed(&[19], 19));
}

fn ftie(r0kh_id: &[u8], r1kh_id: [u8; 6]) -> Ieee80211FtIe {
    let mut body = vec![0u8; 82];
    body.push(1);
    body.push(6);
    body.extend_from_slice(&r1kh_id);
    body.push(3);
    body.push(r0kh_id.len() as u8);
    body.extend_from_slice(r0kh_id);
    parse_ftie(&body).expect("parse FTIE")
}

#[test]
fn ft_key_holders_must_match_the_current_ap() {
    let bssid = [0x02, 0, 0, 0, 1, 0];
    let r0kh = b"r0kh";
    assert!(ft_key_holders_match(&ftie(r0kh, bssid), bssid, r0kh));
    assert!(!ft_key_holders_match(
        &ftie(r0kh, [0x02, 0, 0, 0, 2, 0]),
        bssid,
        r0kh,
    ));
    assert!(!ft_key_holders_match(&ftie(b"other", bssid), bssid, r0kh,));
}

#[test]
fn ft_mdie_and_inactivity_boundaries_are_checked() {
    let mdie = mdie([0x11, 0x22], 1);
    assert!(ft_mdie_matches(&mdie, [0x11, 0x22]));
    assert!(!ft_mdie_matches(&mdie, [0x11, 0x23]));
    assert!(!ft_mdie_matches(&[0, 0], [0x11, 0x22]));

    assert!(!inactivity_expired(4999, 5));
    assert!(inactivity_expired(5000, 5));
    assert!(!inactivity_expired(u32::MAX, 0));
}
