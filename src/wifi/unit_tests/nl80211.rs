// SPDX-License-Identifier: Apache-2.0

use netlink_packet_core::{NLA_F_NESTED, Nla};
use wl_nl80211::Nl80211Attr;

use super::{
    extract_rsn_from_ies, hidden_scan_ies_attr, rsn_from_req_ie_or,
    scan_ssids_attr,
};

const FALLBACK: &[u8] = &[48, 2, 0x01, 0x00];
const REQUEST_RSN: &[u8] = &[48, 2, 0x02, 0x00];

#[test]
fn rsne_extraction_skips_other_elements_and_keeps_the_header() {
    let ies = [
        &[221, 3, 0x00, 0x0f, 0xac][..],
        REQUEST_RSN,
        &[221, 2, 0xaa, 0xbb][..],
    ]
    .concat();
    assert_eq!(extract_rsn_from_ies(&ies), Some(REQUEST_RSN.to_vec()));
}

#[test]
fn rsne_extraction_rejects_truncated_elements_and_missing_rsne() {
    assert_eq!(extract_rsn_from_ies(&[]), None);
    assert_eq!(extract_rsn_from_ies(&[48]), None);
    assert_eq!(extract_rsn_from_ies(&[48, 4, 0x01, 0x00]), None);
    assert_eq!(extract_rsn_from_ies(&[221, 2, 0xaa, 0xbb]), None);
}

#[test]
fn fullmac_req_ie_falls_back_to_the_locally_built_rsne() {
    assert_eq!(rsn_from_req_ie_or(None, FALLBACK), FALLBACK.to_vec());
    assert_eq!(
        rsn_from_req_ie_or(Some(&[221, 2, 0xaa, 0xbb]), FALLBACK),
        FALLBACK.to_vec()
    );
    assert_eq!(
        rsn_from_req_ie_or(Some(&[221, 2, 0xaa, 0xbb, 48, 4, 0]), FALLBACK),
        FALLBACK.to_vec()
    );
    let ies = [&[221, 2, 0xaa, 0xbb][..], REQUEST_RSN].concat();
    assert_eq!(
        rsn_from_req_ie_or(Some(&ies), FALLBACK),
        REQUEST_RSN.to_vec()
    );
}

#[test]
fn scan_ssid_list_is_emitted_as_a_nested_attribute() {
    let attr = scan_ssids_attr(&["Test-WIFI".to_string(), String::new()]);
    let Nl80211Attr::Other(attr) = attr else {
        panic!("expected a raw scan SSID attribute");
    };
    assert_eq!(attr.kind(), 45 | NLA_F_NESTED);
    assert_eq!(
        attr.value(),
        &[
            0x0d, 0x00, 0x01, 0x00, b'T', b'e', b's', b't', b'-', b'W', b'I',
            b'F', b'I', 0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00,
        ]
    );
}

#[test]
fn hidden_scan_ies_carry_the_probe_template_capabilities() {
    let Nl80211Attr::Ie(ies) = hidden_scan_ies_attr() else {
        panic!("expected scan IEs");
    };
    assert_eq!(
        ies,
        vec![
            0x7f, 0x0b, 0x04, 0x00, 0x0a, 0x02, 0x01, 0x00, 0x40, 0x40, 0x00,
            0x00, 0x20, 0xdd, 0x08, 0x50, 0x6f, 0x9a, 0x09, 0x02, 0x02, 0x00,
            0x00,
        ]
    );
}
