// SPDX-License-Identifier: Apache-2.0

use super::{
    alternate_btm_bssid, expected_ap_rejection_metric, rejection_detail,
};
use crate::cases;

fn case(name: &str) -> cases::Case {
    cases::selected(&[name.to_string()])
        .expect("select case")
        .remove(0)
}

#[test]
fn btm_roam_includes_the_primary_bss_as_an_alternate() {
    let okc = case("okc-roam");
    let primary = [0x02, 0, 0, 0, 0, 0x11];
    let second = okc.bsses[1].bssid.clone().expect("second BSSID");
    assert_eq!(
        alternate_btm_bssid(&okc, &second, primary),
        Some("02:00:00:00:00:11".to_string())
    );
    assert_eq!(
        alternate_btm_bssid(&okc, "02:00:00:00:00:11", primary),
        Some(second.to_ascii_lowercase())
    );
}

#[test]
fn driver_hidden_rejections_are_validated_at_the_ap() {
    let acl = case("acl-deny");
    assert_eq!(expected_ap_rejection_metric(&acl), Some("acl_rejections"));
    assert_eq!(rejection_detail(&acl), "MAC policy rejected the station");

    let limit = case("max-num-sta");
    assert_eq!(
        expected_ap_rejection_metric(&limit),
        Some("max_num_sta_rejections")
    );
    assert_eq!(
        rejection_detail(&limit),
        "maximum station count rejected the station"
    );

    let listen = case("max-listen-interval");
    assert_eq!(expected_ap_rejection_metric(&listen), None);
    assert_eq!(
        rejection_detail(&listen),
        "listen interval rejected the station"
    );
}
