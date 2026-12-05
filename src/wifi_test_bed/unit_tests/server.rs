// SPDX-License-Identifier: Apache-2.0

use super::{expected_ap_rejection_metric, rejection_detail};
use crate::cases;

fn case(name: &str) -> cases::Case {
    cases::selected(&[name.to_string()])
        .expect("select case")
        .remove(0)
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
