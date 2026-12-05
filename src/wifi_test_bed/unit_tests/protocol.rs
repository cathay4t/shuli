// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn status_message_has_machine_readable_fields() {
    let message = status(
        "open",
        "data_ready",
        [("bssid".to_string(), json!("02:00:00:00:00:01"))]
            .into_iter()
            .collect(),
    );
    assert_eq!(field_str(&message, "type"), Some("status"));
    assert_eq!(field_str(&message, "case"), Some("open"));
    assert_eq!(field_str(&message, "state"), Some("data_ready"));
    assert_eq!(field_str(&message, "bssid"), Some("02:00:00:00:00:01"));
}
