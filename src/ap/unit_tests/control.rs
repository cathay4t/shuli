// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn parse_hostapd_style_commands() {
    assert_eq!(
        ApControlRequest::parse("DISASSOCIATE 02:00:00:00:00:01 reason=4")
            .unwrap(),
        ApControlRequest::Disassociate {
            mac: [0x02, 0, 0, 0, 0, 1],
            reason: 4,
        }
    );
    assert_eq!(
        ApControlRequest::parse("DISABLE").unwrap(),
        ApControlRequest::Disable(None)
    );
    assert_eq!(
        ApControlRequest::parse("PMKSA_FLUSH").unwrap(),
        ApControlRequest::PmksaFlush(None)
    );
    assert_eq!(
        ApControlRequest::parse(
            "BSS_TM_REQ 02:00:00:00:00:01 pref=1 \
             neighbor=02:00:00:00:03:00,0,81,1,10"
        )
        .unwrap(),
        ApControlRequest::BssTmReq {
            mac: [0x02, 0, 0, 0, 0, 1],
            args: vec![
                "pref=1".to_string(),
                "neighbor=02:00:00:00:03:00,0,81,1,10".to_string()
            ],
        }
    );
}

#[test]
fn request_roundtrip() {
    let requests = [
        ApControlRequest::Status,
        ApControlRequest::Disable(Some("wifi_ap".to_string())),
        ApControlRequest::Enable(None),
        ApControlRequest::Disassociate {
            mac: [0x02, 0, 0, 0, 0, 1],
            reason: 4,
        },
        ApControlRequest::PmksaFlush(None),
        ApControlRequest::SaQuery([0x02, 0, 0, 0, 0, 1]),
        ApControlRequest::Stop,
    ];
    for request in requests {
        let line = format_request(&request);
        assert_eq!(ApControlRequest::parse(&line).unwrap(), request);
    }
}
