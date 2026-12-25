// SPDX-License-Identifier: Apache-2.0

use std::{net::Ipv4Addr, time::Duration};

use super::*;
use crate::config::{EncryptionAlgorithm, IpsecIpNet};

fn child() -> IpsecChildSaHandle {
    IpsecChildSaHandle {
        local_spi: 1,
        remote_spi: 2,
        encryption: EncryptionAlgorithm::AesGcm16_128,
        integrity: None,
        esn: false,
        mode: IpsecChildMode::Transport,
        local_selectors: Vec::new(),
        remote_selectors: Vec::new(),
        outbound_key: zeroize::Zeroizing::new(Vec::new()),
        outbound_integrity_key: None,
        inbound_key: zeroize::Zeroizing::new(Vec::new()),
        inbound_integrity_key: None,
    }
}

fn spec(mode: IpsecChildMode, if_id: u32) -> XfrmInstallSpec {
    XfrmInstallSpec {
        interface: None,
        if_id,
        reqid: 7,
        local_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        remote_address: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        mode,
        lifetime: Duration::from_secs(60),
        priority: 100,
        replay_window: 32,
        mark: None,
        mark_mask: 0,
        forward: false,
        nat_t: false,
    }
}

#[test]
fn policy_if_id_matches_the_state_without_an_xfrm_interface() {
    let local = IpsecTrafficSelector::host(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let remote =
        IpsecTrafficSelector::host(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    for mode in [IpsecChildMode::Transport, IpsecChildMode::Tunnel] {
        let record =
            build(Direction::Out, local, remote, &spec(mode, 42), &child())
                .unwrap();
        assert_eq!(record.if_id, 42, "{mode:?}");
        assert!(
            record
                .message
                .attributes
                .iter()
                .any(|attr| matches!(attr, XfrmAttribute::IfId(42))),
            "{mode:?}"
        );
    }

    // A zero if_id stays absent, matching the state builder.
    let record = build(
        Direction::Out,
        local,
        remote,
        &spec(IpsecChildMode::Transport, 0),
        &child(),
    )
    .unwrap();
    assert_eq!(record.if_id, 0);
    assert!(
        !record
            .message
            .attributes
            .iter()
            .any(|attr| matches!(attr, XfrmAttribute::IfId(_)))
    );
}

#[test]
fn prefix_selectors_use_the_common_prefix() {
    let net = |addr: Ipv4Addr, prefix: u8| {
        IpsecTrafficSelector::net(
            IpsecIpNet::new(IpAddr::V4(addr), prefix).unwrap(),
        )
    };
    let spec = spec(IpsecChildMode::Tunnel, 0);
    let record = build(
        Direction::Out,
        net(Ipv4Addr::new(10, 0, 0, 0), 8),
        net(Ipv4Addr::new(10, 20, 0, 0), 16),
        &spec,
        &child(),
    )
    .unwrap();
    assert_eq!(record.selector.prefixlen_s, 8);
    assert_eq!(record.selector.prefixlen_d, 16);
}

#[test]
fn policy_mark_is_part_of_the_ownership_key() {
    let local = IpsecTrafficSelector::host(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let remote =
        IpsecTrafficSelector::host(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    let mut marked = spec(IpsecChildMode::Tunnel, 7);
    marked.mark = Some(0x42);
    marked.mark_mask = 0xff;
    let first =
        build(Direction::Out, local, remote, &marked, &child()).unwrap();
    let mut second = first.clone();
    second.id = 99;
    assert!(first.same_policy(&second));
    assert_eq!(first.mark, Some(0x42));
    assert_eq!(first.mark_mask, 0xff);
    assert!(first.message.attributes.iter().any(|attr| matches!(
        attr,
        XfrmAttribute::Mark(mark)
            if mark.value == 0x42 && mark.mask == 0xff
    )));

    second.mark = Some(0x43);
    assert!(!first.same_policy(&second));
}
