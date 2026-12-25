// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::{
    XfrmInstallSpec,
    config::{EncryptionAlgorithm, IpsecIpNet, IpsecTrafficSelector},
};

fn child() -> IpsecChildSaHandle {
    let local = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    IpsecChildSaHandle {
        local_spi: 0x1122_3344,
        remote_spi: 0x5566_7788,
        encryption: EncryptionAlgorithm::AesGcm16_256,
        integrity: None,
        esn: false,
        mode: IpsecChildMode::Tunnel,
        local_selectors: vec![IpsecTrafficSelector::net(
            IpsecIpNet::new(local, 24).unwrap(),
        )],
        remote_selectors: vec![IpsecTrafficSelector::net(
            IpsecIpNet::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), 24)
                .unwrap(),
        )],
        outbound_key: zeroize::Zeroizing::new(vec![1; 36]),
        outbound_integrity_key: None,
        inbound_key: zeroize::Zeroizing::new(vec![2; 36]),
        inbound_integrity_key: None,
    }
}

fn spec(mode: IpsecChildMode) -> XfrmInstallSpec {
    XfrmInstallSpec {
        interface: None,
        if_id: 0,
        reqid: 1,
        local_address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        remote_address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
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
fn state_spis_and_tunnel_selectors_follow_ikev2_directions() {
    let child = child();
    let outbound = build(&child, &spec(IpsecChildMode::Tunnel), true).unwrap();
    assert_eq!(outbound.user_sa_info.id.spi, child.remote_spi);
    assert_eq!(
        outbound.user_sa_info.selector.saddr,
        XfrmAddress::from(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)))
    );
    assert_eq!(
        outbound.user_sa_info.selector.daddr,
        XfrmAddress::from(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 0)))
    );
    assert_eq!(outbound.user_sa_info.selector.prefixlen_s, 24);
    assert_eq!(outbound.user_sa_info.selector.prefixlen_d, 24);

    let inbound = build(&child, &spec(IpsecChildMode::Tunnel), false).unwrap();
    assert_eq!(inbound.user_sa_info.id.spi, child.local_spi);
    assert_eq!(
        inbound.user_sa_info.selector.saddr,
        XfrmAddress::from(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 0)))
    );
    assert_eq!(
        inbound.user_sa_info.selector.daddr,
        XfrmAddress::from(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)))
    );
}

#[test]
fn esn_state_sets_flag_and_zero_legacy_replay_window() {
    let mut child = child();
    child.esn = true;
    let outbound = build(&child, &spec(IpsecChildMode::Tunnel), true).unwrap();
    assert_eq!(outbound.user_sa_info.replay_window, 0);
    assert!(outbound.user_sa_info.flags.contains(XfrmStateFlags::Esn));
    assert!(outbound.attributes.iter().any(|attr| matches!(
        attr,
        XfrmAttribute::ReplayEsnValue(state) if state.replay_window == 32
    )));
}

#[test]
fn transport_state_selector_uses_underlay_addresses() {
    let child = child();
    let outbound =
        build(&child, &spec(IpsecChildMode::Transport), true).unwrap();
    assert_eq!(
        outbound.user_sa_info.selector.saddr,
        XfrmAddress::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(
        outbound.user_sa_info.selector.daddr,
        XfrmAddress::from(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );
}
