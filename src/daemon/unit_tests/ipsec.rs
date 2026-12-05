// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;

use super::*;

#[test]
fn route_source_ip_picks_the_loopback_address() {
    assert_eq!(
        route_source_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
}
