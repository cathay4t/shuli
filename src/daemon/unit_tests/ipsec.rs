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

#[test]
fn rekey_keeps_routes_adopted_by_the_replacement_child() {
    let route = (IpAddr::V4(Ipv4Addr::new(10, 99, 0, 0)), 24, 42);
    let old = vec![route];
    let replacement = vec![route];
    assert!(routes_to_remove(&old, &replacement).is_empty());
    assert_eq!(routes_to_remove(&old, &[]), vec![route]);
}
