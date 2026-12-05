// SPDX-License-Identifier: Apache-2.0

use mozim::DhcpV4ClasslessRoute;

use super::*;

#[test]
fn classless_routes_override_the_router_option() {
    let mut lease = DhcpV4Lease::default();
    lease.gateways = Some(vec![Ipv4Addr::new(192, 0, 2, 254)]);
    assert_eq!(
        dhcp_routes(&lease),
        vec![(Ipv4Addr::UNSPECIFIED, 0, Ipv4Addr::new(192, 0, 2, 254))]
    );

    lease.classless_routes = Some(vec![
        DhcpV4ClasslessRoute {
            destination: Ipv4Addr::UNSPECIFIED,
            prefix_length: 0,
            router: Ipv4Addr::new(198, 51, 100, 1),
        },
        DhcpV4ClasslessRoute {
            destination: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 8,
            router: Ipv4Addr::new(198, 51, 100, 2),
        },
    ]);
    assert_eq!(
        dhcp_routes(&lease),
        vec![
            (Ipv4Addr::UNSPECIFIED, 0, Ipv4Addr::new(198, 51, 100, 1)),
            (
                Ipv4Addr::new(10, 0, 0, 0),
                8,
                Ipv4Addr::new(198, 51, 100, 2)
            ),
        ]
    );
}
