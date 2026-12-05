// SPDX-License-Identifier: Apache-2.0

use mozim::DhcpV4ClasslessRoute;
use tokio::sync::oneshot;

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

#[test]
fn renewal_stages_describe_t1_and_t2() {
    assert_eq!(
        renewal_stage(&DhcpV4State::Renewing),
        Some("T1 expired, renewing lease")
    );
    assert_eq!(
        renewal_stage(&DhcpV4State::Rebinding),
        Some("T2 expired, rebinding lease")
    );
    assert_eq!(renewal_stage(&DhcpV4State::InitReboot), None);
    assert_eq!(renewal_stage(&DhcpV4State::Selecting), None);
}

#[test]
fn lease_resource_plan_detects_address_and_route_changes() {
    let mut lease = DhcpV4Lease::default();
    lease.yiaddr = Ipv4Addr::new(192, 0, 2, 10);
    lease.subnet_mask = Ipv4Addr::new(255, 255, 255, 0);
    lease.gateways = Some(vec![Ipv4Addr::new(192, 0, 2, 1)]);
    let plan = DhcpResourcePlan::from(&lease);
    assert_eq!(
        plan,
        DhcpResourcePlan {
            address: Ipv4Addr::new(192, 0, 2, 10),
            prefix_length: 24,
            routes: vec![(
                Ipv4Addr::UNSPECIFIED,
                0,
                Ipv4Addr::new(192, 0, 2, 1)
            )],
        }
    );
    assert_eq!(plan, DhcpResourcePlan::from(&lease));

    lease.yiaddr = Ipv4Addr::new(192, 0, 2, 11);
    assert_ne!(plan, DhcpResourcePlan::from(&lease));
}

#[test]
fn lease_dns_is_derived_from_dhcp_dns_servers() {
    let mut lease = DhcpV4Lease::default();
    assert_eq!(lease_dns(&lease), None);
    lease.dns_srvs = Some(vec![
        Ipv4Addr::new(192, 0, 2, 53),
        Ipv4Addr::new(198, 51, 100, 53),
    ]);
    assert_eq!(
        lease_dns(&lease).unwrap().nameservers,
        ["192.0.2.53", "198.51.100.53"]
    );
}

#[tokio::test]
async fn session_shutdown_signals_and_joins_the_worker() {
    let (release_tx, release_rx) = oneshot::channel();
    let (done_tx, done_rx) = oneshot::channel();
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = release_rx.await;
        let _ = cancel_rx.await;
        let _ = done_tx.send(());
    });
    let session = DhcpV4Session {
        cancel: Some(cancel_tx),
        task: Some(task),
    };
    let _ = release_tx.send(());
    session.shutdown().await;
    assert!(done_rx.await.is_ok());
}
