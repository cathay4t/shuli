// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use mozim::DhcpV4ClasslessRoute;
use tokio::sync::oneshot;

use super::*;

#[test]
fn classless_routes_are_ignored_for_tunnelvision_mitigation() {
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
        vec![(Ipv4Addr::UNSPECIFIED, 0, Ipv4Addr::new(192, 0, 2, 254))],
        "option 121 must not override the Router option"
    );

    lease.gateways = None;
    assert!(
        dhcp_routes(&lease).is_empty(),
        "option 121 must not install routes without Router option 3"
    );
}

#[test]
fn dhcp_requests_exclude_classless_static_routes() {
    assert!(!DHCPV4_REQUESTED_OPTIONS.contains(&121));
    assert!(!DHCPV4_REQUESTED_OPTIONS.contains(&249));
    for required in [1, 3, 6, 12, 15, 26, 42, 119] {
        assert!(
            DHCPV4_REQUESTED_OPTIONS.contains(&required),
            "missing DHCP option {required}"
        );
    }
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
fn lease_renewal_keeps_resources_shared_by_old_and_new_plans() {
    let address = IpResource::Address {
        if_index: 7,
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        prefix_length: 24,
    };
    let old_route = IpResource::Route {
        if_index: 7,
        destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix_length: 0,
        gateway: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        metric: None,
    };
    let new_route = IpResource::Route {
        if_index: 7,
        destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix_length: 0,
        gateway: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
        metric: None,
    };
    let old = vec![address.clone(), old_route];
    let new = vec![address, new_route];
    let stale = stale_resources(&old, &new);
    assert_eq!(stale.len(), 1);
    assert!(matches!(stale[0], IpResource::Route { .. }));
}

#[test]
fn lease_renewal_keeps_a_shared_default_route() {
    let mut lease =
        test_lease(Ipv4Addr::new(192, 0, 2, 11), Ipv4Addr::new(192, 0, 2, 53));
    let old_address = IpResource::Address {
        if_index: 7,
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        prefix_length: 24,
    };
    let new_address = IpResource::Address {
        if_index: 7,
        address: IpAddr::V4(lease.yiaddr),
        prefix_length: 24,
    };
    let shared_route = IpResource::Route {
        if_index: 7,
        destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix_length: 0,
        gateway: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        metric: None,
    };
    let old = vec![old_address.clone(), shared_route.clone()];
    let (desired, stale) =
        reconcile_lease_resources(&old, vec![new_address.clone()], &lease);
    assert_eq!(desired, vec![new_address.clone(), shared_route.clone()]);
    assert_eq!(stale, vec![old_address.clone()]);

    lease.gateways = Some(vec![Ipv4Addr::new(192, 0, 2, 254)]);
    let new_route = IpResource::Route {
        if_index: 7,
        destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix_length: 0,
        gateway: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
        metric: Some(500),
    };
    let (desired, stale) = reconcile_lease_resources(
        &old,
        vec![new_address.clone(), new_route.clone()],
        &lease,
    );
    assert_eq!(desired, vec![new_address, new_route]);
    assert_eq!(stale, vec![old_address, shared_route]);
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

struct FakeClient {
    states: VecDeque<Result<DhcpV4State, DhcpError>>,
    released: Arc<Mutex<Vec<DhcpV4Lease>>>,
}

impl DhcpSessionClient for FakeClient {
    fn run(&mut self) -> BoxFuture<'_, Result<DhcpV4State, DhcpError>> {
        Box::pin(async move {
            match self.states.pop_front() {
                Some(state) => state,
                None => std::future::pending().await,
            }
        })
    }

    fn release<'a>(
        &'a mut self,
        lease: &'a DhcpV4Lease,
    ) -> BoxFuture<'a, Result<(), DhcpError>> {
        Box::pin(async move {
            self.released.lock().unwrap().push(lease.clone());
            Ok(())
        })
    }
}

struct FakeApplier {
    applied: Arc<Mutex<Vec<Ipv4Addr>>>,
    removed: Arc<Mutex<Vec<Vec<IpResource>>>>,
}

impl DhcpLeaseApplier for FakeApplier {
    fn apply<'a>(
        &'a mut self,
        _interface: &'a str,
        lease: &'a DhcpV4Lease,
    ) -> BoxFuture<'a, Result<Vec<IpResource>, DaemonError>> {
        Box::pin(async move {
            self.applied.lock().unwrap().push(lease.yiaddr);
            Ok(vec![IpResource::Address {
                if_index: 7,
                address: IpAddr::V4(lease.yiaddr),
                prefix_length: lease.prefix_length(),
            }])
        })
    }

    fn remove<'a>(
        &'a mut self,
        resources: &'a [IpResource],
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.removed.lock().unwrap().push(resources.to_vec());
        })
    }
}

fn test_lease(address: Ipv4Addr, dns: Ipv4Addr) -> DhcpV4Lease {
    let mut lease = DhcpV4Lease::default();
    lease.yiaddr = address;
    lease.subnet_mask = Ipv4Addr::new(255, 255, 255, 0);
    lease.gateways = Some(vec![Ipv4Addr::new(192, 0, 2, 1)]);
    lease.dns_srvs = Some(vec![dns]);
    lease.t1_sec = 30;
    lease.t2_sec = 60;
    lease.lease_time_sec = 120;
    lease
}

#[tokio::test]
async fn renewal_and_rebinding_replace_lease_resources_and_release() {
    let first =
        test_lease(Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 53));
    let renewed =
        test_lease(Ipv4Addr::new(192, 0, 2, 11), Ipv4Addr::new(192, 0, 2, 54));
    let released = Arc::new(Mutex::new(Vec::new()));
    let client = FakeClient {
        states: VecDeque::from([
            Ok(DhcpV4State::Renewing),
            Ok(DhcpV4State::Rebinding),
            Ok(DhcpV4State::Done(Box::new(renewed.clone()))),
        ]),
        released: released.clone(),
    };
    let applied = Arc::new(Mutex::new(Vec::new()));
    let removed = Arc::new(Mutex::new(Vec::new()));
    let applier = FakeApplier {
        applied: applied.clone(),
        removed: removed.clone(),
    };
    let initial_resources = vec![IpResource::Address {
        if_index: 7,
        address: IpAddr::V4(first.yiaddr),
        prefix_length: 24,
    }];
    let (updates, mut update_rx) = mpsc::unbounded_channel();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let task = tokio::spawn(run_lease_session(
        client,
        applier,
        LeaseSessionState {
            interface: "wlan0".to_string(),
            ssid: "Home".to_string(),
            lease: first,
            resources: initial_resources.clone(),
        },
        cancel_rx,
        updates,
    ));

    let update = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(DhcpUpdate::Lease { dns, .. }) = update_rx.recv().await
                && dns
                    .as_ref()
                    .is_some_and(|dns| dns.nameservers == ["192.0.2.54"])
            {
                return;
            }
        }
    })
    .await;
    update.expect("renewed lease update");
    assert_eq!(*applied.lock().unwrap(), vec![renewed.yiaddr]);
    assert_eq!(*removed.lock().unwrap(), vec![initial_resources.clone()]);

    cancel_tx.send(()).unwrap();
    task.await.unwrap();
    assert_eq!(
        released
            .lock()
            .unwrap()
            .iter()
            .map(|lease| lease.yiaddr)
            .collect::<Vec<_>>(),
        vec![renewed.yiaddr]
    );
    assert_eq!(removed.lock().unwrap().len(), 2);
    assert_eq!(
        removed.lock().unwrap()[1],
        vec![IpResource::Address {
            if_index: 7,
            address: IpAddr::V4(renewed.yiaddr),
            prefix_length: 24,
        }]
    );
}
