// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn resolv_conf_uses_a_single_search_directive() {
    let dns = DnsConfig {
        nameservers: vec!["192.0.2.1".to_string(), "2001:db8::1".to_string()],
        searches: vec!["corp.example".to_string(), "lab.example".to_string()],
    };
    let rendered = render_resolv_conf(&dns);
    assert_eq!(rendered.matches("search ").count(), 1, "{rendered}");
    assert!(
        rendered.contains("search corp.example lab.example\n"),
        "{rendered}"
    );
    assert!(rendered.contains("nameserver 192.0.2.1\n"));
    assert!(rendered.contains("nameserver 2001:db8::1\n"));
    assert_eq!(render_resolv_conf(&DnsConfig::default()), String::new());
}

#[test]
fn default_route_plan_respects_existing_priorities() {
    let gateway = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    assert_eq!(
        default_route_plan(&[], gateway, 3),
        DefaultRoutePlan::Add { metric: None }
    );
    assert_eq!(
        default_route_plan(&[(other, None, 4)], gateway, 3),
        DefaultRoutePlan::Add { metric: Some(500) }
    );
    assert_eq!(
        default_route_plan(
            &[(other, Some(100), 4), (gateway, Some(200), 5)],
            gateway,
            3
        ),
        DefaultRoutePlan::Add { metric: Some(201) }
    );
    assert_eq!(
        default_route_plan(&[(other, Some(100), 4)], gateway, 3),
        DefaultRoutePlan::Add { metric: Some(101) }
    );
    assert_eq!(
        default_route_plan(&[(gateway, Some(200), 3)], gateway, 3),
        DefaultRoutePlan::AlreadyInstalled
    );
    // A route through a different interface is not the same route.
    assert_eq!(
        default_route_plan(&[(gateway, Some(200), 4)], gateway, 3),
        DefaultRoutePlan::Add { metric: Some(201) }
    );
    assert_eq!(
        default_route_plan(&[(other, Some(u32::MAX), 4)], gateway, 3),
        DefaultRoutePlan::Add {
            metric: Some(u32::MAX)
        }
    );
}

#[test]
fn route_eexist_is_not_fatal() {
    assert!(route_already_exists(&WifiError::new(
        ErrorKind::Nl80211,
        "route add via 192.0.2.1: File exists"
    )));
    assert!(route_already_exists(&WifiError::new(
        ErrorKind::Nl80211,
        "route add: -EEXIST"
    )));
    assert!(!route_already_exists(&WifiError::new(
        ErrorKind::Nl80211,
        "route add: Network is unreachable"
    )));
}
