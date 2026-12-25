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
    assert!(route_already_exists(&DaemonError::new(
        DaemonErrorKind::Nl80211,
        "route add via 192.0.2.1: File exists"
    )));
    assert!(route_already_exists(&DaemonError::new(
        DaemonErrorKind::Nl80211,
        "route add: -EEXIST"
    )));
    assert!(!route_already_exists(&DaemonError::new(
        DaemonErrorKind::Nl80211,
        "route add: Network is unreachable"
    )));
}

fn generated_u64(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn generated_default_route_tables_keep_the_new_route_less_preferred() {
    let gateway = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let mut state = 0x1234_abcd_5eed_f00d;
    for _ in 0..2048 {
        let count = (generated_u64(&mut state) % 16) as usize;
        let existing: Vec<(IpAddr, Option<u32>, u32)> = (0..count)
            .map(|_| {
                let address = IpAddr::V4(Ipv4Addr::from(generated_u64(
                    &mut state,
                )
                    as u32));
                let metric = (generated_u64(&mut state) & 1 != 0)
                    .then(|| generated_u64(&mut state) as u32);
                let if_index = (generated_u64(&mut state) % 8) as u32;
                (address, metric, if_index)
            })
            .collect();
        let if_index = (generated_u64(&mut state) % 8) as u32;
        match default_route_plan(&existing, gateway, if_index) {
            DefaultRoutePlan::AlreadyInstalled => {
                assert!(
                    existing
                        .iter()
                        .any(|(address, _, oif)| *address == gateway
                            && *oif == if_index)
                );
            }
            DefaultRoutePlan::Add { metric } => {
                assert!(
                    !existing
                        .iter()
                        .any(|(address, _, oif)| *address == gateway
                            && *oif == if_index)
                );
                if existing.is_empty() {
                    assert_eq!(metric, None);
                } else {
                    let expected = existing
                        .iter()
                        .filter_map(|(_, metric, _)| *metric)
                        .max()
                        .map_or(500, |value| value.saturating_add(1));
                    assert_eq!(metric, Some(expected));
                    if let Some(metric) = metric {
                        for (_, existing_metric, _) in &existing {
                            if let Some(existing_metric) = existing_metric {
                                assert!(metric > *existing_metric);
                            }
                        }
                    }
                }
            }
        }
    }
}
