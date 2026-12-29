// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use super::*;

fn entry(ssid: &str) -> WifiEntry {
    WifiEntry {
        ssid: ssid.to_string(),
        password: None,
        bssid: None,
        hints: Default::default(),
        hidden: false,
        preferred: false,
        roaming: true,
        roaming_threshold: shuli_wifi::DEFAULT_ROAM_THRESHOLD_DBM,
        switch_ssid_lower_than_dbm:
            shuli_wifi::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM,
        wowlan: false,
        eap: None,
        sae_pwe: crate::config::SaePweConfig::Auto,
        sae_password_id: None,
        ocv: false,
        ext_key_id: false,
        interface: Some("wlan0".to_string()),
        dns: None,
        ipv4: None,
        ipv6: None,
    }
}

fn group(ssid: &str) -> Vec<(String, Vec<WifiEntry>)> {
    vec![("wlan0".to_string(), vec![entry(ssid)])]
}

fn snapshot(
    id: u64,
    link: WifiLinkState,
    ssid: Option<&str>,
    last_error: Option<DaemonErrorKind>,
) -> WifiSnapshot {
    WifiSnapshot {
        id,
        interface: "wlan0".to_string(),
        link,
        ssid: ssid.map(str::to_string),
        last_error,
    }
}

fn connected(ssid: &str) -> WifiSnapshot {
    snapshot(1, WifiLinkState::Connected, Some(ssid), None)
}

fn apply_action(ssid: &str, settings: NetworkSettings) -> WifiAction {
    WifiAction::ApplyNetwork {
        interface: "wlan0".to_string(),
        ssid: ssid.to_string(),
        settings,
    }
}

#[test]
fn connected_network_is_applied_only_once() {
    let mut reconciler = WifiReconciler::default();
    let groups = group("Home");
    let expected = apply_action("Home", NetworkSettings::default());

    let decision = reconciler.observe(&connected("Home"), &groups);
    assert_eq!(decision.actions, vec![expected]);
    assert!(reconciler.connected());
    assert_eq!(reconciler.connected_ssid("wlan0"), Some("Home"));
    assert_eq!(reconciler.applied_ssid("wlan0"), None);

    reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());
    assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));
    assert!(
        reconciler
            .observe(&connected("Home"), &groups)
            .actions
            .is_empty()
    );
}

#[test]
fn static_ipv4_ipv6_and_dns_reach_the_effect() {
    let mut network = entry("Office");
    network.dns = Some(DnsConfig {
        nameservers: vec!["192.0.2.53".to_string()],
        searches: vec!["example.test".to_string()],
    });
    network.ipv4 = Some(IpConfig {
        auto: false,
        address: vec![crate::config::IpAddress {
            ip: "192.0.2.10".to_string(),
            prefix_length: 24,
        }],
        gateway: Some("192.0.2.1".to_string()),
    });
    network.ipv6 = Some(IpConfig {
        auto: false,
        address: vec![crate::config::IpAddress {
            ip: "2001:db8::10".to_string(),
            prefix_length: 64,
        }],
        gateway: Some("2001:db8::1".to_string()),
    });
    let groups = vec![("wlan0".to_string(), vec![network.clone()])];

    let decision =
        WifiReconciler::default().observe(&connected("Office"), &groups);
    let [WifiAction::ApplyNetwork { settings, .. }] =
        decision.actions.as_slice()
    else {
        panic!("expected one network apply action: {decision:?}");
    };
    assert_eq!(settings.dns, network.dns);
    assert_eq!(settings.ipv4, network.ipv4);
    assert_eq!(settings.ipv6, network.ipv6);
}

#[test]
fn transient_state_without_a_link_clears_connected_ssid() {
    let groups = group("Home");
    for link in [
        WifiLinkState::Scanning,
        WifiLinkState::Connecting,
        WifiLinkState::Roaming,
        WifiLinkState::Disconnecting,
    ] {
        let mut reconciler = WifiReconciler::default();
        reconciler.observe(&connected("Home"), &groups);
        reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());
        assert_eq!(reconciler.connected_ssid("wlan0"), Some("Home"));

        reconciler.observe(&snapshot(1, link, None, None), &groups);
        assert_eq!(reconciler.connected_ssid("wlan0"), None);
        assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));
    }
}

#[test]
fn failed_and_unavailable_states_report_the_failure_kind() {
    let groups = group("Home");
    for link in [
        WifiLinkState::Retrying,
        WifiLinkState::Disconnected,
        WifiLinkState::Unavailable,
    ] {
        let mut reconciler = WifiReconciler::default();
        let auth = reconciler.observe(
            &snapshot(1, link, None, Some(DaemonErrorKind::WrongPassword)),
            &groups,
        );
        assert_eq!(
            auth.warnings,
            vec![WifiWarning::AuthenticationFailure {
                interface: "wlan0".to_string(),
            }]
        );
        let other = reconciler.observe(
            &snapshot(1, link, None, Some(DaemonErrorKind::ConnectFailed)),
            &groups,
        );
        assert_eq!(
            other.warnings,
            vec![WifiWarning::ConnectionFailure {
                interface: "wlan0".to_string(),
            }]
        );
        assert!(
            reconciler
                .observe(&snapshot(1, link, None, None), &groups)
                .warnings
                .is_empty()
        );
    }
}

#[test]
fn connected_without_ssid_and_unknown_ssid_are_not_configured() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    let decision = reconciler
        .observe(&snapshot(1, WifiLinkState::Connected, None, None), &groups);
    assert!(decision.actions.is_empty());
    assert_eq!(
        decision.warnings,
        vec![WifiWarning::ConnectedWithoutSsid {
            interface: "wlan0".to_string(),
        }]
    );

    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());
    let decision = reconciler.observe(&connected("Guest"), &groups);
    assert_eq!(
        decision.actions,
        vec![WifiAction::CleanupNetwork {
            interface: "wlan0".to_string(),
        }]
    );
    assert_eq!(
        decision.warnings,
        vec![WifiWarning::NoConfigEntry {
            interface: "wlan0".to_string(),
            ssid: "Guest".to_string(),
        }]
    );
}

#[test]
fn failed_ip_setup_uses_capped_exponential_backoff() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    let start = Instant::now();
    reconciler.observe(&connected("Home"), &groups);
    let error = DaemonError::new(DaemonErrorKind::ConnectFailed, "DHCP");

    reconciler.ip_result("wlan0", "Home", Err(&error), start);
    assert_eq!(
        reconciler.retry_deadline("wlan0"),
        Some(start + IP_RETRY_INITIAL)
    );
    assert!(
        reconciler
            .due_retries(&groups, start + Duration::from_secs(9))
            .is_empty()
    );
    let first = reconciler.due_retries(&groups, start + IP_RETRY_INITIAL);
    assert_eq!(
        first,
        vec![apply_action("Home", NetworkSettings::default())]
    );

    let second_at = start + IP_RETRY_INITIAL;
    reconciler.ip_result("wlan0", "Home", Err(&error), second_at);
    assert_eq!(
        reconciler.retry_deadline("wlan0"),
        Some(second_at + IP_RETRY_INITIAL * 2)
    );

    let third_at = second_at + IP_RETRY_INITIAL * 2;
    reconciler.due_retries(&groups, third_at);
    reconciler.ip_result("wlan0", "Home", Err(&error), third_at);
    assert_eq!(
        reconciler.retry_deadline("wlan0"),
        Some(third_at + IP_RETRY_INITIAL * 4)
    );

    for _ in 0..20 {
        let deadline = reconciler.retry_deadline("wlan0").unwrap();
        reconciler.due_retries(&groups, deadline);
        reconciler.ip_result("wlan0", "Home", Err(&error), deadline);
    }
    let deadline = reconciler.retry_deadline("wlan0").unwrap();
    reconciler.due_retries(&groups, deadline);
    reconciler.ip_result("wlan0", "Home", Err(&error), deadline);
    assert_eq!(
        reconciler.retry_deadline("wlan0"),
        Some(deadline + IP_RETRY_MAX)
    );
}

#[test]
fn resume_expedites_a_pending_ip_retry() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    let now = Instant::now();
    let error = DaemonError::new(DaemonErrorKind::ConnectFailed, "DHCP");
    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Err(&error), now);

    let resume_at = now + Duration::from_secs(3600);
    reconciler.expedite_retries(resume_at);
    assert_eq!(reconciler.retry_deadline("wlan0"), Some(resume_at));
    assert_eq!(
        reconciler.due_retries(&groups, resume_at),
        vec![apply_action("Home", NetworkSettings::default())]
    );
}

#[test]
fn ip_success_cancels_a_pending_retry() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    let now = Instant::now();
    let error = DaemonError::new(DaemonErrorKind::ConnectFailed, "DHCP");
    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Err(&error), now);
    assert!(reconciler.next_retry_at().is_some());

    reconciler.ip_result("wlan0", "Home", Ok(()), now);
    assert_eq!(reconciler.next_retry_at(), None);
    assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));
}

#[test]
fn dhcp_failure_clears_applied_state_and_schedules_retry() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    let now = Instant::now();
    let error = DaemonError::new(DaemonErrorKind::ConnectFailed, "DHCP");
    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Ok(()), now);
    assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));

    reconciler.dhcp_failed("wlan0", "Home", &error, now);
    assert_eq!(reconciler.applied_ssid("wlan0"), None);
    assert_eq!(
        reconciler.retry_deadline("wlan0"),
        Some(now + IP_RETRY_INITIAL)
    );
    assert_eq!(
        reconciler.due_retries(&groups, now + IP_RETRY_INITIAL),
        vec![apply_action("Home", NetworkSettings::default())]
    );

    // A late failure from a network that is no longer current cannot
    // schedule work for the new SSID.
    reconciler.ip_result("wlan0", "Office", Ok(()), now);
    reconciler.dhcp_failed("wlan0", "Home", &error, now);
    assert_eq!(reconciler.applied_ssid("wlan0"), Some("Office"));
}

#[test]
fn retries_are_independent_per_interface() {
    let groups = vec![
        ("wlan0".to_string(), vec![entry("Home")]),
        ("wlan1".to_string(), vec![entry("Office")]),
    ];
    let mut reconciler = WifiReconciler::default();
    let now = Instant::now();
    let error = DaemonError::new(DaemonErrorKind::ConnectFailed, "DHCP");
    reconciler.observe(&connected("Home"), &groups);
    reconciler.observe(
        &WifiSnapshot {
            id: 2,
            interface: "wlan1".to_string(),
            link: WifiLinkState::Connected,
            ssid: Some("Office".to_string()),
            last_error: None,
        },
        &groups,
    );
    reconciler.ip_result("wlan0", "Home", Err(&error), now);
    reconciler.ip_result("wlan1", "Office", Err(&error), now);

    assert_eq!(reconciler.next_retry_at(), Some(now + IP_RETRY_INITIAL));
    let actions = reconciler.due_retries(&groups, now + IP_RETRY_INITIAL);
    assert_eq!(actions.len(), 2);
    assert!(actions.contains(&WifiAction::ApplyNetwork {
        interface: "wlan0".to_string(),
        ssid: "Home".to_string(),
        settings: NetworkSettings::default(),
    }));
    assert!(actions.contains(&WifiAction::ApplyNetwork {
        interface: "wlan1".to_string(),
        ssid: "Office".to_string(),
        settings: NetworkSettings::default(),
    }));
}

#[test]
fn interface_removal_forgets_state_and_readdition_reapplies() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());
    assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));

    assert_eq!(
        reconciler.interface_removed(1),
        vec![WifiAction::CleanupNetwork {
            interface: "wlan0".to_string(),
        }]
    );
    assert_eq!(reconciler.connected_ssid("wlan0"), None);
    assert_eq!(reconciler.applied_ssid("wlan0"), None);

    let decision = reconciler.observe(
        &snapshot(2, WifiLinkState::Connected, Some("Home"), None),
        &groups,
    );
    assert_eq!(
        decision.actions,
        vec![apply_action("Home", NetworkSettings::default())]
    );
    assert!(reconciler.interface_removed(999).is_empty());
}

#[test]
fn transient_disconnect_keeps_the_applied_network_until_retries_exhaust() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());

    for attempt in 1..=RECONNECT_CLEANUP_ATTEMPTS {
        if attempt > 1 {
            assert!(
                reconciler
                    .observe(
                        &snapshot(1, WifiLinkState::Connecting, None, None),
                        &groups,
                    )
                    .actions
                    .is_empty()
            );
        }
        let decision = reconciler.observe(
            &snapshot(
                1,
                WifiLinkState::Retrying,
                None,
                Some(DaemonErrorKind::ConnectFailed),
            ),
            &groups,
        );
        if attempt < RECONNECT_CLEANUP_ATTEMPTS {
            assert!(decision.actions.is_empty(), "attempt {attempt}");
            assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));
        } else {
            assert_eq!(
                decision.actions,
                vec![WifiAction::CleanupNetwork {
                    interface: "wlan0".to_string(),
                }]
            );
            assert_eq!(reconciler.applied_ssid("wlan0"), None);
        }
    }
}

#[test]
fn duplicate_retrying_snapshot_does_not_consume_the_retry_budget() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());

    for _ in 0..RECONNECT_CLEANUP_ATTEMPTS + 2 {
        let decision = reconciler.observe(
            &snapshot(
                1,
                WifiLinkState::Retrying,
                None,
                Some(DaemonErrorKind::ConnectFailed),
            ),
            &groups,
        );
        assert!(decision.actions.is_empty());
    }
    assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));
}

#[test]
fn successful_reconnect_resets_the_retry_budget() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());

    for _ in 1..RECONNECT_CLEANUP_ATTEMPTS {
        reconciler.observe(
            &snapshot(1, WifiLinkState::Connecting, None, None),
            &groups,
        );
        assert!(
            reconciler
                .observe(
                    &snapshot(
                        1,
                        WifiLinkState::Retrying,
                        None,
                        Some(DaemonErrorKind::ConnectFailed),
                    ),
                    &groups,
                )
                .actions
                .is_empty()
        );
    }

    assert!(
        reconciler
            .observe(&connected("Home"), &groups)
            .actions
            .is_empty()
    );
    for _ in 1..RECONNECT_CLEANUP_ATTEMPTS {
        reconciler.observe(
            &snapshot(1, WifiLinkState::Connecting, None, None),
            &groups,
        );
        assert!(
            reconciler
                .observe(
                    &snapshot(
                        1,
                        WifiLinkState::Retrying,
                        None,
                        Some(DaemonErrorKind::ConnectFailed),
                    ),
                    &groups,
                )
                .actions
                .is_empty()
        );
    }

    reconciler
        .observe(&snapshot(1, WifiLinkState::Connecting, None, None), &groups);
    assert_eq!(
        reconciler
            .observe(
                &snapshot(
                    1,
                    WifiLinkState::Retrying,
                    None,
                    Some(DaemonErrorKind::ConnectFailed),
                ),
                &groups,
            )
            .actions,
        vec![WifiAction::CleanupNetwork {
            interface: "wlan0".to_string(),
        }]
    );
}

#[test]
fn disconnected_link_keeps_configuration_but_unavailable_cleans_it() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());

    assert!(
        reconciler
            .observe(
                &snapshot(1, WifiLinkState::Disconnected, None, None),
                &groups,
            )
            .actions
            .is_empty()
    );
    assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));
    assert!(
        reconciler
            .observe(&connected("Home"), &groups)
            .actions
            .is_empty()
    );

    assert_eq!(
        reconciler
            .observe(
                &snapshot(1, WifiLinkState::Unavailable, None, None),
                &groups,
            )
            .actions,
        vec![WifiAction::CleanupNetwork {
            interface: "wlan0".to_string(),
        }]
    );
    assert_eq!(reconciler.applied_ssid("wlan0"), None);
}

#[test]
fn switching_ssid_queues_the_new_network_and_resets_backoff() {
    let groups =
        vec![("wlan0".to_string(), vec![entry("Home"), entry("Office")])];
    let mut reconciler = WifiReconciler::default();
    let now = Instant::now();
    let error = DaemonError::new(DaemonErrorKind::ConnectFailed, "DHCP");
    reconciler.observe(&connected("Home"), &groups);
    reconciler.ip_result("wlan0", "Home", Err(&error), now);
    assert!(reconciler.next_retry_at().is_some());

    let decision = reconciler.observe(&connected("Office"), &groups);
    assert_eq!(
        decision.actions,
        vec![apply_action("Office", NetworkSettings::default())]
    );
    assert_eq!(reconciler.next_retry_at(), None);
}

fn open_fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

#[test]
fn reconnect_and_interface_churn_soak_leaves_no_state_or_fds_behind() {
    let groups = group("Home");
    let mut reconciler = WifiReconciler::default();
    for cycle in 0..8 {
        let id = cycle * 2 + 1;
        reconciler.observe(&connected("Home"), &groups);
        reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());
        reconciler.observe(
            &snapshot(id, WifiLinkState::Disconnected, None, None),
            &groups,
        );
        reconciler.interface_removed(id);
    }
    let baseline = open_fd_count();

    const CYCLES: u64 = 2048;
    for cycle in 0..CYCLES {
        let id = cycle + 1;
        let decision = reconciler.observe(
            &WifiSnapshot {
                id,
                interface: "wlan0".to_string(),
                link: WifiLinkState::Connected,
                ssid: Some("Home".to_string()),
                last_error: None,
            },
            &groups,
        );
        assert_eq!(
            decision.actions,
            vec![apply_action("Home", NetworkSettings::default())],
            "cycle {cycle}"
        );
        reconciler.ip_result("wlan0", "Home", Ok(()), Instant::now());
        assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));

        let decision = reconciler.observe(
            &snapshot(id, WifiLinkState::Disconnected, None, None),
            &groups,
        );
        assert!(decision.actions.is_empty(), "cycle {cycle}");
        assert_eq!(reconciler.applied_ssid("wlan0"), Some("Home"));
        assert_eq!(
            reconciler.interface_removed(id),
            vec![WifiAction::CleanupNetwork {
                interface: "wlan0".to_string(),
            }],
            "cycle {cycle}"
        );
        assert_eq!(reconciler.applied_ssid("wlan0"), None);
    }

    assert_eq!(reconciler.applied_ssid("wlan0"), None);
    assert_eq!(reconciler.connected_ssid("wlan0"), None);
    assert_eq!(reconciler.next_retry_at(), None);
    assert!(
        open_fd_count() <= baseline + 2,
        "file descriptor count grew from {baseline} to {}",
        open_fd_count()
    );
}
