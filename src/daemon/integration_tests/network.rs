// SPDX-License-Identifier: Apache-2.0

use std::{
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use tokio::sync::mpsc;

use crate::{
    config::{IpAddress, IpConfig, SaePweConfig, WifiEntry},
    dhcp::{self, DhcpUpdate},
    error::{DaemonError, DaemonErrorKind},
    network::{
        NetworkBackend, NetworkManager, NetworkRequest, SystemNetworkBackend,
    },
    state::{
        NetworkSettings, RECONNECT_CLEANUP_ATTEMPTS, WifiAction, WifiLinkState,
        WifiReconciler, WifiSnapshot,
    },
};

fn require_root() {
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .expect("run id")
        .stdout;
    assert_eq!(
        String::from_utf8_lossy(&uid).trim(),
        "0",
        "daemon integration tests require root; rerun with `sudo env \
         \"PATH=$PATH\" \"HOME=$HOME\" cargo test -p shulid --bin shulid \
         --features daemon-integration-tests`"
    );
}

fn command(args: &[&str]) {
    let output = Command::new(args[0])
        .args(&args[1..])
        .output()
        .unwrap_or_else(|error| panic!("spawn {args:?}: {error}"));
    assert!(
        output.status.success(),
        "{args:?} failed: status={:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn command_ignore(args: &[&str]) {
    let _ = Command::new(args[0]).args(&args[1..]).output();
}

static NEXT_VETH_ID: AtomicU64 = AtomicU64::new(0);

struct VethPair {
    client: String,
    server: String,
    lease_file: String,
    dnsmasq: Option<Child>,
}

impl VethPair {
    fn setup(dhcp: bool) -> Self {
        require_root();
        let serial = NEXT_VETH_ID.fetch_add(1, Ordering::Relaxed);
        let suffix = format!("{}{serial}", std::process::id() % 1_000_000);
        let client = format!("sdc{suffix}");
        let server = format!("sds{suffix}");
        let lease_file = format!("/tmp/shuli-dnsmasq-{suffix}.leases");
        command_ignore(&["ip", "link", "del", &client]);
        command(&[
            "ip", "link", "add", &client, "type", "veth", "peer", "name",
            &server,
        ]);
        command(&["ip", "link", "set", &client, "up"]);
        command(&["ip", "link", "set", &server, "up"]);
        command(&["ip", "addr", "add", "192.0.2.254/24", "dev", &server]);

        let mut pair = Self {
            client,
            server,
            lease_file,
            dnsmasq: None,
        };
        if dhcp {
            pair.start_dnsmasq();
        }
        pair
    }

    fn start_dnsmasq(&mut self) {
        let child = Command::new("dnsmasq")
            .args([
                "--no-daemon",
                "--conf-file=/dev/null",
                "--no-hosts",
                "--no-resolv",
                "--port=0",
                "--bind-interfaces",
                "--dhcp-authoritative",
                "--no-ping",
                "--dhcp-range=192.0.2.10,192.0.2.20,2m",
                &format!("--interface={}", self.server),
                &format!("--dhcp-leasefile={}", self.lease_file),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn dnsmasq");
        self.dnsmasq = Some(child);
        wait_until(Duration::from_secs(5), || {
            self.dnsmasq
                .as_mut()
                .is_some_and(|child| child.try_wait().unwrap().is_none())
                && !command_output(&["ss", "-lunp"])
                    .lines()
                    .all(|line| !line.contains("dnsmasq"))
        });
    }

    fn has_client_address(&self) -> bool {
        command_output(&["ip", "-4", "-o", "addr", "show", "dev", &self.client])
            .contains("192.0.2.")
    }

    fn has_address(&self, address: &str) -> bool {
        command_output(&["ip", "-4", "-o", "addr", "show", "dev", &self.client])
            .contains(address)
    }

    fn has_default_route(&self) -> bool {
        command_output(&["ip", "route", "show", "default", "dev", &self.client])
            .contains("default via 192.0.2.254")
    }
}

impl Drop for VethPair {
    fn drop(&mut self) {
        if let Some(mut child) = self.dnsmasq.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        command_ignore(&["ip", "link", "del", &self.client]);
        let _ = std::fs::remove_file(&self.lease_file);
    }
}

fn command_output(args: &[&str]) -> String {
    let output = Command::new(args[0])
        .args(&args[1..])
        .output()
        .unwrap_or_else(|error| panic!("spawn {args:?}: {error}"));
    assert!(
        output.status.success(),
        "{args:?} failed: {:?}",
        output.status.code()
    );
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("condition not met within {timeout:?}");
}

fn static_ipv4(address: &str) -> IpConfig {
    IpConfig {
        auto: false,
        address: vec![IpAddress {
            ip: address.to_string(),
            prefix_length: 24,
        }],
        gateway: Some("192.0.2.254".to_string()),
    }
}

fn static_settings_for(address: &str) -> NetworkSettings {
    NetworkSettings {
        dns: None,
        ipv4: Some(static_ipv4(address)),
        ipv6: None,
    }
}

fn static_settings() -> NetworkSettings {
    static_settings_for("192.0.2.10")
}

fn wifi_entry(interface: &str, ssid: &str, address: &str) -> WifiEntry {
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
        sae_pwe: SaePweConfig::Auto,
        sae_password_id: None,
        ocv: false,
        ext_key_id: false,
        interface: Some(interface.to_string()),
        dns: None,
        ipv4: Some(static_ipv4(address)),
        ipv6: None,
    }
}

fn snapshot(
    interface: &str,
    link: WifiLinkState,
    ssid: Option<&str>,
    last_error: Option<DaemonErrorKind>,
) -> WifiSnapshot {
    WifiSnapshot {
        id: 1,
        interface: interface.to_string(),
        link,
        ssid: ssid.map(str::to_string),
        last_error,
    }
}

async fn execute_actions<B: NetworkBackend>(
    actions: Vec<WifiAction>,
    reconciler: &mut WifiReconciler,
    networks: &mut NetworkManager<B>,
    updates: &mpsc::UnboundedSender<DhcpUpdate>,
) -> Result<(), DaemonError> {
    for action in actions {
        match action {
            WifiAction::ApplyNetwork {
                interface,
                ssid,
                settings,
            } => {
                let result = networks
                    .apply(
                        NetworkRequest {
                            interface: &interface,
                            ssid: &ssid,
                            settings: &settings,
                        },
                        updates,
                    )
                    .await;
                reconciler.ip_result(
                    &interface,
                    &ssid,
                    result.as_ref().map(|_| ()),
                    Instant::now(),
                );
                result?;
            }
            WifiAction::CleanupNetwork { interface } => {
                networks.cleanup(&interface).await?;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn static_address_is_removed_on_cleanup() {
    let veth = VethPair::setup(false);
    let mut backend: SystemNetworkBackend<crate::network::SystemResolvConf> =
        SystemNetworkBackend::default();
    let settings = static_settings();
    let (updates, _updates_rx) = mpsc::unbounded_channel();
    let applied = backend
        .apply(
            NetworkRequest {
                interface: &veth.client,
                ssid: "veth-static",
                settings: &settings,
            },
            &updates,
        )
        .await
        .expect("apply static address");
    assert!(veth.has_client_address());
    assert!(veth.has_default_route());

    backend
        .cleanup(&veth.client, applied)
        .await
        .expect("cleanup static address");
    assert!(!veth.has_address("192.0.2.10"));
    assert!(!veth.has_default_route());
}

#[tokio::test]
async fn reconnect_timeout_removes_static_network_configuration() {
    let veth = VethPair::setup(false);
    let groups = vec![(
        veth.client.clone(),
        vec![wifi_entry(&veth.client, "Home", "192.0.2.10")],
    )];
    let mut reconciler = WifiReconciler::default();
    let mut networks: NetworkManager<
        SystemNetworkBackend<crate::network::SystemResolvConf>,
    > = NetworkManager::new(SystemNetworkBackend::default());
    let (updates, _updates_rx) = mpsc::unbounded_channel();

    let decision = reconciler.observe(
        &snapshot(&veth.client, WifiLinkState::Connected, Some("Home"), None),
        &groups,
    );
    execute_actions(decision.actions, &mut reconciler, &mut networks, &updates)
        .await
        .expect("apply initial network");
    assert!(veth.has_client_address());
    assert!(veth.has_default_route());

    for attempt in 1..=RECONNECT_CLEANUP_ATTEMPTS {
        if attempt > 1 {
            let decision = reconciler.observe(
                &snapshot(&veth.client, WifiLinkState::Connecting, None, None),
                &groups,
            );
            assert!(decision.actions.is_empty());
        }

        let decision = reconciler.observe(
            &snapshot(
                &veth.client,
                WifiLinkState::Retrying,
                None,
                Some(DaemonErrorKind::ConnectFailed),
            ),
            &groups,
        );
        if attempt < RECONNECT_CLEANUP_ATTEMPTS {
            assert!(decision.actions.is_empty(), "attempt {attempt}");
            execute_actions(
                decision.actions,
                &mut reconciler,
                &mut networks,
                &updates,
            )
            .await
            .expect("keep network during retries");
            assert!(veth.has_client_address(), "attempt {attempt}");
            assert!(veth.has_default_route(), "attempt {attempt}");
        } else {
            assert_eq!(
                decision.actions,
                vec![WifiAction::CleanupNetwork {
                    interface: veth.client.clone(),
                }]
            );
            execute_actions(
                decision.actions,
                &mut reconciler,
                &mut networks,
                &updates,
            )
            .await
            .expect("clean network after reconnect timeout");
        }
    }

    assert!(!veth.has_client_address());
    assert!(!veth.has_default_route());
}

#[tokio::test]
async fn ssid_change_replaces_previous_static_configuration() {
    let veth = VethPair::setup(false);
    let groups = vec![(
        veth.client.clone(),
        vec![
            wifi_entry(&veth.client, "Home", "192.0.2.10"),
            wifi_entry(&veth.client, "Office", "192.0.2.11"),
        ],
    )];
    let mut reconciler = WifiReconciler::default();
    let mut networks: NetworkManager<
        SystemNetworkBackend<crate::network::SystemResolvConf>,
    > = NetworkManager::new(SystemNetworkBackend::default());
    let (updates, _updates_rx) = mpsc::unbounded_channel();

    let decision = reconciler.observe(
        &snapshot(&veth.client, WifiLinkState::Connected, Some("Home"), None),
        &groups,
    );
    execute_actions(decision.actions, &mut reconciler, &mut networks, &updates)
        .await
        .expect("apply Home network");
    assert!(veth.has_client_address());
    assert!(!veth.has_address("192.0.2.11"));
    assert!(veth.has_default_route());

    let decision = reconciler.observe(
        &snapshot(&veth.client, WifiLinkState::Connected, Some("Office"), None),
        &groups,
    );
    assert!(matches!(
        decision.actions.as_slice(),
        [WifiAction::ApplyNetwork { ssid, .. }] if ssid == "Office"
    ));
    execute_actions(decision.actions, &mut reconciler, &mut networks, &updates)
        .await
        .expect("switch to Office network");

    assert!(!veth.has_address("192.0.2.10"));
    assert!(veth.has_address("192.0.2.11"));
    assert!(veth.has_default_route());

    networks
        .cleanup_all()
        .await
        .expect("cleanup Office network");
    assert!(!veth.has_address("192.0.2.11"));
    assert!(!veth.has_default_route());
}

#[tokio::test]
async fn dhcp_lease_is_acquired_and_released() {
    let veth = VethPair::setup(true);
    let (updates, mut update_rx) = mpsc::unbounded_channel();
    let result = tokio::time::timeout(
        Duration::from_secs(40),
        dhcp::run_dhcpv4(&veth.client, "veth-dhcp", updates),
    )
    .await
    .expect("DHCP acquisition timed out")
    .expect("DHCP acquisition failed");

    let update = tokio::time::timeout(Duration::from_secs(5), update_rx.recv())
        .await
        .expect("DHCP update timed out")
        .expect("DHCP update channel closed");
    match update {
        DhcpUpdate::Lease { interface, .. } => {
            assert_eq!(interface, veth.client);
        }
        DhcpUpdate::Failed { error, .. } => panic!("DHCP failed: {error}"),
    }
    assert!(veth.has_client_address());

    result.session.shutdown().await;
    assert!(!veth.has_client_address());
}
