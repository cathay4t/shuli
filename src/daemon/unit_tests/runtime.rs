// SPDX-License-Identifier: Apache-2.0

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};

use super::*;
use crate::{
    config::{DnsConfig, SaePweConfig},
    network::{NetworkBackend, NetworkManager},
    runtime::{self, WifiEventSource, WifiRuntimeEvent, WifiRuntimeOutcome},
    state::{WifiLinkState, WifiSnapshot},
};

fn entry(ssid: &str) -> WifiEntry {
    WifiEntry {
        ssid: ssid.to_string(),
        password: None,
        bssid: None,
        hidden: false,
        prefered: false,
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
        interface: Some("wlan0".to_string()),
        dns: None,
        ipv4: None,
        ipv6: None,
    }
}

fn groups() -> Vec<(String, Vec<WifiEntry>)> {
    vec![("wlan0".to_string(), vec![entry("Home"), entry("Office")])]
}

fn snapshot(id: u64, link: WifiLinkState, ssid: Option<&str>) -> WifiSnapshot {
    WifiSnapshot {
        id,
        interface: "wlan0".to_string(),
        link,
        ssid: ssid.map(str::to_string),
        last_error: None,
    }
}

#[derive(Debug, Clone, Copy)]
enum Script {
    None,
    Lease,
    Failed,
}

struct TestBackend {
    events: Arc<Mutex<Vec<String>>>,
    script: Script,
    cleanup_fails: bool,
}

impl NetworkBackend for TestBackend {
    type Applied = String;

    fn apply<'a>(
        &'a mut self,
        request: NetworkRequest<'a>,
        updates: &'a mpsc::UnboundedSender<DhcpUpdate>,
    ) -> runtime::EventFuture<'a, Result<Self::Applied, WifiError>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("apply {} {}", request.interface, request.ssid));
            let interface = request.interface.to_string();
            let ssid = request.ssid.to_string();
            match self.script {
                Script::None => {}
                Script::Lease => {
                    let _ = updates.send(DhcpUpdate::Lease {
                        interface,
                        ssid,
                        dns: Some(DnsConfig {
                            nameservers: vec!["192.0.2.53".to_string()],
                            searches: Vec::new(),
                        }),
                    });
                }
                Script::Failed => {
                    let _ = updates.send(DhcpUpdate::Failed {
                        interface,
                        ssid,
                        error: WifiError::new(
                            shuli_core::ErrorKind::ConnectFailed,
                            "scripted DHCP failure",
                        ),
                    });
                }
            }
            Ok(request.ssid.to_string())
        })
    }

    fn cleanup<'a>(
        &'a mut self,
        interface: &'a str,
        applied: Self::Applied,
    ) -> runtime::EventFuture<'a, Result<(), WifiError>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("cleanup {interface} {applied}"));
            if self.cleanup_fails {
                return Err(WifiError::new(
                    shuli_core::ErrorKind::Io,
                    "scripted cleanup failure",
                ));
            }
            Ok(())
        })
    }

    fn update_dns(
        &mut self,
        interface: &str,
        _dns: Option<DnsConfig>,
    ) -> Result<(), WifiError> {
        self.events.lock().unwrap().push(format!("dns {interface}"));
        Ok(())
    }
}

struct FakeSource {
    rx: mpsc::UnboundedReceiver<WifiRuntimeEvent>,
    initial: Vec<WifiSnapshot>,
    current: Vec<WifiSnapshot>,
    shutdown_called: bool,
}

impl WifiEventSource for FakeSource {
    fn initial(&self) -> Vec<WifiSnapshot> {
        self.initial.clone()
    }

    fn current(&self) -> Vec<WifiSnapshot> {
        self.current.clone()
    }

    fn next(&mut self) -> runtime::EventFuture<'_, Option<WifiRuntimeEvent>> {
        Box::pin(async move { self.rx.recv().await })
    }

    fn shutdown(&mut self) -> runtime::EventFuture<'_, ()> {
        Box::pin(async move {
            self.shutdown_called = true;
        })
    }
}

struct Harness {
    events_tx: Option<mpsc::UnboundedSender<WifiRuntimeEvent>>,
    shutdown_tx: watch::Sender<bool>,
    backend_events: Arc<Mutex<Vec<String>>>,
    handle: JoinHandle<(FakeSource, WifiRuntimeOutcome<TestBackend>)>,
}

impl Harness {
    fn start(
        initial: Vec<WifiSnapshot>,
        current: Vec<WifiSnapshot>,
        script: Script,
        cleanup_fails: bool,
    ) -> Self {
        let (events_tx, rx) = mpsc::unbounded_channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let backend_events = Arc::new(Mutex::new(Vec::new()));
        let backend = TestBackend {
            events: backend_events.clone(),
            script,
            cleanup_fails,
        };
        let groups = groups();
        let mut source = FakeSource {
            rx,
            initial,
            current,
            shutdown_called: false,
        };
        let handle = tokio::spawn(async move {
            let outcome = runtime::run_wifi_interfaces(
                &mut source,
                &groups,
                shutdown_rx,
                WifiReconciler::default(),
                NetworkManager::new(backend),
            )
            .await
            .expect("runtime");
            (source, outcome)
        });
        Self {
            events_tx: Some(events_tx),
            shutdown_tx,
            backend_events,
            handle,
        }
    }

    fn send(&self, event: WifiRuntimeEvent) {
        self.events_tx.as_ref().unwrap().send(event).unwrap();
    }

    fn close(&mut self) {
        self.events_tx.take();
    }

    async fn wait_for(&self, expected: &str) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if self
                    .backend_events
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|event| event == expected)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "event {expected:?} not observed: {:?}",
                self.backend_events.lock().unwrap()
            )
        });
    }

    async fn shutdown(
        self,
    ) -> (FakeSource, WifiRuntimeOutcome<TestBackend>, Vec<String>) {
        let Self {
            shutdown_tx,
            backend_events,
            handle,
            ..
        } = self;
        shutdown_tx.send(true).unwrap();
        let (source, outcome) =
            tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("runtime shutdown timed out")
                .expect("runtime task");
        let events = backend_events.lock().unwrap().clone();
        (source, outcome, events)
    }

    async fn shutdown_without_signal(
        self,
    ) -> (FakeSource, WifiRuntimeOutcome<TestBackend>, Vec<String>) {
        let Self {
            backend_events,
            handle,
            ..
        } = self;
        let (source, outcome) =
            tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("runtime close timed out")
                .expect("runtime task");
        let events = backend_events.lock().unwrap().clone();
        (source, outcome, events)
    }
}

#[tokio::test]
async fn initial_connected_network_is_applied_and_cleaned_up() {
    let harness = Harness::start(
        vec![snapshot(1, WifiLinkState::Connected, Some("Home"))],
        Vec::new(),
        Script::None,
        false,
    );
    harness.wait_for("apply wlan0 Home").await;
    let (source, outcome, events) = harness.shutdown().await;
    assert!(source.shutdown_called);
    assert!(outcome.connected);
    assert!(!outcome.networks.is_active("wlan0", "Home"));
    assert_eq!(events, vec!["apply wlan0 Home", "cleanup wlan0 Home"]);
}

#[tokio::test]
async fn ssid_switch_and_removal_clean_owned_state() {
    let harness = Harness::start(Vec::new(), Vec::new(), Script::None, false);
    harness.send(WifiRuntimeEvent::State(snapshot(
        1,
        WifiLinkState::Connected,
        Some("Home"),
    )));
    harness.wait_for("apply wlan0 Home").await;
    harness.send(WifiRuntimeEvent::State(snapshot(
        1,
        WifiLinkState::Connected,
        Some("Office"),
    )));
    harness.wait_for("cleanup wlan0 Home").await;
    harness.wait_for("apply wlan0 Office").await;
    harness.send(WifiRuntimeEvent::InterfaceRemoved(1));
    harness.wait_for("cleanup wlan0 Office").await;

    let (source, outcome, events) = harness.shutdown().await;
    assert!(source.shutdown_called);
    assert_eq!(outcome.reconciler.applied_ssid("wlan0"), None);
    assert_eq!(
        events,
        vec![
            "apply wlan0 Home",
            "cleanup wlan0 Home",
            "apply wlan0 Office",
            "cleanup wlan0 Office",
        ]
    );
}

#[tokio::test]
async fn lag_reconciles_the_current_snapshots() {
    let harness = Harness::start(
        Vec::new(),
        vec![snapshot(1, WifiLinkState::Connected, Some("Home"))],
        Script::None,
        false,
    );
    harness.send(WifiRuntimeEvent::Lag(7));
    harness.wait_for("apply wlan0 Home").await;
    let (_, _, events) = harness.shutdown().await;
    assert_eq!(events, vec!["apply wlan0 Home", "cleanup wlan0 Home"]);
}

#[tokio::test]
async fn dhcp_lease_updates_reach_the_network_backend() {
    let harness = Harness::start(
        vec![snapshot(1, WifiLinkState::Connected, Some("Home"))],
        Vec::new(),
        Script::Lease,
        false,
    );
    harness.wait_for("apply wlan0 Home").await;
    harness.wait_for("dns wlan0").await;
    let (_, _, events) = harness.shutdown().await;
    assert!(events.iter().any(|event| event == "apply wlan0 Home"));
}

#[tokio::test]
async fn dhcp_failure_cleans_up_and_schedules_a_retry() {
    let harness = Harness::start(
        vec![snapshot(1, WifiLinkState::Connected, Some("Home"))],
        Vec::new(),
        Script::Failed,
        false,
    );
    harness.wait_for("apply wlan0 Home").await;
    harness.wait_for("cleanup wlan0 Home").await;
    let (_, outcome, _) = harness.shutdown().await;
    assert_eq!(outcome.reconciler.applied_ssid("wlan0"), None);
    assert!(outcome.reconciler.next_retry_at().is_some());
}

#[tokio::test]
async fn subscription_close_and_interface_errors_stop_cleanly() {
    let mut harness =
        Harness::start(Vec::new(), Vec::new(), Script::None, false);
    harness.send(WifiRuntimeEvent::InterfaceError(
        "scripted interface error".to_string(),
    ));
    harness.close();
    let (source, outcome, events) = harness.shutdown_without_signal().await;
    assert!(source.shutdown_called);
    assert!(!outcome.connected);
    assert!(events.is_empty());
}

#[tokio::test]
async fn cleanup_failure_is_logged_without_panicking() {
    let harness = Harness::start(
        vec![snapshot(1, WifiLinkState::Connected, Some("Home"))],
        Vec::new(),
        Script::None,
        true,
    );
    harness.wait_for("apply wlan0 Home").await;
    let (source, outcome, events) = harness.shutdown().await;
    assert!(source.shutdown_called);
    assert!(outcome.connected);
    assert_eq!(events, vec!["apply wlan0 Home", "cleanup wlan0 Home"]);
}
