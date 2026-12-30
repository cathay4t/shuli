// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex};

use super::*;

#[derive(Default)]
struct FakeBackend {
    events: Arc<Mutex<Vec<String>>>,
    fail_apply: bool,
    fail_cleanup: bool,
}

impl NetworkBackend for FakeBackend {
    type Applied = String;

    fn apply<'a>(
        &'a mut self,
        request: NetworkRequest<'a>,
        _updates: &'a mpsc::UnboundedSender<DhcpUpdate>,
    ) -> BoxFuture<'a, Result<Self::Applied, DaemonError>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("apply {} {}", request.interface, request.ssid));
            if self.fail_apply {
                return Err(DaemonError::new(
                    DaemonErrorKind::ConnectFailed,
                    "apply failed",
                ));
            }
            Ok(request.ssid.to_string())
        })
    }

    fn cleanup<'a>(
        &'a mut self,
        interface: &'a str,
        applied: Self::Applied,
    ) -> BoxFuture<'a, Result<(), DaemonError>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap()
                .push(format!("cleanup {interface} {applied}"));
            if self.fail_cleanup {
                return Err(DaemonError::new(
                    DaemonErrorKind::Io,
                    "cleanup failed",
                ));
            }
            Ok(())
        })
    }

    fn update_dns(
        &mut self,
        interface: &str,
        _dns: Option<DnsConfig>,
    ) -> Result<(), DaemonError> {
        self.events.lock().unwrap().push(format!("dns {interface}"));
        Ok(())
    }
}

fn settings() -> NetworkSettings {
    NetworkSettings::default()
}

#[tokio::test]
async fn switching_networks_cleans_up_the_old_ssid_first() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let backend = FakeBackend {
        events: events.clone(),
        ..Default::default()
    };
    let mut manager = NetworkManager::new(backend);
    let settings = settings();
    let (updates, _updates_rx) = mpsc::unbounded_channel();

    manager
        .apply(
            NetworkRequest {
                interface: "wlan0",
                ssid: "Home",
                settings: &settings,
            },
            &updates,
        )
        .await
        .unwrap();
    manager
        .apply(
            NetworkRequest {
                interface: "wlan0",
                ssid: "Office",
                settings: &settings,
            },
            &updates,
        )
        .await
        .unwrap();

    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "apply wlan0 Home",
            "cleanup wlan0 Home",
            "apply wlan0 Office",
        ]
    );
}

#[tokio::test]
async fn cleanup_is_idempotent_and_cleanup_all_drains_state() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let backend = FakeBackend {
        events: events.clone(),
        ..Default::default()
    };
    let mut manager = NetworkManager::new(backend);
    let settings = settings();
    let (updates, _updates_rx) = mpsc::unbounded_channel();

    for (interface, ssid) in [("wlan0", "Home"), ("wlan1", "Office")] {
        manager
            .apply(
                NetworkRequest {
                    interface,
                    ssid,
                    settings: &settings,
                },
                &updates,
            )
            .await
            .unwrap();
    }
    manager.cleanup("wlan0").await.unwrap();
    manager.cleanup("wlan0").await.unwrap();
    manager.cleanup_all().await.unwrap();
    manager.cleanup_all().await.unwrap();

    let events = events.lock().unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.starts_with("cleanup"))
            .count(),
        2,
        "{events:?}"
    );
    assert!(events.contains(&"cleanup wlan0 Home".to_string()));
    assert!(events.contains(&"cleanup wlan1 Office".to_string()));
}

#[tokio::test]
async fn a_failed_apply_drops_the_old_ownership() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let backend = FakeBackend {
        events: events.clone(),
        fail_apply: true,
        ..Default::default()
    };
    let mut manager = NetworkManager::new(backend);
    let settings = settings();
    let (updates, _updates_rx) = mpsc::unbounded_channel();

    // Seed an applied network without using the failing backend method.
    manager.applied.insert(
        "wlan0".to_string(),
        ("Home".to_string(), "Home".to_string()),
    );
    let error = manager
        .apply(
            NetworkRequest {
                interface: "wlan0",
                ssid: "Office",
                settings: &settings,
            },
            &updates,
        )
        .await
        .unwrap_err();
    assert!(error.msg.contains("apply failed"));
    assert!(manager.applied.is_empty());
    manager.cleanup("wlan0").await.unwrap();
    let events = events.lock().unwrap();
    assert_eq!(*events, vec!["cleanup wlan0 Home", "apply wlan0 Office"]);
}

#[tokio::test]
async fn cleanup_failure_does_not_block_the_new_network() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let backend = FakeBackend {
        events: events.clone(),
        fail_cleanup: true,
        ..Default::default()
    };
    let mut manager = NetworkManager::new(backend);
    let settings = settings();
    let (updates, _updates_rx) = mpsc::unbounded_channel();
    manager.applied.insert(
        "wlan0".to_string(),
        ("Home".to_string(), "Home".to_string()),
    );

    manager
        .apply(
            NetworkRequest {
                interface: "wlan0",
                ssid: "Office",
                settings: &settings,
            },
            &updates,
        )
        .await
        .unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        vec!["cleanup wlan0 Home", "apply wlan0 Office"]
    );
}

#[tokio::test]
async fn dns_updates_are_filtered_by_the_active_ssid() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let backend = FakeBackend {
        events: events.clone(),
        ..Default::default()
    };
    let mut manager = NetworkManager::new(backend);
    let settings = settings();
    let (updates, _updates_rx) = mpsc::unbounded_channel();
    manager
        .apply(
            NetworkRequest {
                interface: "wlan0",
                ssid: "Home",
                settings: &settings,
            },
            &updates,
        )
        .await
        .unwrap();

    manager.update_dns("wlan0", "Home", None);
    manager.update_dns("wlan0", "Old", None);
    manager.update_dns("wlan1", "Home", None);
    assert_eq!(*events.lock().unwrap().last().unwrap(), "dns wlan0");
    assert_eq!(
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.starts_with("dns"))
            .count(),
        1
    );
    assert!(manager.is_active("wlan0", "Home"));
    assert!(!manager.is_active("wlan0", "Old"));
}

#[tokio::test]
async fn dhcp_dns_updates_do_not_overwrite_static_dns() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let backend = FakeBackend {
        events: events.clone(),
        ..Default::default()
    };
    let mut manager = NetworkManager::new(backend);
    let mut settings = settings();
    settings.dns = Some(DnsConfig {
        nameservers: vec!["192.0.2.53".to_string()],
        searches: Vec::new(),
    });
    let (updates, _updates_rx) = mpsc::unbounded_channel();
    manager
        .apply(
            NetworkRequest {
                interface: "wlan0",
                ssid: "Home",
                settings: &settings,
            },
            &updates,
        )
        .await
        .unwrap();

    manager.update_dns("wlan0", "Home", None);
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .all(|event| !event.starts_with("dns")),
        "static DNS must not be overwritten by DHCP updates"
    );
}

#[test]
fn dns_registry_restores_the_previous_owner() {
    let mut registry = DnsRegistry::default();
    let home = DnsConfig {
        nameservers: vec!["192.0.2.1".to_string()],
        searches: Vec::new(),
    };
    let office = DnsConfig {
        nameservers: vec!["198.51.100.1".to_string()],
        searches: Vec::new(),
    };

    assert_eq!(registry.set("wlan0", home.clone()), Some(&home));
    assert_eq!(registry.set("wlan1", office.clone()), Some(&office));
    assert_eq!(registry.clear("wlan0"), Some(&office));
    assert_eq!(registry.clear("wlan1"), None);
    assert_eq!(registry.clear("missing"), None);

    registry.set("wlan0", home.clone());
    registry.set("wlan0", office.clone());
    assert_eq!(registry.clear("wlan0"), None);
}

#[derive(Clone, Default)]
struct FakeResolvConf {
    contents: Arc<Mutex<Option<Vec<u8>>>>,
    writes: Arc<Mutex<Vec<String>>>,
    fail_writes: Arc<Mutex<bool>>,
}

impl ResolvConf for FakeResolvConf {
    fn read(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.contents.lock().unwrap().clone())
    }

    fn write(&mut self, contents: &str) -> io::Result<()> {
        if *self.fail_writes.lock().unwrap() {
            return Err(io::Error::other("scripted write failure"));
        }
        self.writes.lock().unwrap().push(contents.to_string());
        *self.contents.lock().unwrap() = Some(contents.as_bytes().to_vec());
        Ok(())
    }

    fn remove(&mut self) -> io::Result<()> {
        *self.contents.lock().unwrap() = None;
        Ok(())
    }
}

fn backend_with_resolv(
    original: Option<&str>,
) -> (SystemNetworkBackend<FakeResolvConf>, FakeResolvConf) {
    let resolv = FakeResolvConf::default();
    *resolv.contents.lock().unwrap() =
        original.map(|text| text.as_bytes().to_vec());
    let backend = SystemNetworkBackend {
        dns: DnsRegistry::default(),
        resolv_conf: resolv.clone(),
        original_resolv_conf: OriginalResolvConf::default(),
    };
    (backend, resolv)
}

#[test]
fn dns_application_restores_the_original_file() {
    let (mut backend, resolv) = backend_with_resolv(Some("search old\n"));
    let home = DnsConfig {
        nameservers: vec!["192.0.2.1".to_string()],
        searches: vec!["home.test".to_string()],
    };
    backend.sync_dns("wlan0", Some(home.clone())).unwrap();
    assert_eq!(
        *resolv.contents.lock().unwrap(),
        Some(b"search home.test\nnameserver 192.0.2.1\n".to_vec())
    );

    backend.sync_dns("wlan0", None).unwrap();
    assert_eq!(
        *resolv.contents.lock().unwrap(),
        Some(b"search old\n".to_vec())
    );
    assert_eq!(resolv.writes.lock().unwrap().len(), 2);
}

#[test]
fn failed_dns_restore_keeps_the_saved_original() {
    let (mut backend, resolv) = backend_with_resolv(Some("search old\n"));
    let home = DnsConfig {
        nameservers: vec!["192.0.2.1".to_string()],
        searches: Vec::new(),
    };
    backend.sync_dns("wlan0", Some(home)).unwrap();

    *resolv.fail_writes.lock().unwrap() = true;
    assert!(backend.sync_dns("wlan0", None).is_err());
    *resolv.fail_writes.lock().unwrap() = false;
    backend.sync_dns("wlan0", None).unwrap();
    assert_eq!(
        *resolv.contents.lock().unwrap(),
        Some(b"search old\n".to_vec())
    );
}

#[test]
fn clearing_one_interface_keeps_another_dns_configuration() {
    let (mut backend, resolv) = backend_with_resolv(None);
    let home = DnsConfig {
        nameservers: vec!["192.0.2.1".to_string()],
        searches: Vec::new(),
    };
    let office = DnsConfig {
        nameservers: vec!["198.51.100.1".to_string()],
        searches: Vec::new(),
    };
    backend.sync_dns("wlan0", Some(home)).unwrap();
    backend.sync_dns("wlan1", Some(office)).unwrap();
    backend.sync_dns("wlan0", None).unwrap();
    assert_eq!(
        *resolv.contents.lock().unwrap(),
        Some(b"nameserver 198.51.100.1\n".to_vec())
    );

    backend.sync_dns("wlan1", None).unwrap();
    assert_eq!(*resolv.contents.lock().unwrap(), None);
}
