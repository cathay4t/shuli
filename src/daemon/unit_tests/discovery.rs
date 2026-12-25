// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex};

use super::*;
use crate::{config, prepare_wifi_groups};

struct FakeDiscovery {
    result: Result<String, DaemonError>,
    calls: Arc<Mutex<Vec<Option<String>>>>,
}

impl InterfaceDiscovery for FakeDiscovery {
    fn resolve<'a>(
        &'a self,
        interface: Option<&'a str>,
    ) -> BoxFuture<'a, Result<String, DaemonError>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(interface.map(str::to_string));
            self.result.clone()
        })
    }
}

fn entry(ssid: &str, interface: Option<&str>) -> config::WifiEntry {
    config::WifiEntry {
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
        sae_pwe: config::SaePweConfig::Auto,
        sae_password_id: None,
        ocv: false,
        ext_key_id: false,
        interface: interface.map(str::to_string),
        dns: None,
        ipv4: None,
        ipv6: None,
    }
}

#[tokio::test]
async fn any_interfaces_are_resolved_once() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let discovery = FakeDiscovery {
        result: Ok("wlan9".to_string()),
        calls: calls.clone(),
    };
    let wifis = vec![entry("Home", None), entry("Office", Some("any"))];
    let groups = prepare_wifi_groups(&wifis, &discovery)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].0, "wlan9");
    assert_eq!(groups[0].1.len(), 2);
    assert_eq!(*calls.lock().unwrap(), vec![None]);
}

#[tokio::test]
async fn explicit_interfaces_skip_discovery() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let discovery = FakeDiscovery {
        result: Err(DaemonError::new(
            DaemonErrorKind::InterfaceNotFound,
            "not used",
        )),
        calls: calls.clone(),
    };
    let wifis = vec![entry("Home", Some("wlan3"))];
    let groups = prepare_wifi_groups(&wifis, &discovery)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(groups[0].0, "wlan3");
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn discovery_errors_are_not_hidden() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let discovery = FakeDiscovery {
        result: Err(DaemonError::new(
            DaemonErrorKind::InterfaceNotFound,
            "no wifi interface found",
        )),
        calls,
    };
    let error = prepare_wifi_groups(&[entry("Home", None)], &discovery)
        .await
        .unwrap_err();
    assert_eq!(error.kind, DaemonErrorKind::InterfaceNotFound);
}

#[tokio::test]
async fn no_wifi_configuration_skips_discovery() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let discovery = FakeDiscovery {
        result: Ok("unused".to_string()),
        calls: calls.clone(),
    };
    assert!(
        prepare_wifi_groups(&[], &discovery)
            .await
            .unwrap()
            .is_none()
    );
    assert!(calls.lock().unwrap().is_empty());
}
