// SPDX-License-Identifier: Apache-2.0

use super::*;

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
        interface: interface.map(|s| s.to_string()),
        dns: None,
        ipv4: None,
        ipv6: None,
    }
}

fn ethernet_entry(name: &str) -> config::EthernetEntry {
    config::EthernetEntry {
        name: name.to_string(),
        eap: None,
        macsec: None,
        dns: None,
        ipv4: None,
        ipv6: None,
    }
}

fn macsec_entry(iface: Option<&str>) -> config::MacsecEntry {
    config::MacsecEntry {
        cak: Some("00112233445566778899aabbccddeeff".to_string()),
        ckn: Some("00112233445566778899aabbccddeeff".to_string()),
        eap_cak_bits: 128,
        key_server_priority: 0xff,
        can_be_key_server: false,
        macsec_iface: iface.map(str::to_string),
        replay_window: 0,
        encrypt: true,
    }
}

#[test]
fn config_permissions_warn_when_not_0600_or_not_root_owned() {
    let path = Path::new("/etc/shuli/config.yml");
    assert!(
        config_permission_warning(path, 0o100600, 0).is_none(),
        "root-owned 0600 config must not warn"
    );

    let mode_warning = config_permission_warning(path, 0o100644, 0).unwrap();
    assert!(mode_warning.contains("0644"));
    assert!(mode_warning.contains("expected mode 0600"));

    let owner_warning =
        config_permission_warning(path, 0o100600, 1000).unwrap();
    assert!(owner_warning.contains("owner uid 1000"));
    assert!(owner_warning.contains("expected mode 0600 and owner root (0)"));

    assert!(config_permission_warning(path, 0o100640, 1000).is_some());
}

#[test]
fn wired_macsec_ip_configures_macsec_dev() {
    let mut entry = ethernet_entry("eth0");
    entry.macsec = Some(macsec_entry(None));
    let (auth, iface) = wired_auth_and_ip_iface(&entry).unwrap();
    assert!(matches!(auth, shuli_wired::WiredAuth::Macsec(_)));
    assert_eq!(iface, shuli_wired::DEFAULT_MACSEC_IFACE);

    entry.macsec = Some(macsec_entry(Some("ms1")));
    let (_, iface) = wired_auth_and_ip_iface(&entry).unwrap();
    assert_eq!(iface, "ms1");
}

#[test]
fn wired_eap_ip_configures_physical_dev() {
    let mut entry = ethernet_entry("eth0");
    entry.eap = Some(config::EapEntry::default());
    let (auth, iface) = wired_auth_and_ip_iface(&entry).unwrap();
    assert!(matches!(auth, shuli_wired::WiredAuth::Eap(_)));
    assert_eq!(iface, "eth0");
}

#[test]
fn wired_auth_requires_exactly_one_mode() {
    let entry = ethernet_entry("eth0");
    assert!(wired_auth_and_ip_iface(&entry).is_err());

    let mut entry = ethernet_entry("eth0");
    entry.eap = Some(config::EapEntry::default());
    entry.macsec = Some(macsec_entry(None));
    assert!(wired_auth_and_ip_iface(&entry).is_err());

    let macsec = entry.macsec.as_mut().unwrap();
    macsec.cak = None;
    macsec.ckn = None;
    let (auth, iface) = wired_auth_and_ip_iface(&entry).unwrap();
    assert!(matches!(auth, shuli_wired::WiredAuth::EapMacsec { .. }));
    assert_eq!(iface, shuli_wired::DEFAULT_MACSEC_IFACE);
}

#[test]
fn group_absent_and_any_entries_to_the_same_iface() {
    let wifis = vec![
        entry("Home", None),
        entry("Guest", Some("any")),
        entry("Office", Some("wlan1")),
    ];
    let groups = group_by_interface(&wifis, "wlan0");
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].0, "wlan0");
    assert_eq!(
        groups[0]
            .1
            .iter()
            .map(|e| e.ssid.as_str())
            .collect::<Vec<_>>(),
        ["Home", "Guest"]
    );
    assert_eq!(groups[1].0, "wlan1");
    assert_eq!(groups[1].1[0].ssid, "Office");
}

#[test]
fn group_keeps_wifis_config_order() {
    let wifis = vec![
        entry("A", Some("wlan1")),
        entry("B", None),
        entry("C", Some("wlan1")),
    ];
    let groups = group_by_interface(&wifis, "wlan0");
    assert_eq!(groups.len(), 2);
    // First-seen interface order, entries in config order.
    assert_eq!(groups[0].0, "wlan1");
    assert_eq!(
        groups[0]
            .1
            .iter()
            .map(|e| e.ssid.as_str())
            .collect::<Vec<_>>(),
        ["A", "C"]
    );
    assert_eq!(groups[1].0, "wlan0");
    assert_eq!(groups[1].1[0].ssid, "B");
}

#[test]
fn explicit_only_config_ignores_any_iface() {
    let wifis = vec![entry("X", Some("wlan3"))];
    let groups = group_by_interface(&wifis, "");
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].0, "wlan3");
}

#[test]
fn wired_dhcp_dns_updates_respect_static_dns() {
    let mut entry = ethernet_entry("eth0");
    let dns = config::DnsConfig {
        nameservers: vec!["192.0.2.53".to_string()],
        searches: Vec::new(),
    };
    assert_eq!(
        wired_dhcp_dns_update(&entry, Some(dns.clone())),
        Some(dns.clone())
    );
    entry.dns = Some(config::DnsConfig::default());
    assert_eq!(wired_dhcp_dns_update(&entry, Some(dns)), None);
}

#[tokio::test]
async fn wired_dhcp_failure_clears_connected_state() {
    let entry = ethernet_entry("eth0");
    let mut connected = true;
    let mut session = None;
    handle_wired_dhcp_update(
        dhcp::DhcpUpdate::Failed {
            interface: "eth0".to_string(),
            ssid: String::new(),
            error: DaemonError::new(DaemonErrorKind::ConnectFailed, "test"),
        },
        &entry,
        "eth0",
        &mut connected,
        &mut session,
    )
    .await;
    assert!(!connected);
}
