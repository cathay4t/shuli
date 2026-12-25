// SPDX-License-Identifier: Apache-2.0

//! Root-only XFRM ownership tests.  Run with
//! `--features xfrm-integration-tests`.

use std::{
    net::{IpAddr, Ipv4Addr},
    process::Command,
    time::Duration,
};

use crate::{
    IpsecChildSaHandle, XfrmInstallSpec, XfrmInterface, XfrmManager,
    config::{
        EncryptionAlgorithm, IpsecChildMode, IpsecIpNet, IpsecTrafficSelector,
    },
};

fn ip(args: &[&str]) -> (bool, String) {
    let output = Command::new("ip").args(args).output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

fn ip_ok(args: &[&str]) {
    let (ok, text) = ip(args);
    assert!(ok, "ip {args:?} failed: {text}");
}

fn if_id(offset: u32) -> u32 {
    30_000 + (std::process::id() % 10_000) + offset
}

async fn manager_with_interface(offset: u32) -> (XfrmManager, XfrmInterface) {
    let mut manager = XfrmManager::new().await.unwrap();
    let id = if_id(offset);
    let name = format!("shulix{id}");
    let interface = manager
        .ensure_interface(&crate::XfrmInterfaceSpec {
            name: Some(name),
            if_id: Some(id),
            underlay_interface: Some("lo".to_string()),
        })
        .await
        .unwrap();
    (manager, interface)
}

fn selector(address: Ipv4Addr) -> IpsecTrafficSelector {
    IpsecTrafficSelector::net(IpsecIpNet::new(IpAddr::V4(address), 32).unwrap())
}

fn child(
    local_spi: u32,
    remote_spi: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
) -> IpsecChildSaHandle {
    let key = vec![0x11u8; 32 + 4];
    IpsecChildSaHandle {
        local_spi,
        remote_spi,
        encryption: EncryptionAlgorithm::AesGcm16_256,
        integrity: None,
        esn: true,
        mode: IpsecChildMode::Tunnel,
        local_selectors: vec![selector(local)],
        remote_selectors: vec![selector(remote)],
        outbound_key: zeroize::Zeroizing::new(key.clone()),
        outbound_integrity_key: None,
        inbound_key: zeroize::Zeroizing::new(key),
        inbound_integrity_key: None,
    }
}

fn install_spec(interface: &XfrmInterface) -> XfrmInstallSpec {
    XfrmInstallSpec {
        interface: Some(interface.clone()),
        if_id: interface.if_id,
        reqid: interface.if_id,
        local_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        remote_address: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        mode: IpsecChildMode::Tunnel,
        lifetime: Duration::from_secs(60),
        priority: 1000,
        replay_window: 64,
        mark: None,
        mark_mask: 0,
        forward: false,
        nat_t: false,
    }
}

#[tokio::test]
async fn rekey_keeps_shared_policies_until_the_last_child_is_removed() {
    let (mut manager, interface) = manager_with_interface(1).await;
    let local = Ipv4Addr::new(10, 250, 10, 1);
    let remote = Ipv4Addr::new(10, 250, 20, 1);
    let spec = install_spec(&interface);
    let first = child(0xaaaa_0001, 0xbbbb_0001, local, remote);
    let second = child(0xaaaa_0002, 0xbbbb_0002, local, remote);

    let first_install = manager.install(&first, &spec).await.unwrap();
    let second_install = manager.install(&second, &spec).await.unwrap();
    manager.remove(&first_install).await.unwrap();

    let (_, policies) = ip(&["xfrm", "policy", "list"]);
    assert!(
        policies.contains("10.250.10.1/32 dst 10.250.20.1/32"),
        "rekey removed the replacement policy:\n{policies}"
    );
    let (_, states) = ip(&["xfrm", "state", "list"]);
    assert!(states.contains("0xaaaa0002"));
    assert!(!states.contains("0xaaaa0001"));

    manager.remove(&second_install).await.unwrap();
    let (_, policies) = ip(&["xfrm", "policy", "list"]);
    assert!(
        !policies.contains("10.250.10.1/32 dst 10.250.20.1/32"),
        "removing the last Child SA left its policy behind:\n{policies}"
    );
    manager.remove_interface(&interface).await.unwrap();
    manager.cleanup_owned().await.unwrap();
}

#[tokio::test]
async fn unrelated_policy_is_not_replaced_or_removed() {
    let (mut manager, interface) = manager_with_interface(2).await;
    let local = Ipv4Addr::new(10, 250, 30, 1);
    let remote = Ipv4Addr::new(10, 250, 40, 1);
    ip_ok(&[
        "xfrm",
        "policy",
        "add",
        "src",
        "10.250.30.1/32",
        "dst",
        "10.250.40.1/32",
        "dir",
        "out",
        "priority",
        "3210",
        "if_id",
        &interface.if_id.to_string(),
    ]);
    let spec = install_spec(&interface);
    let child = child(0xaaaa_0003, 0xbbbb_0003, local, remote);
    let if_id = interface.if_id.to_string();
    let error = manager.install(&child, &spec).await.unwrap_err();
    assert!(error.to_string().contains("File exists"), "{error}");

    let (_, policies) = ip(&["xfrm", "policy", "list"]);
    assert!(policies.contains("10.250.30.1/32 dst 10.250.40.1/32"));
    let (_, states) = ip(&["xfrm", "state", "list"]);
    assert!(
        !states.contains("0xaaaa0003") && !states.contains("0xbbbb0003"),
        "failed install left its state behind:\n{states}"
    );

    manager.remove_interface(&interface).await.unwrap();
    manager.cleanup_owned().await.unwrap();
    ip_ok(&[
        "xfrm",
        "policy",
        "del",
        "src",
        "10.250.30.1/32",
        "dst",
        "10.250.40.1/32",
        "dir",
        "out",
        "if_id",
        &if_id,
    ]);
}

#[tokio::test]
async fn cleanup_does_not_delete_an_adopted_interface() {
    let id = if_id(3);
    let name = format!("sxad{id}");
    ip_ok(&[
        "link",
        "add",
        &name,
        "type",
        "xfrm",
        "if_id",
        &id.to_string(),
        "dev",
        "lo",
    ]);
    let mut manager = XfrmManager::new().await.unwrap();
    let interface = manager
        .ensure_interface(&crate::XfrmInterfaceSpec {
            name: Some(name.clone()),
            if_id: Some(id),
            underlay_interface: Some("lo".to_string()),
        })
        .await
        .unwrap();
    manager.cleanup_owned().await.unwrap();
    let (ok, text) = ip(&["link", "show", &name]);
    assert!(ok, "cleanup removed an adopted interface: {text}");
    assert_eq!(interface.name, name);
    ip_ok(&["link", "del", &name]);
}

#[tokio::test]
async fn non_esn_state_with_default_replay_window_installs() {
    let (mut manager, interface) = manager_with_interface(4).await;
    let local = Ipv4Addr::new(10, 250, 50, 1);
    let remote = Ipv4Addr::new(10, 250, 60, 1);
    let mut spec = install_spec(&interface);
    spec.replay_window = 512;
    let mut child = child(0xaaaa_0004, 0xbbbb_0004, local, remote);
    child.esn = false;

    let installed = manager.install(&child, &spec).await.unwrap();
    let (_, states) = ip(&["xfrm", "state", "list"]);
    assert!(states.contains("0xaaaa0004"));

    manager.remove(&installed).await.unwrap();
    manager.remove_interface(&interface).await.unwrap();
    manager.cleanup_owned().await.unwrap();
}
