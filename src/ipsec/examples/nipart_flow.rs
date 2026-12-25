// SPDX-License-Identifier: Apache-2.0

//! Minimal nipart-like consumer of the public shuli-ipsec API.
//!
//! It negotiates one PSK point-to-point tunnel, creates the XFRM
//! interface, installs the Child SA, and removes exactly the objects it
//! installed on teardown.  Configuration is read from:
//!
//! - `IPSEC_LOCAL` (local underlay IP),
//! - `IPSEC_REMOTE` (remote underlay IP),
//! - `IPSEC_PSK` (pre-shared key),
//! - `IPSEC_IFACE` (optional XFRM interface name).
//!
//! Run with `cargo run -p shuli-ipsec --example nipart_flow` as root.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
};

use shuli_ipsec::{
    IpsecAuthConfig, IpsecChildConfig, IpsecClient, IpsecConfig,
    IpsecDpdConfig, IpsecEvent, IpsecIdentity, IpsecIkeConfig, IpsecLease,
    IpsecLocalConfig, IpsecPeerConfig, IpsecRekeyConfig, IpsecRemoteConfig,
    IpsecSecret, IpsecTopology, IpsecTrafficSelectorPair, XfrmConfig,
    XfrmInstallSpec, XfrmInstalledChildSa, XfrmInterface, XfrmInterfaceSpec,
    XfrmManager,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let local: IpAddr = std::env::var("IPSEC_LOCAL")?.parse()?;
    let remote: IpAddr = std::env::var("IPSEC_REMOTE")?.parse()?;
    let psk = std::env::var("IPSEC_PSK")?;
    let interface_name = std::env::var("IPSEC_IFACE").ok();

    let local_inner = IpAddr::V4(std::net::Ipv4Addr::new(10, 99, 0, 1));
    let remote_inner = IpAddr::V4(std::net::Ipv4Addr::new(10, 99, 0, 2));
    let local =
        IpsecLocalConfig::new(IpsecIdentity::Fqdn("local.example".to_string()))
            .with_address(local);
    let remote = IpsecRemoteConfig::new(IpsecIdentity::Fqdn(
        "remote.example".to_string(),
    ))
    .with_address(remote);
    let config = IpsecConfig::new(
        "example",
        local,
        vec![IpsecPeerConfig::new(
            remote,
            IpsecTrafficSelectorPair::hosts(local_inner, remote_inner),
            IpsecAuthConfig::Psk(IpsecSecret::from(psk.as_str())),
        )],
    )
    .with_topology(IpsecTopology::PointToPoint)
    .with_ike(IpsecIkeConfig::default())
    .with_child(IpsecChildConfig::default())
    .with_xfrm(XfrmConfig::new().with_interface(interface_name))
    .with_rekey(IpsecRekeyConfig::default())
    .with_dpd(IpsecDpdConfig::default());

    let mut client = IpsecClient::init(vec![config.clone()]).await?;
    let mut manager = XfrmManager::new().await?;
    let mut installed: HashMap<
        (String, usize),
        (XfrmInstalledChildSa, XfrmInterface),
    > = HashMap::new();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            event = client.run() => match event? {
                IpsecEvent::ChildSaReady { connection, peer_index, child, lease } => {
                    let applied = install(&mut manager, &config, &child, &lease).await?;
                    if let Some((old, _)) = installed.insert((connection.clone(), peer_index), applied) {
                        manager.remove(&old).await?;
                    }
                    println!("Child SA ready for {connection} peer {peer_index}");
                }
                IpsecEvent::ChildSaRefreshed { connection, peer_index, child, lease } => {
                    let applied = install(&mut manager, &config, &child, &lease).await?;
                    if let Some((old, _)) = installed.insert((connection, peer_index), applied) {
                        manager.remove(&old).await?;
                    }
                }
                IpsecEvent::ChildSaRemoved { connection, peer_index, .. } => {
                    if let Some((old, _)) = installed.remove(&(connection, peer_index)) {
                        manager.remove(&old).await?;
                    }
                }
                IpsecEvent::Error { connection, error } => {
                    eprintln!("{connection}: {error}");
                }
                IpsecEvent::State { .. } => {}
                _ => {}
            },
        }
    }

    client.shutdown().await;
    for ((_, _), (old, interface)) in installed.drain() {
        manager.remove(&old).await?;
        manager.remove_interface(&interface).await?;
    }
    manager.cleanup_owned().await?;
    Ok(())
}

async fn install(
    manager: &mut XfrmManager,
    config: &IpsecConfig,
    child: &shuli_ipsec::IpsecChildSaHandle,
    lease: &IpsecLease,
) -> Result<(XfrmInstalledChildSa, XfrmInterface), Box<dyn std::error::Error>> {
    let spec = XfrmInterfaceSpec {
        name: config.xfrm.interface.clone(),
        if_id: Some(lease.if_id),
        underlay_interface: config.xfrm.underlay_interface.clone(),
    };
    let interface = manager.ensure_interface(&spec).await?;
    let local_address = lease
        .local_address
        .ok_or("missing local underlay address")?;
    let remote_address = lease
        .remote_address
        .ok_or("missing remote underlay address")?;
    let installed = manager
        .install(
            child,
            &XfrmInstallSpec {
                interface: Some(interface.clone()),
                if_id: lease.if_id,
                reqid: lease.reqid,
                local_address,
                remote_address,
                mode: config.child.mode,
                lifetime: config.child.lifetime,
                priority: config.xfrm.priority,
                replay_window: config.child.replay_window,
                mark: config.xfrm.mark,
                mark_mask: config.xfrm.mark_mask,
                forward: true,
                nat_t: lease.nat_t,
            },
        )
        .await?;
    println!(
        "installed SAs on {} ({}) local={} remote={}",
        interface.name,
        SocketAddr::new(local_address, 0),
        lease.local_selectors.len(),
        lease.remote_selectors.len()
    );
    Ok((installed, interface))
}
