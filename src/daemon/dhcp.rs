// SPDX-License-Identifier: Apache-2.0
// This module owns privileged kernel/network effects and is exercised by
// the veth, DHCP, and daemon process integration suites.

//! DHCP via mozim.
//!
//! When `ipv4.auto: true`, runs DHCPv4 to acquire a lease and applies
//! address, routes, and DNS. The client stays alive to renew at T1,
//! rebind at T2, and release the lease during cleanup. When
//! `ipv6.auto: true`, enables kernel Router Advertisement (accept_ra=2)
//! so the kernel handles SLAAC.

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
};

use mozim::{DhcpError, DhcpV4Client, DhcpV4Config, DhcpV4Lease, DhcpV4State};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

use crate::{
    config::DnsConfig,
    error::{DaemonError, DaemonErrorKind},
    ip::IpResource,
};

const DHCP_TIMEOUT_SEC: u32 = 30;
/// Requested DHCPv4 options. Options 121 and 249 are deliberately absent:
/// honoring classless static routes enables TunnelVision
/// (CVE-2024-3661), where a DHCP server can redirect traffic around a VPN.
const DHCPV4_REQUESTED_OPTIONS: &[u8] = &[1, 3, 6, 12, 15, 26, 42, 119];

/// Update sent from the DHCP renewal task to the daemon event loop.
#[derive(Debug)]
pub(crate) enum DhcpUpdate {
    Lease {
        interface: String,
        ssid: String,
        dns: Option<DnsConfig>,
    },
    Failed {
        interface: String,
        ssid: String,
        error: DaemonError,
    },
}

/// A running DHCPv4 lease session.
pub(crate) struct DhcpV4Session {
    cancel: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl DhcpV4Session {
    pub(crate) async fn shutdown(mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
        if let Some(task) = self.task.take()
            && let Err(error) = task.await
        {
            log::warn!("DHCPv4 session task failed: {error}");
        }
    }
}

impl Drop for DhcpV4Session {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
    }
}

pub(crate) struct DhcpV4Result {
    pub dns: Option<DnsConfig>,
    pub session: DhcpV4Session,
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

trait DhcpSessionClient: Send {
    fn run(&mut self) -> BoxFuture<'_, Result<DhcpV4State, DhcpError>>;
    fn release<'a>(
        &'a mut self,
        lease: &'a DhcpV4Lease,
    ) -> BoxFuture<'a, Result<(), DhcpError>>;
}

struct MozimDhcpClient {
    client: DhcpV4Client,
}

impl DhcpSessionClient for MozimDhcpClient {
    fn run(&mut self) -> BoxFuture<'_, Result<DhcpV4State, DhcpError>> {
        Box::pin(async move { self.client.run().await })
    }

    fn release<'a>(
        &'a mut self,
        lease: &'a DhcpV4Lease,
    ) -> BoxFuture<'a, Result<(), DhcpError>> {
        Box::pin(async move { self.client.release(lease).await })
    }
}

trait DhcpLeaseApplier: Send {
    fn apply<'a>(
        &'a mut self,
        interface: &'a str,
        lease: &'a DhcpV4Lease,
    ) -> BoxFuture<'a, Result<Vec<IpResource>, DaemonError>>;

    fn remove<'a>(
        &'a mut self,
        resources: &'a [IpResource],
    ) -> BoxFuture<'a, ()>;
}

struct SystemDhcpApplier;

struct LeaseSessionState {
    interface: String,
    ssid: String,
    lease: DhcpV4Lease,
    resources: Vec<IpResource>,
}

impl DhcpLeaseApplier for SystemDhcpApplier {
    fn apply<'a>(
        &'a mut self,
        interface: &'a str,
        lease: &'a DhcpV4Lease,
    ) -> BoxFuture<'a, Result<Vec<IpResource>, DaemonError>> {
        Box::pin(apply_dhcpv4_lease(interface, lease))
    }

    fn remove<'a>(
        &'a mut self,
        resources: &'a [IpResource],
    ) -> BoxFuture<'a, ()> {
        Box::pin(crate::ip::remove_ip_resources(resources))
    }
}

/// Acquire the first lease, apply it, and keep a task alive for renewal
/// and release.
pub(crate) async fn run_dhcpv4(
    iface_name: &str,
    ssid: &str,
    updates: mpsc::UnboundedSender<DhcpUpdate>,
) -> Result<DhcpV4Result, DaemonError> {
    log::info!("Starting DHCPv4 on {iface_name}");

    let mut dhcp_config = DhcpV4Config::new(iface_name);
    dhcp_config.set_timeout_sec(DHCP_TIMEOUT_SEC);
    dhcp_config.override_request_dhcp_opts(DHCPV4_REQUESTED_OPTIONS);

    let mut dhcp_client =
        DhcpV4Client::init(dhcp_config, None).await.map_err(|e| {
            DaemonError::new(
                DaemonErrorKind::ConnectFailed,
                format!("DHCPv4 init on {iface_name}: {e}"),
            )
        })?;

    let lease = loop {
        match dhcp_client.run().await {
            Ok(DhcpV4State::Done(lease)) => {
                log::info!(
                    "DHCPv4 lease acquired: {}/{}",
                    lease.yiaddr,
                    lease.prefix_length()
                );
                break *lease;
            }
            Ok(state) => {
                log::debug!("DHCPv4 state: {state:?}");
            }
            Err(e) => {
                return Err(DaemonError::new(
                    DaemonErrorKind::ConnectFailed,
                    format!("DHCPv4 failed on {iface_name}: {e}"),
                ));
            }
        }
    };

    warn_ignored_classless_routes(iface_name, &lease);
    let resources = apply_dhcpv4_lease(iface_name, &lease).await?;
    let dns = lease_dns(&lease);
    send_lease_update(&updates, iface_name, ssid, &dns);

    let (cancel_tx, cancel_rx) = oneshot::channel();
    let interface = iface_name.to_string();
    let ssid = ssid.to_string();
    let task = tokio::spawn(run_lease_session(
        MozimDhcpClient {
            client: dhcp_client,
        },
        SystemDhcpApplier,
        LeaseSessionState {
            interface,
            ssid,
            lease,
            resources,
        },
        cancel_rx,
        updates,
    ));
    Ok(DhcpV4Result {
        dns,
        session: DhcpV4Session {
            cancel: Some(cancel_tx),
            task: Some(task),
        },
    })
}

async fn run_lease_session<C, A>(
    mut client: C,
    mut applier: A,
    state: LeaseSessionState,
    mut cancel: oneshot::Receiver<()>,
    updates: mpsc::UnboundedSender<DhcpUpdate>,
) where
    C: DhcpSessionClient,
    A: DhcpLeaseApplier,
{
    let LeaseSessionState {
        interface,
        ssid,
        mut lease,
        mut resources,
    } = state;
    let mut plan = DhcpResourcePlan::from(&lease);
    loop {
        tokio::select! {
            _ = &mut cancel => {
                log::info!("Releasing DHCPv4 lease on {interface}");
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    client.release(&lease),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => log::debug!(
                        "DHCPv4 release on {interface} failed: {error}"
                    ),
                    Err(_) => log::warn!(
                        "DHCPv4 release on {interface} timed out"
                    ),
                }
                break;
            }
            state = client.run() => match state {
                Ok(DhcpV4State::Done(new_lease)) => {
                    let new_lease = *new_lease;
                    warn_ignored_classless_routes(&interface, &new_lease);
                    let new_plan = DhcpResourcePlan::from(&new_lease);
                    if new_plan != plan {
                        match applier.apply(&interface, &new_lease).await {
                            Ok(new_resources) => {
                                let (desired, stale) =
                                    reconcile_lease_resources(
                                        &resources,
                                        new_resources,
                                        &new_lease,
                                    );
                                applier.remove(&stale).await;
                                resources = desired;
                                plan = new_plan;
                            }
                            Err(error) => {
                                log::warn!(
                                    "DHCPv4 lease update on {interface} \
                                     failed: {error}"
                                );
                                send_failure(
                                    &updates,
                                    &interface,
                                    &ssid,
                                    error,
                                );
                                break;
                            }
                        }
                    }
                    let dns = lease_dns(&new_lease);
                    send_lease_update(&updates, &interface, &ssid, &dns);
                    lease = new_lease;
                }
                Ok(state) => {
                    if let Some(message) = renewal_stage(&state) {
                        log::info!("DHCPv4 {message} on {interface}");
                    } else {
                        log::debug!("DHCPv4 state on {interface}: {state:?}");
                    }
                }
                Err(error) => {
                    let error = DaemonError::new(
                        DaemonErrorKind::ConnectFailed,
                        format!("DHCPv4 failed on {interface}: {error}"),
                    );
                    log::warn!("{error}");
                    send_failure(&updates, &interface, &ssid, error);
                    break;
                }
            }
        }
    }
    applier.remove(&resources).await;
}

fn stale_resources(old: &[IpResource], new: &[IpResource]) -> Vec<IpResource> {
    old.iter()
        .filter(|resource| !new.contains(resource))
        .cloned()
        .collect()
}

/// Combine resources newly installed for `lease` with previously owned
/// resources that are still required by the lease. `applier.apply()`
/// returns only resources it created, so an unchanged default route that
/// already existed is omitted from `new_resources` and must be retained
/// instead of being treated as stale.
fn reconcile_lease_resources(
    old: &[IpResource],
    new_resources: Vec<IpResource>,
    lease: &DhcpV4Lease,
) -> (Vec<IpResource>, Vec<IpResource>) {
    let mut desired = new_resources;
    for resource in old {
        if lease_resource_matches(resource, lease)
            && !desired.contains(resource)
        {
            desired.push(resource.clone());
        }
    }
    let stale = stale_resources(old, &desired);
    (desired, stale)
}

fn lease_resource_matches(resource: &IpResource, lease: &DhcpV4Lease) -> bool {
    match resource {
        IpResource::Address {
            address,
            prefix_length,
            ..
        } => {
            *address == IpAddr::V4(lease.yiaddr)
                && *prefix_length == lease.prefix_length()
        }
        IpResource::Route {
            destination,
            prefix_length,
            gateway,
            ..
        } => {
            let (IpAddr::V4(destination), IpAddr::V4(gateway)) =
                (destination, gateway)
            else {
                return false;
            };
            dhcp_routes(lease).contains(&(
                *destination,
                *prefix_length,
                *gateway,
            ))
        }
    }
}

/// Human-readable renewal phase used for logs and tests. `None` means
/// the state is transient and carries no T1/T2 meaning.
fn renewal_stage(state: &DhcpV4State) -> Option<&'static str> {
    match state {
        DhcpV4State::Renewing => Some("T1 expired, renewing lease"),
        DhcpV4State::Rebinding => Some("T2 expired, rebinding lease"),
        _ => None,
    }
}

fn send_lease_update(
    updates: &mpsc::UnboundedSender<DhcpUpdate>,
    interface: &str,
    ssid: &str,
    dns: &Option<DnsConfig>,
) {
    let _ = updates.send(DhcpUpdate::Lease {
        interface: interface.to_string(),
        ssid: ssid.to_string(),
        dns: dns.clone(),
    });
}

fn send_failure(
    updates: &mpsc::UnboundedSender<DhcpUpdate>,
    interface: &str,
    ssid: &str,
    error: DaemonError,
) {
    let _ = updates.send(DhcpUpdate::Failed {
        interface: interface.to_string(),
        ssid: ssid.to_string(),
        error,
    });
}

fn lease_dns(lease: &DhcpV4Lease) -> Option<DnsConfig> {
    lease.dns_srvs.as_ref().map(|dns_srvs| DnsConfig {
        nameservers: dns_srvs.iter().map(|ip| ip.to_string()).collect(),
        ..Default::default()
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DhcpResourcePlan {
    address: Ipv4Addr,
    prefix_length: u8,
    routes: Vec<(Ipv4Addr, u8, Ipv4Addr)>,
}

impl From<&DhcpV4Lease> for DhcpResourcePlan {
    fn from(lease: &DhcpV4Lease) -> Self {
        Self {
            address: lease.yiaddr,
            prefix_length: lease.prefix_length(),
            routes: dhcp_routes(lease),
        }
    }
}

async fn apply_dhcpv4_lease(
    iface_name: &str,
    lease: &DhcpV4Lease,
) -> Result<Vec<IpResource>, DaemonError> {
    let (conn, handle, _) = rtnetlink::new_connection().map_err(|e| {
        DaemonError::new(DaemonErrorKind::Nl80211, format!("rtnetlink: {e}"))
    })?;
    tokio::spawn(conn);

    let if_index = resolve_if_index(&handle, iface_name).await?;

    // Add the leased address.
    let ip = IpAddr::V4(lease.yiaddr);
    handle
        .address()
        .replace(
            rtnetlink::AddressMessageBuilder::<IpAddr>::new()
                .ifindex(if_index)
                .address(ip, lease.prefix_length())
                .build(),
        )
        .execute()
        .await
        .map_err(|e| {
            DaemonError::new(
                DaemonErrorKind::Nl80211,
                format!("DHCP addr add {}: {e}", lease.yiaddr),
            )
        })?;
    let mut resources = vec![IpResource::Address {
        if_index,
        address: ip,
        prefix_length: lease.prefix_length(),
    }];
    log::info!(
        "Applied DHCP address {}/{}",
        lease.yiaddr,
        lease.prefix_length()
    );

    // Only the Router option is honored. Classless Static Routes
    // (RFC 3442 option 121 and the Microsoft option 249 variant) are
    // intentionally rejected because they enable TunnelVision
    // (CVE-2024-3661).
    let route_result = async {
        for (destination, prefix_length, gateway) in dhcp_routes(lease) {
            let route = if prefix_length == 0 {
                crate::ip::add_default_route(
                    &handle,
                    if_index,
                    IpAddr::V4(gateway),
                )
                .await?
            } else {
                crate::ip::add_route(
                    &handle,
                    if_index,
                    destination,
                    prefix_length,
                    gateway,
                )
                .await?
            };
            if let Some(route) = route {
                resources.push(route);
            }
        }
        Ok::<(), DaemonError>(())
    }
    .await;
    if let Err(error) = route_result {
        crate::ip::remove_ip_resources(&resources).await;
        return Err(error);
    }

    Ok(resources)
}

/// Turn a DHCPv4 lease into the routes to install.
///
/// Only the Router option (3) is used. Classless Static Routes
/// (RFC 3442 option 121) and their Microsoft variant (option 249) are
/// ignored to mitigate TunnelVision (CVE-2024-3661), where a DHCP
/// server can install routes that override VPN policy.
fn dhcp_routes(lease: &DhcpV4Lease) -> Vec<(Ipv4Addr, u8, Ipv4Addr)> {
    lease
        .gateways
        .as_ref()
        .and_then(|gateways| gateways.first())
        .map(|gateway| vec![(Ipv4Addr::UNSPECIFIED, 0, *gateway)])
        .unwrap_or_default()
}

fn warn_ignored_classless_routes(interface: &str, lease: &DhcpV4Lease) {
    if lease
        .classless_routes
        .as_ref()
        .is_some_and(|routes| !routes.is_empty())
    {
        log::warn!(
            "Ignoring DHCP classless static routes on {interface} to mitigate \
             CVE-2024-3661 (TunnelVision)"
        );
    }
}

/// Enable IPv6 Router Advertisement (SLAAC) on the interface by
/// setting accept_ra=2 and re-enabling IPv6.
pub(crate) fn enable_ipv6_ra(iface_name: &str) -> Result<(), DaemonError> {
    let base = format!("/proc/sys/net/ipv6/conf/{iface_name}");
    // Re-enable IPv6 (flip disable_ipv6 1 -> 0).
    std::fs::write(format!("{base}/disable_ipv6"), "1").ok();
    std::fs::write(format!("{base}/disable_ipv6"), "0").map_err(|e| {
        DaemonError::new(
            DaemonErrorKind::Io,
            format!("enable IPv6 on {iface_name}: {e}"),
        )
    })?;
    // accept_ra=2: accept RA even when forwarding is enabled.
    std::fs::write(format!("{base}/accept_ra"), "2").map_err(|e| {
        DaemonError::new(
            DaemonErrorKind::Io,
            format!("set accept_ra on {iface_name}: {e}"),
        )
    })?;
    log::info!("Enabled IPv6 RA (SLAAC) on {iface_name}");
    Ok(())
}

async fn resolve_if_index(
    handle: &rtnetlink::Handle,
    iface_name: &str,
) -> Result<u32, DaemonError> {
    use futures_util::TryStreamExt;
    let mut links = handle
        .link()
        .dump()
        .match_name(iface_name.to_string())
        .execute();
    if let Some(msg) = links.try_next().await.map_err(|e| {
        DaemonError::new(DaemonErrorKind::Nl80211, format!("link get: {e}"))
    })? {
        return Ok(msg.header.index);
    }
    Err(DaemonError::new(
        DaemonErrorKind::InterfaceNotFound,
        format!("interface {iface_name} not found"),
    ))
}

#[cfg(test)]
#[path = "unit_tests/dhcp.rs"]
mod unit_tests;
