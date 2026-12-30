// SPDX-License-Identifier: Apache-2.0
// This module owns privileged kernel/network effects and is exercised by
// the veth, DHCP, and daemon process integration suites.

//! Static IP configuration via rtnetlink.
//!
//! Applies addresses, default routes, and DNS settings to the
//! WiFi interface after authentication completes.

use std::{
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::{
    config::{DnsConfig, IpConfig},
    error::{DaemonError, DaemonErrorKind},
};

/// A kernel resource installed by this daemon.
///
/// Cleanup only removes resources from this list, so a pre-existing
/// address or route is never deleted just because it matches the
/// configured value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IpResource {
    Address {
        if_index: u32,
        address: IpAddr,
        prefix_length: u8,
    },
    Route {
        if_index: u32,
        destination: IpAddr,
        prefix_length: u8,
        gateway: IpAddr,
        metric: Option<u32>,
    },
}

/// Apply static IP configuration and DNS to an interface.
pub(crate) async fn apply_ip_config(
    iface_name: &str,
    ipv4: Option<&IpConfig>,
    ipv6: Option<&IpConfig>,
    dns: Option<&DnsConfig>,
) -> Result<Vec<IpResource>, DaemonError> {
    let resources = apply_static_config(iface_name, ipv4, ipv6).await?;
    if let Some(dns_cfg) = dns
        && let Err(error) = write_resolv_conf(dns_cfg)
    {
        remove_ip_resources(&resources).await;
        return Err(error);
    }
    Ok(resources)
}

/// Apply only the static addresses and routes, leaving DNS ownership
/// to the caller.
pub(crate) async fn apply_static_config(
    iface_name: &str,
    ipv4: Option<&IpConfig>,
    ipv6: Option<&IpConfig>,
) -> Result<Vec<IpResource>, DaemonError> {
    let (conn, handle, _) = rtnetlink::new_connection().map_err(|e| {
        DaemonError::new(DaemonErrorKind::Nl80211, format!("rtnetlink: {e}"))
    })?;
    tokio::spawn(conn);

    let if_index = resolve_if_index(&handle, iface_name).await?;
    let mut resources = Vec::new();

    if let Some(ipv4_cfg) = ipv4
        && !ipv4_cfg.auto
        && let Err(error) =
            apply_static_ip(&handle, if_index, ipv4_cfg, false, &mut resources)
                .await
    {
        remove_ip_resources(&resources).await;
        return Err(error);
    }

    if let Some(ipv6_cfg) = ipv6
        && !ipv6_cfg.auto
        && let Err(error) =
            apply_static_ip(&handle, if_index, ipv6_cfg, true, &mut resources)
                .await
    {
        remove_ip_resources(&resources).await;
        return Err(error);
    }

    Ok(resources)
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

async fn apply_static_ip(
    handle: &rtnetlink::Handle,
    if_index: u32,
    ip_cfg: &IpConfig,
    is_ipv6: bool,
    resources: &mut Vec<IpResource>,
) -> Result<(), DaemonError> {
    let family = if is_ipv6 { "IPv6" } else { "IPv4" };

    // Add addresses.
    for addr in &ip_cfg.address {
        let ip: IpAddr = addr.ip.parse().map_err(|e| {
            DaemonError::new(
                DaemonErrorKind::InvalidConfig,
                format!("invalid IP {}: {e}", addr.ip),
            )
        })?;
        handle
            .address()
            .replace(
                rtnetlink::AddressMessageBuilder::<IpAddr>::new()
                    .ifindex(if_index)
                    .address(ip, addr.prefix_length)
                    .build(),
            )
            .execute()
            .await
            .map_err(|e| {
                DaemonError::new(
                    DaemonErrorKind::Nl80211,
                    format!("addr add {}: {e}", addr.ip),
                )
            })?;
        resources.push(IpResource::Address {
            if_index,
            address: ip,
            prefix_length: addr.prefix_length,
        });
        log::info!(
            "Added {family} address {}/{} on if_index {if_index}",
            addr.ip,
            addr.prefix_length
        );
    }

    // Add default gateway route.
    if let Some(ref gateway) = ip_cfg.gateway {
        let gw: IpAddr = gateway.parse().map_err(|e| {
            DaemonError::new(
                DaemonErrorKind::InvalidConfig,
                format!("invalid gateway {gateway}: {e}"),
            )
        })?;
        let valid = if is_ipv6 {
            matches!(gw, IpAddr::V6(_))
        } else {
            matches!(gw, IpAddr::V4(_))
        };
        if !valid {
            return Err(DaemonError::new(
                DaemonErrorKind::InvalidConfig,
                format!(
                    "{} gateway must be {}: {gateway}",
                    if is_ipv6 { "IPv6" } else { "IPv4" },
                    if is_ipv6 { "v6" } else { "v4" }
                ),
            ));
        }
        if let Some(route) = add_default_route(handle, if_index, gw).await? {
            resources.push(route);
        }
    }

    Ok(())
}

/// Add an IPv4 route to `destination/prefix` via `gateway`.
pub(crate) async fn add_route(
    handle: &rtnetlink::Handle,
    if_index: u32,
    destination: Ipv4Addr,
    prefix_length: u8,
    gateway: Ipv4Addr,
) -> Result<Option<IpResource>, DaemonError> {
    let resource = IpResource::Route {
        if_index,
        destination: IpAddr::V4(destination),
        prefix_length,
        gateway: IpAddr::V4(gateway),
        metric: None,
    };
    let route_msg = route_message(&resource)?;
    match handle.route().add(route_msg).execute().await {
        Ok(()) => {
            log::info!(
                "Added route {destination}/{prefix_length} via {gateway}"
            );
            Ok(Some(resource))
        }
        Err(e) => {
            let error = DaemonError::new(
                DaemonErrorKind::Nl80211,
                format!(
                    "route add {destination}/{prefix_length} via {gateway}: \
                     {e}"
                ),
            );
            if route_already_exists(&error) {
                log::debug!(
                    "route {destination}/{prefix_length} via {gateway} \
                     already exists"
                );
                Ok(None)
            } else {
                Err(error)
            }
        }
    }
}

/// Add a default route via `gateway` on `if_index`.
///
/// Linux keeps at most one route per (table, prefix, metric) key, so on
/// a host that already has a default route the plain add fails with
/// EEXIST and the configured gateway would silently never be installed.
/// To let both coexist, the new route gets a metric (priority) larger
/// than the current default route's - i.e. less preferred - or 500
/// when the current route has no metric.  With no default route in the
/// table the add keeps the kernel-default priority.  Re-applying an
/// already installed gateway is a no-op.
pub(crate) async fn add_default_route(
    handle: &rtnetlink::Handle,
    if_index: u32,
    gateway: IpAddr,
) -> Result<Option<IpResource>, DaemonError> {
    let existing = current_default_routes(handle).await?;
    let metric = match default_route_plan(&existing, gateway, if_index) {
        DefaultRoutePlan::AlreadyInstalled => {
            log::debug!("default route via {gateway} already exists");
            return Ok(None);
        }
        DefaultRoutePlan::Add { metric } => metric,
    };

    let resource = IpResource::Route {
        if_index,
        destination: match gateway {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        },
        prefix_length: 0,
        gateway,
        metric,
    };
    let route_msg = route_message(&resource)?;
    match handle.route().add(route_msg).execute().await {
        Ok(()) => {}
        Err(e) => {
            let error = DaemonError::new(
                DaemonErrorKind::Nl80211,
                format!("route add via {gateway}: {e}"),
            );
            // EEXIST: an identical route appeared concurrently. Not
            // fatal - the gateway is already routed, but this instance
            // does not own it.
            if route_already_exists(&error) {
                log::debug!("default route via {gateway} already exists");
                return Ok(None);
            }
            return Err(error);
        }
    }
    match metric {
        Some(m) => log::info!("Added default route via {gateway} (metric {m})"),
        None => log::info!("Added default route via {gateway}"),
    }
    Ok(Some(resource))
}

fn route_message(
    resource: &IpResource,
) -> Result<rtnetlink::packet_route::route::RouteMessage, DaemonError> {
    let IpResource::Route {
        if_index,
        destination,
        prefix_length,
        gateway,
        metric,
    } = resource
    else {
        return Err(DaemonError::new(
            DaemonErrorKind::InvalidConfig,
            "route message requested for a non-route resource",
        ));
    };
    let message = match (destination, gateway) {
        (IpAddr::V4(destination), IpAddr::V4(gateway)) => {
            let mut builder =
                rtnetlink::RouteMessageBuilder::<Ipv4Addr>::new_static()
                    .destination_prefix(*destination, *prefix_length)
                    .gateway(*gateway)
                    .output_interface(*if_index);
            if let Some(metric) = metric {
                builder = builder.priority(*metric);
            }
            builder.build()
        }
        (IpAddr::V6(destination), IpAddr::V6(gateway)) => {
            let mut builder =
                rtnetlink::RouteMessageBuilder::<Ipv6Addr>::new_static()
                    .destination_prefix(*destination, *prefix_length)
                    .gateway(*gateway)
                    .output_interface(*if_index);
            if let Some(metric) = metric {
                builder = builder.priority(*metric);
            }
            builder.build()
        }
        _ => {
            return Err(DaemonError::new(
                DaemonErrorKind::InvalidConfig,
                format!(
                    "route destination {destination} and gateway {gateway} \
                     use different address families"
                ),
            ));
        }
    };
    Ok(message)
}

/// Remove every resource this daemon installed for a network. Cleanup
/// is best-effort and reports the first real failure after attempting
/// all removals.
pub(crate) async fn remove_ip_resources(resources: &[IpResource]) {
    if resources.is_empty() {
        return;
    }
    let (conn, handle, _) = match rtnetlink::new_connection() {
        Ok(connection) => connection,
        Err(e) => {
            log::warn!("rtnetlink cleanup: {e}");
            return;
        }
    };
    tokio::spawn(conn);
    for resource in resources {
        let result = match resource {
            IpResource::Address {
                if_index,
                address,
                prefix_length,
            } => handle
                .address()
                .del_ip(*if_index, *address, *prefix_length)
                .execute()
                .await
                .map_err(|e| format!("address delete {address}: {e}")),
            IpResource::Route { .. } => {
                let Ok(message) = route_message(resource) else {
                    continue;
                };
                handle
                    .route()
                    .del(message)
                    .execute()
                    .await
                    .map_err(|e| format!("route delete: {e}"))
            }
        };
        if let Err(error) = result
            && !resource_already_absent(&error)
        {
            log::warn!("IP cleanup failed: {error}");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefaultRoutePlan {
    AlreadyInstalled,
    Add { metric: Option<u32> },
}

/// Decide whether a default route must be added and which metric keeps
/// it less preferred than every existing default route in the main
/// table.
fn default_route_plan(
    existing: &[(IpAddr, Option<u32>, u32)],
    gateway: IpAddr,
    if_index: u32,
) -> DefaultRoutePlan {
    if existing
        .iter()
        .any(|(gw, _, oif)| *gw == gateway && *oif == if_index)
    {
        return DefaultRoutePlan::AlreadyInstalled;
    }
    let metric = if existing.is_empty() {
        None
    } else {
        Some(
            existing
                .iter()
                .filter_map(|(_, metric, _)| *metric)
                .max()
                .map_or(500, |m| m.saturating_add(1)),
        )
    };
    DefaultRoutePlan::Add { metric }
}

fn route_already_exists(error: &DaemonError) -> bool {
    error.msg.contains("File exists") || error.msg.contains("-EEXIST")
}

fn resource_already_absent(error: &str) -> bool {
    [
        "Cannot assign requested address",
        "Cannot find device",
        "No such file or directory",
        "No such process",
        "-EADDRNOTAVAIL",
        "-ENODEV",
        "-ENOENT",
        "-ESRCH",
    ]
    .iter()
    .any(|needle| error.contains(needle))
}

/// Default routes currently installed in the main table, as
/// `(gateway, metric, output_ifindex)` tuples.
async fn current_default_routes(
    handle: &rtnetlink::Handle,
) -> Result<Vec<(IpAddr, Option<u32>, u32)>, DaemonError> {
    use futures_util::TryStreamExt;
    use rtnetlink::packet_route::route::{
        RouteAddress, RouteAttribute, RouteType,
    };

    let mut routes = handle.route().dump().execute();
    let mut result = Vec::new();
    while let Some(msg) = routes.try_next().await.map_err(|e| {
        DaemonError::new(DaemonErrorKind::Nl80211, format!("route dump: {e}"))
    })? {
        // The kernel only emits RTA_TABLE for non-main tables; a
        // missing attribute means the main table (RT_TABLE_MAIN=254).
        // Ignore policy-routing defaults so they can't skew the metric.
        if let Some(RouteAttribute::Table(table)) = msg
            .attributes
            .iter()
            .find(|attr| matches!(attr, RouteAttribute::Table(_)))
            && *table != 254
        {
            continue;
        }
        if msg.header.destination_prefix_length != 0
            || msg.header.kind != RouteType::Unicast
        {
            continue;
        }
        let mut gateway = None;
        let mut metric = None;
        let mut oif = None;
        for attr in &msg.attributes {
            match attr {
                RouteAttribute::Gateway(RouteAddress::Inet(v4)) => {
                    gateway = Some(IpAddr::V4(*v4));
                }
                RouteAttribute::Gateway(RouteAddress::Inet6(v6)) => {
                    gateway = Some(IpAddr::V6(*v6));
                }
                RouteAttribute::Priority(m) => metric = Some(*m),
                RouteAttribute::Oif(index) => oif = Some(*index),
                _ => {}
            }
        }
        if let Some(gateway) = gateway {
            result.push((gateway, metric, oif.unwrap_or(0)));
        }
    }
    Ok(result)
}

const RESOLV_CONF: &str = "/etc/resolv.conf";
const RESOLV_CONF_ETC_TMP: &str = "/etc/.resolv.shulid-tmp.conf";
const RESOLV_CONF_TMP: &str = "/tmp/resolv.shulid-tmp.conf";

/// Replace `/etc/resolv.conf` atomically via a temporary file.
pub(crate) fn replace_resolv_conf(contents: &[u8]) -> std::io::Result<()> {
    let (mut file, tmp_path, tmp_dir) =
        match std::fs::File::create(RESOLV_CONF_ETC_TMP) {
            Ok(file) => (file, RESOLV_CONF_ETC_TMP, "/etc"),
            Err(_) => (
                std::fs::File::create(RESOLV_CONF_TMP)?,
                RESOLV_CONF_TMP,
                "/tmp",
            ),
        };
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(tmp_path, RESOLV_CONF)?;
    std::fs::File::open("/etc")?.sync_all()?;
    if tmp_dir != "/etc" {
        std::fs::File::open(tmp_dir)?.sync_all()?;
    }
    Ok(())
}

pub(crate) fn write_resolv_conf(dns: &DnsConfig) -> Result<(), DaemonError> {
    let content = render_resolv_conf(dns);
    replace_resolv_conf(content.as_bytes()).map_err(|e| {
        DaemonError::new(
            DaemonErrorKind::Io,
            format!("write {RESOLV_CONF}: {e}"),
        )
    })?;
    log::info!("Updated {RESOLV_CONF}");
    Ok(())
}

/// Render the resolver configuration.  `resolv.conf` only honors the
/// last `search` directive, so all search domains must share one line.
pub(crate) fn render_resolv_conf(dns: &DnsConfig) -> String {
    let mut content = String::new();
    if !dns.searches.is_empty() {
        content.push_str("search ");
        content.push_str(&dns.searches.join(" "));
        content.push('\n');
    }
    for ns in &dns.nameservers {
        content.push_str(&format!("nameserver {ns}\n"));
    }
    content
}

#[cfg(test)]
#[path = "unit_tests/ip.rs"]
mod unit_tests;
