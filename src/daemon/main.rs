// SPDX-License-Identifier: Apache-2.0
// This module owns privileged kernel/network effects and is exercised by
// the veth, DHCP, and daemon process integration suites.

mod config;
mod dhcp;
mod discovery;
mod error;
mod ip;
mod ipsec;
mod network;
mod resume;
mod runtime;
mod state;

#[cfg(all(test, feature = "daemon-integration-tests"))]
mod integration_tests;

use std::{path::Path, process::ExitCode};

use futures_util::StreamExt as _;
use tokio::{
    signal,
    signal::unix::{SignalKind, signal as unix_signal},
    sync::mpsc,
};

use crate::error::{DaemonError, DaemonErrorKind};

const DEFAULT_CONFIG: &str = "/etc/shuli/config.yml";

#[tokio::main]
async fn main() -> ExitCode {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info"),
    )
    .init();

    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_CONFIG.to_string());

    match run(Path::new(&config_path)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(config_path: &Path) -> Result<(), DaemonError> {
    warn_if_insecure_config(config_path);
    let shuli_config = config::ShuliConfig::load(config_path)?;
    let wifis = &shuli_config.wifis;
    let ipsec_configs = shuli_config.ipsec_configs()?;
    if wifis.is_empty()
        && shuli_config.ethernets.is_empty()
        && ipsec_configs.is_empty()
    {
        return Err(DaemonError::new(
            DaemonErrorKind::InvalidConfig,
            "no wifis, ethernets, or ipsecs in config",
        ));
    }

    // Entries with `interface: any` (or absent) all bind to the first
    // WiFi NIC found; entries with an explicit interface bind to that
    // one. All interfaces share a single WifiClient.
    let discovery = discovery::SystemInterfaceDiscovery;
    let groups = prepare_wifi_groups(wifis, &discovery).await?;
    let (groups, client) = if let Some(groups) = groups {
        log::info!(
            "shulid: {} interface(s): {}",
            groups.len(),
            groups
                .iter()
                .map(|(iface, entries)| format!(
                    "{iface} ({} ssid)",
                    entries.len()
                ))
                .collect::<Vec<_>>()
                .join(", ")
        );

        // Init the single client up front so an invalid interface fails
        // fast instead of only part of the daemon running.
        let wifi_configs: Vec<shuli_wifi::WifiConfig> = groups
            .iter()
            .map(|(iface_name, entries)| {
                config::ShuliConfig::wifi_config_for_entries(
                    iface_name, entries,
                )
            })
            .collect();
        (
            groups,
            Some(shuli_wifi::WifiClient::start(wifi_configs).await?),
        )
    } else {
        (Vec::new(), None)
    };
    if !ipsec_configs.is_empty() {
        log::info!("shulid: {} IPsec connection(s)", ipsec_configs.len());
    }

    // A watch channel broadcasts shutdown.
    // `tasks` is polled in the select so the daemon also exits when
    // every interface task ends on its own (e.g. the event channel
    // closed) instead of idling with zero live tasks.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let wifi_resume_rx = match client.as_ref() {
        Some(client) => {
            let (signal, resume_rx) = resume::ResumeSignal::new(client.clone());
            resume::spawn_resume_watcher(signal, shutdown_rx.clone());
            Some(resume_rx)
        }
        None => None,
    };
    let mut sigterm = unix_signal(SignalKind::terminate()).map_err(|e| {
        DaemonError::new(
            DaemonErrorKind::ConnectFailed,
            format!("failed to register SIGTERM handler: {e}"),
        )
    })?;
    let mut tasks = futures_util::stream::FuturesUnordered::new();
    if let Some(client) = client {
        let wifi_shutdown_rx = shutdown_rx.clone();
        let resume_rx =
            wifi_resume_rx.expect("a WiFi client always has a resume receiver");
        tasks.push(tokio::spawn(run_wifi_interfaces(
            client,
            groups,
            wifi_shutdown_rx,
            resume_rx,
        )));
    }
    if !ipsec_configs.is_empty() {
        let ipsec_shutdown_rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(ipsec::run_ipsec(
            ipsec_configs,
            ipsec_shutdown_rx,
        )));
    }
    // one wired 802.1X task per configured Ethernet port.
    for entry in &shuli_config.ethernets {
        let shutdown_rx = shutdown_rx.clone();
        let entry = entry.clone();
        tasks.push(tokio::spawn(async move {
            run_wired_interface(&entry, shutdown_rx).await
        }));
    }

    let mut results = Vec::new();
    loop {
        tokio::select! {
            _ = signal::ctrl_c() => {
                log::info!("received SIGINT, shutting down");
                break;
            }
            _ = sigterm.recv() => {
                log::info!("received SIGTERM, shutting down");
                break;
            }
            result = tasks.next(), if !tasks.is_empty() => {
                if let Some(result) = result {
                    results.push(result);
                }
                if tasks.is_empty() {
                    log::warn!(
                        "all interface tasks ended; shutting down"
                    );
                    break;
                }
                log::warn!(
                    "an interface task ended ({} remain)",
                    tasks.len()
                );
            }
        }
    }
    // Wake the tasks still waiting on events; then collect them all.
    let _ = shutdown_tx.send(true);
    drop(shutdown_tx); // wake tasks whose `changed()` missed the send
    while let Some(result) = tasks.next().await {
        results.push(result);
    }

    let mut any_connected = false;
    let mut task_err: Option<DaemonError> = None;
    for result in results {
        match result {
            Ok(Ok(connected)) => any_connected |= connected,
            Ok(Err(e)) => {
                log::warn!("interface task failed: {e}");
                if task_err.is_none() {
                    task_err = Some(e);
                }
            }
            Err(e) => log::warn!("interface task panicked: {e}"),
        }
    }

    if any_connected {
        Ok(())
    } else {
        Err(task_err.unwrap_or_else(|| {
            DaemonError::new(
                DaemonErrorKind::ConnectFailed,
                "shutdown before connection established",
            )
        }))
    }
}

/// Warn when the config file is readable or writable by anyone other
/// than its owner, or is not owned by root.
fn warn_if_insecure_config(path: &Path) {
    use std::os::unix::fs::MetadataExt;

    match std::fs::metadata(path) {
        Ok(metadata) => {
            if let Some(warning) =
                config_permission_warning(path, metadata.mode(), metadata.uid())
            {
                log::warn!("{warning}");
            }
        }
        Err(error) => {
            log::warn!(
                "failed to inspect permissions of config file {}: {error}",
                path.display()
            );
        }
    }
}

fn config_permission_warning(
    path: &Path,
    mode: u32,
    uid: u32,
) -> Option<String> {
    let mode = mode & 0o777;
    if mode == 0o600 && uid == 0 {
        return None;
    }
    Some(format!(
        "config file {} has mode {mode:04o} and owner uid {uid}; expected \
         mode 0600 and owner root (0)",
        path.display()
    ))
}

/// Observe the single multi-interface `WifiClient` until shutdown. The
/// client runs one worker per interface internally; this task only
/// reconciles state snapshots and applies IP configuration.
struct WifiClientEventSource {
    client: shuli_wifi::WifiClient,
    subscription: shuli_wifi::WifiSubscription,
}

impl WifiClientEventSource {
    fn new(client: shuli_wifi::WifiClient) -> Self {
        let subscription = client.subscribe();
        Self {
            client,
            subscription,
        }
    }
}

impl runtime::WifiEventSource for WifiClientEventSource {
    fn initial(&self) -> Vec<state::WifiSnapshot> {
        self.subscription
            .initial()
            .iter()
            .map(|state| state::WifiSnapshot::from(state.as_ref()))
            .collect()
    }

    fn current(&self) -> Vec<state::WifiSnapshot> {
        self.client
            .interfaces()
            .into_iter()
            .map(|interface| {
                state::WifiSnapshot::from(interface.current_state().as_ref())
            })
            .collect()
    }

    fn next(
        &mut self,
    ) -> runtime::EventFuture<'_, Option<runtime::WifiRuntimeEvent>> {
        Box::pin(async move {
            loop {
                match self.subscription.recv().await {
                    Some(Ok(event)) => match event.as_ref() {
                        shuli_wifi::WifiSubscriptionEvent::InterfaceAdded {
                            state,
                        }
                        | shuli_wifi::WifiSubscriptionEvent::StateChanged {
                            state,
                        } => {
                            return Some(runtime::WifiRuntimeEvent::State(
                                state::WifiSnapshot::from(state.as_ref()),
                            ));
                        }
                        shuli_wifi::WifiSubscriptionEvent::InterfaceError {
                            interface,
                            error,
                        } => {
                            return Some(
                                runtime::WifiRuntimeEvent::InterfaceError(
                                    format!(
                                        "WIFI interface {interface} error:                                          {error}"
                                    ),
                                ),
                            );
                        }
                        shuli_wifi::WifiSubscriptionEvent::InterfaceRemoved {
                            interface,
                        } => {
                            return Some(
                                runtime::WifiRuntimeEvent::InterfaceRemoved(
                                    interface.as_u64(),
                                ),
                            );
                        }
                        shuli_wifi::WifiSubscriptionEvent::ClientShutdown => {
                            return None;
                        }
                        _ => {}
                    },
                    Some(Err(lag)) => {
                        return Some(runtime::WifiRuntimeEvent::Lag(
                            lag.skipped,
                        ));
                    }
                    None => return None,
                }
            }
        })
    }

    fn shutdown(&mut self) -> runtime::EventFuture<'_, ()> {
        Box::pin(async move {
            self.client.shutdown().await;
        })
    }
}

/// Observe the single multi-interface `WifiClient` until shutdown.
async fn run_wifi_interfaces(
    client: shuli_wifi::WifiClient,
    groups: Vec<(String, Vec<config::WifiEntry>)>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    resume_rx: tokio::sync::watch::Receiver<u64>,
) -> Result<bool, DaemonError> {
    let mut source = WifiClientEventSource::new(client);
    let outcome = runtime::run_wifi_interfaces(
        &mut source,
        &groups,
        shutdown_rx,
        resume_rx,
        state::WifiReconciler::default(),
        network::SystemNetworkManager::new(
            network::SystemNetworkBackend::default(),
        ),
    )
    .await?;
    Ok(outcome.connected)
}

/// Resolve `interface: any` once and group configured networks by the
/// concrete WiFi interface they bind to.
async fn prepare_wifi_groups(
    wifis: &[config::WifiEntry],
    discovery: &dyn discovery::InterfaceDiscovery,
) -> Result<Option<Vec<(String, Vec<config::WifiEntry>)>>, DaemonError> {
    if wifis.is_empty() {
        return Ok(None);
    }
    let needs_any = wifis
        .iter()
        .any(|entry| entry.interface.as_deref().is_none_or(|i| i == "any"));
    let any_iface = if needs_any {
        discovery.resolve(None).await?
    } else {
        String::new()
    };
    Ok(Some(group_by_interface(wifis, &any_iface)))
}

/// Apply network configuration after a WiFi or wired 802.1X
/// connection: static IP, DHCP, and/or IPv6 RA depending on the
/// config.
async fn apply_network_config(
    iface_name: &str,
    dns_cfg: Option<&config::DnsConfig>,
    ipv4: Option<&config::IpConfig>,
    ipv6: Option<&config::IpConfig>,
) -> Result<
    (
        Option<dhcp::DhcpV4Session>,
        Option<mpsc::UnboundedReceiver<dhcp::DhcpUpdate>>,
    ),
    DaemonError,
> {
    let mut dns = dns_cfg.cloned();
    let mut dhcp_session = None;
    let mut dhcp_updates = None;

    // IPv4: static or DHCP.
    if let Some(ipv4) = ipv4
        && ipv4.auto
    {
        let (updates, updates_rx) = mpsc::unbounded_channel();
        let lease = dhcp::run_dhcpv4(iface_name, "", updates).await?;
        if dns.is_none() {
            dns = lease.dns;
        }
        dhcp_session = Some(lease.session);
        dhcp_updates = Some(updates_rx);
    }

    let result = async {
        // IPv6: enable RA (SLAAC) when auto.
        if let Some(ipv6) = ipv6
            && ipv6.auto
        {
            dhcp::enable_ipv6_ra(iface_name)?;
        }

        // Apply static IP config (addresses/gateway for non-auto, and
        // DNS from either config or DHCP lease).
        ip::apply_ip_config(iface_name, ipv4, ipv6, dns.as_ref()).await
    }
    .await;
    match result {
        Ok(_) => Ok((dhcp_session, dhcp_updates)),
        Err(error) => {
            if let Some(session) = dhcp_session.take() {
                session.shutdown().await;
            }
            Err(error)
        }
    }
}

async fn shutdown_dhcp_session(
    session: &mut Option<dhcp::DhcpV4Session>,
    updates: &mut Option<mpsc::UnboundedReceiver<dhcp::DhcpUpdate>>,
) {
    *updates = None;
    if let Some(session) = session.take() {
        session.shutdown().await;
    }
}

async fn next_dhcp_update(
    updates: &mut Option<mpsc::UnboundedReceiver<dhcp::DhcpUpdate>>,
) -> Option<dhcp::DhcpUpdate> {
    let update = {
        let Some(receiver) = updates.as_mut() else {
            return std::future::pending().await;
        };
        receiver.recv().await
    };
    match update {
        Some(update) => Some(update),
        None => {
            *updates = None;
            std::future::pending().await
        }
    }
}

fn wired_dhcp_dns_update(
    entry: &config::EthernetEntry,
    dns: Option<config::DnsConfig>,
) -> Option<config::DnsConfig> {
    if entry.dns.is_some() {
        return None;
    }
    dns
}

async fn handle_wired_dhcp_update(
    update: dhcp::DhcpUpdate,
    entry: &config::EthernetEntry,
    ip_iface: &str,
    connected: &mut bool,
    dhcp_session: &mut Option<dhcp::DhcpV4Session>,
) {
    match update {
        dhcp::DhcpUpdate::Lease { dns, .. } => {
            if let Some(dns) = wired_dhcp_dns_update(entry, dns)
                && let Err(error) = ip::write_resolv_conf(&dns)
            {
                log::warn!("DHCP DNS update on {ip_iface} failed: {error}");
            }
        }
        dhcp::DhcpUpdate::Failed { error, .. } => {
            log::warn!("DHCP session failed on {ip_iface}: {error}");
            if let Some(session) = dhcp_session.take() {
                session.shutdown().await;
            }
            *connected = false;
        }
    }
}

/// Pick the wired authentication mode for `entry` and the interface
/// that carries the IP configuration: the physical port for 802.1X and
/// the MACsec netdev for MKA.
fn wired_auth_and_ip_iface(
    entry: &config::EthernetEntry,
) -> Result<(shuli_wired::WiredAuth, String), DaemonError> {
    match (&entry.eap, &entry.macsec) {
        (Some(eap), Some(macsec)) => {
            let macsec = macsec.to_eap_lib()?;
            let iface = macsec.macsec_iface_name().to_string();
            Ok((
                shuli_wired::WiredAuth::EapMacsec {
                    eap: eap.to_lib(),
                    macsec,
                },
                iface,
            ))
        }
        (None, None) => Err(DaemonError::new(
            DaemonErrorKind::InvalidConfig,
            format!("ethernet {}: 'eap' or 'macsec' is required", entry.name),
        )),
        (Some(eap), None) => Ok((
            shuli_wired::WiredAuth::Eap(eap.to_lib()),
            entry.name.clone(),
        )),
        (None, Some(macsec)) => {
            let config = macsec.to_lib()?;
            let iface = config.macsec_iface_name().to_string();
            Ok((shuli_wired::WiredAuth::Macsec(config), iface))
        }
    }
}

/// Drive one wired port until shutdown: authenticate with EAP or
/// establish MACsec/MKA, apply the port's IP config, and retry with
/// backoff on failure.
async fn run_wired_interface(
    entry: &config::EthernetEntry,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<bool, DaemonError> {
    let (auth, ip_iface) = wired_auth_and_ip_iface(entry)?;
    let is_macsec = matches!(
        &auth,
        shuli_wired::WiredAuth::Macsec(_)
            | shuli_wired::WiredAuth::EapMacsec { .. }
    );
    log::info!("shulid: wired port {} starting ({ip_iface})", entry.name);
    let mut connected = false;
    let mut dhcp_session = None;
    let mut dhcp_updates = None;
    loop {
        shutdown_dhcp_session(&mut dhcp_session, &mut dhcp_updates).await;
        let mut client = match shuli_wired::WiredClient::init_with_auth(
            &entry.name,
            auth.clone(),
        ) {
            Ok(client) => client,
            Err(e) => {
                log::warn!("wired init {} failed: {e}", entry.name);
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        log::info!(
                            "shutting down wired port {} during retry",
                            entry.name
                        );
                        shutdown_dhcp_session(
                            &mut dhcp_session,
                            &mut dhcp_updates,
                        )
                        .await;
                        return Ok(connected);
                    },
                    _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => {}
                }
                continue;
            }
        };
        log::info!("shulid: wired port {} client ready", entry.name);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    log::info!("shutting down wired port {}", entry.name);
                    if let Err(e) = client.shutdown().await {
                        log::warn!(
                            "wired shutdown {} failed: {e}", entry.name
                        );
                    }
                    shutdown_dhcp_session(
                        &mut dhcp_session,
                        &mut dhcp_updates,
                    )
                    .await;
                    return Ok(connected);
                }
                maybe_update = next_dhcp_update(&mut dhcp_updates) => {
                    if let Some(update) = maybe_update {
                        let failed = matches!(
                            update,
                            dhcp::DhcpUpdate::Failed { .. }
                        );
                        handle_wired_dhcp_update(
                            update,
                            entry,
                            &ip_iface,
                            &mut connected,
                            &mut dhcp_session,
                        )
                        .await;
                        if failed {
                            dhcp_updates = None;
                        }
                    }
                }
                result = client.run() => {
                    match result {
                        Ok(shuli_wired::WiredState::Connected) => {
                            if !connected {
                                if is_macsec {
                                    log::info!(
                                        "wired MACsec secured on {} - link \
                                         up ({ip_iface})",
                                        entry.name
                                    );
                                } else {
                                    log::info!(
                                        "wired authentication authorized on \
                                         {} - link up ({ip_iface})",
                                        entry.name
                                    );
                                }
                                match apply_network_config(
                                    &ip_iface,
                                    entry.dns.as_ref(),
                                    entry.ipv4.as_ref(),
                                    entry.ipv6.as_ref(),
                                )
                                .await
                                {
                                    Ok((session, updates)) => {
                                        dhcp_session = session;
                                        dhcp_updates = updates;
                                        connected = true;
                                    }
                                    Err(e) => log::warn!(
                                        "IP config failed on {ip_iface}: {e}"
                                    ),
                                }
                            }
                            if !is_macsec {
                                // The 802.1X port stays authorized.
                                // Retry a failed IP setup on an
                                // interval, then hold until shutdown.
                                loop {
                                    tokio::select! {
                                        _ = shutdown_rx.changed() => {
                                            if let Err(e) =
                                                client.shutdown().await
                                            {
                                                log::warn!(
                                                    "wired shutdown {} \
                                                     failed: {e}",
                                                    entry.name
                                                );
                                            }
                                            shutdown_dhcp_session(
                                                &mut dhcp_session,
                                                &mut dhcp_updates,
                                            )
                                            .await;
                                            return Ok(connected);
                                        }
                                        maybe_update = next_dhcp_update(&mut dhcp_updates) => {
                                            if let Some(update) = maybe_update {
                                                let failed = matches!(
                                                    update,
                                                    dhcp::DhcpUpdate::Failed { .. }
                                                );
                                                handle_wired_dhcp_update(
                                                    update,
                                                    entry,
                                                    &ip_iface,
                                                    &mut connected,
                                                    &mut dhcp_session,
                                                )
                                                .await;
                                                if failed {
                                                    dhcp_updates = None;
                                                }
                                            }
                                        }
                                        _ = tokio::time::sleep(
                                            std::time::Duration::from_secs(
                                                10,
                                            ),
                                        ), if !connected => {
                                            match apply_network_config(
                                                &ip_iface,
                                                entry.dns.as_ref(),
                                                entry.ipv4.as_ref(),
                                                entry.ipv6.as_ref(),
                                            )
                                            .await
                                            {
                                                Ok((session, updates)) => {
                                                    dhcp_session = session;
                                                    dhcp_updates = updates;
                                                    connected = true;
                                                }
                                                Err(e) => log::warn!(
                                                    "IP config retry failed \
                                                     on {ip_iface}: {e}"
                                                ),
                                            }
                                        }
                                    }
                                }
                            }
                            // Keep driving MACsec/MKA (SAK rotation,
                            // liveness) after the first Connected.
                            tokio::time::sleep(
                                std::time::Duration::from_millis(100),
                            )
                            .await;
                        }
                        Ok(shuli_wired::WiredState::Failed) => {
                            log::warn!(
                                "wired authentication failed on {}; retrying",
                                entry.name
                            );
                            if let Err(e) = client.shutdown().await {
                                log::warn!(
                                    "wired shutdown {} failed: {e}",
                                    entry.name
                                );
                            }
                            shutdown_dhcp_session(
                                &mut dhcp_session,
                                &mut dhcp_updates,
                            )
                            .await;
                            connected = false;
                            break;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            log::warn!(
                                "wired authentication error on {}: {e}",
                                entry.name
                            );
                            if let Err(e) = client.shutdown().await {
                                log::warn!(
                                    "wired shutdown {} failed: {e}",
                                    entry.name
                                );
                            }
                            shutdown_dhcp_session(
                                &mut dhcp_session,
                                &mut dhcp_updates,
                            )
                            .await;
                            connected = false;
                            break;
                        }
                    }
                }
            }
        }
        // Backoff before the next attempt.
        tokio::select! {
            _ = shutdown_rx.changed() => {
                log::info!(
                    "shutting down wired port {} during retry",
                    entry.name
                );
                shutdown_dhcp_session(&mut dhcp_session, &mut dhcp_updates)
                    .await;
                return Ok(connected);
            },
            _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => {}
        }
    }
}

/// Group configured networks by their resolved interface: one
/// `WifiConfig` per distinct interface. `any_iface` is the concrete
/// NIC that `interface: any` / absent entries bind to.
fn group_by_interface(
    wifis: &[config::WifiEntry],
    any_iface: &str,
) -> Vec<(String, Vec<config::WifiEntry>)> {
    let mut groups: Vec<(String, Vec<config::WifiEntry>)> = Vec::new();
    for entry in wifis {
        let iface = match entry.interface.as_deref() {
            None | Some("any") => any_iface.to_string(),
            Some(name) => name.to_string(),
        };
        match groups.iter_mut().find(|(name, _)| *name == iface) {
            Some((_, entries)) => entries.push(entry.clone()),
            None => groups.push((iface, vec![entry.clone()])),
        }
    }
    groups
}

#[cfg(test)]
#[path = "unit_tests/main.rs"]
mod unit_tests;
