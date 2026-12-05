// SPDX-License-Identifier: Apache-2.0

mod config;
mod dhcp;
mod discovery;
mod ip;
mod ipsec;
mod network;
mod state;

#[cfg(all(test, feature = "daemon-integration-tests"))]
mod integration_tests;

use std::{path::Path, process::ExitCode, time::Instant};

use futures_util::StreamExt as _;
use tokio::{
    signal,
    signal::unix::{SignalKind, signal as unix_signal},
    sync::mpsc,
};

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

async fn run(config_path: &Path) -> Result<(), shuli_core::WifiError> {
    let shuli_config = config::ShuliConfig::load(config_path)?;
    let wifis = &shuli_config.wifis;
    let ipsec_configs = shuli_config.ipsec_configs()?;
    if wifis.is_empty()
        && shuli_config.ethernets.is_empty()
        && ipsec_configs.is_empty()
    {
        return Err(shuli_core::WifiError::new(
            shuli_core::ErrorKind::InvalidConfig,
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
    let mut sigterm = unix_signal(SignalKind::terminate()).map_err(|e| {
        shuli_core::WifiError::new(
            shuli_core::ErrorKind::ConnectFailed,
            format!("failed to register SIGTERM handler: {e}"),
        )
    })?;

    let mut tasks = futures_util::stream::FuturesUnordered::new();
    if let Some(client) = client {
        let wifi_shutdown_rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(run_wifi_interfaces(
            client,
            groups,
            wifi_shutdown_rx,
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
    let mut task_err: Option<shuli_core::WifiError> = None;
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
            shuli_core::WifiError::new(
                shuli_core::ErrorKind::ConnectFailed,
                "shutdown before connection established",
            )
        }))
    }
}

/// Observe the single multi-interface `WifiClient` until shutdown. The
/// client runs one worker per interface internally; this task only
/// reconciles state snapshots and applies IP configuration.
async fn run_wifi_interfaces(
    client: shuli_wifi::WifiClient,
    groups: Vec<(String, Vec<config::WifiEntry>)>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<bool, shuli_core::WifiError> {
    let mut reconciler = state::WifiReconciler::default();
    let mut networks = network::SystemNetworkManager::new(
        network::SystemNetworkBackend::default(),
    );
    let (dhcp_updates, mut dhcp_updates_rx) = mpsc::unbounded_channel();
    let mut subscription = client.subscribe();

    for state in subscription.initial().to_vec() {
        update_wifi_state(
            &state,
            &groups,
            &mut reconciler,
            &mut networks,
            &dhcp_updates,
        )
        .await;
    }

    loop {
        let retry_at = reconciler.next_retry_at();
        let retry_due = async {
            match retry_at {
                Some(deadline) => {
                    tokio::time::sleep_until(deadline.into()).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = shutdown_rx.changed() => {
                // The sender dropped the channel or signalled shutdown.
                log::info!("shutting down wifi interfaces");
                if let Err(error) = networks.cleanup_all().await {
                    log::warn!("WiFi network cleanup failed: {error}");
                }
                client.shutdown().await;
                return Ok(reconciler.connected());
            }
            maybe_event = subscription.recv() => {
                match maybe_event {
                    Some(Ok(event)) => match event.as_ref() {
                        shuli_wifi::WifiSubscriptionEvent::InterfaceAdded {
                            state,
                        }
                        | shuli_wifi::WifiSubscriptionEvent::StateChanged {
                            state,
                        } => {
                            update_wifi_state(
                                state,
                                &groups,
                                &mut reconciler,
                                &mut networks,
                                &dhcp_updates,
                            )
                            .await;
                        }
                        shuli_wifi::WifiSubscriptionEvent::InterfaceError {
                            interface,
                            error,
                        } => {
                            log::warn!(
                                "WIFI interface {interface} error: {error}"
                            );
                        }
                        shuli_wifi::WifiSubscriptionEvent::InterfaceRemoved {
                            interface,
                        } => {
                            log::info!(
                                "WIFI interface {interface} removed"
                            );
                            let actions = reconciler
                                .interface_removed(interface.as_u64());
                            execute_wifi_actions(
                                actions,
                                &mut reconciler,
                                &mut networks,
                                &dhcp_updates,
                            )
                            .await;
                        }
                        _ => {}
                    },
                    Some(Err(lag)) => {
                        log::warn!(
                            "WIFI event subscriber lagged by {} events; \
                             reconciling current state",
                            lag.skipped
                        );
                        for interface in client.interfaces() {
                            let state = interface.current_state();
                            update_wifi_state(
                                &state,
                                &groups,
                                &mut reconciler,
                                &mut networks,
                                &dhcp_updates,
                            )
                            .await;
                        }
                    }
                    None => {
                        log::warn!("WIFI subscription closed");
                        if let Err(error) = networks.cleanup_all().await {
                            log::warn!(
                                "WiFi network cleanup failed: {error}"
                            );
                        }
                        client.shutdown().await;
                        return Ok(reconciler.connected());
                    }
                }
            }
            _ = retry_due => {
                let actions = reconciler
                    .due_retries(&groups, Instant::now());
                execute_wifi_actions(
                    actions,
                    &mut reconciler,
                    &mut networks,
                    &dhcp_updates,
                )
                .await;
            }
            maybe_update = dhcp_updates_rx.recv() => {
                if let Some(update) = maybe_update {
                    handle_dhcp_update(
                        update,
                        &mut reconciler,
                        &mut networks,
                    )
                    .await;
                }
            }
        }
    }
}

async fn update_wifi_state(
    state: &shuli_wifi::InterfaceState,
    groups: &[(String, Vec<config::WifiEntry>)],
    reconciler: &mut state::WifiReconciler,
    networks: &mut network::SystemNetworkManager,
    dhcp_updates: &mpsc::UnboundedSender<dhcp::DhcpUpdate>,
) {
    let snapshot = state::WifiSnapshot::from(state);
    let decision = reconciler.observe(&snapshot, groups);
    for warning in decision.warnings {
        log_wifi_warning(&warning);
    }
    execute_wifi_actions(decision.actions, reconciler, networks, dhcp_updates)
        .await;
}

fn log_wifi_warning(warning: &state::WifiWarning) {
    match warning {
        state::WifiWarning::ConnectedWithoutSsid { interface } => {
            log::warn!("WIFI {interface} connected but no current SSID");
        }
        state::WifiWarning::NoConfigEntry { interface, ssid } => {
            log::warn!(
                "no wifis config entry for connected SSID '{ssid}' on \
                 {interface}; skipping IP config"
            );
        }
        state::WifiWarning::AuthenticationFailure { interface } => {
            log::warn!("authentication failed on {interface} - retrying");
        }
        state::WifiWarning::ConnectionFailure { interface } => {
            log::warn!("connection failed on {interface} - retrying");
        }
    }
}

async fn execute_wifi_actions(
    actions: Vec<state::WifiAction>,
    reconciler: &mut state::WifiReconciler,
    networks: &mut network::SystemNetworkManager,
    dhcp_updates: &mpsc::UnboundedSender<dhcp::DhcpUpdate>,
) {
    for action in actions {
        match action {
            state::WifiAction::ApplyNetwork {
                interface,
                ssid,
                settings,
            } => {
                log::info!(
                    "connection established to '{ssid}' on {interface} - link \
                     up"
                );
                let result = networks
                    .apply(
                        network::NetworkRequest {
                            interface: &interface,
                            ssid: &ssid,
                            settings: &settings,
                        },
                        dhcp_updates,
                    )
                    .await;
                match &result {
                    Ok(()) => log::info!(
                        "holding connection on {interface} (Ctrl-C to \
                         disconnect)"
                    ),
                    Err(error) => {
                        log::warn!("IP config failed on {interface}: {error}")
                    }
                }
                reconciler.ip_result(
                    &interface,
                    &ssid,
                    result.as_ref().map(|_| ()),
                    Instant::now(),
                );
            }
            state::WifiAction::CleanupNetwork { interface } => {
                if let Err(error) = networks.cleanup(&interface).await {
                    log::warn!(
                        "network cleanup on {interface} failed: {error}"
                    );
                }
            }
        }
    }
}

async fn handle_dhcp_update(
    update: dhcp::DhcpUpdate,
    reconciler: &mut state::WifiReconciler,
    networks: &mut network::SystemNetworkManager,
) {
    match update {
        dhcp::DhcpUpdate::Lease {
            interface,
            ssid,
            dns,
        } => networks.update_dns(&interface, &ssid, dns),
        dhcp::DhcpUpdate::Failed {
            interface,
            ssid,
            error,
        } => {
            if !networks.is_active(&interface, &ssid) {
                log::debug!(
                    "ignoring stale DHCP failure for {ssid} on {interface}"
                );
                return;
            }
            log::warn!(
                "DHCP session failed for {ssid} on {interface}: {error}"
            );
            if let Err(cleanup_error) = networks.cleanup(&interface).await {
                log::warn!(
                    "cleanup after DHCP failure on {interface}: \
                     {cleanup_error}"
                );
            }
            reconciler.dhcp_failed(&interface, &ssid, &error, Instant::now());
        }
    }
}

/// Resolve `interface: any` once and group configured networks by the
/// concrete WiFi interface they bind to.
async fn prepare_wifi_groups(
    wifis: &[config::WifiEntry],
    discovery: &dyn discovery::InterfaceDiscovery,
) -> Result<Option<Vec<(String, Vec<config::WifiEntry>)>>, shuli_core::WifiError>
{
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
) -> Result<Option<dhcp::DhcpV4Session>, shuli_core::WifiError> {
    let mut dns = dns_cfg.cloned();
    let mut dhcp_session = None;

    // IPv4: static or DHCP.
    if let Some(ipv4) = ipv4
        && ipv4.auto
    {
        let (updates, _updates_rx) = mpsc::unbounded_channel();
        let lease = dhcp::run_dhcpv4(iface_name, "", updates).await?;
        if dns.is_none() {
            dns = lease.dns;
        }
        dhcp_session = Some(lease.session);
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
        Ok(_) => Ok(dhcp_session),
        Err(error) => {
            if let Some(session) = dhcp_session.take() {
                session.shutdown().await;
            }
            Err(error)
        }
    }
}

async fn shutdown_dhcp_session(session: &mut Option<dhcp::DhcpV4Session>) {
    if let Some(session) = session.take() {
        session.shutdown().await;
    }
}

/// Pick the wired authentication mode for `entry` and the interface
/// that carries the IP configuration: the physical port for 802.1X and
/// the MACsec netdev for MKA.
fn wired_auth_and_ip_iface(
    entry: &config::EthernetEntry,
) -> Result<(shuli_wired::WiredAuth, String), shuli_core::WifiError> {
    match (&entry.eap, &entry.macsec) {
        (Some(_), Some(_)) => Err(shuli_core::WifiError::new(
            shuli_core::ErrorKind::InvalidConfig,
            format!(
                "ethernet {}: 'eap' and 'macsec' are mutually exclusive",
                entry.name
            ),
        )),
        (None, None) => Err(shuli_core::WifiError::new(
            shuli_core::ErrorKind::InvalidConfig,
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
) -> Result<bool, shuli_core::WifiError> {
    let (auth, ip_iface) = wired_auth_and_ip_iface(entry)?;
    let is_macsec = matches!(auth, shuli_wired::WiredAuth::Macsec(_));
    log::info!("shulid: wired port {} starting ({ip_iface})", entry.name);
    let mut connected = false;
    let mut dhcp_session = None;
    loop {
        shutdown_dhcp_session(&mut dhcp_session).await;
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
                        shutdown_dhcp_session(&mut dhcp_session).await;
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
                    shutdown_dhcp_session(&mut dhcp_session).await;
                    return Ok(connected);
                }
                result = client.run() => {
                    match result {
                        Ok(shuli_wired::WiredState::Connected) => {
                            if !connected {
                                log::info!(
                                    "wired authentication authorized on {} \
                                     - link up ({ip_iface})",
                                    entry.name
                                );
                                match apply_network_config(
                                    &ip_iface,
                                    entry.dns.as_ref(),
                                    entry.ipv4.as_ref(),
                                    entry.ipv6.as_ref(),
                                )
                                .await
                                {
                                    Ok(session) => {
                                        dhcp_session = session;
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
                                            )
                                            .await;
                                            return Ok(connected);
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
                                                Ok(session) => {
                                                    dhcp_session = session;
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
                            shutdown_dhcp_session(&mut dhcp_session).await;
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
                            shutdown_dhcp_session(&mut dhcp_session).await;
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
                shutdown_dhcp_session(&mut dhcp_session).await;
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
