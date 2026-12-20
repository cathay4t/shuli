// SPDX-License-Identifier: Apache-2.0

//! WiFi daemon event loop, isolated from the concrete WiFi client.

use std::{future::Future, pin::Pin, time::Instant};

use shuli_core::WifiError;
use tokio::sync::{mpsc, watch};

use crate::{
    config::WifiEntry,
    dhcp::DhcpUpdate,
    network::{NetworkBackend, NetworkManager, NetworkRequest},
    state::{WifiAction, WifiReconciler, WifiSnapshot, WifiWarning},
};

pub(crate) type EventFuture<'a, T> =
    Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One event consumed by the WiFi daemon loop.
#[derive(Debug, Clone)]
pub(crate) enum WifiRuntimeEvent {
    State(WifiSnapshot),
    InterfaceError(String),
    InterfaceRemoved(u64),
    Lag(u64),
}

/// Boundary around the WiFi client subscription.
pub(crate) trait WifiEventSource {
    fn initial(&self) -> Vec<WifiSnapshot>;
    fn current(&self) -> Vec<WifiSnapshot>;
    fn next(&mut self) -> EventFuture<'_, Option<WifiRuntimeEvent>>;
    fn shutdown(&mut self) -> EventFuture<'_, ()>;
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct WifiRuntimeOutcome<B: NetworkBackend> {
    pub connected: bool,
    pub reconciler: WifiReconciler,
    pub networks: NetworkManager<B>,
}

/// Run WiFi state reconciliation until shutdown or subscription close.
pub(crate) async fn run_wifi_interfaces<S, B>(
    source: &mut S,
    groups: &[(String, Vec<WifiEntry>)],
    mut shutdown_rx: watch::Receiver<bool>,
    mut resume_rx: watch::Receiver<u64>,
    mut reconciler: WifiReconciler,
    mut networks: NetworkManager<B>,
) -> Result<WifiRuntimeOutcome<B>, WifiError>
where
    S: WifiEventSource,
    B: NetworkBackend,
{
    let (dhcp_updates, mut dhcp_updates_rx) =
        mpsc::unbounded_channel::<DhcpUpdate>();

    for snapshot in source.initial() {
        update_wifi_state(
            &snapshot,
            groups,
            &mut reconciler,
            &mut networks,
            &dhcp_updates,
        )
        .await;
    }

    let mut resume_enabled = true;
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
                log::info!("shutting down wifi interfaces");
                break;
            }
            changed = resume_rx.changed(), if resume_enabled => {
                match changed {
                    Ok(()) => {
                        log::info!(
                            "system resume detected; re-checking WiFi state"
                        );
                        // A tokio timer uses CLOCK_MONOTONIC, which stops
                        // during suspend. A retry armed before sleep would
                        // otherwise wait out its full remaining delay after
                        // resume. Make the pending work due now, then
                        // reconcile the current snapshots in case an event
                        // was lost while the host was asleep.
                        reconciler.expedite_retries(Instant::now());
                        for snapshot in source.current() {
                            update_wifi_state(
                                &snapshot,
                                groups,
                                &mut reconciler,
                                &mut networks,
                                &dhcp_updates,
                            )
                            .await;
                        }
                        let actions = reconciler
                            .due_retries(groups, Instant::now());
                        execute_wifi_actions(
                            actions,
                            &mut reconciler,
                            &mut networks,
                            &dhcp_updates,
                        )
                        .await;
                    }
                    Err(_) => {
                        log::debug!("resume channel closed");
                        resume_enabled = false;
                    }
                }
            }
            event = source.next() => {
                match event {
                    Some(WifiRuntimeEvent::State(snapshot)) => {
                        update_wifi_state(
                            &snapshot,
                            groups,
                            &mut reconciler,
                            &mut networks,
                            &dhcp_updates,
                        )
                        .await;
                    }
                    Some(WifiRuntimeEvent::InterfaceError(error)) => {
                        log::warn!("{error}");
                    }
                    Some(WifiRuntimeEvent::InterfaceRemoved(id)) => {
                        let actions = reconciler.interface_removed(id);
                        execute_wifi_actions(
                            actions,
                            &mut reconciler,
                            &mut networks,
                            &dhcp_updates,
                        )
                        .await;
                    }
                    Some(WifiRuntimeEvent::Lag(skipped)) => {
                        log::warn!(
                            "WIFI event subscriber lagged by {skipped} \
                             events; reconciling current state"
                        );
                        for snapshot in source.current() {
                            update_wifi_state(
                                &snapshot,
                                groups,
                                &mut reconciler,
                                &mut networks,
                                &dhcp_updates,
                            )
                            .await;
                        }
                    }
                    None => {
                        log::warn!("WIFI subscription closed");
                        break;
                    }
                }
            }
            _ = retry_due => {
                let actions = reconciler
                    .due_retries(groups, Instant::now());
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

    if let Err(error) = networks.cleanup_all().await {
        log::warn!("WiFi network cleanup failed: {error}");
    }
    source.shutdown().await;
    Ok(WifiRuntimeOutcome {
        connected: reconciler.connected(),
        reconciler,
        networks,
    })
}

async fn update_wifi_state<B: NetworkBackend>(
    snapshot: &WifiSnapshot,
    groups: &[(String, Vec<WifiEntry>)],
    reconciler: &mut WifiReconciler,
    networks: &mut NetworkManager<B>,
    dhcp_updates: &mpsc::UnboundedSender<DhcpUpdate>,
) {
    let decision = reconciler.observe(snapshot, groups);
    for warning in decision.warnings {
        log_wifi_warning(&warning);
    }
    execute_wifi_actions(decision.actions, reconciler, networks, dhcp_updates)
        .await;
}

fn log_wifi_warning(warning: &WifiWarning) {
    match warning {
        WifiWarning::ConnectedWithoutSsid { interface } => {
            log::warn!("WIFI {interface} connected but no current SSID");
        }
        WifiWarning::NoConfigEntry { interface, ssid } => {
            log::warn!(
                "no wifis config entry for connected SSID '{ssid}' on \
                 {interface}; skipping IP config"
            );
        }
        WifiWarning::AuthenticationFailure { interface } => {
            log::warn!("authentication failed on {interface} - retrying");
        }
        WifiWarning::ConnectionFailure { interface } => {
            log::warn!("connection failed on {interface} - retrying");
        }
    }
}

async fn execute_wifi_actions<B: NetworkBackend>(
    actions: Vec<WifiAction>,
    reconciler: &mut WifiReconciler,
    networks: &mut NetworkManager<B>,
    dhcp_updates: &mpsc::UnboundedSender<DhcpUpdate>,
) {
    for action in actions {
        match action {
            WifiAction::ApplyNetwork {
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
                        NetworkRequest {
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
            WifiAction::CleanupNetwork { interface } => {
                if let Err(error) = networks.cleanup(&interface).await {
                    log::warn!(
                        "network cleanup on {interface} failed: {error}"
                    );
                }
            }
        }
    }
}

async fn handle_dhcp_update<B: NetworkBackend>(
    update: DhcpUpdate,
    reconciler: &mut WifiReconciler,
    networks: &mut NetworkManager<B>,
) {
    match update {
        DhcpUpdate::Lease {
            interface,
            ssid,
            dns,
        } => networks.update_dns(&interface, &ssid, dns),
        DhcpUpdate::Failed {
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

#[cfg(test)]
#[path = "unit_tests/runtime.rs"]
mod unit_tests;
