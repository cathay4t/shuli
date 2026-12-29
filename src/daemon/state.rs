// SPDX-License-Identifier: Apache-2.0

//! Pure WiFi state reconciliation.
//!
//! The daemon loop converts kernel-backed [`shuli_wifi::WifiInterfaceState`]
//! snapshots into [`WifiSnapshot`] values and feeds them to
//! [`WifiReconciler`].  The reconciler only decides which networks need
//! IP configuration and when a failed apply should be retried; applying
//! changes to the system stays in the caller.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use crate::{
    config::{DnsConfig, IpConfig, WifiEntry},
    error::{DaemonError, DaemonErrorKind},
};

pub(crate) const IP_RETRY_INITIAL: Duration = Duration::from_secs(10);
pub(crate) const IP_RETRY_MAX: Duration = Duration::from_secs(300);
/// Failed reconnect attempts after which a lost link's addresses, routes,
/// and DNS settings are removed. A same-SSID roam keeps the existing
/// configuration; a transient disconnect keeps it across a few retries so
/// the connection can recover without reconfiguring the interface.
pub(crate) const RECONNECT_CLEANUP_ATTEMPTS: u32 = 5;

/// Coarse WiFi link state used by the daemon reducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WifiLinkState {
    Disconnected,
    Scanning,
    Connecting,
    Connected,
    Roaming,
    Disconnecting,
    Retrying,
    Unavailable,
}

impl From<shuli_wifi::WifiLinkStatus> for WifiLinkState {
    fn from(status: shuli_wifi::WifiLinkStatus) -> Self {
        match status {
            shuli_wifi::WifiLinkStatus::Disconnected => Self::Disconnected,
            shuli_wifi::WifiLinkStatus::Scanning => Self::Scanning,
            shuli_wifi::WifiLinkStatus::Connecting => Self::Connecting,
            shuli_wifi::WifiLinkStatus::Connected => Self::Connected,
            shuli_wifi::WifiLinkStatus::Roaming => Self::Roaming,
            shuli_wifi::WifiLinkStatus::Disconnecting => Self::Disconnecting,
            shuli_wifi::WifiLinkStatus::Retrying => Self::Retrying,
            shuli_wifi::WifiLinkStatus::Unavailable => Self::Unavailable,
            // `WifiLinkStatus` is non-exhaustive. Treat a future state as
            // unavailable rather than assuming that IP configuration is
            // still valid.
            _ => Self::Unavailable,
        }
    }
}

/// The daemon-owned subset of one `WifiInterfaceState` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WifiSnapshot {
    pub id: u64,
    pub interface: String,
    pub link: WifiLinkState,
    pub ssid: Option<String>,
    pub last_error: Option<DaemonErrorKind>,
}

impl From<&shuli_wifi::WifiInterfaceState> for WifiSnapshot {
    fn from(state: &shuli_wifi::WifiInterfaceState) -> Self {
        Self {
            id: state.id.as_u64(),
            interface: state.name.to_string(),
            link: state.link.into(),
            ssid: state.current_link.as_ref().map(|link| link.ssid.clone()),
            last_error: state
                .last_error
                .as_ref()
                .map(|error| DaemonErrorKind::from(error.kind.clone())),
        }
    }
}

/// Network settings applied after a WiFi link is established.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NetworkSettings {
    pub dns: Option<DnsConfig>,
    pub ipv4: Option<IpConfig>,
    pub ipv6: Option<IpConfig>,
}

impl NetworkSettings {
    fn from_entry(entry: &WifiEntry) -> Self {
        Self {
            dns: entry.dns.clone(),
            ipv4: entry.ipv4.clone(),
            ipv6: entry.ipv6.clone(),
        }
    }
}

/// An effect requested by the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WifiAction {
    ApplyNetwork {
        interface: String,
        ssid: String,
        settings: NetworkSettings,
    },
    CleanupNetwork {
        interface: String,
    },
}

/// A diagnostic emitted while reconciling a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WifiWarning {
    ConnectedWithoutSsid { interface: String },
    NoConfigEntry { interface: String, ssid: String },
    AuthenticationFailure { interface: String },
    ConnectionFailure { interface: String },
}

#[derive(Debug, Default)]
pub(crate) struct WifiDecision {
    pub actions: Vec<WifiAction>,
    pub warnings: Vec<WifiWarning>,
}

#[derive(Debug, Clone)]
struct IpRetry {
    ssid: String,
    deadline: Instant,
}

/// Stateful, side-effect-free WiFi reconciliation.
#[derive(Debug)]
pub(crate) struct WifiReconciler {
    connected: bool,
    interface_ids: HashMap<u64, String>,
    connected_ifaces: HashMap<String, String>,
    applied_ifaces: HashMap<String, String>,
    link_states: HashMap<String, WifiLinkState>,
    reconnect_failures: HashMap<String, u32>,
    failure_counts: HashMap<String, u32>,
    retries: HashMap<String, IpRetry>,
    retry_initial: Duration,
}

impl Default for WifiReconciler {
    fn default() -> Self {
        Self {
            connected: false,
            interface_ids: HashMap::new(),
            connected_ifaces: HashMap::new(),
            applied_ifaces: HashMap::new(),
            link_states: HashMap::new(),
            reconnect_failures: HashMap::new(),
            failure_counts: HashMap::new(),
            retries: HashMap::new(),
            retry_initial: IP_RETRY_INITIAL,
        }
    }
}

impl WifiReconciler {
    #[cfg(test)]
    pub(crate) fn with_retry_initial(retry_initial: Duration) -> Self {
        Self {
            retry_initial,
            ..Self::default()
        }
    }

    pub(crate) fn connected(&self) -> bool {
        self.connected
    }

    pub(crate) fn applied_ssid(&self, interface: &str) -> Option<&str> {
        self.applied_ifaces.get(interface).map(String::as_str)
    }

    pub(crate) fn connected_ssid(&self, interface: &str) -> Option<&str> {
        self.connected_ifaces.get(interface).map(String::as_str)
    }

    #[cfg(test)]
    pub(crate) fn retry_deadline(&self, interface: &str) -> Option<Instant> {
        self.retries.get(interface).map(|retry| retry.deadline)
    }

    pub(crate) fn next_retry_at(&self) -> Option<Instant> {
        self.retries.values().map(|retry| retry.deadline).min()
    }

    /// Make every pending IP-config retry due immediately.
    ///
    /// Retry deadlines use `Instant` (CLOCK_MONOTONIC), which does not
    /// advance while the host is suspended. After a resume the daemon wants
    /// to retry the configuration now instead of waiting out a delay that
    /// was mostly spent asleep.
    pub(crate) fn expedite_retries(&mut self, now: Instant) {
        for retry in self.retries.values_mut() {
            retry.deadline = now;
        }
    }

    /// Observe one interface snapshot and return the configuration work
    /// it requires.
    pub(crate) fn observe(
        &mut self,
        snapshot: &WifiSnapshot,
        groups: &[(String, Vec<WifiEntry>)],
    ) -> WifiDecision {
        let interface = snapshot.interface.as_str();
        self.interface_ids
            .insert(snapshot.id, interface.to_string());
        let previous_link = self
            .link_states
            .insert(interface.to_string(), snapshot.link);
        match snapshot.link {
            WifiLinkState::Connected => {
                self.connected = true;
                let Some(ssid) = snapshot.ssid.as_ref() else {
                    return WifiDecision {
                        actions: Vec::new(),
                        warnings: vec![WifiWarning::ConnectedWithoutSsid {
                            interface: interface.to_string(),
                        }],
                    };
                };
                let previous = self
                    .connected_ifaces
                    .insert(interface.to_string(), ssid.clone());
                if previous.as_deref() != Some(ssid.as_str()) {
                    self.retries.remove(interface);
                    self.failure_counts.remove(interface);
                }
                if self.applied_ssid(interface) == Some(ssid.as_str()) {
                    self.retries.remove(interface);
                    self.failure_counts.remove(interface);
                    self.reconnect_failures.remove(interface);
                    return WifiDecision::default();
                }

                let Some(entry) = find_entry(groups, interface, ssid) else {
                    let cleanup = self.applied_ifaces.remove(interface);
                    self.reconnect_failures.remove(interface);
                    return WifiDecision {
                        actions: cleanup
                            .map(|_| WifiAction::CleanupNetwork {
                                interface: interface.to_string(),
                            })
                            .into_iter()
                            .collect(),
                        warnings: vec![WifiWarning::NoConfigEntry {
                            interface: interface.to_string(),
                            ssid: ssid.clone(),
                        }],
                    };
                };
                self.applied_ifaces.remove(interface);
                self.reconnect_failures.remove(interface);
                WifiDecision {
                    actions: vec![WifiAction::ApplyNetwork {
                        interface: interface.to_string(),
                        ssid: ssid.clone(),
                        settings: NetworkSettings::from_entry(entry),
                    }],
                    warnings: Vec::new(),
                }
            }
            WifiLinkState::Retrying | WifiLinkState::Disconnected => {
                self.connected_ifaces.remove(interface);
                self.retries.remove(interface);
                self.failure_counts.remove(interface);
                let warnings = failure_warnings(snapshot, interface);

                // A disconnect does not invalidate the interface settings by
                // itself. Keep them across a few reconnect attempts: the same
                // SSID can recover without address/DNS churn. Only a sustained
                // failure removes the network this daemon installed.
                let cleanup = if snapshot.link == WifiLinkState::Retrying
                    && previous_link != Some(WifiLinkState::Retrying)
                    && self.applied_ifaces.contains_key(interface)
                {
                    let attempts = self
                        .reconnect_failures
                        .entry(interface.to_string())
                        .and_modify(|attempts| {
                            *attempts = attempts.saturating_add(1);
                        })
                        .or_insert(1);
                    if *attempts >= RECONNECT_CLEANUP_ATTEMPTS {
                        self.reconnect_failures.remove(interface);
                        self.applied_ifaces.remove(interface)
                    } else {
                        None
                    }
                } else {
                    None
                };
                WifiDecision {
                    actions: cleanup
                        .map(|_| WifiAction::CleanupNetwork {
                            interface: interface.to_string(),
                        })
                        .into_iter()
                        .collect(),
                    warnings,
                }
            }
            WifiLinkState::Unavailable => {
                self.connected_ifaces.remove(interface);
                self.retries.remove(interface);
                self.failure_counts.remove(interface);
                self.reconnect_failures.remove(interface);
                let cleanup = self.applied_ifaces.remove(interface);
                let warnings = failure_warnings(snapshot, interface);
                WifiDecision {
                    actions: cleanup
                        .map(|_| WifiAction::CleanupNetwork {
                            interface: interface.to_string(),
                        })
                        .into_iter()
                        .collect(),
                    warnings,
                }
            }
            WifiLinkState::Scanning
            | WifiLinkState::Connecting
            | WifiLinkState::Roaming
            | WifiLinkState::Disconnecting
                if snapshot.ssid.is_none() =>
            {
                self.connected_ifaces.remove(interface);
                self.retries.remove(interface);
                self.failure_counts.remove(interface);
                WifiDecision::default()
            }
            WifiLinkState::Scanning
            | WifiLinkState::Connecting
            | WifiLinkState::Roaming
            | WifiLinkState::Disconnecting => WifiDecision::default(),
        }
    }

    /// Record the result of an [`WifiAction::ApplyNetwork`] effect.
    pub(crate) fn ip_result(
        &mut self,
        interface: &str,
        ssid: &str,
        result: Result<(), &DaemonError>,
        now: Instant,
    ) {
        match result {
            Ok(()) => {
                self.applied_ifaces
                    .insert(interface.to_string(), ssid.to_string());
                self.retries.remove(interface);
                self.failure_counts.remove(interface);
                self.reconnect_failures.remove(interface);
            }
            Err(_) => {
                if self.connected_ssid(interface) != Some(ssid) {
                    return;
                }
                let failures = self
                    .failure_counts
                    .get(interface)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1);
                self.failure_counts.insert(interface.to_string(), failures);
                let delay = retry_delay(failures, self.retry_initial);
                self.retries.insert(
                    interface.to_string(),
                    IpRetry {
                        ssid: ssid.to_string(),
                        deadline: now + delay,
                    },
                );
            }
        }
    }

    /// A live DHCP session failed after its lease was applied. Drop the
    /// application record so the retry path can configure the network
    /// again.
    pub(crate) fn dhcp_failed(
        &mut self,
        interface: &str,
        ssid: &str,
        error: &DaemonError,
        now: Instant,
    ) {
        if self.applied_ssid(interface) == Some(ssid) {
            self.applied_ifaces.remove(interface);
        }
        self.ip_result(interface, ssid, Err(error), now);
    }

    /// Return configuration work whose retry deadline has elapsed.
    pub(crate) fn due_retries(
        &mut self,
        groups: &[(String, Vec<WifiEntry>)],
        now: Instant,
    ) -> Vec<WifiAction> {
        let due: Vec<(String, String)> = self
            .retries
            .iter()
            .filter(|(_, retry)| retry.deadline <= now)
            .map(|(interface, retry)| (interface.clone(), retry.ssid.clone()))
            .collect();
        let mut actions = Vec::new();
        for (interface, ssid) in due {
            if self.connected_ssid(&interface) != Some(ssid.as_str()) {
                self.retries.remove(&interface);
                continue;
            }
            if self.applied_ssid(&interface) == Some(ssid.as_str()) {
                self.retries.remove(&interface);
                continue;
            }
            let Some(entry) = find_entry(groups, &interface, &ssid) else {
                self.retries.remove(&interface);
                continue;
            };
            self.retries.remove(&interface);
            actions.push(WifiAction::ApplyNetwork {
                interface,
                ssid,
                settings: NetworkSettings::from_entry(entry),
            });
        }
        actions
    }

    /// Forget everything associated with an interface that disappeared.
    pub(crate) fn interface_removed(&mut self, id: u64) -> Vec<WifiAction> {
        let Some(interface) = self.interface_ids.remove(&id) else {
            return Vec::new();
        };
        self.connected_ifaces.remove(&interface);
        self.failure_counts.remove(&interface);
        self.retries.remove(&interface);
        self.link_states.remove(&interface);
        self.reconnect_failures.remove(&interface);
        self.applied_ifaces
            .remove(&interface)
            .map(|_| WifiAction::CleanupNetwork {
                interface: interface.clone(),
            })
            .into_iter()
            .collect()
    }
}

fn find_entry<'a>(
    groups: &'a [(String, Vec<WifiEntry>)],
    interface: &str,
    ssid: &str,
) -> Option<&'a WifiEntry> {
    groups.iter().find(|(name, _)| name == interface).and_then(
        |(_, entries)| entries.iter().find(|entry| entry.ssid == ssid),
    )
}

fn failure_warnings(
    snapshot: &WifiSnapshot,
    interface: &str,
) -> Vec<WifiWarning> {
    match snapshot.last_error.as_ref() {
        Some(DaemonErrorKind::WrongPassword | DaemonErrorKind::AuthFailed) => {
            vec![WifiWarning::AuthenticationFailure {
                interface: interface.to_string(),
            }]
        }
        Some(_) => vec![WifiWarning::ConnectionFailure {
            interface: interface.to_string(),
        }],
        None => Vec::new(),
    }
}

fn retry_delay(failures: u32, initial: Duration) -> Duration {
    let exponent = failures.saturating_sub(1).min(16);
    initial.saturating_mul(1u32 << exponent).min(IP_RETRY_MAX)
}

#[cfg(test)]
#[path = "unit_tests/state.rs"]
mod unit_tests;
