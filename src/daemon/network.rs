// SPDX-License-Identifier: Apache-2.0
// This module owns privileged kernel/network effects and is exercised by
// the veth, DHCP, and daemon process integration suites.

//! Network configuration effects and ownership.
//!
//! WiFi state changes are decided by [`crate::state::WifiReconciler`].
//! This module applies those decisions through a narrow async backend so
//! ownership and cleanup can be tested without touching the kernel.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    pin::Pin,
};

use tokio::sync::mpsc;

use crate::{
    config::DnsConfig,
    dhcp::{self, DhcpUpdate, DhcpV4Session},
    error::{DaemonError, DaemonErrorKind},
    ip::{self, IpResource},
    state::NetworkSettings,
};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One network configuration request produced by the WiFi reducer.
pub(crate) struct NetworkRequest<'a> {
    pub interface: &'a str,
    pub ssid: &'a str,
    pub settings: &'a NetworkSettings,
}

/// Narrow boundary around all network side effects.
pub(crate) trait NetworkBackend {
    type Applied: Send + 'static;

    fn apply<'a>(
        &'a mut self,
        request: NetworkRequest<'a>,
        updates: &'a mpsc::UnboundedSender<DhcpUpdate>,
    ) -> BoxFuture<'a, Result<Self::Applied, DaemonError>>;

    fn cleanup<'a>(
        &'a mut self,
        interface: &'a str,
        applied: Self::Applied,
    ) -> BoxFuture<'a, Result<(), DaemonError>>;

    fn update_dns(
        &mut self,
        interface: &str,
        dns: Option<DnsConfig>,
    ) -> Result<(), DaemonError>;
}

/// Owns the resources installed for every interface.
pub(crate) struct NetworkManager<B: NetworkBackend> {
    backend: B,
    applied: HashMap<String, (String, B::Applied)>,
    static_dns: HashSet<String>,
}

impl<B: NetworkBackend> NetworkManager<B> {
    pub(crate) fn new(backend: B) -> Self {
        Self {
            backend,
            applied: HashMap::new(),
            static_dns: HashSet::new(),
        }
    }

    /// Apply a new network, removing the previous network on the same
    /// interface first. Cleanup failures are logged but do not prevent
    /// the new configuration from being attempted.
    pub(crate) async fn apply(
        &mut self,
        request: NetworkRequest<'_>,
        updates: &mpsc::UnboundedSender<DhcpUpdate>,
    ) -> Result<(), DaemonError> {
        let interface = request.interface.to_string();
        let ssid = request.ssid.to_string();
        let static_dns = request.settings.dns.is_some();
        self.static_dns.remove(&interface);
        if let Some((_old_ssid, old)) = self.applied.remove(&interface)
            && let Err(error) = self.backend.cleanup(&interface, old).await
        {
            log::warn!(
                "cleanup before applying {} on {interface} failed: {error}",
                request.ssid
            );
        }
        let applied = self.backend.apply(request, updates).await?;
        if static_dns {
            self.static_dns.insert(interface.clone());
        }
        self.applied.insert(interface, (ssid, applied));
        Ok(())
    }

    /// Apply a DNS update from the DHCP renewal task only while the
    /// originating network is still active.
    pub(crate) fn update_dns(
        &mut self,
        interface: &str,
        ssid: &str,
        dns: Option<DnsConfig>,
    ) {
        if !self.is_active(interface, ssid) {
            log::debug!(
                "ignoring stale DHCP DNS update for {ssid} on {interface}"
            );
            return;
        }
        if self.static_dns.contains(interface) {
            log::debug!(
                "ignoring DHCP DNS update for {ssid} on {interface}; static \
                 DNS is configured"
            );
            return;
        }
        if let Err(error) = self.backend.update_dns(interface, dns) {
            log::warn!("DHCP DNS update on {interface} failed: {error}");
        }
    }

    pub(crate) fn is_active(&self, interface: &str, ssid: &str) -> bool {
        self.applied
            .get(interface)
            .is_some_and(|(active_ssid, _)| active_ssid == ssid)
    }

    pub(crate) async fn cleanup(
        &mut self,
        interface: &str,
    ) -> Result<(), DaemonError> {
        let Some((_ssid, applied)) = self.applied.remove(interface) else {
            return Ok(());
        };
        self.static_dns.remove(interface);
        self.backend.cleanup(interface, applied).await
    }

    pub(crate) async fn cleanup_all(&mut self) -> Result<(), DaemonError> {
        let entries: Vec<(String, (String, B::Applied))> =
            self.applied.drain().collect();
        self.static_dns.clear();
        let mut first_error = None;
        for (interface, (_ssid, applied)) in entries {
            if let Err(error) = self.backend.cleanup(&interface, applied).await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

static RESOLV_CONF: &str = "/etc/resolv.conf";

#[derive(Default)]
enum OriginalResolvConf {
    #[default]
    Uncaptured,
    Missing,
    Contents(Vec<u8>),
}

/// Resolver-file boundary used by the system backend and tests.
pub(crate) trait ResolvConf {
    fn read(&mut self) -> io::Result<Option<Vec<u8>>>;
    fn write(&mut self, contents: &str) -> io::Result<()>;
    fn remove(&mut self) -> io::Result<()>;
}

#[derive(Default)]
pub(crate) struct SystemResolvConf;

impl ResolvConf for SystemResolvConf {
    fn read(&mut self) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(RESOLV_CONF) {
            Ok(contents) => Ok(Some(contents)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn write(&mut self, contents: &str) -> io::Result<()> {
        ip::replace_resolv_conf(contents.as_bytes())
    }

    fn remove(&mut self) -> io::Result<()> {
        match std::fs::remove_file(RESOLV_CONF) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[derive(Debug, Default)]
struct DnsRegistry {
    stack: Vec<(String, DnsConfig)>,
}

impl DnsRegistry {
    fn set(&mut self, interface: &str, dns: DnsConfig) -> Option<&DnsConfig> {
        self.stack.retain(|(owner, _)| owner != interface);
        self.stack.push((interface.to_string(), dns));
        self.stack.last().map(|(_, dns)| dns)
    }

    fn clear(&mut self, interface: &str) -> Option<&DnsConfig> {
        self.stack.retain(|(owner, _)| owner != interface);
        self.stack.last().map(|(_, dns)| dns)
    }
}

pub(crate) struct SystemAppliedNetwork {
    resources: Vec<IpResource>,
    dhcp: Option<DhcpV4Session>,
}

/// Production network backend.
pub(crate) struct SystemNetworkBackend<R = SystemResolvConf> {
    dns: DnsRegistry,
    resolv_conf: R,
    original_resolv_conf: OriginalResolvConf,
}

impl<R: Default> Default for SystemNetworkBackend<R> {
    fn default() -> Self {
        Self {
            dns: DnsRegistry::default(),
            resolv_conf: R::default(),
            original_resolv_conf: OriginalResolvConf::default(),
        }
    }
}

impl<R: ResolvConf + Send> SystemNetworkBackend<R> {
    fn sync_dns(
        &mut self,
        interface: &str,
        dns: Option<DnsConfig>,
    ) -> Result<(), DaemonError> {
        let current = match dns {
            Some(dns) => self.dns.set(interface, dns),
            None => self.dns.clear(interface),
        };
        match current {
            Some(dns) => {
                if matches!(
                    self.original_resolv_conf,
                    OriginalResolvConf::Uncaptured
                ) {
                    self.original_resolv_conf = match self.resolv_conf.read() {
                        Ok(Some(contents)) => {
                            OriginalResolvConf::Contents(contents)
                        }
                        Ok(None) => OriginalResolvConf::Missing,
                        Err(error) => {
                            return Err(DaemonError::new(
                                DaemonErrorKind::Io,
                                format!("read {RESOLV_CONF}: {error}"),
                            ));
                        }
                    };
                }
                self.resolv_conf
                    .write(&ip::render_resolv_conf(dns))
                    .map_err(|error| {
                        DaemonError::new(
                            DaemonErrorKind::Io,
                            format!("write {RESOLV_CONF}: {error}"),
                        )
                    })?;
                log::info!("Updated {RESOLV_CONF}");
            }
            None => self.restore_dns()?,
        }
        Ok(())
    }

    fn restore_dns(&mut self) -> Result<(), DaemonError> {
        let original = std::mem::take(&mut self.original_resolv_conf);
        match original {
            OriginalResolvConf::Uncaptured => Ok(()),
            OriginalResolvConf::Missing => self
                .resolv_conf
                .remove()
                .map_err(|error| {
                    DaemonError::new(
                        DaemonErrorKind::Io,
                        format!("remove {RESOLV_CONF}: {error}"),
                    )
                })
                .inspect(|_| {
                    log::info!("Restored missing {RESOLV_CONF}");
                }),
            OriginalResolvConf::Contents(contents) => {
                let contents = String::from_utf8_lossy(&contents);
                self.resolv_conf.write(&contents).map_err(|error| {
                    DaemonError::new(
                        DaemonErrorKind::Io,
                        format!("restore {RESOLV_CONF}: {error}"),
                    )
                })?;
                log::info!("Restored original {RESOLV_CONF}");
                Ok(())
            }
        }
    }
}

impl<R: ResolvConf + Default + Send> NetworkBackend
    for SystemNetworkBackend<R>
{
    type Applied = SystemAppliedNetwork;

    fn apply<'a>(
        &'a mut self,
        request: NetworkRequest<'a>,
        updates: &'a mpsc::UnboundedSender<DhcpUpdate>,
    ) -> BoxFuture<'a, Result<Self::Applied, DaemonError>> {
        Box::pin(async move {
            let iface_name = request.interface;
            let mut dns = request.settings.dns.clone();
            let mut resources = Vec::new();
            let mut dhcp_session = None;

            let result = async {
                if let Some(ipv4) = request.settings.ipv4.as_ref()
                    && ipv4.auto
                {
                    let lease = dhcp::run_dhcpv4(
                        iface_name,
                        request.ssid,
                        updates.clone(),
                    )
                    .await?;
                    if dns.is_none() {
                        dns = lease.dns;
                    }
                    dhcp_session = Some(lease.session);
                }

                if let Some(ipv6) = request.settings.ipv6.as_ref()
                    && ipv6.auto
                {
                    dhcp::enable_ipv6_ra(iface_name)?;
                }

                resources.extend(
                    ip::apply_static_config(
                        iface_name,
                        request.settings.ipv4.as_ref(),
                        request.settings.ipv6.as_ref(),
                    )
                    .await?,
                );
                self.sync_dns(iface_name, dns)?;
                Ok::<(), DaemonError>(())
            }
            .await;

            if let Err(error) = result {
                if let Some(session) = dhcp_session.take() {
                    session.shutdown().await;
                }
                ip::remove_ip_resources(&resources).await;
                if let Err(dns_error) = self.sync_dns(iface_name, None) {
                    log::warn!("DNS rollback on {iface_name}: {dns_error}");
                }
                return Err(error);
            }
            Ok(SystemAppliedNetwork {
                resources,
                dhcp: dhcp_session,
            })
        })
    }

    fn cleanup<'a>(
        &'a mut self,
        interface: &'a str,
        applied: Self::Applied,
    ) -> BoxFuture<'a, Result<(), DaemonError>> {
        Box::pin(async move {
            if let Some(session) = applied.dhcp {
                session.shutdown().await;
            }
            ip::remove_ip_resources(&applied.resources).await;
            self.sync_dns(interface, None)
        })
    }

    fn update_dns(
        &mut self,
        interface: &str,
        dns: Option<DnsConfig>,
    ) -> Result<(), DaemonError> {
        self.sync_dns(interface, dns)
    }
}

pub(crate) type SystemNetworkManager =
    NetworkManager<SystemNetworkBackend<SystemResolvConf>>;

#[cfg(test)]
#[path = "unit_tests/network.rs"]
mod unit_tests;
