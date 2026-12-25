// SPDX-License-Identifier: Apache-2.0
// This module owns privileged kernel/network effects and is exercised by
// the veth, DHCP, and daemon process integration suites.

//! Interface discovery boundary.

use std::{future::Future, pin::Pin};

use futures_util::TryStreamExt as _;

use crate::error::{DaemonError, DaemonErrorKind};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub(crate) trait InterfaceDiscovery: Send + Sync {
    /// Resolve `"any"` or an absent interface to a concrete WiFi NIC.
    fn resolve<'a>(
        &'a self,
        interface: Option<&'a str>,
    ) -> BoxFuture<'a, Result<String, DaemonError>>;
}

#[derive(Debug, Default)]
pub(crate) struct SystemInterfaceDiscovery;

impl InterfaceDiscovery for SystemInterfaceDiscovery {
    fn resolve<'a>(
        &'a self,
        interface: Option<&'a str>,
    ) -> BoxFuture<'a, Result<String, DaemonError>> {
        Box::pin(async move {
            if let Some(name) = interface
                && name != "any"
            {
                return Ok(name.to_string());
            }
            let (conn, handle, _) =
                rtnetlink::new_connection().map_err(|e| {
                    DaemonError::new(
                        DaemonErrorKind::Nl80211,
                        format!("rtnetlink: {e}"),
                    )
                })?;
            tokio::spawn(conn);
            let mut links = handle.link().dump().execute();
            while let Some(link) = links.try_next().await.map_err(|e| {
                DaemonError::new(
                    DaemonErrorKind::Nl80211,
                    format!("link get: {e}"),
                )
            })? {
                let Some(name) = link.attributes.iter().find_map(|attr| {
                    match attr {
                        rtnetlink::packet_route::link::LinkAttribute::IfName(
                            name,
                        ) => Some(name),
                        _ => None,
                    }
                }) else {
                    continue;
                };
                if std::path::Path::new("/sys/class/net")
                    .join(name)
                    .join("phy80211")
                    .exists()
                {
                    return Ok(name.clone());
                }
            }
            Err(DaemonError::new(
                DaemonErrorKind::InterfaceNotFound,
                "no wifi interface found",
            ))
        })
    }
}

#[cfg(test)]
#[path = "unit_tests/discovery.rs"]
mod unit_tests;
