// SPDX-License-Identifier: Apache-2.0

//! Linux XFRM manager.
//!
//! The manager owns one netlink socket for XFRM state/policies and one
//! rtnetlink socket for XFRM interfaces.  Cleanup is always scoped to
//! objects recorded by this instance; the code never calls flush.

mod interface;
mod monitor;
mod policy;
mod state;

use std::{
    collections::HashMap, future::Future, net::IpAddr, pin::Pin, time::Duration,
};

use futures_util::StreamExt;
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_xfrm::{
    XfrmAddressFamily, XfrmMessage, XfrmPolicyModifyMessage, XfrmSelector,
    XfrmStateModifyMessage, XfrmStateProtocol,
};
use netlink_proto::{ConnectionHandle, sys::SocketAddr};
use tokio::task::JoinHandle;

pub use self::{interface::XfrmInterface, monitor::XfrmEvent};
use crate::{
    client::IpsecChildSaHandle,
    config::{IpsecChildMode, IpsecTrafficSelector, XfrmConfig},
    error::{IpsecError, IpsecErrorKind},
};

/// Specification for an XFRM interface.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XfrmInterfaceSpec {
    /// Explicit interface name.  When absent, `xfrm<if_id>` is used.
    pub name: Option<String>,
    /// Explicit `if_id`.  When absent, an unused value is allocated.
    pub if_id: Option<u32>,
    /// Underlay interface name used as the link base.  Defaults to
    /// `lo`, which is sufficient for route-based tunnels whose SAs
    /// carry the real endpoint addresses.
    pub underlay_interface: Option<String>,
}

impl XfrmInterfaceSpec {
    pub fn from_config(config: &XfrmConfig) -> Self {
        Self {
            name: config.interface.clone(),
            if_id: config.if_id,
            underlay_interface: config.underlay_interface.clone(),
        }
    }
}

/// Parameters for installing one Child SA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfrmInstallSpec {
    /// XFRM interface for route-based tunnels.
    pub interface: Option<XfrmInterface>,
    pub if_id: u32,
    pub reqid: u32,
    /// Underlay addresses of the local and remote peers.
    pub local_address: IpAddr,
    pub remote_address: IpAddr,
    pub mode: IpsecChildMode,
    pub lifetime: Duration,
    pub priority: u32,
    pub replay_window: u32,
    pub mark: Option<u32>,
    pub mark_mask: u32,
    /// Install forward policies (site-to-site gateways).
    pub forward: bool,
    /// Enable UDP encapsulation for NAT-T.
    pub nat_t: bool,
}

impl XfrmInstallSpec {
    fn direction_family(&self) -> XfrmAddressFamily {
        XfrmAddressFamily::from(self.local_address)
    }
}

/// A Child SA installed by this manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfrmInstalledChildSa {
    pub if_id: u32,
    pub reqid: u32,
    pub local_address: IpAddr,
    pub remote_address: IpAddr,
    pub local_spi: u32,
    pub remote_spi: u32,
    local_policies: Vec<PolicyRecord>,
    remote_policies: Vec<PolicyRecord>,
    forward_policies: Vec<PolicyRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SaRecord {
    source: IpAddr,
    destination: IpAddr,
    spi: u32,
    proto: u8,
    family: XfrmAddressFamily,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyRecord {
    /// Manager-local ownership token, not a kernel policy index.
    id: u64,
    direction: u8,
    selector: XfrmSelector,
    if_id: u32,
    mark: Option<u32>,
    mark_mask: u32,
    message: XfrmPolicyModifyMessage,
}

impl PolicyRecord {
    fn same_policy(&self, other: &Self) -> bool {
        self.direction == other.direction
            && self.selector == other.selector
            && self.if_id == other.if_id
            && self.mark == other.mark
            && self.mark_mask == other.mark_mask
    }
}

#[derive(Debug)]
struct OwnedPolicy {
    record: PolicyRecord,
    users: usize,
}

#[derive(Debug, Clone)]
struct OwnedInterface {
    interface: XfrmInterface,
    created: bool,
}

/// Async XFRM manager.
pub struct XfrmManager {
    handle: ConnectionHandle<XfrmMessage>,
    _conn_task: JoinHandle<Result<(), netlink_proto::NetlinkProtoError>>,
    rtnl: rtnetlink::Handle,
    _rtnl_task: JoinHandle<Result<(), netlink_proto::NetlinkProtoError>>,
    monitor: Option<monitor::XfrmMonitor>,
    interfaces: HashMap<String, OwnedInterface>,
    sas: HashMap<SaRecord, ()>,
    policies: Vec<OwnedPolicy>,
    next_policy_id: u64,
}
impl XfrmManager {
    /// Open the XFRM and rtnetlink sockets.
    pub async fn new() -> Result<Self, IpsecError> {
        let (conn, handle, _messages) = netlink_proto::new_connection::<
            XfrmMessage,
        >(libc::NETLINK_XFRM)
        .map_err(|e| IpsecError::new(IpsecErrorKind::Netlink, e.to_string()))?;
        let conn_task = tokio::spawn(conn);

        let (rtnl_conn, rtnl, _events) =
            rtnetlink::new_connection().map_err(|e| {
                IpsecError::new(IpsecErrorKind::Netlink, e.to_string())
            })?;
        let rtnl_task = tokio::spawn(rtnl_conn);

        Ok(Self {
            handle,
            _conn_task: conn_task,
            rtnl,
            _rtnl_task: rtnl_task,
            monitor: None,
            interfaces: HashMap::new(),
            sas: HashMap::new(),
            policies: Vec::new(),
            next_policy_id: 1,
        })
    }

    /// Open the XFRM event monitor (ACQUIRE, EXPIRE, SA, POLICY,
    /// REPORT groups).  Safe to call more than once.
    pub fn enable_monitor(&mut self) -> Result<(), IpsecError> {
        if self.monitor.is_none() {
            self.monitor = Some(monitor::XfrmMonitor::new()?);
        }
        Ok(())
    }

    /// Return the next XFRM event, if the monitor is enabled.
    pub async fn next_event(&mut self) -> Option<XfrmEvent> {
        let monitor = self.monitor.as_mut()?;
        monitor.next().await
    }

    /// Create or reuse an XFRM interface with the given `if_id`.
    pub async fn ensure_interface(
        &mut self,
        spec: &XfrmInterfaceSpec,
    ) -> Result<XfrmInterface, IpsecError> {
        let if_id = match spec.if_id {
            Some(if_id) => if_id,
            None => self.allocate_if_id().await?,
        };
        let name = spec.name.clone().unwrap_or_else(|| format!("xfrm{if_id}"));

        if let Some(existing) = self.interfaces.get(&name) {
            if existing.interface.if_id != if_id {
                return Err(IpsecError::xfrm(format!(
                    "interface {name} already exists with if_id {} (requested \
                     {if_id})",
                    existing.interface.if_id
                )));
            }
            return Ok(existing.interface.clone());
        }

        if let Some(existing) = interface::query(&self.rtnl, &name).await? {
            if existing.if_id != if_id {
                return Err(IpsecError::xfrm(format!(
                    "interface {name} already exists with if_id {} (requested \
                     {if_id})",
                    existing.if_id
                )));
            }
            self.interfaces.insert(
                name,
                OwnedInterface {
                    interface: existing.clone(),
                    created: false,
                },
            );
            return Ok(existing);
        }

        let interface = interface::create(
            &self.rtnl,
            &name,
            if_id,
            spec.underlay_interface.as_deref(),
        )
        .await?;
        self.interfaces.insert(
            interface.name.clone(),
            OwnedInterface {
                interface: interface.clone(),
                created: true,
            },
        );
        Ok(interface)
    }

    /// Install one Child SA and its policies.
    pub fn install<'a>(
        &'a mut self,
        child: &'a IpsecChildSaHandle,
        spec: &'a XfrmInstallSpec,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<XfrmInstalledChildSa, IpsecError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if child.mode != spec.mode {
                return Err(IpsecError::xfrm(
                    "Child SA mode does not match the install specification",
                ));
            }
            if spec.local_address.is_ipv4() != spec.remote_address.is_ipv4() {
                return Err(IpsecError::xfrm(
                    "local and remote underlay addresses use different \
                     families",
                ));
            }
            if let Some(interface) = &spec.interface
                && interface.if_id != spec.if_id
            {
                return Err(IpsecError::xfrm(
                    "XFRM interface if_id does not match the install \
                     specification",
                ));
            }

            let outbound = self.state_message(child, spec, true)?;
            let inbound = self.state_message(child, spec, false)?;
            let outbound_id = SaRecord {
                source: spec.local_address,
                destination: spec.remote_address,
                spi: child.remote_spi,
                proto: u8::from(XfrmStateProtocol::Esp),
                family: spec.direction_family(),
            };
            let inbound_id = SaRecord {
                source: spec.remote_address,
                destination: spec.local_address,
                spi: child.local_spi,
                proto: u8::from(XfrmStateProtocol::Esp),
                family: spec.direction_family(),
            };

            self.add_or_update_sa(outbound, &outbound_id).await?;
            self.sas.insert(outbound_id.clone(), ());
            if let Err(error) =
                self.add_or_update_sa(inbound, &inbound_id).await
            {
                let _ = self.delete_sa(&outbound_id).await;
                return Err(error);
            }
            self.sas.insert(inbound_id.clone(), ());

            let mut installed = XfrmInstalledChildSa {
                if_id: spec.if_id,
                reqid: spec.reqid,
                local_address: spec.local_address,
                remote_address: spec.remote_address,
                local_spi: child.local_spi,
                remote_spi: child.remote_spi,
                local_policies: Vec::new(),
                remote_policies: Vec::new(),
                forward_policies: Vec::new(),
            };

            let policy_result =
                self.install_policies(child, spec, &mut installed).await;
            if let Err(error) = policy_result {
                let _ = self.delete_sa(&inbound_id).await;
                let _ = self.delete_sa(&outbound_id).await;
                return Err(error);
            }

            Ok(installed)
        })
    }

    /// Remove exactly the SAs and policies recorded in `installed`.
    pub async fn remove(
        &mut self,
        installed: &XfrmInstalledChildSa,
    ) -> Result<(), IpsecError> {
        let mut first_error = None;

        for policy in installed
            .forward_policies
            .iter()
            .chain(installed.remote_policies.iter())
            .chain(installed.local_policies.iter())
        {
            if let Err(error) = self.release_policy(policy).await {
                first_error.get_or_insert(error);
            }
        }

        let outbound = SaRecord {
            source: installed.local_address,
            destination: installed.remote_address,
            spi: installed.remote_spi,
            proto: u8::from(XfrmStateProtocol::Esp),
            family: XfrmAddressFamily::from(installed.local_address),
        };
        let inbound = SaRecord {
            source: installed.remote_address,
            destination: installed.local_address,
            spi: installed.local_spi,
            proto: u8::from(XfrmStateProtocol::Esp),
            family: outbound.family,
        };
        for id in [&inbound, &outbound] {
            if let Err(error) = self.delete_sa(id).await {
                first_error.get_or_insert(error);
            }
        }

        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Remove an XFRM interface created or adopted by this manager.
    pub async fn remove_interface(
        &mut self,
        interface: &XfrmInterface,
    ) -> Result<(), IpsecError> {
        interface::delete(&self.rtnl, interface).await?;
        self.interfaces.remove(&interface.name);
        Ok(())
    }

    /// Remove every object still owned by this manager.
    pub async fn cleanup_owned(&mut self) -> Result<(), IpsecError> {
        let mut first_error = None;

        let policies: Vec<PolicyRecord> = self
            .policies
            .iter()
            .map(|owned| owned.record.clone())
            .collect();
        for policy in &policies {
            if let Err(error) = policy::delete(&self.handle, policy).await {
                first_error.get_or_insert(error);
            }
        }
        self.policies.clear();

        let sas: Vec<SaRecord> = self.sas.keys().cloned().collect();
        for sa in &sas {
            if let Err(error) = self.delete_sa(sa).await {
                first_error.get_or_insert(error);
            }
        }
        self.sas.clear();

        let interfaces: Vec<XfrmInterface> = self
            .interfaces
            .values()
            .filter(|owned| owned.created)
            .map(|owned| owned.interface.clone())
            .collect();
        for interface in &interfaces {
            if let Err(error) = interface::delete(&self.rtnl, interface).await {
                first_error.get_or_insert(error);
            }
        }
        self.interfaces.clear();

        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Allocate an unused `if_id` by inspecting existing XFRM links.
    pub async fn allocate_if_id(&self) -> Result<u32, IpsecError> {
        let used = interface::used_if_ids(&self.rtnl).await?;
        let mut candidate = 1u32;
        while used.contains(&candidate) {
            candidate = candidate.wrapping_add(1);
            if candidate == 0 {
                return Err(IpsecError::xfrm("no free if_id"));
            }
        }
        Ok(candidate)
    }

    async fn add_or_update_sa(
        &self,
        message: XfrmStateModifyMessage,
        id: &SaRecord,
    ) -> Result<(), IpsecError> {
        let mut request =
            NetlinkMessage::from(XfrmMessage::NewSa(message.clone()));
        request.header.flags =
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
        match self.request(request).await {
            Ok(_) => Ok(()),
            Err(error) if is_exists(&error) => {
                if !self.sas.contains_key(id) {
                    return Err(IpsecError::xfrm(
                        "XFRM state already exists outside this manager",
                    ));
                }
                let mut update =
                    NetlinkMessage::from(XfrmMessage::UpdateSa(message));
                update.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE;
                self.request(update).await.map(|_| ())
            }
            Err(error) => Err(error),
        }
    }

    async fn delete_sa(&mut self, id: &SaRecord) -> Result<(), IpsecError> {
        if !self.sas.contains_key(id) {
            return Ok(());
        }
        state::delete(
            &self.handle,
            id.source,
            id.destination,
            id.spi,
            id.proto,
            u16::from(id.family),
        )
        .await?;
        self.sas.remove(id);
        Ok(())
    }

    async fn acquire_policy(
        &mut self,
        mut record: PolicyRecord,
    ) -> Result<PolicyRecord, IpsecError> {
        if let Some(index) = self
            .policies
            .iter()
            .position(|owned| owned.record.same_policy(&record))
        {
            record.id = self.policies[index].record.id;
            policy::update(&self.handle, &record).await?;
            self.policies[index].record = record.clone();
            self.policies[index].users += 1;
            return Ok(record);
        }

        record.id = self.next_policy_id;
        self.next_policy_id = self.next_policy_id.wrapping_add(1).max(1);
        policy::add(&self.handle, &record).await?;
        self.policies.push(OwnedPolicy {
            record: record.clone(),
            users: 1,
        });
        Ok(record)
    }

    async fn release_policy(
        &mut self,
        record: &PolicyRecord,
    ) -> Result<(), IpsecError> {
        let Some(index) = self
            .policies
            .iter()
            .position(|owned| owned.record.id == record.id)
        else {
            return Ok(());
        };
        if self.policies[index].users > 1 {
            self.policies[index].users -= 1;
            return Ok(());
        }
        policy::delete(&self.handle, record).await?;
        self.policies.remove(index);
        Ok(())
    }

    fn install_policies<'a>(
        &'a mut self,
        child: &'a IpsecChildSaHandle,
        spec: &'a XfrmInstallSpec,
        installed: &'a mut XfrmInstalledChildSa,
    ) -> Pin<Box<dyn Future<Output = Result<(), IpsecError>> + Send + 'a>> {
        Box::pin(async move {
            let pairs: Vec<(IpsecTrafficSelector, IpsecTrafficSelector)> =
                child
                    .local_selectors
                    .iter()
                    .flat_map(|local| {
                        child
                            .remote_selectors
                            .iter()
                            .map(move |remote| (*local, *remote))
                    })
                    .collect();
            for (local, remote) in &pairs {
                let out = policy::build(
                    policy::Direction::Out,
                    *local,
                    *remote,
                    spec,
                    child,
                )?;
                let in_ = policy::build(
                    policy::Direction::In,
                    *remote,
                    *local,
                    spec,
                    child,
                )?;
                match self.acquire_policy(out).await {
                    Ok(record) => installed.local_policies.push(record),
                    Err(error) => {
                        self.rollback_policies(installed).await;
                        return Err(error);
                    }
                }
                match self.acquire_policy(in_).await {
                    Ok(record) => installed.remote_policies.push(record),
                    Err(error) => {
                        self.rollback_policies(installed).await;
                        return Err(error);
                    }
                }

                if spec.forward && spec.mode == IpsecChildMode::Tunnel {
                    // Forwarded traffic needs both directions: local->remote
                    // (LAN into the tunnel) and remote->local (tunnel out to
                    // the LAN).
                    let forwards = [
                        policy::build(
                            policy::Direction::Forward,
                            *local,
                            *remote,
                            spec,
                            child,
                        )?,
                        policy::build(
                            policy::Direction::Forward,
                            *remote,
                            *local,
                            spec,
                            child,
                        )?,
                    ];
                    for forward in forwards {
                        match self.acquire_policy(forward).await {
                            Ok(record) => {
                                installed.forward_policies.push(record);
                            }
                            Err(error) => {
                                self.rollback_policies(installed).await;
                                return Err(error);
                            }
                        }
                    }
                }
            }
            Ok(())
        })
    }

    /// Release every policy reference this install attempt acquired.
    async fn rollback_policies(
        &mut self,
        installed: &mut XfrmInstalledChildSa,
    ) {
        for record in &installed.local_policies {
            let _ = self.release_policy(record).await;
        }
        for record in &installed.remote_policies {
            let _ = self.release_policy(record).await;
        }
        for record in &installed.forward_policies {
            let _ = self.release_policy(record).await;
        }
        installed.local_policies.clear();
        installed.remote_policies.clear();
        installed.forward_policies.clear();
    }

    fn state_message(
        &self,
        child: &IpsecChildSaHandle,
        spec: &XfrmInstallSpec,
        outbound: bool,
    ) -> Result<XfrmStateModifyMessage, IpsecError> {
        state::build(child, spec, outbound)
    }

    /// Send one netlink request and wait for its acknowledgement or
    /// response messages.
    async fn request(
        &self,
        request: NetlinkMessage<XfrmMessage>,
    ) -> Result<Vec<XfrmMessage>, IpsecError> {
        request_once(&self.handle, request).await
    }
}
pub(crate) async fn request(
    handle: &ConnectionHandle<XfrmMessage>,
    request: NetlinkMessage<XfrmMessage>,
) -> Result<Vec<XfrmMessage>, IpsecError> {
    request_once(handle, request).await
}

async fn request_once(
    handle: &ConnectionHandle<XfrmMessage>,
    request: NetlinkMessage<XfrmMessage>,
) -> Result<Vec<XfrmMessage>, IpsecError> {
    let mut stream = handle
        .request(request, SocketAddr::new(0, 0))
        .map_err(|e| IpsecError::new(IpsecErrorKind::Netlink, e.to_string()))?;
    let mut responses = Vec::new();
    while let Some(message) = stream.next().await {
        let message = message.map_err(|e| {
            IpsecError::new(IpsecErrorKind::Netlink, e.to_string())
        })?;
        match message.payload {
            NetlinkPayload::Error(error) => {
                if error.code != 0 {
                    return Err(IpsecError::new(
                        IpsecErrorKind::Netlink,
                        format!(
                            "netlink request failed: {}",
                            std::io::Error::from_raw_os_error(error.code.abs())
                        ),
                    ));
                }
            }
            NetlinkPayload::InnerMessage(message) => responses.push(message),
            NetlinkPayload::Done(_) => break,
            _ => {}
        }
    }
    Ok(responses)
}

pub(crate) fn is_exists(error: &IpsecError) -> bool {
    error.msg.contains("File exists") || error.msg.contains("EEXIST")
}

impl Drop for XfrmManager {
    fn drop(&mut self) {
        // Kernel objects are removed by explicit cleanup; dropping the
        // manager only closes the sockets.  This matches the ownership
        // contract: a crashed process may leave state behind, and a
        // subsequent start removes only state recorded by that new
        // instance.
        self._conn_task.abort();
        self._rtnl_task.abort();
    }
}
