// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    sync::{Arc, PoisonError, RwLock},
};

use futures_channel::mpsc::UnboundedReceiver;
use futures_util::{StreamExt, TryStreamExt};
use netlink_packet_core::NetlinkPayload;
use tokio::{sync::mpsc::UnboundedSender, task::JoinHandle};
use wl_nl80211::{
    Nl80211Attr, Nl80211Command, Nl80211Handle, Nl80211Message,
    Nl80211MulticastGroup, Nl80211StationBssParam, Nl80211StationInfo,
};

use super::{Nl80211EventMsg, WifiEvent, WifiEventSender, WifiIface};
use crate::{
    BssInfo, ETH_ALEN, ErrorKind, KnownBss, NetworkConfig, NetworkConfigHints,
    ShuliNl80211Connection, WifiConfig, WifiError, WifiState,
};

#[derive(Debug)]
#[non_exhaustive]
pub struct WifiIfaceState {
    pub iface_name: String,
    pub state: WifiState,
}

/// Beacon timing parameters reported by the kernel for the current BSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StationBssParameters {
    pub beacon_interval: u16,
    pub dtim_period: u8,
}

/// A single WiFi client managing one or more wifi-phy interfaces.
///
/// All interfaces share one nl80211 socket and one multicast event
/// subscription. The event dispatcher routes each kernel event to the
/// interface it belongs to, so concurrent interfaces do not see each
/// other's scan/auth/disconnect/CQM events.
///
/// The managed interface set is not fixed at [`WifiClient::init`]:
/// [`WifiClient::add_iface`] and [`WifiClient::remove_iface`] change it
/// on the running client without touching the live connections of the
/// interfaces that stay.
#[non_exhaustive]
pub struct WifiClient {
    pub(crate) ifaces: HashMap<String, WifiIface>,
    /// The shared nl80211 handle every interface (including the ones
    /// added later by [`WifiClient::add_iface`]) is created from.
    handle: Nl80211Handle,
    /// Event queue per kernel `if_index`, shared with the dispatcher
    /// task: `add_iface`/`remove_iface` (un)register routes on the fly
    /// while the dispatcher keeps routing the other interfaces.
    iface_tx_by_if_index: Arc<RwLock<HashMap<u32, WifiEventSender>>>,
    dispatcher_shutdown_tx: UnboundedSender<()>,
    /// Generation counter bumped by [`WifiClient::notify_resume`].
    resume_tx: tokio::sync::watch::Sender<u64>,
}

impl WifiClient {
    /// Create one client managing every wifi-phy in `configs`.
    ///
    /// All interfaces share one nl80211 socket and one multicast event
    /// subscription. Run one `WifiClient` per network namespace.
    pub async fn init(configs: Vec<WifiConfig>) -> Result<Self, WifiError> {
        if configs.is_empty() {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                "WifiClient::init(): at least one WifiConfig required",
            ));
        }
        let mut iface_names = std::collections::HashSet::new();
        for config in &configs {
            if !iface_names.insert(&config.iface_name) {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    format!(
                        "WifiClient::init(): duplicate interface {}",
                        config.iface_name
                    ),
                ));
            }
        }

        let (conn, handle, event_receiver) =
            wl_nl80211::new_multicast_connection(&[
                Nl80211MulticastGroup::Scan,
                Nl80211MulticastGroup::Mlme,
                Nl80211MulticastGroup::Config,
            ])
            .map_err(|e| WifiError::new(ErrorKind::Config, e.to_string()))?;
        tokio::spawn(conn);

        let mut ifaces = HashMap::new();
        let iface_tx_by_if_index: Arc<RwLock<HashMap<u32, WifiEventSender>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (resume_tx, resume_rx) = tokio::sync::watch::channel(0u64);
        for config in configs {
            let (event_tx, event_rx) = futures_channel::mpsc::unbounded();
            let nl = ShuliNl80211Connection::from_handle(
                handle.clone(),
                &config.iface_name,
            )
            .await?;
            let iface = WifiIface::init(
                nl,
                event_rx,
                event_tx.clone(),
                resume_rx.clone(),
                config,
            )
            .await?;
            iface_tx_by_if_index
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(iface.core.nl.if_index, event_tx);
            ifaces.insert(iface.core.config.iface_name.clone(), iface);
        }

        let (dispatcher_shutdown_tx, dispatcher_shutdown_rx) =
            tokio::sync::mpsc::unbounded_channel();
        let _dispatcher = run_event_dispatcher(
            event_receiver,
            Arc::clone(&iface_tx_by_if_index),
            dispatcher_shutdown_rx,
        );

        Ok(Self {
            ifaces,
            handle,
            iface_tx_by_if_index,
            dispatcher_shutdown_tx,
            resume_tx,
        })
    }

    /// Start managing one more wifi-phy on the running client.
    ///
    /// The nl80211 socket and the multicast event subscription are
    /// shared with the interfaces already managed, so adding an
    /// interface never disturbs their live connections: no reconnect,
    /// no rescan and no event flood. The new interface is driven by the
    /// same [`WifiClient::run`] call as the others.
    ///
    /// Fails with [`ErrorKind::InvalidConfig`] when the interface is
    /// already managed, and with [`ErrorKind::InterfaceNotFound`] when
    /// the kernel interface does not exist.
    pub async fn add_iface(
        &mut self,
        config: WifiConfig,
    ) -> Result<(), WifiError> {
        if self.ifaces.contains_key(&config.iface_name) {
            return Err(WifiError::new(
                ErrorKind::InvalidConfig,
                format!(
                    "WifiClient::add_iface(): interface {} is already managed",
                    config.iface_name
                ),
            ));
        }
        let (event_tx, event_rx) = futures_channel::mpsc::unbounded();
        let nl = ShuliNl80211Connection::from_handle(
            self.handle.clone(),
            &config.iface_name,
        )
        .await?;
        let if_index = nl.if_index;
        // Register the event route before the interface initializes so
        // the events arriving during setup are not dropped.
        self.iface_tx_by_if_index
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(if_index, event_tx.clone());
        let iface_name = config.iface_name.clone();
        match WifiIface::init(
            nl,
            event_rx,
            event_tx,
            self.resume_tx.subscribe(),
            config,
        )
        .await
        {
            Ok(iface) => {
                self.ifaces.insert(iface_name, iface);
                Ok(())
            }
            Err(e) => {
                self.iface_tx_by_if_index
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&if_index);
                Err(e)
            }
        }
    }

    /// Stop managing one interface and cleanly disconnect it.
    ///
    /// Only the named interface is affected: the other interfaces keep
    /// their live connection and the shared event dispatcher keeps
    /// running. Fails with [`ErrorKind::InterfaceNotFound`] when the
    /// interface is not managed by this client.
    pub async fn remove_iface(
        &mut self,
        iface_name: &str,
    ) -> Result<(), WifiError> {
        let mut iface = self.ifaces.remove(iface_name).ok_or_else(|| {
            WifiError::new(
                ErrorKind::InterfaceNotFound,
                format!("wifi interface {iface_name} not found"),
            )
        })?;
        self.iface_tx_by_if_index
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&iface.core.nl.if_index);
        iface.shutdown().await;
        Ok(())
    }

    /// Notify every managed interface that the host resumed from
    /// suspend.
    ///
    /// The notification is a generation bump on an internal watch
    /// channel: it never blocks and does not touch the connection state
    /// itself. The next drive cycle re-checks the kernel association
    /// and cancels any retry backoff when the link is gone.
    pub fn notify_resume(&self) {
        self.resume_tx
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Drive every managed interface until one of them reports a state
    /// change or an interface error, then return that result.
    pub async fn run(&mut self) -> Result<WifiIfaceState, WifiError> {
        if self.ifaces.is_empty() {
            return Err(WifiError::new(
                ErrorKind::Config,
                "WifiClient has no interfaces",
            ));
        }
        type IfaceRunFuture<'a> = std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<WifiIfaceState, WifiError>,
                    > + Send
                    + 'a,
            >,
        >;
        let mut futures: Vec<IfaceRunFuture<'_>> = Vec::new();
        for (iface_name, iface) in &mut self.ifaces {
            let iface_name = iface_name.clone();
            futures.push(Box::pin(async move {
                match iface.run().await {
                    Ok(state) => {
                        if let Some(e) = iface.last_error.take() {
                            return Err(e.with_iface_name(iface_name));
                        }
                        Ok(WifiIfaceState { iface_name, state })
                    }
                    Err(e) => {
                        iface.last_error = None;
                        Err(e.with_iface_name(iface_name))
                    }
                }
            }));
        }
        let (result, _index, _remaining) =
            futures_util::future::select_all(futures).await;
        result
    }

    pub fn current_ssid(&self, iface_name: &str) -> Option<&str> {
        self.ifaces
            .get(iface_name)
            .map(|iface| iface.current_ssid())
    }

    pub fn current_bssid(&self, iface_name: &str) -> Option<[u8; ETH_ALEN]> {
        self.ifaces
            .get(iface_name)
            .map(|iface| iface.current_bssid())
    }

    /// Metadata for the BSS currently selected by `iface_name`.
    pub fn current_bss_info(&self, iface_name: &str) -> Option<&BssInfo> {
        self.ifaces
            .get(iface_name)
            .map(|iface| &iface.link.bss_info)
    }

    /// Query the kernel station entry for the negotiated beacon interval
    /// and DTIM period.
    pub async fn station_bss_parameters(
        &self,
        iface_name: &str,
    ) -> Result<Option<StationBssParameters>, WifiError> {
        let iface = self.ifaces.get(iface_name).ok_or_else(|| {
            WifiError::new(
                ErrorKind::InterfaceNotFound,
                format!("wifi interface {iface_name} not found"),
            )
        })?;
        let mut dump = self
            .handle
            .station()
            .dump(iface.core.nl.if_index)
            .execute()
            .await;
        while let Some(message) = dump.try_next().await? {
            if let Some(params) =
                station_bss_parameters_from_message(&message.payload)
            {
                return Ok(Some(params));
            }
        }
        Ok(None)
    }

    /// Export hints for the BSS the interface is currently working
    /// toward (or connected to), so the caller can feed them back into
    /// a future [`NetworkConfig`] to enable the scan-free path.
    ///
    /// The current BSS is also emitted as the single `known_bss` entry,
    /// so the caller can accumulate a known-BSS list across connections
    /// and the hinted quick scan prefers it over a non-hinted BSS of
    /// the same SSID.
    ///
    /// Returns `None` when no BSS has been selected yet.
    pub fn export_hints(&self, iface_name: &str) -> Option<NetworkConfigHints> {
        let iface = self.ifaces.get(iface_name)?;
        let bss = &iface.link.bss_info;
        if bss.bssid == [0; ETH_ALEN] || bss.freq_mhz == 0 {
            return None;
        }
        Some(NetworkConfigHints {
            frequencies_mhz: vec![bss.freq_mhz],
            known_bss: vec![KnownBss::new(bss.bssid, bss.freq_mhz)],
            bssid: Some(bss.bssid),
            frequency_mhz: Some(bss.freq_mhz),
            security: Some(bss.security),
            ap_rsne: Some(bss.ap_rsne.clone()),
            ap_rsnxe: Some(bss.ap_rsnxe.clone()),
            group_mgmt_cipher: Some(bss.group_mgmt_cipher),
            mdid: bss.mdie.map(|mdie| mdie.mdid),
            ft_capab: bss.mdie.map(|mdie| mdie.ft_capab),
            btm_support: Some(bss.btm_support),
            rm_neighbor_report: Some(bss.rm_neighbor_report),
        })
    }

    pub async fn update_networks(
        &mut self,
        iface_name: &str,
        networks: Vec<NetworkConfig>,
    ) -> Result<(), WifiError> {
        let iface = self.ifaces.get_mut(iface_name).ok_or_else(|| {
            WifiError::new(
                ErrorKind::InterfaceNotFound,
                format!("wifi interface {iface_name} not found"),
            )
        })?;
        iface.update_networks(networks).await
    }

    pub fn wowlan_supported(&self, iface_name: &str) -> bool {
        self.ifaces
            .get(iface_name)
            .map(WifiIface::wowlan_supported)
            .unwrap_or(false)
    }

    pub async fn arm_wowlan(
        &mut self,
        iface_name: &str,
    ) -> Result<bool, WifiError> {
        let iface = self.ifaces.get_mut(iface_name).ok_or_else(|| {
            WifiError::new(
                ErrorKind::InterfaceNotFound,
                format!("wifi interface {iface_name} not found"),
            )
        })?;
        iface.arm_wowlan().await
    }

    pub async fn disarm_wowlan_of(
        &mut self,
        iface_name: &str,
    ) -> Result<(), WifiError> {
        let iface = self.ifaces.get_mut(iface_name).ok_or_else(|| {
            WifiError::new(
                ErrorKind::InterfaceNotFound,
                format!("wifi interface {iface_name} not found"),
            )
        })?;
        iface.disarm_wowlan().await
    }

    /// Cleanly disconnect every managed interface and stop the event
    /// dispatcher. Call this before dropping the client.
    pub async fn shutdown(&mut self) {
        let _ = self.dispatcher_shutdown_tx.send(());
        self.iface_tx_by_if_index
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        for iface in self.ifaces.values_mut() {
            iface.shutdown().await;
        }
    }
}

impl Drop for WifiClient {
    fn drop(&mut self) {
        let _ = self.dispatcher_shutdown_tx.send(());
    }
}

fn run_event_dispatcher(
    mut event_receiver: UnboundedReceiver<(
        Nl80211EventMsg,
        netlink_sys::SocketAddr,
    )>,
    iface_tx_by_if_index: Arc<RwLock<HashMap<u32, WifiEventSender>>>,
    mut shutdown_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.recv() => break,
                event = event_receiver.next() => {
                    let Some((raw_msg, _addr)) = event else {
                        break;
                    };
                    let routes = iface_tx_by_if_index
                        .read()
                        .unwrap_or_else(PoisonError::into_inner);
                    let Some(if_index) = event_if_index(&raw_msg) else {
                        // A few events may lack IFINDEX; keep the old
                        // broadcast behaviour for those rare messages.
                        for tx in routes.values() {
                            if tx
                                .unbounded_send(WifiEvent::Kernel(
                                    raw_msg.clone(),
                                ))
                                .is_err()
                            {
                                log::debug!("wifi event queue closed");
                            }
                        }
                        continue;
                    };
                    if let Some(tx) = routes.get(&if_index)
                        && tx.unbounded_send(WifiEvent::Kernel(raw_msg)).is_err()
                    {
                        log::debug!(
                            "wifi event queue closed for if_index {if_index}"
                        );
                    }
                }
            }
        }
    })
}

fn event_if_index(msg: &Nl80211EventMsg) -> Option<u32> {
    if let NetlinkPayload::InnerMessage(raw_genlmsg) = &msg.payload
        && let Ok(genl_msg) = raw_genlmsg.parse_into_genlmsg::<Nl80211Message>()
    {
        return genl_msg.payload.attributes.iter().find_map(
            |attr| match attr {
                Nl80211Attr::IfIndex(if_index) => Some(*if_index),
                _ => None,
            },
        );
    }
    None
}

fn station_bss_parameters_from_message(
    message: &Nl80211Message,
) -> Option<StationBssParameters> {
    if message.cmd != Nl80211Command::NewStation {
        return None;
    }
    let mut beacon_interval = None;
    let mut dtim_period = None;
    for attr in &message.attributes {
        let Nl80211Attr::StationInfo(info) = attr else {
            continue;
        };
        for item in info {
            let Nl80211StationInfo::BssParam(params) = item else {
                continue;
            };
            for param in params {
                match param {
                    Nl80211StationBssParam::BeaconInterval(value) => {
                        beacon_interval = Some(*value);
                    }
                    Nl80211StationBssParam::DtimPeriod(value) => {
                        dtim_period = Some(*value);
                    }
                    _ => {}
                }
            }
        }
    }
    beacon_interval
        .zip(dtim_period)
        .map(|(beacon_interval, dtim_period)| StationBssParameters {
            beacon_interval,
            dtim_period,
        })
}

#[cfg(test)]
mod tests {
    use wl_nl80211::{
        Nl80211Attr, Nl80211Command, Nl80211Message, Nl80211StationBssParam,
        Nl80211StationInfo,
    };

    use super::station_bss_parameters_from_message;
    use crate::client::StationBssParameters;

    #[test]
    fn station_dump_exposes_negotiated_beacon_timing() {
        let mut message = Nl80211Message {
            cmd: Nl80211Command::NewStation,
            attributes: vec![Nl80211Attr::StationInfo(vec![
                Nl80211StationInfo::BssParam(vec![
                    Nl80211StationBssParam::BeaconInterval(200),
                    Nl80211StationBssParam::DtimPeriod(3),
                ]),
            ])],
        };
        assert_eq!(
            station_bss_parameters_from_message(&message),
            Some(StationBssParameters {
                beacon_interval: 200,
                dtim_period: 3,
            })
        );

        message.cmd = Nl80211Command::GetStation;
        assert_eq!(station_bss_parameters_from_message(&message), None);
    }
}
