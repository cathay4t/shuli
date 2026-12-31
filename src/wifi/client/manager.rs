// SPDX-License-Identifier: Apache-2.0

//! Public WiFi manager and per-interface handles.
//!
//! The manager owns no per-interface state machine directly. Each
//! interface has an actor task that exclusively owns its [`WifiIface`].
//! Callers observe coalesced snapshots through a `watch` channel and
//! edge-triggered notifications through a subscription.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::TryStreamExt;
use tokio::{
    sync::{broadcast, mpsc, oneshot, watch},
    task::JoinHandle,
};
use wl_nl80211::{Nl80211Handle, Nl80211MulticastGroup};

use super::{
    AttemptGeneration, IfaceControl, WifiEventSender, WifiIface, WifiState,
    run_event_dispatcher, station_bss_parameters_from_message,
};
use crate::{
    ETH_ALEN, ShuliNl80211Connection, WifiBssInfo, WifiConfig, WifiError,
    WifiErrorKind, WifiKnownBss, WifiNetworkConfig, WifiNetworkConfigHints,
    WifiScanResult, WifiSecurityType, WifiStationBssParameters,
    scan::{get_scan_result, scan_standalone},
};

const EVENT_CHANNEL_CAPACITY: usize = 256;
const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Stable identity of one registered interface.
///
/// This is intentionally not the kernel interface name: names can be
/// removed and reused. An old handle referring to a removed interface
/// therefore cannot accidentally operate on a replacement interface with
/// the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WifiInterfaceId(u64);

impl WifiInterfaceId {
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for WifiInterfaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Coarse, public connection state. Internal protocol phases remain
/// private so they can evolve without breaking API consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WifiLinkStatus {
    Disconnected,
    /// Scanning or periodically probing for configured SSIDs. No BSS has
    /// been selected for association yet.
    Scanning,
    Connecting,
    Connected,
    Roaming,
    Disconnecting,
    Retrying,
    Unavailable,
}

/// The currently selected network/BSS.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WifiLinkInfo {
    pub ssid: String,
    pub bssid: [u8; ETH_ALEN],
    pub frequency_mhz: u32,
    pub signal_dbm: i32,
    pub security: WifiSecurityType,
}

/// An immutable snapshot of one interface.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct WifiInterfaceState {
    pub id: WifiInterfaceId,
    pub name: Arc<str>,
    pub if_index: u32,
    pub link: WifiLinkStatus,
    pub scanning: bool,
    pub current_link: Option<WifiLinkInfo>,
    /// Full metadata for the selected BSS, used by hint exporters and
    /// diagnostic callers.
    pub current_bss: Option<WifiBssInfo>,
    pub last_error: Option<WifiError>,
    pub wowlan_supported: bool,
    pub config_revision: u64,
    /// Monotonic snapshot revision. State only moves forward.
    pub revision: u64,
}

/// One edge-triggered notification delivered by [`WifiSubscription`].
///
/// State notifications are advisory. The `WifiInterfaceState` carried by an
/// event is the same snapshot published to the interface's `watch`
/// channel, so observers that lag can always recover from current state.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum WifiSubscriptionEvent {
    InterfaceAdded {
        state: Arc<WifiInterfaceState>,
    },
    StateChanged {
        state: Arc<WifiInterfaceState>,
    },
    InterfaceError {
        interface: WifiInterfaceId,
        error: WifiError,
    },
    InterfaceRemoved {
        interface: WifiInterfaceId,
    },
    ClientShutdown,
}

/// Returned when a slow subscription missed notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiEventLag {
    pub skipped: u64,
}

impl fmt::Display for WifiEventLag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "WiFi event subscriber missed {} notification(s)",
            self.skipped
        )
    }
}

impl std::error::Error for WifiEventLag {}

/// A race-free event observer.
///
/// `initial` captures the state after the event receiver is registered,
/// so no interface can appear or change between subscribing and reading
/// the baseline. Duplicate snapshots are possible and are identified by
/// each state's `revision`.
pub struct WifiSubscription {
    initial: Vec<Arc<WifiInterfaceState>>,
    events: broadcast::Receiver<Arc<WifiSubscriptionEvent>>,
    closed: bool,
}

impl WifiSubscription {
    pub fn initial(&self) -> &[Arc<WifiInterfaceState>] {
        &self.initial
    }

    /// Receive the next notification.
    ///
    /// On `WifiEventLag`, callers should reconcile from
    /// [`WifiInterface::state`] or a fresh subscription baseline.
    pub async fn recv(
        &mut self,
    ) -> Option<Result<Arc<WifiSubscriptionEvent>, WifiEventLag>> {
        if self.closed {
            return None;
        }
        match self.events.recv().await {
            Ok(event) => {
                if matches!(
                    event.as_ref(),
                    WifiSubscriptionEvent::ClientShutdown
                ) {
                    self.closed = true;
                }
                Some(Ok(event))
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                Some(Err(WifiEventLag { skipped }))
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }
}

/// A standalone scan whose operation is independent of the waiter.
///
/// Dropping this handle stops waiting for the result but does not cancel
/// the scan work already spawned by the manager.
pub struct WifiScanOperation {
    result: oneshot::Receiver<Result<Vec<WifiScanResult>, WifiError>>,
}

impl WifiScanOperation {
    pub async fn wait(self) -> Result<Vec<WifiScanResult>, WifiError> {
        self.result.await.map_err(|_| {
            WifiError::new(
                WifiErrorKind::ScanFailed,
                "WiFi scan worker stopped without returning a result",
            )
        })?
    }
}

/// Cloneable handle for a set of WiFi interfaces in one network
/// namespace.
#[derive(Clone)]
pub struct WifiClient {
    service: Arc<WifiService>,
}

/// Cloneable handle for one WiFi interface.
#[derive(Clone)]
pub struct WifiInterface {
    service: Arc<WifiService>,
    id: WifiInterfaceId,
    name: Arc<str>,
    if_index: u32,
    event_tx: WifiEventSender,
    state_rx: watch::Receiver<Arc<WifiInterfaceState>>,
    active: Arc<AtomicBool>,
    next_config_revision: Arc<AtomicU64>,
    config_lock: Arc<tokio::sync::Mutex<()>>,
}

struct WifiService {
    handle: Nl80211Handle,
    connection_task: Mutex<Option<JoinHandle<()>>>,
    iface_tx_by_if_index: Arc<RwLock<HashMap<u32, WifiEventSender>>>,
    dispatcher_shutdown_tx: mpsc::UnboundedSender<()>,
    resume_tx: watch::Sender<u64>,
    registration: Mutex<Registration>,
    next_id: AtomicU64,
    events_tx: broadcast::Sender<Arc<WifiSubscriptionEvent>>,
    shutting_down: AtomicBool,
    shutdown_done_tx: watch::Sender<bool>,
}

#[derive(Default)]
struct Registration {
    workers: HashMap<WifiInterfaceId, WorkerRecord>,
    reserved_names: HashSet<String>,
}

struct WorkerRecord {
    name: Arc<str>,
    if_index: u32,
    event_tx: WifiEventSender,
    state_rx: watch::Receiver<Arc<WifiInterfaceState>>,
    state_tx: watch::Sender<Arc<WifiInterfaceState>>,
    active: Arc<AtomicBool>,
    next_config_revision: Arc<AtomicU64>,
    config_lock: Arc<tokio::sync::Mutex<()>>,
    join: Option<JoinHandle<()>>,
}

struct AddInterfaceGuard {
    service: Arc<WifiService>,
    name: String,
    if_index: Option<u32>,
    committed: bool,
}

impl Drop for AddInterfaceGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some(if_index) = self.if_index {
            self.service
                .iface_tx_by_if_index
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&if_index);
        }
        self.service
            .registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reserved_names
            .remove(&self.name);
    }
}
impl WifiClient {
    /// Create an empty manager. Interfaces can be added as they appear.
    pub async fn new() -> Result<Self, WifiError> {
        let (conn, handle, event_receiver) =
            wl_nl80211::new_multicast_connection(&[
                Nl80211MulticastGroup::Scan,
                Nl80211MulticastGroup::Mlme,
                Nl80211MulticastGroup::Config,
            ])
            .await
            .map_err(|e| {
                WifiError::new(WifiErrorKind::Config, e.to_string())
            })?;
        let connection_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let iface_tx_by_if_index =
            Arc::new(RwLock::new(HashMap::<u32, WifiEventSender>::new()));
        let (dispatcher_shutdown_tx, dispatcher_shutdown_rx) =
            mpsc::unbounded_channel();
        run_event_dispatcher(
            event_receiver,
            Arc::clone(&iface_tx_by_if_index),
            dispatcher_shutdown_rx,
        );
        let (resume_tx, _) = watch::channel(0u64);
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (shutdown_done_tx, _) = watch::channel(false);

        Ok(Self {
            service: Arc::new(WifiService {
                handle,
                connection_task: Mutex::new(Some(connection_task)),
                iface_tx_by_if_index,
                dispatcher_shutdown_tx,
                resume_tx,
                registration: Mutex::new(Registration::default()),
                next_id: AtomicU64::new(1),
                events_tx,
                shutting_down: AtomicBool::new(false),
                shutdown_done_tx,
            }),
        })
    }

    /// Convenience constructor for an initial set of interfaces.
    ///
    /// Interface creation is transactional: if any interface fails to
    /// initialize, every worker created by this call is shut down.
    pub async fn start(configs: Vec<WifiConfig>) -> Result<Self, WifiError> {
        let client = Self::new().await?;
        for config in configs {
            if let Err(error) = client.add_interface(config).await {
                client.shutdown().await;
                return Err(error);
            }
        }
        Ok(client)
    }

    /// Register and start one interface.
    pub async fn add_interface(
        &self,
        config: WifiConfig,
    ) -> Result<WifiInterface, WifiError> {
        if self.service.shutting_down.load(Ordering::Acquire) {
            return Err(WifiError::new(
                WifiErrorKind::Config,
                "WiFi client is shutting down",
            ));
        }

        let name = config.iface_name.clone();
        {
            let mut registration = self
                .service
                .registration
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if registration
                .workers
                .values()
                .any(|worker| worker.name.as_ref() == name)
                || registration.reserved_names.contains(&name)
            {
                return Err(WifiError::new(
                    WifiErrorKind::InvalidConfig,
                    format!("wifi interface {name} is already managed"),
                ));
            }
            registration.reserved_names.insert(name.clone());
        }
        let mut cleanup = AddInterfaceGuard {
            service: Arc::clone(&self.service),
            name: name.clone(),
            if_index: None,
            committed: false,
        };

        let (event_tx, event_rx) = futures_channel::mpsc::unbounded();
        let event_tx =
            WifiEventSender::new(event_tx, AttemptGeneration::default());
        let nl = match ShuliNl80211Connection::from_handle(
            self.service.handle.clone(),
            &name,
        )
        .await
        {
            Ok(nl) => nl,
            Err(error) => return Err(error),
        };
        let if_index = nl.if_index;
        cleanup.if_index = Some(if_index);
        self.service
            .iface_tx_by_if_index
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(if_index, event_tx.clone());

        let iface = match WifiIface::init(
            nl,
            event_rx,
            event_tx.clone(),
            self.service.resume_tx.subscribe(),
            config,
        )
        .await
        {
            Ok(iface) => iface,
            Err(error) => return Err(error),
        };

        if self.service.shutting_down.load(Ordering::Acquire) {
            let mut iface = iface;
            iface.shutdown().await;
            return Err(WifiError::new(
                WifiErrorKind::Config,
                "WiFi client is shutting down",
            ));
        }

        let id = WifiInterfaceId(
            self.service.next_id.fetch_add(1, Ordering::Relaxed),
        );
        let name: Arc<str> = Arc::from(name);
        let wowlan_supported = iface.wowlan_supported();
        let initial = Arc::new(build_state(
            &iface,
            id,
            Arc::clone(&name),
            0,
            None,
            wowlan_supported,
        ));
        let (state_tx, state_rx) = watch::channel(Arc::clone(&initial));
        let active = Arc::new(AtomicBool::new(true));
        let next_config_revision = Arc::new(AtomicU64::new(0));
        let config_lock = Arc::new(tokio::sync::Mutex::new(()));
        let events_tx = self.service.events_tx.clone();
        let worker_name = Arc::clone(&name);
        let worker_state_tx = state_tx.clone();
        let join = tokio::spawn(async move {
            run_interface_worker(
                iface,
                id,
                worker_name,
                wowlan_supported,
                worker_state_tx,
                events_tx,
            )
            .await;
        });

        let interface = WifiInterface {
            service: Arc::clone(&self.service),
            id,
            name: Arc::clone(&name),
            if_index,
            event_tx,
            state_rx,
            active: Arc::clone(&active),
            next_config_revision,
            config_lock,
        };
        let worker = WorkerRecord {
            name: Arc::clone(&interface.name),
            if_index,
            event_tx: interface.event_tx.clone(),
            state_rx: interface.state_rx.clone(),
            state_tx: state_tx.clone(),
            active,
            next_config_revision: Arc::clone(&interface.next_config_revision),
            config_lock: Arc::clone(&interface.config_lock),
            join: Some(join),
        };
        {
            let mut registration = self
                .service
                .registration
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            registration.reserved_names.remove(name.as_ref());
            registration.workers.insert(id, worker);
        }
        cleanup.committed = true;
        self.send_event(WifiSubscriptionEvent::InterfaceAdded {
            state: Arc::clone(&initial),
        });
        Ok(interface)
    }

    pub fn interface(&self, name: &str) -> Option<WifiInterface> {
        let id = {
            let registration = self
                .service
                .registration
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            registration
                .workers
                .iter()
                .find(|(_, worker)| worker.name.as_ref() == name)
                .map(|(&id, _)| id)
        }?;
        self.interface_by_id(id)
    }

    pub fn interfaces(&self) -> Vec<WifiInterface> {
        let mut ids = {
            let registration = self
                .service
                .registration
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            registration.workers.keys().copied().collect::<Vec<_>>()
        };
        ids.sort_unstable();
        ids.into_iter()
            .filter_map(|id| self.interface_by_id(id))
            .collect()
    }

    /// Notify every managed interface that the host resumed from suspend.
    ///
    /// Suspend/resume is a platform event, not an nl80211 event: the
    /// kernel does not guarantee a netlink notification on resume, and
    /// drivers differ in whether they report the link loss. A consumer
    /// must therefore call this method from its platform resume source
    /// (for example systemd-logind's `PrepareForSleep` signal, or a
    /// `TFD_TIMER_CANCEL_ON_SET` wakeup followed by a
    /// `CLOCK_BOOTTIME`/`CLOCK_MONOTONIC` delta check). The interface
    /// workers then re-check the kernel association: a preserved
    /// association gets a full best-BSS scan, while a lost association
    /// cancels any retry backoff and reconnects.
    pub fn notify_resume(&self) {
        self.service
            .resume_tx
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    pub fn subscribe(&self) -> WifiSubscription {
        // Subscribe before reading snapshots. A change between these two
        // operations is then present both in `initial` and in the event
        // queue (a duplicate, never a missed transition).
        let events = self.service.events_tx.subscribe();
        let registration = self
            .service
            .registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut initial: Vec<_> = registration
            .workers
            .values()
            .map(|worker| worker.state_rx.borrow().clone())
            .collect();
        initial.sort_by_key(|state| state.id);
        WifiSubscription {
            initial,
            events,
            closed: *self.service.shutdown_done_tx.borrow(),
        }
    }

    pub async fn remove_interface(
        &self,
        interface: WifiInterfaceId,
    ) -> Result<(), WifiError> {
        let worker = {
            let mut registration = self
                .service
                .registration
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            registration.workers.remove(&interface).inspect(|worker| {
                registration.reserved_names.insert(worker.name.to_string());
            })
        }
        .ok_or_else(|| {
            WifiError::new(
                WifiErrorKind::InterfaceNotFound,
                format!("wifi interface {interface} is not managed"),
            )
        })?;

        self.service
            .iface_tx_by_if_index
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&worker.if_index);
        worker.active.store(false, Ordering::Release);
        let (done_tx, done_rx) = oneshot::channel();
        let service = Arc::clone(&self.service);
        let name = worker.name.to_string();
        tokio::spawn(async move {
            shutdown_worker(worker).await;
            service
                .registration
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .reserved_names
                .remove(&name);
            let _ = service.events_tx.send(Arc::new(
                WifiSubscriptionEvent::InterfaceRemoved { interface },
            ));
            let _ = done_tx.send(());
        });
        done_rx.await.map_err(|_| {
            WifiError::new(
                WifiErrorKind::Config,
                format!(
                    "WiFi interface {interface} removal task stopped \
                     unexpectedly"
                ),
            )
        })
    }

    /// Stop every interface and the shared nl80211 dispatcher.
    ///
    /// This is idempotent. Existing interface handles become inert and
    /// return an error from commands that outlive the call. Shutdown runs
    /// in its own task, so cancelling one waiter does not interrupt the
    /// shutdown, and later callers wait for the same completion.
    pub async fn shutdown(&self) {
        if !self.service.shutting_down.swap(true, Ordering::AcqRel) {
            let service = Arc::clone(&self.service);
            tokio::spawn(async move {
                perform_shutdown(&service).await;
                service.shutdown_done_tx.send_replace(true);
            });
        }

        let mut done = self.service.shutdown_done_tx.subscribe();
        if *done.borrow() {
            return;
        }
        while !*done.borrow_and_update() {
            if done.changed().await.is_err() {
                break;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn nl80211_connection_stopped(&self) -> bool {
        self.service
            .connection_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    /// Dump the kernel's current scan cache for an interface.
    pub async fn get_scan_result(
        iface_name: &str,
    ) -> Result<Vec<WifiScanResult>, WifiError> {
        get_scan_result(iface_name).await
    }

    /// Trigger a standalone scan and return when results are available.
    pub async fn scan(
        iface_name: &str,
        hidden_ssids: Vec<String>,
    ) -> Result<Vec<WifiScanResult>, WifiError> {
        scan_standalone(iface_name, hidden_ssids).await
    }

    pub fn interface_by_id(
        &self,
        id: WifiInterfaceId,
    ) -> Option<WifiInterface> {
        let registration = self
            .service
            .registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let worker = registration.workers.get(&id)?;
        Some(WifiInterface {
            service: Arc::clone(&self.service),
            id,
            name: Arc::clone(&worker.name),
            if_index: worker.if_index,
            event_tx: worker.event_tx.clone(),
            state_rx: worker.state_rx.clone(),
            active: Arc::clone(&worker.active),
            next_config_revision: Arc::clone(&worker.next_config_revision),
            config_lock: Arc::clone(&worker.config_lock),
        })
    }

    fn send_event(&self, event: WifiSubscriptionEvent) {
        let _ = self.service.events_tx.send(Arc::new(event));
    }
}
impl Drop for WifiService {
    fn drop(&mut self) {
        if let Some(task) = self
            .connection_task
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
        let _ = self.dispatcher_shutdown_tx.send(());
        self.iface_tx_by_if_index
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let workers = {
            let mut registration = self
                .registration
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut registration.workers)
        };
        for (_, mut worker) in workers {
            worker.active.store(false, Ordering::Release);
            let (reply, _) = oneshot::channel();
            let _ = worker.event_tx.control(IfaceControl::Shutdown { reply });
            if let Some(join) = worker.join.take() {
                join.abort();
            }
        }
    }
}
async fn perform_shutdown(service: &WifiService) {
    let workers = {
        let mut registration = service
            .registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        registration.reserved_names.clear();
        std::mem::take(&mut registration.workers)
    };
    service
        .iface_tx_by_if_index
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();

    let mut shutdowns = Vec::with_capacity(workers.len());
    for (id, worker) in workers {
        worker.active.store(false, Ordering::Release);
        shutdowns.push(async move {
            shutdown_worker(worker).await;
            id
        });
    }
    for id in futures_util::future::join_all(shutdowns).await {
        let _ = service.events_tx.send(Arc::new(
            WifiSubscriptionEvent::InterfaceRemoved { interface: id },
        ));
    }

    // The worker shutdown above disconnects every interface, which makes
    // cfg80211 emit DEL_STATION / DEAUTHENTICATE / DISCONNECT multicast
    // events. Keep the event dispatcher and its receiver alive until those
    // events have been drained. Then stop the connection before dropping
    // the receiver: netlink-proto otherwise keeps the multicast socket
    // subscribed without an event consumer and logs every remaining event
    // as unsolicited.
    let connection_task = service
        .connection_task
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(task) = connection_task {
        task.abort();
        let _ = task.await;
    }
    let _ = service.dispatcher_shutdown_tx.send(());

    let _ = service
        .events_tx
        .send(Arc::new(WifiSubscriptionEvent::ClientShutdown));
}
impl WifiInterface {
    /// Return the manager that owns this interface.
    pub fn client(&self) -> WifiClient {
        WifiClient {
            service: Arc::clone(&self.service),
        }
    }

    /// Stop and unregister this interface without affecting siblings.
    pub async fn remove(self) -> Result<(), WifiError> {
        self.client().remove_interface(self.id).await
    }

    pub fn id(&self) -> WifiInterfaceId {
        self.id
    }

    pub fn name(&self) -> Arc<str> {
        Arc::clone(&self.name)
    }

    pub fn if_index(&self) -> u32 {
        self.if_index
    }

    /// Subscribe to the latest authoritative state of this interface.
    ///
    /// The receiver starts with the current snapshot. In an update loop,
    /// read it with `borrow_and_update()` before awaiting `changed()`.
    pub fn state(&self) -> watch::Receiver<Arc<WifiInterfaceState>> {
        self.state_rx.clone()
    }

    pub fn current_state(&self) -> Arc<WifiInterfaceState> {
        self.state_rx.borrow().clone()
    }

    pub fn current_link(&self) -> Option<WifiLinkInfo> {
        self.current_state().current_link.clone()
    }

    pub fn current_ssid(&self) -> Option<String> {
        self.current_link().map(|link| link.ssid)
    }

    pub fn current_bssid(&self) -> Option<[u8; ETH_ALEN]> {
        self.current_link().map(|link| link.bssid)
    }

    pub fn current_bss_info(&self) -> Option<WifiBssInfo> {
        self.current_state().current_bss.clone()
    }

    pub fn wowlan_supported(&self) -> bool {
        self.current_state().wowlan_supported
    }

    /// Replace the desired network list atomically.
    ///
    /// Once the control event has been queued, dropping this future does
    /// not cancel the update. The returned revision is the revision
    /// represented by the next published state snapshot.
    pub async fn set_networks(
        &self,
        networks: Vec<WifiNetworkConfig>,
    ) -> Result<u64, WifiError> {
        self.ensure_active()?;
        let _guard = self.config_lock.lock().await;
        let revision =
            self.next_config_revision.fetch_add(1, Ordering::Relaxed) + 1;
        let (reply, result) = oneshot::channel();
        if !self.event_tx.control(IfaceControl::UpdateNetworks {
            networks,
            revision,
            reply,
        }) {
            return Err(interface_gone(&self.name));
        }
        log::debug!(
            "waiting for network update on {} revision {}",
            self.name,
            revision
        );
        result.await.map_err(|_| interface_gone(&self.name))??;
        log::debug!(
            "network update acknowledged on {} revision {}",
            self.name,
            revision
        );
        Ok(revision)
    }

    pub async fn arm_wowlan(&self) -> Result<bool, WifiError> {
        self.ensure_active()?;
        let (reply, result) = oneshot::channel();
        if !self.event_tx.control(IfaceControl::ArmWowlan { reply }) {
            return Err(interface_gone(&self.name));
        }
        result.await.map_err(|_| interface_gone(&self.name))?
    }

    pub async fn disarm_wowlan(&self) -> Result<(), WifiError> {
        self.ensure_active()?;
        let (reply, result) = oneshot::channel();
        if !self.event_tx.control(IfaceControl::DisarmWowlan { reply }) {
            return Err(interface_gone(&self.name));
        }
        result.await.map_err(|_| interface_gone(&self.name))?
    }

    /// Query the kernel station entry for beacon timing parameters.
    pub async fn station_bss_parameters(
        &self,
    ) -> Result<Option<WifiStationBssParameters>, WifiError> {
        self.ensure_active()?;
        let mut dump = self
            .service
            .handle
            .station()
            .dump(self.if_index)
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

    pub fn export_hints(&self) -> Option<WifiNetworkConfigHints> {
        let bss = self.current_bss_info()?;
        if bss.bssid == [0; ETH_ALEN] || bss.freq_mhz == 0 {
            return None;
        }
        Some(WifiNetworkConfigHints {
            frequencies_mhz: vec![bss.freq_mhz],
            known_bss: vec![WifiKnownBss::new(bss.bssid, bss.freq_mhz)],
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

    /// Start a scan operation. The scan continues if its waiter is
    /// dropped; only the result delivery is cancelled.
    pub fn scan(
        &self,
        hidden_ssids: Vec<String>,
    ) -> Result<WifiScanOperation, WifiError> {
        self.ensure_active()?;
        let iface_name = self.name.to_string();
        let (sender, result) = oneshot::channel();
        tokio::spawn(async move {
            let _ =
                sender.send(scan_standalone(&iface_name, hidden_ssids).await);
        });
        Ok(WifiScanOperation { result })
    }

    fn ensure_active(&self) -> Result<(), WifiError> {
        if self.service.shutting_down.load(Ordering::Acquire)
            || !self.active.load(Ordering::Acquire)
        {
            Err(interface_gone(&self.name))
        } else {
            Ok(())
        }
    }
}
async fn run_interface_worker(
    mut iface: WifiIface,
    id: WifiInterfaceId,
    name: Arc<str>,
    wowlan_supported: bool,
    state_tx: watch::Sender<Arc<WifiInterfaceState>>,
    events_tx: broadcast::Sender<Arc<WifiSubscriptionEvent>>,
) {
    let mut revision = 0u64;
    let mut last_error = None;
    loop {
        let result = iface.run().await;
        // Shutdown is a control request, not a protocol transition. The
        // interface state still describes the link that was just torn down,
        // so publishing it here would emit a stale `Connected` event after
        // the deauthentication. `shutdown_worker` marks the final
        // `Unavailable` snapshot once the worker exits.
        if iface.shutdown_requested {
            break;
        }
        if let Err(error) = &result {
            log::warn!("WIFI interface {name} worker error: {error}");
        }
        let mut new_error = match result {
            Ok(_) => iface.last_error.take(),
            Err(error) => Some(error),
        };
        if let Some(error) = new_error.as_mut()
            && error.iface_name.is_none()
        {
            error.iface_name = Some(name.to_string());
        }
        if matches!(
            iface.state,
            WifiState::Init
                | WifiState::Scanning
                | WifiState::SchedScanWait
                | WifiState::Authenticating
                | WifiState::ConnectedWithoutOffloadRekey
                | WifiState::ConnectedWithOffloadRekey
        ) {
            last_error = None;
        } else if new_error.is_some() {
            last_error = new_error.clone();
        }

        revision = revision.wrapping_add(1);
        let state = Arc::new(build_state(
            &iface,
            id,
            Arc::clone(&name),
            revision,
            last_error.clone(),
            wowlan_supported,
        ));
        log::debug!(
            "publishing {} state revision {}: {:?}",
            name,
            revision,
            state.link
        );
        let _ = state_tx.send(Arc::clone(&state));
        let _ = events_tx.send(Arc::new(WifiSubscriptionEvent::StateChanged {
            state: Arc::clone(&state),
        }));
        if let Some(error) = new_error {
            let _ = events_tx.send(Arc::new(
                WifiSubscriptionEvent::InterfaceError {
                    interface: id,
                    error,
                },
            ));
        }
    }
}
fn link_status_for_state(state: WifiState) -> WifiLinkStatus {
    match state {
        WifiState::Init => WifiLinkStatus::Disconnected,
        WifiState::Scanning | WifiState::SchedScanWait => {
            WifiLinkStatus::Scanning
        }
        WifiState::Authenticating => WifiLinkStatus::Connecting,
        WifiState::ConnectedWithoutOffloadRekey
        | WifiState::ConnectedWithOffloadRekey => WifiLinkStatus::Connected,
        WifiState::Failed | WifiState::FailedAuthentication => {
            WifiLinkStatus::Retrying
        }
    }
}

fn build_state(
    iface: &WifiIface,
    id: WifiInterfaceId,
    name: Arc<str>,
    revision: u64,
    last_error: Option<WifiError>,
    wowlan_supported: bool,
) -> WifiInterfaceState {
    let scanning =
        matches!(iface.state, WifiState::Scanning | WifiState::SchedScanWait);
    let link = link_status_for_state(iface.state);
    let bss = &iface.link.bss_info;
    let has_bss = bss.bssid != [0; ETH_ALEN] && bss.freq_mhz != 0;
    let current_link = has_bss.then(|| WifiLinkInfo {
        ssid: iface.link.network.ssid.clone(),
        bssid: bss.bssid,
        frequency_mhz: bss.freq_mhz,
        signal_dbm: bss.signal_dbm,
        security: bss.security,
    });
    WifiInterfaceState {
        id,
        name,
        if_index: iface.core.nl.if_index,
        link,
        scanning,
        current_link,
        current_bss: has_bss.then(|| bss.clone()),
        last_error,
        wowlan_supported,
        config_revision: iface.config_revision,
        revision,
    }
}

async fn shutdown_worker(mut worker: WorkerRecord) {
    let (reply, result) = oneshot::channel();
    let sent = worker.event_tx.control(IfaceControl::Shutdown { reply });
    let Some(mut join) = worker.join.take() else {
        mark_interface_unavailable(&worker);
        return;
    };
    if !sent {
        join.abort();
        mark_interface_unavailable(&worker);
        return;
    }
    let completed = tokio::time::timeout(WORKER_SHUTDOWN_TIMEOUT, async {
        let _ = result.await;
        let _ = (&mut join).await;
    })
    .await
    .is_ok();
    if !completed {
        join.abort();
    }
    mark_interface_unavailable(&worker);
}

fn mark_interface_unavailable(worker: &WorkerRecord) {
    let current = worker.state_rx.borrow().clone();
    let mut unavailable = (*current).clone();
    unavailable.link = WifiLinkStatus::Unavailable;
    unavailable.scanning = false;
    unavailable.current_link = None;
    unavailable.current_bss = None;
    unavailable.revision = unavailable.revision.wrapping_add(1);
    let _ = worker.state_tx.send(Arc::new(unavailable));
}

fn interface_gone(name: &str) -> WifiError {
    WifiError::new(
        WifiErrorKind::InterfaceNotFound,
        format!("wifi interface {name} is no longer managed"),
    )
}

#[cfg(test)]
#[path = "../unit_tests/client_manager.rs"]
mod unit_tests;
