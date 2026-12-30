// SPDX-License-Identifier: Apache-2.0

//! Wired 802.1X supplicant: EAPOL over an Ethernet
//! NIC with a raw AF_PACKET socket.
//!
//! Unlike WiFi there is no association, no 4-way handshake and no key
//! installation: EAP runs directly on the wire (ethertype 0x888E) and
//! EAP-Success authorizes the port.  The EAP peer state machine and
//! EAP-TLS method are shared with the WiFi 802.1X path.

use std::{
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    time::{Duration, Instant},
};

use shuli_core::{
    EapAction, EapConfig, EapPacket, EapPeer, EapTlsConfig, EapolEapFrame,
    MSK_LEN,
};
use tokio::io::unix::AsyncFd;

use crate::{WiredError, WiredErrorKind};

/// PAE group address used for EAPOL on wired links (802.1X-2010).
pub(crate) const PAE_GROUP_ADDR: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x03];
pub(crate) const ETH_P_PAE: u16 = 0x888E;
/// EAPOL-Start (version 2, type 1, length 0).
const EAPOL_START: [u8; 4] = [0x02, 0x01, 0x00, 0x00];
const AUTH_EVENT_TIMEOUT_SECS: u64 = 15;
const EAP_RETRY_SECS: u64 = 2;
const EAP_MAX_RETRIES: u8 = 3;
const EAP_REAUTH_POLL_SECS: u64 = 1;

type EapPeerFactory = Box<dyn Fn() -> Result<EapPeer, WiredError> + Send>;

/// Effect of feeding one EAPOL frame into [`EapSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EapHandle {
    /// Nothing to send.
    None,
    /// Send this EAP-Response payload.
    Respond(Vec<u8>),
}

/// Effect of an EAP retransmission timer tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EapTick {
    /// No timer is due.
    None,
    /// Retransmit this EAPOL payload.
    Send(Vec<u8>),
    /// The retry budget is exhausted.
    Failed,
}

/// Connection state of a wired 802.1X port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EapState {
    /// Socket ready; EAPOL-Start not sent yet.
    Init,
    /// EAP exchange in progress.
    Authenticating,
    /// EAP-Success received; the port is authorized.
    Connected,
    /// EAP-Failure or timeout; retry with a fresh client.
    Failed,
}

/// The transport-independent wired EAP state machine.
pub(crate) struct EapSession {
    peer: EapPeer,
    peer_factory: EapPeerFactory,
    state: EapState,
    last_payload: Option<Vec<u8>>,
    last_tx_at: Option<Instant>,
    last_rx_at: Option<Instant>,
    retries: u8,
}

impl EapSession {
    pub(crate) fn new(
        identity: &str,
        config: &EapTlsConfig,
    ) -> Result<Self, WiredError> {
        let identity = identity.to_string();
        let config = config.clone();
        let factory: EapPeerFactory = Box::new(move || {
            let mut peer = EapPeer::new(identity.clone());
            peer.set_method(Box::new(config.new_method()?));
            Ok(peer)
        });
        Self::with_factory(factory)
    }

    pub(crate) fn with_factory(
        peer_factory: EapPeerFactory,
    ) -> Result<Self, WiredError> {
        let peer = peer_factory()?;
        Ok(Self {
            peer,
            peer_factory,
            state: EapState::Init,
            last_payload: None,
            last_tx_at: None,
            last_rx_at: None,
            retries: 0,
        })
    }

    pub(crate) fn state(&self) -> EapState {
        self.state
    }

    pub(crate) fn msk(&self) -> Option<[u8; MSK_LEN]> {
        self.peer.msk()
    }

    pub(crate) fn session_id(&self) -> Option<Vec<u8>> {
        self.peer.session_id()
    }

    fn reset_peer(&mut self) -> Result<(), WiredError> {
        self.peer = (self.peer_factory)()?;
        Ok(())
    }

    /// Begin a new authentication attempt and return the EAPOL-Start
    /// payload to send.
    pub(crate) fn start(&mut self, now: Instant) -> Vec<u8> {
        self.state = EapState::Authenticating;
        self.retries = 0;
        self.last_rx_at = None;
        let payload = EAPOL_START.to_vec();
        self.record_tx(payload.clone(), now);
        payload
    }

    /// Feed one received EAPOL payload into the EAP peer.
    pub(crate) fn handle_payload(
        &mut self,
        frame: &[u8],
        now: Instant,
    ) -> Result<EapHandle, WiredError> {
        let Some(eapol) = EapolEapFrame::parse(frame) else {
            log::debug!("ignoring non-EAP EAPOL frame ({} bytes)", frame.len());
            return Ok(EapHandle::None);
        };
        let Some(packet) = EapPacket::parse(&eapol.payload) else {
            log::warn!("unparseable EAP packet");
            return Ok(EapHandle::None);
        };

        // IEEE 802.1X-2020 permits the authenticator to initiate
        // reauthentication with a new EAP-Request while the port is
        // authorized. A completed EAP-TLS method cannot process a new
        // Start, so start from a fresh peer.
        if self.state == EapState::Connected
            && packet.code == shuli_core::CODE_REQUEST
        {
            log::info!("wired 802.1X reauthentication requested");
            self.reset_peer()?;
            self.state = EapState::Authenticating;
            self.retries = 0;
            self.last_rx_at = None;
        }

        let action = self.peer.handle_packet(&packet)?;
        self.last_rx_at = Some(now);
        self.retries = 0;
        match action {
            EapAction::Respond(response) => {
                self.state = EapState::Authenticating;
                self.last_tx_at = Some(now);
                self.last_payload = Some(EapolEapFrame::build(&response));
                Ok(EapHandle::Respond(response))
            }
            EapAction::Success => {
                if self.peer.msk().is_none() {
                    return Err(WiredError::new(
                        WiredErrorKind::HandshakeFailed,
                        "EAP-Success without an MSK",
                    ));
                }
                log::info!("wired 802.1X EAP-Success - port authorized");
                self.state = EapState::Connected;
                self.last_payload = None;
                self.last_tx_at = None;
                self.last_rx_at = None;
                Ok(EapHandle::None)
            }
            EapAction::Failure => {
                log::warn!("wired 802.1X EAP-Failure");
                self.state = EapState::Failed;
                self.last_payload = None;
                self.last_tx_at = None;
                Ok(EapHandle::None)
            }
            EapAction::Wait => Ok(EapHandle::None),
            _ => Ok(EapHandle::None),
        }
    }

    fn record_tx(&mut self, payload: Vec<u8>, now: Instant) {
        self.last_payload = Some(payload);
        self.last_tx_at = Some(now);
    }

    fn retry_reference(&self) -> Option<Instant> {
        match (self.last_rx_at, self.last_tx_at) {
            (Some(rx), Some(tx)) => Some(rx.max(tx)),
            (Some(time), None) | (None, Some(time)) => Some(time),
            (None, None) => None,
        }
    }

    /// Return how long remains before the next retransmission.
    pub(crate) fn retry_in(&self, now: Instant) -> Option<Duration> {
        if self.state != EapState::Authenticating {
            return None;
        }
        let reference = self.retry_reference()?;
        let deadline = reference + Duration::from_secs(EAP_RETRY_SECS);
        Some(deadline.saturating_duration_since(now))
    }

    /// Advance the retransmission timer.
    pub(crate) fn tick(&mut self, now: Instant) -> EapTick {
        if self.state != EapState::Authenticating {
            return EapTick::None;
        }
        let Some(reference) = self.retry_reference() else {
            self.state = EapState::Failed;
            return EapTick::Failed;
        };
        if now < reference + Duration::from_secs(EAP_RETRY_SECS) {
            return EapTick::None;
        }
        if self.retries >= EAP_MAX_RETRIES {
            log::warn!("wired 802.1X retransmission budget exhausted");
            self.state = EapState::Failed;
            return EapTick::Failed;
        }
        let Some(payload) = self.last_payload.clone() else {
            self.state = EapState::Failed;
            return EapTick::Failed;
        };
        self.retries += 1;
        self.last_tx_at = Some(now);
        EapTick::Send(payload)
    }

    /// The link went down. Keep the peer until link-up so a late frame
    /// cannot revive the old session.
    pub(crate) fn link_down(&mut self) {
        self.state = EapState::Failed;
        self.last_payload = None;
        self.last_tx_at = None;
        self.last_rx_at = None;
        self.retries = 0;
    }

    /// The link came back: build a fresh peer and restart authentication.
    pub(crate) fn link_up(&mut self) -> Result<(), WiredError> {
        self.reset_peer()?;
        self.state = EapState::Init;
        self.last_payload = None;
        self.last_tx_at = None;
        self.last_rx_at = None;
        self.retries = 0;
        Ok(())
    }

    /// Drop all authentication state and prepare for a fresh exchange.
    pub(crate) fn reauthenticate(&mut self) -> Result<(), WiredError> {
        self.link_up()
    }
}

/// A wired 802.1X supplicant for one Ethernet interface.
#[non_exhaustive]
pub struct EapClient {
    fd: OwnedFd,
    async_fd: AsyncFd<OwnedFd>,
    if_index: u32,
    mac: [u8; 6],
    peer_mac: Option<[u8; 6]>,
    session: EapSession,
}
impl EapClient {
    /// Open the raw EAPOL socket on `iface_name` and prepare the EAP
    /// peer with the given credentials.
    pub fn init(iface_name: &str, eap: &EapConfig) -> Result<Self, WiredError> {
        let (fd, if_index, mac) = open_eapol_socket(iface_name)?;
        // SAFETY: the cloned `OwnedFd` stays open and keeps the same
        // descriptor for the entire lifetime of the `AsyncFd`.
        let cloned_fd = fd.try_clone().map_err(io_err)?;
        let async_fd =
            unsafe { AsyncFd::register(cloned_fd) }.map_err(|e| {
                WiredError::new(
                    WiredErrorKind::Io,
                    format!("EAPOL socket: {e}"),
                )
            })?;

        let tls_config = EapTlsConfig::from_config(eap)?;
        let session = EapSession::new(&eap.identity, &tls_config)?;

        Ok(Self {
            fd,
            async_fd,
            if_index,
            mac,
            peer_mac: None,
            session,
        })
    }

    /// Advance the wired authentication flow by one step.
    pub async fn run(&mut self) -> Result<EapState, WiredError> {
        match self.session.state() {
            EapState::Init => {
                // Kick the authenticator into sending the Identity
                // request.
                let payload = self.session.start(Instant::now());
                self.send_payload(&payload)?;
                Ok(self.session.state())
            }
            EapState::Authenticating => loop {
                let now = Instant::now();
                let wait = self.session.retry_in(now).unwrap_or_else(|| {
                    Duration::from_secs(AUTH_EVENT_TIMEOUT_SECS)
                });
                if let Some(frame) = self.recv_payload(wait).await? {
                    self.handle_eapol(&frame, Instant::now())?;
                    return Ok(self.session.state());
                }
                match self.session.tick(Instant::now()) {
                    EapTick::Send(payload) => {
                        self.send_payload(&payload)?;
                        return Ok(self.session.state());
                    }
                    EapTick::Failed => {
                        return Ok(self.session.state());
                    }
                    EapTick::None => {}
                }
            },
            EapState::Connected => {
                // Keep the socket live so an authenticator-initiated
                // reauthentication can restart the peer state machine.
                let frame = self
                    .recv_payload(Duration::from_secs(EAP_REAUTH_POLL_SECS))
                    .await?;
                if let Some(frame) = frame {
                    self.handle_eapol(&frame, Instant::now())?;
                }
                Ok(self.session.state())
            }
            EapState::Failed => Ok(EapState::Failed),
        }
    }

    fn send_payload(&self, payload: &[u8]) -> Result<(), WiredError> {
        send_eapol_frame(self.fd.as_raw_fd(), self.if_index, &self.mac, payload)
    }

    async fn recv_payload(
        &mut self,
        wait: Duration,
    ) -> Result<Option<EapolFrame>, WiredError> {
        let timed = tokio::time::timeout(wait, self.async_fd.readable()).await;
        let mut guard = match timed {
            Ok(Ok(guard)) => guard,
            Ok(Err(e)) => {
                return Err(WiredError::new(
                    WiredErrorKind::Io,
                    format!("EAPOL socket: {e:?}"),
                ));
            }
            Err(_) => return Ok(None),
        };
        match guard
            .try_io(|inner| recv_eapol_frame_full(inner.get_ref().as_raw_fd()))
        {
            Ok(Ok(frame)) => Ok(frame),
            Ok(Err(e)) => Err(io_err(e)),
            Err(_) => Ok(None),
        }
    }

    /// Feed one received EAPOL frame into the EAP session and send the
    /// response (if any).
    fn handle_eapol(
        &mut self,
        frame: &EapolFrame,
        now: Instant,
    ) -> Result<(), WiredError> {
        if !eapol_frame_allowed(self.mac, self.peer_mac, frame) {
            log::debug!(
                "ignoring EAPOL frame from {:02x?} to {:02x?}",
                frame.src,
                frame.dst
            );
            return Ok(());
        }
        let Some(eapol) = EapolEapFrame::parse(&frame.payload) else {
            log::debug!(
                "ignoring non-EAP EAPOL frame ({} bytes)",
                frame.payload.len()
            );
            return Ok(());
        };
        if EapPacket::parse(&eapol.payload).is_none() {
            log::warn!("unparseable EAP packet");
            return Ok(());
        }
        let result = self.session.handle_payload(&frame.payload, now);
        if result.is_ok() {
            self.peer_mac = Some(frame.src);
        }
        if let EapHandle::Respond(response) = result? {
            self.send_payload(&EapolEapFrame::build(&response))?;
        }
        Ok(())
    }

    pub(crate) fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub(crate) fn peer_mac(&self) -> Option<[u8; 6]> {
        self.peer_mac
    }

    pub(crate) fn msk(&self) -> Option<[u8; MSK_LEN]> {
        self.session.msk()
    }

    pub(crate) fn session_id(&self) -> Option<Vec<u8>> {
        self.session.session_id()
    }

    pub(crate) fn link_down(&mut self) -> EapState {
        self.session.link_down();
        self.session.state()
    }

    pub(crate) fn link_up(&mut self) -> Result<EapState, WiredError> {
        self.session.link_up()?;
        Ok(self.session.state())
    }

    pub(crate) fn reauthenticate(&mut self) -> Result<EapState, WiredError> {
        self.session.reauthenticate()?;
        Ok(self.session.state())
    }
}

/// Open a raw EAPOL (ethertype 0x888E) packet socket bound to
/// `iface_name`; returns (socket, ifindex, MAC).  Shared with the
/// test authenticator.
pub(crate) fn open_eapol_socket(
    iface_name: &str,
) -> Result<(OwnedFd, u32, [u8; 6]), WiredError> {
    let if_index = read_sysfs_u32(iface_name, "ifindex")?;
    let mac = read_sysfs_mac(iface_name)?;
    let fd = create_eapol_socket(if_index)?;
    Ok((fd, if_index, mac))
}

/// Send an EAPOL payload as an Ethernet frame addressed to the PAE
/// group address.
pub(crate) fn send_eapol_frame(
    fd: RawFd,
    if_index: u32,
    src_mac: &[u8; 6],
    payload: &[u8],
) -> Result<(), WiredError> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&PAE_GROUP_ADDR);
    frame.extend_from_slice(src_mac);
    frame.extend_from_slice(&ETH_P_PAE.to_be_bytes());
    frame.extend_from_slice(payload);

    let mut dll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    dll.sll_family = libc::AF_PACKET as u16;
    dll.sll_protocol = ETH_P_PAE.to_be();
    dll.sll_ifindex = if_index as i32;
    dll.sll_halen = 6;
    dll.sll_addr[..6].copy_from_slice(&PAE_GROUP_ADDR);

    let rc = unsafe {
        libc::sendto(
            fd,
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &dll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io_err(io::Error::last_os_error()));
    }
    log::trace!("sent EAPOL frame: {} bytes", payload.len());
    Ok(())
}

fn create_eapol_socket(if_index: u32) -> Result<OwnedFd, WiredError> {
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            (ETH_P_PAE.to_be()) as i32,
        )
    };
    if fd < 0 {
        return Err(io_err(io::Error::last_os_error()));
    }

    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = ETH_P_PAE.to_be();
    sll.sll_ifindex = if_index as i32;
    let rc = unsafe {
        libc::bind(
            fd,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(io_err(e));
    }

    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    Ok(owned)
}

pub(crate) struct EapolFrame {
    pub(crate) src: [u8; 6],
    pub(crate) dst: [u8; 6],
    pub(crate) payload: Vec<u8>,
}

fn eapol_frame_allowed(
    local_mac: [u8; 6],
    peer_mac: Option<[u8; 6]>,
    frame: &EapolFrame,
) -> bool {
    if frame.dst != local_mac && frame.dst != PAE_GROUP_ADDR {
        return false;
    }
    if frame.src == local_mac || frame.src[0] & 1 != 0 {
        return false;
    }
    peer_mac.is_none_or(|peer| peer == frame.src)
}

pub(crate) fn recv_eapol_frame_full(
    fd: RawFd,
) -> io::Result<Option<EapolFrame>> {
    let mut buf = [0u8; 4096];
    let n = unsafe {
        libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n < 14 || u16::from_be_bytes([buf[12], buf[13]]) != ETH_P_PAE {
        return Ok(None);
    }
    let mut src = [0u8; 6];
    let mut dst = [0u8; 6];
    src.copy_from_slice(&buf[6..12]);
    dst.copy_from_slice(&buf[..6]);
    Ok(Some(EapolFrame {
        src,
        dst,
        payload: buf[14..n].to_vec(),
    }))
}

#[cfg(all(test, feature = "wired-integration-tests"))]
pub(crate) fn recv_eapol_frame(fd: RawFd) -> io::Result<Vec<u8>> {
    Ok(recv_eapol_frame_full(fd)?
        .map(|frame| frame.payload)
        .unwrap_or_default())
}

fn read_sysfs_u32(iface: &str, file: &str) -> Result<u32, WiredError> {
    let path = format!("/sys/class/net/{iface}/{file}");
    let value = fs::read_to_string(&path).map_err(|e| {
        WiredError::new(
            WiredErrorKind::InterfaceNotFound,
            format!("read {path}: {e}"),
        )
    })?;
    value.trim().parse().map_err(|e| {
        WiredError::new(
            WiredErrorKind::InterfaceNotFound,
            format!("parse {path}: {e}"),
        )
    })
}

fn read_sysfs_mac(iface: &str) -> Result<[u8; 6], WiredError> {
    let path = format!("/sys/class/net/{iface}/address");
    let value = fs::read_to_string(&path).map_err(|e| {
        WiredError::new(
            WiredErrorKind::InterfaceNotFound,
            format!("read {path}: {e}"),
        )
    })?;
    let parts: Vec<&str> = value.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(WiredError::new(
            WiredErrorKind::InterfaceNotFound,
            format!("invalid MAC in {path}: {value:?}"),
        ));
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16).map_err(|e| {
            WiredError::new(
                WiredErrorKind::InterfaceNotFound,
                format!("invalid MAC octet {part:?} in {path}: {e}"),
            )
        })?;
    }
    Ok(mac)
}

fn io_err(e: io::Error) -> WiredError {
    WiredError::new(WiredErrorKind::Io, e.to_string())
}

#[cfg(test)]
#[path = "unit_tests/eap.rs"]
mod unit_tests;
