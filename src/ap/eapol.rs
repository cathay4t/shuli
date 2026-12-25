// SPDX-License-Identifier: Apache-2.0

//! Raw `AF_PACKET`/`ETH_P_PAE` transport for AP-side EAPOL frames.

use std::{
    fmt, io, mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::Arc,
};

use shuli_core::EapPacket;
use tokio::{io::unix::AsyncFd, sync::mpsc::UnboundedSender, task::JoinHandle};

use crate::{ApError, ApErrorKind};

const ETH_P_PAE: u16 = 0x888E;
const ETH_ALEN: usize = 6;
const EAPOL_HEADER_LEN: usize = 4;
const EAPOL_VERSION_MIN: u8 = 1;
const EAPOL_VERSION_MAX: u8 = 3;
const EAPOL_TYPE_EAP: u8 = 0;
const EAPOL_TYPE_KEY: u8 = 3;
pub(crate) const MAX_EAPOL_FRAME_LEN: usize = 4096;

/// EAPOL packet types used by the AP control port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EapolPacketType {
    Eap,
    Key,
}

/// A validated EAPOL PDU. The EAPOL length field bounds `body`; any
/// Ethernet padding after it is intentionally ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EapolPdu<'a> {
    pub(crate) version: u8,
    pub(crate) packet_type: EapolPacketType,
    pub(crate) body: &'a [u8],
}

/// Why an EAPOL frame was rejected before reaching an authenticator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EapolError {
    TooShort(usize),
    UnsupportedVersion(u8),
    UnsupportedPacketType(u8),
    Oversized(usize),
    Truncated { declared: usize, actual: usize },
    MalformedEap,
}

impl fmt::Display for EapolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(len) => {
                write!(f, "EAPOL frame too short ({len} bytes)")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported EAPOL version {version}")
            }
            Self::UnsupportedPacketType(packet_type) => {
                write!(f, "unsupported EAPOL packet type {packet_type}")
            }
            Self::Oversized(len) => {
                write!(f, "EAPOL frame length {len} exceeds limit")
            }
            Self::Truncated { declared, actual } => write!(
                f,
                "truncated EAPOL frame: declared {declared} bytes, got \
                 {actual}"
            ),
            Self::MalformedEap => f.write_str("malformed EAP packet"),
        }
    }
}

/// One EAPOL frame received on an AP interface.
#[derive(Debug, Clone)]
pub(crate) struct EapolFrame {
    pub(crate) if_index: u32,
    pub(crate) src: [u8; ETH_ALEN],
    pub(crate) payload: Vec<u8>,
}

/// Parse and validate the EAPOL header and declared body length.
pub(crate) fn parse_pdu(pdu: &[u8]) -> Result<EapolPdu<'_>, EapolError> {
    if pdu.len() < EAPOL_HEADER_LEN {
        return Err(EapolError::TooShort(pdu.len()));
    }
    let version = pdu[0];
    if !(EAPOL_VERSION_MIN..=EAPOL_VERSION_MAX).contains(&version) {
        return Err(EapolError::UnsupportedVersion(version));
    }
    let packet_type = match pdu[1] {
        EAPOL_TYPE_EAP => EapolPacketType::Eap,
        EAPOL_TYPE_KEY => EapolPacketType::Key,
        packet_type => {
            return Err(EapolError::UnsupportedPacketType(packet_type));
        }
    };
    let declared = usize::from(u16::from_be_bytes([pdu[2], pdu[3]]));
    if declared > MAX_EAPOL_FRAME_LEN {
        return Err(EapolError::Oversized(declared));
    }
    let actual = pdu.len() - EAPOL_HEADER_LEN;
    if actual < declared {
        return Err(EapolError::Truncated { declared, actual });
    }
    Ok(EapolPdu {
        version,
        packet_type,
        body: &pdu[EAPOL_HEADER_LEN..EAPOL_HEADER_LEN + declared],
    })
}

/// Parse an EAPOL type-0 frame and validate the enclosed EAP packet.
pub(crate) fn parse_eap(pdu: &[u8]) -> Result<EapPacket, EapolError> {
    let pdu = parse_pdu(pdu)?;
    if pdu.packet_type != EapolPacketType::Eap {
        return Err(EapolError::UnsupportedPacketType(EAPOL_TYPE_KEY));
    }
    EapPacket::parse(pdu.body).ok_or(EapolError::MalformedEap)
}

fn is_eapol_ethertype(protocol: u16) -> bool {
    protocol == ETH_P_PAE.to_be()
}

/// Raw EAPOL socket bound to one AP interface.
pub(crate) struct RawEapol {
    async_fd: Arc<AsyncFd<OwnedFd>>,
    if_index: u32,
}

impl RawEapol {
    pub(crate) fn open(if_index: u32) -> Result<Self, ApError> {
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                i32::from(ETH_P_PAE.to_be()),
            )
        };
        if fd < 0 {
            return Err(io_err(
                "create raw EAPOL socket",
                io::Error::last_os_error(),
            ));
        }
        let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = ETH_P_PAE.to_be();
        sll.sll_ifindex = if_index as i32;
        let rc = unsafe {
            libc::bind(
                fd,
                &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let e = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(io_err("bind raw EAPOL socket", e));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let async_fd = unsafe { AsyncFd::register(owned) }
            .map_err(|e| io_err("register raw EAPOL socket", e.into()))?;
        Ok(Self {
            async_fd: Arc::new(async_fd),
            if_index,
        })
    }

    pub(crate) fn send(
        &self,
        dst: [u8; ETH_ALEN],
        payload: &[u8],
    ) -> Result<(), ApError> {
        let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = ETH_P_PAE.to_be();
        sll.sll_ifindex = self.if_index as i32;
        sll.sll_halen = ETH_ALEN as u8;
        sll.sll_addr[..ETH_ALEN].copy_from_slice(&dst);
        let rc = unsafe {
            libc::sendto(
                self.async_fd.get_ref().as_raw_fd(),
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
                0,
                &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io_err(
                "send raw EAPOL frame",
                io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    pub(crate) fn spawn_reader(
        &self,
        event_tx: UnboundedSender<EapolFrame>,
    ) -> JoinHandle<()> {
        let async_fd = Arc::clone(&self.async_fd);
        let if_index = self.if_index;
        tokio::spawn(async move {
            loop {
                let mut guard = match async_fd.readable().await {
                    Ok(guard) => guard,
                    Err(e) => {
                        log::debug!("raw EAPOL socket closed: {e}");
                        return;
                    }
                };
                loop {
                    match guard
                        .try_io(|inner| recv_eapol(inner.get_ref().as_raw_fd()))
                    {
                        Ok(Ok(Some((src, payload)))) => {
                            log::debug!(
                                "EAPOL RX if={} src={src:02x?} len={}",
                                if_index,
                                payload.len()
                            );
                            if event_tx
                                .send(EapolFrame {
                                    if_index,
                                    src,
                                    payload,
                                })
                                .is_err()
                            {
                                return;
                            }
                        }
                        Ok(Ok(None)) => {}
                        Ok(Err(e)) => {
                            log::warn!("raw EAPOL receive failed: {e}");
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
        })
    }
}

fn recv_eapol(fd: RawFd) -> io::Result<Option<([u8; ETH_ALEN], Vec<u8>)>> {
    let mut buf = [0u8; 4096];
    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    let mut addr_len = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            libc::MSG_TRUNC,
            &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
            &mut addr_len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n == 0 || !is_eapol_ethertype(sll.sll_protocol) {
        return Ok(None);
    }
    // MSG_TRUNC reports the real datagram length. Drop frames that did
    // not fit instead of passing a silently truncated PDU upwards.
    if n > buf.len() {
        return Ok(None);
    }
    if sll.sll_halen != ETH_ALEN as u8 {
        return Ok(None);
    }
    let mut src = [0u8; ETH_ALEN];
    src.copy_from_slice(&sll.sll_addr[..ETH_ALEN]);
    Ok(Some((src, buf[..n].to_vec())))
}

fn io_err(what: &str, e: io::Error) -> ApError {
    ApError::new(ApErrorKind::Io, format!("{what}: {e}"))
}

#[cfg(test)]
#[path = "unit_tests/eapol.rs"]
mod unit_tests;
