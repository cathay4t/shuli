// SPDX-License-Identifier: Apache-2.0

//! Raw `AF_PACKET`/`ETH_P_PAE` transport for AP-side EAPOL frames.

use std::{
    io, mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::Arc,
};

use shuli_core::{ErrorKind, WifiError};
use tokio::{io::unix::AsyncFd, sync::mpsc::UnboundedSender, task::JoinHandle};

const ETH_P_PAE: u16 = 0x888E;
const ETH_ALEN: usize = 6;

/// One EAPOL frame received on an AP interface.
#[derive(Debug, Clone)]
pub(crate) struct EapolFrame {
    pub(crate) if_index: u32,
    pub(crate) src: [u8; ETH_ALEN],
    pub(crate) payload: Vec<u8>,
}

/// Raw EAPOL socket bound to one AP interface.
pub(crate) struct RawEapol {
    async_fd: Arc<AsyncFd<OwnedFd>>,
    if_index: u32,
}

impl RawEapol {
    pub(crate) fn open(if_index: u32) -> Result<Self, WifiError> {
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
    ) -> Result<(), WifiError> {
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
            0,
            &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
            &mut addr_len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n == 0 || sll.sll_protocol != ETH_P_PAE.to_be() {
        return Ok(None);
    }
    if sll.sll_halen != ETH_ALEN as u8 {
        return Ok(None);
    }
    let mut src = [0u8; ETH_ALEN];
    src.copy_from_slice(&sll.sll_addr[..ETH_ALEN]);
    Ok(Some((src, buf[..n].to_vec())))
}

fn io_err(what: &str, e: io::Error) -> WifiError {
    WifiError::new(ErrorKind::Io, format!("{what}: {e}"))
}
