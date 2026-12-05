// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures_util::StreamExt;
use netlink_packet_core::NetlinkPayload;
use netlink_packet_xfrm::{XfrmMessage, constants::AF_INET};
use netlink_sys::{AsyncSocket, TokioSocket};

use crate::error::{IpsecError, IpsecErrorKind};

const XFRMNLGRP_ACQUIRE: u32 = 1;
const XFRMNLGRP_EXPIRE: u32 = 2;
const XFRMNLGRP_SA: u32 = 3;
const XFRMNLGRP_POLICY: u32 = 4;
const XFRMNLGRP_REPORT: u32 = 6;

/// Asynchronous XFRM kernel event.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum XfrmEvent {
    /// Traffic hit a policy that has no matching SA.
    Acquire {
        source: IpAddr,
        destination: IpAddr,
        proto: u8,
        spi: u32,
    },
    /// An SA soft or hard lifetime expired.
    Expire { reqid: u32, spi: u32, hard: bool },
    /// A policy lifetime expired.
    PolicyExpire { hard: bool },
    /// Kernel reported an XFRM error for a packet.
    Report {
        source: IpAddr,
        destination: IpAddr,
        proto: u8,
    },
}

pub(crate) struct XfrmMonitor {
    messages: futures_channel::mpsc::UnboundedReceiver<(
        netlink_packet_core::NetlinkMessage<XfrmMessage>,
        netlink_proto::sys::SocketAddr,
    )>,
    _task:
        tokio::task::JoinHandle<Result<(), netlink_proto::NetlinkProtoError>>,
}

impl XfrmMonitor {
    pub(crate) fn new() -> Result<Self, IpsecError> {
        let socket =
            TokioSocket::new(libc::NETLINK_XFRM as isize).map_err(|e| {
                IpsecError::new(IpsecErrorKind::Netlink, e.to_string())
            })?;
        socket.socket_ref().bind_auto().map_err(|e| {
            IpsecError::new(IpsecErrorKind::Netlink, e.to_string())
        })?;
        for group in [
            XFRMNLGRP_ACQUIRE,
            XFRMNLGRP_EXPIRE,
            XFRMNLGRP_SA,
            XFRMNLGRP_POLICY,
            XFRMNLGRP_REPORT,
        ] {
            socket.socket_ref().add_membership(group).map_err(|e| {
                IpsecError::new(IpsecErrorKind::Netlink, e.to_string())
            })?;
        }
        let (connection, _handle, messages) =
            netlink_proto::from_socket_with_codec::<
                XfrmMessage,
                _,
                netlink_proto::NetlinkCodec,
            >(socket);
        let task = tokio::spawn(connection);
        Ok(Self {
            messages,
            _task: task,
        })
    }

    pub(crate) async fn next(&mut self) -> Option<XfrmEvent> {
        loop {
            let (message, _address) = self.messages.next().await?;
            if let NetlinkPayload::InnerMessage(message) = message.payload
                && let Some(event) = convert(message)
            {
                return Some(event);
            }
        }
    }
}

fn convert(message: XfrmMessage) -> Option<XfrmEvent> {
    match message {
        XfrmMessage::Acquire(message) => {
            let acquire = message.acquire;
            Some(XfrmEvent::Acquire {
                source: selector_address(
                    &acquire.selector.saddr,
                    acquire.selector.family,
                ),
                destination: selector_address(
                    &acquire.selector.daddr,
                    acquire.selector.family,
                ),
                proto: acquire.id.proto,
                spi: acquire.id.spi,
            })
        }
        XfrmMessage::Expire(message) => Some(XfrmEvent::Expire {
            reqid: message.expire.state.reqid,
            spi: message.expire.state.id.spi,
            hard: message.expire.hard != 0,
        }),
        XfrmMessage::PolicyExpire(message) => Some(XfrmEvent::PolicyExpire {
            hard: message.expire.hard != 0,
        }),
        XfrmMessage::Report(message) => Some(XfrmEvent::Report {
            source: selector_address(
                &message.report.selector.saddr,
                message.report.selector.family,
            ),
            destination: selector_address(
                &message.report.selector.daddr,
                message.report.selector.family,
            ),
            proto: message.report.proto,
        }),
        _ => None,
    }
}

fn selector_address(
    address: &netlink_packet_xfrm::Address,
    family: u16,
) -> IpAddr {
    if family == AF_INET {
        IpAddr::V4(Ipv4Addr::from(
            address.addr[..4].try_into().unwrap_or([0; 4]),
        ))
    } else {
        IpAddr::V6(Ipv6Addr::from(address.addr))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use netlink_packet_xfrm::{
        Address, Id, Selector, UserAcquire, UserExpire, UserPolicyExpire,
        UserPolicyInfo, UserReport, UserSaInfo,
        monitor::{
            AcquireMessage, ExpireMessage, PolicyExpireMessage, ReportMessage,
        },
    };

    use super::*;

    fn address(last: u8) -> Address {
        Address::from_ip(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)))
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn selector() -> Selector {
        Selector {
            family: AF_INET,
            saddr: address(1),
            daddr: address(2),
            ..Selector::default()
        }
    }

    #[test]
    fn converts_acquire_events() {
        let message = XfrmMessage::Acquire(AcquireMessage {
            acquire: UserAcquire {
                id: Id {
                    spi: 0x1122_3344,
                    proto: 50,
                    ..Id::default()
                },
                selector: selector(),
                ..UserAcquire::default()
            },
            nlas: Vec::new(),
        });
        assert_eq!(
            convert(message),
            Some(XfrmEvent::Acquire {
                source: ip(1),
                destination: ip(2),
                proto: 50,
                spi: 0x1122_3344,
            })
        );
    }

    #[test]
    fn converts_expire_events() {
        let state = UserSaInfo {
            reqid: 7,
            id: Id {
                spi: 0x5566_7788,
                ..Id::default()
            },
            ..UserSaInfo::default()
        };
        let message = XfrmMessage::Expire(ExpireMessage {
            expire: UserExpire { state, hard: 1 },
        });
        assert_eq!(
            convert(message),
            Some(XfrmEvent::Expire {
                reqid: 7,
                spi: 0x5566_7788,
                hard: true,
            })
        );
    }

    #[test]
    fn converts_policy_expire_events() {
        let message = XfrmMessage::PolicyExpire(PolicyExpireMessage {
            expire: UserPolicyExpire {
                pol: UserPolicyInfo::default(),
                hard: 0,
            },
            nlas: Vec::new(),
        });
        assert_eq!(
            convert(message),
            Some(XfrmEvent::PolicyExpire { hard: false })
        );
    }

    #[test]
    fn converts_report_events_and_ignores_other_messages() {
        let message = XfrmMessage::Report(ReportMessage {
            report: UserReport {
                proto: 50,
                selector: selector(),
            },
            nlas: Vec::new(),
        });
        assert_eq!(
            convert(message),
            Some(XfrmEvent::Report {
                source: ip(1),
                destination: ip(2),
                proto: 50,
            })
        );
        assert_eq!(convert(XfrmMessage::Other((99, Vec::new()))), None);
    }
}
