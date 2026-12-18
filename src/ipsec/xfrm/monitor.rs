// SPDX-License-Identifier: Apache-2.0

use std::net::IpAddr;

use futures_util::StreamExt;
use netlink_packet_core::NetlinkPayload;
use netlink_packet_xfrm::{XfrmAddress, XfrmAddressFamily, XfrmMessage};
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
    messages: netlink_proto::NetlinkUnsolicitedStream<XfrmMessage>,
    _task:
        tokio::task::JoinHandle<Result<(), netlink_proto::NetlinkProtoError>>,
}

impl XfrmMonitor {
    pub(crate) fn new() -> Result<Self, IpsecError> {
        let socket = TokioSocket::new(libc::NETLINK_XFRM).map_err(|e| {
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
            let item = self.messages.next().await?;
            let Ok((message, _address)) = item else {
                return None;
            };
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
                proto: u8::from(acquire.id.protocol),
                spi: acquire.id.spi,
            })
        }
        XfrmMessage::Expire(message) => Some(XfrmEvent::Expire {
            reqid: message.expire.state.reqid,
            spi: message.expire.state.id.spi,
            hard: message.expire.hard,
        }),
        XfrmMessage::PolicyExpire(message) => Some(XfrmEvent::PolicyExpire {
            hard: message.expire.hard,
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
            proto: u8::from(message.report.protocol),
        }),
        _ => None,
    }
}

fn selector_address(
    address: &XfrmAddress,
    family: XfrmAddressFamily,
) -> IpAddr {
    match family {
        XfrmAddressFamily::Inet => IpAddr::V4(address.to_ipv4()),
        _ => IpAddr::V6(address.to_ipv6()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use netlink_packet_core::DefaultMessage;
    use netlink_packet_xfrm::{
        XfrmAcquireMessage, XfrmExpireMessage, XfrmId, XfrmPolicyExpireMessage,
        XfrmReportMessage, XfrmSelector, XfrmStateProtocol, XfrmUserAcquire,
        XfrmUserExpire, XfrmUserPolicyExpire, XfrmUserPolicyInfo,
        XfrmUserReport, XfrmUserSaInfo,
    };

    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn selector() -> XfrmSelector {
        XfrmSelector::default()
            .with_source_prefix(ip(1), 32)
            .with_destination_prefix(ip(2), 32)
    }

    #[test]
    fn converts_acquire_events() {
        let mut acquire = XfrmUserAcquire::default();
        acquire.id = XfrmId::new(ip(2), 0x1122_3344, XfrmStateProtocol::Esp);
        acquire.selector = selector();
        let message = XfrmMessage::Acquire(XfrmAcquireMessage::new(acquire));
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
        let mut state = XfrmUserSaInfo::default();
        state.reqid = 7;
        state.id.spi = 0x5566_7788;
        let message = XfrmMessage::Expire(XfrmExpireMessage::new(
            XfrmUserExpire::new(state, true),
        ));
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
        let message = XfrmMessage::PolicyExpire(XfrmPolicyExpireMessage::new(
            XfrmUserPolicyExpire::new(XfrmUserPolicyInfo::default(), false),
        ));
        assert_eq!(
            convert(message),
            Some(XfrmEvent::PolicyExpire { hard: false })
        );
    }

    #[test]
    fn converts_report_events_and_ignores_other_messages() {
        let message = XfrmMessage::Report(XfrmReportMessage::new(
            XfrmUserReport::new(XfrmStateProtocol::Esp, selector()),
        ));
        assert_eq!(
            convert(message),
            Some(XfrmEvent::Report {
                source: ip(1),
                destination: ip(2),
                proto: 50,
            })
        );
        assert_eq!(
            convert(XfrmMessage::Other(DefaultMessage::new(99, Vec::new()))),
            None
        );
    }
}
