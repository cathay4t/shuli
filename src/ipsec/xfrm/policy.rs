// SPDX-License-Identifier: Apache-2.0

use std::{future::Future, net::IpAddr, pin::Pin};

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkMessage,
};
use netlink_packet_xfrm::{
    XfrmAttribute, XfrmMark, XfrmMessage, XfrmMode, XfrmPolicyAction,
    XfrmPolicyDelGetMessage, XfrmPolicyDirection, XfrmPolicyModifyMessage,
    XfrmSelector, XfrmStateProtocol, XfrmUserPolicyId, XfrmUserPolicyInfo,
    XfrmUserTemplate,
};

use crate::{
    client::IpsecChildSaHandle,
    config::{IpsecChildMode, IpsecTrafficSelector},
    error::IpsecError,
    xfrm::{PolicyRecord, XfrmInstallSpec},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Out,
    In,
    Forward,
}

impl Direction {
    fn xfrm(self) -> XfrmPolicyDirection {
        match self {
            Self::Out => XfrmPolicyDirection::Out,
            Self::In => XfrmPolicyDirection::In,
            Self::Forward => XfrmPolicyDirection::Forward,
        }
    }

    fn value(self) -> u8 {
        u8::from(self.xfrm())
    }
}

pub(crate) fn build(
    direction: Direction,
    source: IpsecTrafficSelector,
    destination: IpsecTrafficSelector,
    spec: &XfrmInstallSpec,
    _child: &IpsecChildSaHandle,
) -> Result<PolicyRecord, IpsecError> {
    if source.family() != destination.family() {
        return Err(IpsecError::xfrm(
            "policy selector addresses use different families",
        ));
    }
    let mut selector = XfrmSelector::default()
        .with_source_prefix(
            source.start,
            common_prefix_len(&source.start, &source.end),
        )
        .with_destination_prefix(
            destination.start,
            common_prefix_len(&destination.start, &destination.end),
        );
    selector.protocol = source.protocol.into();
    selector.sport = source.start_port;
    selector.dport = destination.start_port;
    selector.sport_mask = if source.start_port == source.end_port {
        u16::MAX
    } else {
        0
    };
    selector.dport_mask = if destination.start_port == destination.end_port {
        u16::MAX
    } else {
        0
    };

    // The SA carries this if_id whenever it is non-zero (see
    // state::build); the policy must match it or the kernel never binds
    // the negotiated SA to the selector.  This matters for transport
    // mode too, where there is no XFRM interface.
    let if_id = spec.if_id;

    let info = XfrmUserPolicyInfo::new(selector)
        .with_direction(direction.xfrm())
        .with_action(XfrmPolicyAction::Allow)
        .with_priority(spec.priority);

    let (template_src, template_dst) = match direction {
        Direction::Out => (spec.local_address, spec.remote_address),
        Direction::In | Direction::Forward => {
            (spec.remote_address, spec.local_address)
        }
    };
    let template = XfrmUserTemplate::default()
        .with_source(template_src)
        .with_destination(template_dst)
        .with_protocol(XfrmStateProtocol::Esp)
        .with_mode(match spec.mode {
            IpsecChildMode::Transport => XfrmMode::Transport,
            IpsecChildMode::Tunnel => XfrmMode::Tunnel,
        })
        .with_reqid(spec.reqid);

    let mut attributes = vec![XfrmAttribute::Template(vec![template])];
    if if_id != 0 {
        attributes.push(XfrmAttribute::IfId(if_id));
    }
    if let Some(mark) = spec.mark {
        attributes
            .push(XfrmAttribute::Mark(XfrmMark::new(mark, spec.mark_mask)));
    }

    let mut message = XfrmPolicyModifyMessage::new(info);
    message.attributes = attributes;
    Ok(PolicyRecord {
        id: 0,
        direction: direction.value(),
        selector,
        if_id,
        mark: spec.mark,
        mark_mask: spec.mark_mask,
        message,
    })
}
pub(crate) fn add<'a>(
    handle: &'a netlink_proto::ConnectionHandle<XfrmMessage>,
    record: &'a PolicyRecord,
) -> Pin<Box<dyn Future<Output = Result<(), IpsecError>> + Send + 'a>> {
    Box::pin(async move {
        let mut request = NetlinkMessage::from(XfrmMessage::NewPolicy(
            record.message.clone(),
        ));
        request.header.flags =
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
        super::request(handle, request).await.map(|_| ())
    })
}
/// Replace a policy previously owned by this manager.
pub(crate) fn update<'a>(
    handle: &'a netlink_proto::ConnectionHandle<XfrmMessage>,
    record: &'a PolicyRecord,
) -> Pin<Box<dyn Future<Output = Result<(), IpsecError>> + Send + 'a>> {
    Box::pin(async move {
        let mut request = NetlinkMessage::from(XfrmMessage::UpdatePolicy(
            record.message.clone(),
        ));
        request.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE;
        super::request(handle, request).await.map(|_| ())
    })
}

pub(crate) fn delete<'a>(
    handle: &'a netlink_proto::ConnectionHandle<XfrmMessage>,
    record: &'a PolicyRecord,
) -> Pin<Box<dyn Future<Output = Result<(), IpsecError>> + Send + 'a>> {
    Box::pin(async move {
        let id = XfrmUserPolicyId::new(
            record.selector,
            0,
            XfrmPolicyDirection::from(record.direction),
        );
        let mut attributes = Vec::new();
        if record.if_id != 0 {
            attributes.push(XfrmAttribute::IfId(record.if_id));
        }
        if let Some(mark) = record.mark {
            attributes.push(XfrmAttribute::Mark(XfrmMark::new(
                mark,
                record.mark_mask,
            )));
        }
        let mut message = XfrmPolicyDelGetMessage::new(id);
        message.attributes = attributes;
        let mut request = NetlinkMessage::from(XfrmMessage::DelPolicy(message));
        request.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        super::request(handle, request).await.map(|_| ())
    })
}
fn common_prefix_len(start: &IpAddr, end: &IpAddr) -> u8 {
    match (start, end) {
        (IpAddr::V4(start), IpAddr::V4(end)) => {
            if start == end {
                32
            } else {
                (u32::from(*start) ^ u32::from(*end)).leading_zeros() as u8
            }
        }
        (IpAddr::V6(start), IpAddr::V6(end)) => {
            if start == end {
                128
            } else {
                (u128::from(*start) ^ u128::from(*end)).leading_zeros() as u8
            }
        }
        _ => 0,
    }
}

#[cfg(test)]
#[path = "../unit_tests/xfrm_policy.rs"]
mod unit_tests;
