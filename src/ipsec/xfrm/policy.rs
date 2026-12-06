// SPDX-License-Identifier: Apache-2.0

use std::{future::Future, net::IpAddr, pin::Pin};

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkMessage,
};
use netlink_packet_xfrm::{
    Mark, Selector, UserPolicyId, UserPolicyInfo, UserTemplate, XfrmAttrs,
    XfrmMessage,
    constants::{
        IPPROTO_ESP, XFRM_MODE_TRANSPORT, XFRM_MODE_TUNNEL, XFRM_POLICY_ALLOW,
        XFRM_POLICY_FWD, XFRM_POLICY_IN, XFRM_POLICY_OUT,
    },
    policy::{DelGetMessage, ModifyMessage},
};

use crate::{
    client::ChildSaHandle,
    config::{ChildMode, TrafficSelector},
    error::IpsecError,
    xfrm::{InstallSpec, PolicyRecord},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Out,
    In,
    Forward,
}

impl Direction {
    fn value(self) -> u8 {
        match self {
            Self::Out => XFRM_POLICY_OUT,
            Self::In => XFRM_POLICY_IN,
            Self::Forward => XFRM_POLICY_FWD,
        }
    }
}

pub(crate) fn build(
    direction: Direction,
    source: TrafficSelector,
    destination: TrafficSelector,
    spec: &InstallSpec,
    _child: &ChildSaHandle,
) -> Result<PolicyRecord, IpsecError> {
    if source.family() != destination.family() {
        return Err(IpsecError::xfrm(
            "policy selector addresses use different families",
        ));
    }
    let mut selector = Selector::default();
    selector.source_prefix(
        &source.start,
        common_prefix_len(&source.start, &source.end),
    );
    selector.destination_prefix(
        &destination.start,
        common_prefix_len(&destination.start, &destination.end),
    );
    selector.proto = source.protocol;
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

    let info = UserPolicyInfo {
        selector,
        direction: direction.value(),
        action: XFRM_POLICY_ALLOW,
        priority: spec.priority,
        ..UserPolicyInfo::default()
    };

    let (template_src, template_dst) = match direction {
        Direction::Out => (spec.local_address, spec.remote_address),
        Direction::In | Direction::Forward => {
            (spec.remote_address, spec.local_address)
        }
    };
    let mut template = UserTemplate::default();
    template.source(&template_src);
    template.destination(&template_dst);
    template.protocol(IPPROTO_ESP);
    template.mode(match spec.mode {
        ChildMode::Transport => XFRM_MODE_TRANSPORT,
        ChildMode::Tunnel => XFRM_MODE_TUNNEL,
    });
    template.reqid = spec.reqid;

    let mut nlas = vec![XfrmAttrs::Template(vec![template])];
    if if_id != 0 {
        nlas.push(XfrmAttrs::IfId(if_id));
    }
    if let Some(mark) = spec.mark {
        nlas.push(XfrmAttrs::Mark(Mark {
            value: mark,
            mask: spec.mark_mask,
        }));
    }

    Ok(PolicyRecord {
        id: 0,
        direction: direction.value(),
        selector,
        if_id,
        mark: spec.mark,
        mark_mask: spec.mark_mask,
        message: ModifyMessage {
            user_policy_info: info,
            nlas,
        },
    })
}
// coverage: integration-only-start
pub(crate) fn add<'a>(
    handle: &'a netlink_proto::ConnectionHandle<XfrmMessage>,
    record: &'a PolicyRecord,
) -> Pin<Box<dyn Future<Output = Result<(), IpsecError>> + Send + 'a>> {
    Box::pin(async move {
        let mut request = NetlinkMessage::from(XfrmMessage::AddPolicy(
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
        let id = UserPolicyId {
            selector: record.selector,
            direction: record.direction,
            ..UserPolicyId::default()
        };
        let mut nlas = Vec::new();
        if record.if_id != 0 {
            nlas.push(XfrmAttrs::IfId(record.if_id));
        }
        if let Some(mark) = record.mark {
            nlas.push(XfrmAttrs::Mark(Mark {
                value: mark,
                mask: record.mark_mask,
            }));
        }
        let message = DelGetMessage {
            user_policy_id: id,
            nlas,
        };
        let mut request =
            NetlinkMessage::from(XfrmMessage::DeletePolicy(message));
        request.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        super::request(handle, request).await.map(|_| ())
    })
}
// coverage: integration-only-end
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
