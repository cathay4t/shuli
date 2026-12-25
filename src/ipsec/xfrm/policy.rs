// SPDX-License-Identifier: Apache-2.0

use xfrmnetlink::{
    Handle, PolicyModifyRequest,
    packet_xfrm::{
        XfrmMode, XfrmPolicyAction, XfrmPolicyDirection, XfrmStateProtocol,
        XfrmUserTemplate,
    },
};

use crate::{
    client::IpsecChildSaHandle,
    config::{IpsecChildMode, IpsecTrafficSelector},
    error::IpsecError,
    xfrm::{PolicyRecord, Selector, XfrmInstallSpec, netlink_error},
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

    // The SA carries this if_id whenever it is non-zero (see
    // state::build); the policy must match it or the kernel never binds
    // the negotiated SA to the selector.  This matters for transport
    // mode too, where there is no XFRM interface.
    let if_id = spec.if_id;

    let (template_source, template_destination) = match direction {
        Direction::Out => (spec.local_address, spec.remote_address),
        Direction::In | Direction::Forward => {
            (spec.remote_address, spec.local_address)
        }
    };

    Ok(PolicyRecord {
        id: 0,
        direction,
        selector: Selector::from_traffic_selectors(source, destination),
        if_id,
        mark: spec.mark,
        mark_mask: spec.mark_mask,
        priority: spec.priority,
        template_source,
        template_destination,
        mode: spec.mode,
        reqid: spec.reqid,
    })
}

#[allow(clippy::result_large_err)]
fn modify_request(
    handle: &Handle,
    record: &PolicyRecord,
    update: bool,
) -> Result<PolicyModifyRequest, xfrmnetlink::Error> {
    let selector = &record.selector;
    let policy = handle.policy();
    let mut request = if update {
        policy.update(
            selector.source,
            selector.source_prefix_len,
            selector.destination,
            selector.destination_prefix_len,
        )?
    } else {
        policy.add(
            selector.source,
            selector.source_prefix_len,
            selector.destination,
            selector.destination_prefix_len,
        )?
    };

    let template = XfrmUserTemplate::default()
        .with_source(record.template_source)
        .with_destination(record.template_destination)
        .with_protocol(XfrmStateProtocol::Esp)
        .with_mode(match record.mode {
            IpsecChildMode::Transport => XfrmMode::Transport,
            IpsecChildMode::Tunnel => XfrmMode::Tunnel,
        })
        .with_reqid(record.reqid);

    request = request
        .direction(record.direction.xfrm())
        .action(XfrmPolicyAction::Allow)
        .priority(record.priority)
        .selector_protocol(selector.protocol)
        .selector_protocol_src_port_mask(
            selector.source_port,
            selector.source_port_mask,
        )
        .selector_protocol_dst_port_mask(
            selector.destination_port,
            selector.destination_port_mask,
        )
        .add_template(template);
    if record.if_id != 0 {
        request = request.ifid(record.if_id);
    }
    if let Some(mark) = record.mark {
        request = request.mark(mark, record.mark_mask);
    }
    Ok(request)
}

pub(crate) async fn add(
    handle: &Handle,
    record: &PolicyRecord,
) -> Result<(), IpsecError> {
    modify_request(handle, record, false)
        .map_err(netlink_error)?
        .execute()
        .await
        .map_err(netlink_error)
}

/// Replace a policy previously owned by this manager.
pub(crate) async fn update(
    handle: &Handle,
    record: &PolicyRecord,
) -> Result<(), IpsecError> {
    modify_request(handle, record, true)
        .map_err(netlink_error)?
        .execute()
        .await
        .map_err(netlink_error)
}

pub(crate) async fn delete(
    handle: &Handle,
    record: &PolicyRecord,
) -> Result<(), IpsecError> {
    let selector = &record.selector;
    let mut request = handle
        .policy()
        .delete(
            selector.source,
            selector.source_prefix_len,
            selector.destination,
            selector.destination_prefix_len,
        )
        .map_err(netlink_error)?
        .direction(record.direction.xfrm())
        .selector_protocol(selector.protocol)
        .selector_protocol_src_port_mask(
            selector.source_port,
            selector.source_port_mask,
        )
        .selector_protocol_dst_port_mask(
            selector.destination_port,
            selector.destination_port_mask,
        );
    if record.if_id != 0 {
        request = request.ifid(record.if_id);
    }
    if let Some(mark) = record.mark {
        request = request.mark(mark, record.mark_mask);
    }
    request.execute().await.map_err(netlink_error)
}

#[cfg(test)]
#[path = "../unit_tests/xfrm_policy.rs"]
mod unit_tests;
