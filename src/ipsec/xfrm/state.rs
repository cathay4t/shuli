// SPDX-License-Identifier: Apache-2.0

use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use xfrmnetlink::{
    Handle, StateModifyRequest,
    packet_xfrm::{XfrmEncapType, XfrmMode, XfrmStateFlags, XfrmStateProtocol},
};
use zeroize::Zeroizing;

use crate::{
    client::IpsecChildSaHandle,
    config::{EncryptionAlgorithm, IntegrityAlgorithm, IpsecChildMode},
    error::IpsecError,
    xfrm::{Selector, XfrmInstallSpec, netlink_error},
};

pub(crate) struct StateRequest {
    source: IpAddr,
    destination: IpAddr,
    spi: u32,
    selector: Selector,
    mode: IpsecChildMode,
    reqid: u32,
    if_id: u32,
    replay_window: u32,
    esn: bool,
    lifetime: Duration,
    nat_t: bool,
    mark: Option<u32>,
    mark_mask: u32,
    encryption: EncryptionAlgorithm,
    encryption_key: Zeroizing<Vec<u8>>,
    integrity: Option<(IntegrityAlgorithm, Zeroizing<Vec<u8>>)>,
}

pub(crate) fn build(
    child: &IpsecChildSaHandle,
    spec: &XfrmInstallSpec,
    outbound: bool,
) -> Result<StateRequest, IpsecError> {
    let (source, destination, spi, encryption_key, integrity_key) = if outbound
    {
        (
            spec.local_address,
            spec.remote_address,
            child.remote_spi,
            child.outbound_key.clone(),
            child.outbound_integrity_key.as_ref(),
        )
    } else {
        (
            spec.remote_address,
            spec.local_address,
            child.local_spi,
            child.inbound_key.clone(),
            child.inbound_integrity_key.as_ref(),
        )
    };
    if source.is_ipv4() != destination.is_ipv4() {
        return Err(IpsecError::xfrm(
            "invalid XFRM state addresses: source and destination addresses \
             use different families",
        ));
    }
    let selector = if spec.mode == IpsecChildMode::Tunnel {
        tunnel_selector(child, outbound, spec)?
    } else {
        Selector {
            source,
            source_prefix_len: full_prefix(&source),
            destination,
            destination_prefix_len: full_prefix(&destination),
            protocol: 0,
            source_port: 0,
            source_port_mask: 0,
            destination_port: 0,
            destination_port_mask: 0,
        }
    };
    let integrity = match child.integrity.zip(integrity_key) {
        Some((IntegrityAlgorithm::None, _)) => {
            return Err(IpsecError::xfrm(
                "cannot install an integrity transform for NONE",
            ));
        }
        Some((algorithm, key)) => Some((algorithm, key.clone())),
        None => None,
    };

    Ok(StateRequest {
        source,
        destination,
        spi,
        selector,
        mode: spec.mode,
        reqid: spec.reqid,
        if_id: spec.if_id,
        replay_window: spec.replay_window.min(4096),
        esn: child.esn,
        lifetime: spec.lifetime,
        nat_t: spec.nat_t,
        mark: spec.mark,
        mark_mask: spec.mark_mask,
        encryption: child.encryption,
        encryption_key,
        integrity,
    })
}

#[allow(clippy::result_large_err)]
pub(crate) async fn add(
    handle: &Handle,
    state: &StateRequest,
) -> Result<(), xfrmnetlink::Error> {
    modify_request(handle, state, false)?.execute().await
}

#[allow(clippy::result_large_err)]
pub(crate) async fn update(
    handle: &Handle,
    state: &StateRequest,
) -> Result<(), xfrmnetlink::Error> {
    modify_request(handle, state, true)?.execute().await
}

pub(crate) async fn delete(
    handle: &Handle,
    source: IpAddr,
    destination: IpAddr,
    spi: u32,
) -> Result<(), IpsecError> {
    let request = handle
        .state()
        .delete(source, destination, XfrmStateProtocol::Esp, spi)
        .map_err(netlink_error)?;
    request.execute().await.map_err(netlink_error)
}

#[allow(clippy::result_large_err)]
fn modify_request(
    handle: &Handle,
    state: &StateRequest,
    update: bool,
) -> Result<StateModifyRequest, xfrmnetlink::Error> {
    let state_handle = handle.state();
    let mode = match state.mode {
        IpsecChildMode::Transport => XfrmMode::Transport,
        IpsecChildMode::Tunnel => XfrmMode::Tunnel,
    };
    let selector = &state.selector;
    let mut request = if update {
        state_handle.update(state.source, state.destination)?
    } else {
        state_handle.add(state.source, state.destination)?
    };
    request = request
        .protocol(XfrmStateProtocol::Esp)
        .spi(state.spi)
        .mode(mode)
        .reqid(state.reqid)
        .time_limit(
            soft_lifetime(state.lifetime).as_secs(),
            state.lifetime.as_secs(),
        )
        .selector_addresses(
            selector.source,
            selector.source_prefix_len,
            selector.destination,
            selector.destination_prefix_len,
        )?
        .selector_protocol(selector.protocol)
        .selector_protocol_src_port_mask(
            selector.source_port,
            selector.source_port_mask,
        )
        .selector_protocol_dst_port_mask(
            selector.destination_port,
            selector.destination_port_mask,
        );
    if state.esn {
        request = request.flags(XfrmStateFlags::Esn);
    }
    request = request.replay_window(state.replay_window)?;
    if state.if_id != 0 {
        request = request.ifid(state.if_id);
    }
    if state.encryption.is_aead() {
        request = request.encryption_aead(
            "rfc4106(gcm(aes))",
            &state.encryption_key,
            128,
        )?;
    } else {
        request = request.encryption("cbc(aes)", &state.encryption_key)?;
    }
    if let Some((integrity, key)) = &state.integrity {
        let (name, trunc_len) = match integrity {
            IntegrityAlgorithm::HmacSha2_256_128 => ("hmac(sha256)", 128),
            IntegrityAlgorithm::HmacSha1_96 => ("hmac(sha1)", 96),
            IntegrityAlgorithm::None => {
                unreachable!("integrity NONE rejected when building state")
            }
        };
        request = request.authentication_trunc(name, key, trunc_len)?;
    }
    if state.nat_t {
        request = request.encapsulation(
            XfrmEncapType::EspInUdp,
            4500,
            4500,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        );
    }
    if let Some(mark) = state.mark {
        request = request.mark(mark, state.mark_mask);
    }
    Ok(request)
}

fn tunnel_selector(
    child: &IpsecChildSaHandle,
    outbound: bool,
    spec: &XfrmInstallSpec,
) -> Result<Selector, IpsecError> {
    let (source, destination) = if outbound {
        (&child.local_selectors, &child.remote_selectors)
    } else {
        (&child.remote_selectors, &child.local_selectors)
    };
    if let ([source], [destination]) =
        (source.as_slice(), destination.as_slice())
    {
        if source.family() != destination.family() {
            return Err(IpsecError::xfrm(
                "traffic selectors use different address families",
            ));
        }
        return Ok(Selector::from_traffic_selectors(*source, *destination));
    }

    Ok(Selector::wildcard(spec.local_address))
}

fn full_prefix(address: &IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn soft_lifetime(lifetime: Duration) -> Duration {
    lifetime.mul_f64(0.9)
}

#[cfg(test)]
#[path = "../unit_tests/xfrm_state.rs"]
mod unit_tests;
