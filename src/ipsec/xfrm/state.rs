// SPDX-License-Identifier: Apache-2.0

use std::{future::Future, net::IpAddr, pin::Pin, time::Duration};

use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST, NetlinkMessage};
use netlink_packet_xfrm::{
    XfrmAddress, XfrmAddressFamily, XfrmAlg, XfrmAlgAead, XfrmAlgAuth,
    XfrmAttribute, XfrmEncapTmpl, XfrmEncapType, XfrmId, XfrmMark, XfrmMessage,
    XfrmMode, XfrmReplayEsn, XfrmSelector, XfrmStateDelGetMessage,
    XfrmStateFlags, XfrmStateModifyMessage, XfrmStateProtocol, XfrmUserSaId,
    XfrmUserSaInfo,
};

use crate::{
    client::IpsecChildSaHandle,
    config::{EncryptionAlgorithm, IntegrityAlgorithm, IpsecChildMode},
    error::IpsecError,
    xfrm::XfrmInstallSpec,
};

pub(crate) fn build(
    child: &IpsecChildSaHandle,
    spec: &XfrmInstallSpec,
    outbound: bool,
) -> Result<XfrmStateModifyMessage, IpsecError> {
    let (src, dst, spi, enc_key, auth_key) = if outbound {
        (
            spec.local_address,
            spec.remote_address,
            child.remote_spi,
            child.outbound_key.clone(),
            child.outbound_integrity_key.clone(),
        )
    } else {
        (
            spec.remote_address,
            spec.local_address,
            child.local_spi,
            child.inbound_key.clone(),
            child.inbound_integrity_key.clone(),
        )
    };

    let mut info = XfrmUserSaInfo::new(src, dst).map_err(|e| {
        IpsecError::xfrm(format!("invalid XFRM state addresses: {e}"))
    })?;
    info.id = XfrmId::new(dst, spi, XfrmStateProtocol::Esp);
    info.saddr = XfrmAddress::from(src);
    info.mode = match spec.mode {
        IpsecChildMode::Transport => XfrmMode::Transport,
        IpsecChildMode::Tunnel => XfrmMode::Tunnel,
    };
    info.reqid = spec.reqid;
    info.replay_window = if child.esn {
        0
    } else {
        spec.replay_window.min(u8::MAX as u32) as u8
    };
    info.lifetime_cfg.hard_add_expires_seconds = spec.lifetime.as_secs();
    info.lifetime_cfg.soft_add_expires_seconds =
        soft_lifetime(spec.lifetime).as_secs();
    if spec.mode == IpsecChildMode::Tunnel {
        apply_tunnel_selector(&mut info.selector, child, outbound, spec)?;
    } else {
        info.selector = info
            .selector
            .with_source_prefix(src, full_prefix(&src))
            .with_destination_prefix(dst, full_prefix(&dst));
    }

    let mut attributes =
        vec![encryption_transform(child.encryption, &enc_key, spec)?];
    if spec.if_id != 0 {
        attributes.push(XfrmAttribute::IfId(spec.if_id));
    }
    if let Some(integrity) = child.integrity.zip(auth_key.as_ref()) {
        attributes.push(integrity_transform(integrity.0, integrity.1)?);
    }
    if child.esn {
        info.flags |= XfrmStateFlags::Esn;
        let window = spec.replay_window.min(4096);
        let replay = XfrmReplayEsn::new(window).map_err(|e| {
            IpsecError::xfrm(format!("invalid XFRM ESN replay window: {e}"))
        })?;
        attributes.push(XfrmAttribute::ReplayEsnValue(replay));
    }
    if spec.nat_t {
        attributes.push(XfrmAttribute::EncapsulationTemplate(
            XfrmEncapTmpl::new(
                XfrmEncapType::EspInUdp,
                4500,
                4500,
                std::net::Ipv4Addr::UNSPECIFIED,
            ),
        ));
    }
    if let Some(mark) = spec.mark {
        attributes
            .push(XfrmAttribute::Mark(XfrmMark::new(mark, spec.mark_mask)));
    }

    let mut message = XfrmStateModifyMessage::new(info);
    message.attributes = attributes;
    Ok(message)
}

pub(crate) fn delete<'a>(
    handle: &'a netlink_proto::ConnectionHandle<XfrmMessage>,
    source: IpAddr,
    destination: IpAddr,
    spi: u32,
    proto: u8,
    family: u16,
) -> Pin<Box<dyn Future<Output = Result<(), IpsecError>> + Send + 'a>> {
    Box::pin(async move {
        let mut id = XfrmUserSaId::default();
        id.daddr = XfrmAddress::from(destination);
        id.spi = spi;
        id.protocol = XfrmStateProtocol::from(proto);
        id.family = XfrmAddressFamily::from(family);
        let mut message = XfrmStateDelGetMessage::new(id);
        message.attributes =
            vec![XfrmAttribute::SourceAddress(XfrmAddress::from(source))];
        let mut request = NetlinkMessage::from(XfrmMessage::DelSa(message));
        request.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        super::request(handle, request).await.map(|_| ())
    })
}

fn apply_tunnel_selector(
    selector: &mut XfrmSelector,
    child: &IpsecChildSaHandle,
    outbound: bool,
    spec: &XfrmInstallSpec,
) -> Result<(), IpsecError> {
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
        *selector = selector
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
        selector.dport_mask = if destination.start_port == destination.end_port
        {
            u16::MAX
        } else {
            0
        };
        return Ok(());
    }

    let wildcard = if spec.local_address.is_ipv4() {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    };
    *selector = selector
        .with_source_prefix(wildcard, 0)
        .with_destination_prefix(wildcard, 0);
    Ok(())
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
                let xor = u128::from(*start) ^ u128::from(*end);
                xor.leading_zeros() as u8
            }
        }
        _ => 0,
    }
}

fn encryption_transform(
    algorithm: EncryptionAlgorithm,
    key: &[u8],
    spec: &XfrmInstallSpec,
) -> Result<XfrmAttribute, IpsecError> {
    if algorithm.is_aead() {
        XfrmAlgAead::new("rfc4106(gcm(aes))", key, 128)
            .map(XfrmAttribute::EncryptionAlgAead)
            .map_err(|e| {
                IpsecError::xfrm(format!("invalid XFRM AEAD transform: {e}"))
            })
    } else {
        let _ = spec;
        XfrmAlg::new("cbc(aes)", key)
            .map(XfrmAttribute::EncryptionAlg)
            .map_err(|e| {
                IpsecError::xfrm(format!(
                    "invalid XFRM encryption transform: {e}"
                ))
            })
    }
}

fn integrity_transform(
    algorithm: IntegrityAlgorithm,
    key: &[u8],
) -> Result<XfrmAttribute, IpsecError> {
    let (name, trunc) = match algorithm {
        IntegrityAlgorithm::HmacSha2_256_128 => ("hmac(sha256)", 128),
        IntegrityAlgorithm::HmacSha1_96 => ("hmac(sha1)", 96),
        IntegrityAlgorithm::None => {
            return Err(IpsecError::xfrm(
                "cannot install an integrity transform for NONE",
            ));
        }
    };
    XfrmAlgAuth::new(name, key, trunc)
        .map(XfrmAttribute::AuthenticationAlgTrunc)
        .map_err(|e| {
            IpsecError::xfrm(format!(
                "invalid XFRM authentication transform: {e}"
            ))
        })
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
