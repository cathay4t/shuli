// SPDX-License-Identifier: Apache-2.0

//! Deterministic IKE engine tests driven through an in-memory transport.

use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use tokio::sync::{Mutex, mpsc, watch};

use super::{Phase, Runner, narrow};
use crate::{
    IpsecEvent, IpsecIdentity, IpsecState,
    config::{
        DhGroup, IpsecAuthConfig, IpsecChildConfig, IpsecConfig,
        IpsecDpdConfig, IpsecIkeConfig, IpsecIpNet, IpsecLocalConfig,
        IpsecPeerConfig, IpsecRekeyConfig, IpsecRemoteConfig, IpsecSecret,
        IpsecTopology, IpsecTrafficSelector, IpsecTrafficSelectorPair,
        XfrmConfig,
    },
    error::IpsecError,
    ikev2::{
        codec::{
            self, ExchangeType, FLAG_RESPONSE, IkeHeader, Payload, protocol_id,
        },
        proposal, sa,
        transport::{IkeTransportIo, NAT_T_PORT},
    },
};

const A_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 15100);
const B_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 15101);

#[derive(Debug)]
struct TransportState {
    local: SocketAddr,
    remote: SocketAddr,
    nat_t: bool,
    encapsulated: bool,
}

#[derive(Clone)]
struct TransportHandle {
    sent: Arc<StdMutex<Vec<Vec<u8>>>>,
    _inbox: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    state: Arc<StdMutex<TransportState>>,
}

impl TransportHandle {
    fn take_sent(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }

    fn take_one(&self) -> Vec<u8> {
        let mut messages = self.take_sent();
        assert_eq!(
            messages.len(),
            1,
            "expected one outbound IKE message, got {}",
            messages.len()
        );
        messages.remove(0)
    }

    fn nat_t_enabled(&self) -> bool {
        self.state.lock().unwrap().encapsulated
    }
}

struct ScriptedTransport {
    sent: Arc<StdMutex<Vec<Vec<u8>>>>,
    inbox: mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
    state: Arc<StdMutex<TransportState>>,
}

impl ScriptedTransport {
    fn new(
        local: SocketAddr,
        remote: SocketAddr,
        nat_t: bool,
    ) -> (Self, TransportHandle) {
        let sent = Arc::new(StdMutex::new(Vec::new()));
        let (inbox, inbox_rx) = mpsc::unbounded_channel();
        let state = Arc::new(StdMutex::new(TransportState {
            local,
            remote,
            nat_t,
            encapsulated: false,
        }));
        (
            Self {
                sent: sent.clone(),
                inbox: inbox_rx,
                state: state.clone(),
            },
            TransportHandle {
                sent,
                _inbox: inbox,
                state,
            },
        )
    }
}

impl IkeTransportIo for ScriptedTransport {
    fn local_addr(&self) -> Result<SocketAddr, IpsecError> {
        Ok(self.state.lock().unwrap().local)
    }

    fn remote(&self) -> SocketAddr {
        self.state.lock().unwrap().remote
    }

    fn set_remote(&mut self, remote: SocketAddr) {
        self.state.lock().unwrap().remote = remote;
    }

    fn nat_t_enabled(&self) -> bool {
        self.state.lock().unwrap().encapsulated
    }

    fn enable_nat_t(
        &mut self,
    ) -> impl Future<Output = Result<(), IpsecError>> + Send {
        let mut state = self.state.lock().unwrap();
        state.remote.set_port(NAT_T_PORT);
        if state.nat_t && !state.encapsulated {
            state.local.set_port(NAT_T_PORT);
            state.encapsulated = true;
        }
        std::future::ready(Ok(()))
    }

    fn route_source_ip(
        &self,
        _remote: SocketAddr,
    ) -> impl Future<Output = Result<IpAddr, IpsecError>> + Send {
        let local = self.state.lock().unwrap().local.ip();
        std::future::ready(Ok(local))
    }

    fn send(
        &self,
        message: &[u8],
    ) -> impl Future<Output = Result<(), IpsecError>> + Send {
        self.sent.lock().unwrap().push(message.to_vec());
        std::future::ready(Ok(()))
    }

    async fn recv(&mut self) -> Result<(Vec<u8>, SocketAddr), IpsecError> {
        self.inbox.recv().await.ok_or_else(|| {
            IpsecError::new(
                crate::IpsecErrorKind::Io,
                "scripted transport closed",
            )
        })
    }
}

struct Harness {
    runner: Runner<ScriptedTransport>,
    transport: TransportHandle,
    events: mpsc::UnboundedReceiver<IpsecEvent>,
    states: Arc<Mutex<HashMap<String, IpsecState>>>,
    _shutdown: watch::Sender<bool>,
}

impl Harness {
    fn new(config: IpsecConfig, local: SocketAddr, remote: SocketAddr) -> Self {
        let (transport, handle) =
            ScriptedTransport::new(local, remote, config.local.nat_t);
        let (events_tx, events) = mpsc::unbounded_channel();
        let states = Arc::new(Mutex::new(HashMap::new()));
        let (shutdown, shutdown_rx) = watch::channel(false);
        let runner = Runner {
            config,
            events: events_tx,
            states: states.clone(),
            shutdown: shutdown_rx,
            transport,
            phase: Phase::Init,
            ike: None,
            peer_index: 0,
            retransmit: None,
            next_message_id: 1,
            pending_sa_init: None,
            eap: None,
            dpd_deadline: None,
            dpd_failures: 0,
            rekey_deadline: None,
            ike_rekey_deadline: None,
            pending_rekey: None,
            retired_ike_spis: Vec::new(),
            started: false,
        };
        Self {
            runner,
            transport: handle,
            events,
            states,
            _shutdown: shutdown,
        }
    }

    fn take_one(&self) -> Vec<u8> {
        self.transport.take_one()
    }

    fn take_sent(&self) -> Vec<Vec<u8>> {
        self.transport.take_sent()
    }

    fn nat_t_enabled(&self) -> bool {
        self.transport.nat_t_enabled()
    }

    fn child_ready_count(&mut self) -> usize {
        let mut count = 0;
        while let Ok(event) = self.events.try_recv() {
            if matches!(event, IpsecEvent::ChildSaReady { .. }) {
                count += 1;
            }
        }
        count
    }

    fn refreshed_count(&mut self) -> usize {
        let mut count = 0;
        while let Ok(event) = self.events.try_recv() {
            if matches!(event, IpsecEvent::ChildSaRefreshed { .. }) {
                count += 1;
            }
        }
        count
    }

    fn removed_count(&mut self) -> usize {
        let mut count = 0;
        while let Ok(event) = self.events.try_recv() {
            if matches!(event, IpsecEvent::ChildSaRemoved { .. }) {
                count += 1;
            }
        }
        count
    }

    fn state(&self, connection: &str) -> Option<IpsecState> {
        self.states.try_lock().ok()?.get(connection).copied()
    }
}

fn psk_config(
    name: &str,
    local: SocketAddr,
    remote: Option<SocketAddr>,
    local_identity: IpsecIdentity,
    remote_identity: IpsecIdentity,
) -> IpsecConfig {
    let local_inner = if name.ends_with('b') {
        Ipv4Addr::new(10, 0, 0, 2)
    } else {
        Ipv4Addr::new(10, 0, 0, 1)
    };
    let remote_inner = if name.ends_with('b') {
        Ipv4Addr::new(10, 0, 0, 1)
    } else {
        Ipv4Addr::new(10, 0, 0, 2)
    };
    IpsecConfig {
        name: name.to_string(),
        topology: IpsecTopology::PointToPoint,
        local: IpsecLocalConfig {
            address: Some(local.ip()),
            interface: None,
            identity: local_identity,
            port: local.port(),
            nat_t: false,
            request_inner_address: false,
            request_dns: false,
        },
        peers: vec![IpsecPeerConfig {
            remote: IpsecRemoteConfig {
                address: remote.map(|address| address.ip()),
                identity: remote_identity,
                port: remote.map(|address| address.port()).unwrap_or(0),
            },
            selectors: IpsecTrafficSelectorPair::hosts(
                IpAddr::V4(local_inner),
                IpAddr::V4(remote_inner),
            ),
            auth: IpsecAuthConfig::Psk(IpsecSecret::from(
                "correct horse battery staple",
            )),
        }],
        ike: IpsecIkeConfig::default(),
        child: IpsecChildConfig::default(),
        allow_legacy_sha1: false,
        xfrm: XfrmConfig::default(),
        rekey: IpsecRekeyConfig::default(),
        dpd: IpsecDpdConfig {
            enabled: false,
            ..IpsecDpdConfig::default()
        },
    }
}

fn initiator() -> Harness {
    Harness::new(
        psk_config(
            "a",
            A_ADDR,
            Some(B_ADDR),
            IpsecIdentity::Fqdn("a.example".into()),
            IpsecIdentity::Fqdn("b.example".into()),
        ),
        A_ADDR,
        B_ADDR,
    )
}

fn responder() -> Harness {
    Harness::new(
        psk_config(
            "b",
            B_ADDR,
            None,
            IpsecIdentity::Fqdn("b.example".into()),
            IpsecIdentity::Fqdn("a.example".into()),
        ),
        B_ADDR,
        SocketAddr::from(([0, 0, 0, 0], 0)),
    )
}

async fn establish(a: &mut Harness, b: &mut Harness) {
    a.runner.send_sa_init().await.unwrap();
    let message = a.take_one();
    b.runner.handle_datagram(&message, A_ADDR).await.unwrap();

    let message = b.take_one();
    a.runner.handle_datagram(&message, B_ADDR).await.unwrap();

    let message = a.take_one();
    b.runner.handle_datagram(&message, A_ADDR).await.unwrap();

    let message = b.take_one();
    a.runner.handle_datagram(&message, B_ADDR).await.unwrap();
    assert_eq!(a.runner.phase, Phase::Established);
    assert_eq!(b.runner.phase, Phase::Established);
}

#[tokio::test]
async fn scripted_transport_establishes_both_sides() {
    let mut a = initiator();
    let mut b = responder();
    establish(&mut a, &mut b).await;

    let a_handle = a
        .runner
        .ike
        .as_ref()
        .and_then(|ike| ike.child.as_ref())
        .unwrap()
        .handle
        .local_spi;
    let b_handle = b
        .runner
        .ike
        .as_ref()
        .and_then(|ike| ike.child.as_ref())
        .unwrap()
        .handle
        .local_spi;
    assert_ne!(a_handle, b_handle);
    assert_eq!(a.child_ready_count(), 1);
    assert_eq!(b.child_ready_count(), 1);
    assert_eq!(a.state("a"), Some(IpsecState::Established));
    assert_eq!(b.state("b"), Some(IpsecState::Established));
    assert!(a.take_sent().is_empty());
    assert!(b.take_sent().is_empty());
    assert_eq!(a.runner.next_message_id, 2);
    assert_eq!(b.runner.next_message_id, 1);
}

#[tokio::test]
async fn dpd_failure_removes_child_and_reports_timeout() {
    let mut a = initiator();
    let mut b = responder();
    establish(&mut a, &mut b).await;
    let _ = a.child_ready_count();

    // Let each check expire without delivering the request.  The third
    // failure is reported once the configured retry budget is exhausted.
    for _ in 0..a.runner.config.dpd.retries {
        a.runner.on_dpd().await.unwrap();
        let _ = a.take_one();
    }
    let error = a.runner.on_dpd().await.unwrap_err();
    assert_eq!(error.kind, crate::IpsecErrorKind::Timeout);
    assert_eq!(a.runner.phase, Phase::Closed);
    assert_eq!(a.state("a"), Some(IpsecState::Failed));
    assert_eq!(a.removed_count(), 1);
}

#[tokio::test]
async fn nat_t_detection_switches_both_transports_to_port_4500() {
    let mut a = initiator();
    let mut b = responder();
    for harness in [&mut a, &mut b] {
        harness.runner.config.local.nat_t = true;
        harness.transport.state.lock().unwrap().nat_t = true;
    }
    // The responder sees a source different from the address hash in
    // IKE_SA_INIT, which makes both sides detect a NAT.
    let nat_source =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), A_ADDR.port());

    a.runner.send_sa_init().await.unwrap();
    let message = a.take_one();
    b.runner
        .handle_datagram(&message, nat_source)
        .await
        .unwrap();
    let message = b.take_one();
    a.runner.handle_datagram(&message, B_ADDR).await.unwrap();
    assert!(a.nat_t_enabled());

    let message = a.take_one();
    let nat_source_4500 = SocketAddr::new(nat_source.ip(), NAT_T_PORT);
    b.runner
        .handle_datagram(&message, nat_source_4500)
        .await
        .unwrap();
    assert!(b.nat_t_enabled());
    let message = b.take_one();
    a.runner
        .handle_datagram(&message, SocketAddr::new(B_ADDR.ip(), NAT_T_PORT))
        .await
        .unwrap();
    assert!(a.runner.phase == Phase::Established);
}

#[tokio::test]
async fn retransmit_timeout_fails_an_established_sa() {
    let mut a = initiator();
    let mut b = responder();
    establish(&mut a, &mut b).await;
    let _ = a.child_ready_count();

    a.runner.config.dpd = IpsecDpdConfig {
        interval: Duration::from_millis(10),
        timeout: Duration::from_millis(10),
        retries: 1,
        enabled: true,
    };
    a.runner.on_dpd().await.unwrap();
    let _ = a.take_one();
    let mut result = Ok(());
    for _ in 0..10 {
        result = a.runner.on_retransmit().await;
        if result.is_err() {
            break;
        }
    }
    assert!(result.is_err());
    assert_eq!(a.runner.phase, Phase::Closed);
    assert_eq!(a.state("a"), Some(IpsecState::Failed));
    assert_eq!(a.removed_count(), 1);
}

fn sa_init_response(initial: &[u8], payloads: Vec<Payload>) -> Vec<u8> {
    let request = codec::Message::decode(initial).unwrap();
    let header = IkeHeader::new(
        request.header.initiator_spi,
        0,
        ExchangeType::IkeSaInit,
        FLAG_RESPONSE,
        0,
    );
    codec::Message::new(header, payloads).encode().unwrap()
}

#[tokio::test]
async fn cookie_response_retries_with_the_cookie_notify() {
    let mut a = initiator();
    let mut b = responder();
    a.runner.send_sa_init().await.unwrap();
    let initial = a.take_one();
    let request = codec::Message::decode(&initial).unwrap();
    let nonce = request
        .payloads
        .iter()
        .find_map(|payload| match payload {
            Payload::Nonce(value) => Some(value.clone()),
            _ => None,
        })
        .unwrap();

    let cookie = b"test-cookie";
    let response = sa_init_response(
        &initial,
        vec![Payload::Notify {
            protocol: protocol_id::IKE,
            spi: Vec::new(),
            notify_type: codec::notify_type::COOKIE,
            data: cookie.to_vec(),
        }],
    );
    a.runner.handle_datagram(&response, B_ADDR).await.unwrap();
    let retried = a.take_one();
    let retried_message = codec::Message::decode(&retried).unwrap();
    assert_eq!(
        retried_message.header.initiator_spi,
        request.header.initiator_spi
    );
    assert_eq!(retried_message.header.message_id, 0);
    assert!(retried_message.payloads.iter().any(|payload| matches!(
        payload,
        Payload::Notify {
            notify_type: codec::notify_type::COOKIE,
            data,
            ..
        } if data == cookie
    )));
    assert_eq!(
        retried_message
            .payloads
            .iter()
            .find_map(|payload| match payload {
                Payload::Nonce(value) => Some(value),
                _ => None,
            }),
        Some(&nonce)
    );
    assert_eq!(
        a.runner.pending_sa_init.as_ref().unwrap().real_message1,
        retried
    );

    b.runner.handle_datagram(&retried, A_ADDR).await.unwrap();
    let message = b.take_one();
    a.runner.handle_datagram(&message, B_ADDR).await.unwrap();
    let message = a.take_one();
    b.runner.handle_datagram(&message, A_ADDR).await.unwrap();
    let message = b.take_one();
    a.runner.handle_datagram(&message, B_ADDR).await.unwrap();
    assert_eq!(a.runner.phase, Phase::Established);
    assert_eq!(b.runner.phase, Phase::Established);
}

#[test]
fn config_payload_parses_ipv6_prefix_and_reply_only() {
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 9);
    let mut v6_with_prefix = v6.octets().to_vec();
    v6_with_prefix.push(64);
    let payloads = vec![
        Payload::Config {
            cfg_type: codec::config_type::CFG_REQUEST,
            attributes: vec![codec::ConfigAttribute {
                type_: 1,
                value: vec![10, 0, 0, 99],
            }],
        },
        Payload::Config {
            cfg_type: codec::config_type::CFG_REPLY,
            attributes: vec![
                codec::ConfigAttribute {
                    type_: 1,
                    value: vec![10, 0, 0, 9],
                },
                codec::ConfigAttribute {
                    type_: 8,
                    value: v6_with_prefix,
                },
                codec::ConfigAttribute {
                    type_: 8,
                    value: v6.octets().to_vec(),
                },
                codec::ConfigAttribute {
                    type_: 10,
                    value: Ipv6Addr::LOCALHOST.octets().to_vec(),
                },
            ],
        },
    ];
    let (addresses, dns) = super::parse_config_payload(&payloads);
    assert_eq!(
        addresses,
        vec![
            IpsecIpNet::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 32)
                .unwrap(),
            IpsecIpNet::new(IpAddr::V6(v6), 64).unwrap(),
        ]
    );
    assert_eq!(dns, vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);
}

#[test]
fn inner_address_request_family_uses_selector_not_underlay() {
    let config = psk_config(
        "a",
        A_ADDR,
        Some(B_ADDR),
        IpsecIdentity::Fqdn("a.example".into()),
        IpsecIdentity::Fqdn("b.example".into()),
    );
    assert!(!super::inner_address_is_ipv6(&config.peers[0]));
    let mut peer = config.peers[0].clone();
    peer.selectors = IpsecTrafficSelectorPair::hosts(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    );
    assert!(super::inner_address_is_ipv6(&peer));
}

fn offers_with_dh(
    message: &codec::Message,
    group: DhGroup,
) -> Vec<codec::Proposal> {
    message
        .payloads
        .iter()
        .find_map(|payload| match payload {
            Payload::Sa(offers) => Some(offers.clone()),
            _ => None,
        })
        .unwrap()
        .into_iter()
        .filter(|offer| {
            offer.transforms.iter().any(|transform| {
                transform.transform_type == codec::transform_type::DH
                    && transform.id == group.transform_id()
            })
        })
        .collect()
}

#[tokio::test]
async fn invalid_ke_retries_with_the_requested_group() {
    let mut a = initiator();
    let mut b = responder();
    a.runner.send_sa_init().await.unwrap();
    let initial = a.take_one();
    let initial_message = codec::Message::decode(&initial).unwrap();
    let initial_offers = initial_message
        .payloads
        .iter()
        .find_map(|payload| match payload {
            Payload::Sa(offers) => Some(offers.len()),
            _ => None,
        })
        .unwrap();
    let response = sa_init_response(
        &initial,
        vec![Payload::Notify {
            protocol: protocol_id::IKE,
            spi: Vec::new(),
            notify_type: codec::notify_type::INVALID_KE_PAYLOAD,
            data: DhGroup::X25519.transform_id().to_be_bytes().to_vec(),
        }],
    );
    a.runner.handle_datagram(&response, B_ADDR).await.unwrap();
    let retried = a.take_one();
    let message = codec::Message::decode(&retried).unwrap();
    let offers = message
        .payloads
        .iter()
        .find_map(|payload| match payload {
            Payload::Sa(offers) => Some(offers.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        offers.len(),
        initial_offers,
        "INVALID_KE_PAYLOAD must not narrow the offered suites"
    );
    assert!(!offers_with_dh(&message, DhGroup::X25519).is_empty());
    assert!(message.payloads.iter().any(|payload| matches!(
        payload,
        Payload::Ke { group, .. }
            if *group == DhGroup::X25519.transform_id()
    )));

    // The responder prefers its first matching proposal, which is P-256;
    // since the retry carries an X25519 KE, it asks for P-256 once more
    // while the initiator still keeps all proposals.
    let error = b
        .runner
        .handle_datagram(&retried, A_ADDR)
        .await
        .unwrap_err();
    assert!(error.msg.contains("unexpected DH group"), "{error}");
    let message = b.take_one();
    let reject = codec::Message::decode(&message).unwrap();
    assert!(reject.payloads.iter().any(|payload| matches!(
        payload,
        Payload::Notify {
            notify_type: codec::notify_type::INVALID_KE_PAYLOAD,
            data,
            ..
        } if data == &DhGroup::Ecp256.transform_id().to_be_bytes()
    )));
    a.runner.handle_datagram(&message, B_ADDR).await.unwrap();
    let retried = a.take_one();
    let message = codec::Message::decode(&retried).unwrap();
    let offers = message
        .payloads
        .iter()
        .find_map(|payload| match payload {
            Payload::Sa(offers) => Some(offers.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(offers.len(), initial_offers);
    assert!(message.payloads.iter().any(|payload| matches!(
        payload,
        Payload::Ke { group, .. }
            if *group == DhGroup::Ecp256.transform_id()
    )));

    b.runner.handle_datagram(&retried, A_ADDR).await.unwrap();
    let message = b.take_one();
    a.runner.handle_datagram(&message, B_ADDR).await.unwrap();
    let message = a.take_one();
    b.runner.handle_datagram(&message, A_ADDR).await.unwrap();
    let message = b.take_one();
    a.runner.handle_datagram(&message, B_ADDR).await.unwrap();
    assert_eq!(a.runner.phase, Phase::Established);
    assert_eq!(b.runner.phase, Phase::Established);
}

#[tokio::test]
async fn child_rekey_identifies_the_old_sa_and_refreshes_both_sides() {
    let mut a = initiator();
    let mut b = responder();
    establish(&mut a, &mut b).await;
    let _ = a.child_ready_count();
    let _ = b.child_ready_count();
    let old_a = a
        .runner
        .ike
        .as_ref()
        .unwrap()
        .child
        .as_ref()
        .unwrap()
        .handle
        .local_spi;
    let old_b = b
        .runner
        .ike
        .as_ref()
        .unwrap()
        .child
        .as_ref()
        .unwrap()
        .handle
        .local_spi;

    a.runner.initiate_rekey().await.unwrap();
    let request_bytes = a.take_one();
    let request = codec::Message::decode(&request_bytes).unwrap();
    let payloads = b.runner.open_encrypted(&request).unwrap();
    assert!(payloads.iter().any(|payload| matches!(
        payload,
        Payload::Notify {
            notify_type: codec::notify_type::REKEY_SA,
            protocol: protocol_id::ESP,
            spi,
            data,
        } if data.is_empty()
            && u32::from_be_bytes(spi.as_slice().try_into().unwrap())
                == old_a
    )));
    assert!(payloads.iter().any(|payload| matches!(
        payload,
        Payload::Ts {
            initiator: true,
            ..
        }
    )));

    b.runner
        .handle_datagram(&request_bytes, A_ADDR)
        .await
        .unwrap();
    let response = b.take_one();
    a.runner.handle_datagram(&response, B_ADDR).await.unwrap();

    let new_a = a
        .runner
        .ike
        .as_ref()
        .unwrap()
        .child
        .as_ref()
        .unwrap()
        .handle
        .local_spi;
    let new_b = b
        .runner
        .ike
        .as_ref()
        .unwrap()
        .child
        .as_ref()
        .unwrap()
        .handle
        .local_spi;
    assert_ne!(new_a, old_a);
    assert_ne!(new_b, old_b);
    assert_eq!(a.refreshed_count(), 1);
    assert_eq!(b.refreshed_count(), 1);
    assert_eq!(a.state("a"), Some(IpsecState::Established));
    assert_eq!(b.state("b"), Some(IpsecState::Established));
}

#[tokio::test]
async fn ike_rekey_moves_both_sides_and_preserves_the_child_sa() {
    let mut a = initiator();
    let mut b = responder();
    establish(&mut a, &mut b).await;
    let _ = a.child_ready_count();
    let _ = b.child_ready_count();
    let a_child = a
        .runner
        .ike
        .as_ref()
        .unwrap()
        .child
        .as_ref()
        .unwrap()
        .handle
        .local_spi;
    let b_child = b
        .runner
        .ike
        .as_ref()
        .unwrap()
        .child
        .as_ref()
        .unwrap()
        .handle
        .local_spi;
    let old_a_local = a.runner.ike.as_ref().unwrap().local_spi;
    let old_a_remote = a.runner.ike.as_ref().unwrap().remote_spi;
    let (old_b_encryption, old_b_integrity, old_b_suite) = {
        let ike = b.runner.ike.as_ref().unwrap();
        (
            ike.keys.inbound_encryption(ike.role).to_vec(),
            ike.keys.inbound_integrity(ike.role).to_vec(),
            ike.suite,
        )
    };

    a.runner.initiate_ike_rekey().await.unwrap();
    let request_bytes = a.take_one();
    let request = codec::Message::decode(&request_bytes).unwrap();
    let payloads = b.runner.open_encrypted(&request).unwrap();
    let offered = payloads
        .iter()
        .find_map(|payload| match payload {
            Payload::Sa(proposals) => Some(proposals.clone()),
            _ => None,
        })
        .unwrap();
    assert!(
        offered
            .iter()
            .all(|proposal| proposal.protocol == protocol_id::IKE)
    );
    assert!(offered.iter().all(|proposal| proposal.spi.len() == 8));
    assert!(
        payloads
            .iter()
            .any(|payload| matches!(payload, Payload::Ke { .. }))
    );
    assert!(
        payloads
            .iter()
            .any(|payload| matches!(payload, Payload::Nonce(_)))
    );
    assert!(
        !payloads
            .iter()
            .any(|payload| matches!(payload, Payload::Ts { .. }))
    );

    b.runner
        .handle_datagram(&request_bytes, A_ADDR)
        .await
        .unwrap();
    let response = b.take_one();
    a.runner.handle_datagram(&response, B_ADDR).await.unwrap();
    let delete_bytes = a.take_one();
    let delete = codec::Message::decode(&delete_bytes).unwrap();
    assert_eq!(delete.header.exchange, ExchangeType::Informational);
    let Payload::Encrypted { next, data } = delete.payloads[0].clone() else {
        panic!("expected an encrypted Delete");
    };
    let delete_payloads = sa::open_message(
        &delete.header,
        &Payload::Encrypted { next, data },
        old_b_suite.encryption,
        old_b_suite.integrity,
        &old_b_encryption,
        &old_b_integrity,
    )
    .unwrap();
    assert!(delete_payloads.iter().any(|payload| matches!(
        payload,
        Payload::Delete {
            protocol: protocol_id::IKE,
            spi_size: 8,
            spis,
        } if spis == &vec![old_a_local]
    )));

    let a_ike = a.runner.ike.as_ref().unwrap();
    let b_ike = b.runner.ike.as_ref().unwrap();
    assert_eq!(a_ike.local_spi, b_ike.remote_spi);
    assert_eq!(a_ike.remote_spi, b_ike.local_spi);
    assert_ne!(a_ike.local_spi, old_a_local);
    assert_ne!(a_ike.remote_spi, old_a_remote);
    assert_eq!(a_ike.child.as_ref().unwrap().handle.local_spi, a_child);
    assert_eq!(b_ike.child.as_ref().unwrap().handle.local_spi, b_child);
    assert_eq!(a.runner.next_message_id, 0);
    assert_eq!(b.runner.next_message_id, 0);
    assert_eq!(a.state("a"), Some(IpsecState::Established));
    assert_eq!(b.state("b"), Some(IpsecState::Established));

    // A late response or Delete for the old SA must not be processed
    // with the new keys.
    b.runner
        .handle_datagram(&delete_bytes, A_ADDR)
        .await
        .unwrap();
    assert_eq!(b.runner.phase, Phase::Established);
}

#[tokio::test]
async fn ike_delete_closes_the_child_and_reports_peer_delete() {
    let mut a = initiator();
    let mut b = responder();
    establish(&mut a, &mut b).await;
    let _ = a.child_ready_count();
    let _ = b.child_ready_count();
    let old_a_local = a.runner.ike.as_ref().unwrap().local_spi;

    a.runner.shutdown_connection().await;
    assert_eq!(a.runner.phase, Phase::Closed);
    assert_eq!(a.state("a"), Some(IpsecState::Closed));
    let delete_bytes = a.take_one();
    let delete = codec::Message::decode(&delete_bytes).unwrap();
    let payloads = b.runner.open_encrypted(&delete).unwrap();
    assert!(payloads.iter().any(|payload| matches!(
        payload,
        Payload::Delete {
            protocol: protocol_id::IKE,
            spi_size: 8,
            spis,
        } if spis == &vec![old_a_local]
    )));

    b.runner
        .handle_datagram(&delete_bytes, A_ADDR)
        .await
        .unwrap();
    let response = b.take_one();
    assert!(
        a.runner
            .open_encrypted(&codec::Message::decode(&response).unwrap())
            .unwrap()
            .is_empty()
    );
    assert_eq!(b.runner.phase, Phase::Closed);
    assert_eq!(b.state("b"), Some(IpsecState::Closed));
    assert_eq!(b.removed_count(), 1);
}

#[tokio::test]
async fn transport_mode_is_negotiated_and_rekeyed() {
    let mut a = initiator();
    let mut b = responder();
    for harness in [&mut a, &mut b] {
        harness.runner.config.child.mode =
            crate::config::IpsecChildMode::Transport;
    }
    a.runner.send_sa_init().await.unwrap();
    let message = a.take_one();
    b.runner.handle_datagram(&message, A_ADDR).await.unwrap();
    let message = b.take_one();
    a.runner.handle_datagram(&message, B_ADDR).await.unwrap();

    let auth = a.take_one();
    let auth_message = codec::Message::decode(&auth).unwrap();
    let auth_payloads = b.runner.open_encrypted(&auth_message).unwrap();
    assert!(auth_payloads.iter().any(|payload| matches!(
        payload,
        Payload::Notify {
            notify_type: codec::notify_type::USE_TRANSPORT_MODE,
            ..
        }
    )));
    b.runner.handle_datagram(&auth, A_ADDR).await.unwrap();
    let response = b.take_one();
    let response_message = codec::Message::decode(&response).unwrap();
    let response_payloads = a.runner.open_encrypted(&response_message).unwrap();
    assert!(response_payloads.iter().any(|payload| matches!(
        payload,
        Payload::Notify {
            notify_type: codec::notify_type::USE_TRANSPORT_MODE,
            ..
        }
    )));
    a.runner.handle_datagram(&response, B_ADDR).await.unwrap();
    assert_eq!(a.runner.phase, Phase::Established);
    assert_eq!(b.runner.phase, Phase::Established);

    a.runner.initiate_rekey().await.unwrap();
    let rekey = a.take_one();
    let rekey_message = codec::Message::decode(&rekey).unwrap();
    let rekey_payloads = b.runner.open_encrypted(&rekey_message).unwrap();
    assert!(rekey_payloads.iter().any(|payload| matches!(
        payload,
        Payload::Notify {
            notify_type: codec::notify_type::USE_TRANSPORT_MODE,
            ..
        }
    )));
}

fn two_peer_responder() -> Harness {
    let mut config = psk_config(
        "b",
        B_ADDR,
        None,
        IpsecIdentity::Fqdn("b.example".into()),
        IpsecIdentity::Fqdn("a.example".into()),
    );
    config.peers[0].remote.address = Some(A_ADDR.ip());
    config.peers[0].remote.port = A_ADDR.port();
    let c_addr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), 15102);
    config.peers.push(IpsecPeerConfig {
        remote: IpsecRemoteConfig {
            address: Some(c_addr.ip()),
            identity: IpsecIdentity::Fqdn("c.example".into()),
            port: c_addr.port(),
        },
        selectors: IpsecTrafficSelectorPair::hosts(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        ),
        auth: IpsecAuthConfig::Psk(IpsecSecret::from(
            "correct horse battery staple",
        )),
    });
    Harness::new(config, B_ADDR, SocketAddr::from(([0, 0, 0, 0], 0)))
}

#[tokio::test]
async fn responder_selects_the_configured_peer_by_source_address() {
    let c_addr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), 15102);
    let mut c = Harness::new(
        psk_config(
            "c",
            c_addr,
            Some(B_ADDR),
            IpsecIdentity::Fqdn("c.example".into()),
            IpsecIdentity::Fqdn("b.example".into()),
        ),
        c_addr,
        B_ADDR,
    );
    let mut b = two_peer_responder();
    c.runner.send_sa_init().await.unwrap();
    let message = c.take_one();
    b.runner.handle_datagram(&message, c_addr).await.unwrap();
    assert_eq!(b.runner.peer_index, 1);
    let message = b.take_one();
    c.runner.handle_datagram(&message, B_ADDR).await.unwrap();
    let message = c.take_one();
    b.runner.handle_datagram(&message, c_addr).await.unwrap();
    let message = b.take_one();
    c.runner.handle_datagram(&message, B_ADDR).await.unwrap();
    assert_eq!(c.runner.phase, Phase::Established);
    assert_eq!(b.runner.phase, Phase::Established);
    assert_eq!(b.runner.peer_index, 1);
}

#[tokio::test]
async fn responder_rejects_an_unconfigured_source() {
    let mut b = responder();
    b.runner.config.peers[0].remote.address =
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4)));
    let mut a = initiator();
    a.runner.send_sa_init().await.unwrap();
    let message = a.take_one();
    let unknown =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)), A_ADDR.port());
    let error = b
        .runner
        .handle_datagram(&message, unknown)
        .await
        .unwrap_err();
    assert_eq!(error.kind, crate::IpsecErrorKind::PeerNotFound);
}

#[test]
fn traffic_selector_narrowing_deduplicates_overlaps() {
    let net = |address: &str, prefix: u8| {
        IpsecTrafficSelector::net(
            IpsecIpNet::new(address.parse().unwrap(), prefix).unwrap(),
        )
    };
    let configured = vec![net("10.0.0.0", 8)];
    let requested = vec![
        net("10.1.0.0", 16),
        net("10.1.0.0", 16),
        net("10.2.0.0", 16),
        net("192.168.0.0", 16),
    ];
    let selected = narrow(&requested, &configured).unwrap();
    assert_eq!(selected, vec![net("10.1.0.0", 16), net("10.2.0.0", 16)]);
    assert!(narrow(&[net("172.16.0.0", 12)], &configured).is_err());
}

#[tokio::test]
async fn child_rekey_soak_refreshes_both_sides_without_losing_the_ike_sa() {
    let mut a = initiator();
    let mut b = responder();
    establish(&mut a, &mut b).await;
    let _ = a.child_ready_count();
    let _ = b.child_ready_count();
    let mut previous_a = a
        .runner
        .ike
        .as_ref()
        .unwrap()
        .child
        .as_ref()
        .unwrap()
        .handle
        .local_spi;
    for cycle in 0..32 {
        a.runner.initiate_rekey().await.unwrap();
        let request = a.take_one();
        b.runner.handle_datagram(&request, A_ADDR).await.unwrap();
        let response = b.take_one();
        a.runner.handle_datagram(&response, B_ADDR).await.unwrap();
        let current_a = a
            .runner
            .ike
            .as_ref()
            .unwrap()
            .child
            .as_ref()
            .unwrap()
            .handle
            .local_spi;
        assert_ne!(current_a, previous_a, "cycle {cycle}");
        assert_eq!(a.refreshed_count(), 1, "cycle {cycle}");
        assert_eq!(b.refreshed_count(), 1, "cycle {cycle}");
        assert_eq!(a.runner.phase, Phase::Established);
        assert_eq!(b.runner.phase, Phase::Established);
        assert_eq!(a.state("a"), Some(IpsecState::Established));
        assert_eq!(b.state("b"), Some(IpsecState::Established));
        previous_a = current_a;
    }
}
