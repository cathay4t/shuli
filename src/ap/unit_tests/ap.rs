// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use netlink_packet_core::Nla;
use shuli_core::{ErrorKind, WifiError};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::mpsc,
};
use wl_nl80211::Nl80211Attr;

use super::{
    BTM_REQ_BSS_TERMINATION, BTM_REQ_DISASSOC_IMMINENT,
    BTM_REQ_ESS_DISASSOC_IMMINENT, BTM_REQ_PREFERRED_CANDIDATE_LIST,
    BssEapConfig, BssRuntime, BtmRequest, ControlCall, MAX_CONTROL_LINE,
    NL80211_ATTR_AP_ISOLATE, NeighborBand, SaeSession, Station,
    WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION, akm_suite, ap_isolate_attr,
    assoc_response_replay, bind_control_socket, build_eap_config,
    channel_number, cipher_suite, deleted_station_attrs, ft_assoc_ies,
    handle_control_client, inactivity_timeout, neighbor_operating_class,
    neighbor_phy_type, nl80211_hidden_ssid_mode, ok, remember_sae_commit,
    run_control_server, sae_commit_body, sae_commit_replay,
    sae_h2e_token_matches, should_answer_probe, start_ap_security_attrs,
    start_bss, station_blocks_group_rekey, station_inactive_time, stop_bss,
    validate_peer_security,
};
use crate::{
    config::{
        EapMethod, EapServerConfig, IgnoreBroadcastSsid, SecurityConfig,
        SecurityMode,
    },
    control::{ApControlClient, ApControlRequest, ApControlResponse},
    ies,
    io::ApIo,
    wpa,
};

#[test]
fn open_bss_does_not_advertise_a_control_port() {
    assert!(start_ap_security_attrs(&SecurityConfig::default()).is_empty());

    let secured = SecurityConfig {
        mode: SecurityMode::Wpa2Psk,
        ..SecurityConfig::default()
    };
    let attrs = start_ap_security_attrs(&secured);
    assert!(attrs.contains(&Nl80211Attr::ControlPort));
    assert!(attrs.contains(&Nl80211Attr::ControlPortEthertype(
        netlink_packet_core::EthernetProtocol::Pae
    )));
}

#[test]
fn ft_association_ies_put_rsne_before_mobility_elements() {
    let rsne = ies::ie(ies::EID_RSN, &[1, 2]);
    let mdie = ies::ie(wl_nl80211::ELEMENT_ID_MDIE, &[3, 4]);
    let ftie = ies::ie(wl_nl80211::ELEMENT_ID_FTIE, &[5, 6]);
    let ies = ft_assoc_ies(Some(rsne), mdie, ftie);

    assert_eq!(
        ies,
        vec![
            ies::EID_RSN,
            2,
            1,
            2,
            wl_nl80211::ELEMENT_ID_MDIE,
            2,
            3,
            4,
            wl_nl80211::ELEMENT_ID_FTIE,
            2,
            5,
            6,
        ]
    );
}

#[test]
fn hidden_ssid_modes_control_beacons_and_probe_responses() {
    let mut bss = crate::config::BssConfig::new("hidden");
    bss.ignore_broadcast_ssid = IgnoreBroadcastSsid::ZeroContents;
    assert_eq!(
        nl80211_hidden_ssid_mode(&bss),
        wl_nl80211::NL80211_HIDDEN_SSID_ZERO_CONTENTS
    );
    assert!(!should_answer_probe(&bss, &[]));
    assert!(!should_answer_probe(&bss, b"other"));
    assert!(should_answer_probe(&bss, b"hidden"));

    bss.ignore_broadcast_ssid = IgnoreBroadcastSsid::Visible;
    assert!(should_answer_probe(&bss, &[]));
    assert!(should_answer_probe(&bss, b"hidden"));
    assert!(!should_answer_probe(&bss, b"other"));

    bss.hidden = true;
    assert_eq!(
        nl80211_hidden_ssid_mode(&bss),
        wl_nl80211::NL80211_HIDDEN_SSID_ZERO_LEN
    );
}

#[test]
fn sae_commit_retransmission_replays_the_original_response() {
    let mut session = SaeSession::default();
    assert_eq!(sae_commit_replay(&session, b"commit"), None);

    remember_sae_commit(&mut session, b"commit", 126, b"response");
    assert_eq!(
        sae_commit_replay(&session, b"commit"),
        Some((126, b"response".to_vec()))
    );
    assert_eq!(sae_commit_replay(&session, b"different"), None);

    session.confirmed = true;
    assert_eq!(sae_commit_replay(&session, b"commit"), None);
}

#[test]
fn association_retransmission_replays_the_response() {
    let mut station = test_station(1);
    let request = [0x55; 32];
    assert_eq!(assoc_response_replay(&station, &request), None);

    station.last_assoc_request = request.to_vec();
    station.last_assoc_response = b"response".to_vec();
    assert_eq!(
        assoc_response_replay(&station, &request),
        Some(b"response".to_vec())
    );

    let mut retransmitted = request;
    retransmitted[22..24].fill(0xaa);
    assert_eq!(
        assoc_response_replay(&station, &retransmitted),
        Some(b"response".to_vec())
    );

    let mut changed = request;
    changed[30] = 0;
    assert_eq!(assoc_response_replay(&station, &changed), None);

    station.wpa = Some(wpa::StaHandshake {
        anonce: [0; 32],
        snonce: None,
        replay: 1,
        ptk: None,
        msg1: Vec::new(),
        msg3: None,
        authorized: false,
        keys_installed: false,
    });
    assert_eq!(
        assoc_response_replay(&station, &changed),
        Some(b"response".to_vec())
    );
    station.wpa.as_mut().unwrap().authorized = true;
    assert_eq!(assoc_response_replay(&station, &changed), None);
}

#[tokio::test]
async fn control_socket_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::temp_dir().join(format!(
        "shuli-ap-control-{}-{}.sock",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    let _ = std::fs::remove_file(&path);
    let listener = bind_control_socket(&path).expect("bind control socket");
    let mode = std::fs::metadata(&path)
        .expect("control socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    drop(listener);
    let _ = std::fs::remove_file(&path);
}

fn btm_args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

#[test]
fn btm_request_encodes_extended_control_arguments() {
    let request = BtmRequest::parse(&btm_args(&[
        "pref=1",
        "disassoc_timer=20",
        "valid_int=5",
        "dialog_token=2",
        "bss_term=0x1122334455667788,60",
        "url=https://example.org/session",
        "neighbor=02:00:00:00:03:00,0x8,115,36,7,pref=200",
    ]))
    .expect("parse BTM request");
    let expected_mode = BTM_REQ_PREFERRED_CANDIDATE_LIST
        | BTM_REQ_DISASSOC_IMMINENT
        | BTM_REQ_BSS_TERMINATION
        | BTM_REQ_ESS_DISASSOC_IMMINENT;
    assert_eq!(request.request_mode, expected_mode);
    assert_eq!(request.dialog_token, 2);
    assert_eq!(request.disassoc_timer, 20);
    assert_eq!(request.validity_interval, 5);
    assert_eq!(request.bss_termination, Some((0x1122_3344_5566_7788, 60)));

    let body = request.encode();
    assert_eq!(&body[..7], &[10, 7, 2, expected_mode, 20, 0, 5]);
    assert_eq!(
        &body[7..19],
        &[4, 10, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 60, 0]
    );
    let url = b"https://example.org/session";
    assert_eq!(body[19], url.len() as u8);
    assert_eq!(&body[20..20 + url.len()], url);
    let candidate = &body[20 + url.len()..];
    assert_eq!(candidate[0], 52);
    assert_eq!(candidate[1], 16);
    assert_eq!(&candidate[2..8], &[0x02, 0, 0, 0, 0x03, 0]);
    assert_eq!(&candidate[8..12], &8u32.to_le_bytes());
    assert_eq!(&candidate[12..17], &[115, 36, 7, 3, 1]);
    assert_eq!(candidate[17], 200);
}

#[test]
fn btm_request_rejects_malformed_arguments() {
    for args in [
        vec!["unknown=1"],
        vec!["pref=2"],
        vec!["dialog_token=0"],
        vec!["valid_int=256"],
        vec!["disassoc_timer=65536"],
        vec!["bss_term=10"],
        vec!["bss_term=10,0"],
        vec!["neighbor=02:00:00:00:03:00,0,81"],
        vec!["neighbor=not-a-mac,0,81,1,7"],
        vec!["neighbor=02:00:00:00:03:00,0,81,1,7,abc"],
        vec!["neighbor=02:00:00:00:03:00,0,81,1,7,zz"],
    ] {
        assert!(
            BtmRequest::parse(&btm_args(&args)).is_err(),
            "accepted malformed BTM arguments {args:?}"
        );
    }
    let oversized = vec![format!(
        "neighbor=02:00:00:00:03:00,0,81,1,7,{}",
        "00".repeat(250)
    )];
    assert!(BtmRequest::parse(&oversized).is_err());
}

#[test]
fn neighbor_report_operating_classes_follow_the_band() {
    use wl_nl80211::{Nl80211ChannelWidth, Nl80211HtWiphyChannelType};

    let width = Nl80211ChannelWidth::Mhz(20);
    assert_eq!(
        neighbor_operating_class(NeighborBand::Ghz2, 6, width, None),
        Some(81)
    );
    assert_eq!(
        neighbor_operating_class(NeighborBand::Ghz5, 36, width, None),
        Some(115)
    );
    assert_eq!(
        neighbor_operating_class(NeighborBand::Ghz5, 100, width, None),
        Some(121)
    );
    assert_eq!(
        neighbor_operating_class(NeighborBand::Ghz5, 149, width, None),
        Some(124)
    );
    assert_eq!(
        neighbor_operating_class(NeighborBand::Ghz5, 165, width, None),
        Some(125)
    );
    assert_eq!(
        neighbor_operating_class(NeighborBand::Ghz6, 233, width, None),
        Some(131)
    );
    assert_eq!(
        neighbor_operating_class(NeighborBand::Ghz6, 2, width, None),
        Some(136)
    );

    assert_eq!(
        neighbor_operating_class(
            NeighborBand::Ghz2,
            6,
            Nl80211ChannelWidth::Mhz(40),
            Some(Nl80211HtWiphyChannelType::Ht40Plus),
        ),
        Some(83)
    );
    assert_eq!(
        neighbor_operating_class(
            NeighborBand::Ghz2,
            6,
            Nl80211ChannelWidth::Mhz(40),
            Some(Nl80211HtWiphyChannelType::Ht40Minus),
        ),
        Some(84)
    );
    assert_eq!(
        neighbor_operating_class(
            NeighborBand::Ghz5,
            40,
            Nl80211ChannelWidth::Mhz(40),
            None,
        ),
        Some(117)
    );
    assert_eq!(
        neighbor_operating_class(
            NeighborBand::Ghz5,
            36,
            Nl80211ChannelWidth::Mhz(80),
            None,
        ),
        Some(128)
    );
    assert_eq!(
        neighbor_operating_class(
            NeighborBand::Ghz6,
            37,
            Nl80211ChannelWidth::Mhz(80),
            None,
        ),
        Some(133)
    );
    assert_eq!(
        neighbor_operating_class(
            NeighborBand::Ghz6,
            37,
            Nl80211ChannelWidth::Mhz(160),
            None,
        ),
        Some(134)
    );
}

#[test]
fn neighbor_report_phy_type_prefers_the_newest_phy() {
    assert_eq!(
        neighbor_phy_type(NeighborBand::Ghz2, true, false, false, false),
        6
    );
    assert_eq!(
        neighbor_phy_type(NeighborBand::Ghz2, false, false, false, false),
        5
    );
    assert_eq!(
        neighbor_phy_type(NeighborBand::Ghz5, false, false, false, false),
        4
    );
    assert_eq!(
        neighbor_phy_type(NeighborBand::Ghz5, false, true, false, false),
        7
    );
    assert_eq!(
        neighbor_phy_type(NeighborBand::Ghz5, false, true, true, false),
        9
    );
    assert_eq!(
        neighbor_phy_type(NeighborBand::Ghz6, false, false, false, true),
        14
    );
}

#[test]
fn neighbor_report_converts_center_frequencies_to_channel_numbers() {
    assert_eq!(channel_number(NeighborBand::Ghz2, 2412), Some(1));
    assert_eq!(channel_number(NeighborBand::Ghz5, 5180), Some(36));
    assert_eq!(channel_number(NeighborBand::Ghz5, 5210), Some(42));
    assert_eq!(channel_number(NeighborBand::Ghz6, 5955), Some(1));
    assert_eq!(channel_number(NeighborBand::Ghz6, 7115), Some(233));
    assert_eq!(channel_number(NeighborBand::Ghz5, 5181), None);
}

#[test]
fn zero_inactivity_timeout_disables_the_kernel_timer() {
    let mut bss = crate::config::BssConfig::new("inactivity");
    bss.ap_max_inactivity = 0;
    assert_eq!(inactivity_timeout(&bss), None);
    bss.ap_max_inactivity = 5;
    assert_eq!(inactivity_timeout(&bss), Some(5));
}

#[test]
fn userspace_inactivity_timer_is_only_scheduled_with_stations() {
    let mut bss = test_bss("inactivity", "wlan-inactivity", 31);
    bss.running = true;
    bss.inactivity_timer_supported = false;
    bss.config.ap_max_inactivity = 5;
    assert_eq!(bss.next_deadline(), None);

    bss.stations.insert([0x02, 0, 0, 0, 0, 1], test_station(1));
    bss.schedule_inactivity_check();
    let deadline = bss.next_deadline().expect("inactivity deadline");
    assert!(bss.remove_station([0x02, 0, 0, 0, 0, 1]));
    assert_eq!(bss.inactivity_check_at, None);
    assert!(deadline > tokio::time::Instant::now());

    bss.inactivity_timer_supported = true;
    bss.stations.insert([0x02, 0, 0, 0, 0, 2], test_station(2));
    bss.schedule_inactivity_check();
    assert_eq!(bss.inactivity_check_at, None);
    assert_eq!(bss.next_deadline(), None);
}

#[test]
fn bss_next_deadline_prefers_actionable_pending_timers() {
    let mut bss = test_bss("deadline", "wlan-deadline", 32);
    bss.running = true;
    let now = tokio::time::Instant::now();
    bss.sa_queries.start([0x02, 0, 0, 0, 0, 3], 1, now);
    let sa_deadline = bss.next_deadline().expect("SA query deadline");
    assert!(sa_deadline > now);

    bss.group_rekey_at = Some(now + std::time::Duration::from_secs(20));
    assert_eq!(bss.next_deadline(), Some(sa_deadline));

    bss.sa_queries.clear();
    assert_eq!(
        bss.next_deadline(),
        Some(now + std::time::Duration::from_secs(20))
    );
}

#[test]
fn waiting_for_ptk_message_4_still_arms_the_rekey_timeout() {
    let mut bss = test_bss("ptk-timeout", "wlan-ptk-timeout", 30);
    bss.running = true;
    let mac = [0x02, 0, 0, 0, 0, 4];
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut station = test_station(1);
    station.ptk_rekey = Some(super::PtkRekeyPending {
        deadline,
        attempts: 1,
        awaiting_msg4: true,
    });
    bss.stations.insert(mac, station);
    assert_eq!(bss.next_deadline(), Some(deadline));
}

#[test]
fn kernel_station_delete_reports_ifindex_and_mac() {
    let mac = [0x02, 0, 0, 0, 0, 9];
    let message = wl_nl80211::Nl80211Message {
        cmd: wl_nl80211::Nl80211Command::DelStation,
        attributes: vec![
            wl_nl80211::Nl80211Attr::IfIndex(7),
            wl_nl80211::Nl80211Attr::Mac(mac),
        ],
    };
    assert_eq!(deleted_station_attrs(&message), Some((Some(7), mac)));

    let wrong = wl_nl80211::Nl80211Message {
        cmd: wl_nl80211::Nl80211Command::NewStation,
        attributes: message.attributes,
    };
    assert_eq!(deleted_station_attrs(&wrong), None);
}

#[test]
fn station_dump_uses_new_station_messages() {
    let mac = [0x02, 0, 0, 0, 0, 9];
    let mut message = wl_nl80211::Nl80211Message {
        cmd: wl_nl80211::Nl80211Command::NewStation,
        attributes: vec![
            wl_nl80211::Nl80211Attr::Mac(mac),
            wl_nl80211::Nl80211Attr::StationInfo(vec![
                wl_nl80211::Nl80211StationInfo::InactiveTime(2500),
            ]),
        ],
    };
    assert_eq!(station_inactive_time(&message), Some((mac, 2500)));

    message.cmd = wl_nl80211::Nl80211Command::GetStation;
    assert_eq!(station_inactive_time(&message), None);
}

#[test]
fn ap_isolation_uses_the_nl80211_u8_attribute() {
    let Some(wl_nl80211::Nl80211Attr::Other(attr)) = ap_isolate_attr(true)
    else {
        panic!("expected AP isolation attribute");
    };
    assert_eq!(attr.kind(), NL80211_ATTR_AP_ISOLATE);
    assert_eq!(attr.value(), &[1]);
    assert!(ap_isolate_attr(false).is_none());
}

#[test]
fn group_rekey_waits_for_station_key_handshakes() {
    let station = |auth: bool,
                   keys_installed: bool,
                   ptk_rekey: bool,
                   group_rekey: bool| {
        let security = crate::config::SecurityConfig::default();
        let handshake = wpa::StaHandshake {
            anonce: [0; 32],
            snonce: None,
            replay: 1,
            ptk: None,
            msg1: Vec::new(),
            msg3: None,
            authorized: false,
            keys_installed,
        };
        super::Station {
            aid: 1,
            wpa: Some(handshake),
            auth: auth.then(|| {
                wpa::PskAuth::from_parts(
                    &crate::config::BssConfig::new("test"),
                    [0; 32],
                    shuli_core::wifi_crypto::handshake4::MicAlg::AesCmac,
                    2,
                    false,
                    &wpa::GroupKeys::new(&security),
                )
            }),
            eap: None,
            ptk: None,
            eapol_replay: 0,
            ptk_rekey: ptk_rekey.then(|| super::PtkRekeyPending {
                deadline: tokio::time::Instant::now(),
                attempts: 0,
                awaiting_msg4: false,
            }),
            group_rekey: group_rekey.then(|| super::GroupRekeyPending {
                replay: 1,
                message: Vec::new(),
                deadline: tokio::time::Instant::now(),
                attempts: 1,
            }),
            last_assoc_request: Vec::new(),
            last_assoc_response: Vec::new(),
            peer_mfp: false,
            peer_ocv: false,
        }
    };

    assert!(station_blocks_group_rekey(&station(
        true, false, false, false
    )));
    assert!(station_blocks_group_rekey(&station(
        false, false, true, false
    )));
    assert!(station_blocks_group_rekey(&station(
        false, false, false, true
    )));
    assert!(!station_blocks_group_rekey(&station(
        true, true, false, false
    )));
    assert!(!station_blocks_group_rekey(&station(
        false, false, false, false
    )));
}

fn control_path(label: &str) -> PathBuf {
    std::env::temp_dir()
        .join(format!("shuli-apc-{}-{label}.sock", std::process::id()))
}

async fn control_request(
    path: &Path,
    request: ApControlRequest,
) -> ApControlResponse {
    let mut client = ApControlClient::connect(path).await.expect("connect");
    client.request(&request).await.expect("control request")
}

#[tokio::test]
async fn control_server_handles_concurrent_clients_and_bad_input() {
    let path = control_path("clients");
    let _ = std::fs::remove_file(&path);
    let listener = bind_control_socket(&path).expect("bind control socket");
    let (control_tx, mut control_rx) = mpsc::unbounded_channel::<ControlCall>();
    let server = tokio::spawn(run_control_server(listener, control_tx));
    let responder = tokio::spawn(async move {
        while let Some((request, reply)) = control_rx.recv().await {
            let _ = reply.send(ok(&format!("{request:?}")));
        }
    });

    let status_path = path.clone();
    let flush_path = path.clone();
    let (status, flush) = tokio::join!(
        control_request(&status_path, ApControlRequest::Status),
        control_request(
            &flush_path,
            ApControlRequest::PmksaFlush(Some("ssid".to_string()))
        ),
    );
    assert!(status.ok);
    assert!(status.message.contains("Status"));
    assert!(flush.ok);
    assert!(flush.message.contains("PmksaFlush"));

    let mut malformed = UnixStream::connect(&path).await.expect("connect");
    malformed.write_all(b"unknown-command\n").await.unwrap();
    let mut malformed = BufReader::new(malformed);
    let mut line = String::new();
    malformed.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("ERR "), "unexpected response {line:?}");
    assert!(line.contains("unknown control command"));
    malformed.get_mut().write_all(b"status\n").await.unwrap();
    line.clear();
    malformed.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("OK "));

    let mut oversized = UnixStream::connect(&path).await.expect("connect");
    oversized
        .write_all(&vec![b'x'; MAX_CONTROL_LINE + 1])
        .await
        .unwrap();
    oversized.write_all(b"\n").await.unwrap();
    let mut oversized = BufReader::new(oversized);
    line.clear();
    oversized.read_line(&mut line).await.unwrap();
    assert_eq!(line, "ERR control command too long\n");

    let stop = control_request(&path, ApControlRequest::Stop).await;
    assert!(stop.ok);
    assert!(stop.message.contains("Stop"));

    server.abort();
    responder.abort();
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn control_client_reports_a_closed_daemon_channel() {
    let (server, mut client) = UnixStream::pair().expect("socket pair");
    let (control_tx, control_rx) = mpsc::unbounded_channel::<ControlCall>();
    drop(control_rx);
    let task = tokio::spawn(handle_control_client(server, control_tx));
    client.write_all(b"status\n").await.unwrap();
    let mut client = BufReader::new(client);
    let mut line = String::new();
    client.read_line(&mut line).await.unwrap();
    assert_eq!(line, "ERR daemon is shutting down\n");
    task.await.unwrap().unwrap();
}

#[derive(Default)]
struct FakeIo {
    start_fail: bool,
    stop_fail: bool,
    acl_fail: bool,
    starts: Vec<(u32, usize)>,
    stops: Vec<u32>,
    acl_calls: usize,
}

impl ApIo for FakeIo {
    async fn start_ap(
        &mut self,
        if_index: u32,
        attributes: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        self.starts.push((if_index, attributes.len()));
        if self.start_fail {
            Err(WifiError::new(ErrorKind::Io, "scripted START_AP failure"))
        } else {
            Ok(())
        }
    }

    async fn stop_ap(&mut self, if_index: u32) -> Result<(), WifiError> {
        self.stops.push(if_index);
        if self.stop_fail {
            Err(WifiError::new(ErrorKind::Io, "scripted STOP_AP failure"))
        } else {
            Ok(())
        }
    }

    async fn set_mac_acl(
        &mut self,
        _if_index: u32,
        _policy: u32,
        _macs: &[[u8; 6]],
    ) -> Result<(), WifiError> {
        self.acl_calls += 1;
        if self.acl_fail {
            Err(WifiError::new(ErrorKind::NoSupport, "scripted ACL failure"))
        } else {
            Ok(())
        }
    }
}

fn test_station(aid: u16) -> Station {
    Station {
        aid,
        wpa: None,
        auth: None,
        eap: None,
        ptk: None,
        eapol_replay: 0,
        ptk_rekey: None,
        group_rekey: None,
        last_assoc_request: Vec::new(),
        last_assoc_response: Vec::new(),
        peer_mfp: false,
        peer_ocv: false,
    }
}

fn test_bss(ssid: &str, iface: &str, if_index: u32) -> BssRuntime {
    let config = crate::config::BssConfig::new(ssid);
    let group = wpa::GroupKeys::new(&config.security);
    BssRuntime {
        config,
        radio: crate::config::RadioConfig::default(),
        wiphy: 1,
        iface: iface.to_string(),
        if_index,
        bssid: [0x02, 0, 0, 0, (if_index & 0xff) as u8, 0],
        freq: 2412,
        channel: 1,
        beacon_interval: 100,
        rates: vec![0x82],
        basic_rates: vec![0x82],
        inactivity_timer_supported: true,
        inactivity_check_at: None,
        legacy_band: ies::LegacyBand::from_hw_mode("g"),
        country_ie: None,
        phy_ies: Default::default(),
        require_ht: false,
        require_vht: false,
        require_he: false,
        require_eht: false,
        radar: false,
        dfs_cac_time_ms: 0,
        created: true,
        running: false,
        next_aid: 1,
        stations: std::collections::HashMap::new(),
        sae_sessions: std::collections::HashMap::new(),
        sa_queries: Default::default(),
        ft_sessions: std::collections::HashMap::new(),
        group,
        group_rekey_at: None,
        group_rekeys: 0,
        ptk_rekeys: 0,
        pmksa_hits: 0,
        okc_hits: 0,
        pmksa_misses: 0,
        acl_rejections: 0,
        max_num_sta_rejections: 0,
        acl: crate::acl::MacAcl::default(),
        psk_auth: None,
        psk_file: None,
        eap_config: None,
        eapol: None,
    }
}

#[tokio::test]
async fn bss_start_failure_leaves_runtime_state_unchanged() {
    let mut bss = test_bss("start", "wlan-start", 11);
    bss.next_aid = 9;
    bss.stations.insert([0x02, 0, 0, 0, 0, 9], test_station(4));
    let mut io = FakeIo {
        start_fail: true,
        ..Default::default()
    };
    assert!(start_bss(&mut io, &mut bss).await.is_err());
    assert!(!bss.running);
    assert_eq!(bss.next_aid, 9);
    assert!(bss.stations.contains_key(&[0x02, 0, 0, 0, 0, 9]));

    io.start_fail = false;
    start_bss(&mut io, &mut bss).await.unwrap();
    assert!(bss.running);
    assert_eq!(bss.next_aid, 9);
    assert_eq!(io.starts.len(), 2);
    assert!(io.starts[0].1 > 0);
}

#[tokio::test]
async fn bss_stop_failure_preserves_station_state_until_success() {
    let mut bss = test_bss("stop", "wlan-stop", 12);
    let mut io = FakeIo::default();
    start_bss(&mut io, &mut bss).await.unwrap();
    bss.next_aid = 8;
    bss.group_rekey_at = Some(tokio::time::Instant::now());
    bss.stations.insert([0x02, 0, 0, 0, 0, 8], test_station(3));

    io.stop_fail = true;
    assert!(stop_bss(&mut io, &mut bss).await.is_err());
    assert!(bss.running);
    assert_eq!(bss.next_aid, 8);
    assert!(bss.stations.contains_key(&[0x02, 0, 0, 0, 0, 8]));

    io.stop_fail = false;
    stop_bss(&mut io, &mut bss).await.unwrap();
    assert!(!bss.running);
    assert_eq!(bss.next_aid, 1);
    assert!(bss.stations.is_empty());
    assert!(bss.group_rekey_at.is_none());
}

#[tokio::test]
async fn multi_bss_restart_keeps_other_bss_state_isolated() {
    let mut first = test_bss("first", "wlan-first", 21);
    let mut second = test_bss("second", "wlan-second", 22);
    let mut io = FakeIo::default();
    start_bss(&mut io, &mut first).await.unwrap();
    start_bss(&mut io, &mut second).await.unwrap();
    stop_bss(&mut io, &mut first).await.unwrap();
    assert!(!first.running);
    assert!(second.running);

    start_bss(&mut io, &mut first).await.unwrap();
    assert!(first.running);
    assert!(second.running);
    assert_eq!(io.starts.len(), 3);
    assert_eq!(io.stops, vec![21]);
}

#[tokio::test]
async fn acl_failure_does_not_take_the_bss_off_the_air() {
    let path = std::env::temp_dir()
        .join(format!("shuli-ap-deny-{}.conf", std::process::id()));
    std::fs::write(&path, "02:00:00:00:00:07\n").unwrap();
    let mut bss = test_bss("acl", "wlan-acl", 31);
    bss.acl = crate::acl::MacAcl::load(Default::default(), None, Some(&path))
        .unwrap();
    bss.config.security = SecurityConfig {
        mode: SecurityMode::Wpa2Psk,
        passphrase: Some("12345678".to_string()),
        ..Default::default()
    };
    let mut io = FakeIo {
        acl_fail: true,
        ..Default::default()
    };
    start_bss(&mut io, &mut bss).await.unwrap();
    assert!(bss.running);
    assert!(bss.group_rekey_at.is_some());
    assert_eq!(io.acl_calls, 1);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn start_ap_attributes_cover_every_supported_security_mode() {
    use wl_nl80211::Nl80211Attr;

    for mode in [
        SecurityMode::Open,
        SecurityMode::Wpa2Psk,
        SecurityMode::Wpa2PskSha256,
        SecurityMode::Sae,
        SecurityMode::Owe,
        SecurityMode::Wpa2Eap,
        SecurityMode::Wpa3Eap,
        SecurityMode::FtPsk,
        SecurityMode::FtSae,
    ] {
        let attrs = start_ap_security_attrs(&SecurityConfig {
            mode,
            ..Default::default()
        });
        if mode == SecurityMode::Open {
            assert!(attrs.is_empty());
            continue;
        }
        assert!(attrs.contains(&Nl80211Attr::ControlPort));
        assert!(attrs.contains(&Nl80211Attr::WpaVersions(
            wl_nl80211::Nl80211WpaVersions::WPA2
        )));
        assert!(
            attrs.contains(&Nl80211Attr::AkmSuites(vec![akm_suite(mode)])),
            "missing AKM for {mode:?}"
        );
    }
}

#[test]
fn enterprise_bss_requires_an_eap_server_section() {
    for mode in [SecurityMode::Wpa2Eap, SecurityMode::Wpa3Eap] {
        let mut bss = crate::config::BssConfig::new("enterprise");
        bss.security.mode = mode;
        assert!(build_eap_config(&bss).is_err(), "accepted {mode:?}");
    }
    let open = crate::config::BssConfig::new("open");
    assert!(build_eap_config(&open).unwrap().is_none());
}

#[test]
fn owe_rejects_missing_and_invalid_dh_elements() {
    use shuli_core::wifi_crypto::owe::{OweAuth, find_owe_dh_element};

    assert!(find_owe_dh_element(&[]).is_none());
    assert!(find_owe_dh_element(&[255, 8, 32]).is_none());

    let mut owe = OweAuth::new();
    let err = owe.process_sta_dh_element(&[]).unwrap_err();
    assert!(err.msg.contains("too short"));
    let err = owe.process_sta_dh_element(&[20, 0, 0, 0, 0]).unwrap_err();
    assert!(err.msg.contains("too short"));

    let mut wrong_group = vec![20, 0];
    wrong_group.resize(2 + 65, 0);
    let err = owe.process_sta_dh_element(&wrong_group).unwrap_err();
    assert!(err.msg.contains("unsupported OWE group"));
}

#[tokio::test]
async fn station_removal_clears_authentication_and_query_state() {
    let mut bss = test_bss("remove", "wlan-remove", 41);
    let mac = [0x02, 0, 0, 0, 0, 0x41];
    bss.stations.insert(mac, test_station(5));
    bss.sae_sessions.insert(mac, super::SaeSession::default());
    bss.sa_queries
        .start(mac, 0x1234, tokio::time::Instant::now());
    assert!(bss.remove_station(mac));
    assert!(!bss.stations.contains_key(&mac));
    assert!(!bss.sae_sessions.contains_key(&mac));
    assert!(!bss.sa_queries.remove(mac));
    assert!(!bss.remove_station(mac));
}

#[test]
fn sae_anti_clogging_tokens_are_checked_without_crypto() {
    let token = [0x11, 0x22, 0x33, 0x44];
    let mut hnp = Vec::new();
    hnp.extend_from_slice(&19u16.to_le_bytes());
    hnp.extend_from_slice(&token);
    hnp.extend_from_slice(&[0xaa; 32]);
    hnp.extend_from_slice(&[0xbb; 64]);
    hnp.extend_from_slice(&[0xcc, 0xdd]);
    let (scalar, element, elements) =
        sae_commit_body(&hnp, 32, 64, false, true, &token)
            .expect("valid HnP token");
    assert_eq!(scalar, &[0xaa; 32]);
    assert_eq!(element, &[0xbb; 64]);
    assert_eq!(elements, &[0xcc, 0xdd]);
    assert!(sae_commit_body(&hnp, 32, 64, false, true, &[0; 4]).is_none());

    let mut h2e = Vec::new();
    h2e.extend_from_slice(&19u16.to_le_bytes());
    h2e.extend_from_slice(&[0xaa; 32]);
    h2e.extend_from_slice(&[0xbb; 64]);
    h2e.push(255);
    h2e.push(1 + token.len() as u8);
    h2e.push(93);
    h2e.extend_from_slice(&token);
    let (_, _, elements) = sae_commit_body(&h2e, 32, 64, true, true, &token)
        .expect("valid H2E token");
    assert!(sae_h2e_token_matches(elements, &token));
    assert!(!sae_h2e_token_matches(elements, &[0; 4]));
    assert!(sae_commit_body(&h2e, 32, 64, true, true, &[0; 4]).is_none());

    let mut missing = h2e.clone();
    missing.truncate(98);
    assert!(sae_commit_body(&missing, 32, 64, true, true, &token).is_none());
}

#[tokio::test]
async fn bss_create_delete_soak_clears_per_cycle_station_state() {
    let mut io = FakeIo::default();
    let mut bss = test_bss("soak", "wlan-soak", 51);
    let mac = [0x02, 0, 0, 0, 0, 0x51];
    const CYCLES: usize = 512;
    for cycle in 0..CYCLES {
        bss.stations
            .insert(mac, test_station((cycle % 2007) as u16));
        start_bss(&mut io, &mut bss).await.unwrap();
        assert!(bss.running);
        stop_bss(&mut io, &mut bss).await.unwrap();
        assert!(!bss.running);
        assert!(bss.stations.is_empty());
        assert_eq!(bss.next_aid, 1);
        assert!(bss.group_rekey_at.is_none());
    }
    assert_eq!(io.starts.len(), CYCLES);
    assert_eq!(io.stops.len(), CYCLES);
    assert!(io.starts.iter().all(|(_, attrs)| *attrs > 0));
}

#[test]
fn pmf_required_rejects_station_rsne_without_mfpc() {
    let mut bss = test_bss("pmf-required", "wlan0", 7);
    bss.config.security.mode = SecurityMode::Wpa2Psk;
    bss.config.security.passphrase = Some("12345678".to_string());
    bss.config.security.pmf = crate::config::Pmf::Required;

    let mut client = crate::config::BssConfig::new("pmf-required");
    client.security.mode = SecurityMode::Wpa2Psk;
    client.security.passphrase = Some("12345678".to_string());
    client.security.pmf = crate::config::Pmf::Disabled;
    let rsne = ies::rsne(&client).expect("RSNE");
    assert_eq!(
        validate_peer_security(&bss, &rsne).unwrap_err(),
        WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION
    );

    bss.config.security.pmf = crate::config::Pmf::Optional;
    let peer = validate_peer_security(&bss, &rsne).unwrap();
    assert!(!peer.mfp, "PMF is only used when the client selects it");
}

#[test]
fn ocv_rejects_ocvc_without_management_frame_protection() {
    let mut bss = test_bss("ocv", "wlan0", 7);
    bss.config.security.mode = SecurityMode::Wpa2Psk;
    bss.config.security.passphrase = Some("12345678".to_string());
    bss.config.security.pmf = crate::config::Pmf::Required;
    bss.config.security.ocv = true;

    let mut client = crate::config::BssConfig::new("ocv");
    client.security.mode = SecurityMode::Wpa2Psk;
    client.security.passphrase = Some("12345678".to_string());
    client.security.pmf = crate::config::Pmf::Disabled;
    let mut rsne = ies::rsne(&client).expect("RSNE");
    wl_nl80211::rsne_set_ocvc(&mut rsne, true);
    assert_eq!(
        validate_peer_security(&bss, &rsne).unwrap_err(),
        WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION
    );
}

#[test]
fn cipher_suite_maps_every_configured_cipher() {
    use wl_nl80211::Ieee80211CipherSuite as Suite;

    use crate::config::Cipher;
    for (cipher, suite) in [
        (Cipher::Ccmp128, Suite::Ccmp128),
        (Cipher::Ccmp256, Suite::Ccmp256),
        (Cipher::Gcmp128, Suite::Gcmp128),
        (Cipher::Gcmp256, Suite::Gcmp256),
        (Cipher::Tkip, Suite::Tkip),
        (Cipher::BipCmac128, Suite::BipCmac128),
        (Cipher::BipCmac256, Suite::BipCmac256),
        (Cipher::BipGmac128, Suite::BipGmac128),
        (Cipher::BipGmac256, Suite::BipGmac256),
    ] {
        assert_eq!(cipher_suite(cipher), suite, "{cipher:?}");
    }
}

#[test]
fn runtime_eap_config_exposes_methods_and_identities() {
    use shuli_core::{
        eap::{TYPE_MD5, TYPE_MSCHAPV2},
        eap_md5_server::EapMd5ServerConfig,
        eap_mschapv2_server::EapMschapv2ServerConfig,
    };

    let mschap =
        BssEapConfig::Mschapv2(EapMschapv2ServerConfig::from_users([(
            "mschap-user".to_string(),
            "password".to_string(),
        )]));
    assert_eq!(mschap.new_method().unwrap().method_type(), TYPE_MSCHAPV2);
    assert_eq!(mschap.identities(), Some(vec!["mschap-user".to_string()]));

    let md5 = BssEapConfig::Md5(EapMd5ServerConfig::from_users([(
        "md5-user".to_string(),
        "password".to_string(),
    )]));
    assert_eq!(md5.new_method().unwrap().method_type(), TYPE_MD5);
    assert_eq!(md5.identities(), Some(vec!["md5-user".to_string()]));
}

fn eap_bss(
    method: EapMethod,
    users: Option<PathBuf>,
) -> crate::config::BssConfig {
    let mut bss = crate::config::BssConfig::new("eap");
    bss.security.mode = SecurityMode::Wpa2Eap;
    bss.security.eap = Some(EapServerConfig {
        method,
        ca_cert: String::new(),
        server_cert: String::new(),
        private_key: String::new(),
        users: users.map(|path| path.display().to_string()),
    });
    bss
}

#[test]
fn build_eap_config_loads_mschapv2_and_md5_users() {
    use shuli_core::eap::{TYPE_MD5, TYPE_MSCHAPV2};

    let path = std::env::temp_dir()
        .join(format!("shuli-ap-eap-users-{}", std::process::id()));
    std::fs::write(
        &path,
        "\"tls-user\" TLS\n\"mschap-user\" MSCHAPV2 \
         \"mschap-password\"\n\"md5-user\" MD5 \"md5-password\"\n",
    )
    .unwrap();

    let mschap =
        build_eap_config(&eap_bss(EapMethod::Mschapv2, Some(path.clone())))
            .unwrap()
            .expect("MSCHAPv2 config");
    assert_eq!(mschap.new_method().unwrap().method_type(), TYPE_MSCHAPV2);
    assert_eq!(mschap.identities(), Some(vec!["mschap-user".to_string()]));

    let md5 = build_eap_config(&eap_bss(EapMethod::Md5, Some(path.clone())))
        .unwrap()
        .expect("MD5 config");
    assert_eq!(md5.new_method().unwrap().method_type(), TYPE_MD5);
    assert_eq!(md5.identities(), Some(vec!["md5-user".to_string()]));

    let no_users = std::env::temp_dir()
        .join(format!("shuli-ap-eap-no-users-{}", std::process::id()));
    std::fs::write(&no_users, "\"tls-user\" TLS\n").unwrap();
    assert!(
        build_eap_config(
            &eap_bss(EapMethod::Mschapv2, Some(no_users.clone()),)
        )
        .is_err()
    );

    let missing = std::env::temp_dir()
        .join(format!("shuli-ap-eap-missing-{}", std::process::id()));
    let err =
        match build_eap_config(&eap_bss(EapMethod::Mschapv2, Some(missing))) {
            Ok(_) => panic!("missing EAP user file must be rejected"),
            Err(err) => err,
        };
    assert!(err.msg.contains("read EAP user file"));

    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(no_users);
}
