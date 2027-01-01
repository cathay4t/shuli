// SPDX-License-Identifier: Apache-2.0

//! Integration test for wired 802.1X (EAP-TLS) against an in-process
//! EAP-TLS authenticator over a veth pair.

use std::{
    io::Cursor,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use rustls::{
    ServerConfig, ServerConnection,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use shuli_core::{
    CODE_REQUEST, CODE_SUCCESS, EAP_TLS_FLAG_START, EapConfig, EapPacket,
    EapolEapFrame, TYPE_IDENTITY, TYPE_TLS, build_tls_message,
    parse_tls_message,
};

/// EAP-TLS flags used by the in-test authenticator (RFC 5216 §2.1).
const EAP_TLS_FLAG_L: u8 = 0x80;
const EAP_TLS_FLAG_M: u8 = 0x40;
const EAP_TLS_MAX_FRAGMENT: usize = 1200;

use crate::{
    MacsecConfig, MacsecEapConfig, WiredAuth, WiredClient, WiredState,
    eap::{
        PAE_GROUP_ADDR, open_eapol_socket, recv_eapol_frame, send_eapol_frame,
    },
    macsec::MacsecDevice,
    mka::{KeyId, MkaSession, derive_eap_cak_len, derive_eap_ckn},
};

const CERT_DIR: &str = "/tmp/shuli_rs_wired_certs";

/// Initialise `env_logger` once per test process when `RUST_LOG` is set.
fn init_logger() {
    let _ = env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("trace"),
    )
    .try_init();
}

/// Whether the test process runs with root privileges (needed to create
/// the veth pair and raw EAPOL sockets).
fn is_root() -> bool {
    std::process::Command::new("id")
        .args(["-u"])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim() == "0")
        .unwrap_or(false)
}

fn require_root() {
    assert!(
        is_root(),
        concat!(
            "wired integration tests require root; rerun with ",
            "`sudo env \"PATH=$PATH\" \"HOME=$HOME\" cargo test ",
            "-p shuli-wired --lib ",
            "--features wired-integration-tests`"
        )
    );
}

fn sh_ok(cmd: &str) {
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(cmd)
        .output()
        .expect("spawn shell");
    assert!(
        out.status.success(),
        "command failed ({cmd}) status={:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn sh_allow_fail(cmd: &str) {
    let _ = std::process::Command::new("bash")
        .arg("-c")
        .arg(cmd)
        .output();
}

/// Wired test environment: a veth pair in the default netns.
struct WiredVethEnv {
    first: &'static str,
}

impl WiredVethEnv {
    fn setup() -> Self {
        Self::setup_named("veth0", "veth1")
    }

    fn setup_named(first: &'static str, second: &'static str) -> Self {
        sh_allow_fail(&format!("ip link del {first}"));
        sh_ok(&format!("ip link add {first} type veth peer name {second}"));
        sh_ok(&format!("ip link set {first} up"));
        sh_ok(&format!("ip link set {second} up"));
        WiredVethEnv { first }
    }
}

impl Drop for WiredVethEnv {
    fn drop(&mut self) {
        sh_allow_fail(&format!("ip link del {}", self.first));
    }
}

/// TLS 1.3 server config for the in-test wired authenticator.
fn wired_server_config() -> ServerConfig {
    let cert = CertificateDer::from_pem_slice(
        include_str!("../../../tests/testdata/certs/server.pem").as_bytes(),
    )
    .unwrap();
    let key = PrivateKeyDer::from_pem_slice(
        include_str!("../../../tests/testdata/certs/server.key").as_bytes(),
    )
    .unwrap();
    ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap()
}

/// Block on one EAPOL frame from the authenticator's raw socket.
fn recv_wired_auth(fd: &std::os::fd::OwnedFd) -> Vec<u8> {
    loop {
        match recv_eapol_frame(fd.as_raw_fd()) {
            Ok(frame) if !frame.is_empty() => return frame,
            Ok(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10))
            }
            Err(e) => panic!("wired authenticator recv: {e}"),
        }
    }
}

/// Receive one complete EAP-TLS message from the supplicant,
/// reassembling RFC 5216 fragments and acknowledging each non-final
/// fragment.
fn recv_wired_tls_message(
    fd: &OwnedFd,
    if_index: u32,
    mac: [u8; 6],
) -> Vec<u8> {
    let mut tls_data = Vec::new();
    let mut expected_len = None;
    loop {
        let frame = recv_wired_auth(fd);
        let eap = EapolEapFrame::parse(&frame).expect("authenticator EAPOL");
        let packet = EapPacket::parse(&eap.payload).expect("authenticator EAP");
        assert_eq!(
            packet.type_,
            Some(TYPE_TLS),
            "authenticator expected EAP-TLS"
        );
        let (flags, fragment) =
            parse_tls_message(&packet.body).expect("authenticator TLS");
        if flags & EAP_TLS_FLAG_L != 0 {
            expected_len =
                Some(u32::from_be_bytes(packet.body[1..5].try_into().unwrap())
                    as usize);
        }
        tls_data.extend_from_slice(fragment);
        let complete = flags & EAP_TLS_FLAG_M == 0
            && expected_len.is_none_or(|len| tls_data.len() == len);
        if complete {
            return tls_data;
        }
        let ack = EapPacket::build(
            CODE_REQUEST,
            2,
            Some(TYPE_TLS),
            &build_tls_message(&[]),
        );
        send_eapol_frame(
            fd.as_raw_fd(),
            if_index,
            &mac,
            &EapolEapFrame::build(&ack),
        )
        .unwrap();
    }
}

/// Send one EAP-TLS message to the supplicant, splitting it into
/// RFC 5216 fragments and waiting for an ACK between non-final fragments.
fn send_wired_tls_message(
    fd: &OwnedFd,
    if_index: u32,
    mac: [u8; 6],
    tls_data: &[u8],
) {
    let total = tls_data.len();
    let mut offset = 0;
    loop {
        let take = (total - offset).min(EAP_TLS_MAX_FRAGMENT);
        let first = offset == 0;
        let more = offset + take < total;
        let mut flags = 0u8;
        if first {
            flags |= EAP_TLS_FLAG_L;
        }
        if more {
            flags |= EAP_TLS_FLAG_M;
        }
        let mut body = Vec::with_capacity(1 + 4 + take);
        body.push(flags);
        if first {
            body.extend_from_slice(&(total as u32).to_be_bytes());
        }
        body.extend_from_slice(&tls_data[offset..offset + take]);
        let msg = EapPacket::build(CODE_REQUEST, 2, Some(TYPE_TLS), &body);
        send_eapol_frame(
            fd.as_raw_fd(),
            if_index,
            &mac,
            &EapolEapFrame::build(&msg),
        )
        .unwrap();
        offset += take;
        if !more {
            break;
        }
        let frame = recv_wired_auth(fd);
        let eap = EapolEapFrame::parse(&frame).expect("authenticator EAPOL");
        let packet = EapPacket::parse(&eap.payload).expect("authenticator EAP");
        assert_eq!(packet.type_, Some(TYPE_TLS), "expected EAP-TLS ACK");
        let (flags, data) =
            parse_tls_message(&packet.body).expect("authenticator TLS ACK");
        assert_eq!(flags, 0, "expected EAP-TLS fragment ACK");
        assert!(data.is_empty(), "expected EAP-TLS fragment ACK");
    }
}

/// Run the EAP-Identity and EAP-TLS 1.3 exchange, then EAP-Success.
fn run_wired_eap_tls(
    fd: &OwnedFd,
    if_index: u32,
    mac: [u8; 6],
) -> ServerConnection {
    // Client sends EAPOL-Start first; answer with Identity.
    let _start = recv_wired_auth(fd);
    let identity = EapPacket::build(CODE_REQUEST, 1, Some(TYPE_IDENTITY), b"");
    send_eapol_frame(
        fd.as_raw_fd(),
        if_index,
        &mac,
        &EapolEapFrame::build(&identity),
    )
    .unwrap();
    // Read the client's EAP-Response/Identity before starting TLS.
    let _identity_response = recv_wired_auth(fd);

    // EAP-TLS: Start, then exchange TLS records until both sides are
    // done, then EAP-Success.
    let start = EapPacket::build(
        CODE_REQUEST,
        2,
        Some(TYPE_TLS),
        &[EAP_TLS_FLAG_START],
    );
    send_eapol_frame(
        fd.as_raw_fd(),
        if_index,
        &mac,
        &EapolEapFrame::build(&start),
    )
    .unwrap();

    let mut server =
        ServerConnection::new(Arc::new(wired_server_config())).unwrap();
    let mut tx = Vec::new();
    loop {
        let tls_data = recv_wired_tls_message(fd, if_index, mac);
        if !tls_data.is_empty() {
            let used = server.read_tls(&mut Cursor::new(&tls_data)).unwrap();
            assert_eq!(used, tls_data.len());
            server.process_new_packets().unwrap();
            server.write_tls(&mut tx).unwrap();
        }

        if !server.is_handshaking() {
            // RFC 9190 section 2.5: TLS 1.3 sends the protected success
            // indication as one octet of application data.
            std::io::Write::write_all(&mut server.writer(), &[0]).unwrap();
            server.write_tls(&mut tx).unwrap();
            if !tx.is_empty() {
                send_wired_tls_message(fd, if_index, mac, &tx);
                tx.clear();
                // Client ACKs the final flight.
                let _ack = recv_wired_auth(fd);
            }
            // The identifier matches the last Request, as in hostapd.
            let success = EapPacket::build(CODE_SUCCESS, 2, None, b"");
            send_eapol_frame(
                fd.as_raw_fd(),
                if_index,
                &mac,
                &EapolEapFrame::build(&success),
            )
            .unwrap();
            return server;
        }

        if !tx.is_empty() {
            send_wired_tls_message(fd, if_index, mac, &tx);
            tx.clear();
        }
    }
}

fn run_wired_authenticator(fd: OwnedFd, if_index: u32, mac: [u8; 6]) {
    let _server = run_wired_eap_tls(&fd, if_index, mac);
}

/// Run EAP-TLS, derive the EAP CAK/CKN, and drive MKA as the key server.
fn run_wired_authenticator_eap_macsec(
    fd: OwnedFd,
    if_index: u32,
    mac: [u8; 6],
    client_mac: [u8; 6],
    iface_name: &'static str,
    macsec_iface: &'static str,
    stop: Arc<AtomicBool>,
) {
    let server = run_wired_eap_tls(&fd, if_index, mac);

    let mut key_material = [0u8; shuli_core::MSK_LEN * 2];
    let key_material = server
        .export_keying_material(
            &mut key_material,
            b"EXPORTER_EAP_TLS_Key_Material",
            Some(&[TYPE_TLS]),
        )
        .expect("server MSK export");
    let msk = &key_material[..shuli_core::MSK_LEN];
    let mut method_id = [0u8; 64];
    let method_id = server
        .export_keying_material(
            &mut method_id,
            b"EXPORTER_EAP_TLS_Method-Id",
            Some(&[TYPE_TLS]),
        )
        .expect("server session id export");
    let mut session_id = vec![TYPE_TLS];
    session_id.extend_from_slice(method_id);
    let cak = derive_eap_cak_len(msk, &mac, &client_mac, 16).expect("EAP CAK");
    let ckn =
        derive_eap_ckn(msk, &session_id, &mac, &client_mac).expect("EAP CKN");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("authenticator runtime");
    let mut mka = {
        let _enter = runtime.enter();
        MkaSession::new(
            iface_name,
            &MacsecConfig {
                cak,
                ckn,
                key_server_priority: 0x10,
                can_be_key_server: true,
                macsec_iface: Some(macsec_iface.to_string()),
                replay_window: 0,
                encrypt: true,
            },
        )
        .expect("EAP-MACsec authenticator MKA")
    };
    runtime.block_on(async {
        while !stop.load(Ordering::Relaxed) {
            mka.run().await.expect("authenticator MKA run");
        }
        mka.shutdown().await.expect("authenticator MKA shutdown");
    });
}

/// Authenticator that rejects the supplicant immediately after the
/// Identity exchange.
fn run_wired_authenticator_failure(fd: OwnedFd, if_index: u32, mac: [u8; 6]) {
    let _start = recv_wired_auth(&fd);
    let identity = EapPacket::build(CODE_REQUEST, 1, Some(TYPE_IDENTITY), b"");
    send_eapol_frame(
        fd.as_raw_fd(),
        if_index,
        &mac,
        &EapolEapFrame::build(&identity),
    )
    .unwrap();
    let response = recv_wired_auth(&fd);
    let response =
        EapolEapFrame::parse(&response).expect("authenticator EAPOL");
    let response = EapPacket::parse(&response.payload).expect("EAP response");
    assert_eq!(response.type_, Some(TYPE_IDENTITY));
    let failure = EapPacket::build(shuli_core::CODE_FAILURE, 1, None, b"");
    send_eapol_frame(
        fd.as_raw_fd(),
        if_index,
        &mac,
        &EapolEapFrame::build(&failure),
    )
    .unwrap();
}

/// Copy the test certificates needed by the wired client to a private
/// directory (the authenticator embeds its own copies at compile time).
fn write_test_certs() {
    std::fs::create_dir_all(CERT_DIR).expect("create cert dir");
    for name in ["ca.pem", "client.pem", "client.key"] {
        let src = format!(
            "{}/../../tests/testdata/certs/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::copy(src, format!("{CERT_DIR}/{name}")).expect("copy cert");
    }
}

/// Wired 802.1X (EAP-TLS): EAP-Success authorizes the port; there is no
/// 4-way handshake or key install on wired links.
#[tokio::test]
async fn wired_8021x_eap_tls_connect() {
    init_logger();
    require_root();

    write_test_certs();
    let _env = WiredVethEnv::setup();
    // Bind the authenticator socket before the client can send EAPOL-Start.
    let (auth_fd, auth_if_index, auth_mac) =
        open_eapol_socket("veth1").expect("authenticator socket");
    let auth = std::thread::spawn(move || {
        run_wired_authenticator(auth_fd, auth_if_index, auth_mac);
    });

    let mut eap = EapConfig::default();
    eap.identity = "shuli-test".to_string();
    eap.ca_cert = Some(format!("{CERT_DIR}/ca.pem").into());
    eap.client_cert = Some(format!("{CERT_DIR}/client.pem").into());
    eap.client_key = Some(format!("{CERT_DIR}/client.key").into());
    eap.server_name = Some("eap-tls.test".to_string());
    let mut client =
        WiredClient::init_with_auth("veth0", WiredAuth::Eap(eap.clone()))
            .expect("wired client");

    let mut connected = false;
    for _ in 0..20 {
        let step = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(WiredState::Connected)) => {
                connected = true;
                break;
            }
            Ok(Ok(WiredState::Failed)) => {
                panic!("wired 802.1X failed");
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => panic!("wired client error: {e}"),
            Err(_) => panic!("wired client made no progress within 20 s"),
        }
    }
    assert!(
        connected,
        "wired 802.1X EAP-TLS never reached the Connected state"
    );
    assert_eq!(client.state(), WiredState::Connected);
    auth.join().expect("wired authenticator thread");
}

/// EAP-TLS followed by MACsec/MKA using CAK/CKN derived from the EAP
/// MSK and Session-Id.
#[tokio::test]
async fn wired_eap_macsec_connect() {
    init_logger();
    require_root();

    write_test_certs();
    let _env = WiredVethEnv::setup_named("eapm0", "eapm1");
    sh_allow_fail("ip link del macsec-eap-a");
    sh_allow_fail("ip link del macsec-eap-b");

    let (auth_fd, auth_if_index, auth_mac) =
        open_eapol_socket("eapm1").expect("authenticator socket");
    let client_mac = read_iface_mac("eapm0");
    let stop = Arc::new(AtomicBool::new(false));
    let auth_stop = stop.clone();
    let auth = std::thread::spawn(move || {
        run_wired_authenticator_eap_macsec(
            auth_fd,
            auth_if_index,
            auth_mac,
            client_mac,
            "eapm1",
            "macsec-eap-b",
            auth_stop,
        );
    });

    let mut eap = EapConfig::default();
    eap.identity = "shuli-test".to_string();
    eap.ca_cert = Some(format!("{CERT_DIR}/ca.pem").into());
    eap.client_cert = Some(format!("{CERT_DIR}/client.pem").into());
    eap.client_key = Some(format!("{CERT_DIR}/client.key").into());
    eap.server_name = Some("eap-tls.test".to_string());
    let macsec = MacsecEapConfig {
        cak_bits: 128,
        key_server_priority: 0xff,
        can_be_key_server: false,
        macsec_iface: Some("macsec-eap-a".to_string()),
        replay_window: 0,
        encrypt: true,
    };
    let mut client = WiredClient::init_with_auth(
        "eapm0",
        WiredAuth::EapMacsec { eap, macsec },
    )
    .expect("EAP-MACsec client");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut connected = false;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(5), client.run()).await {
            Ok(Ok(WiredState::Connected)) => {
                connected = true;
                break;
            }
            Ok(Ok(WiredState::Failed)) => {
                panic!("EAP-MACsec client failed");
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => panic!("EAP-MACsec client error: {e}"),
            Err(_) => panic!("EAP-MACsec client made no progress"),
        }
    }
    assert!(
        connected,
        "EAP-derived MACsec never reached the Connected state"
    );
    assert_eq!(client.state(), WiredState::Connected);

    let mac_a = read_iface_mac("macsec-eap-a");
    let mac_b = read_iface_mac("macsec-eap-b");
    let ifindex_a = iface_index("macsec-eap-a");
    let raw_a = open_raw_socket("macsec-eap-a");
    let raw_b = open_raw_socket("macsec-eap-b");
    let payload = b"shuli-eap-macsec";
    send_raw_frame(&raw_a, ifindex_a, &mac_a, &mac_b, 0x88b5, payload);
    assert!(
        recv_raw_frame(&raw_b, 0x88b5, payload, Duration::from_secs(5)),
        "EAP-derived MACsec data path never delivered the frame"
    );

    drop(raw_a);
    drop(raw_b);
    client.shutdown().await.expect("shutdown EAP-MACsec client");
    assert!(
        !iface_exists("macsec-eap-a"),
        "macsec-eap-a was not removed"
    );

    stop.store(true, Ordering::Relaxed);
    auth.join().expect("EAP-MACsec authenticator thread");
    assert!(
        !iface_exists("macsec-eap-b"),
        "macsec-eap-b was not removed"
    );
}

/// A real EAPOL rejection must move the wired client to `Failed`
/// instead of retrying the same EAP exchange forever.
#[tokio::test]
async fn wired_8021x_eap_failure_is_reported() {
    init_logger();
    require_root();

    write_test_certs();
    let _env = WiredVethEnv::setup();
    let (auth_fd, auth_if_index, auth_mac) =
        open_eapol_socket("veth1").expect("authenticator socket");
    let auth = std::thread::spawn(move || {
        run_wired_authenticator_failure(auth_fd, auth_if_index, auth_mac);
    });

    let mut eap = EapConfig::default();
    eap.identity = "shuli-test".to_string();
    eap.ca_cert = Some(format!("{CERT_DIR}/ca.pem").into());
    eap.client_cert = Some(format!("{CERT_DIR}/client.pem").into());
    eap.client_key = Some(format!("{CERT_DIR}/client.key").into());
    eap.server_name = Some("eap-tls.test".to_string());
    let mut client =
        WiredClient::init_with_auth("veth0", WiredAuth::Eap(eap.clone()))
            .expect("wired client");

    let mut failed = false;
    for _ in 0..10 {
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.run(),
        )
        .await
        {
            Ok(Ok(WiredState::Failed)) => {
                failed = true;
                break;
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => panic!("wired client error: {e}"),
            Err(_) => panic!("wired client made no progress within 10 s"),
        }
    }
    assert!(failed, "EAP-Failure was not reported");
    assert_eq!(client.state(), WiredState::Failed);
    auth.join().expect("wired authenticator thread");
}

/// MACsec/MKA end-to-end: two participants with the same pre-shared
/// CAK/CKN over a veth pair elect a key server, distribute a SAK,
/// install it into the kernel MACsec devices, and pass traffic.
#[tokio::test]
async fn wired_macsec_mka_connect() {
    init_logger();
    require_root();

    let _env = WiredVethEnv::setup_named("mka0", "mka1");
    sh_allow_fail("ip link del macsec-a");
    sh_allow_fail("ip link del macsec-b");

    let cak = vec![0x11u8; 16];
    let ckn = vec![0x22u8; 16];
    let mut a = WiredClient::init_with_auth(
        "mka0",
        WiredAuth::Macsec(MacsecConfig {
            cak: cak.clone(),
            ckn: ckn.clone(),
            key_server_priority: 0x10,
            can_be_key_server: true,
            macsec_iface: Some("macsec-a".to_string()),
            replay_window: 0,
            encrypt: true,
        }),
    )
    .expect("MKA client A");
    let mut b = WiredClient::init_with_auth(
        "mka1",
        WiredAuth::Macsec(MacsecConfig {
            cak,
            ckn,
            key_server_priority: 0xff,
            can_be_key_server: false,
            macsec_iface: Some("macsec-b".to_string()),
            replay_window: 0,
            encrypt: true,
        }),
    )
    .expect("MKA client B");

    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let (mut a_ok, mut b_ok) = (false, false);
    while tokio::time::Instant::now() < deadline && !(a_ok && b_ok) {
        let (ra, rb) = tokio::join!(a.run(), b.run());
        match ra {
            Ok(WiredState::Connected) => a_ok = true,
            Ok(WiredState::Failed) => panic!("MKA client A failed"),
            Ok(_) => {}
            Err(e) => panic!("MKA client A error: {e}"),
        }
        match rb {
            Ok(WiredState::Connected) => b_ok = true,
            Ok(WiredState::Failed) => panic!("MKA client B failed"),
            Ok(_) => {}
            Err(e) => panic!("MKA client B error: {e}"),
        }
    }
    assert!(
        a_ok && b_ok,
        "MKA never secured both participants (A={a_ok}, B={b_ok})"
    );
    assert_eq!(a.state(), WiredState::Connected);
    assert_eq!(b.state(), WiredState::Connected);

    // Both endpoints live in the same network namespace, so routing
    // between their IP addresses short-circuits via `lo`. Exercise the
    // kernel MACsec data path directly with raw Ethernet frames instead.
    let mac_a = read_iface_mac("macsec-a");
    let mac_b = read_iface_mac("macsec-b");
    let ifindex_a = iface_index("macsec-a");
    let ifindex_b = iface_index("macsec-b");
    let raw_a = open_raw_socket("macsec-a");
    let raw_b = open_raw_socket("macsec-b");

    let payload = b"shuli-mka-data-path";
    send_raw_frame(&raw_a, ifindex_a, &mac_a, &mac_b, 0x88b5, payload);
    assert!(
        recv_raw_frame(&raw_b, 0x88b5, payload, Duration::from_secs(5)),
        "MACsec A->B data path never delivered the frame"
    );

    let reply = b"shuli-mka-reply";
    send_raw_frame(&raw_b, ifindex_b, &mac_b, &mac_a, 0x88b5, reply);
    assert!(
        recv_raw_frame(&raw_a, 0x88b5, reply, Duration::from_secs(5)),
        "MACsec B->A data path never delivered the frame"
    );

    // An MKPDU with a bad ICV (another CA or an attacker on the
    // segment) must be ignored, not tear the session down.
    let raw_peer = open_raw_socket("mka1");
    let peer_ifindex = iface_index("mka1");
    let peer_mac = read_iface_mac("mka1");
    let mut bad_mkpdu = vec![0x03u8, 0x05, 0x00, 0x20];
    bad_mkpdu.extend_from_slice(&[0u8; 28]);
    send_raw_frame(
        &raw_peer,
        peer_ifindex,
        &peer_mac,
        &PAE_GROUP_ADDR,
        0x888e,
        &bad_mkpdu,
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    for _ in 0..3 {
        assert!(
            a.run().await.is_ok(),
            "invalid MKPDU must not abort the MKA session"
        );
    }

    drop(raw_a);
    drop(raw_b);
    drop(raw_peer);
    a.shutdown().await.expect("shutdown client A");
    b.shutdown().await.expect("shutdown client B");
    assert!(!iface_exists("macsec-a"), "macsec-a was not removed");
    assert!(!iface_exists("macsec-b"), "macsec-b was not removed");
}

async fn macsec_sa_counts(iface: &str) -> (usize, usize) {
    const MAX_ATTEMPTS: usize = 5;
    let (connection, handle, _) =
        nl_macsec::new_connection().expect("macsec netlink connection");
    tokio::spawn(connection);
    let ifindex = iface_index(iface);
    let mut attempt = 1;
    let configs = loop {
        match handle.get_all().await {
            Ok(configs) => break configs,
            Err(err)
                if err.kind()
                    == nl_macsec::NlMacSecErrorKind::IncompleteDump
                    && attempt < MAX_ATTEMPTS =>
            {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(10 * attempt as u64))
                    .await;
            }
            Err(err) => panic!("dump MACsec state: {err}"),
        }
    };
    let config = configs
        .into_iter()
        .find(|config| config.ifindex == ifindex)
        .expect("MACsec SecY state");
    let tx = config.tx_sa.len();
    let rx = config.rx_sc.iter().map(|sc| sc.sa_list.len()).sum();
    (tx, rx)
}

/// Reusing a MACsec device must validate its immutable SecY settings
/// and clear associations left by a previous run.
#[tokio::test]
async fn wired_macsec_reuse_validates_and_clears_stale_sas() {
    init_logger();
    require_root();

    let _env = WiredVethEnv::setup_named("chk0", "chk1");
    sh_allow_fail("ip link del macsec-check");
    let sci = [0x02, 0, 0, 0, 0, 1, 0, 1];
    let mut first = MacsecDevice::create("chk0", "macsec-check", sci, 32, true)
        .await
        .expect("create MACsec device");
    let ki = KeyId { mi: [7; 12], kn: 1 };
    let sak = [0x11; 16];
    first
        .install_tx_sa(1, &ki, &sak, true)
        .await
        .expect("install TX SA");
    first
        .install_rx_sa(&[0x02, 0, 0, 0, 0, 2, 0, 1], 1, &ki, &sak)
        .await
        .expect("install RX SA");
    assert_eq!(macsec_sa_counts("macsec-check").await, (1, 1));
    drop(first);

    let reused = MacsecDevice::create("chk0", "macsec-check", sci, 32, true)
        .await
        .expect("reuse matching MACsec device");
    assert_eq!(
        macsec_sa_counts("macsec-check").await,
        (0, 0),
        "stale SAs were not cleared on reuse"
    );

    let error = MacsecDevice::create("chk1", "macsec-check", sci, 32, true)
        .await
        .err()
        .expect("base interface mismatch");
    assert!(error.to_string().contains("base interface"), "{error}");

    let error = MacsecDevice::create(
        "chk0",
        "macsec-check",
        [0x02, 0, 0, 0, 0, 3, 0, 1],
        32,
        true,
    )
    .await
    .err()
    .expect("SCI mismatch");
    assert!(error.to_string().contains("SCI"), "{error}");

    let error = MacsecDevice::create("chk0", "macsec-check", sci, 32, false)
        .await
        .err()
        .expect("encrypt mismatch");
    assert!(error.to_string().contains("encrypt"), "{error}");

    reused.remove().await.expect("remove reused MACsec device");
}

fn iface_exists(iface: &str) -> bool {
    let name = std::ffi::CString::new(iface).expect("iface name");
    unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
}

fn read_iface_mac(iface: &str) -> [u8; 6] {
    let text =
        std::fs::read_to_string(format!("/sys/class/net/{iface}/address"))
            .unwrap_or_else(|e| panic!("read {iface} address: {e}"));
    let mut mac = [0u8; 6];
    for (i, part) in text.trim().split(':').enumerate() {
        mac[i] = u8::from_str_radix(part, 16)
            .unwrap_or_else(|e| panic!("invalid MAC octet {part:?}: {e}"));
    }
    mac
}

fn iface_index(iface: &str) -> u32 {
    let name = std::ffi::CString::new(iface).expect("iface name");
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    assert_ne!(index, 0, "interface {iface} not found");
    index
}

fn open_raw_socket(iface: &str) -> OwnedFd {
    let ifindex = iface_index(iface);
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0x0003u16.to_be() as i32,
        )
    };
    assert!(
        fd >= 0,
        "raw socket on {iface}: {}",
        std::io::Error::last_os_error()
    );
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = 0x0003u16.to_be();
    sll.sll_ifindex = ifindex as i32;
    let rc = unsafe {
        libc::bind(
            fd,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert!(
        rc >= 0,
        "bind raw socket on {iface}: {}",
        std::io::Error::last_os_error()
    );
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn send_raw_frame(
    fd: &OwnedFd,
    ifindex: u32,
    src: &[u8; 6],
    dst: &[u8; 6],
    ethertype: u16,
    payload: &[u8],
) {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(dst);
    frame.extend_from_slice(src);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);

    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = 0x0003u16.to_be();
    sll.sll_ifindex = ifindex as i32;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(dst);
    let rc = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(
        rc,
        frame.len() as isize,
        "send raw frame: {}",
        std::io::Error::last_os_error()
    );
}

fn recv_raw_frame(
    fd: &OwnedFd,
    ethertype: u16,
    payload: &[u8],
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let wait = (deadline - Instant::now()).as_millis().clamp(1, 500) as i32;
        let rc = unsafe { libc::poll(&mut pfd, 1, wait) };
        if rc <= 0 {
            continue;
        }
        let mut buf = [0u8; 2048];
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 14 {
            continue;
        }
        let n = n as usize;
        if u16::from_be_bytes([buf[12], buf[13]]) != ethertype {
            continue;
        }
        if n >= 14 + payload.len() && &buf[14..14 + payload.len()] == payload {
            return true;
        }
    }
    false
}
