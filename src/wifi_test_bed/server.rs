// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::File,
    net::Ipv4Addr,
    path::Path,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use shuli_ap::{ApControlClient, ApControlRequest, ApDaemon};
use tokio::{
    net::TcpListener,
    time::{sleep, timeout},
};

use crate::{
    cases::{self, Case, EAP_USER_FILE, EapPaths},
    cli::ApOptions,
    platform,
    protocol::{self, Connection, PROTOCOL_VERSION},
};

const AP_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 188, 1);
const STA_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 188, 2);

struct BridgeGuard {
    name: String,
}

impl Drop for BridgeGuard {
    fn drop(&mut self) {
        platform::delete_bridge(&self.name);
    }
}

pub(crate) async fn run(options: ApOptions) -> Result<(), String> {
    protocol::ensure_dir(&options.output_dir)?;
    let repo = std::env::current_dir().map_err(|error| {
        format!("cannot determine repository path: {error}")
    })?;
    init_logger(&options.output_dir.join("ap-host.log"))?;
    let interface = match options.iface.clone() {
        Some(interface) => interface,
        None => platform::detect_interface("AP")?,
    };
    platform::reset_driver(&interface)?;
    let phy = platform::phy_name(&interface)?;
    let primary_bssid = platform::mac_address(&interface)?;
    let ap_interface_limit = platform::max_ap_interfaces(&phy)?;
    let beacon_protection = platform::supports_beacon_protection(&phy)?;
    let all_cases = cases::selected(&options.cases)?;
    let eap = cases::eap_paths(&repo);
    std::fs::write(
        options.output_dir.join(EAP_USER_FILE),
        cases::eap_user_contents(),
    )
    .map_err(|error| format!("failed to write EAP user file: {error}"))?;

    platform::cleanup_ap_interfaces();
    platform::prepare_interface(&interface, false)?;

    let listener =
        TcpListener::bind(options.listen).await.map_err(|error| {
            format!("failed to listen on {}: {error}", options.listen)
        })?;
    println!(
        "wifi_test_bed AP ready: listen={} iface={interface} phy={phy} \
         cases={}",
        options.listen,
        all_cases.len()
    );

    let (stream, _) = timeout(
        Duration::from_secs(options.station_timeout_secs),
        listener.accept(),
    )
    .await
    .map_err(|_| {
        format!(
            "timed out after {} seconds waiting for the station to connect",
            options.station_timeout_secs
        )
    })?
    .map_err(|error| format!("failed to accept station: {error}"))?;
    let mut connection = Connection::new(stream)
        .map_err(|error| format!("failed to initialize connection: {error}"))?;
    let hello = timeout(
        Duration::from_secs(options.station_timeout_secs),
        connection.recv(),
    )
    .await
    .map_err(|_| {
        format!(
            "timed out after {} seconds waiting for station hello",
            options.station_timeout_secs
        )
    })??;
    if protocol::field_str(&hello, "type") != Some("hello") {
        return Err("station did not send a hello message".to_string());
    }
    if protocol::field_u64(&hello, "version") != Some(PROTOCOL_VERSION) {
        return Err("station protocol version mismatch".to_string());
    }
    let station_interface =
        protocol::field_str(&hello, "iface").unwrap_or("unknown");
    let station_mac =
        protocol::field_str(&hello, "iface_mac").and_then(cases::parse_mac);
    let station_beacon_protection =
        protocol::field_bool(&hello, "beacon_protection");
    println!(
        "station connected: peer={} iface={station_interface}",
        connection.peer()
    );
    let mut ready = protocol::message("ready");
    ready.insert("version".to_string(), json!(PROTOCOL_VERSION));
    ready.insert(
        "output_dir".to_string(),
        json!(options.output_dir.display().to_string()),
    );
    ready.insert("repo".to_string(), json!(repo.display().to_string()));
    connection
        .send(Value::Object(ready))
        .await
        .map_err(|error| format!("failed to send ready message: {error}"))?;

    let mut results = Vec::new();
    for case in all_cases {
        if case.bsses.iter().any(|bss| bss.security.beacon_prot)
            && (!beacon_protection || !station_beacon_protection)
        {
            println!("\n[{}] {}", case.name, case.description);
            let detail = if !beacon_protection {
                format!("phy {phy} does not support beacon protection")
            } else {
                format!(
                    "station {station_interface} does not support beacon \
                     protection"
                )
            };
            println!("  SKIP {detail}");
            results.push(json!({
                "case": case.name,
                "result": "skip",
                "seconds": 0.0,
                "detail": detail,
            }));
            continue;
        }
        if let Some(limit) = ap_interface_limit
            && case.bsses.len() > limit
        {
            println!("\n[{}] {}", case.name, case.description);
            let detail = format!(
                "needs {} AP interfaces, but {phy} supports at most {limit}",
                case.bsses.len()
            );
            println!("  SKIP {detail}");
            results.push(json!({
                "case": case.name,
                "result": "skip",
                "seconds": 0.0,
                "detail": detail,
            }));
            continue;
        }
        println!("\n[{}] {}", case.name, case.description);
        let started = Instant::now();
        let result = run_case(
            &mut connection,
            &options,
            &interface,
            primary_bssid,
            &repo,
            &eap,
            &case,
            station_mac,
        )
        .await;
        let elapsed = started.elapsed();
        match result {
            Ok(detail) => {
                println!("  PASS ({:.2}s) {detail}", elapsed.as_secs_f64());
                results.push(json!({
                    "case": case.name,
                    "result": "pass",
                    "seconds": elapsed.as_secs_f64(),
                    "detail": detail,
                }));
            }
            Err(error) => {
                println!("  FAIL ({:.2}s) {error}", elapsed.as_secs_f64());
                results.push(json!({
                    "case": case.name,
                    "result": "fail",
                    "seconds": elapsed.as_secs_f64(),
                    "detail": error,
                }));
                if !options.keep_going {
                    break;
                }
            }
        }
    }

    let mut done = protocol::message("done");
    done.insert("results".to_string(), Value::Array(results.clone()));
    let _ = connection.send(Value::Object(done)).await;
    write_summary(&options.output_dir, &results)?;
    platform::prepare_interface(&interface, false)?;
    println!("\nRun directory: {}", options.output_dir.display());
    if results.iter().any(|result| result["result"] == "fail") {
        Err("one or more WiFi test cases failed".to_string())
    } else {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_case(
    connection: &mut Connection,
    options: &ApOptions,
    interface: &str,
    primary_bssid: [u8; 6],
    repo: &Path,
    eap: &EapPaths,
    case: &Case,
    station_mac: Option<[u8; 6]>,
) -> Result<String, String> {
    let case_channel = options.channel.unwrap_or(case.channel);
    let case_dir = options.output_dir.join(case.name);
    protocol::ensure_dir(&case_dir)?;
    let events_path = case_dir.join("station-events.jsonl");
    let _ = std::fs::remove_file(&events_path);
    platform::cleanup_ap_interfaces();
    platform::reset_driver(interface)?;
    platform::prepare_interface(interface, false)?;
    let bridge = case
        .bsses
        .iter()
        .any(|bss| bss.bridge)
        .then(|| format!("shtb{}", std::process::id()));
    let _bridge_guard = if let Some(bridge) = bridge.as_deref() {
        platform::create_bridge(bridge)?;
        Some(BridgeGuard {
            name: bridge.to_string(),
        })
    } else {
        None
    };

    let socket = case_dir.join("control.sock");
    let _ = std::fs::remove_file(&socket);
    let mut config = case.ap_config(
        interface,
        Some(primary_bssid),
        options,
        &socket,
        &options.output_dir.join(EAP_USER_FILE),
        eap,
    );
    if case.bsses.iter().any(|bss| bss.security.psk_file) {
        let station_mac = station_mac.ok_or_else(|| {
            "station did not report its MAC address for wpa_psk_file"
                .to_string()
        })?;
        let path = case_dir.join(cases::PSK_FILE);
        let content = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {}\n",
            station_mac[0],
            station_mac[1],
            station_mac[2],
            station_mac[3],
            station_mac[4],
            station_mac[5],
            cases::PASS
        );
        std::fs::write(&path, content).map_err(|error| {
            format!("failed to write {}: {error}", path.display())
        })?;
        case.configure_psk_file(&mut config, &path);
    }
    if let Some(bridge) = bridge.as_deref() {
        case.configure_bridge(&mut config, bridge);
    }
    if case.bsses.iter().any(|bss| bss.mac_acl.is_some()) {
        let station_mac = station_mac.ok_or_else(|| {
            "station did not report its MAC address for MAC ACL".to_string()
        })?;
        let path = case_dir.join(cases::MAC_FILE);
        let content = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
            station_mac[0],
            station_mac[1],
            station_mac[2],
            station_mac[3],
            station_mac[4],
            station_mac[5]
        );
        std::fs::write(&path, content).map_err(|error| {
            format!("failed to write {}: {error}", path.display())
        })?;
        case.configure_mac_acl(&mut config, &path);
    }
    let network_interface = bridge.as_deref().unwrap_or(interface);
    let mut daemon = ApDaemon::start(config).await.map_err(|error| {
        format!("failed to start shuli AP library: {error}")
    })?;
    let daemon_task = tokio::task::spawn_local(async move {
        daemon.run().await.map_err(|error| error.to_string())
    });
    platform::set_address(network_interface, AP_IP, 24)?;
    sleep(Duration::from_millis(300)).await;

    let mut run = protocol::message("run");
    run.insert("case".to_string(), json!(case.name));
    run.insert(
        "case_dir".to_string(),
        json!(case_dir.display().to_string()),
    );
    run.insert("channel".to_string(), json!(case_channel));
    run.insert(
        "country".to_string(),
        json!(
            options
                .country
                .clone()
                .or_else(|| case.country.map(str::to_string))
        ),
    );
    run.insert("ap_ip".to_string(), json!(AP_IP.to_string()));
    run.insert("sta_ip".to_string(), json!(STA_IP.to_string()));
    run.insert("timeout_secs".to_string(), json!(options.timeout_secs));
    run.insert("station".to_string(), case.station_payload(eap, options));
    connection
        .send(Value::Object(run))
        .await
        .map_err(|error| format!("failed to send run command: {error}"))?;

    let wait = Duration::from_secs(options.timeout_secs);
    let ap_rejection_metric = expected_ap_rejection_metric(case);
    if case.station.expect_rejection
        && let Err(error) = wait_for_state(
            connection,
            case.name,
            "connect_rejected",
            wait,
            &events_path,
        )
        .await
    {
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Err(error);
    }
    if let Some(metric) = ap_rejection_metric
        && let Err(error) = wait_for_ap_metric(&socket, metric, 1).await
    {
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Err(error);
    }
    if case.station.expect_rejection || ap_rejection_metric.is_some() {
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Ok(rejection_detail(case).to_string());
    }
    let data_ready =
        wait_for_state(connection, case.name, "data_ready", wait, &events_path)
            .await;
    if let Err(error) = data_ready {
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Err(error);
    }

    if let Err(error) = platform::ping(network_interface, STA_IP) {
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Err(format!("WiFi data path failed: {error}"));
    }
    if case.expect_inactivity {
        if let Err(error) = wait_for_state(
            connection,
            case.name,
            "inactivity_disconnect",
            wait,
            &events_path,
        )
        .await
        {
            stop_case(connection, &socket, daemon_task).await;
            platform::prepare_interface(interface, false)?;
            return Err(error);
        }
        if let Err(error) = wait_for_station_count(&socket, 0).await {
            stop_case(connection, &socket, daemon_task).await;
            platform::prepare_interface(interface, false)?;
            return Err(error);
        }
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Ok(format!(
            "connected, pinged {STA_IP}, AP inactivity timeout disconnected \
             the station"
        ));
    }

    if let Err(error) = wait_for_rekey_counts(&socket, case).await {
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Err(error);
    }
    if case.wait_pmksa_expiry
        && let Err(error) = wait_for_pmksa_expiry(&socket).await
    {
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Err(error);
    }
    if case.wait_pmksa_expiry {
        let station_mac = station_mac.ok_or_else(|| {
            "station did not report its MAC address for PMKSA fallback"
                .to_string()
        })?;
        if let Err(error) = disconnect_station(&socket, station_mac).await {
            stop_case(connection, &socket, daemon_task).await;
            platform::prepare_interface(interface, false)?;
            return Err(error);
        }
        if let Err(error) = wait_for_state(
            connection,
            case.name,
            "data_ready",
            wait,
            &events_path,
        )
        .await
        {
            stop_case(connection, &socket, daemon_task).await;
            platform::prepare_interface(interface, false)?;
            return Err(error);
        }
        if let Err(error) = wait_for_ap_metric(&socket, "pmksa_misses", 1).await
        {
            stop_case(connection, &socket, daemon_task).await;
            platform::prepare_interface(interface, false)?;
            return Err(error);
        }
        if let Err(error) = platform::ping(network_interface, STA_IP) {
            stop_case(connection, &socket, daemon_task).await;
            platform::prepare_interface(interface, false)?;
            return Err(format!(
                "WiFi data path failed after PMKSA fallback: {error}"
            ));
        }
    }

    let roam_detail = if case.expects_roam {
        match run_btm_roam(
            connection,
            &socket,
            case,
            &events_path,
            case_channel,
            primary_bssid,
        )
        .await
        {
            Ok(target) => Some(format!("roamed to {target}")),
            Err(error) => {
                stop_case(connection, &socket, daemon_task).await;
                platform::prepare_interface(interface, false)?;
                return Err(error);
            }
        }
    } else {
        None
    };
    if case.expected_okc_hits > 0
        && let Err(error) =
            wait_for_ap_metric(&socket, "okc_hits", case.expected_okc_hits)
                .await
    {
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Err(error);
    }
    if case.expects_roam
        && let Err(error) = platform::ping(network_interface, STA_IP)
    {
        stop_case(connection, &socket, daemon_task).await;
        platform::prepare_interface(interface, false)?;
        return Err(format!("WiFi data path failed after roam: {error}"));
    }

    stop_case(connection, &socket, daemon_task).await;
    platform::prepare_interface(interface, false)?;
    let _ = repo;
    Ok(match roam_detail {
        Some(detail) => format!("connected, pinged {STA_IP}, {detail}"),
        None if case.expected_group_rekeys > 0 => {
            format!("connected, pinged {STA_IP}, group rekey completed")
        }
        None if case.expected_ptk_rekeys > 0 => {
            format!("connected, pinged {STA_IP}, PTK rekey completed")
        }
        None if case.expected_okc_hits > 0 => {
            format!("connected, pinged {STA_IP}, OKC roam completed")
        }
        None if case.wait_pmksa_expiry => {
            format!(
                "connected, pinged {STA_IP}, PMKSA expired and reconnect \
                 required full SAE"
            )
        }
        None => format!("connected and pinged {STA_IP}"),
    })
}

async fn wait_for_rekey_counts(
    socket: &Path,
    case: &Case,
) -> Result<(), String> {
    if case.expected_group_rekeys == 0 && case.expected_ptk_rekeys == 0 {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let mut client =
            ApControlClient::connect(socket).await.map_err(|error| {
                format!("failed to connect AP control: {error}")
            })?;
        let response = client
            .request(&ApControlRequest::Status)
            .await
            .map_err(|error| format!("failed to read AP status: {error}"))?;
        let group = status_counter(&response.message, "group_rekeys");
        let ptk = status_counter(&response.message, "ptk_rekeys");
        if group >= case.expected_group_rekeys
            && ptk >= case.expected_ptk_rekeys
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "rekey did not complete: wanted group>={}, ptk>={}, status={}",
                case.expected_group_rekeys,
                case.expected_ptk_rekeys,
                response.message
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_for_ap_metric(
    socket: &Path,
    name: &str,
    minimum: u64,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mut client =
            ApControlClient::connect(socket).await.map_err(|error| {
                format!("failed to connect AP control: {error}")
            })?;
        let response = client
            .request(&ApControlRequest::Status)
            .await
            .map_err(|error| format!("failed to read AP status: {error}"))?;
        let value = status_counter(&response.message, name);
        if value >= minimum {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{name} did not reach {minimum}: {}",
                response.message
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_for_station_count(
    socket: &Path,
    expected: u64,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut client =
            ApControlClient::connect(socket).await.map_err(|error| {
                format!("failed to connect AP control: {error}")
            })?;
        let response = client
            .request(&ApControlRequest::Status)
            .await
            .map_err(|error| format!("failed to read AP status: {error}"))?;
        let stations = status_counter(&response.message, "stations");
        if stations == expected {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "station count did not become {expected}: {}",
                response.message
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_for_pmksa_expiry(socket: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut seen_entry = false;
    loop {
        let mut client =
            ApControlClient::connect(socket).await.map_err(|error| {
                format!("failed to connect AP control: {error}")
            })?;
        let response = client
            .request(&ApControlRequest::Status)
            .await
            .map_err(|error| format!("failed to read AP status: {error}"))?;
        let entries = status_counter(&response.message, "pmksa_entries");
        seen_entry |= entries > 0;
        if seen_entry && entries == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "PMKSA cache did not expire: {}",
                response.message
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

async fn disconnect_station(socket: &Path, mac: [u8; 6]) -> Result<(), String> {
    let mut client = ApControlClient::connect(socket)
        .await
        .map_err(|error| format!("failed to connect AP control: {error}"))?;
    let response = client
        .request(&ApControlRequest::Disassociate { mac, reason: 4 })
        .await
        .map_err(|error| format!("failed to disconnect station: {error}"))?;
    if response.ok {
        Ok(())
    } else {
        Err(format!(
            "failed to disconnect station: {}",
            response.message
        ))
    }
}

fn status_counter(status: &str, name: &str) -> u64 {
    status
        .split_whitespace()
        .find_map(|field| field.strip_prefix(name))
        .and_then(|value| value.strip_prefix('='))
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn expected_ap_rejection_metric(case: &Case) -> Option<&'static str> {
    if case.bsses.iter().any(|bss| bss.max_num_sta == 0) {
        Some("max_num_sta_rejections")
    } else if case.bsses.iter().any(|bss| bss.mac_acl == Some("deny")) {
        Some("acl_rejections")
    } else {
        None
    }
}

fn rejection_detail(case: &Case) -> &'static str {
    if case.bsses.iter().any(|bss| bss.max_num_sta == 0) {
        "maximum station count rejected the station"
    } else if case
        .bsses
        .iter()
        .any(|bss| bss.max_listen_interval < u16::MAX)
    {
        "listen interval rejected the station"
    } else {
        "MAC policy rejected the station"
    }
}

async fn wait_for_state(
    connection: &mut Connection,
    case: &str,
    wanted: &str,
    duration: Duration,
    events_path: &Path,
) -> Result<Value, String> {
    let deadline = Instant::now() + duration;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "timed out waiting for station state {wanted}"
            ));
        }
        let message =
            timeout(remaining, connection.recv()).await.map_err(|_| {
                format!("timed out waiting for station state {wanted}")
            })??;
        protocol::json_lines(events_path, &message);
        match protocol::field_str(&message, "type") {
            Some("status")
                if protocol::field_str(&message, "state") == Some(wanted) =>
            {
                return Ok(message);
            }
            Some("error")
                if protocol::field_str(&message, "case") == Some(case) =>
            {
                return Err(protocol::field_str(&message, "error")
                    .unwrap_or("station reported an error")
                    .to_string());
            }
            _ => {}
        }
    }
}

fn alternate_btm_bssid(
    case: &Case,
    current: &str,
    primary_bssid: [u8; 6],
) -> Option<String> {
    let primary = primary_bssid
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    case.bsses
        .iter()
        .enumerate()
        .filter_map(|(index, bss)| {
            bss.bssid
                .clone()
                .or_else(|| (index == 0).then(|| primary.clone()))
        })
        .find(|bssid| !bssid.eq_ignore_ascii_case(current))
}

async fn run_btm_roam(
    connection: &mut Connection,
    socket: &Path,
    case: &Case,
    events_path: &Path,
    channel: u32,
    primary_bssid: [u8; 6],
) -> Result<String, String> {
    let first = get_station_status(connection, events_path).await?;
    let station_mac = protocol::field_str(&first, "iface_mac")
        .and_then(cases::parse_mac)
        .ok_or_else(|| {
            "station did not report a valid interface MAC".to_string()
        })?;
    let current = protocol::field_str(&first, "bssid")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let target = alternate_btm_bssid(case, &current, primary_bssid)
        .ok_or_else(|| "no alternate FT BSSID configured".to_string())?;

    let mut client = ApControlClient::connect(socket)
        .await
        .map_err(|error| format!("failed to connect AP control: {error}"))?;
    let response = client
        .request(&ApControlRequest::BssTmReq {
            mac: station_mac,
            args: vec![
                "pref=1".to_string(),
                format!("neighbor={target},0,81,{channel},7"),
            ],
        })
        .await
        .map_err(|error| format!("failed to send BTM request: {error}"))?;
    if !response.ok {
        return Err(format!("BTM request rejected: {}", response.message));
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if Instant::now() >= deadline {
            return Err(format!("station did not roam to {target}"));
        }
        let status = get_station_status(connection, events_path).await?;
        if protocol::field_str(&status, "bssid")
            .is_some_and(|bssid| bssid.eq_ignore_ascii_case(&target))
        {
            return Ok(target);
        }
        sleep(Duration::from_millis(500)).await;
    }
}

async fn get_station_status(
    connection: &mut Connection,
    events_path: &Path,
) -> Result<Value, String> {
    connection
        .send(Value::Object(protocol::message("get_status")))
        .await
        .map_err(|error| {
            format!("failed to request station status: {error}")
        })?;
    loop {
        let message = timeout(Duration::from_secs(5), connection.recv())
            .await
            .map_err(|_| {
                "timed out waiting for station status".to_string()
            })??;
        protocol::json_lines(events_path, &message);
        if protocol::field_str(&message, "type") == Some("status") {
            return Ok(message);
        }
        if protocol::field_str(&message, "type") == Some("error") {
            return Err(protocol::field_str(&message, "error")
                .unwrap_or("station error")
                .to_string());
        }
    }
}

async fn stop_case(
    connection: &mut Connection,
    socket: &Path,
    daemon_task: tokio::task::JoinHandle<Result<(), String>>,
) {
    let mut stop = protocol::message("stop");
    stop.insert("type".to_string(), json!("stop"));
    let _ = connection.send(Value::Object(stop)).await;
    let _ = timeout(Duration::from_secs(10), async {
        while let Ok(message) = connection.recv().await {
            if protocol::field_str(&message, "type") == Some("stopped") {
                break;
            }
        }
    })
    .await;

    if let Ok(mut client) = ApControlClient::connect(socket).await {
        let _ = client.request(&ApControlRequest::Stop).await;
    }
    let _ = timeout(Duration::from_secs(5), daemon_task).await;
}

fn init_logger(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            format!("failed to create log directory: {error}")
        })?;
    }
    let file = File::create(path).map_err(|error| {
        format!("failed to create {}: {error}", path.display())
    })?;
    let _ = env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info"),
    )
    .target(env_logger::Target::Pipe(Box::new(file)))
    .try_init();
    Ok(())
}

fn write_summary(output_dir: &Path, results: &[Value]) -> Result<(), String> {
    let path = output_dir.join("summary.json");
    let text = serde_json::to_string_pretty(results)
        .map_err(|error| format!("failed to serialize summary: {error}"))?;
    std::fs::write(&path, text)
        .map_err(|error| format!("failed to write {}: {error}", path.display()))
}

#[cfg(test)]
#[path = "unit_tests/server.rs"]
mod unit_tests;
