// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::File,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde_json::{Map, Value, json};
use shuli_wifi::{
    EapConfig, WifiClient, WifiConfig, WifiInterface, WifiLinkStatus,
    WifiNetworkConfig, WifiSaePwe as StaSaePwe,
};
use tokio::net::TcpStream;

use crate::{
    cli::StOptions,
    platform,
    protocol::{self, Connection, PROTOCOL_VERSION},
};

pub(crate) async fn run(options: StOptions) -> Result<(), String> {
    let interface = match options.iface {
        Some(interface) => interface,
        None => platform::detect_interface("station")?,
    };
    platform::reset_driver(&interface)?;
    let phy = platform::phy_name(&interface)?;
    let beacon_protection = platform::supports_beacon_protection_client(&phy)?;
    let interface_mac = platform::mac_address(&interface)?
        .map(|byte| format!("{byte:02x}"))
        .join(":");
    let stream =
        TcpStream::connect(options.connect).await.map_err(|error| {
            format!("failed to connect to {}: {error}", options.connect)
        })?;
    let mut connection = Connection::new(stream)
        .map_err(|error| format!("failed to initialize connection: {error}"))?;
    let mut hello = protocol::message("hello");
    hello.insert("version".to_string(), json!(PROTOCOL_VERSION));
    hello.insert("iface".to_string(), json!(interface));
    hello.insert("iface_mac".to_string(), json!(interface_mac));
    hello.insert("beacon_protection".to_string(), json!(beacon_protection));
    connection
        .send(Value::Object(hello))
        .await
        .map_err(|error| format!("failed to send hello: {error}"))?;

    let ready = connection.recv().await?;
    if protocol::field_str(&ready, "type") != Some("ready") {
        return Err("AP did not send a ready message".to_string());
    }
    if protocol::field_u64(&ready, "version") != Some(PROTOCOL_VERSION) {
        return Err("AP protocol version mismatch".to_string());
    }
    let output_dir = PathBuf::from(
        protocol::field_str(&ready, "output_dir")
            .ok_or_else(|| "AP did not send an output directory".to_string())?,
    );
    init_logger(&output_dir.join("st-host.log"))?;
    println!(
        "wifi_test_bed station connected: iface={interface} logs={}",
        output_dir.display()
    );

    loop {
        let message = connection.recv().await?;
        match protocol::field_str(&message, "type") {
            Some("run") => {
                let case = protocol::field_str(&message, "case")
                    .unwrap_or("unknown")
                    .to_string();
                println!("[{case}] running station case");
                if let Err(error) =
                    run_case(&mut connection, &interface, &message).await
                {
                    let _ = connection
                        .send(protocol::error(&case, error.clone()))
                        .await;
                    eprintln!("[{case}] {error}");
                }
            }
            Some("stop") => {
                connection
                    .send(Value::Object(protocol::message("stopped")))
                    .await
                    .map_err(|error| {
                        format!("failed to acknowledge stop: {error}")
                    })?;
            }
            Some("done") => break,
            Some(other) => {
                return Err(format!("unexpected AP command {other}"));
            }
            None => return Err("AP sent a message without type".to_string()),
        }
    }
    platform::prepare_interface(&interface, true)?;
    println!("wifi_test_bed station finished");
    Ok(())
}

async fn run_case(
    connection: &mut Connection,
    interface: &str,
    message: &Value,
) -> Result<(), String> {
    let case = protocol::field_str(message, "case").unwrap_or("unknown");
    let case_dir = PathBuf::from(
        protocol::field_str(message, "case_dir")
            .ok_or_else(|| "run message has no case_dir".to_string())?,
    );
    protocol::ensure_dir(&case_dir)?;
    let station = protocol::field_value(message, "station")
        .ok_or_else(|| "run message has no station config".to_string())?;
    let expect_rejection = protocol::field_bool(station, "expect_rejection");
    let expect_inactivity = protocol::field_bool(station, "expect_inactivity");
    let ssid = protocol::field_str(station, "ssid")
        .ok_or_else(|| "station config has no SSID".to_string())?;
    let sta_ip = protocol::field_str(message, "sta_ip")
        .unwrap_or("192.168.188.2")
        .parse::<Ipv4Addr>()
        .map_err(|error| format!("invalid station IP: {error}"))?;
    let ap_ip = protocol::field_str(message, "ap_ip")
        .unwrap_or("192.168.188.1")
        .parse::<Ipv4Addr>()
        .map_err(|error| format!("invalid AP IP: {error}"))?;
    let wait_secs = protocol::field_u64(message, "timeout_secs").unwrap_or(45);
    let country = protocol::field_str(message, "country");

    platform::reset_driver(interface)?;
    platform::prepare_interface(interface, true)?;
    if let Some(country) = country {
        platform::set_country(country)?;
    }
    let config = station_config(interface, station);
    let client = WifiClient::start(vec![config])
        .await
        .map_err(|error| format!("failed to initialize shuli-wifi: {error}"))?;
    let iface = client.interface(interface).ok_or_else(|| {
        format!("shuli-wifi did not create interface {interface}")
    })?;
    let mut subscription = client.subscribe();
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let mut data_ready = false;
    let mut was_connected = false;

    loop {
        if Instant::now() >= deadline {
            client.shutdown().await;
            platform::prepare_interface(interface, true)?;
            return Err(format!(
                "station did not connect within {wait_secs} seconds"
            ));
        }
        tokio::select! {
            message = connection.recv() => {
                let message = message?;
                match protocol::field_str(&message, "type") {
                    Some("stop") => {
                        client.shutdown().await;
                        platform::prepare_interface(interface, true)?;
                        connection
                            .send(Value::Object(protocol::message("stopped")))
                            .await
                            .map_err(|error| {
                                format!("failed to acknowledge stop: {error}")
                            })?;
                        return Ok(());
                    }
                    Some("get_status") => {
                        send_status(connection, case, &iface).await?;
                    }
                    Some(other) => {
                        return Err(format!(
                            "unexpected AP command while running {case}: {other}"
                        ));
                    }
                    None => {
                        return Err("AP sent a message without type".to_string());
                    }
                }
            }
            event = subscription.recv() => {
                let state = match event {
                    Some(Ok(event)) => match event.as_ref() {
                        shuli_wifi::WifiSubscriptionEvent::InterfaceAdded {
                            state,
                        }
                        | shuli_wifi::WifiSubscriptionEvent::StateChanged {
                            state,
                        } => Some(state.clone()),
                        shuli_wifi::WifiSubscriptionEvent::InterfaceError {
                            error,
                            ..
                        } => {
                            eprintln!("[{case}] WiFi interface error: {error}");
                            None
                        }
                        shuli_wifi::WifiSubscriptionEvent::InterfaceRemoved {
                            ..
                        } => {
                            return Err(format!(
                                "WiFi interface {interface} was removed"
                            ));
                        }
                        _ => None,
                    },
                    Some(Err(lag)) => {
                        eprintln!(
                            "[{case}] WiFi event subscriber lagged by {}; \
                             reconciling current state",
                            lag.skipped
                        );
                        Some(iface.current_state())
                    }
                    None => {
                        return Err("WiFi event subscription closed".to_string());
                    }
                };
                let Some(state) = state else {
                    continue;
                };
                match state.link {
                    WifiLinkStatus::Connected => {
                        was_connected = true;
                        if !data_ready {
                            platform::set_address(interface, sta_ip, 24)?;
                            verify_expected_metadata(&iface, station).await?;
                            platform::ping(interface, ap_ip).map_err(
                                |error| {
                                    format!(
                                        "station-to-AP data path failed: \
                                         {error}"
                                    )
                                },
                            )?;
                            send_status(connection, case, &iface).await?;
                            data_ready = true;
                            let connected_ssid = state
                                .current_link
                                .as_ref()
                                .map(|link| link.ssid.as_str())
                                .unwrap_or(ssid);
                            println!(
                                "[{case}] connected to {connected_ssid}"
                            );
                        }
                    }
                    WifiLinkStatus::Retrying
                    | WifiLinkStatus::Disconnected
                    | WifiLinkStatus::Unavailable => {
                        if expect_rejection && state.last_error.is_some() {
                            let mut extra = Map::new();
                            if let Some(error) = &state.last_error {
                                extra.insert(
                                    "error".to_string(),
                                    json!(error.to_string()),
                                );
                            }
                            connection
                                .send(protocol::status(
                                    case,
                                    "connect_rejected",
                                    extra,
                                ))
                                .await
                                .map_err(|error| {
                                    format!(
                                        "failed to report expected rejection: \
                                         {error}"
                                    )
                                })?;
                            client.shutdown().await;
                            platform::prepare_interface(interface, true)?;
                            return Ok(());
                        }
                        data_ready = false;
                        if expect_inactivity && was_connected {
                            let extra = [(
                                "wifi_state".to_string(),
                                json!(format!("{:?}", state.link)),
                            )]
                            .into_iter()
                            .collect();
                            connection
                                .send(protocol::status(
                                    case,
                                    "inactivity_disconnect",
                                    extra,
                                ))
                                .await
                                .map_err(|error| {
                                    format!(
                                        "inactivity disconnect was observed, \
                                         but reporting it failed: {error}"
                                    )
                                })?;
                            client.shutdown().await;
                            platform::prepare_interface(interface, true)?;
                            println!(
                                "[{case}] AP inactivity timeout disconnected \
                                 the station"
                            );
                            return Ok(());
                        }
                        let mut extra = Map::new();
                        extra.insert(
                            "wifi_state".to_string(),
                            json!(format!("{:?}", state.link)),
                        );
                        if let Some(error) = &state.last_error {
                            extra.insert(
                                "error".to_string(),
                                json!(error.to_string()),
                            );
                        }
                        connection
                            .send(protocol::status(case, "progress", extra))
                            .await
                            .map_err(|error| {
                                format!(
                                    "failed to report progress: {error}"
                                )
                            })?;
                    }
                    WifiLinkStatus::Scanning
                    | WifiLinkStatus::Connecting
                    | WifiLinkStatus::Roaming
                    | WifiLinkStatus::Disconnecting => {
                        if expect_inactivity && was_connected {
                            let extra = [(
                                "wifi_state".to_string(),
                                json!(format!("{:?}", state.link)),
                            )]
                            .into_iter()
                            .collect();
                            connection
                                .send(protocol::status(
                                    case,
                                    "inactivity_disconnect",
                                    extra,
                                ))
                                .await
                                .map_err(|error| {
                                    format!(
                                        "inactivity disconnect was observed, \
                                         but reporting it failed: {error}"
                                    )
                                })?;
                            client.shutdown().await;
                            platform::prepare_interface(interface, true)?;
                            println!(
                                "[{case}] AP inactivity timeout disconnected \
                                 the station"
                            );
                            return Ok(());
                        }
                        if !data_ready {
                            let mut extra = Map::new();
                            extra.insert(
                                "wifi_state".to_string(),
                                json!(format!("{:?}", state.link)),
                            );
                            connection
                                .send(protocol::status(
                                    case,
                                    "progress",
                                    extra,
                                ))
                                .await
                                .map_err(|error| {
                                    format!(
                                        "failed to send progress: {error}"
                                    )
                                })?;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn send_status(
    connection: &mut Connection,
    case: &str,
    iface: &WifiInterface,
) -> Result<(), String> {
    let interface = iface.name();
    let mut extra = Map::new();
    extra.insert("ssid".to_string(), json!(iface.current_ssid()));
    extra.insert(
        "bssid".to_string(),
        json!(iface.current_bssid().map(format_mac)),
    );
    if let Some(info) = iface.current_bss_info() {
        extra
            .insert("beacon_interval".to_string(), json!(info.beacon_interval));
        extra.insert("dtim_period".to_string(), json!(info.dtim_period));
        extra.insert(
            "supported_rates_100kbps".to_string(),
            json!(info.supported_rates_100kbps),
        );
        extra.insert(
            "basic_rates_100kbps".to_string(),
            json!(info.basic_rates_100kbps),
        );
        extra.insert("wmm".to_string(), json!(info.wmm));
        extra.insert("wmm_uapsd".to_string(), json!(info.wmm_uapsd));
        extra.insert("ht".to_string(), json!(info.ht));
        extra.insert("vht".to_string(), json!(info.vht));
        extra.insert("he".to_string(), json!(info.he));
        extra.insert("eht".to_string(), json!(info.eht));
        extra.insert(
            "channel_width_mhz".to_string(),
            json!(info.channel_width_mhz),
        );
        extra.insert("hidden".to_string(), json!(info.hidden));
        extra.insert(
            "country_code".to_string(),
            json!(
                info.country_code
                    .map(|code| String::from_utf8_lossy(&code).to_string())
            ),
        );
    }
    extra.insert("iface_mac".to_string(), json!(read_mac(&interface)?));
    connection
        .send(protocol::status(case, "data_ready", extra))
        .await
        .map_err(|error| format!("failed to send station status: {error}"))
}

async fn verify_expected_metadata(
    iface: &WifiInterface,
    station: &Value,
) -> Result<(), String> {
    let Some(expected) = protocol::field_value(station, "expected") else {
        return Ok(());
    };
    let info = iface
        .current_bss_info()
        .ok_or_else(|| "selected BSS metadata is unavailable".to_string())?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let station_params = loop {
        let params = iface.station_bss_parameters().await.map_err(|error| {
            format!("failed to query BSS parameters: {error}")
        })?;
        let matches = params.is_some_and(|params| {
            let interval_matches =
                protocol::field_u64(expected, "beacon_interval").is_none_or(
                    |interval| u64::from(params.beacon_interval) == interval,
                );
            let dtim_matches = protocol::field_u64(expected, "dtim_period")
                .is_none_or(|period| u64::from(params.dtim_period) == period);
            interval_matches && dtim_matches
        });
        if matches || Instant::now() >= deadline {
            break params;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let beacon_interval = station_params
        .map(|params| params.beacon_interval)
        .unwrap_or(info.beacon_interval);
    let dtim_period = station_params
        .map(|params| params.dtim_period)
        .unwrap_or(info.dtim_period);

    if let Some(freq) = protocol::field_u64(expected, "frequency_mhz")
        && info.freq_mhz != freq as u32
    {
        return Err(format!(
            "BSS frequency {} MHz does not match expected {freq} MHz",
            info.freq_mhz
        ));
    }
    if let Some(interval) = protocol::field_u64(expected, "beacon_interval")
        && u64::from(beacon_interval) != interval
    {
        return Err(format!(
            "beacon interval {} does not match expected {interval}",
            beacon_interval
        ));
    }
    if let Some(period) = protocol::field_u64(expected, "dtim_period")
        && u64::from(dtim_period) != period
    {
        return Err(format!(
            "DTIM period {} does not match expected {period}",
            dtim_period
        ));
    }
    if let Some(rates) =
        protocol::field_value(expected, "supported_rates_100kbps")
        && info.supported_rates_100kbps != json_u16_vec(rates)
    {
        return Err(format!(
            "supported rates {:?} do not match expected {rates}",
            info.supported_rates_100kbps
        ));
    }
    if let Some(rates) = protocol::field_value(expected, "basic_rates_100kbps")
        && info.basic_rates_100kbps != json_u16_vec(rates)
    {
        return Err(format!(
            "basic rates {:?} do not match expected {rates}",
            info.basic_rates_100kbps
        ));
    }
    for (name, actual) in [("wmm", info.wmm), ("wmm_uapsd", info.wmm_uapsd)] {
        if let Some(expected) = expected.get(name).and_then(Value::as_bool)
            && actual != expected
        {
            return Err(format!(
                "{name} advertisement is {actual}, expected {expected}"
            ));
        }
    }
    for (name, actual) in [
        ("ht", info.ht),
        ("vht", info.vht),
        ("he", info.he),
        ("eht", info.eht),
    ] {
        if let Some(expected) = expected.get(name).and_then(Value::as_bool)
            && actual != expected
        {
            return Err(format!(
                "{name} advertisement is {actual}, expected {expected}"
            ));
        }
    }
    if let Some(width) = protocol::field_u64(expected, "channel_width_mhz")
        && u64::from(info.channel_width_mhz) != width
    {
        return Err(format!(
            "channel width {} MHz does not match expected {width} MHz",
            info.channel_width_mhz
        ));
    }
    if let Some(expected) = protocol::field_str(expected, "country_code") {
        let actual = info
            .country_code
            .map(|code| String::from_utf8_lossy(&code).to_ascii_uppercase());
        if actual.as_deref() != Some(expected) {
            return Err(format!(
                "country element is {actual:?}, expected {expected:?}"
            ));
        }
    }
    Ok(())
}

fn json_u16_vec(value: &Value) -> Vec<u16> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .map(|value| value as u16)
        .collect()
}

fn station_config(interface: &str, station: &Value) -> WifiConfig {
    let ssid = protocol::field_str(station, "ssid").expect("validated SSID");
    let mut config = WifiConfig::new(interface);
    let mut network = WifiNetworkConfig::new(ssid);
    if let Some(password) = protocol::field_str(station, "password") {
        network.set_password(password);
    }
    network.hidden = protocol::field_bool(station, "hidden");
    network.roaming = false;
    network.ext_key_id = protocol::field_bool(station, "ext_key_id");
    network.ocv = protocol::field_bool(station, "ocv");
    network.sae_pwe = match protocol::field_str(station, "sae_pwe") {
        Some("h2e") => StaSaePwe::H2E,
        Some("hnp") => StaSaePwe::HnP,
        _ => StaSaePwe::Auto,
    };
    network.sae_password_id =
        protocol::field_str(station, "sae_password_id").map(str::to_string);
    if let Some(group) = protocol::field_u64(station, "sae_group") {
        network.sae_group = group as u16;
    }
    if let Some(eap) = protocol::field_value(station, "eap") {
        let mut config = EapConfig::default();
        config.identity = protocol::field_str(eap, "identity")
            .unwrap_or("shuli-test")
            .to_string();
        config.server_name =
            protocol::field_str(eap, "server_name").map(str::to_string);
        config.ca_cert = path_field(eap, "ca_cert");
        config.client_cert = path_field(eap, "client_cert");
        config.client_key = path_field(eap, "client_key");
        network.eap = Some(config);
    }
    config.networks.push(network);
    config
}

fn path_field(value: &Value, name: &str) -> Option<PathBuf> {
    protocol::field_str(value, name).map(PathBuf::from)
}

fn read_mac(interface: &str) -> Result<String, String> {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))
        .map(|value| value.trim().to_ascii_lowercase())
        .map_err(|error| {
            format!("failed to read MAC address of {interface}: {error}")
        })
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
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

#[cfg(test)]
#[path = "unit_tests/station.rs"]
mod unit_tests;
