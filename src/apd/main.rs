// SPDX-License-Identifier: Apache-2.0

use std::{path::PathBuf, process::ExitCode};

const DEFAULT_CONFIG: &str = "/etc/shuli-apd.yml";

#[tokio::main]
async fn main() -> ExitCode {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info"),
    )
    .init();

    let config_path = parse_config_path();
    let config = match shuli_ap::ApConfig::load(&config_path) {
        Ok(config) => config,
        Err(e) => {
            log::error!("{e}");
            return ExitCode::FAILURE;
        }
    };

    // Let a signal stop the daemon through its own control socket so the
    // BSSes are torn down cleanly.
    if let Some(socket) = config.control_socket.clone() {
        tokio::spawn(async move {
            let mut sigterm = match tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::terminate(),
            ) {
                Ok(signal) => signal,
                Err(e) => {
                    log::warn!("failed to register SIGTERM handler: {e}");
                    return;
                }
            };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            log::info!("received shutdown signal");
            if let Ok(mut client) =
                shuli_ap::ApControlClient::connect(&socket).await
            {
                let _ = client.request(&shuli_ap::ApControlRequest::Stop).await;
            }
        });
    }

    match shuli_ap::run_daemon(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn parse_config_path() -> PathBuf {
    let mut args = std::env::args().skip(1);
    let mut path = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                path = args.next().map(PathBuf::from);
            }
            "-h" | "--help" => {
                println!("usage: shuli-apd [-c <config.yml>]");
                std::process::exit(0);
            }
            other if !other.starts_with('-') => {
                path = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG))
}
