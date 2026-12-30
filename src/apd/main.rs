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
                let Some(value) = args.next() else {
                    eprintln!("{arg} requires a configuration file path");
                    std::process::exit(2);
                };
                path = Some(PathBuf::from(value));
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
