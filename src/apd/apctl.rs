// SPDX-License-Identifier: Apache-2.0

use std::{path::PathBuf, process::ExitCode};

const DEFAULT_SOCKET: &str = "/run/shuli-apd.sock";

#[tokio::main]
async fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut socket = PathBuf::from(DEFAULT_SOCKET);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-p" | "--socket" => {
                if i + 1 >= args.len() {
                    eprintln!("missing socket path");
                    return ExitCode::from(2);
                }
                socket = PathBuf::from(&args[i + 1]);
                args.drain(i..=i + 1);
            }
            "-h" | "--help" => {
                println!(
                    "usage: shuli-apctl [-p <socket>] <command> [args...]"
                );
                return ExitCode::SUCCESS;
            }
            _ => i += 1,
        }
    }
    if args.is_empty() {
        eprintln!("usage: shuli-apctl [-p <socket>] <command> [args...]");
        return ExitCode::from(2);
    }
    let line = args.join(" ");
    let request = match shuli_ap::ApControlRequest::parse(&line) {
        Ok(request) => request,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut client = match shuli_ap::ApControlClient::connect(&socket).await {
        Ok(client) => client,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    match client.request(&request).await {
        Ok(response) => {
            if response.ok {
                if !response.message.is_empty() {
                    println!("{}", response.message);
                }
                ExitCode::SUCCESS
            } else {
                eprintln!("{}", response.message);
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
