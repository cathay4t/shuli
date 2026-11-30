// SPDX-License-Identifier: Apache-2.0

use std::{
    env,
    net::SocketAddr,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) enum Command {
    Help,
    List,
    Ap(ApOptions),
    St(StOptions),
}

pub(crate) struct ApOptions {
    pub listen: SocketAddr,
    pub iface: Option<String>,
    pub cases: Vec<String>,
    pub channel: u32,
    pub timeout_secs: u64,
    pub keep_going: bool,
    pub output_dir: PathBuf,
}

pub(crate) struct StOptions {
    pub connect: SocketAddr,
    pub iface: Option<String>,
}

pub(crate) fn parse(
    args: impl IntoIterator<Item = String>,
) -> Result<Command, String> {
    let mut args = args.into_iter();
    let role = args.next().ok_or_else(|| "missing role".to_string())?;
    match role.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "--list" | "list" => Ok(Command::List),
        "ap" => parse_ap(args).map(Command::Ap),
        "st" => parse_st(args).map(Command::St),
        other => Err(format!("unknown role {other}")),
    }
}

fn parse_ap(
    mut args: impl Iterator<Item = String>,
) -> Result<ApOptions, String> {
    let repo = env::current_dir().map_err(|error| {
        format!("cannot determine current directory: {error}")
    })?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut options = ApOptions {
        listen: "0.0.0.0:12384".parse().expect("static socket address"),
        iface: None,
        cases: vec!["all".to_string()],
        channel: 1,
        timeout_secs: 45,
        keep_going: true,
        output_dir: repo
            .join(format!(".wifi_test_bed/{timestamp}-{}", std::process::id())),
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                options.listen =
                    next(&mut args, &arg)?.parse().map_err(|error| {
                        format!("invalid listen address: {error}")
                    })?
            }
            "--iface" => options.iface = Some(next(&mut args, &arg)?),
            "--case" => {
                options.cases = next(&mut args, &arg)?
                    .split(',')
                    .filter(|case| !case.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            "--channel" => {
                options.channel = next(&mut args, &arg)?
                    .parse()
                    .map_err(|error| format!("invalid channel: {error}"))?
            }
            "--timeout-secs" => {
                options.timeout_secs = next(&mut args, &arg)?
                    .parse()
                    .map_err(|error| format!("invalid timeout: {error}"))?
            }
            "--stop-on-failure" => options.keep_going = false,
            "--output-dir" => {
                options.output_dir = PathBuf::from(next(&mut args, &arg)?)
            }
            other => return Err(format!("unknown ap option {other}")),
        }
    }
    Ok(options)
}

fn parse_st(
    mut args: impl Iterator<Item = String>,
) -> Result<StOptions, String> {
    let mut options = StOptions {
        connect: "127.0.0.1:12384".parse().expect("static socket address"),
        iface: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--connect" => {
                options.connect =
                    next(&mut args, &arg)?.parse().map_err(|error| {
                        format!("invalid connect address: {error}")
                    })?
            }
            "--iface" => options.iface = Some(next(&mut args, &arg)?),
            other => return Err(format!("unknown st option {other}")),
        }
    }
    Ok(options)
}

fn next(
    args: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, String> {
    args.next().ok_or_else(|| format!("{option} needs a value"))
}

pub(crate) fn help() -> &'static str {
    r#"Two-host WiFi test bed using shuli-ap and shuli-wifi as libraries.

AP host (must have the AP radio):
  cargo run --bin wifi_test_bed ap \
      --listen 192.168.122.2:12384 [--iface wlp3s0u4]

Station host (must have the station radio):
  cargo run --bin wifi_test_bed st \
      --connect 192.168.122.2:12384 [--iface wlp2s0u4]

Start `ap` first. When `st` connects, the AP process runs the selected cases,
collects both hosts' logs, and writes them to the AP-side output directory.

AP options:
  --listen ADDR             listen address (default: 0.0.0.0:12384)
  --iface NAME              AP WiFi interface (default: auto-detect)
  --case NAME[,NAME...]     cases to run (default: all)
  --channel N               2.4 GHz channel (default: 1)
  --timeout-secs N          per-case timeout (default: 45)
  --stop-on-failure         stop after the first failed case
  --output-dir PATH         AP-side log directory

Station options:
  --connect ADDR            AP control address
  --iface NAME              station WiFi interface (default: auto-detect)

Common:
  --list                    list cases
  -h, --help                show this help

The command elevates itself through `sudo -E` when not already root.
"#
}
