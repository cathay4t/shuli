// SPDX-License-Identifier: Apache-2.0

use std::{
    net::SocketAddr,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use shuli_ap::RadioBand;

pub(crate) enum Command {
    Help,
    List,
    Ap(Box<ApOptions>),
    St(StOptions),
}

pub(crate) struct ApOptions {
    pub listen: SocketAddr,
    pub iface: Option<String>,
    pub cases: Vec<String>,
    pub channel: Option<u32>,
    pub hw_mode: Option<String>,
    pub band: Option<RadioBand>,
    pub channel_width: Option<u16>,
    pub secondary_channel: Option<i8>,
    pub center_channel: Option<u32>,
    pub ieee80211n: Option<bool>,
    pub require_ht: Option<bool>,
    pub ieee80211ac: Option<bool>,
    pub require_vht: Option<bool>,
    pub ieee80211ax: Option<bool>,
    pub require_he: Option<bool>,
    pub ieee80211be: Option<bool>,
    pub require_eht: Option<bool>,
    pub acs: Option<bool>,
    pub ieee80211h: Option<bool>,
    pub country: Option<String>,
    pub beacon_int: Option<u16>,
    pub dtim_period: Option<u8>,
    pub supported_rates: Option<Vec<u16>>,
    pub basic_rates: Option<Vec<u16>>,
    pub wmm: Option<bool>,
    pub wmm_uapsd: Option<bool>,
    pub max_num_sta: Option<u16>,
    pub ap_max_inactivity: Option<u16>,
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
        "ap" => parse_ap(args).map(|options| Command::Ap(Box::new(options))),
        "st" => parse_st(args).map(Command::St),
        other => Err(format!("unknown role {other}")),
    }
}

fn parse_ap(
    mut args: impl Iterator<Item = String>,
) -> Result<ApOptions, String> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut options = ApOptions {
        listen: "0.0.0.0:12384".parse().expect("static socket address"),
        iface: None,
        cases: vec!["all".to_string()],
        channel: None,
        hw_mode: None,
        band: None,
        channel_width: None,
        secondary_channel: None,
        center_channel: None,
        ieee80211n: None,
        require_ht: None,
        ieee80211ac: None,
        require_vht: None,
        ieee80211ax: None,
        require_he: None,
        ieee80211be: None,
        require_eht: None,
        acs: None,
        ieee80211h: None,
        country: None,
        beacon_int: None,
        dtim_period: None,
        supported_rates: None,
        basic_rates: None,
        wmm: None,
        wmm_uapsd: None,
        max_num_sta: None,
        ap_max_inactivity: None,
        timeout_secs: 45,
        keep_going: true,
        output_dir: PathBuf::from("/tmp").join(format!(
            "shuli-wifi-testbed-{timestamp}-{}",
            std::process::id()
        )),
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
                options.channel = Some(
                    next(&mut args, &arg)?
                        .parse()
                        .map_err(|error| format!("invalid channel: {error}"))?,
                )
            }
            "--hw-mode" => options.hw_mode = Some(next(&mut args, &arg)?),
            "--band" => {
                options.band = Some(match next(&mut args, &arg)?.as_str() {
                    "auto" => RadioBand::Auto,
                    "2.4ghz" => RadioBand::Ghz2,
                    "5ghz" => RadioBand::Ghz5,
                    "6ghz" => RadioBand::Ghz6,
                    other => return Err(format!("invalid band {other}")),
                });
            }
            "--channel-width" => {
                let value = next(&mut args, &arg)?;
                let width = value.parse::<u16>().map_err(|error| {
                    format!("invalid channel width: {error}")
                })?;
                if !matches!(width, 20 | 40 | 80 | 160 | 320) {
                    return Err(format!("unsupported channel width {width}"));
                }
                options.channel_width = Some(width);
            }
            "--secondary-channel" => {
                let value = next(&mut args, &arg)?;
                let secondary = value.parse::<i8>().map_err(|error| {
                    format!("invalid secondary channel: {error}")
                })?;
                if !matches!(secondary, -1 | 1) {
                    return Err("secondary channel must be -1 or 1".to_string());
                }
                options.secondary_channel = Some(secondary);
            }
            "--center-channel" => {
                options.center_channel =
                    Some(next(&mut args, &arg)?.parse().map_err(|error| {
                        format!("invalid center channel: {error}")
                    })?)
            }
            "--ht" => options.ieee80211n = Some(true),
            "--no-ht" => options.ieee80211n = Some(false),
            "--require-ht" => options.require_ht = Some(true),
            "--no-require-ht" => options.require_ht = Some(false),
            "--vht" => options.ieee80211ac = Some(true),
            "--no-vht" => options.ieee80211ac = Some(false),
            "--require-vht" => options.require_vht = Some(true),
            "--no-require-vht" => options.require_vht = Some(false),
            "--he" => options.ieee80211ax = Some(true),
            "--no-he" => options.ieee80211ax = Some(false),
            "--require-he" => options.require_he = Some(true),
            "--no-require-he" => options.require_he = Some(false),
            "--eht" => options.ieee80211be = Some(true),
            "--no-eht" => options.ieee80211be = Some(false),
            "--require-eht" => options.require_eht = Some(true),
            "--no-require-eht" => options.require_eht = Some(false),
            "--acs" => options.acs = Some(true),
            "--no-acs" => options.acs = Some(false),
            "--ieee80211h" => options.ieee80211h = Some(true),
            "--no-ieee80211h" => options.ieee80211h = Some(false),
            "--country" => options.country = Some(next(&mut args, &arg)?),
            "--beacon-int" => {
                options.beacon_int =
                    Some(next(&mut args, &arg)?.parse().map_err(|error| {
                        format!("invalid beacon interval: {error}")
                    })?)
            }
            "--dtim-period" => {
                options.dtim_period =
                    Some(next(&mut args, &arg)?.parse().map_err(|error| {
                        format!("invalid DTIM period: {error}")
                    })?)
            }
            "--supported-rates" => {
                options.supported_rates =
                    Some(parse_rates(&next(&mut args, &arg)?)?)
            }
            "--basic-rates" => {
                options.basic_rates =
                    Some(parse_rates(&next(&mut args, &arg)?)?)
            }
            "--wmm" => options.wmm = Some(true),
            "--no-wmm" => options.wmm = Some(false),
            "--wmm-uapsd" => options.wmm_uapsd = Some(true),
            "--no-wmm-uapsd" => options.wmm_uapsd = Some(false),
            "--max-num-sta" => {
                options.max_num_sta =
                    Some(next(&mut args, &arg)?.parse().map_err(|error| {
                        format!("invalid max_num_sta: {error}")
                    })?)
            }
            "--ap-max-inactivity" => {
                options.ap_max_inactivity =
                    Some(next(&mut args, &arg)?.parse().map_err(|error| {
                        format!("invalid ap_max_inactivity: {error}")
                    })?)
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

fn parse_rates(value: &str) -> Result<Vec<u16>, String> {
    value
        .split(',')
        .filter(|rate| !rate.is_empty())
        .map(|rate| {
            rate.parse()
                .map_err(|error| format!("invalid rate {rate}: {error}"))
        })
        .collect()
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
  --channel N               channel override
  --hw-mode MODE            a, b, or g override
  --band BAND               auto, 2.4ghz, 5ghz, or 6ghz
  --channel-width N         20, 40, 80, 160, or 320 MHz override
  --secondary-channel N     HT40 secondary channel: -1 or 1
  --center-channel N        center channel for 80 MHz operation
  --ht / --no-ht            IEEE 802.11n override
  --require-ht / --no-require-ht
                            require HT at association
  --vht / --no-vht          IEEE 802.11ac override
  --require-vht / --no-require-vht
                            require VHT at association
  --he / --no-he            IEEE 802.11ax override
  --require-he / --no-require-he
                            require HE at association
  --eht / --no-eht          IEEE 802.11be override
  --require-eht / --no-require-eht
                            require EHT at association
  --acs / --no-acs          automatic channel selection
  --ieee80211h / --no-ieee80211h
                            enable DFS channel availability checks
  --country CODE            regulatory country override
  --beacon-int N            beacon interval override
  --dtim-period N           DTIM period override
  --supported-rates LIST    comma-separated 100 kbit/s rates
  --basic-rates LIST        comma-separated basic 100 kbit/s rates
  --wmm / --no-wmm          WMM override
  --wmm-uapsd / --no-wmm-uapsd
                            U-APSD override
  --max-num-sta N           station limit override
  --ap-max-inactivity N     inactivity timeout override
  --timeout-secs N          per-case timeout (default: 45)
  --stop-on-failure         stop after the first failed case
  --output-dir PATH         AP-side log directory
                            (default: /tmp/shuli-wifi-testbed-*)

Station options:
  --connect ADDR            AP control address
  --iface NAME              station WiFi interface (default: auto-detect)

Common:
  --list                    list cases
  -h, --help                show this help

The command elevates itself through `sudo -E` when not already root.
"#
}

#[cfg(test)]
mod tests {
    use shuli_ap::RadioBand;

    use super::{Command, parse};

    #[test]
    fn parses_base_compatibility_overrides() {
        let command = parse(
            [
                "ap",
                "--channel",
                "36",
                "--hw-mode",
                "a",
                "--band",
                "5ghz",
                "--channel-width",
                "40",
                "--secondary-channel",
                "1",
                "--center-channel",
                "42",
                "--ht",
                "--require-ht",
                "--vht",
                "--require-vht",
                "--he",
                "--require-he",
                "--eht",
                "--require-eht",
                "--acs",
                "--ieee80211h",
                "--country",
                "cn",
                "--beacon-int",
                "200",
                "--dtim-period",
                "3",
                "--supported-rates",
                "60,120,240",
                "--basic-rates",
                "60,240",
                "--wmm",
                "--wmm-uapsd",
                "--max-num-sta",
                "2",
                "--ap-max-inactivity",
                "5",
            ]
            .into_iter()
            .map(str::to_string),
        )
        .expect("parse AP overrides");
        let Command::Ap(options) = command else {
            panic!("expected AP command");
        };
        assert_eq!(options.channel, Some(36));
        assert_eq!(options.hw_mode.as_deref(), Some("a"));
        assert_eq!(options.band, Some(RadioBand::Ghz5));
        assert_eq!(options.channel_width, Some(40));
        assert_eq!(options.secondary_channel, Some(1));
        assert_eq!(options.center_channel, Some(42));
        assert_eq!(options.ieee80211n, Some(true));
        assert_eq!(options.require_ht, Some(true));
        assert_eq!(options.ieee80211ac, Some(true));
        assert_eq!(options.require_vht, Some(true));
        assert_eq!(options.ieee80211ax, Some(true));
        assert_eq!(options.require_he, Some(true));
        assert_eq!(options.ieee80211be, Some(true));
        assert_eq!(options.require_eht, Some(true));
        assert_eq!(options.acs, Some(true));
        assert_eq!(options.ieee80211h, Some(true));
        assert_eq!(options.country.as_deref(), Some("cn"));
        assert_eq!(options.beacon_int, Some(200));
        assert_eq!(options.dtim_period, Some(3));
        assert_eq!(options.supported_rates, Some(vec![60, 120, 240]));
        assert_eq!(options.basic_rates, Some(vec![60, 240]));
        assert_eq!(options.wmm, Some(true));
        assert_eq!(options.wmm_uapsd, Some(true));
        assert_eq!(options.max_num_sta, Some(2));
        assert_eq!(options.ap_max_inactivity, Some(5));
    }

    #[test]
    fn invalid_rate_list_is_rejected() {
        assert!(
            parse(
                ["ap", "--basic-rates", "60,nope"]
                    .into_iter()
                    .map(str::to_string)
            )
            .is_err()
        );
    }

    #[test]
    fn default_output_dir_is_under_tmp() {
        let command = parse(["ap"].into_iter().map(str::to_string))
            .expect("parse AP defaults");
        let Command::Ap(options) = command else {
            panic!("expected AP command");
        };
        assert!(options.output_dir.starts_with("/tmp"));
    }
}
