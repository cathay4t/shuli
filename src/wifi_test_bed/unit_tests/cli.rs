// SPDX-License-Identifier: Apache-2.0

use shuli_ap::ApRadioBand;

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
    assert_eq!(options.band, Some(ApRadioBand::Ghz5));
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

#[test]
fn station_timeout_is_configurable_and_nonzero() {
    let command = parse(
        ["ap", "--station-timeout-secs", "30"]
            .into_iter()
            .map(str::to_string),
    )
    .expect("parse station timeout");
    let Command::Ap(options) = command else {
        panic!("expected AP command");
    };
    assert_eq!(options.station_timeout_secs, 30);

    assert!(
        parse(
            ["ap", "--station-timeout-secs", "0"]
                .into_iter()
                .map(str::to_string)
        )
        .is_err()
    );
}
