// SPDX-License-Identifier: Apache-2.0

use wl_nl80211::{
    Nl80211Attr, Nl80211Command, Nl80211Message, Nl80211StaBssParam,
    Nl80211StaInfo,
};

use super::station_bss_parameters_from_message;
use crate::client::WifiStationBssParameters;

#[test]
fn station_dump_exposes_negotiated_beacon_timing() {
    let mut message = Nl80211Message::new(
        Nl80211Command::NewStation,
        vec![Nl80211Attr::StaInfo(vec![Nl80211StaInfo::BssParam(vec![
            Nl80211StaBssParam::BeaconInterval(200),
            Nl80211StaBssParam::DtimPeriod(3),
        ])])],
    );
    assert_eq!(
        station_bss_parameters_from_message(&message),
        Some(WifiStationBssParameters {
            beacon_interval: 200,
            dtim_period: 3,
        })
    );

    message.cmd = Nl80211Command::GetStation;
    assert_eq!(station_bss_parameters_from_message(&message), None);
}
