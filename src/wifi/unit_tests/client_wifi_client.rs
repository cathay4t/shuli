// SPDX-License-Identifier: Apache-2.0

use wl_nl80211::{
    Nl80211Attr, Nl80211Command, Nl80211Message, Nl80211StationBssParam,
    Nl80211StationInfo,
};

use super::station_bss_parameters_from_message;
use crate::client::StationBssParameters;

#[test]
fn station_dump_exposes_negotiated_beacon_timing() {
    let mut message = Nl80211Message {
        cmd: Nl80211Command::NewStation,
        attributes: vec![Nl80211Attr::StationInfo(vec![
            Nl80211StationInfo::BssParam(vec![
                Nl80211StationBssParam::BeaconInterval(200),
                Nl80211StationBssParam::DtimPeriod(3),
            ]),
        ])],
    };
    assert_eq!(
        station_bss_parameters_from_message(&message),
        Some(StationBssParameters {
            beacon_interval: 200,
            dtim_period: 3,
        })
    );

    message.cmd = Nl80211Command::GetStation;
    assert_eq!(station_bss_parameters_from_message(&message), None);
}
