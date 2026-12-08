// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn station_config_maps_sae_group_ocv_and_pwe() {
    let station = json!({
        "ssid": "Test-SAE",
        "password": "12345678",
        "hidden": true,
        "ocv": true,
        "sae_pwe": "hnp",
        "sae_group": 20
    });
    let config = station_config("wlan0", &station);
    let network = &config.networks[0];
    assert!(network.ocv);
    assert!(network.hidden);
    assert_eq!(network.sae_group, 20);
    assert_eq!(network.sae_pwe, StaSaePwe::HnP);
}
