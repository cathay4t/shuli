// SPDX-License-Identifier: Apache-2.0

use netlink_packet_core::Parseable;
use wl_nl80211::{Ieee80211HtCaps, Ieee80211HtMcsInfo, Ieee80211HtTxParameter};

use super::*;

fn ht_capabilities() -> BandCapabilities {
    BandCapabilities {
        ht: Some(HtCapability {
            caps: Ieee80211HtCaps::LdpcCoding
                | Ieee80211HtCaps::SupWidth2040
                | Ieee80211HtCaps::Sgi20
                | Ieee80211HtCaps::Sgi40,
            mcs: Ieee80211HtMcsInfo {
                rx_mask: [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                rx_highest: 0,
                tx_params: Ieee80211HtTxParameter::from(1),
            },
            ampdu_factor: 3,
            ampdu_density: 0,
        }),
        vht: None,
        he: None,
        he_6ghz: None,
        eht: None,
        frequency: FrequencyCapability::default(),
    }
}

fn radio(width: ApChannelWidth, secondary: Option<i8>) -> ApRadioConfig {
    ApRadioConfig {
        channel: 6,
        hw_mode: "g".to_string(),
        ieee80211n: true,
        require_ht: true,
        channel_width: width,
        secondary_channel: secondary,
        ..Default::default()
    }
}

#[test]
fn ppe_threshold_length_counts_one_based_nss() {
    assert_eq!(he_ppe_len(0x79), 7);
    assert_eq!(eht_ppe_len(0x0011), 3);
}

#[test]
fn ht40_elements_encode_width_and_secondary_channel() {
    let phy = PhyIes::new(
        &radio(ApChannelWidth::Mhz40, Some(1)),
        2437,
        &ht_capabilities(),
    )
    .unwrap();
    assert_eq!(phy.ht_capability[0], EID_HT_CAPABILITY);
    assert_eq!(phy.ht_capability[1], 26);
    assert_ne!(phy.ht_capability[2] & 0x02, 0);
    assert_eq!(phy.ht_operation[0], EID_HT_OPERATION);
    assert_eq!(phy.ht_operation[1], 22);
    assert_eq!(phy.ht_operation[2], 6);
    assert_eq!(phy.ht_operation[3], 0x05);
    assert_eq!(
        phy.channel_type(),
        Some(Nl80211HtWiphyChannelType::Ht40Plus)
    );
}

#[test]
fn ht40_rejects_a_disabled_secondary_channel() {
    let mut capabilities = ht_capabilities();
    capabilities.frequency.no_ht40_minus = true;
    let error = PhyIes::new(
        &radio(ApChannelWidth::Mhz40, Some(-1)),
        2437,
        &capabilities,
    )
    .unwrap_err();
    assert!(error.msg.contains("HT40-"));
}

#[test]
fn invalid_center_channel_is_rejected_without_panicking() {
    let mut capabilities = ht_capabilities();
    capabilities.vht = Some(VhtCapability {
        caps: Ieee80211VhtCapInfo::ShortGi80,
        mcs: Ieee80211VhtMcsInfo {
            rx_mcs_map: 0xfffc,
            rx_highest: 0,
            tx_mcs_map: 0xfffc,
            tx_highest: 0,
        },
    });
    let radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        ieee80211n: true,
        ieee80211ac: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(999),
        ..Default::default()
    };
    let error = PhyIes::new(&radio, 5180, &capabilities).unwrap_err();
    assert!(
        error.msg.contains("center_channel") || error.msg.contains("channel")
    );
}

#[test]
fn radar_channel_requires_dfs_policy() {
    let mut capabilities = ht_capabilities();
    capabilities.frequency.radar = true;
    let radio = ApRadioConfig {
        channel: 52,
        hw_mode: "a".to_string(),
        ieee80211n: true,
        ..Default::default()
    };
    let error = PhyIes::new(&radio, 5260, &capabilities).unwrap_err();
    assert!(error.msg.contains("ieee80211h"));
}

#[test]
fn unavailable_dfs_state_is_decoded() {
    let mut capabilities = FrequencyCapability::default();
    apply_frequency_flag(
        &mut capabilities,
        &Nl80211FrequencyAttr::DfsState(
            wl_nl80211::Nl80211DfsState::Unavailable,
        ),
    );
    assert!(capabilities.dfs_unavailable);
}

#[test]
fn acs_survey_ranking_prefers_a_quiet_channel() {
    let candidates = [
        AcsCandidate {
            channel: 36,
            freq: 5180,
            center_channel: Some(42),
        },
        AcsCandidate {
            channel: 40,
            freq: 5200,
            center_channel: Some(42),
        },
    ];
    let surveys = HashMap::from([(5180, 0.75), (5200, 0.1)]);
    let selected = preferred_acs_candidate(&candidates, &surveys).unwrap();
    assert_eq!(selected.channel, 40);
}

#[test]
fn acs_without_survey_data_keeps_the_lowest_usable_channel() {
    let candidates = [
        AcsCandidate {
            channel: 40,
            freq: 5200,
            center_channel: Some(42),
        },
        AcsCandidate {
            channel: 36,
            freq: 5180,
            center_channel: Some(42),
        },
    ];
    let selected =
        preferred_acs_candidate(&candidates, &HashMap::new()).unwrap();
    assert_eq!(selected.channel, 36);
}

#[test]
fn acs_survey_factor_ignores_our_own_transmit_time() {
    let sample = SurveySample {
        freq: 5180,
        active_time: 1000,
        busy_time: Some(800),
        extension_busy_time: None,
        time_rx: None,
        time_tx: Some(600),
        noise: Some(-95),
    };
    let factor = survey_interference_factor(&sample, -95).unwrap();
    assert!((factor - 0.5).abs() < 1e-12);
}

#[test]
fn acs_center_channel_tracks_the_selected_primary_group() {
    assert_eq!(
        acs_center_channel(
            36,
            Nl80211BandType::Band5GHz,
            ApChannelWidth::Mhz80
        ),
        Some(42)
    );
    assert_eq!(
        acs_center_channel(
            48,
            Nl80211BandType::Band5GHz,
            ApChannelWidth::Mhz80
        ),
        Some(42)
    );
    assert_eq!(
        acs_center_channel(
            52,
            Nl80211BandType::Band5GHz,
            ApChannelWidth::Mhz80
        ),
        Some(58)
    );
    assert_eq!(
        acs_center_channel(
            165,
            Nl80211BandType::Band5GHz,
            ApChannelWidth::Mhz80
        ),
        None
    );
}

#[test]
fn vht80_elements_and_start_channel_are_encoded() {
    let mut capabilities = ht_capabilities();
    capabilities.vht = Some(VhtCapability {
        caps: Ieee80211VhtCapInfo::ShortGi80
            | Ieee80211VhtCapInfo::MaxMpduLength11454,
        mcs: Ieee80211VhtMcsInfo {
            rx_mcs_map: 0xfffc,
            rx_highest: 0,
            tx_mcs_map: 0xfffc,
            tx_highest: 0,
        },
    });
    let radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        ieee80211n: true,
        require_ht: true,
        ieee80211ac: true,
        require_vht: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(42),
        ..Default::default()
    };
    let phy = PhyIes::new(&radio, 5180, &capabilities).unwrap();
    assert_eq!(phy.vht_capability[0], EID_VHT_CAPABILITY);
    assert_eq!(phy.vht_capability[1], 12);
    assert_eq!(phy.vht_operation[0], EID_VHT_OPERATION);
    assert_eq!(phy.vht_operation[1], 5);
    assert_eq!(phy.vht_operation[2], 1);
    assert_eq!(phy.vht_operation[3], 42);
    assert_eq!(&phy.vht_operation[5..7], &[0xfc, 0xff]);
    assert_eq!(phy.ht_operation[3], 5); // 40 MHz subchannel above.
    assert_eq!(phy.channel_width(), Some(Nl80211ChannelWidth::Mhz(80)));
    assert_eq!(phy.center_frequency_mhz(), Some(5210));
    assert!(phy.channel_type().is_none());
}

#[test]
fn vht40_derives_the_secondary_center_channel() {
    let mut capabilities = ht_capabilities();
    capabilities.vht = Some(VhtCapability {
        caps: Ieee80211VhtCapInfo::ShortGi80,
        mcs: Ieee80211VhtMcsInfo {
            rx_mcs_map: 0xfffc,
            rx_highest: 0,
            tx_mcs_map: 0xfffc,
            tx_highest: 0,
        },
    });
    let radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        ieee80211n: true,
        ieee80211ac: true,
        channel_width: ApChannelWidth::Mhz40,
        secondary_channel: Some(1),
        ..Default::default()
    };
    let phy = PhyIes::new(&radio, 5180, &capabilities).unwrap();
    assert_eq!(phy.ht_operation[3], 5);
    assert_eq!(phy.vht_operation[2], 0);
    assert_eq!(phy.vht_operation[3], 38);
    assert_eq!(phy.channel_width(), Some(Nl80211ChannelWidth::Mhz(40)));
}

#[test]
fn he80_capability_and_operation_elements_are_encoded() {
    let mut capabilities = ht_capabilities();
    capabilities.vht = Some(VhtCapability {
        caps: Ieee80211VhtCapInfo::ShortGi80,
        mcs: Ieee80211VhtMcsInfo {
            rx_mcs_map: 0xfffc,
            rx_highest: 0,
            tx_mcs_map: 0xfffc,
            tx_highest: 0,
        },
    });
    capabilities.he = Some(HeCapability {
        mac: Ieee80211HeMacCapInfo([1, 0, 0, 0, 0, 0]),
        phy: Ieee80211HePhyCapInfo([0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        mcs: Ieee80211HeMcsNssSupp::parse(&[
            0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc,
            0xff,
        ])
        .unwrap(),
        ppe: None,
    });
    let radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        ieee80211n: true,
        require_ht: true,
        ieee80211ac: true,
        require_vht: true,
        ieee80211ax: true,
        require_he: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(42),
        ..Default::default()
    };
    let phy = PhyIes::new(&radio, 5180, &capabilities).unwrap();
    assert_eq!(phy.he_capability[0], EID_EXTENSION);
    assert_eq!(phy.he_capability[2], EXT_ID_HE_CAPABILITY);
    assert_eq!(
        phy.he_capability[1] as usize,
        capabilities.he.as_ref().unwrap().body().unwrap().len() + 1
    );
    assert_eq!(phy.he_operation[0], EID_EXTENSION);
    assert_eq!(phy.he_operation[2], EXT_ID_HE_OPERATION);
    assert_eq!(phy.he_operation[1], 7);
    assert_eq!(&phy.he_operation[3..7], &[0xf0, 0x3f, 0x00, 0x80]);
    assert_eq!(&phy.he_operation[7..9], &[0xfc, 0xff]);
}

#[test]
fn six_ghz_uses_he_operation_info_without_ht_or_vht() {
    let capabilities = BandCapabilities {
        ht: None,
        vht: None,
        he: Some(HeCapability {
            mac: Ieee80211HeMacCapInfo([1, 0, 0, 0, 0, 0]),
            phy: Ieee80211HePhyCapInfo([0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            mcs: Ieee80211HeMcsNssSupp::parse(&[
                0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff,
                0xfc, 0xff,
            ])
            .unwrap(),
            ppe: None,
        }),
        he_6ghz: Some(Ieee80211He6GhzCapa([0x18, 0x38])),
        eht: None,
        frequency: FrequencyCapability::default(),
    };
    let radio = ApRadioConfig {
        channel: 37,
        hw_mode: "a".to_string(),
        band: crate::config::ApRadioBand::Ghz6,
        ieee80211ax: true,
        require_he: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(47),
        ..Default::default()
    };
    let phy = PhyIes::new(&radio, 6135, &capabilities).unwrap();
    assert!(phy.ht_capability.is_empty());
    assert!(phy.vht_capability.is_empty());
    assert_eq!(phy.he_operation[1], 12);
    assert_eq!(phy.he_operation[2], EXT_ID_HE_OPERATION);
    assert_eq!(&phy.he_operation[9..14], &[37, 2, 47, 0, 6]);
    assert_eq!(
        phy.he_6ghz_capability,
        vec![EID_EXTENSION, 3, EXT_ID_HE_6GHZ_CAPABILITY, 0x18, 0x38,]
    );
    assert_eq!(phy.channel_width(), Some(Nl80211ChannelWidth::Mhz(80)));
    assert_eq!(phy.center_frequency_mhz(), Some(6185));
}

#[test]
fn eht_capability_and_operation_elements_are_encoded() {
    let mut capabilities = ht_capabilities();
    capabilities.vht = Some(VhtCapability {
        caps: Ieee80211VhtCapInfo::ShortGi80,
        mcs: Ieee80211VhtMcsInfo {
            rx_mcs_map: 0xfffc,
            rx_highest: 0,
            tx_mcs_map: 0xfffc,
            tx_highest: 0,
        },
    });
    capabilities.he = Some(HeCapability {
        mac: Ieee80211HeMacCapInfo([1, 0, 0, 0, 0, 0]),
        phy: Ieee80211HePhyCapInfo([0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        mcs: Ieee80211HeMcsNssSupp::parse(&[
            0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc, 0xff, 0xfc,
            0xff,
        ])
        .unwrap(),
        ppe: None,
    });
    capabilities.eht = Some(EhtCapability {
        mac: Ieee80211EhtMacCapInfo([0, 0]),
        phy: Ieee80211EhtPhyCapInfo([0; 9]),
        mcs: Ieee80211EhtMcsNssSupp::parse(&[0; 3]).unwrap(),
        ppe: None,
    });
    let radio = ApRadioConfig {
        channel: 36,
        hw_mode: "a".to_string(),
        ieee80211n: true,
        ieee80211ac: true,
        ieee80211ax: true,
        ieee80211be: true,
        require_eht: true,
        channel_width: ApChannelWidth::Mhz80,
        center_channel: Some(42),
        ..Default::default()
    };
    let phy = PhyIes::new(&radio, 5180, &capabilities).unwrap();
    assert_eq!(phy.eht_capability[0], EID_EXTENSION);
    assert_eq!(phy.eht_capability[2], EXT_ID_EHT_CAPABILITY);
    assert_eq!(phy.eht_capability[1], 15);
    assert_eq!(phy.eht_operation[0], EID_EXTENSION);
    assert_eq!(phy.eht_operation[2], EXT_ID_EHT_OPERATION);
    assert_eq!(&phy.eht_operation[3..], &[0, 0x11, 0, 0, 0]);
}
