// SPDX-License-Identifier: Apache-2.0

use netlink_packet_core::{DefaultNla, Nla};
use wl_nl80211::{Nl80211Attr, Nl80211Command, Nl80211Message};

use super::{
    NL80211_ATTR_ACL_POLICY, NL80211_ATTR_RADAR_EVENT, NL80211_ATTR_REG_ALPHA2,
    RadarEventKind, bigtk_attrs, desired_link_flags, gtk_attrs, mac_acl_attrs,
    ptk_attrs, radar_detect_attrs, radar_event, regulatory_country_attrs,
    regulatory_country_error,
};

#[test]
fn link_up_change_preserves_other_flags() {
    let original = libc::IFF_BROADCAST | libc::IFF_MULTICAST;
    let up = desired_link_flags(original, true);
    assert_ne!(up, original);
    assert_eq!(desired_link_flags(up, true), up);
    assert_eq!(desired_link_flags(up, false), original);
}

#[test]
fn regulatory_country_uses_alpha2_attribute() {
    let attrs = regulatory_country_attrs(*b"CN");
    let Nl80211Attr::Other(nla) = &attrs[0] else {
        panic!("expected raw REG_ALPHA2 attribute");
    };
    assert_eq!(nla.kind(), NL80211_ATTR_REG_ALPHA2);
    assert_eq!(nla.value(), b"CN");
}

#[test]
fn regulatory_failure_reports_a_missing_database() {
    let error = regulatory_country_error(*b"CN", Some(*b"00"), true);
    assert!(error.contains("wireless-regdb is not installed"));

    let error = regulatory_country_error(*b"CN", None, false);
    assert!(error.contains("still unset (country 00)"));

    let error = regulatory_country_error(*b"CN", Some(*b"US"), false);
    assert!(error.contains("kernel reports country US instead"));
}

#[test]
fn radar_detection_uses_the_requested_channel_plan() {
    assert_eq!(
        radar_detect_attrs(
            7,
            5260,
            wl_nl80211::Nl80211ChannelWidth::Mhz(80),
            5290,
        ),
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::WiphyFreq(5260),
            Nl80211Attr::ChannelWidth(wl_nl80211::Nl80211ChannelWidth::Mhz(80)),
            Nl80211Attr::CenterFreq1(5290),
        ]
    );
}

#[test]
fn radar_event_decodes_detection_frequency() {
    let message = Nl80211Message {
        cmd: Nl80211Command::RadarDetect,
        attributes: vec![
            Nl80211Attr::Wiphy(3),
            Nl80211Attr::WiphyFreq(5260),
            Nl80211Attr::Other(DefaultNla::new(
                NL80211_ATTR_RADAR_EVENT,
                0u32.to_ne_bytes().to_vec(),
            )),
        ],
    };
    let event = radar_event(&message).expect("radar event");
    assert_eq!(event.wiphy, Some(3));
    assert_eq!(event.freq, 5260);
    assert_eq!(event.kind, RadarEventKind::Detected);
}

#[test]
fn mac_acl_uses_nested_macs_and_little_endian_policy() {
    let macs = [[0x02, 0, 0, 0, 0, 9]];
    let attrs = mac_acl_attrs(7, 1, &macs);
    assert!(attrs.contains(&Nl80211Attr::IfIndex(7)));
    assert!(attrs.contains(&Nl80211Attr::MacAddrs(macs.to_vec())));
    let Some(Nl80211Attr::Other(policy)) = attrs.iter().find(|attr| {
        matches!(
            attr,
            Nl80211Attr::Other(nla)
                if nla.kind() == NL80211_ATTR_ACL_POLICY
        )
    }) else {
        panic!("expected ACL policy attribute");
    };
    assert_eq!(policy.value(), &1u32.to_le_bytes());
}

#[test]
fn pairwise_key_is_the_default_unicast_key() {
    let attrs = ptk_attrs(
        7,
        [0x02, 0, 0, 0, 0, 9],
        &[0x42; 16],
        wl_nl80211::Ieee80211CipherSuite::Ccmp128,
    );
    let Some(Nl80211Attr::Key(key)) = attrs
        .iter()
        .find(|attr| matches!(attr, Nl80211Attr::Key(_)))
    else {
        panic!("expected nested key attributes");
    };
    assert!(key.contains(&wl_nl80211::Nl80211KeyAttr::DefaultTypes(vec![
        wl_nl80211::Nl80211KeyDefaultType::Unicast
    ],)));
}

#[test]
fn bigtk_attributes_mark_the_key_as_default_beacon_and_multicast() {
    use wl_nl80211::{
        Ieee80211CipherSuite, Nl80211KeyAttr, Nl80211KeyDefaultType,
        Nl80211KeyType,
    };
    const NL80211_KEY_DEFAULT_BEACON: u16 = 10;

    let attrs =
        bigtk_attrs(7, &[0x42; 16], 6, Ieee80211CipherSuite::BipCmac256);
    let Some(Nl80211Attr::Key(key)) = attrs
        .iter()
        .find(|attr| matches!(attr, Nl80211Attr::Key(_)))
    else {
        panic!("expected nested key attributes");
    };
    assert!(key.contains(&Nl80211KeyAttr::Data(vec![0x42; 16])));
    assert!(key.contains(&Nl80211KeyAttr::Idx(6)));
    assert!(key.contains(&Nl80211KeyAttr::Type(Nl80211KeyType::Group)));
    assert!(key.contains(&Nl80211KeyAttr::DefaultTypes(vec![
        Nl80211KeyDefaultType::Multicast
    ])));
    assert!(key.iter().any(|attr| {
        matches!(
            attr,
            Nl80211KeyAttr::Other(nla)
                if nla.kind() == NL80211_KEY_DEFAULT_BEACON
                    && nla.value().is_empty()
        )
    }));
}

#[test]
fn cipher_is_forwarded_for_pairwise_and_group_keys() {
    use wl_nl80211::{Ieee80211CipherSuite, Nl80211KeyAttr};

    for (cipher, suite) in [
        (Ieee80211CipherSuite::Ccmp128, 0x000f_ac04u32),
        (Ieee80211CipherSuite::Ccmp256, 0x000f_ac0a),
        (Ieee80211CipherSuite::Gcmp128, 0x000f_ac08),
        (Ieee80211CipherSuite::Gcmp256, 0x000f_ac09),
        (Ieee80211CipherSuite::Tkip, 0x000f_ac02),
        (Ieee80211CipherSuite::BipCmac256, 0x000f_ac0d),
        (Ieee80211CipherSuite::BipGmac128, 0x000f_ac0b),
        (Ieee80211CipherSuite::BipGmac256, 0x000f_ac0c),
    ] {
        for attrs in [
            ptk_attrs(7, [0x02, 0, 0, 0, 0, 9], &[0x42; 16], cipher),
            gtk_attrs(7, &[0x42; 16], 1, cipher),
        ] {
            let Some(Nl80211Attr::Key(key)) = attrs
                .iter()
                .find(|attr| matches!(attr, Nl80211Attr::Key(_)))
            else {
                panic!("expected nested key attributes");
            };
            assert!(
                key.contains(&Nl80211KeyAttr::Cipher(suite)),
                "missing {suite:#x}"
            );
        }
    }
}
