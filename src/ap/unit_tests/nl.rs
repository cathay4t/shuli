// SPDX-License-Identifier: Apache-2.0

use wl_nl80211::Nl80211Attr;

use super::{
    bigtk_default_attrs, desired_link_flags, gtk_attrs, gtk_default_attrs,
    has_beacon_protection, igtk_default_attrs, ptk_attrs,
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
fn beacon_protection_requires_the_ap_ext_feature() {
    let attrs = [Nl80211Attr::ExtFeatures(vec![
        wl_nl80211::Nl80211ExtFeature::BeaconProtection,
    ])];
    assert!(has_beacon_protection(&attrs));

    let attrs = [Nl80211Attr::ExtFeatures(vec![
        wl_nl80211::Nl80211ExtFeature::BeaconProtectionClient,
    ])];
    assert!(!has_beacon_protection(&attrs));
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
fn group_keys_have_set_key_default_attributes() {
    use wl_nl80211::{Nl80211KeyAttr, Nl80211KeyDefaultType};

    fn key_attrs(attrs: &[Nl80211Attr]) -> &Vec<wl_nl80211::Nl80211KeyAttr> {
        attrs
            .iter()
            .find_map(|attr| match attr {
                Nl80211Attr::Key(key) => Some(key),
                _ => None,
            })
            .expect("nested key attributes")
    }

    let gtk = gtk_default_attrs(7, 2);
    let gtk = key_attrs(&gtk);
    assert!(gtk.contains(&Nl80211KeyAttr::Idx(2)));
    assert!(gtk.contains(&Nl80211KeyAttr::Default));
    assert!(gtk.contains(&Nl80211KeyAttr::DefaultTypes(vec![
        Nl80211KeyDefaultType::Multicast
    ])));

    let igtk = igtk_default_attrs(7, 5);
    let igtk = key_attrs(&igtk);
    assert!(igtk.contains(&Nl80211KeyAttr::Idx(5)));
    assert!(igtk.contains(&Nl80211KeyAttr::DefaultMgmt));

    let bigtk = bigtk_default_attrs(7, 6);
    let bigtk = key_attrs(&bigtk);
    assert!(bigtk.contains(&Nl80211KeyAttr::Idx(6)));
    assert!(bigtk.contains(&Nl80211KeyAttr::DefaultBeacon));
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
