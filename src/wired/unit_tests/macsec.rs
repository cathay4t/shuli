// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn mka_key_id_matches_macsec_wire_format() {
    let ki = KeyId {
        mi: [0x11; 12],
        kn: 0x2233,
    };
    let mut expected = [0u8; MacsecKeyId::LEN];
    expected[..12].fill(0x11);
    expected[12..].copy_from_slice(&0x2233u32.to_be_bytes());

    assert_eq!(key_id(&ki).as_bytes(), &expected);
}

#[test]
fn installed_sa_install_fields_are_not_reapplied() {
    let mut desired = NlMacsecConfig::new(3);
    let mut tx_sa = MacsecSaConfig::new(1);
    tx_sa.pn = Some(1);
    tx_sa.key = Some(MacsecKey::new([0x11; 16]));
    let mut other_tx_sa = MacsecSaConfig::new(2);
    other_tx_sa.pn = Some(7);
    desired.tx_sa = Some(vec![tx_sa, other_tx_sa]);

    forget_tx_sa_install_state(&mut desired, 1);

    let tx_sas = desired.tx_sa.as_ref().unwrap();
    assert_eq!(tx_sas[0].pn, None);
    assert!(tx_sas[0].key.is_none());
    assert_eq!(tx_sas[1].pn, Some(7));

    let sci = 0x1122_3344_5566_7788;
    let mut rx_sa = MacsecSaConfig::new(1);
    rx_sa.pn = Some(1);
    rx_sa.key = Some(MacsecKey::new([0x22; 16]));
    let mut rx_sc = MacsecRxScConfig::new(sci);
    rx_sc.sa_list = Some(vec![rx_sa]);
    desired.rx_sc = Some(vec![rx_sc]);

    forget_rx_sa_install_state(&mut desired, sci, 1);

    let rx_scs = desired.rx_sc.as_ref().unwrap();
    assert_eq!(rx_scs[0].sa_list.as_ref().unwrap()[0].pn, None);
    assert!(rx_scs[0].sa_list.as_ref().unwrap()[0].key.is_none());
}

fn link_attributes(
    base_index: u32,
    sci: [u8; 8],
    replay_window: u32,
    encrypt: bool,
) -> Vec<LinkAttribute> {
    let mut macsec = vec![
        InfoMacSec::Sci(sci_native(&sci)),
        InfoMacSec::Port(1),
        InfoMacSec::IcvLen(16),
        InfoMacSec::CipherSuite(MacSecCipherId::GcmAes128),
        InfoMacSec::Encrypt(encrypt),
        InfoMacSec::Protect(true),
        InfoMacSec::IncSci(true),
        InfoMacSec::Es(false),
        InfoMacSec::Scb(false),
        InfoMacSec::Validation(MacSecValidate::Strict),
    ];
    if replay_window > 0 {
        macsec.push(InfoMacSec::ReplayProtect(true));
        macsec.push(InfoMacSec::Window(replay_window));
    } else {
        macsec.push(InfoMacSec::ReplayProtect(false));
    }
    vec![
        LinkAttribute::Link(base_index),
        LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::MacSec),
            LinkInfo::Data(InfoData::MacSec(macsec)),
        ]),
    ]
}

#[test]
fn existing_macsec_link_is_validated_before_reuse() {
    let sci = [0x02, 0, 0, 0, 0, 1, 0, 1];
    let attributes = link_attributes(7, sci, 32, true);
    assert_eq!(
        validate_macsec_link("ms0", &attributes, 7, sci, 32, true),
        Ok(())
    );

    let error = validate_macsec_link("ms0", &attributes, 8, sci, 32, true)
        .expect_err("base interface mismatch");
    assert!(error.contains("base interface"), "{error}");

    let other_sci = [0x02, 0, 0, 0, 0, 2, 0, 1];
    let error =
        validate_macsec_link("ms0", &attributes, 7, other_sci, 32, true)
            .expect_err("SCI mismatch");
    assert!(error.contains("SCI"), "{error}");

    let error = validate_macsec_link("ms0", &attributes, 7, sci, 32, false)
        .expect_err("encrypt mismatch");
    assert!(error.contains("encrypt"), "{error}");

    let error = validate_macsec_link("ms0", &attributes, 7, sci, 64, true)
        .expect_err("replay window mismatch");
    assert!(error.contains("replay window"), "{error}");
}

#[test]
fn non_macsec_link_is_rejected_for_reuse() {
    let attributes = vec![LinkAttribute::Link(7)];
    let error = validate_macsec_link("ms0", &attributes, 7, [1; 8], 0, true)
        .expect_err("non-macsec link");
    assert!(error.contains("not a MACsec link"), "{error}");
}
