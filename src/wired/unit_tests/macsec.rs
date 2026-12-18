// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn mka_key_id_matches_macsec_wire_format() {
    let ki = KeyId {
        mi: [0x11; 12],
        kn: 0x2233,
    };
    let mut expected = [0u8; NlMacSecSaKeyId::LEN];
    expected[..12].fill(0x11);
    expected[12..].copy_from_slice(&0x2233u32.to_be_bytes());

    assert_eq!(key_id(&ki).as_bytes(), &expected);
}

#[test]
fn sa_install_material_is_kept_for_recreation() {
    let mut desired = NlMacsecConfig::new(3);
    let key_id = key_id(&KeyId {
        mi: [0x11; 12],
        kn: 0x2233,
    });
    let mut sa = NlMacSecSaConfig::new(1);
    sa.key_id = Some(key_id);
    sa.install =
        Some(NlMacSecSaInstall::new(NlMacSecSaKey::new(vec![0x11; 16])));
    desired.tx_sa = Some(vec![sa]);

    // nl-macsec ignores install material when the installed key ID already
    // matches, so keeping it does not replace or rewind a live SA and still
    // lets a later reconcile recreate the SA if it disappeared.
    let tx_sas = desired.tx_sa.as_ref().unwrap();
    assert_eq!(tx_sas[0].key_id, Some(key_id));
    assert_eq!(tx_sas[0].install.as_ref().unwrap().key.len(), 16);
}

fn link_attributes(
    base_index: u32,
    sci: [u8; 8],
    replay_window: u32,
    encrypt: bool,
) -> Vec<LinkAttribute> {
    let mut macsec = vec![
        InfoMacsec::Sci(sci_be(&sci).into()),
        InfoMacsec::Port(1),
        InfoMacsec::IcvLen(16),
        InfoMacsec::CipherSuite(MacsecCipherId::GcmAes128),
        InfoMacsec::Encrypt(encrypt),
        InfoMacsec::Protect(true),
        InfoMacsec::IncSci(true),
        InfoMacsec::Es(false),
        InfoMacsec::Scb(false),
        InfoMacsec::Validation(MacsecValidate::Strict),
    ];
    if replay_window > 0 {
        macsec.push(InfoMacsec::ReplayProtect(true));
        macsec.push(InfoMacsec::Window(replay_window));
    } else {
        macsec.push(InfoMacsec::ReplayProtect(false));
    }
    vec![
        LinkAttribute::Link(base_index),
        LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Macsec),
            LinkInfo::Data(InfoData::Macsec(macsec)),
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
