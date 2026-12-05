// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn mlme_mode_prefers_userspace_sme_when_authenticate_is_present() {
    let commands = [
        Nl80211Command::Authenticate,
        Nl80211Command::Associate,
        Nl80211Command::Connect,
    ];
    assert_eq!(
        mlme_mode_from_commands(Some(&commands)),
        Ok(MlmeMode::SoftMac)
    );
}

#[test]
fn mlme_mode_is_fullmac_with_connect_only() {
    assert_eq!(
        mlme_mode_from_commands(Some(&[Nl80211Command::Connect])),
        Ok(MlmeMode::FullMac)
    );
}

#[test]
fn mlme_mode_defaults_to_softmac_without_command_list() {
    assert_eq!(mlme_mode_from_commands(None), Ok(MlmeMode::SoftMac));
}

#[test]
fn mlme_mode_rejects_unsupported_command_list() {
    assert_eq!(
        mlme_mode_from_commands(Some(&[
            Nl80211Command::Authenticate,
            Nl80211Command::GetInterface,
        ])),
        Err(())
    );
}

#[test]
fn control_port_uses_nl80211_only_when_advertised() {
    let with_feature = [Nl80211ExtFeature::ControlPortOverNl80211];
    let without_feature = [Nl80211ExtFeature::Rrm];
    assert_eq!(
        control_port_mode_for(MlmeMode::SoftMac, Some(&with_feature)),
        ControlPortMode::Nl80211
    );
    assert_eq!(
        control_port_mode_for(MlmeMode::FullMac, Some(&with_feature)),
        ControlPortMode::Nl80211
    );
    assert_eq!(
        control_port_mode_for(MlmeMode::FullMac, Some(&without_feature)),
        ControlPortMode::RawEapol
    );
    assert_eq!(
        control_port_mode_for(MlmeMode::SoftMac, Some(&without_feature)),
        ControlPortMode::RawEapol
    );
    // Legacy kernels without the ext-feature attribute keep the old
    // SoftMAC transport, while FullMAC defaults to raw EAPOL.
    assert_eq!(
        control_port_mode_for(MlmeMode::SoftMac, None),
        ControlPortMode::Nl80211
    );
    assert_eq!(
        control_port_mode_for(MlmeMode::FullMac, None),
        ControlPortMode::RawEapol
    );
}
