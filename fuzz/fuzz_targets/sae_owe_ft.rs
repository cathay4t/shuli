#![no_main]

use libfuzzer_sys::fuzz_target;
use netlink_packet_core::Parseable;

fuzz_target!(|data: &[u8]| {
    shuli_core::wifi_crypto::sae::fuzzing::commit_elements(data);
    let _ = shuli_core::wifi_crypto::sae::parse_anti_clogging_token(true, data);
    let _ =
        shuli_core::wifi_crypto::sae::parse_anti_clogging_token(false, data);
    let _ = shuli_core::wifi_crypto::owe::find_owe_dh_element(data);
    let _ =
        shuli_core::wifi_crypto::handshake4::aes_key_unwrap(&[0x11; 16], data);
    let _ = shuli_core::wifi_crypto::ocv::verify_oci(data, 2412);
    let _ = shuli_core::wifi_wire::parse_ftie(data);
    let _ = shuli_core::wifi_wire::parse_key_data_kdes(data);
    let _ = wl_nl80211::Ieee80211EapolKeyFrame::parse(data);
});
