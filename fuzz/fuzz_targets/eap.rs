#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = shuli_core::eap::EapPacket::parse(data);
    let _ = shuli_core::eapol::EapolEapFrame::parse(data);
    let _ = shuli_core::eap_tls::parse_tls_message(data);
});
