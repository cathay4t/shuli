#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = shuli_core::EapPacket::parse(data);
    let _ = shuli_core::EapolEapFrame::parse(data);
    let _ = shuli_core::parse_tls_message(data);
});
