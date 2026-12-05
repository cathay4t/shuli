#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = shuli_ipsec::ikev2::codec::Message::decode(data);
    let _ = shuli_ipsec::ikev2::codec::IkeHeader::decode(data);
    shuli_ipsec::fuzzing::fragment(data);
    let _ = shuli_ipsec::Identity::decode(2, data);
});
