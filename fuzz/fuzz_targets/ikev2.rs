#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    shuli_ipsec::fuzzing::ikev2(data);
    shuli_ipsec::fuzzing::fragment(data);
    let _ = shuli_ipsec::IpsecIdentity::decode(2, data);
});
