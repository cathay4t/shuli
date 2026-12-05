#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    shuli_wired::fuzzing::mka_pdu(data);
    shuli_wired::fuzzing::mka_eapol(data);
});
