#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    shuli_ap::fuzzing::eapol(data);
    shuli_ap::fuzzing::key_frame(data);
    shuli_ap::fuzzing::mlme(data);
});
