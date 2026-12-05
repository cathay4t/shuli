#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    shuli_wifi::fuzzing::ies(data);
    shuli_wifi::fuzzing::control_port(data);
});
