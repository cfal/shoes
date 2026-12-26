#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let file = shoes::fuzzing::srs_file(data);
    shoes_fuzz::assert_heap_below(shoes::fuzzing::RULE_SET_MEMORY, || {
        shoes::fuzzing::srs(&file)
    });
});
