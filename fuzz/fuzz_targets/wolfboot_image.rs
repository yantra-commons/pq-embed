#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pq_embed_core::detect::wolfboot::parse_image(data);
});
