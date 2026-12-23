#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(m) = yanta_format::Manifest::from_toml(s) {
            let again = yanta_format::Manifest::from_toml(&m.to_toml().unwrap()).unwrap();
            assert_eq!(again, m);
            let _ = m.dependencies_toml();
        }
    }
});
