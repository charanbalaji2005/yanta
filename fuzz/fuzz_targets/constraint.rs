#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&str, &str)| {
    let (c, v) = data;
    if let (Ok(c), Ok(v)) = (yanta_format::Constraint::parse(c), yanta_format::Version::parse(v)) {
        let _ = c.matches(&v);
        assert_eq!(c.and(&yanta_format::Constraint::any()).matches(&v), c.matches(&v));
    }
    if let (Ok(a), Ok(b)) = (yanta_format::Version::parse(c), yanta_format::Version::parse(v)) {
        assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
    }
});
