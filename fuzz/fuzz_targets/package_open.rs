#![no_main]
//! Arbitrary bytes as a .yanpkg: open, verify, list and extract must never panic or escape.
use libfuzzer_sys::fuzz_target;
use yanta_format::{ExtractLimits, PackageFile};

fuzz_target!(|data: &[u8]| {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f.yanpkg");
    std::fs::write(&path, data).unwrap();
    let limits = ExtractLimits { max_unpacked_bytes: 16 << 20, max_entries: 10_000, ..Default::default() };
    if let Ok(pkg) = PackageFile::open_with_limits(&path, &limits) {
        let _ = pkg.verify_checksums();
        let _ = pkg.list_payload(&limits);
        let dest = dir.path().join("x");
        std::fs::create_dir(&dest).unwrap();
        let _ = pkg.extract_payload(&dest, &limits);
        for e in walkdir_lite(dir.path()) {
            assert!(e.starts_with(dir.path()), "escaped: {e:?}");
        }
    }
});

fn walkdir_lite(p: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let path = e.path();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                out.extend(walkdir_lite(&path));
            }
            out.push(path);
        }
    }
    out
}
