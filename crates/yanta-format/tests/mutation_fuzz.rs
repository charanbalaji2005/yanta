//! Deterministic mutation fuzzing (runs on stable in `cargo test`).
//! Random bit flips, truncations and splices of a valid package must never
//! panic, never extract outside the destination, and never pass checksum
//! verification with modified content.

use std::fs;
use std::path::Path;
use yanta_format::{ExtractLimits, Manifest, PackageFile, PackageWriter};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn base_package(dir: &Path) -> Vec<u8> {
    let stage = dir.join("stage");
    fs::create_dir_all(stage.join("bin")).unwrap();
    fs::create_dir_all(stage.join("share/doc")).unwrap();
    fs::write(stage.join("bin/tool"), vec![b'x'; 3000]).unwrap();
    fs::write(stage.join("share/doc/README"), "hello").unwrap();
    std::os::unix::fs::symlink("tool", stage.join("bin/t")).unwrap();
    let m = Manifest::from_toml(
        "[package]\nname = \"fuzz\"\nversion = \"1.0\"\n[dependencies]\nlibc = \">=2\"\n",
    )
    .unwrap();
    let out = dir.join("base.yanpkg");
    PackageWriter::new(m, &stage).write(&out, None).unwrap();
    fs::read(out).unwrap()
}

#[test]
fn mutated_packages_never_panic_or_escape() {
    let tmp = tempfile::tempdir().unwrap();
    let base = base_package(tmp.path());
    let original_sum = yanta_format::sha256_hex(&base);
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let sentinel = tmp.path().join("outside");
    fs::create_dir_all(&sentinel).unwrap();
    let limits = ExtractLimits {
        max_unpacked_bytes: 8 << 20,
        ..Default::default()
    };
    let iterations = std::env::var("YANTA_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1500);
    let mut verified_ok = 0;
    for i in 0..iterations {
        let mut data = base.clone();
        match rng.below(4) {
            0 => {
                for _ in 0..1 + rng.below(8) {
                    let p = rng.below(data.len());
                    data[p] ^= 1 << rng.below(8);
                }
            }
            1 => data.truncate(rng.below(data.len())),
            2 => {
                let a = rng.below(data.len());
                let b = rng.below(data.len());
                let len = rng.below(512).min(data.len() - a.max(b));
                let chunk: Vec<u8> = data[a..a + len].to_vec();
                data[b..b + len].copy_from_slice(&chunk);
            }
            _ => {
                let p = rng.below(data.len());
                let junk: Vec<u8> = (0..rng.below(64)).map(|_| rng.next() as u8).collect();
                data.splice(p..p, junk);
            }
        }
        let path = tmp.path().join(format!("m{i}.yanpkg"));
        fs::write(&path, &data).unwrap();
        let r = std::panic::catch_unwind(|| {
            if let Ok(pkg) = PackageFile::open_with_limits(&path, &limits) {
                if pkg.verify_checksums().is_ok() {
                    // Only possible if the mutation did not change covered content.
                    let dest = tmp.path().join(format!("d{i}"));
                    fs::create_dir_all(&dest).unwrap();
                    let _ = pkg.extract_payload(&dest, &limits);
                    let _ = fs::remove_dir_all(&dest);
                    return true;
                }
                let _ = pkg.list_payload(&limits);
            }
            false
        });
        assert!(r.is_ok(), "panic on mutation {i}");
        if r.unwrap() {
            verified_ok += 1;
            // a verifying package must have identical covered members
            let pkg = PackageFile::open(&path).unwrap();
            let orig = PackageFile::open(&tmp.path().join("base.yanpkg")).unwrap();
            assert_eq!(
                pkg.compute_member_hashes().unwrap(),
                orig.compute_member_hashes().unwrap()
            );
        }
        let _ = fs::remove_file(&path);
        assert!(fs::read_dir(&sentinel).unwrap().next().is_none());
    }
    assert_eq!(
        yanta_format::sha256_hex(&fs::read(tmp.path().join("base.yanpkg")).unwrap()),
        original_sum
    );
    eprintln!("{iterations} mutations, {verified_ok} still verified (content-preserving)");
}

#[test]
fn constraint_and_manifest_parsers_never_panic() {
    let mut rng = Rng(42);
    let alphabet = b"0123456789.*^~<>=!,| abcxyz-+:_\"[]{}\n#";
    for _ in 0..20_000 {
        let s: String = (0..rng.below(40))
            .map(|_| alphabet[rng.below(alphabet.len())] as char)
            .collect();
        let _ = yanta_format::Constraint::parse(&s);
        let _ = yanta_format::Version::parse(&s);
        let _ = Manifest::from_toml(&format!("[package]\nname = \"a\"\nversion = \"{s}\"\n"));
        let _ = Manifest::from_toml(&s);
    }
}
