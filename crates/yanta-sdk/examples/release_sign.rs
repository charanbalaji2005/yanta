//! Release tooling: sign release artifacts with one Ed25519 key, in two formats.
//!
//! * `SHA256SUMS` + `SHA256SUMS.sig` (raw Ed25519, base64): verified by `packaging/install.sh`
//!   with stock OpenSSL 3 (`openssl pkeyutl -verify -rawin`).
//! * `release.json` + `release.json.sig`: verified by `yan self-update` (key scope `release`).
//! * `release-key.pem` / `release-key.pub`: the public key, to embed in install.sh and trust with
//!   `yan key trust release-key.pub --scope release`.
//!
//! Assets are files named `yan-<version>-<arch>-linux.tar.gz` (tarball) and `yan-<version>-<arch>`
//! (bare binary used by self-update).
//!
//! ```sh
//! cargo run -p yanta-sdk --example release_sign -- --key release.key --dir dist --version 0.1.0 \
//!     --base-url https://github.com/charanbalaji2005/yanta/releases/download/v0.1.0
//! ```

use base64::Engine;
use std::collections::BTreeMap;
use std::path::PathBuf;
use yanta_sdk::core::project::{sign_release, ReleaseAsset, ReleaseManifest};
use yanta_sdk::core::security::KeyPair;

fn arg(args: &[String], flag: &str) -> String {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| {
            eprintln!("missing {flag}");
            std::process::exit(2)
        })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let key = KeyPair::load(&PathBuf::from(arg(&args, "--key")))?;
    let dir = PathBuf::from(arg(&args, "--dir"));
    let version = arg(&args, "--version");
    let base = arg(&args, "--base-url");

    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            !n.starts_with("SHA256SUMS") && !n.starts_with("release")
        })
        .collect();
    files.sort();
    let mut sums = String::from("# yanta-release-sha256sums-v1\n");
    let mut assets = BTreeMap::new();
    for f in &files {
        let (h, size) = yanta_sdk::core::format::sha256_file(f)?;
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        sums.push_str(&format!("{h}  {name}\n"));
        let prefix = format!("yan-{version}-");
        if let Some(arch) = name.strip_prefix(&prefix).filter(|a| !a.contains('.')) {
            assets.insert(
                arch.to_string(),
                ReleaseAsset {
                    url: format!("{base}/{name}"),
                    sha256: h,
                    size,
                },
            );
        }
    }
    std::fs::write(dir.join("SHA256SUMS"), &sums)?;
    // raw Ed25519 over the file bytes; the header line provides domain separation
    std::fs::write(dir.join("SHA256SUMS.sig"), key.sign_raw(sums.as_bytes()))?;
    let manifest = ReleaseManifest {
        version: version.clone(),
        published: yanta_sdk::core::security::now(),
        assets,
        notes: String::new(),
    };
    sign_release(&dir, &manifest, &key)?;
    // public key as SPKI PEM (OpenSSL) and as a Yanta .pub with scope "release"
    let mut pubkey = key.public_key(vec!["release".into()]);
    pubkey.name = "yanta-release".into();
    let raw = base64::engine::general_purpose::STANDARD.decode(&pubkey.public)?;
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(&raw);
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    );
    std::fs::write(dir.join("release-key.pem"), pem)?;
    std::fs::write(dir.join("release-key.pub"), pubkey.to_toml())?;
    println!(
        "signed {} file(s) for {version} with key {}",
        files.len(),
        key.key_id()
    );
    Ok(())
}
