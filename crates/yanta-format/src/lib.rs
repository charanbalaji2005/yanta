//! The `.yanpkg` native package format.
//!
//! A `.yanpkg` file is an uncompressed POSIX tar archive whose members appear
//! in a fixed order (see `docs/PACKAGE_FORMAT.md`):
//!
//! ```text
//! yanta.toml           manifest (required, first)
//! dependencies.toml    canonical dependency data derived from the manifest
//! payload.tar.zst      the files to install (zstd-compressed tar)
//! sbom.spdx.json       optional SPDX 2.3 SBOM
//! provenance.json      optional build provenance
//! LICENSE              optional
//! scripts/*.sh         optional lifecycle hooks
//! checksums.sha256     SHA-256 of every member above
//! signature.ed25519    Ed25519 signature over checksums.sha256
//! ```

pub mod archive;
pub mod manifest;
pub mod version;

pub use archive::{
    ExtractLimits, FileKind, FileRecord, PackageFile, PackageWriter, WrittenPackage,
};
pub use manifest::{DepSpec, Libc, Manifest, Provide};
pub use version::{compare_with_scheme, Constraint, Version, VersionError, VersionScheme};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

pub const MANIFEST: &str = "yanta.toml";
pub const DEPENDENCIES: &str = "dependencies.toml";
pub const PAYLOAD: &str = "payload.tar.zst";
pub const SBOM: &str = "sbom.spdx.json";
pub const PROVENANCE: &str = "provenance.json";
pub const LICENSE: &str = "LICENSE";
pub const CHECKSUMS: &str = "checksums.sha256";
pub const SIGNATURE: &str = "signature.ed25519";

/// Domain-separation prefix for package signatures.
pub const PACKAGE_SIGNING_CONTEXT: &[u8] = b"yanta-package-v1\0";

#[derive(Debug, thiserror::Error)]
pub enum FormatError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid package archive: {0}")]
    InvalidArchive(String),
    #[error("unsafe archive entry {path:?}: {reason}")]
    UnsafeEntry { path: String, reason: String },
    #[error("archive limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("checksum mismatch for {member}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        member: String,
        expected: String,
        actual: String,
    },
    #[error(transparent)]
    Version(#[from] VersionError),
}

pub type Result<T> = std::result::Result<T, FormatError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookKind {
    PreInstall,
    PostInstall,
    PreRemove,
    PostRemove,
}

impl HookKind {
    pub const ALL: [HookKind; 4] = [
        HookKind::PreInstall,
        HookKind::PostInstall,
        HookKind::PreRemove,
        HookKind::PostRemove,
    ];

    pub fn member_name(&self) -> &'static str {
        match self {
            HookKind::PreInstall => "scripts/pre-install.sh",
            HookKind::PostInstall => "scripts/post-install.sh",
            HookKind::PreRemove => "scripts/pre-remove.sh",
            HookKind::PostRemove => "scripts/post-remove.sh",
        }
    }

    pub fn from_member(name: &str) -> Option<HookKind> {
        HookKind::ALL.into_iter().find(|h| h.member_name() == name)
    }
}

impl fmt::Display for HookKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HookKind::PreInstall => "pre-install",
            HookKind::PostInstall => "post-install",
            HookKind::PreRemove => "pre-remove",
            HookKind::PostRemove => "post-remove",
        })
    }
}

/// Contents of `signature.ed25519`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureBlock {
    pub algorithm: String,
    pub key_id: String,
    /// Base64 Ed25519 signature over `PACKAGE_SIGNING_CONTEXT || checksums.sha256`.
    pub signature: String,
    pub signed_at: i64,
}

impl SignatureBlock {
    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("signature block serialises")
    }
    pub fn from_toml(s: &str) -> Result<Self> {
        toml::from_str(s)
            .map_err(|e| FormatError::InvalidArchive(format!("bad signature block: {e}")))
    }
}

/// `checksums.sha256` in `sha256sum` format, sorted by member name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checksums(pub BTreeMap<String, String>);

impl Checksums {
    pub fn render(&self) -> String {
        self.0
            .iter()
            .map(|(name, h)| format!("{h}  {name}\n"))
            .collect()
    }

    pub fn parse(s: &str) -> Result<Self> {
        let mut map = BTreeMap::new();
        for line in s.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let (h, name) = line.split_once("  ").ok_or_else(|| {
                FormatError::InvalidArchive(format!("bad checksum line {line:?}"))
            })?;
            if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(FormatError::InvalidArchive(format!("bad checksum {h:?}")));
            }
            if map
                .insert(name.to_string(), h.to_ascii_lowercase())
                .is_some()
            {
                return Err(FormatError::InvalidArchive(format!(
                    "duplicate checksum entry {name}"
                )));
            }
        }
        Ok(Checksums(map))
    }
}

/// Hex SHA-256 of a byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(data))
}

/// Hex SHA-256 of everything read from `r`.
pub fn sha256_reader<R: std::io::Read>(mut r: R) -> std::io::Result<(String, u64)> {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(h.finalize()), total))
}

pub fn sha256_file(path: &std::path::Path) -> std::io::Result<(String, u64)> {
    sha256_reader(std::fs::File::open(path)?)
}
