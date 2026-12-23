//! Signing, trust and verification for Yanta.
//!
//! * Ed25519 keys with short key ids (`sha256(pubkey)[..16]`)
//! * A trust store of public keys with scopes (`package:acme-*`, `repo:main`),
//!   expiry and revocation (revocation always wins)
//! * Package signature verification with domain separation
//! * Detached multi-signatures with thresholds for repository metadata
//! * A tamper-evident, hash-chained supply-chain audit log

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use yanta_format::{PackageFile, SignatureBlock, PACKAGE_SIGNING_CONTEXT};

pub const REPO_INDEX_CONTEXT: &[u8] = b"yanta-repo-index-v1\0";
pub const RELEASE_CONTEXT: &[u8] = b"yanta-release-v1\0";
pub const LOCKFILE_CONTEXT: &[u8] = b"yanta-lockfile-v1\0";
pub const REPO_KEYS_CONTEXT: &[u8] = b"yanta-repo-keys-v1\0";

#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid key file {0}: {1}")]
    BadKey(String, String),
    #[error("package integrity check failed: {0}")]
    Integrity(String),
    #[error("signature rejected: {0}")]
    Signature(String),
    #[error("untrusted signing key {0}: {1}")]
    Untrusted(String, String),
    #[error("signature threshold not met: {got} valid of {need} required ({detail})")]
    Threshold {
        got: usize,
        need: usize,
        detail: String,
    },
    #[error("audit log is corrupt at line {0}: {1}")]
    AuditChain(usize, String),
}

pub type Result<T> = std::result::Result<T, SecurityError>;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn key_id_for(public: &[u8; 32]) -> String {
    yanta_format::sha256_hex(public)[..16].to_string()
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// A public key entry in a trust store (`*.pub` TOML file).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicKey {
    #[serde(default = "ed25519")]
    pub algorithm: String,
    pub key_id: String,
    pub name: String,
    /// Base64 Ed25519 public key.
    pub public: String,
    #[serde(default)]
    pub created: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    #[serde(default)]
    pub revoked: bool,
    /// What this key may sign: `*`, `package:*`, `package:acme-*`, `repo:main`, `release`.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
}

fn ed25519() -> String {
    "ed25519".into()
}
fn default_scopes() -> Vec<String> {
    vec!["*".into()]
}

impl PublicKey {
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        let raw = B64
            .decode(&self.public)
            .map_err(|e| SecurityError::BadKey(self.key_id.clone(), e.to_string()))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| SecurityError::BadKey(self.key_id.clone(), "wrong key length".into()))?;
        let vk = VerifyingKey::from_bytes(&arr)
            .map_err(|e| SecurityError::BadKey(self.key_id.clone(), e.to_string()))?;
        if key_id_for(&arr) != self.key_id {
            return Err(SecurityError::BadKey(
                self.key_id.clone(),
                "key id does not match public key".into(),
            ));
        }
        Ok(vk)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("public key serialises")
    }

    pub fn from_toml(s: &str, origin: &str) -> Result<Self> {
        let k: PublicKey =
            toml::from_str(s).map_err(|e| SecurityError::BadKey(origin.into(), e.to_string()))?;
        if k.algorithm != "ed25519" {
            return Err(SecurityError::BadKey(
                origin.into(),
                format!("unsupported algorithm {}", k.algorithm),
            ));
        }
        k.verifying_key()?;
        Ok(k)
    }

    pub fn allows_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|p| scope_matches(p, scope))
    }
}

pub fn scope_matches(pattern: &str, scope: &str) -> bool {
    if pattern == "*" || pattern == scope {
        return true;
    }
    match pattern.strip_suffix('*') {
        Some(prefix) => scope.starts_with(prefix),
        None => false,
    }
}

#[derive(Serialize, Deserialize)]
struct SecretKeyFile {
    algorithm: String,
    key_id: String,
    name: String,
    secret: String,
    created: i64,
}

/// An Ed25519 signing key.
pub struct KeyPair {
    signing: SigningKey,
    pub name: String,
    pub created: i64,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyPair({}, {})", self.name, self.key_id())
    }
}

impl KeyPair {
    pub fn generate(name: &str) -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed)
            .map_err(|e| SecurityError::BadKey(name.into(), e.to_string()))?;
        Ok(KeyPair {
            signing: SigningKey::from_bytes(&seed),
            name: name.to_string(),
            created: now(),
        })
    }

    pub fn key_id(&self) -> String {
        key_id_for(self.signing.verifying_key().as_bytes())
    }

    pub fn public_key(&self, scopes: Vec<String>) -> PublicKey {
        PublicKey {
            algorithm: ed25519(),
            key_id: self.key_id(),
            name: self.name.clone(),
            public: B64.encode(self.signing.verifying_key().as_bytes()),
            created: self.created,
            expires: None,
            revoked: false,
            scopes: if scopes.is_empty() {
                default_scopes()
            } else {
                scopes
            },
        }
    }

    /// Write `<name>.key` (mode 0600) and `<name>.pub` into `dir`.
    pub fn save(&self, dir: &Path) -> Result<(PathBuf, PathBuf)> {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).ok();
        let secret = SecretKeyFile {
            algorithm: ed25519(),
            key_id: self.key_id(),
            name: self.name.clone(),
            secret: B64.encode(self.signing.to_bytes()),
            created: self.created,
        };
        let key_path = dir.join(format!("{}.key", self.name));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)?;
        f.write_all(
            toml::to_string_pretty(&secret)
                .expect("secret serialises")
                .as_bytes(),
        )?;
        let pub_path = dir.join(format!("{}.pub", self.name));
        fs::write(&pub_path, self.public_key(vec![]).to_toml())?;
        Ok((key_path, pub_path))
    }

    pub fn load(path: &Path) -> Result<Self> {
        let origin = path.display().to_string();
        let meta = fs::metadata(path)?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(SecurityError::BadKey(
                origin,
                "secret key file must not be group/world accessible (chmod 600)".into(),
            ));
        }
        let s = fs::read_to_string(path)?;
        let f: SecretKeyFile =
            toml::from_str(&s).map_err(|e| SecurityError::BadKey(origin.clone(), e.to_string()))?;
        let raw = B64
            .decode(&f.secret)
            .map_err(|e| SecurityError::BadKey(origin.clone(), e.to_string()))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| SecurityError::BadKey(origin.clone(), "wrong secret length".into()))?;
        let kp = KeyPair {
            signing: SigningKey::from_bytes(&arr),
            name: f.name,
            created: f.created,
        };
        if kp.key_id() != f.key_id {
            return Err(SecurityError::BadKey(origin, "key id mismatch".into()));
        }
        Ok(kp)
    }

    pub fn sign_raw(&self, msg: &[u8]) -> String {
        B64.encode(self.signing.sign(msg).to_bytes())
    }

    /// Produce a package `SignatureBlock` (message already includes the package context).
    pub fn sign_package_message(&self, msg: &[u8]) -> SignatureBlock {
        SignatureBlock {
            algorithm: ed25519(),
            key_id: self.key_id(),
            signature: self.sign_raw(msg),
            signed_at: now(),
        }
    }

    pub fn sign_detached(&self, context: &[u8], data: &[u8]) -> DetachedSig {
        let mut msg = context.to_vec();
        msg.extend_from_slice(data);
        DetachedSig {
            key_id: self.key_id(),
            signature: self.sign_raw(&msg),
            signed_at: now(),
        }
    }
}

fn verify_raw(pk: &PublicKey, msg: &[u8], sig_b64: &str) -> Result<()> {
    let vk = pk.verifying_key()?;
    let raw = B64
        .decode(sig_b64)
        .map_err(|e| SecurityError::Signature(e.to_string()))?;
    let arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| SecurityError::Signature("wrong signature length".into()))?;
    vk.verify(msg, &Signature::from_bytes(&arr))
        .map_err(|_| SecurityError::Signature("signature does not verify".into()))
}

// ---------------------------------------------------------------------------
// Trust store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    keys: BTreeMap<String, PublicKey>,
    pub sources: Vec<PathBuf>,
}

impl TrustStore {
    /// Load every `*.pub` / `*.toml` key in the given directories. A key marked
    /// revoked in any directory stays revoked.
    pub fn load(dirs: &[PathBuf]) -> Result<(Self, Vec<String>)> {
        let mut store = TrustStore::default();
        let mut warnings = Vec::new();
        for dir in dirs {
            let Ok(rd) = fs::read_dir(dir) else { continue };
            store.sources.push(dir.clone());
            let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
            entries.sort();
            for p in entries {
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                if ext != "pub" && ext != "toml" {
                    continue;
                }
                match fs::read_to_string(&p)
                    .map_err(SecurityError::from)
                    .and_then(|s| PublicKey::from_toml(&s, &p.display().to_string()))
                {
                    Ok(k) => store.add(k),
                    Err(e) => warnings.push(format!("ignoring key {}: {e}", p.display())),
                }
            }
        }
        Ok((store, warnings))
    }

    pub fn add(&mut self, key: PublicKey) {
        match self.keys.get_mut(&key.key_id) {
            Some(existing) => {
                // Several files may grant scopes to the same key: union the
                // scopes, keep the earliest expiry, and let revocation win.
                existing.revoked |= key.revoked;
                for s in key.scopes {
                    if !existing.scopes.contains(&s) {
                        existing.scopes.push(s);
                    }
                }
                existing.expires = match (existing.expires, key.expires) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
            }
            None => {
                self.keys.insert(key.key_id.clone(), key);
            }
        }
    }

    pub fn get(&self, key_id: &str) -> Option<&PublicKey> {
        self.keys.get(key_id)
    }

    pub fn keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.keys.values()
    }

    /// Check a key is usable for `scope` right now.
    pub fn check(&self, key_id: &str, scope: &str) -> Result<&PublicKey> {
        let k = self.keys.get(key_id).ok_or_else(|| {
            SecurityError::Untrusted(key_id.into(), "key is not in the trust store".into())
        })?;
        if k.revoked {
            return Err(SecurityError::Untrusted(
                key_id.into(),
                "key has been revoked".into(),
            ));
        }
        if let Some(exp) = k.expires {
            if exp <= now() {
                return Err(SecurityError::Untrusted(
                    key_id.into(),
                    "key has expired".into(),
                ));
            }
        }
        if !k.allows_scope(scope) {
            return Err(SecurityError::Untrusted(
                key_id.into(),
                format!("key is not allowed to sign {scope}"),
            ));
        }
        Ok(k)
    }

    pub fn verify(
        &self,
        key_id: &str,
        scope: &str,
        msg: &[u8],
        sig_b64: &str,
    ) -> Result<&PublicKey> {
        let k = self.check(key_id, scope)?;
        verify_raw(k, msg, sig_b64)?;
        Ok(k)
    }
}

// ---------------------------------------------------------------------------
// Package verification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureStatus {
    Valid { key_id: String, signer: String },
    Unsigned,
    Untrusted { key_id: String, reason: String },
    Invalid { reason: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageVerification {
    pub package: String,
    pub version: String,
    pub checksums_ok: bool,
    pub signature: SignatureStatus,
}

impl PackageVerification {
    pub fn trusted(&self) -> bool {
        self.checksums_ok && matches!(self.signature, SignatureStatus::Valid { .. })
    }
}

/// Verify a package's member checksums and its signature against the trust store.
/// Returns `Err` only for integrity failures; signature problems are reported
/// in the result so callers can apply policy.
pub fn verify_package(pkg: &PackageFile, trust: &TrustStore) -> Result<PackageVerification> {
    pkg.verify_checksums()
        .map_err(|e| SecurityError::Integrity(e.to_string()))?;
    let name = pkg.manifest.package.name.clone();
    let signature = match pkg
        .signature()
        .map_err(|e| SecurityError::Integrity(e.to_string()))?
    {
        None => SignatureStatus::Unsigned,
        Some(block) if block.algorithm != "ed25519" => SignatureStatus::Invalid {
            reason: format!("unsupported algorithm {}", block.algorithm),
        },
        Some(block) => {
            let mut msg = PACKAGE_SIGNING_CONTEXT.to_vec();
            msg.extend_from_slice(pkg.checksums_bytes());
            match trust.verify(
                &block.key_id,
                &format!("package:{name}"),
                &msg,
                &block.signature,
            ) {
                Ok(k) => SignatureStatus::Valid {
                    key_id: k.key_id.clone(),
                    signer: k.name.clone(),
                },
                Err(SecurityError::Untrusted(id, reason)) => {
                    SignatureStatus::Untrusted { key_id: id, reason }
                }
                Err(e) => SignatureStatus::Invalid {
                    reason: e.to_string(),
                },
            }
        }
    };
    Ok(PackageVerification {
        package: name,
        version: pkg.manifest.package.version.to_string(),
        checksums_ok: true,
        signature,
    })
}

/// Local signature policy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SignaturePolicy {
    /// Require a trusted signature for every package.
    pub require_signatures: bool,
    /// Explicit user override (`--allow-untrusted`) for local files only.
    pub allow_untrusted_local: bool,
}

/// Apply policy: the manifest may tighten (`signature_required = true`) but never loosen.
pub fn enforce(
    v: &PackageVerification,
    policy: &SignaturePolicy,
    manifest_requires: bool,
    is_local_file: bool,
) -> Result<()> {
    match &v.signature {
        SignatureStatus::Valid { .. } => Ok(()),
        SignatureStatus::Invalid { reason } => {
            Err(SecurityError::Signature(format!("{}: {reason}", v.package)))
        }
        other => {
            let required = policy.require_signatures || manifest_requires;
            if !required || (is_local_file && policy.allow_untrusted_local) {
                return Ok(());
            }
            let why = match other {
                SignatureStatus::Unsigned => "package is not signed".to_string(),
                SignatureStatus::Untrusted { key_id, reason } => {
                    format!("signed by {key_id}: {reason}")
                }
                _ => unreachable!(),
            };
            Err(SecurityError::Signature(format!("{}: {why}", v.package)))
        }
    }
}

// ---------------------------------------------------------------------------
// Detached multi-signatures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetachedSig {
    pub key_id: String,
    pub signature: String,
    pub signed_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignatureFile {
    pub signatures: Vec<DetachedSig>,
}

/// Verify that at least `threshold` distinct trusted keys (optionally restricted
/// to `allowed`) signed `context || data` for `scope`.
pub fn verify_threshold(
    trust: &TrustStore,
    scope: &str,
    context: &[u8],
    data: &[u8],
    sigs: &SignatureFile,
    threshold: usize,
    allowed: &[String],
) -> Result<Vec<String>> {
    let mut msg = context.to_vec();
    msg.extend_from_slice(data);
    let mut valid: Vec<String> = Vec::new();
    let mut problems = Vec::new();
    for s in &sigs.signatures {
        if valid.contains(&s.key_id) {
            continue;
        }
        if !allowed.is_empty() && !allowed.contains(&s.key_id) {
            problems.push(format!("{} not pinned for this repository", s.key_id));
            continue;
        }
        match trust.verify(&s.key_id, scope, &msg, &s.signature) {
            Ok(_) => valid.push(s.key_id.clone()),
            Err(e) => problems.push(e.to_string()),
        }
    }
    let need = threshold.max(1);
    if valid.len() < need {
        return Err(SecurityError::Threshold {
            got: valid.len(),
            need,
            detail: if problems.is_empty() {
                "no signatures".into()
            } else {
                problems.join("; ")
            },
        });
    }
    Ok(valid)
}

// ---------------------------------------------------------------------------
// Tamper-evident audit log
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub time: i64,
    pub event: String,
    pub detail: serde_json::Value,
    pub prev: String,
    pub hash: String,
}

fn record_hash(seq: u64, time: i64, event: &str, detail: &serde_json::Value, prev: &str) -> String {
    let body = serde_json::json!({"seq": seq, "time": time, "event": event, "detail": detail, "prev": prev});
    yanta_format::sha256_hex(body.to_string().as_bytes())
}

/// Append-only JSON-lines log where each record commits to the previous one.
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        AuditLog { path: path.into() }
    }

    fn last(&self) -> Result<(u64, String)> {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return Ok((0, "0".repeat(64)));
        };
        match text.lines().rev().find(|l| !l.trim().is_empty()) {
            None => Ok((0, "0".repeat(64))),
            Some(l) => {
                let r: AuditRecord = serde_json::from_str(l)
                    .map_err(|e| SecurityError::AuditChain(0, e.to_string()))?;
                Ok((r.seq, r.hash))
            }
        }
    }

    pub fn append(&self, event: &str, detail: serde_json::Value) -> Result<AuditRecord> {
        if let Some(p) = self.path.parent() {
            fs::create_dir_all(p)?;
        }
        let (seq, prev) = self.last()?;
        let seq = seq + 1;
        let time = now();
        let hash = record_hash(seq, time, event, &detail, &prev);
        let rec = AuditRecord {
            seq,
            time,
            event: event.to_string(),
            detail,
            prev,
            hash,
        };
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .open(&self.path)?;
        writeln!(
            f,
            "{}",
            serde_json::to_string(&rec).expect("audit record serialises")
        )?;
        f.sync_data()?;
        Ok(rec)
    }

    /// Verify the whole chain; returns the number of records.
    pub fn verify(&self) -> Result<usize> {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return Ok(0);
        };
        let mut prev = "0".repeat(64);
        let mut n = 0;
        for (i, line) in text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
        {
            let r: AuditRecord = serde_json::from_str(line)
                .map_err(|e| SecurityError::AuditChain(i + 1, e.to_string()))?;
            if r.prev != prev {
                return Err(SecurityError::AuditChain(
                    i + 1,
                    "previous-hash link broken".into(),
                ));
            }
            if record_hash(r.seq, r.time, &r.event, &r.detail, &r.prev) != r.hash {
                return Err(SecurityError::AuditChain(
                    i + 1,
                    "record hash mismatch".into(),
                ));
            }
            prev = r.hash;
            n += 1;
        }
        Ok(n)
    }

    pub fn records(&self) -> Result<Vec<AuditRecord>> {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return Ok(vec![]);
        };
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .enumerate()
            .map(|(i, l)| {
                serde_json::from_str(l).map_err(|e| SecurityError::AuditChain(i + 1, e.to_string()))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_roundtrip_and_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let kp = KeyPair::generate("alice").unwrap();
        let (k, p) = kp.save(tmp.path()).unwrap();
        let back = KeyPair::load(&k).unwrap();
        assert_eq!(back.key_id(), kp.key_id());
        let pk = PublicKey::from_toml(&fs::read_to_string(p).unwrap(), "x").unwrap();
        assert_eq!(pk.key_id, kp.key_id());
        fs::set_permissions(&k, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(KeyPair::load(&k).is_err());
    }

    #[test]
    fn trust_scopes_revocation_expiry() {
        let kp = KeyPair::generate("pub").unwrap();
        let mut ts = TrustStore::default();
        ts.add(kp.public_key(vec!["package:acme-*".into()]));
        let sig = kp.sign_raw(b"m");
        assert!(ts
            .verify(&kp.key_id(), "package:acme-tool", b"m", &sig)
            .is_ok());
        assert!(ts
            .verify(&kp.key_id(), "package:other", b"m", &sig)
            .is_err());
        assert!(ts
            .verify(&kp.key_id(), "package:acme-tool", b"tampered", &sig)
            .is_err());
        let mut revoked = kp.public_key(vec!["*".into()]);
        revoked.revoked = true;
        ts.add(revoked);
        // re-adding without revocation must not un-revoke
        ts.add(kp.public_key(vec!["*".into()]));
        assert!(ts.check(&kp.key_id(), "package:acme-tool").is_err());

        let kp2 = KeyPair::generate("old").unwrap();
        let mut expired = kp2.public_key(vec![]);
        expired.expires = Some(1);
        ts.add(expired);
        assert!(ts.check(&kp2.key_id(), "repo:x").is_err());
    }

    #[test]
    fn threshold() {
        let a = KeyPair::generate("a").unwrap();
        let b = KeyPair::generate("b").unwrap();
        let c = KeyPair::generate("c").unwrap();
        let mut ts = TrustStore::default();
        ts.add(a.public_key(vec!["repo:*".into()]));
        ts.add(b.public_key(vec!["repo:main".into()]));
        let data = b"index";
        let sigs = SignatureFile {
            signatures: vec![
                a.sign_detached(REPO_INDEX_CONTEXT, data),
                a.sign_detached(REPO_INDEX_CONTEXT, data),
                c.sign_detached(REPO_INDEX_CONTEXT, data),
            ],
        };
        assert!(
            verify_threshold(&ts, "repo:main", REPO_INDEX_CONTEXT, data, &sigs, 1, &[]).is_ok()
        );
        // duplicate signatures from the same key do not count twice
        assert!(
            verify_threshold(&ts, "repo:main", REPO_INDEX_CONTEXT, data, &sigs, 2, &[]).is_err()
        );
        let mut sigs2 = sigs.clone();
        sigs2
            .signatures
            .push(b.sign_detached(REPO_INDEX_CONTEXT, data));
        assert_eq!(
            verify_threshold(&ts, "repo:main", REPO_INDEX_CONTEXT, data, &sigs2, 2, &[])
                .unwrap()
                .len(),
            2
        );
        // pinning
        assert!(verify_threshold(
            &ts,
            "repo:main",
            REPO_INDEX_CONTEXT,
            data,
            &sigs2,
            1,
            &[c.key_id()]
        )
        .is_err());
        // context separation: a package signature cannot be replayed as an index signature
        let pkg_sig = a.sign_detached(PACKAGE_SIGNING_CONTEXT, data);
        let bad = SignatureFile {
            signatures: vec![pkg_sig],
        };
        assert!(
            verify_threshold(&ts, "repo:main", REPO_INDEX_CONTEXT, data, &bad, 1, &[]).is_err()
        );
    }

    #[test]
    fn audit_chain_detects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let log = AuditLog::new(tmp.path().join("audit.log"));
        log.append("install", serde_json::json!({"pkg": "a"}))
            .unwrap();
        log.append("remove", serde_json::json!({"pkg": "b"}))
            .unwrap();
        assert_eq!(log.verify().unwrap(), 2);
        let text = fs::read_to_string(tmp.path().join("audit.log"))
            .unwrap()
            .replace("\"a\"", "\"z\"");
        fs::write(tmp.path().join("audit.log"), text).unwrap();
        assert!(log.verify().is_err());
    }
}
