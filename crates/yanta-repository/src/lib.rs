//! Repository configuration, signed indexes and synchronisation.
//!
//! A repository is a directory (served over HTTP(S) or `file://`):
//!
//! ```text
//! <base>/index.json        RepoIndex (canonical JSON)
//! <base>/index.json.sig    SignatureFile (one or more Ed25519 signatures)
//! <base>/packages/*.yanpkg
//! ```
//!
//! Client-side protections (inspired by The Update Framework):
//! * threshold signatures by pinned/trusted keys scoped to `repo:<name>`
//! * index name must match the configured repository (mix-and-match)
//! * `expires` enforced (freeze attacks)
//! * monotonically increasing `version`; same version with different content
//!   is rejected (rollback / equivocation)
//! * package hashes and sizes pinned by the signed index

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use yanta_audit::Advisory;
use yanta_db::{Db, RepoState};
use yanta_fetch::Fetcher;
use yanta_format::{sha256_file, sha256_hex, Constraint, DepSpec, PackageFile, Version};
use yanta_security::{
    verify_threshold, KeyPair, PublicKey, SignatureFile, TrustStore, REPO_INDEX_CONTEXT,
    REPO_KEYS_CONTEXT,
};

pub const INDEX_FORMAT: u32 = 1;
pub const MAX_INDEX_BYTES: u64 = 128 << 20;

#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid repository configuration {0}: {1}")]
    Config(String, String),
    #[error("repository {0}: {1}")]
    Metadata(String, String),
    #[error("repository {0} security check failed: {1}")]
    Security(String, String),
    #[error(transparent)]
    Fetch(#[from] yanta_fetch::FetchError),
    #[error(transparent)]
    Db(#[from] yanta_db::DbError),
    #[error(transparent)]
    Format(#[from] yanta_format::FormatError),
}

pub type Result<T> = std::result::Result<T, RepoError>;

fn now() -> i64 {
    yanta_security::now()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RepoConfig {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Pinned key ids. Empty means any trusted key with scope `repo:<name>`.
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default = "one")]
    pub threshold: usize,
    /// Names this repository is authoritative for (`acme-*`). Other repositories
    /// may not provide matching packages.
    #[serde(default)]
    pub namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Accept expired metadata (unsafe; for air-gapped mirrors only).
    #[serde(default)]
    pub allow_expired: bool,
    /// Environment variable holding a bearer token for private repositories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
}

fn default_priority() -> i32 {
    50
}
fn yes() -> bool {
    true
}
fn one() -> usize {
    1
}

pub fn validate_repo_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

impl RepoConfig {
    pub fn new(name: &str, url: &str) -> Self {
        RepoConfig {
            name: name.into(),
            url: url.trim_end_matches('/').into(),
            mirrors: vec![],
            priority: default_priority(),
            enabled: true,
            keys: vec![],
            threshold: 1,
            namespaces: vec![],
            channel: None,
            allow_expired: false,
            token_env: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !validate_repo_name(&self.name) {
            return Err(RepoError::Config(
                self.name.clone(),
                "name must be alphanumeric with - or _".into(),
            ));
        }
        for u in std::iter::once(&self.url).chain(self.mirrors.iter()) {
            let ok = u.starts_with("https://")
                || u.starts_with("http://")
                || u.starts_with("file://")
                || u.starts_with('/');
            if !ok {
                return Err(RepoError::Config(
                    self.name.clone(),
                    format!("unsupported URL {u}"),
                ));
            }
        }
        if self.threshold == 0 {
            return Err(RepoError::Config(
                self.name.clone(),
                "threshold must be at least 1".into(),
            ));
        }
        Ok(())
    }

    pub fn base_urls(&self) -> Vec<String> {
        std::iter::once(self.url.clone())
            .chain(self.mirrors.iter().cloned())
            .map(|u| u.trim_end_matches('/').to_string())
            .collect()
    }

    pub fn is_insecure_transport(&self) -> bool {
        self.base_urls().iter().any(|u| u.starts_with("http://"))
    }

    pub fn load_dir(dir: &Path) -> (Vec<RepoConfig>, Vec<String>) {
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let Ok(rd) = fs::read_dir(dir) else {
            return (out, warnings);
        };
        let mut paths: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().map(|e| e == "toml").unwrap_or(false))
            .collect();
        paths.sort();
        for p in paths {
            match fs::read_to_string(&p)
                .map_err(|e| e.to_string())
                .and_then(|s| toml::from_str::<RepoConfig>(&s).map_err(|e| e.to_string()))
            {
                Ok(c) => match c.validate() {
                    Ok(()) => out.push(c),
                    Err(e) => warnings.push(e.to_string()),
                },
                Err(e) => warnings.push(format!("{}: {e}", p.display())),
            }
        }
        (out, warnings)
    }

    pub fn save(&self, dir: &Path) -> Result<PathBuf> {
        self.validate()?;
        fs::create_dir_all(dir)?;
        let p = dir.join(format!("{}.toml", self.name));
        fs::write(
            &p,
            toml::to_string_pretty(self)
                .map_err(|e| RepoError::Config(self.name.clone(), e.to_string()))?,
        )?;
        Ok(p)
    }

    /// Does this repository claim `name` through a namespace?
    pub fn claims(&self, name: &str) -> bool {
        self.namespaces
            .iter()
            .any(|ns| yanta_security::scope_matches(ns, name))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IndexEntry {
    pub name: String,
    pub version: Version,
    pub arch: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default)]
    pub installed_size: u64,
    #[serde(default)]
    pub depends: BTreeMap<String, DepSpec>,
    #[serde(default)]
    pub optional_depends: BTreeMap<String, DepSpec>,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub conflicts: BTreeMap<String, Constraint>,
    #[serde(default)]
    pub replaces: BTreeMap<String, Constraint>,
    #[serde(default)]
    pub system_depends: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default)]
    pub published: i64,
    #[serde(default)]
    pub compatibility: yanta_format::manifest::Compatibility,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoIndex {
    pub format: u32,
    pub name: String,
    pub version: u64,
    pub generated: i64,
    pub expires: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    pub packages: Vec<IndexEntry>,
    #[serde(default)]
    pub advisories: Vec<Advisory>,
}

impl RepoIndex {
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).expect("index serialises")
    }

    pub fn parse(bytes: &[u8]) -> std::result::Result<Self, String> {
        let idx: RepoIndex = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if idx.format != INDEX_FORMAT {
            return Err(format!("unsupported index format {}", idx.format));
        }
        for p in &idx.packages {
            validate_filename(&p.filename)?;
            yanta_format::manifest::validate_name(&p.name).map_err(|e| e.to_string())?;
            if p.sha256.len() != 64 || !p.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("bad sha256 for {}", p.name));
            }
        }
        Ok(idx)
    }
}

fn validate_filename(f: &str) -> std::result::Result<(), String> {
    if f.is_empty()
        || f.contains('/')
        || f.contains('\\')
        || f.starts_with('.')
        || !f.ends_with(".yanpkg")
    {
        return Err(format!("invalid package filename {f:?}"));
    }
    Ok(())
}

/// Create an index entry from a verified package file.
pub fn entry_from_package(path: &Path, pkg: &PackageFile) -> Result<IndexEntry> {
    pkg.verify_checksums()?;
    let (sha256, size) = sha256_file(path)?;
    let m = &pkg.manifest;
    let filename = format!(
        "{}-{}-{}.yanpkg",
        m.package.name,
        m.package.version.as_str().replace(':', "_"),
        m.package.architecture
    );
    Ok(IndexEntry {
        name: m.package.name.clone(),
        version: m.package.version.clone(),
        arch: m.package.architecture.clone(),
        description: m.package.description.clone(),
        license: m.package.license.clone(),
        filename,
        sha256,
        size,
        installed_size: m.package.installed_size.unwrap_or(0),
        depends: m.dependencies.clone(),
        optional_depends: m.optional_dependencies.clone(),
        provides: m.relations.provides.clone(),
        conflicts: m.relations.conflicts.clone(),
        replaces: m.relations.replaces.clone(),
        system_depends: m.system_dependencies.clone(),
        signer: pkg.signature().ok().flatten().map(|s| s.key_id),
        deprecated: None,
        homepage: m.package.homepage.clone(),
        published: now(),
        compatibility: m.compatibility.clone(),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexBuildReport {
    pub index: PathBuf,
    pub version: u64,
    pub packages: usize,
    pub expires: i64,
    pub signed_by: Vec<String>,
    pub warnings: Vec<String>,
}

/// Build (or rebuild) `index.json` for a repository directory.
/// Packages found in `<dir>/` or `<dir>/packages/` are moved to `<dir>/packages/<canonical name>`.
pub fn build_index(
    dir: &Path,
    name: &str,
    ttl_days: i64,
    signers: &[&KeyPair],
    trust: Option<&TrustStore>,
    extra_advisories: Vec<Advisory>,
) -> Result<IndexBuildReport> {
    if !validate_repo_name(name) {
        return Err(RepoError::Config(
            name.into(),
            "invalid repository name".into(),
        ));
    }
    let pkg_dir = dir.join("packages");
    fs::create_dir_all(&pkg_dir)?;
    let mut files = Vec::new();
    for d in [dir.to_path_buf(), pkg_dir.clone()] {
        for e in fs::read_dir(&d)?.flatten() {
            let p = e.path();
            if p.is_file() && p.extension().map(|x| x == "yanpkg").unwrap_or(false) {
                files.push(p);
            }
        }
    }
    files.sort();
    let previous = fs::read(dir.join("index.json"))
        .ok()
        .and_then(|b| RepoIndex::parse(&b).ok());
    let mut entries: Vec<IndexEntry> = Vec::new();
    let mut warnings = Vec::new();
    for f in files {
        let pkg = match PackageFile::open(&f) {
            Ok(p) => p,
            Err(e) => {
                warnings.push(format!("skipping {}: {e}", f.display()));
                continue;
            }
        };
        if let Some(trust) = trust {
            match yanta_security::verify_package(&pkg, trust) {
                Ok(v) if v.trusted() => {}
                Ok(v) => {
                    warnings.push(format!(
                        "skipping {}: signature {:?}",
                        f.display(),
                        v.signature
                    ));
                    continue;
                }
                Err(e) => {
                    warnings.push(format!("skipping {}: {e}", f.display()));
                    continue;
                }
            }
        }
        let mut entry = entry_from_package(&f, &pkg)?;
        let canonical = pkg_dir.join(&entry.filename);
        if f != canonical {
            if canonical.exists() && sha256_file(&canonical)?.0 != entry.sha256 {
                warnings.push(format!(
                    "{} conflicts with existing {}; keeping existing",
                    f.display(),
                    entry.filename
                ));
                continue;
            }
            fs::rename(&f, &canonical)?;
        }
        if let Some(prev) = previous.as_ref().and_then(|p| {
            p.packages
                .iter()
                .find(|e| e.filename == entry.filename && e.sha256 == entry.sha256)
        }) {
            entry.published = prev.published;
            entry.deprecated = prev.deprecated.clone();
        }
        if entries.iter().any(|e| e.filename == entry.filename) {
            continue;
        }
        entries.push(entry);
    }
    entries.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.arch.cmp(&b.arch))
    });
    let mut advisories = previous
        .as_ref()
        .map(|p| p.advisories.clone())
        .unwrap_or_default();
    let (dir_adv, w) = yanta_audit::load_dir(&dir.join("advisories"));
    warnings.extend(w);
    for a in dir_adv.into_iter().chain(extra_advisories) {
        if !advisories
            .iter()
            .any(|x| x.id == a.id && x.package == a.package && x.affected == a.affected)
        {
            advisories.push(a);
        }
    }
    let generated = now();
    let version = previous.as_ref().map(|p| p.version + 1).unwrap_or(1).max(1);
    let index = RepoIndex {
        format: INDEX_FORMAT,
        name: name.to_string(),
        version,
        generated,
        expires: generated + ttl_days.max(1) * 86_400,
        channel: None,
        packages: entries,
        advisories,
    };
    write_signed_index(dir, &index, signers)?;
    Ok(IndexBuildReport {
        index: dir.join("index.json"),
        version,
        packages: index.packages.len(),
        expires: index.expires,
        signed_by: signers.iter().map(|k| k.key_id()).collect(),
        warnings,
    })
}

/// Atomically write `index.json` and a fresh `index.json.sig`.
pub fn write_signed_index(dir: &Path, index: &RepoIndex, signers: &[&KeyPair]) -> Result<()> {
    let bytes = index.to_bytes();
    let sigs = SignatureFile {
        signatures: signers
            .iter()
            .map(|k| k.sign_detached(REPO_INDEX_CONTEXT, &bytes))
            .collect(),
    };
    atomic_write(
        &dir.join("index.json.sig"),
        &serde_json::to_vec_pretty(&sigs).expect("sig serialises"),
    )?;
    atomic_write(&dir.join("index.json"), &bytes)?;
    Ok(())
}

/// Add a co-signature to an existing index (threshold signing).
pub fn cosign_index(dir: &Path, key: &KeyPair) -> Result<usize> {
    let bytes = fs::read(dir.join("index.json"))?;
    let mut sigs: SignatureFile = fs::read(dir.join("index.json.sig"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    sigs.signatures.retain(|s| s.key_id != key.key_id());
    sigs.signatures
        .push(key.sign_detached(REPO_INDEX_CONTEXT, &bytes));
    atomic_write(
        &dir.join("index.json.sig"),
        &serde_json::to_vec_pretty(&sigs).expect("sig serialises"),
    )?;
    Ok(sigs.signatures.len())
}

/// Publisher keys delegated by a repository (`keys.json`, signed like the index).
/// Delegated keys may only carry `package:<pattern>` scopes.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DelegatedKeys {
    pub version: u64,
    pub keys: Vec<PublicKey>,
}

impl DelegatedKeys {
    pub fn sanitise(mut self) -> Self {
        for k in &mut self.keys {
            k.scopes.retain(|s| s.starts_with("package:"));
        }
        self.keys.retain(|k| !k.scopes.is_empty());
        self
    }
}

/// Write `keys.json` + `keys.json.sig` into a repository directory.
pub fn write_delegations(dir: &Path, keys: &DelegatedKeys, signers: &[&KeyPair]) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(keys).expect("keys serialise");
    let sigs = SignatureFile {
        signatures: signers
            .iter()
            .map(|k| k.sign_detached(REPO_KEYS_CONTEXT, &bytes))
            .collect(),
    };
    atomic_write(
        &dir.join("keys.json.sig"),
        &serde_json::to_vec_pretty(&sigs).expect("sig"),
    )?;
    atomic_write(&dir.join("keys.json"), &bytes)?;
    Ok(())
}

pub fn verify_delegations(
    cfg: &RepoConfig,
    trust: &TrustStore,
    bytes: &[u8],
    sig: &[u8],
) -> Result<DelegatedKeys> {
    let sigs: SignatureFile = serde_json::from_slice(sig)
        .map_err(|e| RepoError::Security(cfg.name.clone(), format!("keys.json.sig: {e}")))?;
    verify_threshold(
        trust,
        &format!("repo:{}", cfg.name),
        REPO_KEYS_CONTEXT,
        bytes,
        &sigs,
        cfg.threshold,
        &cfg.keys,
    )
    .map_err(|e| RepoError::Security(cfg.name.clone(), format!("keys.json: {e}")))?;
    let d: DelegatedKeys = serde_json::from_slice(bytes)
        .map_err(|e| RepoError::Metadata(cfg.name.clone(), format!("keys.json: {e}")))?;
    for k in &d.keys {
        k.verifying_key()
            .map_err(|e| RepoError::Metadata(cfg.name.clone(), e.to_string()))?;
    }
    Ok(d.sanitise())
}

/// Delegated publisher keys from a synced repository (re-verified).
pub fn load_delegations(
    cfg: &RepoConfig,
    trust: &TrustStore,
    local_dir: &Path,
) -> Result<Option<DelegatedKeys>> {
    let dir = local_dir.join(&cfg.name);
    match (
        fs::read(dir.join("keys.json")),
        fs::read(dir.join("keys.json.sig")),
    ) {
        (Ok(b), Ok(s)) => Ok(Some(verify_delegations(cfg, trust, &b, &s)?)),
        _ => Ok(None),
    }
}

pub fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    std::io::Write::write_all(&mut tmp, data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Verify index bytes + signatures against config and trust.
pub fn verify_index(
    cfg: &RepoConfig,
    trust: &TrustStore,
    bytes: &[u8],
    sig_bytes: &[u8],
) -> Result<(RepoIndex, Vec<String>)> {
    let sigs: SignatureFile = serde_json::from_slice(sig_bytes).map_err(|e| {
        RepoError::Security(cfg.name.clone(), format!("unreadable signature file: {e}"))
    })?;
    let signers = verify_threshold(
        trust,
        &format!("repo:{}", cfg.name),
        REPO_INDEX_CONTEXT,
        bytes,
        &sigs,
        cfg.threshold,
        &cfg.keys,
    )
    .map_err(|e| RepoError::Security(cfg.name.clone(), e.to_string()))?;
    let idx = RepoIndex::parse(bytes).map_err(|e| RepoError::Metadata(cfg.name.clone(), e))?;
    if idx.name != cfg.name {
        return Err(RepoError::Security(
            cfg.name.clone(),
            format!("index is for repository {:?}", idx.name),
        ));
    }
    Ok((idx, signers))
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub name: String,
    pub version: u64,
    pub packages: usize,
    pub signed_by: Vec<String>,
    pub source: String,
    pub unchanged: bool,
    pub expires: i64,
    pub delegated_keys: usize,
}

/// Download, verify and store a repository's index.
pub fn sync(
    cfg: &RepoConfig,
    fetcher: &Fetcher,
    trust: &TrustStore,
    db: &Db,
    local_dir: &Path,
) -> Result<SyncReport> {
    cfg.validate()?;
    let urls: Vec<String> = cfg
        .base_urls()
        .iter()
        .map(|b| format!("{b}/index.json"))
        .collect();
    let (bytes, used) = fetcher.fetch_bytes(&urls, MAX_INDEX_BYTES)?;
    let base = used.trim_end_matches("/index.json").to_string();
    let mut sig_urls = vec![format!("{base}/index.json.sig")];
    for b in cfg.base_urls() {
        let u = format!("{b}/index.json.sig");
        if !sig_urls.contains(&u) {
            sig_urls.push(u);
        }
    }
    let (sig_bytes, _) = fetcher.fetch_bytes(&sig_urls, 1 << 20)?;
    let (idx, signers) = verify_index(cfg, trust, &bytes, &sig_bytes)?;
    if idx.expires <= now() && !cfg.allow_expired {
        return Err(RepoError::Security(cfg.name.clone(), "repository metadata has expired (possible freeze attack); ask the maintainer to re-sign".into()));
    }
    let hash = sha256_hex(&bytes);
    let unchanged = match db.repo_state(&cfg.name)? {
        Some(prev) if idx.version < prev.index_version => {
            return Err(RepoError::Security(
                cfg.name.clone(),
                format!(
                    "index version went backwards ({} < {}): possible rollback attack",
                    idx.version, prev.index_version
                ),
            ))
        }
        Some(prev) if idx.version == prev.index_version && hash != prev.sha256 => {
            return Err(RepoError::Security(
                cfg.name.clone(),
                format!(
                    "index version {} has different content than before",
                    idx.version
                ),
            ))
        }
        Some(prev) => prev.sha256 == hash,
        None => false,
    };
    let dir = local_dir.join(&cfg.name);
    // optional publisher delegations
    let mut delegated = 0;
    if let Ok((kb, _)) = fetcher.fetch_bytes(&[format!("{base}/keys.json")], 4 << 20) {
        let (ks, _) = fetcher.fetch_bytes(&[format!("{base}/keys.json.sig")], 1 << 20)?;
        let d = verify_delegations(cfg, trust, &kb, &ks)?;
        if let Some(prev) = load_delegations(cfg, trust, local_dir).ok().flatten() {
            if d.version < prev.version {
                return Err(RepoError::Security(
                    cfg.name.clone(),
                    "keys.json version went backwards".into(),
                ));
            }
        }
        delegated = d.keys.len();
        atomic_write(&dir.join("keys.json.sig"), &ks)?;
        atomic_write(&dir.join("keys.json"), &kb)?;
    }
    atomic_write(&dir.join("index.json.sig"), &sig_bytes)?;
    atomic_write(&dir.join("index.json"), &bytes)?;
    atomic_write(&dir.join("source"), base.as_bytes())?;
    db.set_repo_state(&RepoState {
        name: cfg.name.clone(),
        index_version: idx.version,
        generated: idx.generated,
        expires: idx.expires,
        synced: now(),
        sha256: hash,
    })?;
    Ok(SyncReport {
        name: cfg.name.clone(),
        version: idx.version,
        packages: idx.packages.len(),
        signed_by: signers,
        source: base,
        unchanged,
        expires: idx.expires,
        delegated_keys: delegated,
    })
}

/// A locally cached, re-verified repository index.
#[derive(Debug, Clone)]
pub struct LoadedRepo {
    pub config: RepoConfig,
    pub index: RepoIndex,
    pub expired: bool,
}

pub fn load_local(
    cfg: &RepoConfig,
    trust: &TrustStore,
    local_dir: &Path,
) -> Result<Option<LoadedRepo>> {
    let dir = local_dir.join(&cfg.name);
    let Ok(bytes) = fs::read(dir.join("index.json")) else {
        return Ok(None);
    };
    let sig = fs::read(dir.join("index.json.sig"))?;
    let (index, _) = verify_index(cfg, trust, &bytes, &sig)?;
    let expired = index.expires <= now() && !cfg.allow_expired;
    Ok(Some(LoadedRepo {
        config: cfg.clone(),
        index,
        expired,
    }))
}

/// Package download URLs (primary + mirrors).
pub fn package_urls(cfg: &RepoConfig, entry: &IndexEntry) -> Vec<String> {
    cfg.base_urls()
        .iter()
        .map(|b| format!("{b}/packages/{}", entry.filename))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use yanta_format::{Manifest, PackageWriter};

    fn setup() -> (tempfile::TempDir, KeyPair, TrustStore, RepoConfig) {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let stage = tmp.path().join("stage");
        fs::create_dir_all(stage.join("bin")).unwrap();
        fs::write(stage.join("bin/x"), "x").unwrap();
        let m = Manifest::from_toml("[package]\nname = \"x\"\nversion = \"1.0\"\n").unwrap();
        PackageWriter::new(m, &stage)
            .write(&repo.join("x.yanpkg"), None)
            .unwrap();
        let key = KeyPair::generate("repo").unwrap();
        let mut trust = TrustStore::default();
        trust.add(key.public_key(vec!["repo:main".into()]));
        let cfg = RepoConfig::new("main", &format!("file://{}", repo.display()));
        (tmp, key, trust, cfg)
    }

    #[test]
    fn build_sync_and_rollback_protection() {
        let (tmp, key, trust, cfg) = setup();
        let repo = tmp.path().join("repo");
        let r = build_index(&repo, "main", 7, &[&key], None, vec![]).unwrap();
        assert_eq!(r.packages, 1);
        assert!(repo.join("packages/x-1.0-any.yanpkg").exists());
        let db = Db::open_in_memory().unwrap();
        let fetcher = Fetcher::new(Default::default()).unwrap();
        let local = tmp.path().join("local");
        let s = sync(&cfg, &fetcher, &trust, &db, &local).unwrap();
        assert_eq!(s.version, 1);
        assert!(load_local(&cfg, &trust, &local).unwrap().is_some());

        // keep old index, publish newer
        let old_idx = fs::read(repo.join("index.json")).unwrap();
        let old_sig = fs::read(repo.join("index.json.sig")).unwrap();
        build_index(&repo, "main", 7, &[&key], None, vec![]).unwrap();
        assert_eq!(
            sync(&cfg, &fetcher, &trust, &db, &local).unwrap().version,
            2
        );
        // attacker replays the old (validly signed) index
        fs::write(repo.join("index.json"), &old_idx).unwrap();
        fs::write(repo.join("index.json.sig"), &old_sig).unwrap();
        let err = sync(&cfg, &fetcher, &trust, &db, &local)
            .unwrap_err()
            .to_string();
        assert!(err.contains("rollback"), "{err}");
    }

    #[test]
    fn rejects_tampered_wrong_name_and_expired() {
        let (tmp, key, trust, cfg) = setup();
        let repo = tmp.path().join("repo");
        build_index(&repo, "main", 7, &[&key], None, vec![]).unwrap();
        let db = Db::open_in_memory().unwrap();
        let fetcher = Fetcher::new(Default::default()).unwrap();
        let local = tmp.path().join("local");
        // tampered
        let mut idx = fs::read(repo.join("index.json")).unwrap();
        let pos = idx.windows(5).position(|w| w == b"\"x\",").unwrap_or(10);
        idx[pos + 1] = b'y';
        fs::write(repo.join("index.json"), &idx).unwrap();
        assert!(sync(&cfg, &fetcher, &trust, &db, &local)
            .unwrap_err()
            .to_string()
            .contains("security"));
        // signed with untrusted key
        let rogue = KeyPair::generate("rogue").unwrap();
        build_index(&repo, "main", 7, &[&rogue], None, vec![]).unwrap();
        assert!(sync(&cfg, &fetcher, &trust, &db, &local).is_err());
        // mix-and-match: valid index for another repo name
        let mut t2 = trust.clone();
        t2.add(key.public_key(vec!["repo:*".into()]));
        build_index(&repo, "other", 7, &[&key], None, vec![]).unwrap();
        assert!(sync(&cfg, &fetcher, &t2, &db, &local)
            .unwrap_err()
            .to_string()
            .contains("index is for repository"));
        // expired
        let bytes = fs::read(repo.join("index.json")).unwrap();
        let mut index = RepoIndex::parse(&bytes).unwrap();
        index.name = "main".into();
        index.expires = 10;
        write_signed_index(&repo, &index, &[&key]).unwrap();
        assert!(sync(&cfg, &fetcher, &trust, &db, &local)
            .unwrap_err()
            .to_string()
            .contains("expired"));
    }

    #[test]
    fn delegations_are_scoped_to_packages() {
        let (tmp, key, trust, cfg) = setup();
        let repo = tmp.path().join("repo");
        build_index(&repo, "main", 7, &[&key], None, vec![]).unwrap();
        let publisher = KeyPair::generate("acme").unwrap();
        let mut pk = publisher.public_key(vec![
            "package:acme-*".into(),
            "repo:main".into(),
            "*".into(),
        ]);
        pk.name = "acme".into();
        write_delegations(
            &repo,
            &DelegatedKeys {
                version: 1,
                keys: vec![pk],
            },
            &[&key],
        )
        .unwrap();
        let db = Db::open_in_memory().unwrap();
        let fetcher = Fetcher::new(Default::default()).unwrap();
        let local = tmp.path().join("local");
        assert_eq!(
            sync(&cfg, &fetcher, &trust, &db, &local)
                .unwrap()
                .delegated_keys,
            1
        );
        let d = load_delegations(&cfg, &trust, &local).unwrap().unwrap();
        assert_eq!(d.keys[0].scopes, vec!["package:acme-*".to_string()]);
        // forged delegation (signed by the publisher itself) is rejected
        write_delegations(
            &repo,
            &DelegatedKeys {
                version: 2,
                keys: vec![],
            },
            &[&publisher],
        )
        .unwrap();
        assert!(sync(&cfg, &fetcher, &trust, &db, &local).is_err());
    }

    #[test]
    fn threshold_cosign() {
        let (tmp, key, mut trust, mut cfg) = setup();
        let repo = tmp.path().join("repo");
        let second = KeyPair::generate("second").unwrap();
        trust.add(second.public_key(vec!["repo:main".into()]));
        cfg.threshold = 2;
        build_index(&repo, "main", 7, &[&key], None, vec![]).unwrap();
        let db = Db::open_in_memory().unwrap();
        let fetcher = Fetcher::new(Default::default()).unwrap();
        let local = tmp.path().join("local");
        assert!(sync(&cfg, &fetcher, &trust, &db, &local).is_err());
        assert_eq!(cosign_index(&repo, &second).unwrap(), 2);
        assert_eq!(
            sync(&cfg, &fetcher, &trust, &db, &local)
                .unwrap()
                .signed_by
                .len(),
            2
        );
    }
}
