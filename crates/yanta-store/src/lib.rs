//! Yanta Store: on-disk layout, immutable content-addressed package entries,
//! file-level deduplication, profile generations and garbage collection.
//!
//! ```text
//! <state>/store/<sha16>-<name>-<version>/   immutable package entry
//!          ├── root/        extracted payload (read-only)
//!          ├── meta/        yanta.toml, files.json, scripts/, sbom
//!          └── .complete
//! <state>/store/.objects/<sha256>-<mode>    dedup objects (hardlinked)
//! <state>/generations/<N>/                  symlink farm for generation N
//! <state>/profile -> generations/<N>        atomically switched
//! ```

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use yanta_format::{ExtractLimits, FileKind, FileRecord, HookKind, PackageFile};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("I/O error at {0}: {1}")]
    Io(String, io::Error),
    #[error(transparent)]
    Format(#[from] yanta_format::FormatError),
    #[error("file conflict: {path} is provided by both {a} and {b}")]
    ProfileConflict { path: String, a: String, b: String },
    #[error("corrupt store entry {0}: {1}")]
    Corrupt(String, String),
    #[error("encoding error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, StoreError>;

trait Ctx<T> {
    fn at(self, p: &Path) -> Result<T>;
}
impl<T> Ctx<T> for io::Result<T> {
    fn at(self, p: &Path) -> Result<T> {
        self.map_err(|e| StoreError::Io(p.display().to_string(), e))
    }
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    System,
    User,
    Custom,
}

/// Where Yanta keeps its state, configuration and cache.
#[derive(Debug, Clone, Serialize)]
pub struct Layout {
    pub scope: Scope,
    pub state: PathBuf,
    pub config: PathBuf,
    pub cache: PathBuf,
}

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

pub fn home_dir() -> PathBuf {
    env_path("HOME").unwrap_or_else(|| PathBuf::from("/root"))
}

impl Layout {
    pub fn system() -> Self {
        Layout {
            scope: Scope::System,
            state: PathBuf::from("/var/lib/yanta"),
            config: PathBuf::from("/etc/yanta"),
            cache: PathBuf::from("/var/lib/yanta/cache"),
        }
    }

    /// Rootless layout under XDG base directories.
    pub fn user() -> Self {
        let home = home_dir();
        Layout {
            scope: Scope::User,
            state: env_path("XDG_DATA_HOME")
                .unwrap_or_else(|| home.join(".local/share"))
                .join("yanta"),
            config: env_path("XDG_CONFIG_HOME")
                .unwrap_or_else(|| home.join(".config"))
                .join("yanta"),
            cache: env_path("XDG_CACHE_HOME")
                .unwrap_or_else(|| home.join(".cache"))
                .join("yanta"),
        }
    }

    /// Everything below `root` (tests, containers, project environments).
    pub fn rooted(root: &Path) -> Self {
        Layout {
            scope: Scope::Custom,
            state: root.join("var/lib/yanta"),
            config: root.join("etc/yanta"),
            cache: root.join("var/lib/yanta/cache"),
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.state.join("db/yanta.db")
    }
    pub fn store(&self) -> PathBuf {
        self.state.join("store")
    }
    pub fn generations(&self) -> PathBuf {
        self.state.join("generations")
    }
    pub fn profile(&self) -> PathBuf {
        self.state.join("profile")
    }
    pub fn transactions(&self) -> PathBuf {
        self.state.join("transactions")
    }
    pub fn snapshots(&self) -> PathBuf {
        self.state.join("snapshots")
    }
    pub fn repositories(&self) -> PathBuf {
        self.state.join("repositories")
    }
    pub fn locks(&self) -> PathBuf {
        self.state.join("locks")
    }
    pub fn keys(&self) -> PathBuf {
        self.state.join("keys")
    }
    pub fn audit_log(&self) -> PathBuf {
        self.state.join("audit.log")
    }
    pub fn package_cache(&self) -> PathBuf {
        self.cache.join("packages")
    }
    pub fn config_file(&self) -> PathBuf {
        self.config.join("yanta.conf")
    }
    pub fn repos_d(&self) -> PathBuf {
        self.config.join("repositories.d")
    }
    pub fn trusted_keys_d(&self) -> PathBuf {
        self.config.join("trusted-keys.d")
    }
    pub fn advisories_d(&self) -> PathBuf {
        self.config.join("advisories.d")
    }

    /// Create the directory tree with conservative permissions.
    pub fn ensure(&self) -> Result<()> {
        for d in [
            self.state.join("db"),
            self.store(),
            self.store().join(".objects"),
            self.generations(),
            self.transactions(),
            self.snapshots(),
            self.repositories(),
            self.locks(),
            self.package_cache(),
            self.repos_d(),
            self.trusted_keys_d(),
        ] {
            fs::create_dir_all(&d).at(&d)?;
        }
        fs::create_dir_all(self.keys()).at(&self.keys())?;
        fs::set_permissions(self.keys(), fs::Permissions::from_mode(0o700)).at(&self.keys())?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Store entries
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryInfo {
    pub path: PathBuf,
    pub files: Vec<FileRecord>,
    pub warnings: Vec<String>,
    pub reused: bool,
    pub deduplicated_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyProblem {
    pub path: String,
    pub problem: String,
}

pub struct Store {
    root: PathBuf,
}

fn safe_component(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn make_writable(path: &Path) {
    for e in walkdir::WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if e.file_type().is_dir() {
            let _ = fs::set_permissions(e.path(), fs::Permissions::from_mode(0o755));
        }
    }
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Store { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn objects(&self) -> PathBuf {
        self.root.join(".objects")
    }

    pub fn entry_path(&self, pkg_sha256: &str, name: &str, version: &str) -> PathBuf {
        let short = &pkg_sha256[..pkg_sha256.len().min(16)];
        self.root.join(format!(
            "{short}-{}-{}",
            safe_component(name),
            safe_component(version)
        ))
    }

    pub fn is_complete(&self, entry: &Path) -> bool {
        entry.join(".complete").is_file()
    }

    /// Extract a (verified) package into an immutable store entry.
    pub fn add(
        &self,
        pkg: &PackageFile,
        pkg_sha256: &str,
        limits: &ExtractLimits,
    ) -> Result<EntryInfo> {
        let m = &pkg.manifest.package;
        let dest = self.entry_path(pkg_sha256, &m.name, m.version.as_str());
        if self.is_complete(&dest) {
            return Ok(EntryInfo {
                files: self.files(&dest)?,
                path: dest,
                warnings: vec![],
                reused: true,
                deduplicated_bytes: 0,
            });
        }
        if dest.exists() {
            make_writable(&dest);
            fs::remove_dir_all(&dest).at(&dest)?;
        }
        let tmp = self.root.join(format!(
            ".tmp-{}-{}",
            dest.file_name().unwrap().to_string_lossy(),
            std::process::id()
        ));
        if tmp.exists() {
            make_writable(&tmp);
            fs::remove_dir_all(&tmp).at(&tmp)?;
        }
        let root = tmp.join("root");
        let meta = tmp.join("meta");
        fs::create_dir_all(&root).at(&root)?;
        fs::create_dir_all(meta.join("scripts")).at(&meta)?;
        let result = (|| -> Result<EntryInfo> {
            let outcome = pkg.extract_payload(&root, limits)?;
            fs::write(meta.join("yanta.toml"), pkg.manifest.to_toml()?).at(&meta)?;
            if let Some(s) = pkg.member_bytes(yanta_format::SBOM) {
                fs::write(meta.join("sbom.spdx.json"), s).at(&meta)?;
            }
            if let Some(s) = pkg.member_bytes(yanta_format::LICENSE) {
                fs::write(meta.join("LICENSE"), s).at(&meta)?;
            }
            for (kind, body) in pkg.scripts() {
                let p = meta.join(kind.member_name());
                fs::write(&p, body).at(&p)?;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o555)).at(&p)?;
            }
            fs::write(
                meta.join("files.json"),
                serde_json::to_vec_pretty(&outcome.files)?,
            )
            .at(&meta)?;
            let dedup = self.dedup_and_freeze(&root, &outcome.files)?;
            fs::write(tmp.join(".complete"), pkg_sha256).at(&tmp)?;
            Ok(EntryInfo {
                path: dest.clone(),
                files: outcome.files,
                warnings: outcome.warnings,
                reused: false,
                deduplicated_bytes: dedup,
            })
        })();
        match result {
            Ok(info) => {
                fs::rename(&tmp, &dest).at(&dest)?;
                Ok(info)
            }
            Err(e) => {
                make_writable(&tmp);
                let _ = fs::remove_dir_all(&tmp);
                Err(e)
            }
        }
    }

    /// Hard-link identical files to shared objects and make the tree read-only.
    fn dedup_and_freeze(&self, root: &Path, files: &[FileRecord]) -> Result<u64> {
        let objects = self.objects();
        fs::create_dir_all(&objects).at(&objects)?;
        let mut saved = 0u64;
        for f in files.iter().filter(|f| f.kind == FileKind::File) {
            let p = root.join(&f.path);
            let mode = f.mode & 0o555 | 0o444;
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).at(&p)?;
            let Some(h) = &f.sha256 else { continue };
            let obj = objects.join(format!("{h}-{mode:o}"));
            if obj.exists() {
                let tmp = p.with_extension("yanta-dedup");
                if fs::hard_link(&obj, &tmp).is_ok() {
                    if fs::rename(&tmp, &p).is_ok() {
                        saved += f.size;
                    } else {
                        let _ = fs::remove_file(&tmp);
                    }
                }
            } else {
                let _ = fs::hard_link(&p, &obj);
            }
        }
        let mut dirs: Vec<_> = files
            .iter()
            .filter(|f| f.kind == FileKind::Dir)
            .map(|f| root.join(&f.path))
            .collect();
        dirs.sort();
        for d in dirs.iter().rev() {
            fs::set_permissions(d, fs::Permissions::from_mode(0o555)).at(d)?;
        }
        Ok(saved)
    }

    pub fn files(&self, entry: &Path) -> Result<Vec<FileRecord>> {
        let p = entry.join("meta/files.json");
        let data = fs::read(&p).at(&p)?;
        Ok(serde_json::from_slice(&data)?)
    }

    pub fn manifest(&self, entry: &Path) -> Result<yanta_format::Manifest> {
        let p = entry.join("meta/yanta.toml");
        Ok(yanta_format::Manifest::from_toml(
            &fs::read_to_string(&p).at(&p)?,
        )?)
    }

    pub fn script(&self, entry: &Path, kind: HookKind) -> Option<PathBuf> {
        let p = entry.join("meta").join(kind.member_name());
        p.is_file().then_some(p)
    }

    /// Re-hash every file of an entry against its recorded metadata.
    pub fn verify(&self, entry: &Path) -> Result<Vec<VerifyProblem>> {
        let mut problems = Vec::new();
        if !self.is_complete(entry) {
            problems.push(VerifyProblem {
                path: entry.display().to_string(),
                problem: "store entry is incomplete".into(),
            });
            return Ok(problems);
        }
        let root = entry.join("root");
        for f in self.files(entry)? {
            let p = root.join(&f.path);
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => {
                    problems.push(VerifyProblem {
                        path: f.path.clone(),
                        problem: "missing".into(),
                    });
                    continue;
                }
            };
            match f.kind {
                FileKind::Dir if !meta.is_dir() => problems.push(VerifyProblem {
                    path: f.path,
                    problem: "expected a directory".into(),
                }),
                FileKind::Symlink => {
                    let t = fs::read_link(&p)
                        .map(|t| t.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if Some(t) != f.target {
                        problems.push(VerifyProblem {
                            path: f.path,
                            problem: "symlink target changed".into(),
                        });
                    }
                }
                FileKind::File => {
                    if !meta.is_file() {
                        problems.push(VerifyProblem {
                            path: f.path,
                            problem: "expected a regular file".into(),
                        });
                        continue;
                    }
                    let (h, size) = yanta_format::sha256_file(&p).at(&p)?;
                    if Some(&h) != f.sha256.as_ref() || size != f.size {
                        problems.push(VerifyProblem {
                            path: f.path,
                            problem: "content modified (checksum mismatch)".into(),
                        });
                    } else if meta.permissions().mode() & 0o222 != 0 {
                        problems.push(VerifyProblem {
                            path: f.path,
                            problem: "file is writable (store must be read-only)".into(),
                        });
                    }
                }
                _ => {}
            }
        }
        Ok(problems)
    }

    pub fn entries(&self) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(&self.root) else {
            return Ok(out);
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with('.') && e.path().is_dir() {
                out.push(e.path());
            }
        }
        out.sort();
        Ok(out)
    }

    pub fn remove_entry(&self, entry: &Path) -> Result<()> {
        make_writable(entry);
        fs::remove_dir_all(entry).at(entry)
    }

    /// Remove entries not in `keep`, stale temporary dirs and unreferenced objects.
    pub fn gc(&self, keep: &HashSet<PathBuf>) -> Result<GcReport> {
        let mut report = GcReport::default();
        if let Ok(rd) = fs::read_dir(&self.root) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with(".tmp-") {
                    make_writable(&e.path());
                    let _ = fs::remove_dir_all(e.path());
                    report.temp_removed += 1;
                }
            }
        }
        for entry in self.entries()? {
            if !keep.contains(&entry) {
                report.bytes_freed += dir_size(&entry);
                self.remove_entry(&entry)?;
                report
                    .entries_removed
                    .push(entry.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
        if let Ok(rd) = fs::read_dir(self.objects()) {
            for e in rd.flatten() {
                if let Ok(m) = e.metadata() {
                    if m.nlink() <= 1 {
                        report.bytes_freed += m.len();
                        let _ = fs::remove_file(e.path());
                        report.objects_removed += 1;
                    }
                }
            }
        }
        Ok(report)
    }
}

pub fn dir_size(p: &Path) -> u64 {
    walkdir::WalkDir::new(p)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.nlink() <= 1)
        .map(|m| m.len())
        .sum()
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct GcReport {
    pub entries_removed: Vec<String>,
    pub objects_removed: usize,
    pub temp_removed: usize,
    pub bytes_freed: u64,
}

// ---------------------------------------------------------------------------
// Generations / profile
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ProfileMember {
    pub name: String,
    pub entry: PathBuf,
    pub exports: Vec<String>,
}

pub struct Generations {
    dir: PathBuf,
    profile: PathBuf,
}

impl Generations {
    pub fn new(layout: &Layout) -> Self {
        Generations {
            dir: layout.generations(),
            profile: layout.profile(),
        }
    }

    pub fn path(&self, id: i64) -> PathBuf {
        self.dir.join(id.to_string())
    }

    /// Build the symlink farm for generation `id`. Fails on file conflicts.
    pub fn build(&self, id: i64, members: &[ProfileMember], record: &[u8]) -> Result<PathBuf> {
        let dest = self.path(id);
        let tmp = self.dir.join(format!(".tmp-{id}-{}", std::process::id()));
        for p in [&dest, &tmp] {
            if fs::symlink_metadata(p).is_ok() {
                fs::remove_dir_all(p).at(p)?;
            }
        }
        fs::create_dir_all(&tmp).at(&tmp)?;
        let mut owners: BTreeMap<PathBuf, String> = BTreeMap::new();
        let res = (|| -> Result<()> {
            for m in members {
                for export in &m.exports {
                    let src = m.entry.join("root").join(export);
                    match fs::symlink_metadata(&src) {
                        Ok(meta) if meta.is_dir() => link_tree(
                            &src,
                            &tmp.join(export),
                            Path::new(export),
                            &m.name,
                            &mut owners,
                        )?,
                        Ok(_) => link_one(
                            &src,
                            &tmp.join(export),
                            Path::new(export),
                            &m.name,
                            &mut owners,
                        )?,
                        Err(_) => {}
                    }
                }
            }
            fs::write(tmp.join(".yanta-generation.json"), record).at(&tmp)?;
            Ok(())
        })();
        if let Err(e) = res {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e);
        }
        fs::rename(&tmp, &dest).at(&dest)?;
        Ok(dest)
    }

    /// Atomically point the profile at generation `id`.
    pub fn activate(&self, id: i64) -> Result<()> {
        let target = PathBuf::from("generations").join(id.to_string());
        if !self.path(id).is_dir() {
            return Err(StoreError::Corrupt(
                format!("generation {id}"),
                "does not exist".into(),
            ));
        }
        let parent = self.profile.parent().expect("profile has parent");
        let tmp = parent.join(format!(".profile-{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        std::os::unix::fs::symlink(&target, &tmp).at(&tmp)?;
        fs::rename(&tmp, &self.profile).at(&self.profile)?;
        if let Ok(d) = fs::File::open(parent) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    pub fn current(&self) -> Option<i64> {
        let t = fs::read_link(&self.profile).ok()?;
        t.file_name()?.to_str()?.parse().ok()
    }

    pub fn list(&self) -> Vec<i64> {
        let mut v: Vec<i64> = fs::read_dir(&self.dir)
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok()))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    pub fn record(&self, id: i64) -> Option<Vec<u8>> {
        fs::read(self.path(id).join(".yanta-generation.json")).ok()
    }

    pub fn remove(&self, id: i64) -> Result<()> {
        let p = self.path(id);
        if p.exists() {
            fs::remove_dir_all(&p).at(&p)?;
        }
        Ok(())
    }

    pub fn remove_temporaries(&self) -> usize {
        let mut n = 0;
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with(".tmp-") {
                    let _ = fs::remove_dir_all(e.path());
                    n += 1;
                }
            }
        }
        n
    }
}

fn link_one(
    src: &Path,
    dest: &Path,
    rel: &Path,
    owner: &str,
    owners: &mut BTreeMap<PathBuf, String>,
) -> Result<()> {
    if let Some(prev) = owners.get(rel) {
        if prev != owner {
            return Err(StoreError::ProfileConflict {
                path: rel.display().to_string(),
                a: prev.clone(),
                b: owner.to_string(),
            });
        }
        return Ok(());
    }
    std::os::unix::fs::symlink(src, dest).at(dest)?;
    owners.insert(rel.to_path_buf(), owner.to_string());
    Ok(())
}

fn link_tree(
    src: &Path,
    dest: &Path,
    rel: &Path,
    owner: &str,
    owners: &mut BTreeMap<PathBuf, String>,
) -> Result<()> {
    if !dest.exists() {
        fs::create_dir_all(dest).at(dest)?;
    } else if fs::symlink_metadata(dest)
        .map(|m| !m.is_dir())
        .unwrap_or(true)
    {
        let other = owners
            .get(rel)
            .cloned()
            .unwrap_or_else(|| "another package".into());
        return Err(StoreError::ProfileConflict {
            path: rel.display().to_string(),
            a: other,
            b: owner.to_string(),
        });
    }
    let mut children: Vec<_> = fs::read_dir(src).at(src)?.flatten().collect();
    children.sort_by_key(|e| e.file_name());
    for e in children {
        let name = e.file_name();
        let s = e.path();
        let d = dest.join(&name);
        let r = rel.join(&name);
        let meta = fs::symlink_metadata(&s).at(&s)?;
        if meta.is_dir() {
            link_tree(&s, &d, &r, owner, owners)?;
        } else {
            link_one(&s, &d, &r, owner, owners)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use yanta_format::{Manifest, PackageWriter};

    fn make_pkg(
        dir: &Path,
        name: &str,
        ver: &str,
        files: &[(&str, &str)],
    ) -> (PackageFile, String) {
        let stage = dir.join(format!("stage-{name}-{ver}"));
        for (p, c) in files {
            let fp = stage.join(p);
            fs::create_dir_all(fp.parent().unwrap()).unwrap();
            fs::write(&fp, c).unwrap();
        }
        let m = Manifest::from_toml(&format!(
            "[package]\nname = \"{name}\"\nversion = \"{ver}\"\n"
        ))
        .unwrap();
        let out = dir.join(format!("{name}-{ver}.yanpkg"));
        let w = PackageWriter::new(m, &stage).write(&out, None).unwrap();
        (PackageFile::open(&out).unwrap(), w.sha256)
    }

    #[test]
    fn add_dedup_generations_gc() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = Layout::rooted(tmp.path());
        layout.ensure().unwrap();
        let store = Store::new(layout.store());
        let (a, ha) = make_pkg(
            tmp.path(),
            "a",
            "1.0",
            &[("bin/a", "same"), ("share/a/doc", "A")],
        );
        let (b, hb) = make_pkg(
            tmp.path(),
            "b",
            "1.0",
            &[("bin/b", "same"), ("share/b/doc", "B")],
        );
        let ea = store.add(&a, &ha, &ExtractLimits::default()).unwrap();
        let eb = store.add(&b, &hb, &ExtractLimits::default()).unwrap();
        assert_eq!(eb.deduplicated_bytes, 4);
        assert!(
            store
                .add(&a, &ha, &ExtractLimits::default())
                .unwrap()
                .reused
        );
        assert!(store.verify(&ea.path).unwrap().is_empty());

        let gens = Generations::new(&layout);
        let members = vec![
            ProfileMember {
                name: "a".into(),
                entry: ea.path.clone(),
                exports: vec!["bin".into(), "share".into()],
            },
            ProfileMember {
                name: "b".into(),
                entry: eb.path.clone(),
                exports: vec!["bin".into(), "share".into()],
            },
        ];
        gens.build(1, &members, b"{}").unwrap();
        gens.activate(1).unwrap();
        assert_eq!(gens.current(), Some(1));
        assert_eq!(
            fs::read_to_string(layout.profile().join("bin/a")).unwrap(),
            "same"
        );
        assert_eq!(
            fs::read_to_string(layout.profile().join("share/b/doc")).unwrap(),
            "B"
        );

        // conflict
        let (c, hc) = make_pkg(tmp.path(), "c", "1.0", &[("bin/a", "other")]);
        let ec = store.add(&c, &hc, &ExtractLimits::default()).unwrap();
        let mut m2 = members.clone();
        m2.push(ProfileMember {
            name: "c".into(),
            entry: ec.path.clone(),
            exports: vec!["bin".into()],
        });
        assert!(matches!(
            gens.build(2, &m2, b"{}"),
            Err(StoreError::ProfileConflict { .. })
        ));
        assert!(!gens.path(2).exists());

        // tamper detection: replace a file via a writable copy
        let target = ea.path.join("root/share/a/doc");
        fs::set_permissions(
            ea.path.join("root/share/a"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::remove_file(&target).unwrap();
        fs::write(&target, "evil").unwrap();
        assert!(!store.verify(&ea.path).unwrap().is_empty());

        // gc keeps only a
        let keep: HashSet<PathBuf> = [ea.path.clone()].into_iter().collect();
        let r = store.gc(&keep).unwrap();
        assert_eq!(r.entries_removed.len(), 2);
        assert!(ea.path.exists());
        assert!(!eb.path.exists());
    }
}
