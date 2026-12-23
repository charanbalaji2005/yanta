//! Durable transactions for native Yanta packages.
//!
//! Every transaction runs under an exclusive lock and a write-ahead journal:
//!
//! 1. stage verified packages into immutable store entries
//! 2. run authorised pre-hooks (sandboxed)
//! 3. build the new profile generation (fails on file conflicts)
//! 4. commit the database (packages, files, generation) atomically
//! 5. atomically switch the profile symlink
//! 6. run authorised post-hooks
//! 7. verify the installation and record history + audit log
//!
//! A crash before step 4 leaves the system unchanged; a crash between 4 and 5
//! is repaired forward by [`recover`]. Rollback switches to an earlier
//! generation whose store entries are still present; hook side effects are
//! **not** reverted and this is reported.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use yanta_db::{Db, GenerationRecord, InstalledPackage};
use yanta_format::{ExtractLimits, FileRecord, HookKind, PackageFile, Version};
use yanta_security::AuditLog;
use yanta_store::{Generations, Layout, ProfileMember, Store};

#[derive(Debug, thiserror::Error)]
pub enum TxError {
    #[error("another Yanta transaction is running (lock held: {0}); retry later or use --wait")]
    Locked(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Store(#[from] yanta_store::StoreError),
    #[error(transparent)]
    Db(#[from] yanta_db::DbError),
    #[error(transparent)]
    Format(#[from] yanta_format::FormatError),
    #[error("hook failed: {0}")]
    Hook(String),
    #[error("transaction aborted: {0}")]
    Aborted(String),
    #[error("cannot roll back: {0}")]
    Rollback(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, TxError>;

fn now() -> i64 {
    yanta_security::now()
}

// ---------------------------------------------------------------------------
// Lock
// ---------------------------------------------------------------------------

/// Exclusive advisory lock (`flock`) on `<state>/locks/yanta.lock`.
pub struct TxLock {
    file: fs::File,
    path: PathBuf,
}

impl TxLock {
    pub fn acquire(layout: &Layout, wait: Option<Duration>) -> Result<Self> {
        fs::create_dir_all(layout.locks())?;
        let path = layout.locks().join("yanta.lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        let deadline = wait.map(|w| Instant::now() + w);
        loop {
            let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if r == 0 {
                break;
            }
            match deadline {
                Some(d) if Instant::now() < d => std::thread::sleep(Duration::from_millis(200)),
                _ => {
                    let holder = fs::read_to_string(&path).unwrap_or_default();
                    return Err(TxError::Locked(format!(
                        "{} {}",
                        path.display(),
                        holder.trim()
                    )));
                }
            }
        }
        let _ = file.set_len(0);
        let _ = std::io::Write::write_all(
            &mut &file,
            format!("pid {}\n", std::process::id()).as_bytes(),
        );
        Ok(TxLock { file, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TxLock {
    fn drop(&mut self) {
        let _ = self.file.set_len(0);
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

// ---------------------------------------------------------------------------
// Journal
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Planned,
    Staged,
    GenerationBuilt,
    DbCommitted,
    Activated,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub txid: i64,
    pub phase: Phase,
    pub gen_from: i64,
    pub gen_to: i64,
    pub updated: i64,
    pub note: String,
}

impl Journal {
    fn path(layout: &Layout, txid: i64) -> PathBuf {
        layout.transactions().join(format!("{txid}.json"))
    }

    fn write(&mut self, layout: &Layout, phase: Phase) -> Result<()> {
        self.phase = phase;
        self.updated = now();
        let p = Self::path(layout, self.txid);
        let tmp = p.with_extension("json.tmp");
        let f = fs::File::create(&tmp)?;
        serde_json::to_writer_pretty(&f, self).map_err(|e| TxError::Other(e.to_string()))?;
        f.sync_all()?;
        fs::rename(&tmp, &p)?;
        Ok(())
    }

    pub fn load_all(layout: &Layout) -> Vec<Journal> {
        let mut v: Vec<Journal> = fs::read_dir(layout.transactions())
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.path().extension().map(|x| x == "json").unwrap_or(false))
                    .filter_map(|e| {
                        fs::read(e.path())
                            .ok()
                            .and_then(|b| serde_json::from_slice(&b).ok())
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by_key(|j| j.txid);
        v
    }
}

// ---------------------------------------------------------------------------
// Plans and hooks
// ---------------------------------------------------------------------------

/// A verified package to install.
pub struct NewPackage {
    pub pkg: PackageFile,
    pub sha256: String,
    pub repo: String,
    pub explicit: bool,
    pub signer: Option<String>,
}

pub struct TxPlan {
    pub kind: String,
    pub command: String,
    /// Packages to add or upgrade.
    pub install: Vec<NewPackage>,
    /// Names to remove.
    pub remove: Vec<String>,
    /// Explicit-flag updates for packages that stay.
    pub mark_explicit: Vec<String>,
    pub mark_dependency: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum Change {
    Install {
        name: String,
        version: String,
    },
    Upgrade {
        name: String,
        from: String,
        to: String,
    },
    Downgrade {
        name: String,
        from: String,
        to: String,
    },
    Reinstall {
        name: String,
        version: String,
    },
    Remove {
        name: String,
        version: String,
    },
}

impl Change {
    pub fn name(&self) -> &str {
        match self {
            Change::Install { name, .. }
            | Change::Upgrade { name, .. }
            | Change::Downgrade { name, .. }
            | Change::Reinstall { name, .. }
            | Change::Remove { name, .. } => name,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HookRequest {
    pub package: String,
    pub version: String,
    pub kind: HookKind,
    pub script: PathBuf,
    pub sha256: String,
    pub preview: String,
    pub network: bool,
    pub signer: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookDecision {
    Run,
    Skip,
    Abort,
}

pub trait HookDecider {
    fn decide(&self, req: &HookRequest) -> HookDecision;
}

#[derive(Debug, Clone, Serialize)]
pub struct HookReport {
    pub package: String,
    pub kind: HookKind,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolation: Option<yanta_sandbox::Isolation>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub output: String,
}

#[derive(Debug, Clone, Default)]
pub struct HookSettings {
    pub require_sandbox: bool,
    pub allow_network: bool,
    pub limits: yanta_sandbox::Limits,
    pub stream_output: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TxReport {
    pub id: i64,
    pub kind: String,
    pub gen_from: i64,
    pub gen_to: i64,
    pub changes: Vec<Change>,
    pub hooks: Vec<HookReport>,
    pub warnings: Vec<String>,
    pub verified: bool,
    pub duration_ms: u128,
    pub deduplicated_bytes: u64,
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

pub struct Engine<'a> {
    pub layout: &'a Layout,
    pub db: &'a mut Db,
    pub limits: ExtractLimits,
    pub hooks: HookSettings,
    pub keep_generations: usize,
}

fn exports_of(manifest_toml: &str) -> Vec<String> {
    yanta_format::Manifest::from_toml(manifest_toml)
        .map(|m| m.install.exports)
        .unwrap_or_else(|_| {
            yanta_format::manifest::DEFAULT_EXPORTS
                .iter()
                .map(|s| s.to_string())
                .collect()
        })
}

pub fn compute_changes(old: &[InstalledPackage], new: &[InstalledPackage]) -> Vec<Change> {
    let oldm: BTreeMap<&str, &InstalledPackage> =
        old.iter().map(|p| (p.name.as_str(), p)).collect();
    let newm: BTreeMap<&str, &InstalledPackage> =
        new.iter().map(|p| (p.name.as_str(), p)).collect();
    let mut out = Vec::new();
    for (n, p) in &newm {
        match oldm.get(n) {
            None => out.push(Change::Install {
                name: n.to_string(),
                version: p.version.clone(),
            }),
            Some(o) if o.pkg_sha256 != p.pkg_sha256 => {
                let (a, b) = (Version::parse(&o.version), Version::parse(&p.version));
                let ord = match (a, b) {
                    (Ok(a), Ok(b)) => b.cmp(&a),
                    _ => std::cmp::Ordering::Equal,
                };
                out.push(match ord {
                    std::cmp::Ordering::Greater => Change::Upgrade {
                        name: n.to_string(),
                        from: o.version.clone(),
                        to: p.version.clone(),
                    },
                    std::cmp::Ordering::Less => Change::Downgrade {
                        name: n.to_string(),
                        from: o.version.clone(),
                        to: p.version.clone(),
                    },
                    std::cmp::Ordering::Equal => Change::Reinstall {
                        name: n.to_string(),
                        version: p.version.clone(),
                    },
                });
            }
            _ => {}
        }
    }
    for (n, o) in &oldm {
        if !newm.contains_key(n) {
            out.push(Change::Remove {
                name: n.to_string(),
                version: o.version.clone(),
            });
        }
    }
    out
}

impl<'a> Engine<'a> {
    pub fn new(layout: &'a Layout, db: &'a mut Db) -> Self {
        Engine {
            layout,
            db,
            limits: ExtractLimits::default(),
            hooks: HookSettings::default(),
            keep_generations: 10,
        }
    }

    fn store(&self) -> Store {
        Store::new(self.layout.store())
    }

    fn gens(&self) -> Generations {
        Generations::new(self.layout)
    }

    fn data_dir(&self, pkg: &str) -> PathBuf {
        self.layout.state.join("data").join(pkg)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_hook(
        &self,
        decider: &dyn HookDecider,
        entry: &Path,
        name: &str,
        version: &str,
        old_version: Option<&str>,
        kind: HookKind,
        action: &str,
        signer: Option<String>,
        reports: &mut Vec<HookReport>,
        fatal: bool,
    ) -> Result<()> {
        let store = self.store();
        let Some(script) = store.script(entry, kind) else {
            return Ok(());
        };
        let body = fs::read(&script)?;
        let manifest = store.manifest(entry)?;
        let req = HookRequest {
            package: name.to_string(),
            version: version.to_string(),
            kind,
            sha256: yanta_format::sha256_hex(&body),
            preview: String::from_utf8_lossy(&body)
                .lines()
                .take(40)
                .collect::<Vec<_>>()
                .join("\n"),
            script: script.clone(),
            network: manifest.scripts.network && self.hooks.allow_network,
            signer,
        };
        match decider.decide(&req) {
            HookDecision::Skip => {
                reports.push(HookReport {
                    package: name.into(),
                    kind,
                    status: "skipped (policy)".into(),
                    isolation: None,
                    output: String::new(),
                });
                return Ok(());
            }
            HookDecision::Abort => {
                return Err(TxError::Aborted(format!(
                    "{kind} script of {name} was not authorised"
                )))
            }
            HookDecision::Run => {}
        }
        let data = self.data_dir(name);
        fs::create_dir_all(&data)?;
        let spec = yanta_sandbox::Spec {
            what: format!("{name} {kind}"),
            argv: vec!["/bin/sh".into(), "-eu".into(), script.display().to_string()],
            workdir: data.clone(),
            writable: vec![data.clone()],
            readonly: vec![entry.to_path_buf()],
            env: vec![
                ("YANTA_ACTION".into(), action.into()),
                ("YANTA_PACKAGE".into(), name.into()),
                ("YANTA_VERSION".into(), version.into()),
                ("YANTA_OLD_VERSION".into(), old_version.unwrap_or("").into()),
                (
                    "YANTA_PREFIX".into(),
                    entry.join("root").display().to_string(),
                ),
                ("YANTA_DATA_DIR".into(), data.display().to_string()),
                (
                    "YANTA_PROFILE".into(),
                    self.layout.profile().display().to_string(),
                ),
            ],
            network: req.network,
            timeout: Duration::from_secs(manifest.scripts.timeout_secs),
            limits: self.hooks.limits.clone(),
            stream: self.hooks.stream_output,
        };
        match yanta_sandbox::run(&spec, self.hooks.require_sandbox) {
            Ok(o) => {
                reports.push(HookReport {
                    package: name.into(),
                    kind,
                    status: "ok".into(),
                    isolation: Some(o.isolation),
                    output: o.stdout_tail.trim().to_string(),
                });
                Ok(())
            }
            Err(e) => {
                reports.push(HookReport {
                    package: name.into(),
                    kind,
                    status: format!("failed: {e}"),
                    isolation: None,
                    output: String::new(),
                });
                if fatal {
                    Err(TxError::Hook(e.to_string()))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Apply a plan. Caller must hold a [`TxLock`].
    pub fn apply(
        &mut self,
        plan: TxPlan,
        decider: &dyn HookDecider,
        dry_run: bool,
    ) -> Result<TxReport> {
        let start = Instant::now();
        let old = self.db.installed()?;
        let oldm: BTreeMap<String, InstalledPackage> =
            old.iter().map(|p| (p.name.clone(), p.clone())).collect();
        let remove: HashSet<&str> = plan.remove.iter().map(|s| s.as_str()).collect();
        for r in &plan.remove {
            if !oldm.contains_key(r) {
                return Err(TxError::Other(format!("{r} is not installed")));
            }
        }

        // Preview final set (without staging) for dry runs.
        let mut final_set: BTreeMap<String, InstalledPackage> = oldm
            .iter()
            .filter(|(n, _)| !remove.contains(n.as_str()))
            .map(|(n, p)| (n.clone(), p.clone()))
            .collect();
        let store = self.store();
        for np in &plan.install {
            let m = &np.pkg.manifest;
            let explicit = np.explicit
                || oldm
                    .get(&m.package.name)
                    .map(|p| p.explicit)
                    .unwrap_or(false);
            final_set.insert(
                m.package.name.clone(),
                InstalledPackage {
                    name: m.package.name.clone(),
                    version: m.package.version.to_string(),
                    arch: m.package.architecture.clone(),
                    repo: np.repo.clone(),
                    store_path: store
                        .entry_path(&np.sha256, &m.package.name, m.package.version.as_str())
                        .display()
                        .to_string(),
                    pkg_sha256: np.sha256.clone(),
                    explicit,
                    installed_at: now(),
                    manifest: m.to_toml()?,
                    signer: np.signer.clone(),
                },
            );
        }
        for n in &plan.mark_explicit {
            if let Some(p) = final_set.get_mut(n) {
                p.explicit = true;
            }
        }
        for n in &plan.mark_dependency {
            if let Some(p) = final_set.get_mut(n) {
                p.explicit = false;
            }
        }
        let final_list: Vec<InstalledPackage> = final_set.values().cloned().collect();
        let changes = compute_changes(&old, &final_list);
        let gen_from = self.db.current_generation()?;
        if dry_run
            || (changes.is_empty()
                && plan.mark_explicit.is_empty()
                && plan.mark_dependency.is_empty())
        {
            return Ok(TxReport {
                id: 0,
                kind: plan.kind,
                gen_from,
                gen_to: gen_from,
                changes,
                hooks: vec![],
                warnings: vec![],
                verified: true,
                duration_ms: start.elapsed().as_millis(),
                deduplicated_bytes: 0,
            });
        }

        let txid = self.db.begin_tx(&plan.kind, &plan.command, "yanta")?;
        let gen_to = self.db.next_generation_id()?.max(gen_from + 1);
        let mut journal = Journal {
            txid,
            phase: Phase::Planned,
            gen_from,
            gen_to,
            updated: now(),
            note: plan.command.clone(),
        };
        journal.write(self.layout, Phase::Planned)?;
        let audit = AuditLog::new(self.layout.audit_log());
        let mut hooks = Vec::new();
        let mut warnings = Vec::new();

        let result = (|| -> Result<(u64, bool)> {
            // 1. stage
            let mut files: BTreeMap<String, Vec<FileRecord>> = BTreeMap::new();
            let mut dedup = 0u64;
            for np in &plan.install {
                let info = store.add(&np.pkg, &np.sha256, &self.limits)?;
                dedup += info.deduplicated_bytes;
                warnings.extend(
                    info.warnings
                        .iter()
                        .map(|w| format!("{}: {w}", np.pkg.manifest.package.name)),
                );
                files.insert(np.pkg.manifest.package.name.clone(), info.files);
            }
            for p in &final_list {
                if !files.contains_key(&p.name) {
                    files.insert(p.name.clone(), store.files(Path::new(&p.store_path))?);
                }
            }
            journal.write(self.layout, Phase::Staged)?;

            // 2. pre-hooks
            for c in &changes {
                match c {
                    Change::Remove { name, version } => {
                        let entry = PathBuf::from(&oldm[name].store_path);
                        self.run_hook(
                            decider,
                            &entry,
                            name,
                            version,
                            None,
                            HookKind::PreRemove,
                            "remove",
                            oldm[name].signer.clone(),
                            &mut hooks,
                            true,
                        )?;
                    }
                    Change::Install { name, version } | Change::Reinstall { name, version } => {
                        let p = &final_set[name];
                        self.run_hook(
                            decider,
                            Path::new(&p.store_path),
                            name,
                            version,
                            None,
                            HookKind::PreInstall,
                            "install",
                            p.signer.clone(),
                            &mut hooks,
                            true,
                        )?;
                    }
                    Change::Upgrade { name, from, to } | Change::Downgrade { name, from, to } => {
                        let p = &final_set[name];
                        self.run_hook(
                            decider,
                            Path::new(&p.store_path),
                            name,
                            to,
                            Some(from),
                            HookKind::PreInstall,
                            "upgrade",
                            p.signer.clone(),
                            &mut hooks,
                            true,
                        )?;
                    }
                }
            }

            // 3. generation
            let members: Vec<ProfileMember> = final_list
                .iter()
                .map(|p| ProfileMember {
                    name: p.name.clone(),
                    entry: PathBuf::from(&p.store_path),
                    exports: exports_of(&p.manifest),
                })
                .collect();
            let record = GenerationRecord {
                id: gen_to,
                created: now(),
                txid: Some(txid),
                packages: final_list.clone(),
            };
            self.gens().build(
                gen_to,
                &members,
                &serde_json::to_vec_pretty(&record).map_err(|e| TxError::Other(e.to_string()))?,
            )?;
            journal.write(self.layout, Phase::GenerationBuilt)?;

            // 4. commit
            self.db.commit_state(&final_list, &files, &record)?;
            journal.write(self.layout, Phase::DbCommitted)?;

            // 5. activate
            self.gens().activate(gen_to)?;
            journal.write(self.layout, Phase::Activated)?;

            // 6. post-hooks (failures are reported, not fatal: the new state is live)
            for c in &changes {
                match c {
                    Change::Remove { name, version } => {
                        let entry = PathBuf::from(&oldm[name].store_path);
                        self.run_hook(
                            decider,
                            &entry,
                            name,
                            version,
                            None,
                            HookKind::PostRemove,
                            "remove",
                            oldm[name].signer.clone(),
                            &mut hooks,
                            false,
                        )?;
                    }
                    Change::Install { name, version } | Change::Reinstall { name, version } => {
                        let p = &final_set[name];
                        self.run_hook(
                            decider,
                            Path::new(&p.store_path),
                            name,
                            version,
                            None,
                            HookKind::PostInstall,
                            "install",
                            p.signer.clone(),
                            &mut hooks,
                            false,
                        )?;
                    }
                    Change::Upgrade { name, from, to } | Change::Downgrade { name, from, to } => {
                        let p = &final_set[name];
                        self.run_hook(
                            decider,
                            Path::new(&p.store_path),
                            name,
                            to,
                            Some(from),
                            HookKind::PostInstall,
                            "upgrade",
                            p.signer.clone(),
                            &mut hooks,
                            false,
                        )?;
                    }
                }
            }

            // 7. verify
            let mut verified = true;
            for c in &changes {
                if let Some(p) = final_set.get(c.name()) {
                    let problems = store.verify(Path::new(&p.store_path))?;
                    if !problems.is_empty() {
                        verified = false;
                        warnings.push(format!(
                            "{}: {} verification problem(s) after install",
                            p.name,
                            problems.len()
                        ));
                    }
                }
            }
            if self.gens().current() != Some(gen_to) {
                verified = false;
                warnings.push("profile does not point at the new generation".into());
            }
            Ok((dedup, verified))
        })();

        match result {
            Ok((dedup, verified)) => {
                let changes_json = serde_json::to_value(&changes).unwrap_or_default();
                self.db.finish_tx(
                    txid,
                    "committed",
                    Some(gen_from),
                    Some(gen_to),
                    &changes_json,
                )?;
                journal.write(self.layout, Phase::Done)?;
                let _ = audit.append(&plan.kind, serde_json::json!({"tx": txid, "command": plan.command, "changes": changes_json, "generation": gen_to}));
                let _ = self.prune_generations();
                Ok(TxReport {
                    id: txid,
                    kind: plan.kind,
                    gen_from,
                    gen_to,
                    changes,
                    hooks,
                    warnings,
                    verified,
                    duration_ms: start.elapsed().as_millis(),
                    deduplicated_bytes: dedup,
                })
            }
            Err(e) => {
                // Undo whatever is not yet committed.
                if journal.phase < Phase::DbCommitted {
                    let _ = self.gens().remove(gen_to);
                }
                let _ = self.db.finish_tx(
                    txid,
                    "failed",
                    Some(gen_from),
                    None,
                    &serde_json::json!({"error": e.to_string()}),
                );
                journal.note = e.to_string();
                let _ = journal.write(self.layout, Phase::Failed);
                let _ = audit.append("failed", serde_json::json!({"tx": txid, "command": plan.command, "error": e.to_string()}));
                Err(e)
            }
        }
    }

    /// Switch to an earlier (or later) generation.
    pub fn rollback_to(&mut self, target: i64, command: &str) -> Result<TxReport> {
        let start = Instant::now();
        let gen_from = self.db.current_generation()?;
        if target == gen_from {
            return Err(TxError::Rollback(format!(
                "generation {target} is already active"
            )));
        }
        let record = match self.db.generation(target)? {
            Some(r) => r,
            None => {
                let raw = self.gens().record(target).ok_or_else(|| {
                    TxError::Rollback(format!("generation {target} does not exist"))
                })?;
                serde_json::from_slice(&raw).map_err(|e| TxError::Rollback(e.to_string()))?
            }
        };
        let store = self.store();
        let mut files = BTreeMap::new();
        for p in &record.packages {
            let entry = PathBuf::from(&p.store_path);
            if !store.is_complete(&entry) {
                return Err(TxError::Rollback(format!(
                    "store entry for {} {} was garbage-collected",
                    p.name, p.version
                )));
            }
            files.insert(p.name.clone(), store.files(&entry)?);
        }
        let old = self.db.installed()?;
        let changes = compute_changes(&old, &record.packages);
        let txid = self.db.begin_tx("rollback", command, "yanta")?;
        let mut journal = Journal {
            txid,
            phase: Phase::Planned,
            gen_from,
            gen_to: target,
            updated: now(),
            note: command.into(),
        };
        journal.write(self.layout, Phase::Planned)?;
        if !self.gens().path(target).is_dir() {
            let members: Vec<ProfileMember> = record
                .packages
                .iter()
                .map(|p| ProfileMember {
                    name: p.name.clone(),
                    entry: PathBuf::from(&p.store_path),
                    exports: exports_of(&p.manifest),
                })
                .collect();
            self.gens().build(
                target,
                &members,
                &serde_json::to_vec_pretty(&record).unwrap_or_default(),
            )?;
        }
        journal.write(self.layout, Phase::GenerationBuilt)?;
        self.db.commit_state(&record.packages, &files, &record)?;
        journal.write(self.layout, Phase::DbCommitted)?;
        self.gens().activate(target)?;
        journal.write(self.layout, Phase::Activated)?;
        let cj = serde_json::to_value(&changes).unwrap_or_default();
        self.db
            .finish_tx(txid, "committed", Some(gen_from), Some(target), &cj)?;
        journal.write(self.layout, Phase::Done)?;
        let _ = AuditLog::new(self.layout.audit_log()).append(
            "rollback",
            serde_json::json!({"tx": txid, "from": gen_from, "to": target}),
        );
        Ok(TxReport {
            id: txid,
            kind: "rollback".into(),
            gen_from,
            gen_to: target,
            changes,
            hooks: vec![],
            warnings: vec!["package scripts are not re-run on rollback; their side effects (in package data directories) are not reverted".into()],
            verified: self.gens().current() == Some(target),
            duration_ms: start.elapsed().as_millis(),
            deduplicated_bytes: 0,
        })
    }

    /// Keep the newest `keep_generations` generations (plus the active one).
    pub fn prune_generations(&mut self) -> Result<Vec<i64>> {
        let current = self.db.current_generation()?;
        let mut ids: Vec<i64> = self.db.generations()?.iter().map(|g| g.id).collect();
        ids.sort();
        let keep_n = self.keep_generations.max(1);
        let mut removed = Vec::new();
        if ids.len() > keep_n {
            let cut = ids.len() - keep_n;
            for id in ids.into_iter().take(cut) {
                if id == current {
                    continue;
                }
                self.db.delete_generation(id)?;
                self.gens().remove(id)?;
                removed.push(id);
            }
        }
        Ok(removed)
    }

    /// Garbage-collect store entries not referenced by any remaining generation.
    pub fn collect_garbage(&mut self) -> Result<yanta_store::GcReport> {
        let mut keep = HashSet::new();
        for g in self.db.generations()? {
            for p in g.packages {
                keep.insert(PathBuf::from(p.store_path));
            }
        }
        for p in self.db.installed()? {
            keep.insert(PathBuf::from(p.store_path));
        }
        self.gens().remove_temporaries();
        Ok(self.store().gc(&keep)?)
    }
}

impl PartialOrd for Phase {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some((*self as u8).cmp(&(*other as u8)))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveryReport {
    pub journals: usize,
    pub actions: Vec<String>,
}

/// Repair interrupted transactions. Caller must hold the lock.
pub fn recover(layout: &Layout, db: &mut Db) -> Result<RecoveryReport> {
    let mut actions = Vec::new();
    let journals = Journal::load_all(layout);
    let gens = Generations::new(layout);
    let db_gen = db.current_generation()?;
    for mut j in journals.iter().cloned() {
        match j.phase {
            Phase::Done | Phase::Failed => {}
            Phase::DbCommitted | Phase::Activated => {
                if gens.current() != Some(j.gen_to) && db_gen == j.gen_to {
                    gens.activate(j.gen_to)?;
                    actions.push(format!(
                        "tx {}: completed interrupted activation of generation {}",
                        j.txid, j.gen_to
                    ));
                }
                db.finish_tx(
                    j.txid,
                    "committed",
                    Some(j.gen_from),
                    Some(j.gen_to),
                    &serde_json::json!({"recovered": true}),
                )?;
                j.write(layout, Phase::Done)?;
            }
            _ => {
                if db_gen != j.gen_to {
                    gens.remove(j.gen_to)?;
                }
                db.finish_tx(
                    j.txid,
                    "interrupted",
                    Some(j.gen_from),
                    None,
                    &serde_json::json!({"recovered": true}),
                )?;
                j.write(layout, Phase::Failed)?;
                actions.push(format!(
                    "tx {}: rolled back interrupted transaction (phase {:?})",
                    j.txid, j.phase
                ));
            }
        }
    }
    for t in db.pending_transactions()? {
        if !journals.iter().any(|j| j.txid == t.id) {
            db.finish_tx(
                t.id,
                "interrupted",
                t.gen_from,
                None,
                &serde_json::json!({"recovered": true}),
            )?;
            actions.push(format!("tx {}: marked interrupted (no journal)", t.id));
        }
    }
    // profile must match the database
    if db_gen > 0 && gens.current() != Some(db_gen) {
        if gens.path(db_gen).is_dir() {
            gens.activate(db_gen)?;
            actions.push(format!("re-pointed profile at generation {db_gen}"));
        } else {
            actions.push(format!(
                "generation {db_gen} directory missing; run `yan repair`"
            ));
        }
    }
    let n = gens.remove_temporaries();
    if n > 0 {
        actions.push(format!("removed {n} temporary generation directories"));
    }
    // prune finished journals older than the last 50
    let finished: Vec<_> = Journal::load_all(layout)
        .into_iter()
        .filter(|j| matches!(j.phase, Phase::Done | Phase::Failed))
        .collect();
    if finished.len() > 50 {
        for j in &finished[..finished.len() - 50] {
            let _ = fs::remove_file(Journal::path(layout, j.txid));
        }
    }
    Ok(RecoveryReport {
        journals: journals.len(),
        actions,
    })
}

/// Optional filesystem snapshot before a transaction (experimental).
pub fn take_snapshot(kind: &str, target: &str, label: &str) -> std::result::Result<String, String> {
    let (prog, args): (&str, Vec<String>) = match kind {
        "btrfs" => (
            "btrfs",
            vec![
                "subvolume".into(),
                "snapshot".into(),
                "-r".into(),
                "/".into(),
                format!("{target}/{label}"),
            ],
        ),
        "snapper" => (
            "snapper",
            vec![
                "create".into(),
                "--description".into(),
                label.into(),
                "--cleanup-algorithm".into(),
                "number".into(),
            ],
        ),
        "zfs" => ("zfs", vec!["snapshot".into(), format!("{target}@{label}")]),
        "lvm" => (
            "lvcreate",
            vec![
                "--snapshot".into(),
                "--name".into(),
                label.into(),
                "--size".into(),
                "2G".into(),
                target.into(),
            ],
        ),
        _ => return Err(format!("unknown snapshot backend {kind}")),
    };
    let out = std::process::Command::new(prog)
        .args(&args)
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    if out.status.success() {
        Ok(format!("{prog} {}", args.join(" ")))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yanta_format::{Manifest, PackageWriter};

    struct AllowAll;
    impl HookDecider for AllowAll {
        fn decide(&self, _: &HookRequest) -> HookDecision {
            HookDecision::Run
        }
    }
    struct DenyAll;
    impl HookDecider for DenyAll {
        fn decide(&self, _: &HookRequest) -> HookDecision {
            HookDecision::Abort
        }
    }

    fn pkg(dir: &Path, name: &str, ver: &str, content: &str, post: Option<&str>) -> NewPackage {
        let stage = dir.join(format!("s-{name}-{ver}"));
        fs::create_dir_all(stage.join("bin")).unwrap();
        fs::write(stage.join(format!("bin/{name}")), content).unwrap();
        let m = Manifest::from_toml(&format!(
            "[package]\nname = \"{name}\"\nversion = \"{ver}\"\n"
        ))
        .unwrap();
        let mut w = PackageWriter::new(m, &stage);
        if let Some(p) = post {
            w.scripts
                .insert(HookKind::PostInstall, p.as_bytes().to_vec());
        }
        let out = dir.join(format!("{name}-{ver}.yanpkg"));
        let wp = w.write(&out, None).unwrap();
        NewPackage {
            pkg: PackageFile::open(&out).unwrap(),
            sha256: wp.sha256,
            repo: "local".into(),
            explicit: true,
            signer: None,
        }
    }

    fn plan(install: Vec<NewPackage>, remove: Vec<&str>) -> TxPlan {
        TxPlan {
            kind: "install".into(),
            command: "test".into(),
            install,
            remove: remove.into_iter().map(String::from).collect(),
            mark_explicit: vec![],
            mark_dependency: vec![],
        }
    }

    #[test]
    fn install_upgrade_remove_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = Layout::rooted(&tmp.path().join("root"));
        layout.ensure().unwrap();
        let mut db = Db::open(&layout.db_path()).unwrap();
        let _lock = TxLock::acquire(&layout, None).unwrap();
        assert!(TxLock::acquire(&layout, None).is_err(), "lock is exclusive");
        let mut eng = Engine::new(&layout, &mut db);

        let r = eng
            .apply(
                plan(
                    vec![pkg(
                        tmp.path(),
                        "hello",
                        "1.0",
                        "v1",
                        Some("echo hi > marker"),
                    )],
                    vec![],
                ),
                &AllowAll,
                false,
            )
            .unwrap();
        assert_eq!(r.gen_to, 1);
        assert_eq!(r.hooks.len(), 1);
        assert_eq!(r.hooks[0].status, "ok", "{:?}", r.hooks);
        assert_eq!(
            fs::read_to_string(layout.profile().join("bin/hello")).unwrap(),
            "v1"
        );
        assert!(layout.state.join("data/hello/marker").exists());

        let r = eng
            .apply(
                plan(vec![pkg(tmp.path(), "hello", "2.0", "v2", None)], vec![]),
                &AllowAll,
                false,
            )
            .unwrap();
        assert!(matches!(r.changes[0], Change::Upgrade { .. }));
        assert_eq!(
            fs::read_to_string(layout.profile().join("bin/hello")).unwrap(),
            "v2"
        );

        let r = eng
            .apply(plan(vec![], vec!["hello"]), &AllowAll, false)
            .unwrap();
        assert!(matches!(r.changes[0], Change::Remove { .. }));
        assert!(!layout.profile().join("bin/hello").exists());

        let r = eng.rollback_to(1, "yan rollback").unwrap();
        assert!(r.verified);
        assert_eq!(
            fs::read_to_string(layout.profile().join("bin/hello")).unwrap(),
            "v1"
        );
        assert_eq!(eng.db.installed().unwrap()[0].version, "1.0");

        // dry run changes nothing
        let r = eng
            .apply(
                plan(vec![pkg(tmp.path(), "other", "1.0", "o", None)], vec![]),
                &AllowAll,
                true,
            )
            .unwrap();
        assert_eq!(r.id, 0);
        assert!(!layout.profile().join("bin/other").exists());
    }

    #[test]
    fn hook_abort_leaves_system_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = Layout::rooted(&tmp.path().join("root"));
        layout.ensure().unwrap();
        let mut db = Db::open(&layout.db_path()).unwrap();
        let mut eng = Engine::new(&layout, &mut db);
        let mut p = pkg(tmp.path(), "evil", "1.0", "x", None);
        // replace with a package that has a pre-install script
        let stage = tmp.path().join("s-evil2");
        fs::create_dir_all(stage.join("bin")).unwrap();
        fs::write(stage.join("bin/evil"), "x").unwrap();
        let m = Manifest::from_toml("[package]\nname = \"evil\"\nversion = \"1.0\"\n").unwrap();
        let mut w = PackageWriter::new(m, &stage);
        w.scripts.insert(HookKind::PreInstall, b"rm -rf /".to_vec());
        let out = tmp.path().join("evil2.yanpkg");
        let wp = w.write(&out, None).unwrap();
        p.pkg = PackageFile::open(&out).unwrap();
        p.sha256 = wp.sha256;
        assert!(eng.apply(plan(vec![p], vec![]), &DenyAll, false).is_err());
        assert!(eng.db.installed().unwrap().is_empty());
        assert_eq!(eng.db.current_generation().unwrap(), 0);
        assert!(Generations::new(&layout).list().is_empty());
        assert_eq!(eng.db.transactions(5).unwrap()[0].status, "failed");
    }

    #[test]
    fn conflicts_abort_and_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = Layout::rooted(&tmp.path().join("root"));
        layout.ensure().unwrap();
        let mut db = Db::open(&layout.db_path()).unwrap();
        {
            let mut eng = Engine::new(&layout, &mut db);
            eng.apply(
                plan(vec![pkg(tmp.path(), "a", "1.0", "a", None)], vec![]),
                &AllowAll,
                false,
            )
            .unwrap();
            // a package shipping bin/a too
            let stage = tmp.path().join("s-b");
            fs::create_dir_all(stage.join("bin")).unwrap();
            fs::write(stage.join("bin/a"), "b").unwrap();
            let m = Manifest::from_toml("[package]\nname = \"b\"\nversion = \"1.0\"\n").unwrap();
            let out = tmp.path().join("b.yanpkg");
            let wp = PackageWriter::new(m, &stage).write(&out, None).unwrap();
            let np = NewPackage {
                pkg: PackageFile::open(&out).unwrap(),
                sha256: wp.sha256,
                repo: "l".into(),
                explicit: true,
                signer: None,
            };
            let err = eng
                .apply(plan(vec![np], vec![]), &AllowAll, false)
                .unwrap_err()
                .to_string();
            assert!(err.contains("conflict"), "{err}");
            assert_eq!(
                fs::read_to_string(layout.profile().join("bin/a")).unwrap(),
                "a"
            );
        }
        // simulate a crash after DB commit but before activation: point profile back
        let gens = Generations::new(&layout);
        let mut eng = Engine::new(&layout, &mut db);
        eng.apply(
            plan(vec![pkg(tmp.path(), "c", "1.0", "c", None)], vec![]),
            &AllowAll,
            false,
        )
        .unwrap();
        gens.activate(1).unwrap();
        let mut j = Journal {
            txid: 99,
            phase: Phase::Planned,
            gen_from: 1,
            gen_to: 2,
            updated: 0,
            note: String::new(),
        };
        j.write(&layout, Phase::DbCommitted).unwrap();
        let rep = recover(&layout, &mut db).unwrap();
        assert!(!rep.actions.is_empty());
        assert_eq!(gens.current(), Some(2));
    }

    #[test]
    fn prune_and_gc() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = Layout::rooted(&tmp.path().join("root"));
        layout.ensure().unwrap();
        let mut db = Db::open(&layout.db_path()).unwrap();
        let mut eng = Engine::new(&layout, &mut db);
        eng.keep_generations = 2;
        for v in ["1.0", "2.0", "3.0", "4.0"] {
            eng.apply(
                plan(vec![pkg(tmp.path(), "p", v, v, None)], vec![]),
                &AllowAll,
                false,
            )
            .unwrap();
        }
        assert_eq!(eng.db.generations().unwrap().len(), 2);
        let gc = eng.collect_garbage().unwrap();
        assert_eq!(gc.entries_removed.len(), 2);
        assert!(eng.rollback_to(1, "x").is_err());
        assert!(eng.rollback_to(3, "x").is_ok());
    }
}
