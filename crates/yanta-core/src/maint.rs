//! Repositories, keys, verification, rollback, pins/holds, cleaning, doctor and repair.

use crate::ctx::{user, Error, Result, Yanta};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use yanta_db::RepoState;
use yanta_format::{Constraint, PackageFile};
use yanta_repository::{RepoConfig, SyncReport};
use yanta_security::{KeyPair, PublicKey};
use yanta_store::{Generations, Scope, Store};
use yanta_transaction::{Engine, TxLock, TxReport};

#[derive(Debug, Clone, Default)]
pub struct RepoAddOpts {
    pub priority: Option<i32>,
    pub key_file: Option<PathBuf>,
    pub key_ids: Vec<String>,
    pub threshold: Option<usize>,
    pub namespaces: Vec<String>,
    pub mirrors: Vec<String>,
    /// Package scopes granted to the repository key (`package:*` by default).
    pub package_scope: Option<String>,
    pub no_sync: bool,
    pub token_env: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepoStatus {
    pub config: RepoConfig,
    pub state: Option<RepoState>,
    pub packages: Option<usize>,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyResult {
    pub target: String,
    pub ok: bool,
    pub problems: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<yanta_security::SignatureStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub check: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CleanReport {
    pub cache_files_removed: usize,
    pub cache_bytes_freed: u64,
    pub generations_removed: Vec<i64>,
    pub store: Option<yanta_store::GcReport>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RepairReport {
    pub actions: Vec<String>,
    pub problems_remaining: Vec<String>,
}

fn check(name: &str, ok: Option<bool>, detail: impl Into<String>) -> Check {
    Check {
        check: name.into(),
        status: match ok {
            Some(true) => "ok",
            Some(false) => "fail",
            None => "warn",
        }
        .into(),
        detail: detail.into(),
    }
}

impl Yanta {
    // -- repositories -------------------------------------------------------

    pub fn repo_add(
        &mut self,
        name: &str,
        url: &str,
        o: RepoAddOpts,
    ) -> Result<(PathBuf, Option<SyncReport>)> {
        if self.repo_configs().iter().any(|c| c.name == name)
            || self.layout.repos_d().join(format!("{name}.toml")).exists()
        {
            return user(format!(
                "repository {name} already exists (use `yan repo remove {name}` first)"
            ));
        }
        let url = if url.starts_with('/') {
            format!("file://{url}")
        } else {
            url.to_string()
        };
        let mut cfg = RepoConfig::new(name, &url);
        if let Some(p) = o.priority {
            cfg.priority = p;
        }
        cfg.mirrors = o.mirrors;
        cfg.namespaces = o.namespaces;
        cfg.threshold = o.threshold.unwrap_or(1);
        cfg.keys = o.key_ids;
        cfg.token_env = o.token_env;
        cfg.validate()?;
        self.check_transport(&cfg)?;
        if let Some(kf) = &o.key_file {
            let text = fs::read_to_string(kf)
                .map_err(|e| Error::User(format!("{}: {e}", kf.display())))?;
            let mut k = PublicKey::from_toml(&text, &kf.display().to_string())?;
            let mut scopes = vec![format!("repo:{name}")];
            match o.package_scope.as_deref() {
                Some("none") => {}
                Some(s) => scopes.push(format!("package:{s}")),
                None => scopes.push("package:*".into()),
            }
            k.scopes = scopes;
            fs::write(
                self.layout
                    .trusted_keys_d()
                    .join(format!("{name}-{}.pub", k.key_id)),
                k.to_toml(),
            )?;
            if !cfg.keys.contains(&k.key_id) {
                cfg.keys.push(k.key_id.clone());
            }
            self.reload_trust()?;
        }
        let path = cfg.save(&self.layout.repos_d())?;
        let sync = if o.no_sync || self.opts.offline {
            None
        } else {
            match self.sync_one(&cfg) {
                Ok(r) => Some(r),
                Err(e) => {
                    self.warnings
                        .push(format!("repository added but the first sync failed: {e}"));
                    None
                }
            }
        };
        Ok((path, sync))
    }

    fn sync_one(&mut self, cfg: &RepoConfig) -> Result<SyncReport> {
        self.check_transport(cfg)?;
        let fetcher = self.fetcher()?;
        Ok(yanta_repository::sync(
            cfg,
            &fetcher,
            &self.trust,
            &self.db,
            &self.layout.repositories(),
        )?)
    }

    pub fn repo_remove(&mut self, name: &str) -> Result<()> {
        let p = self.layout.repos_d().join(format!("{name}.toml"));
        if !p.exists() {
            return user(format!("repository {name} does not exist"));
        }
        fs::remove_file(p)?;
        let local = self.layout.repositories().join(name);
        if local.exists() {
            fs::remove_dir_all(local)?;
        }
        self.db.delete_repo_state(name)?;
        if let Ok(rd) = fs::read_dir(self.layout.trusted_keys_d()) {
            for e in rd.flatten() {
                if e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{name}-"))
                {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        Ok(())
    }

    pub fn repo_list(&mut self) -> Result<Vec<RepoStatus>> {
        let (mut all, w) = RepoConfig::load_dir(&self.layout.repos_d());
        self.warnings.extend(w);
        all.sort_by_key(|c| std::cmp::Reverse(c.priority));
        let mut out = Vec::new();
        for c in all {
            let state = self.db.repo_state(&c.name)?;
            let loaded = yanta_repository::load_local(&c, &self.trust, &self.layout.repositories())
                .ok()
                .flatten();
            out.push(RepoStatus {
                packages: loaded.as_ref().map(|l| l.index.packages.len()),
                expired: loaded.as_ref().map(|l| l.expired).unwrap_or(false),
                state,
                config: c,
            });
        }
        Ok(out)
    }

    /// Sync repositories; returns per-repository results (errors as strings).
    pub fn repo_sync(
        &mut self,
        only: &[String],
    ) -> Result<Vec<std::result::Result<SyncReport, String>>> {
        let cfgs = self.repo_configs();
        if cfgs.is_empty() {
            self.warnings.push("no repositories configured; add one with `yan repo add <name> <url> --key <file.pub>`".into());
        }
        let mut out = Vec::new();
        for c in cfgs
            .iter()
            .filter(|c| only.is_empty() || only.contains(&c.name))
        {
            out.push(self.sync_one(c).map_err(|e| format!("{}: {e}", c.name)));
        }
        Ok(out)
    }

    /// Mirror a repository (index, signatures, delegations and every package) into `dest`.
    pub fn repo_mirror(&mut self, name: &str, dest: &Path) -> Result<usize> {
        let cfg = self
            .repo_configs()
            .into_iter()
            .find(|c| c.name == name)
            .ok_or_else(|| Error::User(format!("unknown repository {name}")))?;
        self.sync_one(&cfg)?;
        let loaded = yanta_repository::load_local(&cfg, &self.trust, &self.layout.repositories())?
            .ok_or_else(|| Error::Msg("sync produced no index".into()))?;
        fs::create_dir_all(dest.join("packages"))?;
        let local = self.layout.repositories().join(name);
        for f in ["index.json", "index.json.sig", "keys.json", "keys.json.sig"] {
            if local.join(f).exists() {
                fs::copy(local.join(f), dest.join(f))?;
            }
        }
        let reqs: Vec<_> = loaded
            .index
            .packages
            .iter()
            .map(|e| yanta_fetch::DownloadRequest {
                urls: yanta_repository::package_urls(&cfg, e),
                sha256: e.sha256.clone(),
                size: Some(e.size),
                dest: dest.join("packages").join(&e.filename),
                label: e.filename.clone(),
            })
            .collect();
        let n = reqs.len();
        self.fetcher()?.download_all(reqs)?;
        Ok(n)
    }

    pub fn measure_mirrors(&mut self) -> Result<Vec<(String, String, Option<u64>)>> {
        let fetcher = self.fetcher()?;
        let mut out = Vec::new();
        for c in self.repo_configs() {
            let urls: Vec<String> = c
                .base_urls()
                .iter()
                .map(|b| format!("{b}/index.json"))
                .collect();
            for (u, lat) in fetcher.measure_latency(&urls) {
                let base = u.trim_end_matches("/index.json").to_string();
                self.db.record_mirror(&base, lat, lat.is_none())?;
                out.push((c.name.clone(), base, lat));
            }
        }
        Ok(out)
    }

    // -- keys ---------------------------------------------------------------

    pub fn keys_dir_user() -> PathBuf {
        yanta_store::Layout::user().config.join("keys")
    }

    pub fn key_generate(
        &mut self,
        name: &str,
        dir: Option<PathBuf>,
        trust: bool,
    ) -> Result<(PathBuf, PathBuf, String)> {
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            || name.is_empty()
        {
            return user("key names may contain letters, digits, - and _");
        }
        let dir = dir.unwrap_or_else(Self::keys_dir_user);
        if dir.join(format!("{name}.key")).exists() {
            return user(format!("key {name} already exists in {}", dir.display()));
        }
        let kp = KeyPair::generate(name)?;
        let (k, p) = kp.save(&dir)?;
        if trust {
            fs::copy(
                &p,
                self.layout
                    .trusted_keys_d()
                    .join(format!("{name}-{}.pub", kp.key_id())),
            )?;
            self.reload_trust()?;
        }
        Ok((k, p, kp.key_id()))
    }

    pub fn load_signing_key(&self, spec: Option<&str>) -> Result<Option<KeyPair>> {
        let path = match spec {
            Some(s) if s.ends_with(".key") || s.contains('/') => PathBuf::from(s),
            Some(name) => Self::keys_dir_user().join(format!("{name}.key")),
            None => {
                let default = Self::keys_dir_user().join("default.key");
                if !default.exists() {
                    return Ok(None);
                }
                default
            }
        };
        if !path.exists() {
            return user(format!(
                "signing key {} not found (create one with `yan key generate`)",
                path.display()
            ));
        }
        Ok(Some(KeyPair::load(&path)?))
    }

    pub fn key_trust(
        &mut self,
        file: &Path,
        scopes: Vec<String>,
        expires_days: Option<i64>,
    ) -> Result<PublicKey> {
        let text = fs::read_to_string(file)
            .map_err(|e| Error::User(format!("{}: {e}", file.display())))?;
        let mut k = PublicKey::from_toml(&text, &file.display().to_string())?;
        if !scopes.is_empty() {
            k.scopes = scopes;
        }
        if let Some(d) = expires_days {
            k.expires = Some(yanta_security::now() + d * 86_400);
        }
        k.revoked = false;
        fs::write(
            self.layout
                .trusted_keys_d()
                .join(format!("{}-{}.pub", k.name, k.key_id)),
            k.to_toml(),
        )?;
        self.reload_trust()?;
        Ok(k)
    }

    pub fn key_revoke(&mut self, key_id: &str) -> Result<()> {
        let mut k = self
            .trust
            .get(key_id)
            .cloned()
            .ok_or_else(|| Error::User(format!("unknown key {key_id}")))?;
        k.revoked = true;
        // a revocation file that wins over any other copy
        fs::write(
            self.layout
                .trusted_keys_d()
                .join(format!("zz-revoked-{key_id}.pub")),
            k.to_toml(),
        )?;
        self.reload_trust()?;
        Ok(())
    }

    pub fn key_list(&self) -> Vec<PublicKey> {
        self.trust.keys().cloned().collect()
    }

    // -- verify ---------------------------------------------------------------

    pub fn verify_file(&mut self, path: &Path) -> Result<VerifyResult> {
        let trust = self.trust_for_verification()?;
        let pkg = PackageFile::open_with_limits(path, &self.extract_limits())?;
        let mut problems = Vec::new();
        let sig = match yanta_security::verify_package(&pkg, &trust) {
            Ok(v) => Some(v.signature),
            Err(e) => {
                problems.push(e.to_string());
                None
            }
        };
        if problems.is_empty() {
            if let Err(e) = pkg.list_payload(&self.extract_limits()) {
                problems.push(format!("payload: {e}"));
            }
        }
        let ok = problems.is_empty()
            && matches!(sig, Some(yanta_security::SignatureStatus::Valid { .. }));
        Ok(VerifyResult {
            target: path.display().to_string(),
            ok,
            problems,
            signature: sig,
        })
    }

    pub fn verify_installed(&self, names: &[String]) -> Result<Vec<VerifyResult>> {
        let store = Store::new(self.layout.store());
        let mut out = Vec::new();
        for p in self.db.installed()? {
            if !names.is_empty() && !names.contains(&p.name) {
                continue;
            }
            let problems: Vec<String> = store
                .verify(Path::new(&p.store_path))?
                .into_iter()
                .map(|v| format!("{}: {}", v.path, v.problem))
                .collect();
            out.push(VerifyResult {
                target: format!("{} {}", p.name, p.version),
                ok: problems.is_empty(),
                problems,
                signature: None,
            });
        }
        for n in names {
            if !out.iter().any(|r| r.target.starts_with(&format!("{n} "))) {
                return user(format!("{n} is not installed by Yanta"));
            }
        }
        Ok(out)
    }

    // -- rollback -------------------------------------------------------------

    /// `None` → previous generation; `Some(tx)` → state before transaction `tx`.
    pub fn rollback(
        &mut self,
        target_tx: Option<i64>,
        to_generation: Option<i64>,
    ) -> Result<TxReport> {
        let target = if let Some(g) = to_generation {
            g
        } else if let Some(tx) = target_tx {
            let t = self
                .db
                .transaction(tx)?
                .ok_or_else(|| Error::User(format!("transaction {tx} not found")))?;
            if t.backend != "yanta" {
                let support = yanta_backends::Kind::parse(&t.backend)
                    .map(|k| yanta_backends::NativeBackend::new(k).rollback_support());
                return user(format!(
                    "transaction {tx} was performed by the native {} backend; Yanta cannot reverse it. {}",
                    t.backend,
                    match support {
                        Some(yanta_backends::RollbackSupport::Full(d)) | Some(yanta_backends::RollbackSupport::Partial(d)) | Some(yanta_backends::RollbackSupport::None(d)) => d,
                        None => String::new(),
                    }
                ));
            }
            t.gen_from
                .ok_or_else(|| Error::User(format!("transaction {tx} did not change the system")))?
        } else {
            let current = self.db.current_generation()?;
            let gens: Vec<i64> = self
                .db
                .generations()?
                .into_iter()
                .map(|g| g.id)
                .filter(|g| *g < current)
                .collect();
            match gens.last() {
                Some(g) => *g,
                None if current > 0 => 0,
                None => return user("nothing to roll back"),
            }
        };
        let _lock = TxLock::acquire(
            &self.layout,
            self.opts.wait_lock_secs.map(Duration::from_secs),
        )?;
        let layout = self.layout.clone();
        let cmd = self.opts.command_line.clone();
        if target == 0 {
            // empty generation: everything removed
            let installed: Vec<String> = self.db.installed()?.into_iter().map(|p| p.name).collect();
            let mut engine = Engine::new(&layout, &mut self.db);
            struct Skip;
            impl yanta_transaction::HookDecider for Skip {
                fn decide(
                    &self,
                    _: &yanta_transaction::HookRequest,
                ) -> yanta_transaction::HookDecision {
                    yanta_transaction::HookDecision::Skip
                }
            }
            let plan = yanta_transaction::TxPlan {
                kind: "rollback".into(),
                command: cmd,
                install: vec![],
                remove: installed,
                mark_explicit: vec![],
                mark_dependency: vec![],
            };
            return Ok(engine.apply(plan, &Skip, false)?);
        }
        let mut engine = Engine::new(&layout, &mut self.db);
        Ok(engine.rollback_to(target, &cmd)?)
    }

    pub fn generations(&self) -> Result<(i64, Vec<yanta_db::GenerationRecord>)> {
        Ok((self.db.current_generation()?, self.db.generations()?))
    }

    // -- pins / holds ---------------------------------------------------------

    pub fn pin(&mut self, name: &str, spec: Option<&str>) -> Result<String> {
        let spec = match spec {
            Some(s) => {
                Constraint::parse(s).map_err(|e| Error::User(e.to_string()))?;
                s.to_string()
            }
            None => match self.db.get(name)? {
                Some(p) => format!("={}", p.version),
                None => {
                    return user(format!(
                        "{name} is not installed; give a constraint, e.g. `yan pin {name} '<2'`"
                    ))
                }
            },
        };
        self.db.pin(name, &spec)?;
        Ok(spec)
    }

    pub fn unpin(&mut self, name: &str) -> Result<bool> {
        Ok(self.db.unpin(name)?)
    }

    /// Hold a package. Native packages are held through the native tool where supported.
    pub fn hold(&mut self, name: &str, on: bool) -> Result<String> {
        if self.db.get(name)?.is_some() || self.layout.scope != Scope::System {
            if on {
                self.db.hold(name)?;
            } else if !self.db.unhold(name)? {
                return user(format!("{name} is not held"));
            }
            return Ok("yanta".into());
        }
        let nb = self
            .native()
            .ok_or_else(|| Error::User(format!("{name} is not installed")))?;
        let mapped = yanta_backends::map_name(name, &self.system, &self.config.mapping).native;
        let argv: Vec<String> = match (nb.kind, on) {
            (yanta_backends::Kind::Apt, true) => vec!["apt-mark".into(), "hold".into(), mapped],
            (yanta_backends::Kind::Apt, false) => vec!["apt-mark".into(), "unhold".into(), mapped],
            (yanta_backends::Kind::Dnf, true) => vec!["dnf".into(), "versionlock".into(), "add".into(), mapped],
            (yanta_backends::Kind::Dnf, false) => vec!["dnf".into(), "versionlock".into(), "delete".into(), mapped],
            (yanta_backends::Kind::Zypper, true) => vec!["zypper".into(), "addlock".into(), mapped],
            (yanta_backends::Kind::Zypper, false) => vec!["zypper".into(), "removelock".into(), mapped],
            (k, _) => return user(format!("holding native packages is not supported for {} (pacman: use IgnorePkg in pacman.conf)", k.name())),
        };
        let cmd = yanta_backends::Cmd {
            argv,
            env: vec![],
            needs_root: true,
            cwd: None,
        };
        nb.run(&[cmd], self.elevation().as_deref())?;
        Ok(nb.name().into())
    }

    // -- clean ----------------------------------------------------------------

    pub fn clean(&mut self, all: bool) -> Result<CleanReport> {
        let _lock = TxLock::acquire(
            &self.layout,
            self.opts.wait_lock_secs.map(Duration::from_secs),
        )?;
        let mut rep = CleanReport::default();
        let keep: HashSet<String> = if all {
            HashSet::new()
        } else {
            self.db
                .installed()?
                .into_iter()
                .map(|p| format!("{}.yanpkg", p.pkg_sha256))
                .collect()
        };
        if let Ok(rd) = fs::read_dir(self.layout.package_cache()) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if !keep.contains(&n) {
                    rep.cache_bytes_freed += e.metadata().map(|m| m.len()).unwrap_or(0);
                    let _ = fs::remove_file(e.path());
                    rep.cache_files_removed += 1;
                }
            }
        }
        let layout = self.layout.clone();
        let keep_gen = self.config.general.keep_generations;
        let mut engine = Engine::new(&layout, &mut self.db);
        engine.keep_generations = if all { 1 } else { keep_gen };
        rep.generations_removed = engine.prune_generations()?;
        rep.store = Some(engine.collect_garbage()?);
        Ok(rep)
    }

    // -- doctor / repair --------------------------------------------------------

    pub fn doctor(&mut self) -> Result<Vec<Check>> {
        let mut c = Vec::new();
        let s = &self.system;
        c.push(check(
            "system",
            Some(true),
            format!(
                "{} ({}, {} {}, kernel {})",
                s.name,
                s.arch,
                s.libc,
                s.libc_version.clone().unwrap_or_default(),
                s.kernel
            ),
        ));
        c.push(check(
            "scope",
            Some(true),
            format!(
                "{:?} — state {}",
                self.layout.scope,
                self.layout.state.display()
            )
            .to_lowercase(),
        ));
        match self.native() {
            Some(nb) => c.push(check(
                "native backend",
                Some(true),
                format!("{} (rollback: {:?})", nb.name(), nb.rollback_support()),
            )),
            None => c.push(check(
                "native backend",
                None,
                "no supported native package manager found",
            )),
        }
        let ints = self.db.integrity_check()?;
        c.push(check(
            "database",
            Some(ints.is_empty()),
            if ints.is_empty() {
                "integrity ok".into()
            } else {
                ints.join("; ")
            },
        ));
        let pending = self.db.pending_transactions()?;
        c.push(check(
            "transactions",
            if pending.is_empty() { Some(true) } else { None },
            if pending.is_empty() {
                "no interrupted transactions".into()
            } else {
                format!(
                    "{} interrupted transaction(s); run `yan repair`",
                    pending.len()
                )
            },
        ));
        let gens = Generations::new(&self.layout);
        let dbg = self.db.current_generation()?;
        let prof = gens.current();
        let ok = (dbg == 0 && prof.is_none()) || prof == Some(dbg);
        c.push(check(
            "profile",
            Some(ok),
            format!("database generation {dbg}, profile -> {:?}", prof),
        ));
        let bin = self.layout.profile().join("bin");
        let in_path = std::env::var("PATH")
            .unwrap_or_default()
            .split(':')
            .any(|p| Path::new(p) == bin);
        c.push(check(
            "PATH",
            if in_path { Some(true) } else { None },
            if in_path {
                format!("{} is on PATH", bin.display())
            } else {
                format!("add {} to PATH (e.g. `eval \"$(yan env)\"`)", bin.display())
            },
        ));
        let nkeys = self.trust.keys().filter(|k| !k.revoked).count();
        c.push(check(
            "trust store",
            if nkeys > 0 { Some(true) } else { None },
            format!(
                "{nkeys} trusted key(s) in {}",
                self.layout.trusted_keys_d().display()
            ),
        ));
        let repos = self.repo_list()?;
        if repos.is_empty() {
            c.push(check("repositories", None, "none configured"));
        }
        let now = yanta_security::now();
        for r in &repos {
            let detail = match &r.state {
                None => ("never synced".to_string(), None),
                Some(st) if r.expired => (
                    format!("metadata expired (version {})", st.index_version),
                    Some(false),
                ),
                Some(st) if st.expires - now < 86_400 => (
                    format!("metadata expires in {}h", (st.expires - now) / 3600),
                    None,
                ),
                Some(st) => (
                    format!(
                        "version {}, {} packages, synced {}",
                        st.index_version,
                        r.packages.unwrap_or(0),
                        crate::fmt_time(st.synced)
                    ),
                    Some(true),
                ),
            };
            let insecure = r.config.is_insecure_transport();
            c.push(check(
                &format!("repo {}", r.config.name),
                if insecure && detail.1 == Some(true) {
                    None
                } else {
                    detail.1
                },
                format!(
                    "{}{}",
                    detail.0,
                    if insecure { " (plain HTTP)" } else { "" }
                ),
            ));
        }
        let iso = yanta_sandbox::available_isolation();
        c.push(check(
            "script sandbox",
            if iso == yanta_sandbox::Isolation::Bubblewrap { Some(true) } else if self.config.security.require_sandbox { Some(false) } else { None },
            match iso {
                yanta_sandbox::Isolation::Bubblewrap => "bubblewrap namespaces available".to_string(),
                _ => "bubblewrap unavailable; using restricted mode (install bubblewrap for full isolation)".to_string(),
            },
        ));
        let log = yanta_security::AuditLog::new(self.layout.audit_log());
        match log.verify() {
            Ok(n) => c.push(check(
                "audit log",
                Some(true),
                format!("{n} records, hash chain intact"),
            )),
            Err(e) => c.push(check("audit log", Some(false), e.to_string())),
        }
        let st = unsafe {
            let mut s: libc::statvfs = std::mem::zeroed();
            let p =
                std::ffi::CString::new(self.layout.state.as_os_str().as_encoded_bytes()).unwrap();
            (libc::statvfs(p.as_ptr(), &mut s) == 0).then(|| s.f_bavail as u64 * s.f_frsize as u64)
        };
        if let Some(free) = st {
            let status = if free > 1 << 30 {
                Some(true)
            } else if free > 256 << 20 {
                None
            } else {
                Some(false)
            };
            c.push(check(
                "disk space",
                status,
                format!(
                    "{} free on {}",
                    crate::human_bytes(free),
                    self.layout.state.display()
                ),
            ));
        }
        if now < 1_700_000_000 {
            c.push(check(
                "clock",
                Some(false),
                "system clock looks wrong; metadata expiry checks will misbehave",
            ));
        }
        let broken: usize = self.verify_installed(&[])?.iter().filter(|r| !r.ok).count();
        c.push(check(
            "installed files",
            Some(broken == 0),
            if broken == 0 {
                "all store entries verified".into()
            } else {
                format!("{broken} package(s) modified or damaged; run `yan repair`")
            },
        ));
        Ok(c)
    }

    pub fn repair(&mut self) -> Result<RepairReport> {
        let _lock = TxLock::acquire(
            &self.layout,
            self.opts.wait_lock_secs.map(Duration::from_secs),
        )?;
        let mut rep = RepairReport::default();
        // 1. journals / profile
        let rec = yanta_transaction::recover(&self.layout, &mut self.db)?;
        rep.actions.extend(rec.actions);
        // 2. database integrity → rebuild from the active generation record
        let gens_probe = Generations::new(&self.layout);
        let lost = self.db.current_generation()? == 0 && gens_probe.current().is_some();
        if lost || !self.db.integrity_check()?.is_empty() {
            let gens = Generations::new(&self.layout);
            let current = gens.current().ok_or_else(|| {
                Error::Msg(
                    "database is corrupt and no active generation exists to rebuild from".into(),
                )
            })?;
            let raw = gens
                .record(current)
                .ok_or_else(|| Error::Msg("active generation has no record".into()))?;
            let record: yanta_db::GenerationRecord =
                serde_json::from_slice(&raw).map_err(|e| Error::Msg(e.to_string()))?;
            let dbp = self.layout.db_path();
            let backup = dbp.with_extension(format!("replaced-{}", yanta_security::now()));
            fs::rename(&dbp, &backup)?;
            for ext in ["db-wal", "db-shm"] {
                let _ = fs::remove_file(dbp.with_extension(ext));
            }
            self.db = yanta_db::Db::open(&dbp)?;
            let store = Store::new(self.layout.store());
            let mut files = std::collections::BTreeMap::new();
            for p in &record.packages {
                files.insert(p.name.clone(), store.files(Path::new(&p.store_path))?);
            }
            self.db.commit_state(&record.packages, &files, &record)?;
            rep.actions.push(format!(
                "rebuilt the database from generation {current} (previous copy kept at {})",
                backup.display()
            ));
        }
        // 3. damaged store entries → re-extract from cached packages
        let store = Store::new(self.layout.store());
        for p in self.db.installed()? {
            let entry = PathBuf::from(&p.store_path);
            let problems = store.verify(&entry)?;
            if problems.is_empty() {
                continue;
            }
            let cached = self
                .layout
                .package_cache()
                .join(format!("{}.yanpkg", p.pkg_sha256));
            if !cached.exists() || yanta_format::sha256_file(&cached)?.0 != p.pkg_sha256 {
                rep.problems_remaining.push(format!("{} {}: damaged and no verified cached package to restore from (reinstall with `yan install --reinstall {}`)", p.name, p.version, p.name));
                continue;
            }
            let pkg = PackageFile::open_with_limits(&cached, &self.extract_limits())?;
            store.remove_entry(&entry)?;
            store.add(&pkg, &p.pkg_sha256, &self.extract_limits())?;
            rep.actions.push(format!(
                "restored {} {} from the package cache ({} problem(s))",
                p.name,
                p.version,
                problems.len()
            ));
        }
        // 4. missing generation directory
        let gens = Generations::new(&self.layout);
        let cur = self.db.current_generation()?;
        if cur > 0 && !gens.path(cur).is_dir() {
            if let Some(g) = self.db.generation(cur)? {
                let members: Vec<yanta_store::ProfileMember> = g
                    .packages
                    .iter()
                    .map(|p| yanta_store::ProfileMember {
                        name: p.name.clone(),
                        entry: PathBuf::from(&p.store_path),
                        exports: yanta_format::Manifest::from_toml(&p.manifest)
                            .map(|m| m.install.exports)
                            .unwrap_or_default(),
                    })
                    .collect();
                gens.build(
                    cur,
                    &members,
                    &serde_json::to_vec_pretty(&g).unwrap_or_default(),
                )?;
                gens.activate(cur)?;
                rep.actions.push(format!("rebuilt generation {cur}"));
            }
        }
        if rep.actions.is_empty() && rep.problems_remaining.is_empty() {
            rep.actions.push("nothing to repair".into());
        }
        Ok(rep)
    }

    // -- download -------------------------------------------------------------

    pub fn download(
        &mut self,
        specs: &[String],
        dest: &Path,
        with_deps: bool,
        backend: Option<&str>,
    ) -> Result<Vec<PathBuf>> {
        fs::create_dir_all(dest)?;
        let choice = crate::ops::BackendChoice::parse(backend)?;
        let repos = self.loaded_repos()?;
        let mut out = Vec::new();
        let mut native = Vec::new();
        let mut reqs = Vec::new();
        for s in specs {
            let spec = crate::ops::parse_spec(s)?;
            let mut names: Vec<(String, Constraint)> =
                vec![(spec.name.clone(), spec.constraint.clone())];
            if with_deps && choice != crate::ops::BackendChoice::Native {
                if let Ok((nodes, _)) = self.dependency_closure(&spec.name) {
                    names = nodes
                        .into_iter()
                        .map(|(n, v)| {
                            (
                                n,
                                Constraint::parse(&format!("={v}"))
                                    .unwrap_or_else(|_| Constraint::any()),
                            )
                        })
                        .collect();
                }
            }
            let mut found_any = false;
            for (n, c) in names {
                let best = repos
                    .iter()
                    .flat_map(|r| r.index.packages.iter().map(move |e| (r, e)))
                    .filter(|(r, e)| {
                        e.name == n
                            && c.matches(&e.version)
                            && (spec.repo.is_none()
                                || spec.repo.as_deref() == Some(r.config.name.as_str()))
                    })
                    .filter(|(_, e)| e.arch == "any" || e.arch == self.system.arch)
                    .max_by(|a, b| a.1.version.cmp(&b.1.version));
                if let Some((r, e)) = best.filter(|_| choice != crate::ops::BackendChoice::Native) {
                    found_any = true;
                    reqs.push(yanta_fetch::DownloadRequest {
                        urls: yanta_repository::package_urls(&r.config, e),
                        sha256: e.sha256.clone(),
                        size: Some(e.size),
                        dest: dest.join(&e.filename),
                        label: e.filename.clone(),
                    });
                }
            }
            if !found_any {
                native.push(spec.name.clone());
            }
        }
        if !reqs.is_empty() {
            for r in self.fetcher()?.download_all(reqs)? {
                out.push(r.dest);
            }
        }
        if !native.is_empty() {
            let nb = self.native().ok_or_else(|| {
                Error::User(format!(
                    "not found in Yanta repositories: {}",
                    native.join(", ")
                ))
            })?;
            let mapped: Vec<String> = native
                .iter()
                .map(|n| yanta_backends::map_name(n, &self.system, &self.config.mapping).native)
                .collect();
            let cmds = nb.download_cmds(&mapped, &dest.display().to_string())?;
            nb.run(&cmds, self.elevation().as_deref())?;
            out.push(dest.to_path_buf());
        }
        Ok(out)
    }
}
