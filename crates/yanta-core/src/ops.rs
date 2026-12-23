//! Planning and committing install / remove / upgrade / autoremove.
//!
//! Every mutation is two-phase: `plan_*` resolves and checks everything
//! without touching the system (this is also `--dry-run`), then `commit`
//! executes the plan.

use crate::config::ScriptPolicy;
use crate::ctx::{user, Error, Options, Prompter, Result, Yanta};
use crate::pool::{compat_problem, LocalPkg, PoolInfo, Source, LOCAL_REPO};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use yanta_backends::{map_name, Cmd, GpuPreflight, NativeBackend, NativeOpts, RollbackSupport};
use yanta_db::InstalledPackage;
use yanta_format::{Constraint, Manifest, PackageFile, Version};
use yanta_repository::LoadedRepo;
use yanta_resolver::{Dep, Job, Solution, Upgrade};
use yanta_security::{SignatureStatus, TrustStore};
use yanta_store::Scope;
use yanta_transaction::{
    Engine, HookDecider, HookDecision, HookRequest, NewPackage, TxLock, TxPlan, TxReport,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendChoice {
    Auto,
    Yanta,
    Native,
}

impl BackendChoice {
    pub fn parse(s: Option<&str>) -> Result<Self> {
        Ok(match s.unwrap_or("auto") {
            "auto" => BackendChoice::Auto,
            "yanta" => BackendChoice::Yanta,
            "native" | "apt" | "dnf" | "pacman" | "zypper" | "apk" | "portage" | "nix" => {
                BackendChoice::Native
            }
            other => {
                return user(format!(
                    "unknown backend {other:?} (use auto, yanta or native)"
                ))
            }
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct InstallOpts {
    pub backend: Option<String>,
    pub with_optional: bool,
    pub with_system_deps: bool,
    pub reinstall: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanItem {
    pub action: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub repo: String,
    pub backend: String,
    pub download_size: u64,
    pub installed_size: u64,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeAction {
    pub backend: String,
    pub operation: String,
    pub packages: Vec<String>,
    pub notes: Vec<String>,
    pub commands: Vec<String>,
    pub rollback: RollbackSupport,
    /// Run before the Yanta transaction (system dependencies).
    pub before_yanta: bool,
    #[serde(skip)]
    cmds: Vec<Cmd>,
    #[serde(skip)]
    kind: yanta_backends::Kind,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemDepStatus {
    pub required_by: String,
    pub logical: String,
    pub native: String,
    pub installed: bool,
}

#[derive(Debug, Clone)]
struct FetchItem {
    name: String,
    version: String,
    urls: Vec<String>,
    sha256: String,
    size: u64,
    explicit: bool,
    repo: String,
    local: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Plan {
    pub kind: String,
    pub items: Vec<PlanItem>,
    pub native: Vec<NativeAction>,
    pub system_deps: Vec<SystemDepStatus>,
    pub download_bytes: u64,
    pub installed_delta: i64,
    pub cycles: Vec<Vec<String>>,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu: Option<GpuPreflight>,
    #[serde(skip)]
    fetch: Vec<FetchItem>,
    #[serde(skip)]
    remove: Vec<String>,
    #[serde(skip)]
    mark_explicit: Vec<String>,
    #[serde(skip)]
    mark_dependency: Vec<String>,
    #[serde(skip)]
    purge: Vec<String>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
            && self.native.is_empty()
            && self.mark_explicit.is_empty()
            && self.mark_dependency.is_empty()
    }
    pub fn yanta_changes(&self) -> bool {
        !self.fetch.is_empty()
            || !self.remove.is_empty()
            || !self.mark_explicit.is_empty()
            || !self.mark_dependency.is_empty()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeResult {
    pub backend: String,
    pub operation: String,
    pub packages: Vec<String>,
    pub transaction: i64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CommitReport {
    pub yanta: Option<TxReport>,
    pub native: Vec<NativeResult>,
    pub snapshot: Option<String>,
    pub warnings: Vec<String>,
    pub verified_packages: Vec<yanta_security::PackageVerification>,
}

/// A parsed command-line package spec.
#[derive(Debug, Clone)]
pub struct PkgSpec {
    pub raw: String,
    pub name: String,
    pub constraint: Constraint,
    pub repo: Option<String>,
    pub local: Option<PathBuf>,
}

pub fn parse_spec(s: &str) -> Result<PkgSpec> {
    let raw = s.trim();
    if raw.ends_with(".yanpkg")
        || raw.starts_with("./")
        || raw.starts_with('/')
        || raw.starts_with("../")
    {
        return Ok(PkgSpec {
            raw: raw.into(),
            name: String::new(),
            constraint: Constraint::any(),
            repo: None,
            local: Some(PathBuf::from(raw)),
        });
    }
    let (repo, rest) = match raw.split_once('/') {
        Some((r, n)) if yanta_repository::validate_repo_name(r) => (Some(r.to_string()), n),
        _ => (None, raw),
    };
    let idx = rest
        .find(['@', '<', '>', '=', '!', '^', '~'])
        .unwrap_or(rest.len());
    let name = rest[..idx].trim().to_ascii_lowercase();
    let mut cons = rest[idx..].trim();
    let constraint = if let Some(v) = cons.strip_prefix('@') {
        cons = v.trim();
        let parts = Version::parse(cons)
            .map_err(|e| Error::User(e.to_string()))?
            .numeric_parts();
        if parts.len() >= 3 {
            Constraint::parse(&format!("={cons}"))
        } else {
            Constraint::parse(&format!("{cons}.*"))
        }
    } else {
        Constraint::parse(cons)
    }
    .map_err(|e| Error::User(e.to_string()))?;
    yanta_format::manifest::validate_name(&name).map_err(|e| Error::User(e.to_string()))?;
    Ok(PkgSpec {
        raw: raw.into(),
        name,
        constraint,
        repo,
        local: None,
    })
}

pub struct Decider<'a> {
    pub policy: ScriptPolicy,
    pub opts: &'a Options,
    pub prompter: &'a dyn Prompter,
}

impl HookDecider for Decider<'_> {
    fn decide(&self, req: &HookRequest) -> HookDecision {
        if self.opts.no_scripts || self.policy == ScriptPolicy::Deny {
            if !self.opts.no_scripts {
                self.prompter.notice(&format!(
                    "skipping {} script of {} (security.scripts = deny)",
                    req.kind, req.package
                ));
            }
            return HookDecision::Skip;
        }
        if self.opts.allow_scripts {
            return HookDecision::Run;
        }
        let ask = || {
            if !self.opts.interactive {
                self.prompter.notice(&format!(
                    "skipping {} script of {} (non-interactive; pass --allow-scripts to run package scripts)",
                    req.kind, req.package
                ));
                return HookDecision::Skip;
            }
            self.prompter.notice(&format!(
                "── {} script of {} {} (sha256 {}, signer {}, network {}) ──\n{}\n──",
                req.kind,
                req.package,
                req.version,
                &req.sha256[..16],
                req.signer.as_deref().unwrap_or("none/untrusted"),
                if req.network { "allowed" } else { "blocked" },
                req.preview
            ));
            if self
                .prompter
                .confirm("Run this script in the sandbox?", false)
            {
                HookDecision::Run
            } else {
                HookDecision::Skip
            }
        };
        match self.policy {
            ScriptPolicy::Deny => HookDecision::Skip,
            ScriptPolicy::Allow => HookDecision::Run,
            ScriptPolicy::Trusted if req.signer.is_some() => HookDecision::Run,
            _ => ask(),
        }
    }
}

fn installed_size_of(p: &InstalledPackage) -> u64 {
    Manifest::from_toml(&p.manifest)
        .ok()
        .and_then(|m| m.package.installed_size)
        .unwrap_or(0)
}

impl Yanta {
    fn native_allowed(&self, choice: BackendChoice) -> bool {
        match choice {
            BackendChoice::Native => true,
            BackendChoice::Yanta => false,
            BackendChoice::Auto => {
                self.layout.scope == Scope::System
                    && self
                        .config
                        .general
                        .backend_preference
                        .iter()
                        .any(|b| b == "native")
            }
        }
    }

    /// Per-user installs search only Yanta repositories by default. When a requested package is
    /// in none of them, say how to ask the distribution's package manager instead.
    fn with_native_hint(&self, e: Error, choice: BackendChoice, unknown: &[String]) -> Error {
        use yanta_resolver::ResolveError::Unsatisfiable;
        if choice != BackendChoice::Auto || self.layout.scope != Scope::User || unknown.is_empty() {
            return e;
        }
        match (e, self.native()) {
            (Error::Resolve(Unsatisfiable(msg)), Some(nb)) => {
                let names = unknown.join(" ");
                Error::Resolve(Unsatisfiable(format!(
                    "{msg}\n  hint: per-user installs search only Yanta repositories; {names} may be available from {}. Try:\n    yan install {names} --backend native",
                    nb.name()
                )))
            }
            (e, _) => e,
        }
    }

    fn require_native(&self) -> Result<NativeBackend> {
        match self.native() {
            Some(n) => Ok(n),
            None => user("no supported native package manager was found on this system"),
        }
    }

    fn native_action(
        &self,
        nb: NativeBackend,
        operation: &str,
        requested: &[String],
        before: bool,
    ) -> Result<NativeAction> {
        let mut notes = Vec::new();
        let mut packages = Vec::new();
        for r in requested {
            let m = map_name(r, &self.system, &self.config.mapping);
            if m.native != m.requested {
                notes.push(format!("{} → {} ({})", m.requested, m.native, m.source));
            }
            if let Some(n) = m.note {
                notes.push(format!("{}: {n}", m.requested));
            }
            packages.push(m.native);
        }
        let o = NativeOpts {
            assume_yes: true,
            dry_run: false,
            offline: self.opts.offline,
            download_dir: None,
        };
        let cmds = match operation {
            "install" => nb.install_cmds(&packages, &o)?,
            "remove" => nb.remove_cmds(&packages, false, &o)?,
            "purge" => nb.remove_cmds(&packages, true, &o)?,
            "upgrade" => nb.upgrade_cmds(false, &o)?,
            "upgrade-security" => nb.upgrade_cmds(true, &o)?,
            "update" => nb.update_cmds()?,
            "autoremove" => nb.autoremove_cmds(&o)?,
            "clean" => nb.clean_cmds(),
            other => return user(format!("unsupported native operation {other}")),
        };
        if self.system.immutable_os
            && matches!(
                operation,
                "install" | "remove" | "purge" | "upgrade" | "upgrade-security"
            )
        {
            notes.push(
                "image-based OS: changes may require rpm-ostree / a reboot to take effect".into(),
            );
        }
        Ok(NativeAction {
            backend: nb.name().into(),
            operation: operation.into(),
            packages,
            notes,
            commands: cmds.iter().map(|c| c.display()).collect(),
            rollback: nb.rollback_support(),
            before_yanta: before,
            cmds,
            kind: nb.kind,
        })
    }

    fn pins_and_holds(&self) -> Result<(HashMap<String, Constraint>, HashSet<String>)> {
        let mut pins = HashMap::new();
        for (n, s) in self.db.pins()? {
            if let Ok(c) = Constraint::parse(&s) {
                pins.insert(n, c);
            }
        }
        Ok((pins, self.db.holds()?.into_iter().collect()))
    }

    fn load_local(
        &self,
        path: &Path,
        trust: &TrustStore,
        verified: &mut Vec<yanta_security::PackageVerification>,
    ) -> Result<LocalPkg> {
        let path = path
            .canonicalize()
            .map_err(|e| Error::User(format!("{}: {e}", path.display())))?;
        let pkg = PackageFile::open_with_limits(&path, &self.extract_limits())?;
        let v = yanta_security::verify_package(&pkg, trust)?;
        yanta_security::enforce(&v, &self.signature_policy(), pkg.manifest.security.signature_required, true).map_err(|e| {
            Error::Security(match e {
                yanta_security::SecurityError::Signature(m) => yanta_security::SecurityError::Signature(format!(
                    "{m}\n  hint: trust the publisher with `yan key trust <key.pub>` or pass --allow-untrusted for this local file"
                )),
                other => other,
            })
        })?;
        verified.push(v);
        let (sha256, _) = yanta_format::sha256_file(&path)?;
        Ok(LocalPkg {
            path,
            sha256,
            manifest: pkg.manifest.clone(),
        })
    }

    fn mirror_ranked(&self, urls: Vec<String>) -> Vec<String> {
        let stats: HashMap<String, (Option<u64>, u64)> = self
            .db
            .mirror_stats()
            .map(|m| m.into_iter().collect())
            .unwrap_or_default();
        if stats.is_empty() {
            return urls;
        }
        // rank by base URL statistics
        let bases: Vec<String> = urls
            .iter()
            .map(|u| {
                u.rsplit_once("/packages/")
                    .map(|(b, _)| b.to_string())
                    .unwrap_or_else(|| u.clone())
            })
            .collect();
        let ranked = yanta_fetch::rank_mirrors(&bases, &stats);
        ranked
            .iter()
            .filter_map(|b| urls.iter().find(|u| u.starts_with(b.as_str())))
            .cloned()
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn solve_yanta(
        &mut self,
        info: &PoolInfo,
        requests: Vec<Dep>,
        keep: Vec<String>,
        upgrade: Upgrade,
        forbid: HashSet<String>,
        include_optional: bool,
        prefer_security: bool,
    ) -> Result<Solution> {
        let (pins, holds) = self.pins_and_holds()?;
        let mut job = Job::new(&self.system.arch);
        job.requests = requests;
        job.keep = keep;
        job.pins = pins;
        job.holds = holds;
        job.upgrade = upgrade;
        job.forbid = forbid;
        job.include_optional = include_optional;
        job.prefer_security = prefer_security;
        job.strict_priority = self.config.security.strict_repo_priority;
        yanta_resolver::solve(&info.pool, &job).map_err(|e| {
            let mut msg = e.to_string();
            if !info.excluded.is_empty() {
                msg.push_str("\n  note: some candidates were excluded:\n");
                for x in info.excluded.iter().take(10) {
                    msg.push_str(&format!("    - {x}\n"));
                }
            }
            Error::Resolve(yanta_resolver::ResolveError::Unsatisfiable(
                msg.trim_end().to_string(),
            ))
        })
    }

    /// Turn a solution into plan items + downloads.
    #[allow(clippy::too_many_arguments)]
    fn diff_into_plan(
        &mut self,
        plan: &mut Plan,
        info: &PoolInfo,
        sol: &Solution,
        repos: &[LoadedRepo],
        installed: &[InstalledPackage],
        explicit: &HashSet<String>,
        reinstall: &HashSet<String>,
        advisories: &[yanta_audit::Advisory],
    ) -> Result<()> {
        let inst: BTreeMap<&str, &InstalledPackage> =
            installed.iter().map(|p| (p.name.as_str(), p)).collect();
        let mut selected_names = HashSet::new();
        let threshold = self.config.severity_threshold();
        let mut blocked = Vec::new();
        for &id in &sol.order {
            let cand = info.pool.get(id);
            selected_names.insert(cand.name.clone());
            let reason = sol.reasons.get(&id).cloned().unwrap_or_default();
            let (repo_name, urls, sha256, size, isize, deprecated, local) = match &info.sources[id]
            {
                Source::Installed(p) => {
                    if explicit.contains(&p.name) && !p.explicit {
                        plan.mark_explicit.push(p.name.clone());
                    }
                    if !reinstall.contains(&p.name) {
                        continue;
                    }
                    // reinstall from the matching repository entry if available
                    let found = repos.iter().find_map(|r| {
                        r.index
                            .packages
                            .iter()
                            .find(|e| {
                                e.name == p.name
                                    && e.version.as_str() == p.version
                                    && e.sha256 == p.pkg_sha256
                            })
                            .map(|e| (r, e))
                    });
                    match found {
                        Some((r, e)) => (
                            r.config.name.clone(),
                            yanta_repository::package_urls(&r.config, e),
                            e.sha256.clone(),
                            e.size,
                            e.installed_size,
                            e.deprecated.clone(),
                            None,
                        ),
                        None => {
                            let cached = self
                                .layout
                                .package_cache()
                                .join(format!("{}.yanpkg", p.pkg_sha256));
                            if !cached.exists() {
                                return user(format!(
                                    "cannot reinstall {}: original package is no longer available",
                                    p.name
                                ));
                            }
                            (
                                p.repo.clone(),
                                vec![],
                                p.pkg_sha256.clone(),
                                0,
                                installed_size_of(p),
                                None,
                                Some(cached),
                            )
                        }
                    }
                }
                Source::Repo { repo, entry } => {
                    let r = &repos[*repo];
                    (
                        r.config.name.clone(),
                        self.mirror_ranked(yanta_repository::package_urls(&r.config, entry)),
                        entry.sha256.clone(),
                        entry.size,
                        entry.installed_size,
                        entry.deprecated.clone(),
                        None,
                    )
                }
                Source::Local {
                    path,
                    sha256,
                    manifest,
                } => (
                    LOCAL_REPO.to_string(),
                    vec![],
                    sha256.clone(),
                    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
                    manifest.package.installed_size.unwrap_or(0),
                    None,
                    Some(path.clone()),
                ),
            };
            let old = inst.get(cand.name.as_str()).copied();
            if let Some(o) = old {
                if o.pkg_sha256 == sha256 && !reinstall.contains(&o.name) {
                    continue;
                }
            }
            let to = cand.version.to_string();
            let action = match old {
                None => "install",
                Some(o) => match Version::parse(&o.version).map(|ov| cand.version.cmp(&ov)) {
                    Ok(std::cmp::Ordering::Greater) => "upgrade",
                    Ok(std::cmp::Ordering::Less) => "downgrade",
                    _ => "reinstall",
                },
            };
            let advs: Vec<&yanta_audit::Advisory> = advisories
                .iter()
                .filter(|a| a.affects(&cand.name, &cand.version))
                .collect();
            if let Some(t) = threshold {
                for a in &advs {
                    if a.severity >= t {
                        blocked.push(format!(
                            "{} {}: {} ({}) {}",
                            cand.name, to, a.id, a.severity, a.summary
                        ));
                    }
                }
            }
            if let Some(d) = &deprecated {
                plan.warnings
                    .push(format!("{} {} is deprecated: {d}", cand.name, to));
            }
            let cached = self.layout.package_cache().join(format!("{sha256}.yanpkg"));
            plan.download_bytes += if local.is_some() || cached.exists() {
                0
            } else {
                size
            };
            plan.installed_delta +=
                isize as i64 - old.map(|o| installed_size_of(o) as i64).unwrap_or(0);
            plan.items.push(PlanItem {
                action: action.into(),
                name: cand.name.clone(),
                from: old.map(|o| o.version.clone()),
                to: Some(to.clone()),
                repo: repo_name.clone(),
                backend: "yanta".into(),
                download_size: size,
                installed_size: isize,
                reason,
                deprecated,
                advisories: advs
                    .iter()
                    .map(|a| format!("{} ({})", a.id, a.severity))
                    .collect(),
            });
            plan.fetch.push(FetchItem {
                name: cand.name.clone(),
                version: to,
                urls,
                sha256,
                size,
                explicit: explicit.contains(&cand.name) || old.map(|o| o.explicit).unwrap_or(false),
                repo: repo_name,
                local,
            });
        }
        if !blocked.is_empty() && !self.opts.allow_vulnerable {
            return Err(Error::Security(yanta_security::SecurityError::Signature(format!(
                "refusing to install versions with known vulnerabilities (security.block_vulnerable = {}):\n  {}\n  pass --allow-vulnerable to override",
                self.config.security.block_vulnerable,
                blocked.join("\n  ")
            ))));
        }
        for p in installed {
            if !selected_names.contains(&p.name) {
                plan.remove.push(p.name.clone());
                plan.installed_delta -= installed_size_of(p) as i64;
                plan.items.push(PlanItem {
                    action: "remove".into(),
                    name: p.name.clone(),
                    from: Some(p.version.clone()),
                    to: None,
                    repo: p.repo.clone(),
                    backend: "yanta".into(),
                    download_size: 0,
                    installed_size: installed_size_of(p),
                    reason: "replaced or no longer needed".into(),
                    deprecated: None,
                    advisories: vec![],
                });
            }
        }
        plan.cycles = sol.cycles.clone();
        if !plan.cycles.is_empty() {
            plan.notes.push(format!(
                "dependency cycles will be installed together: {:?}",
                plan.cycles
            ));
        }
        Ok(())
    }

    fn system_deps(
        &mut self,
        plan: &mut Plan,
        info: &PoolInfo,
        sol: &Solution,
        with: bool,
    ) -> Result<()> {
        let mut wanted: BTreeMap<String, (String, String)> = BTreeMap::new();
        for &id in &sol.order {
            let (sd, name) = match &info.sources[id] {
                Source::Repo { entry, .. } => (entry.system_depends.clone(), entry.name.clone()),
                Source::Local { manifest, .. } => (
                    manifest.system_dependencies.clone(),
                    manifest.package.name.clone(),
                ),
                Source::Installed(_) => continue,
            };
            if !plan.fetch.iter().any(|f| f.name == name) {
                continue;
            }
            for (logical, map) in sd {
                let native = map
                    .get(&self.system.os_id)
                    .or_else(|| map.get(self.system.family.key()))
                    .or_else(|| map.get("default"))
                    .cloned()
                    .unwrap_or_else(|| logical.clone());
                wanted.insert(logical, (native, name.clone()));
            }
        }
        if wanted.is_empty() {
            return Ok(());
        }
        let Some(nb) = self.native() else {
            plan.warnings.push("packages declare system dependencies but no native package manager was found to check them".into());
            return Ok(());
        };
        let installed: HashSet<String> = nb
            .installed()
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.name)
            .collect();
        let mut missing = Vec::new();
        for (logical, (native, by)) in wanted {
            let ok = installed.contains(&native);
            if !ok {
                missing.push(native.clone());
            }
            plan.system_deps.push(SystemDepStatus {
                required_by: by,
                logical,
                native,
                installed: ok,
            });
        }
        if !missing.is_empty() {
            if with {
                let act = self.native_action(nb, "install", &missing, true)?;
                plan.native.insert(0, act);
            } else {
                plan.warnings.push(format!("missing system dependencies: {} (re-run with --with-system-deps to install them via {})", missing.join(", "), nb.name()));
            }
        }
        Ok(())
    }

    fn gpu_check(&self, plan: &mut Plan, names: &[String]) {
        let gpu = names.iter().any(|n| {
            let n = n.to_ascii_lowercase();
            n.contains("nvidia") || n.contains("cuda") || n == "rocm" || n.contains("amdgpu")
        });
        if gpu {
            let pf = yanta_backends::gpu_preflight(&self.system);
            for w in &pf.warnings {
                plan.warnings.push(format!("GPU: {w}"));
            }
            plan.gpu = Some(pf);
        }
    }

    pub fn plan_install(
        &mut self,
        specs: &[String],
        o: &InstallOpts,
    ) -> Result<(Plan, Vec<yanta_security::PackageVerification>)> {
        if specs.is_empty() {
            return user("nothing to install");
        }
        let choice = BackendChoice::parse(o.backend.as_deref())?;
        let parsed: Vec<PkgSpec> = specs.iter().map(|s| parse_spec(s)).collect::<Result<_>>()?;
        let mut plan = Plan {
            kind: "install".into(),
            ..Default::default()
        };
        let repos = self.loaded_repos()?;
        let trust = self.effective_trust(&repos);
        let installed = self.db.installed()?;
        let advisories = self.advisories(&repos);
        let mut verified = Vec::new();
        let mut locals = Vec::new();
        for s in parsed.iter().filter(|s| s.local.is_some()) {
            if choice == BackendChoice::Native {
                return user("local .yanpkg files are installed with the Yanta backend");
            }
            locals.push(self.load_local(s.local.as_ref().unwrap(), &trust, &mut verified)?);
        }
        let info = self.build_pool(&repos, &installed, &locals, &advisories)?;

        // Route specs to backends.
        let mut yanta_reqs: Vec<Dep> = Vec::new();
        let mut native_reqs: Vec<String> = Vec::new();
        let mut explicit = HashSet::new();
        for l in &locals {
            yanta_reqs.push(Dep::new(
                &l.manifest.package.name,
                Constraint::exact(&l.manifest.package.version),
            ));
            explicit.insert(l.manifest.package.name.clone());
        }
        let native_ok = self.native_allowed(choice);
        // Names no Yanta repository knows, for a hint if solving fails.
        let mut unknown: Vec<String> = Vec::new();
        for s in parsed.iter().filter(|s| s.local.is_none()) {
            let yanta_has = info
                .pool
                .providers(&s.name)
                .any(|id| !matches!(info.sources[id], Source::Installed(_)))
                || info
                    .pool
                    .by_name(&s.name)
                    .iter()
                    .any(|&id| matches!(info.sources[id], Source::Installed(_)));
            let to_yanta = match choice {
                BackendChoice::Yanta => true,
                BackendChoice::Native => false,
                BackendChoice::Auto => {
                    let pref = &self.config.general.backend_preference;
                    let yanta_first = pref.iter().position(|b| b == "yanta").unwrap_or(0)
                        <= pref
                            .iter()
                            .position(|b| b == "native")
                            .unwrap_or(usize::MAX);
                    s.repo.is_some() || (yanta_has && (yanta_first || !native_ok)) || !native_ok
                }
            };
            if to_yanta {
                if !yanta_has && s.repo.is_none() {
                    unknown.push(s.name.clone());
                }
                yanta_reqs.push(Dep {
                    name: s.name.clone(),
                    constraint: s.constraint.clone(),
                    repo: s.repo.clone(),
                });
                explicit.insert(s.name.clone());
            } else {
                if !s.constraint.is_any() {
                    plan.warnings.push(format!(
                        "version constraint on {} is ignored by the native backend",
                        s.name
                    ));
                }
                native_reqs.push(s.name.clone());
            }
        }

        if !yanta_reqs.is_empty() {
            let reinstall: HashSet<String> = if o.reinstall {
                explicit.clone()
            } else {
                HashSet::new()
            };
            // packages replaced by requested candidates may leave
            let mut replaced = HashSet::new();
            for r in &yanta_reqs {
                for id in info.pool.providers(&r.name) {
                    for d in &info.pool.get(id).replaces {
                        replaced.insert(d.name.clone());
                    }
                }
            }
            let keep: Vec<String> = installed
                .iter()
                .map(|p| p.name.clone())
                .filter(|n| !replaced.contains(n))
                .collect();
            let upgrade = Upgrade::Only(explicit.clone());
            let sol = self
                .solve_yanta(
                    &info,
                    yanta_reqs,
                    keep,
                    upgrade,
                    HashSet::new(),
                    o.with_optional || self.config.general.install_optional,
                    false,
                )
                .map_err(|e| self.with_native_hint(e, choice, &unknown))?;
            self.diff_into_plan(
                &mut plan,
                &info,
                &sol,
                &repos,
                &installed,
                &explicit,
                &reinstall,
                &advisories,
            )?;
            self.system_deps(&mut plan, &info, &sol, o.with_system_deps)?;
            for e in &explicit {
                if !plan.items.iter().any(|i| &i.name == e) && !plan.mark_explicit.contains(e) {
                    if let Some(p) = installed.iter().find(|p| &p.name == e) {
                        plan.notes
                            .push(format!("{} {} is already installed", p.name, p.version));
                    }
                }
            }
        }
        if !native_reqs.is_empty() {
            if !native_ok && choice != BackendChoice::Native {
                return user(format!(
                    "not found in Yanta repositories: {}",
                    native_reqs.join(", ")
                ));
            }
            let nb = self.require_native()?;
            self.gpu_check(&mut plan, &native_reqs);
            let act = self.native_action(nb, "install", &native_reqs, false)?;
            for p in &act.packages {
                plan.items.push(PlanItem {
                    action: "install".into(),
                    name: p.clone(),
                    from: None,
                    to: None,
                    repo: nb.name().into(),
                    backend: nb.name().into(),
                    download_size: 0,
                    installed_size: 0,
                    reason: "requested".into(),
                    deprecated: None,
                    advisories: vec![],
                });
            }
            plan.native.push(act);
        }
        plan.warnings.append(&mut self.warnings);
        Ok((plan, verified))
    }

    pub fn plan_remove(
        &mut self,
        names: &[String],
        purge: bool,
        cascade: bool,
        backend: Option<&str>,
    ) -> Result<Plan> {
        if names.is_empty() {
            return user("nothing to remove");
        }
        let choice = BackendChoice::parse(backend)?;
        let installed = self.db.installed()?;
        let mut plan = Plan {
            kind: if purge {
                "purge".into()
            } else {
                "remove".into()
            },
            ..Default::default()
        };
        let mut yanta: BTreeSet<String> = BTreeSet::new();
        let mut native = Vec::new();
        for n in names {
            let n = n.to_ascii_lowercase();
            if choice != BackendChoice::Native && installed.iter().any(|p| p.name == n) {
                yanta.insert(n);
            } else if choice != BackendChoice::Yanta
                && self.native_allowed(if choice == BackendChoice::Native {
                    choice
                } else {
                    BackendChoice::Auto
                })
            {
                native.push(n);
            } else {
                return user(format!("{n} is not installed"));
            }
        }
        if !yanta.is_empty() {
            // reverse dependency check
            let manifests: BTreeMap<String, Manifest> = installed
                .iter()
                .filter_map(|p| {
                    Manifest::from_toml(&p.manifest)
                        .ok()
                        .map(|m| (p.name.clone(), m))
                })
                .collect();
            loop {
                let remaining: Vec<&Manifest> = manifests
                    .values()
                    .filter(|m| !yanta.contains(&m.package.name))
                    .collect();
                let mut blockers: Vec<(String, String)> = Vec::new();
                for m in &remaining {
                    for d in crate::pool::deps_of(&m.dependencies, &m.package.architecture) {
                        let satisfied = remaining.iter().any(|o| {
                            let c = crate::pool::candidate_from_manifest(o, "", 0, true);
                            c.name == d.name && d.constraint.matches(&c.version)
                                || c.provides.iter().any(|(pn, pv)| {
                                    pn == &d.name
                                        && pv
                                            .as_ref()
                                            .map(|v| d.constraint.matches(v))
                                            .unwrap_or(d.constraint.is_any())
                                })
                        });
                        if !satisfied {
                            blockers.push((m.package.name.clone(), d.to_string()));
                        }
                    }
                }
                if blockers.is_empty() {
                    break;
                }
                if !cascade {
                    let list: Vec<String> = blockers
                        .iter()
                        .map(|(p, d)| format!("{p} requires {d}"))
                        .collect();
                    return user(format!("cannot remove {}:\n  {}\n  use --cascade to also remove dependent packages", yanta.iter().cloned().collect::<Vec<_>>().join(", "), list.join("\n  ")));
                }
                for (p, _) in blockers {
                    yanta.insert(p);
                }
            }
            for p in installed.iter().filter(|p| yanta.contains(&p.name)) {
                plan.items.push(PlanItem {
                    action: if purge {
                        "purge".into()
                    } else {
                        "remove".into()
                    },
                    name: p.name.clone(),
                    from: Some(p.version.clone()),
                    to: None,
                    repo: p.repo.clone(),
                    backend: "yanta".into(),
                    download_size: 0,
                    installed_size: installed_size_of(p),
                    reason: if names.contains(&p.name) {
                        "requested".into()
                    } else {
                        "depends on a removed package (--cascade)".into()
                    },
                    deprecated: None,
                    advisories: vec![],
                });
                plan.installed_delta -= installed_size_of(p) as i64;
                plan.remove.push(p.name.clone());
                if purge {
                    plan.purge.push(p.name.clone());
                }
            }
        }
        if !native.is_empty() {
            let nb = self.require_native()?;
            let act =
                self.native_action(nb, if purge { "purge" } else { "remove" }, &native, false)?;
            for p in &act.packages {
                plan.items.push(PlanItem {
                    action: act.operation.clone(),
                    name: p.clone(),
                    from: None,
                    to: None,
                    repo: nb.name().into(),
                    backend: nb.name().into(),
                    download_size: 0,
                    installed_size: 0,
                    reason: "requested".into(),
                    deprecated: None,
                    advisories: vec![],
                });
            }
            if purge && nb.kind == yanta_backends::Kind::Dnf {
                plan.notes.push(
                    "RPM has no purge: configuration files changed by you are kept as .rpmsave"
                        .into(),
                );
            }
            plan.native.push(act);
        }
        Ok(plan)
    }

    pub fn plan_upgrade(
        &mut self,
        names: &[String],
        security_only: bool,
        backend: Option<&str>,
    ) -> Result<Plan> {
        let choice = BackendChoice::parse(backend)?;
        let mut plan = Plan {
            kind: if security_only {
                "upgrade-security".into()
            } else {
                "upgrade".into()
            },
            ..Default::default()
        };
        if choice != BackendChoice::Native {
            let repos = self.loaded_repos()?;
            let installed = self.db.installed()?;
            if !installed.is_empty() {
                let advisories = self.advisories(&repos);
                let info = self.build_pool(&repos, &installed, &[], &advisories)?;
                let wanted: HashSet<String> = if names.is_empty() {
                    installed.iter().map(|p| p.name.clone()).collect()
                } else {
                    names.iter().cloned().collect()
                };
                for n in &wanted {
                    if !installed.iter().any(|p| &p.name == n) {
                        return user(format!("{n} is not installed by Yanta"));
                    }
                }
                let upgrade = if security_only {
                    let vulnerable: HashSet<String> = wanted
                        .iter()
                        .filter(|n| {
                            (0..info.pool.len()).any(|id| {
                                info.pool.get(id).name == **n && info.pool.get(id).security_fix
                            })
                        })
                        .cloned()
                        .collect();
                    if vulnerable.is_empty() {
                        plan.notes
                            .push("no security updates available for Yanta packages".into());
                    }
                    Upgrade::Only(vulnerable)
                } else if names.is_empty() {
                    Upgrade::All
                } else {
                    Upgrade::Only(wanted)
                };
                let keep = installed.iter().map(|p| p.name.clone()).collect();
                let sol = self.solve_yanta(
                    &info,
                    vec![],
                    keep,
                    upgrade,
                    HashSet::new(),
                    self.config.general.install_optional,
                    security_only,
                )?;
                self.diff_into_plan(
                    &mut plan,
                    &info,
                    &sol,
                    &repos,
                    &installed,
                    &HashSet::new(),
                    &HashSet::new(),
                    &advisories,
                )?;
                let held = self.db.holds()?;
                if !held.is_empty() {
                    plan.notes.push(format!(
                        "held packages are not upgraded: {}",
                        held.join(", ")
                    ));
                }
            }
        }
        if self.native_allowed(choice) && names.is_empty() {
            if let Some(nb) = self.native() {
                match self.native_action(
                    nb,
                    if security_only {
                        "upgrade-security"
                    } else {
                        "upgrade"
                    },
                    &[],
                    false,
                ) {
                    Ok(a) => plan.native.push(a),
                    Err(e) => plan.warnings.push(e.to_string()),
                }
            }
        }
        plan.warnings.append(&mut self.warnings);
        Ok(plan)
    }

    /// Orphans: dependency-only packages no longer needed by explicit ones.
    pub fn orphans(&self) -> Result<Vec<String>> {
        let installed = self.db.installed()?;
        let manifests: BTreeMap<String, Manifest> = installed
            .iter()
            .filter_map(|p| {
                Manifest::from_toml(&p.manifest)
                    .ok()
                    .map(|m| (p.name.clone(), m))
            })
            .collect();
        let mut needed: HashSet<String> = installed
            .iter()
            .filter(|p| p.explicit)
            .map(|p| p.name.clone())
            .collect();
        let mut stack: Vec<String> = needed.iter().cloned().collect();
        while let Some(n) = stack.pop() {
            let Some(m) = manifests.get(&n) else { continue };
            for d in crate::pool::deps_of(&m.dependencies, &m.package.architecture)
                .into_iter()
                .chain(crate::pool::deps_of(
                    &m.optional_dependencies,
                    &m.package.architecture,
                ))
            {
                for (on, om) in &manifests {
                    let provides = crate::pool::provides_of(&om.relations.provides);
                    let hit = (on == &d.name && d.constraint.matches(&om.package.version))
                        || provides.iter().any(|(pn, _)| pn == &d.name);
                    if hit && needed.insert(on.clone()) {
                        stack.push(on.clone());
                    }
                }
            }
        }
        Ok(installed
            .into_iter()
            .filter(|p| !needed.contains(&p.name))
            .map(|p| p.name)
            .collect())
    }

    pub fn plan_autoremove(&mut self, backend: Option<&str>) -> Result<Plan> {
        let choice = BackendChoice::parse(backend)?;
        let mut plan = Plan {
            kind: "autoremove".into(),
            ..Default::default()
        };
        if choice != BackendChoice::Native {
            let orphans = self.orphans()?;
            if !orphans.is_empty() {
                let mut p = self.plan_remove(&orphans, false, false, Some("yanta"))?;
                for i in &mut p.items {
                    i.reason = "orphaned dependency".into();
                }
                plan.items = p.items;
                plan.remove = p.remove;
                plan.installed_delta = p.installed_delta;
            }
        }
        if self.native_allowed(choice) {
            if let Some(nb) = self.native() {
                match self.native_action(nb, "autoremove", &[], false) {
                    Ok(a) => plan.native.push(a),
                    Err(e) => plan.notes.push(e.to_string()),
                }
            }
        }
        Ok(plan)
    }

    fn run_native(&mut self, a: &NativeAction) -> Result<NativeResult> {
        let tx = self.db.begin_tx(
            &format!("native-{}", a.operation),
            &self.opts.command_line,
            &a.backend,
        )?;
        let nb = NativeBackend::new(a.kind);
        let elevation = self.elevation();
        let r = nb.run(&a.cmds, elevation.as_deref());
        let status = if r.is_ok() { "committed" } else { "failed" };
        self.db.finish_tx(
            tx,
            status,
            None,
            None,
            &serde_json::json!({"packages": a.packages, "commands": a.commands}),
        )?;
        let _ = yanta_security::AuditLog::new(self.layout.audit_log())
            .append(&format!("native-{}", a.operation), serde_json::json!({"tx": tx, "backend": a.backend, "packages": a.packages, "status": status}));
        r?;
        Ok(NativeResult {
            backend: a.backend.clone(),
            operation: a.operation.clone(),
            packages: a.packages.clone(),
            transaction: tx,
            status: status.into(),
        })
    }

    /// Execute a plan produced by one of the `plan_*` functions.
    pub fn commit(&mut self, plan: Plan, prompter: &dyn Prompter) -> Result<CommitReport> {
        let mut report = CommitReport::default();
        if self.opts.dry_run {
            return Ok(report);
        }
        if !plan.native.is_empty()
            && !self.config.snapshots.backend.is_empty()
            && self.config.snapshots.backend != "none"
        {
            let label = format!("yanta-{}", yanta_security::now());
            match yanta_transaction::take_snapshot(
                &self.config.snapshots.backend,
                &self.config.snapshots.target,
                &label,
            ) {
                Ok(s) => report.snapshot = Some(s),
                Err(e) => report
                    .warnings
                    .push(format!("pre-transaction snapshot failed: {e}")),
            }
        }
        for a in plan.native.iter().filter(|a| a.before_yanta) {
            report.native.push(self.run_native(a)?);
        }
        if plan.yanta_changes() {
            report.yanta =
                Some(self.commit_yanta(&plan, prompter, &mut report.verified_packages)?);
        }
        for a in plan.native.iter().filter(|a| !a.before_yanta) {
            report.native.push(self.run_native(a)?);
        }
        Ok(report)
    }

    fn commit_yanta(
        &mut self,
        plan: &Plan,
        prompter: &dyn Prompter,
        verified_out: &mut Vec<yanta_security::PackageVerification>,
    ) -> Result<TxReport> {
        let lock = TxLock::acquire(
            &self.layout,
            self.opts.wait_lock_secs.map(Duration::from_secs),
        )?;
        let rec = yanta_transaction::recover(&self.layout, &mut self.db)?;
        for a in rec.actions {
            prompter.notice(&format!("recovery: {a}"));
        }
        let repos = self.loaded_repos()?;
        let trust = self.effective_trust(&repos);
        // download
        let mut reqs = Vec::new();
        for f in plan.fetch.iter().filter(|f| f.local.is_none()) {
            reqs.push(yanta_fetch::DownloadRequest {
                urls: f.urls.clone(),
                sha256: f.sha256.clone(),
                size: Some(f.size),
                dest: self
                    .layout
                    .package_cache()
                    .join(format!("{}.yanpkg", f.sha256)),
                label: format!("{} {}", f.name, f.version),
            });
        }
        let mut downloaded = Vec::new();
        if !reqs.is_empty() {
            let fetcher = self.fetcher()?;
            for r in fetcher.download_all(reqs)? {
                if let Some(u) = &r.url {
                    if let Some((base, _)) = u.rsplit_once("/packages/") {
                        let ms = (r.elapsed_ms as u64).max(1);
                        let _ = self.db.record_mirror(base, Some(ms), false);
                    }
                }
                downloaded.push(r.dest);
            }
        }
        // verify everything before touching the system
        let mut news = Vec::new();
        for f in &plan.fetch {
            let path = f.local.clone().unwrap_or_else(|| {
                self.layout
                    .package_cache()
                    .join(format!("{}.yanpkg", f.sha256))
            });
            let (h, _) = yanta_format::sha256_file(&path)?;
            if h != f.sha256 {
                return Err(Error::Security(yanta_security::SecurityError::Integrity(
                    format!("{}: file hash changed since planning", f.name),
                )));
            }
            let pkg = PackageFile::open_with_limits(&path, &self.extract_limits())?;
            if pkg.manifest.package.name != f.name
                || pkg.manifest.package.version.to_string() != f.version
            {
                return Err(Error::Security(yanta_security::SecurityError::Integrity(
                    format!(
                        "{}: archive contains {} {} instead of the indexed package",
                        path.display(),
                        pkg.manifest.package.name,
                        pkg.manifest.package.version
                    ),
                )));
            }
            if let Some(why) = compat_problem(
                &pkg.manifest.compatibility,
                &pkg.manifest.package.architecture,
                &self.system,
            ) {
                return user(format!("{} cannot be installed here: {why}", f.name));
            }
            let v = yanta_security::verify_package(&pkg, &trust)?;
            yanta_security::enforce(&v, &self.signature_policy(), pkg.manifest.security.signature_required, f.local.is_some()).map_err(|e| match e {
                yanta_security::SecurityError::Signature(m) => Error::Security(yanta_security::SecurityError::Signature(format!(
                    "{m}\n  hint: the repository must delegate this publisher (`yan repo delegate`), or trust the key with `yan key trust <key.pub> --scope package:{}`",
                    f.name
                ))),
                other => Error::Security(other),
            })?;
            let signer = match &v.signature {
                SignatureStatus::Valid { key_id, .. } => Some(key_id.clone()),
                _ => None,
            };
            verified_out.push(v);
            news.push(NewPackage {
                pkg,
                sha256: f.sha256.clone(),
                repo: f.repo.clone(),
                explicit: f.explicit,
                signer,
            });
        }
        let decider = Decider {
            policy: self.config.security.scripts,
            opts: &self.opts,
            prompter,
        };
        let hooks = yanta_transaction::HookSettings {
            require_sandbox: self.config.security.require_sandbox,
            allow_network: self.config.security.allow_script_network,
            limits: Default::default(),
            stream_output: self.opts.verbose > 0,
        };
        let limits = self.extract_limits();
        let keep = self.config.general.keep_generations;
        let tx_plan = TxPlan {
            kind: plan.kind.clone(),
            command: self.opts.command_line.clone(),
            install: news,
            remove: plan.remove.clone(),
            mark_explicit: plan.mark_explicit.clone(),
            mark_dependency: plan.mark_dependency.clone(),
        };
        let layout = self.layout.clone();
        let mut engine = Engine::new(&layout, &mut self.db);
        engine.limits = limits;
        engine.hooks = hooks;
        engine.keep_generations = keep;
        let report = engine.apply(tx_plan, &decider, false)?;
        for p in &plan.purge {
            let d = self.layout.state.join("data").join(p);
            if d.exists() {
                std::fs::remove_dir_all(&d)?;
            }
        }
        if !self.config.store.keep_cache {
            for d in downloaded {
                let _ = std::fs::remove_file(d);
            }
        }
        drop(lock);
        Ok(report)
    }

    pub fn trust_for_verification(&mut self) -> Result<TrustStore> {
        let repos = self.loaded_repos()?;
        Ok(self.effective_trust(&repos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs() {
        let s = parse_spec("python@3.12").unwrap();
        assert_eq!(s.name, "python");
        assert!(s.constraint.matches(&Version::parse("3.12.4").unwrap()));
        assert!(!s.constraint.matches(&Version::parse("3.13.0").unwrap()));
        let s = parse_spec("main/openssl>=3.0").unwrap();
        assert_eq!(s.repo.as_deref(), Some("main"));
        assert_eq!(s.name, "openssl");
        assert!(s.constraint.matches(&Version::parse("3.1").unwrap()));
        let s = parse_spec("hello=1.0.0").unwrap();
        assert!(s.constraint.matches(&Version::parse("1.0.0").unwrap()));
        assert!(!s.constraint.matches(&Version::parse("1.0.1").unwrap()));
        assert!(parse_spec("./x.yanpkg").unwrap().local.is_some());
        assert!(parse_spec("Bad Name").is_err());
        assert!(parse_spec("node@20.11.1")
            .unwrap()
            .constraint
            .matches(&Version::parse("20.11.1").unwrap()));
    }
}
