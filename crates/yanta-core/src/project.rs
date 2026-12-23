//! Reproducible environments (`yanta.toml` + `yanta.lock`), export/import,
//! publishing and self-update.

use crate::ctx::{user, Error, Prompter, Result, Yanta};
use crate::ops::Decider;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use yanta_format::{Constraint, PackageFile};
use yanta_resolver::{Dep, Job};
use yanta_security::{KeyPair, PublicKey, SignatureFile, RELEASE_CONTEXT};
use yanta_store::Layout;
use yanta_transaction::{Engine, NewPackage, TxLock, TxPlan, TxReport};

pub const LOCK_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockFile {
    pub version: u32,
    pub generated: i64,
    pub arch: String,
    #[serde(default, rename = "repository")]
    pub repositories: Vec<LockedRepo>,
    #[serde(default, rename = "package")]
    pub packages: Vec<LockedPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedRepo {
    pub name: String,
    pub index_version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub repo: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    pub explicit: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<String>,
}

/// Environment dependencies from a project's `yanta.toml`.
pub fn environment_deps(project: &Path) -> Result<BTreeMap<String, Constraint>> {
    let p = project.join("yanta.toml");
    let text = fs::read_to_string(&p).map_err(|e| Error::User(format!("{}: {e}", p.display())))?;
    let v: toml::Value =
        toml::from_str(&text).map_err(|e| Error::User(format!("{}: {e}", p.display())))?;
    let table = v
        .get("environment")
        .and_then(|e| e.get("dependencies"))
        .or_else(|| v.get("dependencies"))
        .and_then(|d| d.as_table())
        .cloned()
        .unwrap_or_default();
    let mut out = BTreeMap::new();
    for (k, val) in table {
        let spec = match &val {
            toml::Value::String(s) => s.clone(),
            toml::Value::Table(t) => t
                .get("version")
                .and_then(|x| x.as_str())
                .unwrap_or("*")
                .to_string(),
            _ => return user(format!("invalid dependency spec for {k}")),
        };
        out.insert(
            k.clone(),
            Constraint::parse(&spec).map_err(|e| Error::User(format!("{k}: {e}")))?,
        );
    }
    if out.is_empty() {
        return user(format!(
            "{} declares no [environment.dependencies]",
            p.display()
        ));
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExportFile {
    pub version: u32,
    pub generated: i64,
    #[serde(default, rename = "repository")]
    pub repositories: Vec<ExportedRepo>,
    #[serde(default, rename = "package")]
    pub packages: Vec<ExportedPackage>,
    #[serde(default)]
    pub pins: BTreeMap<String, String>,
    #[serde(default)]
    pub holds: Vec<String>,
    #[serde(default)]
    pub native: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedRepo {
    #[serde(flatten)]
    pub config: yanta_repository::RepoConfig,
    #[serde(default)]
    pub trusted_keys: Vec<PublicKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedPackage {
    pub name: String,
    pub version: String,
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    #[serde(default)]
    pub published: i64,
    pub assets: BTreeMap<String, ReleaseAsset>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SelfUpdateReport {
    pub current: String,
    pub latest: String,
    pub updated: bool,
    pub path: Option<PathBuf>,
    pub signed_by: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublishReport {
    pub target: String,
    pub package: String,
    pub version: String,
    pub sha256: String,
    pub response: String,
}

impl Yanta {
    /// Resolve the project's environment and write `yanta.lock`.
    pub fn lock(&mut self, project: &Path) -> Result<LockFile> {
        let deps = environment_deps(project)?;
        let repos = self.loaded_repos()?;
        if repos.is_empty() {
            return user("no synced repositories; run `yan update` first");
        }
        let info = self.build_pool(&repos, &[], &[], &[])?;
        let mut job = Job::new(&self.system.arch);
        job.strict_priority = self.config.security.strict_repo_priority;
        job.requests = deps.iter().map(|(n, c)| Dep::new(n, c.clone())).collect();
        job.pins = self
            .db
            .pins()?
            .into_iter()
            .filter_map(|(n, s)| Constraint::parse(&s).ok().map(|c| (n, c)))
            .collect();
        let sol = yanta_resolver::solve(&info.pool, &job)?;
        let mut packages = Vec::new();
        for &id in &sol.order {
            let crate::pool::Source::Repo { repo, entry } = &info.sources[id] else {
                continue;
            };
            let deps_of: Vec<String> = sol
                .edges
                .get(&id)
                .map(|v| v.iter().map(|d| info.pool.get(*d).name.clone()).collect())
                .unwrap_or_default();
            packages.push(LockedPackage {
                name: entry.name.clone(),
                version: entry.version.to_string(),
                arch: entry.arch.clone(),
                repo: repos[*repo].config.name.clone(),
                filename: entry.filename.clone(),
                sha256: entry.sha256.clone(),
                size: entry.size,
                explicit: deps.contains_key(&entry.name),
                depends: deps_of,
            });
        }
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        let lock = LockFile {
            version: LOCK_VERSION,
            generated: yanta_security::now(),
            arch: self.system.arch.clone(),
            repositories: repos
                .iter()
                .map(|r| LockedRepo {
                    name: r.config.name.clone(),
                    index_version: r.index.version,
                })
                .collect(),
            packages,
        };
        let text = format!(
            "# Generated by `yan lock`. Do not edit by hand.\n{}",
            toml::to_string_pretty(&lock).map_err(|e| Error::Msg(e.to_string()))?
        );
        yanta_repository::atomic_write(&project.join("yanta.lock"), text.as_bytes())?;
        Ok(lock)
    }

    pub fn read_lock(project: &Path) -> Result<LockFile> {
        let p = project.join("yanta.lock");
        let text = fs::read_to_string(&p)
            .map_err(|e| Error::User(format!("{}: {e} (run `yan lock` first)", p.display())))?;
        let l: LockFile =
            toml::from_str(&text).map_err(|e| Error::User(format!("{}: {e}", p.display())))?;
        if l.version != LOCK_VERSION {
            return user(format!("unsupported lockfile version {}", l.version));
        }
        Ok(l)
    }

    pub fn env_layout(project: &Path) -> Layout {
        Layout::rooted(&project.join(".yanta"))
    }

    /// Install exactly the locked packages into `<project>/.yanta`.
    pub fn sync_env(&mut self, project: &Path, prompter: &dyn Prompter) -> Result<TxReport> {
        let lock = Self::read_lock(project)?;
        if lock.arch != self.system.arch && lock.packages.iter().any(|p| p.arch != "any") {
            return user(format!(
                "lockfile was generated for {} (this system is {})",
                lock.arch, self.system.arch
            ));
        }
        let repos = self.loaded_repos()?;
        let trust = self.effective_trust(&repos);
        let mut reqs = Vec::new();
        for p in &lock.packages {
            let dest = self
                .layout
                .package_cache()
                .join(format!("{}.yanpkg", p.sha256));
            let urls: Vec<String> = repos
                .iter()
                .find(|r| r.config.name == p.repo)
                .map(|r| {
                    r.config
                        .base_urls()
                        .iter()
                        .map(|b| format!("{b}/packages/{}", p.filename))
                        .collect()
                })
                .unwrap_or_default();
            if urls.is_empty() && !dest.exists() {
                return user(format!(
                    "{} {}: repository {} is not configured and the package is not cached",
                    p.name, p.version, p.repo
                ));
            }
            reqs.push(yanta_fetch::DownloadRequest {
                urls,
                sha256: p.sha256.clone(),
                size: Some(p.size),
                dest,
                label: format!("{} {}", p.name, p.version),
            });
        }
        self.fetcher()?.download_all(reqs)?;
        let mut news = Vec::new();
        for p in &lock.packages {
            let path = self
                .layout
                .package_cache()
                .join(format!("{}.yanpkg", p.sha256));
            let pkg = PackageFile::open_with_limits(&path, &self.extract_limits())?;
            if pkg.manifest.package.name != p.name
                || pkg.manifest.package.version.to_string() != p.version
            {
                return Err(Error::Security(yanta_security::SecurityError::Integrity(
                    format!("{} does not match the lockfile", path.display()),
                )));
            }
            let v = yanta_security::verify_package(&pkg, &trust)?;
            yanta_security::enforce(
                &v,
                &self.signature_policy(),
                pkg.manifest.security.signature_required,
                false,
            )?;
            let signer = match &v.signature {
                yanta_security::SignatureStatus::Valid { key_id, .. } => Some(key_id.clone()),
                _ => None,
            };
            news.push(NewPackage {
                pkg,
                sha256: p.sha256.clone(),
                repo: p.repo.clone(),
                explicit: p.explicit,
                signer,
            });
        }
        let env = Self::env_layout(project);
        env.ensure()?;
        let mut db = yanta_db::Db::open(&env.db_path())?;
        let _lock = TxLock::acquire(&env, None)?;
        yanta_transaction::recover(&env, &mut db)?;
        let wanted: std::collections::HashSet<&str> =
            lock.packages.iter().map(|p| p.name.as_str()).collect();
        let remove: Vec<String> = db
            .installed()?
            .into_iter()
            .map(|p| p.name)
            .filter(|n| !wanted.contains(n.as_str()))
            .collect();
        let decider = Decider {
            policy: self.config.security.scripts,
            opts: &self.opts,
            prompter,
        };
        let mut engine = Engine::new(&env, &mut db);
        engine.limits = self.extract_limits();
        engine.hooks.require_sandbox = self.config.security.require_sandbox;
        let plan = TxPlan {
            kind: "sync".into(),
            command: self.opts.command_line.clone(),
            install: news,
            remove,
            mark_explicit: vec![],
            mark_dependency: vec![],
        };
        Ok(engine.apply(plan, &decider, self.opts.dry_run)?)
    }

    pub fn export(&mut self, with_native: bool) -> Result<ExportFile> {
        let mut ex = ExportFile {
            version: 1,
            generated: yanta_security::now(),
            ..Default::default()
        };
        for c in self.repo_configs() {
            let keys = self
                .trust
                .keys()
                .filter(|k| {
                    c.keys.contains(&k.key_id)
                        || k.scopes.iter().any(|s| s == &format!("repo:{}", c.name))
                })
                .cloned()
                .collect();
            ex.repositories.push(ExportedRepo {
                config: c,
                trusted_keys: keys,
            });
        }
        for p in self.db.installed()?.into_iter().filter(|p| p.explicit) {
            ex.packages.push(ExportedPackage {
                name: p.name,
                version: p.version,
                repo: p.repo,
            });
        }
        ex.pins = self.db.pins()?;
        ex.holds = self.db.holds()?;
        if with_native {
            if let Some(nb) = self.native() {
                let argv: Option<Vec<&str>> = match nb.kind {
                    yanta_backends::Kind::Apt => Some(vec!["apt-mark", "showmanual"]),
                    yanta_backends::Kind::Dnf => Some(vec![
                        "dnf",
                        "repoquery",
                        "--userinstalled",
                        "--qf",
                        "%{name}\n",
                    ]),
                    yanta_backends::Kind::Pacman => Some(vec!["pacman", "-Qqe"]),
                    _ => None,
                };
                if let Some(a) = argv {
                    let cmd = yanta_backends::Cmd {
                        argv: a.iter().map(|s| s.to_string()).collect(),
                        env: vec![],
                        needs_root: false,
                        cwd: None,
                    };
                    ex.native = nb
                        .capture(&cmd)?
                        .lines()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty())
                        .collect();
                } else {
                    self.warnings.push(format!(
                        "exporting manually installed packages is not supported for {}",
                        nb.name()
                    ));
                }
            }
        }
        Ok(ex)
    }

    /// Apply repositories, pins and holds from an export; returns specs to install.
    pub fn import(&mut self, file: &Path, trust_keys: bool) -> Result<(Vec<String>, Vec<String>)> {
        let text = fs::read_to_string(file)
            .map_err(|e| Error::User(format!("{}: {e}", file.display())))?;
        let ex: ExportFile =
            toml::from_str(&text).map_err(|e| Error::User(format!("{}: {e}", file.display())))?;
        let existing: Vec<String> = self.repo_configs().into_iter().map(|c| c.name).collect();
        for r in &ex.repositories {
            if existing.contains(&r.config.name) {
                continue;
            }
            if !r.trusted_keys.is_empty() {
                if !trust_keys {
                    let fps: Vec<String> = r
                        .trusted_keys
                        .iter()
                        .map(|k| format!("{} ({})", k.key_id, k.name))
                        .collect();
                    return user(format!(
                        "repository {} brings keys {}; verify them and re-run with --trust-keys",
                        r.config.name,
                        fps.join(", ")
                    ));
                }
                for k in &r.trusted_keys {
                    fs::write(
                        self.layout
                            .trusted_keys_d()
                            .join(format!("{}-{}.pub", r.config.name, k.key_id)),
                        k.to_toml(),
                    )?;
                }
            }
            self.check_transport(&r.config)?;
            r.config.save(&self.layout.repos_d())?;
        }
        self.reload_trust()?;
        for (n, s) in &ex.pins {
            self.db.pin(n, s)?;
        }
        for h in &ex.holds {
            self.db.hold(h)?;
        }
        let specs = ex
            .packages
            .iter()
            .map(|p| format!("{}/{}={}", p.repo, p.name, p.version))
            .filter(|_| true)
            .collect();
        Ok((specs, ex.native))
    }

    /// Publish a signed package to a Yanta Hub (`https://…`) or a local repository directory.
    pub fn publish(
        &mut self,
        pkg_path: &Path,
        target: &str,
        token: Option<&str>,
        repo_key: Option<&KeyPair>,
        repo_name: Option<&str>,
    ) -> Result<PublishReport> {
        let pkg = PackageFile::open_with_limits(pkg_path, &self.extract_limits())?;
        pkg.verify_checksums()?;
        if pkg.signature()?.is_none() {
            return user("refusing to publish an unsigned package (build with --key or create a default key with `yan key generate default`)");
        }
        let (sha256, _) = yanta_format::sha256_file(pkg_path)?;
        let name = pkg.manifest.package.name.clone();
        let version = pkg.manifest.package.version.to_string();
        if target.starts_with("https://") || target.starts_with("http://") {
            let token = token
                .map(String::from)
                .or_else(|| std::env::var("YANTA_TOKEN").ok())
                .ok_or_else(|| {
                    Error::User("publishing to a hub needs a token (--token or YANTA_TOKEN)".into())
                })?;
            let url = format!("{}/api/v1/publish", target.trim_end_matches('/'));
            let (status, body) = self.fetcher()?.post_bytes(
                &url,
                Some(&token),
                "application/octet-stream",
                fs::read(pkg_path)?,
            )?;
            if !(200..300).contains(&status) {
                return Err(Error::Msg(format!(
                    "hub rejected the package (HTTP {status}): {body}"
                )));
            }
            return Ok(PublishReport {
                target: target.into(),
                package: name,
                version,
                sha256,
                response: body,
            });
        }
        let dir = PathBuf::from(target);
        let key = repo_key.ok_or_else(|| {
            Error::User(
                "publishing to a local repository needs --repo-key to re-sign its index".into(),
            )
        })?;
        fs::create_dir_all(dir.join("packages"))?;
        let staging = dir.join(format!("{name}-{version}.yanpkg.incoming"));
        fs::copy(pkg_path, &staging)?;
        fs::rename(
            &staging,
            dir.join(format!("{name}-{}.yanpkg", sha256.get(..8).unwrap_or(""))),
        )?;
        let rname = repo_name.map(String::from).unwrap_or_else(|| {
            fs::read(dir.join("index.json"))
                .ok()
                .and_then(|b| yanta_repository::RepoIndex::parse(&b).ok())
                .map(|i| i.name)
                .unwrap_or_else(|| "local".into())
        });
        let r = yanta_repository::build_index(&dir, &rname, 30, &[key], None, vec![])?;
        Ok(PublishReport {
            target: dir.display().to_string(),
            package: name,
            version,
            sha256,
            response: format!("index version {} with {} packages", r.version, r.packages),
        })
    }

    pub fn self_update(&mut self, check_only: bool, url: Option<&str>) -> Result<SelfUpdateReport> {
        let base = url
            .map(String::from)
            .unwrap_or_else(|| self.config.self_update.url.clone());
        if base.is_empty() {
            return user(
                "no release source configured (set self_update.url in yanta.conf or pass --url)",
            );
        }
        let base = base.trim_end_matches('/').to_string();
        let fetcher = self.fetcher()?;
        let (bytes, _) = fetcher.fetch_bytes(&[format!("{base}/release.json")], 1 << 20)?;
        let (sig, _) = fetcher.fetch_bytes(&[format!("{base}/release.json.sig")], 1 << 20)?;
        let sigs: SignatureFile = serde_json::from_slice(&sig)
            .map_err(|e| Error::Msg(format!("release signature: {e}")))?;
        let signed_by = yanta_security::verify_threshold(
            &self.trust,
            "release",
            RELEASE_CONTEXT,
            &bytes,
            &sigs,
            1,
            &[],
        )?;
        let rel: ReleaseManifest =
            serde_json::from_slice(&bytes).map_err(|e| Error::Msg(format!("release.json: {e}")))?;
        let current = env!("CARGO_PKG_VERSION").to_string();
        let newer = yanta_format::Version::parse(&rel.version).ok()
            > yanta_format::Version::parse(&current).ok();
        if !newer || check_only {
            return Ok(SelfUpdateReport {
                current,
                latest: rel.version,
                updated: false,
                path: None,
                signed_by,
            });
        }
        let asset = rel.assets.get(&self.system.arch).ok_or_else(|| {
            Error::Msg(format!(
                "release {} has no build for {}",
                rel.version, self.system.arch
            ))
        })?;
        let exe = std::env::current_exe()?.canonicalize()?;
        let dir = exe
            .parent()
            .ok_or_else(|| Error::Msg("cannot locate the yan executable".into()))?;
        let tmp = dir.join(format!(".yan-update-{}", std::process::id()));
        let url = if asset.url.contains("://") || asset.url.starts_with('/') {
            asset.url.clone()
        } else {
            format!("{base}/{}", asset.url)
        };
        fetcher.download_all(vec![yanta_fetch::DownloadRequest {
            urls: vec![url],
            sha256: asset.sha256.clone(),
            size: Some(asset.size),
            dest: tmp.clone(),
            label: format!("yan {}", rel.version),
        }])?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        let backup = dir.join("yan.old");
        let _ = fs::remove_file(&backup);
        fs::hard_link(&exe, &backup).or_else(|_| fs::copy(&exe, &backup).map(|_| ()))?;
        fs::rename(&tmp, &exe)?;
        Ok(SelfUpdateReport {
            current,
            latest: rel.version,
            updated: true,
            path: Some(exe),
            signed_by,
        })
    }
}

/// Write a signed `release.json` (used by release tooling and tests).
pub fn sign_release(dir: &Path, manifest: &ReleaseManifest, key: &KeyPair) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(manifest).expect("release serialises");
    let sigs = SignatureFile {
        signatures: vec![key.sign_detached(RELEASE_CONTEXT, &bytes)],
    };
    fs::write(dir.join("release.json"), &bytes)?;
    fs::write(
        dir.join("release.json.sig"),
        serde_json::to_vec_pretty(&sigs).expect("sig"),
    )?;
    Ok(())
}
