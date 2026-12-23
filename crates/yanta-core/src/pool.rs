//! Building resolver pools from repositories, installed packages and local files.

use crate::ctx::{user, Result, Yanta};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use yanta_audit::Advisory;
use yanta_backends::SystemInfo;
use yanta_db::InstalledPackage;
use yanta_format::manifest::{Compatibility, Libc};
use yanta_format::{Constraint, DepSpec, Manifest, Version};
use yanta_repository::{IndexEntry, LoadedRepo};
use yanta_resolver::{Candidate, Dep, Pool};
use yanta_security::TrustStore;

#[derive(Debug, Clone)]
pub enum Source {
    Installed(InstalledPackage),
    Repo {
        repo: usize,
        entry: Box<IndexEntry>,
    },
    Local {
        path: PathBuf,
        sha256: String,
        manifest: Box<Manifest>,
    },
}

pub struct PoolInfo {
    pub pool: Pool,
    pub sources: Vec<Source>,
    pub excluded: Vec<String>,
}

pub fn deps_of(map: &BTreeMap<String, DepSpec>, arch: &str) -> Vec<Dep> {
    map.iter()
        .filter(|(_, d)| d.applies_to(arch))
        .map(|(n, d)| Dep {
            name: n.clone(),
            constraint: d.constraint().clone(),
            repo: d.repo().map(String::from),
        })
        .collect()
}

pub fn provides_of(v: &[String]) -> Vec<(String, Option<Version>)> {
    v.iter()
        .map(|p| match p.split_once('=') {
            Some((n, ver)) => (n.trim().to_string(), Version::parse(ver.trim()).ok()),
            None => (p.trim().to_string(), None),
        })
        .collect()
}

fn rel(map: &BTreeMap<String, Constraint>) -> Vec<Dep> {
    map.iter().map(|(n, c)| Dep::new(n, c.clone())).collect()
}

/// Why a package cannot run on this system, if it cannot.
pub fn compat_problem(c: &Compatibility, arch: &str, sys: &SystemInfo) -> Option<String> {
    if arch != "any" && arch != sys.arch {
        return Some(format!("built for {arch}, system is {}", sys.arch));
    }
    match (c.libc, sys.libc.as_str()) {
        (Libc::Glibc, "musl") => return Some("requires glibc (system uses musl)".into()),
        (Libc::Musl, "glibc") => return Some("requires musl (system uses glibc)".into()),
        _ => {}
    }
    if let (Some(min), Some(have)) = (
        &c.min_libc_version,
        sys.libc_version
            .as_deref()
            .and_then(|v| Version::parse(v).ok()),
    ) {
        if &have < min {
            return Some(
                format!("requires {:?} >= {min} (system has {have})", c.libc).to_lowercase(),
            );
        }
    }
    if let Some(min) = &c.min_kernel {
        let k: String = sys
            .kernel
            .chars()
            .take_while(|ch| ch.is_ascii_digit() || *ch == '.')
            .collect();
        if let Ok(have) = Version::parse(k.trim_end_matches('.')) {
            if &have < min {
                return Some(format!("requires kernel >= {min} (running {})", sys.kernel));
            }
        }
    }
    None
}

pub fn candidate_from_manifest(
    m: &Manifest,
    repo: &str,
    priority: i32,
    installed: bool,
) -> Candidate {
    let arch = m.package.architecture.clone();
    Candidate {
        name: m.package.name.clone(),
        version: m.package.version.clone(),
        deps: deps_of(&m.dependencies, &arch),
        optional_deps: deps_of(&m.optional_dependencies, &arch),
        provides: provides_of(&m.relations.provides),
        conflicts: rel(&m.relations.conflicts),
        replaces: rel(&m.relations.replaces),
        arch,
        repo: repo.to_string(),
        priority,
        installed,
        security_fix: false,
    }
}

fn candidate_from_entry(e: &IndexEntry, repo: &str, priority: i32) -> Candidate {
    Candidate {
        name: e.name.clone(),
        version: e.version.clone(),
        arch: e.arch.clone(),
        repo: repo.to_string(),
        priority,
        deps: deps_of(&e.depends, &e.arch),
        optional_deps: deps_of(&e.optional_depends, &e.arch),
        provides: provides_of(&e.provides),
        conflicts: rel(&e.conflicts),
        replaces: rel(&e.replaces),
        installed: false,
        security_fix: false,
    }
}

/// A local `.yanpkg` given on the command line, already verified.
pub struct LocalPkg {
    pub path: PathBuf,
    pub sha256: String,
    pub manifest: Manifest,
}

pub const LOCAL_REPO: &str = "@local";
pub const LOCAL_PRIORITY: i32 = 1_000_000;

impl Yanta {
    /// Trust store extended with publisher keys delegated by synced repositories.
    pub fn effective_trust(&mut self, repos: &[LoadedRepo]) -> TrustStore {
        let mut t = self.trust.clone();
        for r in repos {
            match yanta_repository::load_delegations(
                &r.config,
                &self.trust,
                &self.layout.repositories(),
            ) {
                Ok(Some(d)) => {
                    for k in d.keys {
                        if t.get(&k.key_id).is_none() {
                            t.add(k);
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => self
                    .warnings
                    .push(format!("ignoring delegated keys of {}: {e}", r.config.name)),
            }
        }
        t
    }

    pub fn build_pool(
        &mut self,
        repos: &[LoadedRepo],
        installed: &[InstalledPackage],
        locals: &[LocalPkg],
        advisories: &[Advisory],
    ) -> Result<PoolInfo> {
        let mut pool = Pool::new();
        let mut sources = Vec::new();
        let mut excluded = Vec::new();
        let installed_ver: HashMap<&str, Version> = installed
            .iter()
            .filter_map(|p| {
                Version::parse(&p.version)
                    .ok()
                    .map(|v| (p.name.as_str(), v))
            })
            .collect();
        let fixes = |name: &str, v: &Version| -> bool {
            installed_ver
                .get(name)
                .map(|iv| {
                    advisories
                        .iter()
                        .any(|a| a.affects(name, iv) && !a.affects(name, v))
                })
                .unwrap_or(false)
        };
        for p in installed {
            let m = match Manifest::from_toml(&p.manifest) {
                Ok(m) => m,
                Err(e) => {
                    return user(format!(
                        "database entry for {} is corrupt ({e}); run `yan repair`",
                        p.name
                    ))
                }
            };
            let mut c = candidate_from_manifest(&m, &p.repo, 0, true);
            c.arch = p.arch.clone();
            pool.add(c);
            sources.push(Source::Installed(p.clone()));
        }
        // namespace claims: name pattern -> repo
        let claims: Vec<(usize, &yanta_repository::RepoConfig)> = repos
            .iter()
            .enumerate()
            .map(|(i, r)| (i, &r.config))
            .filter(|(_, c)| !c.namespaces.is_empty())
            .collect();
        for (ri, r) in repos.iter().enumerate() {
            if r.expired {
                excluded.push(format!(
                    "all packages from {} (metadata expired)",
                    r.config.name
                ));
                continue;
            }
            for e in &r.index.packages {
                if let Some((_, owner)) =
                    claims.iter().find(|(ci, c)| *ci != ri && c.claims(&e.name))
                {
                    excluded.push(format!(
                        "{} {} from {} (namespace owned by {})",
                        e.name, e.version, r.config.name, owner.name
                    ));
                    continue;
                }
                if let Some(why) = compat_problem(&e.compatibility, &e.arch, &self.system) {
                    excluded.push(format!(
                        "{} {} from {}: {why}",
                        e.name, e.version, r.config.name
                    ));
                    continue;
                }
                let mut c = candidate_from_entry(e, &r.config.name, r.config.priority);
                c.security_fix = fixes(&e.name, &e.version);
                pool.add(c);
                sources.push(Source::Repo {
                    repo: ri,
                    entry: Box::new(e.clone()),
                });
            }
        }
        for l in locals {
            if let Some(why) = compat_problem(
                &l.manifest.compatibility,
                &l.manifest.package.architecture,
                &self.system,
            ) {
                return user(format!(
                    "{} cannot be installed here: {why}",
                    l.path.display()
                ));
            }
            let c = candidate_from_manifest(&l.manifest, LOCAL_REPO, LOCAL_PRIORITY, false);
            pool.add(c);
            sources.push(Source::Local {
                path: l.path.clone(),
                sha256: l.sha256.clone(),
                manifest: Box::new(l.manifest.clone()),
            });
        }
        Ok(PoolInfo {
            pool,
            sources,
            excluded,
        })
    }
}
