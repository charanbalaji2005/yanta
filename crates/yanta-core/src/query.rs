//! Read-only queries: search, info, list, depends, graph, why, audit, history.

use crate::ctx::{user, Result, Yanta};
use crate::pool::{compat_problem, deps_of, provides_of, Source};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use yanta_db::InstalledPackage;
use yanta_format::{Manifest, Version};
use yanta_resolver::{Dep, Job};

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub repo: String,
    pub backend: String,
    pub download_size: u64,
    pub installed_size: u64,
    pub license: String,
    pub compatible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incompatibility: Option<String>,
    pub installed: bool,
    pub description: String,
    #[serde(skip)]
    pub score: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageInfo {
    pub name: String,
    pub installed: Option<InstalledPackage>,
    pub available: Vec<AvailableVersion>,
    pub description: String,
    pub license: Option<String>,
    pub homepage: Option<String>,
    pub dependencies: BTreeMap<String, String>,
    pub optional_dependencies: BTreeMap<String, String>,
    pub provides: Vec<String>,
    pub conflicts: BTreeMap<String, String>,
    pub required_by: Vec<String>,
    pub files: usize,
    pub advisories: Vec<yanta_audit::Advisory>,
    pub pinned: Option<String>,
    pub held: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvailableVersion {
    pub version: String,
    pub arch: String,
    pub repo: String,
    pub size: u64,
    pub sha256: String,
    pub signer: Option<String>,
    pub deprecated: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListEntry {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    pub repo: String,
    pub backend: String,
    pub explicit: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    Installed,
    Available,
    Outdated,
    Explicit,
    Orphans,
}

/// Dependency closure: (nodes as (name, version), edges as (from, to)).
pub type Closure = (Vec<(String, String)>, Vec<(String, String)>);

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub findings: Vec<yanta_audit::Finding>,
    pub scanned: usize,
    pub advisories: usize,
    pub audit_log_records: Option<usize>,
    pub audit_log_error: Option<String>,
}

impl Yanta {
    pub fn search(&mut self, query: &str, include_native: bool) -> Result<Vec<SearchHit>> {
        let q = query.to_ascii_lowercase();
        if q.trim().is_empty() {
            return user("empty search query");
        }
        let repos = self.loaded_repos()?;
        let installed: HashMap<String, String> = self
            .db
            .installed()?
            .into_iter()
            .map(|p| (p.name, p.version))
            .collect();
        let mut best: BTreeMap<(String, String), SearchHit> = BTreeMap::new();
        for r in &repos {
            for e in &r.index.packages {
                let name = e.name.to_ascii_lowercase();
                let score = if name == q {
                    100
                } else if name.starts_with(&q) {
                    80
                } else if name.contains(&q) {
                    60
                } else if e
                    .provides
                    .iter()
                    .any(|p| p.to_ascii_lowercase().contains(&q))
                {
                    50
                } else if e.description.to_ascii_lowercase().contains(&q) {
                    30
                } else {
                    continue;
                };
                let incompat = compat_problem(&e.compatibility, &e.arch, &self.system);
                let hit = SearchHit {
                    name: e.name.clone(),
                    version: e.version.to_string(),
                    arch: e.arch.clone(),
                    repo: r.config.name.clone(),
                    backend: "yanta".into(),
                    download_size: e.size,
                    installed_size: e.installed_size,
                    license: e.license.clone().unwrap_or_else(|| "unknown".into()),
                    compatible: incompat.is_none(),
                    incompatibility: incompat,
                    installed: installed
                        .get(&e.name)
                        .map(|v| v == e.version.as_str())
                        .unwrap_or(false),
                    description: e.description.clone(),
                    score: score + r.config.priority.clamp(0, 19) as u32,
                };
                let key = (e.name.clone(), r.config.name.clone());
                let replace = best
                    .get(&key)
                    .map(|h| Version::parse(&h.version).ok() < Some(e.version.clone()))
                    .unwrap_or(true);
                if replace {
                    best.insert(key, hit);
                }
            }
        }
        let mut hits: Vec<SearchHit> = best.into_values().collect();
        if include_native {
            if let Some(nb) = self.native() {
                match nb.search(query) {
                    Ok(list) => {
                        for p in list.into_iter().take(200) {
                            let n = p.name.to_ascii_lowercase();
                            let score = if n == q {
                                90
                            } else if n.starts_with(&q) {
                                70
                            } else if n.contains(&q) {
                                55
                            } else {
                                25
                            };
                            hits.push(SearchHit {
                                name: p.name,
                                version: p.version,
                                arch: if p.arch.is_empty() {
                                    self.system.arch.clone()
                                } else {
                                    p.arch
                                },
                                repo: if p.repo.is_empty() {
                                    nb.name().into()
                                } else {
                                    p.repo
                                },
                                backend: nb.name().into(),
                                download_size: 0,
                                installed_size: 0,
                                license: "see native metadata".into(),
                                compatible: true,
                                incompatibility: None,
                                installed: p.installed,
                                description: p.summary,
                                score,
                            });
                        }
                    }
                    Err(e) => self.warnings.push(format!("native search failed: {e}")),
                }
            }
        }
        hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.name.cmp(&b.name)));
        Ok(hits)
    }

    pub fn info(&mut self, name: &str, include_native: bool) -> Result<PackageInfo> {
        let repos = self.loaded_repos()?;
        let installed = self.db.get(name)?;
        let mut available = Vec::new();
        let mut latest_entry = None;
        for r in &repos {
            for e in r.index.packages.iter().filter(|e| e.name == name) {
                available.push(AvailableVersion {
                    version: e.version.to_string(),
                    arch: e.arch.clone(),
                    repo: r.config.name.clone(),
                    size: e.size,
                    sha256: e.sha256.clone(),
                    signer: e.signer.clone(),
                    deprecated: e.deprecated.clone(),
                });
                if latest_entry
                    .as_ref()
                    .map(|(le, _): &(yanta_repository::IndexEntry, String)| le.version < e.version)
                    .unwrap_or(true)
                {
                    latest_entry = Some((e.clone(), r.config.name.clone()));
                }
            }
        }
        available.sort_by(|a, b| {
            Version::parse(&b.version)
                .ok()
                .cmp(&Version::parse(&a.version).ok())
        });
        let manifest = installed
            .as_ref()
            .and_then(|p| Manifest::from_toml(&p.manifest).ok());
        let native = if installed.is_none() && available.is_empty() && include_native {
            self.native().and_then(|nb| {
                nb.capture(&nb.info_cmd(
                    &yanta_backends::map_name(name, &self.system, &self.config.mapping).native,
                ))
                .ok()
            })
        } else {
            None
        };
        if installed.is_none()
            && available.is_empty()
            && native
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
        {
            return user(format!("package {name} was not found"));
        }
        let to_map = |m: &BTreeMap<String, yanta_format::DepSpec>| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.constraint().to_string()))
                .collect()
        };
        let (description, license, homepage, deps, opt, provides, conflicts) =
            match (&manifest, &latest_entry) {
                (Some(m), _) => (
                    m.package.description.clone(),
                    m.package.license.clone(),
                    m.package.homepage.clone(),
                    to_map(&m.dependencies),
                    to_map(&m.optional_dependencies),
                    m.relations.provides.clone(),
                    m.relations
                        .conflicts
                        .iter()
                        .map(|(k, v)| (k.clone(), v.to_string()))
                        .collect(),
                ),
                (None, Some((e, _))) => (
                    e.description.clone(),
                    e.license.clone(),
                    e.homepage.clone(),
                    to_map(&e.depends),
                    to_map(&e.optional_depends),
                    e.provides.clone(),
                    e.conflicts
                        .iter()
                        .map(|(k, v)| (k.clone(), v.to_string()))
                        .collect(),
                ),
                _ => (
                    String::new(),
                    None,
                    None,
                    BTreeMap::new(),
                    BTreeMap::new(),
                    vec![],
                    BTreeMap::new(),
                ),
            };
        let advisories = self
            .advisories(&repos)
            .into_iter()
            .filter(|a| a.package == name)
            .collect();
        let required_by = self.reverse_deps(name)?;
        Ok(PackageInfo {
            name: name.to_string(),
            files: if installed.is_some() {
                self.db.files_of(name)?.len()
            } else {
                0
            },
            installed,
            available,
            description,
            license,
            homepage,
            dependencies: deps,
            optional_dependencies: opt,
            provides,
            conflicts,
            required_by,
            advisories,
            pinned: self.db.pins()?.get(name).cloned(),
            held: self.db.holds()?.iter().any(|h| h == name),
            native,
        })
    }

    /// Installed packages that depend on `name` (directly).
    pub fn reverse_deps(&self, name: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let installed = self.db.installed()?;
        let target = installed
            .iter()
            .find(|p| p.name == name)
            .and_then(|p| Manifest::from_toml(&p.manifest).ok());
        let target_provides: Vec<String> = target
            .map(|m| {
                provides_of(&m.relations.provides)
                    .into_iter()
                    .map(|(n, _)| n)
                    .collect()
            })
            .unwrap_or_default();
        for p in &installed {
            if let Ok(m) = Manifest::from_toml(&p.manifest) {
                if m.dependencies
                    .keys()
                    .chain(m.optional_dependencies.keys())
                    .any(|d| d == name || target_provides.contains(d))
                {
                    out.push(p.name.clone());
                }
            }
        }
        Ok(out)
    }

    pub fn list(&mut self, kind: ListKind, include_native: bool) -> Result<Vec<ListEntry>> {
        let installed = self.db.installed()?;
        let mut out = Vec::new();
        match kind {
            ListKind::Installed | ListKind::Explicit => {
                for p in &installed {
                    if kind == ListKind::Explicit && !p.explicit {
                        continue;
                    }
                    out.push(ListEntry {
                        name: p.name.clone(),
                        version: p.version.clone(),
                        latest: None,
                        repo: p.repo.clone(),
                        backend: "yanta".into(),
                        explicit: p.explicit,
                    });
                }
                if include_native && kind == ListKind::Installed {
                    if let Some(nb) = self.native() {
                        for p in nb.installed().unwrap_or_default() {
                            out.push(ListEntry {
                                name: p.name,
                                version: p.version,
                                latest: None,
                                repo: "@system".into(),
                                backend: nb.name().into(),
                                explicit: true,
                            });
                        }
                    }
                }
            }
            ListKind::Orphans => {
                let orphans = self.orphans()?;
                for p in installed.iter().filter(|p| orphans.contains(&p.name)) {
                    out.push(ListEntry {
                        name: p.name.clone(),
                        version: p.version.clone(),
                        latest: None,
                        repo: p.repo.clone(),
                        backend: "yanta".into(),
                        explicit: false,
                    });
                }
            }
            ListKind::Available | ListKind::Outdated => {
                let repos = self.loaded_repos()?;
                let mut latest: BTreeMap<String, (Version, String)> = BTreeMap::new();
                for r in &repos {
                    for e in &r.index.packages {
                        if compat_problem(&e.compatibility, &e.arch, &self.system).is_some() {
                            continue;
                        }
                        let entry = latest
                            .entry(e.name.clone())
                            .or_insert((e.version.clone(), r.config.name.clone()));
                        if e.version > entry.0 {
                            *entry = (e.version.clone(), r.config.name.clone());
                        }
                    }
                }
                if kind == ListKind::Available {
                    for (n, (v, repo)) in latest {
                        let inst = installed.iter().find(|p| p.name == n);
                        out.push(ListEntry {
                            name: n,
                            version: v.to_string(),
                            latest: None,
                            repo,
                            backend: "yanta".into(),
                            explicit: inst.map(|p| p.explicit).unwrap_or(false),
                        });
                    }
                } else {
                    for p in &installed {
                        if let (Some((lv, repo)), Ok(iv)) =
                            (latest.get(&p.name), Version::parse(&p.version))
                        {
                            if lv > &iv {
                                out.push(ListEntry {
                                    name: p.name.clone(),
                                    version: p.version.clone(),
                                    latest: Some(lv.to_string()),
                                    repo: repo.clone(),
                                    backend: "yanta".into(),
                                    explicit: p.explicit,
                                });
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Resolve the full dependency closure of `name` (without installing).
    pub fn dependency_closure(&mut self, name: &str) -> Result<Closure> {
        let repos = self.loaded_repos()?;
        let installed = self.db.installed()?;
        let info = self.build_pool(&repos, &installed, &[], &[])?;
        let mut job = Job::new(&self.system.arch);
        job.requests.push(Dep::any(name));
        job.strict_priority = self.config.security.strict_repo_priority;
        let sol = yanta_resolver::solve(&info.pool, &job)?;
        let nodes: Vec<(String, String)> = sol
            .order
            .iter()
            .map(|&i| {
                (
                    info.pool.get(i).name.clone(),
                    info.pool.get(i).version.to_string(),
                )
            })
            .collect();
        let mut edges = Vec::new();
        for (from, tos) in &sol.edges {
            for t in tos {
                edges.push((
                    info.pool.get(*from).name.clone(),
                    info.pool.get(*t).name.clone(),
                ));
            }
        }
        edges.sort();
        let _ = Source::Installed;
        Ok((nodes, edges))
    }

    pub fn depends(&mut self, name: &str, recursive: bool) -> Result<BTreeMap<String, String>> {
        if recursive {
            let (nodes, _) = self.dependency_closure(name)?;
            return Ok(nodes.into_iter().filter(|(n, _)| n != name).collect());
        }
        let info = self.info(name, false)?;
        Ok(info.dependencies)
    }

    /// Graphviz DOT of the dependency closure.
    pub fn graph(&mut self, name: &str) -> Result<String> {
        let (nodes, edges) = self.dependency_closure(name)?;
        let mut s = String::from(
            "digraph yanta {\n  rankdir=LR;\n  node [shape=box, fontname=\"monospace\"];\n",
        );
        for (n, v) in &nodes {
            let style = if n == name { ", style=bold" } else { "" };
            s.push_str(&format!("  \"{n}\" [label=\"{n}\\n{v}\"{style}];\n"));
        }
        for (a, b) in edges {
            s.push_str(&format!("  \"{a}\" -> \"{b}\";\n"));
        }
        s.push_str("}\n");
        Ok(s)
    }

    /// Why is `name` installed? Paths from explicitly installed packages.
    pub fn why(&self, name: &str) -> Result<Vec<Vec<String>>> {
        let installed = self.db.installed()?;
        let Some(target) = installed.iter().find(|p| p.name == name) else {
            return user(format!("{name} is not installed by Yanta"));
        };
        if target.explicit {
            return Ok(vec![vec![format!("{name} (explicitly installed)")]]);
        }
        let manifests: BTreeMap<String, Manifest> = installed
            .iter()
            .filter_map(|p| {
                Manifest::from_toml(&p.manifest)
                    .ok()
                    .map(|m| (p.name.clone(), m))
            })
            .collect();
        // edges: package -> deps (resolved to installed names)
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (n, m) in &manifests {
            for d in deps_of(&m.dependencies, &m.package.architecture)
                .into_iter()
                .chain(deps_of(&m.optional_dependencies, &m.package.architecture))
            {
                for (on, om) in &manifests {
                    if on == &d.name
                        || provides_of(&om.relations.provides)
                            .iter()
                            .any(|(p, _)| p == &d.name)
                    {
                        adj.entry(n.clone()).or_default().insert(on.clone());
                    }
                }
            }
        }
        let mut paths = Vec::new();
        for root in installed.iter().filter(|p| p.explicit) {
            // BFS shortest path root -> name
            let mut prev: HashMap<String, String> = HashMap::new();
            let mut q = VecDeque::from([root.name.clone()]);
            let mut seen = BTreeSet::from([root.name.clone()]);
            while let Some(cur) = q.pop_front() {
                if cur == name {
                    let mut path = vec![cur.clone()];
                    let mut c = cur;
                    while let Some(p) = prev.get(&c) {
                        path.push(p.clone());
                        c = p.clone();
                    }
                    path.reverse();
                    paths.push(path);
                    break;
                }
                for nx in adj.get(&cur).into_iter().flatten() {
                    if seen.insert(nx.clone()) {
                        prev.insert(nx.clone(), cur.clone());
                        q.push_back(nx.clone());
                    }
                }
            }
        }
        if paths.is_empty() {
            paths.push(vec![format!(
                "{name} is an orphaned dependency (`yan autoremove` will remove it)"
            )]);
        }
        Ok(paths)
    }

    pub fn audit(&mut self) -> Result<AuditReport> {
        let repos = self.loaded_repos()?;
        let advisories = self.advisories(&repos);
        let installed = self.db.installed()?;
        let versions: Vec<(String, Version)> = installed
            .iter()
            .filter_map(|p| Version::parse(&p.version).ok().map(|v| (p.name.clone(), v)))
            .collect();
        let mut findings =
            yanta_audit::audit(versions.iter().map(|(n, v)| (n.as_str(), v)), &advisories);
        for f in &mut findings {
            let mut best: Option<Version> = None;
            for r in &repos {
                for e in r.index.packages.iter().filter(|e| e.name == f.package) {
                    if !f.advisory.affected.matches(&e.version)
                        && best.as_ref().map(|b| &e.version > b).unwrap_or(true)
                    {
                        best = Some(e.version.clone());
                    }
                }
            }
            f.available_fix = best.map(|v| v.to_string());
        }
        let log = yanta_security::AuditLog::new(self.layout.audit_log());
        let (n, err) = match log.verify() {
            Ok(n) => (Some(n), None),
            Err(e) => (None, Some(e.to_string())),
        };
        Ok(AuditReport {
            findings,
            scanned: installed.len(),
            advisories: advisories.len(),
            audit_log_records: n,
            audit_log_error: err,
        })
    }

    pub fn history(&self, limit: usize) -> Result<Vec<yanta_db::TxRecord>> {
        Ok(self.db.transactions(limit)?)
    }
}
