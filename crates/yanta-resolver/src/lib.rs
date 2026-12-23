//! Yanta dependency resolver.
//!
//! A complete backtracking search over package candidates with:
//!
//! * one version per package name, multiple versions available
//! * virtual packages / capabilities (`provides`), versioned or not
//! * conflicts and replacements
//! * architecture filtering
//! * pins (version constraints), holds (stay at installed version)
//! * strict repository priority (dependency-confusion protection)
//! * minimal-change preference (keep installed versions unless upgrading)
//! * security-prioritised ordering
//! * optional dependencies (installed when satisfiable, skipped otherwise)
//! * human-readable explanations of the deepest failure
//! * dependency cycle detection and a dependency-first install order (Tarjan SCC)

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use yanta_format::{Constraint, Version};

#[derive(Debug, Clone, Serialize)]
pub struct Dep {
    pub name: String,
    pub constraint: Constraint,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
}

impl Dep {
    pub fn new(name: &str, constraint: Constraint) -> Self {
        Dep {
            name: name.to_string(),
            constraint,
            repo: None,
        }
    }
    pub fn any(name: &str) -> Self {
        Dep::new(name, Constraint::any())
    }
}

impl std::fmt::Display for Dep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.constraint.is_any() {
            write!(f, "{}", self.name)?;
        } else {
            write!(f, "{} {}", self.name, self.constraint)?;
        }
        if let Some(r) = &self.repo {
            write!(f, " (from {r})")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub name: String,
    pub version: Version,
    pub arch: String,
    /// Repository the candidate comes from (for installed packages: their origin).
    pub repo: String,
    pub priority: i32,
    pub deps: Vec<Dep>,
    pub optional_deps: Vec<Dep>,
    pub provides: Vec<(String, Option<Version>)>,
    pub conflicts: Vec<Dep>,
    pub replaces: Vec<Dep>,
    pub installed: bool,
    /// This version fixes a known vulnerability in the installed version.
    pub security_fix: bool,
}

impl Candidate {
    pub fn new(name: &str, version: &str) -> Self {
        Candidate {
            name: name.to_string(),
            version: Version::parse(version).expect("valid version"),
            arch: "any".into(),
            repo: "test".into(),
            priority: 0,
            deps: vec![],
            optional_deps: vec![],
            provides: vec![],
            conflicts: vec![],
            replaces: vec![],
            installed: false,
            security_fix: false,
        }
    }

    pub fn label(&self) -> String {
        format!("{} {}", self.name, self.version)
    }

    fn satisfies(&self, dep: &Dep) -> bool {
        if self.name == dep.name {
            return dep.constraint.matches(&self.version);
        }
        self.provides.iter().any(|(n, v)| {
            n == &dep.name
                && match v {
                    Some(v) => dep.constraint.matches(v),
                    None => dep.constraint.is_any(),
                }
        })
    }
}

#[derive(Debug, Default, Clone)]
pub struct Pool {
    cands: Vec<Candidate>,
    by_name: HashMap<String, Vec<usize>>,
    by_provide: HashMap<String, Vec<usize>>,
}

impl Pool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, c: Candidate) -> usize {
        let id = self.cands.len();
        self.by_name.entry(c.name.clone()).or_default().push(id);
        for (p, _) in &c.provides {
            if p != &c.name {
                self.by_provide.entry(p.clone()).or_default().push(id);
            }
        }
        self.cands.push(c);
        id
    }

    pub fn get(&self, id: usize) -> &Candidate {
        &self.cands[id]
    }

    pub fn len(&self) -> usize {
        self.cands.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cands.is_empty()
    }

    pub fn by_name(&self, name: &str) -> &[usize] {
        self.by_name.get(name).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn providers(&self, name: &str) -> impl Iterator<Item = usize> + '_ {
        self.by_name(name)
            .iter()
            .copied()
            .chain(self.by_provide.get(name).into_iter().flatten().copied())
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.by_name.keys()
    }
}

#[derive(Debug, Clone, Default)]
pub enum Upgrade {
    #[default]
    None,
    All,
    Only(HashSet<String>),
}

#[derive(Debug, Clone)]
pub struct Job {
    pub requests: Vec<Dep>,
    /// Names that must stay installed (any version, installed preferred).
    pub keep: Vec<String>,
    pub pins: HashMap<String, Constraint>,
    pub holds: HashSet<String>,
    pub forbid: HashSet<String>,
    pub upgrade: Upgrade,
    pub arch: String,
    pub include_optional: bool,
    pub prefer_security: bool,
    /// Only consider candidates from the highest-priority repositories offering a name.
    pub strict_priority: bool,
    pub max_steps: usize,
}

impl Job {
    pub fn new(arch: &str) -> Self {
        Job {
            requests: vec![],
            keep: vec![],
            pins: HashMap::new(),
            holds: HashSet::new(),
            forbid: HashSet::new(),
            upgrade: Upgrade::None,
            arch: arch.to_string(),
            include_optional: false,
            prefer_security: false,
            strict_priority: true,
            max_steps: 200_000,
        }
    }

    fn wants_latest(&self, name: &str) -> bool {
        match &self.upgrade {
            Upgrade::None => false,
            Upgrade::All => true,
            Upgrade::Only(s) => s.contains(name),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Solution {
    /// Selected candidates in dependency-first install order.
    pub order: Vec<usize>,
    /// Dependency cycles among selected packages (installed together).
    pub cycles: Vec<Vec<String>>,
    /// For each selected candidate, why it was selected.
    pub reasons: HashMap<usize, String>,
    /// Edges: candidate -> candidates it depends on.
    pub edges: HashMap<usize, Vec<usize>>,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum ResolveError {
    #[error("{0}")]
    Unsatisfiable(String),
    #[error("dependency resolution gave up after {0} steps; last problem:\n{1}")]
    StepLimit(usize, String),
}

#[derive(Debug, Clone)]
struct Obligation {
    dep: Dep,
    parent: Option<usize>,
    optional: bool,
}

#[derive(Debug, Clone)]
struct Failure {
    pos: usize,
    chain: Vec<String>,
    reasons: Vec<String>,
}

enum Check {
    Satisfied,
    Open,
    Clash(String),
}

struct Solver<'a> {
    pool: &'a Pool,
    job: &'a Job,
    assigned: HashMap<String, usize>,
    selected_by: HashMap<usize, Option<usize>>,
    pending: Vec<Obligation>,
    steps: usize,
    best: Option<Failure>,
    installed: HashMap<String, usize>,
    max_priority: HashMap<String, i32>,
}

impl<'a> Solver<'a> {
    fn new(pool: &'a Pool, job: &'a Job) -> Self {
        let mut installed = HashMap::new();
        let mut max_priority: HashMap<String, i32> = HashMap::new();
        for (i, c) in pool.cands.iter().enumerate() {
            if c.installed {
                installed.insert(c.name.clone(), i);
            } else {
                let e = max_priority.entry(c.name.clone()).or_insert(i32::MIN);
                *e = (*e).max(c.priority);
            }
        }
        Solver {
            pool,
            job,
            assigned: HashMap::new(),
            selected_by: HashMap::new(),
            pending: vec![],
            steps: 0,
            best: None,
            installed,
            max_priority,
        }
    }

    fn chain(&self, mut parent: Option<usize>) -> Vec<String> {
        let mut out = Vec::new();
        let mut guard = 0;
        while let Some(p) = parent {
            out.push(self.pool.get(p).label());
            parent = self.selected_by.get(&p).copied().flatten();
            guard += 1;
            if guard > 1000 {
                break;
            }
        }
        out.reverse();
        out
    }

    fn check(&self, ob: &Obligation) -> Check {
        if let Some(&a) = self.assigned.get(&ob.dep.name) {
            let c = self.pool.get(a);
            if ob.dep.constraint.matches(&c.version) {
                if let Some(r) = &ob.dep.repo {
                    if &c.repo != r {
                        return Check::Clash(format!(
                            "{} is selected from repository {}, but {} is required",
                            c.label(),
                            c.repo,
                            ob.dep
                        ));
                    }
                }
                return Check::Satisfied;
            }
            let by = self
                .selected_by
                .get(&a)
                .copied()
                .flatten()
                .map(|p| self.pool.get(p).label())
                .unwrap_or_else(|| "the request".into());
            return Check::Clash(format!(
                "{} was selected (required by {by}), but {} is required",
                c.label(),
                ob.dep
            ));
        }
        for &a in self.assigned.values() {
            if self.pool.get(a).name != ob.dep.name && self.pool.get(a).satisfies(&ob.dep) {
                return Check::Satisfied;
            }
        }
        Check::Open
    }

    fn conflict_with_assigned(&self, c: &Candidate) -> Option<String> {
        for d in c.conflicts.iter().chain(c.replaces.iter()) {
            for &a in self.assigned.values() {
                if self.pool.get(a).satisfies(d) {
                    return Some(format!(
                        "{} conflicts with {}",
                        c.label(),
                        self.pool.get(a).label()
                    ));
                }
            }
        }
        for &a in self.assigned.values() {
            let other = self.pool.get(a);
            for d in other.conflicts.iter().chain(other.replaces.iter()) {
                if c.satisfies(d) {
                    return Some(format!("{} conflicts with {}", other.label(), c.label()));
                }
            }
        }
        None
    }

    /// Candidates for an open obligation, best first, plus reasons for rejections.
    fn candidates(&self, ob: &Obligation) -> (Vec<usize>, Vec<String>) {
        let mut ok = Vec::new();
        let mut rejected = Vec::new();
        let mut seen = HashSet::new();
        for id in self.pool.providers(&ob.dep.name) {
            if !seen.insert(id) {
                continue;
            }
            let c = self.pool.get(id);
            let label = c.label();
            if !c.satisfies(&ob.dep) {
                rejected.push(format!("{label} does not match {}", ob.dep));
                continue;
            }
            if c.arch != "any" && c.arch != self.job.arch {
                rejected.push(format!(
                    "{label} is built for {} (system is {})",
                    c.arch, self.job.arch
                ));
                continue;
            }
            if let Some(r) = &ob.dep.repo {
                if &c.repo != r {
                    rejected.push(format!(
                        "{label} comes from {} (required repository {r})",
                        c.repo
                    ));
                    continue;
                }
            }
            if self.job.forbid.contains(&c.name) {
                rejected.push(format!("{label} is being removed"));
                continue;
            }
            if let Some(pin) = self.job.pins.get(&c.name) {
                if !pin.matches(&c.version) {
                    rejected.push(format!("{label} is excluded by pin {} {pin}", c.name));
                    continue;
                }
            }
            if self.job.holds.contains(&c.name)
                && self.installed.contains_key(&c.name)
                && !c.installed
            {
                rejected.push(format!(
                    "{label}: {} is held at its installed version",
                    c.name
                ));
                continue;
            }
            if !c.installed && self.job.strict_priority && ob.dep.repo.is_none() {
                if let Some(&maxp) = self.max_priority.get(&c.name) {
                    if c.priority < maxp {
                        rejected.push(format!(
                            "{label} from {} is shadowed by a higher-priority repository",
                            c.repo
                        ));
                        continue;
                    }
                }
            }
            if let Some(&a) = self.assigned.get(&c.name) {
                if a != id {
                    rejected.push(format!(
                        "{label}: another version of {} is already selected",
                        c.name
                    ));
                    continue;
                }
            }
            if let Some(why) = self.conflict_with_assigned(c) {
                rejected.push(why);
                continue;
            }
            ok.push(id);
        }
        if ok.is_empty() && rejected.is_empty() {
            rejected.push(format!("no package provides {}", ob.dep.name));
        }
        let job = self.job;
        let pool = self.pool;
        let dep_name = ob.dep.name.clone();
        ok.sort_by(|&a, &b| {
            let ca = pool.get(a);
            let cb = pool.get(b);
            let keep_installed = |c: &Candidate| c.installed && !job.wants_latest(&c.name);
            keep_installed(cb)
                .cmp(&keep_installed(ca))
                .then_with(|| (cb.name == dep_name).cmp(&(ca.name == dep_name)))
                .then_with(|| {
                    if job.prefer_security {
                        cb.security_fix.cmp(&ca.security_fix)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| cb.priority.cmp(&ca.priority))
                .then_with(|| cb.version.cmp(&ca.version))
                .then_with(|| cb.installed.cmp(&ca.installed))
        });
        (ok, rejected)
    }

    fn record(&mut self, pos: usize, parent: Option<usize>, reasons: Vec<String>, dep: &Dep) {
        if self.best.as_ref().map(|b| pos >= b.pos).unwrap_or(true) {
            let mut chain = self.chain(parent);
            chain.push(format!("needs {dep}"));
            self.best = Some(Failure {
                pos,
                chain,
                reasons,
            });
        }
    }

    fn push_deps(&mut self, id: usize) {
        let c = self.pool.get(id);
        for d in &c.deps {
            self.pending.push(Obligation {
                dep: d.clone(),
                parent: Some(id),
                optional: false,
            });
        }
        if self.job.include_optional {
            for d in &c.optional_deps {
                self.pending.push(Obligation {
                    dep: d.clone(),
                    parent: Some(id),
                    optional: true,
                });
            }
        }
    }

    fn search(&mut self, mut pos: usize) -> Result<bool, ResolveError> {
        self.steps += 1;
        if self.steps > self.job.max_steps {
            return Err(ResolveError::StepLimit(self.job.max_steps, self.explain()));
        }
        loop {
            if pos >= self.pending.len() {
                return Ok(true);
            }
            match self.check(&self.pending[pos]) {
                Check::Satisfied => pos += 1,
                Check::Open => break,
                Check::Clash(reason) => {
                    let ob = self.pending[pos].clone();
                    if ob.optional {
                        pos += 1;
                        continue;
                    }
                    self.record(pos, ob.parent, vec![reason], &ob.dep);
                    return Ok(false);
                }
            }
        }
        let ob = self.pending[pos].clone();
        let (cands, rejected) = self.candidates(&ob);
        if cands.is_empty() {
            if ob.optional {
                return self.search(pos + 1);
            }
            self.record(pos, ob.parent, rejected, &ob.dep);
            return Ok(false);
        }
        for id in cands {
            let mark = self.pending.len();
            let name = self.pool.get(id).name.clone();
            self.assigned.insert(name.clone(), id);
            self.selected_by.insert(id, ob.parent);
            self.push_deps(id);
            if self.search(pos + 1)? {
                return Ok(true);
            }
            self.assigned.remove(&name);
            self.selected_by.remove(&id);
            self.pending.truncate(mark);
        }
        Ok(false)
    }

    fn explain(&self) -> String {
        match &self.best {
            None => "no solution found".into(),
            Some(f) => {
                let mut s = String::new();
                for (i, step) in f.chain.iter().enumerate() {
                    let indent = "   ".repeat(i);
                    if i == 0 {
                        s.push_str(&format!("  {step}\n"));
                    } else {
                        s.push_str(&format!("  {indent}└─ {step}\n"));
                    }
                }
                let indent = "   ".repeat(f.chain.len());
                for r in &f.reasons {
                    s.push_str(&format!("  {indent}✗ {r}\n"));
                }
                s
            }
        }
    }
}

/// Resolve `job` against `pool`.
pub fn solve(pool: &Pool, job: &Job) -> Result<Solution, ResolveError> {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn_scoped(s, || solve_inner(pool, job))
            .expect("spawn resolver thread")
            .join()
            .expect("resolver thread panicked")
    })
}

fn solve_inner(pool: &Pool, job: &Job) -> Result<Solution, ResolveError> {
    let mut solver = Solver::new(pool, job);
    for r in &job.requests {
        solver.pending.push(Obligation {
            dep: r.clone(),
            parent: None,
            optional: false,
        });
    }
    for k in &job.keep {
        if !job.forbid.contains(k) {
            solver.pending.push(Obligation {
                dep: Dep::any(k),
                parent: None,
                optional: false,
            });
        }
    }
    if !solver.search(0)? {
        return Err(ResolveError::Unsatisfiable(format!(
            "cannot satisfy dependencies:\n{}",
            solver.explain()
        )));
    }
    let selected: Vec<usize> = {
        let mut v: Vec<usize> = solver.assigned.values().copied().collect();
        v.sort_by(|a, b| pool.get(*a).name.cmp(&pool.get(*b).name));
        v
    };
    // dependency edges
    let mut edges: HashMap<usize, Vec<usize>> = HashMap::new();
    for &id in &selected {
        let c = pool.get(id);
        let mut out = Vec::new();
        for d in c.deps.iter().chain(c.optional_deps.iter()) {
            if let Some(&t) = solver
                .assigned
                .get(&d.name)
                .filter(|&&t| pool.get(t).satisfies(d))
            {
                out.push(t);
            } else if let Some(&t) = selected.iter().find(|&&t| pool.get(t).satisfies(d)) {
                out.push(t);
            }
        }
        out.sort();
        out.dedup();
        out.retain(|t| *t != id || c.deps.iter().any(|d| d.name == c.name));
        edges.insert(id, out);
    }
    let (order, cycles) = tarjan_order(&selected, &edges, pool);
    let reasons = selected
        .iter()
        .map(|&id| {
            let why = match solver.selected_by.get(&id).copied().flatten() {
                Some(p) => format!("required by {}", pool.get(p).label()),
                None => "requested".to_string(),
            };
            (id, why)
        })
        .collect();
    Ok(Solution {
        order,
        cycles,
        reasons,
        edges,
    })
}

/// Tarjan's SCC algorithm; returns nodes dependency-first and cycles (SCCs > 1).
fn tarjan_order(
    nodes: &[usize],
    edges: &HashMap<usize, Vec<usize>>,
    pool: &Pool,
) -> (Vec<usize>, Vec<Vec<String>>) {
    struct St<'e> {
        index: usize,
        idx: HashMap<usize, usize>,
        low: HashMap<usize, usize>,
        on: HashSet<usize>,
        stack: Vec<usize>,
        out: Vec<Vec<usize>>,
        edges: &'e HashMap<usize, Vec<usize>>,
    }
    fn strong(v: usize, st: &mut St) {
        st.idx.insert(v, st.index);
        st.low.insert(v, st.index);
        st.index += 1;
        st.stack.push(v);
        st.on.insert(v);
        let succ = st.edges.get(&v).cloned().unwrap_or_default();
        for w in succ {
            if !st.idx.contains_key(&w) {
                strong(w, st);
                let lw = st.low[&w];
                let lv = st.low.get_mut(&v).unwrap();
                *lv = (*lv).min(lw);
            } else if st.on.contains(&w) {
                let iw = st.idx[&w];
                let lv = st.low.get_mut(&v).unwrap();
                *lv = (*lv).min(iw);
            }
        }
        if st.low[&v] == st.idx[&v] {
            let mut comp = Vec::new();
            loop {
                let w = st.stack.pop().unwrap();
                st.on.remove(&w);
                comp.push(w);
                if w == v {
                    break;
                }
            }
            st.out.push(comp);
        }
    }
    let mut st = St {
        index: 0,
        idx: HashMap::new(),
        low: HashMap::new(),
        on: HashSet::new(),
        stack: vec![],
        out: vec![],
        edges,
    };
    for &n in nodes {
        if !st.idx.contains_key(&n) {
            strong(n, &mut st);
        }
    }
    let mut order = Vec::new();
    let mut cycles = Vec::new();
    for comp in st.out {
        if comp.len() > 1 {
            let mut names: Vec<String> = comp.iter().map(|&c| pool.get(c).name.clone()).collect();
            names.sort();
            cycles.push(names);
        }
        let mut comp = comp;
        comp.sort_by(|a, b| pool.get(*a).name.cmp(&pool.get(*b).name));
        order.extend(comp);
    }
    (order, cycles)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Constraint {
        Constraint::parse(s).unwrap()
    }

    fn cand(name: &str, ver: &str, deps: &[(&str, &str)]) -> Candidate {
        let mut x = Candidate::new(name, ver);
        x.deps = deps.iter().map(|(n, k)| Dep::new(n, c(k))).collect();
        x
    }

    fn names(pool: &Pool, s: &Solution) -> Vec<String> {
        s.order.iter().map(|&i| pool.get(i).label()).collect()
    }

    #[test]
    fn picks_latest_and_orders_deps_first() {
        let mut p = Pool::new();
        p.add(cand("app", "1.0", &[("lib", ">=1")]));
        p.add(cand("app", "2.0", &[("lib", ">=2")]));
        p.add(cand("lib", "1.5", &[]));
        p.add(cand("lib", "2.1", &[("base", "*")]));
        p.add(cand("base", "1", &[]));
        let mut job = Job::new("x86_64");
        job.requests.push(Dep::any("app"));
        let s = solve(&p, &job).unwrap();
        assert_eq!(names(&p, &s), vec!["base 1", "lib 2.1", "app 2.0"]);
    }

    #[test]
    fn backtracks() {
        let mut p = Pool::new();
        p.add(cand("app", "2.0", &[("lib", ">=2"), ("other", "*")]));
        p.add(cand("app", "1.0", &[("lib", "<2"), ("other", "*")]));
        p.add(cand("lib", "2.0", &[]));
        p.add(cand("lib", "1.0", &[]));
        p.add(cand("other", "1.0", &[("lib", "<2")]));
        let mut job = Job::new("x86_64");
        job.requests.push(Dep::any("app"));
        let s = solve(&p, &job).unwrap();
        assert!(names(&p, &s).contains(&"app 1.0".to_string()));
        assert!(names(&p, &s).contains(&"lib 1.0".to_string()));
    }

    #[test]
    fn explains_failure() {
        let mut p = Pool::new();
        p.add(cand("app", "1.0", &[("lib", ">=3")]));
        p.add(cand("lib", "2.0", &[]));
        let mut job = Job::new("x86_64");
        job.requests.push(Dep::any("app"));
        let err = solve(&p, &job).unwrap_err().to_string();
        assert!(err.contains("app 1.0"), "{err}");
        assert!(err.contains("lib 2.0 does not match lib >=3"), "{err}");
    }

    #[test]
    fn virtual_packages_and_conflicts() {
        let mut p = Pool::new();
        let mut nginx = cand("nginx", "1.25", &[]);
        nginx.provides.push(("http-server".into(), None));
        nginx.conflicts.push(Dep::any("apache"));
        p.add(nginx);
        let mut apache = cand("apache", "2.4", &[]);
        apache.provides.push(("http-server".into(), None));
        apache.priority = -1;
        p.add(apache);
        p.add(cand("webapp", "1", &[("http-server", "*")]));
        let mut job = Job::new("x86_64");
        job.requests.push(Dep::any("webapp"));
        let s = solve(&p, &job).unwrap();
        assert!(names(&p, &s).contains(&"nginx 1.25".to_string()));
        let mut job2 = Job::new("x86_64");
        job2.requests.push(Dep::any("nginx"));
        job2.requests.push(Dep::any("apache"));
        let err = solve(&p, &job2).unwrap_err().to_string();
        assert!(err.contains("conflicts"), "{err}");
    }

    #[test]
    fn minimal_change_pins_holds() {
        let mut p = Pool::new();
        let mut installed = cand("lib", "1.0", &[]);
        installed.installed = true;
        p.add(installed);
        p.add(cand("lib", "2.0", &[]));
        p.add(cand("tool", "1.0", &[("lib", ">=1")]));
        let mut job = Job::new("x86_64");
        job.requests.push(Dep::any("tool"));
        job.keep.push("lib".into());
        let s = solve(&p, &job).unwrap();
        assert!(
            names(&p, &s).contains(&"lib 1.0".to_string()),
            "keeps installed"
        );
        job.upgrade = Upgrade::All;
        let s = solve(&p, &job).unwrap();
        assert!(names(&p, &s).contains(&"lib 2.0".to_string()), "upgrades");
        job.pins.insert("lib".into(), c("<2"));
        let s = solve(&p, &job).unwrap();
        assert!(
            names(&p, &s).contains(&"lib 1.0".to_string()),
            "pin respected"
        );
        job.pins.clear();
        job.holds.insert("lib".into());
        let s = solve(&p, &job).unwrap();
        assert!(
            names(&p, &s).contains(&"lib 1.0".to_string()),
            "hold respected"
        );
    }

    #[test]
    fn strict_priority_blocks_dependency_confusion() {
        let mut p = Pool::new();
        let mut internal = cand("acme-auth", "1.0", &[]);
        internal.repo = "internal".into();
        internal.priority = 100;
        p.add(internal);
        let mut evil = cand("acme-auth", "99.0", &[]);
        evil.repo = "public".into();
        evil.priority = 10;
        p.add(evil);
        let mut job = Job::new("x86_64");
        job.requests.push(Dep::any("acme-auth"));
        let s = solve(&p, &job).unwrap();
        assert_eq!(p.get(s.order[0]).repo, "internal");
    }

    #[test]
    fn arch_and_optional() {
        let mut p = Pool::new();
        let mut arm = cand("drv", "2.0", &[]);
        arm.arch = "aarch64".into();
        p.add(arm);
        let mut x = cand("drv", "1.0", &[]);
        x.arch = "x86_64".into();
        p.add(x);
        let mut app = cand("app", "1", &[("drv", "*")]);
        app.optional_deps.push(Dep::any("missing-extra"));
        app.optional_deps.push(Dep::any("drv"));
        p.add(app);
        let mut job = Job::new("x86_64");
        job.include_optional = true;
        job.requests.push(Dep::any("app"));
        let s = solve(&p, &job).unwrap();
        assert!(names(&p, &s).contains(&"drv 1.0".to_string()));
        assert_eq!(s.order.len(), 2);
    }

    #[test]
    fn detects_cycles() {
        let mut p = Pool::new();
        p.add(cand("a", "1", &[("b", "*")]));
        p.add(cand("b", "1", &[("c", "*")]));
        p.add(cand("c", "1", &[("a", "*")]));
        let mut job = Job::new("x86_64");
        job.requests.push(Dep::any("a"));
        let s = solve(&p, &job).unwrap();
        assert_eq!(
            s.cycles,
            vec![vec!["a".to_string(), "b".into(), "c".into()]]
        );
        assert_eq!(s.order.len(), 3);
    }

    #[test]
    fn security_preference() {
        let mut p = Pool::new();
        let mut fix = cand("ssl", "3.0.9", &[]);
        fix.security_fix = true;
        fix.priority = 0;
        p.add(fix);
        let mut newest = cand("ssl", "3.1.0", &[]);
        newest.priority = 0;
        p.add(newest);
        let mut job = Job::new("x86_64");
        job.requests.push(Dep::any("ssl"));
        job.prefer_security = true;
        let s = solve(&p, &job).unwrap();
        assert_eq!(p.get(s.order[0]).version.as_str(), "3.0.9");
    }

    #[test]
    fn handles_large_chains() {
        let mut p = Pool::new();
        for i in 0..2000 {
            let deps = if i + 1 < 2000 {
                vec![(format!("p{}", i + 1), "*".to_string())]
            } else {
                vec![]
            };
            let d: Vec<(&str, &str)> = deps.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            p.add(cand(&format!("p{i}"), "1.0", &d));
        }
        let mut job = Job::new("x86_64");
        job.requests.push(Dep::any("p0"));
        let s = solve(&p, &job).unwrap();
        assert_eq!(s.order.len(), 2000);
        assert_eq!(p.get(s.order[0]).name, "p1999");
    }
}
