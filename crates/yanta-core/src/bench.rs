//! `yan benchmark`: measures this machine; never reports fabricated numbers.

use crate::ctx::{Result, Yanta};
use serde::Serialize;
use std::process::{Command, Stdio};
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct Measurement {
    pub name: String,
    pub tool: String,
    pub runs: usize,
    pub median_ms: f64,
    pub min_ms: f64,
    pub detail: String,
}

fn stats(mut v: Vec<f64>) -> (f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let med = if v.is_empty() { 0.0 } else { v[v.len() / 2] };
    (med, v.first().copied().unwrap_or(0.0))
}

fn time<F: FnMut() -> bool>(runs: usize, mut f: F) -> Option<Vec<f64>> {
    let mut out = Vec::new();
    for _ in 0..runs {
        let t = Instant::now();
        if !f() {
            return None;
        }
        out.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    Some(out)
}

fn run_quiet(argv: &[&str]) -> bool {
    Command::new(argv[0])
        .args(&argv[1..])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

impl Yanta {
    pub fn benchmark(&mut self, runs: usize, compare_native: bool) -> Result<Vec<Measurement>> {
        let runs = runs.clamp(1, 100);
        let mut out = Vec::new();
        let mut push = |name: &str, tool: &str, times: Option<Vec<f64>>, detail: String| {
            if let Some(t) = times {
                let n = t.len();
                let (median_ms, min_ms) = stats(t);
                out.push(Measurement {
                    name: name.into(),
                    tool: tool.into(),
                    runs: n,
                    median_ms,
                    min_ms,
                    detail,
                });
            }
        };
        if let Ok(exe) = std::env::current_exe() {
            let e = exe.display().to_string();
            push(
                "startup (process spawn + `yan version`)",
                "yan",
                time(runs, || run_quiet(&[&e, "version"])),
                "warm page cache".into(),
            );
        }
        let dbp = self.layout.db_path();
        push(
            "open database + list installed",
            "yan",
            time(runs, || {
                yanta_db::Db::open(&dbp).and_then(|d| d.installed()).is_ok()
            }),
            String::new(),
        );
        let mut n_pkgs = 0;
        let t = time(runs, || {
            let r = self.loaded_repos();
            n_pkgs = r
                .as_ref()
                .map(|v| v.iter().map(|x| x.index.packages.len()).sum())
                .unwrap_or(0);
            r.is_ok()
        });
        push(
            "load + verify repository metadata",
            "yan",
            t,
            format!("{n_pkgs} packages, signatures re-verified"),
        );
        push(
            "search \"lib\" (Yanta repositories)",
            "yan",
            time(runs, || self.search("lib", false).is_ok()),
            String::new(),
        );
        // resolution of every available package
        let names: Vec<String> = self
            .list(crate::query::ListKind::Available, false)
            .map(|l| l.into_iter().map(|e| e.name).take(200).collect())
            .unwrap_or_default();
        if !names.is_empty() {
            let repos = self.loaded_repos()?;
            let installed = self.db.installed()?;
            let info = self.build_pool(&repos, &installed, &[], &[])?;
            let arch = self.system.arch.clone();
            let mut ok = 0;
            let t = time(runs.min(5), || {
                ok = 0;
                for n in &names {
                    let mut job = yanta_resolver::Job::new(&arch);
                    job.requests.push(yanta_resolver::Dep::any(n));
                    if yanta_resolver::solve(&info.pool, &job).is_ok() {
                        ok += 1;
                    }
                }
                true
            });
            push(
                "resolve each available package",
                "yan",
                t,
                format!("{} requests, {ok} solvable", names.len()),
            );
        }
        let installed = self.db.installed()?.len();
        if installed > 0 {
            push(
                "verify all installed files (SHA-256)",
                "yan",
                time(1, || self.verify_installed(&[]).is_ok()),
                format!("{installed} packages"),
            );
        }
        if compare_native {
            let candidates: &[(&str, &[&str])] = &[
                ("apt-cache", &["apt-cache", "search", "--names-only", "lib"]),
                ("dnf", &["dnf", "-C", "-q", "search", "lib"]),
                ("pacman", &["pacman", "-Ss", "lib"]),
                ("zypper", &["zypper", "--no-refresh", "-q", "search", "lib"]),
                ("apk", &["apk", "search", "lib"]),
            ];
            for (tool, argv) in candidates {
                if yanta_backends::which(argv[0]).is_some() {
                    push(
                        &format!("search \"lib\" ({tool}, native metadata)"),
                        tool,
                        time(runs, || run_quiet(argv)),
                        "different repositories and data volume; compare with care".into(),
                    );
                }
            }
            for (tool, argv) in [
                ("dpkg-query", vec!["dpkg-query", "-W"]),
                ("rpm", vec!["rpm", "-qa"]),
                ("pacman", vec!["pacman", "-Q"]),
            ] {
                if yanta_backends::which(argv[0]).is_some() {
                    push(
                        &format!("list installed ({tool})"),
                        tool,
                        time(runs, || run_quiet(&argv)),
                        String::new(),
                    );
                }
            }
        }
        Ok(out)
    }
}
