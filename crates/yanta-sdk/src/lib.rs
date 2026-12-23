//! Yanta SDK — embed Yanta in other programs.
//!
//! A small, stable facade over [`yanta_core`]. Every mutating call is split
//! into *plan* (inspectable, serialisable) and *commit*.
//!
//! ```no_run
//! use yanta_sdk::{Client, Scope};
//! let mut c = Client::open(Scope::User)?;
//! c.sync()?;
//! let plan = c.plan_install(&["hello"])?;
//! println!("{}", serde_json::to_string_pretty(&plan)?);
//! c.commit(plan)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::path::PathBuf;
pub use yanta_core::{self as core, CommitReport, Error, InstallOpts, Plan, Result, SearchHit};

/// Where packages are installed.
#[derive(Debug, Clone)]
pub enum Scope {
    /// `/var/lib/yanta` (requires root).
    System,
    /// `~/.local/share/yanta` (rootless).
    User,
    /// Any directory (tests, containers, project environments).
    Root(PathBuf),
}

pub struct Client {
    inner: yanta_core::Yanta,
}

impl Client {
    pub fn open(scope: Scope) -> Result<Self> {
        Self::open_with(
            scope,
            yanta_core::Options {
                assume_yes: true,
                ..Default::default()
            },
        )
    }

    pub fn open_with(scope: Scope, opts: yanta_core::Options) -> Result<Self> {
        let layout = match scope {
            Scope::System => yanta_core::store::Layout::system(),
            Scope::User => yanta_core::store::Layout::user(),
            Scope::Root(p) => yanta_core::store::Layout::rooted(&p),
        };
        Ok(Client {
            inner: yanta_core::Yanta::open(layout, opts)?,
        })
    }

    /// Access the full engine.
    pub fn engine(&mut self) -> &mut yanta_core::Yanta {
        &mut self.inner
    }

    /// Refresh all repositories; returns the names that failed.
    pub fn sync(&mut self) -> Result<Vec<String>> {
        Ok(self
            .inner
            .repo_sync(&[])?
            .into_iter()
            .filter_map(|r| r.err())
            .collect())
    }

    pub fn search(&mut self, q: &str) -> Result<Vec<SearchHit>> {
        self.inner.search(q, false)
    }

    pub fn installed(&mut self) -> Result<Vec<yanta_core::ListEntry>> {
        self.inner.list(yanta_core::ListKind::Installed, false)
    }

    pub fn plan_install(&mut self, specs: &[&str]) -> Result<Plan> {
        let specs: Vec<String> = specs.iter().map(|s| s.to_string()).collect();
        Ok(self
            .inner
            .plan_install(
                &specs,
                &InstallOpts {
                    backend: Some("yanta".into()),
                    ..Default::default()
                },
            )?
            .0)
    }

    pub fn plan_remove(&mut self, names: &[&str]) -> Result<Plan> {
        let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        self.inner.plan_remove(&names, false, false, Some("yanta"))
    }

    pub fn plan_upgrade(&mut self, security_only: bool) -> Result<Plan> {
        self.inner.plan_upgrade(&[], security_only, Some("yanta"))
    }

    /// Execute a plan. Package scripts follow the configured policy; in the SDK
    /// there is no interactive prompt, so `prompt` behaves like `deny`.
    pub fn commit(&mut self, plan: Plan) -> Result<CommitReport> {
        self.inner.commit(plan, &yanta_core::NoPrompt)
    }

    pub fn rollback(&mut self) -> Result<yanta_core::transaction::TxReport> {
        self.inner.rollback(None, None)
    }

    pub fn audit(&mut self) -> Result<yanta_core::AuditReport> {
        self.inner.audit()
    }
}
