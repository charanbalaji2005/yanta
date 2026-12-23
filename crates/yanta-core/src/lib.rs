//! Yanta core: the package management engine used by the `yan` CLI, the SDK
//! and other front-ends.
//!
//! ```no_run
//! use yanta_core::{choose_layout, Options, Yanta, NoPrompt, InstallOpts};
//! let mut y = Yanta::open(choose_layout(None, true, false), Options::default())?;
//! let (plan, _) = y.plan_install(&["hello".to_string()], &InstallOpts::default())?;
//! let report = y.commit(plan, &NoPrompt)?;
//! # Ok::<(), yanta_core::Error>(())
//! ```

pub mod bench;
pub mod config;
pub mod ctx;
pub mod maint;
pub mod ops;
pub mod pool;
pub mod project;
pub mod query;

pub use config::{Config, ScriptPolicy};
pub use ctx::{choose_layout, Error, NoPrompt, Options, Prompter, Result, Yanta};
pub use maint::{Check, CleanReport, RepairReport, RepoAddOpts, RepoStatus, VerifyResult};
pub use ops::{parse_spec, BackendChoice, CommitReport, InstallOpts, Plan, PlanItem};
pub use project::{ExportFile, LockFile, ReleaseManifest};
pub use query::{AuditReport, ListEntry, ListKind, PackageInfo, SearchHit};

pub use yanta_audit as audit;
pub use yanta_backends as backends;
pub use yanta_builder as builder;
pub use yanta_format as format;
pub use yanta_repository as repository;
pub use yanta_resolver as resolver;
pub use yanta_security as security;
pub use yanta_store as store;
pub use yanta_transaction as transaction;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn human_bytes(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[i])
    }
}

pub fn fmt_time(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}
