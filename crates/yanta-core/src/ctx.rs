//! The Yanta context: layout, configuration, database, trust and system info.

use crate::config::Config;
use serde::Serialize;
use std::path::PathBuf;
use yanta_backends::{NativeBackend, SystemInfo};
use yanta_db::Db;
use yanta_repository::{LoadedRepo, RepoConfig};
use yanta_security::TrustStore;
use yanta_store::{Layout, Scope};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    User(String),
    #[error("{0}")]
    Msg(String),
    #[error(transparent)]
    Format(#[from] yanta_format::FormatError),
    #[error(transparent)]
    Security(#[from] yanta_security::SecurityError),
    #[error(transparent)]
    Resolve(#[from] yanta_resolver::ResolveError),
    #[error(transparent)]
    Db(#[from] yanta_db::DbError),
    #[error(transparent)]
    Store(#[from] yanta_store::StoreError),
    #[error(transparent)]
    Fetch(#[from] yanta_fetch::FetchError),
    #[error(transparent)]
    Repo(#[from] yanta_repository::RepoError),
    #[error(transparent)]
    Backend(#[from] yanta_backends::BackendError),
    #[error(transparent)]
    Tx(#[from] yanta_transaction::TxError),
    #[error(transparent)]
    Build(#[from] yanta_builder::BuildError),
    #[error(transparent)]
    Sandbox(#[from] yanta_sandbox::SandboxError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    /// Process exit code: 2 for usage/user errors, 1 otherwise.
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::User(_) => 2,
            Error::Resolve(_) => 3,
            Error::Security(_) => 4,
            Error::Tx(yanta_transaction::TxError::Locked(_)) => 5,
            _ => 1,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn user<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::User(msg.into()))
}

/// Interaction with the person running `yan`.
pub trait Prompter {
    fn confirm(&self, question: &str, default: bool) -> bool;
    fn notice(&self, text: &str);
}

pub struct NoPrompt;
impl Prompter for NoPrompt {
    fn confirm(&self, _: &str, default: bool) -> bool {
        default
    }
    fn notice(&self, _: &str) {}
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub assume_yes: bool,
    pub interactive: bool,
    pub dry_run: bool,
    pub offline: bool,
    pub allow_untrusted: bool,
    pub allow_scripts: bool,
    pub no_scripts: bool,
    pub allow_vulnerable: bool,
    pub wait_lock_secs: Option<u64>,
    pub progress: bool,
    pub verbose: u8,
    pub command_line: String,
}

pub struct Yanta {
    pub layout: Layout,
    pub config: Config,
    pub db: Db,
    pub trust: TrustStore,
    pub system: SystemInfo,
    pub opts: Options,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopeInfo {
    pub scope: Scope,
    pub state: PathBuf,
    pub config: PathBuf,
    pub profile_bin: PathBuf,
}

/// Choose the layout: explicit root > `--user` > system when root > user otherwise.
pub fn choose_layout(root: Option<PathBuf>, user_mode: bool, system_mode: bool) -> Layout {
    if let Some(r) = root {
        return Layout::rooted(&r);
    }
    if let Some(r) = std::env::var_os("YANTA_ROOT").filter(|v| !v.is_empty()) {
        return Layout::rooted(&PathBuf::from(r));
    }
    if user_mode {
        return Layout::user();
    }
    let is_root = unsafe { libc::geteuid() } == 0;
    if system_mode || is_root {
        Layout::system()
    } else {
        Layout::user()
    }
}

impl Yanta {
    pub fn open(layout: Layout, opts: Options) -> Result<Self> {
        layout.ensure().map_err(|e| match &e {
            yanta_store::StoreError::Io(_, io) if io.kind() == std::io::ErrorKind::PermissionDenied => Error::User(format!(
                "permission denied creating {}: run with sudo for system-wide operations, or use --user for a rootless installation",
                layout.state.display()
            )),
            _ => Error::Store(e),
        })?;
        let mut warnings = Vec::new();
        let mut config = Config::load(&layout.config_file()).map_err(Error::User)?;
        if layout.scope == Scope::User && !layout.config_file().exists() {
            if let Ok(sys) = Config::load(&Layout::system().config_file()) {
                config = sys;
            }
        }
        let db = match Db::open(&layout.db_path()) {
            Ok(db) if db.integrity_check().map(|v| v.is_empty()).unwrap_or(false) => db,
            Ok(db) => {
                warnings.push(
                    "the package database failed its integrity check; run `yan repair`".into(),
                );
                db
            }
            Err(yanta_db::DbError::TooNew(v)) => {
                return Err(Error::Db(yanta_db::DbError::TooNew(v)))
            }
            Err(e) => {
                let p = layout.db_path();
                let aside = p.with_extension(format!("corrupt-{}", yanta_security::now()));
                std::fs::rename(&p, &aside)?;
                for ext in ["db-wal", "db-shm"] {
                    let _ = std::fs::remove_file(p.with_extension(ext));
                }
                warnings.push(format!("the package database was unreadable ({e}); moved to {} — run `yan repair` to rebuild it", aside.display()));
                Db::open(&p)?
            }
        };
        let mut dirs = vec![layout.trusted_keys_d()];
        if layout.scope == Scope::User {
            dirs.push(Layout::system().trusted_keys_d());
        }
        let (trust, w) = TrustStore::load(&dirs)?;
        warnings.extend(w);
        let mut opts = opts;
        if config.general.assume_yes {
            opts.assume_yes = true;
        }
        if config.network.offline {
            opts.offline = true;
        }
        Ok(Yanta {
            layout,
            config,
            db,
            trust,
            system: SystemInfo::detect(),
            opts,
            warnings,
        })
    }

    pub fn scope_info(&self) -> ScopeInfo {
        ScopeInfo {
            scope: self.layout.scope.clone(),
            state: self.layout.state.clone(),
            config: self.layout.config.clone(),
            profile_bin: self.layout.profile().join("bin"),
        }
    }

    pub fn reload_trust(&mut self) -> Result<()> {
        let mut dirs = vec![self.layout.trusted_keys_d()];
        if self.layout.scope == Scope::User {
            dirs.push(Layout::system().trusted_keys_d());
        }
        self.trust = TrustStore::load(&dirs)?.0;
        Ok(())
    }

    pub fn fetcher(&self) -> Result<yanta_fetch::Fetcher> {
        let (cfgs, _) = RepoConfig::load_dir(&self.layout.repos_d());
        let mut auth = Vec::new();
        for r in cfgs {
            if let Some(tok) = r
                .token_env
                .as_deref()
                .and_then(|v| std::env::var(v).ok())
                .filter(|t| !t.is_empty())
            {
                for b in r.base_urls() {
                    auth.push((format!("{b}/"), tok.clone()));
                }
            }
        }
        let c = &self.config.network;
        Ok(yanta_fetch::Fetcher::new(yanta_fetch::FetchConfig {
            concurrency: c.concurrency.clamp(1, 64),
            retries: c.retries.min(10),
            read_timeout: std::time::Duration::from_secs(c.timeout_secs.max(5)),
            bandwidth_limit: crate::config::parse_size(&c.bandwidth_limit),
            offline: self.opts.offline,
            progress: self.opts.progress,
            extra_ca_certs: c.extra_ca_certs.iter().map(PathBuf::from).collect(),
            auth,
            ..Default::default()
        })?)
    }

    pub fn repo_configs(&mut self) -> Vec<RepoConfig> {
        let (mut cfgs, w) = RepoConfig::load_dir(&self.layout.repos_d());
        self.warnings.extend(w);
        cfgs.retain(|c| c.enabled);
        cfgs.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.name.cmp(&b.name))
        });
        cfgs
    }

    /// Check transport policy for a repository.
    pub fn check_transport(&self, cfg: &RepoConfig) -> Result<()> {
        for u in cfg.base_urls() {
            if let Some(rest) = u.strip_prefix("http://") {
                let host = rest.split(['/', ':']).next().unwrap_or("");
                let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
                if !local && !self.config.security.allow_insecure_http {
                    return user(format!(
                        "repository {} uses plain HTTP ({u}); use HTTPS or set security.allow_insecure_http = true (metadata stays signature-verified)",
                        cfg.name
                    ));
                }
            }
        }
        Ok(())
    }

    /// Locally cached, signature-verified indexes of all enabled repositories.
    pub fn loaded_repos(&mut self) -> Result<Vec<LoadedRepo>> {
        let mut out = Vec::new();
        for cfg in self.repo_configs() {
            match yanta_repository::load_local(&cfg, &self.trust, &self.layout.repositories()) {
                Ok(Some(r)) => {
                    if r.expired {
                        self.warnings.push(format!(
                            "repository {} metadata has expired; run `yan update`",
                            cfg.name
                        ));
                    }
                    out.push(r);
                }
                Ok(None) => self.warnings.push(format!(
                    "repository {} has not been synced; run `yan update`",
                    cfg.name
                )),
                Err(e) => self
                    .warnings
                    .push(format!("repository {} ignored: {e}", cfg.name)),
            }
        }
        Ok(out)
    }

    pub fn advisories(&mut self, repos: &[LoadedRepo]) -> Vec<yanta_audit::Advisory> {
        let mut all: Vec<yanta_audit::Advisory> = repos
            .iter()
            .flat_map(|r| r.index.advisories.clone())
            .collect();
        let (local, w) = yanta_audit::load_dir(&self.layout.advisories_d());
        self.warnings.extend(w);
        all.extend(local);
        all
    }

    pub fn native(&self) -> Option<NativeBackend> {
        NativeBackend::detect(&self.system).ok()
    }

    pub fn elevation(&self) -> Option<String> {
        yanta_backends::elevation_tool(Some(&self.config.general.elevation))
    }

    pub fn extract_limits(&self) -> yanta_format::ExtractLimits {
        yanta_format::ExtractLimits {
            allow_setid: self.config.security.keep_setuid,
            max_payload_bytes: crate::config::parse_size(&self.config.security.max_package_size)
                .unwrap_or(8 << 30),
            ..Default::default()
        }
    }

    pub fn signature_policy(&self) -> yanta_security::SignaturePolicy {
        yanta_security::SignaturePolicy {
            require_signatures: self.config.security.require_signatures,
            allow_untrusted_local: self.opts.allow_untrusted,
        }
    }
}
