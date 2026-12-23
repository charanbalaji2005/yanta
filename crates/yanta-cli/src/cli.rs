//! Command-line definition.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "yan",
    version,
    about = "Yanta — one command, every Linux distribution",
    long_about = "Yanta is a secure, cross-distribution package manager with its own signed package format \
(.yanpkg), dependency solver, transactional store with rollback, and adapters for APT, DNF, Pacman, \
Zypper, APK, Portage and Nix.",
    after_help = "Run `yan <command> --help` for details. Configuration: yanta.conf (see `yan config path`)."
)]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Args, Debug, Clone)]
pub struct Global {
    /// Machine-readable JSON output (implies --non-interactive)
    #[arg(long, global = true)]
    pub json: bool,
    /// More output (repeat for debug logs)
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,
    /// Less output
    #[arg(short, long, global = true)]
    pub quiet: bool,
    /// Answer yes to confirmations
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,
    /// Never prompt (CI/CD); mutations then require --yes
    #[arg(long, global = true, env = "YANTA_NONINTERACTIVE")]
    pub non_interactive: bool,
    /// Show what would happen without changing anything
    #[arg(long, global = true)]
    pub dry_run: bool,
    /// Use only cached packages and metadata
    #[arg(long, global = true)]
    pub offline: bool,
    /// Rootless per-user installation (XDG directories)
    #[arg(long, global = true)]
    pub user: bool,
    /// System-wide installation (default when running as root)
    #[arg(long, global = true, conflicts_with = "user")]
    pub system: bool,
    /// Use an alternative root directory for all Yanta state
    #[arg(long, global = true, value_name = "DIR", env = "YANTA_ROOT")]
    pub root: Option<PathBuf>,
    /// Disable colours (accessible monochrome output)
    #[arg(long, global = true, alias = "no-color")]
    pub monochrome: bool,
    /// Wait up to SECS for another transaction to finish
    #[arg(long, global = true, value_name = "SECS")]
    pub wait_lock: Option<u64>,
    /// Accept local .yanpkg files without a trusted signature
    #[arg(long, global = true)]
    pub allow_untrusted: bool,
    /// Run package scripts without asking (still sandboxed)
    #[arg(long, global = true)]
    pub allow_scripts: bool,
    /// Never run package scripts
    #[arg(long, global = true, conflicts_with = "allow_scripts")]
    pub no_scripts: bool,
    /// Install versions with known vulnerabilities anyway
    #[arg(long, global = true)]
    pub allow_vulnerable: bool,
}

#[derive(Args, Debug, Clone)]
pub struct BackendArg {
    /// auto (default), yanta, or native (the distribution's package manager)
    #[arg(long, value_name = "BACKEND")]
    pub backend: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Install packages (names, name@version, repo/name, or ./file.yanpkg)
    #[command(visible_aliases = ["i", "add"])]
    Install {
        #[arg(required = true)]
        packages: Vec<String>,
        #[command(flatten)]
        backend: BackendArg,
        /// Also install optional dependencies
        #[arg(long)]
        with_optional: bool,
        /// Install missing distribution packages that Yanta packages declare
        #[arg(long)]
        with_system_deps: bool,
        /// Reinstall even if already installed
        #[arg(long)]
        reinstall: bool,
    },
    /// Remove packages
    #[command(visible_aliases = ["rm", "uninstall"])]
    Remove {
        #[arg(required = true)]
        packages: Vec<String>,
        /// Also remove packages that depend on them
        #[arg(long)]
        cascade: bool,
        #[command(flatten)]
        backend: BackendArg,
    },
    /// Remove packages and their data/configuration
    Purge {
        #[arg(required = true)]
        packages: Vec<String>,
        #[arg(long)]
        cascade: bool,
        #[command(flatten)]
        backend: BackendArg,
    },
    /// Refresh repository metadata (Yanta and native)
    Update {
        #[command(flatten)]
        backend: BackendArg,
    },
    /// Upgrade installed packages
    #[command(visible_alias = "up")]
    Upgrade {
        packages: Vec<String>,
        /// Only apply updates that fix known vulnerabilities
        #[arg(long)]
        security: bool,
        #[command(flatten)]
        backend: BackendArg,
    },
    /// Search packages in Yanta and native repositories
    #[command(visible_alias = "s")]
    Search {
        query: String,
        #[command(flatten)]
        backend: BackendArg,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Pick results to install interactively
        #[arg(long)]
        select: bool,
    },
    /// Show package details
    Info {
        package: String,
        /// List installed files
        #[arg(long)]
        files: bool,
    },
    /// List packages
    #[command(visible_alias = "ls")]
    List {
        #[arg(long, group = "kind")]
        installed: bool,
        #[arg(long, group = "kind")]
        available: bool,
        #[arg(long, group = "kind")]
        outdated: bool,
        #[arg(long, group = "kind")]
        explicit: bool,
        #[arg(long, group = "kind")]
        orphans: bool,
        /// Include native packages
        #[arg(long)]
        native: bool,
    },
    /// Remove dependencies that are no longer needed
    Autoremove {
        #[command(flatten)]
        backend: BackendArg,
    },
    /// Clean caches, prune old generations and garbage-collect the store
    Clean {
        /// Also drop cached packages of installed versions and all but the active generation
        #[arg(long)]
        all: bool,
    },
    /// Diagnose the installation
    Doctor,
    /// Repair interrupted transactions, a corrupt database or damaged files
    Repair,
    /// Verify installed packages or .yanpkg files
    Verify { targets: Vec<String> },
    /// Show transaction history
    History {
        /// Show one transaction
        id: Option<i64>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Roll back to before a transaction (default: the previous generation)
    Rollback {
        /// Transaction id to undo
        transaction: Option<i64>,
        /// Switch to this generation instead
        #[arg(long, conflicts_with = "transaction")]
        generation: Option<i64>,
        /// List generations
        #[arg(long)]
        list: bool,
    },
    /// Pin a package to a version constraint (default: its installed version)
    Pin {
        package: String,
        constraint: Option<String>,
    },
    /// Remove a pin
    Unpin { package: String },
    /// Hold a package at its current version
    Hold { package: String },
    /// Release a hold
    Unhold { package: String },
    /// Download packages without installing
    Download {
        #[arg(required = true)]
        packages: Vec<String>,
        #[arg(long, default_value = ".")]
        dest: PathBuf,
        #[arg(long)]
        with_deps: bool,
        #[command(flatten)]
        backend: BackendArg,
    },
    /// Show dependencies of a package
    Depends {
        package: String,
        #[arg(long, short)]
        recursive: bool,
    },
    /// Dependency graph in Graphviz DOT
    Graph {
        package: String,
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Explain why a package is installed
    Why { package: String },
    /// Check installed packages against vulnerability advisories
    Audit {
        /// Exit with status 6 if findings at or above this severity exist
        #[arg(long, value_name = "SEVERITY")]
        fail_on: Option<String>,
    },
    /// Measure Yanta (and optionally native tools) on this machine
    Benchmark {
        #[arg(long, default_value_t = 5)]
        runs: usize,
        #[arg(long)]
        compare_native: bool,
    },
    /// Manage repositories
    #[command(subcommand)]
    Repo(RepoCmd),
    /// Build a .yanpkg from a project directory
    Build {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        release: bool,
        /// Target architecture (x86_64, aarch64, riscv64, any)
        #[arg(long)]
        target: Option<String>,
        /// Signing key name or path (default: ~/.config/yanta/keys/default.key)
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        no_sign: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Ignore the build cache
        #[arg(long)]
        force: bool,
        /// Allow network access during the build if yanta.toml requests it
        #[arg(long)]
        network: bool,
    },
    /// Create a new package project
    Init {
        name: String,
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Publish a package to a Yanta Hub URL or a local repository directory
    Publish {
        package: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long, env = "YANTA_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Repository signing key (local directory targets)
        #[arg(long)]
        repo_key: Option<String>,
        #[arg(long)]
        repo_name: Option<String>,
    },
    /// Resolve the project environment and write yanta.lock
    Lock {
        #[arg(long, default_value = ".")]
        project: PathBuf,
    },
    /// Install exactly yanta.lock into ./.yanta
    Sync {
        #[arg(long, default_value = ".")]
        project: PathBuf,
    },
    /// Print shell commands to use the Yanta profile (or a project environment)
    Env {
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Export installed packages, repositories, pins and holds
    Export {
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Include manually installed native packages
        #[arg(long)]
        native: bool,
        /// Write a CycloneDX SBOM of installed Yanta packages instead
        #[arg(long)]
        sbom: bool,
    },
    /// Import an export file and install its packages
    Import {
        file: PathBuf,
        /// Trust repository keys contained in the file
        #[arg(long)]
        trust_keys: bool,
        /// Also install the native package list
        #[arg(long)]
        native: bool,
    },
    /// Update yan itself from a signed release
    SelfUpdate {
        #[arg(long)]
        check: bool,
        #[arg(long)]
        url: Option<String>,
    },
    /// Show version and build information
    Version,
    /// Manage signing and trusted keys
    #[command(subcommand)]
    Key(KeyCmd),
    /// Read or change yanta.conf
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Generate shell completions
    Completions { shell: clap_complete::Shell },
    /// Generate man pages into a directory
    Manpages { dir: PathBuf },
}

#[derive(Subcommand, Debug)]
pub enum RepoCmd {
    /// Add a repository
    Add {
        name: String,
        url: String,
        /// Repository public key file (.pub); pinned and trusted for this repository
        #[arg(long)]
        key: Option<PathBuf>,
        /// Pin additional key ids
        #[arg(long = "key-id")]
        key_ids: Vec<String>,
        #[arg(long)]
        priority: Option<i32>,
        #[arg(long = "mirror")]
        mirrors: Vec<String>,
        /// Names this repository is authoritative for (e.g. "acme-*")
        #[arg(long = "namespace")]
        namespaces: Vec<String>,
        /// Signatures required on metadata
        #[arg(long)]
        threshold: Option<usize>,
        /// Package names the repository key may sign ("*" default, "none" to disable)
        #[arg(long)]
        package_scope: Option<String>,
        #[arg(long)]
        no_sync: bool,
        /// Environment variable holding a bearer token (private repositories)
        #[arg(long, value_name = "VAR")]
        token_env: Option<String>,
    },
    /// Remove a repository
    #[command(visible_alias = "rm")]
    Remove { name: String },
    /// List repositories
    #[command(visible_alias = "ls")]
    List,
    /// Download and verify repository metadata
    Sync { names: Vec<String> },
    /// Measure mirror latency, or mirror a repository into DEST
    Mirror {
        name: Option<String>,
        dest: Option<PathBuf>,
    },
    /// Create or refresh a signed repository index in DIR
    Index {
        dir: PathBuf,
        #[arg(long)]
        name: String,
        /// Signing key(s)
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
        #[arg(long, default_value_t = 14)]
        ttl_days: i64,
        /// Only index packages with trusted signatures
        #[arg(long)]
        require_trusted: bool,
    },
    /// Add a co-signature to an index (threshold signing)
    Cosign {
        dir: PathBuf,
        #[arg(long)]
        key: String,
    },
    /// Delegate package namespaces to publisher keys (keys.json)
    Delegate {
        dir: PathBuf,
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
        /// Publisher public key file
        #[arg(long)]
        publisher: PathBuf,
        /// Package name pattern, e.g. "acme-*"
        #[arg(long)]
        scope: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum KeyCmd {
    /// Generate an Ed25519 signing key
    Generate {
        #[arg(default_value = "default")]
        name: String,
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Also trust it for package verification on this system
        #[arg(long)]
        trust: bool,
    },
    /// List trusted keys
    List,
    /// Trust a public key
    Trust {
        file: PathBuf,
        /// Scopes, e.g. package:acme-*, repo:main, release (default: from file)
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long)]
        expires_days: Option<i64>,
    },
    /// Revoke a key (revocation always wins)
    Revoke { key_id: String },
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Print the effective configuration
    Show,
    /// Print the configuration file path
    Path,
    Get {
        key: String,
    },
    Set {
        key: String,
        value: String,
    },
}
