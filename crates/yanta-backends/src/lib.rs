//! Native distribution package manager adapters.
//!
//! Yanta never assumes DEB, RPM and Arch packages are interchangeable. Native
//! operations are delegated to the distribution's own tool, which keeps
//! ownership of its database, dependency semantics and locks. Yanta adds
//! detection, name mapping, consistent output, dry-runs, privilege handling
//! and honest rollback reporting.

pub mod mapping;
pub mod system;

pub use mapping::{map_name, MappedName};
pub use system::{gpu_preflight, which, Family, GpuPreflight, SystemInfo};

use serde::Serialize;
use std::process::{Command, Stdio};
use yanta_format::VersionScheme;

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("no supported native package manager found (looked for apt, dnf, pacman, zypper, apk, emerge, nix-env)")]
    NoneAvailable,
    #[error("backend {0} is not available on this system")]
    Unavailable(String),
    #[error("{backend} does not support {what}")]
    Unsupported { backend: String, what: String },
    #[error("command failed ({code}): {cmd}")]
    Failed { cmd: String, code: String },
    #[error("cannot run {0}: {1}")]
    Spawn(String, std::io::Error),
    #[error("root privileges are required and no elevation tool (sudo, doas, run0) was found")]
    NoElevation,
}

pub type Result<T> = std::result::Result<T, BackendError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Apt,
    Dnf,
    Pacman,
    Zypper,
    Apk,
    Portage,
    Nix,
}

impl Kind {
    pub const ALL: [Kind; 7] = [
        Kind::Apt,
        Kind::Dnf,
        Kind::Pacman,
        Kind::Zypper,
        Kind::Apk,
        Kind::Portage,
        Kind::Nix,
    ];

    pub fn name(&self) -> &'static str {
        match self {
            Kind::Apt => "apt",
            Kind::Dnf => "dnf",
            Kind::Pacman => "pacman",
            Kind::Zypper => "zypper",
            Kind::Apk => "apk",
            Kind::Portage => "portage",
            Kind::Nix => "nix",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| {
            k.name() == s
                || (s == "dpkg" && *k == Kind::Apt)
                || (s == "rpm" && *k == Kind::Dnf)
                || (s == "emerge" && *k == Kind::Portage)
        })
    }

    fn binary(&self) -> &'static str {
        match self {
            Kind::Apt => "apt-get",
            Kind::Dnf => "dnf",
            Kind::Pacman => "pacman",
            Kind::Zypper => "zypper",
            Kind::Apk => "apk",
            Kind::Portage => "emerge",
            Kind::Nix => "nix-env",
        }
    }

    pub fn for_family(f: Family) -> Option<Kind> {
        Some(match f {
            Family::Debian => Kind::Apt,
            Family::Fedora => Kind::Dnf,
            Family::Arch => Kind::Pacman,
            Family::Suse => Kind::Zypper,
            Family::Alpine => Kind::Apk,
            Family::Gentoo => Kind::Portage,
            Family::Nix => Kind::Nix,
            Family::Unknown => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "level", content = "detail", rename_all = "lowercase")]
pub enum RollbackSupport {
    /// Exact rollback of package state.
    Full(String),
    /// Best effort; scripts and external side effects are not reverted.
    Partial(String),
    None(String),
}

/// A command to run (argv, never through a shell unless `shell` is set).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Cmd {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub needs_root: bool,
    pub cwd: Option<String>,
}

impl Cmd {
    fn new(argv: &[&str], needs_root: bool) -> Self {
        Cmd {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            env: vec![],
            needs_root,
            cwd: None,
        }
    }
    fn args(mut self, more: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.argv.extend(more.into_iter().map(Into::into));
        self
    }
    fn env(mut self, k: &str, v: &str) -> Self {
        self.env.push((k.into(), v.into()));
        self
    }
    pub fn display(&self) -> String {
        let mut parts: Vec<String> = self.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        parts.extend(self.argv.iter().map(|a| {
            if a.contains(' ') || a.is_empty() {
                format!("'{a}'")
            } else {
                a.clone()
            }
        }));
        parts.join(" ")
    }
}

#[derive(Debug, Clone, Default)]
pub struct NativeOpts {
    pub assume_yes: bool,
    pub dry_run: bool,
    pub offline: bool,
    pub download_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NativePackage {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub repo: String,
    pub summary: String,
    pub installed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct NativeBackend {
    pub kind: Kind,
}

impl NativeBackend {
    pub fn new(kind: Kind) -> Self {
        NativeBackend { kind }
    }

    /// Pick the backend for this system: family first, then whatever exists.
    pub fn detect(sys: &SystemInfo) -> Result<Self> {
        if let Some(k) = Kind::for_family(sys.family) {
            if which(k.binary()).is_some() {
                return Ok(NativeBackend::new(k));
            }
        }
        Kind::ALL
            .into_iter()
            .find(|k| which(k.binary()).is_some())
            .map(NativeBackend::new)
            .ok_or(BackendError::NoneAvailable)
    }

    pub fn name(&self) -> &'static str {
        self.kind.name()
    }

    pub fn available(&self) -> bool {
        which(self.kind.binary()).is_some()
    }

    pub fn version_scheme(&self) -> VersionScheme {
        match self.kind {
            Kind::Apt => VersionScheme::Deb,
            Kind::Dnf | Kind::Zypper => VersionScheme::Rpm,
            _ => VersionScheme::Yanta,
        }
    }

    pub fn rollback_support(&self) -> RollbackSupport {
        match self.kind {
            Kind::Nix => RollbackSupport::Full("nix-env --rollback switches to the previous user-environment generation".into()),
            Kind::Dnf => RollbackSupport::Partial(
                "dnf history undo/rollback reverts package sets when the old versions are still available; scriptlet side effects are not reverted".into(),
            ),
            Kind::Zypper => RollbackSupport::Partial("snapper snapshots (Btrfs) can roll back the root filesystem when configured".into()),
            Kind::Apt => RollbackSupport::None("APT keeps no transaction undo; Yanta records history and can use a Btrfs/ZFS/LVM snapshot if configured".into()),
            Kind::Pacman => RollbackSupport::None("pacman has no undo; downgrade from /var/cache/pacman/pkg manually or use filesystem snapshots".into()),
            Kind::Apk => RollbackSupport::None("apk has no transaction undo; use filesystem snapshots".into()),
            Kind::Portage => RollbackSupport::None("Portage has no transaction undo; use binary packages or snapshots".into()),
        }
    }

    fn root(&self) -> bool {
        self.kind != Kind::Nix
    }

    pub fn install_cmds(&self, pkgs: &[String], o: &NativeOpts) -> Result<Vec<Cmd>> {
        let r = self.root();
        Ok(vec![match self.kind {
            Kind::Apt => {
                let mut c = Cmd::new(&["apt-get", "install"], r).env(
                    "DEBIAN_FRONTEND",
                    if o.assume_yes {
                        "noninteractive"
                    } else {
                        "readline"
                    },
                );
                if o.assume_yes {
                    c = c.args(["-y"]);
                }
                if o.dry_run {
                    c = c.args(["--simulate"]);
                }
                if o.offline {
                    c = c.args(["--no-download"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Dnf => {
                let mut c = Cmd::new(&["dnf", "install"], r);
                if o.assume_yes && !o.dry_run {
                    c = c.args(["-y"]);
                }
                if o.dry_run {
                    c = c.args(["--assumeno"]);
                }
                if o.offline {
                    c = c.args(["--cacheonly"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Pacman => {
                if o.offline {
                    return Err(BackendError::Unsupported {
                        backend: "pacman".into(),
                        what: "offline installs from the cache (use pacman -U with cached files)"
                            .into(),
                    });
                }
                let mut c = Cmd::new(&["pacman", "-S", "--needed"], r);
                if o.assume_yes {
                    c = c.args(["--noconfirm"]);
                }
                if o.dry_run {
                    c = c.args(["--print"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Zypper => {
                let mut c = Cmd::new(&["zypper"], r);
                if o.assume_yes {
                    c = c.args(["--non-interactive"]);
                }
                if o.offline {
                    c = c.args(["--no-refresh"]);
                }
                c = c.args(["install"]);
                if o.dry_run {
                    c = c.args(["--dry-run"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Apk => {
                let mut c = Cmd::new(&["apk", "add"], r);
                if o.dry_run {
                    c = c.args(["--simulate"]);
                }
                if o.offline {
                    c = c.args(["--no-network"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Portage => {
                let mut c = Cmd::new(&["emerge", "--verbose"], r);
                c = c.args([if o.assume_yes || o.dry_run {
                    "--ask=n"
                } else {
                    "--ask"
                }]);
                if o.dry_run {
                    c = c.args(["--pretend"]);
                }
                if o.offline {
                    c = c.args(["--usepkgonly"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Nix => {
                if o.dry_run {
                    Cmd::new(&["nix-env", "--dry-run", "-iA"], r)
                        .args(pkgs.iter().map(|p| format!("nixpkgs.{p}")))
                } else {
                    Cmd::new(&["nix-env", "-iA"], r)
                        .args(pkgs.iter().map(|p| format!("nixpkgs.{p}")))
                }
            }
        }])
    }

    pub fn remove_cmds(&self, pkgs: &[String], purge: bool, o: &NativeOpts) -> Result<Vec<Cmd>> {
        let r = self.root();
        Ok(vec![match self.kind {
            Kind::Apt => {
                let mut c = Cmd::new(&["apt-get", if purge { "purge" } else { "remove" }], r);
                if o.assume_yes {
                    c = c.args(["-y"]);
                }
                if o.dry_run {
                    c = c.args(["--simulate"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Dnf => {
                let mut c = Cmd::new(&["dnf", "remove"], r);
                if o.dry_run {
                    c = c.args(["--assumeno"]);
                } else if o.assume_yes {
                    c = c.args(["-y"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Pacman => {
                let mut c = Cmd::new(&["pacman", if purge { "-Rns" } else { "-R" }], r);
                if o.assume_yes {
                    c = c.args(["--noconfirm"]);
                }
                if o.dry_run {
                    c = c.args(["--print"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Zypper => {
                let mut c = Cmd::new(&["zypper"], r);
                if o.assume_yes {
                    c = c.args(["--non-interactive"]);
                }
                c = c.args(["remove"]);
                if purge {
                    c = c.args(["--clean-deps"]);
                }
                if o.dry_run {
                    c = c.args(["--dry-run"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Apk => {
                let mut c = Cmd::new(&["apk", "del"], r);
                if purge {
                    c = c.args(["--purge"]);
                }
                if o.dry_run {
                    c = c.args(["--simulate"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Portage => {
                let mut c = Cmd::new(&["emerge", "--depclean"], r);
                c = c.args([if o.assume_yes || o.dry_run {
                    "--ask=n"
                } else {
                    "--ask"
                }]);
                if o.dry_run {
                    c = c.args(["--pretend"]);
                }
                c.args(pkgs.iter().cloned())
            }
            Kind::Nix => Cmd::new(&["nix-env", "-e"], r).args(pkgs.iter().cloned()),
        }])
    }

    /// Refresh package metadata.
    pub fn update_cmds(&self) -> Result<Vec<Cmd>> {
        let r = self.root();
        Ok(match self.kind {
            Kind::Apt => vec![Cmd::new(&["apt-get", "update"], r)],
            Kind::Dnf => vec![Cmd::new(&["dnf", "makecache"], r)],
            // pacman: syncing databases without upgrading causes partial upgrades; done in upgrade.
            Kind::Pacman => vec![],
            Kind::Zypper => vec![Cmd::new(&["zypper", "--non-interactive", "refresh"], r)],
            Kind::Apk => vec![Cmd::new(&["apk", "update"], r)],
            Kind::Portage => vec![Cmd::new(&["emerge", "--sync"], r)],
            Kind::Nix => vec![Cmd::new(&["nix-channel", "--update"], r)],
        })
    }

    pub fn upgrade_cmds(&self, security_only: bool, o: &NativeOpts) -> Result<Vec<Cmd>> {
        let r = self.root();
        let unsupported = |what: &str| BackendError::Unsupported {
            backend: self.name().into(),
            what: what.into(),
        };
        Ok(match self.kind {
            Kind::Apt => {
                if security_only {
                    if which("unattended-upgrade").is_none() {
                        return Err(unsupported(
                            "security-only upgrades without the unattended-upgrades package",
                        ));
                    }
                    let mut c = Cmd::new(&["unattended-upgrade", "-v"], r);
                    if o.dry_run {
                        c = c.args(["--dry-run"]);
                    }
                    vec![c]
                } else {
                    let mut c = Cmd::new(&["apt-get", "upgrade"], r).env(
                        "DEBIAN_FRONTEND",
                        if o.assume_yes {
                            "noninteractive"
                        } else {
                            "readline"
                        },
                    );
                    if o.assume_yes {
                        c = c.args(["-y"]);
                    }
                    if o.dry_run {
                        c = c.args(["--simulate"]);
                    }
                    vec![c]
                }
            }
            Kind::Dnf => {
                let mut c = Cmd::new(&["dnf", "upgrade"], r);
                if security_only {
                    c = c.args(["--security"]);
                }
                if o.dry_run {
                    c = c.args(["--assumeno"]);
                } else if o.assume_yes {
                    c = c.args(["-y"]);
                }
                vec![c]
            }
            Kind::Pacman => {
                if security_only {
                    return Err(unsupported(
                        "security-only upgrades (Arch only supports full system upgrades)",
                    ));
                }
                let mut c = Cmd::new(&["pacman", "-Syu"], r);
                if o.assume_yes {
                    c = c.args(["--noconfirm"]);
                }
                if o.dry_run {
                    c = c.args(["--print"]);
                }
                vec![c]
            }
            Kind::Zypper => {
                let mut c = Cmd::new(&["zypper"], r);
                if o.assume_yes {
                    c = c.args(["--non-interactive"]);
                }
                c = if security_only {
                    c.args(["patch", "--category", "security"])
                } else {
                    c.args(["update"])
                };
                if o.dry_run {
                    c = c.args(["--dry-run"]);
                }
                vec![c]
            }
            Kind::Apk => {
                if security_only {
                    return Err(unsupported("security-only upgrades"));
                }
                let mut c = Cmd::new(&["apk", "upgrade"], r);
                if o.dry_run {
                    c = c.args(["--simulate"]);
                }
                vec![c]
            }
            Kind::Portage => {
                if security_only {
                    if which("glsa-check").is_none() {
                        return Err(unsupported(
                            "security-only upgrades without glsa-check (app-portage/gentoolkit)",
                        ));
                    }
                    vec![Cmd::new(
                        &[
                            "glsa-check",
                            if o.dry_run { "--pretend" } else { "--fix" },
                            "affected",
                        ],
                        r,
                    )]
                } else {
                    let mut c = Cmd::new(&["emerge", "--update", "--deep", "--newuse"], r);
                    c = c.args([if o.assume_yes || o.dry_run {
                        "--ask=n"
                    } else {
                        "--ask"
                    }]);
                    if o.dry_run {
                        c = c.args(["--pretend"]);
                    }
                    vec![c.args(["@world"])]
                }
            }
            Kind::Nix => {
                if security_only {
                    return Err(unsupported("security-only upgrades"));
                }
                vec![Cmd::new(
                    &[
                        "nix-env",
                        if o.dry_run { "--dry-run" } else { "--quiet" },
                        "-u",
                    ],
                    r,
                )]
            }
        })
    }

    pub fn autoremove_cmds(&self, o: &NativeOpts) -> Result<Vec<Cmd>> {
        let r = self.root();
        Ok(vec![match self.kind {
            Kind::Apt => {
                let mut c = Cmd::new(&["apt-get", "autoremove"], r);
                if o.assume_yes {
                    c = c.args(["-y"]);
                }
                if o.dry_run {
                    c = c.args(["--simulate"]);
                }
                c
            }
            Kind::Dnf => Cmd::new(&["dnf", "autoremove"], r).args([if o.dry_run {
                "--assumeno"
            } else if o.assume_yes {
                "-y"
            } else {
                "--"
            }]),
            Kind::Pacman => Cmd::new(
                &[
                    "sh",
                    "-c",
                    if o.dry_run {
                        "pacman -Qdtq"
                    } else {
                        "pacman -Qdtq | pacman -Rns --noconfirm -"
                    },
                ],
                r,
            ),
            Kind::Zypper => Cmd::new(&["sh", "-c", "zypper packages --unneeded"], r),
            Kind::Apk => {
                return Err(BackendError::Unsupported {
                    backend: "apk".into(),
                    what: "autoremove (apk removes orphans automatically)".into(),
                })
            }
            Kind::Portage => Cmd::new(&["emerge", "--depclean"], r).args([if o.dry_run {
                "--pretend"
            } else {
                "--ask=n"
            }]),
            Kind::Nix => Cmd::new(&["nix-collect-garbage"], r).args(if o.dry_run {
                vec!["--dry-run"]
            } else {
                vec![]
            }),
        }])
    }

    pub fn clean_cmds(&self) -> Vec<Cmd> {
        let r = self.root();
        match self.kind {
            Kind::Apt => vec![Cmd::new(&["apt-get", "clean"], r)],
            Kind::Dnf => vec![Cmd::new(&["dnf", "clean", "packages"], r)],
            Kind::Pacman => vec![Cmd::new(&["pacman", "-Sc", "--noconfirm"], r)],
            Kind::Zypper => vec![Cmd::new(&["zypper", "clean", "--all"], r)],
            Kind::Apk => vec![Cmd::new(&["apk", "cache", "clean"], r)],
            Kind::Portage => vec![Cmd::new(&["eclean", "distfiles"], r)],
            Kind::Nix => vec![Cmd::new(&["nix-collect-garbage"], r)],
        }
    }

    pub fn download_cmds(&self, pkgs: &[String], dest: &str) -> Result<Vec<Cmd>> {
        let r = self.root();
        Ok(vec![match self.kind {
            Kind::Apt => {
                let mut c = Cmd::new(&["apt-get", "download"], false).args(pkgs.iter().cloned());
                c.cwd = Some(dest.into());
                c
            }
            Kind::Dnf => {
                Cmd::new(&["dnf", "download", "--destdir", dest], false).args(pkgs.iter().cloned())
            }
            Kind::Pacman => Cmd::new(&["pacman", "-Sw", "--noconfirm", "--cachedir", dest], r)
                .args(pkgs.iter().cloned()),
            Kind::Zypper => Cmd::new(
                &[
                    "zypper",
                    "--non-interactive",
                    "--pkg-cache-dir",
                    dest,
                    "install",
                    "--download-only",
                ],
                r,
            )
            .args(pkgs.iter().cloned()),
            Kind::Apk => Cmd::new(&["apk", "fetch", "--recursive", "-o", dest], false)
                .args(pkgs.iter().cloned()),
            Kind::Portage => {
                Cmd::new(&["emerge", "--fetchonly", "--ask=n"], r).args(pkgs.iter().cloned())
            }
            Kind::Nix => {
                return Err(BackendError::Unsupported {
                    backend: "nix".into(),
                    what: "download to a directory (use nix copy)".into(),
                })
            }
        }])
    }

    pub fn search_cmd(&self, q: &str) -> Cmd {
        match self.kind {
            Kind::Apt => Cmd::new(&["apt-cache", "search", "--names-only", q], false),
            Kind::Dnf => Cmd::new(&["dnf", "search", "-q", q], false),
            Kind::Pacman => Cmd::new(&["pacman", "-Ss", q], false),
            Kind::Zypper => Cmd::new(
                &["zypper", "--quiet", "--no-refresh", "search", "-s", q],
                false,
            ),
            Kind::Apk => Cmd::new(&["apk", "search", "-v", "-d", q], false),
            Kind::Portage => {
                if which("eix").is_some() {
                    Cmd::new(&["eix", "--compact", q], false)
                } else {
                    Cmd::new(&["emerge", "--search", q], false)
                }
            }
            Kind::Nix => Cmd::new(
                &["nix-env", "-qaP", "--description", &format!(".*{q}.*")],
                false,
            ),
        }
    }

    pub fn info_cmd(&self, pkg: &str) -> Cmd {
        match self.kind {
            Kind::Apt => Cmd::new(&["apt-cache", "show", pkg], false),
            Kind::Dnf => Cmd::new(&["dnf", "info", "-q", pkg], false),
            Kind::Pacman => Cmd::new(&["pacman", "-Si", pkg], false),
            Kind::Zypper => Cmd::new(&["zypper", "--no-refresh", "info", pkg], false),
            Kind::Apk => Cmd::new(&["apk", "info", "-a", pkg], false),
            Kind::Portage => Cmd::new(&["emerge", "--info", pkg], false),
            Kind::Nix => Cmd::new(&["nix-env", "-qaP", "--description", pkg], false),
        }
    }

    pub fn list_installed_cmd(&self) -> Cmd {
        match self.kind {
            Kind::Apt => Cmd::new(
                &[
                    "dpkg-query",
                    "-W",
                    "-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n",
                ],
                false,
            ),
            Kind::Dnf | Kind::Zypper => Cmd::new(
                &[
                    "rpm",
                    "-qa",
                    "--qf",
                    "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\tii\n",
                ],
                false,
            ),
            Kind::Pacman => Cmd::new(&["pacman", "-Q"], false),
            Kind::Apk => Cmd::new(&["apk", "info", "-v"], false),
            Kind::Portage => Cmd::new(&["qlist", "-Iv"], false),
            Kind::Nix => Cmd::new(&["nix-env", "-q"], false),
        }
    }

    pub fn owner_cmd(&self, path: &str) -> Cmd {
        match self.kind {
            Kind::Apt => Cmd::new(&["dpkg", "-S", path], false),
            Kind::Dnf | Kind::Zypper => Cmd::new(&["rpm", "-qf", path], false),
            Kind::Pacman => Cmd::new(&["pacman", "-Qo", path], false),
            Kind::Apk => Cmd::new(&["apk", "info", "--who-owns", path], false),
            Kind::Portage => Cmd::new(&["qfile", path], false),
            Kind::Nix => Cmd::new(&["nix-store", "--query", "--deriver", path], false),
        }
    }

    pub fn parse_search(&self, out: &str) -> Vec<NativePackage> {
        let mut v = Vec::new();
        let mk =
            |name: &str, version: &str, arch: &str, repo: &str, summary: &str, installed: bool| {
                NativePackage {
                    name: name.trim().to_string(),
                    version: version.trim().to_string(),
                    arch: arch.trim().to_string(),
                    repo: repo.trim().to_string(),
                    summary: summary.trim().to_string(),
                    installed,
                }
            };
        match self.kind {
            Kind::Apt => {
                for l in out.lines() {
                    if let Some((n, d)) = l.split_once(" - ") {
                        v.push(mk(n, "", "", "apt", d, false));
                    }
                }
            }
            Kind::Dnf => {
                for l in out.lines() {
                    if l.starts_with("=")
                        || l.trim().is_empty()
                        || l.starts_with("Matched")
                        || l.starts_with("Last metadata")
                    {
                        continue;
                    }
                    if let Some((left, d)) = l.split_once(" : ").or_else(|| l.split_once('\t')) {
                        let left = left.trim();
                        let (n, a) = left.rsplit_once('.').unwrap_or((left, ""));
                        v.push(mk(n, "", a, "dnf", d, false));
                    }
                }
            }
            Kind::Pacman => {
                let mut lines = out.lines().peekable();
                while let Some(l) = lines.next() {
                    if l.starts_with(' ') || l.trim().is_empty() {
                        continue;
                    }
                    let mut parts = l.split_whitespace();
                    let (Some(rn), Some(ver)) = (parts.next(), parts.next()) else {
                        continue;
                    };
                    let (repo, name) = rn.split_once('/').unwrap_or(("", rn));
                    let installed = l.contains("[installed");
                    let desc = lines
                        .peek()
                        .filter(|n| n.starts_with(' '))
                        .map(|s| s.to_string())
                        .unwrap_or_default();
                    v.push(mk(name, ver, "", repo, &desc, installed));
                }
            }
            Kind::Zypper => {
                for l in out.lines() {
                    let cols: Vec<&str> = l.split('|').map(|c| c.trim()).collect();
                    if cols.len() >= 6 && cols[1] != "Name" && !cols[1].starts_with('-') {
                        v.push(mk(
                            cols[1],
                            cols[3],
                            cols[4],
                            cols[5],
                            "",
                            cols[0].starts_with('i'),
                        ));
                    } else if cols.len() >= 4 && cols[1] != "Name" && !cols[1].starts_with('-') {
                        v.push(mk(
                            cols[1],
                            "",
                            "",
                            "zypper",
                            cols[2],
                            cols[0].starts_with('i'),
                        ));
                    }
                }
            }
            Kind::Apk => {
                for l in out.lines() {
                    let (nv, d) = l.split_once(" - ").unwrap_or((l, ""));
                    if let Some((n, ver)) = split_apk(nv.trim()) {
                        v.push(mk(&n, &ver, "", "apk", d, false));
                    }
                }
            }
            Kind::Portage => {
                for l in out.lines() {
                    let t = l.trim_start_matches(['*', ' ', '[', 'N', 'I', ']']).trim();
                    if t.contains('/') && !t.contains(' ') {
                        v.push(mk(t, "", "", "portage", "", false));
                    } else if let Some((first, rest)) =
                        l.split_once(' ').filter(|(f, _)| f.contains('/'))
                    {
                        v.push(mk(
                            first.trim_start_matches(['[', 'I', 'N', ']', ' ']),
                            "",
                            "",
                            "portage",
                            rest,
                            false,
                        ));
                    }
                }
            }
            Kind::Nix => {
                for l in out.lines() {
                    let cols: Vec<&str> = l.split_whitespace().collect();
                    if cols.len() >= 2 {
                        let attr = cols[0].trim_start_matches("nixpkgs.");
                        let summary = cols[2..].join(" ");
                        v.push(mk(attr, cols[1], "", "nixpkgs", &summary, false));
                    }
                }
            }
        }
        v
    }

    pub fn parse_installed(&self, out: &str) -> Vec<NativePackage> {
        let mut v = Vec::new();
        for l in out.lines().filter(|l| !l.trim().is_empty()) {
            let p = match self.kind {
                Kind::Apt | Kind::Dnf | Kind::Zypper => {
                    let c: Vec<&str> = l.split('\t').collect();
                    if c.len() < 3 || (c.len() >= 4 && !c[3].starts_with("ii")) {
                        continue;
                    }
                    let ver = c[1].strip_prefix("0:").unwrap_or(c[1]);
                    NativePackage {
                        name: c[0].into(),
                        version: ver.into(),
                        arch: c[2].into(),
                        repo: "@system".into(),
                        summary: String::new(),
                        installed: true,
                    }
                }
                Kind::Pacman => {
                    let mut it = l.split_whitespace();
                    let (Some(n), Some(ver)) = (it.next(), it.next()) else {
                        continue;
                    };
                    NativePackage {
                        name: n.into(),
                        version: ver.into(),
                        arch: String::new(),
                        repo: "@system".into(),
                        summary: String::new(),
                        installed: true,
                    }
                }
                Kind::Apk | Kind::Portage | Kind::Nix => {
                    let Some((n, ver)) = split_apk(l.trim()) else {
                        continue;
                    };
                    NativePackage {
                        name: n,
                        version: ver,
                        arch: String::new(),
                        repo: "@system".into(),
                        summary: String::new(),
                        installed: true,
                    }
                }
            };
            v.push(p);
        }
        v
    }

    /// Run commands with inherited stdio. Returns the commands (for dry runs/logs).
    pub fn run(&self, cmds: &[Cmd], elevation: Option<&str>) -> Result<()> {
        for c in cmds {
            let status = build(c, elevation)?
                .status()
                .map_err(|e| BackendError::Spawn(c.display(), e))?;
            if !status.success() {
                return Err(BackendError::Failed {
                    cmd: c.display(),
                    code: status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".into()),
                });
            }
        }
        Ok(())
    }

    /// Run a read-only command and capture stdout.
    pub fn capture(&self, c: &Cmd) -> Result<String> {
        let out = build(c, None)?
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| BackendError::Spawn(c.display(), e))?;
        if !out.status.success() && out.stdout.is_empty() {
            return Err(BackendError::Failed {
                cmd: c.display(),
                code: out.status.code().map(|c| c.to_string()).unwrap_or_default(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn search(&self, q: &str) -> Result<Vec<NativePackage>> {
        Ok(self.parse_search(&self.capture(&self.search_cmd(q))?))
    }

    pub fn installed(&self) -> Result<Vec<NativePackage>> {
        Ok(self.parse_installed(&self.capture(&self.list_installed_cmd())?))
    }

    pub fn is_installed(&self, pkg: &str) -> bool {
        self.installed()
            .map(|l| l.iter().any(|p| p.name == pkg))
            .unwrap_or(false)
    }
}

/// `name-1.2.3-r0` → (`name`, `1.2.3-r0`)
fn split_apk(s: &str) -> Option<(String, String)> {
    let bytes: Vec<char> = s.chars().collect();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == '-' && bytes[i + 1].is_ascii_digit() {
            let name: String = bytes[..i].iter().collect();
            let ver: String = bytes[i + 1..].iter().collect();
            if !name.is_empty() {
                return Some((name, ver));
            }
        }
    }
    None
}

/// Find a privilege elevation tool.
pub fn elevation_tool(preferred: Option<&str>) -> Option<String> {
    if let Some(p) = preferred.filter(|p| !p.is_empty() && *p != "auto") {
        return which(p).map(|_| p.to_string());
    }
    ["sudo", "doas", "run0"]
        .iter()
        .find(|t| which(t).is_some())
        .map(|s| s.to_string())
}

fn build(c: &Cmd, elevation: Option<&str>) -> Result<Command> {
    let is_root = unsafe { libc::geteuid() } == 0;
    let mut argv = c.argv.clone();
    let mut env_prefix = Vec::new();
    if c.needs_root && !is_root {
        let tool = elevation.ok_or(BackendError::NoElevation)?;
        if !c.env.is_empty() {
            env_prefix.push("env".to_string());
            env_prefix.extend(c.env.iter().map(|(k, v)| format!("{k}={v}")));
        }
        let mut full = vec![tool.to_string()];
        full.extend(env_prefix);
        full.extend(argv);
        argv = full;
    }
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    for (k, v) in &c.env {
        cmd.env(k, v);
    }
    if let Some(d) = &c.cwd {
        cmd.current_dir(d);
    }
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> NativeOpts {
        NativeOpts {
            assume_yes: true,
            ..Default::default()
        }
    }

    #[test]
    fn command_generation() {
        let p = vec!["firefox".to_string()];
        let apt = NativeBackend::new(Kind::Apt)
            .install_cmds(&p, &opts())
            .unwrap();
        assert_eq!(
            apt[0].display(),
            "DEBIAN_FRONTEND=noninteractive apt-get install -y firefox"
        );
        let dnf = NativeBackend::new(Kind::Dnf)
            .install_cmds(
                &p,
                &NativeOpts {
                    dry_run: true,
                    ..opts()
                },
            )
            .unwrap();
        assert_eq!(dnf[0].argv, vec!["dnf", "install", "--assumeno", "firefox"]);
        let pac = NativeBackend::new(Kind::Pacman)
            .upgrade_cmds(false, &opts())
            .unwrap();
        assert_eq!(pac[0].argv, vec!["pacman", "-Syu", "--noconfirm"]);
        assert!(NativeBackend::new(Kind::Pacman)
            .upgrade_cmds(true, &opts())
            .is_err());
        assert!(NativeBackend::new(Kind::Pacman)
            .update_cmds()
            .unwrap()
            .is_empty());
        let z = NativeBackend::new(Kind::Zypper)
            .upgrade_cmds(true, &opts())
            .unwrap();
        assert_eq!(
            z[0].argv,
            vec![
                "zypper",
                "--non-interactive",
                "patch",
                "--category",
                "security"
            ]
        );
        let d = NativeBackend::new(Kind::Dnf)
            .upgrade_cmds(true, &opts())
            .unwrap();
        assert!(d[0].argv.contains(&"--security".to_string()));
        let nix = NativeBackend::new(Kind::Nix)
            .install_cmds(&p, &opts())
            .unwrap();
        assert_eq!(nix[0].argv, vec!["nix-env", "-iA", "nixpkgs.firefox"]);
        assert!(!nix[0].needs_root);
        assert!(matches!(
            NativeBackend::new(Kind::Nix).rollback_support(),
            RollbackSupport::Full(_)
        ));
        assert!(matches!(
            NativeBackend::new(Kind::Apt).rollback_support(),
            RollbackSupport::None(_)
        ));
    }

    #[test]
    fn parsers() {
        let apt = NativeBackend::new(Kind::Apt);
        let s = apt.parse_search("firefox - Safe and easy web browser from Mozilla\nfirefox-l10n-de - German language package\n");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].name, "firefox");
        let i = apt.parse_installed("bash\t5.2.21-2ubuntu4\tamd64\tii \nfoo\t1.0\tamd64\trc \n");
        assert_eq!(i.len(), 1);
        assert_eq!(i[0].version, "5.2.21-2ubuntu4");

        let dnf = NativeBackend::new(Kind::Dnf);
        let s = dnf.parse_search("======= Name Exactly Matched: docker =======\nmoby-engine.x86_64 : The open-source application container engine\n");
        assert_eq!(s[0].name, "moby-engine");
        assert_eq!(s[0].arch, "x86_64");
        let i = dnf.parse_installed("bash\t0:5.2.26-3.fc40\tx86_64\tii\n");
        assert_eq!(i[0].version, "5.2.26-3.fc40");

        let pac = NativeBackend::new(Kind::Pacman);
        let s = pac.parse_search("extra/docker 1:26.1.4-1 [installed]\n    Pack, ship and run any application as a lightweight container\ncore/bash 5.2.026-2\n    The GNU Bourne Again shell\n");
        assert_eq!(s.len(), 2);
        assert!(s[0].installed);
        assert_eq!(s[0].repo, "extra");
        assert_eq!(s[1].version, "5.2.026-2");

        let apk = NativeBackend::new(Kind::Apk);
        let i = apk.parse_installed("busybox-1.36.1-r29\nca-certificates-bundle-20240226-r0\n");
        assert_eq!(i[1].name, "ca-certificates-bundle");
        assert_eq!(i[1].version, "20240226-r0");

        let z = NativeBackend::new(Kind::Zypper);
        let s = z.parse_search("S  | Name   | Type    | Version | Arch   | Repository\n---+--------+---------+---------+--------+-----------\ni+ | docker | package | 25.0.6  | x86_64 | Main\n");
        assert_eq!(s.len(), 1);
        assert!(s[0].installed);
        assert_eq!(s[0].version, "25.0.6");
    }
}
