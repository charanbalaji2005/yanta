//! `yanta.toml` package manifest.

use crate::version::{Constraint, Version};
use crate::FormatError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SUPPORTED_ARCHES: &[&str] = &["x86_64", "aarch64", "riscv64", "any"];

/// Normalise architecture aliases (`amd64` → `x86_64`, `arm64` → `aarch64`, `noarch` → `any`).
pub fn normalise_arch(a: &str) -> String {
    match a.trim().to_ascii_lowercase().as_str() {
        "amd64" | "x64" | "x86-64" => "x86_64".into(),
        "arm64" | "armv8" => "aarch64".into(),
        "riscv" | "riscv64gc" => "riscv64".into(),
        "noarch" | "all" | "" => "any".into(),
        other => other.to_string(),
    }
}

/// Validate a package name: lowercase ASCII, digits and `._+-`, 1..=128 chars.
pub fn validate_name(name: &str) -> Result<(), FormatError> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            .unwrap_or(false)
        && name.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '+' | '-')
        });
    if ok {
        Ok(())
    } else {
        Err(FormatError::InvalidManifest(format!(
            "invalid package name {name:?}: use lowercase letters, digits and . _ + - (max 128 chars)"
        )))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    pub package: PackageMeta,
    #[serde(default)]
    pub compatibility: Compatibility,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, DepSpec>,
    #[serde(
        default,
        rename = "optional-dependencies",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub optional_dependencies: BTreeMap<String, DepSpec>,
    /// Logical dependencies on distribution packages, mapped per distribution:
    /// `openssl = { debian = "libssl3", fedora = "openssl-libs", default = "openssl" }`
    #[serde(
        default,
        rename = "system-dependencies",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub system_dependencies: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub relations: Relations,
    #[serde(default)]
    pub install: InstallSection,
    #[serde(default)]
    pub security: SecuritySection,
    #[serde(default)]
    pub scripts: ScriptsSection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PackageMeta {
    pub name: String,
    pub version: Version,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default = "default_arch")]
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maintainers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// Filled in by the builder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_size: Option<u64>,
}

fn default_arch() -> String {
    "any".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum DepSpec {
    Simple(Constraint),
    Detailed {
        #[serde(default = "Constraint::any")]
        version: Constraint,
        /// Only applies on these architectures.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arch: Option<Vec<String>>,
        /// Restrict to a repository (dependency-confusion protection).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
    },
}

impl DepSpec {
    pub fn constraint(&self) -> &Constraint {
        match self {
            DepSpec::Simple(c) => c,
            DepSpec::Detailed { version, .. } => version,
        }
    }
    pub fn repo(&self) -> Option<&str> {
        match self {
            DepSpec::Simple(_) => None,
            DepSpec::Detailed { repo, .. } => repo.as_deref(),
        }
    }
    pub fn applies_to(&self, arch: &str) -> bool {
        match self {
            DepSpec::Detailed {
                arch: Some(list), ..
            } => list.iter().any(|a| normalise_arch(a) == arch),
            _ => true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Libc {
    #[default]
    Any,
    Glibc,
    Musl,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Compatibility {
    #[serde(default = "default_os")]
    pub os: String,
    #[serde(default)]
    pub libc: Libc,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_libc_version: Option<Version>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_kernel: Option<Version>,
}

impl Default for Compatibility {
    fn default() -> Self {
        Compatibility {
            os: default_os(),
            libc: Libc::Any,
            min_libc_version: None,
            min_kernel: None,
        }
    }
}

fn default_os() -> String {
    "linux".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Relations {
    /// Capabilities / virtual packages: `"http-server"` or `"libfoo.so.1 = 1.2"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conflicts: BTreeMap<String, Constraint>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub replaces: BTreeMap<String, Constraint>,
}

/// A parsed `provides` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provide {
    pub name: String,
    pub version: Option<Version>,
}

impl Relations {
    pub fn parsed_provides(&self) -> Result<Vec<Provide>, FormatError> {
        self.provides
            .iter()
            .map(|p| {
                let (name, ver) = match p.split_once('=') {
                    Some((n, v)) => (n.trim(), Some(Version::parse(v.trim())?)),
                    None => (p.trim(), None),
                };
                validate_name(name)?;
                Ok(Provide {
                    name: name.to_string(),
                    version: ver,
                })
            })
            .collect()
    }
}

pub const DEFAULT_EXPORTS: &[&str] = &[
    "bin", "sbin", "lib", "lib64", "libexec", "share", "include", "etc",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InstallSection {
    /// Informational: where the software expects to live. Yanta installs into
    /// an isolated store path and exposes files through the active profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Top-level payload directories linked into the profile.
    #[serde(default = "default_exports")]
    pub exports: Vec<String>,
}

impl Default for InstallSection {
    fn default() -> Self {
        InstallSection {
            prefix: None,
            exports: default_exports(),
        }
    }
}

fn default_exports() -> Vec<String> {
    DEFAULT_EXPORTS.iter().map(|s| s.to_string()).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecuritySection {
    #[serde(default = "yes")]
    pub signature_required: bool,
}

impl Default for SecuritySection {
    fn default() -> Self {
        SecuritySection {
            signature_required: true,
        }
    }
}

fn yes() -> bool {
    true
}

/// Permissions requested by install scripts. The local policy decides
/// whether they are granted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScriptsSection {
    #[serde(default)]
    pub network: bool,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

impl Default for ScriptsSection {
    fn default() -> Self {
        ScriptsSection {
            network: false,
            timeout_secs: default_timeout(),
        }
    }
}

fn default_timeout() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct BuildSection {
    /// Shell commands run in the source directory. `$DESTDIR` is the staging root.
    #[serde(default)]
    pub commands: Vec<String>,
    /// Files copied into the payload: `"target/release/hello" = "bin/hello"`.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub sources: Vec<BuildSource>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub network: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BuildSource {
    pub path: String,
    pub sha256: String,
}

impl Manifest {
    pub fn from_toml(s: &str) -> Result<Self, FormatError> {
        let mut m: Manifest =
            toml::from_str(s).map_err(|e| FormatError::InvalidManifest(e.to_string()))?;
        m.normalise();
        m.validate()?;
        Ok(m)
    }

    pub fn to_toml(&self) -> Result<String, FormatError> {
        toml::to_string_pretty(self).map_err(|e| FormatError::InvalidManifest(e.to_string()))
    }

    pub fn normalise(&mut self) {
        self.package.architecture = normalise_arch(&self.package.architecture);
    }

    pub fn validate(&self) -> Result<(), FormatError> {
        validate_name(&self.package.name)?;
        if !SUPPORTED_ARCHES.contains(&self.package.architecture.as_str()) {
            return Err(FormatError::InvalidManifest(format!(
                "unsupported architecture {:?} (supported: {})",
                self.package.architecture,
                SUPPORTED_ARCHES.join(", ")
            )));
        }
        if self.compatibility.os != "linux" {
            return Err(FormatError::InvalidManifest(format!(
                "unsupported os {:?}",
                self.compatibility.os
            )));
        }
        for name in self
            .dependencies
            .keys()
            .chain(self.optional_dependencies.keys())
            .chain(self.relations.conflicts.keys())
            .chain(self.relations.replaces.keys())
        {
            validate_name(name)?;
        }
        if self.dependencies.contains_key(&self.package.name) {
            return Err(FormatError::InvalidManifest(
                "package depends on itself".into(),
            ));
        }
        self.relations.parsed_provides()?;
        for e in &self.install.exports {
            if e.is_empty() || e.contains('/') || e == "." || e == ".." {
                return Err(FormatError::InvalidManifest(format!(
                    "invalid export directory {e:?}"
                )));
            }
        }
        if self.scripts.timeout_secs == 0 || self.scripts.timeout_secs > 3600 {
            return Err(FormatError::InvalidManifest(
                "scripts.timeout_secs must be 1..=3600".into(),
            ));
        }
        Ok(())
    }

    /// The canonical `dependencies.toml` member derived from this manifest.
    pub fn dependencies_toml(&self) -> Result<String, FormatError> {
        #[derive(Serialize)]
        struct Deps<'a> {
            dependencies: &'a BTreeMap<String, DepSpec>,
            #[serde(rename = "optional-dependencies")]
            optional_dependencies: &'a BTreeMap<String, DepSpec>,
            #[serde(rename = "system-dependencies")]
            system_dependencies: &'a BTreeMap<String, BTreeMap<String, String>>,
            relations: &'a Relations,
        }
        toml::to_string_pretty(&Deps {
            dependencies: &self.dependencies,
            optional_dependencies: &self.optional_dependencies,
            system_dependencies: &self.system_dependencies,
            relations: &self.relations,
        })
        .map_err(|e| FormatError::InvalidManifest(e.to_string()))
    }

    pub fn id(&self) -> String {
        format!(
            "{}-{}-{}",
            self.package.name, self.package.version, self.package.architecture
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
[package]
name = "hello"
version = "1.0.0"
description = "Example Yanta package"
license = "MIT"
architecture = "amd64"

[compatibility]
os = "linux"
libc = "glibc"
min_libc_version = "2.34"

[dependencies]
openssl = ">=3.0"
zlib = { version = "^1.2", arch = ["x86_64"] }

[relations]
provides = ["greeter = 1.0"]
conflicts = { hello-legacy = "*" }

[install]
prefix = "/opt/yanta/hello"

[security]
signature_required = true
"#;

    #[test]
    fn parses_example() {
        let m = Manifest::from_toml(EXAMPLE).unwrap();
        assert_eq!(m.package.name, "hello");
        assert_eq!(m.package.architecture, "x86_64");
        assert_eq!(m.compatibility.libc, Libc::Glibc);
        assert_eq!(m.dependencies.len(), 2);
        assert!(m.dependencies["zlib"].applies_to("x86_64"));
        assert!(!m.dependencies["zlib"].applies_to("aarch64"));
        let p = m.relations.parsed_provides().unwrap();
        assert_eq!(p[0].name, "greeter");
        let again = Manifest::from_toml(&m.to_toml().unwrap()).unwrap();
        assert_eq!(again, m);
    }

    #[test]
    fn rejects_bad_names() {
        assert!(validate_name("Hello").is_err());
        assert!(validate_name("../x").is_err());
        assert!(validate_name("").is_err());
        assert!(validate_name("a/b").is_err());
        assert!(validate_name("libfoo++").is_ok());
        let bad = EXAMPLE.replace("architecture = \"amd64\"", "architecture = \"sparc\"");
        assert!(Manifest::from_toml(&bad).is_err());
    }
}
