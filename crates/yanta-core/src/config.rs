//! `yanta.conf` — every behaviour is configurable, with secure defaults.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub general: General,
    pub security: Security,
    pub network: Network,
    pub store: StoreCfg,
    pub snapshots: Snapshots,
    pub self_update: SelfUpdate,
    /// Command aliases: `i = "install"`, `up = "upgrade --security"`.
    pub aliases: BTreeMap<String, String>,
    /// Package name mapping per distribution: `[mapping.docker] fedora = "docker-ce"`.
    pub mapping: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct General {
    /// Order in which backends are tried by `yan install <name>`.
    pub backend_preference: Vec<String>,
    pub assume_yes: bool,
    pub keep_generations: usize,
    /// `auto`, `sudo`, `doas`, `run0`.
    pub elevation: String,
    pub color: String,
    pub install_optional: bool,
}

impl Default for General {
    fn default() -> Self {
        General {
            backend_preference: vec!["yanta".into(), "native".into()],
            assume_yes: false,
            keep_generations: 10,
            elevation: "auto".into(),
            color: "auto".into(),
            install_optional: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScriptPolicy {
    /// Never run package scripts (they are skipped and reported).
    Deny,
    /// Ask interactively; skip in non-interactive mode unless `--allow-scripts`.
    Prompt,
    /// Run scripts of packages with a valid trusted signature, otherwise prompt.
    Trusted,
    /// Run all scripts (still sandboxed).
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Security {
    pub require_signatures: bool,
    pub scripts: ScriptPolicy,
    pub require_sandbox: bool,
    pub allow_script_network: bool,
    pub strict_repo_priority: bool,
    /// Allow plain-HTTP repositories other than localhost (metadata is still signed).
    pub allow_insecure_http: bool,
    /// Refuse installing versions with advisories at or above this severity
    /// (`none`, `low`, `medium`, `high`, `critical`).
    pub block_vulnerable: String,
    pub keep_setuid: bool,
    pub max_package_size: String,
}

impl Default for Security {
    fn default() -> Self {
        Security {
            require_signatures: true,
            scripts: ScriptPolicy::Prompt,
            require_sandbox: false,
            allow_script_network: false,
            strict_repo_priority: true,
            allow_insecure_http: false,
            block_vulnerable: "critical".into(),
            keep_setuid: false,
            max_package_size: "8G".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Network {
    pub concurrency: usize,
    pub retries: u32,
    pub timeout_secs: u64,
    /// e.g. `"10M"` (bytes per second); `"0"` = unlimited.
    pub bandwidth_limit: String,
    pub extra_ca_certs: Vec<String>,
    pub offline: bool,
}

impl Default for Network {
    fn default() -> Self {
        Network {
            concurrency: 6,
            retries: 3,
            timeout_secs: 60,
            bandwidth_limit: "0".into(),
            extra_ca_certs: vec![],
            offline: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StoreCfg {
    pub compression_level: i32,
    /// Keep downloaded packages after install (enables offline reinstall/repair).
    pub keep_cache: bool,
}

impl Default for StoreCfg {
    fn default() -> Self {
        StoreCfg {
            compression_level: 19,
            keep_cache: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Snapshots {
    /// `none`, `btrfs`, `snapper`, `zfs`, `lvm` — taken before native transactions.
    pub backend: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SelfUpdate {
    /// Base URL with `release.json` and `release.json.sig`.
    pub url: String,
}

pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() || s == "0" {
        return None;
    }
    let (num, mult) = match s.chars().last()?.to_ascii_uppercase() {
        'K' => (&s[..s.len() - 1], 1u64 << 10),
        'M' => (&s[..s.len() - 1], 1 << 20),
        'G' => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    num.trim()
        .parse::<f64>()
        .ok()
        .map(|n| (n * mult as f64) as u64)
        .filter(|v| *v > 0)
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str(&s).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("config serialises")
    }

    pub fn severity_threshold(&self) -> Option<yanta_audit::Severity> {
        use yanta_audit::Severity::*;
        match self.security.block_vulnerable.to_ascii_lowercase().as_str() {
            "low" => Some(Low),
            "medium" => Some(Medium),
            "high" => Some(High),
            "critical" => Some(Critical),
            _ => None,
        }
    }

    /// Get a dotted key (`security.scripts`) as a string.
    pub fn get(&self, key: &str) -> Option<String> {
        let v = toml::Value::try_from(self).ok()?;
        let mut cur = &v;
        for part in key.split('.') {
            cur = cur.get(part)?;
        }
        Some(match cur {
            toml::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    }

    /// Set a dotted key, validating the result.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        let mut v = toml::Value::try_from(&*self).map_err(|e| e.to_string())?;
        let parts: Vec<&str> = key.split('.').collect();
        let mut cur = &mut v;
        for p in &parts[..parts.len() - 1] {
            cur = cur
                .as_table_mut()
                .ok_or("not a table")?
                .entry(p.to_string())
                .or_insert(toml::Value::Table(Default::default()));
        }
        let last = parts[parts.len() - 1];
        let table = cur.as_table_mut().ok_or("not a table")?;
        let existing = table.get(last).cloned();
        let newv = match existing {
            Some(toml::Value::Boolean(_)) => toml::Value::Boolean(
                value
                    .parse()
                    .map_err(|_| format!("{key} expects true/false"))?,
            ),
            Some(toml::Value::Integer(_)) => toml::Value::Integer(
                value
                    .parse()
                    .map_err(|_| format!("{key} expects an integer"))?,
            ),
            Some(toml::Value::Array(_)) => toml::Value::Array(
                value
                    .split(',')
                    .map(|s| toml::Value::String(s.trim().to_string()))
                    .filter(|s| s.as_str() != Some(""))
                    .collect(),
            ),
            _ => toml::Value::String(value.to_string()),
        };
        table.insert(last.to_string(), newv);
        *self = v.try_into().map_err(|e: toml::de::Error| e.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_set() {
        let mut c = Config::default();
        assert!(c.security.require_signatures);
        assert_eq!(c.security.scripts, ScriptPolicy::Prompt);
        c.set("security.scripts", "deny").unwrap();
        assert_eq!(c.security.scripts, ScriptPolicy::Deny);
        c.set("network.concurrency", "12").unwrap();
        assert_eq!(c.network.concurrency, 12);
        assert!(c.set("network.concurrency", "lots").is_err());
        assert!(c.set("security.scripts", "yolo").is_err());
        c.set("aliases.i", "install").unwrap();
        assert_eq!(c.get("aliases.i").unwrap(), "install");
        let again: Config = toml::from_str(&c.to_toml()).unwrap();
        assert_eq!(again.network.concurrency, 12);
        assert_eq!(parse_size("10M"), Some(10 << 20));
        assert_eq!(parse_size("0"), None);
    }
}
