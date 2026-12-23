//! Vulnerability advisories and auditing.
//!
//! Advisories use a compact OSV-inspired format and can come from repository
//! indexes, local files (`/etc/yanta/advisories.d/*.json`) or OSV exports
//! (`{"id", "affected": [{"package": {"name"}, "ranges": [{"events": [...]}]}]}`).

use serde::{Deserialize, Serialize};
use std::path::Path;
use yanta_format::{Constraint, Version};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Advisory {
    pub id: String,
    pub package: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    /// Affected range, e.g. `">=1.0, <1.4.2"`.
    pub affected: Constraint,
    /// First fixed version, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<Version>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

fn default_severity() -> Severity {
    Severity::Unknown
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Severity::Unknown => "unknown",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        })
    }
}

impl Advisory {
    pub fn affects(&self, name: &str, version: &Version) -> bool {
        self.package == name && self.affected.matches(version)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub package: String,
    pub version: String,
    pub advisory: Advisory,
    /// Best available fixed version in configured repositories.
    pub available_fix: Option<String>,
}

/// Check installed `(name, version)` pairs against advisories.
pub fn audit<'a>(
    installed: impl IntoIterator<Item = (&'a str, &'a Version)>,
    advisories: &[Advisory],
) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, ver) in installed {
        for a in advisories {
            if a.affects(name, ver)
                && !out
                    .iter()
                    .any(|f: &Finding| f.package == name && f.advisory.id == a.id)
            {
                out.push(Finding {
                    package: name.to_string(),
                    version: ver.to_string(),
                    advisory: a.clone(),
                    available_fix: None,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.advisory
            .severity
            .cmp(&a.advisory.severity)
            .then_with(|| a.package.cmp(&b.package))
    });
    out
}

/// Convert one OSV record (subset) into Yanta advisories.
pub fn from_osv(v: &serde_json::Value) -> Vec<Advisory> {
    let mut out = Vec::new();
    let id = v["id"].as_str().unwrap_or_default().to_string();
    let summary = v["summary"]
        .as_str()
        .or_else(|| v["details"].as_str())
        .unwrap_or_default()
        .to_string();
    let aliases: Vec<String> = v["aliases"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let references: Vec<String> = v["references"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x["url"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let severity = v["database_specific"]["severity"]
        .as_str()
        .map(|s| match s.to_ascii_lowercase().as_str() {
            "low" => Severity::Low,
            "moderate" | "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::Unknown,
        })
        .unwrap_or(Severity::Unknown);
    for aff in v["affected"].as_array().into_iter().flatten() {
        let Some(name) = aff["package"]["name"].as_str() else {
            continue;
        };
        for range in aff["ranges"].as_array().into_iter().flatten() {
            let mut introduced: Option<String> = None;
            for ev in range["events"].as_array().into_iter().flatten() {
                if let Some(i) = ev["introduced"].as_str() {
                    introduced = Some(i.to_string());
                }
                let fixed = ev["fixed"]
                    .as_str()
                    .or_else(|| ev["last_affected"].as_str());
                if let Some(f) = fixed {
                    let is_last = ev.get("last_affected").is_some();
                    let lower = introduced.take().filter(|i| i != "0");
                    let upper = if is_last {
                        format!("<={f}")
                    } else {
                        format!("<{f}")
                    };
                    let spec = match lower {
                        Some(l) => format!(">={l}, {upper}"),
                        None => upper,
                    };
                    if let Ok(c) = Constraint::parse(&spec) {
                        out.push(Advisory {
                            id: id.clone(),
                            package: name.to_ascii_lowercase(),
                            summary: summary.clone(),
                            severity,
                            affected: c,
                            fixed: if is_last {
                                None
                            } else {
                                Version::parse(f).ok()
                            },
                            aliases: aliases.clone(),
                            references: references.clone(),
                        });
                    }
                }
            }
            if let Some(i) = introduced {
                let spec = if i == "0" {
                    "*".to_string()
                } else {
                    format!(">={i}")
                };
                if let Ok(c) = Constraint::parse(&spec) {
                    out.push(Advisory {
                        id: id.clone(),
                        package: name.to_ascii_lowercase(),
                        summary: summary.clone(),
                        severity,
                        affected: c,
                        fixed: None,
                        aliases: aliases.clone(),
                        references: references.clone(),
                    });
                }
            }
        }
    }
    out
}

/// Load advisories from a directory of `.json` files. Each file may hold one
/// Yanta advisory, an array of them, or an OSV record.
pub fn load_dir(dir: &Path) -> (Vec<Advisory>, Vec<String>) {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (out, warnings);
    };
    let mut paths: Vec<_> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().map(|e| e == "json").unwrap_or(false))
        .collect();
    paths.sort();
    for p in paths {
        let parsed = std::fs::read(&p)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
        let Some(v) = parsed else {
            warnings.push(format!("unreadable advisory file {}", p.display()));
            continue;
        };
        let items = if v.is_array() {
            v.as_array().cloned().unwrap_or_default()
        } else {
            vec![v]
        };
        for item in items {
            if item.get("affected").map(|a| a.is_array()).unwrap_or(false) {
                out.extend(from_osv(&item));
            } else {
                match serde_json::from_value::<Advisory>(item) {
                    Ok(a) => out.push(a),
                    Err(e) => warnings.push(format!("{}: {e}", p.display())),
                }
            }
        }
    }
    (out, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_and_sorts() {
        let adv = vec![
            Advisory {
                id: "YSA-1".into(),
                package: "ssl".into(),
                summary: "bad".into(),
                severity: Severity::High,
                affected: Constraint::parse(">=3.0, <3.0.9").unwrap(),
                fixed: Some(Version::parse("3.0.9").unwrap()),
                aliases: vec![],
                references: vec![],
            },
            Advisory {
                id: "YSA-2".into(),
                package: "zlib".into(),
                summary: "meh".into(),
                severity: Severity::Low,
                affected: Constraint::parse("<2").unwrap(),
                fixed: None,
                aliases: vec![],
                references: vec![],
            },
        ];
        let v1 = Version::parse("3.0.1").unwrap();
        let v2 = Version::parse("1.3").unwrap();
        let v3 = Version::parse("3.0.9").unwrap();
        let f = audit([("zlib", &v2), ("ssl", &v1)], &adv);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].advisory.id, "YSA-1");
        assert!(audit([("ssl", &v3)], &adv).is_empty());
    }

    #[test]
    fn parses_osv() {
        let v = serde_json::json!({
            "id": "OSV-2024-1", "summary": "overflow",
            "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"name": "LibFoo", "ecosystem": "Yanta"},
              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}, {"introduced": "2.0"}, {"fixed": "2.0.5"}]}]}]
        });
        let a = from_osv(&v);
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].package, "libfoo");
        assert_eq!(a[0].severity, Severity::Critical);
        assert!(a[0].affects("libfoo", &Version::parse("1.0").unwrap()));
        assert!(!a[0].affects("libfoo", &Version::parse("1.2.3").unwrap()));
        assert!(a[1].affects("libfoo", &Version::parse("2.0.1").unwrap()));
        assert!(!a[1].affects("libfoo", &Version::parse("1.5").unwrap()));
    }
}
