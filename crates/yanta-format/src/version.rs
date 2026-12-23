//! Version parsing, ordering and constraints.
//!
//! Yanta versions use Debian-style ordering (`dpkg --compare-versions`) with
//! an optional `epoch:` prefix and `~` sorting before everything, so that
//! `1.0~rc1 < 1.0`. Semantic-version pre-releases written as `1.0.0-beta.1`
//! are normalised to `1.0.0~beta.1`, which gives semver-compatible ordering
//! for the common cases. RPM ordering (`rpmvercmp`) is available through
//! [`compare_with_scheme`] for native backend comparisons.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VersionError {
    #[error("empty version string")]
    Empty,
    #[error("invalid character {0:?} in version {1:?}")]
    InvalidChar(char, String),
    #[error("invalid epoch in version {0:?}")]
    InvalidEpoch(String),
    #[error("invalid constraint {0:?}: {1}")]
    InvalidConstraint(String, String),
}

/// A package version.
#[derive(Clone, Debug)]
pub struct Version {
    raw: String,
    epoch: u64,
    body: String,
}

impl Version {
    pub fn parse(s: &str) -> Result<Self, VersionError> {
        let raw = s.trim();
        if raw.is_empty() {
            return Err(VersionError::Empty);
        }
        if raw.len() > 128 {
            return Err(VersionError::InvalidChar('…', raw.to_string()));
        }
        for c in raw.chars() {
            if !(c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '~' | '-' | '_' | ':' | '^'))
            {
                return Err(VersionError::InvalidChar(c, raw.to_string()));
            }
        }
        let (epoch, rest) = match raw.split_once(':') {
            Some((e, rest)) => {
                let epoch = e
                    .parse::<u64>()
                    .map_err(|_| VersionError::InvalidEpoch(raw.to_string()))?;
                if rest.is_empty() {
                    return Err(VersionError::Empty);
                }
                (epoch, rest)
            }
            None => (0, raw),
        };
        if !rest
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        {
            return Err(VersionError::InvalidChar(
                rest.chars().next().unwrap_or(' '),
                raw.to_string(),
            ));
        }
        Ok(Version {
            raw: raw.to_string(),
            epoch,
            body: normalise_semver_pre(rest),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Leading numeric release components (`1.2.3-rc1` → `[1, 2, 3]`).
    pub fn numeric_parts(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for part in self.body.split('.') {
            let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                break;
            }
            out.push(digits.parse().unwrap_or(u64::MAX));
            if digits.len() != part.len() {
                break;
            }
        }
        out
    }

    fn from_parts(epoch: u64, parts: &[u64], suffix: &str) -> Version {
        let body = parts
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(".")
            + suffix;
        let raw = if epoch > 0 {
            format!("{epoch}:{body}")
        } else {
            body.clone()
        };
        Version { raw, epoch, body }
    }
}

/// `1.2.3-beta.1` → `1.2.3~beta.1` (semver pre-release sorts before release).
fn normalise_semver_pre(s: &str) -> String {
    if let Some(idx) = s.find('-') {
        let (head, tail) = s.split_at(idx);
        let tail = &tail[1..];
        let head_is_numeric = !head.is_empty()
            && head
                .split('.')
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
        if head_is_numeric
            && tail
                .chars()
                .next()
                .map(|c| c.is_ascii_alphabetic())
                .unwrap_or(false)
        {
            return format!("{head}~{tail}");
        }
    }
    s.to_string()
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Version {}
impl Hash for Version {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.epoch.hash(state);
        self.body.hash(state);
    }
}
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| dpkg_verrevcmp(&self.body, &other.body))
    }
}
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}
impl FromStr for Version {
    type Err = VersionError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Version::parse(s)
    }
}
impl Serialize for Version {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.raw)
    }
}
impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Version::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn dpkg_order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(b'~') => -1,
        Some(c) => c as i32 + 256,
    }
}

/// Debian `verrevcmp` algorithm.
pub fn dpkg_verrevcmp(a: &str, b: &str) -> Ordering {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    let is_digit = |s: &[u8], k: usize| s.get(k).map(|c| c.is_ascii_digit()).unwrap_or(false);
    while i < a.len() || j < b.len() {
        let mut first_diff: i32 = 0;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = dpkg_order(a.get(i).copied());
            let bc = dpkg_order(b.get(j).copied());
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        while is_digit(a, i) && is_digit(b, j) {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if is_digit(a, i) {
            return Ordering::Greater;
        }
        if is_digit(b, j) {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

/// RPM `rpmvercmp` algorithm (with `~` support).
pub fn rpm_vercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let a = a.as_bytes();
    let b = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' {
            j += 1;
        }
        let at = a.get(i) == Some(&b'~');
        let bt = b.get(j) == Some(&b'~');
        if at || bt {
            if !at {
                return Ordering::Greater;
            }
            if !bt {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let numeric = a[i].is_ascii_digit();
        let (si, sj) = (i, j);
        if numeric {
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
        } else {
            while i < a.len() && a[i].is_ascii_alphabetic() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_alphabetic() {
                j += 1;
            }
        }
        let mut s1 = &a[si..i];
        let mut s2 = &b[sj..j];
        if s2.is_empty() {
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        if numeric {
            while s1.first() == Some(&b'0') && s1.len() > 1 {
                s1 = &s1[1..];
            }
            while s2.first() == Some(&b'0') && s2.len() > 1 {
                s2 = &s2[1..];
            }
            match s1.len().cmp(&s2.len()) {
                Ordering::Equal => {}
                o => return o,
            }
        }
        match s1.cmp(s2) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    match (i >= a.len(), j >= b.len()) {
        (true, true) => Ordering::Equal,
        (false, _) => Ordering::Greater,
        _ => Ordering::Less,
    }
}

/// Version comparison schemes used by different ecosystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VersionScheme {
    Yanta,
    Deb,
    Rpm,
}

pub fn compare_with_scheme(scheme: VersionScheme, a: &str, b: &str) -> Ordering {
    match scheme {
        VersionScheme::Yanta => match (Version::parse(a), Version::parse(b)) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            _ => a.cmp(b),
        },
        VersionScheme::Deb => {
            let split = |s: &str| -> (u64, String) {
                match s.split_once(':') {
                    Some((e, r)) => (e.parse().unwrap_or(0), r.to_string()),
                    None => (0, s.to_string()),
                }
            };
            let (ea, ra) = split(a);
            let (eb, rb) = split(b);
            ea.cmp(&eb).then_with(|| dpkg_verrevcmp(&ra, &rb))
        }
        VersionScheme::Rpm => rpm_vercmp(a, b),
    }
}

// ---------------------------------------------------------------------------
// Constraints
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparator {
    pub op: Op,
    pub version: Version,
}

impl Comparator {
    pub fn matches(&self, v: &Version) -> bool {
        let o = v.cmp(&self.version);
        match self.op {
            Op::Eq => o == Ordering::Equal,
            Op::Ne => o != Ordering::Equal,
            Op::Gt => o == Ordering::Greater,
            Op::Ge => o != Ordering::Less,
            Op::Lt => o == Ordering::Less,
            Op::Le => o != Ordering::Greater,
        }
    }
}

/// A version constraint: `||`-separated alternatives of `,`-separated
/// comparators. Supports `=`, `==`, `!=`, `>`, `>=`, `<`, `<=`, `^`, `~`,
/// wildcards (`1.2.*`) and `*`. A bare version means caret (`^`), like Cargo.
#[derive(Debug, Clone)]
pub struct Constraint {
    raw: String,
    groups: Vec<Vec<Comparator>>,
}

impl PartialEq for Constraint {
    fn eq(&self, other: &Self) -> bool {
        self.groups == other.groups
    }
}
impl Eq for Constraint {}

impl Constraint {
    pub fn any() -> Self {
        Constraint {
            raw: "*".into(),
            groups: vec![vec![]],
        }
    }

    pub fn exact(v: &Version) -> Self {
        Constraint {
            raw: format!("={v}"),
            groups: vec![vec![Comparator {
                op: Op::Eq,
                version: v.clone(),
            }]],
        }
    }

    pub fn is_any(&self) -> bool {
        self.groups.iter().any(|g| g.is_empty())
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn matches(&self, v: &Version) -> bool {
        self.groups.iter().any(|g| g.iter().all(|c| c.matches(v)))
    }

    /// Intersection of two constraints (logical AND).
    pub fn and(&self, other: &Constraint) -> Constraint {
        let mut groups = Vec::new();
        for a in &self.groups {
            for b in &other.groups {
                let mut g = a.clone();
                g.extend(b.iter().cloned());
                groups.push(g);
            }
        }
        let raw = match (self.is_any(), other.is_any()) {
            (true, _) => other.raw.clone(),
            (_, true) => self.raw.clone(),
            _ => format!("{}, {}", self.raw, other.raw),
        };
        Constraint { raw, groups }
    }

    pub fn parse(s: &str) -> Result<Self, VersionError> {
        let raw = s.trim();
        if raw.is_empty() || raw == "*" {
            return Ok(Constraint::any());
        }
        let err = |m: &str| VersionError::InvalidConstraint(raw.to_string(), m.to_string());
        let mut groups = Vec::new();
        for alt in raw.split("||") {
            let mut group = Vec::new();
            for part in alt.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    return Err(err("empty comparator"));
                }
                if part == "*" {
                    continue;
                }
                parse_comparator(part, &mut group).map_err(|e| err(&e))?;
            }
            groups.push(group);
        }
        Ok(Constraint {
            raw: raw.to_string(),
            groups,
        })
    }
}

fn upper_bound(v: &Version, parts: &[u64], bump_index: usize) -> Version {
    let mut p: Vec<u64> = parts[..=bump_index].to_vec();
    p[bump_index] = p[bump_index].saturating_add(1);
    Version::from_parts(v.epoch, &p, "~")
}

fn parse_comparator(part: &str, out: &mut Vec<Comparator>) -> Result<(), String> {
    let ops = [">=", "<=", "==", "!=", ">", "<", "=", "^", "~"];
    let (op, rest) = ops
        .iter()
        .find_map(|o| part.strip_prefix(o).map(|r| (*o, r.trim())))
        .unwrap_or(("", part));
    if rest.ends_with(".*") || rest.ends_with(".x") {
        let base = &rest[..rest.len() - 2];
        let v = Version::parse(base).map_err(|e| e.to_string())?;
        let parts = v.numeric_parts();
        if parts.is_empty() {
            return Err("wildcard needs a numeric prefix".into());
        }
        out.push(Comparator {
            op: Op::Ge,
            version: Version::from_parts(v.epoch, &parts, "~"),
        });
        out.push(Comparator {
            op: Op::Lt,
            version: upper_bound(&v, &parts, parts.len() - 1),
        });
        return Ok(());
    }
    let v = Version::parse(rest).map_err(|e| e.to_string())?;
    match op {
        ">=" => out.push(Comparator {
            op: Op::Ge,
            version: v,
        }),
        "<=" => out.push(Comparator {
            op: Op::Le,
            version: v,
        }),
        ">" => out.push(Comparator {
            op: Op::Gt,
            version: v,
        }),
        "<" => out.push(Comparator {
            op: Op::Lt,
            version: v,
        }),
        "=" | "==" => out.push(Comparator {
            op: Op::Eq,
            version: v,
        }),
        "!=" => out.push(Comparator {
            op: Op::Ne,
            version: v,
        }),
        "~" => {
            let parts = v.numeric_parts();
            if parts.is_empty() {
                return Err("tilde needs a numeric version".into());
            }
            let idx = if parts.len() >= 2 { 1 } else { 0 };
            let upper = upper_bound(&v, &parts, idx);
            out.push(Comparator {
                op: Op::Ge,
                version: v,
            });
            out.push(Comparator {
                op: Op::Lt,
                version: upper,
            });
        }
        "^" | "" => {
            let parts = v.numeric_parts();
            if parts.is_empty() {
                // Non-numeric version: treat as exact.
                out.push(Comparator {
                    op: Op::Eq,
                    version: v,
                });
                return Ok(());
            }
            let idx = parts
                .iter()
                .position(|p| *p != 0)
                .unwrap_or(parts.len() - 1);
            let upper = upper_bound(&v, &parts, idx);
            out.push(Comparator {
                op: Op::Ge,
                version: v,
            });
            out.push(Comparator {
                op: Op::Lt,
                version: upper,
            });
        }
        _ => unreachable!(),
    }
    Ok(())
}

impl fmt::Display for Constraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}
impl FromStr for Constraint {
    type Err = VersionError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Constraint::parse(s)
    }
}
impl Serialize for Constraint {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.raw)
    }
}
impl<'de> Deserialize<'de> for Constraint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Constraint::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }
    fn c(s: &str) -> Constraint {
        Constraint::parse(s).unwrap()
    }

    #[test]
    fn ordering_basic() {
        assert!(v("1.0") < v("1.1"));
        assert!(v("1.9") < v("1.10"));
        assert!(v("1.0~rc1") < v("1.0"));
        assert!(v("1.0.0-beta.1") < v("1.0.0"));
        assert!(v("1.0.0-alpha") < v("1.0.0-beta"));
        assert!(v("1:0.1") > v("9.9"));
        assert!(v("1.0a") > v("1.0"));
        assert_eq!(v("1.01"), v("1.1"));
        assert!(v("2.0") > v("2.0~"));
    }

    #[test]
    fn dpkg_and_rpm() {
        assert_eq!(
            compare_with_scheme(VersionScheme::Deb, "1:1.0", "2.0"),
            Ordering::Greater
        );
        assert_eq!(
            compare_with_scheme(VersionScheme::Deb, "1.0-1ubuntu1", "1.0-1"),
            Ordering::Greater
        );
        assert_eq!(rpm_vercmp("1.0", "1.0"), Ordering::Equal);
        assert_eq!(rpm_vercmp("1.0", "1.0.1"), Ordering::Less);
        assert_eq!(rpm_vercmp("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(rpm_vercmp("2.0a", "2.0"), Ordering::Greater);
        assert_eq!(rpm_vercmp("1.010", "1.9"), Ordering::Greater);
        assert_eq!(rpm_vercmp("5.5p1", "5.5p10"), Ordering::Less);
        assert_eq!(rpm_vercmp("1.0a", "1.0.1"), Ordering::Less);
    }

    #[test]
    fn constraints() {
        assert!(c(">=3.0").matches(&v("3.0.2")));
        assert!(!c(">=3.0").matches(&v("2.9")));
        assert!(c("^1.2.3").matches(&v("1.9.0")));
        assert!(!c("^1.2.3").matches(&v("2.0.0")));
        assert!(!c("^1.2.3").matches(&v("2.0.0-rc1")));
        assert!(c("^0.2.3").matches(&v("0.2.9")));
        assert!(!c("^0.2.3").matches(&v("0.3.0")));
        assert!(c("~1.2").matches(&v("1.2.9")));
        assert!(!c("~1.2").matches(&v("1.3")));
        assert!(c("1.2.*").matches(&v("1.2.0")));
        assert!(!c("1.2.*").matches(&v("1.3.0")));
        assert!(c(">=1, <2 || >=3").matches(&v("3.5")));
        assert!(!c(">=1, <2 || >=3").matches(&v("2.5")));
        assert!(c("*").matches(&v("0.0.1")));
        assert!(c("=1.0").matches(&v("1.0")));
        assert!(c("!=1.0").matches(&v("1.1")));
        assert!(c(">=1").and(&c("<2")).matches(&v("1.5")));
        assert!(!c(">=1").and(&c("<2")).matches(&v("2.5")));
    }

    #[test]
    fn rejects_bad() {
        assert!(Version::parse("").is_err());
        assert!(Version::parse("1.0 beta").is_err());
        assert!(Version::parse("../1").is_err());
        assert!(Constraint::parse(">=").is_err());
        assert!(Constraint::parse(">=1,,").is_err());
    }
}
