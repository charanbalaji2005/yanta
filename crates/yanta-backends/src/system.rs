//! Host system detection.

use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Debian,
    Fedora,
    Arch,
    Suse,
    Alpine,
    Gentoo,
    Nix,
    Unknown,
}

impl Family {
    pub fn key(&self) -> &'static str {
        match self {
            Family::Debian => "debian",
            Family::Fedora => "fedora",
            Family::Arch => "arch",
            Family::Suse => "suse",
            Family::Alpine => "alpine",
            Family::Gentoo => "gentoo",
            Family::Nix => "nix",
            Family::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemInfo {
    pub os_id: String,
    pub os_like: Vec<String>,
    pub name: String,
    pub version_id: String,
    pub family: Family,
    pub arch: String,
    pub libc: String,
    pub libc_version: Option<String>,
    pub kernel: String,
    pub package_managers: Vec<String>,
    pub is_root: bool,
    pub immutable_os: bool,
}

pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(v);
            m.insert(
                k.trim().to_string(),
                v.replace("\\\"", "\"")
                    .replace("\\$", "$")
                    .replace("\\\\", "\\"),
            );
        }
    }
    m
}

pub fn family_of(id: &str, like: &[String]) -> Family {
    let check = |s: &str| -> Option<Family> {
        Some(match s {
            "debian" | "ubuntu" | "linuxmint" | "pop" | "elementary" | "raspbian" | "kali"
            | "zorin" => Family::Debian,
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "ol" | "amzn" | "nobara" => {
                Family::Fedora
            }
            "arch" | "manjaro" | "endeavouros" | "garuda" | "cachyos" | "artix" => Family::Arch,
            "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "sles" | "suse" => Family::Suse,
            "alpine" | "postmarketos" => Family::Alpine,
            "gentoo" | "funtoo" => Family::Gentoo,
            "nixos" => Family::Nix,
            _ => return None,
        })
    };
    check(id)
        .or_else(|| like.iter().find_map(|l| check(l)))
        .unwrap_or(Family::Unknown)
}

pub fn normalise_machine_arch(a: &str) -> String {
    yanta_format::manifest::normalise_arch(a)
}

pub fn which(bin: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")
        .unwrap_or_else(|| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    for dir in std::env::split_paths(&path) {
        let p = dir.join(bin);
        if let Ok(m) = std::fs::metadata(&p) {
            use std::os::unix::fs::PermissionsExt;
            if m.is_file() && m.permissions().mode() & 0o111 != 0 {
                return Some(p);
            }
        }
    }
    None
}

/// Parse `getconf GNU_LIBC_VERSION` output ("glibc 2.36").
fn parse_glibc_version(out: &str) -> Option<String> {
    out.trim().strip_prefix("glibc ").map(|v| v.trim().into())
}

fn detect_libc() -> (String, Option<String>) {
    // Ask the running system first: glibc distributions can also have the musl loader
    // installed (e.g. Debian's `musl` package), so its presence alone proves nothing.
    let glibc = Command::new("getconf")
        .arg("GNU_LIBC_VERSION")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| parse_glibc_version(&String::from_utf8_lossy(&o.stdout)));
    if glibc.is_some() {
        return ("glibc".into(), glibc);
    }
    let musl = ["/lib", "/usr/lib"].iter().any(|d| {
        std::fs::read_dir(d)
            .map(|rd| {
                rd.flatten()
                    .any(|e| e.file_name().to_string_lossy().starts_with("ld-musl-"))
            })
            .unwrap_or(false)
    });
    if musl {
        let ver = Command::new("ldd").output().ok().and_then(|o| {
            let s = String::from_utf8_lossy(&o.stderr).into_owned();
            s.lines()
                .find_map(|l| l.strip_prefix("Version ").map(|v| v.trim().to_string()))
        });
        return ("musl".into(), ver);
    }
    let ver = Command::new("ldd")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.lines()
                .next()
                .and_then(|l| l.split_whitespace().last().map(|v| v.to_string()))
        });
    ("glibc".into(), ver)
}

const MANAGERS: &[&str] = &[
    "apt-get", "dpkg", "dnf", "yum", "rpm", "pacman", "zypper", "apk", "emerge", "nix-env",
    "flatpak", "snap",
];

impl SystemInfo {
    pub fn detect() -> Self {
        Self::detect_with_root(Path::new("/"))
    }

    pub fn detect_with_root(root: &Path) -> Self {
        let text = std::fs::read_to_string(root.join("etc/os-release"))
            .or_else(|_| std::fs::read_to_string(root.join("usr/lib/os-release")))
            .unwrap_or_default();
        let os = parse_os_release(&text);
        let os_id = os
            .get("ID")
            .cloned()
            .unwrap_or_else(|| "linux".into())
            .to_ascii_lowercase();
        let os_like: Vec<String> = os
            .get("ID_LIKE")
            .map(|s| {
                s.split_whitespace()
                    .map(|x| x.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        let family = family_of(&os_id, &os_like);
        let (libc, libc_version) = detect_libc();
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let package_managers = MANAGERS
            .iter()
            .filter(|m| which(m).is_some())
            .map(|s| s.to_string())
            .collect();
        let immutable_os = root.join("run/ostree-booted").exists()
            || os
                .get("VARIANT_ID")
                .map(|v| v.contains("silverblue") || v.contains("kinoite"))
                .unwrap_or(false);
        SystemInfo {
            name: os
                .get("PRETTY_NAME")
                .or_else(|| os.get("NAME"))
                .cloned()
                .unwrap_or_else(|| "Linux".into()),
            version_id: os.get("VERSION_ID").cloned().unwrap_or_default(),
            os_id,
            os_like,
            family,
            arch: normalise_machine_arch(std::env::consts::ARCH),
            libc,
            libc_version,
            kernel,
            package_managers,
            is_root: unsafe { libc::geteuid() } == 0,
            immutable_os,
        }
    }

    pub fn has(&self, manager: &str) -> bool {
        self.package_managers.iter().any(|m| m == manager)
    }
}

/// GPU driver pre-flight information (NVIDIA / AMD).
#[derive(Debug, Clone, Serialize)]
pub struct GpuPreflight {
    pub nvidia_gpu: bool,
    pub amd_gpu: bool,
    pub secure_boot: Option<bool>,
    pub kernel_headers: bool,
    pub dkms: bool,
    pub akmods: bool,
    pub nouveau_loaded: bool,
    pub warnings: Vec<String>,
}

pub fn gpu_preflight(sys: &SystemInfo) -> GpuPreflight {
    let pci = std::fs::read_dir("/sys/bus/pci/devices")
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let class = std::fs::read_to_string(e.path().join("class")).ok()?;
                    let vendor = std::fs::read_to_string(e.path().join("vendor")).ok()?;
                    class
                        .trim()
                        .starts_with("0x03")
                        .then(|| vendor.trim().to_string())
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let nvidia_gpu = pci.iter().any(|v| v == "0x10de");
    let amd_gpu = pci.iter().any(|v| v == "0x1002");
    let secure_boot = std::fs::read_dir("/sys/firmware/efi/efivars")
        .ok()
        .and_then(|rd| {
            rd.flatten()
                .find(|e| e.file_name().to_string_lossy().starts_with("SecureBoot-"))
                .and_then(|e| std::fs::read(e.path()).ok())
                .and_then(|b| b.last().map(|v| *v == 1))
        });
    let kernel_headers = Path::new(&format!("/lib/modules/{}/build", sys.kernel)).exists();
    let dkms = which("dkms").is_some();
    let akmods = which("akmods").is_some();
    let nouveau_loaded = std::fs::read_to_string("/proc/modules")
        .map(|m| m.lines().any(|l| l.starts_with("nouveau ")))
        .unwrap_or(false);
    let mut warnings = Vec::new();
    if secure_boot == Some(true) {
        warnings.push("Secure Boot is enabled: out-of-tree kernel modules must be signed with an enrolled MOK key (mokutil --import) or they will not load".into());
    }
    if !kernel_headers {
        warnings.push(format!(
            "kernel headers for {} are not installed; DKMS/akmods builds will fail",
            sys.kernel
        ));
    }
    if !dkms && !akmods && sys.family != Family::Nix {
        warnings.push("neither DKMS nor akmods is installed; driver modules will not be rebuilt on kernel updates".into());
    }
    if nouveau_loaded && nvidia_gpu {
        warnings.push("the nouveau driver is loaded; it must be blacklisted and the initramfs regenerated before the NVIDIA driver can load".into());
    }
    if sys.immutable_os {
        warnings.push("image-based OS detected (ostree): use rpm-ostree / the distribution's driver tooling instead".into());
    }
    GpuPreflight {
        nvidia_gpu,
        amd_gpu,
        secure_boot,
        kernel_headers,
        dkms,
        akmods,
        nouveau_loaded,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release() {
        let m = parse_os_release(
            "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=40\n# c\nID_LIKE='rhel centos'\n",
        );
        assert_eq!(m["ID"], "fedora");
        assert_eq!(m["NAME"], "Fedora Linux");
        assert_eq!(m["ID_LIKE"], "rhel centos");
        assert_eq!(family_of("rocky", &[]), Family::Fedora);
        assert_eq!(
            family_of("weird", &["ubuntu".into(), "debian".into()]),
            Family::Debian
        );
        assert_eq!(family_of("manjaro", &[]), Family::Arch);
        assert_eq!(family_of("opensuse-tumbleweed", &[]), Family::Suse);
        assert_eq!(family_of("nixos", &[]), Family::Nix);
    }

    #[test]
    fn glibc_version() {
        assert_eq!(parse_glibc_version("glibc 2.36\n").as_deref(), Some("2.36"));
        assert_eq!(parse_glibc_version("undefined\n"), None);
        assert_eq!(parse_glibc_version(""), None);
    }

    #[test]
    fn detect_with_fake_root() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("etc")).unwrap();
        std::fs::write(
            tmp.path().join("etc/os-release"),
            "ID=almalinux\nID_LIKE=\"rhel centos fedora\"\nPRETTY_NAME=\"AlmaLinux 9\"\n",
        )
        .unwrap();
        let s = SystemInfo::detect_with_root(tmp.path());
        assert_eq!(s.family, Family::Fedora);
        assert_eq!(s.name, "AlmaLinux 9");
    }
}
