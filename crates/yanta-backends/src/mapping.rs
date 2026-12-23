//! Cross-distribution package name mapping.
//!
//! Lookup order: user mapping (exact distro id, then family, then default),
//! then the built-in table, then the name unchanged.

use crate::system::{Family, SystemInfo};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MappedName {
    pub requested: String,
    pub native: String,
    pub note: Option<String>,
    pub source: &'static str,
}

/// (logical name, [(family/id, native name)], note)
type Row = (
    &'static str,
    &'static [(&'static str, &'static str)],
    Option<&'static str>,
);

const BUILTIN: &[Row] = &[
    (
        "docker",
        &[("debian", "docker.io"), ("fedora", "moby-engine"), ("arch", "docker"), ("suse", "docker"), ("alpine", "docker"), ("gentoo", "app-containers/docker"), ("nix", "docker")],
        Some("distribution build of the Docker engine; Docker CE requires Docker's own repository"),
    ),
    ("podman", &[("gentoo", "app-containers/podman")], None),
    (
        "kubectl",
        &[("fedora", "kubernetes-client"), ("gentoo", "sys-cluster/kubectl")],
        Some("on Debian/Ubuntu kubectl comes from the Kubernetes apt repository (pkgs.k8s.io)"),
    ),
    ("opentofu", &[], Some("packaged by Fedora, Arch, Alpine and Nix; others use the OpenTofu repository")),
    (
        "terraform",
        &[],
        Some("Terraform is BUSL-licensed and distributed through HashiCorp's repository; consider opentofu"),
    ),
    ("python", &[("debian", "python3"), ("fedora", "python3"), ("suse", "python3"), ("alpine", "python3"), ("gentoo", "dev-lang/python"), ("nix", "python3")], None),
    ("pip", &[("debian", "python3-pip"), ("fedora", "python3-pip"), ("arch", "python-pip"), ("suse", "python3-pip"), ("alpine", "py3-pip"), ("nix", "python3Packages.pip")], None),
    ("nodejs", &[("gentoo", "net-libs/nodejs")], None),
    ("npm", &[("gentoo", "net-libs/nodejs")], None),
    ("rust", &[("debian", "rustc"), ("nix", "rustc"), ("gentoo", "dev-lang/rust")], Some("rustup is recommended for toolchain management")),
    ("go", &[("debian", "golang-go"), ("fedora", "golang"), ("suse", "go"), ("gentoo", "dev-lang/go")], None),
    (
        "java",
        &[("debian", "default-jdk"), ("fedora", "java-21-openjdk-devel"), ("arch", "jdk-openjdk"), ("suse", "java-21-openjdk-devel"), ("alpine", "openjdk21"), ("gentoo", "virtual/jdk"), ("nix", "jdk")],
        None,
    ),
    ("gcc", &[("gentoo", "sys-devel/gcc")], None),
    ("clang", &[("gentoo", "llvm-core/clang"), ("arch", "clang")], None),
    ("git", &[("gentoo", "dev-vcs/git")], None),
    ("ansible", &[("gentoo", "app-admin/ansible")], None),
    ("jenkins", &[], Some("Jenkins is distributed through the Jenkins project repository (pkg.jenkins.io)")),
    ("postgresql", &[("fedora", "postgresql-server"), ("gentoo", "dev-db/postgresql")], None),
    ("redis", &[("debian", "redis-server"), ("gentoo", "dev-db/redis")], Some("some distributions ship Valkey as the Redis replacement")),
    ("mongodb", &[], Some("MongoDB (SSPL) is not in distribution repositories; use MongoDB's official repository")),
    ("nginx", &[("gentoo", "www-servers/nginx")], None),
    ("vscode", &[("arch", "code"), ("nix", "vscode")], Some("Visual Studio Code is distributed through Microsoft's repository; Arch 'code' is the OSS build")),
    (
        "cuda",
        &[("debian", "nvidia-cuda-toolkit"), ("fedora", "cuda-toolkit"), ("arch", "cuda"), ("nix", "cudatoolkit")],
        Some("CUDA on Fedora/RHEL comes from NVIDIA's repository; license terms apply"),
    ),
    (
        "nvidia-driver",
        &[("debian", "nvidia-driver"), ("ubuntu", "nvidia-driver-550"), ("fedora", "akmod-nvidia"), ("arch", "nvidia-dkms"), ("suse", "nvidia-video-G06"), ("gentoo", "x11-drivers/nvidia-drivers")],
        Some("GPU drivers depend on kernel version, Secure Boot and DKMS/akmods; Fedora needs RPM Fusion, Debian needs non-free; on Ubuntu prefer `ubuntu-drivers install` or adjust the driver branch"),
    ),
    ("rocm", &[("arch", "rocm-hip-sdk"), ("fedora", "rocm-hip-devel")], Some("ROCm availability depends on GPU model and AMD's repository")),
];

pub fn map_name(
    name: &str,
    sys: &SystemInfo,
    user: &BTreeMap<String, BTreeMap<String, String>>,
) -> MappedName {
    let fam = sys.family.key();
    if let Some(m) = user.get(name) {
        if let Some(n) = m
            .get(&sys.os_id)
            .or_else(|| m.get(fam))
            .or_else(|| m.get("default"))
        {
            return MappedName {
                requested: name.into(),
                native: n.clone(),
                note: None,
                source: "config",
            };
        }
    }
    if let Some((_, table, note)) = BUILTIN.iter().find(|(k, _, _)| *k == name) {
        let found = table
            .iter()
            .find(|(k, _)| *k == sys.os_id)
            .or_else(|| table.iter().find(|(k, _)| *k == fam));
        let native = found
            .map(|(_, v)| v.to_string())
            .unwrap_or_else(|| name.to_string());
        return MappedName {
            requested: name.into(),
            native,
            note: note.map(|s| s.to_string()),
            source: "builtin",
        };
    }
    let _ = Family::Unknown;
    MappedName {
        requested: name.into(),
        native: name.into(),
        note: None,
        source: "identity",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys(id: &str, fam: Family) -> SystemInfo {
        SystemInfo {
            os_id: id.into(),
            os_like: vec![],
            name: id.into(),
            version_id: String::new(),
            family: fam,
            arch: "x86_64".into(),
            libc: "glibc".into(),
            libc_version: None,
            kernel: String::new(),
            package_managers: vec![],
            is_root: false,
            immutable_os: false,
        }
    }

    #[test]
    fn mapping() {
        let none = BTreeMap::new();
        assert_eq!(
            map_name("docker", &sys("fedora", Family::Fedora), &none).native,
            "moby-engine"
        );
        assert_eq!(
            map_name("docker", &sys("ubuntu", Family::Debian), &none).native,
            "docker.io"
        );
        assert_eq!(
            map_name("nvidia-driver", &sys("ubuntu", Family::Debian), &none).native,
            "nvidia-driver-550"
        );
        assert_eq!(
            map_name("python", &sys("arch", Family::Arch), &none).native,
            "python"
        );
        assert_eq!(
            map_name("htop", &sys("arch", Family::Arch), &none).native,
            "htop"
        );
        let mut user = BTreeMap::new();
        user.insert(
            "docker".to_string(),
            [("fedora".to_string(), "docker-ce".to_string())]
                .into_iter()
                .collect(),
        );
        let m = map_name("docker", &sys("rocky", Family::Fedora), &user);
        assert_eq!(m.native, "docker-ce");
        assert_eq!(m.source, "config");
    }
}
