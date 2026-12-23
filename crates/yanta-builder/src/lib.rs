//! Yanta Forge: package scaffolding and builds.
//!
//! * `init` scaffolds a project (`yanta.toml`, `src/`, `scripts/`)
//! * `build` verifies declared source checksums, runs `[build].commands` in the
//!   sandbox (network off by default) with `$DESTDIR` as staging root, copies
//!   `[build].files`, generates an SPDX SBOM and build provenance, and writes a
//!   deterministic, signed `.yanpkg`
//! * build caching: identical inputs reuse the previous artifact

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use yanta_format::{
    sha256_file, FileKind, FileRecord, HookKind, Manifest, PackageWriter, WrittenPackage,
};
use yanta_security::KeyPair;

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Format(#[from] yanta_format::FormatError),
    #[error("{0}")]
    Invalid(String),
    #[error("source checksum mismatch for {path}: expected {expected}, got {actual}")]
    SourceChecksum {
        path: String,
        expected: String,
        actual: String,
    },
    #[error(transparent)]
    Sandbox(#[from] yanta_sandbox::SandboxError),
}

pub type Result<T> = std::result::Result<T, BuildError>;

/// Environment variables passed into build sandboxes when set.
pub const TOOLCHAIN_ENV: &[&str] = &[
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "CARGO_HOME",
    "GOROOT",
    "GOPROXY",
    "GOFLAGS",
    "JAVA_HOME",
    "CC",
    "CXX",
    "AR",
    "CFLAGS",
    "CXXFLAGS",
    "LDFLAGS",
    "PKG_CONFIG_PATH",
    "LANG",
    "LC_ALL",
    "TZ",
];

const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".yanta-build",
    "dist",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
];

pub fn init(dir: &Path, name: &str) -> Result<Vec<PathBuf>> {
    yanta_format::manifest::validate_name(name)?;
    if dir.join("yanta.toml").exists() {
        return Err(BuildError::Invalid(format!(
            "{} already contains yanta.toml",
            dir.display()
        )));
    }
    fs::create_dir_all(dir.join("src"))?;
    fs::create_dir_all(dir.join("scripts"))?;
    let manifest = format!(
        r#"[package]
name = "{name}"
version = "0.1.0"
description = "A Yanta package"
license = "Apache-2.0"
architecture = "any"
maintainers = []

[compatibility]
os = "linux"
libc = "any"

[dependencies]
# openssl = ">=3.0"

[install]
# Top-level payload directories exposed through the Yanta profile.
exports = ["bin", "share"]

[security]
signature_required = true

[scripts]
network = false
timeout_secs = 120

[build]
# Commands run in the sandbox from the project root. $DESTDIR is the staging root.
commands = [
    "install -Dm755 src/{name} \"$DESTDIR/bin/{name}\"",
]
# Or map files directly: "src/{name}" = "bin/{name}"
files = {{}}
network = false
"#
    );
    let script = format!("#!/bin/sh\necho \"Hello from {name}!\"\n");
    let mut created = Vec::new();
    for (rel, body, mode) in [
        ("yanta.toml", manifest.as_str(), 0o644),
        (&format!("src/{name}") as &str, script.as_str(), 0o755),
        (".gitignore", "/dist/\n/.yanta-build/\n", 0o644),
    ] {
        let p = dir.join(rel);
        fs::write(&p, body)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(mode))?;
        created.push(p);
    }
    Ok(created)
}

#[derive(Debug, Clone, Default)]
pub struct BuildOptions {
    pub release: bool,
    pub target: Option<String>,
    pub out_dir: Option<PathBuf>,
    pub force: bool,
    pub require_sandbox: bool,
    pub allow_network: bool,
    pub stream_output: bool,
    pub compression_level: Option<i32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildReport {
    pub package: WrittenPackage,
    pub name: String,
    pub version: String,
    pub arch: String,
    pub cached: bool,
    pub input_hash: String,
    pub isolation: Option<yanta_sandbox::Isolation>,
    pub sbom: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CacheFile {
    input_hash: String,
    output: PathBuf,
    sha256: String,
}

fn walk_inputs(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for e in walkdir::WalkDir::new(dir)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0 || !IGNORED_DIRS.contains(&e.file_name().to_string_lossy().as_ref())
        })
    {
        let e = e.map_err(|e| BuildError::Invalid(e.to_string()))?;
        if e.file_type().is_file() || e.file_type().is_symlink() {
            out.push(e.path().to_path_buf());
        }
    }
    Ok(out)
}

/// Hash of everything that influences the build.
pub fn input_hash(dir: &Path, opts: &BuildOptions) -> Result<String> {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(
        format!(
            "yan-build-v1 release={} target={:?}\n",
            opts.release, opts.target
        )
        .as_bytes(),
    );
    for p in walk_inputs(dir)? {
        let rel = p.strip_prefix(dir).unwrap_or(&p);
        let meta = fs::symlink_metadata(&p)?;
        let content = if meta.file_type().is_symlink() {
            fs::read_link(&p)?.to_string_lossy().into_owned()
        } else {
            sha256_file(&p)?.0
        };
        h.update(
            format!(
                "{}\t{:o}\t{}\n",
                rel.display(),
                meta.permissions().mode() & 0o111,
                content
            )
            .as_bytes(),
        );
    }
    Ok(hex::encode(h.finalize()))
}

fn source_date_epoch(dir: &Path) -> u64 {
    if let Some(v) = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return v;
    }
    std::process::Command::new("git")
        .args(["log", "-1", "--format=%ct"])
        .current_dir(dir)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0)
}

fn git_commit(dir: &Path) -> Option<String> {
    std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(dir)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn copy_into(src: &Path, dest: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.is_dir() {
        for e in walkdir::WalkDir::new(src)
            .follow_links(false)
            .sort_by_file_name()
        {
            let e = e.map_err(|e| BuildError::Invalid(e.to_string()))?;
            let rel = e.path().strip_prefix(src).unwrap();
            let d = dest.join(rel);
            if e.file_type().is_dir() {
                fs::create_dir_all(&d)?;
            } else if e.file_type().is_symlink() {
                if let Some(p) = d.parent() {
                    fs::create_dir_all(p)?;
                }
                std::os::unix::fs::symlink(fs::read_link(e.path())?, &d)?;
            } else {
                if let Some(p) = d.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::copy(e.path(), &d)?;
            }
        }
    } else {
        if let Some(p) = dest.parent() {
            fs::create_dir_all(p)?;
        }
        fs::copy(src, dest)?;
    }
    Ok(())
}

fn safe_rel(p: &str) -> Result<PathBuf> {
    let path = yanta_format::archive::sanitize_path(Path::new(p), &Default::default())?;
    if path.as_os_str().is_empty() {
        return Err(BuildError::Invalid(format!("invalid path {p:?}")));
    }
    Ok(path)
}

/// Build the package in `dir`.
pub fn build(dir: &Path, opts: &BuildOptions, key: Option<&KeyPair>) -> Result<BuildReport> {
    let dir = dir.canonicalize()?;
    let text = fs::read_to_string(dir.join("yanta.toml"))
        .map_err(|e| BuildError::Invalid(format!("cannot read yanta.toml: {e}")))?;
    let mut manifest = Manifest::from_toml(&text)?;
    if let Some(t) = &opts.target {
        manifest.package.architecture = yanta_format::manifest::normalise_arch(t);
        manifest.validate()?;
    }
    let build_cfg = manifest.build.clone().unwrap_or_default();
    let out_dir = opts.out_dir.clone().unwrap_or_else(|| dir.join("dist"));
    let out = out_dir.join(format!(
        "{}-{}-{}.yanpkg",
        manifest.package.name,
        manifest.package.version.as_str().replace(':', "_"),
        manifest.package.architecture
    ));
    let work = dir.join(".yanta-build");
    fs::create_dir_all(&work)?;
    let hash = input_hash(&dir, opts)?;
    let cache_path = work.join("cache.json");
    if !opts.force {
        if let Some(c) = fs::read(&cache_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<CacheFile>(&b).ok())
        {
            if c.input_hash == hash
                && c.output == out
                && out.exists()
                && sha256_file(&out)?.0 == c.sha256
            {
                let pkg = yanta_format::PackageFile::open(&out)?;
                let signed = pkg.signature()?.map(|s| s.key_id);
                let key_ok = match (key, &signed) {
                    (Some(k), Some(s)) => &k.key_id() == s,
                    (None, None) => true,
                    _ => false,
                };
                if key_ok {
                    let size = fs::metadata(&out)?.len();
                    return Ok(BuildReport {
                        name: manifest.package.name.clone(),
                        version: manifest.package.version.to_string(),
                        arch: manifest.package.architecture.clone(),
                        package: WrittenPackage {
                            path: out.clone(),
                            sha256: c.sha256,
                            size,
                            installed_size: pkg.manifest.package.installed_size.unwrap_or(0),
                            files: 0,
                            signed_by: signed,
                        },
                        cached: true,
                        input_hash: hash,
                        isolation: None,
                        sbom: true,
                    });
                }
            }
        }
    }

    // verify declared sources
    for s in &build_cfg.sources {
        let p = dir.join(safe_rel(&s.path)?);
        let (actual, _) =
            sha256_file(&p).map_err(|e| BuildError::Invalid(format!("source {}: {e}", s.path)))?;
        if !actual.eq_ignore_ascii_case(&s.sha256) {
            return Err(BuildError::SourceChecksum {
                path: s.path.clone(),
                expected: s.sha256.clone(),
                actual,
            });
        }
    }

    let stage = work.join("stage");
    if stage.exists() {
        fs::remove_dir_all(&stage)?;
    }
    fs::create_dir_all(&stage)?;
    let epoch = source_date_epoch(&dir);
    let started = yanta_security::now();
    let mut isolation = None;
    let workdir = match &build_cfg.workdir {
        Some(w) => dir.join(safe_rel(w)?),
        None => dir.clone(),
    };
    for (i, cmd) in build_cfg.commands.iter().enumerate() {
        let mut env: Vec<(String, String)> = vec![
            ("DESTDIR".into(), stage.display().to_string()),
            (
                "YANTA_TARGET_ARCH".into(),
                manifest.package.architecture.clone(),
            ),
            (
                "YANTA_PROFILE".into(),
                if opts.release { "release" } else { "debug" }.into(),
            ),
            ("YANTA_PACKAGE".into(), manifest.package.name.clone()),
            ("YANTA_VERSION".into(), manifest.package.version.to_string()),
            ("SOURCE_DATE_EPOCH".into(), epoch.to_string()),
        ];
        if let Ok(path) = std::env::var("PATH") {
            env.push(("PATH".into(), path));
        }
        if let Ok(home) = std::env::var("HOME") {
            env.push(("HOME".into(), home));
        }
        // Toolchain locations are passed through (the sandbox clears the environment).
        for var in TOOLCHAIN_ENV {
            if let Ok(v) = std::env::var(var) {
                env.push((var.to_string(), v));
            }
        }
        env.extend(build_cfg.env.iter().map(|(k, v)| (k.clone(), v.clone())));
        let spec = yanta_sandbox::Spec {
            what: format!("build step {} ({cmd})", i + 1),
            argv: vec!["/bin/sh".into(), "-euc".into(), cmd.clone()],
            workdir: workdir.clone(),
            writable: vec![dir.clone()],
            readonly: vec![],
            env,
            network: build_cfg.network && opts.allow_network,
            timeout: Duration::from_secs(6 * 3600),
            limits: yanta_sandbox::Limits {
                cpu_secs: 6 * 3600,
                memory_bytes: 64 << 30,
                file_size_bytes: 64 << 30,
                open_files: 65536,
                processes: None,
            },
            stream: opts.stream_output,
        };
        let o = yanta_sandbox::run(&spec, opts.require_sandbox)?;
        isolation = Some(o.isolation);
    }
    for (src, dest) in &build_cfg.files {
        let s = dir.join(safe_rel(src)?);
        let d = stage.join(safe_rel(dest)?);
        if !s.exists() {
            return Err(BuildError::Invalid(format!(
                "[build.files] source {src} does not exist"
            )));
        }
        copy_into(&s, &d)?;
    }
    let records = yanta_format::archive::scan_payload_dir(&stage)?;
    if records.is_empty() {
        return Err(BuildError::Invalid(
            "the build produced no files (check [build] commands / files)".into(),
        ));
    }

    let mut writer = PackageWriter::new(manifest.clone(), &stage);
    writer.source_date_epoch = epoch;
    if let Some(l) = opts.compression_level {
        writer.compression_level = l.clamp(1, 22);
    }
    for kind in HookKind::ALL {
        let p = dir.join(kind.member_name());
        if p.is_file() {
            writer.scripts.insert(kind, fs::read(&p)?);
        }
    }
    for lic in ["LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"] {
        if let Ok(b) = fs::read(dir.join(lic)) {
            writer.license = Some(b);
            break;
        }
    }
    writer.sbom = Some(serde_json::to_vec_pretty(&spdx(&manifest, &records, epoch)).expect("sbom"));
    let provenance = serde_json::json!({
        "_type": "https://yanta.dev/provenance/v1",
        "builder": {"id": format!("yan/{}", env!("CARGO_PKG_VERSION"))},
        "subject": {"name": manifest.package.name, "version": manifest.package.version.to_string(), "arch": manifest.package.architecture},
        "invocation": {"commands": build_cfg.commands, "files": build_cfg.files, "release": opts.release, "target": opts.target, "network": build_cfg.network && opts.allow_network},
        "materials": build_cfg.sources.iter().map(|s| serde_json::json!({"path": s.path, "sha256": s.sha256})).collect::<Vec<_>>(),
        "source": {"input_sha256": hash, "git_commit": git_commit(&dir)},
        "environment": {"isolation": isolation, "host_arch": std::env::consts::ARCH},
        "metadata": {"source_date_epoch": epoch, "reproducible_archive": true, "build_started": if epoch > 0 { epoch as i64 } else { 0 }},
    });
    let _ = started;
    writer.provenance = Some(serde_json::to_vec_pretty(&provenance).expect("provenance"));
    let signer_fn;
    let signer: Option<yanta_format::archive::Signer<'_>> = match key {
        Some(k) => {
            signer_fn =
                move |msg: &[u8]| -> std::result::Result<yanta_format::SignatureBlock, String> {
                    let mut b = k.sign_package_message(msg);
                    b.signed_at = epoch as i64;
                    Ok(b)
                };
            Some(&signer_fn)
        }
        None => None,
    };
    let written = writer.write(&out, signer)?;
    fs::write(
        &cache_path,
        serde_json::to_vec_pretty(&CacheFile {
            input_hash: hash.clone(),
            output: out.clone(),
            sha256: written.sha256.clone(),
        })
        .expect("cache"),
    )?;
    Ok(BuildReport {
        name: manifest.package.name.clone(),
        version: manifest.package.version.to_string(),
        arch: manifest.package.architecture.clone(),
        package: written,
        cached: false,
        input_hash: hash,
        isolation,
        sbom: true,
    })
}

/// SPDX 2.3 JSON document for a package.
pub fn spdx(m: &Manifest, files: &[FileRecord], created_epoch: u64) -> serde_json::Value {
    let created = chrono::DateTime::from_timestamp(created_epoch as i64, 0)
        .unwrap_or_default()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let pkg_id = format!("SPDXRef-Package-{}", spdx_id(&m.package.name));
    let mut file_entries = Vec::new();
    let mut rels = vec![
        serde_json::json!({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": pkg_id}),
    ];
    for (i, f) in files
        .iter()
        .filter(|f| f.kind == FileKind::File)
        .enumerate()
    {
        let id = format!("SPDXRef-File-{i}");
        file_entries.push(serde_json::json!({
            "SPDXID": id,
            "fileName": format!("./{}", f.path),
            "checksums": [{"algorithm": "SHA256", "checksumValue": f.sha256}],
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }));
        rels.push(serde_json::json!({"spdxElementId": pkg_id, "relationshipType": "CONTAINS", "relatedSpdxElement": id}));
    }
    let mut packages = vec![serde_json::json!({
        "SPDXID": pkg_id,
        "name": m.package.name,
        "versionInfo": m.package.version.to_string(),
        "downloadLocation": m.package.homepage.clone().unwrap_or_else(|| "NOASSERTION".into()),
        "licenseConcluded": m.package.license.clone().unwrap_or_else(|| "NOASSERTION".into()),
        "licenseDeclared": m.package.license.clone().unwrap_or_else(|| "NOASSERTION".into()),
        "copyrightText": "NOASSERTION",
        "supplier": m.package.maintainers.first().map(|s| format!("Person: {s}")).unwrap_or_else(|| "NOASSERTION".into()),
        "filesAnalyzed": true,
        "packageVerificationCode": {"packageVerificationCodeValue": verification_code(files)},
        "primaryPackagePurpose": "APPLICATION",
    })];
    for (name, dep) in &m.dependencies {
        let id = format!("SPDXRef-Dep-{}", spdx_id(name));
        packages.push(serde_json::json!({
            "SPDXID": id, "name": name, "versionInfo": dep.constraint().to_string(),
            "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
            "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
        }));
        rels.push(serde_json::json!({"spdxElementId": pkg_id, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": id}));
    }
    serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("{}-{}", m.package.name, m.package.version),
        "documentNamespace": format!("https://yanta.dev/spdx/{}/{}", m.package.name, m.package.version),
        "creationInfo": {"created": created, "creators": [format!("Tool: yan-{}", env!("CARGO_PKG_VERSION"))]},
        "packages": packages,
        "files": file_entries,
        "relationships": rels,
    })
}

/// CycloneDX 1.5 JSON for a set of installed packages.
pub fn cyclonedx(components: &[(String, String, Option<String>)]) -> serde_json::Value {
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"tools": [{"vendor": "Yanta", "name": "yan", "version": env!("CARGO_PKG_VERSION")}]},
        "components": components.iter().map(|(n, v, l)| {
            let mut c = serde_json::json!({"type": "application", "name": n, "version": v, "purl": format!("pkg:generic/{n}@{v}?type=yanpkg"), "bom-ref": format!("{n}@{v}")});
            if let Some(l) = l { c["licenses"] = serde_json::json!([{"expression": l}]); }
            c
        }).collect::<Vec<_>>(),
    })
}

fn spdx_id(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// SPDX package verification code: SHA1 over sorted file SHA1s. We use the
/// SHA-256 values as a stable stand-in and record it as such.
fn verification_code(files: &[FileRecord]) -> String {
    let mut hashes: Vec<&str> = files.iter().filter_map(|f| f.sha256.as_deref()).collect();
    hashes.sort();
    yanta_format::sha256_hex(hashes.concat().as_bytes())[..40].to_string()
}

pub fn parse_manifest_file(path: &Path) -> Result<Manifest> {
    Ok(Manifest::from_toml(&fs::read_to_string(path)?)?)
}

pub fn deps_summary(m: &Manifest) -> BTreeMap<String, String> {
    m.dependencies
        .iter()
        .map(|(k, v)| (k.clone(), v.constraint().to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_build_cache_and_verify() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("hello");
        init(&dir, "hello").unwrap();
        assert!(init(&dir, "hello").is_err());
        let key = KeyPair::generate("dev").unwrap();
        let opts = BuildOptions::default();
        let r = build(&dir, &opts, Some(&key)).unwrap();
        assert!(!r.cached);
        assert_eq!(r.package.signed_by.as_deref(), Some(key.key_id().as_str()));
        let pkg = yanta_format::PackageFile::open(&r.package.path).unwrap();
        pkg.verify_checksums().unwrap();
        let sbom: serde_json::Value =
            serde_json::from_slice(pkg.member_bytes(yanta_format::SBOM).unwrap()).unwrap();
        assert_eq!(sbom["spdxVersion"], "SPDX-2.3");
        assert!(pkg.member_bytes(yanta_format::PROVENANCE).is_some());
        let mut trust = yanta_security::TrustStore::default();
        trust.add(key.public_key(vec![]));
        assert!(yanta_security::verify_package(&pkg, &trust)
            .unwrap()
            .trusted());

        // cache hit
        let r2 = build(&dir, &opts, Some(&key)).unwrap();
        assert!(r2.cached);
        assert_eq!(r2.package.sha256, r.package.sha256);
        // reproducible: forced rebuild yields identical bytes
        let r3 = build(
            &dir,
            &BuildOptions {
                force: true,
                ..Default::default()
            },
            Some(&key),
        )
        .unwrap();
        assert_eq!(r3.package.sha256, r.package.sha256);
        // change input => rebuild
        fs::write(dir.join("src/hello"), "#!/bin/sh\necho changed\n").unwrap();
        let r4 = build(&dir, &opts, Some(&key)).unwrap();
        assert!(!r4.cached);
        // target override
        let r5 = build(
            &dir,
            &BuildOptions {
                target: Some("arm64".into()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(r5.arch, "aarch64");
    }

    #[test]
    fn source_checksums_enforced() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("p");
        init(&dir, "p").unwrap();
        fs::write(dir.join("src/data.tar"), "data").unwrap();
        let mut t = fs::read_to_string(dir.join("yanta.toml")).unwrap();
        t.push_str("\n[[build.sources]]\npath = \"src/data.tar\"\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n");
        fs::write(dir.join("yanta.toml"), t).unwrap();
        assert!(matches!(
            build(&dir, &BuildOptions::default(), None),
            Err(BuildError::SourceChecksum { .. })
        ));
    }
}
