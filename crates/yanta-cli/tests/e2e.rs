//! End-to-end tests driving the real `yan` binary in throwaway roots.
//! Nothing here touches the host package database: every test uses
//! `YANTA_ROOT` and a private `HOME`, and native backends are disabled for
//! custom roots.

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Env {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    home: PathBuf,
    root: PathBuf,
    repo: PathBuf,
}

fn yan_bin() -> &'static str {
    env!("CARGO_BIN_EXE_yan")
}

impl Env {
    fn new() -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().to_path_buf();
        let home = base.join("home");
        let root = base.join("root");
        let repo = base.join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&repo).unwrap();
        let e = Env {
            _tmp: tmp,
            base,
            home,
            root,
            repo,
        };
        e.ok(&["key", "generate", "repo"]);
        e.ok(&["key", "generate", "dev"]);
        e
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(yan_bin());
        c.args(args)
            .env("HOME", &self.home)
            .env("YANTA_ROOT", &self.root)
            .env("NO_COLOR", "1")
            .env("CI", "1")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .current_dir(&self.base);
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(
            o.status.success(),
            "yan {:?} failed ({:?}):\nstdout: {}\nstderr: {}",
            args,
            o.status.code(),
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    fn ok_all(&self, args: &[&str]) -> String {
        let o = self.run(args);
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(o.status.success(), "yan {:?} failed: {all}", args);
        all
    }

    fn fail(&self, args: &[&str]) -> (i32, String) {
        let o = self.run(args);
        assert!(
            !o.status.success(),
            "yan {:?} unexpectedly succeeded:\n{}",
            args,
            String::from_utf8_lossy(&o.stdout)
        );
        (
            o.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        )
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut a = vec!["--json"];
        a.extend_from_slice(args);
        let out = self.ok(&a);
        let v: Value = serde_json::from_str(&out)
            .unwrap_or_else(|e| panic!("bad json from {args:?}: {e}\n{out}"));
        assert_eq!(v["ok"], true);
        v["data"].clone()
    }

    fn key(&self, name: &str) -> PathBuf {
        self.home.join(format!(".config/yanta/keys/{name}"))
    }

    fn profile(&self) -> PathBuf {
        self.root.join("var/lib/yanta/profile")
    }

    /// Build a package that installs `bin/<name>` printing `<name> <version>`.
    fn build(
        &self,
        name: &str,
        version: &str,
        extra: &str,
        script: Option<(&str, &str)>,
        sign: bool,
    ) -> PathBuf {
        let dir = self.base.join(format!("src-{name}-{version}"));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("scripts")).unwrap();
        let bin = dir.join("src").join(name);
        fs::write(&bin, format!("#!/bin/sh\necho {name} {version}\n")).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            dir.join("yanta.toml"),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"{version}\"\ndescription = \"test package {name}\"\nlicense = \"MIT\"\n{extra}\n[build]\nfiles = {{ \"src/{name}\" = \"bin/{name}\" }}\n"
            ),
        )
        .unwrap();
        if let Some((kind, body)) = script {
            fs::write(dir.join(format!("scripts/{kind}.sh")), body).unwrap();
        }
        let d = dir.display().to_string();
        let mut args = vec!["build", &d];
        if sign {
            args.extend(["--key", "dev"]);
        } else {
            args.push("--no-sign");
        }
        self.ok(&args);
        let dist = dir.join("dist");
        fs::read_dir(&dist).unwrap().next().unwrap().unwrap().path()
    }

    fn publish_to(&self, repo: &Path, name: &str, pkg: &Path) {
        fs::copy(pkg, repo.join(pkg.file_name().unwrap())).unwrap();
        let r = repo.display().to_string();
        self.ok(&["repo", "index", &r, "--name", name, "--key", "repo"]);
    }

    fn publish(&self, pkg: &Path) {
        self.publish_to(&self.repo.clone(), "main", pkg);
    }

    fn setup_repo(&self) {
        let r = self.repo.display().to_string();
        self.ok(&["repo", "index", &r, "--name", "main", "--key", "repo"]);
        let pubkey = self.key("dev.pub").display().to_string();
        self.ok(&[
            "repo",
            "delegate",
            &r,
            "--key",
            "repo",
            "--publisher",
            &pubkey,
            "--scope",
            "*",
        ]);
        let rk = self.key("repo.pub").display().to_string();
        self.ok(&["repo", "add", "main", &r, "--key", &rk]);
    }

    fn installed(&self) -> Vec<(String, String)> {
        let v = self.json(&["list"]);
        v.as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["name"].as_str().unwrap().to_string(),
                    e["version"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    fn run_bin(&self, name: &str) -> String {
        let o = Command::new(self.profile().join("bin").join(name))
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }
}

#[test]
fn full_lifecycle_install_upgrade_rollback_remove() {
    let e = Env::new();
    let lib = e.build("libgreet", "1.0.0", "", None, true);
    let app = e.build(
        "app",
        "1.0.0",
        "[dependencies]\nlibgreet = \">=1.0\"\n",
        None,
        true,
    );
    e.publish(&lib);
    e.publish(&app);
    e.setup_repo();

    let hits = e.json(&["search", "app", "--backend", "yanta"]);
    assert_eq!(hits[0]["name"], "app");

    let out = e.ok(&["install", "app", "-y"]);
    assert!(out.contains("Package signatures verified (2/2)"), "{out}");
    assert!(out.contains("Transaction #0001 committed"), "{out}");
    assert_eq!(e.run_bin("app"), "app 1.0.0");
    assert_eq!(
        e.installed(),
        vec![
            ("app".into(), "1.0.0".into()),
            ("libgreet".into(), "1.0.0".into())
        ]
    );

    let info = e.json(&["info", "libgreet"]);
    assert_eq!(info["info"]["required_by"][0], "app");
    let why = e.json(&["why", "libgreet"]);
    assert_eq!(why[0], serde_json::json!(["app", "libgreet"]));

    // upgrade
    e.publish(&e.build("libgreet", "1.1.0", "", None, true));
    e.publish(&e.build(
        "app",
        "2.0.0",
        "[dependencies]\nlibgreet = \">=1.1\"\n",
        None,
        true,
    ));
    e.ok(&["update"]);
    let outdated = e.json(&["list", "--outdated"]);
    assert_eq!(outdated.as_array().unwrap().len(), 2);
    e.ok(&["upgrade", "-y"]);
    assert_eq!(e.run_bin("app"), "app 2.0.0");

    // rollback to the previous generation
    e.ok(&["rollback", "-y"]);
    assert_eq!(e.run_bin("app"), "app 1.0.0");
    assert_eq!(e.installed()[1], ("libgreet".into(), "1.0.0".into()));
    let gens = e.json(&["rollback", "--list"]);
    assert_eq!(gens["current"], 1);

    // remove: dependency stays as orphan, autoremove removes it
    e.ok(&["remove", "app", "-y"]);
    assert!(!e.profile().join("bin/app").exists());
    let orphans = e.json(&["list", "--orphans"]);
    assert_eq!(orphans[0]["name"], "libgreet");
    e.ok(&["autoremove", "-y"]);
    assert!(e.installed().is_empty());

    let hist = e.json(&["history"]);
    assert!(hist.as_array().unwrap().len() >= 5);
    assert!(hist
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["status"] == "committed"));

    // undo a specific transaction: the first install
    e.ok(&["rollback", "1", "-y"]);
    assert!(e.installed().is_empty());

    let clean = e.json(&["clean"]);
    assert!(clean["store"].is_object());
    let audit = e.json(&["audit"]);
    assert!(audit["audit_log_records"].as_u64().unwrap() >= 5);
}

#[test]
fn reverse_dependencies_block_removal() {
    let e = Env::new();
    e.publish(&e.build("base", "1.0", "", None, true));
    e.publish(&e.build("tool", "1.0", "[dependencies]\nbase = \"*\"\n", None, true));
    e.setup_repo();
    e.ok(&["install", "tool", "-y"]);
    let (code, msg) = e.fail(&["remove", "base", "-y"]);
    assert_eq!(code, 2);
    assert!(msg.contains("tool requires base"), "{msg}");
    e.ok(&["remove", "base", "--cascade", "-y"]);
    assert!(e.installed().is_empty());
}

#[test]
fn tampered_repository_package_is_rejected() {
    let e = Env::new();
    e.publish(&e.build("victim", "1.0", "", None, true));
    e.setup_repo();
    let pkgdir = e.repo.join("packages");
    let f = fs::read_dir(&pkgdir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = fs::read(&f).unwrap();
    let n = bytes.len();
    bytes[n / 2] ^= 0x55;
    fs::write(&f, bytes).unwrap();
    let (_, msg) = e.fail(&["install", "victim", "-y"]);
    assert!(msg.contains("checksum mismatch"), "{msg}");
    assert!(e.installed().is_empty());
    assert!(!e
        .root
        .join("var/lib/yanta/cache/packages")
        .read_dir()
        .unwrap()
        .any(|x| x
            .unwrap()
            .path()
            .extension()
            .map(|e| e == "yanpkg")
            .unwrap_or(false)));
}

#[test]
fn unsigned_local_packages_need_explicit_consent() {
    let e = Env::new();
    let pkg = e.build("local", "0.1", "", None, false);
    let p = pkg.display().to_string();
    let (code, msg) = e.fail(&["install", &p, "-y"]);
    assert_eq!(code, 4, "{msg}");
    assert!(msg.contains("not signed"), "{msg}");
    e.ok(&["install", &p, "-y", "--allow-untrusted"]);
    assert_eq!(e.run_bin("local"), "local 0.1");
    let o = e.run(&["--json", "verify", &p]);
    assert_eq!(o.status.code(), Some(1), "unsigned files fail verification");
    let ver: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(ver["data"][0]["ok"], false);
    assert_eq!(ver["data"][0]["signature"]["status"], "unsigned");
}

#[test]
fn package_scripts_follow_policy_and_are_sandboxed() {
    let e = Env::new();
    let script = "echo ran > \"$YANTA_DATA_DIR/marker\"\n";
    e.publish(&e.build("hooky", "1.0", "", Some(("post-install", script)), true));
    e.setup_repo();
    let data = e.root.join("var/lib/yanta/data/hooky/marker");
    // non-interactive + prompt policy: skipped and reported
    let out = e.ok_all(&["install", "hooky", "-y"]);
    assert!(out.contains("skipped"), "{out}");
    assert!(!data.exists());
    e.ok(&["remove", "hooky", "-y"]);
    // explicitly allowed
    let out = e.ok(&["install", "hooky", "-y", "--allow-scripts"]);
    assert!(out.contains("post-install script ran"), "{out}");
    assert!(data.exists());
    e.ok(&["purge", "hooky", "-y"]);
    assert!(!data.exists(), "purge removes package data");
    // deny policy cannot be overridden by --allow-scripts
    e.ok(&["config", "set", "security.scripts", "deny"]);
    e.ok(&["install", "hooky", "-y", "--allow-scripts"]);
    assert!(!data.exists());
}

#[test]
fn namespaces_and_priority_prevent_dependency_confusion() {
    let e = Env::new();
    let internal = e.base.join("internal");
    let public = e.base.join("public");
    fs::create_dir_all(&internal).unwrap();
    fs::create_dir_all(&public).unwrap();
    e.publish_to(
        &internal,
        "internal",
        &e.build("acme-auth", "1.0.0", "", None, true),
    );
    e.publish_to(
        &public,
        "public",
        &e.build("acme-auth", "99.0.0", "", None, true),
    );
    for dir in [&internal, &public] {
        let d = dir.display().to_string();
        let pk = e.key("dev.pub").display().to_string();
        e.ok(&[
            "repo",
            "delegate",
            &d,
            "--key",
            "repo",
            "--publisher",
            &pk,
            "--scope",
            "*",
        ]);
    }
    let rk = e.key("repo.pub").display().to_string();
    let (i, p) = (internal.display().to_string(), public.display().to_string());
    e.ok(&[
        "repo",
        "add",
        "internal",
        &i,
        "--key",
        &rk,
        "--priority",
        "10",
        "--namespace",
        "acme-*",
    ]);
    e.ok(&["repo", "add", "public", &p, "--priority", "900"]);
    // the public repo key is the same file in this test; trust it for repo:public
    e.ok(&[
        "key",
        "trust",
        &rk,
        "--scope",
        "repo:public",
        "--scope",
        "package:*",
    ]);
    e.ok(&["update"]);
    let o = e.json(&["--dry-run", "install", "acme-auth"]);
    let items = &o["plan"]["items"];
    assert_eq!(items[0]["repo"], "internal", "{o}");
    assert_eq!(items[0]["to"], "1.0.0");
    // explicit repository selection still cannot bypass the namespace
    let (_, msg) = e.fail(&["install", "public/acme-auth", "-y"]);
    assert!(msg.contains("namespace owned by internal"), "{msg}");
}

#[test]
fn vulnerable_versions_are_blocked_and_security_upgrades_work() {
    let e = Env::new();
    e.publish(&e.build("ssl", "1.0.0", "", None, true));
    fs::create_dir_all(e.repo.join("advisories")).unwrap();
    fs::write(
        e.repo.join("advisories/YSA-1.json"),
        r#"{"id": "YSA-2026-0001", "package": "ssl", "summary": "remote code execution", "severity": "critical", "affected": "<1.0.1", "fixed": "1.0.1"}"#,
    )
    .unwrap();
    e.setup_repo();
    let (code, msg) = e.fail(&["install", "ssl", "-y"]);
    assert_eq!(code, 4);
    assert!(msg.contains("YSA-2026-0001"), "{msg}");
    e.ok(&["install", "ssl", "-y", "--allow-vulnerable"]);
    let o = e.run(&["audit", "--fail-on", "high"]);
    assert_eq!(o.status.code(), Some(6));
    e.publish(&e.build("ssl", "1.0.1", "", None, true));
    e.ok(&["update"]);
    e.ok(&["upgrade", "--security", "-y"]);
    assert_eq!(e.run_bin("ssl"), "ssl 1.0.1");
    assert!(e.json(&["audit"])["findings"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn pins_and_holds_are_respected() {
    let e = Env::new();
    e.publish(&e.build("pinme", "1.0", "", None, true));
    e.publish(&e.build("holdme", "1.0", "", None, true));
    e.setup_repo();
    e.ok(&["install", "pinme", "holdme", "-y"]);
    e.ok(&["pin", "pinme", "<2"]);
    e.ok(&["hold", "holdme"]);
    e.publish(&e.build("pinme", "2.0", "", None, true));
    e.publish(&e.build("pinme", "1.5", "", None, true));
    e.publish(&e.build("holdme", "2.0", "", None, true));
    e.ok(&["update"]);
    e.ok(&["upgrade", "-y"]);
    let inst = e.installed();
    assert!(inst.contains(&("pinme".into(), "1.5".into())), "{inst:?}");
    assert!(inst.contains(&("holdme".into(), "1.0".into())), "{inst:?}");
    e.ok(&["unhold", "holdme"]);
    e.ok(&["upgrade", "-y"]);
    assert!(e.installed().contains(&("holdme".into(), "2.0".into())));
}

#[test]
fn lockfile_and_project_environment() {
    let e = Env::new();
    e.publish(&e.build("dep", "1.2.0", "", None, true));
    e.publish(&e.build(
        "tool",
        "3.0.0",
        "[dependencies]\ndep = \"^1\"\n",
        None,
        true,
    ));
    e.setup_repo();
    let proj = e.base.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("yanta.toml"),
        "[environment.dependencies]\ntool = \"^3\"\n",
    )
    .unwrap();
    let p = proj.display().to_string();
    let lock = e.json(&["lock", "--project", &p]);
    assert_eq!(lock["package"].as_array().unwrap().len(), 2);
    assert!(fs::read_to_string(proj.join("yanta.lock"))
        .unwrap()
        .contains("sha256"));
    e.ok(&["sync", "--project", &p]);
    let bin = proj.join(".yanta/var/lib/yanta/profile/bin/tool");
    assert_eq!(
        String::from_utf8_lossy(&Command::new(&bin).output().unwrap().stdout).trim(),
        "tool 3.0.0"
    );
    // global profile untouched
    assert!(e.installed().is_empty());
    let env = e.ok(&["env", "--project", &p]);
    assert!(env.contains(".yanta/var/lib/yanta/profile/bin"));
}

#[test]
fn repair_restores_tampered_files_and_corrupt_database() {
    let e = Env::new();
    e.publish(&e.build("fragile", "1.0", "", None, true));
    e.setup_repo();
    e.ok(&["install", "fragile", "-y"]);
    let store = e.root.join("var/lib/yanta/store");
    let entry = fs::read_dir(&store)
        .unwrap()
        .map(|x| x.unwrap().path())
        .find(|p| p.file_name().unwrap().to_string_lossy().contains("fragile"))
        .unwrap();
    let f = entry.join("root/bin/fragile");
    fs::set_permissions(entry.join("root/bin"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_file(&f).unwrap();
    fs::write(&f, "#!/bin/sh\necho pwned\n").unwrap();
    let o = e.run(&["verify"]);
    assert_eq!(o.status.code(), Some(1));
    e.ok(&["repair"]);
    e.ok(&["verify"]);
    assert_eq!(e.run_bin("fragile"), "fragile 1.0");

    // corrupt the database
    let db = e.root.join("var/lib/yanta/db/yanta.db");
    fs::write(
        &db,
        b"this is not sqlite at all, just garbage bytes................................",
    )
    .unwrap();
    let _ = fs::remove_file(db.with_extension("db-wal"));
    let out = String::from_utf8_lossy(&e.run(&["repair"]).stderr).into_owned();
    assert!(out.contains("unreadable"), "{out}");
    assert_eq!(e.installed(), vec![("fragile".into(), "1.0".into())]);
    let checks = e.json(&["doctor"]);
    assert!(checks
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["check"] == "database" && c["status"] == "ok"));
}

#[test]
fn concurrent_transactions_are_serialised() {
    let e = Env::new();
    e.publish(&e.build("one", "1.0", "", None, true));
    e.setup_repo();
    let lock = e.root.join("var/lib/yanta/locks/yanta.lock");
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock)
        .unwrap();
    use std::os::unix::io::AsRawFd;
    assert_eq!(unsafe { libc_flock(f.as_raw_fd()) }, 0);
    let (code, msg) = e.fail(&["install", "one", "-y", "--wait-lock", "1"]);
    assert_eq!(code, 5, "{msg}");
    drop(f);
    e.ok(&["install", "one", "-y"]);
}

extern "C" {
    fn flock(fd: i32, op: i32) -> i32;
}
unsafe fn libc_flock(fd: i32) -> i32 {
    flock(fd, 2 | 4)
}

#[test]
fn mirror_failover_and_offline_mode() {
    let e = Env::new();
    e.publish(&e.build("mirrored", "1.0", "", None, true));
    let r = e.repo.display().to_string();
    e.ok(&["repo", "index", &r, "--name", "main", "--key", "repo"]);
    let pk = e.key("dev.pub").display().to_string();
    e.ok(&[
        "repo",
        "delegate",
        &r,
        "--key",
        "repo",
        "--publisher",
        &pk,
        "--scope",
        "*",
    ]);
    let rk = e.key("repo.pub").display().to_string();
    let mirror = format!("file://{r}");
    // primary refuses connections, mirror works
    e.ok(&[
        "repo",
        "add",
        "main",
        "http://127.0.0.1:9/repo",
        "--mirror",
        &mirror,
        "--key",
        &rk,
    ]);
    e.ok(&["config", "set", "network.retries", "0"]);
    e.ok(&["update"]);
    e.ok(&["install", "mirrored", "-y"]);
    e.ok(&["remove", "mirrored", "-y"]);
    // offline reinstall from cache
    e.ok(&["install", "mirrored", "-y", "--offline"]);
    // plain-HTTP remote repositories are refused by default
    let (_, msg) = e.fail(&[
        "repo",
        "add",
        "insecure",
        "http://example.com/repo",
        "--no-sync",
    ]);
    assert!(msg.contains("plain HTTP"), "{msg}");
}

#[test]
fn export_import_roundtrip_and_self_update() {
    let e = Env::new();
    e.publish(&e.build("keepme", "1.0", "", None, true));
    e.setup_repo();
    e.ok(&["install", "keepme", "-y"]);
    e.ok(&["pin", "keepme"]);
    let export = e.base.join("export.toml");
    let x = export.display().to_string();
    e.ok(&["export", "-o", &x]);
    // fresh root
    let root2 = e.base.join("root2");
    let run2 = |args: &[&str]| {
        let o = e.cmd(args).env("YANTA_ROOT", &root2).output().unwrap();
        assert!(
            o.status.success(),
            "{args:?}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let o = e
        .cmd(&["import", &x, "-y"])
        .env("YANTA_ROOT", &root2)
        .output()
        .unwrap();
    assert!(
        !o.status.success(),
        "import without --trust-keys must refuse"
    );
    run2(&["import", &x, "--trust-keys", "-y"]);
    assert!(run2(&["list"]).contains("keepme"));

    // self-update from a signed release (on a copy of the binary)
    let rel = e.base.join("release");
    fs::create_dir_all(&rel).unwrap();
    let newbin = rel.join("yan-new");
    fs::write(&newbin, b"#!/bin/sh\necho new\n").unwrap();
    let (sha, size) = {
        let b = fs::read(&newbin).unwrap();
        (yanta_core::format::sha256_hex(&b), b.len() as u64)
    };
    let key = yanta_core::security::KeyPair::load(&e.key("repo.key")).unwrap();
    let mut assets = std::collections::BTreeMap::new();
    assets.insert(
        std::env::consts::ARCH.replace("amd64", "x86_64"),
        yanta_core::project::ReleaseAsset {
            url: "yan-new".into(),
            sha256: sha,
            size,
        },
    );
    yanta_core::project::sign_release(
        &rel,
        &yanta_core::project::ReleaseManifest {
            version: "99.0.0".into(),
            published: 0,
            assets,
            notes: String::new(),
        },
        &key,
    )
    .unwrap();
    let url = format!("file://{}", rel.display());
    // untrusted release key is rejected
    let (_, msg) = e.fail(&["self-update", "--check", "--url", &url]);
    assert!(msg.contains("threshold") || msg.contains("trust"), "{msg}");
    let rk = e.key("repo.pub").display().to_string();
    e.ok(&["key", "trust", &rk, "--scope", "release"]);
    let chk = e.json(&["self-update", "--check", "--url", &url]);
    assert_eq!(chk["latest"], "99.0.0");
    let copy = e.base.join("bin/yan");
    fs::create_dir_all(copy.parent().unwrap()).unwrap();
    fs::copy(yan_bin(), &copy).unwrap();
    let o = Command::new(&copy)
        .args(["self-update", "--url", &url, "--json"])
        .env("HOME", &e.home)
        .env("YANTA_ROOT", &e.root)
        .env("CI", "1")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(
        String::from_utf8_lossy(&Command::new(&copy).output().unwrap().stdout).trim(),
        "new"
    );
    assert!(copy.with_file_name("yan.old").exists());
}

#[test]
fn json_doctor_completions_and_manpages() {
    let e = Env::new();
    let checks = e.json(&["doctor"]);
    assert!(checks
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["check"] == "audit log"));
    let comp = e.ok(&["completions", "bash"]);
    assert!(comp.contains("_yan"));
    let man = e.base.join("man");
    let m = man.display().to_string();
    e.ok(&["manpages", &m]);
    assert!(man.join("yan.1").exists() && man.join("yan-install.1").exists());
    let v = e.json(&["version"]);
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    let (code, _) = e.fail(&["install", "definitely-not-a-package", "-y"]);
    assert_eq!(code, 3);
    // aliases from config
    e.ok(&["config", "set", "aliases.ls2", "list --explicit"]);
    e.ok(&["ls2"]);
    // non-interactive mutation without --yes is refused
    e.publish(&e.build("needsyes", "1.0", "", None, true));
    e.setup_repo();
    let (code, msg) = e.fail(&["install", "needsyes"]);
    assert_eq!(code, 2);
    assert!(msg.contains("--yes"), "{msg}");
}

#[test]
fn user_scope_hints_at_native_backend() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new();
    // a package manager is always "installed", whatever machine runs the test
    let bin = e.base.join("fakebin");
    fs::create_dir_all(&bin).unwrap();
    let apt = bin.join("apt-get");
    fs::write(&apt, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&apt, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let run = |args: &[&str]| {
        let o = e
            .cmd(args)
            .env_remove("YANTA_ROOT")
            .env("PATH", &path)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(3));
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    let msg = run(&["--user", "install", "nosuchpkg"]);
    assert!(msg.contains("no package provides nosuchpkg"), "{msg}");
    assert!(
        msg.contains("yan install nosuchpkg --backend native"),
        "{msg}"
    );
    // an explicit backend choice gets no hint
    let msg = run(&["--user", "install", "nosuchpkg", "--backend", "yanta"]);
    assert!(!msg.contains("--backend native"), "{msg}");
}
