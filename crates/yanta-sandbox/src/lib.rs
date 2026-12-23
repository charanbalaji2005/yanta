//! Isolation for package scripts and builds.
//!
//! Two isolation levels:
//! * **bubblewrap** (preferred): new user/mount/pid/ipc/uts/net namespaces,
//!   read-only root, private `/tmp`, explicit writable binds, network only if granted
//! * **restricted** fallback: cleared environment, `PR_SET_NO_NEW_PRIVS`,
//!   own session/process group, resource limits (CPU, memory, file size,
//!   open files, processes) and a wall-clock timeout
//!
//! Policies can require bubblewrap; then scripts are refused when it is unavailable.

use serde::Serialize;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("sandboxing is required by policy but bubblewrap (bwrap) is not usable here")]
    SandboxUnavailable,
    #[error("failed to start {0}: {1}")]
    Spawn(String, std::io::Error),
    #[error("{what} timed out after {secs}s and was killed")]
    Timeout { what: String, secs: u64 },
    #[error("{what} failed with exit status {code}\n{stderr}")]
    Failed {
        what: String,
        code: String,
        stderr: String,
    },
}

pub type Result<T> = std::result::Result<T, SandboxError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    Bubblewrap,
    Restricted,
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub cpu_secs: u64,
    pub memory_bytes: u64,
    pub file_size_bytes: u64,
    pub open_files: u64,
    pub processes: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            cpu_secs: 600,
            memory_bytes: 4 << 30,
            file_size_bytes: 8 << 30,
            open_files: 1024,
            processes: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Spec {
    /// Human-readable label (e.g. `hello post-install`).
    pub what: String,
    pub argv: Vec<String>,
    pub workdir: PathBuf,
    pub writable: Vec<PathBuf>,
    /// Extra read-only binds (needed when they live under /tmp, which is private).
    pub readonly: Vec<PathBuf>,
    pub env: Vec<(String, String)>,
    pub network: bool,
    pub timeout: Duration,
    pub limits: Limits,
    /// Stream output to our stderr while running.
    pub stream: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    pub isolation: Isolation,
    pub duration_ms: u128,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn bwrap_path() -> Option<PathBuf> {
    for d in ["/usr/bin", "/bin", "/usr/local/bin"] {
        let p = PathBuf::from(d).join("bwrap");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Is bubblewrap installed and able to create namespaces here?
pub fn bubblewrap_usable() -> bool {
    let Some(b) = bwrap_path() else { return false };
    Command::new(b)
        .args([
            "--unshare-all",
            "--die-with-parent",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn available_isolation() -> Isolation {
    if bubblewrap_usable() {
        Isolation::Bubblewrap
    } else {
        Isolation::Restricted
    }
}

fn set_limits(l: &Limits) -> std::io::Result<()> {
    macro_rules! set {
        ($res:expr, $v:expr) => {{
            let r = libc::rlimit {
                rlim_cur: $v as libc::rlim_t,
                rlim_max: $v as libc::rlim_t,
            };
            unsafe { libc::setrlimit($res, &r) };
        }};
    }
    set!(libc::RLIMIT_CPU, l.cpu_secs);
    set!(libc::RLIMIT_AS, l.memory_bytes);
    set!(libc::RLIMIT_FSIZE, l.file_size_bytes);
    set!(libc::RLIMIT_NOFILE, l.open_files);
    set!(libc::RLIMIT_CORE, 0u64);
    if let Some(p) = l.processes {
        set!(libc::RLIMIT_NPROC, p);
    }
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setsid() < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn tail_collector<R: Read + Send + 'static>(
    mut r: R,
    stream: bool,
) -> (Arc<Mutex<Vec<u8>>>, std::thread::JoinHandle<()>) {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let b2 = buf.clone();
    let h = std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match r.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream {
                        use std::io::Write;
                        let _ = std::io::stderr().write_all(&chunk[..n]);
                    }
                    let mut b = b2.lock().unwrap();
                    b.extend_from_slice(&chunk[..n]);
                    if b.len() > 64 * 1024 {
                        let cut = b.len() - 64 * 1024;
                        b.drain(..cut);
                    }
                }
            }
        }
    });
    (buf, h)
}

/// Run `spec` with the strongest available isolation.
pub fn run(spec: &Spec, require_sandbox: bool) -> Result<Outcome> {
    let isolation = available_isolation();
    if require_sandbox && isolation != Isolation::Bubblewrap {
        return Err(SandboxError::SandboxUnavailable);
    }
    let mut env: Vec<(String, String)> = vec![
        ("PATH".into(), SAFE_PATH.into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("HOME".into(), spec.workdir.display().to_string()),
        ("TMPDIR".into(), "/tmp".into()),
    ];
    env.extend(spec.env.iter().cloned());

    let mut cmd = match isolation {
        Isolation::Bubblewrap => {
            let mut c = Command::new(bwrap_path().expect("bwrap"));
            c.args(["--die-with-parent", "--new-session", "--unshare-all"]);
            if spec.network {
                c.arg("--share-net");
            }
            c.args([
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
            ]);
            for r in &spec.readonly {
                c.arg("--ro-bind").arg(r).arg(r);
            }
            for w in &spec.writable {
                c.arg("--bind").arg(w).arg(w);
            }
            c.arg("--chdir").arg(&spec.workdir);
            c.arg("--clearenv");
            for (k, v) in &env {
                c.args(["--setenv", k, v]);
            }
            c.arg("--");
            c.args(&spec.argv);
            c
        }
        Isolation::Restricted => {
            let mut c = Command::new(&spec.argv[0]);
            c.args(&spec.argv[1..]);
            c.current_dir(&spec.workdir);
            c.env_clear();
            for (k, v) in &env {
                c.env(k, v);
            }
            c
        }
    };
    let limits = spec.limits.clone();
    unsafe {
        cmd.pre_exec(move || {
            if isolation == Isolation::Restricted {
                set_limits(&limits)
            } else {
                // bwrap sets up its own session; still bound resources.
                let r = libc::rlimit {
                    rlim_cur: limits.cpu_secs as libc::rlim_t,
                    rlim_max: limits.cpu_secs as libc::rlim_t,
                };
                libc::setrlimit(libc::RLIMIT_CPU, &r);
                Ok(())
            }
        });
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| SandboxError::Spawn(spec.what.clone(), e))?;
    let (out_buf, h1) = tail_collector(child.stdout.take().unwrap(), spec.stream);
    let (err_buf, h2) = tail_collector(child.stderr.take().unwrap(), spec.stream);
    let pid = child.id() as i32;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if start.elapsed() > spec.timeout {
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                        libc::kill(pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    let _ = h1.join();
                    let _ = h2.join();
                    return Err(SandboxError::Timeout {
                        what: spec.what.clone(),
                        secs: spec.timeout.as_secs(),
                    });
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(SandboxError::Spawn(spec.what.clone(), e)),
        }
    };
    let _ = h1.join();
    let _ = h2.join();
    let stdout_tail = String::from_utf8_lossy(&out_buf.lock().unwrap()).into_owned();
    let stderr_tail = String::from_utf8_lossy(&err_buf.lock().unwrap()).into_owned();
    if !status.success() {
        use std::os::unix::process::ExitStatusExt;
        let code = status
            .code()
            .map(|c| c.to_string())
            .or_else(|| status.signal().map(|s| format!("signal {s}")))
            .unwrap_or_default();
        return Err(SandboxError::Failed {
            what: spec.what.clone(),
            code,
            stderr: stderr_tail,
        });
    }
    Ok(Outcome {
        isolation,
        duration_ms: start.elapsed().as_millis(),
        stdout_tail,
        stderr_tail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(script: &str, dir: &std::path::Path) -> Spec {
        Spec {
            what: "test".into(),
            argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
            workdir: dir.to_path_buf(),
            writable: vec![dir.to_path_buf()],
            readonly: vec![],
            env: vec![("YANTA_TEST".into(), "1".into())],
            network: false,
            timeout: Duration::from_secs(10),
            limits: Limits::default(),
            stream: false,
        }
    }

    #[test]
    fn runs_with_clean_env() {
        std::env::set_var("SECRET_TOKEN", "leak");
        let tmp = tempfile::tempdir().unwrap();
        let o = run(
            &spec(
                "echo $YANTA_TEST; echo token=$SECRET_TOKEN; touch ok",
                tmp.path(),
            ),
            false,
        )
        .unwrap();
        assert!(o.stdout_tail.contains('1'));
        assert!(o.stdout_tail.contains("token=\n"), "{}", o.stdout_tail);
        assert!(tmp.path().join("ok").exists());
    }

    #[test]
    fn reports_failure_and_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(
            run(&spec("echo bad >&2; exit 3", tmp.path()), false),
            Err(SandboxError::Failed { .. })
        ));
        let mut s = spec("sleep 30", tmp.path());
        s.timeout = Duration::from_millis(300);
        let start = Instant::now();
        assert!(matches!(run(&s, false), Err(SandboxError::Timeout { .. })));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn bubblewrap_blocks_writes_outside_binds() {
        if !bubblewrap_usable() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let script = format!("touch {}/escaped", outside.path().display());
        assert!(run(&spec(&script, tmp.path()), true).is_err());
        assert!(!outside.path().join("escaped").exists());
        assert!(run(&spec("touch inside", tmp.path()), true).is_ok());
    }

    #[test]
    fn file_size_limit() {
        if available_isolation() != Isolation::Restricted {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let mut s = spec("head -c 2000000 /dev/zero > big", tmp.path());
        s.limits.file_size_bytes = 1 << 20;
        assert!(run(&s, false).is_err());
    }
}
