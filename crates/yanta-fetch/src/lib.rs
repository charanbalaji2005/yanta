//! Parallel, verified download engine.
//!
//! * concurrent downloads with adaptive concurrency (shrinks on failures,
//!   grows back on sustained success)
//! * HTTP/1.1 and HTTP/2 (ALPN) over rustls, connection pooling
//! * resumable downloads (`.part` files + `Range`)
//! * retries with exponential backoff and mirror failover
//! * streaming SHA-256 verification: content that fails verification is
//!   deleted and never handed to the installer
//! * content-addressed cache hits and duplicate-request elimination
//! * global bandwidth limit
//! * `file://` URLs and plain paths for offline/local repositories
//! * Ctrl-C cancellation that keeps partial files for resumption

use futures_util::StreamExt;
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("offline mode: {0} is not in the local cache")]
    Offline(String),
    #[error("{label}: checksum mismatch (expected {expected}, got {actual}) — content discarded")]
    Checksum {
        label: String,
        expected: String,
        actual: String,
    },
    #[error("{0}: response exceeds the allowed size")]
    TooLarge(String),
    #[error("{label}: all sources failed:\n  {}", errors.join("\n  "))]
    AllFailed { label: String, errors: Vec<String> },
    #[error("download interrupted (partial files kept for resume)")]
    Interrupted,
    #[error("HTTP client error: {0}")]
    Client(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, FetchError>;

#[derive(Debug, Clone)]
pub struct FetchConfig {
    pub concurrency: usize,
    pub retries: u32,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    /// Bytes per second across all downloads.
    pub bandwidth_limit: Option<u64>,
    pub user_agent: String,
    pub offline: bool,
    pub progress: bool,
    pub extra_ca_certs: Vec<PathBuf>,
    pub https_only: bool,
    /// Bearer tokens sent only to URLs starting with the given prefix (private repositories).
    pub auth: Vec<(String, String)>,
}

impl Default for FetchConfig {
    fn default() -> Self {
        FetchConfig {
            concurrency: 6,
            retries: 3,
            connect_timeout: Duration::from_secs(15),
            read_timeout: Duration::from_secs(60),
            bandwidth_limit: None,
            user_agent: format!("yan/{}", env!("CARGO_PKG_VERSION")),
            offline: false,
            progress: false,
            extra_ca_certs: vec![],
            https_only: false,
            auth: vec![],
        }
    }
}

#[derive(Debug, Clone)]
pub struct DownloadRequest {
    /// Candidate URLs in preference order (mirrors).
    pub urls: Vec<String>,
    pub sha256: String,
    pub size: Option<u64>,
    pub dest: PathBuf,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadResult {
    pub label: String,
    pub dest: PathBuf,
    pub bytes: u64,
    pub from_cache: bool,
    pub url: Option<String>,
    pub elapsed_ms: u128,
}

struct Limiter {
    rate: Option<u64>,
    state: Mutex<(Instant, u64)>,
}

impl Limiter {
    async fn consume(&self, n: usize) {
        let Some(rate) = self.rate.filter(|r| *r > 0) else {
            return;
        };
        let wait = {
            let mut st = self.state.lock().unwrap();
            st.1 += n as u64;
            let expected = Duration::from_secs_f64(st.1 as f64 / rate as f64);
            expected.checked_sub(st.0.elapsed())
        };
        if let Some(w) = wait {
            tokio::time::sleep(w).await;
        }
    }
}

/// Semaphore whose capacity shrinks on errors and recovers on success.
struct Adaptive {
    sem: Semaphore,
    limit: AtomicUsize,
    max: usize,
    debt: AtomicUsize,
    streak: AtomicUsize,
}

impl Adaptive {
    fn new(max: usize) -> Self {
        let max = max.max(1);
        Adaptive {
            sem: Semaphore::new(max),
            limit: AtomicUsize::new(max),
            max,
            debt: AtomicUsize::new(0),
            streak: AtomicUsize::new(0),
        }
    }
    fn failed(&self) {
        self.streak.store(0, Ordering::Relaxed);
        let cur = self.limit.load(Ordering::Relaxed);
        if cur > 1
            && self
                .limit
                .compare_exchange(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            && self.sem.forget_permits(1) == 0
        {
            self.debt.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn succeeded(&self) {
        let s = self.streak.fetch_add(1, Ordering::Relaxed) + 1;
        let cur = self.limit.load(Ordering::Relaxed);
        if cur < self.max
            && s >= cur * 2
            && self
                .limit
                .compare_exchange(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.streak.store(0, Ordering::Relaxed);
            if self.debt.load(Ordering::Relaxed) > 0 {
                self.debt.fetch_sub(1, Ordering::Relaxed);
            } else {
                self.sem.add_permits(1);
            }
        }
    }
    fn release(&self, permit: tokio::sync::SemaphorePermit<'_>) {
        let d = self.debt.load(Ordering::Relaxed);
        if d > 0
            && self
                .debt
                .compare_exchange(d, d - 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            permit.forget();
        } else {
            drop(permit);
        }
    }
}

pub struct Fetcher {
    cfg: FetchConfig,
    client: reqwest::Client,
    rt: tokio::runtime::Runtime,
}

fn is_local(url: &str) -> Option<PathBuf> {
    if let Some(p) = url.strip_prefix("file://") {
        return Some(PathBuf::from(p));
    }
    if url.starts_with('/') {
        return Some(PathBuf::from(url));
    }
    None
}

impl Fetcher {
    pub fn new(cfg: FetchConfig) -> Result<Self> {
        let mut b = reqwest::Client::builder()
            .user_agent(cfg.user_agent.clone())
            .connect_timeout(cfg.connect_timeout)
            .read_timeout(cfg.read_timeout)
            .pool_max_idle_per_host(cfg.concurrency.max(1))
            .https_only(cfg.https_only)
            .use_rustls_tls();
        for ca in &cfg.extra_ca_certs {
            let pem = std::fs::read(ca)?;
            for cert in reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| FetchError::Client(e.to_string()))?
            {
                b = b.add_root_certificate(cert);
            }
        }
        let client = b.build().map_err(|e| FetchError::Client(e.to_string()))?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        Ok(Fetcher { cfg, client, rt })
    }

    pub fn config(&self) -> &FetchConfig {
        &self.cfg
    }

    fn get(&self, url: &str) -> reqwest::RequestBuilder {
        let mut rb = self.client.get(url);
        if let Some((_, t)) = self
            .cfg
            .auth
            .iter()
            .find(|(p, _)| url.starts_with(p.as_str()))
        {
            rb = rb.bearer_auth(t);
        }
        rb
    }

    /// Download all requests concurrently. Fails if any download fails.
    pub fn download_all(&self, reqs: Vec<DownloadRequest>) -> Result<Vec<DownloadResult>> {
        // de-duplicate by content hash
        let mut unique: Vec<DownloadRequest> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut mapping = Vec::new();
        for r in reqs {
            let key = r.sha256.to_ascii_lowercase();
            let i = *index.entry(key).or_insert_with(|| {
                unique.push(r.clone());
                unique.len() - 1
            });
            mapping.push((i, r));
        }
        let mp = MultiProgress::with_draw_target(if self.cfg.progress {
            ProgressDrawTarget::stderr()
        } else {
            ProgressDrawTarget::hidden()
        });
        let limiter = Arc::new(Limiter {
            rate: self.cfg.bandwidth_limit,
            state: Mutex::new((Instant::now(), 0)),
        });
        let adaptive = Arc::new(Adaptive::new(self.cfg.concurrency));
        let results = self.rt.block_on(async {
            let futs = unique.iter().map(|r| {
                let pb = mp.add(ProgressBar::new(r.size.unwrap_or(0)));
                pb.set_style(
                    ProgressStyle::with_template("{prefix:>24.bold} [{bar:30}] {bytes:>10}/{total_bytes:<10} {binary_bytes_per_sec:>12} {eta:>4}")
                        .unwrap()
                        .progress_chars("=> "),
                );
                pb.set_prefix(truncate(&r.label, 24));
                let limiter = limiter.clone();
                let adaptive = adaptive.clone();
                async move {
                    let res = self.download_one(r, &limiter, &adaptive, &pb).await;
                    match &res {
                        Ok(d) if d.from_cache => pb.finish_with_message("cached"),
                        Ok(_) => pb.finish(),
                        Err(_) => pb.abandon(),
                    }
                    res
                }
            });
            let all = futures_util::future::join_all(futs);
            tokio::select! {
                r = all => Ok(r),
                _ = tokio::signal::ctrl_c() => Err(FetchError::Interrupted),
            }
        })?;
        let mut out_unique = Vec::new();
        for r in results {
            out_unique.push(r?);
        }
        let mut out = Vec::new();
        for (i, req) in mapping {
            let base = &out_unique[i];
            if base.dest != req.dest {
                if let Some(p) = req.dest.parent() {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::copy(&base.dest, &req.dest)?;
            }
            out.push(DownloadResult {
                label: req.label,
                dest: req.dest,
                ..base.clone()
            });
        }
        Ok(out)
    }

    async fn download_one(
        &self,
        req: &DownloadRequest,
        limiter: &Limiter,
        adaptive: &Adaptive,
        pb: &ProgressBar,
    ) -> Result<DownloadResult> {
        let start = Instant::now();
        if let Some(p) = req.dest.parent() {
            tokio::fs::create_dir_all(p).await?;
        }
        if req.dest.exists() {
            let dest = req.dest.clone();
            let (h, n) = tokio::task::spawn_blocking(move || yanta_hash_file(&dest))
                .await
                .map_err(|e| FetchError::Client(e.to_string()))??;
            if h.eq_ignore_ascii_case(&req.sha256) {
                pb.set_length(n);
                pb.set_position(n);
                return Ok(DownloadResult {
                    label: req.label.clone(),
                    dest: req.dest.clone(),
                    bytes: n,
                    from_cache: true,
                    url: None,
                    elapsed_ms: 0,
                });
            }
            tokio::fs::remove_file(&req.dest).await?;
        }
        if self.cfg.offline && req.urls.iter().all(|u| is_local(u).is_none()) {
            return Err(FetchError::Offline(req.label.clone()));
        }
        let mut errors = Vec::new();
        for attempt in 0..=self.cfg.retries {
            for url in &req.urls {
                if self.cfg.offline && is_local(url).is_none() {
                    continue;
                }
                let permit = adaptive.sem.acquire().await.expect("semaphore open");
                let r = self.try_url(req, url, limiter, pb).await;
                adaptive.release(permit);
                match r {
                    Ok(bytes) => {
                        adaptive.succeeded();
                        return Ok(DownloadResult {
                            label: req.label.clone(),
                            dest: req.dest.clone(),
                            bytes,
                            from_cache: false,
                            url: Some(url.clone()),
                            elapsed_ms: start.elapsed().as_millis(),
                        });
                    }
                    Err(e) => {
                        adaptive.failed();
                        errors.push(format!("{url}: {e}"));
                    }
                }
            }
            if attempt < self.cfg.retries {
                tokio::time::sleep(Duration::from_millis(250 * (1 << attempt.min(5)))).await;
            }
        }
        Err(FetchError::AllFailed {
            label: req.label.clone(),
            errors,
        })
    }

    async fn try_url(
        &self,
        req: &DownloadRequest,
        url: &str,
        limiter: &Limiter,
        pb: &ProgressBar,
    ) -> Result<u64> {
        let part = part_path(&req.dest);
        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        let max = req.size.unwrap_or(u64::MAX);

        let file = if let Some(local) = is_local(url) {
            let mut src = tokio::fs::File::open(&local).await?;
            let mut out = tokio::fs::File::create(&part).await?;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut src, &mut buf).await?;
                if n == 0 {
                    break;
                }
                written += n as u64;
                if written > max {
                    drop(out);
                    let _ = tokio::fs::remove_file(&part).await;
                    return Err(FetchError::TooLarge(req.label.clone()));
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n]).await?;
                pb.set_position(written);
            }
            out
        } else {
            let existing = tokio::fs::metadata(&part)
                .await
                .map(|m| m.len())
                .unwrap_or(0);
            let mut rb = self.get(url);
            if existing > 0 && existing < max {
                rb = rb.header(reqwest::header::RANGE, format!("bytes={existing}-"));
            }
            let resp = rb
                .send()
                .await
                .map_err(|e| FetchError::Client(e.to_string()))?;
            let status = resp.status();
            let mut out = if status == reqwest::StatusCode::PARTIAL_CONTENT && existing > 0 {
                // resume: hash what we already have
                let p = part.clone();
                let (h, n) =
                    tokio::task::spawn_blocking(move || -> std::io::Result<(Sha256, u64)> {
                        use std::io::Read;
                        let mut f = std::fs::File::open(&p)?;
                        let mut h = Sha256::new();
                        let mut buf = vec![0u8; 256 * 1024];
                        let mut n = 0u64;
                        loop {
                            let k = f.read(&mut buf)?;
                            if k == 0 {
                                break;
                            }
                            h.update(&buf[..k]);
                            n += k as u64;
                        }
                        Ok((h, n))
                    })
                    .await
                    .map_err(|e| FetchError::Client(e.to_string()))??;
                hasher = h;
                written = n;
                tokio::fs::OpenOptions::new()
                    .append(true)
                    .open(&part)
                    .await?
            } else if status.is_success() {
                tokio::fs::File::create(&part).await?
            } else if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
                let _ = tokio::fs::remove_file(&part).await;
                return Err(FetchError::Client(
                    "range not satisfiable; restarting".into(),
                ));
            } else {
                return Err(FetchError::Client(format!("HTTP {status}")));
            };
            if let Some(len) = resp.content_length() {
                if written.saturating_add(len) > max {
                    return Err(FetchError::TooLarge(req.label.clone()));
                }
                if req.size.is_none() {
                    pb.set_length(written + len);
                }
            }
            pb.set_position(written);
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| FetchError::Client(e.to_string()))?;
                written += chunk.len() as u64;
                if written > max {
                    drop(out);
                    let _ = tokio::fs::remove_file(&part).await;
                    return Err(FetchError::TooLarge(req.label.clone()));
                }
                hasher.update(&chunk);
                out.write_all(&chunk).await?;
                pb.set_position(written);
                limiter.consume(chunk.len()).await;
            }
            out
        };
        let mut file = file;
        file.flush().await?;
        file.sync_all().await?;
        drop(file);
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(&req.sha256) {
            let _ = tokio::fs::remove_file(&part).await;
            return Err(FetchError::Checksum {
                label: req.label.clone(),
                expected: req.sha256.clone(),
                actual,
            });
        }
        if let Some(s) = req.size {
            if s != written {
                let _ = tokio::fs::remove_file(&part).await;
                return Err(FetchError::Checksum {
                    label: req.label.clone(),
                    expected: format!("{s} bytes"),
                    actual: format!("{written} bytes"),
                });
            }
        }
        tokio::fs::rename(&part, &req.dest).await?;
        Ok(written)
    }

    /// Fetch a small document (e.g. repository metadata) with failover.
    pub fn fetch_bytes(&self, urls: &[String], max_bytes: u64) -> Result<(Vec<u8>, String)> {
        let mut errors = Vec::new();
        for url in urls {
            if let Some(p) = is_local(url) {
                match std::fs::metadata(&p) {
                    Ok(m) if m.len() > max_bytes => errors.push(format!("{url}: too large")),
                    Ok(_) => match std::fs::read(&p) {
                        Ok(b) => return Ok((b, url.clone())),
                        Err(e) => errors.push(format!("{url}: {e}")),
                    },
                    Err(e) => errors.push(format!("{url}: {e}")),
                }
                continue;
            }
            if self.cfg.offline {
                errors.push(format!("{url}: offline mode"));
                continue;
            }
            let r: Result<Vec<u8>> = self.rt.block_on(async {
                let mut last = None;
                for attempt in 0..=self.cfg.retries {
                    match self.get(url).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            if resp
                                .content_length()
                                .map(|l| l > max_bytes)
                                .unwrap_or(false)
                            {
                                return Err(FetchError::TooLarge(url.clone()));
                            }
                            let mut out = Vec::new();
                            let mut s = resp.bytes_stream();
                            while let Some(c) = s.next().await {
                                let c = c.map_err(|e| FetchError::Client(e.to_string()))?;
                                if out.len() as u64 + c.len() as u64 > max_bytes {
                                    return Err(FetchError::TooLarge(url.clone()));
                                }
                                out.extend_from_slice(&c);
                            }
                            return Ok(out);
                        }
                        Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
                            return Err(FetchError::Client("HTTP 404 Not Found".into()));
                        }
                        Ok(resp) => {
                            last = Some(FetchError::Client(format!("HTTP {}", resp.status())))
                        }
                        Err(e) => last = Some(FetchError::Client(e.to_string())),
                    }
                    if attempt < self.cfg.retries {
                        tokio::time::sleep(Duration::from_millis(200 * (1 << attempt.min(4))))
                            .await;
                    }
                }
                Err(last.unwrap_or(FetchError::Client("unknown error".into())))
            });
            match r {
                Ok(b) => return Ok((b, url.clone())),
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }
        Err(FetchError::AllFailed {
            label: urls.first().cloned().unwrap_or_default(),
            errors,
        })
    }

    /// POST raw bytes (e.g. publishing to a hub). Returns status and body.
    pub fn post_bytes(
        &self,
        url: &str,
        bearer: Option<&str>,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<(u16, String)> {
        if self.cfg.offline {
            return Err(FetchError::Offline(url.to_string()));
        }
        self.rt.block_on(async {
            let mut rb = self
                .client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(body);
            if let Some(t) = bearer {
                rb = rb.bearer_auth(t);
            }
            let resp = rb
                .send()
                .await
                .map_err(|e| FetchError::Client(e.to_string()))?;
            let status = resp.status().as_u16();
            let text = resp
                .text()
                .await
                .map_err(|e| FetchError::Client(e.to_string()))?;
            Ok((status, text))
        })
    }

    /// Measure round-trip latency (HEAD) to each URL; `None` if unreachable.
    pub fn measure_latency(&self, urls: &[String]) -> Vec<(String, Option<u64>)> {
        self.rt.block_on(async {
            let futs = urls.iter().map(|u| async move {
                if let Some(p) = is_local(u) {
                    return (u.clone(), p.exists().then_some(0));
                }
                let start = Instant::now();
                let r = tokio::time::timeout(Duration::from_secs(5), self.client.head(u).send()).await;
                let ok = matches!(r, Ok(Ok(ref resp)) if resp.status().is_success() || resp.status().is_redirection() || resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED);
                (u.clone(), ok.then(|| start.elapsed().as_millis() as u64))
            });
            futures_util::future::join_all(futs).await
        })
    }
}

/// Order mirrors: reachable by latency, then unknown, then known-failing.
pub fn rank_mirrors(urls: &[String], stats: &HashMap<String, (Option<u64>, u64)>) -> Vec<String> {
    let mut v: Vec<(u64, u64, usize, String)> = urls
        .iter()
        .enumerate()
        .map(|(i, u)| {
            let (lat, fails) = stats.get(u).cloned().unwrap_or((None, 0));
            (fails, lat.unwrap_or(u64::MAX / 2), i, u.clone())
        })
        .collect();
    v.sort();
    v.into_iter().map(|t| t.3).collect()
}

fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(".part");
    PathBuf::from(s)
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let t: String = s.chars().take(n - 1).collect();
        format!("{t}…")
    }
}

fn yanta_hash_file(p: &Path) -> std::io::Result<(String, u64)> {
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((hex::encode(h.finalize()), n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    #[test]
    fn local_download_verify_cache_and_dedup() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src.bin");
        std::fs::write(&src, b"hello world").unwrap();
        let f = Fetcher::new(FetchConfig::default()).unwrap();
        let req = |dest: &str, h: &str| DownloadRequest {
            urls: vec![format!("file://{}", src.display())],
            sha256: h.to_string(),
            size: Some(11),
            dest: tmp.path().join(dest),
            label: dest.into(),
        };
        let good = sha(b"hello world");
        let r = f
            .download_all(vec![req("a", &good), req("b", &good)])
            .unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(std::fs::read(tmp.path().join("b")).unwrap(), b"hello world");
        let again = f.download_all(vec![req("a", &good)]).unwrap();
        assert!(again[0].from_cache);
        let bad = f.download_all(vec![req("c", &"0".repeat(64))]);
        assert!(bad.is_err());
        assert!(!tmp.path().join("c").exists());
        assert!(!tmp.path().join("c.part").exists());
    }

    #[test]
    fn offline_refuses_network() {
        let tmp = tempfile::tempdir().unwrap();
        let f = Fetcher::new(FetchConfig {
            offline: true,
            retries: 0,
            ..Default::default()
        })
        .unwrap();
        let r = f.download_all(vec![DownloadRequest {
            urls: vec!["https://example.invalid/x".into()],
            sha256: "0".repeat(64),
            size: None,
            dest: tmp.path().join("x"),
            label: "x".into(),
        }]);
        assert!(matches!(r, Err(FetchError::Offline(_))));
    }

    #[test]
    fn mirror_ranking() {
        let mut stats = HashMap::new();
        stats.insert("a".to_string(), (Some(300), 0));
        stats.insert("b".to_string(), (Some(20), 0));
        stats.insert("c".to_string(), (Some(5), 3));
        let urls: Vec<String> = ["a", "b", "c", "d"].iter().map(|s| s.to_string()).collect();
        assert_eq!(rank_mirrors(&urls, &stats), vec!["b", "a", "d", "c"]);
    }
}
