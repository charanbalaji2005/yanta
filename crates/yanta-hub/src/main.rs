//! Yanta Hub — a self-hostable package repository server.
//!
//! * serves signed repositories per channel (`/repo/...` = stable, `/channels/<ch>/...`)
//! * authenticated publishing (`POST /api/v1/publish`): package signature must
//!   verify against the token's publisher key, names must match the token's
//!   namespaces, versions are immutable
//! * signed publisher delegations (`keys.json`) so clients trust publishers per namespace
//! * search, package metadata, download statistics, deprecation, advisories
//! * private channels with read tokens, per-IP rate limiting
//!
//! Storage is the local filesystem (works behind any S3/FUSE mount);
//! PostgreSQL metadata storage is not implemented.

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use yanta_format::{sha256_hex, PackageFile};
use yanta_repository::{DelegatedKeys, RepoIndex};
use yanta_security::{KeyPair, PublicKey, SignatureStatus, TrustStore};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HubConfig {
    name: String,
    listen: String,
    data_dir: PathBuf,
    repo_key: PathBuf,
    #[serde(default = "default_ttl")]
    ttl_days: i64,
    #[serde(default = "default_channels")]
    channels: Vec<String>,
    #[serde(default)]
    private_channels: Vec<String>,
    #[serde(default = "default_rate")]
    rate_limit_per_minute: u32,
    #[serde(default = "default_max")]
    max_package_mb: usize,
    #[serde(default)]
    tokens: Vec<TokenEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenEntry {
    name: String,
    sha256: String,
    /// Package name patterns this publisher owns (`acme-*`).
    #[serde(default)]
    namespaces: Vec<String>,
    /// Publisher public key file (relative to data_dir or absolute).
    #[serde(default)]
    publisher_key: Option<PathBuf>,
    #[serde(default)]
    admin: bool,
    /// Read access to private channels.
    #[serde(default)]
    read: bool,
}

fn default_ttl() -> i64 {
    14
}
fn default_channels() -> Vec<String> {
    vec!["stable".into()]
}
fn default_rate() -> u32 {
    600
}
fn default_max() -> usize {
    512
}

struct Hub {
    cfg: HubConfig,
    key: KeyPair,
    lock: tokio::sync::Mutex<()>,
    stats: Mutex<BTreeMap<String, u64>>,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

type Shared = Arc<Hub>;

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(serde_json::json!({"ok": false, "error": self.1})),
        )
            .into_response()
    }
}

fn bad(code: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(code, msg.into())
}

impl Hub {
    fn channel_dir(&self, ch: &str) -> PathBuf {
        self.cfg.data_dir.join("channels").join(ch)
    }

    fn repo_name(&self, ch: &str) -> String {
        if ch == "stable" {
            self.cfg.name.clone()
        } else {
            format!("{}-{ch}", self.cfg.name)
        }
    }

    fn token(&self, headers: &HeaderMap) -> Option<&TokenEntry> {
        let h = headers.get("authorization")?.to_str().ok()?;
        let t = h.strip_prefix("Bearer ")?.trim();
        let digest = sha256_hex(t.as_bytes());
        self.cfg
            .tokens
            .iter()
            .find(|e| constant_eq(e.sha256.as_bytes(), digest.as_bytes()))
    }

    fn publisher_key(&self, t: &TokenEntry) -> Option<PublicKey> {
        let p = t.publisher_key.as_ref()?;
        let p = if p.is_absolute() {
            p.clone()
        } else {
            self.cfg.data_dir.join(p)
        };
        PublicKey::from_toml(&std::fs::read_to_string(&p).ok()?, &p.display().to_string()).ok()
    }

    fn delegations(&self) -> DelegatedKeys {
        let mut keys = Vec::new();
        for t in &self.cfg.tokens {
            if let Some(mut k) = self.publisher_key(t) {
                k.scopes = t
                    .namespaces
                    .iter()
                    .map(|n| format!("package:{n}"))
                    .collect();
                if !k.scopes.is_empty() {
                    keys.push(k);
                }
            }
        }
        DelegatedKeys {
            version: yanta_security::now() as u64,
            keys,
        }
    }

    /// Re-index and re-sign a channel. Caller holds `lock`.
    fn reindex(&self, ch: &str, mutate: impl FnOnce(&mut RepoIndex)) -> Result<RepoIndex, String> {
        let dir = self.channel_dir(ch);
        yanta_repository::build_index(
            &dir,
            &self.repo_name(ch),
            self.cfg.ttl_days,
            &[&self.key],
            None,
            vec![],
        )
        .map_err(|e| e.to_string())?;
        let mut idx =
            RepoIndex::parse(&std::fs::read(dir.join("index.json")).map_err(|e| e.to_string())?)?;
        mutate(&mut idx);
        yanta_repository::write_signed_index(&dir, &idx, &[&self.key])
            .map_err(|e| e.to_string())?;
        yanta_repository::write_delegations(&dir, &self.delegations(), &[&self.key])
            .map_err(|e| e.to_string())?;
        Ok(idx)
    }

    fn index(&self, ch: &str) -> Option<RepoIndex> {
        RepoIndex::parse(&std::fs::read(self.channel_dir(ch).join("index.json")).ok()?).ok()
    }

    fn save_stats(&self) {
        let s = self.stats.lock().unwrap().clone();
        let _ = yanta_repository::atomic_write(
            &self.cfg.data_dir.join("stats.json"),
            &serde_json::to_vec_pretty(&s).unwrap(),
        );
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn ns_allows(t: &TokenEntry, name: &str) -> bool {
    t.admin
        || t.namespaces
            .iter()
            .any(|n| yanta_security::scope_matches(n, name))
}

async fn rate_limit(
    State(hub): State<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let limit = hub.cfg.rate_limit_per_minute.max(1) as f64;
    let allowed = {
        let mut b = hub.buckets.lock().unwrap();
        let e = b.entry(addr.ip()).or_insert((limit, Instant::now()));
        let refill = e.1.elapsed().as_secs_f64() * limit / 60.0;
        e.0 = (e.0 + refill).min(limit);
        e.1 = Instant::now();
        if e.0 >= 1.0 {
            e.0 -= 1.0;
            true
        } else {
            false
        }
    };
    if !allowed {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "10")],
            "rate limit exceeded\n",
        )
            .into_response();
    }
    next.run(req).await
}

async fn health() -> Json<serde_json::Value> {
    Json(
        serde_json::json!({"ok": true, "service": "yanta-hub", "version": env!("CARGO_PKG_VERSION")}),
    )
}

fn valid_file(f: &str) -> bool {
    !f.is_empty() && !f.contains('/') && !f.contains("..") && !f.starts_with('.')
}

async fn serve_file(
    hub: &Shared,
    headers: &HeaderMap,
    ch: &str,
    rel: &str,
) -> Result<Response, ApiError> {
    if !hub.cfg.channels.iter().any(|c| c == ch) {
        return Err(bad(StatusCode::NOT_FOUND, "unknown channel"));
    }
    if hub.cfg.private_channels.iter().any(|c| c == ch)
        && !hub
            .token(headers)
            .map(|t| t.read || t.admin)
            .unwrap_or(false)
    {
        return Err(bad(StatusCode::UNAUTHORIZED, "this channel is private"));
    }
    let dir = hub.channel_dir(ch);
    let path = match rel.split_once('/') {
        Some(("packages", f)) if valid_file(f) => dir.join("packages").join(f),
        None if ["index.json", "index.json.sig", "keys.json", "keys.json.sig"].contains(&rel) => {
            dir.join(rel)
        }
        _ => return Err(bad(StatusCode::NOT_FOUND, "not found")),
    };
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| bad(StatusCode::NOT_FOUND, "not found"))?;
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    if rel.starts_with("packages/") {
        *hub.stats
            .lock()
            .unwrap()
            .entry(rel.trim_start_matches("packages/").to_string())
            .or_insert(0) += 1;
    }
    let ctype = if rel.ends_with(".json") || rel.ends_with(".sig") {
        "application/json"
    } else {
        "application/octet-stream"
    };
    let stream = tokio_util::io::ReaderStream::new(file);
    Ok((
        [
            ("content-type", ctype),
            ("content-length", &len.to_string()),
            ("cache-control", "no-cache"),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

async fn repo_file(
    State(hub): State<Shared>,
    headers: HeaderMap,
    Path(rest): Path<String>,
) -> Result<Response, ApiError> {
    serve_file(&hub, &headers, "stable", &rest).await
}

async fn channel_file(
    State(hub): State<Shared>,
    headers: HeaderMap,
    Path((ch, rest)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    serve_file(&hub, &headers, &ch, &rest).await
}

#[derive(Deserialize)]
struct SearchQ {
    q: String,
    #[serde(default)]
    channel: Option<String>,
}

async fn search(
    State(hub): State<Shared>,
    Query(q): Query<SearchQ>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ch = q.channel.unwrap_or_else(|| "stable".into());
    if hub.cfg.private_channels.contains(&ch) {
        return Err(bad(StatusCode::UNAUTHORIZED, "private channel"));
    }
    let idx = hub
        .index(&ch)
        .ok_or_else(|| bad(StatusCode::NOT_FOUND, "channel has no index"))?;
    let needle = q.q.to_ascii_lowercase();
    let hits: Vec<_> = idx
        .packages
        .iter()
        .filter(|e| e.name.contains(&needle) || e.description.to_ascii_lowercase().contains(&needle))
        .map(|e| serde_json::json!({"name": e.name, "version": e.version, "arch": e.arch, "description": e.description, "deprecated": e.deprecated}))
        .collect();
    Ok(Json(serde_json::json!({"ok": true, "results": hits})))
}

async fn package(
    State(hub): State<Shared>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let stats = hub.stats.lock().unwrap().clone();
    let mut versions = Vec::new();
    for ch in hub
        .cfg
        .channels
        .iter()
        .filter(|c| !hub.cfg.private_channels.contains(c))
    {
        if let Some(idx) = hub.index(ch) {
            for e in idx.packages.iter().filter(|e| e.name == name) {
                versions.push(serde_json::json!({
                    "channel": ch, "version": e.version, "arch": e.arch, "sha256": e.sha256, "size": e.size,
                    "signer": e.signer, "deprecated": e.deprecated, "published": e.published,
                    "downloads": stats.get(&e.filename).copied().unwrap_or(0),
                }));
            }
        }
    }
    if versions.is_empty() {
        return Err(bad(StatusCode::NOT_FOUND, "no such package"));
    }
    Ok(Json(
        serde_json::json!({"ok": true, "name": name, "versions": versions}),
    ))
}

#[derive(Deserialize)]
struct PublishQ {
    #[serde(default)]
    channel: Option<String>,
}

async fn publish(
    State(hub): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<PublishQ>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tok = hub
        .token(&headers)
        .ok_or_else(|| bad(StatusCode::UNAUTHORIZED, "missing or invalid token"))?
        .clone();
    let ch = q.channel.unwrap_or_else(|| "stable".into());
    if !hub.cfg.channels.contains(&ch) {
        return Err(bad(StatusCode::BAD_REQUEST, "unknown channel"));
    }
    let incoming = hub.cfg.data_dir.join("incoming");
    tokio::fs::create_dir_all(&incoming)
        .await
        .map_err(|e| bad(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let tmp = incoming.join(format!("{}.yanpkg", sha256_hex(&body)));
    tokio::fs::write(&tmp, &body)
        .await
        .map_err(|e| bad(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let hub2 = hub.clone();
    let tmp2 = tmp.clone();
    let tok2 = tok.clone();
    let ch2 = ch.clone();
    let _guard = hub.lock.lock().await;
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, ApiError> {
        let pkg = PackageFile::open(&tmp2).map_err(|e| bad(StatusCode::BAD_REQUEST, format!("invalid package: {e}")))?;
        let name = pkg.manifest.package.name.clone();
        let version = pkg.manifest.package.version.clone();
        if !ns_allows(&tok2, &name) {
            return Err(bad(StatusCode::FORBIDDEN, format!("token {} may not publish {name}", tok2.name)));
        }
        let pk = hub2.publisher_key(&tok2).ok_or_else(|| bad(StatusCode::FORBIDDEN, "token has no publisher key"))?;
        let mut trust = TrustStore::default();
        let mut scoped = pk.clone();
        scoped.scopes = vec!["package:*".into()];
        trust.add(scoped);
        let v = yanta_security::verify_package(&pkg, &trust).map_err(|e| bad(StatusCode::BAD_REQUEST, e.to_string()))?;
        if !matches!(v.signature, SignatureStatus::Valid { .. }) {
            return Err(bad(StatusCode::FORBIDDEN, format!("package must be signed by the publisher key {} ({:?})", pk.key_id, v.signature)));
        }
        pkg.list_payload(&Default::default()).map_err(|e| bad(StatusCode::BAD_REQUEST, format!("unsafe payload: {e}")))?;
        if let Some(idx) = hub2.index(&ch2) {
            if idx.packages.iter().any(|e| e.name == name && e.version == version && e.arch == pkg.manifest.package.architecture) {
                return Err(bad(StatusCode::CONFLICT, format!("{name} {version} already exists; versions are immutable")));
            }
        }
        let dir = hub2.channel_dir(&ch2);
        std::fs::create_dir_all(dir.join("packages")).map_err(|e| bad(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        std::fs::rename(&tmp2, dir.join(tmp2.file_name().unwrap())).map_err(|e| bad(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let idx = hub2.reindex(&ch2, |_| {}).map_err(|e| bad(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        Ok(serde_json::json!({"ok": true, "name": name, "version": version.to_string(), "channel": ch2, "index_version": idx.version, "publisher": tok2.name}))
    })
    .await
    .map_err(|e| bad(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = std::fs::remove_file(&tmp);
    tracing::info!(token = %tok.name, channel = %ch, ok = res.is_ok(), "publish");
    res.map(Json)
}

#[derive(Deserialize)]
struct DeprecateBody {
    reason: String,
    #[serde(default)]
    channel: Option<String>,
}

async fn deprecate(
    State(hub): State<Shared>,
    headers: HeaderMap,
    Path((name, version)): Path<(String, String)>,
    Json(b): Json<DeprecateBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tok = hub
        .token(&headers)
        .ok_or_else(|| bad(StatusCode::UNAUTHORIZED, "missing or invalid token"))?
        .clone();
    if !ns_allows(&tok, &name) {
        return Err(bad(StatusCode::FORBIDDEN, "not your namespace"));
    }
    let ch = b.channel.unwrap_or_else(|| "stable".into());
    let _g = hub.lock.lock().await;
    let mut found = false;
    let idx = hub
        .reindex(&ch, |idx| {
            for e in idx
                .packages
                .iter_mut()
                .filter(|e| e.name == name && e.version.as_str() == version)
            {
                e.deprecated = Some(b.reason.clone());
                found = true;
            }
        })
        .map_err(|e| bad(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !found {
        return Err(bad(StatusCode::NOT_FOUND, "no such version"));
    }
    Ok(Json(
        serde_json::json!({"ok": true, "index_version": idx.version}),
    ))
}

async fn advisory(
    State(hub): State<Shared>,
    headers: HeaderMap,
    Json(a): Json<yanta_audit::Advisory>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tok = hub
        .token(&headers)
        .ok_or_else(|| bad(StatusCode::UNAUTHORIZED, "missing or invalid token"))?
        .clone();
    if !tok.admin && !ns_allows(&tok, &a.package) {
        return Err(bad(StatusCode::FORBIDDEN, "not allowed"));
    }
    let _g = hub.lock.lock().await;
    let mut last = 0;
    for ch in hub.cfg.channels.clone() {
        let adv = a.clone();
        let idx = hub
            .reindex(&ch, move |idx| {
                idx.advisories
                    .retain(|x| !(x.id == adv.id && x.package == adv.package));
                idx.advisories.push(adv);
            })
            .map_err(|e| bad(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        last = idx.version;
    }
    Ok(Json(serde_json::json!({"ok": true, "index_version": last})))
}

async fn stats(State(hub): State<Shared>) -> Json<serde_json::Value> {
    let s = hub.stats.lock().unwrap().clone();
    let total: u64 = s.values().sum();
    Json(serde_json::json!({"ok": true, "total_downloads": total, "files": s}))
}

fn app(hub: Shared) -> Router {
    let max = hub.cfg.max_package_mb * 1024 * 1024;
    Router::new()
        .route("/health", get(health))
        .route("/repo/*rest", get(repo_file))
        .route("/channels/:channel/*rest", get(channel_file))
        .route("/api/v1/search", get(search))
        .route("/api/v1/packages/:name", get(package))
        .route("/api/v1/packages/:name/:version/deprecate", post(deprecate))
        .route(
            "/api/v1/publish",
            post(publish).layer(DefaultBodyLimit::max(max)),
        )
        .route("/api/v1/advisories", post(advisory))
        .route("/api/v1/stats", get(stats))
        .layer(middleware::from_fn_with_state(hub.clone(), rate_limit))
        .with_state(hub)
}

fn usage() -> ! {
    eprintln!(
        "usage:
  yanta-hub init  --data DIR [--name NAME] [--listen ADDR]   create hub.toml and a repository key
  yanta-hub token --config FILE --name NAME [--namespace PAT]... [--publisher-key FILE] [--admin] [--read]
  yanta-hub serve --config FILE"
    );
    std::process::exit(2)
}

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn args_all(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .collect()
}

fn load_config(path: &FsPath) -> HubConfig {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read {}: {e}", path.display());
        std::process::exit(1)
    });
    toml::from_str(&text).unwrap_or_else(|e| {
        eprintln!("invalid {}: {e}", path.display());
        std::process::exit(1)
    })
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("YANTA_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("init") => {
            let data = PathBuf::from(arg(&args, "--data").unwrap_or_else(|| usage()));
            let name = arg(&args, "--name").unwrap_or_else(|| "hub".into());
            let listen = arg(&args, "--listen").unwrap_or_else(|| "0.0.0.0:8440".into());
            std::fs::create_dir_all(data.join("keys")).expect("create data dir");
            let kp = KeyPair::generate(&name).expect("key");
            kp.save(&data.join("keys")).expect("save key");
            let cfg = HubConfig {
                name: name.clone(),
                listen,
                data_dir: data.clone(),
                repo_key: data.join("keys").join(format!("{name}.key")),
                ttl_days: default_ttl(),
                channels: default_channels(),
                private_channels: vec![],
                rate_limit_per_minute: default_rate(),
                max_package_mb: default_max(),
                tokens: vec![],
            };
            std::fs::write(data.join("hub.toml"), toml::to_string_pretty(&cfg).unwrap())
                .expect("write config");
            println!("created {}/hub.toml", data.display());
            println!("repository key {} — clients run:", kp.key_id());
            println!(
                "  yan repo add {name} http(s)://<host>/repo --key {}",
                data.join("keys").join(format!("{name}.pub")).display()
            );
        }
        Some("token") => {
            let path = PathBuf::from(arg(&args, "--config").unwrap_or_else(|| usage()));
            let mut cfg = load_config(&path);
            let name = arg(&args, "--name").unwrap_or_else(|| usage());
            let mut raw = [0u8; 32];
            getrandom::getrandom(&mut raw).expect("random");
            let token = format!("yhub_{}", hex::encode(raw));
            cfg.tokens.retain(|t| t.name != name);
            cfg.tokens.push(TokenEntry {
                name: name.clone(),
                sha256: sha256_hex(token.as_bytes()),
                namespaces: args_all(&args, "--namespace"),
                publisher_key: arg(&args, "--publisher-key").map(PathBuf::from),
                admin: args.iter().any(|a| a == "--admin"),
                read: args.iter().any(|a| a == "--read"),
            });
            std::fs::write(&path, toml::to_string_pretty(&cfg).unwrap()).expect("write config");
            println!("{token}");
            eprintln!("token for {name} created; it is shown only once (restart the hub to apply)");
        }
        Some("serve") => {
            let cfg = load_config(&PathBuf::from(
                arg(&args, "--config").unwrap_or_else(|| usage()),
            ));
            let key = KeyPair::load(&cfg.repo_key).unwrap_or_else(|e| {
                eprintln!("cannot load repository key: {e}");
                std::process::exit(1)
            });
            let stats: BTreeMap<String, u64> = std::fs::read(cfg.data_dir.join("stats.json"))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let hub = Arc::new(Hub {
                cfg: cfg.clone(),
                key,
                lock: tokio::sync::Mutex::new(()),
                stats: Mutex::new(stats),
                buckets: Mutex::new(HashMap::new()),
            });
            for ch in &cfg.channels {
                std::fs::create_dir_all(hub.channel_dir(ch).join("packages")).expect("channel dir");
                if let Err(e) = hub.reindex(ch, |_| {}) {
                    eprintln!("indexing channel {ch} failed: {e}");
                    std::process::exit(1);
                }
            }
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let h2 = hub.clone();
                tokio::spawn(async move {
                    let mut t = tokio::time::interval(std::time::Duration::from_secs(10));
                    loop {
                        t.tick().await;
                        h2.save_stats();
                    }
                });
                // re-sign periodically so metadata never expires while the hub runs
                let h3 = hub.clone();
                tokio::spawn(async move {
                    let mut t = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
                    t.tick().await;
                    loop {
                        t.tick().await;
                        let _g = h3.lock.lock().await;
                        for ch in h3.cfg.channels.clone() {
                            let _ = h3.reindex(&ch, |_| {});
                        }
                    }
                });
                let listener = tokio::net::TcpListener::bind(&cfg.listen)
                    .await
                    .unwrap_or_else(|e| {
                        eprintln!("cannot listen on {}: {e}", cfg.listen);
                        std::process::exit(1)
                    });
                tracing::info!("yanta-hub {} listening on {}", cfg.name, cfg.listen);
                axum::serve(
                    listener,
                    app(hub).into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .expect("server");
            });
        }
        _ => usage(),
    }
}
