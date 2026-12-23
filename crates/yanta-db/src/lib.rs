//! Local SQLite package database.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use yanta_format::FileRecord;

pub const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database encoding error: {0}")]
    Json(#[from] serde_json::Error),
    #[error(
        "database schema version {0} is newer than this Yanta ({SCHEMA_VERSION}); upgrade yan"
    )]
    TooNew(i64),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, DbError>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledPackage {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub repo: String,
    pub store_path: String,
    pub pkg_sha256: String,
    pub explicit: bool,
    pub installed_at: i64,
    /// Full `yanta.toml` of the installed package.
    pub manifest: String,
    #[serde(default)]
    pub signer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxRecord {
    pub id: i64,
    pub started: i64,
    pub finished: Option<i64>,
    pub kind: String,
    pub command: String,
    pub status: String,
    pub gen_from: Option<i64>,
    pub gen_to: Option<i64>,
    pub backend: String,
    pub changes: serde_json::Value,
    pub user: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerationRecord {
    pub id: i64,
    pub created: i64,
    pub txid: Option<i64>,
    pub packages: Vec<InstalledPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoState {
    pub name: String,
    pub index_version: u64,
    pub generated: i64,
    pub expires: i64,
    pub synced: i64,
    pub sha256: String,
}

pub struct Db {
    conn: Connection,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS packages (
    name TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    arch TEXT NOT NULL,
    repo TEXT NOT NULL,
    store_path TEXT NOT NULL,
    pkg_sha256 TEXT NOT NULL,
    explicit INTEGER NOT NULL,
    installed_at INTEGER NOT NULL,
    manifest TEXT NOT NULL,
    signer TEXT
);
CREATE TABLE IF NOT EXISTS files (
    package TEXT NOT NULL,
    path TEXT NOT NULL,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    mode INTEGER NOT NULL,
    sha256 TEXT,
    target TEXT,
    PRIMARY KEY (package, path)
);
CREATE INDEX IF NOT EXISTS files_by_path ON files(path);
CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started INTEGER NOT NULL,
    finished INTEGER,
    kind TEXT NOT NULL,
    command TEXT NOT NULL,
    status TEXT NOT NULL,
    gen_from INTEGER,
    gen_to INTEGER,
    backend TEXT NOT NULL,
    changes TEXT NOT NULL DEFAULT '[]',
    user TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS generations (
    id INTEGER PRIMARY KEY,
    created INTEGER NOT NULL,
    txid INTEGER,
    packages TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pins (name TEXT PRIMARY KEY, spec TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS holds (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS repo_state (
    name TEXT PRIMARY KEY,
    index_version INTEGER NOT NULL,
    generated INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    synced INTEGER NOT NULL,
    sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mirror_stats (
    url TEXT PRIMARY KEY,
    latency_ms INTEGER,
    failures INTEGER NOT NULL DEFAULT 0,
    updated INTEGER NOT NULL
);
"#;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn row_pkg(r: &rusqlite::Row) -> rusqlite::Result<InstalledPackage> {
    Ok(InstalledPackage {
        name: r.get(0)?,
        version: r.get(1)?,
        arch: r.get(2)?,
        repo: r.get(3)?,
        store_path: r.get(4)?,
        pkg_sha256: r.get(5)?,
        explicit: r.get::<_, i64>(6)? != 0,
        installed_at: r.get(7)?,
        manifest: r.get(8)?,
        signer: r.get(9)?,
    })
}

const PKG_COLS: &str =
    "name, version, arch, repo, store_path, pkg_sha256, explicit, installed_at, manifest, signer";

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).map_err(|e| DbError::Other(e.to_string()))?;
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        conn.pragma_update(None, "journal_mode", "WAL").ok();
        conn.pragma_update(None, "synchronous", "FULL")?;
        let ver: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if ver > SCHEMA_VERSION {
            return Err(DbError::TooNew(ver));
        }
        conn.execute_batch(SCHEMA)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Db { conn })
    }

    pub fn integrity_check(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("PRAGMA integrity_check")?;
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows.into_iter().filter(|r| r != "ok").collect())
    }

    // -- meta ---------------------------------------------------------------

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute("INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [key, value])?;
        Ok(())
    }

    pub fn current_generation(&self) -> Result<i64> {
        Ok(self
            .meta("current_generation")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    // -- packages -----------------------------------------------------------

    pub fn installed(&self) -> Result<Vec<InstalledPackage>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {PKG_COLS} FROM packages ORDER BY name"))?;
        let rows = stmt
            .query_map([], row_pkg)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get(&self, name: &str) -> Result<Option<InstalledPackage>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {PKG_COLS} FROM packages WHERE name = ?1"),
                [name],
                row_pkg,
            )
            .optional()?)
    }

    pub fn files_of(&self, name: &str) -> Result<Vec<FileRecord>> {
        let mut stmt = self.conn.prepare("SELECT path, kind, size, mode, sha256, target FROM files WHERE package = ?1 ORDER BY path")?;
        let rows = stmt
            .query_map([name], |r| {
                let kind: String = r.get(1)?;
                Ok(FileRecord {
                    path: r.get(0)?,
                    kind: match kind.as_str() {
                        "dir" => yanta_format::FileKind::Dir,
                        "symlink" => yanta_format::FileKind::Symlink,
                        _ => yanta_format::FileKind::File,
                    },
                    size: r.get::<_, i64>(2)? as u64,
                    mode: r.get::<_, i64>(3)? as u32,
                    sha256: r.get(4)?,
                    target: r.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Which package owns `path` (relative to the package root, e.g. `bin/hello`)?
    pub fn owners_of(&self, path: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT package FROM files WHERE path = ?1 AND kind != 'dir' ORDER BY package",
        )?;
        let rows = stmt
            .query_map([path], |r| r.get(0))?
            .collect::<std::result::Result<Vec<String>, _>>()?;
        Ok(rows)
    }

    /// Atomically replace the installed set and record a new generation.
    pub fn commit_state(
        &mut self,
        packages: &[InstalledPackage],
        files: &BTreeMap<String, Vec<FileRecord>>,
        generation: &GenerationRecord,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM packages", [])?;
        tx.execute("DELETE FROM files", [])?;
        {
            let mut ins = tx.prepare(&format!("INSERT INTO packages ({PKG_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"))?;
            for p in packages {
                ins.execute(params![
                    p.name,
                    p.version,
                    p.arch,
                    p.repo,
                    p.store_path,
                    p.pkg_sha256,
                    p.explicit as i64,
                    p.installed_at,
                    p.manifest,
                    p.signer
                ])?;
            }
            let mut fins = tx.prepare("INSERT OR REPLACE INTO files (package, path, kind, size, mode, sha256, target) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
            for (pkg, list) in files {
                for f in list {
                    let kind = match f.kind {
                        yanta_format::FileKind::Dir => "dir",
                        yanta_format::FileKind::Symlink => "symlink",
                        yanta_format::FileKind::File => "file",
                    };
                    fins.execute(params![
                        pkg,
                        f.path,
                        kind,
                        f.size as i64,
                        f.mode as i64,
                        f.sha256,
                        f.target
                    ])?;
                }
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO generations (id, created, txid, packages) VALUES (?1, ?2, ?3, ?4)",
            params![generation.id, generation.created, generation.txid, serde_json::to_string(&generation.packages)?],
        )?;
        tx.execute(
            "INSERT INTO meta(key, value) VALUES ('current_generation', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [generation.id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn set_explicit(&self, name: &str, explicit: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE packages SET explicit = ?2 WHERE name = ?1",
            params![name, explicit as i64],
        )?;
        Ok(())
    }

    // -- generations --------------------------------------------------------

    pub fn generations(&self) -> Result<Vec<GenerationRecord>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, created, txid, packages FROM generations ORDER BY id")?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(id, created, txid, p)| {
                Ok(GenerationRecord {
                    id,
                    created,
                    txid,
                    packages: serde_json::from_str(&p)?,
                })
            })
            .collect()
    }

    pub fn generation(&self, id: i64) -> Result<Option<GenerationRecord>> {
        Ok(self.generations()?.into_iter().find(|g| g.id == id))
    }

    pub fn delete_generation(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM generations WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn next_generation_id(&self) -> Result<i64> {
        let max: Option<i64> = self
            .conn
            .query_row("SELECT MAX(id) FROM generations", [], |r| r.get(0))?;
        Ok(max.unwrap_or(0) + 1)
    }

    // -- transactions -------------------------------------------------------

    pub fn begin_tx(&self, kind: &str, command: &str, backend: &str) -> Result<i64> {
        let user = std::env::var("SUDO_USER")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_default();
        self.conn.execute(
            "INSERT INTO transactions (started, kind, command, status, backend, user) VALUES (?1, ?2, ?3, 'pending', ?4, ?5)",
            params![now(), kind, command, backend, user],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn finish_tx(
        &self,
        id: i64,
        status: &str,
        gen_from: Option<i64>,
        gen_to: Option<i64>,
        changes: &serde_json::Value,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE transactions SET finished = ?2, status = ?3, gen_from = ?4, gen_to = ?5, changes = ?6 WHERE id = ?1",
            params![id, now(), status, gen_from, gen_to, changes.to_string()],
        )?;
        Ok(())
    }

    pub fn transactions(&self, limit: usize) -> Result<Vec<TxRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, started, finished, kind, command, status, gen_from, gen_to, backend, changes, user FROM transactions ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                let changes: String = r.get(9)?;
                Ok(TxRecord {
                    id: r.get(0)?,
                    started: r.get(1)?,
                    finished: r.get(2)?,
                    kind: r.get(3)?,
                    command: r.get(4)?,
                    status: r.get(5)?,
                    gen_from: r.get(6)?,
                    gen_to: r.get(7)?,
                    backend: r.get(8)?,
                    changes: serde_json::from_str(&changes).unwrap_or(serde_json::Value::Null),
                    user: r.get(10)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn transaction(&self, id: i64) -> Result<Option<TxRecord>> {
        Ok(self
            .transactions(usize::MAX >> 1)?
            .into_iter()
            .find(|t| t.id == id))
    }

    pub fn pending_transactions(&self) -> Result<Vec<TxRecord>> {
        Ok(self
            .transactions(1000)?
            .into_iter()
            .filter(|t| t.status == "pending")
            .collect())
    }

    // -- pins / holds -------------------------------------------------------

    pub fn pins(&self) -> Result<BTreeMap<String, String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, spec FROM pins ORDER BY name")?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
        Ok(rows)
    }

    pub fn pin(&self, name: &str, spec: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pins (name, spec) VALUES (?1, ?2)",
            [name, spec],
        )?;
        Ok(())
    }

    pub fn unpin(&self, name: &str) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM pins WHERE name = ?1", [name])?
            > 0)
    }

    pub fn holds(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("SELECT name FROM holds ORDER BY name")?;
        let rows = stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<Vec<String>, _>>()?;
        Ok(rows)
    }

    pub fn hold(&self, name: &str) -> Result<()> {
        self.conn
            .execute("INSERT OR IGNORE INTO holds (name) VALUES (?1)", [name])?;
        Ok(())
    }

    pub fn unhold(&self, name: &str) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM holds WHERE name = ?1", [name])?
            > 0)
    }

    // -- repositories / mirrors ---------------------------------------------

    pub fn repo_state(&self, name: &str) -> Result<Option<RepoState>> {
        Ok(self
            .conn
            .query_row(
                "SELECT name, index_version, generated, expires, synced, sha256 FROM repo_state WHERE name = ?1",
                [name],
                |r| {
                    Ok(RepoState {
                        name: r.get(0)?,
                        index_version: r.get::<_, i64>(1)? as u64,
                        generated: r.get(2)?,
                        expires: r.get(3)?,
                        synced: r.get(4)?,
                        sha256: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn set_repo_state(&self, s: &RepoState) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO repo_state (name, index_version, generated, expires, synced, sha256) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![s.name, s.index_version as i64, s.generated, s.expires, s.synced, s.sha256],
        )?;
        Ok(())
    }

    pub fn delete_repo_state(&self, name: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM repo_state WHERE name = ?1", [name])?;
        Ok(())
    }

    pub fn record_mirror(&self, url: &str, latency_ms: Option<u64>, failed: bool) -> Result<()> {
        self.conn.execute(
            "INSERT INTO mirror_stats (url, latency_ms, failures, updated) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(url) DO UPDATE SET latency_ms = COALESCE(excluded.latency_ms, latency_ms),
             failures = failures + excluded.failures, updated = excluded.updated",
            params![url, latency_ms.map(|v| v as i64), failed as i64, now()],
        )?;
        Ok(())
    }

    pub fn mirror_stats(&self) -> Result<BTreeMap<String, (Option<u64>, u64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT url, latency_ms, failures FROM mirror_stats")?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    (
                        r.get::<_, Option<i64>>(1)?.map(|v| v as u64),
                        r.get::<_, i64>(2)? as u64,
                    ),
                ))
            })?
            .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, v: &str) -> InstalledPackage {
        InstalledPackage {
            name: name.into(),
            version: v.into(),
            arch: "x86_64".into(),
            repo: "main".into(),
            store_path: format!("/store/{name}"),
            pkg_sha256: "00".repeat(32),
            explicit: true,
            installed_at: 1,
            manifest: String::new(),
            signer: None,
        }
    }

    #[test]
    fn state_generations_and_tx() {
        let mut db = Db::open_in_memory().unwrap();
        let tx = db.begin_tx("install", "yan install a", "yanta").unwrap();
        let mut files = BTreeMap::new();
        files.insert(
            "a".to_string(),
            vec![FileRecord {
                path: "bin/a".into(),
                kind: yanta_format::FileKind::File,
                size: 3,
                mode: 0o755,
                sha256: Some("x".into()),
                target: None,
            }],
        );
        let g = GenerationRecord {
            id: db.next_generation_id().unwrap(),
            created: 1,
            txid: Some(tx),
            packages: vec![pkg("a", "1.0")],
        };
        db.commit_state(&g.packages, &files, &g).unwrap();
        db.finish_tx(
            tx,
            "committed",
            Some(0),
            Some(1),
            &serde_json::json!([{"install": "a"}]),
        )
        .unwrap();
        assert_eq!(db.current_generation().unwrap(), 1);
        assert_eq!(db.installed().unwrap().len(), 1);
        assert_eq!(db.owners_of("bin/a").unwrap(), vec!["a"]);
        assert_eq!(db.transactions(10).unwrap()[0].status, "committed");
        assert_eq!(db.next_generation_id().unwrap(), 2);
        db.pin("a", "<2").unwrap();
        db.hold("a").unwrap();
        assert_eq!(db.pins().unwrap()["a"], "<2");
        assert!(db.unhold("a").unwrap());
        assert!(db.integrity_check().unwrap().is_empty());
    }
}
