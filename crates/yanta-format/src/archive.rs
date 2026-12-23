//! Reading, verifying, extracting and writing `.yanpkg` archives.

use crate::manifest::Manifest;
use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Limits applied while reading and extracting untrusted packages.
#[derive(Debug, Clone)]
pub struct ExtractLimits {
    /// Maximum size of the `.yanpkg` payload member.
    pub max_payload_bytes: u64,
    /// Absolute cap on decompressed payload size.
    pub max_unpacked_bytes: u64,
    /// Maximum decompression ratio (decompressed / compressed), guards against bombs.
    pub max_ratio: u64,
    pub max_entries: u64,
    pub max_path_len: usize,
    /// Keep setuid/setgid bits (otherwise they are stripped with a warning).
    pub allow_setid: bool,
    /// Allow absolute symlink targets (never followed during extraction).
    pub allow_absolute_symlinks: bool,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        ExtractLimits {
            max_payload_bytes: 8 << 30,
            max_unpacked_bytes: 32 << 30,
            max_ratio: 250,
            max_entries: 1_000_000,
            max_path_len: 4096,
            allow_setid: false,
            allow_absolute_symlinks: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    File,
    Dir,
    Symlink,
}

/// One payload entry, as recorded in the database for ownership and verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    pub path: String,
    pub kind: FileKind,
    pub size: u64,
    pub mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExtractOutcome {
    pub files: Vec<FileRecord>,
    pub warnings: Vec<String>,
}

struct Member {
    offset: u64,
    size: u64,
    data: Option<Vec<u8>>,
}

fn member_limit(name: &str) -> Option<u64> {
    match name {
        MANIFEST | DEPENDENCIES | PROVENANCE | LICENSE => Some(1 << 20),
        SBOM => Some(16 << 20),
        CHECKSUMS => Some(64 << 10),
        SIGNATURE => Some(4 << 10),
        PAYLOAD => Some(u64::MAX),
        n if HookKind::from_member(n).is_some() => Some(256 << 10),
        _ => None,
    }
}

/// An opened `.yanpkg` file. Small members are held in memory; the payload is
/// read on demand from its offset in the file.
pub struct PackageFile {
    path: PathBuf,
    pub manifest: Manifest,
    members: BTreeMap<String, Member>,
    order: Vec<String>,
}

impl std::fmt::Debug for PackageFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageFile")
            .field("path", &self.path)
            .field("members", &self.order)
            .finish()
    }
}

impl PackageFile {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_limits(path, &ExtractLimits::default())
    }

    pub fn open_with_limits(path: &Path, limits: &ExtractLimits) -> Result<Self> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let mut ar = tar::Archive::new(BufReader::new(file));
        let mut members = BTreeMap::new();
        let mut order = Vec::new();
        for entry in ar.entries()? {
            let mut entry = entry?;
            let et = entry.header().entry_type();
            let name = String::from_utf8(entry.path_bytes().into_owned())
                .map_err(|_| FormatError::InvalidArchive("non UTF-8 member name".into()))?;
            if !(et.is_file() || et == tar::EntryType::Continuous) {
                if et.is_dir() && name.trim_end_matches('/') == "scripts" {
                    continue;
                }
                return Err(FormatError::InvalidArchive(format!(
                    "member {name:?} is not a regular file"
                )));
            }
            let limit = member_limit(&name).ok_or_else(|| {
                FormatError::InvalidArchive(format!("unexpected member {name:?}"))
            })?;
            if members.contains_key(&name) {
                return Err(FormatError::InvalidArchive(format!(
                    "duplicate member {name:?}"
                )));
            }
            if order.is_empty() && name != MANIFEST {
                return Err(FormatError::InvalidArchive(
                    "yanta.toml must be the first member".into(),
                ));
            }
            let size = entry.header().size()?;
            let offset = entry.raw_file_position();
            if offset
                .checked_add(size)
                .map(|end| end > file_len)
                .unwrap_or(true)
            {
                return Err(FormatError::InvalidArchive(format!(
                    "member {name:?} is truncated"
                )));
            }
            let data = if name == PAYLOAD {
                if size > limits.max_payload_bytes {
                    return Err(FormatError::LimitExceeded(format!(
                        "payload is {size} bytes"
                    )));
                }
                None
            } else {
                if size > limit {
                    return Err(FormatError::LimitExceeded(format!(
                        "member {name:?} is {size} bytes"
                    )));
                }
                let mut buf = Vec::with_capacity(size as usize);
                (&mut entry).take(size).read_to_end(&mut buf)?;
                Some(buf)
            };
            order.push(name.clone());
            members.insert(name, Member { offset, size, data });
        }
        for required in [MANIFEST, DEPENDENCIES, PAYLOAD, CHECKSUMS] {
            if !members.contains_key(required) {
                return Err(FormatError::InvalidArchive(format!(
                    "missing required member {required}"
                )));
            }
        }
        let manifest_text =
            std::str::from_utf8(members[MANIFEST].data.as_deref().unwrap_or_default())
                .map_err(|_| FormatError::InvalidManifest("yanta.toml is not UTF-8".into()))?;
        let manifest = Manifest::from_toml(manifest_text)?;

        // dependencies.toml must agree with the manifest.
        let deps_text =
            std::str::from_utf8(members[DEPENDENCIES].data.as_deref().unwrap_or_default())
                .map_err(|_| {
                    FormatError::InvalidArchive("dependencies.toml is not UTF-8".into())
                })?;
        let given: toml::Value = toml::from_str(deps_text)
            .map_err(|e| FormatError::InvalidArchive(format!("dependencies.toml: {e}")))?;
        let expected: toml::Value = toml::from_str(&manifest.dependencies_toml()?)
            .map_err(|e| FormatError::InvalidArchive(e.to_string()))?;
        if given != expected {
            return Err(FormatError::InvalidArchive(
                "dependencies.toml does not match yanta.toml".into(),
            ));
        }
        Ok(PackageFile {
            path: path.to_path_buf(),
            manifest,
            members,
            order,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn member_names(&self) -> &[String] {
        &self.order
    }

    pub fn member_bytes(&self, name: &str) -> Option<&[u8]> {
        self.members.get(name).and_then(|m| m.data.as_deref())
    }

    pub fn payload_size(&self) -> u64 {
        self.members[PAYLOAD].size
    }

    pub fn scripts(&self) -> BTreeMap<HookKind, Vec<u8>> {
        HookKind::ALL
            .into_iter()
            .filter_map(|h| self.member_bytes(h.member_name()).map(|b| (h, b.to_vec())))
            .collect()
    }

    pub fn signature(&self) -> Result<Option<SignatureBlock>> {
        match self.member_bytes(SIGNATURE) {
            None => Ok(None),
            Some(b) => {
                let s = std::str::from_utf8(b)
                    .map_err(|_| FormatError::InvalidArchive("signature not UTF-8".into()))?;
                Ok(Some(SignatureBlock::from_toml(s)?))
            }
        }
    }

    /// Raw bytes of `checksums.sha256` (the signed message body).
    pub fn checksums_bytes(&self) -> &[u8] {
        self.member_bytes(CHECKSUMS).unwrap_or_default()
    }

    fn payload_reader(&self) -> Result<impl Read> {
        let m = &self.members[PAYLOAD];
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(m.offset))?;
        Ok(BufReader::new(f.take(m.size)))
    }

    /// Recompute the SHA-256 of every member except the checksum and signature files.
    pub fn compute_member_hashes(&self) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for (name, m) in &self.members {
            if name == CHECKSUMS || name == SIGNATURE {
                continue;
            }
            let h = match &m.data {
                Some(d) => sha256_hex(d),
                None => sha256_reader(self.payload_reader()?)?.0,
            };
            out.insert(name.clone(), h);
        }
        Ok(out)
    }

    /// Verify `checksums.sha256` covers exactly the archive's members and matches.
    pub fn verify_checksums(&self) -> Result<Checksums> {
        let text = std::str::from_utf8(self.checksums_bytes())
            .map_err(|_| FormatError::InvalidArchive("checksums not UTF-8".into()))?;
        let listed = Checksums::parse(text)?;
        let actual = self.compute_member_hashes()?;
        for (name, h) in &actual {
            match listed.0.get(name) {
                None => {
                    return Err(FormatError::InvalidArchive(format!(
                        "member {name} is not covered by checksums"
                    )))
                }
                Some(exp) if exp != h => {
                    return Err(FormatError::ChecksumMismatch {
                        member: name.clone(),
                        expected: exp.clone(),
                        actual: h.clone(),
                    })
                }
                _ => {}
            }
        }
        if let Some(extra) = listed.0.keys().find(|k| !actual.contains_key(*k)) {
            return Err(FormatError::InvalidArchive(format!(
                "checksums list a missing member {extra}"
            )));
        }
        Ok(listed)
    }

    fn unpack_limit(&self, limits: &ExtractLimits) -> u64 {
        let by_ratio = self
            .payload_size()
            .saturating_mul(limits.max_ratio)
            .saturating_add(64 << 20);
        by_ratio.min(limits.max_unpacked_bytes)
    }

    /// List payload entries (with hashes) without writing anything to disk.
    pub fn list_payload(&self, limits: &ExtractLimits) -> Result<Vec<FileRecord>> {
        let dec = zstd::stream::read::Decoder::new(self.payload_reader()?)?;
        let mut ar = tar::Archive::new(LimitReader::new(dec, self.unpack_limit(limits)));
        let mut out = Vec::new();
        for (count, entry) in ar.entries()?.enumerate() {
            if count as u64 >= limits.max_entries {
                return Err(FormatError::LimitExceeded(
                    "too many payload entries".into(),
                ));
            }
            let mut entry = entry?;
            let rel = sanitize_path(&entry.path()?, limits)?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let path = path_string(&rel)?;
            let mode = entry.header().mode()? & 0o7777;
            let et = entry.header().entry_type();
            let rec = if et.is_dir() {
                FileRecord {
                    path,
                    kind: FileKind::Dir,
                    size: 0,
                    mode,
                    sha256: None,
                    target: None,
                }
            } else if et.is_symlink() {
                let t = entry
                    .link_name()?
                    .map(|t| t.to_string_lossy().into_owned())
                    .unwrap_or_default();
                FileRecord {
                    path,
                    kind: FileKind::Symlink,
                    size: 0,
                    mode: 0o777,
                    sha256: None,
                    target: Some(t),
                }
            } else if et.is_file() || et == tar::EntryType::Continuous {
                let (h, size) = sha256_reader(&mut entry)?;
                FileRecord {
                    path,
                    kind: FileKind::File,
                    size,
                    mode,
                    sha256: Some(h),
                    target: None,
                }
            } else {
                continue;
            };
            out.push(rec);
        }
        Ok(out)
    }

    /// Safely extract the payload into `dest`, which must be an empty directory.
    ///
    /// Rejects absolute paths, `..`, entries written through symlinks,
    /// symlinks escaping `dest`, device nodes, FIFOs, duplicates and
    /// oversized/over-compressed payloads. Strips setuid/setgid bits by default.
    pub fn extract_payload(&self, dest: &Path, limits: &ExtractLimits) -> Result<ExtractOutcome> {
        if fs::read_dir(dest)?.next().is_some() {
            return Err(FormatError::InvalidArchive(format!(
                "extraction target {} is not empty",
                dest.display()
            )));
        }
        let dec = zstd::stream::read::Decoder::new(self.payload_reader()?)?;
        let mut ar = tar::Archive::new(LimitReader::new(dec, self.unpack_limit(limits)));
        let mut outcome = ExtractOutcome::default();
        let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
        let mut hashes: HashMap<PathBuf, (String, u64, u32)> = HashMap::new();
        for (count, entry) in ar.entries()?.enumerate() {
            if count as u64 >= limits.max_entries {
                return Err(FormatError::LimitExceeded(
                    "too many payload entries".into(),
                ));
            }
            let mut entry = entry?;
            let raw_path = entry.path()?.into_owned();
            let rel = sanitize_path(&raw_path, limits)?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let path_str = path_string(&rel)?;
            let unsafe_entry = |reason: &str| FormatError::UnsafeEntry {
                path: path_str.clone(),
                reason: reason.to_string(),
            };
            check_parents(dest, &rel).map_err(|r| unsafe_entry(&r))?;
            let target = dest.join(&rel);
            let existing = fs::symlink_metadata(&target).ok();
            let et = entry.header().entry_type();
            let mut mode = entry.header().mode()? & 0o7777;
            if mode & 0o6000 != 0 && !limits.allow_setid {
                outcome
                    .warnings
                    .push(format!("stripped setuid/setgid bit from {path_str}"));
                mode &= !0o6000;
            }
            mode &= !0o1000; // never keep sticky bits
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            if et.is_dir() {
                match existing {
                    Some(m) if m.is_dir() => {}
                    Some(_) => return Err(unsafe_entry("directory replaces an existing entry")),
                    None => fs::create_dir(&target)?,
                }
                dir_modes.push((target.clone(), (mode & 0o7777) | 0o700));
                outcome.files.push(FileRecord {
                    path: path_str,
                    kind: FileKind::Dir,
                    size: 0,
                    mode,
                    sha256: None,
                    target: None,
                });
            } else if existing.is_some() {
                return Err(unsafe_entry("duplicate entry"));
            } else if et.is_file() || et == tar::EntryType::Continuous {
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&target)?;
                let (h, size) = copy_hashing(&mut entry, &mut out)?;
                out.sync_data().ok();
                drop(out);
                fs::set_permissions(&target, fs::Permissions::from_mode(mode | 0o400))?;
                hashes.insert(rel.clone(), (h.clone(), size, mode));
                outcome.files.push(FileRecord {
                    path: path_str,
                    kind: FileKind::File,
                    size,
                    mode,
                    sha256: Some(h),
                    target: None,
                });
            } else if et.is_symlink() {
                let link = entry
                    .link_name()?
                    .ok_or_else(|| unsafe_entry("symlink without target"))?
                    .into_owned();
                check_symlink_target(&rel, &link, limits).map_err(|r| unsafe_entry(&r))?;
                std::os::unix::fs::symlink(&link, &target)?;
                outcome.files.push(FileRecord {
                    path: path_str,
                    kind: FileKind::Symlink,
                    size: 0,
                    mode: 0o777,
                    sha256: None,
                    target: Some(link.to_string_lossy().into_owned()),
                });
            } else if et.is_hard_link() {
                let link = entry
                    .link_name()?
                    .ok_or_else(|| unsafe_entry("hard link without target"))?
                    .into_owned();
                let src_rel = sanitize_path(&link, limits)?;
                check_parents(dest, &src_rel).map_err(|r| unsafe_entry(&r))?;
                let (h, size, m) = hashes
                    .get(&src_rel)
                    .cloned()
                    .ok_or_else(|| unsafe_entry("hard link to unknown file"))?;
                fs::hard_link(dest.join(&src_rel), &target)?;
                outcome.files.push(FileRecord {
                    path: path_str,
                    kind: FileKind::File,
                    size,
                    mode: m,
                    sha256: Some(h),
                    target: None,
                });
            } else {
                return Err(unsafe_entry(&format!("unsupported entry type {:?}", et)));
            }
        }
        for (dir, mode) in dir_modes.into_iter().rev() {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode))?;
        }
        Ok(outcome)
    }
}

fn path_string(p: &Path) -> Result<String> {
    p.to_str()
        .map(|s| s.to_string())
        .ok_or_else(|| FormatError::UnsafeEntry {
            path: p.to_string_lossy().into_owned(),
            reason: "non UTF-8 path".into(),
        })
}

/// Normalise an archive path to a relative path of normal components.
pub fn sanitize_path(raw: &Path, limits: &ExtractLimits) -> Result<PathBuf> {
    let s = raw.to_string_lossy();
    let bad = |reason: &str| FormatError::UnsafeEntry {
        path: s.to_string(),
        reason: reason.to_string(),
    };
    if s.len() > limits.max_path_len {
        return Err(bad("path too long"));
    }
    if s.contains('\0') {
        return Err(bad("NUL byte in path"));
    }
    let mut out = PathBuf::new();
    for c in raw.components() {
        match c {
            Component::Normal(p) => {
                if p.len() > 255 {
                    return Err(bad("path component too long"));
                }
                out.push(p)
            }
            Component::CurDir => {}
            Component::ParentDir => return Err(bad("path traversal (..)")),
            Component::RootDir | Component::Prefix(_) => return Err(bad("absolute path")),
        }
    }
    Ok(out)
}

/// Refuse to write through a symlink or a non-directory parent.
fn check_parents(dest: &Path, rel: &Path) -> std::result::Result<(), String> {
    let mut cur = dest.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for c in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err("parent directory is a symlink".into())
            }
            Ok(m) if !m.is_dir() => return Err("parent is not a directory".into()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// A symlink at `link_path` (relative to the package root) may only point inside the root.
pub fn check_symlink_target(
    link_path: &Path,
    target: &Path,
    limits: &ExtractLimits,
) -> std::result::Result<(), String> {
    let t = target.to_string_lossy();
    if t.is_empty() || t.contains('\0') {
        return Err("empty or invalid symlink target".into());
    }
    if target.is_absolute() {
        return if limits.allow_absolute_symlinks {
            Ok(())
        } else {
            Err(format!("absolute symlink target {t:?}"))
        };
    }
    let mut depth: i64 = link_path.components().count() as i64 - 1;
    for c in target.components() {
        match c {
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(format!("symlink target {t:?} escapes the package root"));
                }
            }
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            _ => return Err(format!("invalid symlink target {t:?}")),
        }
    }
    Ok(())
}

fn copy_hashing<R: Read, W: Write>(r: &mut R, w: &mut W) -> io::Result<(String, u64)> {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        w.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok((hex::encode(h.finalize()), total))
}

/// Errors once more than `limit` bytes have been read (decompression-bomb guard).
struct LimitReader<R> {
    inner: R,
    read: u64,
    limit: u64,
}

impl<R> LimitReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        LimitReader {
            inner,
            read: 0,
            limit,
        }
    }
}

impl<R: Read> Read for LimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read > self.limit {
            return Err(io::Error::other(format!(
                "decompressed payload exceeds limit of {} bytes",
                self.limit
            )));
        }
        Ok(n)
    }
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

/// Signs `PACKAGE_SIGNING_CONTEXT || checksums.sha256`.
pub type Signer<'a> = &'a dyn Fn(&[u8]) -> std::result::Result<SignatureBlock, String>;

#[derive(Debug, Clone, Serialize)]
pub struct WrittenPackage {
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub installed_size: u64,
    pub files: usize,
    pub signed_by: Option<String>,
}

/// Builds a deterministic `.yanpkg` from a staging directory.
pub struct PackageWriter {
    pub manifest: Manifest,
    pub payload_dir: PathBuf,
    pub scripts: BTreeMap<HookKind, Vec<u8>>,
    pub license: Option<Vec<u8>>,
    pub sbom: Option<Vec<u8>>,
    pub provenance: Option<Vec<u8>>,
    pub compression_level: i32,
    pub source_date_epoch: u64,
}

/// Scan a staging directory into sorted payload records (with hashes).
pub fn scan_payload_dir(dir: &Path) -> Result<Vec<FileRecord>> {
    let limits = ExtractLimits::default();
    let mut out = Vec::new();
    for entry in walkdir::WalkDir::new(dir)
        .follow_links(false)
        .sort_by_file_name()
        .min_depth(1)
    {
        let entry = entry.map_err(|e| FormatError::Io(io::Error::other(e.to_string())))?;
        let rel = entry.path().strip_prefix(dir).expect("walkdir prefix");
        let path = path_string(rel)?;
        let meta = entry.path().symlink_metadata()?;
        let ft = meta.file_type();
        let perm = meta.permissions().mode();
        if ft.is_symlink() {
            let target = fs::read_link(entry.path())?;
            check_symlink_target(rel, &target, &limits).map_err(|reason| {
                FormatError::UnsafeEntry {
                    path: path.clone(),
                    reason,
                }
            })?;
            out.push(FileRecord {
                path,
                kind: FileKind::Symlink,
                size: 0,
                mode: 0o777,
                sha256: None,
                target: Some(target.to_string_lossy().into_owned()),
            });
        } else if ft.is_dir() {
            out.push(FileRecord {
                path,
                kind: FileKind::Dir,
                size: 0,
                mode: 0o755,
                sha256: None,
                target: None,
            });
        } else if ft.is_file() {
            let (h, size) = sha256_file(entry.path())?;
            let mode = if perm & 0o111 != 0 { 0o755 } else { 0o644 };
            out.push(FileRecord {
                path,
                kind: FileKind::File,
                size,
                mode,
                sha256: Some(h),
                target: None,
            });
        } else {
            return Err(FormatError::UnsafeEntry {
                path,
                reason: "special files are not allowed in packages".into(),
            });
        }
    }
    Ok(out)
}

impl PackageWriter {
    pub fn new(manifest: Manifest, payload_dir: impl Into<PathBuf>) -> Self {
        PackageWriter {
            manifest,
            payload_dir: payload_dir.into(),
            scripts: BTreeMap::new(),
            license: None,
            sbom: None,
            provenance: None,
            compression_level: 19,
            source_date_epoch: 0,
        }
    }

    fn header(&self, size: u64, mode: u32, et: tar::EntryType) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_size(size);
        h.set_mode(mode);
        h.set_mtime(self.source_date_epoch);
        h.set_uid(0);
        h.set_gid(0);
        h.set_entry_type(et);
        h
    }

    pub fn write(mut self, out: &Path, signer: Option<Signer<'_>>) -> Result<WrittenPackage> {
        let records = scan_payload_dir(&self.payload_dir)?;
        let installed_size: u64 = records.iter().map(|r| r.size).sum();
        self.manifest.package.installed_size = Some(installed_size);
        self.manifest.normalise();
        self.manifest.validate()?;
        let manifest_toml = self.manifest.to_toml()?;
        let deps_toml = self.manifest.dependencies_toml()?;

        let parent = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;

        // 1. payload.tar.zst
        let payload_tmp = tempfile::NamedTempFile::new_in(parent)?;
        {
            let enc =
                zstd::stream::write::Encoder::new(payload_tmp.reopen()?, self.compression_level)?;
            let mut tb = tar::Builder::new(enc);
            for r in &records {
                match r.kind {
                    FileKind::Dir => {
                        let mut h = self.header(0, r.mode, tar::EntryType::Directory);
                        tb.append_data(&mut h, &r.path, io::empty())?;
                    }
                    FileKind::File => {
                        let mut h = self.header(r.size, r.mode, tar::EntryType::Regular);
                        tb.append_data(
                            &mut h,
                            &r.path,
                            File::open(self.payload_dir.join(&r.path))?,
                        )?;
                    }
                    FileKind::Symlink => {
                        let mut h = self.header(0, 0o777, tar::EntryType::Symlink);
                        tb.append_link(&mut h, &r.path, r.target.as_deref().unwrap_or_default())?;
                    }
                }
            }
            let enc = tb.into_inner()?;
            let mut f = enc.finish()?;
            f.flush()?;
            f.sync_all()?;
        }

        // 2. checksums
        let mut small: Vec<(&str, Vec<u8>)> = vec![
            (MANIFEST, manifest_toml.into_bytes()),
            (DEPENDENCIES, deps_toml.into_bytes()),
        ];
        if let Some(s) = self.sbom.take() {
            small.push((SBOM, s));
        }
        if let Some(p) = self.provenance.take() {
            small.push((PROVENANCE, p));
        }
        if let Some(l) = self.license.take() {
            small.push((LICENSE, l));
        }
        let scripts = std::mem::take(&mut self.scripts);
        for (k, body) in &scripts {
            small.push((k.member_name(), body.clone()));
        }
        let mut sums = Checksums::default();
        for (name, data) in &small {
            sums.0.insert(name.to_string(), sha256_hex(data));
        }
        let (payload_hash, payload_len) = sha256_file(payload_tmp.path())?;
        sums.0.insert(PAYLOAD.to_string(), payload_hash);
        let checksums = sums.render().into_bytes();

        // 3. signature
        let signature = match signer {
            Some(sign) => {
                let mut msg = PACKAGE_SIGNING_CONTEXT.to_vec();
                msg.extend_from_slice(&checksums);
                Some(
                    sign(&msg)
                        .map_err(|e| FormatError::InvalidArchive(format!("signing failed: {e}")))?,
                )
            }
            None => None,
        };

        // 4. outer archive, fixed member order
        let out_tmp = tempfile::NamedTempFile::new_in(parent)?;
        {
            let mut tb = tar::Builder::new(io::BufWriter::new(out_tmp.reopen()?));
            let put = |tb: &mut tar::Builder<_>, name: &str, data: &[u8]| -> io::Result<()> {
                let mut h = self.header(data.len() as u64, 0o644, tar::EntryType::Regular);
                tb.append_data(&mut h, name, data)
            };
            put(&mut tb, small[0].0, &small[0].1)?;
            put(&mut tb, small[1].0, &small[1].1)?;
            let mut h = self.header(payload_len, 0o644, tar::EntryType::Regular);
            tb.append_data(&mut h, PAYLOAD, File::open(payload_tmp.path())?)?;
            for (name, data) in small.iter().skip(2) {
                put(&mut tb, name, data)?;
            }
            put(&mut tb, CHECKSUMS, &checksums)?;
            if let Some(sig) = &signature {
                put(&mut tb, SIGNATURE, sig.to_toml().as_bytes())?;
            }
            let mut w = tb.into_inner()?;
            w.flush()?;
            w.get_ref().sync_all()?;
        }
        out_tmp.persist(out).map_err(|e| FormatError::Io(e.error))?;
        let (sha256, size) = sha256_file(out)?;
        Ok(WrittenPackage {
            path: out.to_path_buf(),
            sha256,
            size,
            installed_size,
            files: records.iter().filter(|r| r.kind != FileKind::Dir).count(),
            signed_by: signature.map(|s| s.key_id),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(name: &str) -> Manifest {
        Manifest::from_toml(&format!(
            "[package]\nname = \"{name}\"\nversion = \"1.0.0\"\ndescription = \"t\"\n[dependencies]\nlibz = \">=1\"\n"
        ))
        .unwrap()
    }

    fn build(dir: &Path) -> PathBuf {
        let stage = dir.join("stage");
        fs::create_dir_all(stage.join("bin")).unwrap();
        fs::write(stage.join("bin/hello"), b"#!/bin/sh\necho hello\n").unwrap();
        fs::set_permissions(stage.join("bin/hello"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir_all(stage.join("share/doc")).unwrap();
        fs::write(stage.join("share/doc/README"), b"docs").unwrap();
        std::os::unix::fs::symlink("hello", stage.join("bin/hi")).unwrap();
        let mut w = PackageWriter::new(manifest("hello"), &stage);
        w.scripts
            .insert(HookKind::PostInstall, b"echo installed\n".to_vec());
        let out = dir.join("hello.yanpkg");
        let signer = |msg: &[u8]| -> std::result::Result<SignatureBlock, String> {
            Ok(SignatureBlock {
                algorithm: "ed25519".into(),
                key_id: "test".into(),
                signature: sha256_hex(msg),
                signed_at: 0,
            })
        };
        let written = w.write(&out, Some(&signer)).unwrap();
        assert_eq!(written.files, 3);
        out
    }

    #[test]
    fn roundtrip_and_extract() {
        let tmp = tempfile::tempdir().unwrap();
        let out = build(tmp.path());
        let pkg = PackageFile::open(&out).unwrap();
        assert_eq!(pkg.manifest.package.name, "hello");
        assert_eq!(pkg.member_names()[0], MANIFEST);
        pkg.verify_checksums().unwrap();
        assert!(pkg.signature().unwrap().is_some());
        assert_eq!(pkg.scripts().len(), 1);
        let dest = tmp.path().join("x");
        fs::create_dir(&dest).unwrap();
        let outcome = pkg
            .extract_payload(&dest, &ExtractLimits::default())
            .unwrap();
        assert_eq!(
            fs::read(dest.join("bin/hello")).unwrap(),
            b"#!/bin/sh\necho hello\n"
        );
        assert_eq!(
            fs::read_link(dest.join("bin/hi")).unwrap(),
            PathBuf::from("hello")
        );
        assert!(outcome.files.iter().any(|f| f.path == "share/doc/README"));
        let listed = pkg.list_payload(&ExtractLimits::default()).unwrap();
        assert_eq!(listed.len(), outcome.files.len());
    }

    #[test]
    fn deterministic_output() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let pa = build(a.path());
        let pb = build(b.path());
        assert_eq!(sha256_file(&pa).unwrap().0, sha256_file(&pb).unwrap().0);
    }

    #[test]
    fn detects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let out = build(tmp.path());
        let mut bytes = fs::read(&out).unwrap();
        // Flip a byte inside the payload region (after the first two 512-byte headers + data).
        let pkg = PackageFile::open(&out).unwrap();
        let off = pkg.members[PAYLOAD].offset as usize + 20;
        bytes[off] ^= 0xff;
        fs::write(&out, &bytes).unwrap();
        let pkg = PackageFile::open(&out).unwrap();
        assert!(matches!(
            pkg.verify_checksums(),
            Err(FormatError::ChecksumMismatch { .. })
        ));
    }

    /// Build a raw outer package around a hand-crafted payload tar.
    fn craft(dir: &Path, payload_tar: Vec<u8>) -> PathBuf {
        let m = manifest("evil");
        let payload = zstd::encode_all(&payload_tar[..], 3).unwrap();
        let mtoml = m.to_toml().unwrap();
        let dtoml = m.dependencies_toml().unwrap();
        let mut sums = Checksums::default();
        sums.0.insert(MANIFEST.into(), sha256_hex(mtoml.as_bytes()));
        sums.0
            .insert(DEPENDENCIES.into(), sha256_hex(dtoml.as_bytes()));
        sums.0.insert(PAYLOAD.into(), sha256_hex(&payload));
        let out = dir.join("evil.yanpkg");
        let mut tb = tar::Builder::new(File::create(&out).unwrap());
        for (n, d) in [
            (MANIFEST, mtoml.as_bytes()),
            (DEPENDENCIES, dtoml.as_bytes()),
            (PAYLOAD, &payload[..]),
            (CHECKSUMS, sums.render().as_bytes()),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(d.len() as u64);
            h.set_mode(0o644);
            tb.append_data(&mut h, n, d).unwrap();
        }
        tb.finish().unwrap();
        out
    }

    fn raw_entry(
        tb: &mut tar::Builder<Vec<u8>>,
        path: &str,
        et: tar::EntryType,
        data: &[u8],
        link: Option<&str>,
    ) {
        let mut h = tar::Header::new_old();
        {
            let name = &mut h.as_old_mut().name;
            name[..path.len()].copy_from_slice(path.as_bytes());
        }
        h.set_entry_type(et);
        h.set_size(data.len() as u64);
        h.set_mode(0o4755);
        if let Some(l) = link {
            h.set_link_name(l).unwrap();
        }
        h.set_cksum();
        tb.append(&h, data).unwrap();
    }

    fn try_extract(
        entries: &[(&str, tar::EntryType, &[u8], Option<&str>)],
    ) -> Result<ExtractOutcome> {
        let tmp = tempfile::tempdir().unwrap();
        let mut tb = tar::Builder::new(Vec::new());
        for (p, et, d, l) in entries {
            raw_entry(&mut tb, p, *et, d, *l);
        }
        let out = craft(tmp.path(), tb.into_inner().unwrap());
        let pkg = PackageFile::open(&out).unwrap();
        pkg.verify_checksums().unwrap();
        let dest = tmp.path().join("dest");
        fs::create_dir(&dest).unwrap();
        let r = pkg.extract_payload(&dest, &ExtractLimits::default());
        assert!(!tmp.path().join("escaped").exists());
        r
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(matches!(
            try_extract(&[("../escaped", tar::EntryType::Regular, b"x", None)]),
            Err(FormatError::UnsafeEntry { .. })
        ));
        assert!(matches!(
            try_extract(&[("/tmp/escaped", tar::EntryType::Regular, b"x", None)]),
            Err(FormatError::UnsafeEntry { .. })
        ));
    }

    #[test]
    fn rejects_symlink_escape() {
        assert!(
            try_extract(&[("link", tar::EntryType::Symlink, b"", Some("../escaped"))]).is_err()
        );
        assert!(try_extract(&[("link", tar::EntryType::Symlink, b"", Some("/etc"))]).is_err());
        // write-through-symlink: s -> . then s/s/l -> ../../escaped (lexically fine, really escapes)
        assert!(try_extract(&[
            ("s", tar::EntryType::Symlink, b"", Some(".")),
            ("s/s/l", tar::EntryType::Symlink, b"", Some("../../escaped")),
        ])
        .is_err());
        assert!(try_extract(&[
            ("d", tar::EntryType::Symlink, b"", Some("sub")),
            ("d/file", tar::EntryType::Regular, b"x", None),
        ])
        .is_err());
    }

    #[test]
    fn rejects_devices_and_duplicates_and_strips_setuid() {
        assert!(try_extract(&[("dev", tar::EntryType::Char, b"", None)]).is_err());
        assert!(try_extract(&[("fifo", tar::EntryType::Fifo, b"", None)]).is_err());
        assert!(try_extract(&[
            ("a", tar::EntryType::Regular, b"1", None),
            ("a", tar::EntryType::Regular, b"2", None)
        ])
        .is_err());
        let ok = try_extract(&[
            ("bin", tar::EntryType::Directory, b"", None),
            ("bin/su", tar::EntryType::Regular, b"x", None),
        ])
        .unwrap();
        assert!(ok.warnings.iter().any(|w| w.contains("setuid")));
        assert_eq!(ok.files[1].mode & 0o6000, 0);
    }

    #[test]
    fn rejects_decompression_bomb() {
        let tmp = tempfile::tempdir().unwrap();
        let mut tb = tar::Builder::new(Vec::new());
        let zeros = vec![0u8; 64 << 20];
        let mut h = tar::Header::new_gnu();
        h.set_size(zeros.len() as u64);
        h.set_mode(0o644);
        tb.append_data(&mut h, "zeros", &zeros[..]).unwrap();
        let out = craft(tmp.path(), tb.into_inner().unwrap());
        let pkg = PackageFile::open(&out).unwrap();
        let dest = tmp.path().join("dest");
        fs::create_dir(&dest).unwrap();
        let limits = ExtractLimits {
            max_ratio: 10,
            max_unpacked_bytes: 32 << 20,
            ..Default::default()
        };
        assert!(pkg.extract_payload(&dest, &limits).is_err());
    }

    #[test]
    fn rejects_unknown_members() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("x.yanpkg");
        let mut tb = tar::Builder::new(File::create(&out).unwrap());
        let mut h = tar::Header::new_gnu();
        h.set_size(1);
        h.set_mode(0o644);
        tb.append_data(&mut h, "evil.sh", &b"x"[..]).unwrap();
        tb.finish().unwrap();
        assert!(PackageFile::open(&out).is_err());
    }
}
