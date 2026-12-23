# `.yanpkg` package format — version 1

A `.yanpkg` is an **uncompressed POSIX/GNU tar archive** whose members are regular files in this
order (optional members may be absent; any other member makes the package invalid):

| # | Member | Required | Max size | Content |
|---|---|---|---|---|
| 1 | `yanta.toml` | yes, first | 1 MiB | Package manifest (below), UTF-8 TOML |
| 2 | `dependencies.toml` | yes | 1 MiB | Canonical dependency data; must equal the manifest's `dependencies`, `optional-dependencies`, `system-dependencies` and `relations` |
| 3 | `payload.tar.zst` | yes | policy (8 GiB default) | Zstandard-compressed tar of the files to install |
| 4 | `sbom.spdx.json` | no | 16 MiB | SPDX 2.3 JSON |
| 5 | `provenance.json` | no | 1 MiB | Build provenance |
| 6 | `LICENSE` | no | 1 MiB | |
| 7 | `scripts/{pre,post}-{install,remove}.sh` | no | 256 KiB each | Lifecycle hooks, run by `/bin/sh -eu` |
| 8 | `checksums.sha256` | yes | 64 KiB | `<sha256-hex>␣␣<member>\n` for every member above, sorted by name |
| 9 | `signature.ed25519` | yes if signed | 4 KiB | TOML signature block |

Archive headers use uid/gid 0, mode `0644`, and mtime = `SOURCE_DATE_EPOCH` (0 by default), so
builds are byte-for-byte reproducible.

## Signature

```toml
algorithm = "ed25519"
key_id = "15581256d4664ea5"        # first 16 hex chars of sha256(public key)
signature = "<base64 64-byte signature>"
signed_at = 1735000000
```

The signed message is `b"yanta-package-v1\0" || checksums.sha256`. Verification:

1. recompute the SHA-256 of every member; it must equal `checksums.sha256`, which must list
   exactly the present members (except itself and the signature);
2. find `key_id` in the trust store; the key must not be revoked or expired and must have a scope
   matching `package:<name>` (`*`, `package:*`, `package:acme-*`, …);
3. verify the Ed25519 signature.

A manifest's `[security] signature_required = true` can only make the local policy stricter, never
looser.

## Payload

A tar archive compressed with Zstandard, containing paths relative to the package root. Allowed entry
types are directories, regular files, symlinks whose targets stay inside the package root (relative
targets only, by default), and hard links to earlier regular files. When reading:

- absolute paths, `..`, NUL bytes, paths over 4096 bytes and components over 255 bytes are rejected;
- an entry whose parent path is a symlink or a non-directory is rejected (no writing through symlinks);
- device nodes, FIFOs, duplicates and unknown types are rejected;
- setuid, setgid and sticky bits are stripped (unless `security.keep_setuid = true`);
- the decompressed size is capped at `min(max_unpacked_bytes, payload_size × max_ratio + 64 MiB)`.

Top-level directories listed in `[install] exports` (default `bin sbin lib lib64 libexec share include
etc`) are linked into the profile. Paths that two packages both provide are a conflict, unless
one package `replaces` the other.

## Manifest (`yanta.toml`)

```toml
[package]
name = "hello"                 # [a-z0-9][a-z0-9._+-]{0,127}
version = "1.0.0"              # [epoch:]version; '~' sorts first; 1.0.0-rc1 == 1.0.0~rc1
description = "Example Yanta package"
license = "MIT"                # SPDX expression
architecture = "x86_64"        # x86_64 | aarch64 | riscv64 | any (aliases: amd64, arm64, noarch)
homepage = "https://example.org"
maintainers = ["Jane <jane@example.org>"]
keywords = ["cli"]
# installed_size is filled in by the builder

[compatibility]
os = "linux"
libc = "glibc"                 # glibc | musl | any
min_libc_version = "2.34"
min_kernel = "5.10"

[dependencies]
openssl = ">=3.0"
zlib = { version = "^1.2", arch = ["x86_64"], repo = "main" }

[optional-dependencies]
bash-completion = "*"

[system-dependencies]          # distribution packages, checked (and installed with --with-system-deps)
openssl = { debian = "libssl3", fedora = "openssl-libs", arch = "openssl", default = "openssl" }

[relations]
provides = ["greeter", "libhello.so.1 = 1.0"]
conflicts = { hello-legacy = "*" }
replaces = { hello-old = "<1.0" }

[install]
prefix = "/opt/yanta/hello"    # informational
exports = ["bin", "share"]

[security]
signature_required = true

[scripts]
network = false                # request network for scripts (granted only if policy allows)
timeout_secs = 300

[build]                        # used by `yan build`, kept in the manifest for provenance
commands = ["make", "make install PREFIX=/ DESTDIR=\"$DESTDIR\""]
files = { "LICENSE" = "share/doc/hello/LICENSE" }
network = false
env = { CFLAGS = "-O2" }
[[build.sources]]
path = "vendor/hello-1.0.tar.gz"
sha256 = "…"
```

### Version constraints

`*`; `=1.2.3`; `!=1.2`; `>`, `>=`, `<`, `<=`; caret `^1.2` (`>=1.2, <2~`), also the default for a bare
version; tilde `~1.2` (`>=1.2, <1.3~`); wildcard `1.2.*`; comma = AND; `||` = OR. On the command line,
`name@3.12` means `3.12.*` and `name@3.12.4` means exactly `=3.12.4`.

### Version ordering

Debian `verrevcmp` with an optional numeric epoch; semver pre-releases (`1.0.0-beta`) are treated
as `1.0.0~beta`. Native comparisons use dpkg or rpmvercmp rules (`yanta_format::compare_with_scheme`).

## Hook environment

| Variable | Value |
|---|---|
| `YANTA_ACTION` | `install`, `upgrade` or `remove` |
| `YANTA_PACKAGE`, `YANTA_VERSION`, `YANTA_OLD_VERSION` | |
| `YANTA_PREFIX` | read-only store path of the package payload |
| `YANTA_DATA_DIR` | `<state>/data/<package>`: the only writable location; deleted by `purge` |
| `YANTA_PROFILE` | the profile directory |

Pre-hook failure aborts the transaction (nothing changes). Post-hook failure is reported, and the
new state stays active.
