# Yanta — Universal Linux Package Manager

**One command. Every Linux distribution.**

Yanta (`yan`) is a secure, transactional package manager written in Rust. It has its
own signed package format (`.yanpkg`), dependency solver, content-addressed store with
atomic generations and rollback, a self-hostable repository server (Yanta Hub), and
adapters that drive each distribution's native package manager (APT, DNF, Pacman,
Zypper, APK, Portage, Nix) when you ask for distribution packages.

```console
$ yan install docker
✓ System detected: Fedora Linux 41 (x86_64, glibc 2.40)
✓ Backend selected: dnf
…
$ yan install ripgrep            # from a Yanta repository
✓ Backend selected: yanta
✓ Dependencies resolved (1 change)
✓ Package signatures verified (1/1)
✓ Installation verified
Transaction #0007 committed (generation 6 → 7).
$ yan rollback                   # back to generation 6, atomically
```

> **Status: 0.1 — early but working.** The native Yanta engine, repositories, Hub, security
> model and CLI are implemented and covered by 76 automated tests (unit, integration, mutation-fuzz, doc) plus an 18-check HTTP
> end-to-end script. Native distribution adapters are implemented but only their command
> generation and output parsing are unit-tested; they have not been run against every
> distribution. See [Feature status](#feature-status). Do not rely on it for production
> systems yet.

## Why Yanta

| | |
|---|---|
| **Secure by default** | Ed25519 signatures on every package and on repository metadata, scoped trust (a key can be limited to `package:acme-*`), threshold signing, expiring metadata (freeze attacks), monotonic index versions (rollback attacks), signed publisher delegation, hardened archive extraction, sandboxed install scripts that are **never run silently**, vulnerability gating, and a tamper-evident audit log. |
| **Transactional** | Packages live in immutable store entries; each transaction builds a new profile generation and switches to it with one atomic `rename`. Crashes are recovered from a write-ahead journal. `yan rollback` is exact for Yanta packages. |
| **Adaptive** | `yan install x` uses a Yanta repository if one provides `x`, otherwise the distribution's package manager, with per-distribution name mapping (`docker` → `moby-engine` on Fedora, `docker.io` on Debian). Downloads shrink their concurrency on failures, recover on success, and prefer the fastest mirror. |
| **Flexible** | System-wide, rootless (`--user`, XDG dirs) and arbitrary roots (`--root`, project environments). Every policy is a `yanta.conf` key. Command aliases, repository priorities and namespaces, pins, holds, custom name mappings, private repositories, channels. |
| **Reproducible** | Deterministic `.yanpkg` builds (byte-identical rebuilds), SPDX SBOM and build provenance in every package, `yanta.toml` + `yanta.lock` environments with hash-pinned packages. |

## Quick start

### Install `yan`

**Quick install** (x86_64, aarch64 and riscv64; needs `curl` and OpenSSL 3+):

```sh
curl -fsSLO https://github.com/charanbalaji2005/yanta/releases/latest/download/install.sh
less install.sh                                # optional: read it first
sh install.sh --user                           # or: sh install.sh --system (uses sudo for the final copy)
export PATH="$HOME/.local/bin:$PATH"           # add this line to ~/.bashrc to keep it
yan version
```

The [installer](packaging/install.sh) checks the release's Ed25519 signature and SHA-256 before
installing anything. You never pipe a remote script into a root shell.

**Debian / Ubuntu** (x86_64):

```sh
curl -fsSLO https://github.com/charanbalaji2005/yanta/releases/download/v0.1.1/yanta_0.1.1-1_amd64.deb
sudo apt install ./yanta_0.1.1-1_amd64.deb
```

**Fedora / Rocky / RHEL** (x86_64):

```sh
sudo dnf install https://github.com/charanbalaji2005/yanta/releases/download/v0.1.1/yanta-0.1.1-1.x86_64.rpm
```

The `.deb` and `.rpm` files carry no package signature of their own; their hashes are in the signed
`SHA256SUMS` on the [releases page](https://github.com/charanbalaji2005/yanta/releases/latest).

**From source** (Rust 1.88+):

```sh
cargo install --path crates/yanta-cli          # installs `yan`
cargo install --path crates/yanta-hub          # optional: the repository server
```

An Arch `PKGBUILD` is in [`packaging/arch/`](packaging/arch/).

Add the profile to your `PATH` once:

```sh
eval "$(yan env)"            # system scope: /var/lib/yanta/profile/bin
eval "$(yan --user env)"     # rootless:     ~/.local/share/yanta/profile/bin
```

## Using Yanta

### Install a package

Pick the source with `--backend`:

| Source | Command |
|---|---|
| Your distribution (APT, DNF, Pacman, ...) | `yan install vlc --backend native` |
| A Yanta repository you added | `yan install ripgrep` |
| A package file | `yan install ./hello.yanpkg` |

Per-user installs (`--user`) search only Yanta repositories by default, so add `--backend native` to
get programs from your distribution. Yanta asks for your password when the system needs it.

### Everyday commands

| To do this | Command |
|---|---|
| Find a program | `yan search vlc --backend native` |
| Preview without changing anything | `yan --dry-run install vlc --backend native` |
| Install a program | `yan install vlc --backend native` |
| Remove a program | `yan remove vlc --backend native` |
| Refresh the package lists | `yan update --backend native` |
| Upgrade all system packages | `yan upgrade --backend native` |
| List installed system packages | `yan list --installed --native` |
| List packages installed by Yanta | `yan list --installed` |
| Show past changes | `yan history` |
| Undo the last change (Yanta packages only) | `yan rollback` |
| Check for problems | `yan doctor` |
| Free up cached downloads | `yan clean` |
| Get help | `yan --help` or `yan install --help` |

### Make your first package

```sh
yan key generate default                               # once: your signing key; keep the .key file secret
yan init my-app                                        # creates my-app/ with a sample program
yan build my-app
yan install ./my-app/dist/*.yanpkg --allow-untrusted   # a local file you built yourself
eval "$(yan --user env)"                               # put Yanta programs on your PATH
my-app                                                 # prints: Hello from my-app!
```

### If something goes wrong

| Message | What to do |
|---|---|
| `no package provides X` | Add `--backend native`, or add a Yanta repository that has it |
| `Unable to locate package X` | Run `yan update --backend native`, then check the name with `yan search` |
| `yan: command not found` | Run `export PATH="$HOME/.local/bin:$PATH"` and add it to `~/.bashrc` |
| `permission denied creating /var/lib/yanta` | Use `sudo` for `--system`, or drop `--system` |

### Use a repository

```sh
yan repo add main https://hub.example.org/repo --key main.pub   # pin the repo key
yan update
yan search ripgrep
yan install ripgrep
yan list --installed
yan upgrade                    # Yanta packages + native system upgrade
yan upgrade --security         # only versions that fix known advisories
yan rollback                   # previous generation
yan history
```

### Build and publish a package

```sh
yan key generate               # ~/.config/yanta/keys/default.{key,pub}
yan init hello && cd hello
yan build                      # → dist/hello-0.1.0-any.yanpkg (signed, SBOM, provenance)
yan verify dist/hello-0.1.0-any.yanpkg
yan publish dist/hello-0.1.0-any.yanpkg --to https://hub.example.org --token "$YANTA_TOKEN"
```

### Run your own repository

```sh
# static repository directory (serve with any web server, or use file://)
yan repo index ./myrepo --name myrepo --key repo
yan repo delegate ./myrepo --key repo --publisher alice.pub --scope 'alice-*'

# or Yanta Hub (publishing API, search, stats, private channels)
docker compose -f docker/docker-compose.yml up -d
```

See [docs/REPOSITORY.md](docs/REPOSITORY.md).

### Reproducible environments

```toml
# yanta.toml
[environment.dependencies]
nodejs = "^20"
terraform-docs = "*"
```

```sh
yan lock        # resolve → yanta.lock (exact versions + SHA-256)
yan sync        # install exactly the lock into ./.yanta
eval "$(yan env --project .)"
```

## Command overview

| Area | Commands |
|---|---|
| Packages | `install`, `remove`, `purge`, `update`, `upgrade [--security]`, `autoremove`, `download`, `search [--select]`, `info`, `list --installed/--available/--outdated/--explicit/--orphans` |
| Insight | `depends [-r]`, `graph` (Graphviz), `why`, `audit [--fail-on]`, `history`, `verify`, `doctor`, `benchmark` |
| Safety | `rollback [TX] [--generation N] [--list]`, `pin`, `unpin`, `hold`, `unhold`, `repair`, `clean` |
| Repositories | `repo add/remove/list/sync/mirror/index/cosign/delegate` |
| Development | `init`, `build [--release] [--target]`, `publish`, `lock`, `sync`, `env`, `export [--sbom]`, `import` |
| Admin | `key generate/list/trust/revoke`, `config show/get/set/path`, `self-update`, `completions`, `manpages`, `version` |

Global flags: `--json`, `-y/--yes`, `--non-interactive`, `--dry-run`, `--offline`, `--user`, `--system`,
`--root DIR`, `--monochrome`, `-v/-q`, `--wait-lock SECS`, `--allow-scripts`/`--no-scripts`,
`--allow-untrusted` (local files only), `--allow-vulnerable`. Backend selection: `--backend auto|yanta|native`.
Full reference: [docs/CLI.md](docs/CLI.md).

Exit codes: `0` ok · `1` error · `2` usage / refused · `3` unresolvable dependencies ·
`4` security check failed · `5` another transaction holds the lock · `6` `audit --fail-on` threshold hit.

## Feature status

Legend: ✅ implemented and tested · 🟡 implemented, partially tested or untested on real systems · 🧪 experimental · ❌ not implemented

| Feature | Status | Notes |
|---|---|---|
| `.yanpkg` format: writer, reader, checksums, signatures | ✅ | deterministic, byte-identical rebuilds tested |
| Safe extraction (traversal, symlink escapes, write-through-symlink, devices, duplicates, setuid, decompression bombs) | ✅ | unit tests + 1,500-case mutation fuzz test |
| Version ordering (Yanta/semver, dpkg, rpmvercmp) and constraints | ✅ | |
| Resolver: multiple versions, virtual packages, conflicts, replaces, optional deps, arch, pins, holds, minimal change, security preference, strict priority, cycles, explanations | ✅ | custom backtracking solver (not Resolvo/PubGrub); complete but exponential worst case, bounded by a step limit |
| Content-addressed store, file dedup, generations, atomic activation, GC | ✅ | |
| Transactions: lock, journal, crash recovery, rollback | ✅ | |
| Sandboxed scripts (bubblewrap; restricted fallback with rlimits/no_new_privs) and policies | ✅ | both modes tested |
| SQLite database; corruption recovery from generation records | ✅ | |
| Parallel downloads, retries, mirror failover, resume, streaming SHA-256, cache, offline, bandwidth limit, adaptive concurrency | ✅ / 🟡 | failover/offline/caching/verification tested; HTTP resume and bandwidth limiting not exercised by tests |
| Signed repository indexes, thresholds, expiry, rollback/equivocation protection, namespaces, publisher delegation | ✅ | TUF-*inspired*, not a full TUF implementation (no separate root/targets/snapshot/timestamp roles) |
| Vulnerability advisories (index, local files, OSV JSON import), blocking, `audit`, `upgrade --security` | ✅ | no live OSV API queries |
| Hash-chained supply-chain audit log | ✅ | |
| Builder: init, sandboxed build commands, source checksums, build cache, SPDX SBOM, provenance, `--target` | ✅ / 🟡 | `--target` sets the architecture and `YANTA_TARGET_ARCH`; cross-compiling is up to your build commands |
| Lock/sync project environments, export/import | ✅ | |
| Yanta Hub: publish, namespaces, immutable versions, search, stats, deprecation, advisories, channels, private channels, rate limiting | ✅ | 18-check HTTP end-to-end script; filesystem storage |
| Hub on PostgreSQL + S3 object storage, user accounts/web UI | ❌ | storage is a directory (mountable on S3 via FUSE); accounts are API tokens |
| Native adapters: APT, DNF, Zypper, Pacman, APK, Portage, Nix | 🟡 | command generation and parsers unit-tested; APT search/list executed on Ubuntu; others untested on real systems |
| Name mapping, GPU driver pre-flight (Secure Boot, DKMS/akmods, headers, nouveau) | 🟡 | not tested on GPU hardware |
| Filesystem snapshots before native transactions (Btrfs, Snapper, ZFS, LVM) | 🧪 | untested |
| Self-update from signed releases | ✅ | tested with `file://` releases |
| Shell completions (bash/zsh/fish/…), man pages, JSON output, CI mode | ✅ | |
| Interactive selection (`search --select`) | 🟡 | simple prompt, not a Ratatui TUI |
| Ratatui TUI, Yanta Desktop (Tauri GUI), background daemon | ❌ | not needed for CLI operation |
| HTTP/3, delta updates | ❌ | HTTP/1.1 and HTTP/2 only; full downloads |
| Privilege separation (unprivileged downloader process) | ❌ | downloads are fully verified before any installation step, but run in the same process |

## Performance

Measured with `yan benchmark --compare-native` on the 2-vCPU Linux VM used for development
(release build, warm cache, a local repository of 200 generated packages):

| Measurement | Median |
|---|---|
| `yan version` (process start → exit) | 2.0 ms |
| Load and signature-verify repository metadata (200 packages) | 0.6 ms |
| Search | 0.8 ms |
| Resolve all 200 packages individually | 23.5 ms total |
| Install 3 packages + dependencies (8 packages: verify, stage, switch generation) | 26 ms |
| Rollback | 9 ms |
| Peak memory of `yan version` | 13 MB |
| `apt-cache search lib` on the same VM (Ubuntu archive metadata) | 1,090 ms |

The APT number is **not** a like-for-like comparison: APT searched the full Ubuntu archive
metadata while Yanta searched 200 packages. Run `yan benchmark --compare-native` on your own
system. `scripts/bench-native.sh` runs equivalent workloads in containers.
Release binary sizes: `yan` 11.9 MB, `yanta-hub` 3.9 MB (x86_64, stripped, thin LTO).

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): crates, data flow, on-disk layout
- [SECURITY.md](SECURITY.md): threat model and protections; reporting vulnerabilities
- [docs/PACKAGE_FORMAT.md](docs/PACKAGE_FORMAT.md): `.yanpkg` and `yanta.toml` specification
- [docs/REPOSITORY.md](docs/REPOSITORY.md): repository format, signing, Yanta Hub API
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): every `yanta.conf` key
- [docs/CLI.md](docs/CLI.md): generated command reference
- [docs/SDK.md](docs/SDK.md): embedding Yanta from Rust
- [CONTRIBUTING.md](CONTRIBUTING.md): development, testing rules
- [examples/](examples/): example packages and a project environment

## Uninstalling

```sh
yan export -o ~/yanta-backup.toml                 # optional
sudo rm -rf /var/lib/yanta /etc/yanta /etc/profile.d/yanta.sh
rm -rf ~/.local/share/yanta ~/.config/yanta ~/.cache/yanta
sudo rm -f /usr/local/bin/yan /usr/local/bin/yanta-hub   # or: apt remove yanta / dnf remove yanta
```

Native packages installed through `yan` remain managed by your distribution.

## License

Apache License 2.0. See [LICENSE](LICENSE).
