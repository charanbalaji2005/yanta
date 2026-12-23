# Yanta architecture

## Crates

```
                         ┌─────────────┐      ┌─────────────┐
                         │  yanta-cli  │      │  yanta-sdk  │      yanta-hub (Axum server)
                         │    (yan)    │      │  (facade)   │          │
                         └──────┬──────┘      └──────┬──────┘          │
                                └─────────┬──────────┘                 │
                                   ┌──────▼──────┐                     │
                                   │ yanta-core  │  plan → commit      │
                                   └──┬──┬──┬──┬─┘                     │
        ┌─────────────┬──────────────┘  │  │  └───────────┬──────────┐│
 ┌──────▼──────┐ ┌────▼─────────┐ ┌─────▼──▼─────┐ ┌──────▼─────┐ ┌──▼▼───────────┐
 │yanta-backends│ │yanta-resolver│ │yanta-transac.│ │yanta-builder│ │yanta-repository│
 │ apt dnf …   │ └────┬─────────┘ └──┬───┬───┬───┘ └──┬───┬─────┘ └──┬───┬───┬────┘
 └─────────────┘      │          ┌───▼┐ ┌▼──┐ ┌▼─────▼┐  │          │   │   │
                      │          │store│ │db │ │sandbox│  │     ┌────▼┐ ┌▼──────┐
                      │          └──┬──┘ └───┘ └───────┘  │     │fetch│ │ audit │
                      │             │                     │     └─────┘ └───────┘
                 ┌────▼─────────────▼─────────────────────▼──┐
                 │  yanta-format   ←   yanta-security        │
                 └───────────────────────────────────────────┘
```

| Crate | Responsibility |
|---|---|
| `yanta-format` | `.yanpkg` reader/writer, safe extraction, `yanta.toml` manifest, versions and constraints (Yanta/semver, dpkg, rpm orderings) |
| `yanta-security` | Ed25519 keys, scoped trust store with expiry/revocation, package verification and policy, detached threshold signatures, hash-chained audit log |
| `yanta-resolver` | Backtracking dependency solver with explanations, Tarjan SCC ordering |
| `yanta-db` | SQLite: installed packages, file ownership, transactions, generations, pins, holds, repository state, mirror statistics |
| `yanta-store` | On-disk layout (system / XDG user / custom root), immutable content-addressed entries, hardlink dedup, generations, atomic profile switch, GC |
| `yanta-fetch` | Tokio/Reqwest/Rustls download engine (see below) |
| `yanta-repository` | Repository config, signed index format, sync with TUF-style checks, publisher delegation, index building/co-signing |
| `yanta-backends` | Distribution detection, native adapters, name mapping, GPU pre-flight |
| `yanta-sandbox` | bubblewrap or restricted execution with rlimits and timeouts |
| `yanta-transaction` | Lock, journal, apply (stage → hooks → generation → DB → activate → hooks → verify), rollback, recovery, pruning |
| `yanta-builder` | Project scaffolding, sandboxed builds, build cache, SBOM (SPDX 2.3, CycloneDX 1.5), provenance |
| `yanta-audit` | Advisories (Yanta + OSV import), matching |
| `yanta-core` | Configuration, routing between backends, planning, committing, queries, maintenance, environments, publishing, self-update, benchmark |
| `yanta-cli` | `yan`: Clap definitions, rendering, prompts, JSON output, completions and man pages |
| `yanta-sdk` | Stable embedding API |
| `yanta-hub` | Repository server |

The spec's separate `yanta-mirror` crate is folded into `yanta-fetch` (`rank_mirrors`,
`measure_latency`) and `yan repo mirror`. There is no `yanta-daemon`: no operation needs one.

## Two-phase operations

Every mutating command is split:

1. **plan** (`plan_install`, `plan_remove`, `plan_upgrade`, `plan_autoremove`): detects the system,
   loads and re-verifies the signed repository metadata, builds the solver pool, resolves, checks
   compatibility (architecture, libc, kernel), vulnerability policy, system dependencies, and
   builds the native command lines. Nothing on disk changes. `--dry-run` stops here; `--json`
   prints the plan.
2. **commit**: takes the lock, recovers interrupted transactions, downloads, verifies,
   applies through the transaction engine, runs native commands, records history and the audit log.

## Install pipeline (Yanta packages)

| Step (spec §9) | Where |
|---|---|
| 1. Detect compatibility | `SystemInfo::detect`, `pool::compat_problem` (filters candidates; re-checked on the downloaded manifest) |
| 2. Resolve dependencies | `yanta_resolver::solve` |
| 3. Transaction plan | `ops::diff_into_plan` |
| 4. Display changes | CLI `render_plan` |
| 5. Acquire locks | `TxLock` (`flock` on `<state>/locks/yanta.lock`) |
| 6. Download | `Fetcher::download_all` into `<cache>/packages/<sha256>.yanpkg` |
| 7. Verify | index hash pin → member checksums → Ed25519 signature → trust scope → policy → name/version match |
| 8. Stage | `Store::add`: extract into `.tmp-*`, write metadata, dedup, freeze read-only, `rename` |
| 9. Authorised hooks | `Decider` (policy + prompt) → `yanta_sandbox::run` |
| 10. Commit DB | `Db::commit_state` (one SQLite transaction) after the generation is built |
| 11. Verify | re-hash changed entries, check the profile target |
| 12. Record history | `transactions` table, journal `Done`, audit log record |

## On-disk layout

```
/var/lib/yanta/                      (~/.local/share/yanta with --user, <root>/var/lib/yanta with --root)
├── db/yanta.db                      SQLite (WAL)
├── store/
│   ├── .objects/<sha256>-<mode>     dedup objects (hard links)
│   └── <sha16>-<name>-<version>/    immutable entry: root/ (payload), meta/ (manifest, files.json, scripts, sbom), .complete
├── generations/<N>/                 symlink farm + .yanta-generation.json (full package records)
├── profile -> generations/<N>       switched atomically with rename(2)
├── data/<package>/                  the only place package scripts may write
├── transactions/<tx>.json           write-ahead journal
├── repositories/<name>/             verified index.json(.sig), keys.json(.sig)
├── cache/packages/<sha256>.yanpkg   verified downloads (enables offline reinstall and repair)
├── locks/  keys/  snapshots/
└── audit.log                        hash-chained JSON lines
/etc/yanta/                          (~/.config/yanta with --user)
├── yanta.conf
├── repositories.d/<name>.toml
├── trusted-keys.d/*.pub
└── advisories.d/*.json
```

Yanta never writes into distribution-owned paths (`/usr`, `/etc` outside `/etc/yanta`). Packages
are exposed through the profile (`profile/bin`, `profile/share`, …). Packages that need system
integration (services, users, kernel modules) should be native distribution packages; Yanta installs
those through the native adapter.

## Crash safety

The journal records `Planned → Staged → GenerationBuilt → DbCommitted → Activated → Done`.

- Interrupted before `DbCommitted`: the new generation directory is deleted; staged store entries
  are left for GC. The visible system never changed.
- Interrupted after `DbCommitted`: recovery switches the profile to the committed generation.
- The database is rebuilt from `generations/<current>/.yanta-generation.json` if it is lost or
  corrupt (`yan repair`); damaged store entries are re-extracted from verified cached packages.

## Resolver

Depth-first search over obligations, with candidates ordered by:
installed (unless upgrading that name) → exact name over provider → security fix (if preferred) →
repository priority → version. Each candidate is checked for architecture, repository
restriction, removal, pins, holds, **strict priority** (only the highest-priority repository that
offers a name is considered, which defeats dependency confusion), and conflicts/replaces in both
directions. Optional dependencies are added when satisfiable. The deepest failure is kept and rendered
as a chain (`app 1.0 → needs lib >=3 → ✗ lib 2.0 does not match`). Searches beyond `max_steps`
(200,000) abort with the best explanation. After solving, Tarjan's algorithm yields a
dependency-first order and reports cycles.

## Download engine

`download_all` de-duplicates requests by hash and serves cache hits after re-hashing. It then
downloads concurrently under an adaptive semaphore: each failure removes a permit (down to 1)
and a streak of successes adds one back. Each request tries mirrors in ranked order (failures,
then measured latency) with exponential backoff. Data is hashed while it streams to `<dest>.part`.
A mismatch deletes the part file and moves on to the next mirror. Resumption uses `Range`
and re-hashes the existing prefix. A global token bucket enforces `bandwidth_limit`. Ctrl-C
keeps `.part` files.

## Native adapters

`NativeBackend` produces argv vectors (never shell strings except the documented Pacman orphan
pipeline) for install, remove, purge, update, upgrade, security upgrade, autoremove, clean,
download, search, info, list and owner queries, parses their output, and runs them with `sudo`,
`doas` or `run0` when needed. Native transactions are recorded in Yanta's history with their
backend, but Yanta does not pretend to roll them back. `rollback_support()` reports what each tool
can do: Nix fully, DNF/Zypper partially, the others not at all. Native operations are disabled
for `--root`/`--user` scopes unless `--backend native` is given, so tests can never touch the
host.
