# Contributing to Yanta

## Building

```sh
cargo build                      # debug
cargo build --release            # optimized (thin LTO, stripped)
```

Rust 1.80 or newer. Building `rusqlite` (bundled SQLite) and `zstd` needs a C compiler.

## Tests

```sh
cargo test --workspace           # unit, integration (tests/e2e.rs) and mutation-fuzz tests
scripts/e2e-hub.sh               # Yanta Hub + yan over real HTTP (needs curl)
YANTA_FUZZ_ITERS=50000 cargo test -p yanta-format --test mutation_fuzz --release
cargo +nightly fuzz run package_open   # coverage-guided fuzzing (see fuzz/)
```

**Never run destructive package-management tests on your own machine.** The test suites only
use `YANTA_ROOT` throwaway roots, and native backends are disabled for custom roots. To exercise
native adapters, use the containers in `.github/workflows/ci.yml` (`distro-smoke` job) or a
virtual machine. GPU drivers, kernel modules, services and filesystem snapshots need full VMs.

## Code guidelines

- `cargo fmt` and `cargo clippy --workspace --all-targets` must be clean.
- Typed errors (`thiserror`) in libraries; user-facing errors must say what to do next.
- Security-relevant code (extraction, verification, trust, sandboxing) needs negative tests,
  that is, tests showing an attack is *rejected*.
- Do not add features that run package code without the script policy deciding.
- Never fabricate benchmark numbers. `yan benchmark` measures; documentation quotes measurements
  together with their conditions.
- Keep `README.md`'s feature-status table honest when you add or change functionality.

## Commit and review

Small, focused pull requests with a description of behaviour changes and tests. Changes to the
package or index formats need an update to `docs/PACKAGE_FORMAT.md` / `docs/REPOSITORY.md` and a
format version bump when they are not backward compatible.
