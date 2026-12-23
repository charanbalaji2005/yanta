# Yanta SDK

`yanta-sdk` exposes a small API for tools that want to install, query or audit packages
without shelling out to `yan`.

```toml
[dependencies]
yanta-sdk = { path = "crates/yanta-sdk" }
```

```rust
use yanta_sdk::{Client, Scope};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut c = Client::open(Scope::Root("/tmp/sandbox-root".into()))?;
    let failed = c.sync()?;                       // repositories that failed to sync
    for hit in c.search("ripgrep")? {
        println!("{} {} ({})", hit.name, hit.version, hit.repo);
    }
    let plan = c.plan_install(&["ripgrep"])?;     // serialisable: inspect or show to a user
    println!("{}", serde_json::to_string_pretty(&plan)?);
    let report = c.commit(plan)?;                 // lock, download, verify, apply
    if let Some(tx) = report.yanta { println!("transaction {}", tx.id); }
    let audit = c.audit()?;
    println!("{} findings", audit.findings.len());
    c.rollback()?;
    Ok(())
}
```

- With `Scope::System`, `Scope::User` and `Scope::Root(path)`, the SDK uses the same layouts as
  `yan`, `yan --user` and `yan --root`.
- The SDK never prompts. Under the default `prompt` script policy, package scripts are skipped
  and reported in `report.yanta.hooks`. Set `security.scripts` or use `Client::open_with` with
  `Options { allow_scripts: true, .. }` to run them (still sandboxed).
- `Client::engine()` returns the full `yanta_core::Yanta` for everything else: `plan_upgrade`,
  `lock`, `sync_env`, `doctor`, `repair`, `verify_installed`, `repo_add`, `publish`, and more.
- Lower-level crates are re-exported under `yanta_sdk::core::{format, security, resolver, repository, store, transaction, backends, builder, audit}`,
  for example to read and verify `.yanpkg` files or to run the resolver on your own pools.

All errors are `yanta_sdk::Error`; `Error::exit_code()` maps them to the CLI's exit codes.
