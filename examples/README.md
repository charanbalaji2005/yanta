# Example packages

Each directory is a Yanta package project (`yanta.toml`) built with `yan build`, which runs in the
sandbox with network access off. `scripts/build-examples.sh` builds all of them, publishes them to a
throwaway signed repository, installs them, runs each one, and syncs the `environment/` project from
a lockfile.

| Directory | Language / feature | Package |
|---|---|---|
| `hello-scripts/` | shell; sandboxed `post-install` / `pre-remove` scripts writing to `$YANTA_DATA_DIR` | `hello-scripts` |
| `hello-c/` | C via `make install DESTDIR=…`; glibc compatibility constraint | `hello-c` |
| `hello-cpp/` | C++ with the system compiler (`$CXX`) | `hello-cpp` |
| `rust-cli/` | Rust via `cargo build --offline` | `rgreet` |
| `go-tool/` | Go, static (`CGO_ENABLED=0`), no network (`GOTOOLCHAIN=local`) | `go-tool` |
| `python-app/` | Python script + `[system-dependencies]` on python3 | `pyhello` |
| `node-app/` | Node.js script via `[build.files]` | `nodehello` |
| `java-app/` | Java: `javac` + `jar` + launcher | `javahello` |
| `environment/` | reproducible environment: `yan lock` / `yan sync` | — |
| `advisories/` | an advisory file for `<repo>/advisories/` or `/etc/yanta/advisories.d/` | — |

```sh
yan key generate                 # once
yan build examples/rust-cli      # → examples/rust-cli/dist/rgreet-0.3.0-x86_64.yanpkg
yan verify examples/rust-cli/dist/*.yanpkg
yan install ./examples/rust-cli/dist/rgreet-0.3.0-x86_64.yanpkg --allow-untrusted   # or trust your key
```
