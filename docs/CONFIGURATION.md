# Configuration (`yanta.conf`)

Location: `/etc/yanta/yanta.conf` (system), `~/.config/yanta/yanta.conf` (`--user`; falls back to the
system file when absent), `<root>/etc/yanta/yanta.conf` (`--root`). `yan config path` prints the
file in use, `yan config show` prints the effective configuration, and `yan config set KEY VALUE`
validates a change before writing it.

Every key is optional. The values below are the defaults.

```toml
[general]
# Order tried by `yan install <name>` with --backend auto: a Yanta repository first, otherwise
# the distribution package manager. Native operations only run in the system scope.
backend_preference = ["yanta", "native"]
assume_yes = false            # like always passing --yes
keep_generations = 10         # older generations are pruned (and become garbage-collectable)
elevation = "auto"            # sudo | doas | run0 | auto — used for native commands when not root
color = "auto"
install_optional = false      # also install optional dependencies

[security]
require_signatures = true     # every package needs a trusted Ed25519 signature
scripts = "prompt"            # deny | prompt | trusted | allow  (deny cannot be overridden by flags)
require_sandbox = false       # refuse to run scripts without bubblewrap
allow_script_network = false  # let scripts that request network get it (bubblewrap mode)
strict_repo_priority = true   # only the highest-priority repository offering a name is used
allow_insecure_http = false   # allow http:// repositories other than localhost
block_vulnerable = "critical" # none | low | medium | high | critical
keep_setuid = false           # keep setuid/setgid bits from packages
max_package_size = "8G"

[network]
concurrency = 6               # starting/maximum parallel downloads (adapts down on errors)
retries = 3
timeout_secs = 60
bandwidth_limit = "0"         # e.g. "5M" bytes/second; "0" = unlimited
extra_ca_certs = []           # PEM bundles for TLS-intercepting proxies
offline = false

[store]
compression_level = 19        # zstd level for `yan build` (1–22)
keep_cache = true             # keep verified downloads (offline reinstall, `yan repair`)

[snapshots]                   # experimental: snapshot before native transactions
backend = ""                  # btrfs | snapper | zfs | lvm
target = ""                   # btrfs: snapshot directory, zfs: dataset, lvm: LV path

[self_update]
url = ""                      # base URL with release.json and release.json.sig (key needs scope "release")

[aliases]                     # yan up → yan upgrade --security
up = "upgrade --security"
ls2 = "list --explicit"

[mapping.docker]              # per-distribution package names (exact ID, family, then default)
fedora = "docker-ce"
debian = "docker-ce"
default = "docker"
```

## Other configuration locations

| Path | Purpose |
|---|---|
| `repositories.d/<name>.toml` | repositories (see [REPOSITORY.md](REPOSITORY.md)) |
| `trusted-keys.d/*.pub` | trusted public keys (`yan key trust`, `yan key revoke`). Several files for one key union their scopes; revocation always wins; the earliest expiry applies |
| `advisories.d/*.json` | local advisories: Yanta format or OSV records |
| `~/.config/yanta/keys/` | your signing keys (`yan key generate`), mode 0600 |

## Environment variables

| Variable | Effect |
|---|---|
| `YANTA_ROOT` | same as `--root` |
| `YANTA_NONINTERACTIVE` | same as `--non-interactive` |
| `YANTA_TOKEN` | Hub token for `yan publish` |
| `YANTA_LOG` | log filter, e.g. `debug` or `yanta_fetch=trace` |
| `NO_COLOR` / `CI` | disable colour / prompts |
| `SOURCE_DATE_EPOCH` | timestamp used for reproducible builds (defaults to the last git commit time) |
| `HTTPS_PROXY`, `NO_PROXY` | honoured by downloads |
