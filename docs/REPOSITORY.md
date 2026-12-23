# Repositories and Yanta Hub

## Repository layout

```
<base>/index.json         signed index (JSON)
<base>/index.json.sig     {"signatures": [{"key_id", "signature", "signed_at"}, …]}
<base>/keys.json          optional publisher delegations
<base>/keys.json.sig
<base>/packages/<name>-<version>-<arch>.yanpkg
<base>/advisories/*.json  (source only: merged into the index by `yan repo index`)
```

Any static web server, a `file://` path, or Yanta Hub can serve it.

### `index.json`

```json
{
  "format": 1,
  "name": "main",
  "version": 42,
  "generated": 1735000000,
  "expires": 1736209600,
  "packages": [{
    "name": "hello", "version": "1.0.0", "arch": "any",
    "description": "…", "license": "MIT",
    "filename": "hello-1.0.0-any.yanpkg",
    "sha256": "…", "size": 9728, "installed_size": 35,
    "depends": {"libc": ">=2"}, "optional_depends": {}, "provides": [],
    "conflicts": {}, "replaces": {}, "system_depends": {},
    "compatibility": {"os": "linux", "libc": "any"},
    "signer": "15581256d4664ea5", "deprecated": null, "published": 1735000000
  }],
  "advisories": [{"id": "YSA-2026-0001", "package": "ssl", "severity": "critical",
                  "affected": "<1.0.1", "fixed": "1.0.1", "summary": "…"}]
}
```

Signatures cover `b"yanta-repo-index-v1\0" || index.json bytes`.

### Client checks on `yan update`

1. at least `threshold` distinct keys signed it; each key is trusted, not revoked or expired,
   scoped `repo:<name>`, and listed in `keys` if the configuration pins keys;
2. `index.name` equals the configured name;
3. `expires` is in the future (unless `allow_expired`);
4. `version` ≥ the last seen version, and an equal version must have identical content;
5. `keys.json`, if present, is verified the same way (context `yanta-repo-keys-v1`), its version must
   not decrease, and delegated keys are reduced to `package:` scopes.

Cached metadata is re-verified every time it is loaded.

### Repository configuration (`/etc/yanta/repositories.d/<name>.toml`)

```toml
name = "main"
url = "https://hub.example.org/repo"
mirrors = ["https://mirror.example.net/yanta/main", "file:///srv/mirror/main"]
priority = 50                  # higher wins; with strict priority only the top repository offering a name is used
enabled = true
keys = ["a277703a8fa74776"]    # pinned key ids (optional)
threshold = 1
namespaces = ["acme-*"]        # names only this repository may provide
token_env = "MAIN_TOKEN"       # bearer token for private repositories (sent only to this repository's URLs)
allow_expired = false
```

### Maintaining a static repository

```sh
yan key generate repo                                   # repository key
yan repo index ./repo --name main --key repo --ttl-days 14
yan repo cosign ./repo --key second-maintainer          # threshold signing
yan repo delegate ./repo --key repo --publisher alice.pub --scope 'alice-*'
```

Re-run `yan repo index` (or let Yanta Hub do it) before `expires`. Clients refuse expired metadata.

## Yanta Hub

A single binary (`yanta-hub`) that serves signed channels and exposes a publishing API. Storage is a
directory (`data_dir`); PostgreSQL and S3 back-ends are not implemented.

```sh
yanta-hub init --data /srv/hub --name hub --listen 0.0.0.0:8440
yanta-hub token --config /srv/hub/hub.toml --name acme --namespace 'acme-*' --publisher-key acme.pub [--read] [--admin]
yanta-hub serve --config /srv/hub/hub.toml
```

Put it behind a TLS-terminating reverse proxy. `docker/docker-compose.yml` runs it in a container.

### Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/health` | | liveness |
| GET | `/repo/{index.json,index.json.sig,keys.json,keys.json.sig}` | | stable channel metadata |
| GET | `/repo/packages/<file>` | | package download (counted) |
| GET | `/channels/<channel>/…` | read token for private channels | other channels |
| GET | `/api/v1/search?q=&channel=` | | search |
| GET | `/api/v1/packages/<name>` | | versions, signers, downloads |
| GET | `/api/v1/stats` | | download statistics |
| POST | `/api/v1/publish?channel=` | publisher token | body: `.yanpkg` bytes |
| POST | `/api/v1/packages/<name>/<version>/deprecate` | owner token | `{"reason": "…", "channel": "stable"}` |
| POST | `/api/v1/advisories` | admin or owner token | Yanta advisory JSON |

Publishing checks, in order: a valid token; the package name inside the token's namespaces; a
well-formed archive; checksums; a signature by **the token's publisher key**; a safe payload; and that
the version does not already exist (versions are immutable). The channel is then re-indexed
and re-signed, and `keys.json` is regenerated from the token configuration. Metadata is re-signed
every 6 hours so it never expires while the hub runs. Each client IP gets a token bucket
(`rate_limit_per_minute`).
