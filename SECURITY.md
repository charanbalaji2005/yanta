# Security

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainers (security contact to be
set before the first public release) rather than in public issues. Include a reproducer if possible.
We aim to acknowledge within 3 working days.

## Threat model

Yanta assumes that networks, mirrors, repository servers and package authors may be hostile
or compromised. The local root account and the keys you explicitly trust are trusted.

| Threat | Mitigation |
|---|---|
| Tampered package in transit or on a mirror | The signed index pins SHA-256 and size; the hash is computed while streaming and the content is deleted on mismatch. Member checksums and an Ed25519 signature are verified before extraction. |
| Malicious or compromised mirror serving old metadata (**rollback**) | Index `version` must not decrease; the same version with different content is rejected (equivocation). |
| Mirror withholding updates (**freeze**) | Index `expires` is enforced; expired metadata is refused unless `allow_expired` is set for that repository. |
| Metadata for another repository (**mix-and-match**) | The index carries its repository name, which must match the configuration. Signatures are scoped to `repo:<name>`. |
| Compromise of one signing key | Threshold signing (`threshold = N`) with key pinning (`keys = [...]`); revocation always wins over other trust files; key expiry. |
| Signature replay across contexts | Domain separation: `yanta-package-v1`, `yanta-repo-index-v1`, `yanta-repo-keys-v1`, `yanta-release-v1`. |
| Rogue publisher on a shared repository | Publisher keys are delegated by the repository (`keys.json`, signed by the repository key) and **limited to package-name patterns**; delegated keys can never receive `repo:` or `release` scopes. The Hub enforces namespaces at upload. |
| **Dependency confusion** | Strict repository priority (only the highest-priority repository offering a name is used) and namespaces (`namespaces = ["acme-*"]`: no other repository can provide those names, even when asked explicitly). |
| Malicious archive | Rejects absolute paths, `..`, NUL bytes, over-long paths, symlinks escaping the package, entries written through symlinks, hard links to unknown files, device nodes, FIFOs and duplicates. Strips setuid/setgid/sticky bits. Caps payload size, decompressed size and ratio (bombs), and entry count. Only allow-listed archive members are accepted. Covered by unit tests and a mutation fuzz test. |
| Malicious install scripts | Scripts are never run silently: the policy is `deny`, `prompt` (the default; non-interactive runs skip scripts unless `--allow-scripts`), `trusted` or `allow`. `deny` cannot be overridden from the command line. Scripts run under bubblewrap (no network unless granted, read-only `/`, private `/tmp`, writable only in `<state>/data/<package>`), or in restricted mode (clean environment, `no_new_privs`, new session, rlimits, timeout). `require_sandbox = true` refuses to run without bubblewrap. Every script run or skip is reported. |
| Malicious build scripts | Builds run in the same sandbox with network off by default; declared sources are checksum-verified. |
| Known-vulnerable versions | Advisories from repositories and local files; installs at or above `block_vulnerable` severity (default `critical`) are refused unless `--allow-vulnerable`. `yan audit` and `yan upgrade --security`. |
| Unsigned/untrusted local files | Refused when signatures are required; `--allow-untrusted` applies **only to local files** given on the command line. |
| Plain HTTP repositories | Refused (except localhost) unless `allow_insecure_http = true`. Metadata stays signature-verified either way. |
| Tampering with installed files | Store entries are read-only and every file hash is recorded; `yan verify` re-hashes them and `yan repair` restores from verified cached packages. |
| Covering tracks | `audit.log` is a hash chain; `yan audit` verifies it. (A root attacker can rewrite the whole chain. Ship it to remote logging if this matters.) |
| Self-update hijack | `release.json` must be signed by a key with the `release` scope; the binary hash is verified before the atomic replacement; the previous binary is kept as `yan.old`. |
| Secret key leaks | Secret keys are written `0600` and refused if group- or world-readable. Hub tokens are stored as SHA-256 hashes and compared in constant time. |

## Known limitations

- Not a full TUF implementation: there are no separate root, targets, snapshot and timestamp roles,
  and no root key rotation chain. Repository key rotation means adding the new key with
  `yan key trust` and revoking the old one.
- Downloads run in the same process as installation. Everything is verified before staging,
  but there is no separate unprivileged downloader process yet.
- In restricted mode (no bubblewrap), scripts run with the invoking user's privileges and can read
  everything that user can read. Install `bubblewrap` and consider `require_sandbox = true`.
- Native package managers run their own maintainer scripts under their own rules; Yanta cannot
  sandbox them.
- The audit log protects against accidental and non-root tampering, not against root.
