#!/bin/sh
# Yanta installer — downloads a release, verifies it, then installs `yan`.
#
#   sh install.sh [--user | --system] [--version X.Y.Z] [--prefix DIR]
#
# Verification (fail-closed):
#   1. SHA256SUMS is verified against the Ed25519 release key embedded below (OpenSSL >= 3.0);
#   2. the tarball's SHA-256 must match SHA256SUMS.
# Nothing is installed unless both checks pass. Read this script before running it; it never
# needs to be piped into a shell, and only the final copy uses sudo (--system).
set -eu

REPO_URL="${YANTA_RELEASE_BASE:-https://github.com/charanbalaji2005/yanta/releases}"
VERSION="${YANTA_VERSION:-latest}"
MODE=user
PREFIX=""

# Release public key (SPKI PEM). Replaced by the release workflow; the installer refuses to run
# with the placeholder. Fingerprint is printed during installation.
RELEASE_KEY_PEM='-----BEGIN PUBLIC KEY-----
REPLACE_WITH_RELEASE_PUBLIC_KEY
-----END PUBLIC KEY-----'

die() { printf 'yanta-install: error: %s\n' "$*" >&2; exit 1; }
say() { printf 'yanta-install: %s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --user) MODE=user ;;
    --system) MODE=system ;;
    --version) VERSION="$2"; shift ;;
    --prefix) PREFIX="$2"; shift ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
  shift
done

case "$RELEASE_KEY_PEM" in *REPLACE_WITH*) [ -n "${YANTA_RELEASE_KEY_FILE:-}" ] || die "this installer has no release key embedded; use an official release copy or set YANTA_RELEASE_KEY_FILE" ;; esac
[ "$(uname -s)" = Linux ] || die "Yanta supports Linux only"
case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  riscv64) ARCH=riscv64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac
command -v curl >/dev/null || die "curl is required"
command -v openssl >/dev/null || die "openssl (>= 3.0) is required to verify the release signature"
openssl version | grep -Eq '^OpenSSL [3-9]' || die "OpenSSL >= 3.0 is required for Ed25519 verification (found: $(openssl version))"
if command -v sha256sum >/dev/null; then SHA="sha256sum"; else SHA="shasum -a 256"; fi

if [ "$VERSION" = latest ]; then
  BASE="$REPO_URL/latest/download"
else
  BASE="$REPO_URL/download/v$VERSION"
fi

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT INT TERM
cd "$TMP"
if [ -n "${YANTA_RELEASE_KEY_FILE:-}" ]; then cp "$YANTA_RELEASE_KEY_FILE" key.pem; else printf '%s\n' "$RELEASE_KEY_PEM" > key.pem; fi
say "release key fingerprint: $(openssl pkey -pubin -in key.pem -outform DER 2>/dev/null | $SHA | cut -c1-16)"

say "downloading checksums from $BASE"
curl -fsSL --proto '=https,file' --tlsv1.2 -o SHA256SUMS "$BASE/SHA256SUMS"
curl -fsSL --proto '=https,file' --tlsv1.2 -o SHA256SUMS.sig "$BASE/SHA256SUMS.sig"
head -1 SHA256SUMS | grep -qx '# yanta-release-sha256sums-v1' || die "SHA256SUMS has an unexpected format"
base64 -d SHA256SUMS.sig > sig.bin 2>/dev/null || openssl base64 -d -A -in SHA256SUMS.sig -out sig.bin
openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in SHA256SUMS -sigfile sig.bin >/dev/null 2>&1 \
  || die "SIGNATURE VERIFICATION FAILED for SHA256SUMS — not installing"
say "signature verified"

TARBALL="$(awk -v a="$ARCH" '$2 ~ "^yan-[^-]+-" a "-linux\\.tar\\.gz$" {print $2; exit}' SHA256SUMS)"
[ -n "$TARBALL" ] || die "no release build for $ARCH"
curl -fsSL --proto '=https,file' --tlsv1.2 -o "$TARBALL" "$BASE/$TARBALL"
grep "  $TARBALL\$" SHA256SUMS | $SHA -c - >/dev/null 2>&1 || die "CHECKSUM MISMATCH for $TARBALL — not installing"
say "checksum verified: $TARBALL"

mkdir x && tar -xzf "$TARBALL" -C x --no-same-owner
BIN="$(find x -type f -name 'yan*' -perm -u+x ! -name '*.*' | head -1)"
[ -n "$BIN" ] || die "archive does not contain the yan binary"
"$BIN" version >/dev/null || die "the downloaded binary does not run on this system"

if [ "$MODE" = system ]; then
  DEST="${PREFIX:-/usr/local}"
  SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"
  $SUDO install -Dm755 "$BIN" "$DEST/bin/yan"
  [ -f x/yanta.sh ] && $SUDO install -Dm644 x/yanta.sh /etc/profile.d/yanta.sh
  $SUDO sh -c "\"$DEST/bin/yan\" completions bash > /usr/share/bash-completion/completions/yan" 2>/dev/null || true
  say "installed $DEST/bin/yan (system). Packages: /var/lib/yanta/profile/bin (added to PATH via /etc/profile.d/yanta.sh)"
else
  DEST="${PREFIX:-$HOME/.local}"
  install -Dm755 "$BIN" "$DEST/bin/yan"
  mkdir -p "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
  "$DEST/bin/yan" completions bash > "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions/yan" 2>/dev/null || true
  say "installed $DEST/bin/yan (user). Add to your shell profile:"
  say "  export PATH=\"$DEST/bin:\$PATH\"; eval \"\$(yan --user env)\""
fi
"$DEST/bin/yan" version
