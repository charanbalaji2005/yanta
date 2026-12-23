#!/usr/bin/env bash
# End-to-end test of Yanta Hub + yan over real HTTP, in a throwaway directory.
# Usage: scripts/e2e-hub.sh [path-to-target-dir]   (default: target/debug)
set -euo pipefail
BIN="$(cd "${1:-target/debug}" && pwd)"
YAN="$BIN/yan"; HUB="$BIN/yanta-hub"
WORK="$(mktemp -d)"; PORT=$((20000 + RANDOM % 20000))
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME  # keep everything under the throwaway HOME
export HOME="$WORK/home" YANTA_ROOT="$WORK/root" NO_COLOR=1 CI=1
mkdir -p "$HOME"
cleanup() { [[ -n "${HUB_PID:-}" ]] && kill "$HUB_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
pass() { printf '  \033[32mPASS\033[0m %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; exit 1; }
expect_http() { # expected-code description curl-args...
  local want=$1 what=$2; shift 2
  local got; got=$(curl -s -o "$WORK/resp" -w '%{http_code}' "$@")
  [[ "$got" == "$want" ]] && pass "$what (HTTP $got)" || { cat "$WORK/resp"; fail "$what: expected $want got $got"; }
}

echo "== Yanta Hub end-to-end ($WORK, port $PORT)"
"$HUB" init --data "$WORK/hub" --name hub --listen "127.0.0.1:$PORT" >/dev/null
sed -i -e 's/^channels = .*/channels = ["stable", "beta"]/' -e 's/^private_channels = .*/private_channels = ["beta"]/' "$WORK/hub/hub.toml"
"$YAN" key generate acme -q
TOKEN=$("$HUB" token --config "$WORK/hub/hub.toml" --name acme --namespace 'acme-*' --publisher-key "$HOME/.config/yanta/keys/acme.pub" --read 2>/dev/null)
ADMIN=$("$HUB" token --config "$WORK/hub/hub.toml" --name admin --admin 2>/dev/null)
"$HUB" serve --config "$WORK/hub/hub.toml" >"$WORK/hub.log" 2>&1 & HUB_PID=$!
for _ in $(seq 50); do curl -sf "http://127.0.0.1:$PORT/health" >/dev/null && break; sleep 0.1; done
expect_http 200 "health endpoint" "http://127.0.0.1:$PORT/health"

# build and publish
"$YAN" init acme-hello --path "$WORK/acme-hello" -q
"$YAN" build "$WORK/acme-hello" --key acme -q
PKG=$(ls "$WORK"/acme-hello/dist/*.yanpkg)
"$YAN" publish "$PKG" --to "http://127.0.0.1:$PORT" --token "$TOKEN" -q && pass "publish signed package in own namespace"
out=$("$YAN" publish "$PKG" --to "http://127.0.0.1:$PORT" --token "$TOKEN" 2>&1 || true)
[[ "$out" == *"immutable"* ]] && pass "republishing the same version is refused" || fail "duplicate: $out"
"$YAN" init other-tool --path "$WORK/other" -q && "$YAN" build "$WORK/other" --key acme -q
out=$("$YAN" publish "$(ls "$WORK"/other/dist/*.yanpkg)" --to "http://127.0.0.1:$PORT" --token "$TOKEN" 2>&1 || true)
[[ "$out" == *"may not publish"* ]] && pass "publishing outside the namespace is refused" || fail "namespace: $out"
"$YAN" key generate mallory -q
sed -i 's/0.1.0/0.2.0/' "$WORK/acme-hello/yanta.toml" && "$YAN" build "$WORK/acme-hello" --key mallory -q
out=$("$YAN" publish "$(ls -t "$WORK"/acme-hello/dist/*.yanpkg | head -1)" --to "http://127.0.0.1:$PORT" --token "$TOKEN" 2>&1 || true)
[[ "$out" == *"must be signed by the publisher key"* ]] && pass "package signed by a foreign key is refused" || fail "foreign key: $out"
expect_http 401 "publish without token" -X POST --data-binary @"$PKG" "http://127.0.0.1:$PORT/api/v1/publish"

# client side
"$YAN" repo add hub "http://127.0.0.1:$PORT/repo" --key "$WORK/hub/keys/hub.pub" -q
"$YAN" install acme-hello -y -q
[[ "$("$YANTA_ROOT/var/lib/yanta/profile/bin/acme-hello")" == "Hello from acme-hello!" ]] && pass "install from hub over HTTP (signature + delegation verified)" || fail "install"
expect_http 200 "search API" "http://127.0.0.1:$PORT/api/v1/search?q=acme"
grep -q acme-hello "$WORK/resp" || fail "search result"
expect_http 200 "deprecate (owner)" -X POST -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{"reason":"use acme-hello2"}' "http://127.0.0.1:$PORT/api/v1/packages/acme-hello/0.1.0/deprecate"
"$YAN" update -q
"$YAN" --json info acme-hello | grep -q 'use acme-hello2' && pass "deprecation visible to clients" || fail "deprecation"
expect_http 200 "advisory (admin)" -X POST -H "Authorization: Bearer $ADMIN" -H 'content-type: application/json' \
  -d '{"id":"HUB-1","package":"acme-hello","summary":"test advisory","severity":"low","affected":"<1"}' "http://127.0.0.1:$PORT/api/v1/advisories"
"$YAN" update -q
"$YAN" --json audit | grep -q HUB-1 && pass "advisory reaches yan audit" || fail "advisory"
expect_http 200 "package stats" "http://127.0.0.1:$PORT/api/v1/packages/acme-hello"
grep -q '"downloads": *1' "$WORK/resp" && pass "download counted" || { cat "$WORK/resp"; fail "stats"; }

# private channel
"$YAN" build "$WORK/acme-hello" --key acme -q
curl -sf -X POST -H "Authorization: Bearer $TOKEN" --data-binary @"$(ls -t "$WORK"/acme-hello/dist/*.yanpkg | head -1)" "http://127.0.0.1:$PORT/api/v1/publish?channel=beta" >/dev/null && pass "publish to private channel"
expect_http 401 "private channel without token" "http://127.0.0.1:$PORT/channels/beta/index.json"
export BETA_TOKEN="$TOKEN"
"$YAN" repo add hub-beta "http://127.0.0.1:$PORT/channels/beta" --key "$WORK/hub/keys/hub.pub" --token-env BETA_TOKEN --priority 60 -q
"$YAN" upgrade -y -q
[[ "$("$YAN" --json list | grep -c '"0.2.0"')" == "1" ]] && pass "upgrade from private channel with token" || fail "private upgrade"

# tampering in transit: modify a served package; the signed index pins its hash
f=$(ls "$WORK/hub/channels/stable/packages/"*.yanpkg | head -1)
printf 'X' | dd of="$f" bs=1 seek=2000 conv=notrunc 2>/dev/null
"$YAN" remove acme-hello -y -q && "$YAN" clean --all -q
out=$("$YAN" install hub/acme-hello@0.1.0 -y --allow-vulnerable 2>&1 || true)
[[ "$out" == *"checksum mismatch"* ]] && pass "tampered package on the server is rejected" || fail "tamper: $out"
echo "== all hub checks passed"
