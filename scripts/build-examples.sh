#!/usr/bin/env bash
# Build every example in the sandbox, publish to a local signed repository, install, run,
# and exercise the lockfile environment. Uses a throwaway YANTA_ROOT and HOME.
set -euo pipefail
YAN="$(cd "${1:-target/debug}" && pwd)/yan"
SRC="$(cd "$(dirname "$0")/../examples" && pwd)"
WORK="$(mktemp -d)"; trap 'chmod -R u+w "$WORK"; rm -rf "$WORK"' EXIT
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME  # keep everything under the throwaway HOME
export HOME="$WORK/home" YANTA_ROOT="$WORK/root" CI=1 NO_COLOR=1
mkdir -p "$HOME" "$WORK/repo"
cp -r "$SRC" "$WORK/examples"
"$YAN" key generate repo -q && "$YAN" key generate dev -q
declare -A RUN=([hello-scripts]=hello-scripts [hello-c]=hello-c [hello-cpp]=hello-cpp [rust-cli]=rgreet [go-tool]=go-tool [python-app]=pyhello [node-app]=nodehello [java-app]=javahello)
built=()
for ex in "${!RUN[@]}"; do
  tool="${ex%%-*}"
  case "$ex" in rust-cli) need=cargo;; go-tool) need=go;; java-app) need=javac;; node-app) need=node;; python-app) need=python3;; hello-cpp) need=c++;; hello-c) need=cc;; *) need=sh;; esac
  if ! command -v "$need" >/dev/null; then echo "  SKIP $ex (no $need)"; continue; fi
  "$YAN" build "$WORK/examples/$ex" --key dev --out "$WORK/repo" -q && built+=("$ex") && echo "  BUILT $ex"
done
"$YAN" repo index "$WORK/repo" --name examples --key repo -q
"$YAN" repo delegate "$WORK/repo" --key repo --publisher "$HOME/.config/yanta/keys/dev.pub" --scope '*' -q
"$YAN" repo add examples "$WORK/repo" --key "$HOME/.config/yanta/keys/repo.pub" -q
for ex in "${built[@]}"; do
  bin="${RUN[$ex]}"
  "$YAN" install "$bin" -y -q --allow-scripts
  printf '  RUN  %-14s → %s\n' "$bin" "$("$YANTA_ROOT/var/lib/yanta/profile/bin/$bin" 2>/dev/null | tail -1)"
done
grep -q "installed hello-scripts" "$YANTA_ROOT/var/lib/yanta/data/hello-scripts/install.log" && echo "  OK   post-install script wrote to its data dir"
"$YAN" verify -q && echo "  OK   all installed files verified"
if [[ " ${built[*]} " == *" rust-cli "* && " ${built[*]} " == *" go-tool "* && " ${built[*]} " == *" hello-c "* ]]; then
  "$YAN" lock --project "$WORK/examples/environment" -q
  "$YAN" sync --project "$WORK/examples/environment" -q
  "$WORK/examples/environment/.yanta/var/lib/yanta/profile/bin/rgreet" lockfile
fi
echo "== examples OK (${#built[@]} built)"
