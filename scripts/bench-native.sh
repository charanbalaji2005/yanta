#!/usr/bin/env bash
# Compare yan's native-backend overhead with the native tool on equivalent read-only workloads,
# inside disposable containers (requires docker or podman, and hyperfine inside the image is
# not needed: timing uses `yan benchmark` and `time`). Results are printed, never stored.
#
#   cargo build --release --target x86_64-unknown-linux-musl -p yanta-cli
#   scripts/bench-native.sh target/x86_64-unknown-linux-musl/release/yan
set -euo pipefail
YAN="$(realpath "${1:?path to a static yan binary}")"
ENGINE="$(command -v podman || command -v docker)" || { echo "docker or podman required"; exit 1; }
declare -A PREP=(
  [debian:12]="apt-get update -qq"
  [fedora:41]="dnf -q makecache"
  [archlinux:latest]="pacman -Syq --noconfirm >/dev/null"
  [alpine:3.20]="apk update -q"
)
for img in "${!PREP[@]}"; do
  echo "== $img"
  "$ENGINE" run --rm -v "$YAN:/usr/local/bin/yan:ro" "$img" sh -c "
    ${PREP[$img]} >/dev/null 2>&1
    t() { s=\$(date +%s%N); \"\$@\" >/dev/null 2>&1; e=\$(date +%s%N); echo \$(( (e-s)/1000000 )); }
    for q in lib python zlib; do
      case \"$img\" in
        debian*) n=\$(t apt-cache search --names-only \$q) ;;
        fedora*) n=\$(t dnf -C -q search \$q) ;;
        arch*)   n=\$(t pacman -Ss \$q) ;;
        alpine*) n=\$(t apk search \$q) ;;
      esac
      y=\$(t yan --system search \$q --backend native)
      echo \"  search \$q: native \${n} ms, yan (native backend + parsing) \${y} ms\"
    done
    yan --system benchmark --runs 5 --compare-native
  "
done
