#!/usr/bin/env bash
# Shell completions and man pages for packaging (target/assets).
set -euo pipefail
YAN="${1:-target/release/yan}"
mkdir -p target/assets/man
"$YAN" completions bash > target/assets/yan.bash
"$YAN" completions zsh > target/assets/_yan
"$YAN" completions fish > target/assets/yan.fish
"$YAN" manpages target/assets/man -q
echo "assets in target/assets"
