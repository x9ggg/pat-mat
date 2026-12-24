#!/usr/bin/env bash
set -euo pipefail

dir=$(cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd -- "$dir/.." && pwd -P)
bash_bin=${PATMAT_TEST_BASH:-/bin/bash}
failed=0

printf 'Using bash: %s\n' "$("$bash_bin" --version | head -1)"
"$bash_bin" -n "$repo_root/scripts/patmat"
"$bash_bin" -n "$repo_root/install.sh"
"$bash_bin" -n "$repo_root/scripts/check-version-consistency.sh"
"$bash_bin" -n "$dir/helpers.sh"
jq empty "$repo_root/mods/patmat/mod.json"
if command -v node >/dev/null 2>&1; then
  node --check "$repo_root/mods/patmat/main.js"
elif [ -x /opt/homebrew/bin/node ]; then
  /opt/homebrew/bin/node --check "$repo_root/mods/patmat/main.js"
fi

if ! command -v cargo >/dev/null 2>&1; then
  printf 'FAILED: cargo not found; Rust toolchain is required.\n' >&2
  exit 1
fi

printf 'Building and testing Rust workspace...\n'
cargo build --workspace --locked --manifest-path "$repo_root/Cargo.toml"
cargo test --workspace --locked --manifest-path "$repo_root/Cargo.toml"
cargo test --workspace --locked --all-features --manifest-path "$repo_root/Cargo.toml"
cargo build --locked --manifest-path "$repo_root/Cargo.toml" \
  --package patmat --bin patmat-rs --features test-support
export PATMAT_BIN="$repo_root/target/debug/patmat-rs"
"$bash_bin" "$repo_root/scripts/check-version-consistency.sh"

for t in "$dir"/test_*.sh; do
  "$bash_bin" -n "$t"
  if ! "$bash_bin" "$t"; then
    failed=1
  fi
done

if [ "$failed" -ne 0 ]; then
  printf '\nFAILED: one or more test suites failed.\n' >&2
  exit 1
fi
printf '\nALL TESTS PASSED.\n'
