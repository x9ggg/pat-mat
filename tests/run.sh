#!/usr/bin/env bash
set -euo pipefail

dir=$(cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
bash_bin=${PATMAT_TEST_BASH:-/bin/bash}
failed=0

printf 'Using bash: %s\n' "$("$bash_bin" --version | head -1)"
"$bash_bin" -n "$dir/../scripts/patmat"
"$bash_bin" -n "$dir/../install.sh"
jq empty "$dir/../mods/patmat/mod.json"
if command -v node >/dev/null 2>&1; then
  node --check "$dir/../mods/patmat/main.js"
elif [ -x /opt/homebrew/bin/node ]; then
  /opt/homebrew/bin/node --check "$dir/../mods/patmat/main.js"
fi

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
