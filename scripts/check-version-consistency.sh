#!/usr/bin/env bash
# Verify static release/launcher version constants match Cargo.toml workspace version (FIX-22 / Smell-6).
set -euo pipefail

repo_root=$(cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
ws_ver=$(awk '
  /^\[workspace\.package\]/ { in_ws=1; next }
  /^\[/ { in_ws=0 }
  in_ws && /^version[[:space:]]*=/ {
    gsub(/.*=[[:space:]]*"/, ""); gsub(/".*/, ""); print; exit
  }
' "$repo_root/Cargo.toml")

if [ -z "$ws_ver" ]; then
  printf 'FAILED: could not extract [workspace.package].version from Cargo.toml\n' >&2
  exit 1
fi

fail=0
check_line() {
  local file=$1 expected=$2 label=$3
  if ! awk -v expected="$expected" '
    {
      sub(/\r$/, "")
      sub(/^[[:space:]]+/, "")
      sub(/[[:space:]]+$/, "")
      if ($0 == expected) found = 1
    }
    END { exit !found }
  ' "$repo_root/$file"; then
    printf 'FAILED: version mismatch in %s (%s): expected %s\n' "$file" "$label" "$expected" >&2
    fail=1
  fi
}

check_line "install.sh" "DEFAULT_RELEASE_VERSION=\"${ws_ver}\"" "DEFAULT_RELEASE_VERSION"
check_line "install.ps1" "\$DefaultReleaseVersion = \"${ws_ver}\"" "DefaultReleaseVersion"
check_line "scripts/patmat" "VERSION=${ws_ver}" "VERSION"
check_line "scripts/patmat.cmd" "set \"PATMAT_VERSION=${ws_ver}\"" "PATMAT_VERSION"
check_line "scripts/patmat.cmd" "set \"VERSION=${ws_ver}\"" "VERSION"
check_line "scripts/package-windows-bundle.ps1" "[string]\$Version = \"${ws_ver}\"," "package default Version"

if [ -n "${PATMAT_BIN:-}" ]; then
  if [ ! -f "${PATMAT_BIN}" ] || [ ! -x "${PATMAT_BIN}" ]; then
    printf 'FAILED: PATMAT_BIN=%s does not exist or is not executable\n' "${PATMAT_BIN}" >&2
    fail=1
  else
    if ! bin_out=$("${PATMAT_BIN}" --version); then
      printf 'FAILED: PATMAT_BIN=%s --version exited non-zero\n' "${PATMAT_BIN}" >&2
      fail=1
    else
      bin_ver=$(printf '%s\n' "$bin_out" | awk '{ sub(/\r$/, ""); print $NF; exit }')
      if [ "$bin_ver" != "$ws_ver" ]; then
        printf 'FAILED: binary --version (%s) != Cargo.toml workspace version (%s)\n' "$bin_ver" "$ws_ver" >&2
        fail=1
      fi
    fi
  fi
fi

if [ "$fail" -ne 0 ]; then
  exit 1
fi
printf 'Version consistency OK (%s across Cargo.toml, installers, launchers, packager).\n' "$ws_ver"
