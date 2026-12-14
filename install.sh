#!/usr/bin/env bash
# pat&mat one-command install: clone (or update) the repository, then install into every supported CLI on this machine.
#   curl -fsSL https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.sh | bash
# Optional environment variables:
#   PATMAT_HOME  install directory (default ~/pat-mat)
#   PATMAT_REPO  repository URL (default https://github.com/x9ggg/pat-mat)
#   PATMAT_REF   tag, branch, or commit to pin (default: track the repository's default branch)
set -euo pipefail

dir=${PATMAT_HOME:-$HOME/pat-mat}
repo=${PATMAT_REPO:-https://github.com/x9ggg/pat-mat}
ref=${PATMAT_REF:-}

command -v git >/dev/null 2>&1 || {
  echo "pat&mat: git is required" >&2
  exit 1
}

# Verify build prerequisites BEFORE mutating an existing checkout so a failed
# upgrade cannot leave an already-working pat-mat installation broken.
check_build_prereqs() {
  if [ -n "${PATMAT_BIN:-}" ]; then
    case "$PATMAT_BIN" in
      /*)
        if [ ! -f "$PATMAT_BIN" ] || [ ! -x "$PATMAT_BIN" ]; then
          echo "pat&mat: PATMAT_BIN ($PATMAT_BIN) is missing or not executable. Aborting before modifying $dir." >&2
          exit 1
        fi
        ;;
      *)
        echo "pat&mat: PATMAT_BIN ($PATMAT_BIN) must be an absolute executable path. Aborting before modifying $dir." >&2
        exit 1
        ;;
    esac
    return 0
  fi

  if ! command -v cargo >/dev/null 2>&1 || ! cargo --version >/dev/null 2>&1; then
    echo "pat&mat: working cargo is required to build patmat-rs (install Rust >= 1.85.0 from https://rustup.rs). Aborting before modifying $dir." >&2
    exit 1
  fi

  if ! command -v rustc >/dev/null 2>&1; then
    echo "pat&mat: rustc >= 1.85.0 is required to build patmat-rs (install or update via https://rustup.rs). Aborting before modifying $dir." >&2
    exit 1
  fi

  local rustc_out rustc_ver core_ver major minor patch extra
  if ! rustc_out=$(rustc --version 2>/dev/null); then
    echo "pat&mat: failed to run 'rustc --version' (need Rust >= 1.85.0). Aborting before modifying $dir." >&2
    exit 1
  fi
  rustc_ver=$(printf '%s\n' "$rustc_out" | awk '{print $2}')
  core_ver=${rustc_ver%%-*}
  core_ver=${core_ver%%+*}
  major=""
  minor=""
  patch=""
  extra=""
  IFS='.' read -r major minor patch extra <<<"$core_ver"
  if [ -n "$extra" ]; then
    echo "pat&mat: could not parse rustc version from '$rustc_out' (need Rust >= 1.85.0). Aborting before modifying $dir." >&2
    exit 1
  fi
  case "$major:$minor:${patch:-0}" in
    *[!0-9:]* | :* | *: | *::*)
      echo "pat&mat: could not parse rustc version from '$rustc_out' (need Rust >= 1.85.0). Aborting before modifying $dir." >&2
      exit 1
      ;;
  esac
  if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -lt 85 ]; }; then
    echo "pat&mat: rustc $rustc_ver is too old; Rust >= 1.85.0 is required (run 'rustup update stable'). Aborting before modifying $dir." >&2
    exit 1
  fi

  if [ "$(uname -s)" = "Darwin" ]; then
    local clang_bin ar_bin
    clang_bin=${PATMAT_CLANG_BIN:-/usr/bin/clang}
    ar_bin=${PATMAT_AR_BIN:-/usr/bin/ar}
    if [ ! -x "$clang_bin" ] || ! "$clang_bin" --version >/dev/null 2>&1; then
      echo "pat&mat: macOS source build requires $clang_bin (Xcode Command Line Tools; run 'xcode-select --install') to compile macos_auth.m. Aborting before modifying $dir." >&2
      exit 1
    fi
    if [ ! -x "$ar_bin" ]; then
      echo "pat&mat: macOS source build requires $ar_bin (Xcode Command Line Tools; run 'xcode-select --install') to archive macos_auth.m. Aborting before modifying $dir." >&2
      exit 1
    fi
  fi
}

check_build_prereqs

checkout_ref() {
  git -C "$dir" checkout --detach "$ref" 2>/dev/null || git -C "$dir" checkout --detach "origin/$ref"
}

if [ -d "$dir/.git" ]; then
  if [ -n "$ref" ]; then
    if ! git -C "$dir" fetch --tags origin || ! checkout_ref; then
      echo "pat&mat: could not switch $dir to $ref (local edits or unknown ref). Resolve git state or run \"$dir/scripts/patmat\" install directly." >&2
      exit 1
    fi
  elif ! git -C "$dir" pull --ff-only; then
    echo "pat&mat: could not fast-forward $dir (local edits or detached HEAD). Resolve git state, set PATMAT_REF=<tag>, or run \"$dir/scripts/patmat\" install directly." >&2
    exit 1
  fi
elif [ -e "$dir" ]; then
  echo "pat&mat: $dir exists but is not a pat-mat repository. Set PATMAT_HOME=<dir> to use another location and retry." >&2
  exit 1
else
  git clone "$repo" "$dir"
  if [ -n "$ref" ]; then
    if ! checkout_ref; then
      echo "pat&mat: could not check out $ref in $dir." >&2
      exit 1
    fi
  fi
fi

exec "$dir/scripts/patmat" install
