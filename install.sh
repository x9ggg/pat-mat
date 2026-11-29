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
