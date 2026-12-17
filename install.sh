#!/usr/bin/env bash
# pat&mat one-command install: clone (or update) the repository, then install into every supported CLI on this machine.
#   curl -fsSL https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.sh | bash
# Optional flags:
#   --dry-run       Zero-write preview (skips git clone/fetch/checkout and cargo build)
#   --json          Emit structured JSON when combined with --dry-run (or delegated install)
# Optional environment variables:
#   PATMAT_HOME     install directory (default ~/pat-mat)
#   PATMAT_REPO     repository URL (default https://github.com/x9ggg/pat-mat)
#   PATMAT_REF      tag, branch, or commit to pin (default: track the repository's default branch)
#   PATMAT_DRY_RUN  set to 1 to force --dry-run zero-write preview
set -euo pipefail

dir=${PATMAT_HOME:-$HOME/pat-mat}
repo=${PATMAT_REPO:-https://github.com/x9ggg/pat-mat}
ref=${PATMAT_REF:-}
dry_run=0
want_json=0

if [ "${PATMAT_DRY_RUN:-0}" = "1" ]; then
  dry_run=1
fi

for arg in "$@"; do
  case "$arg" in
    --dry-run) dry_run=1 ;;
    --json) want_json=1 ;;
    -h | --help)
      printf 'usage: install.sh [--dry-run] [--json] [--help]\n'
      printf 'Environment: PATMAT_HOME, PATMAT_REPO, PATMAT_REF, PATMAT_BIN, PATMAT_DRY_RUN\n'
      exit 0
      ;;
    *)
      printf 'pat&mat: unknown argument %s (supported: --dry-run, --json, --help)\n' "$arg" >&2
      exit 2
      ;;
  esac
done

# Statically verify (strictly read-only; NEVER execute an unverified script) that an existing
# checkout's scripts/patmat explicitly advertises zero-write --dry-run support.
# Older Phase 1 scripts (e.g. 938b06b) ignore --dry-run and immediately run cargo build & install.
checkout_supports_zero_write_dry_run() {
  local script=$1
  [ -f "$script" ] && [ -r "$script" ] && [ -x "$script" ] \
    && grep -q '^# patmat-capability: zero-write-dry-run-v1$' "$script" 2>/dev/null
}

# Zero-write --dry-run path: NEVER clone, fetch, pull, checkout, mkdir, or run cargo build.
if [ "$dry_run" = "1" ]; then
  if [ -d "$dir/.git" ]; then
    local_head="unknown"
    if command -v git >/dev/null 2>&1; then
      local_head=$(git --no-optional-locks -C "$dir" rev-parse --short HEAD 2>/dev/null || echo "unknown")
    fi
    if checkout_supports_zero_write_dry_run "$dir/scripts/patmat"; then
      if [ "$want_json" = "1" ]; then
        PATMAT_REF="$ref" exec "$dir/scripts/patmat" install --dry-run --json
      fi
      printf 'install.sh --dry-run (zero writes; git fetch/pull/checkout skipped):\n'
      printf '  PATMAT_HOME : %s (existing git checkout at %s)\n' "$dir" "$local_head"
      printf '  PATMAT_REPO : %s\n' "$repo"
      if [ -n "$ref" ]; then
        printf '  PATMAT_REF  : %s (would fetch tags and detach-checkout %s)\n' "$ref" "$ref"
      else
        printf '  PATMAT_REF  : <default branch> (would run git pull --ff-only)\n'
      fi
      printf '\n'
      PATMAT_REF="$ref" exec "$dir/scripts/patmat" install --dry-run
    fi

    # Existing checkout's scripts/patmat is missing or cannot be confirmed zero-write --dry-run
    # safe: NEVER execute it; emit a strictly zero-write basic preview directly.
    if [ "$want_json" = "1" ] && command -v jq >/dev/null 2>&1; then
      jq -cn --arg dir "$dir" --arg repo "$repo" --arg ref "$ref" --arg head "$local_head" \
        --arg bin_link "$HOME/.local/bin/patmat" \
        --arg manifest "$HOME/.local/state/patmat/install-manifest.json" \
        '{
          ok: true,
          data: {
            mode: "install",
            dry_run: true,
            preview_level: "basic",
            repo_root: $dir,
            repo_url: $repo,
            git_commit: (if $head == "unknown" then null else $head end),
            pinned_ref: (if $ref == "" then null else $ref end),
            items: [
              {id:"repo:update", kind:"git_update", component:"repository", action:"update", path:$dir, target:$repo, summary:(if $ref != "" then ("would fetch tags and detach-checkout " + $ref + " in " + $dir) else ("would run git pull --ff-only in " + $dir) end)},
              {id:"binary:patmat-rs", kind:"binary_build", component:"binary", action:"update", path:($dir + "/target/release/patmat-rs"), summary:"would build patmat-rs via cargo build --locked --release"},
              {id:"bin:patmat", kind:"symlink", component:"path", action:"ensure", path:$bin_link, target:($dir + "/scripts/patmat"), summary:"link patmat shim"},
              {id:"manifest:install", kind:"manifest", component:"manifest", action:"ensure", path:$manifest, permissions:"0600", summary:"record ownership manifest"}
            ],
            incomplete_checks: [
              {check:"checkout_dry_run_unverified", reason:("existing " + $dir + "/scripts/patmat could not be verified as zero-write --dry-run capable; skipped delegating to it to avoid accidental builds or writes")},
              {check:"git_update_skipped", reason:("existing checkout at " + $dir + " (HEAD " + $head + "); git fetch/pull/checkout skipped in --dry-run")},
              {check:"rust_binary_missing", reason:"delegated patmat-rs inspection skipped without verified checkout dry-run support; cargo build skipped in --dry-run"},
              {check:"strict_config_parse", reason:"strict TOML/JSON/UTF-8 config pre-parsing not completed without delegated patmat-rs"},
              {check:"live_service_checks", reason:"live herdr and daemon checks skipped in --dry-run"}
            ]
          }
        }'
      exit 0
    fi

    printf 'install.sh --dry-run (preview_level=basic, zero writes performed; git fetch/pull/checkout skipped):\n'
    printf '  PATMAT_HOME : %s (existing git checkout at %s)\n' "$dir" "$local_head"
    printf '  PATMAT_REPO : %s\n' "$repo"
    if [ -n "$ref" ]; then
      printf '  PATMAT_REF  : %s (would fetch tags and detach-checkout %s)\n' "$ref" "$ref"
    else
      printf '  PATMAT_REF  : <default branch> (would run git pull --ff-only)\n'
    fi
    printf '\nPlanned files, links & permissions:\n'
    if [ -n "$ref" ]; then
      printf '  update      git_update   %s — git fetch --tags origin && git checkout --detach %s\n' "$dir" "$ref"
    else
      printf '  update      git_update   %s — git pull --ff-only\n' "$dir"
    fi
    printf '  update      binary_build %s/target/release/patmat-rs — cargo build --locked --release [mode=0755]\n' "$dir"
    printf '  ensure      symlink      %s -> %s/scripts/patmat\n' "$HOME/.local/bin/patmat" "$dir"
    printf '  ensure      manifest     %s [mode=0600]\n' "$HOME/.local/state/patmat/install-manifest.json"
    printf '\nIncomplete checks (skipped in zero-write basic preview):\n'
    printf '  - checkout_dry_run_unverified: existing %s/scripts/patmat does not advertise zero-write --dry-run support; skipped delegating to avoid accidental builds or writes\n' "$dir"
    printf '  - git_update_skipped: git fetch/pull/checkout skipped in --dry-run\n'
    printf '  - strict_config_parse: strict TOML/JSON/UTF-8 config pre-parsing not completed without delegated patmat-rs\n'
    printf '  - live_service_checks: live herdr and daemon checks skipped to avoid waking services\n'
    exit 0
  fi

  if [ -e "$dir" ] && [ ! -d "$dir/.git" ]; then
    if [ "$want_json" = "1" ] && command -v jq >/dev/null 2>&1; then
      jq -cn --arg dir "$dir" --arg repo "$repo" --arg ref "$ref" \
        '{ok:false, error:{code:"install_failed", exit_code:1, stage:"install", message:($dir + " exists but is not a pat-mat repository.")}, data:{mode:"install", dry_run:true, preview_level:"basic", repo_root:$dir, repo_url:$repo, pinned_ref:(if $ref=="" then null else $ref end)}}'
    else
      printf 'pat&mat: %s exists but is not a pat-mat repository. Set PATMAT_HOME=<dir> to use another location and retry.\n' "$dir" >&2
    fi
    exit 1
  fi

  # Repository is not cloned yet: provide strictly zero-write basic preview.
  if [ "$want_json" = "1" ] && command -v jq >/dev/null 2>&1; then
    jq -cn --arg dir "$dir" --arg repo "$repo" --arg ref "$ref" \
      --arg bin_link "$HOME/.local/bin/patmat" \
      --arg manifest "$HOME/.local/state/patmat/install-manifest.json" \
      '{
        ok: true,
        data: {
          mode: "install",
          dry_run: true,
          preview_level: "basic",
          repo_root: $dir,
          repo_url: $repo,
          pinned_ref: (if $ref == "" then null else $ref end),
          items: [
            {id:"repo:clone", kind:"git_clone", component:"repository", action:"create", path:$dir, target:$repo, summary:("would clone " + $repo + " into " + $dir + (if $ref != "" then " and checkout " + $ref else "" end))},
            {id:"binary:patmat-rs", kind:"binary_build", component:"binary", action:"create", path:($dir + "/target/release/patmat-rs"), summary:"would build patmat-rs via cargo build --locked --release"},
            {id:"bin:patmat", kind:"symlink", component:"path", action:"create", path:$bin_link, target:($dir + "/scripts/patmat"), summary:"link patmat shim"},
            {id:"manifest:install", kind:"manifest", component:"manifest", action:"create", path:$manifest, permissions:"0600", summary:"record ownership manifest"}
          ],
          incomplete_checks: [
            {check:"repository_not_cloned", reason:("checkout directory " + $dir + " does not exist yet; git clone/fetch skipped in --dry-run")},
            {check:"rust_binary_missing", reason:"patmat-rs is not built yet; cargo build skipped in --dry-run"},
            {check:"strict_config_parse", reason:"strict TOML/JSON/UTF-8 config pre-parsing not completed without compiled patmat-rs"},
            {check:"live_service_checks", reason:"live herdr and daemon checks skipped in --dry-run"}
          ]
        }
      }'
    exit 0
  fi

  printf 'install.sh --dry-run (preview_level=basic, zero writes performed):\n'
  printf '  PATMAT_HOME : %s (would clone)\n' "$dir"
  printf '  PATMAT_REPO : %s\n' "$repo"
  if [ -n "$ref" ]; then
    printf '  PATMAT_REF  : %s (would checkout --detach %s after clone)\n' "$ref" "$ref"
  else
    printf '  PATMAT_REF  : <default branch>\n'
  fi
  printf '\nPlanned files, links & permissions:\n'
  printf '  create      git_clone    %s — clone %s\n' "$dir" "$repo"
  printf '  create      binary_build %s/target/release/patmat-rs — cargo build --locked --release [mode=0755]\n' "$dir"
  printf '  create      symlink      %s -> %s/scripts/patmat\n' "$HOME/.local/bin/patmat" "$dir"
  printf '  ensure      manifest     %s [mode=0600]\n' "$HOME/.local/state/patmat/install-manifest.json"
  printf '\nIncomplete checks (skipped in zero-write basic preview):\n'
  printf '  - repository_not_cloned: %s does not exist yet (git clone skipped in --dry-run)\n' "$dir"
  printf '  - rust_binary_missing: patmat-rs is not built yet (cargo build skipped in --dry-run)\n'
  printf '  - strict_config_parse: strict TOML/JSON/UTF-8 config pre-parsing not completed before clone & build\n'
  printf '  - live_service_checks: live herdr and daemon checks skipped to avoid waking services\n'
  exit 0
fi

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

if [ "$want_json" = "1" ]; then
  PATMAT_REF="$ref" exec "$dir/scripts/patmat" install --json
fi
PATMAT_REF="$ref" exec "$dir/scripts/patmat" install
