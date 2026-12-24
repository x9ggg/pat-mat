#!/usr/bin/env bash
# pat&mat one-command install: installs the matching-platform prebuilt release bundle by default
# (verifying version, architecture, launcher, manifest, permissions, and integrity BEFORE replacing
# any existing install), with source install (`--from-source` + `PATMAT_REF`) retained.
#   curl -fsSL https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.sh | bash
# Optional flags:
#   --dry-run              Zero-write, zero-download preview (skips downloads, git, and cargo build)
#   --json                 Emit structured JSON when combined with --dry-run (or delegated install)
#   --from-source          Install/build from git source instead of prebuilt release bundle
#   --release              Force prebuilt release bundle installation
#   --no-login-autostart   Keep on-demand service only (disable login auto-start in service plan)
#   --pause-old-queue      Arm pre-reinstall old-queue pause gate
#   --desktop <client-id>  Select a desktop client for selective auth & config setup (repeatable)
#   --desktop-app ID=PATH  Optional absolute .app bundle path override for a desktop client
#   --desktop-scope SCOPE  Optional desktop pairing scope (legacy_basic|full)
# Optional environment variables:
#   PATMAT_HOME             install directory (default ~/pat-mat)
#   PATMAT_INSTALL_METHOD   auto (default) | release | source
#   PATMAT_RELEASE_BASE_URL base URL or local dir/file:// path for release bundles and SHA256SUMS
#   PATMAT_RELEASE_VERSION  release version to install (default 0.2.0, or derived from PATMAT_REF)
#   PATMAT_TARGET           optional target override (macos-arm64|linux-x64|linux-arm64|windows-x64)
#   PATMAT_REPO             git repository URL (default https://github.com/x9ggg/pat-mat)
#   PATMAT_REF              tag, branch, or commit to pin (source install) or release version tag
#   PATMAT_DRY_RUN          set to 1 to force --dry-run zero-write preview
set -euo pipefail

DEFAULT_REPO="https://github.com/x9ggg/pat-mat"
DEFAULT_RELEASE_VERSION="0.2.0"

repo=${PATMAT_REPO:-$DEFAULT_REPO}
ref=${PATMAT_REF:-}
method=${PATMAT_INSTALL_METHOD:-auto}
release_base_env=${PATMAT_RELEASE_BASE_URL:-}
release_ver_env=${PATMAT_RELEASE_VERSION:-}
target_override=${PATMAT_TARGET:-}
dry_run=0
want_json=0
login_autostart=1
pause_old_queue=0
has_desktop_app_or_scope=0
desktop_clients=()
forward_args=()

if [ "${PATMAT_DRY_RUN:-0}" = "1" ]; then
  dry_run=1
fi

expect_opt=""
for arg in "$@"; do
  if [ -n "$expect_opt" ]; then
    forward_args+=("$expect_opt" "$arg")
    if [ "$expect_opt" = "--desktop" ]; then
      desktop_clients+=("$arg")
    elif [ "$expect_opt" = "--desktop-app" ] || [ "$expect_opt" = "--desktop-scope" ]; then
      has_desktop_app_or_scope=1
    fi
    expect_opt=""
    continue
  fi
  case "$arg" in
    --dry-run) dry_run=1 ;;
    --json) want_json=1 ;;
    --from-source) method="source" ;;
    --release) method="release" ;;
    --no-login-autostart)
      login_autostart=0
      forward_args+=("--no-login-autostart")
      ;;
    --pause-old-queue)
      pause_old_queue=1
      forward_args+=("--pause-old-queue")
      ;;
    --desktop | --desktop-app | --desktop-scope)
      expect_opt="$arg"
      ;;
    -h | --help)
      printf 'usage: install.sh [--dry-run] [--json] [--from-source | --release] [--no-login-autostart] [--pause-old-queue] [--desktop ID] [--desktop-app ID=PATH] [--desktop-scope SCOPE] [--help]\n'
      printf 'Environment: PATMAT_HOME, PATMAT_INSTALL_METHOD, PATMAT_RELEASE_BASE_URL, PATMAT_RELEASE_VERSION, PATMAT_TARGET, PATMAT_REPO, PATMAT_REF, PATMAT_BIN, PATMAT_DRY_RUN\n'
      exit 0
      ;;
    *)
      printf 'pat&mat: unknown argument %s (supported: --dry-run, --json, --from-source, --release, --no-login-autostart, --pause-old-queue, --desktop, --desktop-app, --desktop-scope, --help)\n' "$arg" >&2
      exit 2
      ;;
  esac
done

if [ -n "$expect_opt" ]; then
  printf 'pat&mat: %s requires a value\n' "$expect_opt" >&2
  exit 2
fi

fail_install() {
  local msg=$1 next_step=${2:-"Set PATMAT_HOME=<dir> to a valid target directory and retry."}
  if [ "$want_json" = "1" ] && command -v jq >/dev/null 2>&1; then
    jq -cn --arg msg "$msg" --arg next "$next_step" \
      '{ok:false, error:{code:"install_failed", exit_code:1, stage:"install", message:$msg, next_step:$next}}'
  else
    printf 'pat&mat: install_failed: %s\n' "$msg" >&2
  fi
  exit 1
}

normalize_install_dir() {
  local raw=$1 home_norm="${HOME:-}" trimmed norm
  while [ "${home_norm%/}" != "$home_norm" ]; do
    home_norm="${home_norm%/}"
  done

  trimmed=$(printf '%s' "$raw" | tr -d '[:space:]')
  if [ -z "$trimmed" ]; then
    return 1
  fi
  case "$raw" in
    *$'\n'* | *$'\r'*)
      return 1
      ;;
  esac

  norm="$raw"
  while [ "${norm%/}" != "$norm" ]; do
    norm="${norm%/}"
  done
  if [ -z "$norm" ]; then
    return 1
  fi

  case "$norm" in
    "/" | "." | ".." | */.. | ../* | */../* | */. | ./* | */./* | [A-Za-z]:)
      return 1
      ;;
  esac
  if [ -n "$home_norm" ] && [ "$norm" = "$home_norm" ]; then
    return 1
  fi

  printf '%s' "$norm"
  return 0
}

if [ -n "${PATMAT_HOME+x}" ]; then
  raw_dir=$PATMAT_HOME
else
  home_base=${HOME:-}
  while [ "${home_base%/}" != "$home_base" ]; do
    home_base="${home_base%/}"
  done
  if [ -z "$home_base" ]; then
    fail_install "HOME is unset or root; set PATMAT_HOME to a dedicated install directory."
  fi
  raw_dir="${home_base}/pat-mat"
fi

if ! dir=$(normalize_install_dir "$raw_dir"); then
  fail_install "invalid or unsafe PATMAT_HOME '${raw_dir}' (must not be empty, '/', '.', '..', contain '..' segments, or equal HOME; existing installation untouched)."
fi

case "$method" in
  auto | release | source) ;;
  *)
    printf 'pat&mat: invalid PATMAT_INSTALL_METHOD=%s (expected auto, release, or source)\n' "$method" >&2
    exit 2
    ;;
esac

# Reject embedded CR/LF in PATMAT_REF and PATMAT_RELEASE_VERSION before trimming horizontal
# whitespace (pure Bash 3.2 parameter expansion; S-8 / P-W11).
case "$ref" in
  *$'\n'* | *$'\r'*)
    printf 'pat&mat: invalid PATMAT_REF (must be a single line without CR/LF)\n' >&2
    exit 2
    ;;
esac
case "$release_ver_env" in
  *$'\n'* | *$'\r'*)
    printf 'pat&mat: invalid PATMAT_RELEASE_VERSION (must be a single line without CR/LF)\n' >&2
    exit 2
    ;;
esac
while [ -n "$ref" ] && [ "${ref#[[:blank:]]}" != "$ref" ]; do
  ref="${ref#[[:blank:]]}"
done
while [ -n "$ref" ] && [ "${ref%[[:blank:]]}" != "$ref" ]; do
  ref="${ref%[[:blank:]]}"
done
while [ -n "$release_ver_env" ] && [ "${release_ver_env#[[:blank:]]}" != "$release_ver_env" ]; do
  release_ver_env="${release_ver_env#[[:blank:]]}"
done
while [ -n "$release_ver_env" ] && [ "${release_ver_env%[[:blank:]]}" != "$release_ver_env" ]; do
  release_ver_env="${release_ver_env%[[:blank:]]}"
done

# Strict anchored release version tag check (Bash 3.2 compatible; P8 / FIX-13).
# Accepts `0.2.0`, `v0.2.0`, `v0.2.0-rc.1`; rejects multiline strings, `main`, branches, commit SHAs, `vv0.2.0`, etc.
is_release_version_ref() {
  local raw=$1
  [ -n "$raw" ] || return 1
  case "$raw" in
    *$'\n'* | *$'\r'*) return 1 ;;
  esac
  grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$' <<<"$raw"
}

strip_single_leading_v() {
  local raw=$1
  case "$raw" in
    v*) printf '%s' "${raw#v}" ;;
    *) printf '%s' "$raw" ;;
  esac
}

if [ -n "$release_ver_env" ] && ! is_release_version_ref "$release_ver_env"; then
  printf 'pat&mat: invalid PATMAT_RELEASE_VERSION=%s (expected semver version like 0.2.0)\n' "$release_ver_env" >&2
  exit 2
fi

if [ -n "$release_ver_env" ] && [ -n "$ref" ]; then
  if ! is_release_version_ref "$ref" || [ "$(strip_single_leading_v "$release_ver_env")" != "$(strip_single_leading_v "$ref")" ]; then
    printf 'pat&mat: conflicting PATMAT_RELEASE_VERSION=%s and PATMAT_REF=%s (pass a matching release version, or unset PATMAT_RELEASE_VERSION before using --from-source)\n' "$release_ver_env" "$ref" >&2
    exit 2
  fi
fi

# Resolve effective install method (P8 / FIX-13):
# - Explicit `release` with a non-release `PATMAT_REF` (branch/commit) fails fast with exit 2.
# - `auto` with a non-release `PATMAT_REF` (branch/commit) routes to `source` (unless conflicting
#   with an explicit `PATMAT_RELEASE_BASE_URL`, which fails fast with exit 2).
# - Default one-command install uses matching-platform prebuilt release bundle (`release`).
# - Explicit `--from-source`, `PATMAT_INSTALL_METHOD=source`, custom `PATMAT_REPO`, or an existing
#   git checkout at `$dir/.git` uses `source` (retaining `PATMAT_REF` and build preflight).
effective_method="$method"
if [ "$effective_method" = "release" ]; then
  if [ -n "$ref" ] && ! is_release_version_ref "$ref"; then
    printf 'pat&mat: PATMAT_REF=%s is a branch or commit, not a release version; rerun with --from-source (PATMAT_INSTALL_METHOD=source)\n' "$ref" >&2
    exit 2
  fi
elif [ "$effective_method" = "auto" ]; then
  if [ -n "$ref" ] && ! is_release_version_ref "$ref"; then
    if [ -n "$release_base_env" ]; then
      printf 'pat&mat: conflicting PATMAT_RELEASE_BASE_URL with non-release PATMAT_REF=%s; unset PATMAT_RELEASE_BASE_URL or use --from-source\n' "$ref" >&2
      exit 2
    fi
    effective_method="source"
  elif [ -n "$release_base_env" ]; then
    effective_method="release"
  elif [ "$repo" != "$DEFAULT_REPO" ] || [ -d "$dir/.git" ]; then
    effective_method="source"
  else
    effective_method="release"
  fi
fi

detect_target_platform() {
  if [ -n "$target_override" ]; then
    case "$target_override" in
      macos-arm64 | linux-x64 | linux-arm64 | windows-x64)
        printf '%s' "$target_override"
        return 0
        ;;
      *)
        return 1
        ;;
    esac
  fi
  local os arch
  os=$(uname -s)
  arch=$(uname -m)
  case "$os:$arch" in
    Darwin:arm64 | Darwin:aarch64) printf 'macos-arm64' ;;
    Linux:x86_64 | Linux:amd64) printf 'linux-x64' ;;
    Linux:aarch64 | Linux:arm64) printf 'linux-arm64' ;;
    MINGW*:x86_64 | MSYS*:x86_64 | CYGWIN*:x86_64) printf 'windows-x64' ;;
    *) return 1 ;;
  esac
}

resolve_release_version() {
  if [ -n "$release_ver_env" ]; then
    strip_single_leading_v "$release_ver_env"
    return 0
  fi
  if [ -n "$ref" ] && is_release_version_ref "$ref"; then
    strip_single_leading_v "$ref"
    return 0
  fi
  printf '%s' "$DEFAULT_RELEASE_VERSION"
}

sha256_file() {
  local path=$1
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print tolower($1)}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$path" | awk '{print tolower($NF)}'
  else
    return 1
  fi
}

# Statically verify (strictly read-only; NEVER execute an unverified script) that an existing
# checkout/bundle's scripts/patmat explicitly advertises zero-write --dry-run support.
checkout_supports_zero_write_dry_run() {
  local script=$1
  [ -f "$script" ] && [ -r "$script" ] && [ -x "$script" ] \
    && grep -q '^# patmat-capability: zero-write-dry-run-v1$' "$script" 2>/dev/null
}

fetch_artifact() {
  local base=$1 name=$2 dest=$3
  case "$base" in
    file://*)
      local local_dir="${base#file://}"
      local src="${local_dir%/}/${name}"
      [ -f "$src" ] && [ ! -L "$src" ] || return 1
      cp "$src" "$dest"
      ;;
    /*)
      local src="${base%/}/${name}"
      [ -f "$src" ] && [ ! -L "$src" ] || return 1
      cp "$src" "$dest"
      ;;
    *)
      command -v curl >/dev/null 2>&1 || return 1
      curl -fsSL "${base%/}/${name}" -o "$dest"
      ;;
  esac
}

verify_archive_sha256sums() {
  local sums_file=$1 archive_file=$2 archive_name=$3
  local expected="" count=0 line digest rest fname
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      "" | \#*) continue ;;
    esac
    digest=$(printf '%s\n' "$line" | awk '{print tolower($1)}')
    rest=$(printf '%s\n' "$line" | awk '{print $2}')
    fname=${rest#\*}
    fname=${fname#./}
    if [ "$fname" = "$archive_name" ]; then
      expected="$digest"
      count=$((count + 1))
    fi
  done <"$sums_file"

  if [ "$count" -ne 1 ] || [ -z "$expected" ]; then
    printf 'pat&mat: install_failed: SHA256SUMS missing unique checksum entry for %s (existing installation untouched)\n' "$archive_name" >&2
    return 1
  fi
  case "$expected" in
    *[!0-9a-f]*)
      printf 'pat&mat: install_failed: invalid SHA-256 entry in SHA256SUMS for %s (existing installation untouched)\n' "$archive_name" >&2
      return 1
      ;;
  esac
  if [ "${#expected}" -ne 64 ]; then
    printf 'pat&mat: install_failed: malformed SHA-256 length in SHA256SUMS for %s (existing installation untouched)\n' "$archive_name" >&2
    return 1
  fi

  local actual
  if ! actual=$(sha256_file "$archive_file"); then
    printf 'pat&mat: install_failed: no SHA-256 tool (shasum/sha256sum/openssl) available to verify %s (existing installation untouched)\n' "$archive_name" >&2
    return 1
  fi
  if [ "$actual" != "$expected" ]; then
    printf 'pat&mat: install_failed: archive SHA-256 mismatch for %s (expected %s, got %s; existing installation untouched)\n' "$archive_name" "$expected" "$actual" >&2
    return 1
  fi
  return 0
}

# Pre-exec ELF64 architecture check for Linux targets so a wrong-arch or non-ELF staged binary
# is rejected BEFORE attempting to execute it (Issue #50).
verify_linux_elf_arch() {
  local bin_path=$1 expected_target=$2
  local expected_em=""
  case "$expected_target" in
    linux-x64) expected_em="3e 00" ;;
    linux-arm64) expected_em="b7 00" ;;
    *) return 0 ;;
  esac
  command -v od >/dev/null 2>&1 || return 0
  local hdr_bytes magic class_endian em_pair
  hdr_bytes=$(od -An -tx1 -N 20 "$bin_path" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//' | tr '[:upper:]' '[:lower:]')
  magic=$(printf '%s\n' "$hdr_bytes" | awk '{print $1" "$2" "$3" "$4}')
  class_endian=$(printf '%s\n' "$hdr_bytes" | awk '{print $5" "$6}')
  em_pair=$(printf '%s\n' "$hdr_bytes" | awk '{print $19" "$20}')
  if [ "$magic" != "7f 45 4c 46" ] || [ "$class_endian" != "02 01" ] || [ "$em_pair" != "$expected_em" ]; then
    printf 'pat&mat: install_failed: staged binary %s failed ELF64 architecture check for %s (magic=%s class/data=%s e_machine=%s, expected %s; existing installation untouched)\n' \
      "$bin_path" "$expected_target" "$magic" "$class_endian" "$em_pair" "$expected_em" >&2
    return 1
  fi
  return 0
}

# Pre-exec PE32+ x86-64 architecture check for Windows x64 targets so a wrong-arch or non-PE
# staged binary is rejected BEFORE attempting to execute it.
verify_windows_pe64_arch() {
  local bin_path=$1
  command -v od >/dev/null 2>&1 || return 0
  local mz pe_off_hex b0 b1 b2 b3 pe_off pe_hdr
  mz=$(od -An -tx1 -N 2 "$bin_path" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//' | tr '[:upper:]' '[:lower:]')
  if [ "$mz" != "4d 5a" ]; then
    printf 'pat&mat: install_failed: staged binary %s is not a valid PE executable (MZ header=%s; existing installation untouched)\n' \
      "$bin_path" "$mz" >&2
    return 1
  fi
  pe_off_hex=$(od -An -tx1 -j 60 -N 4 "$bin_path" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//' | tr '[:upper:]' '[:lower:]')
  b0=""
  b1=""
  b2=""
  b3=""
  read -r b0 b1 b2 b3 <<<"$pe_off_hex"
  if [ -z "$b3" ]; then
    printf 'pat&mat: install_failed: staged binary %s has truncated DOS header (existing installation untouched)\n' "$bin_path" >&2
    return 1
  fi
  case "$b0$b1$b2$b3" in
    *[!0-9a-f]*)
      printf 'pat&mat: install_failed: staged binary %s has malformed PE offset bytes (existing installation untouched)\n' "$bin_path" >&2
      return 1
      ;;
  esac
  pe_off=$(( 16#${b0} + (16#${b1} << 8) + (16#${b2} << 16) + (16#${b3} << 24) ))
  if [ "$pe_off" -lt 64 ] || [ "$pe_off" -gt 4090 ]; then
    printf 'pat&mat: install_failed: staged binary %s has out-of-range PE offset %s (existing installation untouched)\n' "$bin_path" "$pe_off" >&2
    return 1
  fi
  pe_hdr=$(od -An -tx1 -j "$pe_off" -N 6 "$bin_path" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//' | tr '[:upper:]' '[:lower:]')
  if [ "$pe_hdr" != "50 45 00 00 64 86" ]; then
    printf 'pat&mat: install_failed: staged binary %s failed PE32+ x86-64 architecture check (header=%s, expected 50 45 00 00 64 86; existing installation untouched)\n' \
      "$bin_path" "$pe_hdr" >&2
    return 1
  fi
  return 0
}

is_windows_shell_host() {
  case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) return 0 ;;
    *) return 1 ;;
  esac
}

windows_launcher_is_valid() {
  local launcher=$1
  [ -f "$launcher" ] && [ ! -L "$launcher" ] && [ -r "$launcher" ] \
    && grep -q 'patmat-rs\.exe' "$launcher" 2>/dev/null \
    && grep -q 'patmat-capability: zero-write-dry-run-v1' "$launcher" 2>/dev/null
}

to_windows_path() {
  local p=$1
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -w "$p"
  else
    printf '%s' "$p"
  fi
}

try_handoff_windows_install_ps1() {
  local rel_ver=$1
  is_windows_shell_host || return 1
  [ "$has_desktop_app_or_scope" = "0" ] || return 1
  local self_src="${BASH_SOURCE[0]:-}"
  [ -n "$self_src" ] && [ -f "$self_src" ] || return 1
  local script_dir ps_script ps_bin=""
  script_dir=$(cd -- "$(dirname "$self_src")" && pwd -P)
  ps_script="${script_dir}/install.ps1"
  [ -f "$ps_script" ] && [ ! -L "$ps_script" ] && [ -r "$ps_script" ] || return 1

  if command -v pwsh >/dev/null 2>&1; then
    ps_bin="pwsh"
  elif command -v powershell.exe >/dev/null 2>&1; then
    ps_bin="powershell.exe"
  elif command -v powershell >/dev/null 2>&1; then
    ps_bin="powershell"
  else
    return 1
  fi

  local win_script win_dir win_base ps_args=()
  win_script=$(to_windows_path "$ps_script")
  win_dir=$(to_windows_path "$dir")
  ps_args=(-NoProfile -File "$win_script" -Release -InstallDir "$win_dir" -ReleaseVersion "$rel_ver")
  if [ "$dry_run" = "1" ]; then ps_args+=(-DryRun); fi
  if [ "$want_json" = "1" ]; then ps_args+=(-Json); fi
  if [ "$login_autostart" = "0" ]; then ps_args+=(-NoLoginAutostart); fi
  if [ "$pause_old_queue" = "1" ]; then ps_args+=(-PauseOldQueue); fi
  if [ -n "$ref" ]; then ps_args+=(-Ref "$ref"); fi
  if [ "$repo" != "$DEFAULT_REPO" ]; then ps_args+=(-Repo "$repo"); fi
  if [ -n "$release_base_env" ]; then
    case "$release_base_env" in
      /*)
        win_base=$(to_windows_path "$release_base_env")
        ps_args+=(-ReleaseBaseUrl "$win_base")
        ;;
      file:///*)
        win_base=$(to_windows_path "${release_base_env#file://}")
        ps_args+=(-ReleaseBaseUrl "$win_base")
        ;;
      *)
        ps_args+=(-ReleaseBaseUrl "$release_base_env")
        ;;
    esac
  fi
  local joined_desktop="" c
  for c in ${desktop_clients[@]+"${desktop_clients[@]}"}; do
    if [ -n "$joined_desktop" ]; then joined_desktop="${joined_desktop},"; fi
    joined_desktop="${joined_desktop}${c}"
  done
  if [ -n "$joined_desktop" ]; then
    ps_args+=(-Desktop "$joined_desktop")
  fi
  exec "$ps_bin" "${ps_args[@]}"
}

# =============================================================================
# Prebuilt Release Bundle Path (default one-command install)
# =============================================================================
if [ "$effective_method" = "release" ]; then
  target=""
  if ! target=$(detect_target_platform); then
    msg="unsupported platform ($(uname -s)/$(uname -m)) for prebuilt release bundles (supported: macos-arm64, linux-x64, linux-arm64, windows-x64); rerun with --from-source to build from source."
    if [ "$want_json" = "1" ] && command -v jq >/dev/null 2>&1; then
      jq -cn --arg msg "$msg" \
        '{ok:false, error:{code:"install_failed", exit_code:1, stage:"install", message:$msg, next_step:"Rerun install.sh --from-source (with Rust >= 1.85.0) to build from source."}}'
    else
      printf 'pat&mat: install_failed: %s\n' "$msg" >&2
    fi
    exit 1
  fi

  rel_ver=$(resolve_release_version)
  if [ "$target" = "windows-x64" ]; then
    archive_name="patmat-${rel_ver}-${target}.zip"
  else
    archive_name="patmat-${rel_ver}-${target}.tar.gz"
  fi
  if [ -n "$release_base_env" ]; then
    release_base=${release_base_env%/}
  elif [ -n "$release_ver_env" ] || [ -n "$ref" ]; then
    release_base="${repo%/}/releases/download/v${rel_ver}"
  else
    release_base="${repo%/}/releases/latest/download"
  fi
  archive_url="${release_base}/${archive_name}"
  checksums_url="${release_base}/SHA256SUMS"

  # Strictly zero-write, zero-download --dry-run preview!
  if [ "$dry_run" = "1" ]; then
    autostart_bool="true"
    [ "$login_autostart" = "0" ] && autostart_bool="false"
    pause_bool="false"
    [ "$pause_old_queue" = "1" ] && pause_bool="true"
    svc_mgr="launchd"
    svc_unit="$HOME/Library/LaunchAgents/com.patmat.daemon.plist"
    case "$target" in
      linux-x64 | linux-arm64)
        svc_mgr="systemd_user"
        svc_unit="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/patmatd.service"
        ;;
      windows-x64)
        svc_mgr="windows_login_item"
        svc_unit="$HOME/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/patmat-daemon.cmd"
        ;;
    esac
    if [ "$want_json" = "1" ] && command -v jq >/dev/null 2>&1; then
      jq -cn \
        --arg dir "$dir" \
        --arg target "$target" \
        --arg ver "$rel_ver" \
        --arg archive_url "$archive_url" \
        --arg checksums_url "$checksums_url" \
        --arg bin_link "$HOME/.local/bin/patmat" \
        --arg manifest "$HOME/.local/state/patmat/install-manifest.json" \
        --arg svc_mgr "$svc_mgr" \
        --arg svc_unit "$svc_unit" \
        --argjson autostart "$autostart_bool" \
        --argjson pause_old_queue "$pause_bool" \
        '{
          ok: true,
          data: {
            mode: "install",
            install_method: "release",
            dry_run: true,
            preview_level: "basic",
            patmat_version: $ver,
            target: $target,
            repo_root: $dir,
            release_url: $archive_url,
            checksums_url: $checksums_url,
            verification_checks: ["version", "architecture", "launcher", "manifest", "permissions", "integrity"],
            service_plan: {
              include_service: true,
              service_manager: $svc_mgr,
              unit_path: $svc_unit,
              login_autostart_enabled: $autostart,
              manual_stop_exit_code: 0,
              restart_on_failure_only: true
            },
            desktop_clients: ["antigravity-desktop", "codex-desktop", "deepseek-desktop", "claude-desktop"],
            pause_old_queue: $pause_old_queue,
            source_fallback: "install.sh --from-source (supports PATMAT_REF)",
            items: [
              {id:"release:download", kind:"release_bundle", component:"release", action:"download_and_verify", path:$dir, target:$archive_url, summary:("would download " + $archive_url + " + SHA256SUMS into temp staging and verify version, architecture, launcher, manifest, permissions, and integrity before replacing " + $dir)},
              (if $target == "windows-x64" then
                {id:"bin:patmat", kind:"launcher", component:"path", action:"ensure", path:($dir + "/bin/patmat.cmd"), target:($dir + "/bin/patmat-rs.exe"), summary:"Windows launcher bin/patmat.cmd (prefer install.ps1 on Windows)"}
              else
                {id:"bin:patmat", kind:"symlink", component:"path", action:"ensure", path:$bin_link, target:($dir + "/scripts/patmat"), summary:"link patmat shim"}
              end),
              {id:"service:login_autostart", kind:"service", component:"service", action:(if $autostart then "plan_login_autostart" else "service_on_demand_only" end), path:$svc_unit, summary:("include per-user " + $svc_mgr + " service and login auto-start plan")},
              {id:"manifest:install", kind:"manifest", component:"manifest", action:"ensure", path:$manifest, permissions:"0600", summary:"record ownership manifest"}
            ],
            incomplete_checks: [
              {check:"release_download_skipped", reason:"zero-download --dry-run preview skipped fetching release bundle and SHA256SUMS"},
              {check:"bundle_verification_skipped", reason:"6-point bundle verification (version, architecture, launcher, manifest, permissions, integrity) runs before replacement during real install"},
              {check:"live_service_checks", reason:"live herdr and daemon checks skipped in --dry-run"}
            ]
          }
        }'
      exit 0
    fi

    printf 'install.sh --dry-run (install_method=release, preview_level=basic, zero writes & zero downloads performed):\n'
    printf '  PATMAT_HOME   : %s\n' "$dir"
    printf '  target        : %s\n' "$target"
    printf '  version       : %s\n' "$rel_ver"
    printf '  release_url   : %s\n' "$archive_url"
    printf '  checksums_url : %s\n' "$checksums_url"
    printf '  pre-swap checks (6): version, architecture, launcher, manifest, permissions, integrity\n'
    printf '  service plan  : %s (%s); login auto-start=%s (manual stop pauses without relaunch)\n' "$svc_mgr" "$svc_unit" "$autostart_bool"
    printf '  desktop plan  : antigravity-desktop, codex-desktop, deepseek-desktop, claude-desktop (credentials never written to config)\n'
    printf '  source option : rerun with --from-source (and optional PATMAT_REF=<tag|branch|sha>)\n'
    exit 0
  fi

  # On native MSYS/Git Bash/Cygwin, prefer deterministic handoff to sibling install.ps1 when available.
  if [ "$target" = "windows-x64" ]; then
    try_handoff_windows_install_ps1 "$rel_ver" || true
  fi

  # Real release bundle install: stage in temp dir, verify ALL 6 dimensions BEFORE touching `$dir`.
  if [ -L "$dir" ]; then
    fail_install "refusing symlink PATMAT_HOME $dir (existing target untouched). Set PATMAT_HOME=<dir> to a regular directory."
  fi
  if [ -e "$dir" ]; then
    if [ ! -d "$dir" ] || { [ ! -f "$dir/scripts/patmat" ] && [ ! -f "$dir/bin/patmat.cmd" ] && [ ! -f "$dir/bundle-manifest.json" ] && [ ! -f "$dir/SKILL.md" ]; }; then
      fail_install "$dir exists but is not a pat-mat installation. Set PATMAT_HOME=<dir> to use another location."
    fi
  fi

  parent_dir=$(dirname "$dir")
  base_name=$(basename "$dir")
  mkdir -p "$parent_dir"
  stage_root=$(mktemp -d "${parent_dir}/.patmat-release-stage.XXXXXX")
  backup_root=""
  backup_dir=""
  swap_committed=0

  cleanup_release_swap() {
    if [ "$swap_committed" != "1" ] && [ -n "$backup_dir" ] && [ -e "$backup_dir" ]; then
      if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then
        if mv "$backup_dir" "$dir" 2>/dev/null; then
          rmdir "$backup_root" 2>/dev/null || true
        fi
      fi
    fi
    if [ -n "$stage_root" ] && [ -e "$stage_root" ]; then
      rm -rf "$stage_root"
    fi
  }
  trap cleanup_release_swap EXIT
  chmod 700 "$stage_root"

  archive_path="$stage_root/$archive_name"
  sums_path="$stage_root/SHA256SUMS"

  if ! fetch_artifact "$release_base" "$archive_name" "$archive_path"; then
    printf 'pat&mat: install_failed: failed to download release bundle %s (existing installation untouched). Retry or use `install.sh --from-source`.\n' "$archive_url" >&2
    exit 1
  fi
  if ! fetch_artifact "$release_base" "SHA256SUMS" "$sums_path"; then
    printf 'pat&mat: install_failed: failed to download %s (existing installation untouched). Retry or use `install.sh --from-source`.\n' "$checksums_url" >&2
    exit 1
  fi

  # Integrity pre-check on archive before extracting anything.
  verify_archive_sha256sums "$sums_path" "$archive_path" "$archive_name"

  unpack_dir="$stage_root/unpacked"
  mkdir -p "$unpack_dir"
  if [ "$target" = "windows-x64" ]; then
    command -v unzip >/dev/null 2>&1 || {
      printf 'pat&mat: install_failed: unzip is required to extract %s (existing installation untouched)\n' "$archive_name" >&2
      exit 1
    }
    # Pre-scan .zip entries BEFORE extracting to reject absolute paths, drive letters, `..`
    # traversal, symlinks, devices, FIFOs, and sockets.
    zip_prescan_ok=0
    if zip_entries=$(unzip -Z -1 "$archive_path" 2>/dev/null) && zip_modes=$(unzip -Z -s "$archive_path" 2>/dev/null); then
      zip_prescan_ok=1
      if grep -Eq '(^/|^[A-Za-z]:|(^|[/\\])\.\.([/\\]|$))' <<<"$zip_entries"; then
        printf 'pat&mat: install_failed: archive %s contains unsafe path traversal (existing installation untouched)\n' "$archive_name" >&2
        exit 1
      fi
      if grep -Eq '^[lbcps][rwxSTst-]{9}[[:space:]]' <<<"$zip_modes"; then
        printf 'pat&mat: install_failed: archive %s contains disallowed symlink or special file entry (existing installation untouched)\n' "$archive_name" >&2
        exit 1
      fi
    elif command -v python3 >/dev/null 2>&1; then
      zip_prescan_ok=1
      if ! python3 - "$archive_path" <<'PYEOF'
import re, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "r") as zf:
    for info in zf.infolist():
        name = info.filename
        norm = name.replace("\\", "/")
        if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm) or re.search(r"(^|/)\.\.(/|$)", norm):
            sys.exit(2)
        mode_type = (info.external_attr >> 16) & 0o170000
        if mode_type in (0o120000, 0o010000, 0o020000, 0o060000, 0o140000):
            sys.exit(3)
PYEOF
      then
        printf 'pat&mat: install_failed: archive %s contains unsafe path traversal, symlink, or special entry (existing installation untouched)\n' "$archive_name" >&2
        exit 1
      fi
    fi
    if [ "$zip_prescan_ok" != "1" ]; then
      printf 'pat&mat: install_failed: unable to pre-scan zip archive %s safely before extraction (existing installation untouched)\n' "$archive_name" >&2
      exit 1
    fi
    if ! unzip -q "$archive_path" -d "$unpack_dir"; then
      printf 'pat&mat: install_failed: failed to extract %s (existing installation untouched)\n' "$archive_name" >&2
      exit 1
    fi
  else
    command -v tar >/dev/null 2>&1 || {
      printf 'pat&mat: install_failed: tar is required to extract %s (existing installation untouched)\n' "$archive_name" >&2
      exit 1
    }
    # Pre-scan tar entries BEFORE unpacking to reject absolute paths, `..` traversal, symlinks (l),
    # hardlinks (h), devices (b/c), FIFOs (p), or any non-regular/non-directory entry.
    tar_entries=""
    if ! tar_entries=$(tar -tzf "$archive_path"); then
      printf 'pat&mat: install_failed: failed to list %s (existing installation untouched)\n' "$archive_name" >&2
      exit 1
    fi
    if grep -Eq '(^/|(^|/)\.\.(/|$))' <<<"$tar_entries"; then
      printf 'pat&mat: install_failed: archive %s contains unsafe path traversal (existing installation untouched)\n' "$archive_name" >&2
      exit 1
    fi
    tar_verbose=""
    if ! tar_verbose=$(tar -tvzf "$archive_path"); then
      printf 'pat&mat: install_failed: failed to inspect entry types in %s (existing installation untouched)\n' "$archive_name" >&2
      exit 1
    fi
    if ! awk 'NF > 0 { t = substr($0, 1, 1); if (t != "-" && t != "d") exit 1 }' <<<"$tar_verbose"; then
      printf 'pat&mat: install_failed: archive %s contains disallowed symlink, hardlink, device, or FIFO entry (existing installation untouched)\n' "$archive_name" >&2
      exit 1
    fi
    if ! tar -xzf "$archive_path" -C "$unpack_dir"; then
      printf 'pat&mat: install_failed: failed to extract %s (existing installation untouched)\n' "$archive_name" >&2
      exit 1
    fi
  fi

  # Normalize unpacked bundle root (accepts flat root or single wrapper directory).
  stage_dir="$unpack_dir"
  if [ ! -f "$stage_dir/bundle-manifest.json" ]; then
    candidate_count=0
    candidate_dir=""
    for entry in "$unpack_dir"/*; do
      if [ -d "$entry" ] && [ ! -L "$entry" ] && [ -f "$entry/bundle-manifest.json" ]; then
        candidate_dir="$entry"
        candidate_count=$((candidate_count + 1))
      fi
    done
    if [ "$candidate_count" -eq 1 ] && [ -n "$candidate_dir" ]; then
      stage_dir="$candidate_dir"
    fi
  fi

  # Shell pre-checks BEFORE executing any staged binary: reject symlinks, check manifest & launcher.
  if [ -n "$(find "$stage_dir" -type l 2>/dev/null)" ]; then
    printf 'pat&mat: install_failed: staged release bundle contains symlinks (permissions check failed; existing installation untouched)\n' >&2
    exit 1
  fi
  if [ ! -f "$stage_dir/bundle-manifest.json" ]; then
    printf 'pat&mat: install_failed: staged release bundle missing bundle-manifest.json (manifest check failed; existing installation untouched)\n' >&2
    exit 1
  fi
  if [ "$target" != "windows-x64" ]; then
    if ! checkout_supports_zero_write_dry_run "$stage_dir/scripts/patmat"; then
      printf 'pat&mat: install_failed: staged launcher missing executable mode or zero-write-dry-run capability (launcher check failed; existing installation untouched)\n' >&2
      exit 1
    fi
    if [ ! -f "$stage_dir/bin/patmat-rs" ] || [ ! -x "$stage_dir/bin/patmat-rs" ]; then
      printf 'pat&mat: install_failed: staged bundle missing executable bin/patmat-rs (permissions/manifest check failed; existing installation untouched)\n' >&2
      exit 1
    fi
    if [ "$target" = "linux-x64" ] || [ "$target" = "linux-arm64" ]; then
      verify_linux_elf_arch "$stage_dir/bin/patmat-rs" "$target"
    fi
  else
    if ! windows_launcher_is_valid "$stage_dir/bin/patmat.cmd"; then
      printf 'pat&mat: install_failed: staged Windows bundle missing valid bin/patmat.cmd launcher (launcher check failed; existing installation untouched)\n' >&2
      exit 1
    fi
    if [ ! -f "$stage_dir/bin/patmat-rs.exe" ] || [ -L "$stage_dir/bin/patmat-rs.exe" ]; then
      printf 'pat&mat: install_failed: staged Windows bundle missing regular bin/patmat-rs.exe (manifest/permissions check failed; existing installation untouched)\n' >&2
      exit 1
    fi
    verify_windows_pe64_arch "$stage_dir/bin/patmat-rs.exe"
  fi

  # Full 6-point verification via explicit PATMAT_BIN, trusted existing binary, or staged binary on matching host.
  verifier_bin=""
  if [ -n "${PATMAT_BIN:-}" ]; then
    if [ ! -f "$PATMAT_BIN" ] || [ ! -x "$PATMAT_BIN" ]; then
      printf 'pat&mat: install_failed: PATMAT_BIN (%s) is missing or not executable (existing installation untouched)\n' "$PATMAT_BIN" >&2
      exit 1
    fi
    verifier_bin="$PATMAT_BIN"
  elif [ "$target" = "windows-x64" ]; then
    if is_windows_shell_host; then
      if [ -f "$dir/bin/patmat-rs.exe" ] && [ -x "$dir/bin/patmat-rs.exe" ]; then
        verifier_bin="$dir/bin/patmat-rs.exe"
      elif [ -f "$dir/target/release/patmat-rs.exe" ] && [ -x "$dir/target/release/patmat-rs.exe" ]; then
        verifier_bin="$dir/target/release/patmat-rs.exe"
      elif [ -f "$stage_dir/bin/patmat-rs.exe" ] && [ -x "$stage_dir/bin/patmat-rs.exe" ]; then
        verifier_bin="$stage_dir/bin/patmat-rs.exe"
      fi
    else
      if [ -f "$dir/bin/patmat-rs" ] && [ -x "$dir/bin/patmat-rs" ]; then
        verifier_bin="$dir/bin/patmat-rs"
      elif [ -f "$dir/target/release/patmat-rs" ] && [ -x "$dir/target/release/patmat-rs" ]; then
        verifier_bin="$dir/target/release/patmat-rs"
      fi
    fi
  elif [ -f "$dir/bin/patmat-rs" ] && [ -x "$dir/bin/patmat-rs" ]; then
    verifier_bin="$dir/bin/patmat-rs"
  elif [ -f "$dir/target/release/patmat-rs" ] && [ -x "$dir/target/release/patmat-rs" ]; then
    verifier_bin="$dir/target/release/patmat-rs"
  elif [ -f "$stage_dir/bin/patmat-rs" ] && [ -x "$stage_dir/bin/patmat-rs" ]; then
    verifier_bin="$stage_dir/bin/patmat-rs"
  fi

  if [ -z "$verifier_bin" ]; then
    printf 'pat&mat: install_failed: no runnable patmat-rs verifier available for target %s (existing installation untouched)\n' "$target" >&2
    exit 1
  fi

  if ! "$verifier_bin" install --verify-bundle "$stage_dir" \
      --target "$target" \
      --expected-version "$rel_ver" \
      --archive "$archive_path" \
      --checksums "$sums_path" >/dev/null; then
    printf 'pat&mat: install_failed: prebuilt release bundle failed 6-point verification (existing installation untouched)\n' >&2
    exit 1
  fi

  # Refuse to replace a non-Windows installation with a Windows ZIP bundle on macOS/Linux.
  if [ "$target" = "windows-x64" ] && ! is_windows_shell_host; then
    printf 'pat&mat: install_failed: verified windows-x64 bundle cannot be installed on %s; run install.ps1 on Windows (existing installation untouched)\n' "$(uname -s)" >&2
    exit 1
  fi

  # All 6 verification checks passed -> gracefully retire any running daemon BEFORE unlinking the
  # previous binary during atomic swap (prevents stale unlinked daemon executables breaking macOS
  # `proc_pidpath` / Linux `/proc/self/exe` verification, while preserving detached execution
  # handles and leaving stopped/fresh installs untouched with zero wake).
  upgrade_daemon_was_running=0
  if [ -e "$dir" ]; then
    existing_daemon_bin=""
    if [ "$target" = "windows-x64" ]; then
      if [ -f "$dir/bin/patmat-rs.exe" ] && [ -x "$dir/bin/patmat-rs.exe" ]; then
        existing_daemon_bin="$dir/bin/patmat-rs.exe"
      elif [ -f "$dir/target/release/patmat-rs.exe" ] && [ -x "$dir/target/release/patmat-rs.exe" ]; then
        existing_daemon_bin="$dir/target/release/patmat-rs.exe"
      fi
    else
      if [ -f "$dir/bin/patmat-rs" ] && [ -x "$dir/bin/patmat-rs" ]; then
        existing_daemon_bin="$dir/bin/patmat-rs"
      elif [ -f "$dir/target/release/patmat-rs" ] && [ -x "$dir/target/release/patmat-rs" ]; then
        existing_daemon_bin="$dir/target/release/patmat-rs"
      fi
    fi
    if [ -n "$existing_daemon_bin" ] && "$existing_daemon_bin" daemon status >/dev/null 2>&1; then
      upgrade_daemon_was_running=1
      if ! "$existing_daemon_bin" daemon stop --reason restart-handoff >/dev/null 2>&1; then
        "$existing_daemon_bin" daemon stop >/dev/null 2>&1 || true
      fi
    fi
  fi

  # Atomic swap into `$dir` using a unique sibling backup directory (never predictable `${dir}.prev.$$`),
  # preserving rollback and any pre-existing installation on failure.
  mkdir -p "$parent_dir"
  if [ -e "$dir" ]; then
    backup_root=$(mktemp -d "${parent_dir}/.${base_name}.prev.XXXXXX")
    chmod 700 "$backup_root"
    backup_dir="${backup_root}/${base_name}"
    if ! mv "$dir" "$backup_dir"; then
      rmdir "$backup_root" 2>/dev/null || true
      backup_root=""
      backup_dir=""
      printf 'pat&mat: install_failed: could not move existing %s aside safely (original untouched)\n' "$dir" >&2
      exit 1
    fi
  fi
  if ! mv "$stage_dir" "$dir"; then
    if [ -n "$backup_dir" ] && [ -e "$backup_dir" ]; then
      if [ ! -e "$dir" ] && [ ! -L "$dir" ] && mv "$backup_dir" "$dir"; then
        rmdir "$backup_root" 2>/dev/null || true
        backup_root=""
        backup_dir=""
        printf 'pat&mat: install_failed: could not move verified bundle into %s (previous installation restored)\n' "$dir" >&2
      else
        printf 'pat&mat: install_failed: could not move verified bundle into %s and could not restore automatically; previous installation preserved at %s\n' "$dir" "$backup_dir" >&2
      fi
    else
      printf 'pat&mat: install_failed: could not move verified bundle into %s\n' "$dir" >&2
    fi
    exit 1
  fi
  swap_committed=1
  if [ -n "$backup_root" ] && [ -e "$backup_root" ]; then
    rm -rf "$backup_root"
  fi
  rm -rf "$stage_root"
  trap - EXIT

  install_rc=0
  if [ "$target" = "windows-x64" ]; then
    if [ ! -f "$dir/bin/patmat-rs.exe" ]; then
      printf 'pat&mat: install_failed: installed Windows bundle missing %s/bin/patmat-rs.exe\n' "$dir" >&2
      exit 1
    fi
    if [ "$want_json" = "1" ]; then
      PATMAT_REF="$ref" "$dir/bin/patmat-rs.exe" install --json ${forward_args[@]+"${forward_args[@]}"} || install_rc=$?
    else
      PATMAT_REF="$ref" "$dir/bin/patmat-rs.exe" install ${forward_args[@]+"${forward_args[@]}"} || install_rc=$?
    fi
    if [ "$install_rc" -eq 0 ] && [ "$upgrade_daemon_was_running" = "1" ] && [ "$pause_old_queue" = "0" ] && [ -x "$dir/bin/patmat-rs.exe" ]; then
      if ! "$dir/bin/patmat-rs.exe" daemon status >/dev/null 2>&1; then
        "$dir/bin/patmat-rs.exe" daemon start >/dev/null 2>&1 || true
      fi
    fi
  else
    if [ "$want_json" = "1" ]; then
      PATMAT_REF="$ref" "$dir/scripts/patmat" install --json ${forward_args[@]+"${forward_args[@]}"} || install_rc=$?
    else
      PATMAT_REF="$ref" "$dir/scripts/patmat" install ${forward_args[@]+"${forward_args[@]}"} || install_rc=$?
    fi
    if [ "$install_rc" -eq 0 ] && [ "$upgrade_daemon_was_running" = "1" ] && [ "$pause_old_queue" = "0" ] && [ -x "$dir/bin/patmat-rs" ]; then
      if ! "$dir/bin/patmat-rs" daemon status >/dev/null 2>&1; then
        "$dir/bin/patmat-rs" daemon start >/dev/null 2>&1 || true
      fi
    fi
  fi
  exit "$install_rc"
fi

# =============================================================================
# Source Install Path (`--from-source`, custom `PATMAT_REPO`, or existing git checkout)
# =============================================================================

# Zero-write --dry-run path: NEVER clone, fetch, pull, checkout, mkdir, or run cargo build.
if [ "$dry_run" = "1" ]; then
  if [ -L "$dir" ]; then
    fail_install "refusing symlink PATMAT_HOME $dir (existing target untouched). Set PATMAT_HOME=<dir> to a regular directory."
  elif [ -d "$dir/.git" ]; then
    local_head="unknown"
    if command -v git >/dev/null 2>&1; then
      local_head=$(git --no-optional-locks -C "$dir" rev-parse --short HEAD 2>/dev/null || echo "unknown")
    fi
    if checkout_supports_zero_write_dry_run "$dir/scripts/patmat"; then
      if [ "$want_json" = "1" ]; then
        PATMAT_REF="$ref" exec "$dir/scripts/patmat" install --dry-run --json ${forward_args[@]+"${forward_args[@]}"}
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
      PATMAT_REF="$ref" exec "$dir/scripts/patmat" install --dry-run ${forward_args[@]+"${forward_args[@]}"}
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
            install_method: "source",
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
        '{ok:false, error:{code:"install_failed", exit_code:1, stage:"install", message:($dir + " exists but is not a pat-mat repository.")}, data:{mode:"install", install_method:"source", dry_run:true, preview_level:"basic", repo_root:$dir, repo_url:$repo, pinned_ref:(if $ref=="" then null else $ref end)}}'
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
          install_method: "source",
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
  elif [ "$(uname -s)" = "Linux" ]; then
    local cc_bin=${PATMAT_CC_BIN:-${CC:-}}
    if [ -n "$cc_bin" ]; then
      if ! command -v "$cc_bin" >/dev/null 2>&1; then
        echo "pat&mat: Linux source build requires a working C compiler ($cc_bin not found; install build-essential/gcc/clang). Aborting before modifying $dir." >&2
        exit 1
      fi
    elif ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1 && ! command -v clang >/dev/null 2>&1; then
      echo "pat&mat: Linux source build requires a C compiler/linker (cc, gcc, or clang; e.g. install build-essential). Aborting before modifying $dir." >&2
      exit 1
    fi
  fi
}

check_build_prereqs

checkout_ref() {
  git -C "$dir" checkout --detach "$ref" 2>/dev/null || git -C "$dir" checkout --detach "origin/$ref"
}

if [ -L "$dir" ]; then
  echo "pat&mat: refusing symlink PATMAT_HOME $dir. Set PATMAT_HOME=<dir> to a regular directory and retry." >&2
  exit 1
elif [ -d "$dir/.git" ]; then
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
  PATMAT_REF="$ref" exec "$dir/scripts/patmat" install --json ${forward_args[@]+"${forward_args[@]}"}
fi
PATMAT_REF="$ref" exec "$dir/scripts/patmat" install ${forward_args[@]+"${forward_args[@]}"}
