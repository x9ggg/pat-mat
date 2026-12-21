#!/usr/bin/env bash
# Package a prebuilt Linux release bundle (`linux-x64` or `linux-arm64`) with strict ELF64
# architecture verification, `bundle-manifest.json`, zero symlinks, deterministic permissions,
# and `SHA256SUMS` (Issue #50; ADR 0009, Q7, Q24).
#
# Usage:
#   scripts/package-linux-release.sh \
#     --target <linux-x64|linux-arm64> \
#     --binary <path/to/patmat-rs> \
#     --out-dir <dist-dir> \
#     [--version <0.2.0>] \
#     [--git-commit <sha>] \
#     [--verifier-bin <path/to/patmat-rs>] \
#     [--append-checksums]
set -euo pipefail

REPO_ROOT=$(cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)

target=""
binary=""
out_dir=""
version=""
git_commit=""
verifier_bin=""
append_checksums=0

usage() {
  cat <<'EOF'
usage: package-linux-release.sh --target <linux-x64|linux-arm64> --binary <patmat-rs> --out-dir <dir> [options]

Options:
  --target <linux-x64|linux-arm64>  Target Linux release architecture (never substituted)
  --binary <path>                   Compiled Linux ELF64 patmat-rs binary matching --target
  --out-dir <dir>                   Output directory for patmat-<ver>-<target>.tar.gz and SHA256SUMS
  --version <ver>                   Release version (default: VERSION from scripts/patmat)
  --git-commit <sha>                Optional git commit recorded in bundle-manifest.json
  --verifier-bin <path>             Optional runnable patmat-rs binary for 6-point verification
  --append-checksums                Preserve other archive lines in out-dir/SHA256SUMS
  -h, --help                        Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      [ $# -ge 2 ] || { printf 'package-linux-release: --target requires a value\n' >&2; exit 2; }
      target=$2; shift 2 ;;
    --binary)
      [ $# -ge 2 ] || { printf 'package-linux-release: --binary requires a path\n' >&2; exit 2; }
      binary=$2; shift 2 ;;
    --out-dir)
      [ $# -ge 2 ] || { printf 'package-linux-release: --out-dir requires a directory\n' >&2; exit 2; }
      out_dir=$2; shift 2 ;;
    --version)
      [ $# -ge 2 ] || { printf 'package-linux-release: --version requires a value\n' >&2; exit 2; }
      version=${2#v}; shift 2 ;;
    --git-commit)
      [ $# -ge 2 ] || { printf 'package-linux-release: --git-commit requires a value\n' >&2; exit 2; }
      git_commit=$2; shift 2 ;;
    --verifier-bin)
      [ $# -ge 2 ] || { printf 'package-linux-release: --verifier-bin requires a path\n' >&2; exit 2; }
      verifier_bin=$2; shift 2 ;;
    --append-checksums)
      append_checksums=1; shift ;;
    -h | --help)
      usage; exit 0 ;;
    *)
      printf 'package-linux-release: unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 2 ;;
  esac
done

case "$target" in
  linux-x64)
    arch_name="x64"
    expected_em_hex="3e 00" # EM_X86_64 = 62 (0x003e LE)
    ;;
  linux-arm64)
    arch_name="arm64"
    expected_em_hex="b7 00" # EM_AARCH64 = 183 (0x00b7 LE)
    ;;
  *)
    printf 'package-linux-release: invalid --target "%s" (expected linux-x64 or linux-arm64)\n' "$target" >&2
    exit 2
    ;;
esac

if [ -z "$binary" ] || [ -z "$out_dir" ]; then
  printf 'package-linux-release: --binary and --out-dir are required\n' >&2
  exit 2
fi

if [ ! -f "$binary" ] || [ -L "$binary" ]; then
  printf 'package-linux-release: --binary "%s" must be an existing regular non-symlink file\n' "$binary" >&2
  exit 1
fi

command -v jq >/dev/null 2>&1 || { printf 'package-linux-release: jq is required\n' >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { printf 'package-linux-release: tar is required\n' >&2; exit 1; }
command -v od >/dev/null 2>&1 || { printf 'package-linux-release: od is required\n' >&2; exit 1; }

sha256_file() {
  local path=$1
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$path" | awk '{print tolower($NF)}'
  else
    printf 'package-linux-release: no SHA-256 tool found\n' >&2
    return 1
  fi
}

# Verify ELF64 little-endian header and exact CPU e_machine BEFORE packaging so
# linux-x64 and linux-arm64 binaries can NEVER be confused or substituted.
verify_elf64_header() {
  local bin_path=$1 exp_em=$2
  local hdr_bytes
  hdr_bytes=$(od -An -tx1 -N 20 "$bin_path" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//' | tr '[:upper:]' '[:lower:]')
  local magic class_endian em_pair
  magic=$(printf '%s\n' "$hdr_bytes" | awk '{print $1" "$2" "$3" "$4}')
  class_endian=$(printf '%s\n' "$hdr_bytes" | awk '{print $5" "$6}')
  em_pair=$(printf '%s\n' "$hdr_bytes" | awk '{print $19" "$20}')

  if [ "$magic" != "7f 45 4c 46" ]; then
    printf 'package-linux-release: %s is not an ELF executable (magic=%s)\n' "$bin_path" "$magic" >&2
    return 1
  fi
  if [ "$class_endian" != "02 01" ]; then
    printf 'package-linux-release: %s is not 64-bit little-endian ELF (EI_CLASS/EI_DATA=%s)\n' "$bin_path" "$class_endian" >&2
    return 1
  fi
  if [ "$em_pair" != "$exp_em" ]; then
    printf 'package-linux-release: %s ELF e_machine (%s) does not match %s (expected %s)\n' "$bin_path" "$em_pair" "$target" "$exp_em" >&2
    return 1
  fi
  return 0
}

verify_elf64_header "$binary" "$expected_em_hex"

if [ -z "$version" ]; then
  version=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat" | tr -d "\"' \r")
fi
if [ -z "$version" ]; then
  printf 'package-linux-release: failed to determine release version\n' >&2
  exit 1
fi

launcher_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat" | tr -d "\"' \r")
if [ "$launcher_ver" != "$version" ]; then
  printf 'package-linux-release: scripts/patmat VERSION=%s does not match --version %s\n' "$launcher_ver" "$version" >&2
  exit 1
fi
if ! grep -q '^# patmat-capability: zero-write-dry-run-v1$' "$REPO_ROOT/scripts/patmat"; then
  printf 'package-linux-release: scripts/patmat missing zero-write-dry-run-v1 capability marker\n' >&2
  exit 1
fi

if [ -z "$git_commit" ] && [ -d "$REPO_ROOT/.git" ] && command -v git >/dev/null 2>&1; then
  git_commit=$(git --no-optional-locks -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || true)
fi

stage_root=$(mktemp -d "${TMPDIR:-/tmp}/patmat-pkg-linux.XXXXXX")
trap 'rm -rf "$stage_root"' EXIT
chmod 700 "$stage_root"

bundle_root="$stage_root/patmat-${version}-${target}"
mkdir -p "$bundle_root/scripts" "$bundle_root/bin" "$bundle_root/mods/patmat" "$bundle_root/packaging/linux"

cp "$REPO_ROOT/scripts/patmat" "$bundle_root/scripts/patmat"
chmod 0755 "$bundle_root/scripts/patmat"

cp "$binary" "$bundle_root/bin/patmat-rs"
chmod 0755 "$bundle_root/bin/patmat-rs"

cp "$REPO_ROOT/SKILL.md" "$bundle_root/SKILL.md"
chmod 0644 "$bundle_root/SKILL.md"

cp "$REPO_ROOT/mods/patmat/main.js" "$bundle_root/mods/patmat/main.js"
cp "$REPO_ROOT/mods/patmat/mod.json" "$bundle_root/mods/patmat/mod.json"
chmod 0644 "$bundle_root/mods/patmat/main.js" "$bundle_root/mods/patmat/mod.json"

cp "$REPO_ROOT/packaging/linux/io.patmat.manage.policy" "$bundle_root/packaging/linux/io.patmat.manage.policy"
chmod 0644 "$bundle_root/packaging/linux/io.patmat.manage.policy"

# Guarantee zero symlinks in staged bundle.
if [ -n "$(find "$bundle_root" -type l 2>/dev/null)" ]; then
  printf 'package-linux-release: staged bundle unexpectedly contains symlinks\n' >&2
  exit 1
fi

files_json="[]"
for rel in \
  scripts/patmat \
  bin/patmat-rs \
  SKILL.md \
  mods/patmat/main.js \
  mods/patmat/mod.json \
  packaging/linux/io.patmat.manage.policy; do
  full="$bundle_root/$rel"
  sha=$(sha256_file "$full")
  sz=$(wc -c <"$full" | awk '{print $1}')
  mode="0644"
  exec_bool="false"
  req_bool="true"
  case "$rel" in
    scripts/patmat | bin/patmat-rs)
      mode="0755"
      exec_bool="true"
      ;;
    packaging/linux/io.patmat.manage.policy)
      req_bool="false"
      ;;
  esac
  files_json=$(jq -c \
    --arg path "$rel" \
    --arg sha "$sha" \
    --argjson size "$sz" \
    --arg mode "$mode" \
    --argjson exec "$exec_bool" \
    --argjson req "$req_bool" \
    '. + [{path:$path, sha256:$sha, size_bytes:$size, mode:$mode, executable:$exec, required:$req}]' \
    <<<"$files_json")
done

if [ -n "$git_commit" ]; then
  jq -n \
    --arg ver "$version" \
    --arg target "$target" \
    --arg arch "$arch_name" \
    --arg commit "$git_commit" \
    --argjson files "$files_json" \
    '{
      schema_version: 1,
      patmat_version: $ver,
      target: $target,
      os: "linux",
      arch: $arch,
      launcher_path: "scripts/patmat",
      binary_path: "bin/patmat-rs",
      git_commit: $commit,
      files: $files
    }' >"$bundle_root/bundle-manifest.json"
else
  jq -n \
    --arg ver "$version" \
    --arg target "$target" \
    --arg arch "$arch_name" \
    --argjson files "$files_json" \
    '{
      schema_version: 1,
      patmat_version: $ver,
      target: $target,
      os: "linux",
      arch: $arch,
      launcher_path: "scripts/patmat",
      binary_path: "bin/patmat-rs",
      files: $files
    }' >"$bundle_root/bundle-manifest.json"
fi
chmod 0644 "$bundle_root/bundle-manifest.json"

mkdir -p "$out_dir"
archive_name="patmat-${version}-${target}.tar.gz"
archive_path="${out_dir%/}/${archive_name}"
sums_path="${out_dir%/}/SHA256SUMS"

# Create tarball with clean relative paths and without macOS AppleDouble (`._*`) extended attributes.
COPYFILE_DISABLE=1 tar -czf "$archive_path" -C "$bundle_root" .
chmod 0644 "$archive_path"

archive_sha=$(sha256_file "$archive_path")
tmp_sums="$stage_root/SHA256SUMS.new"
if [ "$append_checksums" = "1" ] && [ -f "$sums_path" ]; then
  awk -v target_file="$archive_name" 'NF >= 2 { f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f != target_file) print $0 }' "$sums_path" >"$tmp_sums"
else
  : >"$tmp_sums"
fi
printf '%s  %s\n' "$archive_sha" "$archive_name" >>"$tmp_sums"
mv "$tmp_sums" "$sums_path"
chmod 0644 "$sums_path"

if [ -n "$verifier_bin" ]; then
  "$verifier_bin" install --verify-bundle "$bundle_root" \
    --target "$target" \
    --expected-version "$version" \
    --archive "$archive_path" \
    --checksums "$sums_path" >/dev/null
fi

printf 'Packaged %s (%s, sha256=%s)\n' "$archive_path" "$target" "$archive_sha"
