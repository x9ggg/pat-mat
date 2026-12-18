#!/usr/bin/env bash
# Package and verify a standalone macOS arm64 release bundle for pat&mat (Issue #49 AC1).
#
# Output layout in --output-dir (default: <repo_root>/dist/macos-arm64):
#   patmat-<version>-macos-arm64.tar.gz
#   SHA256SUMS
#
# Archive contents (clean relative paths, zero symlinks, zero AppleDouble `._*` files):
#   bundle-manifest.json     (0644)
#   scripts/patmat           (0755)
#   bin/patmat-rs            (0755, Mach-O arm64)
#   SKILL.md                 (0644)
#   mods/patmat/main.js      (0644)
#   mods/patmat/mod.json     (0644)
set -euo pipefail

script_dir=$(cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
default_repo_root=$(cd -- "$script_dir/.." && pwd -P)

repo_root="$default_repo_root"
output_dir=""
version=""
binary_path=""
git_commit=""
skip_verify=0
want_json=0

usage() {
  cat <<'EOF'
usage: scripts/package-macos-arm64.sh [options]

Options:
  --output-dir DIR    Output directory for archive and SHA256SUMS (default: <repo>/dist/macos-arm64)
  --version VER       Release version (default: VERSION from scripts/patmat)
  --binary PATH       Prebuilt Mach-O arm64 patmat-rs executable (default: cargo build --locked --release)
  --repo-root DIR     Repository/payload root containing scripts/patmat, SKILL.md, mods/patmat/
  --git-commit SHA    Git commit recorded in bundle-manifest.json (default: git rev-parse --short HEAD)
  --skip-verify       Skip post-packaging unpack & 6-point verification
  --json              Emit structured JSON summary
  -h, --help          Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --output-dir)
      [ "$#" -ge 2 ] || { printf 'package-macos-arm64: --output-dir requires a path\n' >&2; exit 2; }
      output_dir=$2
      shift 2
      ;;
    --version)
      [ "$#" -ge 2 ] || { printf 'package-macos-arm64: --version requires a value\n' >&2; exit 2; }
      version=${2#v}
      shift 2
      ;;
    --binary)
      [ "$#" -ge 2 ] || { printf 'package-macos-arm64: --binary requires a path\n' >&2; exit 2; }
      binary_path=$2
      shift 2
      ;;
    --repo-root)
      [ "$#" -ge 2 ] || { printf 'package-macos-arm64: --repo-root requires a path\n' >&2; exit 2; }
      repo_root=$2
      shift 2
      ;;
    --git-commit)
      [ "$#" -ge 2 ] || { printf 'package-macos-arm64: --git-commit requires a value\n' >&2; exit 2; }
      git_commit=$2
      shift 2
      ;;
    --skip-verify)
      skip_verify=1
      shift
      ;;
    --json)
      want_json=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      printf 'package-macos-arm64: unknown argument %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

[ -n "$output_dir" ] || output_dir="$repo_root/dist/macos-arm64"

command -v jq >/dev/null 2>&1 || {
  printf 'package-macos-arm64: jq is required\n' >&2
  exit 1
}
command -v tar >/dev/null 2>&1 || {
  printf 'package-macos-arm64: tar is required\n' >&2
  exit 1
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
    printf 'package-macos-arm64: no SHA-256 tool available\n' >&2
    return 1
  fi
}

launcher_src="$repo_root/scripts/patmat"
[ -f "$launcher_src" ] && [ ! -L "$launcher_src" ] || {
  printf 'package-macos-arm64: missing regular launcher %s\n' "$launcher_src" >&2
  exit 1
}

if [ -z "$version" ]; then
  version=$(awk -F= '/^VERSION=/{gsub(/["'\'']/, "", $2); sub(/[[:space:]]*#.*/, "", $2); print $2; exit}' "$launcher_src")
fi
[ -n "$version" ] || {
  printf 'package-macos-arm64: could not determine version from %s\n' "$launcher_src" >&2
  exit 1
}

if [ -z "$git_commit" ]; then
  if [ -e "$repo_root/.git" ] && command -v git >/dev/null 2>&1; then
    git_commit=$(git --no-optional-locks -C "$repo_root" rev-parse --short HEAD 2>/dev/null || printf 'unknown')
  else
    git_commit="unknown"
  fi
fi

if [ -z "$binary_path" ]; then
  command -v cargo >/dev/null 2>&1 || {
    printf 'package-macos-arm64: cargo is required when --binary is omitted\n' >&2
    exit 1
  }
  cargo build --locked --release \
    --manifest-path "$repo_root/Cargo.toml" \
    --package patmat --bin patmat-rs
  binary_path="$repo_root/target/release/patmat-rs"
fi

[ -f "$binary_path" ] && [ ! -L "$binary_path" ] && [ -x "$binary_path" ] || {
  printf 'package-macos-arm64: binary %s must be an executable regular file\n' "$binary_path" >&2
  exit 1
}

if command -v lipo >/dev/null 2>&1; then
  archs=$(lipo -archs "$binary_path" 2>/dev/null || true)
  case " $archs " in
    *" arm64 "*) ;;
    *)
      printf 'package-macos-arm64: binary %s is not Mach-O arm64 (lipo -archs: %s)\n' "$binary_path" "${archs:-unknown}" >&2
      exit 1
      ;;
  esac
fi

for req in SKILL.md mods/patmat/main.js mods/patmat/mod.json; do
  if [ ! -f "$repo_root/$req" ] || [ -L "$repo_root/$req" ]; then
    printf 'package-macos-arm64: missing required regular payload file %s/%s\n' "$repo_root" "$req" >&2
    exit 1
  fi
done

work_root=$(mktemp -d "${TMPDIR:-/tmp}/patmat-pkg-macos-arm64.XXXXXX")
trap 'rm -rf "$work_root"' EXIT
chmod 700 "$work_root"

stage="$work_root/stage"
mkdir -p "$stage/scripts" "$stage/bin" "$stage/mods/patmat"

cp "$launcher_src" "$stage/scripts/patmat"
chmod 755 "$stage/scripts/patmat"
cp "$binary_path" "$stage/bin/patmat-rs"
chmod 755 "$stage/bin/patmat-rs"
cp "$repo_root/SKILL.md" "$stage/SKILL.md"
chmod 644 "$stage/SKILL.md"
cp "$repo_root/mods/patmat/main.js" "$stage/mods/patmat/main.js"
chmod 644 "$stage/mods/patmat/main.js"
cp "$repo_root/mods/patmat/mod.json" "$stage/mods/patmat/mod.json"
chmod 644 "$stage/mods/patmat/mod.json"

# Strip macOS extended attributes so BSD tar never emits AppleDouble `._*` entries.
if command -v xattr >/dev/null 2>&1; then
  xattr -cr "$stage" 2>/dev/null || true
fi

files_json="[]"
for rel in scripts/patmat bin/patmat-rs SKILL.md mods/patmat/main.js mods/patmat/mod.json; do
  f="$stage/$rel"
  f_sha=$(sha256_file "$f")
  f_sz=$(wc -c <"$f" | awk '{print $1}')
  if [ "$rel" = "scripts/patmat" ] || [ "$rel" = "bin/patmat-rs" ]; then
    f_mode="0755"
    f_exec="true"
  else
    f_mode="0644"
    f_exec="false"
  fi
  files_json=$(jq -c \
    --arg path "$rel" \
    --arg sha "$f_sha" \
    --argjson sz "$f_sz" \
    --arg mode "$f_mode" \
    --argjson exec "$f_exec" \
    '. + [{path:$path, sha256:$sha, size_bytes:$sz, mode:$mode, executable:$exec, required:true}]' \
    <<<"$files_json")
done

jq -n \
  --arg ver "$version" \
  --arg commit "$git_commit" \
  --argjson files "$files_json" \
  '{
    schema_version: 1,
    patmat_version: $ver,
    target: "macos-arm64",
    os: "macos",
    arch: "arm64",
    launcher_path: "scripts/patmat",
    binary_path: "bin/patmat-rs",
    git_commit: $commit,
    files: $files
  }' >"$stage/bundle-manifest.json"
chmod 644 "$stage/bundle-manifest.json"

mkdir -p "$output_dir"
archive_name="patmat-${version}-macos-arm64.tar.gz"
archive_path="${output_dir%/}/${archive_name}"
sums_path="${output_dir%/}/SHA256SUMS"

COPYFILE_DISABLE=1 tar -czf "$archive_path" -C "$stage" \
  bundle-manifest.json \
  scripts/patmat \
  bin/patmat-rs \
  SKILL.md \
  mods/patmat/main.js \
  mods/patmat/mod.json
chmod 644 "$archive_path"

archive_sha=$(sha256_file "$archive_path")
archive_bytes=$(wc -c <"$archive_path" | awk '{print $1}')
printf '%s  %s\n' "$archive_sha" "$archive_name" >"$sums_path"
chmod 644 "$sums_path"

verified_bool="false"
launcher_version=""
if [ "$skip_verify" = "0" ]; then
  tar_entries=$(tar -tzf "$archive_path")
  if grep -Eq '(^/|(^|/)\.\.(/|$)|(^|/)\._)' <<<"$tar_entries"; then
    printf 'package-macos-arm64: archive %s contains unsafe or AppleDouble entries\n' "$archive_path" >&2
    exit 1
  fi
  verify_dir="$work_root/verify"
  mkdir -p "$verify_dir"
  tar -xzf "$archive_path" -C "$verify_dir"

  verify_json=$("$binary_path" install --verify-bundle "$verify_dir" \
    --target macos-arm64 \
    --expected-version "$version" \
    --archive "$archive_path" \
    --checksums "$sums_path" \
    --json)
  if [ "$(jq -r '.ok' <<<"$verify_json")" != "true" ]; then
    printf 'package-macos-arm64: 6-point bundle verification failed:\n%s\n' "$verify_json" >&2
    exit 1
  fi

  launcher_version=$(PATMAT_BIN="" "$verify_dir/scripts/patmat" --version)
  if [ "$launcher_version" != "patmat $version" ]; then
    printf 'package-macos-arm64: unpacked launcher reported "%s", expected "patmat %s"\n' "$launcher_version" "$version" >&2
    exit 1
  fi
  verified_bool="true"
fi

if [ "$want_json" = "1" ]; then
  jq -n \
    --arg target "macos-arm64" \
    --arg version "$version" \
    --arg git_commit "$git_commit" \
    --arg archive_name "$archive_name" \
    --arg archive_path "$archive_path" \
    --arg archive_sha256 "$archive_sha" \
    --argjson archive_bytes "$archive_bytes" \
    --arg checksums_path "$sums_path" \
    --argjson verified "$verified_bool" \
    --arg launcher_version "$launcher_version" \
    '{
      ok: true,
      data: {
        target: $target,
        patmat_version: $version,
        git_commit: $git_commit,
        archive_name: $archive_name,
        archive_path: $archive_path,
        archive_sha256: $archive_sha256,
        archive_bytes: $archive_bytes,
        checksums_path: $checksums_path,
        verified: $verified,
        launcher_version: (if $launcher_version == "" then null else $launcher_version end)
      }
    }'
else
  printf 'Packaged macos-arm64 release bundle:\n'
  printf '  version    : %s\n' "$version"
  printf '  git_commit : %s\n' "$git_commit"
  printf '  archive    : %s (%s bytes)\n' "$archive_path" "$archive_bytes"
  printf '  sha256     : %s\n' "$archive_sha"
  printf '  checksums  : %s\n' "$sums_path"
  printf '  verified   : %s\n' "$verified_bool"
fi
