#!/usr/bin/env bash
# Native Linux isolated-user release bundle smoke test shared by linux-x64 and linux-arm64 CI jobs
# (FIX-18.1 / MIN-10; ADR 0009, Q7, Q32).
#
# Creates a unique unprivileged temporary Linux user whose real passwd home (`getpwuid_r`) matches
# `$HOME`, installs the verified production release bundle via `install.sh --no-login-autostart`,
# verifies passwd/HOME/manifest/config/state path agreement, exercises `--version`,
# `doctor --no-start --json` (checking exit status and JSON fields without `|| true`),
# `daemon start/status/restart/stop`, and ordinary `uninstall` (preserving personal user data while
# cleaning installer-owned files), then removes the temporary user, processes, and directories.
#
# Usage:
#   scripts/ci-linux-release-smoke.sh --target <linux-x64|linux-arm64> --dist-dir <dir> \
#     [--install-script <path>] [--version <ver>]
set -euo pipefail

REPO_ROOT=$(cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)

target=""
dist_dir=""
install_script="$REPO_ROOT/install.sh"
expected_version=""

usage() {
  cat <<'EOF'
usage: scripts/ci-linux-release-smoke.sh --target <linux-x64|linux-arm64> --dist-dir <dir> [options]

Options:
  --target <linux-x64|linux-arm64>  Native Linux release target matching the current runner arch
  --dist-dir <dir>                  Directory containing patmat-<ver>-<target>.tar.gz and SHA256SUMS
  --install-script <path>           Path to install.sh (default: <repo>/install.sh)
  --version <ver>                   Expected release version (default: VERSION from scripts/patmat)
  -h, --help                        Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --target)
      [ "$#" -ge 2 ] || { printf 'ci-linux-release-smoke: --target requires a value\n' >&2; exit 2; }
      target=$2
      shift 2
      ;;
    --dist-dir)
      [ "$#" -ge 2 ] || { printf 'ci-linux-release-smoke: --dist-dir requires a directory\n' >&2; exit 2; }
      dist_dir=$2
      shift 2
      ;;
    --install-script)
      [ "$#" -ge 2 ] || { printf 'ci-linux-release-smoke: --install-script requires a path\n' >&2; exit 2; }
      install_script=$2
      shift 2
      ;;
    --version)
      [ "$#" -ge 2 ] || { printf 'ci-linux-release-smoke: --version requires a value\n' >&2; exit 2; }
      expected_version=${2#v}
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      printf 'ci-linux-release-smoke: unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$target" in
  linux-x64)
    expected_arch="x86_64"
    ;;
  linux-arm64)
    expected_arch="aarch64"
    ;;
  *)
    printf 'ci-linux-release-smoke: invalid --target "%s" (expected linux-x64 or linux-arm64)\n' "$target" >&2
    exit 2
    ;;
esac

if [ -z "$dist_dir" ] || [ ! -d "$dist_dir" ]; then
  printf 'ci-linux-release-smoke: --dist-dir "%s" must be an existing directory\n' "$dist_dir" >&2
  exit 2
fi
if [ ! -f "$install_script" ] || [ ! -r "$install_script" ]; then
  printf 'ci-linux-release-smoke: install script "%s" not found or unreadable\n' "$install_script" >&2
  exit 1
fi

host_os=$(uname -s)
host_arch=$(uname -m)
if [ "$host_os" != "Linux" ]; then
  printf 'ci-linux-release-smoke: must run natively on Linux (got %s/%s)\n' "$host_os" "$host_arch" >&2
  exit 1
fi
if [ "$host_arch" != "$expected_arch" ]; then
  printf 'ci-linux-release-smoke: host arch %s does not match --target %s (expected %s)\n' \
    "$host_arch" "$target" "$expected_arch" >&2
  exit 1
fi

for cmd in jq useradd userdel getent tar sha256sum awk od; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'ci-linux-release-smoke: required command "%s" not found\n' "$cmd" >&2
    exit 1
  fi
done
if [ "$(id -u)" -ne 0 ] && ! command -v sudo >/dev/null 2>&1; then
  printf 'ci-linux-release-smoke: root privileges or sudo required to create isolated temp user\n' >&2
  exit 1
fi

if [ -z "$expected_version" ]; then
  expected_version=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat" | tr -d "\"' \r")
fi
if [ -z "$expected_version" ]; then
  printf 'ci-linux-release-smoke: failed to determine expected release version\n' >&2
  exit 1
fi

archive_name="patmat-${expected_version}-${target}.tar.gz"
archive_src="${dist_dir%/}/${archive_name}"
sums_src="${dist_dir%/}/SHA256SUMS"
if [ ! -f "$archive_src" ] || [ ! -f "$sums_src" ]; then
  printf 'ci-linux-release-smoke: missing release artifact %s or %s\n' "$archive_src" "$sums_src" >&2
  exit 1
fi

run_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

smoke_base=""
smoke_user=""
smoke_uid=""
smoke_home=""
smoke_path=""
created_user=0

run_as_smoke_user() {
  if command -v sudo >/dev/null 2>&1; then
    sudo -H -u "$smoke_user" env -i \
      HOME="$smoke_home" \
      USER="$smoke_user" \
      LOGNAME="$smoke_user" \
      PATH="$smoke_path" \
      TERM="dumb" \
      "$@"
  else
    runuser -u "$smoke_user" -- env -i \
      HOME="$smoke_home" \
      USER="$smoke_user" \
      LOGNAME="$smoke_user" \
      PATH="$smoke_path" \
      TERM="dumb" \
      "$@"
  fi
}

cleanup() {
  local rc=$?
  set +e
  if [ "$created_user" = "1" ] && [ -n "$smoke_user" ] && id "$smoke_user" >/dev/null 2>&1; then
    if [ -n "$smoke_home" ]; then
      run_as_smoke_user "$smoke_home/.local/bin/patmat" daemon stop >/dev/null 2>&1 \
        || run_as_smoke_user "$smoke_home/pat-mat/bin/patmat-rs" daemon stop >/dev/null 2>&1 \
        || true
    fi
    if command -v pkill >/dev/null 2>&1; then
      run_root pkill -TERM -u "$smoke_user" >/dev/null 2>&1 || true
      sleep 1
      run_root pkill -KILL -u "$smoke_user" >/dev/null 2>&1 || true
    fi
    run_root userdel -r "$smoke_user" >/dev/null 2>&1 || run_root userdel "$smoke_user" >/dev/null 2>&1 || true
  fi
  case "${smoke_uid:-}" in
    "" | *[!0-9]*) ;;
    *)
      if [ "$smoke_uid" -gt 0 ]; then
        run_root rm -rf "/tmp/patmat-${smoke_uid}" >/dev/null 2>&1 || true
      fi
      ;;
  esac
  if [ -n "$smoke_base" ] && [ -d "$smoke_base" ]; then
    run_root rm -rf "$smoke_base" >/dev/null 2>&1 || true
  fi
  exit "$rc"
}
trap cleanup EXIT

fail() {
  printf 'ci-linux-release-smoke: FAIL: %s\n' "$*" >&2
  exit 1
}

# 1. Create a unique temp workspace readable by the unprivileged temp user, plus a unique user
#    whose real passwd home directory matches $HOME (so getpwuid_r and $HOME agree 100%).
smoke_base=$(mktemp -d "/tmp/patmat-ci-${target}.XXXXXX")
smoke_base=$(cd -- "$smoke_base" && pwd -P)
chmod 0755 "$smoke_base"
smoke_home="${smoke_base}/home"
smoke_artifacts="${smoke_base}/artifacts"
smoke_bin="${smoke_base}/bin"
mkdir -p "$smoke_artifacts" "$smoke_bin"
chmod 0755 "$smoke_artifacts" "$smoke_bin"

suffix=$(od -An -tx1 -N 4 /dev/urandom | tr -d '[:space:]')
smoke_user="pmci${suffix}"
if id "$smoke_user" >/dev/null 2>&1; then
  fail "generated temp user $smoke_user already exists"
fi

run_root useradd --create-home --home-dir "$smoke_home" --shell /bin/bash "$smoke_user"
created_user=1
run_root chmod 0700 "$smoke_home"

passwd_entry=$(getent passwd "$smoke_user")
smoke_uid=$(printf '%s\n' "$passwd_entry" | awk -F: '{print $3}')
passwd_home=$(printf '%s\n' "$passwd_entry" | awk -F: '{print $6}')
case "$smoke_uid" in
  "" | *[!0-9]*) fail "unexpected non-numeric uid '$smoke_uid' for $smoke_user" ;;
esac
[ "$smoke_uid" -gt 0 ] || fail "temp user $smoke_user must be unprivileged (got uid=$smoke_uid)"
[ "$passwd_home" = "$smoke_home" ] || fail "passwd home ($passwd_home) != expected ($smoke_home)"
if [ -n "${HOME:-}" ] && [ "$passwd_home" = "$HOME" ]; then
  fail "isolated temp home unexpectedly equals caller HOME ($HOME)"
fi

# 2. Place verified release bundle, SHA256SUMS, and install.sh in a user-readable staging dir,
#    and prepare an isolated PATH + minimal herdr host stub (zero runner PATH leakage).
cp "$archive_src" "$smoke_artifacts/$archive_name"
cp "$sums_src" "$smoke_artifacts/SHA256SUMS"
cp "$install_script" "$smoke_artifacts/install.sh"
chmod 0644 "$smoke_artifacts/$archive_name" "$smoke_artifacts/SHA256SUMS"
chmod 0755 "$smoke_artifacts/install.sh"

cat >"$smoke_bin/herdr" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  --version)
    printf 'herdr 0.9.5-ci-stub\n'
    ;;
esac
exit 0
EOF
chmod 0755 "$smoke_bin/herdr"

smoke_path="${smoke_home}/.local/bin:${smoke_bin}:/usr/local/bin:/usr/bin:/bin"

# 3. Verify that inside the temp user's clean env, uid, $HOME, and getpwuid(uid) all agree.
id_check=$(run_as_smoke_user /bin/bash -c 'printf "%s|%s|%s\n" "$(id -u)" "$HOME" "$(getent passwd "$(id -u)" | awk -F: "{print \$6}")"')
if [ "$id_check" != "${smoke_uid}|${passwd_home}|${passwd_home}" ]; then
  fail "isolated user identity/home mismatch: expected ${smoke_uid}|${passwd_home}|${passwd_home}, got ${id_check}"
fi

# 4. Run real install.sh --no-login-autostart as the unprivileged temp user.
install_dir="${smoke_home}/pat-mat"
install_json=$(run_as_smoke_user env \
  PATMAT_HOME="$install_dir" \
  PATMAT_RELEASE_BASE_URL="file://${smoke_artifacts}" \
  PATMAT_RELEASE_VERSION="$expected_version" \
  PATMAT_TARGET="$target" \
  "$smoke_artifacts/install.sh" --no-login-autostart --json)

expected_manifest="${passwd_home}/.local/state/patmat/install-manifest.json"
expected_state_dir="${passwd_home}/.local/state/patmat"
expected_config_dir="${passwd_home}/.config/patmat"
expected_socket="/tmp/patmat-${smoke_uid}/patmatd.sock"
launcher="${passwd_home}/.local/bin/patmat"

jq -e --arg manifest "$expected_manifest" \
  '.ok == true and .data.mode == "install" and .data.manifest_path == $manifest' \
  <<<"$install_json" >/dev/null \
  || fail "install.sh --no-login-autostart --json unexpected output: $install_json"

run_as_smoke_user test -L "$launcher" || fail "missing installed shim symlink $launcher"
run_as_smoke_user test -x "${install_dir}/bin/patmat-rs" || fail "missing installed binary ${install_dir}/bin/patmat-rs"
run_as_smoke_user test -f "$expected_manifest" || fail "missing install manifest at $expected_manifest"

# 5. Check --version and passive pre-start daemon status (proving production getpwuid_r state_dir == manifest dir).
ver_out=$(run_as_smoke_user "$launcher" --version)
if [ "$ver_out" != "patmat ${expected_version}" ]; then
  fail "installed patmat --version returned '${ver_out}', expected 'patmat ${expected_version}'"
fi

pre_status_rc=0
pre_status_json=$(run_as_smoke_user "$launcher" daemon status --json 2>/dev/null) || pre_status_rc=$?
if [ "$pre_status_rc" -ne 4 ]; then
  fail "expected exit 4 (daemon_unavailable) for stopped daemon before start, got ${pre_status_rc}: ${pre_status_json}"
fi
jq -e \
  --arg state_dir "$expected_state_dir" \
  --arg sock "$expected_socket" \
  '.ok == false and .data.state == "stopped" and .data.running == false and .data.test_mode == false and .data.state_dir == $state_dir and .data.socket == $sock' \
  <<<"$pre_status_json" >/dev/null \
  || fail "pre-start daemon status path/isolation check failed: $pre_status_json"

# 6. Check doctor --no-start --json strictly (NEVER `|| true`): assert exit status & JSON fields.
doc_rc=0
doc_json=$(run_as_smoke_user "$launcher" doctor --no-start --json) || doc_rc=$?
if [ "$doc_rc" -ne 0 ]; then
  fail "doctor --no-start --json exited ${doc_rc} (expected 0): ${doc_json}"
fi
jq -e \
  --arg bin_path "${install_dir}/bin/patmat-rs" \
  --arg sock "$expected_socket" \
  '.ok == true
   and .data.may_start_daemon == false
   and .data.may_start_host == false
   and (.data.checks[] | select(.layer == "install" and .component == "patmat_binary") | .status == "pass" and .path == $bin_path)
   and (.data.checks[] | select(.layer == "install" and .component == "path") | .status == "pass")
   and (.data.checks[] | select(.layer == "install" and .component == "herdr_sidebar") | .status == "pass")
   and (.data.checks[] | select(.layer == "daemon" and .component == "daemon") | .code == "daemon_stopped" and .wakes_service == false and .path == $sock)
   and (.data.checks[] | select(.layer == "identity") | .status == "not_applicable")' \
  <<<"$doc_json" >/dev/null \
  || fail "doctor --no-start --json failed contract checks: $doc_json"

# 7. Seed personal config in $passwd_home/.config/patmat and exercise daemon start/status/restart/stop.
run_as_smoke_user /bin/bash -c '
  set -euo pipefail
  mkdir -p "$HOME/.config/patmat"
  chmod 0700 "$HOME/.config/patmat"
  umask 077
  printf "# user-preserved-config\n" >"$HOME/.config/patmat/config.toml"
'

start_json=$(run_as_smoke_user "$launcher" daemon start --json)
jq -e --arg ver "$expected_version" --arg sock "$expected_socket" \
  '.ok == true and .data.daemon_version == $ver and .data.socket == $sock' \
  <<<"$start_json" >/dev/null \
  || fail "daemon start --json failed: $start_json"

status_json=$(run_as_smoke_user "$launcher" daemon status --json)
jq -e \
  --arg ver "$expected_version" \
  --arg state_dir "$expected_state_dir" \
  --arg sock "$expected_socket" \
  '.ok == true and .data.state == "running" and .data.running == true and .data.test_mode == false and .data.daemon_version == $ver and .data.state_dir == $state_dir and .data.socket == $sock' \
  <<<"$status_json" >/dev/null \
  || fail "daemon status --json after start failed: $status_json"
pid_before=$(jq -r '.data.pid' <<<"$status_json")

# Verify daemon created state.sqlite3 in the EXACT same state_dir as install-manifest.json!
run_as_smoke_user test -f "${expected_state_dir}/state.sqlite3" \
  || fail "daemon did not create state.sqlite3 inside ${expected_state_dir}"

restart_json=$(run_as_smoke_user "$launcher" daemon restart --json)
jq -e --arg ver "$expected_version" \
  '.ok == true and .data.restarted == true and .data.daemon_version == $ver' \
  <<<"$restart_json" >/dev/null \
  || fail "daemon restart --json failed: $restart_json"

status_after_restart=$(run_as_smoke_user "$launcher" daemon status --json)
jq -e \
  --arg ver "$expected_version" \
  --arg state_dir "$expected_state_dir" \
  --arg sock "$expected_socket" \
  '.ok == true and .data.state == "running" and .data.running == true and .data.test_mode == false and .data.daemon_version == $ver and .data.state_dir == $state_dir and .data.socket == $sock' \
  <<<"$status_after_restart" >/dev/null \
  || fail "daemon status --json after restart failed: $status_after_restart"
pid_after=$(jq -r '.data.pid' <<<"$status_after_restart")
if [ "$pid_before" = "$pid_after" ]; then
  fail "daemon restart kept identical pid ($pid_before)"
fi

stop_json=$(run_as_smoke_user "$launcher" daemon stop --json)
jq -e '.ok == true and .data.stopped == true' <<<"$stop_json" >/dev/null \
  || fail "daemon stop --json failed: $stop_json"

post_stop_rc=0
post_stop_json=$(run_as_smoke_user "$launcher" daemon status --json 2>/dev/null) || post_stop_rc=$?
if [ "$post_stop_rc" -ne 4 ]; then
  fail "expected exit 4 after daemon stop, got ${post_stop_rc}: ${post_stop_json}"
fi
jq -e \
  --arg state_dir "$expected_state_dir" \
  '.ok == false and .data.running == false and (.data.state == "paused_by_manual_stop" or .data.state == "stopped") and .data.state_dir == $state_dir' \
  <<<"$post_stop_json" >/dev/null \
  || fail "post-stop daemon status failed: $post_stop_json"

# 8. Ordinary uninstall: owned install artifacts removed; personal config & state preserved.
uninstall_json=$(run_as_smoke_user "$launcher" uninstall --json)
jq -e '.ok == true and .data.mode == "uninstall" and .data.purge_data == false' \
  <<<"$uninstall_json" >/dev/null \
  || fail "uninstall --json failed: $uninstall_json"

if run_as_smoke_user test -e "$launcher" || run_as_smoke_user test -L "$launcher"; then
  fail "ordinary uninstall did not remove owned shim $launcher"
fi
if run_as_smoke_user test -e "${passwd_home}/.config/systemd/user/patmatd.service" \
  || run_as_smoke_user test -L "${passwd_home}/.config/systemd/user/patmatd.service"; then
  fail "ordinary uninstall did not remove owned systemd unit"
fi

run_as_smoke_user test -f "${expected_config_dir}/config.toml" \
  || fail "ordinary uninstall did not preserve ${expected_config_dir}/config.toml"
cfg_after=$(run_as_smoke_user cat "${expected_config_dir}/config.toml")
case "$cfg_after" in
  *"user-preserved-config"*) ;;
  *) fail "ordinary uninstall altered ${expected_config_dir}/config.toml" ;;
esac
run_as_smoke_user test -f "${expected_state_dir}/state.sqlite3" \
  || fail "ordinary uninstall did not preserve ${expected_state_dir}/state.sqlite3"

printf 'ci-linux-release-smoke: PASS (%s, version=%s, uid=%s, home=%s)\n' \
  "$target" "$expected_version" "$smoke_uid" "$passwd_home"
