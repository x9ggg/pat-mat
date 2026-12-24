#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

make_local_remote_repo() {
  local remote="$TEST_SANDBOX/remote.git"
  mkdir -p "$remote"
  git init -q "$remote"
  git -C "$remote" config user.name "Test"
  git -C "$remote" config user.email "test@example.com"
  mkdir -p "$remote/scripts" "$remote/mods/patmat"
  cp "$REPO_ROOT/SKILL.md" "$remote/SKILL.md"
  cp "$REPO_ROOT/scripts/patmat" "$remote/scripts/patmat"
  cp "$REPO_ROOT/mods/patmat/main.js" "$remote/mods/patmat/main.js"
  cp "$REPO_ROOT/mods/patmat/mod.json" "$remote/mods/patmat/mod.json"
  printf '[workspace]\n' >"$remote/Cargo.toml"
  git -C "$remote" add .
  git -C "$remote" commit -q -m "v1"
  git -C "$remote" tag v0.1.0
  # Add a second commit and tag v0.2.0
  printf '\n# v2 marker\n' >>"$remote/SKILL.md"
  git -C "$remote" add SKILL.md
  git -C "$remote" commit -q -m "v2"
  git -C "$remote" tag v0.2.0
  printf '%s' "$remote"
}

test_install_sh_clone_pin_upgrade_and_errors() {
  install_mock_herdr
  make_dummy_bin claude
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
EOF

  local remote dest out rc=0
  remote=$(make_local_remote_repo)
  dest="$TEST_SANDBOX/pat-mat-install"

  # Fresh clone pinned to v0.1.0 via PATMAT_REF
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.1.0" \
    "$REPO_ROOT/install.sh" 2>&1)
  assert_contains "$out" "Done."
  assert_not_contains "$(cat "$dest/SKILL.md")" "# v2 marker" "pinned v0.1.0 must not have v2 marker"

  # Upgrade pinned install to v0.2.0 via PATMAT_REF
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" 2>&1)
  assert_contains "$out" "Done."
  assert_contains "$(cat "$dest/SKILL.md")" "# v2 marker" "upgraded v0.2.0 must have v2 marker"

  # Detached HEAD without PATMAT_REF gives clear actionable guidance
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_REPO="$remote" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "pull on detached HEAD without PATMAT_REF should fail with guidance"
  assert_contains "$out" "could not fast-forward"
  assert_contains "$out" "PATMAT_REF"

  # Non-git existing directory fails clearly
  local non_git="$TEST_SANDBOX/not-a-repo"
  mkdir -p "$non_git"
  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$non_git" PATMAT_REPO="$remote" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc"
  assert_contains "$out" "exists but is not a pat-mat repository"
}

test_install_build_failure_leaves_configs_untouched() {
  install_mock_herdr
  make_dummy_bin claude
  # A failing cargo stub without PATMAT_BIN must fail BEFORE changing ~/.local/bin/patmat or configs (rulings Q2).
  cat >"$MOCK_BIN/cargo" <<'EOF'
#!/usr/bin/env bash
echo "simulated cargo failure" >&2
exit 1
EOF
  chmod +x "$MOCK_BIN/cargo"

  local out rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" "$PATMAT" install 2>&1) || rc=$?
  assert_eq 1 "$rc" "failed cargo build during install must exit 1"
  assert_contains "$out" "install_failed"
  [ ! -e "$MOCK_HOME/.local/bin/patmat" ] || fail "failed build must NOT create ~/.local/bin/patmat symlink"
  [ ! -e "$MOCK_HOME/.claude/CLAUDE.md" ] || fail "failed build must NOT modify CLI instruction files"
}

test_install_sh_upgrade_preflight_preserves_existing_install() {
  install_mock_herdr
  make_dummy_bin claude
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
EOF

  local remote dest v1_head out ver_out repo_ver rc=0
  repo_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  remote=$(make_local_remote_repo)
  dest="$TEST_SANDBOX/pat-mat-upgrade"

  # 1. Establish a working v0.1.0 installation (using prebuilt PATMAT_BIN from helpers.sh).
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.1.0" \
    "$REPO_ROOT/install.sh" 2>&1)
  assert_contains "$out" "Done."
  v1_head=$(git -C "$dest" rev-parse HEAD)
  assert_not_contains "$(cat "$dest/SKILL.md")" "# v2 marker" "v0.1.0 checkout must not contain v2 marker"
  ver_out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    "$MOCK_HOME/.local/bin/patmat" --version 2>&1)
  assert_contains "$ver_out" "patmat $repo_ver" "initial v0.1.0 install must be runnable"

  # Helper assertion: checkout HEAD, SKILL.md, and existing symlink stay intact & runnable.
  assert_existing_install_intact() {
    local ctx=$1 cur_head cur_ver
    cur_head=$(git -C "$dest" rev-parse HEAD)
    assert_eq "$v1_head" "$cur_head" "$ctx: existing git checkout HEAD must not change"
    assert_not_contains "$(cat "$dest/SKILL.md")" "# v2 marker" "$ctx: existing SKILL.md must not be overwritten"
    [ -L "$MOCK_HOME/.local/bin/patmat" ] || fail "$ctx: ~/.local/bin/patmat symlink must remain intact"
    cur_ver=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      "$MOCK_HOME/.local/bin/patmat" --version 2>&1)
    assert_contains "$cur_ver" "patmat $repo_ver" "$ctx: existing patmat installation must remain runnable"
  }

  # 2. Missing cargo during source-build upgrade (PATMAT_BIN="") must abort BEFORE git fetch/checkout.
  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "missing cargo must abort upgrade"
  assert_contains "$out" "cargo is required"
  assert_contains "$out" "Aborting before modifying"
  assert_existing_install_intact "missing cargo"

  # 3. cargo present (responds to --version), rustc missing -> must abort BEFORE mutating existing checkout.
  cat >"$MOCK_BIN/cargo" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then
  echo "cargo 1.85.0 (mock)"
  exit 0
fi
echo "cargo stub should not run before preflight succeeds" >&2
exit 99
EOF
  chmod +x "$MOCK_BIN/cargo"

  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "missing rustc must abort upgrade"
  assert_contains "$out" "rustc >= 1.85.0 is required"
  assert_existing_install_intact "missing rustc"

  # 4. rustc too old (1.84.1 < 1.85.0) -> must abort BEFORE mutating existing checkout.
  cat >"$MOCK_BIN/rustc" <<'EOF'
#!/usr/bin/env bash
echo "rustc 1.84.1 (e71f9a9a9 2025-01-27)"
EOF
  chmod +x "$MOCK_BIN/rustc"

  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "rustc 1.84.1 must abort upgrade"
  assert_contains "$out" "1.84.1 is too old"
  assert_contains "$out" "1.85.0"
  assert_existing_install_intact "rustc 1.84.1"

  # 5. Unparseable rustc --version -> must abort BEFORE mutating existing checkout.
  cat >"$MOCK_BIN/rustc" <<'EOF'
#!/usr/bin/env bash
echo "rustc custom-unparseable"
EOF
  chmod +x "$MOCK_BIN/rustc"

  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "unparseable rustc version must abort upgrade"
  assert_contains "$out" "could not parse rustc version"
  assert_existing_install_intact "unparseable rustc"

  # 6. Invalid PATMAT_BIN override -> must abort BEFORE mutating existing checkout.
  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="/nonexistent/patmat-rs" PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "invalid PATMAT_BIN must abort upgrade"
  assert_contains "$out" "PATMAT_BIN"
  assert_existing_install_intact "invalid PATMAT_BIN"

  # 7. Exact MSRV boundary rustc 1.85.0 on macOS: missing/failing clang or missing ar must abort BEFORE git update.
  cat >"$MOCK_BIN/rustc" <<'EOF'
#!/usr/bin/env bash
echo "rustc 1.85.0 (4d91de4e4 2025-02-17)"
EOF
  chmod +x "$MOCK_BIN/rustc"

  if [ "$(uname -s)" = "Darwin" ]; then
    rc=0
    out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_CLANG_BIN="/nonexistent/clang" \
      PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
      "$REPO_ROOT/install.sh" 2>&1) || rc=$?
    assert_eq 1 "$rc" "missing clang on macOS must abort upgrade"
    assert_contains "$out" "xcode-select --install"
    assert_existing_install_intact "missing clang"

    cat >"$MOCK_BIN/fake-broken-clang" <<'EOF'
#!/usr/bin/env bash
echo "xcode-select: note: no developer tools were found" >&2
exit 1
EOF
    chmod +x "$MOCK_BIN/fake-broken-clang"

    rc=0
    out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_CLANG_BIN="$MOCK_BIN/fake-broken-clang" \
      PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
      "$REPO_ROOT/install.sh" 2>&1) || rc=$?
    assert_eq 1 "$rc" "non-functional clang shim on macOS must abort upgrade"
    assert_contains "$out" "xcode-select --install"
    assert_existing_install_intact "broken clang shim"

    rc=0
    out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" PATMAT_AR_BIN="/nonexistent/ar" \
      PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
      "$REPO_ROOT/install.sh" 2>&1) || rc=$?
    assert_eq 1 "$rc" "missing ar on macOS must abort upgrade"
    assert_contains "$out" "xcode-select --install"
    assert_existing_install_intact "missing ar"
  fi

  # 8. Confirm exact MSRV boundary `rustc 1.85.0` passes preflight (reaches checkout + install step).
  cat >"$MOCK_BIN/cargo" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then
  echo "cargo 1.85.0 (mock)"
  exit 0
fi
echo "preflight_passed_reached_cargo" >&2
exit 1
EOF
  chmod +x "$MOCK_BIN/cargo"

  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" PATMAT_HOME="$dest" PATMAT_REPO="$remote" PATMAT_REF="v0.2.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "mock cargo intentionally fails after checkout"
  assert_contains "$out" "preflight_passed_reached_cargo" "rustc 1.85.0 must pass MSRV preflight and invoke cargo"
  assert_contains "$(cat "$dest/SKILL.md")" "# v2 marker" "checkout should advance to v0.2.0 once preflight succeeds"
}

test_install_real_checkout_source_build_path() {
  install_mock_herdr
  make_dummy_bin claude
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
EOF

  # MF-23 / Q28 / F12(a): Exercise the real `patmat install` checkout source build path (`cargo build --locked --release`)
  # with `PATMAT_BIN` unset against an isolated HOME & runtime environment so it NEVER touches or disturbs
  # any live production patmat daemon.
  local cargo_dir rust_cargo_home rust_rustup_home iso_tmp iso_home out tools_json doc_json doc_rc=0
  cargo_dir=$(dirname "$(command -v cargo)")
  rust_cargo_home="${CARGO_HOME:-$HOME/.cargo}"
  rust_rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
  iso_tmp="$TEST_SANDBOX/tmp"
  iso_home="$TEST_SANDBOX/patmat-home"
  mkdir -p "$iso_tmp" "$iso_home"

  out=$(env -u HERDR_ENV -u HERDR_PANE_ID -u HERDR_SOCKET_PATH -u HC_TERMINAL_ID -u HC_TERMINAL_SOCKET -u HC_SCOPE -u HC_SESSION -u CODEX_THREAD_ID \
    PATH="$(mock_path):$cargo_dir:$MOCK_HOME/.local/bin" \
    HOME="$MOCK_HOME" \
    PATMAT_HOME="$iso_home" \
    XDG_CONFIG_HOME="$MOCK_HOME/.config" \
    XDG_STATE_HOME="$MOCK_HOME/.local/state" \
    TMPDIR="$iso_tmp" \
    CARGO_HOME="$rust_cargo_home" RUSTUP_HOME="$rust_rustup_home" MOCK_STATE="$MOCK_STATE" \
    PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$PATMAT_STATE_DIR" PATMAT_SOCKET="$PATMAT_SOCKET" \
    PATMAT_BIN="" "$PATMAT" install 2>&1) || true
  assert_contains "$out" "built      $REPO_ROOT/target/release/patmat-rs" "install without PATMAT_BIN must build target/release/patmat-rs"
  assert_contains "$out" "Done."
  [ -x "$REPO_ROOT/target/release/patmat-rs" ] || fail "expected executable $REPO_ROOT/target/release/patmat-rs after install"
  [ -L "$MOCK_HOME/.local/bin/patmat" ] || fail "expected ~/.local/bin/patmat symlink after install"

  # Invoke the installed symlink with PATMAT_BIN="" to confirm it dispatches to target/release/patmat-rs.
  tools_json=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
    | env -u HERDR_ENV -u HERDR_PANE_ID -u HERDR_SOCKET_PATH -u HC_TERMINAL_ID -u HC_TERMINAL_SOCKET -u HC_SCOPE -u HC_SESSION -u CODEX_THREAD_ID \
      PATH="$(mock_path):$cargo_dir:$MOCK_HOME/.local/bin" \
      HOME="$MOCK_HOME" PATMAT_HOME="$iso_home" \
      XDG_CONFIG_HOME="$MOCK_HOME/.config" XDG_STATE_HOME="$MOCK_HOME/.local/state" \
      TMPDIR="$iso_tmp" MOCK_STATE="$MOCK_STATE" \
      PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$PATMAT_STATE_DIR" PATMAT_SOCKET="$PATMAT_SOCKET" \
      PATMAT_BIN="" "$MOCK_HOME/.local/bin/patmat" mcp 2>/dev/null)
  assert_eq "patmat" "$(jq -r '.result.serverInfo.name' <<<"$tools_json")" "built release binary should respond to MCP initialize"

  # With PATMAT_TEST_MODE=1 + --no-start, the release binary skips production daemon socket inspection
  # (`test_mode_isolated`) so this test NEVER connects to or disturbs a live production daemon.
  doc_json=$(env -u HERDR_ENV -u HERDR_PANE_ID -u HERDR_SOCKET_PATH -u HC_TERMINAL_ID -u HC_TERMINAL_SOCKET -u HC_SCOPE -u HC_SESSION -u CODEX_THREAD_ID \
    PATH="$(mock_path):$cargo_dir:$MOCK_HOME/.local/bin" \
    HOME="$MOCK_HOME" PATMAT_HOME="$iso_home" \
    XDG_CONFIG_HOME="$MOCK_HOME/.config" XDG_STATE_HOME="$MOCK_HOME/.local/state" \
    TMPDIR="$iso_tmp" MOCK_STATE="$MOCK_STATE" \
    PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$PATMAT_STATE_DIR" PATMAT_SOCKET="$PATMAT_SOCKET" \
    PATMAT_BIN="" "$MOCK_HOME/.local/bin/patmat" doctor --no-start --json 2>/dev/null) || doc_rc=$?
  [ "$doc_rc" -eq 0 ] || [ "$doc_rc" -eq 1 ] || fail "unexpected doctor exit code $doc_rc"
  assert_eq "pass" "$(jq -r '.data.checks[] | select(.component=="patmat_binary") | .status' <<<"$doc_json")"
  assert_contains "$(jq -r '.data.checks[] | select(.component=="patmat_binary") | .path' <<<"$doc_json")" "/target/release/patmat-rs"
  assert_eq "unknown" "$(jq -r '.data.checks[] | select(.layer=="daemon" and .component=="daemon") | .status' <<<"$doc_json")" "release doctor under PATMAT_TEST_MODE=1 must not connect to production daemon"
  assert_eq "test_mode_isolated" "$(jq -r '.data.checks[] | select(.layer=="daemon" and .component=="daemon") | .code' <<<"$doc_json")"
}

make_release_bundle_dir() {
  local release_dir=$1 target=$2 ver=$3 marker=$4 tamper_inner=${5:-0}
  local stage="$TEST_SANDBOX/bundle-build-${marker}-${tamper_inner}"
  rm -rf "$stage" "$release_dir"
  mkdir -p "$stage/scripts" "$stage/bin" "$stage/mods/patmat" "$release_dir"

  cp "$REPO_ROOT/scripts/patmat" "$stage/scripts/patmat"
  chmod 755 "$stage/scripts/patmat"
  cp "$PATMAT_BIN" "$stage/bin/patmat-rs"
  chmod 755 "$stage/bin/patmat-rs"
  printf '# pat-mat skill %s\n' "$marker" >"$stage/SKILL.md"
  chmod 644 "$stage/SKILL.md"
  cp "$REPO_ROOT/mods/patmat/main.js" "$stage/mods/patmat/main.js"
  cp "$REPO_ROOT/mods/patmat/mod.json" "$stage/mods/patmat/mod.json"
  chmod 644 "$stage/mods/patmat/main.js" "$stage/mods/patmat/mod.json"

  local sha_cmd="sha256sum"
  if command -v shasum >/dev/null 2>&1; then
    sha_cmd="shasum -a 256"
  fi
  local f sha sz mode exec_bool files_json="[]"
  for f in scripts/patmat bin/patmat-rs SKILL.md mods/patmat/main.js mods/patmat/mod.json; do
    sha=$($sha_cmd "$stage/$f" | awk '{print tolower($1)}')
    sz=$(wc -c <"$stage/$f" | awk '{print $1}')
    if [ "$f" = "scripts/patmat" ] || [ "$f" = "bin/patmat-rs" ]; then
      mode="0755"
      exec_bool="true"
    else
      mode="0644"
      exec_bool="false"
    fi
    files_json=$(jq -c --arg p "$f" --arg sha "$sha" --argjson sz "$sz" --arg mode "$mode" --argjson ex "$exec_bool" \
      '. + [{path:$p, sha256:$sha, size_bytes:$sz, mode:$mode, executable:$ex, required:true}]' <<<"$files_json")
  done

  local os_name="macos" arch_name="arm64"
  case "$target" in
    macos-arm64) os_name="macos"; arch_name="arm64" ;;
    linux-x64) os_name="linux"; arch_name="x64" ;;
    linux-arm64) os_name="linux"; arch_name="arm64" ;;
    windows-x64) os_name="windows"; arch_name="x64" ;;
  esac
  jq -n --arg ver "$ver" --arg target "$target" --arg os "$os_name" --arg arch "$arch_name" --argjson files "$files_json" \
    '{schema_version:1, patmat_version:$ver, target:$target, os:$os, arch:$arch, launcher_path:"scripts/patmat", binary_path:"bin/patmat-rs", git_commit:"release-fixture", files:$files}' \
    >"$stage/bundle-manifest.json"
  chmod 644 "$stage/bundle-manifest.json"

  if [ "$tamper_inner" = "1" ]; then
    printf '# tampered after manifest\n' >>"$stage/SKILL.md"
  fi

  local archive_name="patmat-${ver}-${target}.tar.gz"
  tar -czf "$release_dir/$archive_name" -C "$stage" .
  local arch_sha
  arch_sha=$($sha_cmd "$release_dir/$archive_name" | awk '{print tolower($1)}')
  printf '%s  %s\n' "$arch_sha" "$archive_name" >"$release_dir/SHA256SUMS"
}

test_install_sh_release_bundle_dry_run_verify_and_failure_protection() {
  install_mock_herdr
  make_dummy_bin claude
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
EOF

  local host_target=""
  case "$(uname -s):$(uname -m)" in
    Darwin:arm64 | Darwin:aarch64) host_target="macos-arm64" ;;
    Linux:x86_64 | Linux:amd64) host_target="linux-x64" ;;
    Linux:aarch64 | Linux:arm64) host_target="linux-arm64" ;;
    *)
      # Unsupported host architecture for native execution: still verify dry-run with PATMAT_TARGET.
      host_target="macos-arm64"
      ;;
  esac

  local dest="$TEST_SANDBOX/pat-mat-release"

  # 1. Default one-command `install.sh --dry-run --json` selects release bundle with ZERO writes
  #    and ZERO downloads (trap curl, git, cargo!).
  local tool
  for tool in curl git cargo; do
    cat >"$MOCK_BIN/$tool" <<EOF
#!/usr/bin/env bash
printf 'FORBIDDEN %s %s\n' "$tool" "\$*" >>"\$MOCK_STATE/forbidden_release_dry.log"
exit 99
EOF
    chmod +x "$MOCK_BIN/$tool"
  done

  local dry_json
  dry_json=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="$host_target" \
    "$REPO_ROOT/install.sh" --dry-run --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$dry_json")"
  assert_eq "release" "$(jq -r '.data.install_method' <<<"$dry_json")" "default install.sh must select prebuilt release bundle"
  assert_eq "$host_target" "$(jq -r '.data.target' <<<"$dry_json")"
  assert_eq "6" "$(jq -r '.data.verification_checks | length' <<<"$dry_json")"
  assert_eq "true" "$(jq -r '.data.service_plan.login_autostart_enabled' <<<"$dry_json")"
  assert_eq "4" "$(jq -r '.data.desktop_clients | length' <<<"$dry_json")"
  [ ! -e "$dest" ] || fail "release --dry-run must NOT create PATMAT_HOME"
  [ ! -f "$MOCK_STATE/forbidden_release_dry.log" ] || fail "release --dry-run must NOT call curl/git/cargo: $(cat "$MOCK_STATE/forbidden_release_dry.log")"
  rm -f "$MOCK_BIN/curl" "$MOCK_BIN/git" "$MOCK_BIN/cargo"

  # 2. Verified prebuilt release bundle install against local `file://` release fixture!
  local rel_ver
  rel_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  local rel_v1="$TEST_SANDBOX/rel-v1"
  make_release_bundle_dir "$rel_v1" "$host_target" "$rel_ver" "bundle-v1" 0

  local out
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_v1" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1)
  assert_contains "$out" "Done."
  [ -x "$dest/bin/patmat-rs" ] || fail "prebuilt release install must place executable bin/patmat-rs"
  assert_contains "$(cat "$dest/SKILL.md")" "bundle-v1"

  # 3. Failure protection: missing download, bad SHA256SUMS, and tampered inner manifest entry
  #    MUST all fail BEFORE touching the existing working installation!
  local rc=0
  local empty_rel="$TEST_SANDBOX/rel-empty"
  mkdir -p "$empty_rel"
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$empty_rel" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "download failure must exit 1"
  assert_contains "$(cat "$dest/SKILL.md")" "bundle-v1" "download failure must leave existing install untouched"

  local rel_bad_sum="$TEST_SANDBOX/rel-bad-sum"
  make_release_bundle_dir "$rel_bad_sum" "$host_target" "$rel_ver" "bundle-badsum" 0
  printf '0000000000000000000000000000000000000000000000000000000000000000  patmat-%s-%s.tar.gz\n' "$rel_ver" "$host_target" >"$rel_bad_sum/SHA256SUMS"
  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_bad_sum" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "bad SHA256SUMS must exit 1"
  assert_contains "$out" "SHA-256 mismatch"
  assert_contains "$(cat "$dest/SKILL.md")" "bundle-v1" "checksum failure must leave existing install untouched"

  local rel_tampered="$TEST_SANDBOX/rel-tampered"
  make_release_bundle_dir "$rel_tampered" "$host_target" "$rel_ver" "bundle-tampered" 1
  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_tampered" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "tampered inner bundle file must fail 6-point verification"
  assert_contains "$(cat "$dest/SKILL.md")" "bundle-v1" "6-point verification failure must leave existing install untouched"
}

write_minimal_elf64() {
  local dest_path=$1 arch=$2
  local machine_lo="3e"
  if [ "$arch" = "arm64" ]; then
    machine_lo="b7"
  fi
  # Minimal 64-byte ELF64 little-endian executable header (e_machine=0x003e x86-64 or 0x00b7 AArch64)
  printf "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x${machine_lo}\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" >"$dest_path"
  chmod 755 "$dest_path"
}

test_linux_x64_and_arm64_packaging_and_install_sh_guards() {
  local dest="$TEST_SANDBOX/pat-mat-linux-dry"
  local rel_ver
  rel_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  local target dry_json
  for target in linux-x64 linux-arm64; do
    dry_json=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      XDG_CONFIG_HOME="" XDG_STATE_HOME="" \
      PATMAT_HOME="$dest" PATMAT_TARGET="$target" \
      "$REPO_ROOT/install.sh" --dry-run --json)
    assert_eq "true" "$(jq -r '.ok' <<<"$dry_json")" "$target dry-run must succeed"
    assert_eq "$target" "$(jq -r '.data.target' <<<"$dry_json")" "target must stay strictly separate for $target"
    assert_contains "$(jq -r '.data.release_url' <<<"$dry_json")" "patmat-${rel_ver}-${target}.tar.gz" "$target dry-run release_url must target $target"
    assert_eq "systemd_user" "$(jq -r '.data.service_plan.service_manager' <<<"$dry_json")" "$target must select systemd_user"
    assert_eq "$MOCK_HOME/.config/systemd/user/patmatd.service" "$(jq -r '.data.service_plan.unit_path' <<<"$dry_json")"
    [ ! -e "$dest" ] || fail "$target --dry-run must NOT create PATMAT_HOME"
  done

  # Package linux-x64 and linux-arm64 separately via scripts/package-linux-release.sh
  local fake_x64="$TEST_SANDBOX/patmat-rs-linux-x64"
  local fake_arm64="$TEST_SANDBOX/patmat-rs-linux-arm64"
  write_minimal_elf64 "$fake_x64" "x64"
  write_minimal_elf64 "$fake_arm64" "arm64"

  local dist_dir="$TEST_SANDBOX/linux-dist"
  "$REPO_ROOT/scripts/package-linux-release.sh" \
    --target linux-x64 --version "$rel_ver" --binary "$fake_x64" --out-dir "$dist_dir" \
    --verifier-bin "$PATMAT_BIN" >/dev/null
  "$REPO_ROOT/scripts/package-linux-release.sh" \
    --target linux-arm64 --version "$rel_ver" --binary "$fake_arm64" --out-dir "$dist_dir" \
    --append-checksums --verifier-bin "$PATMAT_BIN" >/dev/null

  [ -f "$dist_dir/patmat-${rel_ver}-linux-x64.tar.gz" ] || fail "missing linux-x64 tarball"
  [ -f "$dist_dir/patmat-${rel_ver}-linux-arm64.tar.gz" ] || fail "missing linux-arm64 tarball"
  assert_contains "$(cat "$dist_dir/SHA256SUMS")" "patmat-${rel_ver}-linux-x64.tar.gz" "SHA256SUMS must record linux-x64"
  assert_contains "$(cat "$dist_dir/SHA256SUMS")" "patmat-${rel_ver}-linux-arm64.tar.gz" "SHA256SUMS must record linux-arm64"

  # Cross-arch substitution MUST fail closed during packaging!
  local rc=0 err_out=""
  err_out=$("$REPO_ROOT/scripts/package-linux-release.sh" \
    --target linux-arm64 --version "$rel_ver" --binary "$fake_x64" --out-dir "$TEST_SANDBOX/bad-arm64" 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "packaging x64 ELF as linux-arm64 must fail"
  assert_contains "$err_out" "expected b7 00"

  rc=0
  err_out=$("$REPO_ROOT/scripts/package-linux-release.sh" \
    --target linux-x64 --version "$rel_ver" --binary "$fake_arm64" --out-dir "$TEST_SANDBOX/bad-x64" 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "packaging arm64 ELF as linux-x64 must fail"
  assert_contains "$err_out" "expected 3e 00"

  # install.sh pre-exec ELF arch check rejects mismatched binary BEFORE touching an existing install.
  local existing_dest="$TEST_SANDBOX/existing-linux-install"
  mkdir -p "$existing_dest"
  printf '# untouched existing install\n' >"$existing_dest/SKILL.md"
  local swapped_rel="$TEST_SANDBOX/swapped-rel"
  mkdir -p "$swapped_rel"
  cp "$dist_dir/patmat-${rel_ver}-linux-x64.tar.gz" "$swapped_rel/patmat-${rel_ver}-linux-arm64.tar.gz"
  local sha_cmd="sha256sum"
  if command -v shasum >/dev/null 2>&1; then
    sha_cmd="shasum -a 256"
  fi
  local swapped_sha
  swapped_sha=$($sha_cmd "$swapped_rel/patmat-${rel_ver}-linux-arm64.tar.gz" | awk '{print tolower($1)}')
  printf '%s  %s\n' "$swapped_sha" "patmat-${rel_ver}-linux-arm64.tar.gz" >"$swapped_rel/SHA256SUMS"

  rc=0
  err_out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$existing_dest" PATMAT_TARGET="linux-arm64" \
    PATMAT_RELEASE_BASE_URL="file://$swapped_rel" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "mismatched ELF architecture must fail install.sh before exec"
  assert_contains "$err_out" "expected b7 00"
  assert_contains "$(cat "$existing_dest/SKILL.md")" "untouched existing install" "ELF arch mismatch must leave existing install untouched"
}

test_install_sh_archive_prescan_and_same_fs_staging() {
  local sha_cmd="sha256sum"
  if command -v shasum >/dev/null 2>&1; then
    sha_cmd="shasum -a 256"
  fi
  local existing_dest="$TEST_SANDBOX/existing-prescan"
  mkdir -p "$existing_dest"
  printf '# untouched prescan install\n' >"$existing_dest/SKILL.md"
  local escape_target="$TEST_SANDBOX/escape-target"
  mkdir -p "$escape_target"

  # 1. Tarball containing a symlink + file written through it MUST be rejected BEFORE `tar -xzf`.
  local sym_rel="$TEST_SANDBOX/rel-tar-symlink"
  mkdir -p "$sym_rel"
  local sym_archive="$sym_rel/patmat-0.1.0-linux-x64.tar.gz"
  python3 - "$sym_archive" "$escape_target" <<'PYEOF'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as tf:
    ti = tarfile.TarInfo("escape")
    ti.type = tarfile.SYMTYPE
    ti.linkname = sys.argv[2]
    tf.addfile(ti)
    data = b"pwned"
    ti2 = tarfile.TarInfo("escape/pwned.txt")
    ti2.size = len(data)
    tf.addfile(ti2, io.BytesIO(data))
PYEOF
  local sym_sha
  sym_sha=$($sha_cmd "$sym_archive" | awk '{print tolower($1)}')
  printf '%s  %s\n' "$sym_sha" "patmat-0.1.0-linux-x64.tar.gz" >"$sym_rel/SHA256SUMS"

  local rc=0 err_out=""
  err_out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$existing_dest" PATMAT_TARGET="linux-x64" \
    PATMAT_RELEASE_BASE_URL="file://$sym_rel" PATMAT_RELEASE_VERSION="0.1.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "tar symlink escape archive must fail closed before extraction"
  assert_contains "$err_out" "disallowed symlink, hardlink, device, or FIFO"
  [ ! -e "$escape_target/pwned.txt" ] || fail "tar symlink escape wrote outside staging dir!"
  assert_contains "$(cat "$existing_dest/SKILL.md")" "untouched prescan install"

  # 2. Tarball containing a hardlink MUST be rejected BEFORE `tar -xzf`.
  local hl_rel="$TEST_SANDBOX/rel-tar-hardlink"
  mkdir -p "$hl_rel"
  local hl_archive="$hl_rel/patmat-0.1.0-linux-x64.tar.gz"
  python3 - "$hl_archive" <<'PYEOF'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as tf:
    data = b"hello"
    ti = tarfile.TarInfo("a.txt")
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))
    ti2 = tarfile.TarInfo("b.txt")
    ti2.type = tarfile.LNKTYPE
    ti2.linkname = "a.txt"
    tf.addfile(ti2)
PYEOF
  local hl_sha
  hl_sha=$($sha_cmd "$hl_archive" | awk '{print tolower($1)}')
  printf '%s  %s\n' "$hl_sha" "patmat-0.1.0-linux-x64.tar.gz" >"$hl_rel/SHA256SUMS"

  rc=0
  err_out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$existing_dest" PATMAT_TARGET="linux-x64" \
    PATMAT_RELEASE_BASE_URL="file://$hl_rel" PATMAT_RELEASE_VERSION="0.1.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "tar hardlink archive must fail closed before extraction"
  assert_contains "$err_out" "disallowed symlink, hardlink, device, or FIFO"

  # 3. Zip archive containing traversal or symlink entry MUST be rejected BEFORE `unzip`.
  local zip_rel="$TEST_SANDBOX/rel-zip-bad"
  mkdir -p "$zip_rel"
  local zip_archive="$zip_rel/patmat-0.1.0-windows-x64.zip"
  python3 - "$zip_archive" <<'PYEOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as zf:
    zf.writestr("../escape.txt", b"bad")
PYEOF
  local zip_sha
  zip_sha=$($sha_cmd "$zip_archive" | awk '{print tolower($1)}')
  printf '%s  %s\n' "$zip_sha" "patmat-0.1.0-windows-x64.zip" >"$zip_rel/SHA256SUMS"

  rc=0
  err_out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$existing_dest" PATMAT_TARGET="windows-x64" \
    PATMAT_RELEASE_BASE_URL="file://$zip_rel" PATMAT_RELEASE_VERSION="0.1.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "zip path traversal must fail closed before extraction"
  assert_contains "$err_out" "unsafe path traversal"

  local zip_sym_rel="$TEST_SANDBOX/rel-zip-sym"
  mkdir -p "$zip_sym_rel"
  local zip_sym_archive="$zip_sym_rel/patmat-0.1.0-windows-x64.zip"
  python3 - "$zip_sym_archive" <<'PYEOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as zf:
    zi = zipfile.ZipInfo("link_escape")
    zi.create_system = 3
    zi.external_attr = (0o120777 << 16)
    zf.writestr(zi, b"/etc/passwd")
PYEOF
  local zip_sym_sha
  zip_sym_sha=$($sha_cmd "$zip_sym_archive" | awk '{print tolower($1)}')
  printf '%s  %s\n' "$zip_sym_sha" "patmat-0.1.0-windows-x64.zip" >"$zip_sym_rel/SHA256SUMS"

  rc=0
  err_out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$existing_dest" PATMAT_TARGET="windows-x64" \
    PATMAT_RELEASE_BASE_URL="file://$zip_sym_rel" PATMAT_RELEASE_VERSION="0.1.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "zip symlink entry must fail closed before extraction"
  assert_contains "$err_out" "symlink"

  # 4. Same-FS staging leaves zero leftover `.patmat-release-stage.*` directories after failure.
  local leftovers
  leftovers=$(find "$TEST_SANDBOX" -maxdepth 1 -name '.patmat-release-stage.*')
  assert_eq "" "$leftovers" "staging dirs inside PATMAT_HOME parent must be cleaned up on exit"
}

test_install_sh_patmat_home_normalization_and_unsafe_targets() {
  install_mock_herdr
  make_dummy_bin claude
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
EOF

  local host_target="macos-arm64"
  case "$(uname -s):$(uname -m)" in
    Darwin:arm64 | Darwin:aarch64) host_target="macos-arm64" ;;
    Linux:x86_64 | Linux:amd64) host_target="linux-x64" ;;
    Linux:aarch64 | Linux:arm64) host_target="linux-arm64" ;;
  esac

  # 1. Unsafe PATMAT_HOME values MUST be rejected fail-closed (both plain & --dry-run --json).
  local bad_target out rc
  for bad_target in "" "   " "/" "///" "." ".." "$TEST_SANDBOX/a/../b" "$MOCK_HOME" "$MOCK_HOME/"; do
    rc=0
    out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_HOME="$bad_target" PATMAT_TARGET="$host_target" \
      "$REPO_ROOT/install.sh" --dry-run 2>&1) || rc=$?
    assert_eq 1 "$rc" "unsafe PATMAT_HOME='$bad_target' must fail"
    assert_contains "$out" "invalid or unsafe PATMAT_HOME" "unsafe PATMAT_HOME='$bad_target' error message"
  done

  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="/" PATMAT_TARGET="$host_target" \
    "$REPO_ROOT/install.sh" --dry-run --json) || rc=$?
  assert_eq 1 "$rc" "PATMAT_HOME=/ --dry-run --json must exit 1"
  assert_eq "false" "$(jq -r '.ok' <<<"$out")"
  assert_eq "install_failed" "$(jq -r '.error.code' <<<"$out")"

  # 2. Symlink PATMAT_HOME must be rejected without mutating target.
  local rel_ver
  rel_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  local real_dir="$TEST_SANDBOX/real-symlink-target"
  local link_dir="$TEST_SANDBOX/link-pat-mat"
  mkdir -p "$real_dir"
  printf '# keep real target\n' >"$real_dir/SKILL.md"
  ln -s "$real_dir" "$link_dir"
  local rel_v1="$TEST_SANDBOX/rel-norm-v1"
  make_release_bundle_dir "$rel_v1" "$host_target" "$rel_ver" "norm-v1" 0

  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$link_dir/" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_v1" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "symlink PATMAT_HOME must be rejected"
  assert_contains "$out" "refusing symlink PATMAT_HOME"
  assert_contains "$(cat "$real_dir/SKILL.md")" "keep real target"

  # 3. Trailing slashes on valid PATMAT_HOME normalize cleanly in --dry-run --json, fresh install, and upgrade!
  local dest="$TEST_SANDBOX/pat-mat-trailing"
  local dry_json
  dry_json=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="${dest}///" PATMAT_TARGET="$host_target" \
    "$REPO_ROOT/install.sh" --dry-run --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$dry_json")"
  assert_eq "$dest" "$(jq -r '.data.repo_root' <<<"$dry_json")" "trailing slashes must be normalized in repo_root"

  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="${dest}///" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_v1" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1)
  assert_contains "$out" "Done."
  assert_contains "$(cat "$dest/SKILL.md")" "norm-v1"

  local rel_v2="$TEST_SANDBOX/rel-norm-v2"
  make_release_bundle_dir "$rel_v2" "$host_target" "$rel_ver" "norm-v2" 0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="${dest}///" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_v2" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1)
  assert_contains "$out" "Done."
  assert_contains "$(cat "$dest/SKILL.md")" "norm-v2"

  local leftovers
  leftovers=$(find "$TEST_SANDBOX" -maxdepth 1 \( -name '.patmat-release-stage.*' -o -name '.pat-mat-trailing.prev.*' \))
  assert_eq "" "$leftovers" "upgrade with trailing slash must leave zero staging/backup leftovers"
}

test_install_sh_unique_sibling_backup_and_rollback() {
  install_mock_herdr
  make_dummy_bin claude
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
EOF

  local host_target="macos-arm64"
  case "$(uname -s):$(uname -m)" in
    Darwin:arm64 | Darwin:aarch64) host_target="macos-arm64" ;;
    Linux:x86_64 | Linux:amd64) host_target="linux-x64" ;;
    Linux:aarch64 | Linux:arm64) host_target="linux-arm64" ;;
  esac

  local rel_ver
  rel_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  local dest="$TEST_SANDBOX/pat-mat-rollback"
  local rel_v1="$TEST_SANDBOX/rel-rb-v1"
  local rel_v2="$TEST_SANDBOX/rel-rb-v2"
  make_release_bundle_dir "$rel_v1" "$host_target" "$rel_ver" "rollback-v1" 0
  make_release_bundle_dir "$rel_v2" "$host_target" "$rel_ver" "rollback-v2" 0

  # 1. Establish working v1 install.
  local out
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_v1" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1)
  assert_contains "$out" "Done."
  assert_contains "$(cat "$dest/SKILL.md")" "rollback-v1"

  # 2. Seed unrelated sibling `${dest}.prev.sentinel` so predictable-path deletion would be caught.
  local sibling_sentinel="${dest}.prev.sentinel"
  mkdir -p "$sibling_sentinel"
  printf 'keep-sibling\n' >"$sibling_sentinel/marker.txt"

  # 3. Wrap `mv` to fail ONLY the 2nd mv (moving staged v2 into `$dest`) after the 1st mv moved
  #    `$dest` into its unique sibling backup directory, exercising real rollback!
  local real_mv
  real_mv=$(command -v mv)
  cat >"$MOCK_BIN/mv" <<EOF
#!/usr/bin/env bash
set -euo pipefail
count_file="\${MOCK_STATE}/mv_count"
n=\$(cat "\$count_file" 2>/dev/null || echo 0)
n=\$((n + 1))
printf '%s\n' "\$n" >"\$count_file"
printf '%s|%s\n' "\$n" "\$*" >>"\${MOCK_STATE}/mv_calls.log"
if [ "\$n" -eq 2 ]; then
  echo "simulated mv swap failure" >&2
  exit 1
fi
exec "$real_mv" "\$@"
EOF
  chmod +x "$MOCK_BIN/mv"

  local rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="${dest}//" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_v2" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  rm -f "$MOCK_BIN/mv"

  assert_eq 1 "$rc" "failed mv during swap must exit 1"
  assert_contains "$out" "previous installation restored"
  assert_contains "$(cat "$dest/SKILL.md")" "rollback-v1" "rollback must restore previous v1 install intact"
  assert_eq "keep-sibling" "$(cat "$sibling_sentinel/marker.txt")" "unrelated sibling .prev dir must remain untouched"

  # Confirm backup used a unique sibling container under TEST_SANDBOX (not `${dest}.prev.$$`).
  local mv_log
  mv_log=$(cat "$MOCK_STATE/mv_calls.log")
  assert_contains "$mv_log" "/.pat-mat-rollback.prev." "backup must use unique sibling mktemp directory"
  local leftovers
  leftovers=$(find "$TEST_SANDBOX" -maxdepth 1 \( -name '.patmat-release-stage.*' -o -name '.pat-mat-rollback.prev.*' \))
  assert_eq "" "$leftovers" "rollback must clean up staging and empty sibling backup dirs"

  # 4. Subsequent normal upgrade succeeds and preserves unrelated sibling sentinel.
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="${dest}/" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_v2" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1)
  assert_contains "$out" "Done."
  assert_contains "$(cat "$dest/SKILL.md")" "rollback-v2"
  assert_eq "keep-sibling" "$(cat "$sibling_sentinel/marker.txt")"
}

make_windows_zip_bundle_dir() {
  local release_dir=$1 ver=$2 include_cmd=${3:-1} valid_pe=${4:-1}
  local stage="$TEST_SANDBOX/win-bundle-${include_cmd}-${valid_pe}"
  rm -rf "$stage" "$release_dir"
  mkdir -p "$stage/bin" "$stage/mods/patmat" "$release_dir"

  if [ "$valid_pe" = "1" ]; then
    python3 - "$stage/bin/patmat-rs.exe" <<'PYEOF'
import struct, sys
buf = bytearray(256)
buf[0:2] = b"MZ"
struct.pack_into("<I", buf, 0x3C, 0x80)
buf[0x80:0x84] = b"PE\x00\x00"
struct.pack_into("<H", buf, 0x84, 0x8664)
with open(sys.argv[1], "wb") as f:
    f.write(buf)
PYEOF
  else
    printf 'not-a-pe-binary\n' >"$stage/bin/patmat-rs.exe"
  fi
  chmod 755 "$stage/bin/patmat-rs.exe"

  if [ "$include_cmd" = "1" ]; then
    cp "$REPO_ROOT/scripts/patmat.cmd" "$stage/bin/patmat.cmd"
    chmod 755 "$stage/bin/patmat.cmd"
  fi
  printf '# pat-mat windows skill\n' >"$stage/SKILL.md"
  cp "$REPO_ROOT/mods/patmat/main.js" "$stage/mods/patmat/main.js"
  cp "$REPO_ROOT/mods/patmat/mod.json" "$stage/mods/patmat/mod.json"
  chmod 644 "$stage/SKILL.md" "$stage/mods/patmat/main.js" "$stage/mods/patmat/mod.json"

  local sha_cmd="sha256sum"
  if command -v shasum >/dev/null 2>&1; then
    sha_cmd="shasum -a 256"
  fi
  local f sha sz mode exec_bool files_json="[]"
  for f in bin/patmat-rs.exe bin/patmat.cmd SKILL.md mods/patmat/main.js mods/patmat/mod.json; do
    [ -f "$stage/$f" ] || continue
    sha=$($sha_cmd "$stage/$f" | awk '{print tolower($1)}')
    sz=$(wc -c <"$stage/$f" | awk '{print $1}')
    if [ "$f" = "bin/patmat-rs.exe" ] || [ "$f" = "bin/patmat.cmd" ]; then
      mode="0755"
      exec_bool="true"
    else
      mode="0644"
      exec_bool="false"
    fi
    files_json=$(jq -c --arg p "$f" --arg sha "$sha" --argjson sz "$sz" --arg mode "$mode" --argjson ex "$exec_bool" \
      '. + [{path:$p, sha256:$sha, size_bytes:$sz, mode:$mode, executable:$ex, required:true}]' <<<"$files_json")
  done

  jq -n --arg ver "$ver" --argjson files "$files_json" \
    '{schema_version:1, patmat_version:$ver, target:"windows-x64", os:"windows", arch:"x64", launcher_path:"bin/patmat.cmd", binary_path:"bin/patmat-rs.exe", git_commit:"win-fixture", files:$files}' \
    >"$stage/bundle-manifest.json"
  chmod 644 "$stage/bundle-manifest.json"

  local archive_name="patmat-${ver}-windows-x64.zip"
  python3 - "$stage" "$release_dir/$archive_name" "patmat-${ver}-windows-x64" <<'PYEOF'
import os, sys, zipfile
src, out_zip, prefix = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(src):
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, src).replace(os.sep, "/")
            zf.write(full, f"{prefix}/{rel}")
PYEOF
  local arch_sha
  arch_sha=$($sha_cmd "$release_dir/$archive_name" | awk '{print tolower($1)}')
  printf '%s  %s\n' "$arch_sha" "$archive_name" >"$release_dir/SHA256SUMS"
}

test_install_sh_windows_zip_verifier_and_smoke_script_contracts() {
  # 1. windows-x64 --dry-run --json uses bin/patmat.cmd (does not assume scripts/patmat).
  local dry_json dest="$TEST_SANDBOX/win-dry"
  dry_json=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="windows-x64" \
    "$REPO_ROOT/install.sh" --dry-run --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$dry_json")"
  assert_eq "${dest}/bin/patmat.cmd" "$(jq -r '.data.items[] | select(.id=="bin:patmat") | .path' <<<"$dry_json")"
  assert_eq "${dest}/bin/patmat-rs.exe" "$(jq -r '.data.items[] | select(.id=="bin:patmat") | .target' <<<"$dry_json")"

  # 2. Valid Windows ZIP bundle (without scripts/patmat) passes PE32+ x64 + bin/patmat.cmd +
  #    6-point verification via PATMAT_BIN, then refuses cross-OS replacement on macOS/Linux.
  local existing_dest="$TEST_SANDBOX/existing-win-check"
  mkdir -p "$existing_dest"
  printf '# untouched non-windows install\n' >"$existing_dest/SKILL.md"

  local rel_ver
  rel_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  local win_valid="$TEST_SANDBOX/win-rel-valid"
  make_windows_zip_bundle_dir "$win_valid" "$rel_ver" 1 1
  local rc=0 err_out=""
  err_out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="$PATMAT_BIN" PATMAT_HOME="$existing_dest" PATMAT_TARGET="windows-x64" \
    PATMAT_RELEASE_BASE_URL="file://$win_valid" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "installing windows-x64 bundle on non-Windows host must fail cleanly after verification"
  assert_contains "$err_out" "verified windows-x64 bundle cannot be installed"
  assert_contains "$err_out" "install.ps1"
  assert_contains "$(cat "$existing_dest/SKILL.md")" "untouched non-windows install"

  # 3. Windows ZIP missing bin/patmat.cmd fails closed BEFORE touching existing install.
  local win_no_cmd="$TEST_SANDBOX/win-rel-nocmd"
  make_windows_zip_bundle_dir "$win_no_cmd" "$rel_ver" 0 1
  rc=0
  err_out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="$PATMAT_BIN" PATMAT_HOME="$existing_dest" PATMAT_TARGET="windows-x64" \
    PATMAT_RELEASE_BASE_URL="file://$win_no_cmd" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "windows ZIP missing bin/patmat.cmd must fail closed"
  assert_contains "$err_out" "bin/patmat.cmd"

  # 4. Windows ZIP with non-PE bin/patmat-rs.exe fails closed BEFORE exec/verification.
  local win_bad_pe="$TEST_SANDBOX/win-rel-badpe"
  make_windows_zip_bundle_dir "$win_bad_pe" "$rel_ver" 1 0
  rc=0
  err_out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="$PATMAT_BIN" PATMAT_HOME="$existing_dest" PATMAT_TARGET="windows-x64" \
    PATMAT_RELEASE_BASE_URL="file://$win_bad_pe" PATMAT_RELEASE_VERSION="$rel_ver" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "windows ZIP with non-PE binary must fail closed"
  assert_contains "$err_out" "not a valid PE executable"

  # 5. Static contracts for scripts/patmat.cmd (FIX-18.2) & scripts/ci-linux-release-smoke.sh (FIX-18.1).
  local cmd_src
  cmd_src=$(cat "$REPO_ROOT/scripts/patmat.cmd")
  assert_contains "$cmd_src" "exit /b 4" "scripts/patmat.cmd must exit 4 on missing PATMAT_BIN"
  assert_not_contains "$cmd_src" 'target\debug\patmat-rs.exe' "scripts/patmat.cmd must never fall back to target\\debug"

  [ -x "$REPO_ROOT/scripts/ci-linux-release-smoke.sh" ] || fail "scripts/ci-linux-release-smoke.sh must be executable"
  local smoke_help
  smoke_help=$("$REPO_ROOT/scripts/ci-linux-release-smoke.sh" --help)
  assert_contains "$smoke_help" "--target <linux-x64|linux-arm64>"
  rc=0
  err_out=$("$REPO_ROOT/scripts/ci-linux-release-smoke.sh" --target macos-arm64 --dist-dir "$TEST_SANDBOX" 2>&1) || rc=$?
  assert_eq 2 "$rc" "ci-linux-release-smoke.sh must reject non-Linux target with exit 2"
}

test_install_sh_p8_patmat_ref_method_selection_and_conflicts() {
  install_mock_herdr
  make_dummy_bin claude
  local fresh_dest="$TEST_SANDBOX/p8-fresh-dest"
  local out rc

  # 1. auto + non-release PATMAT_REF (main, feature branch, commit SHA, numeric non-semver branch)
  #    MUST select install_method=source (never silently fall back to release bundle!) and perform zero writes on --dry-run.
  local ref_val
  for ref_val in "main" "feature/test" "89f1786a91bf19eae94bcb9f83dec604ab76de52" "2026.12-hotfix"; do
    out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_HOME="$fresh_dest" PATMAT_REF="$ref_val" \
      "$REPO_ROOT/install.sh" --dry-run --json 2>&1)
    assert_eq "source" "$(jq -r '.data.install_method' <<<"$out")" "auto + PATMAT_REF=$ref_val must select source"
    assert_eq "$ref_val" "$(jq -r '.data.pinned_ref' <<<"$out")" "dry-run must preserve requested ref=$ref_val"
    [ ! -e "$fresh_dest" ] || fail "dry-run for PATMAT_REF=$ref_val must not create PATMAT_HOME"
  done

  # 2. auto + valid release tag (v0.2.0 or 0.2.0) selects install_method=release with normalized patmat_version.
  for ref_val in "v0.2.0" "0.2.0"; do
    out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_HOME="$fresh_dest" PATMAT_REF="$ref_val" \
      "$REPO_ROOT/install.sh" --dry-run --json 2>&1)
    assert_eq "release" "$(jq -r '.data.install_method' <<<"$out")" "auto + PATMAT_REF=$ref_val must select release"
    assert_eq "0.2.0" "$(jq -r '.data.patmat_version' <<<"$out")" "auto + PATMAT_REF=$ref_val must normalize version"
  done

  # 3. Explicit --release AND PATMAT_INSTALL_METHOD=release with non-release PATMAT_REF MUST exit 2
  #    with the specific non-release diagnostic and zero writes!
  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$fresh_dest" PATMAT_REF="main" \
    "$REPO_ROOT/install.sh" --release --dry-run --json 2>&1) || rc=$?
  assert_eq 2 "$rc" "explicit --release + non-release PATMAT_REF must exit 2"
  assert_contains "$out" "is a branch or commit, not a release version"
  [ ! -e "$fresh_dest" ] || fail "conflicting --release + PATMAT_REF must perform zero writes"

  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$fresh_dest" PATMAT_INSTALL_METHOD="release" PATMAT_REF="main" \
    "$REPO_ROOT/install.sh" --dry-run --json 2>&1) || rc=$?
  assert_eq 2 "$rc" "PATMAT_INSTALL_METHOD=release + non-release PATMAT_REF must exit 2"
  assert_contains "$out" "is a branch or commit, not a release version"
  [ ! -e "$fresh_dest" ] || fail "conflicting PATMAT_INSTALL_METHOD=release + PATMAT_REF must perform zero writes"

  # 4. Conflicting PATMAT_RELEASE_VERSION vs PATMAT_REF MUST exit 2 with actionable unset guidance and zero writes!
  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$fresh_dest" PATMAT_RELEASE_VERSION="0.2.0" PATMAT_REF="v0.1.0" \
    "$REPO_ROOT/install.sh" --dry-run --json 2>&1) || rc=$?
  assert_eq 2 "$rc" "conflicting PATMAT_RELEASE_VERSION vs PATMAT_REF must exit 2"
  assert_contains "$out" "unset PATMAT_RELEASE_VERSION before using --from-source"
  [ ! -e "$fresh_dest" ] || fail "conflicting release version vs ref must perform zero writes"

  # 5. Multi-v prefix like vv0.2.0 is NOT a valid release version -> auto routes to source, explicit --release exits 2!
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$fresh_dest" PATMAT_REF="vv0.2.0" \
    "$REPO_ROOT/install.sh" --dry-run --json 2>&1)
  assert_eq "source" "$(jq -r '.data.install_method' <<<"$out")" "vv0.2.0 must not be treated as a valid release tag"

  # 6. Multiline PATMAT_REF / PATMAT_RELEASE_VERSION (LF or CR) MUST exit 2 with zero writes!
  local bad_multiline_ref bad_multiline_ver
  bad_multiline_ref=$(printf 'v0.2.0\nmain')
  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$fresh_dest" PATMAT_REF="$bad_multiline_ref" \
    "$REPO_ROOT/install.sh" --dry-run --json 2>&1) || rc=$?
  assert_eq 2 "$rc" "multiline PATMAT_REF must exit 2"
  [ ! -e "$fresh_dest" ] || fail "multiline PATMAT_REF must perform zero writes"

  bad_multiline_ver=$(printf '0.2.0\rfoo')
  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$fresh_dest" PATMAT_RELEASE_VERSION="$bad_multiline_ver" \
    "$REPO_ROOT/install.sh" --dry-run --json 2>&1) || rc=$?
  assert_eq 2 "$rc" "CR-containing PATMAT_RELEASE_VERSION must exit 2"
  [ ! -e "$fresh_dest" ] || fail "CR-containing PATMAT_RELEASE_VERSION must perform zero writes"

  # 7. Leading/trailing horizontal whitespace around PATMAT_REF & PATMAT_RELEASE_VERSION is trimmed cleanly.
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$fresh_dest" PATMAT_REF="  v0.2.0  " PATMAT_RELEASE_VERSION="  0.2.0  " \
    "$REPO_ROOT/install.sh" --dry-run --json 2>&1)
  assert_eq "release" "$(jq -r '.data.install_method' <<<"$out")" "trimmed release ref/version must select release"
  assert_eq "0.2.0" "$(jq -r '.data.patmat_version' <<<"$out")" "trimmed release ref/version must normalize to 0.2.0"

  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$fresh_dest" PATMAT_REF="  main  " \
    "$REPO_ROOT/install.sh" --dry-run --json 2>&1)
  assert_eq "source" "$(jq -r '.data.install_method' <<<"$out")" "trimmed branch PATMAT_REF must select source"
  assert_eq "main" "$(jq -r '.data.pinned_ref' <<<"$out")" "trimmed source PATMAT_REF must be preserved without whitespace"
}

test_check_version_consistency_script_exact_matching() {
  local fx="$TEST_SANDBOX/ver-fixture"
  local rc out fake_bin

  build_ver_fixture() {
    local cargo_ver=$1 patmat_line=$2 ps_pkg_line=$3
    rm -rf "$fx"
    mkdir -p "$fx/scripts"
    cp "$REPO_ROOT/scripts/check-version-consistency.sh" "$fx/scripts/check-version-consistency.sh"
    chmod +x "$fx/scripts/check-version-consistency.sh"
    cat >"$fx/Cargo.toml" <<EOF
[workspace.package]
version = "${cargo_ver}"
EOF
    printf 'DEFAULT_RELEASE_VERSION="%s"\n' "$cargo_ver" >"$fx/install.sh"
    printf '$DefaultReleaseVersion = "%s"\r\n' "$cargo_ver" >"$fx/install.ps1"
    printf '#!/usr/bin/env bash\n%s\n' "$patmat_line" >"$fx/scripts/patmat"
    printf '@echo off\r\nset "PATMAT_VERSION=%s"\r\nset "VERSION=%s"\r\n' "$cargo_ver" "$cargo_ver" >"$fx/scripts/patmat.cmd"
    printf 'param(\r\n    %s\r\n    [string]$OutDir = "dist"\r\n)\r\n' "$ps_pkg_line" >"$fx/scripts/package-windows-bundle.ps1"
  }

  # 1. Exact version with CRLF & PowerShell indentation + trailing comma MUST pass.
  build_ver_fixture "0.2.0" "VERSION=0.2.0" '[string]$Version = "0.2.0",'
  out=$(PATMAT_BIN="" /bin/bash "$fx/scripts/check-version-consistency.sh" 2>&1)
  assert_contains "$out" "Version consistency OK (0.2.0"

  # 2. Prefix/suffix mismatches (0.2.0-rc1, 0.2.00, 0.2.0+build) MUST fail closed.
  local bad_ver
  for bad_ver in "0.2.0-rc1" "0.2.00" "0.2.0+build"; do
    build_ver_fixture "0.2.0" "VERSION=${bad_ver}" '[string]$Version = "0.2.0",'
    rc=0
    out=$(PATMAT_BIN="" /bin/bash "$fx/scripts/check-version-consistency.sh" 2>&1) || rc=$?
    assert_eq 1 "$rc" "check-version-consistency must reject scripts/patmat VERSION=${bad_ver}"
  done

  # 3. A comment mentioning the correct version MUST NOT mask a wrong active assignment.
  build_ver_fixture "0.2.0" "$(printf '# VERSION=0.2.0\nVERSION=0.2.0-rc1')" '[string]$Version = "0.2.0",'
  rc=0
  out=$(PATMAT_BIN="" /bin/bash "$fx/scripts/check-version-consistency.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "commented VERSION=0.2.0 must not mask VERSION=0.2.0-rc1"

  # 4. package-windows-bundle.ps1 trailing comma mismatch / prerelease suffix MUST fail closed.
  build_ver_fixture "0.2.0" "VERSION=0.2.0" '[string]$Version = "0.2.0-rc1",'
  rc=0
  out=$(PATMAT_BIN="" /bin/bash "$fx/scripts/check-version-consistency.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "package-windows-bundle.ps1 prerelease version must fail closed"

  # 5. PATMAT_BIN --version mismatch MUST fail closed; exact match passes.
  build_ver_fixture "0.2.0" "VERSION=0.2.0" '[string]$Version = "0.2.0",'
  fake_bin="$TEST_SANDBOX/fake-patmat-ver"
  printf '#!/usr/bin/env bash\necho "patmat 0.2.0-rc1"\n' >"$fake_bin"
  chmod +x "$fake_bin"
  rc=0
  out=$(PATMAT_BIN="$fake_bin" /bin/bash "$fx/scripts/check-version-consistency.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "mismatched PATMAT_BIN --version must fail closed"
  printf '#!/usr/bin/env bash\necho "patmat 0.2.0"\n' >"$fake_bin"
  out=$(PATMAT_BIN="$fake_bin" /bin/bash "$fx/scripts/check-version-consistency.sh" 2>&1)
  assert_contains "$out" "Version consistency OK (0.2.0"

  # 6. Windows CRLF in PATMAT_BIN --version output MUST pass after CR strip.
  printf '#!/usr/bin/env bash\nprintf "patmat 0.2.0\\r\\n"\n' >"$fake_bin"
  out=$(PATMAT_BIN="$fake_bin" /bin/bash "$fx/scripts/check-version-consistency.sh" 2>&1)
  assert_contains "$out" "Version consistency OK (0.2.0"

  # 7. Explicitly set PATMAT_BIN that does not exist or is not executable MUST fail closed (non-zero)!
  rc=0
  out=$(PATMAT_BIN="$TEST_SANDBOX/does-not-exist-patmat-rs" /bin/bash "$fx/scripts/check-version-consistency.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "missing PATMAT_BIN must fail closed"
  assert_contains "$out" "does not exist or is not executable"

  chmod -x "$fake_bin"
  rc=0
  out=$(PATMAT_BIN="$fake_bin" /bin/bash "$fx/scripts/check-version-consistency.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "non-executable PATMAT_BIN must fail closed"
  assert_contains "$out" "does not exist or is not executable"
  chmod +x "$fake_bin"
}

echo "Running install.sh tests..."
run_test "install_sh_clone_pin_upgrade_and_errors" test_install_sh_clone_pin_upgrade_and_errors
run_test "install_build_failure_leaves_configs_untouched" test_install_build_failure_leaves_configs_untouched
run_test "install_sh_upgrade_preflight_preserves_existing_install" test_install_sh_upgrade_preflight_preserves_existing_install
run_test "install_real_checkout_source_build_path" test_install_real_checkout_source_build_path
run_test "install_sh_release_bundle_dry_run_verify_and_failure_protection" test_install_sh_release_bundle_dry_run_verify_and_failure_protection
run_test "linux_x64_and_arm64_packaging_and_install_sh_guards" test_linux_x64_and_arm64_packaging_and_install_sh_guards
run_test "install_sh_archive_prescan_and_same_fs_staging" test_install_sh_archive_prescan_and_same_fs_staging
run_test "install_sh_patmat_home_normalization_and_unsafe_targets" test_install_sh_patmat_home_normalization_and_unsafe_targets
run_test "install_sh_unique_sibling_backup_and_rollback" test_install_sh_unique_sibling_backup_and_rollback
run_test "install_sh_windows_zip_verifier_and_smoke_script_contracts" test_install_sh_windows_zip_verifier_and_smoke_script_contracts
run_test "install_sh_p8_patmat_ref_method_selection_and_conflicts" test_install_sh_p8_patmat_ref_method_selection_and_conflicts
run_test "check_version_consistency_script_exact_matching" test_check_version_consistency_script_exact_matching

printf 'install.sh tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
