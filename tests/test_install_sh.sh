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

  local remote dest v1_head out ver_out rc=0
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
  assert_contains "$ver_out" "patmat 0.1.0" "initial v0.1.0 install must be runnable"

  # Helper assertion: checkout HEAD, SKILL.md, and existing symlink stay intact & runnable.
  assert_existing_install_intact() {
    local ctx=$1 cur_head cur_ver
    cur_head=$(git -C "$dest" rev-parse HEAD)
    assert_eq "$v1_head" "$cur_head" "$ctx: existing git checkout HEAD must not change"
    assert_not_contains "$(cat "$dest/SKILL.md")" "# v2 marker" "$ctx: existing SKILL.md must not be overwritten"
    [ -L "$MOCK_HOME/.local/bin/patmat" ] || fail "$ctx: ~/.local/bin/patmat symlink must remain intact"
    cur_ver=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      "$MOCK_HOME/.local/bin/patmat" --version 2>&1)
    assert_contains "$cur_ver" "patmat 0.1.0" "$ctx: existing patmat installation must remain runnable"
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
  local rel_v1="$TEST_SANDBOX/rel-v1"
  make_release_bundle_dir "$rel_v1" "$host_target" "0.1.0" "bundle-v1" 0

  local out
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_v1" PATMAT_RELEASE_VERSION="0.1.0" \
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
    PATMAT_RELEASE_BASE_URL="file://$empty_rel" PATMAT_RELEASE_VERSION="0.1.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "download failure must exit 1"
  assert_contains "$(cat "$dest/SKILL.md")" "bundle-v1" "download failure must leave existing install untouched"

  local rel_bad_sum="$TEST_SANDBOX/rel-bad-sum"
  make_release_bundle_dir "$rel_bad_sum" "$host_target" "0.1.0" "bundle-badsum" 0
  printf '0000000000000000000000000000000000000000000000000000000000000000  patmat-0.1.0-%s.tar.gz\n' "$host_target" >"$rel_bad_sum/SHA256SUMS"
  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_bad_sum" PATMAT_RELEASE_VERSION="0.1.0" \
    "$REPO_ROOT/install.sh" 2>&1) || rc=$?
  assert_eq 1 "$rc" "bad SHA256SUMS must exit 1"
  assert_contains "$out" "SHA-256 mismatch"
  assert_contains "$(cat "$dest/SKILL.md")" "bundle-v1" "checksum failure must leave existing install untouched"

  local rel_tampered="$TEST_SANDBOX/rel-tampered"
  make_release_bundle_dir "$rel_tampered" "$host_target" "0.1.0" "bundle-tampered" 1
  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$dest" PATMAT_TARGET="$host_target" \
    PATMAT_RELEASE_BASE_URL="file://$rel_tampered" PATMAT_RELEASE_VERSION="0.1.0" \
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
  local target dry_json
  for target in linux-x64 linux-arm64; do
    dry_json=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_HOME="$dest" PATMAT_TARGET="$target" \
      "$REPO_ROOT/install.sh" --dry-run --json)
    assert_eq "true" "$(jq -r '.ok' <<<"$dry_json")" "$target dry-run must succeed"
    assert_eq "$target" "$(jq -r '.data.target' <<<"$dry_json")" "target must stay strictly separate for $target"
    assert_contains "$(jq -r '.data.release_url' <<<"$dry_json")" "patmat-0.1.0-${target}.tar.gz" "$target dry-run release_url must target $target"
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
    --target linux-x64 --version 0.1.0 --binary "$fake_x64" --out-dir "$dist_dir" \
    --verifier-bin "$PATMAT_BIN" >/dev/null
  "$REPO_ROOT/scripts/package-linux-release.sh" \
    --target linux-arm64 --version 0.1.0 --binary "$fake_arm64" --out-dir "$dist_dir" \
    --append-checksums --verifier-bin "$PATMAT_BIN" >/dev/null

  [ -f "$dist_dir/patmat-0.1.0-linux-x64.tar.gz" ] || fail "missing linux-x64 tarball"
  [ -f "$dist_dir/patmat-0.1.0-linux-arm64.tar.gz" ] || fail "missing linux-arm64 tarball"
  assert_contains "$(cat "$dist_dir/SHA256SUMS")" "patmat-0.1.0-linux-x64.tar.gz" "SHA256SUMS must record linux-x64"
  assert_contains "$(cat "$dist_dir/SHA256SUMS")" "patmat-0.1.0-linux-arm64.tar.gz" "SHA256SUMS must record linux-arm64"

  # Cross-arch substitution MUST fail closed during packaging!
  local rc=0 err_out=""
  err_out=$("$REPO_ROOT/scripts/package-linux-release.sh" \
    --target linux-arm64 --version 0.1.0 --binary "$fake_x64" --out-dir "$TEST_SANDBOX/bad-arm64" 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "packaging x64 ELF as linux-arm64 must fail"
  assert_contains "$err_out" "expected b7 00"

  rc=0
  err_out=$("$REPO_ROOT/scripts/package-linux-release.sh" \
    --target linux-x64 --version 0.1.0 --binary "$fake_arm64" --out-dir "$TEST_SANDBOX/bad-x64" 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "packaging arm64 ELF as linux-x64 must fail"
  assert_contains "$err_out" "expected 3e 00"

  # install.sh pre-exec ELF arch check rejects mismatched binary BEFORE touching an existing install.
  local existing_dest="$TEST_SANDBOX/existing-linux-install"
  mkdir -p "$existing_dest"
  printf '# untouched existing install\n' >"$existing_dest/SKILL.md"
  local swapped_rel="$TEST_SANDBOX/swapped-rel"
  mkdir -p "$swapped_rel"
  cp "$dist_dir/patmat-0.1.0-linux-x64.tar.gz" "$swapped_rel/patmat-0.1.0-linux-arm64.tar.gz"
  local sha_cmd="sha256sum"
  if command -v shasum >/dev/null 2>&1; then
    sha_cmd="shasum -a 256"
  fi
  local swapped_sha
  swapped_sha=$($sha_cmd "$swapped_rel/patmat-0.1.0-linux-arm64.tar.gz" | awk '{print tolower($1)}')
  printf '%s  %s\n' "$swapped_sha" "patmat-0.1.0-linux-arm64.tar.gz" >"$swapped_rel/SHA256SUMS"

  rc=0
  err_out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_HOME="$existing_dest" PATMAT_TARGET="linux-arm64" \
    PATMAT_RELEASE_BASE_URL="file://$swapped_rel" PATMAT_RELEASE_VERSION="0.1.0" \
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

echo "Running install.sh tests..."
run_test "install_sh_clone_pin_upgrade_and_errors" test_install_sh_clone_pin_upgrade_and_errors
run_test "install_build_failure_leaves_configs_untouched" test_install_build_failure_leaves_configs_untouched
run_test "install_sh_upgrade_preflight_preserves_existing_install" test_install_sh_upgrade_preflight_preserves_existing_install
run_test "install_real_checkout_source_build_path" test_install_real_checkout_source_build_path
run_test "install_sh_release_bundle_dry_run_verify_and_failure_protection" test_install_sh_release_bundle_dry_run_verify_and_failure_protection
run_test "linux_x64_and_arm64_packaging_and_install_sh_guards" test_linux_x64_and_arm64_packaging_and_install_sh_guards
run_test "install_sh_archive_prescan_and_same_fs_staging" test_install_sh_archive_prescan_and_same_fs_staging

printf 'install.sh tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
