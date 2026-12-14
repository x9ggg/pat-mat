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

echo "Running install.sh tests..."
run_test "install_sh_clone_pin_upgrade_and_errors" test_install_sh_clone_pin_upgrade_and_errors
run_test "install_build_failure_leaves_configs_untouched" test_install_build_failure_leaves_configs_untouched
run_test "install_sh_upgrade_preflight_preserves_existing_install" test_install_sh_upgrade_preflight_preserves_existing_install
run_test "install_real_checkout_source_build_path" test_install_real_checkout_source_build_path

printf 'install.sh tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
