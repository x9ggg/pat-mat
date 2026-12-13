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

test_install_real_checkout_source_build_path() {
  install_mock_herdr
  make_dummy_bin claude
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
EOF

  # MF-23 / Q28: Exercise the real `patmat install` checkout source build path (`cargo build --locked --release`)
  # with `PATMAT_BIN` unset against an isolated HOME, then verify `~/.local/bin/patmat` executes the built release binary.
  local cargo_dir rust_cargo_home rust_rustup_home out tools_json doc_json doc_rc=0
  cargo_dir=$(dirname "$(command -v cargo)")
  rust_cargo_home="${CARGO_HOME:-$HOME/.cargo}"
  rust_rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"

  out=$(PATH="$(mock_path):$cargo_dir:$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" \
    CARGO_HOME="$rust_cargo_home" RUSTUP_HOME="$rust_rustup_home" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" "$PATMAT" install 2>&1) || true
  assert_contains "$out" "built      $REPO_ROOT/target/release/patmat-rs" "install without PATMAT_BIN must build target/release/patmat-rs"
  assert_contains "$out" "Done."
  [ -x "$REPO_ROOT/target/release/patmat-rs" ] || fail "expected executable $REPO_ROOT/target/release/patmat-rs after install"
  [ -L "$MOCK_HOME/.local/bin/patmat" ] || fail "expected ~/.local/bin/patmat symlink after install"

  # Invoke the installed symlink with PATMAT_BIN="" to confirm it dispatches to target/release/patmat-rs.
  tools_json=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
    | PATH="$(mock_path):$cargo_dir:$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      PATMAT_BIN="" "$MOCK_HOME/.local/bin/patmat" mcp 2>/dev/null)
  assert_eq "patmat" "$(jq -r '.result.serverInfo.name' <<<"$tools_json")" "built release binary should respond to MCP initialize"

  doc_json=$(PATH="$(mock_path):$cargo_dir:$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="" "$MOCK_HOME/.local/bin/patmat" doctor --no-start --json 2>/dev/null) || doc_rc=$?
  [ "$doc_rc" -eq 0 ] || [ "$doc_rc" -eq 1 ] || fail "unexpected doctor exit code $doc_rc"
  assert_eq "pass" "$(jq -r '.data.checks[] | select(.component=="patmat_binary") | .status' <<<"$doc_json")"
  assert_contains "$(jq -r '.data.checks[] | select(.component=="patmat_binary") | .path' <<<"$doc_json")" "/target/release/patmat-rs"
}

echo "Running install.sh tests..."
run_test "install_sh_clone_pin_upgrade_and_errors" test_install_sh_clone_pin_upgrade_and_errors
run_test "install_build_failure_leaves_configs_untouched" test_install_build_failure_leaves_configs_untouched
run_test "install_real_checkout_source_build_path" test_install_real_checkout_source_build_path

printf 'install.sh tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
