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

echo "Running install.sh tests..."
run_test "install_sh_clone_pin_upgrade_and_errors" test_install_sh_clone_pin_upgrade_and_errors
run_test "install_build_failure_leaves_configs_untouched" test_install_build_failure_leaves_configs_untouched

printf 'install.sh tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
