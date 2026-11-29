#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

setup_install_env() {
  install_mock_herdr
  install_mock_hc
  make_dummy_bin claude
  make_dummy_bin codex
  make_dummy_bin grok
  make_dummy_bin agy
  cat >"$MOCK_STATE/integration_status" <<'EOF'
claude: current (/mock)
codex: current (/mock)
grok: current (/mock)
antigravity-cli: current (/mock)
EOF
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{"result":{"agents":[{"pane_id":"w1:p1","name":"dev","agent":"claude","agent_status":"working","cwd":"/tmp","tokens":{"name":"dev"}}]}}
EOF
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{"result":{"terminals":[{"address":"t1","name":"t1","state":"live","reported":true,"turn":1,"cwd":"/tmp","foreground":{"name":"claude"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"dev"}}]}}
EOF
  mkdir -p "$MOCK_HOME/.config/herdr-app"
}

test_install_fresh_idempotent_and_doctor() {
  setup_install_env

  local out
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install)
  assert_contains "$out" "linked     $MOCK_HOME/.local/bin/patmat"
  assert_contains "$out" "wrote      patmat MCP server -> $MOCK_HOME/.codex/config.toml"
  assert_contains "$out" "wrote      command(patmat) allow rule -> $MOCK_HOME/.gemini/antigravity-cli/settings.json"
  assert_contains "$out" "wrote      card rows -> $MOCK_HOME/.config/herdr/config.toml"
  assert_contains "$out" "wrote      cards mod -> $MOCK_HOME/.config/herdr-app/mods/patmat"
  assert_contains "$out" "note       open the cards window"

  # Second run must be idempotent and NOT repeat the Herdr app note
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install)
  assert_contains "$out" "ready      $MOCK_HOME/.local/bin/patmat"
  assert_contains "$out" "ready      $MOCK_HOME/.codex/config.toml has the patmat MCP server"
  assert_contains "$out" "ready      $MOCK_HOME/.gemini/antigravity-cli/settings.json allows patmat"
  assert_contains "$out" "ready      $MOCK_HOME/.config/herdr-app/mods/patmat"
  assert_not_contains "$out" "note       open the cards window"

  # Doctor passes inside herdr
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" doctor)
  assert_contains "$out" "All set."

  # Doctor detects modified mod.json even when main.js matches!
  printf '{}\n' >"$MOCK_HOME/.config/herdr-app/mods/patmat/mod.json"
  local rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" doctor 2>&1) || rc=$?
  assert_eq 1 "$rc" "doctor must fail when mod.json is outdated"
  assert_contains "$out" "cards mod is missing or outdated"
}

test_install_pointer_update_preserves_h1_heading() {
  setup_install_env
  mkdir -p "$MOCK_HOME/.claude"
  cat >"$MOCK_HOME/.claude/CLAUDE.md" <<'EOF'
# Intro

Before text.

## pat&mat

Old outdated patmat card pointer line.

# Critical User Section

Never delete this H1 section!

## Later H2

Keep this too.
EOF

  local out
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install)
  assert_contains "$out" "updated    card pointer -> $MOCK_HOME/.claude/CLAUDE.md"

  local content
  content=$(cat "$MOCK_HOME/.claude/CLAUDE.md")
  assert_contains "$content" "# Intro"
  assert_contains "$content" "Before text."
  assert_contains "$content" "# Critical User Section"
  assert_contains "$content" "Never delete this H1 section!"
  assert_contains "$content" "## Later H2"
  assert_contains "$content" "Keep this too."
  assert_not_contains "$content" "Old outdated patmat card pointer line."
}

test_install_agy_settings_order_symlink_and_deny() {
  setup_install_env
  mkdir -p "$MOCK_HOME/.gemini/antigravity-cli" "$TEST_SANDBOX/dotfiles"
  # Put command(patmat) ONLY in permissions.deny and preserve custom allow order (z before a)
  cat >"$TEST_SANDBOX/dotfiles/agy-settings.json" <<'EOF'
{
  "permissions": {
    "allow": ["command(zsh)", "command(alpha)"],
    "deny": ["command(patmat)"]
  }
}
EOF
  ln -s "$TEST_SANDBOX/dotfiles/agy-settings.json" "$MOCK_HOME/.gemini/antigravity-cli/settings.json"

  local out
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install)
  assert_contains "$out" "wrote      command(patmat) allow rule"

  # Must still be a symlink!
  [ -L "$MOCK_HOME/.gemini/antigravity-cli/settings.json" ] || fail "settings.json symlink was destroyed"
  # Existing order must be preserved (zsh, alpha, patmat)
  local allow
  allow=$(jq -c '.permissions.allow' "$MOCK_HOME/.gemini/antigravity-cli/settings.json")
  assert_eq '["command(zsh)","command(alpha)","command(patmat)"]' "$allow" "permissions.allow order must be preserved"
}

test_doctor_codex_old_mcp_and_missing_pane_id() {
  setup_install_env
  PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install >/dev/null

  # Replace Codex config with an older [mcp_servers.patmat] lacking HC_TERMINAL_ID
  cat >"$MOCK_HOME/.codex/config.toml" <<'EOF'
[mcp_servers.patmat]
command = "/tmp/patmat"
args = ["mcp"]
env_vars = ["HERDR_ENV", "HERDR_PANE_ID", "HERDR_SOCKET_PATH"]
EOF
  local out rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" doctor 2>&1) || rc=$?
  assert_eq 1 "$rc" "doctor must flag outdated Codex MCP env_vars"
  assert_contains "$out" "lacks HC_TERMINAL_ID"

  # HERDR_ENV=1 without HERDR_PANE_ID must report HERDR_PANE_ID is empty (not blame Codex)
  rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID="" HC_TERMINAL_ID="" "$PATMAT" doctor 2>&1) || rc=$?
  assert_eq 1 "$rc"
  assert_contains "$out" "HERDR_PANE_ID is empty"
  assert_not_contains "$out" "Codex session"
}

test_mods_main_js_logic() {
  command -v node >/dev/null 2>&1 || return 0
  # Verify shell detection and cycle guard behavior in mods/patmat/main.js
  node --input-type=module -e '
    import fs from "node:fs";
    const src = fs.readFileSync(process.argv[1], "utf8");
    const m = src.match(/const SHELL_RE = .*;\nconst isShell = .*;/);
    if (!m) throw new Error("isShell definition not found");
    const fn = new Function(`${m[0]}; return isShell;`)();
    for (const s of ["zsh", "-zsh", "/bin/bash", "FISH", "pwsh"]) {
      if (!fn(s)) throw new Error(`expected shell: ${s}`);
    }
    for (const a of ["claude", "codex", "kimi", "agy", ""]) {
      if (fn(a)) throw new Error(`expected non-shell: ${a}`);
    }
    if (!src.includes("seen.has(k.address)")) throw new Error("missing cycle guard in tree()");
  ' "$REPO_ROOT/mods/patmat/main.js"
}

test_version_and_codex_mcp_upgrade() {
  setup_install_env

  local out
  out=$("$PATMAT" --version)
  assert_contains "$out" "patmat 0.1.0"
  out=$("$PATMAT" version)
  assert_contains "$out" "patmat 0.1.0"

  # Seed an older Codex config with custom key and surrounding TOML tables
  mkdir -p "$MOCK_HOME/.codex"
  cat >"$MOCK_HOME/.codex/config.toml" <<'EOF'
model = "o3"

[mcp_servers.patmat]
command = "/Users/example/.local/bin/patmat"
args = ["mcp"]
startup_timeout_sec = 30
env_vars = ["HERDR_ENV", "HERDR_PANE_ID", "HERDR_SOCKET_PATH"]

[sandbox_workspace_write]
network_access = false
EOF

  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install)
  assert_contains "$out" "updated    patmat MCP server env_vars"

  local cxcfg
  cxcfg=$(cat "$MOCK_HOME/.codex/config.toml")
  assert_contains "$cxcfg" 'model = "o3"'
  assert_contains "$cxcfg" 'startup_timeout_sec = 30'
  assert_contains "$cxcfg" 'HC_TERMINAL_ID'
  assert_contains "$cxcfg" '[sandbox_workspace_write]'
  assert_contains "$cxcfg" 'network_access = false'

  # Doctor should now pass cleanly and print version
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" doctor)
  assert_contains "$out" "ok  patmat 0.1.0"
  assert_contains "$out" "All set."
}

test_uninstall_clean_and_preserves_user_edits() {
  setup_install_env

  # Prepare pre-existing user files and symlinks before install
  mkdir -p "$MOCK_HOME/.claude" "$MOCK_HOME/.codex" "$MOCK_HOME/.gemini/antigravity-cli" "$MOCK_HOME/.config/herdr" "$TEST_SANDBOX/dotfiles"
  cat >"$MOCK_HOME/.claude/CLAUDE.md" <<'EOF'
# User Notes

Keep these instructions.
EOF
  cat >"$MOCK_HOME/.codex/config.toml" <<'EOF'
[other_table]
enabled = true
EOF
  cat >"$TEST_SANDBOX/dotfiles/agy.json" <<'EOF'
{"permissions":{"allow":["command(git)"]}}
EOF
  ln -s "$TEST_SANDBOX/dotfiles/agy.json" "$MOCK_HOME/.gemini/antigravity-cli/settings.json"
  cat >"$MOCK_HOME/.config/herdr/config.toml" <<'EOF'
[other]
theme = "dark"
EOF

  PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install >/dev/null

  # Append another H1 after ## pat&mat in CLAUDE.md to verify uninstall only removes ## pat&mat
  printf '\n# Footer\n\nKeep footer.\n' >>"$MOCK_HOME/.claude/CLAUDE.md"

  local out
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" uninstall)
  assert_contains "$out" "removed    $MOCK_HOME/.local/bin/patmat"
  assert_contains "$out" "cleaned    removed card pointer from $MOCK_HOME/.claude/CLAUDE.md"
  assert_contains "$out" "cleaned    removed [mcp_servers.patmat]"
  assert_contains "$out" "cleaned    removed command(patmat) allow rule"
  assert_contains "$out" "cleaned    removed default card rows"
  assert_contains "$out" "removed    $MOCK_HOME/.config/herdr-app/mods/patmat"

  [ ! -e "$MOCK_HOME/.local/bin/patmat" ] || fail "patmat symlink not removed"
  [ ! -e "$MOCK_HOME/.claude/skills/pat-mat" ] || fail "claude skill symlink not removed"
  [ ! -e "$MOCK_HOME/.agents/skills/pat-mat" ] || fail "agents skill symlink not removed"
  [ ! -e "$MOCK_HOME/.config/herdr-app/mods/patmat" ] || fail "cards mod not removed"

  # User content and symlinks must be preserved
  assert_contains "$(cat "$MOCK_HOME/.claude/CLAUDE.md")" "# User Notes"
  assert_contains "$(cat "$MOCK_HOME/.claude/CLAUDE.md")" "# Footer"
  assert_not_contains "$(cat "$MOCK_HOME/.claude/CLAUDE.md")" "## pat&mat"
  assert_contains "$(cat "$MOCK_HOME/.codex/config.toml")" "[other_table]"
  assert_not_contains "$(cat "$MOCK_HOME/.codex/config.toml")" "[mcp_servers.patmat]"
  [ -L "$MOCK_HOME/.gemini/antigravity-cli/settings.json" ] || fail "settings.json symlink lost on uninstall"
  assert_eq '["command(git)"]' "$(jq -c '.permissions.allow' "$MOCK_HOME/.gemini/antigravity-cli/settings.json")"
  assert_contains "$(cat "$MOCK_HOME/.config/herdr/config.toml")" 'theme = "dark"'
  assert_not_contains "$(cat "$MOCK_HOME/.config/herdr/config.toml")" "[ui.sidebar.agents]"

  # Second uninstall is idempotent
  PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" uninstall >/dev/null

  # Custom sidebar and unrelated ~/.local/bin/patmat symlink must be left untouched
  ln -s /usr/bin/true "$MOCK_HOME/.local/bin/patmat"
  cat >>"$MOCK_HOME/.config/herdr/config.toml" <<'EOF'

[ui.sidebar.agents]
rows = [["state_icon", "$short", "$role", "$doing", "custom"]]
EOF
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" uninstall)
  assert_contains "$out" "skipped    $MOCK_HOME/.local/bin/patmat"
  assert_contains "$out" "has a custom [ui.sidebar.agents]"
  [ -L "$MOCK_HOME/.local/bin/patmat" ] || fail "unrelated symlink was deleted"
  assert_contains "$(cat "$MOCK_HOME/.config/herdr/config.toml")" "custom"
}

echo "Running install & doctor tests..."
run_test "install_fresh_idempotent_and_doctor" test_install_fresh_idempotent_and_doctor
run_test "install_pointer_update_preserves_h1_heading" test_install_pointer_update_preserves_h1_heading
run_test "install_agy_settings_order_symlink_and_deny" test_install_agy_settings_order_symlink_and_deny
run_test "doctor_codex_old_mcp_and_missing_pane_id" test_doctor_codex_old_mcp_and_missing_pane_id
run_test "mods_main_js_logic" test_mods_main_js_logic
run_test "version_and_codex_mcp_upgrade" test_version_and_codex_mcp_upgrade
run_test "uninstall_clean_and_preserves_user_edits" test_uninstall_clean_and_preserves_user_edits

printf 'install/doctor tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
