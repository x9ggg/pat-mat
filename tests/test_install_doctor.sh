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
{"result":{"agents":[{"pane_id":"w1:p1","name":"dev","agent":"claude","agent_status":"working","cwd":"/tmp","agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-dev-1"},"tokens":{"name":"dev"}}]}}
EOF
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{"result":{"terminals":[{"address":"t1","name":"t1","state":"live","reported":true,"turn":1,"pid":4201,"created_ms":1700000000001,"cwd":"/tmp","foreground":{"name":"claude","pid":4201},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"dev"}}]}}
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

When working inside herdr or the Herdr app (environment variable HERDR_ENV=1, or HC_TERMINAL_ID set), on receiving a task first run `patmat card --name "<a name that lets the user recognize this session at a glance, at most 12 columns wide: about 6 CJK characters or 12 Latin letters>" --role "<what you own>" --doing "<what you are doing>"` to post your card, and update --doing when you switch tasks. Write the name, role, and doing in the user's language, putting the key point first: the sidebar shows only the first ~20 columns of role and doing. To collaborate with other agents, or when you receive a message starting with [pat&mat (the Herdr app wraps it in an <hc> tag), use the pat-mat skill; if that skill is not available, run `patmat help`.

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
  assert_not_contains "$content" "at most 12 columns wide"
  assert_contains "$content" "Inside herdr or the Herdr app"
}

test_install_preserves_custom_pointer_without_manifest() {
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
  local orig_content
  orig_content=$(cat "$MOCK_HOME/.claude/CLAUDE.md")

  local out rc=0
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install) || rc=$?
  assert_eq 0 "$rc" "install with custom pointer without manifest must exit 0"
  assert_contains "$out" "skipped    $MOCK_HOME/.claude/CLAUDE.md"
  assert_not_contains "$out" "updated    card pointer -> $MOCK_HOME/.claude/CLAUDE.md"
  assert_not_contains "$out" "since install"

  assert_eq "$orig_content" "$(cat "$MOCK_HOME/.claude/CLAUDE.md")" "custom ## pat&mat pointer without manifest must be preserved untouched"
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

  local out repo_ver
  repo_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  out=$("$PATMAT" --version)
  assert_contains "$out" "patmat $repo_ver"
  out=$("$PATMAT" version)
  assert_contains "$out" "patmat $repo_ver"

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
  assert_contains "$out" "ok  patmat $repo_ver"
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

  # Custom/untracked sidebar and unrelated ~/.local/bin/patmat symlink added after uninstall must be left untouched
  ln -s /usr/bin/true "$MOCK_HOME/.local/bin/patmat"
  cat >>"$MOCK_HOME/.config/herdr/config.toml" <<'EOF'

[ui.sidebar.agents]
rows = [["state_icon", "$short", "$role", "$doing", "custom"]]
EOF
  out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" uninstall)
  assert_contains "$out" "skipped    $MOCK_HOME/.local/bin/patmat"
  assert_contains "$out" "skipped    $MOCK_HOME/.config/herdr/config.toml"
  assert_contains "$out" "not tracked in install-manifest.json"
  [ -L "$MOCK_HOME/.local/bin/patmat" ] || fail "unrelated symlink was deleted"
  assert_contains "$(cat "$MOCK_HOME/.config/herdr/config.toml")" "custom"
}

test_doctor_layered_plain_terminal_passive_and_zero_paid_calls() {
  setup_install_env
  # Replace dummy CLIs with guards that fail if invoked with anything other than --version (zero paid-model calls).
  local cli
  for cli in claude codex grok agy dsh; do
    cat >"$MOCK_BIN/$cli" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "--version" ]; then
  printf '%s 1.0.0-mock\n' "$cli"
  exit 0
fi
printf 'PAID_CALL %s %s\n' "$cli" "\$*" >>"\$MOCK_STATE/paid_calls.log"
exit 99
EOF
    chmod +x "$MOCK_BIN/$cli"
  done

  PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install >/dev/null
  : >"$MOCK_STATE/log"

  # 1. Plain terminal + `--no-start --json`: MUST NOT start daemon or call host services; identity is `not_applicable`; exit 0!
  local out_passive
  out_passive=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    "$PATMAT" doctor --no-start --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$out_passive")" "passive doctor in plain terminal should succeed (warnings only)"
  assert_eq "false" "$(jq -r '.data.may_start_daemon' <<<"$out_passive")"
  assert_eq "false" "$(jq -r '.data.may_start_host' <<<"$out_passive")"
  [ ! -S "$PATMAT_SOCKET" ] || fail "doctor --no-start must not start the daemon"
  assert_eq "warn" "$(jq -r '.data.checks[] | select(.layer=="daemon" and .component=="daemon") | .status' <<<"$out_passive")"
  assert_eq "daemon_stopped" "$(jq -r '.data.checks[] | select(.layer=="daemon" and .component=="daemon") | .code' <<<"$out_passive")"
  assert_eq "unknown" "$(jq -r '.data.checks[] | select(.layer=="host" and .component=="herdr") | .status' <<<"$out_passive")"
  assert_eq "would_start_service" "$(jq -r '.data.checks[] | select(.layer=="host" and .component=="herdr") | .reason' <<<"$out_passive")"
  assert_eq "not_applicable" "$(jq -r '.data.checks[] | select(.layer=="identity") | .status' <<<"$out_passive")"
  assert_eq "unknown" "$(jq -r '.data.checks[] | select(.layer=="login" and .component=="codex") | .login_status' <<<"$out_passive")"
  assert_eq "unverified" "$(jq -r '.data.checks[] | select(.layer=="version" and .component=="herdr") | .compatibility' <<<"$out_passive")"
  assert_eq "unsupported" "$(jq -r '.data.checks[] | select(.layer=="version" and .component=="dsh") | .compatibility' <<<"$out_passive")"
  [ ! -f "$MOCK_STATE/paid_calls.log" ] || fail "doctor --no-start must never invoke paid models"

  # 2. Active `doctor --json` in plain terminal: starts daemon, checks hosts, keeps identity `not_applicable`, exit 0!
  local out_active
  out_active=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    "$PATMAT" doctor --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$out_active")"
  assert_eq "true" "$(jq -r '.data.may_start_daemon' <<<"$out_active")"
  assert_eq "pass" "$(jq -r '.data.checks[] | select(.layer=="daemon" and .component=="daemon") | .status' <<<"$out_active")"
  assert_eq "pass" "$(jq -r '.data.checks[] | select(.layer=="host" and .component=="herdr") | .status' <<<"$out_active")"
  assert_eq "pass" "$(jq -r '.data.checks[] | select(.layer=="host" and .component=="hc") | .status' <<<"$out_active")"
  assert_eq "not_applicable" "$(jq -r '.data.checks[] | select(.layer=="identity") | .status' <<<"$out_active")"
  [ ! -f "$MOCK_STATE/paid_calls.log" ] || fail "active doctor must never invoke paid models"

  # 3. Missing Rust binary -> shim supplies install-layer exit 4 (`binary_missing`) in both text & --json modes
  local rc=0 out_missing
  out_missing=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_BIN="/nonexistent/patmat-rs" "$PATMAT" doctor --json 2>/dev/null) || rc=$?
  assert_eq 4 "$rc" "missing binary on doctor --json must exit 4"
  assert_eq "binary_missing" "$(jq -r '.error.code' <<<"$out_missing")"
  assert_eq "install" "$(jq -r '.error.stage' <<<"$out_missing")"

  # 4. Missing Skill & duplicate patmat on PATH -> detected distinctly in install layer
  rm -f "$MOCK_HOME/.claude/skills/pat-mat"
  local dup_dir="$TEST_SANDBOX/dup-bin"
  mkdir -p "$dup_dir"
  cat >"$dup_dir/patmat" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "$dup_dir/patmat"
  rc=0
  local out_dup
  out_dup=$(PATH="$(mock_path):$MOCK_HOME/.local/bin:$dup_dir" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    "$PATMAT" doctor --no-start --json) || rc=$?
  assert_eq 1 "$rc" "missing claude skill must fail doctor"
  assert_eq "skill_missing" "$(jq -r '.data.checks[] | select(.layer=="install" and .component=="skill_claude") | .code' <<<"$out_dup")"
  assert_eq "duplicate_install" "$(jq -r '.data.checks[] | select(.layer=="install" and .component=="path") | .code' <<<"$out_dup")"
}

test_doctor_cli_and_mcp_diagnostic_parity() {
  setup_install_env
  PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" "$PATMAT" install >/dev/null

  # 1. Outside a host: MCP tools/list exposes 0 tools (doctor hidden); direct tools/call doctor returns Q20 not_in_host
  local mcp_out
  mcp_out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"doctor","arguments":{}}}' \
    | PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID="" "$PATMAT" mcp)
  assert_eq "true" "$(jq -r '.result.isError' <<<"$mcp_out")"
  assert_eq "not_in_host" "$(jq -r '.result.structuredContent.error.code' <<<"$mcp_out")"
  assert_eq "identity" "$(jq -r '.result.structuredContent.error.stage' <<<"$mcp_out")"
  assert_eq "3" "$(jq -r '.result.structuredContent.error.exit_code' <<<"$mcp_out")"

  # 2. Inside herdr: passing doctor via CLI and MCP match on ok/layers/identity
  local cli_ok mcp_ok
  cli_ok=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" doctor --json)
  mcp_ok=$(printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"doctor","arguments":{"no_start":false}}}' \
    | PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp)
  assert_eq "true" "$(jq -r '.ok' <<<"$cli_ok")"
  assert_eq "false" "$(jq -r '.result.isError' <<<"$mcp_ok")"
  assert_eq "true" "$(jq -r '.result.structuredContent.ok' <<<"$mcp_ok")"
  assert_eq "w1:p1" "$(jq -r '.data.checks[] | select(.layer=="identity") | .target' <<<"$cli_ok")"
  assert_eq "w1:p1" "$(jq -r '.result.structuredContent.data.checks[] | select(.layer=="identity") | .target' <<<"$mcp_ok")"

  # 3. Inside hc: identity layer checks terminal t1
  local hc_ok
  hc_ok=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" doctor --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$hc_ok")"
  assert_eq "pass" "$(jq -r '.data.checks[] | select(.layer=="identity" and .component=="hc") | .status' <<<"$hc_ok")"
  assert_eq "t1" "$(jq -r '.data.checks[] | select(.layer=="identity" and .component=="hc") | .target' <<<"$hc_ok")"

  # 4. Break cards mod -> CLI and MCP report identical stage, target, code, exit_code, next_step!
  printf '{}\n' >"$MOCK_HOME/.config/herdr-app/mods/patmat/mod.json"
  local cli_fail mcp_fail rc=0
  cli_fail=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" doctor --json) || rc=$?
  assert_eq 1 "$rc" "broken cards mod must exit 1"
  mcp_fail=$(printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"doctor","arguments":{}}}' \
    | PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
      HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp)
  assert_eq "true" "$(jq -r '.result.isError' <<<"$mcp_fail")"
  assert_eq "$(jq -c '.error' <<<"$cli_fail")" "$(jq -c '.result.structuredContent.error' <<<"$mcp_fail")" "CLI and MCP doctor error objects must match"
  assert_eq "install" "$(jq -r '.error.stage' <<<"$cli_fail")"
  assert_eq "cards_mod" "$(jq -r '.error.target' <<<"$cli_fail")"
  assert_contains "$(jq -r '.error.next_step' <<<"$cli_fail")" "patmat install"

  # 5. Unsafe daemon runtime dir permissions -> daemon layer fails with auth_denied & chmod next_step
  local bad_sock_dir
  bad_sock_dir=$(mktemp -d "$(short_tmp_base)/pmdocbad-XXXXXX")
  chmod 755 "$bad_sock_dir"
  rc=0
  local bad_out
  bad_out=$(PATH="$(mock_path):$MOCK_HOME/.local/bin" HOME="$MOCK_HOME" MOCK_STATE="$MOCK_STATE" \
    PATMAT_SOCKET="$bad_sock_dir/d.sock" "$PATMAT" doctor --no-start --json) || rc=$?
  assert_eq 1 "$rc" "unsafe socket dir must fail doctor"
  assert_eq "auth_denied" "$(jq -r '.data.checks[] | select(.layer=="daemon" and .component=="socket") | .code' <<<"$bad_out")"
  assert_contains "$(jq -r '.data.checks[] | select(.layer=="daemon" and .component=="socket") | .next_step' <<<"$bad_out")" "chmod 0700"
  rm -rf "$bad_sock_dir"
}

echo "Running install & doctor tests..."
run_test "install_fresh_idempotent_and_doctor" test_install_fresh_idempotent_and_doctor
run_test "install_pointer_update_preserves_h1_heading" test_install_pointer_update_preserves_h1_heading
run_test "install_preserves_custom_pointer_without_manifest" test_install_preserves_custom_pointer_without_manifest
run_test "install_agy_settings_order_symlink_and_deny" test_install_agy_settings_order_symlink_and_deny
run_test "doctor_codex_old_mcp_and_missing_pane_id" test_doctor_codex_old_mcp_and_missing_pane_id
run_test "mods_main_js_logic" test_mods_main_js_logic
run_test "version_and_codex_mcp_upgrade" test_version_and_codex_mcp_upgrade
run_test "uninstall_clean_and_preserves_user_edits" test_uninstall_clean_and_preserves_user_edits
run_test "doctor_layered_plain_terminal_passive_and_zero_paid_calls" test_doctor_layered_plain_terminal_passive_and_zero_paid_calls
run_test "doctor_cli_and_mcp_diagnostic_parity" test_doctor_cli_and_mcp_diagnostic_parity

printf 'install/doctor tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
