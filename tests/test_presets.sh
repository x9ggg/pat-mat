#!/usr/bin/env bash
# Issue #23 end-to-end Bash shim tests for `patmat presets`, MCP `list_presets`,
# `spawn --preset`, config.toml validation & isolation, and Phase 1 invariants.
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

seed_herdr_peer() {
  install_mock_herdr
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{"result":{"agents":[
  {"pane_id":"w1:p1","name":"alice","agent":"codex","agent_status":"working","cwd":"/tmp","tab_id":"t1","state_change_seq":1,"agent_session":{"value":"sess-alice-1","source":"herdr:agent_session"},"tokens":{"name":"alice","short":"甲"}}
]}}
EOF
}

test_presets_shim_scopes_defaults_and_isolation() {
  make_dummy_bin codex
  make_dummy_bin claude
  make_dummy_bin dsh

  local out
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" "$PATMAT" presets --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$out")"
  assert_eq "true" "$(jq -r '.data.valid' <<<"$out")"
  assert_eq "false" "$(jq -r '.data.config_exists' <<<"$out")"
  assert_eq "$PATMAT_CONFIG_DIR/config.toml" "$(jq -r '.data.config_path' <<<"$out")"
  assert_eq "[]" "$(jq -c '.data.presets[] | select(.name=="main") | .expanded_args' <<<"$out")"
  assert_eq "read_only" "$(jq -r '.data.presets[] | select(.name=="review") | .permission' <<<"$out")"
  assert_eq "default_approval" "$(jq -r '.data.presets[] | select(.name=="implement") | .permission' <<<"$out")"
  assert_eq "true" "$(jq -r '.data.clients[] | select(.kind=="codex") | .verified' <<<"$out")"
  assert_eq "false" "$(jq -r '.data.clients[] | select(.kind=="claude") | .verified' <<<"$out")"
  assert_eq "true" "$(jq -r '.data.clients[] | select(.kind=="dsh") | .allowed' <<<"$out")"
  [ ! -e "$PATMAT_CONFIG_DIR/config.toml" ] || fail "presets must not create absent config.toml"

  # Human text output clearly separates main/sub and shows allowed/installed/verified.
  local txt
  txt=$(PATH="$(mock_path)" HOME="$MOCK_HOME" "$PATMAT" presets --scope all)
  assert_contains "$txt" "Main Agent presets (scope=main):"
  assert_contains "$txt" "Sub-agent presets (scope=sub):"
  assert_contains "$txt" "allowed="
  assert_contains "$txt" "installed="
  assert_contains "$txt" "verified="
}

test_presets_validation_and_spawn_preset_via_shim() {
  seed_herdr_peer
  make_dummy_bin codex

  # 1. Invalid duplicate preset fails with exit 2 and preserves file untouched.
  cat >"$PATMAT_CONFIG_DIR/config.toml" <<'EOF'
[presets.dup]
kind = "codex"

[presets.dup]
kind = "claude"
EOF
  local orig_hash after_hash out rc=0
  orig_hash=$(cksum "$PATMAT_CONFIG_DIR/config.toml")
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" "$PATMAT" presets --validate --json 2>&1) || rc=$?
  assert_eq 2 "$rc" "duplicate preset must fail with exit 2"
  assert_contains "$out" "duplicate_preset"
  after_hash=$(cksum "$PATMAT_CONFIG_DIR/config.toml")
  assert_eq "$orig_hash" "$after_hash" "invalid config.toml must be preserved untouched"

  # 2. Valid config with reserved Phase 2 sections + custom preset -> spawn --preset works!
  cat >"$PATMAT_CONFIG_DIR/config.toml" <<'EOF'
[naming]
default_full_name = "project-cli"

[card]
require_on_collaborate = "warn"

[concurrency]
max_per_parent = 4
max_global = 10

[retention]
answered_ask_days = 30

[presets.review]
model = "gpt-5.4-mini"
reasoning_effort = "high"
role = "PR 评审"
name = "评审员"
EOF
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" "$PATMAT" presets --validate --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$out")"

  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" spawn --preset review --cwd /tmp -- --model o3)
  assert_contains "$out" "Started sub-agent alice-codex (codex, preset review,"
  assert_contains "$(cat "$MOCK_STATE/log")" "agent start alice-codex --kind codex --pane w1:p99 -- -c check_for_update_on_startup=false -s read-only -c model_reasoning_effort=\"high\" --model o3"
  assert_contains "$(cat "$MOCK_STATE/log")" "--token short=评审员 --token role=PR 评审"

  # 3. Conflicting override destroying read-only semantics is rejected with exit 2.
  : >"$MOCK_STATE/log"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" spawn --preset review --cwd /tmp -- --full-auto 2>&1) || rc=$?
  assert_eq 2 "$rc" "read-only conflict override must exit 2"
  assert_contains "$out" "safety baseline"
  assert_not_contains "$(cat "$MOCK_STATE/log")" "agent start"

  # 4. Unsupported shell override with preset fails closed with exit 2 (`unsupported_kind`).
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" spawn bash --preset review --cwd /tmp 2>&1) || rc=$?
  assert_eq 2 "$rc" "spawn bash --preset review must exit 2"
  assert_contains "$out" "unsupported_kind"

  # 5. MCP list_presets + spawn with preset only
  out=$(
    cat <<'EOF' | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_presets","arguments":{"scope":"sub","validate":true}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"spawn","arguments":{"preset":"implement","cwd":"/tmp","full_name":"impl-sub"}}}
EOF
  )
  local r1 r2
  r1=$(printf '%s\n' "$out" | sed -n '1p')
  r2=$(printf '%s\n' "$out" | sed -n '2p')
  assert_eq "false" "$(jq -r '.result.isError' <<<"$r1")"
  assert_eq "true" "$(jq -r '.result.structuredContent.ok' <<<"$r1")"
  assert_eq "false" "$(jq -r '.result.isError' <<<"$r2")"
  assert_eq "implement" "$(jq -r '.result.structuredContent.data.preset' <<<"$r2")"
  assert_eq "impl-sub" "$(jq -r '.result.structuredContent.data.full_name' <<<"$r2")"
}

echo "Running preset CLI, MCP, and config validation tests..."
run_test "presets_shim_scopes_defaults_and_isolation" test_presets_shim_scopes_defaults_and_isolation
run_test "presets_validation_and_spawn_preset_via_shim" test_presets_validation_and_spawn_preset_via_shim

printf 'preset tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
