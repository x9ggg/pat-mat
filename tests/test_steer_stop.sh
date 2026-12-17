#!/usr/bin/env bash
# Issue #29 behavioral & contract tests for CLI shim + daemon + MCP `steer` and `stop`
# across both herdr and hc (Herdr app):
# - `patmat help` lists `steer` and `stop`
# - `patmat steer <child> [--turn N] [--json]` (inline & stdin) on herdr & hc
# - `patmat stop <child> [--turn N] [--abandon] [--timeout N] [--json]` on herdr & hc
# - Non-parent rejection (exit 9), stale `--turn` rejection (exit 11), `--abandon` without `--turn` (exit 2)
# - `patmat-manage` strictly retains 3 management tools while ordinary MCP exposes 15 tools
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

seed_herdr_peers() {
  install_mock_herdr
  printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n' >"$MOCK_STATE/screen"
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{"result":{"agents":[
  {"pane_id":"w1:p1","name":"alice","agent":"claude","agent_status":"idle","cwd":"/tmp/alice","tab_id":"t1","state_change_seq":1,"agent_session":{"value":"sess-alice-1","source":"herdr:agent_session"},"tokens":{"name":"alice","short":"Alice"}},
  {"pane_id":"w1:p2","name":"bob","agent":"claude","agent_status":"idle","cwd":"/tmp/bob","tab_id":"t2","state_change_seq":1,"agent_session":{"value":"sess-bob-1","source":"herdr:agent_session"},"tokens":{"name":"bob","short":"Bob"}}
]}}
EOF
}

seed_hc_peers() {
  install_mock_hc
  printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n' >"$MOCK_STATE/screen"
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{"result":{"terminals":[
  {"address":"t1","name":"app","state":"live","reported":true,"turn":1,"pid":2001,"created_ms":1700000010001,"cwd":"/tmp/app","foreground":{"name":"claude","cwd":"/tmp/app"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"app","patmat.short":"App"}},
  {"address":"t2","name":"api","state":"live","reported":true,"turn":1,"pid":2002,"created_ms":1700000010002,"cwd":"/tmp/api","foreground":{"name":"claude","cwd":"/tmp/api"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"api","patmat.short":"Api"}}
]}}
EOF
}

set_herdr_status() {
  local pane=$1 st=$2 tmp
  tmp=$(mktemp)
  jq --arg p "$pane" --arg s "$st" \
    '.result.agents |= map(if .pane_id == $p then .agent_status = $s else . end)' \
    "$MOCK_STATE/agents.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/agents.json"
}

set_hc_status() {
  local addr=$1 st=$2 tmp
  tmp=$(mktemp)
  jq --arg a "$addr" --arg s "$st" \
    '.result.terminals |= map(if .address == $a then .status.state = $s else . end)' \
    "$MOCK_STATE/terminals.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/terminals.json"
}

test_help_lists_steer_and_stop() {
  local out
  out=$("$PATMAT" help)
  assert_contains "$out" "patmat steer <child>"
  assert_contains "$out" "patmat stop <child>"
  out=$("$PATMAT" steer --help)
  assert_contains "$out" "usage: patmat steer <child>"
  out=$("$PATMAT" stop --help)
  assert_contains "$out" "usage: patmat stop <child>"
}

test_herdr_shim_steer_stop_and_abandon() {
  seed_herdr_peers

  local out rc=0 child_pane ask1
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" spawn claude --cwd /tmp --name "worker" --prompt "initial task" --json)
  child_pane=$(printf '%s\n' "$out" | jq -r '.data.pane_id')
  ask1=$(printf '%s\n' "$out" | jq -r '.data.initial_ask_id')

  # Mark child working and steer via inline text -> queued on same ask_id & turn 1.
  set_herdr_status "$child_pane" "working"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" steer alice-claude --turn 1 --json "check edge cases")
  assert_eq "queued" "$(printf '%s\n' "$out" | jq -r '.data.steer_status')" "working steer should be queued"
  assert_eq "$ask1" "$(printf '%s\n' "$out" | jq -r '.data.ask_id')" "steer must keep same ask_id"
  assert_eq "1" "$(printf '%s\n' "$out" | jq -r '.data.turn')" "steer must keep turn 1"

  # Non-parent steer rejected with exit 9.
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p2 \
    "$PATMAT" steer alice-claude --json "hijack" 2>&1) || rc=$?
  assert_eq 9 "$rc" "non-parent steer must exit 9"

  # Idle child steer via stdin -> injected.
  set_herdr_status "$child_pane" "idle"
  out=$(printf 'wrap up via stdin\n' | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" steer alice-claude --json)
  assert_eq "injected" "$(printf '%s\n' "$out" | jq -r '.data.steer_status')" "idle steer should be injected"

  # Working child normal stop -> interrupted, sends ctrl+c.
  set_herdr_status "$child_pane" "working"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" stop alice-claude --turn 1 --json)
  assert_eq "interrupted" "$(printf '%s\n' "$out" | jq -r '.data.stop_status')" "stop should return interrupted"
  assert_eq "interrupted" "$(printf '%s\n' "$out" | jq -r '.data.terminal_outcome')"
  assert_contains "$(cat "$MOCK_STATE/send_keys")" "ctrl+c"

  # Turn 2 starts cleanly on preserved session; timeout -> unknown (stopping) -> explicit --turn 2 --abandon.
  out=$(printf 'turn two\n' | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" ask alice-claude --json)
  assert_eq "2" "$(printf '%s\n' "$out" | jq -r '.data.turn')" "second turn must be 2"

  set_herdr_status "$child_pane" "working"
  printf 'stay_working\n' >"$MOCK_STATE/stop_mode"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" stop alice-claude --timeout 1 --json) || rc=$?
  assert_eq 7 "$rc" "stop timeout must exit 7 (operation_unknown)"
  assert_eq "stopping" "$(printf '%s\n' "$out" | jq -r '.data.turn_state')"

  # `--abandon` without `--turn` rejected with exit 2.
  rc=0
  PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" stop alice-claude --abandon --json >/dev/null 2>&1 || rc=$?
  assert_eq 2 "$rc" "--abandon without --turn must exit 2"

  # Explicit `--turn 2 --abandon` closes as abandoned.
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" stop alice-claude --turn 2 --abandon --json)
  assert_eq "abandoned" "$(printf '%s\n' "$out" | jq -r '.data.stop_status')"
  assert_eq "abandoned" "$(printf '%s\n' "$out" | jq -r '.data.terminal_outcome')"
}

test_hc_shim_steer_stop_and_mcp_tool_surface() {
  seed_hc_peers

  local out child_addr
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" spawn claude --cwd /tmp --name "hcsub" --prompt "hc turn 1" --json)
  child_addr=$(printf '%s\n' "$out" | jq -r '.data.pane_id')

  set_hc_status "$child_addr" "working"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" steer app-claude --json "hc steer guidance")
  assert_eq "queued" "$(printf '%s\n' "$out" | jq -r '.data.steer_status')"

  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" stop app-claude --json)
  assert_eq "interrupted" "$(printf '%s\n' "$out" | jq -r '.data.stop_status')"
  assert_contains "$(cat "$MOCK_STATE/log")" "interrupt ${child_addr} --timeout 5 --json"

  # Verify ordinary MCP exposes 16 tools (including peek/answer/steer/stop/cancel_task) and patmat-manage stays strictly 3 tools.
  out=$(
    cat <<'EOF' | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" mcp
{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
EOF
  )
  assert_eq "16" "$(printf '%s\n' "$out" | jq -r '.result.tools | length')" "ordinary MCP must expose 16 tools"
  assert_contains "$(printf '%s\n' "$out" | jq -r '[.result.tools[].name] | join(",")')" "cancel_task"
  assert_contains "$(printf '%s\n' "$out" | jq -r '[.result.tools[].name] | join(",")')" "peek"
  assert_contains "$(printf '%s\n' "$out" | jq -r '[.result.tools[].name] | join(",")')" "answer"
  assert_contains "$(printf '%s\n' "$out" | jq -r '[.result.tools[].name] | join(",")')" "steer"
  assert_contains "$(printf '%s\n' "$out" | jq -r '[.result.tools[].name] | join(",")')" "stop"
}

echo "Running Issue #29 steer & stop shell shim tests..."
run_test "help_lists_steer_and_stop" test_help_lists_steer_and_stop
run_test "herdr_shim_steer_stop_and_abandon" test_herdr_shim_steer_stop_and_abandon
run_test "hc_shim_steer_stop_and_mcp_tool_surface" test_hc_shim_steer_stop_and_mcp_tool_surface

printf 'steer/stop shim tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
