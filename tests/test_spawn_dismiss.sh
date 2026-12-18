#!/usr/bin/env bash
# Issue #10 behavioral & contract tests for daemon-backed `spawn` and `dismiss` (rulings Q3, Q4,
# Q11, Q12, Q13, Q20, Q24, Q25):
# - Both herdr and hc (Herdr app), both CLI and MCP
# - Daemon-starter env isolation (parent != daemon starter)
# - Non-parent ordinary `dismiss` & `dismiss --force` rejection
# - Forged/label-only parent rejection (Q24) & replaced-incarnation rejection (Q11)
# - Working child default protection vs parent `--force`
# - Peer non-interference (herdr multi-pane tab closes pane only; hc closes child only)
# - hc native parent mismatch + readiness states + Codex --no-daemon + dsh disabled (Q25)
# - Daemon unreachable / missing binary zero-fallback (CLI & MCP)
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

seed_two_herdr_peers() {
  install_mock_herdr
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{"result":{"agents":[
  {"pane_id":"w1:p1","name":"alice","agent":"codex","agent_status":"working","cwd":"/tmp/alice","tab_id":"t1","state_change_seq":1,"agent_session":{"value":"sess-alice-1","source":"herdr:agent_session"},"tokens":{"name":"alice","short":"甲","sid":"thread-A"}},
  {"pane_id":"w1:p2","name":"bob","agent":"codex","agent_status":"working","cwd":"/tmp/bob","tab_id":"t2","state_change_seq":2,"agent_session":{"value":"sess-bob-1","source":"herdr:agent_session"},"tokens":{"name":"bob","short":"乙","sid":"thread-B"}},
  {"pane_id":"w1:p3","name":"forged-child","agent":"claude","agent_status":"idle","cwd":"/tmp/forged","tab_id":"t3","state_change_seq":1,"agent_session":{"value":"sess-forged-1","source":"herdr:agent_session"},"tokens":{"name":"forged-child","parent":"w1:p1"}}
]}}
EOF
}

seed_two_hc_peers() {
  install_mock_hc
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{"result":{"terminals":[
  {"address":"t1","name":"app","state":"live","reported":true,"turn":1,"pid":2001,"created_ms":1700000010001,"cwd":"/tmp/app","foreground":{"name":"claude","cwd":"/tmp/app"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"app","patmat.short":"主控"}},
  {"address":"t2","name":"api","state":"live","reported":true,"turn":2,"pid":2002,"created_ms":1700000010002,"cwd":"/tmp/api","foreground":{"name":"codex","cwd":"/tmp/api"},"status":{"app":"codex","state":"working"},"labels":{"patmat.name":"api","patmat.short":"后端"}},
  {"address":"t3","name":"forged-hc","state":"live","reported":true,"turn":1,"pid":2003,"created_ms":1700000010003,"parent":"t1","cwd":"/tmp/f","foreground":{"name":"claude","cwd":"/tmp/f"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"forged-hc"}}
]}}
EOF
}

test_herdr_daemon_starter_isolation_relative_cwd_and_ownership() {
  seed_two_herdr_peers

  local workdir="$TEST_SANDBOX/work"
  mkdir -p "$workdir/subproj"

  # 1. Alice (w1:p1) starts the resident daemon.
  local out rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" who)
  assert_contains "$out" 'alice "甲" (me)'

  # 2. Bob (w1:p2) spawns a child with relative --cwd, custom --name, --role, and -- CLI args.
  out=$(cd "$workdir" && PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p2 \
    "$PATMAT" spawn claude-code --cwd ./subproj --name "子助手" --role "写测试" -- --flag val)
  assert_contains "$out" "Started sub-agent bob-claude (claude,"
  assert_contains "$(cat "$MOCK_STATE/log")" "tab create --workspace ws1 --cwd $(cd "$workdir/subproj" && pwd -P)"
  assert_contains "$(cat "$MOCK_STATE/log")" "agent start bob-claude --kind claude --pane w1:p99 -- --flag val"
  assert_contains "$(cat "$MOCK_STATE/log")" "pane report-metadata w1:p99 --source patmat --token name=bob-claude --token parent=w1:p2 --token short=子助手 --token role=写测试"

  # 3. Daemon starter Alice (w1:p1) MUST NOT be able to dismiss Bob's child, even with --force!
  : >"$MOCK_STATE/log"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" dismiss bob-claude 2>&1) || rc=$?
  assert_eq 9 "$rc" "non-parent dismiss must fail with exit 9 (not_parent)"
  assert_contains "$out" "not_parent"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" dismiss --force bob-claude 2>&1) || rc=$?
  assert_eq 9 "$rc" "non-parent dismiss --force must STILL fail with exit 9 (not_parent)"
  assert_contains "$out" "not_parent"
  assert_not_contains "$(cat "$MOCK_STATE/log")" "close" "rejected non-parent dismiss must execute zero close calls"

  # 4. Real parent Bob (w1:p2) CAN dismiss bob-claude; peers alice & bob remain intact.
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p2 "$PATMAT" dismiss bob-claude)
  assert_contains "$out" "Closed sub-agent bob-claude (tab tab-new)"
  assert_eq 1 "$(jq '[.result.agents[] | select(.pane_id == "w1:p1")] | length' "$MOCK_STATE/agents.json")" "peer alice untouched"
  assert_eq 1 "$(jq '[.result.agents[] | select(.pane_id == "w1:p2")] | length' "$MOCK_STATE/agents.json")" "parent bob untouched"
  assert_eq 0 "$(jq '[.result.agents[] | select(.pane_id == "w1:p99")] | length' "$MOCK_STATE/agents.json")" "child removed"
}

test_hc_daemon_starter_isolation_and_ownership() {
  seed_two_hc_peers

  local out rc=0
  # 1. t1 (app) starts the resident daemon.
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" who)
  assert_contains "$out" 'app "主控" (me)'

  # 2. t2 (api) spawns codex with HC_SCOPE=scope-api; daemon must inject t2 (NEVER t1!).
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t2 HC_SCOPE=scope-api \
    "$PATMAT" spawn codex --cwd /tmp --name "代码审查" --role "review" -- --model o3)
  assert_contains "$out" "Started sub-agent api-codex (codex,"
  assert_contains "$(cat "$MOCK_STATE/run_env_log")" "parent=t2 scope=scope-api"
  assert_contains "$(cat "$MOCK_STATE/log")" "-- codex --no-daemon -c check_for_update_on_startup=false --model o3"
  assert_eq "t2" "$(jq -r '.result.terminals[] | select(.address=="t99") | .parent' "$MOCK_STATE/terminals.json")" "native parent must be t2"

  # 3. Daemon starter t1 (app) CANNOT dismiss t2's child, even with --force!
  : >"$MOCK_STATE/log"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" dismiss --force api-codex 2>&1) || rc=$?
  assert_eq 9 "$rc" "non-parent hc dismiss --force must fail with exit 9 (not_parent)"
  assert_contains "$out" "not_parent"
  assert_not_contains "$(cat "$MOCK_STATE/log")" "kill" "rejected non-parent hc dismiss must not call hc kill"
  assert_not_contains "$(cat "$MOCK_STATE/log")" "rm " "rejected non-parent hc dismiss must not call hc rm"

  # 4. Real parent t2 (api) CAN dismiss api-codex; peers t1 & t2 stay live.
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t2 "$PATMAT" dismiss api-codex)
  assert_contains "$out" "Closed sub-agent api-codex (terminal t99)"
  assert_eq 1 "$(jq '[.result.terminals[] | select(.address == "t1" and .state == "live")] | length' "$MOCK_STATE/terminals.json")" "peer t1 untouched"
  assert_eq 1 "$(jq '[.result.terminals[] | select(.address == "t2" and .state == "live")] | length' "$MOCK_STATE/terminals.json")" "parent t2 untouched"
  assert_eq 0 "$(jq '[.result.terminals[] | select(.address == "t99")] | length' "$MOCK_STATE/terminals.json")" "child t99 removed"
}

test_forged_label_parent_and_changed_incarnation_rejected_herdr() {
  seed_two_herdr_peers
  local out rc=0 tmp
  # Forged/label-only parent (`tokens.parent == w1:p1` with no daemon creation record) -> rejected even with --force!
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" dismiss --force forged-child 2>&1) || rc=$?
  assert_eq 9 "$rc" "herdr forged parent label must be rejected (exit 9, Q24)"
  assert_contains "$out" "not_parent"

  # Spawn a legitimate child, then mutate its `agent_session` (simulating restart/replacement on same pane)
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" spawn claude --cwd /tmp --full-name child-inc)
  assert_contains "$out" "Started sub-agent child-inc"
  tmp=$(mktemp)
  jq '.result.agents |= map(if .pane_id == "w1:p99" then .agent_session.value = "sess-replaced-999" else . end)' "$MOCK_STATE/agents.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/agents.json"

  : >"$MOCK_STATE/log"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" dismiss --force child-inc 2>&1) || rc=$?
  assert_eq 9 "$rc" "changed child incarnation on herdr must be rejected (stale_instance, exit 9)"
  assert_contains "$out" "stale_instance"
  assert_not_contains "$(cat "$MOCK_STATE/log")" "close" "must not close replaced incarnation"
}

test_forged_label_parent_and_changed_incarnation_rejected_hc() {
  seed_two_hc_peers
  local out rc=0 tmp
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" dismiss --force forged-hc 2>&1) || rc=$?
  assert_eq 9 "$rc" "hc pre-existing parent field without daemon record must be rejected (exit 9, Q24)"
  assert_contains "$out" "not_parent"

  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" spawn claude --cwd /tmp --full-name hc-child-inc)
  assert_contains "$out" "Started sub-agent hc-child-inc"
  tmp=$(mktemp)
  jq '.result.terminals |= map(if .address == "t99" then .created_ms = 1999999999999 else . end)' "$MOCK_STATE/terminals.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/terminals.json"

  : >"$MOCK_STATE/log"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" dismiss --force hc-child-inc 2>&1) || rc=$?
  assert_eq 9 "$rc" "changed child incarnation on hc must be rejected (stale_instance, exit 9)"
  assert_contains "$out" "stale_instance"
  assert_not_contains "$(cat "$MOCK_STATE/log")" "kill" "must not kill replaced hc incarnation"
}

test_working_child_protection_and_shared_tab_peer_safety_herdr() {
  seed_two_herdr_peers
  local out rc=0 tmp
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" spawn claude --cwd /tmp --full-name worker-h)
  assert_contains "$out" "Started sub-agent worker-h"

  # Mark child as working
  tmp=$(mktemp)
  jq '.result.agents |= map(if .pane_id == "w1:p99" then .agent_status = "working" else . end)' "$MOCK_STATE/agents.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/agents.json"

  # Default dismiss MUST refuse working child (exit 11 `child_working`)
  : >"$MOCK_STATE/log"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" dismiss worker-h 2>&1) || rc=$?
  assert_eq 11 "$rc" "working child must be protected by default (exit 11 child_working)"
  assert_contains "$out" "child_working"
  assert_not_contains "$(cat "$MOCK_STATE/log")" "close"

  # Non-parent even with --force MUST still fail with exit 9
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p2 "$PATMAT" dismiss --force worker-h 2>&1) || rc=$?
  assert_eq 9 "$rc" "non-parent --force on working child must still fail with not_parent (exit 9)"
  assert_contains "$out" "not_parent"

  # Simulate another peer pane inside tab-new (`tab_pane_count = 2`): parent --force MUST close
  # ONLY the child pane (`pane close w1:p99`), NOT the tab (`tab close`)!
  printf '2\n' >"$MOCK_STATE/tab_pane_count"
  : >"$MOCK_STATE/log"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" dismiss --force worker-h)
  assert_contains "$out" "Closed sub-agent worker-h (pane w1:p99)"
  assert_contains "$(cat "$MOCK_STATE/log")" "pane close w1:p99"
  assert_not_contains "$(cat "$MOCK_STATE/log")" "tab close" "must NOT close tab when pane_count > 1"
}

test_working_child_protection_hc() {
  seed_two_hc_peers
  local out rc=0
  printf 'working\n' >"$MOCK_STATE/spawn_state"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" spawn claude --cwd /tmp --full-name worker-hc)
  assert_contains "$out" "Started sub-agent worker-hc"

  : >"$MOCK_STATE/log"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" dismiss worker-hc 2>&1) || rc=$?
  assert_eq 11 "$rc" "working hc child must be protected by default (exit 11)"
  assert_contains "$out" "child_working"
  assert_not_contains "$(cat "$MOCK_STATE/log")" "kill"

  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" dismiss --force worker-hc)
  assert_contains "$out" "Closed sub-agent worker-hc (terminal t99)"
}

test_hc_native_parent_mismatch_and_readiness_states() {
  seed_two_hc_peers
  local out rc=0

  # 1. Native parent mismatch: t2 spawns, host erroneously reports parent=t1 -> capability_unverified (exit 12) + cleanup!
  printf 't1\n' >"$MOCK_STATE/force_wrong_parent"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t2 "$PATMAT" spawn claude --cwd /tmp --full-name misparent 2>&1) || rc=$?
  assert_eq 12 "$rc" "native parent mismatch must fail with capability_unverified (exit 12)"
  assert_contains "$out" "capability_unverified"
  assert_eq 0 "$(jq '[.result.terminals[] | select(.name == "misparent")] | length' "$MOCK_STATE/terminals.json")" "misparented terminal must be cleaned up"
  rm -f "$MOCK_STATE/force_wrong_parent"

  # 2. Blocked readiness
  printf 'blocked\n' >"$MOCK_STATE/spawn_state"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" spawn claude --cwd /tmp --full-name blk-child)
  assert_contains "$out" "stopped at a confirmation prompt"

  # 3. Silent / unreported readiness
  printf 'silent\n' >"$MOCK_STATE/spawn_state"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" spawn kimi --cwd /tmp --full-name silent-child)
  assert_contains "$out" "It reports no status, so check with hc read"

  # 4. Exited right after starting -> target_gone (exit 6), strictly zero screen persistence (#26)
  local canary="PM_CANARY_HC_EXIT_SECRET_904"
  printf 'gone\n' >"$MOCK_STATE/spawn_state"
  printf 'fatal: missing auth %s\n' "$canary" >"$MOCK_STATE/screen"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" spawn claude --cwd /tmp --full-name gone-child 2>&1) || rc=$?
  assert_eq 6 "$rc" "child exited immediately must return target_gone (exit 6)"
  assert_contains "$out" "exited right after starting"
  assert_not_contains "$out" "$canary" "screen excerpt must never leak into error output"
  if grep -r -a -F -q "$canary" "$MOCK_HOME/.local/state/patmat" 2>/dev/null; then
    fail "screen canary leaked to persisted patmat state/sqlite/logs"
  fi
}

MCP_LAST_RESP=""

# Bash 3.2-compatible interactive MCP helper: write one JSON-RPC request to FD 3 and wait for
# the response with matching `.id` on FD 4 (with an explicit timeout so regressions cannot hang).
mcp_call_wait_id() {
  local expected_id=$1
  local request=$2
  local line="" got_id=""
  MCP_LAST_RESP=""
  printf '%s\n' "$request" >&3
  while IFS= read -t 20 -r line <&4; do
    [ -n "$line" ] || continue
    got_id=$(jq -r '.id // empty' <<<"$line" 2>/dev/null || true)
    if [ "$got_id" = "$expected_id" ]; then
      MCP_LAST_RESP=$line
      return 0
    fi
  done
  return 1
}

mcp_close_session() {
  local pid=$1
  local force_kill=${2:-0}
  local rc=0
  exec 3>&- 2>/dev/null || true
  if [ "$force_kill" -eq 1 ]; then
    exec 4<&- 2>/dev/null || true
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    return 0
  fi
  wait "$pid" || rc=$?
  exec 4<&- 2>/dev/null || true
  return "$rc"
}

test_mcp_spawn_dismiss_structured_content_and_codex_thread_switch() {
  seed_two_herdr_peers
  local in_fifo="$TEST_SANDBOX/mcp_in.fifo"
  local out_fifo="$TEST_SANDBOX/mcp_out.fifo"
  mkfifo "$in_fifo" "$out_fifo"

  # Single MCP process starts with inherited HERDR_PANE_ID=w1:p1 (alice).
  # Because all valid MCP `spawn` calls run asynchronously (SPEC-W7), wait explicitly for each
  # response by JSON-RPC id before sending dependent calls:
  # id 1: thread-B (bob, w1:p2) spawns a child
  # id 2: thread-A (alice, w1:p1) attempts dismiss --force -> MUST FAIL with not_parent (exit_code 9)
  # id 3: thread-B (bob, w1:p2) dismisses its own child -> MUST SUCCEED
  # id 4: spawn bash -> unsupported_kind (exit_code 2)
  PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" mcp <"$in_fifo" >"$out_fifo" &
  local mcp_pid=$!
  exec 3>"$in_fifo"
  exec 4<"$out_fifo"

  local r1 r2 r3 r4 mcp_rc=0
  if ! mcp_call_wait_id 1 '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"spawn","arguments":{"kind":"claude","cwd":"/tmp","full_name":"mcp-child","name":"MCP子"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-B"}}}}'; then
    mcp_close_session "$mcp_pid" 1
    fail "timed out waiting for MCP spawn response (id=1)"
    return 1
  fi
  r1=$MCP_LAST_RESP
  assert_eq "false" "$(jq -r '.result.isError' <<<"$r1")" "thread-B spawn must succeed"
  assert_eq "true" "$(jq -r '.result.structuredContent.ok' <<<"$r1")"
  assert_eq "mcp-child" "$(jq -r '.result.structuredContent.data.full_name' <<<"$r1")"
  assert_contains "$(cat "$MOCK_STATE/log")" "parent=w1:p2"

  if ! mcp_call_wait_id 2 '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dismiss","arguments":{"full_name":"mcp-child","force":true},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-A"}}}}'; then
    mcp_close_session "$mcp_pid" 1
    fail "timed out waiting for MCP non-parent dismiss response (id=2)"
    return 1
  fi
  r2=$MCP_LAST_RESP
  assert_eq "true" "$(jq -r '.result.isError' <<<"$r2")" "thread-A non-parent dismiss --force must fail"
  assert_eq "not_parent" "$(jq -r '.result.structuredContent.error.code' <<<"$r2")"
  assert_eq "9" "$(jq -r '.result.structuredContent.error.exit_code' <<<"$r2")"

  if ! mcp_call_wait_id 3 '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dismiss","arguments":{"full_name":"mcp-child"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-B"}}}}'; then
    mcp_close_session "$mcp_pid" 1
    fail "timed out waiting for MCP parent dismiss response (id=3)"
    return 1
  fi
  r3=$MCP_LAST_RESP
  assert_eq "false" "$(jq -r '.result.isError' <<<"$r3")" "thread-B real parent dismiss must succeed"
  assert_eq "true" "$(jq -r '.result.structuredContent.ok' <<<"$r3")"

  if ! mcp_call_wait_id 4 '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"spawn","arguments":{"kind":"bash","cwd":"/tmp"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-B"}}}}'; then
    mcp_close_session "$mcp_pid" 1
    fail "timed out waiting for MCP spawn bash response (id=4)"
    return 1
  fi
  r4=$MCP_LAST_RESP
  assert_eq "true" "$(jq -r '.result.isError' <<<"$r4")" "MCP spawn bash must fail"
  assert_eq "unsupported_kind" "$(jq -r '.result.structuredContent.error.code' <<<"$r4")"
  assert_eq "2" "$(jq -r '.result.structuredContent.error.exit_code' <<<"$r4")"

  mcp_close_session "$mcp_pid" 0 || mcp_rc=$?
  assert_eq 0 "$mcp_rc" "MCP process must exit cleanly after EOF drain"
}

test_daemon_unreachable_zero_fallback_for_spawn_and_dismiss() {
  seed_two_herdr_peers
  seed_two_hc_peers
  : >"$MOCK_STATE/log"

  local bad_sock_dir bad_sock out rc=0
  bad_sock_dir=$(mktemp -d "$(short_tmp_base)/pmbad10-XXXXXX")
  chmod 755 "$bad_sock_dir"
  bad_sock="$bad_sock_dir/d.sock"

  # CLI herdr spawn & dismiss with unreachable daemon -> fail, ZERO host calls
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_SOCKET="$bad_sock" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" spawn claude --cwd /tmp 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "unreachable daemon herdr spawn must fail"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_SOCKET="$bad_sock" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" dismiss forged-child --force 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "unreachable daemon herdr dismiss must fail"

  # CLI hc spawn & dismiss with invalid PATMAT_BIN -> exit 4 (binary_missing), ZERO host calls
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_BIN="/nonexistent/patmat-rs" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" spawn claude --cwd /tmp 2>&1) || rc=$?
  assert_eq 4 "$rc" "missing binary hc spawn must exit 4"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_BIN="/nonexistent/patmat-rs" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" dismiss forged-hc --force 2>&1) || rc=$?
  assert_eq 4 "$rc" "missing binary hc dismiss must exit 4"

  # MCP spawn & dismiss with unreachable daemon -> structured error, ZERO host calls.
  # Parse by JSON-RPC id because `spawn` runs asynchronously while `dismiss` runs synchronously.
  out=$(
    cat <<'EOF' | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" PATMAT_SOCKET="$bad_sock" HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" mcp
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"spawn","arguments":{"kind":"claude","cwd":"/tmp"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dismiss","arguments":{"full_name":"forged-hc","force":true}}}
EOF
  )
  local unreach_r1 unreach_r2
  assert_eq "2" "$(jq -s 'length' <<<"$out")" "expected 2 MCP responses for unreachable daemon spawn+dismiss"
  unreach_r1=$(jq -sc 'map(select(.id == 1))[0] // empty' <<<"$out")
  unreach_r2=$(jq -sc 'map(select(.id == 2))[0] // empty' <<<"$out")
  [ -n "$unreach_r1" ] || fail "missing MCP response for id=1 (spawn)"
  [ -n "$unreach_r2" ] || fail "missing MCP response for id=2 (dismiss)"
  assert_eq "true" "$(jq -r '.result.isError' <<<"$unreach_r1")" "unreachable daemon MCP spawn must return isError=true"
  assert_eq "true" "$(jq -r '.result.isError' <<<"$unreach_r2")" "unreachable daemon MCP dismiss must return isError=true"

  assert_eq "0" "$(wc -l <"$MOCK_STATE/log" | tr -d ' ')" "ZERO direct host spawn/close calls permitted when daemon is unreachable"
  rm -rf "$bad_sock_dir"
}

echo "Running Issue #10 spawn & dismiss contract tests..."
run_test "herdr_daemon_starter_isolation_relative_cwd_and_ownership" test_herdr_daemon_starter_isolation_relative_cwd_and_ownership
run_test "hc_daemon_starter_isolation_and_ownership" test_hc_daemon_starter_isolation_and_ownership
run_test "forged_label_parent_and_changed_incarnation_rejected_herdr" test_forged_label_parent_and_changed_incarnation_rejected_herdr
run_test "forged_label_parent_and_changed_incarnation_rejected_hc" test_forged_label_parent_and_changed_incarnation_rejected_hc
run_test "working_child_protection_and_shared_tab_peer_safety_herdr" test_working_child_protection_and_shared_tab_peer_safety_herdr
run_test "working_child_protection_hc" test_working_child_protection_hc
run_test "hc_native_parent_mismatch_and_readiness_states" test_hc_native_parent_mismatch_and_readiness_states
run_test "mcp_spawn_dismiss_structured_content_and_codex_thread_switch" test_mcp_spawn_dismiss_structured_content_and_codex_thread_switch
run_test "daemon_unreachable_zero_fallback_for_spawn_and_dismiss" test_daemon_unreachable_zero_fallback_for_spawn_and_dismiss

printf 'spawn/dismiss tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
