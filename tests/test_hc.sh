#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

seed_hc_terminals() {
  local now_ms
  now_ms=$(( $(date +%s) * 1000 ))
  cat >"$MOCK_STATE/terminals.json" <<EOF
{
  "result": {
    "terminals": [
      {
        "address": "t1",
        "name": "t1",
        "state": "live",
        "reported": true,
        "turn": 2,
        "pid": 1001,
        "created_ms": 1700000001000,
        "cwd": "/tmp/app",
        "foreground": { "name": "claude", "cwd": "/tmp/app" },
        "status": { "app": "claude", "state": "working" },
        "labels": { "patmat.name": "app", "patmat.short": "主控", "patmat.role": "coordinator", "patmat.doing": "协调", "patmat.doing_at": "$now_ms" }
      },
      {
        "address": "t2",
        "name": "t2",
        "state": "live",
        "reported": true,
        "turn": 4,
        "pid": 1002,
        "created_ms": 1700000002000,
        "cwd": "/tmp/api",
        "foreground": { "name": "codex", "cwd": "/tmp/api" },
        "status": { "app": "codex", "state": "idle" },
        "labels": { "patmat.name": "api", "patmat.short": "后端", "patmat.role": "API", "patmat.doing": "stale", "patmat.doing_at": "" }
      },
      {
        "address": "t3",
        "name": "t3",
        "state": "live",
        "reported": false,
        "turn": 1,
        "pid": 1003,
        "created_ms": 1700000003000,
        "cwd": "/tmp/ghost",
        "foreground": { "name": "-zsh", "cwd": "/tmp/ghost" },
        "status": null,
        "labels": { "patmat.name": "ghost-shell", "patmat.short": "已退出", "patmat.doing": "bad", "patmat.doing_at": "not-a-number" }
      },
      {
        "address": "t4",
        "name": "t4",
        "state": "live",
        "reported": false,
        "turn": 1,
        "pid": 1004,
        "created_ms": 1700000004000,
        "cwd": "/tmp/kimi",
        "foreground": { "name": "kimi", "cwd": "/tmp/kimi" },
        "status": null,
        "labels": { "patmat.name": "kimi-dev", "patmat.short": "Kimi" }
      }
    ]
  }
}
EOF
}

test_hc_ghost_shell_excluded_and_bad_doing_at_safe() {
  install_mock_hc
  seed_hc_terminals

  local out rc=0
  # Roster must NOT crash on empty/non-numeric doing_at, MUST exclude ghost-shell (zsh), MUST include kimi-dev.
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" who)
  assert_contains "$out" 'app "主控" (me)'
  assert_contains "$out" 'api "后端"'
  assert_contains "$out" 'kimi-dev "Kimi"'
  assert_not_contains "$out" "ghost-shell" "exited-to-shell terminal must stay off roster"

  # Attempting to send a message to ghost-shell must fail with Q20 exit 5 (target_not_found) instead of pasting into zsh!
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" ask ghost-shell <<<'rm -rf /tmp/nope' 2>&1) || rc=$?
  assert_eq 5 "$rc" "asking ghost-shell must fail with Q20 exit 5 (target_not_found)"
  assert_contains "$out" "is not on the roster"
}

test_hc_spawn_allowlist_blocks_arbitrary_commands() {
  install_mock_hc
  seed_hc_terminals

  local out rc=0
  for bad in sh bash zsh python3 node /bin/sh ./evil; do
    rc=0
    out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
      "$PATMAT" spawn "$bad" -- -c "echo pwn" 2>&1) || rc=$?
    assert_eq 2 "$rc" "spawn $bad must be rejected with Q20 exit 2 (unsupported_kind)"
    assert_contains "$out" "Unsupported agent kind"
  done
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" spawn dsh --cwd /tmp 2>&1) || rc=$?
  assert_eq 12 "$rc" "spawn dsh must be rejected with Q25 exit 12 (client_unsupported)"
  assert_contains "$out" "client_unsupported"
  [ ! -f "$MOCK_STATE/log" ] || assert_eq 0 "$(grep -c '^run ' "$MOCK_STATE/log" || true)" "hc run must never be called for disallowed kinds"

  # Supported kind (codex) succeeds and injects --no-daemon and startup update opt-out
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" spawn codex --cwd /tmp --name "审查" --role "code review" -- --model o3)
  assert_contains "$out" "Started sub-agent app-codex (codex,"
  assert_contains "$(cat "$MOCK_STATE/log")" "-- codex --no-daemon -c check_for_update_on_startup=false --model o3"
}

test_hc_deliver_turn_advance_and_shell_exit_guard() {
  install_mock_hc
  seed_hc_terminals
  # Add a second idle terminal `api2` (t2b) so Step 2 tests shell-exit guard independently
  # after Step 1 pauses `api` (t2) on `delivery_unknown` (Phase 3 #39 AC4).
  local tmp="$TEST_SANDBOX/terminals.tmp"
  jq '.result.terminals += [{"address":"t2b","name":"t2b","state":"live","reported":true,"turn":1,"pid":10022,"created_ms":1700000002200,"cwd":"/tmp/api2","foreground":{"name":"codex","cwd":"/tmp/api2"},"status":{"app":"codex","state":"idle"},"labels":{"patmat.name":"api2","patmat.short":"后端2"}}]' \
    "$MOCK_STATE/terminals.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/terminals.json"

  local out rc=0
  # Board #43 Q3: started:false is ALWAYS delivery_unknown (exit 7) even if follow-up turn advances, with 0 retries
  : >"$MOCK_STATE/log"
  printf 'not_started_turn_advances\n' >"$MOCK_STATE/send_mode"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell api <<<'deployed' 2>&1) || rc=$?
  assert_eq 7 "$rc" "started:false with turn advance must exit 7 (delivery_unknown)"
  assert_contains "$out" "delivery_unknown"
  assert_not_contains "$out" "Delivered tell"
  assert_eq 1 "$(grep -c '^send ' "$MOCK_STATE/log")" "hc send must never auto-retry on started:false"

  # Phase 3 #39 AC4: subsequent tell to paused `api` queues (`target_paused`) with 0 host sends!
  : >"$MOCK_STATE/log"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell api <<<'while paused' 2>&1)
  assert_contains "$out" "Queued tell"
  assert_contains "$out" "target_paused"
  assert_eq 0 "$(grep -c '^send ' "$MOCK_STATE/log" || true)" "paused target must not invoke hc send"

  # Recipient (`api2`, unpaused) that exits back to zsh mid-delivery must abort with exit 7 instead of retrying
  : >"$MOCK_STATE/log"
  rc=0
  printf 'not_started_exits_to_shell\n' >"$MOCK_STATE/send_mode"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell api2 <<<'hello' 2>&1) || rc=$?
  assert_eq 7 "$rc" "delivery into exited shell must exit 7 (delivery_unknown)"
  assert_contains "$out" "no longer running an agent"
  assert_eq 1 "$(grep -c '^send ' "$MOCK_STATE/log")" "hc send must not retry after exit to shell"
}

test_hc_duplicate_name_ambiguity() {
  install_mock_hc
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{
  "result": {
    "terminals": [
      {"address":"t1","name":"t1","state":"live","reported":true,"turn":1,"pid":41101,"created_ms":1700000101000,"cwd":"/tmp","foreground":{"name":"claude"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"me"}},
      {"address":"t2","name":"t2","state":"live","reported":true,"turn":1,"pid":41102,"created_ms":1700000102000,"cwd":"/tmp","foreground":{"name":"codex"},"status":{"app":"codex","state":"idle"},"labels":{"patmat.name":"dup"}},
      {"address":"t3","name":"t3","state":"live","reported":true,"turn":1,"pid":41103,"created_ms":1700000103000,"cwd":"/tmp","foreground":{"name":"grok"},"status":{"app":"grok","state":"idle"},"labels":{"patmat.name":"dup"}}
    ]
  }
}
EOF
  local out rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell dup <<<'hi' 2>&1) || rc=$?
  assert_eq 5 "$rc" "duplicate name should fail with Q20 exit 5 (ambiguous_target)"
  assert_contains "$out" "multiple agents are named dup"

  # Addressing by pane id still works unambiguously
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell t2 <<<'hi')
  assert_contains "$out" "Delivered tell me-"
}

test_hc_card_and_dismiss() {
  install_mock_hc
  seed_hc_terminals

  local out rc=0
  # Reject terminal-address-shaped full name with Q20 exit 2 (invalid_argument)
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" card --full-name t9 2>&1) || rc=$?
  assert_eq 2 "$rc" "terminal-address-shaped full name must fail with exit 2"
  assert_contains "$out" "looks like a terminal address"

  # Negative test (board #43 Q2): plain bash foreground without verified agent program & ancestry MUST FAIL (exit 9)
  : >"$MOCK_STATE/log"
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{
  "result": {
    "terminals": [
      {"address":"t1","name":null,"state":"live","reported":false,"turn":1,"cwd":"/tmp/demo","foreground":{"name":"bash","cwd":"/tmp/demo"},"status":null,"labels":{}}
    ]
  }
}
EOF
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" card --name "测试" --role "后端" --doing "跑单测" 2>&1) || rc=$?
  assert_eq 9 "$rc" "plain bash without agent program/ancestry must fail with exit 9 (identity_unverified)"
  assert_contains "$out" "identity_unverified"
  assert_eq 0 "$(grep -c '^label ' "$MOCK_STATE/log" || true)" "plain bash must cause zero hc label writes"

  # Plain-shell hc terminal must also be rejected on spawn (Q12 exit 9)
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" spawn claude --cwd /tmp --name "子任务" 2>&1) || rc=$?
  assert_eq 9 "$rc" "plain-shell hc terminal must be rejected on spawn (Q12)"
  assert_contains "$out" "identity_unverified"

  # Positive test (board #43 Q2): transient bash wrapper WITH verified agent program (kimi) + real live ancestor PID + incarnation succeeds
  local my_pid=$$
  cat >"$MOCK_STATE/terminals.json" <<EOF
{
  "result": {
    "terminals": [
      {"address":"t1","name":null,"state":"live","reported":false,"turn":1,"pid":${my_pid},"created_ms":1700000200000,"cwd":"/tmp/demo","program":{"name":"kimi","pid":${my_pid}},"foreground":{"name":"bash","cwd":"/tmp/demo"},"status":null,"labels":{}}
    ]
  }
}
EOF
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" card --name "测试" --role "后端" --doing "跑单测")
  assert_contains "$out" 'card: demo "测试"  |  role: 后端  |  doing: 跑单测'

  # Clearing --doing "" clears both patmat.doing and patmat.doing_at
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" card --doing "")
  assert_eq 'card: demo "测试"  |  role: 后端  |  doing: (none)' "$out"

  # Verify mods/patmat/main.js sees the synced card labels (short/role updated, doing cleared)
  local node_bin=""
  if command -v node >/dev/null 2>&1; then
    node_bin=$(command -v node)
  elif [ -x /opt/homebrew/bin/node ]; then
    node_bin=/opt/homebrew/bin/node
  fi
  if [ -n "$node_bin" ]; then
    local js_card
    js_card=$("$node_bin" -e '
      const fs = require("fs");
      const term = JSON.parse(fs.readFileSync(process.argv[1], "utf8")).result.terminals[0];
      const l = term.labels || {};
      const now = Date.now();
      const DOING_TTL_MS = 6 * 60 * 60 * 1000;
      const full = l["patmat.name"] || term.name || term.address;
      const name = l["patmat.short"] || full;
      const doing = Number(l["patmat.doing_at"] ?? 0) + DOING_TTL_MS > now ? l["patmat.doing"] : null;
      console.log(JSON.stringify({full, name, role: l["patmat.role"] || null, doing: doing || null}));
    ' "$MOCK_STATE/terminals.json")
    assert_eq '{"full":"demo","name":"测试","role":"后端","doing":null}' "$js_card" "mods/patmat/main.js card projection must match cleared doing and Chinese card"
  fi

  # Spawn rejects >12 display column --name (Q20 exit 2), then succeeds from a verified live agent and dismisses in hc mode
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" spawn claude --cwd /tmp --name "超过十二列宽的名字" 2>&1) || rc=$?
  assert_eq 2 "$rc" "spawn --name > 12 cols must fail with Q20 exit 2"
  assert_contains "$out" "at most 12 display columns wide"

  # Verified live agent in t1 spawns and dismisses its child
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{
  "result": {
    "terminals": [
      {"address":"t1","name":"demo","state":"live","reported":true,"turn":1,"pid":1001,"created_ms":1700000001000,"cwd":"/tmp/demo","foreground":{"name":"claude","cwd":"/tmp/demo"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"demo","patmat.short":"测试"}}
    ]
  }
}
EOF
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" spawn claude --cwd /tmp --name "子任务")
  assert_contains "$out" "Started sub-agent demo-claude"

  # Addressing by unique --name ("子任务") resolves to demo-claude
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell "子任务" <<<'hello child')
  assert_contains "$out" "→ demo-claude"

  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" dismiss demo-claude)
  assert_contains "$out" "Closed sub-agent demo-claude (terminal t99)"
}

test_hc_missing_incarnation_and_r1_tell_blocked() {
  install_mock_hc
  # Missing pid/created_ms -> card and tell fail closed with exit 9 and ZERO host writes/sends
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{"result":{"terminals":[
  {"address":"t1","name":"t1","state":"live","reported":true,"turn":1,"cwd":"/tmp/app","foreground":{"name":"claude"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"app"}},
  {"address":"t2","name":"t2","state":"live","reported":true,"turn":1,"cwd":"/tmp/api","foreground":{"name":"codex"},"status":{"app":"codex","state":"idle"},"labels":{"patmat.name":"api"}}
]}}
EOF
  : >"$MOCK_STATE/log"
  local out rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" card --role "nope" 2>&1) || rc=$?
  assert_eq 9 "$rc" "hc card without incarnation must fail with exit 9"
  assert_contains "$out" "identity_unverified"
  assert_eq 0 "$(grep -c '^label ' "$MOCK_STATE/log" || true)"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell api <<<'nope' 2>&1) || rc=$?
  assert_eq 9 "$rc" "hc tell without incarnation must fail with exit 9"
  assert_contains "$out" "identity_unverified"
  assert_eq 0 "$(grep -c '^send ' "$MOCK_STATE/log" || true)"

  # R1 safety on migrated tell: kimi-dev (reported=false) must get exit 12 & ZERO hc send
  seed_hc_terminals
  : >"$MOCK_STATE/log"
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell kimi-dev <<<'must not send' 2>&1) || rc=$?
  assert_eq 12 "$rc" "tell to non-reporting kimi-dev must fail with exit 12 (capability_unverified)"
  assert_contains "$out" "capability_unverified"
  assert_eq 0 "$(grep -c '^send ' "$MOCK_STATE/log" || true)"
}

echo "Running hc (Herdr app) backend tests..."
run_test "hc_ghost_shell_excluded_and_bad_doing_at_safe" test_hc_ghost_shell_excluded_and_bad_doing_at_safe
run_test "hc_spawn_allowlist_blocks_arbitrary_commands" test_hc_spawn_allowlist_blocks_arbitrary_commands
run_test "hc_deliver_turn_advance_and_shell_exit_guard" test_hc_deliver_turn_advance_and_shell_exit_guard
run_test "hc_duplicate_name_ambiguity" test_hc_duplicate_name_ambiguity
run_test "hc_card_and_dismiss" test_hc_card_and_dismiss
run_test "hc_missing_incarnation_and_r1_tell_blocked" test_hc_missing_incarnation_and_r1_tell_blocked

printf 'hc tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
