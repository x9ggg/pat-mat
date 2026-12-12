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

  # Attempting to send a message to ghost-shell must fail instead of pasting into zsh!
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" ask ghost-shell <<<'rm -rf /tmp/nope' 2>&1) || rc=$?
  assert_eq 1 "$rc" "asking ghost-shell must fail"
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

  local out rc=0
  # Fast recipient whose turn advances before hc get must succeed
  printf 'not_started_turn_advances\n' >"$MOCK_STATE/send_mode"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell api <<<'deployed')
  assert_contains "$out" "Delivered tell app-"

  # Recipient that exits back to zsh mid-delivery must abort instead of retrying
  : >"$MOCK_STATE/log"
  printf 'not_started_exits_to_shell\n' >"$MOCK_STATE/send_mode"
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell api <<<'hello' 2>&1) || rc=$?
  assert_eq 1 "$rc" "delivery retry into exited shell must fail"
  assert_contains "$out" "no longer running an agent"
  assert_eq 1 "$(grep -c '^send ' "$MOCK_STATE/log")" "hc send must not retry after exit to shell"
}

test_hc_duplicate_name_ambiguity() {
  install_mock_hc
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{
  "result": {
    "terminals": [
      {"address":"t1","name":"t1","state":"live","reported":true,"turn":1,"cwd":"/tmp","foreground":{"name":"claude"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"me"}},
      {"address":"t2","name":"t2","state":"live","reported":true,"turn":1,"cwd":"/tmp","foreground":{"name":"codex"},"status":{"app":"codex","state":"idle"},"labels":{"patmat.name":"dup"}},
      {"address":"t3","name":"t3","state":"live","reported":true,"turn":1,"cwd":"/tmp","foreground":{"name":"grok"},"status":{"app":"grok","state":"idle"},"labels":{"patmat.name":"dup"}}
    ]
  }
}
EOF
  local out rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" tell dup <<<'hi' 2>&1) || rc=$?
  assert_eq 1 "$rc" "duplicate name should fail"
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
  # Reject terminal-address-shaped full name
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" card --full-name t9 2>&1) || rc=$?
  assert_eq 1 "$rc"
  assert_contains "$out" "looks like a terminal address"

  # Card succeeds even if caller's foreground is transient bash (unnamed terminal has name: null)
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{
  "result": {
    "terminals": [
      {"address":"t1","name":null,"state":"live","reported":false,"turn":1,"cwd":"/tmp/demo","foreground":{"name":"bash","cwd":"/tmp/demo"},"status":null,"labels":{}}
    ]
  }
}
EOF
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" card --name "测试" --role "后端" --doing "跑单测")
  assert_contains "$out" 'card: demo "测试"  |  role: 后端  |  doing: 跑单测'

  # Spawn rejects >12 display column --name (Q20 exit 2), rejects plain-shell caller (Q12 exit 9),
  # then succeeds from a verified live agent and dismisses in hc mode
  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" spawn claude --cwd /tmp --name "超过十二列宽的名字" 2>&1) || rc=$?
  assert_eq 2 "$rc" "spawn --name > 12 cols must fail with Q20 exit 2"
  assert_contains "$out" "at most 12 display columns wide"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" spawn claude --cwd /tmp --name "子任务" 2>&1) || rc=$?
  assert_eq 9 "$rc" "plain-shell hc terminal must be rejected on spawn (Q12)"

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

echo "Running hc (Herdr app) backend tests..."
run_test "hc_ghost_shell_excluded_and_bad_doing_at_safe" test_hc_ghost_shell_excluded_and_bad_doing_at_safe
run_test "hc_spawn_allowlist_blocks_arbitrary_commands" test_hc_spawn_allowlist_blocks_arbitrary_commands
run_test "hc_deliver_turn_advance_and_shell_exit_guard" test_hc_deliver_turn_advance_and_shell_exit_guard
run_test "hc_duplicate_name_ambiguity" test_hc_duplicate_name_ambiguity
run_test "hc_card_and_dismiss" test_hc_card_and_dismiss

printf 'hc tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
