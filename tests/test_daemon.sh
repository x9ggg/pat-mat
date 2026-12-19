#!/usr/bin/env bash
# Issue #6 behavioral tests:
# - Shared resident daemon across CLI & MCP (single daemon_id, client exit keeps daemon alive)
# - Explicit failure when binary/daemon is unreachable with ZERO direct-host fallback (CLI & MCP)
# - Multi-session herdr isolation & starter identity scrubbing
# - Single MCP process Codex thread switching (A -> B -> A) on `who` AND `who --json`
# - Defect R1 regression on hc (`node`/`dsh` + `patmat.name` excluded from CLI/MCP roster AND zero `hc send` writes)
# - Shared Rust & JS shell/agent classification vectors (board #25 Q1)
# - Installer build-before-config behavior & invalid PATMAT_BIN refusal (rulings Q2)
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

seed_two_session_herdr() {
  install_mock_herdr
  local sock_a="$TEST_SANDBOX/herdr-a.sock"
  local sock_b="$TEST_SANDBOX/herdr-b.sock"
  : >"$sock_a"
  : >"$sock_b"
  jq -cn --arg sa "$sock_a" --arg sb "$sock_b" '{
    sessions: [
      {name: "alpha", running: true, socket_path: $sa},
      {name: "beta", running: true, socket_path: $sb}
    ]
  }' >"$MOCK_STATE/sessions.json"
  jq -cn --arg sa "$sock_a" --arg sb "$sock_b" '{
    ($sa): {result: {agents: [
      {pane_id:"w1:p1", name:"web-a", agent:"claude", agent_status:"working", cwd:"/tmp/a1", tab_id:"t1", state_change_seq:1, agent_session:{value:"sess-a1"}, tokens:{name:"web-a", short:"前端A"}},
      {pane_id:"w1:p2", name:"db-a", agent:"codex", agent_status:"idle", cwd:"/tmp/a2", tab_id:"t2", state_change_seq:2, agent_session:{value:"sess-a2"}, tokens:{name:"db-a", short:"数据A", sid:"thread-A"}}
    ]}},
    ($sb): {result: {agents: [
      {pane_id:"w2:p1", name:"web-b", agent:"claude", agent_status:"working", cwd:"/tmp/b1", tab_id:"t1", state_change_seq:1, agent_session:{value:"sess-b1"}, tokens:{name:"web-b", short:"前端B"}},
      {pane_id:"w2:p2", name:"db-b", agent:"codex", agent_status:"working", cwd:"/tmp/b2", tab_id:"t2", state_change_seq:3, agent_session:{value:"sess-b2"}, tokens:{name:"db-b", short:"数据B", sid:"thread-B"}}
    ]}}
  }' >"$MOCK_STATE/session_agents.json"
  SOCK_A=$sock_a
  SOCK_B=$sock_b
}

test_daemon_shared_session_scoped_and_survives_client_exit() {
  seed_two_session_herdr

  local out_a out_b st1 st2 id1 id2
  # Client A (CLI) starts the daemon on session alpha
  out_a=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 HERDR_SOCKET_PATH="$SOCK_A" "$PATMAT" who)
  assert_contains "$out_a" 'web-a "前端A" (me)'
  assert_not_contains "$out_a" 'web-b'

  st1=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" "$PATMAT" daemon status --json)
  id1=$(jq -r '.data.daemon_id' <<<"$st1")
  [ -n "$id1" ] && [ "$id1" != "null" ] || fail "expected valid daemon_id in status"

  # Client B (MCP) connects after Client A exited; sees ONLY session beta on the SAME daemon!
  out_b=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"who","arguments":{}}}' \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
      HERDR_ENV=1 HERDR_PANE_ID=w2:p1 HERDR_SOCKET_PATH="$SOCK_B" "$PATMAT" mcp)
  assert_eq "false" "$(jq -r '.result.isError' <<<"$out_b")"
  assert_contains "$(jq -r '.result.content[0].text' <<<"$out_b")" 'web-b "前端B" (me)'
  assert_not_contains "$(jq -r '.result.content[0].text' <<<"$out_b")" 'web-a'

  st2=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" "$PATMAT" daemon status --json)
  id2=$(jq -r '.data.daemon_id' <<<"$st2")
  assert_eq "$id1" "$id2" "CLI and MCP must share the exact same resident daemon instance"
}

test_daemon_unreachable_and_missing_binary_zero_fallback() {
  install_mock_herdr
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{"result":{"agents":[{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp/web","tokens":{}}]}}
EOF
  : >"$MOCK_STATE/log"

  # 1. Invalid PATMAT_BIN -> CLI fails with exit 4 (binary_missing), ZERO calls to mock herdr
  local out rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_BIN="/nonexistent/patmat-rs" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" who 2>&1) || rc=$?
  assert_eq 4 "$rc" "invalid PATMAT_BIN must exit 4"
  assert_contains "$out" "binary_missing"
  assert_eq "0" "$(wc -l <"$MOCK_STATE/log" | tr -d ' ')" "missing binary must never fall back to direct herdr calls"

  # 2. Invalid PATMAT_BIN via MCP -> exits 4 (binary_missing), ZERO calls to mock herdr (full Rust MCP exec, board #25 Q2)
  rc=0
  out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"who","arguments":{}}}' \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
      PATMAT_BIN="/nonexistent/patmat-rs" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp 2>&1) || rc=$?
  assert_eq 4 "$rc" "invalid PATMAT_BIN via MCP must exit 4"
  assert_contains "$out" "binary_missing"
  assert_eq "0" "$(wc -l <"$MOCK_STATE/log" | tr -d ' ')" "MCP missing binary must never fall back to direct herdr calls"

  # 3. Unreachable daemon (unsafe 0755 runtime dir blocks daemon startup/connect) -> CLI & MCP fail explicitly, ZERO host calls (who, card, tell)
  local bad_sock_dir
  bad_sock_dir=$(mktemp -d "$(short_tmp_base)/pmbad-XXXXXX")
  chmod 755 "$bad_sock_dir"
  local bad_sock="$bad_sock_dir/d.sock"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_SOCKET="$bad_sock" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" who 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "unsafe socket dir must fail for who"
  assert_eq "0" "$(wc -l <"$MOCK_STATE/log" | tr -d ' ')" "unreachable daemon CLI who must not fall back"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_SOCKET="$bad_sock" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" card --role "x" 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "unsafe socket dir must fail for card"
  assert_eq "0" "$(wc -l <"$MOCK_STATE/log" | tr -d ' ')" "unreachable daemon CLI card must not fall back"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_SOCKET="$bad_sock" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" tell db <<<'hi' 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "unsafe socket dir must fail for tell"
  assert_eq "0" "$(wc -l <"$MOCK_STATE/log" | tr -d ' ')" "unreachable daemon CLI tell must not fall back"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_SOCKET="$bad_sock" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" ask db <<<'hi' 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "unsafe socket dir must fail for ask"
  assert_eq "0" "$(wc -l <"$MOCK_STATE/log" | tr -d ' ')" "unreachable daemon CLI ask must not fall back"

  rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    PATMAT_SOCKET="$bad_sock" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" reply web-00000a <<<'hi' 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "unsafe socket dir must fail for reply"
  assert_eq "0" "$(wc -l <"$MOCK_STATE/log" | tr -d ' ')" "unreachable daemon CLI reply must not fall back"

  out=$(printf '%s\n%s\n%s\n%s\n%s\n' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"who","arguments":{"json":true}}}' \
    '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"card","arguments":{"role":"x"}}}' \
    '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"tell","arguments":{"to":"db","body":"hi"}}}' \
    '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","body":"hi"}}}' \
    '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"reply","arguments":{"re":"web-00000a","body":"hi"}}}' \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
      PATMAT_SOCKET="$bad_sock" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp)
  assert_eq "5" "$(jq -s 'map(select(.result.isError == true)) | length' <<<"$out")" "unreachable daemon MCP who/card/tell/ask/reply must all fail"
  assert_eq "0" "$(wc -l <"$MOCK_STATE/log" | tr -d ' ')" "unreachable daemon MCP who/card/tell/ask/reply must not fall back to direct herdr"

  rm -rf "$bad_sock_dir"
}

test_mcp_single_process_codex_thread_switch_on_who_and_json() {
  install_mock_herdr
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{"result":{"agents":[
  {"pane_id":"w1:p1","name":"cx-a","agent":"codex","agent_status":"working","cwd":"/tmp/a","tokens":{"name":"cx-a","sid":"thread-A"}},
  {"pane_id":"w1:p2","name":"cx-b","agent":"codex","agent_status":"working","cwd":"/tmp/b","tokens":{"name":"cx-b","sid":"thread-B"}}
]}}
EOF
  # Inherited HERDR_PANE_ID=w1:p1, but one MCP server alternates thread-A -> thread-B -> thread-A -> bogus-thread
  local out
  out=$(
    cat <<'EOF' | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"who","arguments":{},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-A"}}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"who","arguments":{},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-B"}}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"who","arguments":{"json":true},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-A"}}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"who","arguments":{"json":true},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-UNKNOWN"}}}}
EOF
  )
  assert_contains "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.content[0].text')" 'cx-a (me)'
  assert_contains "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.result.content[0].text')" 'cx-b (me)'
  assert_eq "w1:p1" "$(printf '%s\n' "$out" | sed -n '3p' | jq -r '.result.structuredContent.data.me')"
  # Unknown thread on who --json must ALSO fail closed (board #25 Q2: full Q12 verification on who --json!)
  assert_eq "true" "$(printf '%s\n' "$out" | sed -n '4p' | jq -r '.result.isError')"
  assert_eq "identity_ambiguous" "$(printf '%s\n' "$out" | sed -n '4p' | jq -r '.result.structuredContent.error.code')"
  assert_eq "9" "$(printf '%s\n' "$out" | sed -n '4p' | jq -r '.result.structuredContent.error.exit_code')"
}

test_hc_r1_dsh_excluded_from_roster_and_zero_hc_send() {
  install_mock_hc
  local now_ms
  now_ms=$(($(date +%s) * 1000))
  cat >"$MOCK_STATE/terminals.json" <<EOF
{"result":{"terminals":[
  {"address":"t1","name":"t1","state":"live","reported":true,"turn":2,"cwd":"/tmp/app","foreground":{"name":"claude","cwd":"/tmp/app"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"app","patmat.short":"主控","patmat.doing":"ok","patmat.doing_at":"$now_ms"}},
  {"address":"t4","name":"t4","state":"live","reported":false,"turn":1,"cwd":"/tmp/kimi","foreground":{"name":"kimi","cwd":"/tmp/kimi"},"status":null,"labels":{"patmat.name":"kimi-dev","patmat.short":"Kimi"}},
  {"address":"t8","name":"dsh-pane","state":"live","reported":false,"turn":1,"cwd":"/tmp/dsh","foreground":{"name":"node","cwd":"/tmp/dsh"},"status":null,"labels":{"patmat.name":"dsh-dev","patmat.short":"深度"}},
  {"address":"t9","name":"dsh-direct","state":"live","reported":false,"turn":1,"cwd":"/tmp/dsh2","foreground":{"name":"dsh","cwd":"/tmp/dsh2"},"status":null,"labels":{"patmat.name":"dsh-raw","patmat.short":"直启"}},
  {"address":"t10","name":"shell-reported","state":"live","reported":true,"turn":1,"cwd":"/tmp/sh","foreground":{"name":"-zsh","cwd":"/tmp/sh"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"shell-rep"}}
]}}
EOF

  # CLI who & who --json: include app & kimi-dev, exclude dsh-dev (node), dsh-raw (dsh), shell-rep (reported=true + zsh)
  local out_txt out_json mcp_out
  out_txt=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" who)
  assert_contains "$out_txt" 'app "主控" (me)'
  assert_contains "$out_txt" 'kimi-dev "Kimi"'
  assert_not_contains "$out_txt" 'dsh-dev' "R1: node + patmat.name must stay off roster"
  assert_not_contains "$out_txt" 'dsh-raw' "Q25: dsh must stay off roster"
  assert_not_contains "$out_txt" 'shell-rep' "shell foreground must override reported=true"

  out_json=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" who --json)
  assert_eq "2" "$(jq 'length' <<<"$out_json")" "only app and kimi-dev should be in who --json"

  # MCP who & who --json must match
  mcp_out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"who","arguments":{"json":true}}}' \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" mcp)
  assert_eq "false" "$(jq -r '.result.isError' <<<"$mcp_out")"
  assert_eq "2" "$(jq -r '.result.content[0].text | fromjson | length' <<<"$mcp_out")"

  # Transitional R1 guard: ZERO hc send calls by full name, short name, terminal address, or qualified address
  local target rc
  for target in dsh-dev 深度 t8 dsh-dev@t8 kimi-dev; do
    rc=0
    out_txt=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
      "$PATMAT" ask "$target" <<<'echo PATMAT-TYPEAHEAD-MUST-NOT-RUN' 2>&1) || rc=$?
    [ "$rc" -ne 0 ] || fail "ask $target must fail for non-delivery-eligible hc terminal"
  done
  [ ! -f "$MOCK_STATE/deliveries" ] || fail "R1 regression: hc send was called for non-eligible terminal!"
}

test_rust_and_js_card_classifier_parity() {
  # Board #25 Q1 & Q28: run identical terminal vectors through mods/patmat/main.js and Rust daemon hc roster.
  local node_bin=""
  if command -v node >/dev/null 2>&1; then
    node_bin=$(command -v node)
  elif [ -x /opt/homebrew/bin/node ]; then
    node_bin=/opt/homebrew/bin/node
  else
    return 0
  fi

  install_mock_hc
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{"result":{"terminals":[
  {"address":"t1","name":"t1","state":"live","reported":true,"turn":1,"cwd":"/tmp","foreground":{"name":"claude"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"ok-rep"}},
  {"address":"t2","name":"t2","state":"live","reported":false,"turn":1,"cwd":"/tmp","foreground":{"name":"kimi"},"status":null,"labels":{"patmat.name":"ok-kimi"}},
  {"address":"t3","name":"t3","state":"live","reported":false,"turn":1,"cwd":"/tmp","foreground":{"name":"node"},"status":null,"labels":{"patmat.name":"no-node"}},
  {"address":"t4","name":"t4","state":"live","reported":false,"turn":1,"cwd":"/tmp","foreground":{"name":"zsh"},"program":{"name":"codex"},"status":null,"labels":{"patmat.name":"no-shell-fg"}},
  {"address":"t5","name":"t5","state":"live","reported":true,"turn":1,"cwd":"/tmp","foreground":{"name":"/bin/bash"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"no-rep-shell"}},
  {"address":"t6","name":"t6","state":"live","reported":false,"turn":1,"cwd":"/tmp","foreground":{"name":""},"program":{"name":"/usr/local/bin/AGY"},"status":null,"labels":{"patmat.name":"ok-prog-fallback"}},
  {"address":"t7","name":"t7","state":"live","reported":false,"turn":1,"cwd":"/tmp","foreground":{"name":"kimi-1.2"},"status":null,"labels":{"patmat.name":"no-versioned"}},
  {"address":"t8","name":"t8","state":"exited","reported":true,"turn":1,"cwd":"/tmp","foreground":{"name":"claude"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"no-exited"}}
]}}
EOF

  local rust_ids js_ids
  rust_ids=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" HERDR_ENV=0 HC_TERMINAL_ID=t1 \
    "$PATMAT" who --json | jq -c '[.[].pane_id] | sort')

  js_ids=$("$node_bin" -e '
    const fs = require("fs");
    const src = fs.readFileSync(process.argv[1], "utf8");
    const terms = JSON.parse(fs.readFileSync(process.argv[2], "utf8")).result.terminals;
    const block = src.match(/const SHELL_RE =[\s\S]*?const isListedTerminal =[\s\S]*?\n\};/);
    if (!block) throw new Error("classifier block not found");
    const fn = new Function(`${block[0]}; return isListedTerminal;`)();
    const ids = terms.filter(fn).map((t) => t.address).sort();
    console.log(JSON.stringify(ids));
  ' "$REPO_ROOT/mods/patmat/main.js" "$MOCK_STATE/terminals.json")

  assert_eq '["t1","t2","t6"]' "$rust_ids" "Rust hc roster vector mismatch"
  assert_eq "$rust_ids" "$js_ids" "Rust hc adapter and mods/patmat/main.js must agree on every vector"
}

test_cross_session_card_and_tell_isolation() {
  seed_two_session_herdr

  # Session alpha can update its own Chinese card and tell its own same-session peer db-a
  local out rc=0
  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 HERDR_SOCKET_PATH="$SOCK_A" \
    "$PATMAT" card --name "主前端" --role "界面" --doing "联调")
  assert_contains "$out" 'card: web-a "主前端"  |  role: 界面  |  doing: 联调'

  out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
    HERDR_ENV=1 HERDR_PANE_ID=w1:p1 HERDR_SOCKET_PATH="$SOCK_A" \
    "$PATMAT" tell "数据A" <<<'same-session ping')
  assert_contains "$out" "Delivered tell web-a-"

  # Session alpha MUST NOT reach session beta by full name, label, pane id, or qualified address
  : >"$MOCK_STATE/deliveries"
  local tgt
  for tgt in web-b "前端B" w2:p1 "web-b@w2:p1"; do
    rc=0
    out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" \
      HERDR_ENV=1 HERDR_PANE_ID=w1:p1 HERDR_SOCKET_PATH="$SOCK_A" \
      "$PATMAT" tell "$tgt" <<<'cross-session must fail' 2>&1) || rc=$?
    [ "$rc" -ne 0 ] || fail "cross-session tell $tgt must fail"
  done
  assert_eq "0" "$(wc -l <"$MOCK_STATE/deliveries" | tr -d ' ')" "zero cross-session deliveries permitted"
}

test_passive_daemon_status_and_stop_zero_writes_and_rejects_unsafe_runtime_dir() {
  local probe_root
  probe_root=$(mktemp -d "$(short_tmp_base)/patmat-t4-sh-XXXXXX")
  local absent_state="$TEST_SANDBOX/absent-state"
  local absent_rt="$probe_root/absent-parent/rt"
  local absent_sock="$absent_rt/d.sock"
  local out rc=0

  # 1. Missing runtime dir & state dir -> daemon status / status --json / stop exit 4 with ZERO writes.
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$absent_sock" \
    "$PATMAT" daemon status 2>&1) || rc=$?
  assert_eq 4 "$rc" "daemon status on missing runtime dir must exit 4"
  [ ! -e "$probe_root/absent-parent" ] || fail "daemon status must not create missing parent dir"
  [ ! -e "$absent_rt" ] || fail "daemon status must not create missing runtime dir"
  [ ! -e "$absent_state" ] || fail "daemon status must not create missing state dir"

  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$absent_sock" \
    "$PATMAT" daemon status --json 2>/dev/null) || rc=$?
  assert_eq 4 "$rc" "daemon status --json on missing runtime dir must exit 4"
  assert_eq "daemon_unavailable" "$(jq -r '.error.code' <<<"$out")"
  [ ! -e "$probe_root/absent-parent" ] || fail "daemon status --json must not create missing dirs"
  [ ! -e "$absent_state" ] || fail "daemon status --json must not create state dir"

  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$absent_sock" \
    "$PATMAT" daemon stop 2>&1) || rc=$?
  assert_eq 4 "$rc" "daemon stop on missing runtime dir must exit 4"
  [ ! -e "$probe_root/absent-parent" ] || fail "daemon stop must not create missing runtime dir"
  [ ! -e "$absent_state" ] || fail "daemon stop must not create missing state dir"

  # 2. Bad permissions (0755) on runtime dir -> rejected (exit 9 auth_denied), no chmod.
  local bad_rt="$probe_root/bad-perms" bad_mode=""
  mkdir -p "$bad_rt"
  chmod 755 "$bad_rt"
  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$bad_rt/d.sock" \
    "$PATMAT" daemon status --json 2>/dev/null) || rc=$?
  assert_eq 9 "$rc" "daemon status must reject 0755 runtime dir with exit 9"
  assert_eq "auth_denied" "$(jq -r '.error.code' <<<"$out")"
  if [ "$(uname -s)" = "Darwin" ]; then
    bad_mode=$(stat -f '%Lp' "$bad_rt")
  else
    bad_mode=$(stat -c '%a' "$bad_rt")
  fi
  assert_eq "755" "$bad_mode" "daemon status must not chmod runtime dir"

  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$bad_rt/d.sock" \
    "$PATMAT" daemon stop 2>&1) || rc=$?
  assert_eq 9 "$rc" "daemon stop must reject 0755 runtime dir with exit 9"

  # 3. Symlinked runtime dir -> rejected (exit 4, mentions symlink).
  local real_rt="$probe_root/real-rt"
  local link_rt="$probe_root/link-rt"
  mkdir -p "$real_rt"
  chmod 700 "$real_rt"
  ln -s "$real_rt" "$link_rt"
  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$link_rt/d.sock" \
    "$PATMAT" daemon status --json 2>/dev/null) || rc=$?
  assert_eq 4 "$rc" "daemon status must reject symlinked runtime dir with exit 4"
  assert_eq "daemon_unavailable" "$(jq -r '.error.code' <<<"$out")"
  assert_contains "$(jq -r '.error.message' <<<"$out")" "symlink"

  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$link_rt/d.sock" \
    "$PATMAT" daemon stop 2>&1) || rc=$?
  assert_eq 4 "$rc" "daemon stop must reject symlinked runtime dir with exit 4"

  # 4. Regular file runtime path -> rejected (exit 4, mentions not a directory).
  local file_rt="$probe_root/file-rt"
  printf 'x\n' >"$file_rt"
  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$file_rt/d.sock" \
    "$PATMAT" daemon status --json 2>/dev/null) || rc=$?
  assert_eq 4 "$rc" "daemon status must reject non-directory runtime path with exit 4"
  assert_eq "daemon_unavailable" "$(jq -r '.error.code' <<<"$out")"
  assert_contains "$(jq -r '.error.message' <<<"$out")" "not a directory"

  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$file_rt/d.sock" \
    "$PATMAT" daemon stop 2>&1) || rc=$?
  assert_eq 4 "$rc" "daemon stop must reject non-directory runtime path with exit 4"

  # 5. Symlinked socket inside valid 0700 runtime dir -> rejected (exit 4, mentions symlink).
  ln -s "$probe_root/target.sock" "$real_rt/d.sock"
  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$real_rt/d.sock" \
    "$PATMAT" daemon status --json 2>/dev/null) || rc=$?
  assert_eq 4 "$rc" "daemon status must reject symlinked socket with exit 4"
  assert_eq "daemon_unavailable" "$(jq -r '.error.code' <<<"$out")"
  assert_contains "$(jq -r '.error.message' <<<"$out")" "symlink"

  rc=0
  out=$(PATH="$(mock_path)" HOME="$MOCK_HOME" \
    PATMAT_STATE_DIR="$absent_state" PATMAT_SOCKET="$real_rt/d.sock" \
    "$PATMAT" daemon stop 2>&1) || rc=$?
  assert_eq 4 "$rc" "daemon stop must reject symlinked socket with exit 4"

  rm -rf "$probe_root"
}

echo "Running Issue #6 & #7 daemon, roster, card & tell contract tests..."
run_test "daemon_shared_session_scoped_and_survives_client_exit" test_daemon_shared_session_scoped_and_survives_client_exit
run_test "daemon_unreachable_and_missing_binary_zero_fallback" test_daemon_unreachable_and_missing_binary_zero_fallback
run_test "mcp_single_process_codex_thread_switch_on_who_and_json" test_mcp_single_process_codex_thread_switch_on_who_and_json
run_test "hc_r1_dsh_excluded_from_roster_and_zero_hc_send" test_hc_r1_dsh_excluded_from_roster_and_zero_hc_send
run_test "rust_and_js_card_classifier_parity" test_rust_and_js_card_classifier_parity
run_test "cross_session_card_and_tell_isolation" test_cross_session_card_and_tell_isolation
run_test "passive_daemon_status_and_stop_zero_writes_and_rejects_unsafe_runtime_dir" test_passive_daemon_status_and_stop_zero_writes_and_rejects_unsafe_runtime_dir

printf 'daemon tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
