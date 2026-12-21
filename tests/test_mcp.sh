#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

seed_mcp_herdr() {
  install_mock_herdr
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{
  "result": {
    "agents": [
      {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp/web","tab_id":"t1","state_change_seq":1,"agent_session":{"value":"sess-mcp-1"},"tokens":{"name":"web","short":"前端"}},
      {"pane_id":"w1:p2","name":"db","agent":"codex","agent_status":"idle","cwd":"/tmp/db","tab_id":"t2","state_change_seq":2,"agent_session":{"value":"sess-mcp-2"},"tokens":{"name":"db","short":"数据"}},
      {"pane_id":"w1:p3","name":"worker","agent":"codex","agent_status":"working","cwd":"/tmp/worker","tab_id":"t3","state_change_seq":1,"agent_session":{"value":"sess-mcp-3"},"tokens":{"name":"worker","sid":"thread-999"}}
    ]
  }
}
EOF
}

set_mcp_herdr_status() {
  local pane=$1 status=$2 tmp="$TEST_SANDBOX/mcp-agents.tmp"
  jq --arg p "$pane" --arg s "$status" \
    '.result.agents |= map(if .pane_id == $p then .agent_status = $s else . end)' \
    "$MOCK_STATE/agents.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/agents.json"
}

test_mcp_resilience_and_protocol() {
  seed_mcp_herdr
  local out
  out=$(
    printf '%s\n' \
      '' \
      'not valid json' \
      '[]' \
      '123' \
      '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
      '{"jsonrpc":"2.0","id":1,"method":"initialize","params":"bad"}' \
      '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"who","_meta":"bad"}}' \
      '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"who","_meta":{"x-codex-turn-metadata":"stringified"}}}' \
      '{"jsonrpc":"2.0","id":4,"method":"unknown/method"}' \
      '{"jsonrpc":"2.0","id":5,"method":"ping"}' \
      | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp
  )
  # Must get 5 responses (ids 1..5), proving server never crashed!
  assert_eq 5 "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" "all 5 requests must receive responses"
  assert_eq "2025-06-18" "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.protocolVersion')"
  assert_eq "false" "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.result.isError')"
  assert_eq "false" "$(printf '%s\n' "$out" | sed -n '3p' | jq -r '.result.isError')"
  assert_eq "-32601" "$(printf '%s\n' "$out" | sed -n '4p' | jq -r '.error.code')"
  assert_eq "5" "$(printf '%s\n' "$out" | sed -n '5p' | jq -r '.id')"
}

test_mcp_tools_list_env_gating() {
  local out
  # Outside herdr/hc: 0 tools
  out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
    | PATH="$(mock_path)" HERDR_ENV=0 HERDR_PANE_ID="" HC_TERMINAL_ID="" "$PATMAT" mcp)
  assert_eq 0 "$(jq '.result.tools | length' <<<"$out")" "outside env must expose 0 tools"

  # HERDR_ENV=1 without HERDR_PANE_ID: 0 tools (matches need_herdr!)
  out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
    | PATH="$(mock_path)" HERDR_ENV=1 HERDR_PANE_ID="" HC_TERMINAL_ID="" "$PATMAT" mcp)
  assert_eq 0 "$(jq '.result.tools | length' <<<"$out")" "missing HERDR_PANE_ID must expose 0 tools"

  # HERDR_ENV=1 without HERDR_PANE_ID must expose 0 tools even when HC_TERMINAL_ID is set (nested host, Q13)
  out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
    | PATH="$(mock_path)" HERDR_ENV=1 HERDR_PANE_ID="" HC_TERMINAL_ID="t1" "$PATMAT" mcp)
  assert_eq 0 "$(jq '.result.tools | length' <<<"$out")" "nested incomplete herdr must NOT fall back to hc"

  # Direct tool call outside host returns Q20 structured not_in_host error (board #25 Q2)
  out=$(printf '%s\n' '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"who","arguments":{}}}' \
    | PATH="$(mock_path)" HERDR_ENV=0 HERDR_PANE_ID="" HC_TERMINAL_ID="" "$PATMAT" mcp)
  assert_eq "true" "$(jq -r '.result.isError' <<<"$out")"
  assert_eq "not_in_host" "$(jq -r '.result.structuredContent.error.code' <<<"$out")"
  assert_eq "3" "$(jq -r '.result.structuredContent.error.exit_code' <<<"$out")"

  # Inside herdr with HERDR_PANE_ID: 16 tools (Phase 2 15 tools + #40 cancel_task)
  out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
    | PATH="$(mock_path)" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 HC_TERMINAL_ID="" "$PATMAT" mcp)
  assert_eq 16 "$(jq '.result.tools | length' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="cancel_task") | .inputSchema.properties.id.type' <<<"$out")"
  assert_eq "boolean" "$(jq -r '.result.tools[] | select(.name=="ask") | .inputSchema.properties.replace.type' <<<"$out")"
  assert_eq "boolean" "$(jq -r '.result.tools[] | select(.name=="tell") | .inputSchema.properties.replace.type' <<<"$out")"
  assert_eq "object" "$(jq -r '.result.tools[] | select(.name=="me") | .inputSchema.type' <<<"$out")"
  assert_eq "boolean" "$(jq -r '.result.tools[] | select(.name=="who") | .inputSchema.properties.json.type' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="who") | .inputSchema.properties.query.type' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="who") | .inputSchema.properties.scope.type' <<<"$out")"
  assert_eq "boolean" "$(jq -r '.result.tools[] | select(.name=="doctor") | .inputSchema.properties.no_start.type' <<<"$out")"
  assert_eq "integer" "$(jq -r '.result.tools[] | select(.name=="ask") | .inputSchema.properties.wait_seconds.type' <<<"$out")"
  assert_eq "integer" "$(jq -r '.result.tools[] | select(.name=="get_result") | .inputSchema.properties.wait_seconds.type' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="list_presets") | .inputSchema.properties.scope.type' <<<"$out")"
  assert_eq "boolean" "$(jq -r '.result.tools[] | select(.name=="list_presets") | .inputSchema.properties.validate.type' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="peek") | .inputSchema.properties.child.type' <<<"$out")"
  assert_eq "integer" "$(jq -r '.result.tools[] | select(.name=="peek") | .inputSchema.properties.lines.type' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="answer") | .inputSchema.properties.child.type' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="answer") | .inputSchema.properties.prompt_id.type' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="answer") | .inputSchema.properties.choice.type' <<<"$out")"
  assert_eq "false" "$(jq -r '.result.tools[] | select(.name=="answer") | .inputSchema.properties | has("keys")' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="steer") | .inputSchema.properties.child.type' <<<"$out")"
  assert_eq "string" "$(jq -r '.result.tools[] | select(.name=="steer") | .inputSchema.properties.body.type' <<<"$out")"
  assert_eq "boolean" "$(jq -r '.result.tools[] | select(.name=="stop") | .inputSchema.properties.abandon.type' <<<"$out")"
}

test_mcp_who_json_and_sigpipe_safety() {
  seed_mcp_herdr
  local bigbody out
  bigbody=$(awk 'BEGIN { for (i = 0; i < 200000; i++) printf "A" }')
  out=$(
    printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"who","arguments":{"body":"%s"}}}\n' "$bigbody"
    printf '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"who","arguments":{"json":true}}}\n'
  )
  out=$(printf '%s\n' "$out" | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp)

  # Q28: additionalProperties:false rejects unknown `body` with controlled validation error (no crash/SIGPIPE),
  # and the following valid `who {json:true}` succeeds on the same MCP process.
  assert_eq "true" "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.isError')" "unknown who.body must be rejected cleanly"
  assert_eq "invalid_argument" "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.structuredContent.error.code')"
  assert_eq "false" "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.result.isError')"
  assert_eq "true" "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.result.structuredContent.ok')"
  assert_contains "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.result.content[0].text')" '"pane_id": "w1:p2"'
}

test_mcp_argument_validation_and_injection_safety() {
  seed_mcp_herdr
  local pwn_marker="$TEST_SANDBOX/pwned"
  local out
  out=$(
    cat <<EOF | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"reply","arguments":{"to":"db","body":"hi"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"spawn","arguments":{"kind":"codex","args":"--model o3"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nonexistent","arguments":{}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","subject":"","body":"hello"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"card","arguments":{"name":"安全","full_name":"","role":"audit"}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","subject":"x'\$(touch $pwn_marker)","body":"literal \$(touch $pwn_marker) \`id\`"}}}
EOF
  )

  # id 1: reply missing re -> clean isError, no bash line leak
  assert_eq "true" "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.isError')"
  assert_contains "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.content[0].text')" 'requires a non-empty string "re"'
  assert_not_contains "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.content[0].text')" "line "

  # id 2: spawn non-array args -> clear isError, NOT unknown tool
  assert_eq "true" "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.result.isError')"
  assert_contains "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.result.content[0].text')" "args must be an array"

  # id 3: unknown tool -> JSON-RPC -32602
  assert_eq "-32602" "$(printf '%s\n' "$out" | sed -n '3p' | jq -r '.error.code')"

  # id 4 & 5: empty optional strings treated as omitted; card returns Q20 structuredContent
  assert_eq "false" "$(printf '%s\n' "$out" | sed -n '4p' | jq -r '.result.isError')"
  assert_eq "false" "$(printf '%s\n' "$out" | sed -n '5p' | jq -r '.result.isError')"
  assert_eq "true" "$(printf '%s\n' "$out" | sed -n '5p' | jq -r '.result.structuredContent.ok')"
  assert_eq "安全" "$(printf '%s\n' "$out" | sed -n '5p' | jq -r '.result.structuredContent.data.short')"

  # id 6: shell metacharacters delivered literally, never executed
  assert_eq "false" "$(printf '%s\n' "$out" | sed -n '6p' | jq -r '.result.isError')"
  [ ! -e "$pwn_marker" ] || fail "command substitution executed!"
  assert_contains "$(cat "$MOCK_STATE/last_prompt")" "literal \$(touch $pwn_marker)"
}

test_mcp_codex_thread_id_and_hc_spawn_block() {
  seed_mcp_herdr
  # HERDR_PANE_ID belongs to w1:p1 ("web"), but x-codex-turn-metadata names thread-999 ("worker" on w1:p3).
  local out
  out=$(printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tell","arguments":{"to":"db","body":"from codex"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-999"}}}}' \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp)
  assert_eq "false" "$(jq -r '.result.isError' <<<"$out")"
  assert_eq "true" "$(jq -r '.result.structuredContent.ok' <<<"$out")"
  assert_eq "delivered" "$(jq -r '.result.structuredContent.data.delivery' <<<"$out")"
  assert_contains "$(cat "$MOCK_STATE/last_prompt")" "from=worker"

  # In hc mode, MCP spawn with kind=sh must be rejected
  install_mock_hc
  cat >"$MOCK_STATE/terminals.json" <<'EOF'
{"result":{"terminals":[{"address":"t1","name":"t1","state":"live","reported":true,"turn":1,"cwd":"/tmp","foreground":{"name":"codex"},"status":{"app":"codex","state":"working"},"labels":{"patmat.name":"cx"}}]}}
EOF
  out=$(printf '%s\n' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"spawn","arguments":{"kind":"sh","args":["-c","id"]}}}' \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=0 HC_TERMINAL_ID=t1 "$PATMAT" mcp)
  assert_eq "true" "$(jq -r '.result.isError' <<<"$out")"
  assert_contains "$(jq -r '.result.content[0].text' <<<"$out")" "Unsupported agent kind"
}

test_mcp_log_file_and_version() {
  seed_mcp_herdr
  local logfile="$TEST_SANDBOX/mcp.log" out sentinel="SECRET_BODY_SENTINEL_98765"
  out=$(
    printf '%s\n%s\n%s\n' \
      '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
      '{"jsonrpc":"2.0","id":2,"method":"ping"}' \
      "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"tell\",\"arguments\":{\"to\":\"db\",\"body\":\"$sentinel\"}}}" \
      | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 PATMAT_MCP_LOG="$logfile" "$PATMAT" mcp
  )
  # stdout must remain valid JSON-RPC only, with real serverInfo.version
  local repo_ver
  repo_ver=$(awk -F= '/^VERSION=/{print $2; exit}' "$REPO_ROOT/scripts/patmat")
  assert_eq "$repo_ver" "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.serverInfo.version')"
  assert_eq "2" "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.id')"
  assert_eq "false" "$(printf '%s\n' "$out" | sed -n '3p' | jq -r '.result.isError')"
  # Q10 & board #25 Q2: log file must record redacted direction/method metadata and NEVER leak raw frames or bodies
  local log_content
  log_content=$(cat "$logfile")
  assert_contains "$log_content" '"direction":"in"'
  assert_contains "$log_content" '"direction":"out"'
  assert_contains "$log_content" '"method":"initialize"'
  assert_contains "$log_content" '"method":"ping"'
  assert_not_contains "$log_content" "$sentinel" "redacted MCP log must never leak message body"
  assert_not_contains "$log_content" '"jsonrpc":"2.0"' "redacted MCP log must not dump raw JSON-RPC frames"
}

test_mcp_and_cli_result_query_and_wait() {
  seed_mcp_herdr
  local ask_out ask_id rep_out res_mcp res_cli
  ask_out=$(printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","subject":"Check idx","body":"Verify index"}}}' \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp)
  assert_eq "false" "$(jq -r '.result.isError' <<<"$ask_out")"
  ask_id=$(jq -r '.result.structuredContent.data.id' <<<"$ask_out")
  [ -n "$ask_id" ] && [ "$ask_id" != "null" ] || fail "expected ask id from MCP ask"

  # FIX-10.7: transition requester `web@w1:p1` to idle with empty input before reply arrives so
  # synchronous notification delivery succeeds immediately.
  set_mcp_herdr_status "w1:p1" "idle"
  rep_out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p2 \
    "$PATMAT" reply "$ask_id" <<<'Index verified.')
  assert_contains "$rep_out" "Delivered reply $ask_id"

  res_mcp=$(printf '%s\n' \
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_result\",\"arguments\":{\"id\":\"$ask_id\",\"wait_seconds\":5}}}" \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp)
  assert_eq "false" "$(jq -r '.result.isError' <<<"$res_mcp")"
  assert_eq "answered" "$(jq -r '.result.structuredContent.data.answer' <<<"$res_mcp")"
  assert_eq "unverified" "$(jq -r '.result.structuredContent.data.acceptance' <<<"$res_mcp")"
  assert_eq "Index verified." "$(jq -r '.result.structuredContent.data.reply.body' <<<"$res_mcp")"

  res_cli=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
    "$PATMAT" result "$ask_id" --json)
  assert_eq "true" "$(jq -r '.ok' <<<"$res_cli")"
  assert_eq "Index verified." "$(jq -r '.data.reply.body' <<<"$res_cli")"
}

test_mcp_me_and_who_filters() {
  seed_mcp_herdr
  local out
  out=$(
    printf '%s\n%s\n%s\n' \
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"me","arguments":{}}}' \
      '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"who","arguments":{"query":"数据","peers":true}}}' \
      '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"who","arguments":{"peers":true,"mine":true}}}' \
      | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 "$PATMAT" mcp
  )
  assert_eq "false" "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.isError')" "MCP me must succeed"
  assert_eq "w1:p1" "$(printf '%s\n' "$out" | sed -n '1p' | jq -r '.result.structuredContent.data.pane_id')"
  assert_eq "false" "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.result.isError')" "MCP filtered who must succeed"
  assert_eq "w1:p2" "$(printf '%s\n' "$out" | sed -n '2p' | jq -r '.result.structuredContent.data.matches[0].pane_id')"
  assert_eq "true" "$(printf '%s\n' "$out" | sed -n '3p' | jq -r '.result.isError')" "MCP peers+mine conflict must fail"
  assert_eq "invalid_argument" "$(printf '%s\n' "$out" | sed -n '3p' | jq -r '.result.structuredContent.error.code')"
}

test_mcp_restricted_private_relay_and_host_forbid_and_redacted_log() {
  seed_mcp_herdr
  cat >"$PATMAT_CONFIG_DIR/config.toml" <<'EOF'
[relay]
enabled = true
allowed_hosts = ["herdr"]
EOF
  chmod 600 "$PATMAT_CONFIG_DIR/config.toml"

  PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" "$PATMAT" daemon start --json >/dev/null
  local mac_key
  mac_key=$(jq -r '.mac_key_hex' "$PATMAT_STATE_DIR/relay/relay.json")
  [ "${#mac_key}" -eq 64 ] || fail "expected 64-hex relay mac_key_hex"

  local log_file="$TEST_SANDBOX/mcp-relay.log"
  local sentinel="MCP_RELAY_BODY_SENTINEL_7c2e9f1a"
  local ask_out ask_id rep_out res_out
  ask_out=$(printf '%s\n' \
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"ask\",\"arguments\":{\"to\":\"db\",\"subject\":\"RelayCheck\",\"body\":\"$sentinel\"}}}" \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
      PATMAT_TEST_RESTRICT_DIRECT_IPC=1 PATMAT_MCP_LOG="$log_file" "$PATMAT" mcp)
  assert_eq "false" "$(jq -r '.result.isError' <<<"$ask_out")" "restricted MCP ask over host-permitted relay must succeed"
  ask_id=$(jq -r '.result.structuredContent.data.id' <<<"$ask_out")
  [ -n "$ask_id" ] && [ "$ask_id" != "null" ] || fail "expected ask id from restricted MCP relay ask"

  # FIX-10.7: requester `web@w1:p1` transitions to idle before reply arrives over relay.
  set_mcp_herdr_status "w1:p1" "idle"
  rep_out=$(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p2 \
    PATMAT_TEST_RESTRICT_DIRECT_IPC=1 "$PATMAT" reply "$ask_id" <<<"Reply_$sentinel")
  assert_contains "$rep_out" "Delivered reply $ask_id"

  res_out=$(printf '%s\n' \
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_result\",\"arguments\":{\"id\":\"$ask_id\",\"wait_seconds\":2}}}" \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
      PATMAT_TEST_RESTRICT_DIRECT_IPC=1 PATMAT_MCP_LOG="$log_file" "$PATMAT" mcp)
  assert_eq "false" "$(jq -r '.result.isError' <<<"$res_out")"
  assert_eq "Reply_$sentinel" "$(jq -r '.result.structuredContent.data.reply.body' <<<"$res_out")"

  local mcp_log daemon_log
  mcp_log=$(cat "$log_file")
  daemon_log=$(cat "$PATMAT_STATE_DIR/logs/daemon.log")
  assert_not_contains "$mcp_log" "$sentinel" "MCP log must not leak message body"
  assert_not_contains "$mcp_log" "$mac_key" "MCP log must not leak relay HMAC key"
  assert_not_contains "$daemon_log" "$sentinel" "daemon log must not leak message body"
  assert_not_contains "$daemon_log" "$mac_key" "daemon log must not leak relay HMAC key"

  # Restart with relay forbidden (removed config) -> restricted MCP MUST fail explicitly with not_authorized.
  PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" "$PATMAT" daemon stop --json >/dev/null
  rm -f "$PATMAT_CONFIG_DIR/config.toml"
  PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" "$PATMAT" daemon start --json >/dev/null

  local forbid_out
  forbid_out=$(printf '%s\n' \
    '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"who","arguments":{}}}' \
    | PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HERDR_ENV=1 HERDR_PANE_ID=w1:p1 \
      PATMAT_TEST_RESTRICT_DIRECT_IPC=1 "$PATMAT" mcp)
  assert_eq "true" "$(jq -r '.result.isError' <<<"$forbid_out")" "restricted MCP when host forbids relay must fail"
  assert_eq "not_authorized" "$(jq -r '.result.structuredContent.error.code' <<<"$forbid_out")"
}

echo "Running MCP server tests..."
run_test "mcp_resilience_and_protocol" test_mcp_resilience_and_protocol
run_test "mcp_tools_list_env_gating" test_mcp_tools_list_env_gating
run_test "mcp_who_json_and_sigpipe_safety" test_mcp_who_json_and_sigpipe_safety
run_test "mcp_argument_validation_and_injection_safety" test_mcp_argument_validation_and_injection_safety
run_test "mcp_codex_thread_id_and_hc_spawn_block" test_mcp_codex_thread_id_and_hc_spawn_block
run_test "mcp_log_file_and_version" test_mcp_log_file_and_version
run_test "mcp_and_cli_result_query_and_wait" test_mcp_and_cli_result_query_and_wait
run_test "mcp_me_and_who_filters" test_mcp_me_and_who_filters
run_test "mcp_restricted_private_relay_and_host_forbid_and_redacted_log" test_mcp_restricted_private_relay_and_host_forbid_and_redacted_log

printf 'MCP tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
