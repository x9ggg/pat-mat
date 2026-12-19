#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/helpers.sh
. "$(dirname "${BASH_SOURCE[0]}")/helpers.sh"

# Routing contract shared by both entries. The same mock sessions are reached through the CLI and
# through MCP tools, and every check looks only at what a user can observe: command output, MCP text,
# and which pane or terminal the host was asked to write into (the mock's deliveries file). Nothing
# here depends on how scripts/patmat talks to a host, so the checks carry over when the Daemon (#6)
# takes over the host calls.

HOST=""          # herdr | hc, set by use_herdr / use_hc
EXTRA_ENV=()     # extra VAR=value for the next via / who_via call
MCP_THREAD=""    # Codex thread id an MCP call carries in _meta, or empty

use_herdr() {
  HOST=herdr
  install_mock_herdr
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{"result":{"agents":[
  {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp/web","tab_id":"t1","state_change_seq":3,"agent_session":{"value":"sess-r-1"},"tokens":{"name":"web","short":"前端","role":"Web UI"}},
  {"pane_id":"w1:p2","name":"db","agent":"codex","agent_status":"idle","cwd":"/tmp/db","tab_id":"t2","state_change_seq":5,"agent_session":{"value":"sess-r-2"},"tokens":{"name":"db","short":"数据库","role":"SQL"}},
  {"pane_id":"w1:p5","name":"rev-a","agent":"claude","agent_status":"idle","cwd":"/tmp/a","tab_id":"t5","state_change_seq":1,"agent_session":{"value":"sess-r-5"},"tokens":{"name":"rev-a","short":"审查"}},
  {"pane_id":"w1:p6","name":"rev-b","agent":"grok","agent_status":"idle","cwd":"/tmp/b","tab_id":"t6","state_change_seq":1,"agent_session":{"value":"sess-r-6"},"tokens":{"name":"rev-b","short":"审查"}}
]}}
EOF
  ASKER=web ASKER_PANE=w1:p1 PEER=db PEER_PANE=w1:p2 PEER_SHORT=数据库 OTHER_PANE=w1:p5
  SHELL_PANE=w1:p9 # a plain shell: herdr lists no agent there
}

use_hc() {
  HOST=hc
  install_mock_hc
  local now_ms
  now_ms=$(($(date +%s) * 1000))
  cat >"$MOCK_STATE/terminals.json" <<EOF
{"result":{"terminals":[
  {"address":"t1","name":"t1","state":"live","reported":true,"turn":2,"pid":1001,"created_ms":1700000001000,"cwd":"/tmp/app","foreground":{"name":"claude","cwd":"/tmp/app"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"app","patmat.short":"主控","patmat.doing":"协调","patmat.doing_at":"$now_ms"}},
  {"address":"t2","name":"t2","state":"live","reported":true,"turn":4,"pid":1002,"created_ms":1700000002000,"cwd":"/tmp/api","foreground":{"name":"codex","cwd":"/tmp/api"},"status":{"app":"codex","state":"idle"},"labels":{"patmat.name":"api","patmat.short":"后端"}},
  {"address":"t3","name":"t3","state":"live","reported":false,"turn":1,"pid":1003,"created_ms":1700000003000,"cwd":"/tmp/ghost","foreground":{"name":"-zsh","cwd":"/tmp/ghost"},"status":null,"labels":{"patmat.name":"ghost-shell","patmat.short":"已退出"}},
  {"address":"t5","name":"t5","state":"live","reported":true,"turn":1,"pid":1005,"created_ms":1700000005000,"cwd":"/tmp/a","foreground":{"name":"claude"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"dup"}},
  {"address":"t6","name":"t6","state":"live","reported":true,"turn":1,"pid":1006,"created_ms":1700000006000,"cwd":"/tmp/b","foreground":{"name":"grok"},"status":{"app":"grok","state":"idle"},"labels":{"patmat.name":"dup"}}
]}}
EOF
  ASKER=app ASKER_PANE=t1 PEER=api PEER_PANE=t2 PEER_SHORT=后端 OTHER_PANE=t5
  SHELL_PANE=t3 # an agent left a card here, then the terminal went back to zsh
}

# host_env <pane>: ENV_ARGS for a caller in <pane>, with nothing inherited from the shell running the tests.
host_env() {
  ENV_ARGS=(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" CODEX_THREAD_ID= PATMAT_MCP_LOG=)
  if [ "$HOST" = herdr ]; then
    ENV_ARGS+=(HERDR_ENV=1 HERDR_PANE_ID="$1" HC_TERMINAL_ID=)
  else
    ENV_ARGS+=(HERDR_ENV=0 HERDR_PANE_ID= HC_TERMINAL_ID="$1")
  fi
  ENV_ARGS+=(${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"})
}

# mcp_request <tool> <arguments json>: one tools/call line; carries MCP_THREAD the way Codex does.
mcp_request() {
  jq -cn --arg name "$1" --argjson args "$2" --arg thread "$MCP_THREAD" '{jsonrpc: "2.0", id: 41, method: "tools/call",
    params: ({name: $name, arguments: $args} + (if $thread == "" then {} else {_meta: {"x-codex-turn-metadata": {thread_id: $thread}}} end))}'
}

# mcp_result <response line>: OUT = the tool's text, RC = 1 when it reported isError.
mcp_result() {
  OUT=$(jq -r '.result.content[0].text' <<<"$1")
  RC=0
  [ "$(jq -r '.result.isError' <<<"$1")" = false ] || RC=1
  assert_eq 41 "$(jq -r '.id' <<<"$1")" "MCP answers with the JSON-RPC id of the call, not the ask id"
}

# via <cli|mcp> <pane> <ask|reply|tell> <target> [re]: run one message command from <pane> with the
# body on stdin. OUT is the user-visible result, RC 0 on success.
via() {
  local entry=$1 pane=$2 cmd=$3 to=$4 re=${5:-} body args
  body=$(cat)
  host_env "$pane"
  OUT="" RC=0
  if [ "$entry" = cli ]; then
    if [ "$cmd" = reply ]; then
      OUT=$(env "${ENV_ARGS[@]}" "$PATMAT" reply "$to" --re "$re" <<<"$body" 2>&1) || RC=$?
    else
      OUT=$(env "${ENV_ARGS[@]}" "$PATMAT" "$cmd" "$to" <<<"$body" 2>&1) || RC=$?
    fi
    return 0
  fi
  if [ "$cmd" = reply ]; then
    args=$(jq -cn --arg to "$to" --arg re "$re" --arg body "$body" '{to: $to, re: $re, body: $body}')
  else
    args=$(jq -cn --arg to "$to" --arg body "$body" '{to: $to, body: $body}')
  fi
  mcp_result "$(mcp_request "$cmd" "$args" | env "${ENV_ARGS[@]}" "$PATMAT" mcp)"
}

# who_via <cli|mcp> <pane> [--json]: the roster as the caller in <pane> sees it, in OUT.
who_via() {
  local entry=$1 pane=$2 json=${3:-}
  host_env "$pane"
  if [ "$entry" = cli ]; then
    OUT=$(env "${ENV_ARGS[@]}" "$PATMAT" who ${json:+--json})
  else
    mcp_result "$(mcp_request who "$(if [ -n "$json" ]; then printf '{"json":true}'; else printf '{}'; fi)" | env "${ENV_ARGS[@]}" "$PATMAT" mcp)"
  fi
}

deliveries() {
  if [ -f "$MOCK_STATE/deliveries" ]; then wc -l <"$MOCK_STATE/deliveries" | tr -d ' '; else printf '0'; fi
}

# last_delivery <pane|text>: where the host last wrote, or what.
last_delivery() {
  tail -1 "$MOCK_STATE/deliveries" | jq -r ".$1"
}

# ask_from <cli|mcp> <pane> <target> <expected sender> <expected sender pane> <expected target pane>:
# ask and check the id, the delivery and the reply address end to end. Sets ASK_ID and REPLY_TO
# (the reply address as the recipient reads it).
ask_from() {
  local entry=$1 pane=$2 to=$3 sender=$4 sender_pane=$5 target_pane=$6 n text
  n=$(deliveries)
  via "$entry" "$pane" ask "$to" <<<"ask via $entry to $to"
  assert_eq 0 "$RC" "ask via $entry to $to failed: $OUT" || return 1
  ASK_ID=$(sed -n 's/^Delivered ask \([^ ]*\) → .*/\1/p' <<<"$OUT")
  [[ "$ASK_ID" =~ ^${sender}-[0-9a-f]{32}$ ]] || fail "ask via $entry: id [$ASK_ID] is not ${sender}-<32 hex> (Q14) in: $OUT"
  assert_eq $((n + 1)) "$(deliveries)" "ask via $entry to $to: exactly one delivery"
  assert_eq "$target_pane" "$(last_delivery pane)" "ask via $entry to $to: delivered pane"
  text=$(last_delivery text)
  assert_contains "$(head -1 <<<"$text")" "[pat&mat ask $ASK_ID] from=$sender (" "ask via $entry: header"
  assert_contains "$(head -1 <<<"$text")" " · $sender_pane)" "ask via $entry: sender pane in header"
  assert_contains "$text" "(to=$sender@$sender_pane, re=$ASK_ID)" "ask via $entry: MCP reply hint"
  assert_contains "$text" "patmat reply $sender@$sender_pane --re $ASK_ID" "ask via $entry: CLI reply hint"
  assert_contains "$OUT" "starting with \"[pat&mat reply $ASK_ID]\"" "ask via $entry: promised reply marker"
  REPLY_TO=$(sed -n 's/.*(to=\([^,]*\), re=.*/\1/p' <<<"$text")
}

# set_pane_status <pane> <status>: update simulated host agent status (FIX-10.7 input-protection sync tests).
set_pane_status() {
  local pane=$1 status=$2 tmp="$TEST_SANDBOX/pane-status.tmp"
  if [ "$HOST" = herdr ]; then
    jq --arg p "$pane" --arg s "$status" \
      '.result.agents |= map(if .pane_id == $p then .agent_status = $s else . end)' \
      "$MOCK_STATE/agents.json" >"$tmp"
    mv "$tmp" "$MOCK_STATE/agents.json"
  else
    jq --arg p "$pane" --arg s "$status" \
      '.result.terminals |= map(if .address == $p then .status.state = $s else . end)' \
      "$MOCK_STATE/terminals.json" >"$tmp"
    mv "$tmp" "$MOCK_STATE/terminals.json"
  fi
}

# reply_from <cli|mcp> <pane> <replier> <expected landing pane>: answer ASK_ID at REPLY_TO.
reply_from() {
  local entry=$1 pane=$2 replier=$3 landing=$4 n
  # FIX-10.7: requester finishes its turn (`idle` + empty input) before reply arrives so
  # synchronous reply notification delivers immediately.
  set_pane_status "$landing" "idle"
  n=$(deliveries)
  via "$entry" "$pane" reply "$REPLY_TO" "$ASK_ID" <<<"reply via $entry"
  assert_eq 0 "$RC" "reply via $entry failed: $OUT" || return 1
  assert_contains "$OUT" "Delivered reply $ASK_ID → " "reply via $entry: result"
  assert_eq $((n + 1)) "$(deliveries)" "reply via $entry: exactly one delivery"
  assert_eq "$landing" "$(last_delivery pane)" "reply via $entry lands back in the asker's pane"
  assert_contains "$(head -1 <<<"$(last_delivery text)")" "[pat&mat reply $ASK_ID] from=$replier (" "reply via $entry: header"
}

# refused <cli|mcp> <pane> <ask|reply|tell> <target> <expected error>: fails with the error, no delivery.
refused() {
  local entry=$1 pane=$2 cmd=$3 to=$4 want=$5 n re=""
  [ "$cmd" != reply ] || re=web-00000a
  n=$(deliveries)
  via "$entry" "$pane" "$cmd" "$to" "$re" <<<"must not arrive"
  [ "$RC" -ne 0 ] || { fail "$cmd via $entry to $to must fail"; return 1; }
  assert_contains "$OUT" "$want" "$cmd via $entry to $to"
  assert_eq "$n" "$(deliveries)" "$cmd via $entry to $to must deliver nothing"
}

check_who_parity() {
  local cli
  who_via cli "$ASKER_PANE" --json
  cli=$OUT
  who_via mcp "$ASKER_PANE" --json
  assert_eq 0 "$RC" "MCP who --json failed"
  assert_eq "$cli" "$OUT" "who --json: CLI and MCP list the same roster"
  who_via cli "$ASKER_PANE"
  cli=$OUT
  assert_contains "$cli" "$ASKER " "who lists the caller"
  assert_contains "$(grep "(me)" <<<"$cli")" "$ASKER" "who marks the caller's own row"
  who_via mcp "$ASKER_PANE"
  assert_eq "$cli" "$OUT" "who: CLI and MCP render the same rows and the same (me)"
}

check_round_trips() {
  local a r form
  # Every pairing of entries: an ask from one, its reply from the other, lands back where it started.
  for a in cli mcp; do
    for r in cli mcp; do
      ask_from "$a" "$ASKER_PANE" "$PEER" "$ASKER" "$ASKER_PANE" "$PEER_PANE" || return 1
      reply_from "$r" "$PEER_PANE" "$PEER" "$ASKER_PANE" || return 1
    done
  done
  # Chinese label, pane id and fullname@pane reach the same agent from either entry.
  for form in "$PEER_SHORT" "$PEER_PANE" "$PEER@$PEER_PANE"; do
    for a in cli mcp; do
      ask_from "$a" "$ASKER_PANE" "$form" "$ASKER" "$ASKER_PANE" "$PEER_PANE" || return 1
    done
  done
  # Q15 ID-only CLI (`patmat reply <id>`) and ID-only MCP refusal (`{re, body, refuse: true}`)
  local id_cli id_mcp n
  ask_from cli "$ASKER_PANE" "$PEER" "$ASKER" "$ASKER_PANE" "$PEER_PANE" || return 1
  id_cli=$ASK_ID
  set_pane_status "$ASKER_PANE" "idle"
  host_env "$PEER_PANE"
  n=$(deliveries)
  OUT=$(env "${ENV_ARGS[@]}" "$PATMAT" reply "$id_cli" <<<'id-only cli answer' 2>&1) || fail "ID-only CLI reply failed: $OUT"
  assert_contains "$OUT" "Delivered reply $id_cli → " "ID-only CLI reply"
  assert_eq $((n + 1)) "$(deliveries)" "ID-only CLI reply delivers once"
  assert_eq "$ASKER_PANE" "$(last_delivery pane)" "ID-only CLI reply lands in asker's pane"

  ask_from mcp "$ASKER_PANE" "$PEER" "$ASKER" "$ASKER_PANE" "$PEER_PANE" || return 1
  id_mcp=$ASK_ID
  set_pane_status "$ASKER_PANE" "idle"
  host_env "$PEER_PANE"
  n=$(deliveries)
  mcp_result "$(mcp_request reply "$(jq -cn --arg re "$id_mcp" '{re: $re, body: "refused via mcp", refuse: true}')" | env "${ENV_ARGS[@]}" "$PATMAT" mcp)"
  assert_eq 0 "$RC" "ID-only MCP refusal failed: $OUT"
  assert_contains "$OUT" "Delivered reply $id_mcp → " "ID-only MCP refusal"
  assert_eq $((n + 1)) "$(deliveries)" "ID-only MCP refusal delivers once"
  assert_eq "$ASKER_PANE" "$(last_delivery pane)" "ID-only MCP refusal lands in asker's pane"
  assert_contains "$(last_delivery text)" "refusal reply" "ID-only MCP refusal marks refusal in envelope"
}

test_herdr_cli_and_mcp_route_alike() {
  use_herdr
  check_who_parity
  check_round_trips
}

test_hc_cli_and_mcp_route_alike() {
  use_hc
  check_who_parity
  check_round_trips
}

check_no_misdelivery() {
  local e
  for e in cli mcp; do
    # A plain shell would run the message as commands.
    refused "$e" "$ASKER_PANE" ask "$SHELL_PANE" "is not on the roster"
    refused "$e" "$ASKER_PANE" tell "nobody@$SHELL_PANE" "is not on the roster"
    # fullname@pane where that pane now holds someone else.
    refused "$e" "$ASKER_PANE" ask "someone@$PEER_PANE" "Pane $PEER_PANE is now $PEER, not someone"
    # Q29: unrecorded legacy 6-hex ask ID is rejected with legacy_unlinked and zero delivery.
    refused "$e" "$ASKER_PANE" reply "someone@$PEER_PANE" "legacy_unlinked"
    # Ambiguous names never pick one.
    refused "$e" "$ASKER_PANE" ask "$AMBIGUOUS" "$AMBIGUOUS_ERR"
  done
  # Real recorded ask: wrong/ambiguous explicit target on reply -> target_mismatch (zero delivery).
  ask_from cli "$ASKER_PANE" "$PEER" "$ASKER" "$ASKER_PANE" "$PEER_PANE" || return 1
  local recorded_id=$ASK_ID n
  for e in cli mcp; do
    n=$(deliveries)
    via "$e" "$PEER_PANE" reply "someone@$ASKER_PANE" "$recorded_id" <<<"wrong target"
    [ "$RC" -ne 0 ] || fail "reply via $e with mismatched target must fail"
    assert_contains "$OUT" "target_mismatch" "reply via $e mismatched target"
    assert_eq "$n" "$(deliveries)" "mismatched reply via $e must deliver nothing"

    via "$e" "$PEER_PANE" reply "$AMBIGUOUS" "$recorded_id" <<<"ambiguous target"
    [ "$RC" -ne 0 ] || fail "reply via $e with ambiguous wrong target must fail"
    assert_contains "$OUT" "target_mismatch" "reply via $e ambiguous wrong target"
    assert_eq "$n" "$(deliveries)" "ambiguous wrong reply via $e must deliver nothing"
  done
  # A recipient stopped at a prompt does not get the text typed into that prompt; under Phase 3 #39
  # AC2 + #40 AC1, CLI (`$ASKER_PANE`) defers (`target_blocked`), a duplicate from the same sender
  # returns `pending_slot_occupied` (0 deliveries), and a distinct sender (`$OTHER_PANE`) via MCP
  # queues behind it (`queue_ahead`, 0 deliveries)!
  printf 'blocked\n' >"$MOCK_STATE/$BLOCK_FILE"
  n=$(deliveries)
  via cli "$ASKER_PANE" ask "$PEER" <<<"should defer while blocked"
  assert_eq 0 "$RC" "ask via cli to blocked $PEER must queue durably (#39 AC2): $OUT"
  assert_contains "$OUT" "Queued ask " "ask via cli to blocked $PEER must report queued"
  assert_contains "$OUT" "target_blocked" "ask via cli to blocked $PEER must report target_blocked"
  assert_eq "$n" "$(deliveries)" "blocked $PEER via cli must receive zero deliveries"

  via mcp "$ASKER_PANE" ask "$PEER" <<<"duplicate from same sender"
  [ "$RC" -ne 0 ] || fail "duplicate ask from same sender while queued must fail (#40 AC1)"
  assert_contains "$OUT" "pending_slot_occupied" "duplicate ask from same sender must report pending_slot_occupied"
  assert_eq "$n" "$(deliveries)" "duplicate ask must deliver nothing"

  via mcp "$OTHER_PANE" ask "$PEER" <<<"second peer should defer behind queue"
  assert_eq 0 "$RC" "ask via mcp from distinct peer to blocked $PEER must queue durably (#39 AC2): $OUT"
  assert_contains "$OUT" "Queued ask " "ask via mcp to blocked $PEER must report queued"
  assert_contains "$OUT" "queue_ahead" "ask via mcp to blocked $PEER must report queue_ahead"
  assert_eq "$n" "$(deliveries)" "blocked $PEER via mcp must receive zero deliveries"
  # Q18: when the original requester is idle (passes FIX-10 pre-send protection) and the host
  # rejects prompt delivery (`prompt_mode=blocked` / `send_mode=blocked`), reply STILL commits
  # durably (exit 0) with a warning and delivers ZERO prompts into the blocked pane!
  set_pane_status "$ASKER_PANE" "idle"
  n=$(deliveries)
  via cli "$PEER_PANE" reply "$ASKER@$ASKER_PANE" "$recorded_id" <<<"saved while asker blocked"
  assert_eq 0 "$RC" "reply with blocked requester must still commit durably (Q18): $OUT"
  assert_contains "$OUT" "Saved reply $recorded_id. Notification failed." "Q18 blocked notification warning"
  assert_eq "$n" "$(deliveries)" "blocked requester must receive zero notification deliveries"
}

test_herdr_no_misdelivery() {
  use_herdr
  AMBIGUOUS=审查 AMBIGUOUS_ERR="multiple agents have --name 审查" BLOCK_FILE=prompt_mode
  check_no_misdelivery
}

test_hc_no_misdelivery() {
  use_hc
  AMBIGUOUS=dup AMBIGUOUS_ERR="multiple agents are named dup" BLOCK_FILE=send_mode
  check_no_misdelivery
  # Both agents named dup are still reachable one by one through fullname@terminal.
  # Unblock `send_mode` and let the 2 queued `api` asks drain cleanly (merged batch -> 2nd t2 delivery) before checking `dup@t6`.
  printf 'started\n' >"$MOCK_STATE/send_mode"
  local i=0
  while [ "$(grep -c '"pane":"t2"' "$MOCK_STATE/deliveries" 2>/dev/null || true)" -lt 2 ] && [ "$i" -lt 100 ]; do
    sleep 0.05
    i=$((i + 1))
  done
  ask_from mcp t1 dup@t6 app t1 t6
}

seed_codex_panes() {
  # Codex sessions cx-a (w1:p3) and cx-b (w1:p4) share one command process that inherited w1:p3.
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{"result":{"agents":[
  {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp/web","tab_id":"t1","state_change_seq":1,"agent_session":{"value":"sess-cx-1"},"tokens":{"name":"web"}},
  {"pane_id":"w1:p2","name":"db","agent":"codex","agent_status":"idle","cwd":"/tmp/db","tab_id":"t2","state_change_seq":1,"agent_session":{"value":"sess-cx-2"},"tokens":{"name":"db"}},
  {"pane_id":"w1:p3","name":"cx-a","agent":"codex","agent_status":"working","cwd":"/tmp/a","tab_id":"t3","state_change_seq":1,"agent_session":{"value":"sess-cx-3"},"tokens":{"name":"cx-a","sid":"thread-a"}},
  {"pane_id":"w1:p4","name":"cx-b","agent":"codex","agent_status":"working","cwd":"/tmp/b","tab_id":"t4","state_change_seq":1,"agent_session":{"value":"sess-cx-4"},"tokens":{"name":"cx-b","sid":"thread-b"}}
]}}
EOF
}

test_herdr_codex_shared_process_keeps_threads_apart() {
  use_herdr
  seed_codex_panes
  # CLI: thread B runs with thread A's inherited pane and still speaks, and is answered, as cx-b.
  EXTRA_ENV=(CODEX_THREAD_ID=thread-b)
  ask_from cli w1:p3 db cx-b w1:p4 w1:p2 || return 1
  EXTRA_ENV=()
  reply_from cli w1:p2 db w1:p4 || return 1

  # MCP: the server inherited thread A's pane and thread id; the thread named by each call wins.
  EXTRA_ENV=(CODEX_THREAD_ID=thread-a)
  MCP_THREAD=thread-b
  ask_from mcp w1:p3 db cx-b w1:p4 w1:p2 || return 1
  EXTRA_ENV=() MCP_THREAD=""
  reply_from mcp w1:p2 db w1:p4 || return 1

  # One MCP server process serving thread A, then thread B, then thread A again: no identity carries over.
  local reqs out line from
  reqs=$(MCP_THREAD=thread-a mcp_request ask '{"to":"db","body":"from a"}'
    MCP_THREAD=thread-b mcp_request ask '{"to":"db","body":"from b"}'
    MCP_THREAD=thread-a mcp_request tell '{"to":"db","body":"a again"}')
  EXTRA_ENV=(CODEX_THREAD_ID=thread-a)
  host_env w1:p3
  EXTRA_ENV=()
  : >"$MOCK_STATE/deliveries"
  out=$(printf '%s\n' "$reqs" | env "${ENV_ARGS[@]}" "$PATMAT" mcp)
  assert_eq 3 "$(jq -s 'map(select(.result.isError == false)) | length' <<<"$out")" "all three calls succeed"
  from=""
  while IFS= read -r line; do
    from="${from}$(jq -r '.text | split("\n")[0] | capture("\\] from=(?<f>[^ ]+) \\(.* · (?<p>[^ ]+)\\)$") | "\(.f)@\(.p)"' <<<"$line") "
  done <"$MOCK_STATE/deliveries"
  assert_eq "cx-a@w1:p3 cx-b@w1:p4 cx-a@w1:p3 " "$from" "each call speaks as its own thread"
  assert_contains "$(sed -n '2p' "$MOCK_STATE/deliveries")" "(to=cx-b@w1:p4, re=cx-b-" "thread B's reply address"
}

test_herdr_codex_first_claim_then_found_by_thread() {
  use_herdr
  cat >"$MOCK_STATE/agents.json" <<'EOF'
{"result":{"agents":[
  {"pane_id":"w1:p2","name":"db","agent":"codex","agent_status":"idle","cwd":"/tmp/db","tab_id":"t2","state_change_seq":1,"agent_session":{"value":"sess-fc-2"},"tokens":{"name":"db"}},
  {"pane_id":"w1:p3","name":"cx-a","agent":"codex","agent_status":"idle","cwd":"/tmp/a","tab_id":"t3","state_change_seq":1,"agent_session":{"value":"sess-fc-3"},"tokens":{"name":"cx-a","sid":"thread-a"}},
  {"pane_id":"w1:p5","name":"cx-new","agent":"codex","agent_status":"working","cwd":"/tmp/new","tab_id":"t5","state_change_seq":1,"agent_session":{"value":"sess-fc-5"},"tokens":{}}
]}}
EOF
  # The only working Codex session is the caller: it claims w1:p5 for its thread.
  EXTRA_ENV=(CODEX_THREAD_ID=thread-new)
  ask_from cli w1:p3 db cx-new w1:p5 w1:p2 || return 1
  EXTRA_ENV=()
  assert_contains "$(cat "$MOCK_STATE/log")" "pane report-metadata w1:p5 --source patmat --token sid=thread-new --token name=cx-new"
  assert_eq "thread-new cx-new" "$(jq -r '.result.agents[] | select(.pane_id == "w1:p5") | "\(.tokens.sid) \(.tokens.name)"' "$MOCK_STATE/agents.json")"

  # Later cx-new is idle and w1:p3 is an unclaimed working Codex: the claim, not the activity, places the thread.
  local tmp="$TEST_SANDBOX/agents.tmp"
  jq '.result.agents |= map(if .pane_id == "w1:p5" then .agent_status = "idle" elif .pane_id == "w1:p3" then .agent_status = "working" | .tokens = {} else . end)' \
    "$MOCK_STATE/agents.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/agents.json"
  MCP_THREAD=thread-new
  ask_from mcp w1:p3 db cx-new w1:p5 w1:p2 || return 1
  MCP_THREAD=""
}

test_herdr_codex_unplaceable_thread_fails_closed() {
  use_herdr
  # Two unclaimed Codex sessions are working; the caller's thread could be either. Never fall back
  # to the inherited pane.
  local tmp="$TEST_SANDBOX/agents.tmp"
  seed_codex_panes
  jq '.result.agents |= map(if .agent == "codex" and .pane_id != "w1:p2" then .tokens = {name: .name} else . end)' "$MOCK_STATE/agents.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/agents.json"
  EXTRA_ENV=(CODEX_THREAD_ID=thread-c)
  refused cli w1:p3 ask db "Cannot tell which pane this Codex session is in"
  refused cli w1:p3 reply web@w1:p1 "Cannot tell which pane this Codex session is in"
  EXTRA_ENV=()
  MCP_THREAD=thread-c
  refused mcp w1:p3 ask db "Cannot tell which pane this Codex session is in"
  MCP_THREAD=""
  assert_not_contains "$(cat "$MOCK_STATE/log")" "report-metadata" "an unplaced thread claims no pane"
}

test_hc_codex_terminals_are_isolated() {
  use_hc
  # Mark `app` (t1) idle so `api` (t2) -> `app` (t1) delivers immediately under #39 AC2 input protection.
  local tmp="$TEST_SANDBOX/terminals.tmp"
  jq '.result.terminals |= map(if .address == "t1" then .status.state = "idle" else . end)' \
    "$MOCK_STATE/terminals.json" >"$tmp"
  mv "$tmp" "$MOCK_STATE/terminals.json"
  # In the Herdr app each terminal names itself in HC_TERMINAL_ID; a Codex thread id changes nothing on a Codex terminal.
  EXTRA_ENV=(CODEX_THREAD_ID=thread-x)
  ask_from cli t2 app api t2 t1 || return 1
  EXTRA_ENV=()
  reply_from cli t1 app t2 || return 1
  MCP_THREAD=thread-y
  ask_from mcp t2 app api t2 t1 || return 1
  MCP_THREAD=""
  EXTRA_ENV=()
  assert_not_contains "$(cat "$MOCK_STATE/log")" "patmat.sid" "no thread claim in the Herdr app"

  # A Codex sub-agent started through MCP gets its own command process there too.
  host_env t1
  mcp_result "$(mcp_request spawn '{"kind":"codex","cwd":"/tmp"}' | env "${ENV_ARGS[@]}" "$PATMAT" mcp)"
  assert_eq 0 "$RC" "MCP spawn codex: $OUT"
  assert_contains "$(grep '^run ' "$MOCK_STATE/log")" "-- codex --no-daemon -c check_for_update_on_startup=false"
}

test_mcp_outside_a_host_offers_and_delivers_nothing() {
  install_mock_herdr
  install_mock_hc
  local env_out out
  env_out=(PATH="$(mock_path)" MOCK_STATE="$MOCK_STATE" HOME="$MOCK_HOME" HERDR_ENV=0 HERDR_PANE_ID= HC_TERMINAL_ID= CODEX_THREAD_ID=)
  out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | env "${env_out[@]}" "$PATMAT" mcp)
  assert_eq 0 "$(jq '.result.tools | length' <<<"$out")" "no collaboration tools outside a host"
  # A client that calls a tool anyway gets an error and nothing is sent anywhere.
  mcp_result "$(mcp_request ask '{"to":"db","body":"hi"}' | env "${env_out[@]}" "$PATMAT" mcp)"
  assert_eq 1 "$RC" "ask outside a host must fail"
  assert_contains "$OUT" "Not inside herdr or the Herdr app"
  assert_eq 0 "$(deliveries)" "nothing delivered outside a host"
  [ ! -f "$MOCK_STATE/log" ] || fail "no host was called: $(cat "$MOCK_STATE/log")"
}

echo "Running CLI/MCP routing contract tests..."
run_test "herdr_cli_and_mcp_route_alike" test_herdr_cli_and_mcp_route_alike
run_test "hc_cli_and_mcp_route_alike" test_hc_cli_and_mcp_route_alike
run_test "herdr_no_misdelivery" test_herdr_no_misdelivery
run_test "hc_no_misdelivery" test_hc_no_misdelivery
run_test "herdr_codex_shared_process_keeps_threads_apart" test_herdr_codex_shared_process_keeps_threads_apart
run_test "herdr_codex_first_claim_then_found_by_thread" test_herdr_codex_first_claim_then_found_by_thread
run_test "herdr_codex_unplaceable_thread_fails_closed" test_herdr_codex_unplaceable_thread_fails_closed
run_test "hc_codex_terminals_are_isolated" test_hc_codex_terminals_are_isolated
run_test "mcp_outside_a_host_offers_and_delivers_nothing" test_mcp_outside_a_host_offers_and_delivers_nothing

printf 'routing contract tests: %d run, %d failed\n' "$TESTS_RUN" "$TESTS_FAILED"
[ "$TESTS_FAILED" -eq 0 ]
