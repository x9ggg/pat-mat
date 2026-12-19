#!/usr/bin/env bash
# Shared test helpers and stateful mock backends for pat-mat tests (Bash 3.2 compatible).
set -euo pipefail

REPO_ROOT=$(cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
# Used by test scripts sourcing this file.
# shellcheck disable=SC2034
PATMAT="$REPO_ROOT/scripts/patmat"
if [ -z "${PATMAT_BIN:-}" ] && [ -x "$REPO_ROOT/target/debug/patmat-rs" ]; then
  export PATMAT_BIN="$REPO_ROOT/target/debug/patmat-rs"
fi

TESTS_RUN=0
TESTS_FAILED=0
CURRENT_TEST=""
TEST_SANDBOX=""
TEST_SOCK_DIR=""

stop_sandbox_daemon() {
  if [ -n "${PATMAT_SOCKET:-}" ] && [ -S "$PATMAT_SOCKET" ] && [ -n "${PATMAT_BIN:-}" ] && [ -x "$PATMAT_BIN" ]; then
    # Verify this daemon runs in our isolated test namespace before stopping it (rulings Q28).
    local st=""
    st=$(PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$PATMAT_STATE_DIR" PATMAT_SOCKET="$PATMAT_SOCKET" PATMAT_CONFIG_DIR="${PATMAT_CONFIG_DIR:-}" \
      "$PATMAT_BIN" daemon status --json 2>/dev/null || true)
    if [ -n "$st" ] && jq -e --arg sock "$PATMAT_SOCKET" '.ok == true and .data.test_mode == true and .data.socket == $sock' <<<"$st" >/dev/null 2>&1; then
      PATMAT_TEST_MODE=1 PATMAT_STATE_DIR="$PATMAT_STATE_DIR" PATMAT_SOCKET="$PATMAT_SOCKET" PATMAT_CONFIG_DIR="${PATMAT_CONFIG_DIR:-}" \
        "$PATMAT_BIN" daemon stop >/dev/null 2>&1 || true
    fi
  fi
}

cleanup_sandbox() {
  stop_sandbox_daemon
  if [ -n "${TEST_SOCK_DIR:-}" ] && [ -d "$TEST_SOCK_DIR" ]; then
    rm -rf "$TEST_SOCK_DIR"
    TEST_SOCK_DIR=""
  fi
  if [ -n "${TEST_SANDBOX:-}" ] && [ -d "$TEST_SANDBOX" ]; then
    rm -rf "$TEST_SANDBOX"
    TEST_SANDBOX=""
  fi
}
trap cleanup_sandbox EXIT

short_tmp_base() {
  if [ -d /private/tmp ]; then
    printf '/private/tmp\n'
  else
    printf '/tmp\n'
  fi
}

new_sandbox() {
  cleanup_sandbox
  # Scrub inherited host/thread/MCP/install env so no test leaks the host shell's identity or paths (rulings Q28).
  unset HERDR_ENV HERDR_PANE_ID HERDR_SOCKET_PATH HERDR_WORKSPACE_ID HERDR_TAB_ID HERDR_BIN_PATH
  unset HC_TERMINAL_ID HC_TERMINAL_SOCKET HC_SCOPE HC_SESSION
  unset CODEX_THREAD_ID PATMAT_MCP_LOG PATMAT_CONFIG_DIR
  unset PATMAT_INSTALL_STATE_DIR HERDR_CONFIG_PATH HERDR_APP_HOME PATMAT_HOME PATMAT_REF PATMAT_DRY_RUN PATMAT_SHIM_PATH

  TEST_SANDBOX=$(mktemp -d -t patmat-test.XXXXXX)
  MOCK_BIN="$TEST_SANDBOX/bin"
  MOCK_HOME="$TEST_SANDBOX/home"
  MOCK_STATE="$TEST_SANDBOX/state"
  PATMAT_STATE_DIR="$TEST_SANDBOX/daemon-state"
  PATMAT_CONFIG_DIR="$TEST_SANDBOX/config"
  local short_tmp
  short_tmp=$(short_tmp_base)
  TEST_SOCK_DIR=$(mktemp -d "${short_tmp}/pmtest-XXXXXX")
  chmod 700 "$TEST_SOCK_DIR"
  PATMAT_SOCKET="$TEST_SOCK_DIR/d.sock"
  PATMAT_TEST_MODE=1
  export PATMAT_TEST_MODE PATMAT_STATE_DIR PATMAT_SOCKET PATMAT_CONFIG_DIR
  mkdir -p "$MOCK_BIN" "$MOCK_HOME" "$MOCK_STATE" "$PATMAT_STATE_DIR" "$PATMAT_CONFIG_DIR"
  chmod 700 "$PATMAT_STATE_DIR" "$PATMAT_CONFIG_DIR"
}

fail() {
  printf '  FAIL [%s]: %s\n' "$CURRENT_TEST" "$*" >&2
  TESTS_FAILED=$((TESTS_FAILED + 1))
  return 1
}

assert_eq() {
  local expected=$1 actual=$2 msg="${3:-values differ}"
  if [ "$expected" != "$actual" ]; then
    fail "$msg: expected [$expected], got [$actual]"
    return 1
  fi
}

assert_contains() {
  local haystack=$1 needle=$2 msg="${3:-substring not found}"
  case "$haystack" in
    *"$needle"*) return 0 ;;
    *) fail "$msg: expected [$haystack] to contain [$needle]"; return 1 ;;
  esac
}

assert_not_contains() {
  local haystack=$1 needle=$2 msg="${3:-unexpected substring found}"
  case "$haystack" in
    *"$needle"*) fail "$msg: expected [$haystack] NOT to contain [$needle]"; return 1 ;;
    *) return 0 ;;
  esac
}

run_test() {
  local name=$1 fn=$2
  CURRENT_TEST=$name
  TESTS_RUN=$((TESTS_RUN + 1))
  local before=$TESTS_FAILED
  new_sandbox
  if "$fn"; then
    if [ "$TESTS_FAILED" -eq "$before" ]; then
      printf '  ok   %s\n' "$name"
    fi
  else
    if [ "$TESTS_FAILED" -eq "$before" ]; then
      TESTS_FAILED=$((TESTS_FAILED + 1))
      printf '  FAIL [%s]: test function returned non-zero\n' "$name" >&2
    fi
  fi
}

# Build a clean PATH with our mock bin directory first, plus standard system tools and jq.
mock_path() {
  local jq_dir
  jq_dir=$(dirname "$(command -v jq)")
  printf '%s:%s:/usr/bin:/bin:/usr/sbin:/sbin' "$MOCK_BIN" "$jq_dir"
}

# Create a dummy executable in MOCK_BIN.
make_dummy_bin() {
  local name=$1
  cat >"$MOCK_BIN/$name" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "$MOCK_BIN/$name"
}

# Install a configurable mock `herdr` in MOCK_BIN.
# State files under $MOCK_STATE:
#   agents.json      - {"result":{"agents":[...]}}
#   log              - recorded commands (one per line)
#   prompt_mode      - ok | blocked | stalled_advance | stalled_on_screen | stalled_retry
#   start_mode       - ok | not_ready | name_taken_once
#   integration_status - output of `herdr integration status`
#   tab_pane_count   - integer for `herdr tab get` (default 1)
#   deliveries       - one JSON line {pane, text} per prompt herdr wrote into an agent (written by the mock)
install_mock_herdr() {
  cat >"$MOCK_BIN/herdr" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/log"

case "${1:-}" in
  --version)
    printf 'herdr 0.9.5-mock\n'
    ;;
  session)
    case "${2:-}" in
      list)
        if [ -f "$state/sessions.json" ]; then
          cat "$state/sessions.json"
        fi
        ;;
    esac
    ;;
  integration)
    case "${2:-}" in
      status)
        if [ -f "$state/integration_status" ]; then
          cat "$state/integration_status"
        fi
        ;;
      install)
        exit 0
        ;;
    esac
    ;;
  server)
    exit 0
    ;;
  agent)
    sub=${2:-}
    shift 2
    case "$sub" in
      list)
        if [ -n "${HERDR_SOCKET_PATH:-}" ] && [ -f "$state/session_agents.json" ]; then
          jq -c --arg sock "$HERDR_SOCKET_PATH" '.[$sock] // {"result":{"agents":[]}}' "$state/session_agents.json"
        else
          cat "$state/agents.json"
        fi
        ;;
      get)
        target=$1
        if [ -n "${HERDR_SOCKET_PATH:-}" ] && [ -f "$state/session_agents.json" ]; then
          out=$(jq -c --arg sock "$HERDR_SOCKET_PATH" --arg t "$target" '((.[$sock] // {"result":{"agents":[]}}).result.agents | map(select(.pane_id == $t or .name == $t)))[0] // empty | {result:{agent:.}}' "$state/session_agents.json")
        else
          out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$state/agents.json")
        fi
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      rename)
        pane=$1 newname=$2
        if [ -n "${HERDR_SOCKET_PATH:-}" ] && [ -f "$state/session_agents.json" ]; then
          if jq -e --arg sock "$HERDR_SOCKET_PATH" --arg n "$newname" --arg p "$pane" 'any((.[$sock].result.agents // [])[]; .pane_id != $p and .name == $n)' "$state/session_agents.json" >/dev/null; then
            printf '{"error":{"code":"agent_name_taken","message":"name taken: %s"}}\n' "$newname" >&2
            exit 1
          fi
          tmp=$(mktemp)
          jq --arg sock "$HERDR_SOCKET_PATH" --arg p "$pane" --arg n "$newname" '.[$sock].result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/session_agents.json" >"$tmp"
          mv "$tmp" "$state/session_agents.json"
        else
          if jq -e --arg n "$newname" --arg p "$pane" 'any(.result.agents[]; .pane_id != $p and .name == $n)' "$state/agents.json" >/dev/null; then
            printf '{"error":{"code":"agent_name_taken","message":"name taken: %s"}}\n' "$newname" >&2
            exit 1
          fi
          tmp=$(mktemp)
          jq --arg p "$pane" --arg n "$newname" '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1 text=$2
        printf '%s\n' "$text" >"$state/last_prompt"
        mode=$(cat "$state/prompt_mode" 2>/dev/null || echo ok)
        # herdr writes the text unless the agent is blocked; record which pane it went into.
        if [ "$mode" != blocked ]; then
          if [ -n "${HERDR_SOCKET_PATH:-}" ] && [ -f "$state/session_agents.json" ]; then
            pane=$(jq -r --arg sock "$HERDR_SOCKET_PATH" --arg t "$target" '[((.[$sock] // {"result":{"agents":[]}}).result.agents[]) | select(.pane_id == $t or .name == $t)][0].pane_id // $t' "$state/session_agents.json")
          else
            pane=$(jq -r --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0].pane_id // $t' "$state/agents.json")
          fi
          jq -cn --arg pane "$pane" --arg text "$text" '{pane: $pane, text: $text}' >>"$state/deliveries"
        fi
        case "$mode" in
          ok)
            printf '{"result":{"ok":true}}\n'
            ;;
          blocked)
            printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2
            exit 1
            ;;
          stalled_advance)
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            printf '{"error":{"code":"agent_prompt_stalled","message":"stalled"}}\n' >&2
            exit 1
            ;;
          stalled_on_screen)
            printf '%s\n' "$text" >"$state/screen"
            printf '{"error":{"code":"agent_prompt_stalled","message":"stalled"}}\n' >&2
            exit 1
            ;;
        esac
        ;;
      read)
        target=$1
        if [ -f "$state/screen_${target}" ]; then
          cat "$state/screen_${target}"
        elif [ -f "$state/screen" ]; then
          cat "$state/screen"
        else
          printf '────────────────────────────────────────\n\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n────────────────────────────────────────\n  ? for shortcuts\n'
        fi
        ;;
      send-keys)
        target=$1
        shift
        printf '%s %s\n' "$target" "$*" >>"$state/send_keys"
        stop_mode=$(cat "$state/stop_mode" 2>/dev/null || echo stopped)
        case "$stop_mode" in
          stopped)
            if [ -f "$state/agents.json" ]; then
              tmp=$(mktemp)
              jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .agent_status = "idle" else . end)' "$state/agents.json" >"$tmp"
              mv "$tmp" "$state/agents.json"
            fi
            printf '{"result":{"ok":true}}\n'
            ;;
          stay_working)
            printf '{"result":{"ok":true}}\n'
            ;;
          error)
            printf '{"error":{"code":"unavailable","message":"send-keys failed"}}\n' >&2
            exit 1
            ;;
        esac
        ;;
      start)
        name=$1
        kind="" pane=""
        shift
        while [ $# -gt 0 ]; do
          case "$1" in
            --kind) kind=$2; shift 2 ;;
            --pane) pane=$2; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
          esac
        done
        mode=$(cat "$state/start_mode" 2>/dev/null || echo ok)
        if [ "$mode" = name_taken_once ] && [ ! -f "$state/start_tried" ]; then
          : >"$state/start_tried"
          printf '{"error":{"code":"agent_name_taken","message":"taken"}}\n' >&2
          exit 1
        fi
        if jq -e --arg n "$name" 'any(.result.agents[]; .name == $n)' "$state/agents.json" >/dev/null 2>&1; then
          printf '{"error":{"code":"agent_name_taken","message":"name taken: %s"}}\n' "$name" >&2
          exit 1
        fi
        tab_for_pane=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-new")
        sess_val="sess-${pane}-${name}"
        tmp=$(mktemp)
        if [ -f "$state/omit_spawn_incarnation" ]; then
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_for_pane" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, state_change_seq:1, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        else
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_for_pane" --arg sv "$sess_val" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, state_change_seq:1, agent_session:{value:$sv, source:"herdr:agent_session"}, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        fi
        mv "$tmp" "$state/agents.json"
        if [ "$mode" = not_ready ]; then
          printf '{"error":{"code":"agent_not_ready","message":"trust prompt"}}\n' >&2
          exit 1
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  pane)
    sub=${2:-}
    shift 2
    case "$sub" in
      get)
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws1"}}}\n' "$1"
        ;;
      report-metadata)
        pane=$1
        shift
        tmp=$(mktemp)
        if [ -n "${HERDR_SOCKET_PATH:-}" ] && [ -f "$state/session_agents.json" ]; then
          cp "$state/session_agents.json" "$tmp"
          while [ $# -gt 0 ]; do
            case "$1" in
              --token)
                kv=$2
                k=${kv%%=*}
                v=${kv#*=}
                jq --arg sock "$HERDR_SOCKET_PATH" --arg p "$pane" --arg k "$k" --arg v "$v" \
                  '.[$sock].result.agents |= map(if .pane_id == $p then .tokens[$k] = $v else . end)' "$tmp" >"$tmp.2"
                mv "$tmp.2" "$tmp"
                shift 2
                ;;
              --clear-token)
                k=$2
                jq --arg sock "$HERDR_SOCKET_PATH" --arg p "$pane" --arg k "$k" \
                  '.[$sock].result.agents |= map(if .pane_id == $p then del(.tokens[$k]) else . end)' "$tmp" >"$tmp.2"
                mv "$tmp.2" "$tmp"
                shift 2
                ;;
              --source | --ttl-ms)
                shift 2
                ;;
              *) shift ;;
            esac
          done
          mv "$tmp" "$state/session_agents.json"
        else
          cp "$state/agents.json" "$tmp"
          while [ $# -gt 0 ]; do
            case "$1" in
              --token)
                kv=$2
                k=${kv%%=*}
                v=${kv#*=}
                jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                  '.result.agents |= map(if .pane_id == $p then .tokens[$k] = $v else . end)' "$tmp" >"$tmp.2"
                mv "$tmp.2" "$tmp"
                shift 2
                ;;
              --clear-token)
                k=$2
                jq --arg p "$pane" --arg k "$k" \
                  '.result.agents |= map(if .pane_id == $p then del(.tokens[$k]) else . end)' "$tmp" >"$tmp.2"
                mv "$tmp.2" "$tmp"
                shift 2
                ;;
              --source | --ttl-ms)
                shift 2
                ;;
              *) shift ;;
            esac
          done
          mv "$tmp" "$state/agents.json"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
      close)
        pane=$1
        if [ -f "$state/agents.json" ]; then
          tmp=$(mktemp)
          jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  tab)
    sub=${2:-}
    shift 2
    case "$sub" in
      create)
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
        if [ "$seq" -eq 1 ]; then
          tab_id="tab-new"
          pane_id="w1:p99"
        else
          tab_id="tab-new-${seq}"
          pane_id="w1:p$((98 + seq))"
        fi
        printf '%s\n' "$tab_id" >"$state/tab_for_${pane_id}"
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab_id" "$pane_id"
        ;;
      get)
        cnt=$(cat "$state/tab_pane_count" 2>/dev/null || echo 1)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":%s}}}\n' "$1" "$cnt"
        ;;
      close)
        tab=$1
        if [ -f "$state/agents.json" ]; then
          tmp=$(mktemp)
          jq --arg t "$tab" '.result.agents |= map(select(.tab_id != $t))' "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
      rename)
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
esac
EOF
  chmod +x "$MOCK_BIN/herdr"
}

# Install a configurable mock `hc` (herdr-core) in MOCK_BIN.
# State files under $MOCK_STATE:
#   terminals.json - {"result":{"terminals":[...]}}
#   log            - recorded commands
#   send_mode      - started | null_started | not_started_turn_advances | not_started_exits_to_shell | blocked
#   deliveries     - one JSON line {pane, text} per message hc sent into a terminal (written by the mock)
install_mock_hc() {
  cat >"$MOCK_BIN/hc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/log"

case "${1:-}" in
  --version)
    printf 'hc 0.1.22-mock\n'
    ;;
  connect)
    cat >/dev/null
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0] // empty' "$state/terminals.json")
    if [ -z "$out" ]; then
      printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
    ;;
  label)
    addr=$2
    shift 2
    tmp=$(mktemp)
    cp "$state/terminals.json" "$tmp"
    for kv in "$@"; do
      k=${kv%%=*}
      v=${kv#*=}
      if [ -z "$v" ]; then
        jq --arg a "$addr" --arg k "$k" \
          '.result.terminals |= map(if .address == $a then del(.labels[$k]) else . end)' "$tmp" >"$tmp.2"
      else
        jq --arg a "$addr" --arg k "$k" --arg v "$v" \
          '.result.terminals |= map(if .address == $a then .labels = ((.labels // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp.2"
      fi
      mv "$tmp.2" "$tmp"
    done
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
  send)
    addr=$2
    text=$3
    printf '%s\n' "$text" >"$state/last_send"
    mode=$(cat "$state/send_mode" 2>/dev/null || echo started)
    # hc refuses a blocked program; anything else goes into the terminal.
    [ "$mode" = blocked ] || jq -cn --arg pane "$addr" --arg text "$text" '{pane: $pane, text: $text}' >>"$state/deliveries"
    case "$mode" in
      started)
        printf '{"started":true}\n'
        ;;
      null_started)
        printf '{"started":null}\n'
        ;;
      blocked)
        printf '{"error":{"kind":"blocked","message":"blocked"}}\n' >&2
        exit 1
        ;;
      not_started_turn_advances)
        tmp=$(mktemp)
        jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .turn = ((.turn // 0) + 1) else . end)' "$state/terminals.json" >"$tmp"
        mv "$tmp" "$state/terminals.json"
        printf '{"started":false}\n'
        ;;
      not_started_exits_to_shell)
        tmp=$(mktemp)
        jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .reported = false | .status = null | .foreground = {name: "zsh", cwd: "/tmp"} else . end)' "$state/terminals.json" >"$tmp"
        mv "$tmp" "$state/terminals.json"
        printf '{"started":false}\n'
        ;;
    esac
    ;;
  read)
    cat "$state/screen" 2>/dev/null || true
    ;;
  run)
    shift
    printf 'parent=%s scope=%s sock=%s\n' "${HC_TERMINAL_ID:-}" "${HC_SCOPE:-}" "${HC_TERMINAL_SOCKET:-}" >>"$state/run_env_log"
    name="" cwd="" labels_json="{}"
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) name=$2; shift 2 ;;
        --cwd) cwd=$2; shift 2 ;;
        --label)
          kv=$2; k=${kv%%=*}; v=${kv#*=}
          labels_json=$(jq -cn --argjson obj "$labels_json" --arg k "$k" --arg v "$v" '$obj + {($k): $v}')
          shift 2
          ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    kind=${1:-}
    spawn_state=$(cat "$state/spawn_state" 2>/dev/null || echo idle)
    reported=true
    term_state=live
    [ "$spawn_state" = silent ] && reported=false
    [ "$spawn_state" = gone ] && term_state=exited
    seq=$(cat "$state/hc_spawn_seq" 2>/dev/null || echo 0)
    seq=$((seq + 1))
    printf '%s\n' "$seq" >"$state/hc_spawn_seq"
    addr="t$((98 + seq))"
    pid=$((5000 + seq))
    created_ms=$((1700000000000 + seq))
    parent_val=${HC_TERMINAL_ID:-}
    if [ -f "$state/force_wrong_parent" ]; then
      parent_val=$(cat "$state/force_wrong_parent")
    fi
    tmp=$(mktemp)
    if [ -f "$state/omit_spawn_incarnation" ]; then
      jq --arg a "$addr" --arg n "$name" --arg c "$cwd" --arg k "$kind" \
        --argjson l "$labels_json" --arg st "$spawn_state" --arg ts "$term_state" --argjson rep "$reported" \
        --arg parent "$parent_val" \
        '.result.terminals += [{address:$a, name:$n, state:$ts, reported:$rep, turn:1, parent:$parent, cwd:$c, foreground:{name:$k, cwd:$c}, status:(if $rep then {app:$k, state:$st} else null end), labels:$l}]' \
        "$state/terminals.json" >"$tmp"
    else
      jq --arg a "$addr" --arg n "$name" --arg c "$cwd" --arg k "$kind" \
        --argjson l "$labels_json" --arg st "$spawn_state" --arg ts "$term_state" --argjson rep "$reported" \
        --arg parent "$parent_val" --argjson pid "$pid" --argjson cms "$created_ms" \
        '.result.terminals += [{address:$a, name:$n, state:$ts, reported:$rep, turn:1, pid:$pid, created_ms:$cms, parent:$parent, cwd:$c, foreground:{name:$k, cwd:$c}, status:(if $rep then {app:$k, state:$st} else null end), labels:$l}]' \
        "$state/terminals.json" >"$tmp"
    fi
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  wait)
    printf '{"ok":true}\n'
    ;;
  interrupt)
    addr=$2
    imode=$(cat "$state/interrupt_mode" 2>/dev/null || echo stopped)
    case "$imode" in
      stopped)
        if [ -f "$state/terminals.json" ]; then
          tmp=$(mktemp)
          jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .status.state = "idle" else . end)' "$state/terminals.json" >"$tmp"
          mv "$tmp" "$state/terminals.json"
        fi
        printf '{"key":"esc","outcome":"stopped"}\n'
        ;;
      still_working)
        printf '{"key":"esc","outcome":"still_working"}\n'
        ;;
      unknown)
        printf '{"key":"ctrl+c","outcome":"unknown"}\n'
        ;;
      exited)
        if [ -f "$state/terminals.json" ]; then
          tmp=$(mktemp)
          jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .state = "exited" else . end)' "$state/terminals.json" >"$tmp"
          mv "$tmp" "$state/terminals.json"
        fi
        printf '{"key":"esc","outcome":"exited"}\n'
        ;;
      finished)
        printf '{"error":{"kind":"finished","message":"%s has finished"}}\n' "$addr" >&2
        exit 11
        ;;
    esac
    ;;
  kill)
    addr=$2
    if [ ! -f "$state/kill_leaves_live" ] && [ -f "$state/terminals.json" ]; then
      tmp=$(mktemp)
      jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .state = "exited" else . end)' "$state/terminals.json" >"$tmp"
      mv "$tmp" "$state/terminals.json"
    fi
    printf '{"ok":true}\n'
    ;;
  rm)
    addr=$2
    if [ -f "$state/terminals.json" ]; then
      tmp=$(mktemp)
      jq --arg a "$addr" '.result.terminals |= map(select(.address != $a))' "$state/terminals.json" >"$tmp"
      mv "$tmp" "$state/terminals.json"
    fi
    printf '{"ok":true}\n'
    ;;
esac
EOF
  chmod +x "$MOCK_BIN/hc"
}
