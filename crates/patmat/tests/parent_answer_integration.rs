//! End-to-end integration tests for Phase 2 Issue #30 (`[27] 父 Agent 代答弹窗`):
//! - AC1: RAM-only short-lived one-time `prompt_id` bound to `(parent_instance_id,
//!   child_instance_id, turn, ask_id, prompt_generation, prompt_kind, allowed_actions,
//!   screen_fingerprint, host_seq, expires_at)`, structured `--choice` (no raw `--keys` in CLI or
//!   MCP), preventing redacted-summary collisions, consecutive identical dialogs, stale/changed/
//!   disappeared prompts, and keeping login / directory trust / hook / security confirmations
//!   strictly human-handled (`requires_human = true`, zero `prompt_id` issuance).
//! - AC2: Post-answer read-back explicitly returning `unblocked` / `still_blocked` (with fresh
//!   screen lines, new `prompt_id` when still parent-answerable, and `human_handoff`) / `unknown`
//!   (`retry_safe = false`), plus full-tree byte-level zero-persistence canary verification across
//!   SQLite, WAL, SHM, `daemon.log`, `PATMAT_MCP_LOG`, backups, and error messages.
//! - AC3: Dual-host (`herdr` + `hc`) native approvals, two sub-agents blocked simultaneously,
//!   consecutive identical dialogs, prompt drift, still-blocked escalation to human handling,
//!   strict parent-only authorization (rejecting peers, other parents, sub-agents, and management
//!   clients), and legacy daemon capability fail-closed (`managed.answer.v1`, exit 12).

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use patmat_proto::{
    DAEMON_CAPABILITIES, HelloResult, MAX_FRAME_BYTES, PROTO_VERSION, RpcError, RpcResponse,
    capability, management_mcp_tools, parse_request, read_frame, rpc_code, write_frame,
};
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

struct AnswerSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    config_dir: PathBuf,
    socket_path: PathBuf,
}

impl AnswerSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm30-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let bin_dir = root.path().join("bin");
        let home_dir = root.path().join("home");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        let config_dir = root.path().join("config");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        Self {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            mock_state,
            state_dir,
            config_dir,
            socket_path,
        }
    }

    fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn path_env(&self) -> String {
        let jq_dir = Command::new("which")
            .arg("jq")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| {
                Path::new(s.trim())
                    .parent()
                    .map(|p| p.display().to_string())
            })
            .unwrap_or_else(|| "/opt/homebrew/bin".into());
        format!(
            "{}:{jq_dir}:/usr/bin:/bin:/usr/sbin:/sbin",
            self.bin_dir.display()
        )
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(self.patmat_bin());
        c.args(args);
        c.env_clear();
        c.env("PATH", self.path_env());
        c.env("HOME", &self.home_dir);
        c.env("MOCK_STATE", &self.mock_state);
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_CONFIG_DIR", &self.config_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }

    fn run_no_stdin(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut c = self.cmd(args);
        for &(k, v) in envs {
            c.env(k, v);
        }
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.output().unwrap()
    }

    fn run_with_stdin(&self, args: &[&str], envs: &[(&str, &str)], input: &str) -> Output {
        let mut c = self.cmd(args);
        for &(k, v) in envs {
            c.env(k, v);
        }
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn mcp_call(&self, envs: &[(&str, &str)], tool: &str, arguments: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": arguments
            }
        });
        let out = self.run_with_stdin(&["mcp"], envs, &format!("{req}\n"));
        assert!(
            out.status.success(),
            "mcp exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let first_line = stdout.lines().next().expect("mcp response line");
        serde_json::from_str(first_line).expect("valid mcp json-rpc response")
    }

    fn install_dummy_cli(&self, name: &str) {
        write_exec(
            &self.bin_dir.join(name),
            &format!(
                "#!/usr/bin/env bash\nif [ \"${{1:-}}\" = \"--version\" ]; then printf '{name} 1.0.0\\n'; fi\nexit 0\n"
            ),
        );
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"

case "${1:-}" in
  --version)
    printf 'herdr 0.9.5-mock\n'
    ;;
  session)
    if [ "${2:-}" = list ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  agent)
    sub=${2:-}; shift 2
    case "$sub" in
      list)
        cat "$state/agents.json"
        ;;
      get)
        target=$1
        if [ -f "$state/get_unavailable_once_${target}" ]; then
          rm -f "$state/get_unavailable_once_${target}"
          printf '{"error":{"code":"unavailable","message":"transient host unreachable"}}\n' >&2
          exit 1
        fi
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$state/agents.json")
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      prompt)
        target=$1 text=$2
        pane=$(jq -r --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0].pane_id // $t' "$state/agents.json")
        st=$(jq -r --arg p "$pane" '[.result.agents[] | select(.pane_id == $p)][0].agent_status // "idle"' "$state/agents.json")
        if [ "$st" = "blocked" ]; then
          printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2
          exit 1
        fi
        jq -cn --arg pane "$pane" --arg text "$text" '{pane: $pane, text: $text}' >>"$state/deliveries"
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(if .pane_id == $p then .state_change_seq = ((.state_change_seq // 0) + 1) | .agent_status = "working" else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        ;;
      read)
        target=$1; shift
        read_lines=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --lines) read_lines=$2; shift 2 ;;
            *) shift ;;
          esac
        done
        if [ -f "$state/read_fail_${target}" ]; then
          printf '{"error":{"code":"read_failed","message":"screen read failed"}}\n' >&2
          exit 1
        fi
        src=""
        if [ -f "$state/screen_${target}" ]; then
          src="$state/screen_${target}"
        elif [ -f "$state/screen" ]; then
          src="$state/screen"
        fi
        if [ -n "$src" ]; then
          if [ -n "$read_lines" ]; then
            tail -n "$read_lines" "$src"
          else
            cat "$src"
          fi
        else
          printf '› \n'
        fi
        ;;
      send-keys)
        target=$1; shift
        printf '%s %s\n' "$target" "$*" >>"$state/herdr_send_keys.log"
        mode=$(cat "$state/send_keys_mode_${target}" 2>/dev/null || echo ok)
        if [ -f "$state/send_keys_mode_${target}" ]; then
          rm -f "$state/send_keys_mode_${target}"
        fi
        if [ -f "$state/replace_after_keys_${target}" ]; then
          rm -f "$state/replace_after_keys_${target}"
          tmp=$(mktemp)
          jq --arg p "$target" \
            '.result.agents |= map(if .pane_id == $p then .name = "replaced-main" | .agent_status = "idle" | .terminal_id = "term_replaced_w5b" | .agent_session = {agent:"claude",source:"herdr:claude",kind:"id",value:"sess-replaced-w5b"} | .tokens = {name:"replaced-main",sentinel:"KEEP_ME_W5B"} else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
        fi
        if [ -f "$state/get_unavailable_after_keys_${target}" ]; then
          : >"$state/get_unavailable_once_${target}"
          rm -f "$state/get_unavailable_after_keys_${target}"
        fi
        case "$mode" in
          malformed)
            printf 'truncated-non-json\n'
            exit 0
            ;;
          transport)
            printf 'broken socket\n' >&2
            exit 1
            ;;
          gone)
            printf '{"error":{"code":"pane_closed","message":"pane closed"}}\n' >&2
            exit 1
            ;;
          reject_canary)
            printf '{"error":{"code":"pane_closed","message":"pane closed HOST_ERR_SCREEN_CANARY_LEAK_777"}}\n' >&2
            exit 1
            ;;
        esac
        if [ -f "$state/read_fail_after_keys_${target}" ]; then
          : >"$state/read_fail_${target}"
          rm -f "$state/read_fail_after_keys_${target}"
        fi
        if [ -f "$state/screen_after_keys_${target}" ]; then
          cp "$state/screen_after_keys_${target}" "$state/screen_${target}"
          rm -f "$state/screen_after_keys_${target}"
        fi
        if [ -f "$state/status_after_keys_${target}" ]; then
          st=$(cat "$state/status_after_keys_${target}")
          tmp=$(mktemp)
          jq --arg p "$target" --arg st "$st" \
            '.result.agents |= map(if .pane_id == $p then .agent_status = $st | .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rm -f "$state/status_after_keys_${target}"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
      start)
        name=$1; kind=""; pane=""; shift
        while [ $# -gt 0 ]; do
          case "$1" in
            --kind) kind=$2; shift 2 ;;
            --pane) pane=$2; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
          esac
        done
        seq=$(cat "$state/spawn_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/spawn_seq"
        tab_id="tab-${seq}"
        sess_val="sess-${pane}-${name}-${seq}"
        tmp=$(mktemp)
        if [ "$kind" = "codex" ] && [ -f "$state/spawn_codex_pre_turn1" ]; then
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg sv "$sess_val" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"blocked", cwd:"/tmp", tab_id:$tab, terminal_id:("term_pre1_" + $p + "_" + $sv), state_change_seq:1, agent_session:null, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        else
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg sv "$sess_val" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, terminal_id:("term_" + $p + "_" + $sv), state_change_seq:1, agent_session:{agent:$k, source:("herdr:" + $k), kind:"id", value:$sv}, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        fi
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  pane)
    sub=${2:-}; shift 2
    case "$sub" in
      get)
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws1"}}}\n' "$1"
        ;;
      report-metadata)
        pane=$1; shift
        tmp=$(mktemp)
        cp "$state/agents.json" "$tmp"
        while [ $# -gt 0 ]; do
          case "$1" in
            --token)
              kv=$2
              k=${kv%%=*}
              v=${kv#*=}
              tmp2=$(mktemp)
              jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp2"
              mv "$tmp2" "$tmp"
              shift 2
              ;;
            --clear-token)
              k=$2
              tmp2=$(mktemp)
              jq --arg p "$pane" --arg k "$k" \
                '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) | del(.[$k])) else . end)' "$tmp" >"$tmp2"
              mv "$tmp2" "$tmp"
              shift 2
              ;;
            --source) shift 2 ;;
            *) shift ;;
          esac
        done
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  tab)
    sub=${2:-}; shift 2
    case "$sub" in
      create)
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
        tab_id="tab-new-${seq}"
        pane_id="w1:p$((90 + seq))"
        printf '%s\n' "$tab_id" >"$state/tab_for_${pane_id}"
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab_id" "$pane_id"
        ;;
      get)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
        ;;
      close)
        tab=$1
        tmp=$(mktemp)
        jq --arg t "$tab" '.result.agents |= map(select(.tab_id != $t))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      rename)
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("herdr"), script);
    }

    fn install_mock_hc(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/hc.log"

case "${1:-}" in
  --version)
    printf 'hc 0.1.23-mock\n'
    ;;
  connect)
    req=$(cat)
    method=$(jq -r '.method // ""' <<<"$req")
    case "$method" in
      terminal.list)
        cat "$state/terminals.json"
        ;;
      terminal.get)
        addr=$(jq -r '.params.address // ""' <<<"$req")
        out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0] // empty | {result:{terminal:.}}' "$state/terminals.json")
        if [ -z "$out" ]; then
          printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      *)
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  list)
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a or .name == $a or (.labels["patmat.name"] // "") == $a)][0] // empty' "$state/terminals.json")
    if [ -z "$out" ]; then
      printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
    ;;
  read)
    addr=$2; shift 2
    read_lines=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --lines) read_lines=$2; shift 2 ;;
        *) shift ;;
      esac
    done
    if [ -f "$state/hc_read_fail_${addr}" ]; then
      printf '{"error":{"kind":"read_failed","message":"hc read failed"}}\n' >&2
      exit 1
    fi
    if [ -f "$state/hc_screen_${addr}" ]; then
      if [ -n "$read_lines" ]; then
        tail -n "$read_lines" "$state/hc_screen_${addr}"
      else
        cat "$state/hc_screen_${addr}"
      fi
    else
      printf '› \n'
    fi
    ;;
  keys)
    addr=$2; shift 2
    keys_args=()
    while [ $# -gt 0 ]; do
      if [ "$1" = "--json" ]; then
        shift
        continue
      fi
      keys_args+=("$1")
      shift
    done
    printf '%s %s\n' "$addr" "${keys_args[*]}" >>"$state/hc_keys.log"
    hc_mode=$(cat "$state/hc_keys_mode_${addr}" 2>/dev/null || echo ok)
    if [ -f "$state/hc_keys_mode_${addr}" ]; then
      rm -f "$state/hc_keys_mode_${addr}"
    fi
    case "$hc_mode" in
      reject_canary)
        printf '{"error":{"kind":"finished","message":"terminal exited HOST_ERR_SCREEN_CANARY_LEAK_777"}}\n' >&2
        exit 11
        ;;
    esac
    if [ -f "$state/hc_read_fail_after_keys_${addr}" ]; then
      : >"$state/hc_read_fail_${addr}"
      rm -f "$state/hc_read_fail_after_keys_${addr}"
    fi
    if [ -f "$state/hc_screen_after_keys_${addr}" ]; then
      cp "$state/hc_screen_after_keys_${addr}" "$state/hc_screen_${addr}"
      rm -f "$state/hc_screen_after_keys_${addr}"
    fi
    if [ -f "$state/hc_status_after_keys_${addr}" ]; then
      st=$(cat "$state/hc_status_after_keys_${addr}")
      tmp=$(mktemp)
      jq --arg a "$addr" --arg st "$st" \
        '.result.terminals |= map(if .address == $a then .status.state = $st | .turn = ((.turn // 0) + 1) else . end)' \
        "$state/terminals.json" >"$tmp"
      mv "$tmp" "$state/terminals.json"
      rm -f "$state/hc_status_after_keys_${addr}"
    fi
    printf '{"ok":true}\n'
    ;;
  send)
    addr=$2 text=$3
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .status.state = "working" | .turn = ((.turn // 0) + 1) else . end)' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"started":true}\n'
    ;;
  label)
    addr=$2; shift 2
    tmp=$(mktemp)
    cp "$state/terminals.json" "$tmp"
    while [ $# -gt 0 ]; do
      case "$1" in
        --json) shift ;;
        *=*)
          k=${1%%=*}
          v=${1#*=}
          tmp2=$(mktemp)
          jq --arg a "$addr" --arg k "$k" --arg v "$v" \
            '.result.terminals |= map(if .address == $a then .labels = ((.labels // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp2"
          mv "$tmp2" "$tmp"
          shift
          ;;
        *) shift ;;
      esac
    done
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
  run)
    shift
    name="" cwd="/tmp" labels_json="{}"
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
    prog=$(basename "${1:-codex}")
    seq=$(cat "$state/hc_seq" 2>/dev/null || echo 10)
    seq=$((seq + 1))
    printf '%s\n' "$seq" >"$state/hc_seq"
    addr="t${seq}"
    pid=$((3000 + seq))
    created_ms=$((1700000000000 + seq * 1000))
    parent_id="${HC_TERMINAL_ID:-}"
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg p "$prog" --arg c "$cwd" --arg par "$parent_id" \
      --argjson pid "$pid" --argjson cm "$created_ms" --argjson lbl "$labels_json" \
      '.result.terminals += [{address:$a, name:$n, state:"live", reported:true, parent:(if $par == "" then null else $par end), turn:1, pid:$pid, created_ms:$cm, cwd:$c, program:{name:$p, pid:$pid}, foreground:{name:$p, pid:$pid, cwd:$c}, status:{app:$p, state:"idle"}, labels:$lbl}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("hc"), script);
    }

    fn seed_herdr_peers(&self) {
        fs::write(
            self.mock_state.join("agents.json"),
            json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1",
                            "name": "lead",
                            "agent": "claude",
                            "agent_status": "working",
                            "cwd": "/tmp/lead",
                            "tab_id": "tab-1",
                            "terminal_id": "term_lead",
                            "state_change_seq": 1,
                            "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-lead-1"},
                            "tokens": {"name": "lead", "short": "主控", "role": "coordinator"}
                        },
                        {
                            "pane_id": "w1:p2",
                            "name": "peer",
                            "agent": "claude",
                            "agent_status": "idle",
                            "cwd": "/tmp/peer",
                            "tab_id": "tab-2",
                            "terminal_id": "term_peer",
                            "state_change_seq": 1,
                            "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-peer-1"},
                            "tokens": {"name": "peer", "short": "同事", "role": "backend"}
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    fn seed_hc_peers(&self) {
        fs::write(
            self.mock_state.join("terminals.json"),
            json!({
                "result": {
                    "terminals": [
                        {
                            "address": "t1",
                            "name": "lead-hc",
                            "state": "live",
                            "reported": true,
                            "turn": 1,
                            "pid": 2001,
                            "created_ms": 1_700_000_000_000i64,
                            "cwd": "/tmp/lead",
                            "foreground": {"name": "claude", "cwd": "/tmp/lead"},
                            "program": {"name": "claude"},
                            "status": {"app": "claude", "state": "working"},
                            "labels": {"patmat.name": "lead-hc", "patmat.short": "主控", "patmat.role": "coordinator"}
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    fn set_herdr_status(&self, pane: &str, status: &str, bump_seq: bool) {
        let mut doc: Value =
            serde_json::from_str(&fs::read_to_string(self.mock_state.join("agents.json")).unwrap())
                .unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == pane {
                a["agent_status"] = json!(status);
                if bump_seq {
                    let seq = a["state_change_seq"].as_i64().unwrap_or(1) + 1;
                    a["state_change_seq"] = json!(seq);
                }
            }
        }
        fs::write(
            self.mock_state.join("agents.json"),
            serde_json::to_string(&doc).unwrap(),
        )
        .unwrap();
    }

    fn set_hc_status(&self, addr: &str, status: &str, bump_turn: bool) {
        let mut doc: Value = serde_json::from_str(
            &fs::read_to_string(self.mock_state.join("terminals.json")).unwrap(),
        )
        .unwrap();
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"] == addr {
                t["status"]["state"] = json!(status);
                if bump_turn {
                    let turn = t["turn"].as_i64().unwrap_or(1) + 1;
                    t["turn"] = json!(turn);
                }
            }
        }
        fs::write(
            self.mock_state.join("terminals.json"),
            serde_json::to_string(&doc).unwrap(),
        )
        .unwrap();
    }
    fn stop_daemon(&self) {
        if self.socket_path.exists() {
            let _ = self.run_no_stdin(&["daemon", "stop"], &[]);
        }
    }
}

impl Drop for AnswerSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn write_exec(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn parse_stdout_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|e| {
        panic!(
            "expected JSON stdout ({e}); exit={:?}\nstdout:\n{text}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn collect_all_files(root: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_all_files(&p, out);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn ac1_ac2_dual_host_native_approval_structured_choice_unblocked_and_resume_wait() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.seed_herdr_peers();
    sb.seed_hc_peers();

    // --- Part A: herdr native numbered approval + resume wait via `result --wait` ---
    let lead_h = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "worker-h",
            "--cwd",
            "/tmp",
            "--prompt",
            "Run workspace tests and report back.",
            "--json",
        ],
        &lead_h,
    );
    assert_eq!(
        sp.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_json = parse_stdout_json(&sp);
    let child_pane = sp_json["data"]["pane_id"].as_str().unwrap().to_string();
    let ask_id = sp_json["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Put child into native approval modal.
    sb.set_herdr_status(&child_pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{child_pane}")),
        concat!(
            "Do you want to run `cargo test --workspace`?\n",
            "› 1. Allow once\n",
            "  2. Allow for this session\n",
            "  3. Deny\n",
            "Enter to select · Esc to cancel\n"
        ),
    )
    .unwrap();

    // Peek returns short-lived one-time `prompt_id`, `allowed_actions`, `expires_at`, `human_handoff`.
    let pk = sb.run_no_stdin(&["peek", "worker-h", "--json"], &lead_h);
    assert_eq!(pk.status.code(), Some(0));
    let pk_json = parse_stdout_json(&pk);
    let blk = &pk_json["data"]["blocking"];
    assert_eq!(blk["kind"], "approval");
    assert_eq!(blk["requires_human"], false);
    assert_eq!(blk["parent_answerable"], true);
    let prompt_id = blk["prompt_id"].as_str().unwrap().to_string();
    assert!(prompt_id.starts_with("prm_"));
    assert_eq!(blk["prompt_generation"], 1);
    assert_eq!(blk["allowed_actions"], json!(["1", "2", "3", "cancel"]));
    assert!(blk["expires_at"].as_i64().unwrap() > 0);
    assert_eq!(
        blk["human_handoff"]["inspect_command"],
        format!("herdr agent read {child_pane}")
    );

    // Prepare post-answer screen & status transition on mock herdr.
    fs::write(
        sb.mock_state
            .join(format!("screen_after_keys_{child_pane}")),
        "Running cargo test --workspace...\nWorking…\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state
            .join(format!("status_after_keys_{child_pane}")),
        "working",
    )
    .unwrap();

    // Parent answers with structured `--choice 2` (cursor at 1 -> sends `down enter`).
    let ans = sb.run_no_stdin(
        &[
            "answer",
            "worker-h",
            "--prompt-id",
            &prompt_id,
            "--choice",
            "2",
            "--json",
        ],
        &lead_h,
    );
    assert_eq!(
        ans.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ans.stderr)
    );
    let ans_json = parse_stdout_json(&ans);
    assert_eq!(ans_json["ok"], true);
    assert_eq!(ans_json["data"]["status"], "unblocked");
    assert_eq!(ans_json["data"]["host_status"], "working");
    assert_eq!(ans_json["data"]["waiting_on"], "child");
    assert_eq!(ans_json["data"]["progress"]["label"], "T1 · working");
    assert_eq!(ans_json["data"]["ask_id"], ask_id);
    assert!(ans_json["data"]["blocking"].is_null());

    let keys_log = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap();
    assert_eq!(keys_log.trim(), format!("{child_pane} down enter"));

    // Immediate replay of consumed one-time `prompt_id` MUST fail (exit 11) with ZERO extra keys!
    let replay = sb.run_no_stdin(
        &[
            "answer",
            "worker-h",
            "--prompt-id",
            &prompt_id,
            "--choice",
            "2",
            "--json",
        ],
        &lead_h,
    );
    assert_eq!(replay.status.code(), Some(11));
    let replay_json = parse_stdout_json(&replay);
    assert_eq!(replay_json["error"]["code"], "operation_conflict");
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
            .unwrap()
            .lines()
            .count(),
        1,
        "replayed prompt_id must send ZERO keys"
    );

    // Child finishes and replies; parent resumes waiting via `result <ask_id> --wait 5`.
    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", child_pane.as_str())];
    let rep = sb.run_with_stdin(&["reply", &ask_id], &child_env, "All tests passed.\n");
    assert_eq!(rep.status.code(), Some(0));
    let res = sb.run_no_stdin(&["result", &ask_id, "--wait", "5", "--json"], &lead_h);
    assert_eq!(res.status.code(), Some(0));
    let res_json = parse_stdout_json(&res);
    assert_eq!(res_json["data"]["answer"], "answered");
    assert_eq!(
        res_json["data"]["reply"]["body"].as_str().unwrap().trim(),
        "All tests passed."
    );

    // --- Part B: hc (Herdr app) inline [y/n/a] approval via MCP `peek` + `answer` ---
    let lead_hc = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
    let sp_hc = sb.run_no_stdin(
        &[
            "spawn",
            "codex",
            "--full-name",
            "worker-c",
            "--cwd",
            "/tmp",
            "--prompt",
            "Run pytest.",
            "--json",
        ],
        &lead_hc,
    );
    assert_eq!(
        sp_hc.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&sp_hc.stderr)
    );
    let hc_pane = parse_stdout_json(&sp_hc)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.set_hc_status(&hc_pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("hc_screen_{hc_pane}")),
        "Do you want to run `pytest -q`? [y/n/a]\n",
    )
    .unwrap();

    let mcp_pk = sb.mcp_call(&lead_hc, "peek", json!({"child": "worker-c"}));
    assert_eq!(mcp_pk["result"]["isError"], false);
    let hc_blk = &mcp_pk["result"]["structuredContent"]["data"]["blocking"];
    assert_eq!(hc_blk["kind"], "approval");
    assert_eq!(hc_blk["parent_answerable"], true);
    assert_eq!(
        hc_blk["allowed_actions"],
        json!(["yes", "no", "always", "cancel"])
    );
    assert_eq!(hc_blk["human_handoff"]["host"], "hc");
    let hc_pid = hc_blk["prompt_id"].as_str().unwrap().to_string();

    fs::write(
        sb.mock_state
            .join(format!("hc_screen_after_keys_{hc_pane}")),
        "pytest running...\n› \n",
    )
    .unwrap();
    fs::write(
        sb.mock_state
            .join(format!("hc_status_after_keys_{hc_pane}")),
        "working",
    )
    .unwrap();

    let mcp_ans = sb.mcp_call(
        &lead_hc,
        "answer",
        json!({"child": "worker-c", "prompt_id": hc_pid, "choice": "Y"}),
    );
    assert_eq!(mcp_ans["result"]["isError"], false, "mcp_ans={mcp_ans}");
    assert_eq!(
        mcp_ans["result"]["structuredContent"]["data"]["status"],
        "unblocked"
    );
    assert_eq!(
        mcp_ans["result"]["structuredContent"]["data"]["progress"]["label"],
        "T1 · working"
    );
    let hc_keys = fs::read_to_string(sb.mock_state.join("hc_keys.log")).unwrap();
    assert_eq!(hc_keys.trim(), format!("{hc_pane} y enter"));
}

#[test]
fn ac1_ac3_two_children_blocked_simultaneously_and_cross_child_isolation() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();
    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    let sp_a = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "child-a",
            "--cwd",
            "/tmp",
            "--prompt",
            "Task A",
            "--json",
        ],
        &lead,
    );
    let pane_a = parse_stdout_json(&sp_a)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    let sp_b = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "child-b",
            "--cwd",
            "/tmp",
            "--prompt",
            "Task B",
            "--json",
        ],
        &lead,
    );
    let pane_b = parse_stdout_json(&sp_b)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.set_herdr_status(&pane_a, "blocked", true);
    sb.set_herdr_status(&pane_b, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane_a}")),
        "Do you want to run `git diff`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("screen_{pane_b}")),
        "Do you want to run `cargo check`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();

    let pid_a = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-a", "--json"], &lead))["data"]
        ["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pid_b = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-b", "--json"], &lead))["data"]
        ["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(pid_a, pid_b);

    // Cross-child prompt_id MUST fail closed (`target_mismatch`, exit 9), sending 0 keys and NOT
    // consuming either child's valid prompt_id!
    let cross = sb.run_no_stdin(
        &[
            "answer",
            "child-b",
            "--prompt-id",
            &pid_a,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(cross.status.code(), Some(9));
    assert_eq!(
        parse_stdout_json(&cross)["error"]["code"],
        "target_mismatch"
    );
    assert!(!sb.mock_state.join("herdr_send_keys.log").exists());

    // Now answer `child-a` -> `unblocked`, leaving `child-b` untouched!
    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane_a}")),
        "git diff done\n› \n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane_a}")),
        "working",
    )
    .unwrap();
    let ans_a = sb.run_no_stdin(
        &[
            "answer",
            "child-a",
            "--prompt-id",
            &pid_a,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(ans_a.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&ans_a)["data"]["status"], "unblocked");

    // `child-b` is still answerable with its original `pid_b` (`--choice cancel` -> `esc`).
    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane_b}")),
        "cancelled\n› \n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane_b}")),
        "idle",
    )
    .unwrap();
    let ans_b = sb.run_no_stdin(
        &[
            "answer",
            "child-b",
            "--prompt-id",
            &pid_b,
            "--choice",
            "cancel",
            "--json",
        ],
        &lead,
    );
    assert_eq!(ans_b.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&ans_b)["data"]["status"], "unblocked");

    let keys_log = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap();
    let key_lines: Vec<&str> = keys_log.lines().collect();
    assert_eq!(
        key_lines,
        vec![format!("{pane_a} enter"), format!("{pane_b} esc")]
    );
}

#[test]
fn ac1_ac2_ac3_consecutive_identical_dialogs_still_blocked_drift_escalation_and_expiry() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();
    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "child-seq",
            "--cwd",
            "/tmp",
            "--prompt",
            "Run multi-step build.",
            "--json",
        ],
        &lead,
    );
    let sp_json = parse_stdout_json(&sp);
    let pane = sp_json["data"]["pane_id"].as_str().unwrap().to_string();
    let ask1 = sp_json["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Consecutive IDENTICAL dialog -> `still_blocked` mints fresh `prompt_id` at gen+1;
    //    replaying old `prompt_id` is rejected!
    let identical_dialog = "Do you want to run `rm -rf build/`?\n› 1. Allow once\n  2. Deny\n";
    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        identical_dialog,
    )
    .unwrap();

    let pk1 = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-seq", "--json"], &lead));
    let p1 = pk1["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let gen1 = pk1["data"]["blocking"]["prompt_generation"]
        .as_u64()
        .unwrap();

    // After sending keys, the EXACT SAME dialog reappears (consecutive identical dialog!).
    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        identical_dialog,
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "blocked",
    )
    .unwrap();

    let ans1 = sb.run_no_stdin(
        &[
            "answer",
            "child-seq",
            "--prompt-id",
            &p1,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(ans1.status.code(), Some(0));
    let ans1_json = parse_stdout_json(&ans1);
    assert_eq!(ans1_json["data"]["status"], "still_blocked");
    let p2 = ans1_json["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let gen2 = ans1_json["data"]["blocking"]["prompt_generation"]
        .as_u64()
        .unwrap();
    assert_ne!(p1, p2);
    assert!(
        gen2 > gen1,
        "generation must advance on consecutive identical dialog"
    );
    assert!(
        !ans1_json["data"]["lines"].as_array().unwrap().is_empty(),
        "still_blocked must attach latest screen summary lines"
    );
    assert!(
        ans1_json["data"]["human_handoff"]["summary"]
            .as_str()
            .unwrap()
            .contains(&pane)
    );

    // Replaying `p1` against identical dialog #2 MUST fail with ZERO keys sent!
    let keys_before = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
        .unwrap()
        .lines()
        .count();
    let replay1 = sb.run_no_stdin(
        &[
            "answer",
            "child-seq",
            "--prompt-id",
            &p1,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(replay1.status.code(), Some(11));
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
            .unwrap()
            .lines()
            .count(),
        keys_before
    );

    // Answering dialog #2 with `p2` transitions into a `directory_trust` human-only dialog!
    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        "Do you trust the files in this folder?\n› 1. Yes, proceed\n  2. No\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "blocked",
    )
    .unwrap();
    let ans2 = sb.run_no_stdin(
        &[
            "answer",
            "child-seq",
            "--prompt-id",
            &p2,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(ans2.status.code(), Some(0));
    let ans2_json = parse_stdout_json(&ans2);
    assert_eq!(ans2_json["data"]["status"], "still_blocked");
    assert_eq!(ans2_json["data"]["blocking"]["kind"], "directory_trust");
    assert_eq!(ans2_json["data"]["blocking"]["requires_human"], true);
    assert_eq!(ans2_json["data"]["blocking"]["parent_answerable"], false);
    assert!(
        ans2_json["data"]["blocking"].get("prompt_id").is_none()
            || ans2_json["data"]["blocking"]["prompt_id"].is_null(),
        "still_blocked on human-only dialog must NEVER issue a prompt_id"
    );
    assert_eq!(ans2_json["data"]["waiting_on"], "user");

    // 2. Redacted-summary collision / prompt drift between `peek` and `answer` -> rejected, 0 keys!
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        "Do you want to run `deploy --env=staging --token=ALPHA`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    let p_drift = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-seq", "--json"], &lead))
        ["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        "Do you want to run `deploy --env=prod --token=BETA`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    let keys_before = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
        .unwrap()
        .lines()
        .count();
    let drift_res = sb.run_no_stdin(
        &[
            "answer",
            "child-seq",
            "--prompt-id",
            &p_drift,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(drift_res.status.code(), Some(11));
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
            .unwrap()
            .lines()
            .count(),
        keys_before
    );

    // 3. Host `state_change_seq` bump on identical text -> rejected, 0 keys!
    let p_seq = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-seq", "--json"], &lead))["data"]
        ["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_status(&pane, "blocked", true);
    let seq_res = sb.run_no_stdin(
        &[
            "answer",
            "child-seq",
            "--prompt-id",
            &p_seq,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(seq_res.status.code(), Some(11));
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
            .unwrap()
            .lines()
            .count(),
        keys_before
    );

    // 4. Escalation from Approval -> Login before `answer` -> rejected (`blocked`, exit 6, 0 keys)!
    let p_esc = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-seq", "--json"], &lead))["data"]
        ["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        "Please sign in to continue.\nOpen this URL in your browser to authorize.\n",
    )
    .unwrap();
    let esc_res = sb.run_no_stdin(
        &[
            "answer",
            "child-seq",
            "--prompt-id",
            &p_esc,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(esc_res.status.code(), Some(6));
    assert_eq!(parse_stdout_json(&esc_res)["error"]["code"], "blocked");
    assert_eq!(parse_stdout_json(&esc_res)["error"]["retry_safe"], false);
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
            .unwrap()
            .lines()
            .count(),
        keys_before
    );

    // 5. Prompt disappeared before `answer` -> rejected (`operation_conflict`, exit 11, 0 keys)!
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        identical_dialog,
    )
    .unwrap();
    let p_vanish = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-seq", "--json"], &lead))
        ["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(sb.mock_state.join(format!("screen_{pane}")), "› \n").unwrap();
    sb.set_herdr_status(&pane, "idle", true);
    let vanish_res = sb.run_no_stdin(
        &[
            "answer",
            "child-seq",
            "--prompt-id",
            &p_vanish,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(vanish_res.status.code(), Some(11));
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
            .unwrap()
            .lines()
            .count(),
        keys_before
    );

    // 6. Managed turn change between `peek` and `answer` -> rejected (`operation_conflict`, 0 keys)!
    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        identical_dialog,
    )
    .unwrap();
    let p_turn1 = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-seq", "--json"], &lead))
        ["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", pane.as_str())];
    assert_eq!(
        sb.run_with_stdin(&["reply", &ask1], &child_env, "Turn 1 done.\n")
            .status
            .code(),
        Some(0)
    );
    sb.set_herdr_status(&pane, "idle", false);
    assert_eq!(
        sb.run_with_stdin(&["ask", "child-seq"], &lead, "Start turn 2.\n")
            .status
            .code(),
        Some(0)
    );
    sb.set_herdr_status(&pane, "blocked", false);
    let turn_res = sb.run_no_stdin(
        &[
            "answer",
            "child-seq",
            "--prompt-id",
            &p_turn1,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(turn_res.status.code(), Some(11));
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
            .unwrap()
            .lines()
            .count(),
        keys_before
    );

    // 7. Short-lived TTL expiry -> rejected (`request_expired`, exit 5, 0 keys)!
    fs::write(
        sb.state_dir.join("test_prompt_config.json"),
        r#"{"prompt_ttl_ms": 40}"#,
    )
    .unwrap();
    let p_exp = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-seq", "--json"], &lead))["data"]
        ["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    thread::sleep(Duration::from_millis(75));
    let exp_res = sb.run_no_stdin(
        &[
            "answer",
            "child-seq",
            "--prompt-id",
            &p_exp,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(exp_res.status.code(), Some(5));
    assert_eq!(
        parse_stdout_json(&exp_res)["error"]["code"],
        "request_expired"
    );
    assert_eq!(parse_stdout_json(&exp_res)["error"]["retry_safe"], false);
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log"))
            .unwrap()
            .lines()
            .count(),
        keys_before
    );
}

#[test]
fn ac1_ac2_human_only_dialogs_never_issue_prompt_id_and_unknown_keeps_retry_safe_false() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.seed_herdr_peers();
    sb.seed_hc_peers();

    let lead_h = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "child-hum",
            "--cwd",
            "/tmp",
            "--prompt",
            "Work.",
            "--json",
        ],
        &lead_h,
    );
    let pane = parse_stdout_json(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_status(&pane, "blocked", true);

    // 1. Login, DirectoryTrust, Hook, and Security confirmation MUST NEVER receive `prompt_id`.
    let human_cases = [
        (
            "login",
            "Please sign in to continue.\n› 1. Browser login\n  2. Cancel\n",
        ),
        (
            "directory_trust",
            "Do you trust the files in this folder?\n› 1. Yes, trust this\n  2. No\n",
        ),
        (
            "directory_trust",
            "  Folder access\n  /workspace/untrusted-git\n\n  Trust this folder? Codex can read, edit, and run files here, subject to your permission settings. Folder settings\n  can run code automatically, even without a model request. Continue only if you trust these files. Your trust\n  decision will be saved.\n\n› 1. Trust and continue\n  2. Back to Agent Command Center\n\n  enter continue · esc back · ⌃c quit\n",
        ),
        (
            "hook",
            "Pre-tool hook blocked execution.\n› 1. Retry\n  2. Cancel\n",
        ),
        (
            "approval",
            "Security confirmation: bypass permissions for this session?\n› 1. Allow once\n  2. Deny\n",
        ),
    ];
    for (expected_kind, screen) in human_cases {
        fs::write(sb.mock_state.join(format!("screen_{pane}")), screen).unwrap();
        let pk = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-hum", "--json"], &lead_h));
        let blk = &pk["data"]["blocking"];
        assert_eq!(pk["data"]["screen"]["prompt_kind"], expected_kind);
        assert_eq!(blk["kind"], expected_kind);
        assert_eq!(blk["requires_human"], true, "screen={screen:?}");
        assert_eq!(blk["parent_answerable"], false, "screen={screen:?}");
        assert!(
            blk.get("prompt_id").is_none() || blk["prompt_id"].is_null(),
            "human-only dialog MUST NEVER get prompt_id: {blk}"
        );
        assert!(
            blk.get("allowed_actions").is_none()
                || blk["allowed_actions"].as_array().unwrap().is_empty()
        );
        assert_eq!(pk["data"]["waiting_on"], "user");
        assert!(
            blk["human_handoff"]["summary"]
                .as_str()
                .unwrap()
                .contains(&pane)
        );
    }

    // 1b. If an issued approval `prompt_id` drifts onto a real Codex 0.177.3 Folder access
    //     directory trust modal, `patmat answer` MUST refuse and send ZERO keys!
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        "Do you want to run `make`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    let drift_pid = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-hum", "--json"], &lead_h))
        ["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        "  Folder access\n  /workspace/untrusted-git\n\n  Trust this folder? Codex can read, edit, and run files here, subject to your permission settings. Folder settings\n  can run code automatically, even without a model request. Continue only if you trust these files. Your trust\n  decision will be saved.\n\n› 1. Trust and continue\n  2. Back to Agent Command Center\n\n  enter continue · esc back · ⌃c quit\n",
    )
    .unwrap();
    let _ = fs::remove_file(sb.mock_state.join("herdr_send_keys.log"));
    let drift_ans = sb.run_no_stdin(
        &[
            "answer",
            "child-hum",
            "--prompt-id",
            &drift_pid,
            "--choice",
            "1",
            "--json",
        ],
        &lead_h,
    );
    assert!(
        !drift_ans.status.success(),
        "answer MUST reject drifted real Codex 0.177.3 folder trust dialog"
    );
    assert!(
        !sb.mock_state.join("herdr_send_keys.log").exists(),
        "drifted Codex 0.177.3 folder trust dialog MUST send 0 keys"
    );

    // 2. Host key-send transport uncertainty -> `status = unknown`, `retry_safe = false`, exit 7!
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        "Do you want to run `make`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    let pid = parse_stdout_json(&sb.run_no_stdin(&["peek", "child-hum", "--json"], &lead_h))
        ["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state.join(format!("send_keys_mode_{pane}")),
        "malformed",
    )
    .unwrap();
    let unk = sb.run_no_stdin(
        &[
            "answer",
            "child-hum",
            "--prompt-id",
            &pid,
            "--choice",
            "1",
            "--json",
        ],
        &lead_h,
    );
    assert_eq!(unk.status.code(), Some(7));
    let unk_json = parse_stdout_json(&unk);
    assert_eq!(unk_json["ok"], false);
    assert_eq!(unk_json["data"]["status"], "unknown");
    assert_eq!(unk_json["data"]["retry_safe"], false);
    assert_eq!(unk_json["error"]["code"], "operation_unknown");
    assert_eq!(unk_json["error"]["retry_safe"], false);
    assert!(
        unk_json["data"]["human_handoff"]["summary"]
            .as_str()
            .unwrap()
            .contains(&pane)
    );

    // 3. Post-send read-back failure on `hc` -> MCP `isError=true`, `status=unknown`, `retry_safe=false`.
    let lead_hc = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
    let sp_hc = sb.run_no_stdin(
        &[
            "spawn",
            "codex",
            "--full-name",
            "hc-unk",
            "--cwd",
            "/tmp",
            "--prompt",
            "Build.",
            "--json",
        ],
        &lead_hc,
    );
    let hc_pane = parse_stdout_json(&sp_hc)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_hc_status(&hc_pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("hc_screen_{hc_pane}")),
        "Do you want to run `make`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    let hc_pid = sb.mcp_call(&lead_hc, "peek", json!({"child": "hc-unk"}))["result"]
        ["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state
            .join(format!("hc_read_fail_after_keys_{hc_pane}")),
        "1",
    )
    .unwrap();
    let hc_unk = sb.mcp_call(
        &lead_hc,
        "answer",
        json!({"child": "hc-unk", "prompt_id": hc_pid, "choice": "1"}),
    );
    assert_eq!(hc_unk["result"]["isError"], true);
    assert_eq!(
        hc_unk["result"]["structuredContent"]["data"]["status"],
        "unknown"
    );
    assert_eq!(
        hc_unk["result"]["structuredContent"]["data"]["retry_safe"],
        false
    );
    assert_eq!(
        hc_unk["result"]["structuredContent"]["error"]["code"],
        "operation_unknown"
    );
    assert_eq!(
        hc_unk["result"]["structuredContent"]["error"]["retry_safe"],
        false
    );
}

#[test]
fn ac3_strict_parent_authorization_no_raw_keys_and_legacy_daemon_capability_gate() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let peer = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "priv-child",
            "--cwd",
            "/tmp",
            "--prompt",
            "Check auth.",
            "--json",
        ],
        &lead,
    );
    let child_pane = parse_stdout_json(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", child_pane.as_str())];

    sb.set_herdr_status(&child_pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{child_pane}")),
        "Do you want to run `ls`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();

    let pid = parse_stdout_json(&sb.run_no_stdin(&["peek", "priv-child", "--json"], &lead))["data"]
        ["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Peer Main Agent cannot answer another parent's child (`not_parent`, exit 9).
    let peer_try = sb.run_no_stdin(
        &[
            "answer",
            "priv-child",
            "--prompt-id",
            &pid,
            "--choice",
            "1",
            "--json",
        ],
        &peer,
    );
    assert_eq!(peer_try.status.code(), Some(9));
    assert_eq!(parse_stdout_json(&peer_try)["error"]["code"], "not_parent");

    // 2. Sub-agent cannot answer itself (`not_authorized`, exit 9).
    let child_try = sb.run_no_stdin(
        &[
            "answer",
            "priv-child",
            "--prompt-id",
            &pid,
            "--choice",
            "1",
            "--json",
        ],
        &child_env,
    );
    assert_eq!(child_try.status.code(), Some(9));
    assert_eq!(
        parse_stdout_json(&child_try)["error"]["code"],
        "not_authorized"
    );

    // 3. Parent cannot target itself (`not_parent`, exit 9).
    let self_try = sb.run_no_stdin(
        &[
            "answer",
            "lead",
            "--prompt-id",
            &pid,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(self_try.status.code(), Some(9));
    assert_eq!(parse_stdout_json(&self_try)["error"]["code"], "not_parent");

    // 4. Management clients (`manage_cli` & `manage_mcp`) over raw IPC with forged parent claims
    //    MUST fail closed (`not_authorized`, exit 9, stage `auth`, ZERO host calls!).
    let _ = fs::write(sb.mock_state.join("herdr.log"), "");
    for mgmt_kind in &["manage_cli", "manage_mcp"] {
        let stream = UnixStream::connect(&sb.socket_path).expect("connect daemon socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);
        let hello_bytes = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello",
            "params": {"proto": PROTO_VERSION, "client_version": "0.1.0", "client_kind": mgmt_kind}
        }))
        .unwrap();
        write_frame(&mut writer, &hello_bytes).unwrap();
        let _hello = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();

        let ans_bytes = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "answer",
            "params": {
                "caller": {"host": "herdr", "pane_id": "w1:p1"},
                "args": {"child": "priv-child", "prompt_id": pid, "choice": "1"}
            }
        }))
        .unwrap();
        write_frame(&mut writer, &ans_bytes).unwrap();
        let raw = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        let resp: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(resp["error"]["data"]["code"], "not_authorized");
        assert_eq!(resp["error"]["data"]["exit_code"], 9);
        assert_eq!(resp["error"]["data"]["stage"], "auth");
    }
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr.log"))
            .unwrap()
            .trim(),
        "",
        "management answer rejection must execute ZERO host calls"
    );

    // 5. `patmat-manage` stays strictly 3 tools.
    let mgmt_tools = management_mcp_tools();
    let mgmt_names: Vec<&str> = mgmt_tools
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(mgmt_names, vec!["list_agents", "ask_agent", "get_result"]);

    // 6. CLI `--keys` and MCP `keys` are strictly rejected (`usage` / `invalid_argument`).
    let cli_keys = sb.run_no_stdin(
        &[
            "answer",
            "priv-child",
            "--prompt-id",
            &pid,
            "--keys",
            "enter",
            "--json",
        ],
        &lead,
    );
    assert_eq!(cli_keys.status.code(), Some(2));

    let mcp_keys = sb.mcp_call(
        &lead,
        "answer",
        json!({"child": "priv-child", "prompt_id": pid, "choice": "1", "keys": ["enter"]}),
    );
    assert_eq!(mcp_keys["result"]["isError"], true);
    assert_eq!(
        mcp_keys["result"]["structuredContent"]["error"]["code"],
        "invalid_argument"
    );

    // CLI `--help` exits 0 and documents `--prompt-id`, `--choice`, and `--`.
    let help = sb.run_no_stdin(&["answer", "--help"], &lead);
    assert_eq!(help.status.code(), Some(0));
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("--prompt-id"));
    assert!(help_txt.contains("--choice"));
    assert!(help_txt.contains("-- "));

    // Zero keys sent during all rejected calls above!
    assert!(!sb.mock_state.join("herdr_send_keys.log").exists());

    // 7. Legitimate parent's `prompt_id` survived all unauthorized attacks and works cleanly now!
    fs::write(
        sb.mock_state
            .join(format!("screen_after_keys_{child_pane}")),
        "done\n› \n",
    )
    .unwrap();
    fs::write(
        sb.mock_state
            .join(format!("status_after_keys_{child_pane}")),
        "working",
    )
    .unwrap();
    let ok_ans = sb.run_no_stdin(
        &[
            "answer",
            "priv-child",
            "--prompt-id",
            &pid,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(ok_ans.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&ok_ans)["data"]["status"], "unblocked");

    // 8. Legacy daemon missing `managed.answer.v1` -> CLI & MCP fail closed (exit 12) before RPC.
    let legacy_sb = AnswerSandbox::new();
    let listener = UnixListener::bind(&legacy_sb.socket_path).unwrap();
    let legacy_caps: Vec<String> = DAEMON_CAPABILITIES
        .iter()
        .copied()
        .filter(|&c| c != capability::MANAGED_ANSWER_V1)
        .map(str::to_string)
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let saw_answer_rpc = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let saw_bg = Arc::clone(&saw_answer_rpc);
    let srv = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_bg.load(Ordering::SeqCst) && Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut writer = BufWriter::new(stream);
                    while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                        let req = parse_request(&frame).unwrap();
                        if req.method == "hello" {
                            let hello = HelloResult {
                                proto: PROTO_VERSION,
                                daemon_version: "0.1.0-legacy".into(),
                                schema_version: 2,
                                daemon_id: "d_legacy".into(),
                                pid: std::process::id(),
                                max_frame_bytes: MAX_FRAME_BYTES,
                                build_revision: None,
                                daemon_executable: None,
                                daemon_binary_sha256: None,
                                capabilities: legacy_caps.clone(),
                            };
                            let resp =
                                RpcResponse::ok(req.id, serde_json::to_value(hello).unwrap());
                            let _ = write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap());
                        } else {
                            if req.method == "answer" {
                                saw_bg.store(true, Ordering::SeqCst);
                            }
                            let resp = RpcResponse::err(
                                req.id,
                                RpcError::new(rpc_code::UNKNOWN_METHOD, "unknown"),
                            );
                            let _ = write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap());
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let fake_pid = "prm_0123456789abcdef0123456789abcdef";
    let cli_legacy = legacy_sb.run_no_stdin(
        &[
            "answer",
            "priv-child",
            "--prompt-id",
            fake_pid,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(cli_legacy.status.code(), Some(12));
    assert_eq!(
        parse_stdout_json(&cli_legacy)["error"]["code"],
        "daemon_capability_unsupported"
    );

    let mcp_legacy = legacy_sb.mcp_call(
        &lead,
        "answer",
        json!({"child": "priv-child", "prompt_id": fake_pid, "choice": "1"}),
    );
    assert_eq!(mcp_legacy["result"]["isError"], true);
    assert_eq!(
        mcp_legacy["result"]["structuredContent"]["error"]["code"],
        "daemon_capability_unsupported"
    );
    assert_eq!(
        mcp_legacy["result"]["structuredContent"]["error"]["exit_code"],
        12
    );

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
    assert!(
        !saw_answer_rpc.load(Ordering::SeqCst),
        "client MUST fail closed before transmitting answer RPC to legacy daemon"
    );
}

#[test]
fn zero_persistence_canary_byte_scan_across_sqlite_wal_shm_logs_backups_and_errors() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    let mcp_log = sb._root.path().join("mcp-traffic.log");
    let mcp_log_str = mcp_log.display().to_string();
    let lead = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("PATMAT_MCP_LOG", mcp_log_str.as_str()),
    ];

    let c_body = "PM30_CANARY_DIALOG_BODY_99101";
    let c_opt = "PM30_CANARY_OPTION_LABEL_99102";
    let c_ctx = "PM30_CANARY_SCREEN_CTX_99103";
    let c_bad_choice = "PM30_CANARY_BAD_CHOICE_99104";
    let c_still = "PM30_CANARY_STILL_BLOCKED_99105";

    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "canary-c",
            "--cwd",
            "/tmp",
            "--prompt",
            "Run secret job.",
            "--json",
        ],
        &lead,
    );
    let pane = parse_stdout_json(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        format!(
            "ctx line: {c_ctx}\nDo you want to run `deploy --secret={c_body}`?\n› 1. Allow once ({c_opt})\n  2. Deny\n"
        ),
    )
    .unwrap();

    // 1. Peek via CLI and MCP.
    let pk_cli = sb.run_no_stdin(&["peek", "canary-c", "--json"], &lead);
    assert_eq!(pk_cli.status.code(), Some(0));
    let pk_mcp = sb.mcp_call(&lead, "peek", json!({"child": "canary-c"}));
    let p1 = pk_mcp["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Rejected bad `--choice` canary via CLI and MCP: MUST NOT even appear in stderr/error message!
    let bad_cli = sb.run_no_stdin(
        &[
            "answer",
            "canary-c",
            "--prompt-id",
            &p1,
            "--choice",
            c_bad_choice,
            "--json",
        ],
        &lead,
    );
    assert_eq!(bad_cli.status.code(), Some(2));
    assert!(
        !String::from_utf8_lossy(&bad_cli.stdout).contains(c_bad_choice)
            && !String::from_utf8_lossy(&bad_cli.stderr).contains(c_bad_choice),
        "CLI rejected choice error MUST NEVER echo raw choice canary"
    );

    let bad_mcp = sb.mcp_call(
        &lead,
        "answer",
        json!({"child": "canary-c", "prompt_id": p1, "choice": c_bad_choice}),
    );
    assert_eq!(bad_mcp["result"]["isError"], true);
    assert!(
        !serde_json::to_string(&bad_mcp)
            .unwrap()
            .contains(c_bad_choice),
        "MCP rejected choice error MUST NEVER echo raw choice canary"
    );

    // 3. Answer -> `still_blocked` with another canary dialog, then answer -> `unblocked`.
    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        format!("Do you want to run `step2 --secret={c_still}`?\n› 1. Allow once\n  2. Deny\n"),
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "blocked",
    )
    .unwrap();
    let ans_still = sb.mcp_call(
        &lead,
        "answer",
        json!({"child": "canary-c", "prompt_id": p1, "choice": "1"}),
    );
    assert_eq!(
        ans_still["result"]["structuredContent"]["data"]["status"],
        "still_blocked"
    );
    let p2 = ans_still["result"]["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        format!("running step2 {c_still}\nWorking…\n"),
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "working",
    )
    .unwrap();
    let ans_ok = sb.run_no_stdin(
        &[
            "answer",
            "canary-c",
            "--prompt-id",
            &p2,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(ans_ok.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&ans_ok)["data"]["status"], "unblocked");

    // 4. Stop daemon cleanly and create a SQLite backup so backup files are scanned too!
    let _ = sb.run_no_stdin(&["daemon", "stop"], &lead);
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        let backup_dir = sb.state_dir.join("backups");
        fs::create_dir_all(&backup_dir).unwrap();
        let backup_path = backup_dir.join("verify-answer-backup.sqlite3");
        let backup_str = backup_path.to_string_lossy().into_owned();
        store
            .connection()
            .execute("VACUUM INTO ?1", [backup_str.as_str()])
            .expect("online SQLite backup should succeed");
        assert!(backup_path.exists());

        // `peek` with RAM-only PromptRegistry STILL writes ZERO rows to `operations`.
        let peek_ops: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE method = 'peek'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(peek_ops, 0, "peek MUST NEVER write to operations table");

        // Inspect `operations` rows for `method = 'answer'`: must have 64-hex `args_sha256` and
        // strictly scalar/enum `outcome_json` (no choice, keys, prompt_id, or lines!).
        let mut stmt = store
            .connection()
            .prepare(
                "SELECT args_sha256, state, outcome_json FROM operations WHERE method = 'answer'",
            )
            .unwrap();
        let rows: Vec<(String, String, Option<String>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 2, "expected 2 completed answer operation rows");
        for (sha, st, outcome) in &rows {
            assert_eq!(sha.len(), 64, "args_sha256 must be 64 hex chars");
            assert_eq!(st, "completed");
            let parsed: Value = serde_json::from_str(outcome.as_deref().unwrap()).unwrap();
            let obj = parsed.as_object().unwrap();
            assert!(obj.get("choice").is_none());
            assert!(obj.get("keys").is_none());
            assert!(obj.get("prompt_id").is_none());
            assert!(obj.get("lines").is_none());
            assert!(matches!(
                obj["status"].as_str(),
                Some("unblocked" | "still_blocked" | "unknown")
            ));
        }
    }

    // 5. Full-tree byte-level scan across `state_dir` (SQLite, WAL, SHM, logs, backups) + `PATMAT_MCP_LOG`.
    let mut files = Vec::new();
    collect_all_files(&sb.state_dir, &mut files);
    if mcp_log.exists() {
        files.push(mcp_log.clone());
    }
    assert!(
        files
            .iter()
            .any(|p| p.file_name().and_then(|s| s.to_str()) == Some("state.sqlite3")),
        "state.sqlite3 must be scanned"
    );
    assert!(
        files
            .iter()
            .any(|p| p.to_string_lossy().contains("backups")),
        "backup file must be scanned"
    );

    let canaries = [c_body, c_opt, c_ctx, c_bad_choice, c_still];
    for file in &files {
        let raw = fs::read(file).unwrap();
        for canary in &canaries {
            assert!(
                !bytes_contain(&raw, canary.as_bytes()),
                "ZERO-PERSISTENCE VIOLATION: canary {canary} found in {}",
                file.display()
            );
        }
    }
}

#[test]
fn concurrent_race_same_prompt_id_and_idempotent_operation_replay() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();
    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "race-c",
            "--cwd",
            "/tmp",
            "--prompt",
            "Run race test.",
            "--json",
        ],
        &lead,
    );
    let pane = parse_stdout_json(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        "Select deployment mode:\n› 1. Canary\n  2. Full\nEnter to select · Esc to cancel\n",
    )
    .unwrap();

    let pk = parse_stdout_json(&sb.run_no_stdin(&["peek", "race-c", "--json"], &lead));
    assert_eq!(pk["data"]["blocking"]["kind"], "choice");
    let pid = pk["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        "deploying canary\nWorking…\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "working",
    )
    .unwrap();

    // Launch two concurrent `answer` processes racing with the EXACT same one-time `prompt_id`.
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let b = Arc::clone(&barrier);
        let bin = sb.patmat_bin();
        let path_env = sb.path_env();
        let home_dir = sb.home_dir.clone();
        let mock_state = sb.mock_state.clone();
        let state_dir = sb.state_dir.clone();
        let config_dir = sb.config_dir.clone();
        let socket_path = sb.socket_path.clone();
        let pid_clone = pid.clone();
        handles.push(thread::spawn(move || {
            let mut c = Command::new(bin);
            c.args([
                "answer",
                "race-c",
                "--prompt-id",
                &pid_clone,
                "--choice",
                "1",
                "--json",
            ]);
            c.env_clear();
            c.env("PATH", path_env);
            c.env("HOME", home_dir);
            c.env("MOCK_STATE", mock_state);
            c.env("PATMAT_TEST_MODE", "1");
            c.env("PATMAT_STATE_DIR", state_dir);
            c.env("PATMAT_CONFIG_DIR", config_dir);
            c.env("PATMAT_SOCKET", socket_path);
            c.env("HERDR_ENV", "1");
            c.env("HERDR_PANE_ID", "w1:p1");
            c.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            b.wait();
            c.output().unwrap()
        }));
    }

    let mut codes = Vec::new();
    for h in handles {
        let out = h.join().unwrap();
        codes.push(out.status.code().unwrap());
    }
    codes.sort();
    assert_eq!(
        codes,
        vec![0, 11],
        "exactly one racing answer must succeed (0) and the other must fail (11)"
    );
    let keys_log = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap();
    assert_eq!(
        keys_log.lines().count(),
        1,
        "racing double-answer MUST emit strictly 1 host send-keys call"
    );

    // Also test idempotent `operation_id` replay over raw IPC (0 extra send-keys calls).
    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane}")),
        "Update available! 0.177.3 -> 0.178.0\n› 1. Update now\n  2. Skip\n",
    )
    .unwrap();
    let pk2 = parse_stdout_json(&sb.run_no_stdin(&["peek", "race-c", "--json"], &lead));
    assert_eq!(pk2["data"]["blocking"]["kind"], "update");
    let pid2 = pk2["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        "skipped update\n› \n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "idle",
    )
    .unwrap();

    let fixed_op = "op_1234567890abcdef1234567890abcdef";
    let send_raw_answer = |choice: &str| -> Value {
        let stream = UnixStream::connect(&sb.socket_path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);
        let hello = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello",
            "params": {"proto": PROTO_VERSION, "client_version": "0.1.0", "client_kind": "cli"}
        }))
        .unwrap();
        write_frame(&mut writer, &hello).unwrap();
        let _ = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        let req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "answer",
            "params": {
                "operation_id": fixed_op,
                "caller": {"host": "herdr", "pane_id": "w1:p1"},
                "args": {"child": "race-c", "prompt_id": pid2, "choice": choice}
            }
        }))
        .unwrap();
        write_frame(&mut writer, &req).unwrap();
        let raw = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        serde_json::from_slice(&raw).unwrap()
    };

    let first = send_raw_answer("2");
    assert_eq!(first["result"]["status"], "unblocked");
    let replay = send_raw_answer("2");
    assert_eq!(replay["result"]["status"], "unblocked");
    assert_eq!(replay["result"]["operation_id"], fixed_op);
    // Different args with same `operation_id` -> `operation_conflict`!
    let conflict = send_raw_answer("1");
    assert_eq!(conflict["error"]["data"]["code"], "operation_conflict");
    // Strictly 2 total send-keys calls across the entire test (1 for Choice + 1 for Update).
    let keys_log_final = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap();
    assert_eq!(keys_log_final.lines().count(), 2);
}

#[test]
fn r1_1_wrapped_multiline_option_navigates_up_and_excessive_wrap_fails_closed() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "wrap-c",
            "--cwd",
            "/tmp",
            "--prompt",
            "Edit README.md",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp.status.code(), Some(0));
    let pane = parse_stdout_json(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_status(&pane, "blocked", true);

    // 1. Wrapped option 2 + `❯ 3. No`: MUST recognize all 3 options with cursor on 3, so
    //    `--choice 1` sends `up up enter` (NEVER mis-keyed as cursorless `1 enter`!).
    let wrapped_modal = concat!(
        "Do you want to make this edit to README.md?\n",
        "  1. Yes\n",
        "  2. Yes, and don't ask again for edits in\n",
        "     /tmp/repo/subdir\n",
        "❯ 3. No\n",
        "Enter to confirm · Esc to cancel\n"
    );
    fs::write(sb.mock_state.join(format!("screen_{pane}")), wrapped_modal).unwrap();

    let pk = parse_stdout_json(&sb.run_no_stdin(&["peek", "wrap-c", "--json"], &lead));
    let blk = &pk["data"]["blocking"];
    assert_eq!(blk["parent_answerable"], true);
    assert_eq!(blk["requires_human"], false);
    assert_eq!(blk["allowed_actions"], json!(["1", "2", "3", "cancel"]));
    let pid = blk["prompt_id"].as_str().unwrap().to_string();

    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        "Applying edit...\nWorking…\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "working",
    )
    .unwrap();

    let ans = sb.run_no_stdin(
        &[
            "answer",
            "wrap-c",
            "--prompt-id",
            &pid,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        ans.status.code(),
        Some(0),
        "wrapped multiline option answer failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ans.stdout),
        String::from_utf8_lossy(&ans.stderr)
    );
    assert_eq!(parse_stdout_json(&ans)["data"]["status"], "unblocked");
    let sent = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap();
    assert_eq!(
        sent.trim(),
        format!("{pane} up up enter"),
        "cursor on option 3 after wrapped option 2 MUST emit `up up enter`, never `1 enter`"
    );

    // 2. Excessively wrapped (> 4 continuation lines) before `❯ 3. No`: MUST fail closed as
    //    `requires_human = true`, `parent_answerable = false`, `prompt_id = null`.
    sb.set_herdr_status(&pane, "blocked", true);
    let excessive_wrap = concat!(
        "Do you want to make this edit to README.md?\n",
        "  1. Yes\n",
        "  2. Yes, and don't ask again for edits in\n",
        "     /tmp/repo/a\n",
        "     /tmp/repo/b\n",
        "     /tmp/repo/c\n",
        "     /tmp/repo/d\n",
        "     /tmp/repo/e\n",
        "❯ 3. No\n",
        "Enter to confirm · Esc to cancel\n"
    );
    fs::write(sb.mock_state.join(format!("screen_{pane}")), excessive_wrap).unwrap();
    let pk_fail = parse_stdout_json(&sb.run_no_stdin(&["peek", "wrap-c", "--json"], &lead));
    let blk_fail = &pk_fail["data"]["blocking"];
    assert_eq!(blk_fail["requires_human"], true);
    assert_eq!(blk_fail["parent_answerable"], false);
    assert!(
        blk_fail.get("prompt_id").is_none() || blk_fail["prompt_id"].is_null(),
        "unparseable wrapped menu with trailing cursor MUST NEVER issue prompt_id: {blk_fail}"
    );
}

#[test]
fn r1_2_herdr_codex_pre_turn1_spawn_terminal_dialog_answered_without_identity_unverified() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    // Simulate a freshly spawned `herdr` Codex child stopped at a startup Update dialog BEFORE
    // Turn-1 `agent_session` exists (`herdr:spawn_terminal` placeholder incarnation).
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "1").unwrap();
    let update_modal = concat!(
        "Update available! 0.177.3 -> 0.178.0\n",
        "› 1. Update now\n",
        "  2. Skip\n",
        "Enter to confirm · Esc to cancel\n"
    );
    fs::write(sb.mock_state.join("screen"), update_modal).unwrap();

    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "codex",
            "--full-name",
            "codex-pre1",
            "--cwd",
            "/tmp",
            "--no-prompt",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        sp.status.code(),
        Some(0),
        "spawn codex pre-turn-1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_json = parse_stdout_json(&sp);
    let pane = sp_json["data"]["pane_id"].as_str().unwrap().to_string();

    // Confirm mock roster genuinely has `agent_session: null` (`identity_verified == false`).
    let agents_raw: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    let codex_row = agents_raw["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == pane)
        .unwrap();
    assert!(codex_row["agent_session"].is_null());

    // `peek` issues a one-time `prompt_id` on the pre-Turn-1 `herdr:spawn_terminal` Codex child.
    let pk = parse_stdout_json(&sb.run_no_stdin(&["peek", "codex-pre1", "--json"], &lead));
    let blk = &pk["data"]["blocking"];
    assert_eq!(blk["kind"], "update");
    assert_eq!(blk["parent_answerable"], true);
    assert_eq!(blk["allowed_actions"], json!(["1", "2", "cancel"]));
    let pid = blk["prompt_id"].as_str().unwrap().to_string();

    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        "› \n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "idle",
    )
    .unwrap();

    // `answer` MUST accept the matching `herdr:spawn_terminal` placeholder and unblock Codex
    // instead of rejecting with `identity_unverified`!
    let ans = sb.run_no_stdin(
        &[
            "answer",
            "codex-pre1",
            "--prompt-id",
            &pid,
            "--choice",
            "2",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        ans.status.code(),
        Some(0),
        "pre-turn-1 herdr codex answer failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ans.stdout),
        String::from_utf8_lossy(&ans.stderr)
    );
    assert_eq!(parse_stdout_json(&ans)["data"]["status"], "unblocked");
    let sent = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap();
    assert_eq!(sent.trim(), format!("{pane} down enter"));

    // Safety invariant: if the pane's `terminal_id` is replaced by another pre-Turn-1 Codex,
    // `peek`/`answer` MUST NOT accept the replaced pane!
    sb.set_herdr_status(&pane, "blocked", true);
    fs::write(sb.mock_state.join(format!("screen_{pane}")), update_modal).unwrap();
    let pk2 = parse_stdout_json(&sb.run_no_stdin(&["peek", "codex-pre1", "--json"], &lead));
    let pid2 = pk2["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut replaced: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in replaced["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == pane {
            a["terminal_id"] = json!("term_replaced_other");
        }
    }
    fs::write(
        sb.mock_state.join("agents.json"),
        serde_json::to_string_pretty(&replaced).unwrap(),
    )
    .unwrap();
    let ans_replaced = sb.run_no_stdin(
        &[
            "answer",
            "codex-pre1",
            "--prompt-id",
            &pid2,
            "--choice",
            "2",
            "--json",
        ],
        &lead,
    );
    assert_ne!(ans_replaced.status.code(), Some(0));
    let sent_after = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap();
    assert_eq!(
        sent_after.lines().count(),
        1,
        "replaced terminal_id MUST NEVER receive keys"
    );
}

#[test]
fn r1_3_tall_terminal_peek_lines_propagates_to_answer_pre_send_and_readback() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_mock_herdr();
    sb.seed_herdr_peers();

    let lead = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "tall-c",
            "--cwd",
            "/tmp",
            "--prompt",
            "Run tests",
            "--json",
        ],
        &lead,
    );
    assert_eq!(sp.status.code(), Some(0));
    let pane = parse_stdout_json(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_status(&pane, "blocked", true);

    // 6-line approval modal + 29 trailing blank lines = 35 lines total!
    // Reading only the last 32 lines truncates the top 3 lines of the modal (`Do you want to run...`
    // and options 1..2), so `answer` MUST reuse the `read_lines` window recorded by `peek --lines 50`!
    let mut tall_modal_1 = String::from(concat!(
        "Do you want to run `cargo test --workspace`?\n",
        "  1. Allow once\n",
        "  2. Allow for this session\n",
        "❯ 3. Deny\n",
        "Enter to select · Esc to cancel\n",
        "Claude Code\n"
    ));
    for _ in 0..29 {
        tall_modal_1.push('\n');
    }
    fs::write(sb.mock_state.join(format!("screen_{pane}")), &tall_modal_1).unwrap();

    // Verify that `peek --lines 50` sees the full 6-line modal and issues a `prompt_id`.
    let pk1 =
        parse_stdout_json(&sb.run_no_stdin(&["peek", "tall-c", "--lines", "50", "--json"], &lead));
    let blk1 = &pk1["data"]["blocking"];
    assert_eq!(blk1["kind"], "approval");
    assert_eq!(blk1["parent_answerable"], true);
    assert_eq!(blk1["allowed_actions"], json!(["1", "2", "3", "cancel"]));
    let pid1 = blk1["prompt_id"].as_str().unwrap().to_string();

    // After first answer, transition into a chained SECOND tall modal (6 lines + 29 blank lines)
    // to verify BOTH pre-send `read_screen` AND post-send read-back `read_screen` use `read_lines = 51`!
    let mut tall_modal_2 = String::from(concat!(
        "Do you want to run `cargo clippy --workspace`?\n",
        "› 1. Allow once\n",
        "  2. Allow for this session\n",
        "  3. Deny\n",
        "Enter to select · Esc to cancel\n",
        "Claude Code\n"
    ));
    for _ in 0..29 {
        tall_modal_2.push('\n');
    }
    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        &tall_modal_2,
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "blocked",
    )
    .unwrap();

    let ans1 = sb.run_no_stdin(
        &[
            "answer",
            "tall-c",
            "--prompt-id",
            &pid1,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        ans1.status.code(),
        Some(0),
        "tall terminal answer #1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ans1.stdout),
        String::from_utf8_lossy(&ans1.stderr)
    );
    let ans1_json = parse_stdout_json(&ans1);
    assert_eq!(ans1_json["data"]["status"], "still_blocked");
    assert_eq!(ans1_json["data"]["blocking"]["kind"], "approval");
    assert_eq!(ans1_json["data"]["blocking"]["parent_answerable"], true);
    let pid2 = ans1_json["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Now answer the chained tall modal using `pid2` (also preserving `read_lines = 51`!).
    fs::write(
        sb.mock_state.join(format!("screen_after_keys_{pane}")),
        "Running clippy...\nWorking…\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join(format!("status_after_keys_{pane}")),
        "working",
    )
    .unwrap();

    let ans2 = sb.run_no_stdin(
        &[
            "answer",
            "tall-c",
            "--prompt-id",
            &pid2,
            "--choice",
            "1",
            "--json",
        ],
        &lead,
    );
    assert_eq!(
        ans2.status.code(),
        Some(0),
        "tall terminal chained answer #2 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ans2.stdout),
        String::from_utf8_lossy(&ans2.stderr)
    );
    assert_eq!(parse_stdout_json(&ans2)["data"]["status"], "unblocked");

    let sent = fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap();
    let lines: Vec<&str> = sent.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], format!("{pane} up up enter"));
    assert_eq!(lines[1], format!("{pane} enter"));
}

#[test]
fn r1_4_host_rejected_stderr_canary_zero_persistence_on_herdr_and_hc() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.seed_herdr_peers();
    sb.seed_hc_peers();

    let canary = "HOST_ERR_SCREEN_CANARY_LEAK_777";
    let mcp_log = sb.mock_state.join("mcp_reject_canary.log");
    let mcp_log_str = mcp_log.to_string_lossy().into_owned();

    // 1. `herdr` CLI path: mock `send-keys` returns structured rejection embedding `canary` in
    //    `error.message`. Must fail cleanly (`target_gone`, exit 6) and NEVER echo or persist `canary`!
    let lead_h = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let sp_h = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "rej-herdr",
            "--cwd",
            "/tmp",
            "--prompt",
            "Work.",
            "--json",
        ],
        &lead_h,
    );
    let h_pane = parse_stdout_json(&sp_h)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_status(&h_pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{h_pane}")),
        "Do you want to run `make`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    let h_pid = parse_stdout_json(&sb.run_no_stdin(&["peek", "rej-herdr", "--json"], &lead_h))
        ["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state.join(format!("send_keys_mode_{h_pane}")),
        "reject_canary",
    )
    .unwrap();
    let h_ans = sb.run_no_stdin(
        &[
            "answer",
            "rej-herdr",
            "--prompt-id",
            &h_pid,
            "--choice",
            "1",
            "--json",
        ],
        &lead_h,
    );
    assert_eq!(h_ans.status.code(), Some(6));
    let h_stdout = String::from_utf8_lossy(&h_ans.stdout);
    let h_stderr = String::from_utf8_lossy(&h_ans.stderr);
    assert_eq!(parse_stdout_json(&h_ans)["error"]["code"], "target_gone");
    assert!(
        !h_stdout.contains(canary) && !h_stderr.contains(canary),
        "herdr Rejected error leaked raw host stderr canary! stdout={h_stdout} stderr={h_stderr}"
    );

    // 2. `hc` MCP path: mock `hc keys` returns structured rejection embedding `canary` in
    //    `error.message`. Must fail cleanly (`target_gone`) and NEVER echo or persist `canary`!
    let lead_hc = [
        ("HERDR_ENV", "0"),
        ("HC_TERMINAL_ID", "t1"),
        ("PATMAT_MCP_LOG", mcp_log_str.as_str()),
    ];
    let sp_hc = sb.run_no_stdin(
        &[
            "spawn",
            "codex",
            "--full-name",
            "rej-hc",
            "--cwd",
            "/tmp",
            "--prompt",
            "Work.",
            "--json",
        ],
        &lead_hc,
    );
    let hc_pane = parse_stdout_json(&sp_hc)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_hc_status(&hc_pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("hc_screen_{hc_pane}")),
        "Do you want to run `make`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    let hc_pid = sb.mcp_call(&lead_hc, "peek", json!({"child": "rej-hc"}))["result"]
        ["structuredContent"]["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state.join(format!("hc_keys_mode_{hc_pane}")),
        "reject_canary",
    )
    .unwrap();
    let hc_ans = sb.mcp_call(
        &lead_hc,
        "answer",
        json!({"child": "rej-hc", "prompt_id": hc_pid, "choice": "1"}),
    );
    assert_eq!(hc_ans["result"]["isError"], true);
    assert_eq!(
        hc_ans["result"]["structuredContent"]["error"]["code"],
        "target_gone"
    );
    let hc_resp_raw = serde_json::to_string(&hc_ans).unwrap();
    assert!(
        !hc_resp_raw.contains(canary),
        "hc MCP Rejected error leaked raw host stderr canary: {hc_resp_raw}"
    );

    // 3. Stop daemon, take online SQLite backup (`VACUUM INTO`), verify `operations` recorded
    //    both failed `answer` ops with fixed safe messages, and byte-scan EVERY file under
    //    `state_dir` (SQLite, WAL, SHM, logs, backups) + `PATMAT_MCP_LOG`!
    let _ = sb.run_no_stdin(&["daemon", "stop"], &lead_h);
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        let backup_dir = sb.state_dir.join("backups");
        fs::create_dir_all(&backup_dir).unwrap();
        let backup_path = backup_dir.join("verify-reject-canary-backup.sqlite3");
        let backup_str = backup_path.to_string_lossy().into_owned();
        store
            .connection()
            .execute("VACUUM INTO ?1", [backup_str.as_str()])
            .expect("SQLite backup should succeed");

        let mut stmt = store
            .connection()
            .prepare("SELECT state, outcome_json FROM operations WHERE method = 'answer'")
            .unwrap();
        let rows: Vec<(String, Option<String>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 2, "expected 2 failed answer rows");
        for (st, outcome) in &rows {
            assert_eq!(st, "failed");
            let parsed: Value = serde_json::from_str(outcome.as_deref().unwrap()).unwrap();
            assert_eq!(parsed["code"], "target_gone");
            assert_eq!(parsed["message"], "answer failed (target_gone)");
            assert!(parsed["target"].is_null());
            assert!(
                !outcome.as_deref().unwrap().contains(canary),
                "operations.outcome_json must never contain host stderr canary"
            );
        }
    }

    let mut files = Vec::new();
    collect_all_files(&sb.state_dir, &mut files);
    if mcp_log.exists() {
        files.push(mcp_log);
    }
    assert!(
        files
            .iter()
            .any(|p| p.file_name().and_then(|s| s.to_str()) == Some("state.sqlite3")),
        "state.sqlite3 must be scanned"
    );
    for file in &files {
        let raw = fs::read(file).unwrap();
        assert!(
            !bytes_contain(&raw, canary.as_bytes()),
            "ZERO-PERSISTENCE VIOLATION: host stderr canary {canary} found in {}",
            file.display()
        );
    }
}

#[test]
fn spec_w5b_all_three_unknown_answer_paths_sync_progress_and_protect_replaced_or_closed_turns() {
    let sb = AnswerSandbox::new();
    sb.install_dummy_cli("claude");
    sb.install_dummy_cli("codex");
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.seed_herdr_peers();
    sb.seed_hc_peers();

    let lead_h = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let lead_hc = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
    let screen_canary = "W5B_UNKNOWN_SCREEN_CANARY_55123";

    let host_herdr_tokens = |pane: &str| -> Value {
        let doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        doc["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["pane_id"].as_str() == Some(pane))
            .unwrap()["tokens"]
            .clone()
    };
    let host_hc_labels = |addr: &str| -> Value {
        let doc: Value = serde_json::from_str(
            &fs::read_to_string(sb.mock_state.join("terminals.json")).unwrap(),
        )
        .unwrap();
        doc["result"]["terminals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["address"].as_str() == Some(addr))
            .unwrap()["labels"]
            .clone()
    };

    // --- Path 1: `DialogKeySendOutcome::Unknown` + same live instance confirmed on `herdr` ---
    let sp1 = parse_stdout_json(&sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "w5b-p1",
            "--cwd",
            "/tmp",
            "--prompt",
            "Path 1 task.",
            "--json",
        ],
        &lead_h,
    ));
    let pane1 = sp1["data"]["pane_id"].as_str().unwrap().to_string();
    sb.set_herdr_status(&pane1, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane1}")),
        format!("Do you want to run `make {screen_canary}`?\n› 1. Allow once\n  2. Deny\n"),
    )
    .unwrap();
    let pk1 = parse_stdout_json(&sb.run_no_stdin(&["peek", "w5b-p1", "--json"], &lead_h));
    assert_eq!(pk1["data"]["progress"]["label"], "T1 · blocked (approval)");
    assert_eq!(pk1["data"]["progress"]["waiting_on"], "parent");
    let rev_before_1 = pk1["data"]["progress"]["revision"].as_i64().unwrap();
    let pid1 = pk1["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(
        sb.mock_state.join(format!("send_keys_mode_{pane1}")),
        "malformed",
    )
    .unwrap();
    let ans1 = sb.run_no_stdin(
        &[
            "answer",
            "w5b-p1",
            "--prompt-id",
            &pid1,
            "--choice",
            "1",
            "--json",
        ],
        &lead_h,
    );
    assert_eq!(ans1.status.code(), Some(7));
    let ans1_json = parse_stdout_json(&ans1);
    assert_eq!(ans1_json["data"]["status"], "unknown");
    assert_eq!(ans1_json["data"]["retry_safe"], false);
    assert_eq!(ans1_json["data"]["waiting_on"], "user");
    assert_eq!(
        ans1_json["data"]["progress"]["waiting_on"], "user",
        "Path 1 Unknown MUST sync progress with waiting_on=user: {ans1_json}"
    );
    let rev_after_1 = ans1_json["data"]["progress"]["revision"].as_i64().unwrap();
    assert!(
        rev_after_1 > rev_before_1,
        "Path 1 Unknown MUST monotonically advance projection revision ({rev_after_1} > {rev_before_1})"
    );
    assert_ne!(
        ans1_json["data"]["progress"]["label"], "T1 · blocked (approval)",
        "Path 1 Unknown MUST invalidate stale approval label: {ans1_json}"
    );
    let tok1 = host_herdr_tokens(&pane1);
    assert_eq!(tok1["waiting_on"], "user");
    assert_ne!(tok1["progress"], "T1 · blocked (approval)");

    // Subsequent `me` and `who --mine` MUST agree on `waiting_on = user` (not revert to `parent`)!
    let me1 = parse_stdout_json(&sb.run_no_stdin(&["me", "--json"], &lead_h));
    let me1_child = me1["data"]["children"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["pane_id"] == pane1)
        .unwrap();
    assert_eq!(me1_child["progress"]["waiting_on"], "user");

    // Consumed prompt_id MUST NOT be reusable!
    let reuse1 = sb.run_no_stdin(
        &[
            "answer",
            "w5b-p1",
            "--prompt-id",
            &pid1,
            "--choice",
            "1",
            "--json",
        ],
        &lead_h,
    );
    assert!(!reuse1.status.success());

    // --- Path 1b: `DialogKeySendOutcome::Unknown` + host unreachable on re-inspect ---
    //     SQLite projection updates conservatively (`waiting_on=user`), ZERO host token write!
    let pk1b = parse_stdout_json(&sb.run_no_stdin(&["peek", "w5b-p1", "--json"], &lead_h));
    assert_eq!(pk1b["data"]["progress"]["waiting_on"], "parent");
    let rev_before_1b = pk1b["data"]["progress"]["revision"].as_i64().unwrap();
    let pid1b = pk1b["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let herdr_log_before = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    let meta_writes_before = herdr_log_before
        .lines()
        .filter(|l| l.contains("pane report-metadata") && l.contains(&pane1))
        .count();

    fs::write(
        sb.mock_state.join(format!("send_keys_mode_{pane1}")),
        "malformed",
    )
    .unwrap();
    fs::write(
        sb.mock_state
            .join(format!("get_unavailable_after_keys_{pane1}")),
        "1",
    )
    .unwrap();
    let ans1b = parse_stdout_json(&sb.run_no_stdin(
        &[
            "answer",
            "w5b-p1",
            "--prompt-id",
            &pid1b,
            "--choice",
            "1",
            "--json",
        ],
        &lead_h,
    ));
    assert_eq!(ans1b["data"]["status"], "unknown");
    assert_eq!(ans1b["data"]["waiting_on"], "user");
    assert_eq!(ans1b["data"]["progress"]["waiting_on"], "user");
    assert!(ans1b["data"]["progress"]["revision"].as_i64().unwrap() > rev_before_1b);
    let herdr_log_after = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    let meta_writes_after = herdr_log_after
        .lines()
        .filter(|l| l.contains("pane report-metadata") && l.contains(&pane1))
        .count();
    assert_eq!(
        meta_writes_after, meta_writes_before,
        "host-unreachable Path 1 Unknown MUST defer host projection writes (write_to_host=false)"
    );

    // --- Path 2: Post-send `read_screen` failure on `hc` with SAME live instance confirmed ---
    let sp2 = parse_stdout_json(&sb.run_no_stdin(
        &[
            "spawn",
            "codex",
            "--full-name",
            "w5b-hc-p2",
            "--cwd",
            "/tmp",
            "--prompt",
            "Path 2 hc task.",
            "--json",
        ],
        &lead_hc,
    ));
    let hc_pane = sp2["data"]["pane_id"].as_str().unwrap().to_string();
    sb.set_hc_status(&hc_pane, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("hc_screen_{hc_pane}")),
        format!("Do you want to run `cargo test {screen_canary}`?\n› 1. Allow once\n  2. Deny\n"),
    )
    .unwrap();
    let pk2 = parse_stdout_json(&sb.run_no_stdin(&["peek", "w5b-hc-p2", "--json"], &lead_hc));
    assert_eq!(pk2["data"]["progress"]["label"], "T1 · blocked (approval)");
    assert_eq!(pk2["data"]["progress"]["waiting_on"], "parent");
    assert_eq!(host_hc_labels(&hc_pane)["patmat.waiting_on"], "parent");
    let rev_before_2 = pk2["data"]["progress"]["revision"].as_i64().unwrap();
    let pid2 = pk2["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(
        sb.mock_state
            .join(format!("hc_read_fail_after_keys_{hc_pane}")),
        "1",
    )
    .unwrap();
    let ans2 = parse_stdout_json(&sb.run_no_stdin(
        &[
            "answer",
            "w5b-hc-p2",
            "--prompt-id",
            &pid2,
            "--choice",
            "1",
            "--json",
        ],
        &lead_hc,
    ));
    assert_eq!(ans2["data"]["status"], "unknown");
    assert_eq!(ans2["data"]["retry_safe"], false);
    assert_eq!(ans2["data"]["waiting_on"], "user");
    assert_eq!(
        ans2["data"]["progress"]["waiting_on"], "user",
        "Path 2 read_screen failure MUST sync progress with waiting_on=user: {ans2}"
    );
    assert!(ans2["data"]["progress"]["revision"].as_i64().unwrap() > rev_before_2);
    assert_ne!(ans2["data"]["progress"]["label"], "T1 · blocked (approval)");
    let lbl2 = host_hc_labels(&hc_pane);
    assert_eq!(lbl2["patmat.waiting_on"], "user");
    assert_ne!(lbl2["patmat.progress"], "T1 · blocked (approval)");

    // --- Path 2b: Pane replaced by a DIFFERENT instance during `send-keys` -> ZERO projection on replaced pane! ---
    let sp3 = parse_stdout_json(&sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "w5b-replaced",
            "--cwd",
            "/tmp",
            "--prompt",
            "Path 2b replaced pane.",
            "--json",
        ],
        &lead_h,
    ));
    let pane3 = sp3["data"]["pane_id"].as_str().unwrap().to_string();
    sb.set_herdr_status(&pane3, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane3}")),
        format!("Do you want to run `make {screen_canary}`?\n› 1. Allow once\n  2. Deny\n"),
    )
    .unwrap();
    let pk3 = parse_stdout_json(&sb.run_no_stdin(&["peek", "w5b-replaced", "--json"], &lead_h));
    let pid3 = pk3["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let keys_log_before =
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap_or_default();
    let keys_count_before = keys_log_before.lines().count();

    fs::write(
        sb.mock_state.join(format!("replace_after_keys_{pane3}")),
        "1",
    )
    .unwrap();
    let ans3 = parse_stdout_json(&sb.run_no_stdin(
        &[
            "answer",
            "w5b-replaced",
            "--prompt-id",
            &pid3,
            "--choice",
            "1",
            "--json",
        ],
        &lead_h,
    ));
    assert_eq!(ans3["data"]["status"], "unknown");
    assert_eq!(ans3["data"]["retry_safe"], false);
    assert!(
        ans3["data"]["progress"].is_null(),
        "replaced pane MUST NOT receive stale progress projection: {ans3}"
    );
    let tok3 = host_herdr_tokens(&pane3);
    assert_eq!(
        tok3["sentinel"], "KEEP_ME_W5B",
        "replaced pane's tokens must remain untouched"
    );
    assert!(
        tok3.get("waiting_on").is_none(),
        "replaced pane MUST NEVER receive old child's waiting_on token: {tok3}"
    );
    assert!(
        tok3.get("progress").is_none(),
        "replaced pane MUST NEVER receive old child's progress token: {tok3}"
    );
    let keys_log_after =
        fs::read_to_string(sb.mock_state.join("herdr_send_keys.log")).unwrap_or_default();
    assert_eq!(
        keys_log_after.lines().count(),
        keys_count_before + 1,
        "only the single authorized send-keys before replacement occurred"
    );

    // --- Path 1 with `Closed` turn protection: concurrent turn close is NEVER overwritten with `waiting_on=user` ---
    let sp4 = parse_stdout_json(&sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--full-name",
            "w5b-closed",
            "--cwd",
            "/tmp",
            "--prompt",
            "Closed turn protection.",
            "--json",
        ],
        &lead_h,
    ));
    let pane4 = sp4["data"]["pane_id"].as_str().unwrap().to_string();
    let child_id4 = sp4["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ask_id4 = sp4["data"]["initial_ask_id"].as_str().unwrap().to_string();
    sb.set_herdr_status(&pane4, "blocked", true);
    fs::write(
        sb.mock_state.join(format!("screen_{pane4}")),
        "Do you want to run `ls`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    let pk4 = parse_stdout_json(&sb.run_no_stdin(&["peek", "w5b-closed", "--json"], &lead_h));
    let pid4 = pk4["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Close Turn 1 via child reply BEFORE attempting answer -> answer must reject stale/closed turn
    // and keep `waiting_on = none` / `T1 · answered` intact!
    let child4_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", pane4.as_str())];
    let rep4 = sb.run_with_stdin(&["reply", &ask_id4, "--json"], &child4_env, "Done!");
    assert!(rep4.status.success());
    let ans4 = sb.run_no_stdin(
        &[
            "answer",
            "w5b-closed",
            "--prompt-id",
            &pid4,
            "--choice",
            "1",
            "--json",
        ],
        &lead_h,
    );
    assert!(
        !ans4.status.success(),
        "answer after turn closed must be rejected"
    );
    let tok4 = host_herdr_tokens(&pane4);
    assert_eq!(tok4["waiting_on"], "none");
    assert_eq!(tok4["progress"], "T1 · answered");

    // --- Zero-persistence verification across SQLite, WAL, SHM, logs, and backup ---
    let _ = sb.run_no_stdin(&["daemon", "stop"], &lead_h);
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        let proj = store.get_card_projection(&child_id4).unwrap().unwrap();
        assert_eq!(proj.label.as_deref(), Some("T1 · answered"));
        let backup_dir = sb.state_dir.join("backups");
        fs::create_dir_all(&backup_dir).unwrap();
        let backup_path = backup_dir.join("verify-w5b-backup.sqlite3");
        let backup_str = backup_path.to_string_lossy().into_owned();
        store
            .connection()
            .execute("VACUUM INTO ?1", [backup_str.as_str()])
            .unwrap();
    }
    let mut files = Vec::new();
    collect_all_files(&sb.state_dir, &mut files);
    for file in &files {
        let raw = fs::read(file).unwrap();
        assert!(
            !bytes_contain(&raw, screen_canary.as_bytes()),
            "ZERO-PERSISTENCE VIOLATION: screen canary found in {}",
            file.display()
        );
    }
}
