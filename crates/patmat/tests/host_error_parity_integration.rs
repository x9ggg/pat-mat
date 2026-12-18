//! End-to-end integration tests for Phase 2 Issue #26 (`[23] 双宿主错误行为统一`):
//! - Dual-host (`herdr` + `hc`) error code, exit code, `recovery`, `retry_safe`, `stage`,
//!   `delivery`, and `next_step` parity across CLI text, CLI `--json`, and MCP stdio.
//! - Status normalization (`"error"` -> `"blocked"`) matching Herdr.app card semantics.
//! - Mandatory zero-persistence security boundary: `hc.rs` immediate-exit spawn never invokes
//!   `hc read` and never leaks screen excerpts into error messages, CLI/MCP output, SQLite/WAL,
//!   or logs.
//! - Bidirectional IPC `hello` `capabilities` negotiation (new daemon <-> legacy client, legacy
//!   Phase 1 daemon with `deny_unknown_fields` <-> new client, fail-closed `daemon_capability_unsupported`
//!   exit 12 with zero side effects, and `spawn --wait --body-only` against capability-advertising daemon).
//! - CLI `--body-only` and stdout/stderr separation across `result`, `ask --wait`, `spawn --wait`,
//!   and `manage` commands, preserving Phase 1 text & `--json` compatibility.
//! - Offline sanitized screen fixture suite (`tests/fixtures/screens/manifest.json`) validating
//!   tri-state input box (`empty`/`nonempty`/`unknown`), CJK multiline drafts, dim placeholders,
//!   blocking dialogs, and unrecognizable screens.
//! - Phase 1 boundaries preserved (`spawn dsh` exit 12, `patmat-manage` strictly 3 tools,
//!   `identity_unverified` isolation intact).

#![cfg(feature = "test-support")]

#[path = "common/relay_http.rs"]
mod relay_http;

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::envelope::SubjectSource;
use patmat_core::identity::HostKind;
use patmat_core::screen::{InputState, ScreenPromptKind, assess_screen_for_host};
use patmat_proto::{
    AskFromInfo, AskToInfo, DAEMON_CAPABILITIES, GetResultResult, HelloResult, MAX_FRAME_BYTES,
    PROTO_VERSION, ReplyInfo, RequestRecord, RpcError, RpcResponse, SpawnReadiness, SpawnResult,
    capability, management_mcp_tools, parse_request, read_frame, rpc_code, write_frame,
};
use patmat_store::Store;
use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;

struct ParitySandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
}

impl ParitySandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm26-")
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
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        Self {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            mock_state,
            state_dir,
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
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }

    fn run_with_stdin(
        &self,
        args: &[&str],
        envs: &[(&str, &str)],
        input: &str,
    ) -> std::process::Output {
        let mut cmd = self.cmd(args);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn run_no_stdin(&self, args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
        let mut cmd = self.cmd(args);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.output().unwrap()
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
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$state/agents.json")
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      rename)
        pane=$1 newname=$2
        if jq -e --arg n "$newname" --arg p "$pane" 'any(.result.agents[]; .pane_id != $p and .name == $n)' "$state/agents.json" >/dev/null; then
          printf '{"error":{"code":"agent_name_taken","message":"name taken: %s"}}\n' "$newname" >&2
          exit 1
        fi
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1 text=$2
        mode=$(cat "$state/prompt_mode" 2>/dev/null || echo ok)
        if [ "$mode" != blocked ] && [ "$mode" != rejected ]; then
          jq -cn --arg p "$target" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
        fi
        case "$mode" in
          ok) printf '{"result":{"ok":true}}\n' ;;
          blocked) printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2; exit 1 ;;
          rejected) printf '{"error":{"code":"pane_closed","message":"pane closed"}}\n' >&2; exit 1 ;;
          stalled_advance)
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            printf '{"error":{"code":"agent_prompt_stalled","message":"stalled"}}\n' >&2
            exit 1
            ;;
          canary_blocked)
            c=$(cat "$state/error_canary")
            printf '{"error":{"code":"agent_blocked","message":"blocked screen %s"}}\n' "$c" >&2
            exit 1
            ;;
          canary_unsupported)
            c=$(cat "$state/error_canary")
            printf '{"error":{"code":"steer_unsupported","message":"unsupported screen %s"}}\n' "$c" >&2
            exit 1
            ;;
          canary_rejected)
            c=$(cat "$state/error_canary")
            printf '{"error":{"code":"pane_closed","message":"closed screen %s"}}\n' "$c" >&2
            exit 1
            ;;
          canary_raw_stderr)
            c=$(cat "$state/error_canary")
            printf 'raw herdr stderr screen dump %s\n' "$c" >&2
            exit 1
            ;;
        esac
        ;;
      read)
        : >"$state/read_called"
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
        printf '{"result":{"sent":true}}\n'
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
        mode=$(cat "$state/start_mode" 2>/dev/null || echo ok)
        if [ "$mode" = gone ]; then
          printf '{"error":{"code":"pane_closed","message":"agent exited right after starting"}}\n' >&2
          exit 1
        fi
        tab_for_pane=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-new")
        child_status=$(cat "$state/spawn_child_status" 2>/dev/null || echo idle)
        tmp=$(mktemp)
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_for_pane" --arg st "$child_status" --arg sv "sess-${pane}-${name}" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:$st, cwd:"/tmp", tab_id:$tab, state_change_seq:1, agent_session:{value:$sv, source:"herdr:agent_session"}, tokens:{}}]' \
          "$state/agents.json" >"$tmp"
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
        printf '{"result":{"ok":true}}\n'
        ;;
      close)
        pane=$1
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json" >"$tmp"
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
        let path = self.bin_dir.join("herdr");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn install_mock_hc(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/hc.log"

case "${1:-}" in
  --version)
    printf 'hc 0.1.22-mock\n'
    ;;
  info)
    if [ -n "${HC_TERMINAL_SOCKET:-}" ] && [ -f "$state/hc_info_sock_${HC_TERMINAL_SOCKET##*/}" ]; then
      cat "$state/hc_info_sock_${HC_TERMINAL_SOCKET##*/}"
    elif [ -n "${HC_TERMINAL_SOCKET:-}" ] && [ -f "$state/hc_info_fail_unknown_socket" ]; then
      printf '{"error":{"kind":"unreachable","message":"socket not found"}}\n' >&2
      exit 1
    elif [ -f "$state/hc_info.json" ]; then
      cat "$state/hc_info.json"
    else
      printf '{"core":{"id":"mock"}}\n'
    fi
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
    addr=$2; shift 2
    tmp=$(mktemp)
    cp "$state/terminals.json" "$tmp"
    for kv in "$@"; do
      k=${kv%%=*}; v=${kv#*=}
      if [ -z "$v" ]; then
        jq --arg a "$addr" --arg k "$k" '.result.terminals |= map(if .address == $a then del(.labels[$k]) else . end)' "$tmp" >"$tmp.2"
      else
        jq --arg a "$addr" --arg k "$k" --arg v "$v" '.result.terminals |= map(if .address == $a then .labels = ((.labels // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp.2"
      fi
      mv "$tmp.2" "$tmp"
    done
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
  send)
    addr=$2; text=$3
    mode=$(cat "$state/send_mode" 2>/dev/null || echo started)
    if [ "$mode" != blocked ] && [ "$mode" != rejected ]; then
      jq -cn --arg p "$addr" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
    fi
    case "$mode" in
      started) printf '{"started":true}\n' ;;
      blocked) printf '{"error":{"kind":"blocked","message":"blocked"}}\n' >&2; exit 1 ;;
      rejected) printf '{"error":{"kind":"not_found","message":"terminal exited"}}\n' >&2; exit 1 ;;
      not_started_turn_advances)
        tmp=$(mktemp)
        jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .turn = ((.turn // 0) + 1) else . end)' "$state/terminals.json" >"$tmp"
        mv "$tmp" "$state/terminals.json"
        printf '{"started":false}\n'
        ;;
      canary_blocked)
        c=$(cat "$state/error_canary")
        printf '{"error":{"kind":"blocked","message":"blocked screen %s"}}\n' "$c" >&2
        exit 1
        ;;
      canary_unsupported)
        c=$(cat "$state/error_canary")
        printf '{"error":{"kind":"status_mismatch","message":"unsupported screen %s"}}\n' "$c" >&2
        exit 1
        ;;
      canary_rejected)
        c=$(cat "$state/error_canary")
        printf '{"error":{"kind":"finished","message":"finished screen %s"}}\n' "$c" >&2
        exit 1
        ;;
      canary_raw_stderr)
        c=$(cat "$state/error_canary")
        printf 'raw hc stderr screen dump %s\n' "$c" >&2
        exit 1
        ;;
    esac
    ;;
  run)
    shift
    name="" cwd=""
    labels=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --bg | --json) shift ;;
        --name) name=$2; shift 2 ;;
        --cwd) cwd=$2; shift 2 ;;
        --label) labels+=("$2"); shift 2 ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    kind=${1:-claude}
    seq=$(cat "$state/term_seq" 2>/dev/null || echo 10)
    seq=$((seq + 1))
    printf '%s\n' "$seq" >"$state/term_seq"
    addr="t${seq}"
    spawn_state=$(cat "$state/spawn_state" 2>/dev/null || echo ready)
    parent="${HC_TERMINAL_ID:-}"
    child_status=$(cat "$state/spawn_child_status" 2>/dev/null || echo idle)
    ljson='{}'
    for kv in "${labels[@]}"; do
      k=${kv%%=*}; v=${kv#*=}
      ljson=$(jq -cn --argjson obj "$ljson" --arg k "$k" --arg v "$v" '$obj + {($k): $v}')
    done
    term_state="live"
    reported=true
    status_obj=$(jq -cn --arg k "$kind" --arg st "$child_status" '{app:$k, state:$st}')
    if [ "$spawn_state" = gone ]; then
      term_state="exited"
      reported=false
      status_obj='null'
    fi
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg ts "$term_state" --argjson rep "$reported" \
      --arg par "$parent" --arg cwd "$cwd" --arg k "$kind" --argjson st "$status_obj" \
      --argjson lbl "$ljson" --argjson pid "$((3000 + seq))" --argjson cm "$((1700000000000 + seq))" \
      '.result.terminals += [{address:$a, name:$n, state:$ts, reported:$rep, turn:0, pid:$pid, created_ms:$cm, parent:$par, cwd:$cwd, foreground:{name:$k, cwd:$cwd}, status:$st, labels:$lbl}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  wait)
    exit 0
    ;;
  read)
    : >"$state/read_called"
    cat "$state/screen" 2>/dev/null || true
    ;;
  interrupt)
    printf '{"ok":true,"result":{"interrupted":true}}\n'
    ;;
  kill | rm)
    addr=$2
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(select(.address != $a))' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
esac
"#;
        let path = self.bin_dir.join("hc");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn seed_herdr_roster(&self) {
        self.install_mock_herdr();
        let agents = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1",
                        "name": "alice",
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": "/tmp/alice",
                        "tab_id": "t1",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "sess-alice-1"},
                        "tokens": {"name": "alice", "short": "甲"}
                    },
                    {
                        "pane_id": "w1:p2",
                        "name": "bob",
                        "agent": "claude",
                        "agent_status": "idle",
                        "cwd": "/tmp/bob",
                        "tab_id": "t2",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-bob-1"},
                        "tokens": {"name": "bob", "short": "乙"}
                    },
                    {
                        "pane_id": "w1:p3",
                        "name": "amb-one",
                        "agent": "claude",
                        "agent_status": "idle",
                        "cwd": "/tmp/amb1",
                        "tab_id": "t3",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-amb-1"},
                        "tokens": {"name": "amb-one", "short": "重名"}
                    },
                    {
                        "pane_id": "w1:p4",
                        "name": "amb-two",
                        "agent": "claude",
                        "agent_status": "idle",
                        "cwd": "/tmp/amb2",
                        "tab_id": "t4",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-amb-2"},
                        "tokens": {"name": "amb-two", "short": "重名"}
                    },
                    {
                        "pane_id": "w1:p5",
                        "name": "err-peer",
                        "agent": "claude",
                        "agent_status": "error",
                        "cwd": "/tmp/err",
                        "tab_id": "t5",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-err-1"},
                        "tokens": {"name": "err-peer", "short": "错"}
                    },
                    {
                        "pane_id": "w1:p6",
                        "name": "unver",
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": "/tmp/unver",
                        "tab_id": "t6",
                        "state_change_seq": 1,
                        "tokens": {"name": "unver"}
                    }
                ]
            }
        });
        fs::write(
            self.mock_state.join("agents.json"),
            serde_json::to_string_pretty(&agents).unwrap(),
        )
        .unwrap();
    }

    fn seed_hc_roster(&self) {
        self.install_mock_hc();
        let terminals = json!({
            "result": {
                "terminals": [
                    {
                        "address": "t1",
                        "name": "alice",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 2001,
                        "created_ms": 1700000010001_i64,
                        "cwd": "/tmp/alice",
                        "foreground": {"name": "codex", "cwd": "/tmp/alice"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "alice", "patmat.short": "甲"}
                    },
                    {
                        "address": "t2",
                        "name": "bob",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 2002,
                        "created_ms": 1700000010002_i64,
                        "cwd": "/tmp/bob",
                        "foreground": {"name": "claude", "cwd": "/tmp/bob"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "bob", "patmat.short": "乙"}
                    },
                    {
                        "address": "t3",
                        "name": "amb-one",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 2003,
                        "created_ms": 1700000010003_i64,
                        "cwd": "/tmp/amb1",
                        "foreground": {"name": "claude", "cwd": "/tmp/amb1"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "amb-one", "patmat.short": "重名"}
                    },
                    {
                        "address": "t4",
                        "name": "amb-two",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 2004,
                        "created_ms": 1700000010004_i64,
                        "cwd": "/tmp/amb2",
                        "foreground": {"name": "claude", "cwd": "/tmp/amb2"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "amb-two", "patmat.short": "重名"}
                    },
                    {
                        "address": "t5",
                        "name": "err-peer",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 2005,
                        "created_ms": 1700000010005_i64,
                        "cwd": "/tmp/err",
                        "foreground": {"name": "claude", "cwd": "/tmp/err"},
                        "status": {"app": "claude", "state": "error"},
                        "labels": {"patmat.name": "err-peer", "patmat.short": "错"}
                    },
                    {
                        "address": "t6",
                        "name": "unver",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "cwd": "/tmp/unver",
                        "foreground": {"name": "codex", "cwd": "/tmp/unver"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "unver"}
                    }
                ]
            }
        });
        fs::write(
            self.mock_state.join("terminals.json"),
            serde_json::to_string_pretty(&terminals).unwrap(),
        )
        .unwrap();
    }

    fn stop_daemon(&self) {
        let _ = self.run_no_stdin(&["daemon", "stop"], &[]);
    }
}

impl Drop for ParitySandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ErrorShape {
    exit_code: i32,
    code: String,
    recovery: String,
    retry_safe: bool,
    stage: Option<String>,
    delivery: Option<String>,
}

fn extract_cli_json_error(out: &std::process::Output) -> (ErrorShape, Value) {
    let exit_code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let doc: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("expected JSON on stdout (exit {exit_code}, err {e}): stdout={stdout:?} stderr={stderr:?}")
    });
    assert_eq!(doc["ok"], json!(false), "expected ok=false: {doc}");
    let err = &doc["error"];
    assert_eq!(
        err["exit_code"].as_i64().unwrap() as i32,
        exit_code,
        "process exit code must match error.exit_code: {doc}"
    );
    assert!(
        err["next_step"].as_str().is_some_and(|s| !s.is_empty()),
        "normalized error must carry actionable next_step: {doc}"
    );
    assert!(
        stderr.contains(err["code"].as_str().unwrap()),
        "stderr must contain error code: stderr={stderr:?}"
    );
    let shape = ErrorShape {
        exit_code,
        code: err["code"].as_str().unwrap().to_string(),
        recovery: err["recovery"].as_str().unwrap().to_string(),
        retry_safe: err["retry_safe"].as_bool().unwrap(),
        stage: err["stage"].as_str().map(str::to_string),
        delivery: err["delivery"].as_str().map(str::to_string),
    };
    (shape, doc)
}

fn extract_mcp_error(resp: &Value) -> ErrorShape {
    assert_eq!(
        resp["result"]["isError"],
        json!(true),
        "expected MCP error: {resp}"
    );
    let sc = &resp["result"]["structuredContent"];
    assert_eq!(sc["ok"], json!(false), "expected ok=false: {resp}");
    let err = &sc["error"];
    assert!(
        err["next_step"].as_str().is_some_and(|s| !s.is_empty()),
        "MCP error must include next_step: {resp}"
    );
    ErrorShape {
        exit_code: err["exit_code"].as_i64().unwrap() as i32,
        code: err["code"].as_str().unwrap().to_string(),
        recovery: err["recovery"].as_str().unwrap().to_string(),
        retry_safe: err["retry_safe"].as_bool().unwrap(),
        stage: err["stage"].as_str().map(str::to_string),
        delivery: err["delivery"].as_str().map(str::to_string),
    }
}

type EnvPairs<'a> = Vec<(&'a str, &'a str)>;

fn collect_parity_matrix(is_herdr: bool) -> Vec<(&'static str, ErrorShape, ErrorShape)> {
    let sb = ParitySandbox::new();
    let (alice_env, bob_env, unver_env): (EnvPairs<'_>, EnvPairs<'_>, EnvPairs<'_>) = if is_herdr {
        sb.seed_herdr_roster();
        (
            vec![("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
            vec![("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
            vec![("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p6")],
        )
    } else {
        sb.seed_hc_roster();
        (
            vec![("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
            vec![("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t2")],
            vec![("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t6")],
        )
    };

    let set_deliver_mode = |mode: &str| {
        if is_herdr {
            fs::write(sb.mock_state.join("prompt_mode"), mode).unwrap();
        } else {
            fs::write(sb.mock_state.join("send_mode"), mode).unwrap();
        }
    };

    let mut results = Vec::new();

    // 1. target_not_found (exit 3)
    let cli = sb.run_with_stdin(&["tell", "nobody", "--json"], &alice_env, "hi\n");
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(&alice_env, "tell", json!({"to": "nobody", "body": "hi"}));
    results.push(("target_not_found", cli_shape, extract_mcp_error(&mcp)));

    // 2. ambiguous_target (exit 3)
    let cli = sb.run_with_stdin(&["tell", "重名", "--json"], &alice_env, "hi\n");
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(&alice_env, "tell", json!({"to": "重名", "body": "hi"}));
    results.push(("ambiguous_target", cli_shape, extract_mcp_error(&mcp)));

    // 3. Phase 3 #39 AC2 + #40 AC1: raw host `"error"` status normalizes to `"blocked"` and
    //    durably defers on BOTH hosts (`delivery = "queued"`, `defer_reason = "target_blocked"`
    //    for `alice` CLI -> `"queue_ahead"` for distinct sender `bob` MCP).
    let cli_blk = sb.run_with_stdin(&["ask", "err-peer", "--json"], &alice_env, "ping\n");
    assert!(
        cli_blk.status.success(),
        "blocked target must durably queue (is_herdr={is_herdr}): stdout={} stderr={}",
        String::from_utf8_lossy(&cli_blk.stdout),
        String::from_utf8_lossy(&cli_blk.stderr)
    );
    let cli_blk_doc: Value = serde_json::from_slice(&cli_blk.stdout).unwrap();
    assert_eq!(cli_blk_doc["data"]["delivery"], "queued");
    assert_eq!(cli_blk_doc["data"]["defer_reason"], "target_blocked");
    let mcp_blk = sb.mcp_call(&bob_env, "ask", json!({"to": "err-peer", "body": "ping"}));
    assert_ne!(mcp_blk["result"]["isError"].as_bool(), Some(true));
    assert_eq!(mcp_blk["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        mcp_blk["result"]["structuredContent"]["data"]["delivery"],
        "queued"
    );
    assert_eq!(
        mcp_blk["result"]["structuredContent"]["data"]["defer_reason"],
        "queue_ahead"
    );

    // 4. delivery_failed (exit 6)
    set_deliver_mode("rejected");
    let cli = sb.run_with_stdin(&["tell", "bob", "--json"], &alice_env, "hi\n");
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(&alice_env, "tell", json!({"to": "bob", "body": "hi"}));
    results.push(("delivery_failed", cli_shape, extract_mcp_error(&mcp)));

    // 5. delivery_unknown (exit 7, waitable, retry_safe=false) + Phase 3 #39 AC4 per-target pause:
    //    CLI pauses `amb-one`, MCP pauses `amb-two`, while `bob` remains completely unpaused!
    set_deliver_mode(if is_herdr {
        "stalled_advance"
    } else {
        "not_started_turn_advances"
    });
    let cli = sb.run_with_stdin(&["tell", "amb-one", "--json"], &alice_env, "hi\n");
    let (cli_shape, _) = extract_cli_json_error(&cli);
    // Subsequent send to paused `amb-one` defers with `target_paused` on BOTH hosts!
    let paused_cli =
        sb.run_with_stdin(&["tell", "amb-one", "--json"], &alice_env, "still paused\n");
    assert!(paused_cli.status.success());
    let paused_doc: Value = serde_json::from_slice(&paused_cli.stdout).unwrap();
    assert_eq!(paused_doc["data"]["delivery"], "queued");
    assert_eq!(paused_doc["data"]["defer_reason"], "target_paused");
    assert_eq!(
        paused_doc["data"]["target_paused_reason"],
        "delivery_unknown"
    );

    let mcp = sb.mcp_call(&alice_env, "tell", json!({"to": "amb-two", "body": "hi"}));
    results.push(("delivery_unknown", cli_shape, extract_mcp_error(&mcp)));

    // Restore normal delivery
    set_deliver_mode(if is_herdr { "ok" } else { "started" });

    // 6. wait_timeout (exit 8, waitable, retry_safe=false)
    let ask_ok = sb.run_with_stdin(&["ask", "bob", "--json"], &alice_env, "hello?\n");
    assert!(ask_ok.status.success());
    let ask_doc: Value = serde_json::from_slice(&ask_ok.stdout).unwrap();
    let ask_id = ask_doc["data"]["id"].as_str().unwrap().to_string();
    let cli = sb.run_no_stdin(&["result", &ask_id, "--wait", "1", "--json"], &alice_env);
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(
        &alice_env,
        "get_result",
        json!({"id": ask_id, "wait_seconds": 1}),
    );
    results.push(("wait_timeout", cli_shape, extract_mcp_error(&mcp)));

    // 7. identity_unverified (exit 5, needs_user, retry_safe=false) — Phase 1 isolation preserved
    let cli = sb.run_with_stdin(&["tell", "bob", "--json"], &unver_env, "hi\n");
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(&unver_env, "tell", json!({"to": "bob", "body": "hi"}));
    results.push(("identity_unverified", cli_shape, extract_mcp_error(&mcp)));

    // 8. operation_conflict on duplicate card --full-name (exit 11 on BOTH hosts!)
    let cli = sb.run_no_stdin(&["card", "--full-name", "bob", "--json"], &alice_env);
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(&alice_env, "card", json!({"full_name": "bob"}));
    results.push(("card_name_conflict", cli_shape, extract_mcp_error(&mcp)));

    // 9. invalid_argument on `spawn dsh` with arbitrary CLI args (exit 2 on BOTH hosts;
    //    dsh runs strictly via `--profile acp` after Issue #45)
    let cli = sb.run_no_stdin(
        &[
            "spawn",
            "dsh",
            "--cwd",
            "/tmp",
            "--json",
            "--",
            "--raw-flag",
        ],
        &alice_env,
    );
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(
        &alice_env,
        "spawn",
        json!({"kind": "dsh", "cwd": "/tmp", "args": ["--raw-flag"]}),
    );
    results.push((
        "spawn_dsh_raw_args_rejected",
        cli_shape,
        extract_mcp_error(&mcp),
    ));

    // 10. child_working (exit 13) & not_parent (exit 9)
    fs::write(sb.mock_state.join("spawn_child_status"), "working").unwrap();
    let sp = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "wrk-child",
            "--json",
        ],
        &alice_env,
    );
    assert!(
        sp.status.success(),
        "spawn working child failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let cli = sb.run_no_stdin(&["dismiss", "wrk-child", "--json"], &alice_env);
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(&alice_env, "dismiss", json!({"full_name": "wrk-child"}));
    results.push(("child_working", cli_shape, extract_mcp_error(&mcp)));

    let cli = sb.run_no_stdin(&["dismiss", "wrk-child", "--force", "--json"], &bob_env);
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(
        &bob_env,
        "dismiss",
        json!({"full_name": "wrk-child", "force": true}),
    );
    results.push(("not_parent", cli_shape, extract_mcp_error(&mcp)));

    // 11. target_gone on immediate post-spawn exit (exit 6)
    if is_herdr {
        fs::write(sb.mock_state.join("start_mode"), "gone").unwrap();
    } else {
        fs::write(sb.mock_state.join("spawn_state"), "gone").unwrap();
    }
    let cli = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "gone-child",
            "--json",
        ],
        &alice_env,
    );
    let (cli_shape, _) = extract_cli_json_error(&cli);
    let mcp = sb.mcp_call(
        &alice_env,
        "spawn",
        json!({"kind": "claude", "cwd": "/tmp", "full_name": "gone-child-mcp"}),
    );
    results.push((
        "spawn_exited_immediately",
        cli_shape,
        extract_mcp_error(&mcp),
    ));

    results
}

#[test]
fn dual_host_error_parity_matrix_cli_json_and_mcp() {
    let herdr_rows = collect_parity_matrix(true);
    let hc_rows = collect_parity_matrix(false);
    assert_eq!(herdr_rows.len(), hc_rows.len());

    for ((h_name, h_cli, h_mcp), (c_name, c_cli, c_mcp)) in herdr_rows.iter().zip(hc_rows.iter()) {
        assert_eq!(h_name, c_name);
        assert_eq!(
            h_cli, h_mcp,
            "herdr CLI vs MCP mismatch for scenario {h_name}"
        );
        assert_eq!(c_cli, c_mcp, "hc CLI vs MCP mismatch for scenario {c_name}");
        assert_eq!(
            h_cli, c_cli,
            "herdr vs hc parity mismatch for scenario {h_name}"
        );
    }

    // Spot-check key structured recovery / retry_safe invariants.
    let by_name =
        |name: &str| -> &ErrorShape { &herdr_rows.iter().find(|(n, _, _)| *n == name).unwrap().1 };

    let unknown = by_name("delivery_unknown");
    assert_eq!(unknown.code, "delivery_unknown");
    assert_eq!(unknown.exit_code, 7);
    assert_eq!(unknown.recovery, "waitable");
    assert!(!unknown.retry_safe);

    let timeout = by_name("wait_timeout");
    assert_eq!(timeout.code, "wait_timeout");
    assert_eq!(timeout.exit_code, 8);
    assert_eq!(timeout.recovery, "waitable");
    assert!(!timeout.retry_safe);

    let conflict = by_name("card_name_conflict");
    assert_eq!(conflict.code, "operation_conflict");
    assert_eq!(conflict.exit_code, 11);

    let dsh = by_name("spawn_dsh_raw_args_rejected");
    assert_eq!(dsh.code, "invalid_argument");
    assert_eq!(dsh.exit_code, 2);

    let gone = by_name("spawn_exited_immediately");
    assert_eq!(gone.code, "target_gone");
    assert_eq!(gone.exit_code, 6);
    assert_eq!(gone.recovery, "terminal");
    assert!(!gone.retry_safe);
}

fn scan_dir_for_bytes(root: &Path, needle: &[u8], hits: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            scan_dir_for_bytes(&p, needle, hits);
        } else if let Ok(bytes) = fs::read(&p) {
            if bytes.windows(needle.len()).any(|w| w == needle) {
                hits.push(p);
            }
        }
    }
}

#[test]
fn zero_persistence_canary_never_leaks_on_hc_immediate_spawn_exit() {
    let sb = ParitySandbox::new();
    sb.seed_hc_roster();
    let canary = "PM_CANARY_ZERO_PERSIST_SCREEN_904";
    fs::write(sb.mock_state.join("spawn_state"), "gone").unwrap();
    fs::write(
        sb.mock_state.join("screen"),
        format!("fatal: secret token {canary} leaked on screen\n"),
    )
    .unwrap();
    let mcp_log = sb.state_dir.join("mcp-audit.log");
    let hc_env = [
        ("HERDR_ENV", "0"),
        ("HC_TERMINAL_ID", "t1"),
        ("PATMAT_MCP_LOG", mcp_log.to_str().unwrap()),
    ];

    // 1. CLI text mode
    let text_out = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "gone-text",
        ],
        &hc_env,
    );
    assert_eq!(text_out.status.code(), Some(6));
    assert!(String::from_utf8_lossy(&text_out.stdout).is_empty());
    let text_err = String::from_utf8_lossy(&text_out.stderr);
    assert!(text_err.contains("exited right after starting"));
    assert!(!text_err.contains(canary));

    // 2. CLI --json mode
    let json_out = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "gone-json",
            "--json",
        ],
        &hc_env,
    );
    let (shape, doc) = extract_cli_json_error(&json_out);
    assert_eq!(shape.code, "target_gone");
    assert_eq!(shape.exit_code, 6);
    assert!(!doc.to_string().contains(canary));
    assert!(!String::from_utf8_lossy(&json_out.stderr).contains(canary));

    // 3. MCP stdio mode
    let mcp_resp = sb.mcp_call(
        &hc_env,
        "spawn",
        json!({"kind": "claude", "cwd": "/tmp", "full_name": "gone-mcp"}),
    );
    assert!(!mcp_resp.to_string().contains(canary));

    // 4. `hc read` was NEVER invoked during immediate-exit spawn
    assert!(
        !sb.mock_state.join("read_called").exists(),
        "hc immediate-exit spawn must NEVER call `hc read`"
    );

    // 5. Raw byte scan across SQLite db, WAL, SHM, logs, and MCP log proves ZERO disk persistence.
    let mut hits = Vec::new();
    scan_dir_for_bytes(&sb.state_dir, canary.as_bytes(), &mut hits);
    assert!(
        hits.is_empty(),
        "screen canary leaked to persisted state files: {hits:?}"
    );
}

#[test]
fn ipc_hello_capabilities_bidirectional_compatibility_and_fail_closed() {
    // Part A: Real new daemon accepts legacy Phase 1 `hello` (without `capabilities`) and
    // advertises all #26 capabilities while NOT advertising `#27` (`spawn.initial_prompt.v1`).
    {
        let sb = ParitySandbox::new();
        sb.seed_herdr_roster();
        let env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
        let who = sb.run_no_stdin(&["who", "--json"], &env);
        assert!(who.status.success());

        let stream = UnixStream::connect(&sb.socket_path).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);
        let legacy_hello = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello",
            "params": {
                "proto": PROTO_VERSION,
                "client_version": "0.1.0-phase1",
                "client_kind": "cli"
            }
        });
        write_frame(&mut writer, &serde_json::to_vec(&legacy_hello).unwrap()).unwrap();
        let raw_resp = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        let resp: RpcResponse = serde_json::from_slice(&raw_resp).unwrap();
        assert!(resp.error.is_none(), "legacy hello failed: {resp:?}");
        let hello: HelloResult = serde_json::from_value(resp.result.unwrap()).unwrap();
        for cap in DAEMON_CAPABILITIES {
            assert!(
                hello.supports(cap),
                "daemon hello missing expected capability {cap}: {:?}",
                hello.capabilities
            );
        }
        assert!(hello.supports(capability::SPAWN_INITIAL_PROMPT));
        assert!(hello.supports(capability::MANAGED_TURNS_V1));

        // `daemon status --json` also exposes capabilities.
        let st = sb.run_no_stdin(&["daemon", "status", "--json"], &[]);
        assert!(st.status.success());
        let st_doc: Value = serde_json::from_slice(&st.stdout).unwrap();
        let caps = st_doc["data"]["capabilities"].as_array().unwrap();
        assert_eq!(caps.len(), DAEMON_CAPABILITIES.len());

        // Calling `spawn --wait --body-only` WITHOUT an initial prompt fails fast with exit 2
        // (`usage`), empty stdout, and ZERO orphan sub-agents created!
        let out = sb.run_no_stdin(
            &[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--wait",
                "5",
                "--body-only",
            ],
            &env,
        );
        assert_eq!(out.status.code(), Some(2));
        assert!(
            out.stdout.is_empty(),
            "--body-only failure must keep stdout empty"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("usage"));
        assert!(stderr.contains("--wait requires an initial prompt"));
        let mine_after = sb.run_no_stdin(&["who", "--mine", "--json"], &env);
        assert!(mine_after.status.success());
        let mine_doc: Value = serde_json::from_slice(&mine_after.stdout).unwrap();
        assert!(
            mine_doc["data"]["agents"]
                .as_array()
                .is_none_or(|arr| arr.is_empty()),
            "spawn --wait without prompt must NEVER create an orphan sub-agent"
        );
    }

    // Part B: Mock legacy Phase 1 daemon (enforces `deny_unknown_fields` on `hello`, returns
    // `HelloResult` WITHOUT `capabilities`) <-> new `patmat-rs` CLI client.
    {
        let sb = ParitySandbox::new();
        let listener = UnixListener::bind(&sb.socket_path).unwrap();
        fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(0o600)).unwrap();
        let seen_methods: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_methods);

        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = BufWriter::new(stream);
                while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                    let req = parse_request(&frame).unwrap();
                    if req.method == "hello" {
                        // Phase 1 strict `deny_unknown_fields` check: reject `capabilities` key!
                        let obj = req.params.as_object().unwrap();
                        if obj.contains_key("capabilities") {
                            let resp = RpcResponse::err(
                                req.id,
                                RpcError::new(
                                    rpc_code::INVALID_PARAMS,
                                    "unknown field `capabilities`",
                                ),
                            );
                            let _ = write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap());
                            break;
                        }
                        // Return Phase 1 HelloResult without `capabilities`.
                        let resp = RpcResponse::ok(
                            req.id,
                            json!({
                                "proto": PROTO_VERSION,
                                "daemon_version": "0.1.0-phase1",
                                "schema_version": 1,
                                "daemon_id": "d_legacy",
                                "pid": 99999,
                                "max_frame_bytes": MAX_FRAME_BYTES
                            }),
                        );
                        write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap()).unwrap();
                        continue;
                    }
                    seen_clone.lock().unwrap().push(req.method.clone());
                    if req.method == "daemon_status" {
                        let resp = RpcResponse::ok(
                            req.id,
                            json!({
                                "daemon_id": "d_legacy",
                                "pid": 99999,
                                "proto": PROTO_VERSION,
                                "daemon_version": "0.1.0-phase1",
                                "schema_version": 1,
                                "started_at_ms": 1000,
                                "socket": "/tmp/legacy.sock",
                                "state_dir": "/tmp/legacy",
                                "test_mode": true,
                                "active_connections": 1,
                                "active_waiters": 0
                            }),
                        );
                        write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap()).unwrap();
                    }
                }
            }
        });

        // 1. Legacy RPC succeeds cleanly in 1 RTT!
        let status_out = sb.run_no_stdin(&["daemon", "status", "--json"], &[]);
        assert!(
            status_out.status.success(),
            "new client must talk to legacy Phase 1 daemon: {}",
            String::from_utf8_lossy(&status_out.stderr)
        );
        let status_doc: Value = serde_json::from_slice(&status_out.stdout).unwrap();
        assert_eq!(status_doc["data"]["daemon_id"], json!("d_legacy"));

        // 2. Capability-gated `spawn --prompt ... --wait` fails closed BEFORE sending `spawn` RPC!
        let env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
        let fail_out = sb.run_no_stdin(
            &[
                "spawn",
                "codex",
                "--cwd",
                "/tmp",
                "--prompt",
                "initial task",
                "--wait",
                "5",
                "--json",
            ],
            &env,
        );
        let (shape, _) = extract_cli_json_error(&fail_out);
        assert_eq!(shape.code, "daemon_capability_unsupported");
        assert_eq!(shape.exit_code, 12);
        assert_eq!(shape.recovery, "needs_user");
        assert!(!shape.retry_safe);

        server.join().unwrap();
        let methods = seen_methods.lock().unwrap();
        assert_eq!(
            *methods,
            vec!["daemon_status".to_string()],
            "client must NEVER send unsupported `spawn` to a legacy daemon"
        );
    }

    // Part C: Mock `#27`-capable daemon advertising `spawn.initial_prompt.v1` + `initial_ask_id`
    // proves `spawn --wait --body-only` outputs ONLY the reply body (no admission line / ID)
    // while `spawn --wait` text mode preserves admission + full rendered text.
    {
        let sb = ParitySandbox::new();
        let listener = UnixListener::bind(&sb.socket_path).unwrap();
        fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(0o600)).unwrap();

        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = BufWriter::new(stream);
                while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                    let req = parse_request(&frame).unwrap();
                    let resp = match req.method.as_str() {
                        "hello" => RpcResponse::ok(
                            req.id,
                            json!({
                                "proto": PROTO_VERSION,
                                "daemon_version": "0.2.0-mock27",
                                "schema_version": 1,
                                "daemon_id": "d_cap27",
                                "pid": 88888,
                                "max_frame_bytes": MAX_FRAME_BYTES,
                                "capabilities": [
                                    capability::STRUCTURED_ERROR_RECOVERY,
                                    capability::HOST_ERROR_PARITY,
                                    capability::RESULT_BODY_ONLY,
                                    capability::SPAWN_INITIAL_PROMPT
                                ]
                            }),
                        ),
                        "spawn" => {
                            let res = SpawnResult {
                                operation_id: "op_0123456789abcdef0123456789abcdef".into(),
                                host: HostKind::Herdr,
                                session_id: "ws_1".into(),
                                parent_instance_id: "i_parent".into(),
                                child_instance_id: "i_child".into(),
                                full_name: "worker-1".into(),
                                kind: "codex".into(),
                                display_name: "worker-1".into(),
                                pane_id: "w1:p99".into(),
                                tab_id: Some("tab-99".into()),
                                cwd: "/tmp".into(),
                                readiness: SpawnReadiness::Ready,
                                message: "Started worker-1 (codex) at w1:p99.".into(),
                                stage: None,
                                initial_ask_id: Some(
                                    "worker-0123456789abcdef0123456789abcdef".into(),
                                ),
                                initial_turn: Some(1),
                                initial_delivery: None,
                                initial_ask: None,
                                initial_prompt_error: None,
                                preset: None,
                                effective_args: Vec::new(),
                                identity_stage: None,
                                input_state: None,
                                blocking_prompt: None,
                                background_working: None,
                                update_dialog_skipped: None,
                                context_injection: None,
                                after_start: None,
                                reservation_id: None,
                                worktree_root: None,
                                is_write_task: None,
                                capacity: None,
                                warnings: Vec::new(),
                            };
                            RpcResponse::ok(req.id, serde_json::to_value(res).unwrap())
                        }
                        "get_result" => {
                            let res = GetResultResult {
                                record: RequestRecord {
                                    id: "worker-0123456789abcdef0123456789abcdef".into(),
                                    operation_id: "op_0123456789abcdef0123456789abcdef".into(),
                                    from: AskFromInfo {
                                        from_type: "agent".into(),
                                        id: "i_parent".into(),
                                        connection_id: None,
                                        conversation_id: None,
                                        address: "alice@w1:p1".into(),
                                        pane_id: Some("w1:p1".into()),
                                        session_id: Some("ws_1".into()),
                                    },
                                    to: AskToInfo {
                                        instance_id: "i_child".into(),
                                        host: HostKind::Herdr,
                                        session_id: "ws_1".into(),
                                        pane_id: "w1:p99".into(),
                                        address: "worker-1@w1:p99".into(),
                                    },
                                    subject: "Initial task".into(),
                                    subject_source: SubjectSource::Explicit,
                                    created_at: 1000,
                                    delivery: "delivered".into(),
                                    execution: "started".into(),
                                    answer: "answered".into(),
                                    acceptance: "unverified".into(),
                                    reply: Some(ReplyInfo {
                                        kind: "answer".into(),
                                        by_instance_id: "i_child".into(),
                                        by_address: "worker-1@w1:p99".into(),
                                        body: "第一行答复\n第二行答复".into(),
                                        saved_at: 2000,
                                    }),
                                    notification: None,
                                    timed_out: false,
                                    turn: Some(1),
                                    turn_state: None,
                                    terminal_outcome: None,
                                    result_status: Some("answered".into()),
                                    queue_state: None,
                                    defer_reason: None,
                                    last_attempt_at: None,
                                    target_paused_reason: None,
                                    replaced_by: None,
                                    cancel_reason: None,
                                    task_kind: None,
                                    result_mode: None,
                                    result_source: None,
                                    result_availability: None,
                                    auto_result: None,
                                    discrepancy: None,
                                    parent_instance_id: None,
                                    elapsed_ms: None,
                                    completed_at: None,
                                    notification_suppressed: None,
                                    delivery_resolution: None,
                                    batch: None,
                                    retry_of_id: None,
                                },
                                error: None,
                            };
                            RpcResponse::ok(req.id, serde_json::to_value(res).unwrap())
                        }
                        other => RpcResponse::err(
                            req.id,
                            RpcError::new(rpc_code::UNKNOWN_METHOD, format!("unexpected {other}")),
                        ),
                    };
                    write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap()).unwrap();
                }
            }
        });

        let env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
        let body_out = sb.run_no_stdin(
            &[
                "spawn",
                "codex",
                "--cwd",
                "/tmp",
                "--prompt",
                "initial task",
                "--wait",
                "5",
                "--body-only",
            ],
            &env,
        );
        assert!(
            body_out.status.success(),
            "spawn --wait --body-only failed: {}",
            String::from_utf8_lossy(&body_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&body_out.stdout),
            "第一行答复\n第二行答复\n"
        );
        assert!(body_out.stderr.is_empty());

        let text_out = sb.run_no_stdin(
            &[
                "spawn",
                "codex",
                "--cwd",
                "/tmp",
                "--prompt",
                "initial task",
                "--wait",
                "5",
            ],
            &env,
        );
        assert!(text_out.status.success());
        let text_stdout = String::from_utf8_lossy(&text_out.stdout);
        assert!(text_stdout.contains("Started worker-1"));
        assert!(text_stdout.contains("第一行答复"));

        server.join().unwrap();
    }
}

fn verify_body_only_on_host(is_herdr: bool) {
    let sb = ParitySandbox::new();
    let (alice_env, bob_env): (EnvPairs<'_>, EnvPairs<'_>) = if is_herdr {
        sb.seed_herdr_roster();
        (
            vec![("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
            vec![("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        )
    } else {
        sb.seed_hc_roster();
        (
            vec![("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
            vec![("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t2")],
        )
    };

    // 1. Flag validation: mutual exclusion & required --wait -> exit 2, empty stdout, stderr diagnostic
    let invalid_cases: &[&[&str]] = &[
        &[
            "result",
            "alice-0123456789abcdef0123456789abcdef",
            "--body-only",
            "--json",
        ],
        &["ask", "bob", "--body-only"],
        &["ask", "bob", "--wait", "5", "--body-only", "--json"],
        &["spawn", "claude", "--body-only"],
        &["spawn", "claude", "--wait", "5", "--body-only", "--json"],
        &[
            "manage",
            "result",
            "alice-0123456789abcdef0123456789abcdef",
            "--body-only",
            "--json",
        ],
        &["manage", "ask", "herdr/default/bob@w1:p2", "--body-only"],
    ];
    for argv in invalid_cases {
        let out = sb.run_no_stdin(argv, &alice_env);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {argv:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "usage error with --body-only must keep stdout empty for {argv:?}"
        );
        assert!(!out.stderr.is_empty());
    }

    // Child CLI flags after `--` must NEVER spoof `--json` or suppress outer `--json`.
    let passthrough_json = sb.run_no_stdin(
        &["spawn", "claude", "--bad-flag", "--", "--json"],
        &alice_env,
    );
    assert_eq!(passthrough_json.status.code(), Some(2));
    assert!(
        passthrough_json.stdout.is_empty(),
        "child `--json` after `--` must not spoof JSON output: {:?}",
        String::from_utf8_lossy(&passthrough_json.stdout)
    );
    let passthrough_body_only = sb.run_no_stdin(
        &[
            "spawn",
            "claude",
            "--json",
            "--bad-flag",
            "--",
            "--body-only",
        ],
        &alice_env,
    );
    let (pt_shape, _) = extract_cli_json_error(&passthrough_body_only);
    assert_eq!(pt_shape.code, "usage");
    assert_eq!(pt_shape.exit_code, 2);

    // 2. Pending `result --body-only` -> exit 14 (`no_reply`), empty stdout, stderr diagnostic
    let ask_out = sb.run_with_stdin(&["ask", "bob", "--json"], &alice_env, "需要哪几个文件？\n");
    assert!(ask_out.status.success());
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let ask_id = ask_doc["data"]["id"].as_str().unwrap().to_string();

    let pending_out = sb.run_no_stdin(&["result", &ask_id, "--body-only"], &alice_env);
    assert_eq!(pending_out.status.code(), Some(14));
    assert!(pending_out.stdout.is_empty());
    let pending_err = String::from_utf8_lossy(&pending_out.stderr);
    assert!(pending_err.contains("no_reply"));
    assert!(pending_err.contains("recovery=waitable"));
    assert!(pending_err.contains("retry_safe=true"));

    // 3. Answered `result --body-only` -> pure CJK multiline body on stdout, empty stderr
    let reply_body = "只需要修改两个文件：\n1. error.rs\n2. hc.rs";
    let rep_out = sb.run_with_stdin(&["reply", &ask_id], &bob_env, reply_body);
    assert!(
        rep_out.status.success(),
        "reply failed: {}",
        String::from_utf8_lossy(&rep_out.stderr)
    );

    let res_body = sb.run_no_stdin(&["result", &ask_id, "--body-only"], &alice_env);
    assert!(res_body.status.success());
    assert_eq!(
        String::from_utf8_lossy(&res_body.stdout),
        format!("{reply_body}\n")
    );
    assert!(res_body.stderr.is_empty());

    // Phase 1 text & --json formats stay intact on the same ask!
    let res_text = sb.run_no_stdin(&["result", &ask_id], &alice_env);
    assert!(res_text.status.success());
    assert!(String::from_utf8_lossy(&res_text.stdout).contains(&ask_id));
    let res_json = sb.run_no_stdin(&["result", &ask_id, "--json"], &alice_env);
    assert!(res_json.status.success());
    let res_doc: Value = serde_json::from_slice(&res_json.stdout).unwrap();
    assert_eq!(res_doc["ok"], json!(true));
    assert_eq!(res_doc["data"]["reply"]["body"], json!(reply_body));

    // 4. Refusal `result --body-only` -> pure refusal body on stdout, refusal notice on stderr
    let ask_ref = sb.run_with_stdin(&["ask", "bob", "--json"], &alice_env, "改生产库？\n");
    let ref_id = serde_json::from_slice::<Value>(&ask_ref.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let rep_ref = sb.run_with_stdin(
        &["reply", &ref_id, "--refuse"],
        &bob_env,
        "拒绝：不得直接操作生产库",
    );
    assert!(rep_ref.status.success());
    let ref_body = sb.run_no_stdin(&["result", &ref_id, "--body-only"], &alice_env);
    assert!(ref_body.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ref_body.stdout),
        "拒绝：不得直接操作生产库\n"
    );
    assert!(String::from_utf8_lossy(&ref_body.stderr).contains("refusal"));

    // 5. `ask --wait 1 --body-only` timeout -> exit 8, empty stdout (NO admission line!), stderr has request_id
    let to_out = sb.run_with_stdin(
        &["ask", "bob", "--wait", "1", "--body-only"],
        &alice_env,
        "无人回复会超时\n",
    );
    assert_eq!(to_out.status.code(), Some(8));
    assert!(
        to_out.stdout.is_empty(),
        "ask --wait --body-only timeout must NOT emit admission line or text to stdout, got: {:?}",
        String::from_utf8_lossy(&to_out.stdout)
    );
    let to_err = String::from_utf8_lossy(&to_out.stderr);
    assert!(to_err.contains("wait_timeout"));
    assert!(to_err.contains("request_id=alice-"));

    // 6. `ask --wait 8 --body-only` with concurrent reply -> pure reply body ONLY on stdout, NO admission ID
    let deliveries_path = sb.mock_state.join("deliveries");
    let before_lines = fs::read_to_string(&deliveries_path)
        .map(|s| s.lines().count())
        .unwrap_or(0);
    let mut ask_child = sb.cmd(&["ask", "bob", "--wait", "8", "--body-only"]);
    for &(k, v) in &alice_env {
        ask_child.env(k, v);
    }
    ask_child
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ask_child.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all("请直接回复纯正文\n".as_bytes())
        .unwrap();

    // Poll mock deliveries to discover the admitted ask ID, then reply as bob.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut found_id: Option<String> = None;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&deliveries_path) {
            let lines: Vec<&str> = raw.lines().collect();
            if lines.len() > before_lines {
                if let Ok(v) = serde_json::from_str::<Value>(lines.last().unwrap()) {
                    let text = v["text"].as_str().unwrap_or("");
                    if let Some(pos) = text.find("alice-") {
                        let candidate: String = text[pos..]
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                            .collect();
                        if candidate.len() > 10 {
                            found_id = Some(candidate);
                            break;
                        }
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    let concurrent_id = found_id.expect("expected mock delivery with ask id");
    let concurrent_reply = "纯正文第一行\n纯正文第二行";
    let rep = sb.run_with_stdin(&["reply", &concurrent_id], &bob_env, concurrent_reply);
    assert!(rep.status.success());

    let wait_out = child.wait_with_output().unwrap();
    assert!(
        wait_out.status.success(),
        "ask --wait --body-only failed: {}",
        String::from_utf8_lossy(&wait_out.stderr)
    );
    let wait_stdout = String::from_utf8_lossy(&wait_out.stdout);
    assert_eq!(wait_stdout, format!("{concurrent_reply}\n"));
    assert!(
        !wait_stdout.contains(&concurrent_id) && !wait_stdout.contains("Delivered ask"),
        "stdout must not leak admission ID or status line: {wait_stdout:?}"
    );
    assert!(wait_out.stderr.is_empty());
}

#[test]
fn body_only_and_stdout_stderr_split_across_both_hosts() {
    verify_body_only_on_host(true);
    verify_body_only_on_host(false);
}

#[derive(Deserialize)]
struct ScreenManifest {
    cases: Vec<ScreenCase>,
}

fn default_supports_screen_ansi() -> bool {
    true
}

#[derive(Deserialize)]
struct ScreenCase {
    name: String,
    file: String,
    #[serde(default = "default_supports_screen_ansi")]
    supports_screen_ansi: bool,
    input_state: InputState,
    prompt_kind: ScreenPromptKind,
    has_placeholder: bool,
    multiline_draft: bool,
    recognizable: bool,
    safe_to_submit: bool,
}

#[test]
fn offline_sanitized_screen_fixtures_manifest_suite() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/screens");
    let manifest_raw = fs::read_to_string(dir.join("manifest.json")).unwrap();
    let manifest: ScreenManifest = serde_json::from_str(&manifest_raw).unwrap();
    assert!(
        manifest.cases.len() >= 18,
        "expected comprehensive screen fixture coverage"
    );

    for case in &manifest.cases {
        let raw = fs::read_to_string(dir.join(&case.file))
            .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", case.file));
        // Hygiene check: sanitized fixtures must never contain personal home paths.
        assert!(
            !raw.contains("/Users/") && !raw.contains("/home/"),
            "fixture {} contains personal path",
            case.file
        );
        let got = assess_screen_for_host(&raw, case.supports_screen_ansi);
        assert_eq!(
            got.input_state, case.input_state,
            "input_state mismatch for {}",
            case.name
        );
        assert_eq!(
            got.prompt_kind, case.prompt_kind,
            "prompt_kind mismatch for {}",
            case.name
        );
        assert_eq!(
            got.has_placeholder, case.has_placeholder,
            "has_placeholder mismatch for {}",
            case.name
        );
        assert_eq!(
            got.multiline_draft, case.multiline_draft,
            "multiline_draft mismatch for {}",
            case.name
        );
        assert_eq!(
            got.recognizable, case.recognizable,
            "recognizable mismatch for {}",
            case.name
        );
        assert_eq!(
            got.safe_to_submit(),
            case.safe_to_submit,
            "safe_to_submit mismatch for {}",
            case.name
        );
    }
}

#[test]
fn phase1_management_surface_remains_strictly_three_tools() {
    let tools = management_mcp_tools();
    let names: Vec<&str> = tools
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["list_agents", "ask_agent", "get_result"]);
}

#[test]
fn x4_host_error_canary_zero_persistence_across_steer_and_deliver_dual_host() {
    fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    collect_files(&p, out);
                } else {
                    out.push(p);
                }
            }
        }
    }

    let canary = "X4_PERSISTED_HOST_ERR_CANARY_991188";
    for is_herdr in [true, false] {
        let sb = ParitySandbox::new();
        let alice_env: Vec<(&str, &str)> = if is_herdr {
            sb.seed_herdr_roster();
            vec![("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")]
        } else {
            sb.seed_hc_roster();
            vec![("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")]
        };
        let mcp_log = sb._root.path().join("mcp.log");
        let mcp_log_str = mcp_log.to_string_lossy().into_owned();
        let mut alice_logged = alice_env.clone();
        alice_logged.push(("PATMAT_MCP_LOG", mcp_log_str.as_str()));

        // Seed clean empty screen so spawn --prompt succeeds before we inject steer errors.
        fs::write(sb.mock_state.join("screen"), "› \n  ? for shortcuts\n").unwrap();
        fs::write(sb.mock_state.join("error_canary"), canary).unwrap();

        // 1. Spawn a sub-agent with Turn 1 so we can exercise `steer` persistence paths!
        let sp = sb.run_with_stdin(
            &[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                "x4-sub",
                "--json",
            ],
            &alice_env,
            "Initial turn 1.",
        );
        assert!(
            sp.status.success(),
            "spawn failed (is_herdr={is_herdr}): stdout={} stderr={}",
            String::from_utf8_lossy(&sp.stdout),
            String::from_utf8_lossy(&sp.stderr)
        );

        let mode_file = if is_herdr { "prompt_mode" } else { "send_mode" };
        // 2. Exercise `steer` (which persists `SteerResult.message` / `PatmatError` via `finish_operation`)
        //    and `ask` (`deliver`) under all 4 canary-bearing host error modes!
        for mode in [
            "canary_blocked",
            "canary_unsupported",
            "canary_rejected",
            "canary_raw_stderr",
        ] {
            fs::write(sb.mock_state.join(mode_file), mode).unwrap();

            let st_out = sb.run_with_stdin(&["steer", "x4-sub", "--json"], &alice_env, "Follow up");
            assert!(
                !String::from_utf8_lossy(&st_out.stdout).contains(canary)
                    && !String::from_utf8_lossy(&st_out.stderr).contains(canary),
                "steer CLI leaked host stderr canary (is_herdr={is_herdr}, mode={mode}): stdout={} stderr={}",
                String::from_utf8_lossy(&st_out.stdout),
                String::from_utf8_lossy(&st_out.stderr)
            );

            let mcp_st = sb.mcp_call(
                &alice_logged,
                "steer",
                json!({"child": "x4-sub", "message": "MCP follow up"}),
            );
            let mcp_st_raw = serde_json::to_string(&mcp_st).unwrap();
            assert!(
                !mcp_st_raw.contains(canary),
                "steer MCP leaked host stderr canary (is_herdr={is_herdr}, mode={mode}): {mcp_st_raw}"
            );

            let ask_out =
                sb.run_with_stdin(&["ask", "bob", "--json"], &alice_env, "Check delivery");
            assert!(
                !String::from_utf8_lossy(&ask_out.stdout).contains(canary)
                    && !String::from_utf8_lossy(&ask_out.stderr).contains(canary),
                "ask CLI leaked host stderr canary (is_herdr={is_herdr}, mode={mode}): stdout={} stderr={}",
                String::from_utf8_lossy(&ask_out.stdout),
                String::from_utf8_lossy(&ask_out.stderr)
            );
        }

        // 3. Stop daemon, take online SQLite backup (`VACUUM INTO`), and byte-scan EVERY persisted
        //    file (SQLite DB, WAL, SHM, daemon logs, MCP logs, backups) for ZERO canary bytes!
        sb.stop_daemon();
        {
            let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
            let backup_dir = sb.state_dir.join("backups");
            fs::create_dir_all(&backup_dir).unwrap();
            let backup_path = backup_dir.join("verify-x4-backup.sqlite3");
            let backup_str = backup_path.to_string_lossy().into_owned();
            store
                .connection()
                .execute("VACUUM INTO ?1", [backup_str.as_str()])
                .unwrap();
        }
        let mut files = Vec::new();
        collect_files(&sb.state_dir, &mut files);
        if mcp_log.exists() {
            files.push(mcp_log);
        }
        assert!(
            files
                .iter()
                .any(|p| p.file_name().and_then(|s| s.to_str()) == Some("state.sqlite3"))
        );
        for file in &files {
            let raw = fs::read(file).unwrap();
            assert!(
                !raw.windows(canary.len()).any(|w| w == canary.as_bytes()),
                "X4 ZERO-PERSISTENCE VIOLATION (is_herdr={is_herdr}): canary leaked into {}",
                file.display()
            );
        }
    }
}

#[test]
fn fix08_private_relay_enforces_host_veto_without_caller_and_across_multi_session() {
    let sb = ParitySandbox::new();
    sb.seed_herdr_roster();
    sb.seed_hc_roster();
    relay_http::write_config_toml(
        &sb.state_dir,
        "[relay]\nenabled = true\nallowed_hosts = [\"herdr\", \"hc\"]\n",
    );

    let start_out = sb.run_no_stdin(&["daemon", "start", "--json"], &[]);
    assert!(
        start_out.status.success(),
        "daemon start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr)
    );
    let desc = relay_http::read_relay_descriptor(&sb.state_dir);

    let send_relay = |client_kind: &str,
                      method: &str,
                      host: HostKind,
                      pane_id: Option<&str>,
                      session_endpoint: Option<&str>,
                      params: Value| {
        let now = relay_http::now_utc_ms();
        let env = relay_http::build_signed_relay_envelope(
            &desc,
            relay_http::new_relay_id(),
            relay_http::new_nonce(),
            client_kind,
            method,
            host,
            pane_id.map(str::to_string),
            session_endpoint.map(str::to_string),
            now,
            now + 30_000,
            params,
        );
        relay_http::send_relay_envelope(&sb.state_dir, &env, true, Duration::from_secs(5))
    };

    // 1. Missing `caller` on `presets` and `doctor` + top-level herdr `allow_private_relay: false`
    //    MUST be rejected with `not_authorized` (overrides session-level `true`).
    fs::write(
        sb.mock_state.join("sessions.json"),
        json!({
            "allow_private_relay": false,
            "sessions": [{
                "name": "default",
                "running": true,
                "socket_path": "/tmp/fix08-top.sock",
                "allow_private_relay": true
            }]
        })
        .to_string(),
    )
    .unwrap();
    let presets_top_veto = send_relay("cli", "presets", HostKind::Herdr, None, None, json!({}));
    assert_eq!(
        presets_top_veto.response["error"]["data"]["code"], "not_authorized",
        "missing caller on presets must honor top-level herdr veto: {presets_top_veto:?}"
    );
    let doctor_top_veto = send_relay(
        "doctor",
        "doctor",
        HostKind::Herdr,
        None,
        None,
        json!({"no_start": true}),
    );
    assert_eq!(
        doctor_top_veto.response["error"]["data"]["code"], "not_authorized",
        "missing caller on doctor must honor top-level herdr veto: {doctor_top_veto:?}"
    );

    // 2. `caller: null` on `presets` and `doctor` + `hc` explicit veto MUST be rejected with
    //    `not_authorized`; unmatched user-supplied `hc` socket MUST NOT bypass the veto.
    fs::write(
        sb.mock_state.join("hc_info.json"),
        json!({"result": {"core": {"allow_private_relay": false}}}).to_string(),
    )
    .unwrap();
    fs::write(sb.mock_state.join("hc_info_fail_unknown_socket"), "1").unwrap();
    let hc_presets_null = send_relay(
        "cli",
        "presets",
        HostKind::Hc,
        None,
        None,
        json!({"caller": null}),
    );
    assert_eq!(
        hc_presets_null.response["error"]["data"]["code"], "not_authorized",
        "caller:null on presets must honor hc veto: {hc_presets_null:?}"
    );
    let hc_doctor_null = send_relay(
        "doctor",
        "doctor",
        HostKind::Hc,
        None,
        None,
        json!({"caller": null, "no_start": true}),
    );
    assert_eq!(
        hc_doctor_null.response["error"]["data"]["code"], "not_authorized",
        "caller:null on doctor must honor hc veto: {hc_doctor_null:?}"
    );
    let hc_bogus_sock = send_relay(
        "cli",
        "presets",
        HostKind::Hc,
        None,
        Some("/tmp/fix08-hc-bogus.sock"),
        json!({"caller": null}),
    );
    assert_eq!(
        hc_bogus_sock.response["error"]["data"]["code"], "not_authorized",
        "unmatched bogus hc socket must NOT bypass hc veto: {hc_bogus_sock:?}"
    );

    // 3. Multi-session herdr: one session forbids, one explicitly permits, one is unspecified.
    let sock_forbid = "/tmp/fix08-herdr-forbid.sock";
    let sock_allow = "/tmp/fix08-herdr-allow.sock";
    let sock_neutral = "/tmp/fix08-herdr-neutral.sock";
    fs::write(
        sb.mock_state.join("sessions.json"),
        json!({
            "sessions": [
                {"name": "forbid", "running": true, "socket_path": sock_forbid, "allow_private_relay": false},
                {"name": "allow", "running": true, "socket_path": sock_allow, "allow_private_relay": true},
                {"name": "neutral", "running": true, "socket_path": sock_neutral}
            ]
        })
        .to_string(),
    )
    .unwrap();

    // 3a. Multi-session + no socket + one forbids -> denied for both callerless presets and ordinary who.
    let multi_no_sock_presets =
        send_relay("cli", "presets", HostKind::Herdr, None, None, json!({}));
    assert_eq!(
        multi_no_sock_presets.response["error"]["data"]["code"],
        "not_authorized"
    );
    let multi_no_sock_who = send_relay(
        "cli",
        "who",
        HostKind::Herdr,
        Some("w1:p1"),
        None,
        json!({
            "caller": {"host": "herdr", "pane_id": "w1:p1"},
            "args": {}
        }),
    );
    assert_eq!(
        multi_no_sock_who.response["error"]["data"]["code"],
        "not_authorized"
    );

    // 3b. Unmatched user-supplied socket MUST NEVER bypass a running session's veto.
    let unmatched_presets = send_relay(
        "cli",
        "presets",
        HostKind::Herdr,
        None,
        Some("/tmp/fix08-unmatched.sock"),
        json!({}),
    );
    assert_eq!(
        unmatched_presets.response["error"]["data"]["code"],
        "not_authorized"
    );
    let unmatched_who = send_relay(
        "cli",
        "who",
        HostKind::Herdr,
        Some("w1:p1"),
        Some("/tmp/fix08-unmatched.sock"),
        json!({
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "socket_path": "/tmp/fix08-unmatched.sock"
            },
            "args": {}
        }),
    );
    assert_eq!(
        unmatched_who.response["error"]["data"]["code"],
        "not_authorized"
    );

    // 3c. Explicitly pointing to the forbidding session -> `not_authorized`.
    let forbid_session_who = send_relay(
        "cli",
        "who",
        HostKind::Herdr,
        Some("w1:p1"),
        Some(sock_forbid),
        json!({
            "caller": {"host": "herdr", "pane_id": "w1:p1", "socket_path": sock_forbid},
            "args": {}
        }),
    );
    assert_eq!(
        forbid_session_who.response["error"]["data"]["code"],
        "not_authorized"
    );

    // 3d. Explicitly pointing to the allowed session -> succeeds!
    //     Callerless `presets` / `doctor` must NOT fabricate any business caller identity.
    let allowed_presets = send_relay(
        "cli",
        "presets",
        HostKind::Herdr,
        None,
        Some(sock_allow),
        json!({"caller": null}),
    );
    assert!(
        allowed_presets.response["error"].is_null(),
        "explicit allowed session presets failed: {allowed_presets:?}"
    );
    assert!(
        allowed_presets.response["result"]["active_host"].is_null(),
        "policy-query routing must NEVER fabricate active_host / caller identity: {allowed_presets:?}"
    );

    let allowed_doctor = send_relay(
        "doctor",
        "doctor",
        HostKind::Herdr,
        None,
        Some(sock_allow),
        json!({"caller": null, "no_start": true}),
    );
    assert!(
        allowed_doctor.response["error"].is_null(),
        "explicit allowed session doctor failed: {allowed_doctor:?}"
    );
    assert_eq!(
        allowed_doctor.response["result"]["identity_checks"],
        json!([]),
        "policy-query routing must NEVER fabricate caller identity checks: {allowed_doctor:?}"
    );

    // Legitimate ordinary `who` on the allowed session and neutral (`Unspecified`) session succeed.
    for ep in [sock_allow, sock_neutral] {
        let ok_who = send_relay(
            "cli",
            "who",
            HostKind::Herdr,
            Some("w1:p1"),
            Some(ep),
            json!({
                "caller": {"host": "herdr", "pane_id": "w1:p1", "socket_path": ep},
                "args": {}
            }),
        );
        assert!(
            ok_who.response["error"].is_null(),
            "legitimate ordinary who over relay failed for {ep}: {ok_who:?}"
        );
    }

    // 4. Management calls remain unconditionally refused on relay (`not_authorized`).
    let mgmt_list = send_relay(
        "cli",
        "list_agents",
        HostKind::Herdr,
        None,
        Some(sock_allow),
        json!({}),
    );
    assert_eq!(
        mgmt_list.response["error"]["data"]["code"],
        "not_authorized"
    );
    let mgmt_cli = send_relay(
        "manage_cli",
        "presets",
        HostKind::Herdr,
        None,
        Some(sock_allow),
        json!({}),
    );
    assert_eq!(mgmt_cli.response["error"]["data"]["code"], "not_authorized");
    let mgmt_auth_payload = send_relay(
        "cli",
        "get_result",
        HostKind::Herdr,
        Some("w1:p1"),
        Some(sock_allow),
        json!({
            "caller": {"host": "herdr", "pane_id": "w1:p1", "socket_path": sock_allow},
            "auth": {"kind": "cli_session", "session_id": "ms_fake"},
            "args": {"id": "a_00000000000000000000000000000000"}
        }),
    );
    assert_eq!(
        mgmt_auth_payload.response["error"]["data"]["code"],
        "not_authorized"
    );

    // 5. Distinct error codes: mismatch -> `auth_denied`, invalid structure -> `invalid_argument`.
    let mismatch_pane = send_relay(
        "cli",
        "presets",
        HostKind::Herdr,
        Some("w1:p1"),
        Some(sock_allow),
        json!({"caller": null}),
    );
    assert_eq!(
        mismatch_pane.response["error"]["data"]["code"],
        "auth_denied"
    );
    let mismatch_endpoint = send_relay(
        "cli",
        "who",
        HostKind::Herdr,
        Some("w1:p1"),
        Some(sock_allow),
        json!({
            "caller": {"host": "herdr", "pane_id": "w1:p1", "socket_path": sock_forbid},
            "args": {}
        }),
    );
    assert_eq!(
        mismatch_endpoint.response["error"]["data"]["code"],
        "auth_denied"
    );
    let invalid_non_obj = send_relay(
        "cli",
        "presets",
        HostKind::Herdr,
        None,
        Some(sock_allow),
        json!(["bad"]),
    );
    assert_eq!(
        invalid_non_obj.response["error"]["data"]["code"],
        "invalid_argument"
    );
    let invalid_caller_shape = send_relay(
        "cli",
        "who",
        HostKind::Herdr,
        Some("w1:p1"),
        Some(sock_allow),
        json!({"caller": {"unexpected": true}}),
    );
    assert_eq!(
        invalid_caller_shape.response["error"]["data"]["code"],
        "invalid_argument"
    );
    let missing_caller_on_who = send_relay(
        "cli",
        "who",
        HostKind::Herdr,
        None,
        Some(sock_allow),
        json!({"args": {}}),
    );
    assert_eq!(
        missing_caller_on_who.response["error"]["data"]["code"],
        "invalid_argument"
    );

    // 6. Verify `require_host_signal = true` still distinguishes `Unspecified` vs `ExplicitlyPermitted`.
    sb.stop_daemon();
    relay_http::write_config_toml(
        &sb.state_dir,
        "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\nrequire_host_signal = true\n",
    );
    assert!(
        sb.run_no_stdin(&["daemon", "start", "--json"], &[])
            .status
            .success()
    );
    let strict_desc = relay_http::read_relay_descriptor(&sb.state_dir);
    let send_strict = |ep: &str| {
        let now = relay_http::now_utc_ms();
        let env = relay_http::build_signed_relay_envelope(
            &strict_desc,
            relay_http::new_relay_id(),
            relay_http::new_nonce(),
            "cli",
            "presets",
            HostKind::Herdr,
            None,
            Some(ep.to_string()),
            now,
            now + 30_000,
            json!({"caller": null}),
        );
        relay_http::send_relay_envelope(&sb.state_dir, &env, true, Duration::from_secs(5))
    };
    let strict_neutral = send_strict(sock_neutral);
    assert_eq!(
        strict_neutral.response["error"]["data"]["code"], "not_authorized",
        "require_host_signal=true must deny Unspecified session: {strict_neutral:?}"
    );
    let strict_allowed = send_strict(sock_allow);
    assert!(
        strict_allowed.response["error"].is_null(),
        "require_host_signal=true must allow ExplicitlyPermitted session: {strict_allowed:?}"
    );
}

#[test]
fn fix17_4_relay_fallback_distinguishes_os_restriction_from_integrity_and_management() {
    use std::os::unix::fs::symlink;

    let sb = ParitySandbox::new();
    sb.seed_herdr_roster();
    relay_http::write_config_toml(
        &sb.state_dir,
        "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\n",
    );
    assert!(
        sb.run_no_stdin(&["daemon", "start", "--json"], &[])
            .status
            .success()
    );
    assert!(sb.state_dir.join("relay/relay.json").exists());

    let herdr_envs = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    // 1. Real OS EACCES on direct IPC socket (`chmod 0000` on socket file):
    //    - Ordinary `patmat who --json` falls back cleanly to private file-relay and succeeds.
    //    - Management `patmat manage who --json` fails closed (`auth_denied`), zero relay.
    let orig_sock_mode = fs::symlink_metadata(&sb.socket_path)
        .unwrap()
        .permissions()
        .mode();
    fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(0o000)).unwrap();

    let ordinary_eacces = sb.run_no_stdin(&["who", "--json"], &herdr_envs);
    let mgmt_eacces = sb.run_no_stdin(&["manage", "who", "--json"], &[]);

    fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(orig_sock_mode)).unwrap();

    assert!(
        ordinary_eacces.status.success(),
        "real OS EACCES on direct IPC socket should fall back to host-permitted relay: stdout={} stderr={}",
        String::from_utf8_lossy(&ordinary_eacces.stdout),
        String::from_utf8_lossy(&ordinary_eacces.stderr)
    );
    let (mgmt_shape, _) = extract_cli_json_error(&mgmt_eacces);
    assert_eq!(
        mgmt_shape.code, "auth_denied",
        "management command must refuse relay on direct IPC restriction"
    );

    // 2. Integrity attack: symlinked socket inside a directory literally named "Permission denied"
    //    MUST fail closed (`daemon_unavailable`) and NEVER fall back to relay!
    let short_tmp = tempfile::Builder::new()
        .prefix("p17-")
        .tempdir_in(if cfg!(target_os = "macos") {
            "/private/tmp"
        } else {
            "/tmp"
        })
        .unwrap();
    let decoy_rt = short_tmp.path().join("Permission denied");
    fs::create_dir_all(&decoy_rt).unwrap();
    fs::set_permissions(&decoy_rt, fs::Permissions::from_mode(0o700)).unwrap();
    let sym_sock = decoy_rt.join("d.sock");
    symlink(&sb.socket_path, &sym_sock).unwrap();

    let sym_out = sb.run_no_stdin(
        &["who", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("PATMAT_SOCKET", sym_sock.to_str().unwrap()),
        ],
    );
    let (sym_shape, _) = extract_cli_json_error(&sym_out);
    assert_eq!(
        sym_shape.code, "daemon_unavailable",
        "symlinked socket must NEVER fall back to relay even if path contains 'Permission denied'"
    );

    // 3. Integrity attack: unsafe 0755 runtime directory MUST fail closed (`auth_denied`) and
    //    NEVER fall back to relay!
    let open_rt = short_tmp.path().join("open755");
    fs::create_dir_all(&open_rt).unwrap();
    fs::set_permissions(&open_rt, fs::Permissions::from_mode(0o755)).unwrap();
    let open_sock = open_rt.join("d.sock");
    let open_out = sb.run_no_stdin(
        &["who", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("PATMAT_SOCKET", open_sock.to_str().unwrap()),
        ],
    );
    let (open_shape, _) = extract_cli_json_error(&open_out);
    assert_eq!(
        open_shape.code, "auth_denied",
        "unsafe 0755 runtime_dir must NEVER fall back to relay"
    );

    sb.stop_daemon();
}
