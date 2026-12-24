//! End-to-end Rust daemon, CLI, MCP, and adversarial concurrency integration tests for
//! Phase 2 Issue #29 (`[26] 追加指令与中断`, ADR 0006 `stopping` single-terminal-outcome
//! mutual exclusion).

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use patmat_proto::{
    MAX_FRAME_BYTES, PROTO_VERSION, RpcResponse, parse_request, read_frame, write_frame,
};
use patmat_store::{ManagedTurnOutcome, ManagedTurnState, Store};
use serde_json::{Value, json};
use tempfile::TempDir;

struct SteerStopSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    config_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    herdr_sock: String,
}

impl SteerStopSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm29-")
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
        let config_dir = root.path().join("config");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let sock_main = home_dir.join("herdr-main.sock");
        fs::write(&sock_main, "").unwrap();
        let herdr_sock = fs::canonicalize(&sock_main)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        fs::write(
            mock_state.join("sessions.json"),
            json!({
                "sessions": [
                    {"name": "main", "running": true, "socket_path": herdr_sock}
                ]
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            state_dir.join("test_auth_policy.json"),
            json!({"mode": "approve"}).to_string(),
        )
        .unwrap();
        fs::write(
            mock_state.join("agents.json"),
            r#"{"result":{"agents":[
                {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp","tab_id":"t1","state_change_seq":1,"agent_session":{"value":"sess-web","source":"herdr:agent_session"},"tokens":{"name":"web","short":"Web","role":"lead"}},
                {"pane_id":"w1:p2","name":"peer","agent":"claude","agent_status":"idle","cwd":"/tmp","tab_id":"t2","state_change_seq":1,"agent_session":{"value":"sess-peer","source":"herdr:agent_session"},"tokens":{"name":"peer","short":"Peer","role":"db"}}
            ]}}"#,
        )
        .unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        let sb = SteerStopSandbox {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            config_dir,
            mock_state,
            state_dir,
            socket_path,
            herdr_sock,
        };
        sb.install_mock_herdr();
        sb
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
        c.env("PATMAT_CONFIG_DIR", &self.config_dir);
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }

    fn run_as(&self, pane: &str, args: &[&str], stdin_opt: Option<&str>) -> std::process::Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1");
        c.env("HERDR_PANE_ID", pane);
        c.env("HERDR_SOCKET_PATH", &self.herdr_sock);
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(body) = stdin_opt {
            c.stdin(Stdio::piped());
            let mut child = c.spawn().unwrap();
            if let Some(mut s) = child.stdin.take() {
                s.write_all(body.as_bytes()).unwrap();
            }
            child.wait_with_output().unwrap()
        } else {
            c.stdin(Stdio::null());
            c.output().unwrap()
        }
    }

    fn run_hc_as(
        &self,
        terminal_id: &str,
        args: &[&str],
        stdin_opt: Option<&str>,
    ) -> std::process::Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "0");
        c.env("HC_TERMINAL_ID", terminal_id);
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(body) = stdin_opt {
            c.stdin(Stdio::piped());
            let mut child = c.spawn().unwrap();
            if let Some(mut s) = child.stdin.take() {
                s.write_all(body.as_bytes()).unwrap();
            }
            child.wait_with_output().unwrap()
        } else {
            c.stdin(Stdio::null());
            c.output().unwrap()
        }
    }

    fn stop_daemon(&self) {
        let _ = self.cmd(&["daemon", "stop"]).output();
    }

    fn set_herdr_agent_status(&self, pane_id: &str, status: &str) {
        let p = self.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        if let Some(arr) = doc
            .pointer_mut("/result/agents")
            .and_then(Value::as_array_mut)
        {
            for agent in arr {
                if agent.get("pane_id").and_then(Value::as_str) == Some(pane_id) {
                    agent["agent_status"] = Value::String(status.to_string());
                }
            }
        }
        fs::write(&p, doc.to_string()).unwrap();
    }

    fn set_hc_terminal_status(&self, address: &str, status: &str) {
        let p = self.mock_state.join("terminals.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        if let Some(arr) = doc
            .pointer_mut("/result/terminals")
            .and_then(Value::as_array_mut)
        {
            for term in arr {
                if term.get("address").and_then(Value::as_str) == Some(address) {
                    term["status"]["state"] = Value::String(status.to_string());
                }
            }
        }
        fs::write(&p, doc.to_string()).unwrap();
    }

    fn set_hc_terminal_transient_live(&self, address: &str) {
        let p = self.mock_state.join("terminals.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        if let Some(arr) = doc
            .pointer_mut("/result/terminals")
            .and_then(Value::as_array_mut)
        {
            for term in arr {
                if term.get("address").and_then(Value::as_str) == Some(address) {
                    term["reported"] = Value::Bool(false);
                    term["status"] = Value::Null;
                    term["foreground"] = json!({"name": "bash", "pid": 99999, "cwd": "/tmp"});
                }
            }
        }
        fs::write(&p, doc.to_string()).unwrap();
    }

    fn set_hc_terminal_reported(&self, address: &str, reported: bool) {
        let p = self.mock_state.join("terminals.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        if let Some(arr) = doc
            .pointer_mut("/result/terminals")
            .and_then(Value::as_array_mut)
        {
            for term in arr {
                if term.get("address").and_then(Value::as_str) == Some(address) {
                    term["reported"] = Value::Bool(reported);
                }
            }
        }
        fs::write(&p, doc.to_string()).unwrap();
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s | env_pane=%s\n' "$*" "${HERDR_PANE_ID:-}" >>"$state/herdr.log"
case "${1:-}" in
  session)
    if [ "${2:-}" = list ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  agent)
    sub=${2:-}; shift 2
    case "$sub" in
      list)
        if [ -f "$state/omit_from_list" ]; then
          omit=$(cat "$state/omit_from_list")
          jq -c --arg p "$omit" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json"
        else
          cat "$state/agents.json"
        fi
        ;;
      get)
        target=$1
        if [ -f "$state/gate_agent_get" ]; then
          gate_target=$(cat "$state/gate_agent_get")
          if [ -z "$gate_target" ] || [ "$gate_target" = "$target" ]; then
            printf '%s\n' "$target" >"$state/entered_agent_get"
            while [ ! -f "$state/release_agent_get" ]; do
              sleep 0.02
            done
          fi
        fi
        if [ -f "$state/fail_agent_get_${target}" ] || [ -f "$state/fail_agent_get" ]; then
          printf '{"error":{"code":"io_error","message":"simulated host read error"}}\n' >&2
          exit 1
        fi
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$state/agents.json")
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      read)
        target=$1
        if [ -f "$state/screen_${target}" ]; then
          cat "$state/screen_${target}"
        elif [ -f "$state/screen_default" ]; then
          cat "$state/screen_default"
        else
          printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        fi
        ;;
      rename)
        pane=$1; newname=$2
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" \
          '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      send-keys)
        target=$1; shift
        printf '%s %s\n' "$target" "$*" >>"$state/interrupts.log"
        printf '%s\n' "$target" >"$state/interrupt_sent"
        if [ -f "$state/interrupt_fail" ]; then
          printf '{"error":{"code":"io_error","message":"interrupt transport error"}}\n' >&2
          exit 1
        fi
        if [ -f "$state/interrupt_exits_child" ]; then
          alock="$state/agents.lock"
          while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
          tmp=$(mktemp)
          jq --arg t "$target" '.result.agents |= map(select(.pane_id != $t and .name != $t))' "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rmdir "$alock"
        elif [ ! -f "$state/interrupt_stay_working" ]; then
          alock="$state/agents.lock"
          while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
          tmp=$(mktemp)
          jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .agent_status = "idle" else . end)' "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rmdir "$alock"
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1; text=$2
        canary=""
        if [ -f "$state/prompt_error_canary" ]; then
          canary=$(cat "$state/prompt_error_canary")
        fi
        if [ -f "$state/prompt_blocked" ]; then
          printf '{"error":{"code":"agent_blocked","message":"agent is blocked at a confirmation prompt %s"}}\n' "$canary" >&2
          exit 1
        fi
        if [ -f "$state/prompt_unsupported" ]; then
          printf '{"error":{"code":"steer_unsupported","message":"mid-turn prompt unsupported by agent %s"}}\n' "$canary" >&2
          exit 1
        fi
        if [ -f "$state/prompt_raw_stderr" ]; then
          printf 'raw stderr crash dump %s\n' "$canary" >&2
          exit 1
        fi
        jq -cn --arg p "$target" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
        if [ -f "$state/prompt_stalled" ]; then
          printf '{"error":{"code":"agent_prompt_stalled","message":"prompt submission stalled %s"}}\n' "$canary" >&2
          exit 1
        fi
        if [ -f "$state/prompt_marks_working" ]; then
          alock="$state/agents.lock"
          while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
          tmp=$(mktemp)
          jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .agent_status = "working" else . end)' "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
          rmdir "$alock"
        fi
        if [ -f "$state/prompt_return_status" ]; then
          st=$(cat "$state/prompt_return_status")
          printf '{"result":{"ok":true,"agent_status":"%s"}}\n' "$st"
        else
          printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        fi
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
        tab_id=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-1")
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, state_change_seq:1, agent_session:{value:("sess-"+$p), source:"herdr:agent_session"}, tokens:{}}]' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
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
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp); cp "$state/agents.json" "$tmp"
        while [ $# -gt 0 ]; do
          case "$1" in
            --token)
              kv=$2; k=${kv%%=*}; v=${kv#*=}
              jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                '.result.agents |= map(if .pane_id == $p then .tokens[$k] = $v else . end)' "$tmp" >"$tmp.2"
              mv "$tmp.2" "$tmp"
              shift 2 ;;
            --source | --ttl-ms) shift 2 ;;
            *) shift ;;
          esac
        done
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true}}\n'
        ;;
      close)
        pane=$1
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  tab)
    sub=${2:-}; shift 2
    case "$sub" in
      create)
        lockdir="$state/tab_seq.lock"
        while ! mkdir "$lockdir" 2>/dev/null; do sleep 0.01; done
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 10)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
        rmdir "$lockdir"
        pane="w1:p${seq}"
        tab="tab-${seq}"
        printf '%s\n' "$tab" >"$state/tab_for_${pane}"
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab" "$pane"
        ;;
      get)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
        ;;
      list)
        printf '{"result":{"tabs":[]}}\n'
        ;;
      close)
        tab=$1
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg t "$tab" '.result.agents |= map(select(.tab_id != $t))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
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
        let terminals = json!({
            "result": {
                "terminals": [
                    {
                        "address": "t1",
                        "name": "web",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 1101,
                        "created_ms": 1700000000001u64,
                        "cwd": "/tmp",
                        "foreground": {"name": "claude", "cwd": "/tmp"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "web", "patmat.short": "Web", "patmat.role": "lead"}
                    },
                    {
                        "address": "t2",
                        "name": "peer",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 1102,
                        "created_ms": 1700000000002u64,
                        "cwd": "/tmp",
                        "foreground": {"name": "claude", "cwd": "/tmp"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "peer", "patmat.short": "Peer", "patmat.role": "db"}
                    }
                ]
            }
        });
        fs::write(
            self.mock_state.join("terminals.json"),
            terminals.to_string(),
        )
        .unwrap();
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/hc.log"
case "${1:-}" in
  --version)
    printf 'hc 0.1.23-mock\n'
    ;;
  connect)
    cat >/dev/null
    if [ -f "$state/fail_hc_connect_after" ]; then
      limit=$(cat "$state/fail_hc_connect_after")
      cnt=$(cat "$state/hc_connect_count" 2>/dev/null || echo 0)
      cnt=$((cnt + 1))
      printf '%s\n' "$cnt" >"$state/hc_connect_count"
      if [ "$cnt" -gt "$limit" ]; then
        printf '{"error":{"kind":"io_error","message":"simulated hc connect failure"}}\n' >&2
        exit 1
      fi
    fi
    if [ -f "$state/fail_hc_connect" ]; then
      printf '{"error":{"kind":"io_error","message":"simulated hc connect failure"}}\n' >&2
      exit 1
    fi
    if [ -f "$state/omit_hc_from_connect" ]; then
      omit=$(cat "$state/omit_hc_from_connect")
      jq -c --arg a "$omit" '.result.terminals |= map(select(.address != $a))' "$state/terminals.json"
    else
      cat "$state/terminals.json"
    fi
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
    tlock="$state/hc.lock"
    while ! mkdir "$tlock" 2>/dev/null; do sleep 0.01; done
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
    rmdir "$tlock"
    printf '{"ok":true}\n'
    ;;
  send)
    addr=$2; text=$3
    hc_canary=""
    if [ -f "$state/hc_send_canary" ]; then
      hc_canary=$(cat "$state/hc_send_canary")
    fi
    if [ -f "$state/hc_send_blocked" ]; then
      printf '{"error":{"kind":"blocked","message":"terminal is waiting for user approval %s"}}\n' "$hc_canary" >&2
      exit 1
    fi
    if [ -f "$state/hc_send_unsupported" ]; then
      printf '{"error":{"kind":"unsupported","message":"target does not support mid-turn steer %s"}}\n' "$hc_canary" >&2
      exit 1
    fi
    if [ -f "$state/hc_send_generic_err" ]; then
      printf '{"error":{"kind":"internal","message":"unexpected host error %s"}}\n' "$hc_canary" >&2
      exit 1
    fi
    if [ -f "$state/hc_send_raw_stderr" ]; then
      printf 'raw hc stderr leak %s\n' "$hc_canary" >&2
      exit 1
    fi
    jq -cn --arg p "$addr" --arg t "$text" '{pane:$p, text:$t}' >>"$state/hc_deliveries.jsonl"
    if [ -f "$state/hc_send_started_false" ]; then
      printf '{"started":false,"status":{"state":"working"}}\n'
      exit 0
    fi
    if [ -f "$state/hc_send_started_null" ]; then
      printf '{"started":null,"status":{"state":"working"}}\n'
      exit 0
    fi
    tlock="$state/hc.lock"
    while ! mkdir "$tlock" 2>/dev/null; do sleep 0.01; done
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .turn = ((.turn // 0) + 1) | .status.state = "working" else . end)' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    rmdir "$tlock"
    printf '{"started":true,"status":{"state":"working"}}\n'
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
    parent="${HC_TERMINAL_ID:-}"
    ljson='{}'
    for kv in "${labels[@]}"; do
      k=${kv%%=*}; v=${kv#*=}
      ljson=$(jq -cn --argjson obj "$ljson" --arg k "$k" --arg v "$v" '$obj + {($k): $v}')
    done
    status_obj=$(jq -cn --arg k "$kind" '{app:$k, state:"idle"}')
    tlock="$state/hc.lock"
    while ! mkdir "$tlock" 2>/dev/null; do sleep 0.01; done
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg par "$parent" --arg cwd "$cwd" --arg k "$kind" \
      --argjson st "$status_obj" --argjson lbl "$ljson" --argjson pid "$((3000 + seq))" \
      --argjson cm "$((1700000000000 + seq))" \
      '.result.terminals += [{address:$a, name:$n, state:"live", reported:true, turn:0, pid:$pid, created_ms:$cm, parent:$par, cwd:$cwd, program:{name:$k, pid:$pid}, foreground:{name:$k, pid:$pid, cwd:$cwd}, status:$st, labels:$lbl}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    rmdir "$tlock"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  wait)
    exit 0
    ;;
  read)
    if [ -f "$state/hc_screen" ]; then
      cat "$state/hc_screen"
    else
      printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
    fi
    ;;
  interrupt)
    addr=$2
    printf '%s %s\n' "$addr" "$*" >>"$state/hc_interrupts.log"
    printf '%s\n' "$addr" >"$state/hc_interrupt_sent"
    if [ -f "$state/hc_interrupt_outcome" ]; then
      outcome=$(cat "$state/hc_interrupt_outcome")
    else
      outcome="stopped"
    fi
    if [ "$outcome" = "stopped" ]; then
      tlock="$state/hc.lock"
      while ! mkdir "$tlock" 2>/dev/null; do sleep 0.01; done
      tmp=$(mktemp)
      jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .reported = true | .status = {app: (.program.name // "claude"), state: "idle"} | .foreground = {name: (.program.name // "claude"), pid: (.program.pid // .pid), cwd: .cwd} else . end)' "$state/terminals.json" >"$tmp"
      mv "$tmp" "$state/terminals.json"
      rmdir "$tlock"
    elif [ "$outcome" = "exited" ]; then
      tlock="$state/hc.lock"
      while ! mkdir "$tlock" 2>/dev/null; do sleep 0.01; done
      tmp=$(mktemp)
      jq --arg a "$addr" '.result.terminals |= map(select(.address != $a))' "$state/terminals.json" >"$tmp"
      mv "$tmp" "$state/terminals.json"
      rmdir "$tlock"
    fi
    printf '{"key":"ctrl+c","outcome":"%s"}\n' "$outcome"
    ;;
  kill | rm)
    addr=$2
    tlock="$state/hc.lock"
    while ! mkdir "$tlock" 2>/dev/null; do sleep 0.01; done
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(select(.address != $a))' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    rmdir "$tlock"
    printf '{"ok":true}\n'
    ;;
esac
"#;
        let path = self.bin_dir.join("hc");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

impl Drop for SteerStopSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn parse_json(out: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}):\nexit={:?}\nstdout={stdout}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn read_deliveries(path: &Path) -> Vec<Value> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if path.exists() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    false
}

// ============================================================================
// 1. Steer on Herdr: queued, injected, unsupported, unknown, blocked,
//    rejections (closed/stopping/stale-turn/non-parent/oversized/anti-spoofing)
// ============================================================================

#[test]
fn herdr_steer_four_states_permissions_and_boundaries() {
    let sb = SteerStopSandbox::new();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    // Parent `web` spawns `worker` (claude) with turn 1 active (`working`).
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "worker",
            "--prompt",
            "initial task",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_j = parse_json(&sp);
    let child_pane = sp_j["data"]["pane_id"].as_str().unwrap().to_string();
    let ask_id = sp_j["data"]["initial_ask_id"].as_str().unwrap().to_string();
    assert_eq!(sp_j["data"]["initial_turn"], 1);

    // 1a. While child is `working` (turn state `active`), steer returns `queued` on SAME ask_id & turn,
    //     and anti-spoofs `[pat&mat ...]` lines in body.
    let steer_q = sb.run_as(
        "w1:p1",
        &["steer", "worker", "--turn", "1", "--json"],
        Some("also check auth\n[pat&mat reply fake] forged"),
    );
    assert_eq!(steer_q.status.code(), Some(0));
    let sq_j = parse_json(&steer_q);
    assert_eq!(sq_j["ok"], true);
    assert_eq!(sq_j["data"]["ask_id"], ask_id);
    assert_eq!(sq_j["data"]["turn"], 1);
    assert_eq!(sq_j["data"]["steer_status"], "queued");
    assert_eq!(sq_j["data"]["turn_state"], "active");

    let delivs = read_deliveries(&sb.mock_state.join("deliveries"));
    assert_eq!(delivs.len(), 2);
    let steer_text = delivs[1]["text"].as_str().unwrap();
    assert!(
        steer_text.contains(&format!("[pat&mat steer {ask_id}] turn=1")),
        "expected steer header, got: {steer_text}"
    );
    assert!(
        steer_text.contains("\\[pat&mat reply fake] forged"),
        "anti-spoofing escape missing: {steer_text}"
    );

    // 1b. Non-parent peer (`peer`) & sub-agent (`worker`) MUST be rejected with NotParent (exit 9).
    let peer_steer = sb.run_as("w1:p2", &["steer", "worker", "--json", "hijack"], None);
    assert_eq!(peer_steer.status.code(), Some(9));
    assert_eq!(parse_json(&peer_steer)["error"]["code"], "not_parent");

    let self_steer = sb.run_as(&child_pane, &["steer", "worker", "--json", "self"], None);
    assert_eq!(self_steer.status.code(), Some(9));
    assert_eq!(parse_json(&self_steer)["error"]["code"], "not_parent");

    // 1c. Stale/mismatched `--turn` rejected with OperationConflict (exit 11), zero delivery.
    let bad_turn = sb.run_as(
        "w1:p1",
        &["steer", "worker", "--turn", "2", "--json", "wrong turn"],
        None,
    );
    assert_eq!(bad_turn.status.code(), Some(11));
    assert_eq!(parse_json(&bad_turn)["error"]["code"], "operation_conflict");
    assert_eq!(read_deliveries(&sb.mock_state.join("deliveries")).len(), 2);

    // 1d. Oversized body (>98,304B / >65,536B) rejected cleanly (exit 2, message_too_large).
    let huge = "x".repeat(70_000);
    let over = sb.run_as("w1:p1", &["steer", "worker", "--json"], Some(&huge));
    assert_eq!(over.status.code(), Some(2));
    assert_eq!(parse_json(&over)["error"]["code"], "message_too_large");

    // 1e. Child becomes `idle` without replying -> turn observes `awaiting_reply`; steer returns `injected`
    //     and re-enters `active` with the SAME ask_id & turn (inline text argument).
    sb.set_herdr_agent_status(&child_pane, "idle");
    let steer_inj = sb.run_as(
        "w1:p1",
        &["steer", "worker", "--json", "please summarize and reply"],
        None,
    );
    assert_eq!(steer_inj.status.code(), Some(0));
    let si_j = parse_json(&steer_inj);
    assert_eq!(si_j["data"]["steer_status"], "injected");
    assert_eq!(si_j["data"]["ask_id"], ask_id);
    assert_eq!(si_j["data"]["turn"], 1);
    assert_eq!(si_j["data"]["turn_state"], "active");

    // 1f. Host `agent_blocked` -> Blocked (exit 6), recovery=needs_user, retry_safe=true.
    fs::write(sb.mock_state.join("prompt_blocked"), "1").unwrap();
    let blocked = sb.run_as("w1:p1", &["steer", "worker", "--json", "continue"], None);
    assert_eq!(blocked.status.code(), Some(6));
    let blk_j = parse_json(&blocked);
    assert_eq!(blk_j["error"]["code"], "blocked");
    assert_eq!(blk_j["error"]["recovery"], "needs_user");
    assert_eq!(blk_j["error"]["retry_safe"], true);
    fs::remove_file(sb.mock_state.join("prompt_blocked")).unwrap();

    // 1g. Host `steer_unsupported` -> HostUnsupported (exit 12), data.steer_status == "unsupported".
    fs::write(sb.mock_state.join("prompt_unsupported"), "1").unwrap();
    let unsup = sb.run_as("w1:p1", &["steer", "worker", "--json", "mid-turn"], None);
    assert_eq!(unsup.status.code(), Some(12));
    let unsup_j = parse_json(&unsup);
    assert_eq!(unsup_j["error"]["code"], "host_unsupported");
    assert_eq!(unsup_j["data"]["steer_status"], "unsupported");
    fs::remove_file(sb.mock_state.join("prompt_unsupported")).unwrap();

    // 1h. Host `agent_prompt_stalled` -> DeliveryUnknown (exit 7), steer_status == "unknown",
    //     retry_safe == false, ZERO auto-retry (exact +1 delivery count).
    let before_stalled = read_deliveries(&sb.mock_state.join("deliveries")).len();
    fs::write(sb.mock_state.join("prompt_stalled"), "1").unwrap();
    let unk = sb.run_as("w1:p1", &["steer", "worker", "--json", "maybe sent"], None);
    assert_eq!(unk.status.code(), Some(7));
    let unk_j = parse_json(&unk);
    assert_eq!(unk_j["error"]["code"], "delivery_unknown");
    assert_eq!(unk_j["error"]["retry_safe"], false);
    assert_eq!(unk_j["data"]["steer_status"], "unknown");
    assert_eq!(
        read_deliveries(&sb.mock_state.join("deliveries")).len(),
        before_stalled + 1,
        "must NEVER auto-retry steer on unknown outcome"
    );
    fs::remove_file(sb.mock_state.join("prompt_stalled")).unwrap();

    // 1i. Child replies -> turn closes (`answered`); subsequent steer MUST fail with OperationConflict
    //     (exit 11) and suggest `patmat ask`.
    let rep = sb.run_as(
        &child_pane,
        &["reply", &ask_id, "--json"],
        Some("done after steering"),
    );
    assert!(rep.status.success());

    let after_closed = sb.run_as("w1:p1", &["steer", "worker", "--json", "too late"], None);
    assert_eq!(after_closed.status.code(), Some(11));
    let ac_j = parse_json(&after_closed);
    assert_eq!(ac_j["error"]["code"], "operation_conflict");
    assert!(
        ac_j["error"]["next_step"]
            .as_str()
            .unwrap_or("")
            .contains("patmat ask"),
        "expected patmat ask hint: {ac_j}"
    );
}

#[test]
fn herdr_steer_kimi_working_returns_unsupported() {
    let sb = SteerStopSandbox::new();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    // Spawn a `kimi` sub-agent (does NOT support mid-turn steer while working).
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "kimi",
            "--name",
            "kimiworker",
            "--prompt",
            "analyze logs",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn kimi failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_j = parse_json(&sp);
    let child_pane = sp_j["data"]["pane_id"].as_str().unwrap().to_string();

    // While working, steering kimi MUST truthfully return `unsupported` (exit 12) without sending prompt!
    let before = read_deliveries(&sb.mock_state.join("deliveries")).len();
    let res = sb.run_as(
        "w1:p1",
        &["steer", "kimiworker", "--json", "extra note"],
        None,
    );
    assert_eq!(res.status.code(), Some(12));
    let j = parse_json(&res);
    assert_eq!(j["error"]["code"], "host_unsupported");
    assert_eq!(j["data"]["steer_status"], "unsupported");
    assert_eq!(
        read_deliveries(&sb.mock_state.join("deliveries")).len(),
        before
    );

    // Once kimi goes idle (`awaiting_reply`), steer CAN inject!
    sb.set_herdr_agent_status(&child_pane, "idle");
    let res2 = sb.run_as(
        "w1:p1",
        &["steer", "kimiworker", "--json", "now reply please"],
        None,
    );
    assert_eq!(res2.status.code(), Some(0));
    assert_eq!(parse_json(&res2)["data"]["steer_status"], "injected");
}

// ============================================================================
// 2. Stop on Herdr: interrupted, waiter wakeup, late reply rejection,
//    stale --turn protection, timeout unknown + --abandon, awaiting_reply guard
// ============================================================================

#[test]
fn herdr_stop_lifecycle_waiter_wakeup_stale_turn_and_abandon() {
    let sb = SteerStopSandbox::new();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    // Spawn worker with turn 1 active.
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "worker",
            "--prompt",
            "long task 1",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_j = parse_json(&sp);
    let child_pane = sp_j["data"]["pane_id"].as_str().unwrap().to_string();
    let ask1 = sp_j["data"]["initial_ask_id"].as_str().unwrap().to_string();

    // Start `result --wait 5` concurrently on turn 1.
    let bin = sb.patmat_bin();
    let path_env = sb.path_env();
    let home = sb.home_dir.clone();
    let mock_state = sb.mock_state.clone();
    let config_dir = sb.config_dir.clone();
    let state_dir = sb.state_dir.clone();
    let socket_path = sb.socket_path.clone();
    let herdr_sock = sb.herdr_sock.clone();
    let ask1_wait = ask1.clone();
    let waiter = thread::spawn(move || {
        let mut c = Command::new(bin);
        c.args(["result", &ask1_wait, "--wait", "5", "--json"])
            .env_clear()
            .env("PATH", path_env)
            .env("HOME", home)
            .env("MOCK_STATE", mock_state)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_CONFIG_DIR", config_dir)
            .env("PATMAT_STATE_DIR", state_dir)
            .env("PATMAT_SOCKET", socket_path)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("HERDR_SOCKET_PATH", herdr_sock)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.output().unwrap()
    });
    thread::sleep(Duration::from_millis(120));

    // Non-parent (`peer`) and sub-agent MUST fail with NotParent (exit 9), zero interrupt sent.
    let peer_stop = sb.run_as("w1:p2", &["stop", "worker", "--json"], None);
    assert_eq!(peer_stop.status.code(), Some(9));
    assert_eq!(parse_json(&peer_stop)["error"]["code"], "not_parent");
    assert!(!sb.mock_state.join("interrupts.log").exists());

    // Parent stops turn 1 -> `interrupted`, wakes waiter immediately!
    let t0 = Instant::now();
    let st = sb.run_as("w1:p1", &["stop", "worker", "--json"], None);
    assert_eq!(
        st.status.code(),
        Some(0),
        "stop failed: stdout={} stderr={}",
        String::from_utf8_lossy(&st.stdout),
        String::from_utf8_lossy(&st.stderr)
    );
    let st_j = parse_json(&st);
    assert_eq!(st_j["data"]["stop_status"], "interrupted");
    assert_eq!(st_j["data"]["turn"], 1);
    assert_eq!(st_j["data"]["ask_id"], ask1);
    assert_eq!(st_j["data"]["turn_state"], "closed");
    assert_eq!(st_j["data"]["terminal_outcome"], "interrupted");

    let wait_out = waiter.join().unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "waiter should wake immediately upon stop, took {:?}",
        t0.elapsed()
    );
    assert_eq!(wait_out.status.code(), Some(14));
    let wj = parse_json(&wait_out);
    assert_eq!(wj["error"]["code"], "interrupted");
    assert_eq!(wj["data"]["terminal_outcome"], "interrupted");

    // Late reply after `closed(interrupted)` MUST be rejected (OperationConflict, exit 11)
    // and insert 0 rows in `replies`.
    let late = sb.run_as(
        &child_pane,
        &["reply", &ask1, "--json"],
        Some("late reply after interrupt"),
    );
    assert_eq!(late.status.code(), Some(11));
    assert_eq!(parse_json(&late)["error"]["code"], "operation_conflict");
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_ask_record(&ask1)
                .unwrap()
                .unwrap()
                .reply
                .is_none()
        );
        let mt = store.get_managed_turn_by_ask_id(&ask1).unwrap().unwrap();
        assert_eq!(mt.state, ManagedTurnState::Closed);
        assert_eq!(mt.terminal_outcome, Some(ManagedTurnOutcome::Interrupted));
    }

    // Child is STILL alive (not dismissed) -> next `ask worker` opens turn 2!
    let ask2_out = sb.run_as("w1:p1", &["ask", "worker", "--json"], Some("task 2"));
    assert_eq!(ask2_out.status.code(), Some(0));
    let ask2_j = parse_json(&ask2_out);
    assert_eq!(ask2_j["data"]["turn"], 2);
    let ask2 = ask2_j["data"]["id"].as_str().unwrap().to_string();

    // Stale `stop worker --turn 1` while turn 2 is active MUST be rejected with ZERO host interrupt!
    let intr_before = fs::read_to_string(sb.mock_state.join("interrupts.log"))
        .unwrap_or_default()
        .lines()
        .count();
    let stale_stop = sb.run_as("w1:p1", &["stop", "worker", "--turn", "1", "--json"], None);
    assert_eq!(stale_stop.status.code(), Some(11));
    assert_eq!(
        parse_json(&stale_stop)["error"]["code"],
        "operation_conflict"
    );
    let intr_after = fs::read_to_string(sb.mock_state.join("interrupts.log"))
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        intr_after, intr_before,
        "stale --turn stop MUST NOT send a host interrupt to turn 2!"
    );

    // Timeout -> `unknown` (`OperationUnknown` exit 7), turn stays `stopping`,
    // blocking BOTH new `ask` and `steer` until explicitly resolved with `--turn 2 --abandon`.
    fs::write(sb.mock_state.join("interrupt_stay_working"), "1").unwrap();
    let st_unk = sb.run_as(
        "w1:p1",
        &["stop", "worker", "--timeout", "1", "--json"],
        None,
    );
    assert_eq!(st_unk.status.code(), Some(7));
    let su_j = parse_json(&st_unk);
    assert_eq!(su_j["error"]["code"], "operation_unknown");
    assert_eq!(su_j["error"]["retry_safe"], false);
    assert_eq!(su_j["data"]["stop_status"], "unknown");
    assert_eq!(su_j["data"]["turn_state"], "stopping");
    assert_eq!(su_j["data"]["turn"], 2);

    // Blocked while `stopping`:
    let ask_blocked = sb.run_as("w1:p1", &["ask", "worker", "--json"], Some("turn 3 early"));
    assert_eq!(ask_blocked.status.code(), Some(11));
    assert_eq!(parse_json(&ask_blocked)["error"]["code"], "child_working");

    let steer_blocked = sb.run_as(
        "w1:p1",
        &["steer", "worker", "--json", "steer while stopping"],
        None,
    );
    assert_eq!(steer_blocked.status.code(), Some(11));
    assert_eq!(
        parse_json(&steer_blocked)["error"]["code"],
        "operation_conflict"
    );

    // `--abandon` WITHOUT `--turn` rejected with exit 2 (`InvalidArgument`).
    let bad_abandon = sb.run_as("w1:p1", &["stop", "worker", "--abandon", "--json"], None);
    assert_eq!(bad_abandon.status.code(), Some(2));
    assert_eq!(
        parse_json(&bad_abandon)["error"]["code"],
        "invalid_argument"
    );

    // Non-parent `--abandon` rejected with exit 9 (`NotParent`).
    let peer_abandon = sb.run_as(
        "w1:p2",
        &["stop", "worker", "--turn", "2", "--abandon", "--json"],
        None,
    );
    assert_eq!(peer_abandon.status.code(), Some(9));

    // Parent explicit `stop worker --turn 2 --abandon` closes turn 2 as `abandoned` (NOT `interrupted`!).
    let ab = sb.run_as(
        "w1:p1",
        &["stop", "worker", "--turn", "2", "--abandon", "--json"],
        None,
    );
    assert_eq!(ab.status.code(), Some(0));
    let ab_j = parse_json(&ab);
    assert_eq!(ab_j["data"]["stop_status"], "abandoned");
    assert_eq!(ab_j["data"]["turn"], 2);
    assert_eq!(ab_j["data"]["ask_id"], ask2);
    assert_eq!(ab_j["data"]["turn_state"], "closed");
    assert_eq!(ab_j["data"]["terminal_outcome"], "abandoned");

    // Calling `--abandon` on already-closed turn 1 MUST NOT overwrite `interrupted`!
    let re_ab = sb.run_as(
        "w1:p1",
        &["stop", "worker", "--turn", "1", "--abandon", "--json"],
        None,
    );
    assert_eq!(re_ab.status.code(), Some(11));
    let ra_j = parse_json(&re_ab);
    assert_eq!(ra_j["data"]["stop_status"], "already_closed");
    assert_eq!(ra_j["data"]["terminal_outcome"], "interrupted");

    // Now make worker idle so turn 3 can start, then test `stop` on `awaiting_reply` without `--abandon`.
    fs::remove_file(sb.mock_state.join("interrupt_stay_working")).unwrap();
    sb.set_herdr_agent_status(&child_pane, "idle");
    let ask3_out = sb.run_as("w1:p1", &["ask", "worker", "--json"], Some("task 3"));
    assert_eq!(ask3_out.status.code(), Some(0));
    assert_eq!(parse_json(&ask3_out)["data"]["turn"], 3);

    // Child becomes idle without replying -> turn 3 is `awaiting_reply`.
    sb.set_herdr_agent_status(&child_pane, "idle");
    let stop_awaiting = sb.run_as("w1:p1", &["stop", "worker", "--json"], None);
    assert_eq!(stop_awaiting.status.code(), Some(11));
    let sa_j = parse_json(&stop_awaiting);
    assert_eq!(sa_j["error"]["code"], "operation_conflict");
    assert!(
        sa_j["error"]["next_step"]
            .as_str()
            .unwrap_or("")
            .contains("--abandon"),
        "expected --abandon hint for awaiting_reply stop: {sa_j}"
    );

    // Explicit `--turn 3 --abandon` cleanly closes `awaiting_reply -> closed(abandoned)`.
    let ab3 = sb.run_as(
        "w1:p1",
        &["stop", "worker", "--turn", "3", "--abandon", "--json"],
        None,
    );
    assert_eq!(ab3.status.code(), Some(0));
    assert_eq!(parse_json(&ab3)["data"]["terminal_outcome"], "abandoned");
}

// ============================================================================
// 3. Adversarial Concurrency Tests (ADR 0006):
//    - Race 1: `stop` Stage 2 polling vs concurrent `reply` (single terminal outcome!)
//    - Race 2: `stop` Stage 2 polling MUST NOT block other requests / starve SubprocessLimiter
//    - Race 3: `dismiss` vs `stopping` (non-force rejected, --force archives exited & wakes waiter)
// ============================================================================

#[test]
fn race_stop_vs_reply_preserves_single_terminal_outcome_answered() {
    let sb = SteerStopSandbox::new();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();
    fs::write(sb.mock_state.join("interrupt_stay_working"), "1").unwrap();

    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "racer",
            "--prompt",
            "compute result",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_j = parse_json(&sp);
    let child_pane = sp_j["data"]["pane_id"].as_str().unwrap().to_string();
    let ask_id = sp_j["data"]["initial_ask_id"].as_str().unwrap().to_string();

    // Launch `stop racer --timeout 3` in thread A (enters Stage 1 -> `stopping`, sends interrupt,
    // then polls in Stage 2 with ZERO store/instance locks!).
    let bin = sb.patmat_bin();
    let path_env = sb.path_env();
    let home = sb.home_dir.clone();
    let mock_state = sb.mock_state.clone();
    let config_dir = sb.config_dir.clone();
    let state_dir = sb.state_dir.clone();
    let socket_path = sb.socket_path.clone();
    let herdr_sock = sb.herdr_sock.clone();

    let stop_handle = thread::spawn(move || {
        let mut c = Command::new(bin);
        c.args(["stop", "racer", "--timeout", "3", "--json"])
            .env_clear()
            .env("PATH", path_env)
            .env("HOME", home)
            .env("MOCK_STATE", mock_state)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_CONFIG_DIR", config_dir)
            .env("PATMAT_STATE_DIR", state_dir)
            .env("PATMAT_SOCKET", socket_path)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("HERDR_SOCKET_PATH", herdr_sock)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.output().unwrap()
    });

    // Wait until `send-keys` fires (turn is NOW in `stopping` and `stop` is polling in Stage 2).
    assert!(
        wait_for_file(
            &sb.mock_state.join("interrupt_sent"),
            Duration::from_secs(3)
        ),
        "stop did not emit interrupt in time"
    );

    // Concurrent `reply` from child races into `stopping` turn -> MUST commit `closed(answered)`!
    let reply_out = sb.run_as(
        &child_pane,
        &["reply", &ask_id, "--json"],
        Some("finished right before interrupt took effect"),
    );
    assert_eq!(
        reply_out.status.code(),
        Some(0),
        "concurrent reply during stopping MUST succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&reply_out.stdout),
        String::from_utf8_lossy(&reply_out.stderr)
    );

    // `stop` observes `closed(answered)` and MUST NOT overwrite it!
    let stop_out = stop_handle.join().unwrap();
    assert_eq!(stop_out.status.code(), Some(11));
    let sj = parse_json(&stop_out);
    assert_eq!(sj["error"]["code"], "operation_conflict");
    assert_eq!(sj["data"]["stop_status"], "already_closed");
    assert_eq!(sj["data"]["terminal_outcome"], "answered");

    // Verify SQLite has single terminal outcome `answered` + intact reply row.
    let store = Store::open_readonly(&sb.state_dir).unwrap();
    let mt = store.get_managed_turn_by_ask_id(&ask_id).unwrap().unwrap();
    assert_eq!(mt.state, ManagedTurnState::Closed);
    assert_eq!(mt.terminal_outcome, Some(ManagedTurnOutcome::Answered));
    let reply_rec = store
        .get_ask_record(&ask_id)
        .unwrap()
        .unwrap()
        .reply
        .unwrap();
    assert!(reply_rec.body.contains("finished right before interrupt"));
}

#[test]
fn stop_polling_does_not_block_concurrent_daemon_requests() {
    let sb = SteerStopSandbox::new();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();
    fs::write(sb.mock_state.join("interrupt_stay_working"), "1").unwrap();

    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "slowchild",
            "--prompt",
            "stuck work",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());

    // Start `stop slowchild --timeout 2` in background.
    let bin = sb.patmat_bin();
    let path_env = sb.path_env();
    let home = sb.home_dir.clone();
    let mock_state = sb.mock_state.clone();
    let config_dir = sb.config_dir.clone();
    let state_dir = sb.state_dir.clone();
    let socket_path = sb.socket_path.clone();
    let herdr_sock = sb.herdr_sock.clone();

    let stop_handle = thread::spawn(move || {
        let mut c = Command::new(bin);
        c.args(["stop", "slowchild", "--timeout", "2", "--json"])
            .env_clear()
            .env("PATH", path_env)
            .env("HOME", home)
            .env("MOCK_STATE", mock_state)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_CONFIG_DIR", config_dir)
            .env("PATMAT_STATE_DIR", state_dir)
            .env("PATMAT_SOCKET", socket_path)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("HERDR_SOCKET_PATH", herdr_sock)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.output().unwrap()
    });

    assert!(wait_for_file(
        &sb.mock_state.join("interrupt_sent"),
        Duration::from_secs(3)
    ));

    // While `stop` is polling for 2 seconds, run `daemon status`, `who`, and peer-to-peer `ask`!
    let t0 = Instant::now();
    let st_out = sb.run_as("w1:p1", &["daemon", "status", "--json"], None);
    assert!(st_out.status.success());

    let who_out = sb.run_as("w1:p2", &["who", "--json"], None);
    assert!(who_out.status.success());

    let ask_peer = sb.run_as(
        "w1:p1",
        &["ask", "peer", "--json"],
        Some("unrelated peer ask during stop poll"),
    );
    assert_eq!(ask_peer.status.code(), Some(0));

    let concurrent_elapsed = t0.elapsed();
    assert!(
        concurrent_elapsed < Duration::from_millis(1400),
        "concurrent requests were blocked by stop polling (took {concurrent_elapsed:?})"
    );

    let stop_out = stop_handle.join().unwrap();
    assert_eq!(stop_out.status.code(), Some(7));
    assert_eq!(parse_json(&stop_out)["data"]["stop_status"], "unknown");
}

#[test]
fn race_dismiss_vs_stopping_protects_non_force_and_force_archives_exited() {
    let sb = SteerStopSandbox::new();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();
    fs::write(sb.mock_state.join("interrupt_stay_working"), "1").unwrap();

    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn", "claude", "--name", "victim", "--prompt", "work", "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_j = parse_json(&sp);
    let ask_id = sp_j["data"]["initial_ask_id"].as_str().unwrap().to_string();

    // Start `result --wait 5` on ask_id.
    let bin_w = sb.patmat_bin();
    let path_w = sb.path_env();
    let home_w = sb.home_dir.clone();
    let mock_w = sb.mock_state.clone();
    let cfg_w = sb.config_dir.clone();
    let st_w = sb.state_dir.clone();
    let sock_w = sb.socket_path.clone();
    let hsock_w = sb.herdr_sock.clone();
    let ask_w = ask_id.clone();
    let waiter = thread::spawn(move || {
        let mut c = Command::new(bin_w);
        c.args(["result", &ask_w, "--wait", "5", "--json"])
            .env_clear()
            .env("PATH", path_w)
            .env("HOME", home_w)
            .env("MOCK_STATE", mock_w)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_CONFIG_DIR", cfg_w)
            .env("PATMAT_STATE_DIR", st_w)
            .env("PATMAT_SOCKET", sock_w)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("HERDR_SOCKET_PATH", hsock_w)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.output().unwrap()
    });

    // Launch `stop victim --timeout 3` in background so it stays polling in `stopping`.
    let bin_s = sb.patmat_bin();
    let path_s = sb.path_env();
    let home_s = sb.home_dir.clone();
    let mock_s = sb.mock_state.clone();
    let cfg_s = sb.config_dir.clone();
    let st_s = sb.state_dir.clone();
    let sock_s = sb.socket_path.clone();
    let hsock_s = sb.herdr_sock.clone();
    let stop_handle = thread::spawn(move || {
        let mut c = Command::new(bin_s);
        c.args(["stop", "victim", "--timeout", "3", "--json"])
            .env_clear()
            .env("PATH", path_s)
            .env("HOME", home_s)
            .env("MOCK_STATE", mock_s)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_CONFIG_DIR", cfg_s)
            .env("PATMAT_STATE_DIR", st_s)
            .env("PATMAT_SOCKET", sock_s)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("HERDR_SOCKET_PATH", hsock_s)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.output().unwrap()
    });

    assert!(wait_for_file(
        &sb.mock_state.join("interrupt_sent"),
        Duration::from_secs(3)
    ));

    // Non-`--force` dismiss while in `stopping` MUST fail with `child_working` (exit 11).
    let d_no_force = sb.run_as("w1:p1", &["dismiss", "victim", "--json"], None);
    assert_eq!(d_no_force.status.code(), Some(11));
    assert_eq!(parse_json(&d_no_force)["error"]["code"], "child_working");

    // `dismiss --force` closes child, archives `stopping -> closed(exited)`, and wakes waiter!
    let d_force = sb.run_as("w1:p1", &["dismiss", "victim", "--force", "--json"], None);
    assert_eq!(
        d_force.status.code(),
        Some(0),
        "dismiss --force failed: {}",
        String::from_utf8_lossy(&d_force.stderr)
    );

    let wait_out = waiter.join().unwrap();
    assert_eq!(wait_out.status.code(), Some(14));
    assert_eq!(parse_json(&wait_out)["data"]["terminal_outcome"], "exited");

    // `stop` Stage 3 MUST observe `closed(exited)` (never overwrite `exited` with `interrupted`)!
    let stop_out = stop_handle.join().unwrap();
    let sj = parse_json(&stop_out);
    assert_eq!(sj["data"]["terminal_outcome"], "exited");
    let store = Store::open_readonly(&sb.state_dir).unwrap();
    let mt = store.get_managed_turn_by_ask_id(&ask_id).unwrap().unwrap();
    assert_eq!(mt.state, ManagedTurnState::Closed);
    assert_eq!(mt.terminal_outcome, Some(ManagedTurnOutcome::Exited));
}

// ============================================================================
// 4. Dual-Host Parity on Herdr App (`hc`):
//    - steer: queued, injected, unsupported (reported=false & host error),
//      unknown (started:false & started:null), blocked
//    - stop: interrupted (`hc interrupt --timeout 5 --json`), exited, unknown + --abandon
// ============================================================================

#[test]
fn hc_steer_and_stop_dual_host_parity() {
    let sb = SteerStopSandbox::new();
    sb.install_mock_hc();

    // Parent `t1` spawns `hcworker` with initial prompt (turn 1 -> working).
    let sp = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--name",
            "hcworker",
            "--prompt",
            "check hc flow",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "hc spawn failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_j = parse_json(&sp);
    let child_addr = sp_j["data"]["pane_id"].as_str().unwrap().to_string();
    let ask1 = sp_j["data"]["initial_ask_id"].as_str().unwrap().to_string();

    // 4a. Working steer -> `queued`.
    let sq = sb.run_hc_as("t1", &["steer", "hcworker", "--json", "add tests"], None);
    assert_eq!(sq.status.code(), Some(0));
    let sq_j = parse_json(&sq);
    assert_eq!(sq_j["data"]["steer_status"], "queued");
    assert_eq!(sq_j["data"]["ask_id"], ask1);
    assert_eq!(sq_j["data"]["turn"], 1);

    // 4b. Unreported terminal (`reported: false`) -> `unsupported` (exit 12).
    sb.set_hc_terminal_reported(&child_addr, false);
    let sunrep = sb.run_hc_as("t1", &["steer", "hcworker", "--json", "unreported"], None);
    assert_eq!(sunrep.status.code(), Some(12));
    assert_eq!(parse_json(&sunrep)["data"]["steer_status"], "unsupported");
    sb.set_hc_terminal_reported(&child_addr, true);

    // 4c. `started:false` & `started:null` -> `unknown` (exit 7, retry_safe=false, zero retry).
    fs::write(sb.mock_state.join("hc_send_started_false"), "1").unwrap();
    let sf = sb.run_hc_as("t1", &["steer", "hcworker", "--json", "uncertain 1"], None);
    assert_eq!(sf.status.code(), Some(7));
    let sf_j = parse_json(&sf);
    assert_eq!(sf_j["data"]["steer_status"], "unknown");
    assert_eq!(sf_j["error"]["retry_safe"], false);
    fs::remove_file(sb.mock_state.join("hc_send_started_false")).unwrap();

    fs::write(sb.mock_state.join("hc_send_started_null"), "1").unwrap();
    let sn = sb.run_hc_as("t1", &["steer", "hcworker", "--json", "uncertain 2"], None);
    assert_eq!(sn.status.code(), Some(7));
    assert_eq!(parse_json(&sn)["data"]["steer_status"], "unknown");
    fs::remove_file(sb.mock_state.join("hc_send_started_null")).unwrap();

    // 4d. Blocked on `hc` -> exit 6 (`blocked`, `recovery=needs_user`, `retry_safe=true`).
    fs::write(sb.mock_state.join("hc_send_blocked"), "1").unwrap();
    let sb_out = sb.run_hc_as("t1", &["steer", "hcworker", "--json", "blocked"], None);
    assert_eq!(sb_out.status.code(), Some(6));
    let sb_j = parse_json(&sb_out);
    assert_eq!(sb_j["error"]["code"], "blocked");
    assert_eq!(sb_j["error"]["recovery"], "needs_user");
    assert_eq!(sb_j["error"]["retry_safe"], true);
    fs::remove_file(sb.mock_state.join("hc_send_blocked")).unwrap();

    // 4e. Idle (`awaiting_reply`) steer -> `injected`.
    sb.set_hc_terminal_status(&child_addr, "idle");
    let si = sb.run_hc_as("t1", &["steer", "hcworker", "--json", "resume now"], None);
    assert_eq!(si.status.code(), Some(0));
    assert_eq!(parse_json(&si)["data"]["steer_status"], "injected");

    // 4f. Stop on `hc` verifies `hc interrupt <addr> --timeout 5 --json` -> `interrupted`.
    let st = sb.run_hc_as("t1", &["stop", "hcworker", "--json"], None);
    assert_eq!(st.status.code(), Some(0));
    let st_j = parse_json(&st);
    assert_eq!(st_j["data"]["stop_status"], "interrupted");
    assert_eq!(st_j["data"]["terminal_outcome"], "interrupted");
    let hc_log = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap();
    assert!(
        hc_log.contains(&format!("interrupt {child_addr} --timeout 5 --json")),
        "expected `hc interrupt {child_addr} --timeout 5 --json` in hc.log:\n{hc_log}"
    );

    // 4g. Start turn 2, then `hc interrupt` reports `outcome: "exited"` -> `closed(exited)`.
    let a2 = sb.run_hc_as("t1", &["ask", "hcworker", "--json"], Some("turn 2 hc"));
    assert_eq!(a2.status.code(), Some(0));
    assert_eq!(parse_json(&a2)["data"]["turn"], 2);
    fs::write(sb.mock_state.join("hc_interrupt_outcome"), "exited").unwrap();
    let st2 = sb.run_hc_as("t1", &["stop", "hcworker", "--json"], None);
    assert_eq!(st2.status.code(), Some(0));
    let st2_j = parse_json(&st2);
    assert_eq!(st2_j["data"]["stop_status"], "exited");
    assert_eq!(st2_j["data"]["terminal_outcome"], "exited");
}

// ============================================================================
// 5. Capability Negotiation Fail-Closed Against Legacy Daemon
// ============================================================================

#[test]
fn steer_and_stop_fail_closed_against_legacy_daemon_without_capabilities() {
    let sb = SteerStopSandbox::new();
    let listener = UnixListener::bind(&sb.socket_path).unwrap();
    fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(0o600)).unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let methods_seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let stop_c = Arc::clone(&stop_flag);
    let methods_c = Arc::clone(&methods_seen);
    let server = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut writer = BufWriter::new(stream);
                    while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                        let req = parse_request(&frame).unwrap();
                        methods_c.lock().unwrap().push(req.method.clone());
                        let resp = RpcResponse::ok(
                            req.id,
                            json!({
                                "proto": PROTO_VERSION,
                                "daemon_version": "0.1.0-legacy",
                                "schema_version": 2,
                                "daemon_id": "d_legacy",
                                "pid": 99999,
                                "max_frame_bytes": MAX_FRAME_BYTES,
                                "capabilities": ["spawn.initial_prompt.v1", "managed.turns.v1"]
                            }),
                        );
                        write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap()).unwrap();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let steer_out = sb.run_as("w1:p1", &["steer", "worker", "--json", "hello"], None);
    assert_eq!(steer_out.status.code(), Some(12));
    let sj = parse_json(&steer_out);
    assert_eq!(sj["error"]["code"], "daemon_capability_unsupported");
    assert!(
        sj["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("managed.steer.v1"),
        "expected managed.steer.v1 mention: {sj}"
    );

    let stop_out = sb.run_as("w1:p1", &["stop", "worker", "--json"], None);
    assert_eq!(stop_out.status.code(), Some(12));
    let stj = parse_json(&stop_out);
    assert_eq!(stj["error"]["code"], "daemon_capability_unsupported");
    assert!(
        stj["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("managed.stop.v1"),
        "expected managed.stop.v1 mention: {stj}"
    );

    stop_flag.store(true, Ordering::Relaxed);
    server.join().unwrap();

    // Verify ONLY `hello` was sent — neither `steer` nor `stop` was ever transmitted!
    let seen = methods_seen.lock().unwrap();
    assert!(
        !seen.is_empty() && seen.iter().all(|m| m == "hello"),
        "expected fail-closed before sending steer/stop, saw: {seen:?}"
    );
}

// ============================================================================
// 6. Zero Screen Persistence & MCP E2E (`steer` + `stop`)
// ============================================================================

#[test]
fn steer_and_stop_zero_screen_persistence_and_mcp_e2e() {
    let sb = SteerStopSandbox::new();
    let canary = "PATMAT_CANARY_29_SCREEN_SECRET_987654";
    fs::write(
        sb.mock_state.join("screen_default"),
        format!("{canary}\n› "),
    )
    .unwrap();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    // Spawn worker via CLI so parent `web` owns it.
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "mcpworker",
            "--prompt",
            "start mcp test",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_j = parse_json(&sp);
    let ask1 = sp_j["data"]["initial_ask_id"].as_str().unwrap().to_string();

    // Launch `patmat-rs mcp` stdio server as parent `web` (`w1:p1`).
    let mut mcp_cmd = sb.cmd(&["mcp"]);
    mcp_cmd
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &sb.herdr_sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = mcp_cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let send_recv = |stdin: &mut std::process::ChildStdin,
                     stdout: &mut BufReader<std::process::ChildStdout>,
                     req: Value|
     -> Value {
        writeln!(stdin, "{}", req).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad mcp json ({e}): {line}"))
    };

    let init = send_recv(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
    );
    assert!(init.get("result").is_some());

    let listed = send_recv(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    );
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 16);
    assert!(tools.iter().any(|t| t["name"] == "peek"));
    assert!(tools.iter().any(|t| t["name"] == "answer"));
    assert!(tools.iter().any(|t| t["name"] == "steer"));
    assert!(tools.iter().any(|t| t["name"] == "stop"));

    // Call MCP `steer`.
    let steer_resp = send_recv(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "steer",
                "arguments": {"child": "mcpworker", "turn": 1, "body": "focus on lock safety"}
            }
        }),
    );
    assert_eq!(steer_resp["result"]["isError"], false);
    let steer_payload = &steer_resp["result"]["structuredContent"];
    assert_eq!(steer_payload["data"]["steer_status"], "queued");
    assert_eq!(steer_payload["data"]["ask_id"], ask1);

    // Call MCP `stop`.
    let stop_resp = send_recv(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "stop",
                "arguments": {"child": "mcpworker", "turn": 1}
            }
        }),
    );
    assert_eq!(stop_resp["result"]["isError"], false);
    let stop_payload = &stop_resp["result"]["structuredContent"];
    assert_eq!(stop_payload["data"]["stop_status"], "interrupted");
    assert_eq!(stop_payload["data"]["terminal_outcome"], "interrupted");

    drop(stdin);
    let _ = child.wait();

    // Stop daemon and verify ZERO screen canary persisted anywhere in daemon state dir (DB/WAL/logs).
    sb.stop_daemon();
    for entry in fs::read_dir(&sb.state_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = fs::read(&path).unwrap();
            let hay = String::from_utf8_lossy(&bytes);
            assert!(
                !hay.contains(canary),
                "screen canary leaked into persisted file {}",
                path.display()
            );
        }
    }
}

#[test]
fn forged_parent_token_rejected_and_stopping_reap_on_idle_avoids_duplicate_interrupt() {
    let sb = SteerStopSandbox::new();
    // Inject a forged peer whose host metadata claims `tokens.parent = "w1:p1"` without an
    // authoritative SQLite spawn_relations row.
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
            {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp","tab_id":"t1","state_change_seq":1,"agent_session":{"value":"sess-web","source":"herdr:agent_session"},"tokens":{"name":"web","short":"Web","role":"lead"}},
            {"pane_id":"w1:p3","name":"forged","agent":"claude","agent_status":"working","cwd":"/tmp","tab_id":"t3","state_change_seq":1,"agent_session":{"value":"sess-forged","source":"herdr:agent_session"},"tokens":{"name":"forged","parent":"w1:p1"}}
        ]}}"#,
    )
    .unwrap();

    // Forged parent MUST be rejected on both `steer` and `stop` (exit 9, not_parent) with 0 host calls.
    let s1 = sb.run_as("w1:p1", &["steer", "forged", "--json", "nope"], None);
    assert_eq!(s1.status.code(), Some(9));
    assert_eq!(parse_json(&s1)["error"]["code"], "not_parent");
    assert!(!sb.mock_state.join("deliveries").exists());

    let s2 = sb.run_as("w1:p1", &["stop", "forged", "--json"], None);
    assert_eq!(s2.status.code(), Some(9));
    assert_eq!(parse_json(&s2)["error"]["code"], "not_parent");
    assert!(!sb.mock_state.join("interrupts.log").exists());

    // Now spawn a real child, time out `stop` into `stopping`, then let child go idle and re-call `stop`.
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();
    fs::write(sb.mock_state.join("interrupt_stay_working"), "1").unwrap();
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn", "claude", "--name", "reapme", "--prompt", "slow job", "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let child_pane = parse_json(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    let st1 = sb.run_as(
        "w1:p1",
        &["stop", "reapme", "--timeout", "1", "--json"],
        None,
    );
    assert_eq!(st1.status.code(), Some(7));
    assert_eq!(parse_json(&st1)["data"]["turn_state"], "stopping");
    let intr_count_after_first = fs::read_to_string(sb.mock_state.join("interrupts.log"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(intr_count_after_first, 1);

    // Child eventually finishes stopping and goes `idle`.
    sb.set_herdr_agent_status(&child_pane, "idle");
    let st2 = sb.run_as("w1:p1", &["stop", "reapme", "--json"], None);
    assert_eq!(st2.status.code(), Some(0));
    let st2_j = parse_json(&st2);
    assert_eq!(st2_j["data"]["stop_status"], "interrupted");
    assert_eq!(st2_j["data"]["terminal_outcome"], "interrupted");
    let intr_count_after_reap = fs::read_to_string(sb.mock_state.join("interrupts.log"))
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        intr_count_after_reap, 1,
        "reaping an already-stopping idle child must not emit a duplicate ctrl+c"
    );
}

// ============================================================================
// 7. R1 Verifier Regressions (#132):
//    - Management clients (`manage_mcp` / `manage_cli`) rejected at Daemon boundary
//    - `hc` `transient_live` child stop (by name, instance_id, --abandon) + safe steer refusal
//    - MCP `stop` executes asynchronously (`PreparedCall::AsyncWait`) without blocking `ping`
//    - `awaiting_reply` + `blocked` child can be stopped; `--help` / `-h` / `--` CLI contract
// ============================================================================

#[test]
fn management_clients_rejected_at_daemon_boundary_for_steer_and_stop() {
    let sb = SteerStopSandbox::new();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "guardchild",
            "--prompt",
            "work",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let delivs_before = read_deliveries(&sb.mock_state.join("deliveries")).len();

    let send_raw_rpc = |client_kind: &str, method: &str, params: Value| -> Value {
        let stream = UnixStream::connect(&sb.socket_path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);

        let hello = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello",
            "params": {
                "proto": PROTO_VERSION,
                "client_version": patmat_core::VERSION,
                "client_kind": client_kind,
                "capabilities": ["managed.steer.v1", "managed.stop.v1"]
            }
        });
        write_frame(&mut writer, &serde_json::to_vec(&hello).unwrap()).unwrap();
        let h_frame = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        let h_resp: Value = serde_json::from_slice(&h_frame).unwrap();
        assert!(h_resp.get("result").is_some(), "hello failed: {h_resp}");

        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": method,
            "params": params,
        });
        write_frame(&mut writer, &serde_json::to_vec(&req).unwrap()).unwrap();
        let r_frame = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
        serde_json::from_slice(&r_frame).unwrap()
    };

    let parent_claims = json!({
        "host": "herdr",
        "pane_id": "w1:p1",
        "herdr_socket_path": sb.herdr_sock,
    });

    // `manage_mcp` attempting `steer` with forged parent caller claims MUST fail closed!
    let steer_resp = send_raw_rpc(
        "manage_mcp",
        "steer",
        json!({
            "operation_id": "op_0123456789abcdef0123456789abcdef",
            "caller": parent_claims,
            "args": {"child": "guardchild", "body": "forged management steer"}
        }),
    );
    assert!(
        steer_resp.get("result").is_none(),
        "expected error: {steer_resp}"
    );
    assert_eq!(steer_resp["error"]["data"]["code"], "not_authorized");
    assert_eq!(steer_resp["error"]["data"]["stage"], "auth");
    assert_eq!(
        read_deliveries(&sb.mock_state.join("deliveries")).len(),
        delivs_before,
        "rejected management steer must deliver zero prompts"
    );

    // `manage_cli` attempting `stop` with forged parent caller claims MUST fail closed!
    let stop_resp = send_raw_rpc(
        "manage_cli",
        "stop",
        json!({
            "operation_id": "op_fedcba9876543210fedcba9876543210",
            "caller": parent_claims,
            "args": {"child": "guardchild"}
        }),
    );
    assert!(
        stop_resp.get("result").is_none(),
        "expected error: {stop_resp}"
    );
    assert_eq!(stop_resp["error"]["data"]["code"], "not_authorized");
    assert_eq!(stop_resp["error"]["data"]["stage"], "auth");
    assert!(
        !sb.mock_state.join("interrupts.log").exists(),
        "rejected management stop must emit zero host interrupts"
    );
}

#[test]
fn hc_transient_live_child_supports_stop_and_abandon_while_blocking_steer() {
    let sb = SteerStopSandbox::new();
    sb.install_mock_hc();

    // Spawn `hc` child with Turn 1 active.
    let sp = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--name",
            "hcworker",
            "--prompt",
            "run cargo test",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "hc spawn failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_j = parse_json(&sp);
    let child_addr = sp_j["data"]["pane_id"].as_str().unwrap().to_string();
    let child_inst_id = sp_j["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_full_name = sp_j["data"]["full_name"].as_str().unwrap().to_string();

    // Put child into `hc` `transient_live` (running a foreground shell command `bash`, unlisted).
    sb.set_hc_terminal_transient_live(&child_addr);

    // Confirm `who --mine` preserves it live.
    let who_out = sb.run_hc_as("t1", &["who", "--mine", "--json"], None);
    assert!(who_out.status.success());

    // `steer` MUST still safely refuse unlisted transient_live terminal (zero `hc send`!).
    let sends_before = read_deliveries(&sb.mock_state.join("hc_deliveries.jsonl")).len();
    let st_by_name = sb.run_hc_as("t1", &["steer", "hcworker", "--json", "nope"], None);
    assert_eq!(st_by_name.status.code(), Some(12));
    assert_eq!(parse_json(&st_by_name)["error"]["code"], "host_unsupported");
    let st_by_id = sb.run_hc_as("t1", &["steer", &child_inst_id, "--json", "nope"], None);
    assert_eq!(st_by_id.status.code(), Some(12));
    assert_eq!(parse_json(&st_by_id)["error"]["code"], "host_unsupported");
    assert_eq!(
        read_deliveries(&sb.mock_state.join("hc_deliveries.jsonl")).len(),
        sends_before
    );

    // 1. `stop` by short label (`hcworker`) MUST work on transient_live!
    let stop1 = sb.run_hc_as("t1", &["stop", "hcworker", "--json"], None);
    assert_eq!(
        stop1.status.code(),
        Some(0),
        "stop by short name on hc transient_live failed: stdout={} stderr={}",
        String::from_utf8_lossy(&stop1.stdout),
        String::from_utf8_lossy(&stop1.stderr)
    );
    let s1_j = parse_json(&stop1);
    assert_eq!(s1_j["data"]["stop_status"], "interrupted");
    assert_eq!(s1_j["data"]["terminal_outcome"], "interrupted");
    assert_eq!(s1_j["data"]["turn"], 1);

    // 2. Turn 2 -> transient_live again -> `stop` by `child_instance_id` MUST work!
    let a2 = sb.run_hc_as(
        "t1",
        &["ask", &child_full_name, "--json"],
        Some("run build"),
    );
    assert_eq!(a2.status.code(), Some(0));
    assert_eq!(parse_json(&a2)["data"]["turn"], 2);
    sb.set_hc_terminal_transient_live(&child_addr);

    let stop2 = sb.run_hc_as("t1", &["stop", &child_inst_id, "--json"], None);
    assert_eq!(
        stop2.status.code(),
        Some(0),
        "stop by instance_id on hc transient_live failed: stdout={} stderr={}",
        String::from_utf8_lossy(&stop2.stdout),
        String::from_utf8_lossy(&stop2.stderr)
    );
    let s2_j = parse_json(&stop2);
    assert_eq!(s2_j["data"]["stop_status"], "interrupted");
    assert_eq!(s2_j["data"]["turn"], 2);

    // 3. Turn 3 -> transient_live again -> `stop <full_name> --turn 3 --abandon` MUST work!
    let a3 = sb.run_hc_as(
        "t1",
        &["ask", &child_full_name, "--json"],
        Some("stuck shell"),
    );
    assert_eq!(a3.status.code(), Some(0));
    assert_eq!(parse_json(&a3)["data"]["turn"], 3);
    sb.set_hc_terminal_transient_live(&child_addr);

    let stop3 = sb.run_hc_as(
        "t1",
        &[
            "stop",
            &child_full_name,
            "--turn",
            "3",
            "--abandon",
            "--json",
        ],
        None,
    );
    assert_eq!(
        stop3.status.code(),
        Some(0),
        "stop --abandon on hc transient_live failed: stdout={} stderr={}",
        String::from_utf8_lossy(&stop3.stdout),
        String::from_utf8_lossy(&stop3.stderr)
    );
    let s3_j = parse_json(&stop3);
    assert_eq!(s3_j["data"]["stop_status"], "abandoned");
    assert_eq!(s3_j["data"]["terminal_outcome"], "abandoned");
    assert_eq!(s3_j["data"]["turn"], 3);
    assert!(
        !s3_j["warnings"].as_array().unwrap().is_empty(),
        "expected working foreground-command warning on --abandon: {s3_j}"
    );
}

#[test]
fn mcp_stop_is_non_blocking_and_blocked_awaiting_reply_and_cli_help() {
    let sb = SteerStopSandbox::new();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();
    fs::write(sb.mock_state.join("interrupt_stay_working"), "1").unwrap();

    // 1. CLI `--help` / `-h` returns exit 0 with usage & examples (zero daemon needed).
    for sub in ["steer", "stop"] {
        for flag in ["--help", "-h"] {
            let out = sb.cmd(&[sub, flag]).output().unwrap();
            assert_eq!(
                out.status.code(),
                Some(0),
                "patmat {sub} {flag} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let txt = String::from_utf8_lossy(&out.stdout);
            assert!(txt.contains(&format!("usage: patmat {sub}")), "{txt}");
            assert!(txt.contains("Examples:"), "{txt}");
        }
    }

    // 2. Spawn worker and verify MCP `tools/call stop` runs on AsyncWait without freezing `ping`!
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "mcpasync",
            "--prompt",
            "slow loop",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let child_pane = parse_json(&sp)["data"]["pane_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut mcp_cmd = sb.cmd(&["mcp"]);
    mcp_cmd
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &sb.herdr_sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = mcp_cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}})
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();

    // Send 3-second `stop` (id=10), then 100ms later send `ping` (id=11).
    let t0 = Instant::now();
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "stop", "arguments": {"child": "mcpasync", "timeout_seconds": 3}}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    thread::sleep(Duration::from_millis(100));
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 11, "method": "ping"})
    )
    .unwrap();
    stdin.flush().unwrap();

    // First response MUST be `ping` (id=11) arriving well before the 3-second `stop`!
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let first_elapsed = t0.elapsed();
    let first: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        first["id"], 11,
        "MCP ping must arrive BEFORE 3s stop completes (got {first} at {first_elapsed:?})"
    );
    assert!(
        first_elapsed < Duration::from_millis(1500),
        "MCP ping was blocked by stop (took {first_elapsed:?})"
    );

    // Second response MUST be `stop` (id=10).
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let second: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(second["id"], 10);
    assert_eq!(
        second["result"]["structuredContent"]["data"]["stop_status"],
        "unknown"
    );

    drop(stdin);
    let _ = child.wait();

    // 3. Clean up turn 1, start turn 2, put turn 2 into `awaiting_reply` and then `blocked` on host,
    //    and verify `stop` interrupts it cleanly (instead of falsely claiming "is already idle")!
    let ab1 = sb.run_as(
        "w1:p1",
        &["stop", "mcpasync", "--turn", "1", "--abandon", "--json"],
        None,
    );
    assert_eq!(ab1.status.code(), Some(0));
    fs::remove_file(sb.mock_state.join("interrupt_stay_working")).unwrap();
    sb.set_herdr_agent_status(&child_pane, "idle");

    let a2 = sb.run_as("w1:p1", &["ask", "mcpasync", "--json"], Some("turn 2"));
    assert_eq!(a2.status.code(), Some(0));
    // Transition turn 2 to `awaiting_reply` by becoming idle and running `result --child`.
    sb.set_herdr_agent_status(&child_pane, "idle");
    let _ = sb.run_as("w1:p1", &["result", "--child", "mcpasync", "--json"], None);
    // Child later hits a `blocked` confirmation prompt.
    sb.set_herdr_agent_status(&child_pane, "blocked");
    let st_blk = sb.run_as(
        "w1:p1",
        &["stop", "mcpasync", "--turn", "2", "--json"],
        None,
    );
    assert_eq!(
        st_blk.status.code(),
        Some(0),
        "stop on blocked awaiting_reply child must interrupt cleanly: stdout={} stderr={}",
        String::from_utf8_lossy(&st_blk.stdout),
        String::from_utf8_lossy(&st_blk.stderr)
    );
    assert_eq!(parse_json(&st_blk)["data"]["stop_status"], "interrupted");
}

// ============================================================================
// 6. Ticket T2 Regression Suite (SPEC-W3 + X4 steer side + STD-2 --wait 60)
// ============================================================================

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_files_recursive(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn assert_canary_absent_in_dir(dir: &Path, canary: &str) {
    let mut files = Vec::new();
    collect_files_recursive(dir, &mut files);
    let needle = canary.as_bytes();
    for path in files {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "zero-persistence violation: found canary `{canary}` in {}",
            path.display()
        );
    }
}

#[test]
fn spec_w3_roster_miss_verifies_via_inspect_before_ending_or_releasing_quota() {
    let sb = SteerStopSandbox::new();
    fs::write(
        sb.config_dir.join("config.toml"),
        "[concurrency]\nmax_per_parent = 1\nmax_global = 1\n",
    )
    .unwrap();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    // Spawn worker occupying 1/1 quota with Turn 1 active.
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "w3child",
            "--prompt",
            "turn 1 task",
            "--json",
        ],
        None,
    );
    assert_eq!(sp.status.code(), Some(0));
    let sp_j = parse_json(&sp);
    let child_pane = sp_j["data"]["pane_id"].as_str().unwrap().to_string();
    let child_inst_id = sp_j["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_full_name = sp_j["data"]["full_name"].as_str().unwrap().to_string();
    let ask1_id = sp_j["data"]["initial_ask_id"].as_str().unwrap().to_string();
    let res1_id = sp_j["data"]["reservation_id"].as_str().unwrap().to_string();

    // 1. Single roster miss while `agent get` (inspect) confirms SAME instance is still live:
    //    `steer` by instance_id, full_name, AND short label must all succeed, keeping quota 1/1!
    fs::write(sb.mock_state.join("omit_from_list"), &child_pane).unwrap();

    for sel in [&child_inst_id, &child_full_name, &"w3child".to_string()] {
        let st = sb.run_as("w1:p1", &["steer", sel, "--json", "check progress"], None);
        assert_eq!(
            st.status.code(),
            Some(0),
            "transient roster miss with live inspect MUST allow steer via {sel}: stdout={} stderr={}",
            String::from_utf8_lossy(&st.stdout),
            String::from_utf8_lossy(&st.stderr)
        );
        assert_eq!(parse_json(&st)["data"]["ask_id"], ask1_id);
    }

    // Quota MUST still be 1/1 -> second spawn MUST be rejected with `busy` (exit 4)!
    let sp_cap = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "extra",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert_eq!(sp_cap.status.code(), Some(4));
    assert_eq!(parse_json(&sp_cap)["error"]["code"], "busy");

    // `stop` by instance_id while omitted from roster but live on `inspect` -> interrupts cleanly
    // while keeping instance alive and reservation unreleased!
    let stop1 = sb.run_as("w1:p1", &["stop", &child_inst_id, "--json"], None);
    assert_eq!(
        stop1.status.code(),
        Some(0),
        "stop via instance_id during transient roster miss failed: stdout={} stderr={}",
        String::from_utf8_lossy(&stop1.stdout),
        String::from_utf8_lossy(&stop1.stderr)
    );
    assert_eq!(parse_json(&stop1)["data"]["stop_status"], "interrupted");
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_instance(&child_inst_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_none()
        );
        assert!(
            store
                .get_spawn_reservation(&res1_id)
                .unwrap()
                .unwrap()
                .record
                .released_at
                .is_none()
        );
    }

    // 2. Restore roster briefly to start Turn 2, then omit from roster AND fail `inspect` (`agent get`):
    //    BOTH `steer` (by instance_id and full_name) AND `stop` MUST preserve instance, Turn 2,
    //    and reservation (quota MUST remain 1/1)!
    fs::remove_file(sb.mock_state.join("omit_from_list")).unwrap();
    let ask2 = sb.run_as(
        "w1:p1",
        &["ask", &child_full_name, "--json"],
        Some("turn 2 work"),
    );
    assert_eq!(ask2.status.code(), Some(0));
    let ask2_id = parse_json(&ask2)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(sb.mock_state.join("omit_from_list"), &child_pane).unwrap();
    fs::write(
        sb.mock_state.join(format!("fail_agent_get_{child_pane}")),
        "1",
    )
    .unwrap();

    for sel in [&child_inst_id, &child_full_name] {
        let st_fail = sb.run_as("w1:p1", &["steer", sel, "--json", "unreachable"], None);
        assert!(
            !st_fail.status.success(),
            "steer with failing inspect should return host error for {sel}"
        );
        let stop_fail = sb.run_as("w1:p1", &["stop", sel, "--json"], None);
        assert!(
            !stop_fail.status.success(),
            "stop with failing inspect should return host error for {sel}"
        );
    }
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_instance(&child_inst_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_none(),
            "failed inspect MUST NOT end child instance"
        );
        let mt2 = store.get_managed_turn_by_ask_id(&ask2_id).unwrap().unwrap();
        assert_eq!(
            mt2.state,
            ManagedTurnState::Active,
            "failed inspect MUST NOT archive open turn as exited"
        );
        assert!(
            store
                .get_spawn_reservation(&res1_id)
                .unwrap()
                .unwrap()
                .record
                .released_at
                .is_none(),
            "failed inspect MUST NOT release concurrency reservation"
        );
    }
    // Quota still 1/1 -> spawn still rejected with `busy` (exit 4)!
    let sp_cap2 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "extra2",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert_eq!(sp_cap2.status.code(), Some(4));
    assert_eq!(parse_json(&sp_cap2)["error"]["code"], "busy");

    // 3. Roster + inspect recover -> parent continues Turn 2 and child replies cleanly!
    fs::remove_file(sb.mock_state.join(format!("fail_agent_get_{child_pane}"))).unwrap();
    fs::remove_file(sb.mock_state.join("omit_from_list")).unwrap();
    let st_rec = sb.run_as(
        "w1:p1",
        &["steer", &child_full_name, "--json", "continue"],
        None,
    );
    assert_eq!(st_rec.status.code(), Some(0));
    assert_eq!(parse_json(&st_rec)["data"]["ask_id"], ask2_id);
    let rep2 = sb.run_as(
        &child_pane,
        &["reply", &ask2_id, "--json"],
        Some("done turn 2"),
    );
    assert_eq!(rep2.status.code(), Some(0));

    // 4. Open Turn 3 (after child finished Turn 2 and became idle), then replace incarnation on
    //    SAME pane (`sess-replaced-pane`) while omitting old name from roster: `steer` sees
    //    replacement via `inspect`, ends ONLY old instance, archives Turn 3 as `closed(exited)`,
    //    releases reservation ONCE, and sends ZERO deliveries to the replacement instance!
    {
        let p = sb.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"].as_str() == Some(child_pane.as_str()) {
                a["agent_status"] = json!("idle");
            }
        }
        fs::write(&p, doc.to_string()).unwrap();
    }
    let ask3 = sb.run_as(
        "w1:p1",
        &["ask", &child_full_name, "--json"],
        Some("turn 3 work"),
    );
    assert_eq!(ask3.status.code(), Some(0));
    let ask3_id = parse_json(&ask3)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    {
        let p = sb.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"].as_str() == Some(child_pane.as_str()) {
                a["name"] = json!("new-unrelated");
                a["agent_session"]["value"] = json!("sess-replaced-pane");
                a["tokens"] = json!({"name": "new-unrelated"});
            }
        }
        fs::write(&p, doc.to_string()).unwrap();
    }
    let deliv_before_rep = read_deliveries(&sb.mock_state.join("deliveries")).len();
    let st_rep = sb.run_as(
        "w1:p1",
        &["steer", &child_full_name, "--json", "do not send"],
        None,
    );
    assert_eq!(st_rep.status.code(), Some(6));
    assert_eq!(parse_json(&st_rep)["error"]["code"], "target_gone");
    assert_eq!(
        read_deliveries(&sb.mock_state.join("deliveries")).len(),
        deliv_before_rep,
        "replaced pane MUST receive zero steer deliveries"
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_instance(&child_inst_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some()
        );
        let mt3 = store.get_managed_turn_by_ask_id(&ask3_id).unwrap().unwrap();
        assert_eq!(mt3.state, ManagedTurnState::Closed);
        assert_eq!(mt3.terminal_outcome, Some(ManagedTurnOutcome::Exited));
        assert!(
            store
                .get_spawn_reservation(&res1_id)
                .unwrap()
                .unwrap()
                .record
                .released_at
                .is_some()
        );
    }

    // 5. Quota freed (0/1) -> spawning a new child succeeds, and confirmed exit (`TargetNotFound`
    //    on `inspect`) releases its reservation cleanly!
    let sp2 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "w3child2",
            "--prompt",
            "turn 1 exit test",
            "--json",
        ],
        None,
    );
    assert_eq!(
        sp2.status.code(),
        Some(0),
        "quota should be freed after confirmed replacement: stdout={} stderr={}",
        String::from_utf8_lossy(&sp2.stdout),
        String::from_utf8_lossy(&sp2.stderr)
    );
    let sp2_j = parse_json(&sp2);
    let pane2 = sp2_j["data"]["pane_id"].as_str().unwrap().to_string();
    let res2_id = sp2_j["data"]["reservation_id"]
        .as_str()
        .unwrap()
        .to_string();
    let full2 = sp2_j["data"]["full_name"].as_str().unwrap().to_string();

    {
        let p = sb.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        doc["result"]["agents"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a["pane_id"].as_str() != Some(pane2.as_str()));
        fs::write(&p, doc.to_string()).unwrap();
    }
    let stop_exit = sb.run_as("w1:p1", &["stop", &full2, "--json"], None);
    assert_eq!(stop_exit.status.code(), Some(0));
    assert_eq!(parse_json(&stop_exit)["data"]["stop_status"], "exited");
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_spawn_reservation(&res2_id)
                .unwrap()
                .unwrap()
                .record
                .released_at
                .is_some()
        );
    }
}

#[test]
fn spec_w3_hc_transient_stop_query_failure_preserves_instance_and_quota() {
    let sb = SteerStopSandbox::new();
    sb.install_mock_hc();
    fs::write(
        sb.config_dir.join("config.toml"),
        "[concurrency]\nmax_per_parent = 1\nmax_global = 1\n",
    )
    .unwrap();

    let sp = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--name",
            "hcqfail",
            "--prompt",
            "long shell cmd",
            "--json",
        ],
        None,
    );
    assert_eq!(sp.status.code(), Some(0));
    let sp_j = parse_json(&sp);
    let child_addr = sp_j["data"]["pane_id"].as_str().unwrap().to_string();
    let child_inst_id = sp_j["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_full_name = sp_j["data"]["full_name"].as_str().unwrap().to_string();
    let ask1_id = sp_j["data"]["initial_ask_id"].as_str().unwrap().to_string();
    let res1_id = sp_j["data"]["reservation_id"].as_str().unwrap().to_string();

    // Put child into `hc` transient_live (`foreground = bash`).
    sb.set_hc_terminal_transient_live(&child_addr);

    // 1. Fail `hc connect` on the 3rd+ call (after `resolve_live_child_for_parent` succeeds its
    //    initial `roster_snapshot` + `verify_absent_child_via_inspect` corroborating `roster_snapshot`,
    //    so Stage 1b `check_hc_transient_live` encounters `roster_snapshot` failure!).
    fs::write(sb.mock_state.join("hc_connect_count"), "0").unwrap();
    fs::write(sb.mock_state.join("fail_hc_connect_after"), "2").unwrap();

    let stop_stage1b = sb.run_hc_as("t1", &["stop", &child_full_name, "--json"], None);
    assert!(
        !stop_stage1b.status.success(),
        "Stage 1b hc connect failure must fail conservatively, not claim exited: {}",
        String::from_utf8_lossy(&stop_stage1b.stdout)
    );
    assert_eq!(parse_json(&stop_stage1b)["error"]["code"], "read_failed");

    // Instance, Turn 1, and reservation MUST ALL be preserved (NEVER collapsed into `Exited`)!
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_instance(&child_inst_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_none(),
            "hc transient check failure MUST NOT end instance"
        );
        let mt = store.get_managed_turn_by_ask_id(&ask1_id).unwrap().unwrap();
        assert_eq!(mt.state, ManagedTurnState::Active);
        assert!(
            store
                .get_spawn_reservation(&res1_id)
                .unwrap()
                .unwrap()
                .record
                .released_at
                .is_none(),
            "hc transient check failure MUST NOT release reservation"
        );
    }

    // 2. Stage 2 polling `roster_snapshot` failure: let Stage 1b pass (allow 3 connects), then
    //    return `still_working` from `hc interrupt` and fail `hc connect` during Stage 2 polling!
    fs::write(sb.mock_state.join("hc_interrupt_outcome"), "still_working").unwrap();
    fs::write(sb.mock_state.join("hc_connect_count"), "0").unwrap();
    fs::write(sb.mock_state.join("fail_hc_connect_after"), "3").unwrap();

    let stop_stage2 = sb.run_hc_as(
        "t1",
        &["stop", &child_full_name, "--timeout", "1", "--json"],
        None,
    );
    assert_eq!(
        stop_stage2.status.code(),
        Some(7),
        "Stage 2 hc transient query failure must return unknown (exit 7), NEVER exited: stdout={} stderr={}",
        String::from_utf8_lossy(&stop_stage2.stdout),
        String::from_utf8_lossy(&stop_stage2.stderr)
    );
    let s2_j = parse_json(&stop_stage2);
    assert_eq!(s2_j["data"]["stop_status"], "unknown");
    assert_eq!(s2_j["data"]["turn_state"], "stopping");
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_instance(&child_inst_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_none()
        );
        assert!(
            store
                .get_spawn_reservation(&res1_id)
                .unwrap()
                .unwrap()
                .record
                .released_at
                .is_none()
        );
    }

    // 3. Explicit `--abandon` while `hc connect` fails in Path A: closes turn as `abandoned`
    //    with warning, STILL preserving instance & reservation!
    fs::write(sb.mock_state.join("hc_connect_count"), "0").unwrap();
    fs::write(sb.mock_state.join("fail_hc_connect_after"), "2").unwrap();
    let ab = sb.run_hc_as(
        "t1",
        &[
            "stop",
            &child_full_name,
            "--turn",
            "1",
            "--abandon",
            "--json",
        ],
        None,
    );
    assert_eq!(
        ab.status.code(),
        Some(0),
        "abandon with hc connect failure should close turn abandoned: stdout={} stderr={}",
        String::from_utf8_lossy(&ab.stdout),
        String::from_utf8_lossy(&ab.stderr)
    );
    let ab_j = parse_json(&ab);
    assert_eq!(ab_j["data"]["stop_status"], "abandoned");
    assert!(!ab_j["warnings"].as_array().unwrap().is_empty());
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_instance(&child_inst_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_none()
        );
        assert!(
            store
                .get_spawn_reservation(&res1_id)
                .unwrap()
                .unwrap()
                .record
                .released_at
                .is_none()
        );
    }
}

#[test]
fn spec_w3_blocking_inspect_does_not_hold_store_lock_and_reply_race_has_single_outcome() {
    let sb = Arc::new(SteerStopSandbox::new());
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "racew3",
            "--prompt",
            "work and reply",
            "--json",
        ],
        None,
    );
    assert_eq!(sp.status.code(), Some(0));
    let sp_j = parse_json(&sp);
    let child_pane = sp_j["data"]["pane_id"].as_str().unwrap().to_string();
    let child_inst_id = sp_j["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_full_name = sp_j["data"]["full_name"].as_str().unwrap().to_string();
    let ask1_id = sp_j["data"]["initial_ask_id"].as_str().unwrap().to_string();
    let res1_id = sp_j["data"]["reservation_id"].as_str().unwrap().to_string();

    // Seed an independent peer ask so we can verify BOTH SQLite reads (`me`, `result <peer_ask>`)
    // AND SQLite writes complete immediately while Thread 1 is blocked inside `adapter.inspect()`
    // on `child_pane`!
    let peer_ask = sb.run_as("w1:p1", &["ask", "peer", "--json"], Some("peer ping"));
    assert_eq!(peer_ask.status.code(), Some(0));
    let peer_ask_id = parse_json(&peer_ask)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Omit child from roster and gate `herdr agent get <child_pane>` so Thread 1 parks inside
    // `verify_absent_child_via_inspect` -> `adapter.inspect()`.
    fs::write(sb.mock_state.join("omit_from_list"), &child_pane).unwrap();
    fs::write(sb.mock_state.join("gate_agent_get"), &child_pane).unwrap();

    let sb_t1 = Arc::clone(&sb);
    let target_t1 = child_full_name.clone();
    let steer_handle =
        thread::spawn(move || sb_t1.run_as("w1:p1", &["steer", &target_t1, "--json", "hi"], None));

    assert!(
        wait_for_file(
            &sb.mock_state.join("entered_agent_get"),
            Duration::from_secs(5)
        ),
        "steer must enter adapter.inspect() for absent child"
    );

    // While Thread 1 is blocked inside `adapter.inspect()`, prove `store()` is NOT held:
    // independent daemon SQLite queries (`me`, `result <peer_ask>`, `daemon status`) MUST finish
    // immediately without waiting on `adapter.inspect()`!
    let t0 = Instant::now();
    let me_out = sb.run_as("w1:p1", &["me", "--json"], None);
    assert!(
        me_out.status.success(),
        "me must not block while inspect is running: {}",
        String::from_utf8_lossy(&me_out.stderr)
    );
    let res_out = sb.run_as("w1:p1", &["result", &peer_ask_id, "--json"], None);
    assert!(
        res_out.status.success(),
        "result on peer ask must not block while inspect is running: {}",
        String::from_utf8_lossy(&res_out.stderr)
    );
    let status_out = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
    assert!(
        status_out.status.success(),
        "daemon status must not block while inspect is running: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "SQLite operations were blocked during adapter.inspect(): {:?}",
        t0.elapsed()
    );

    // Concurrently commit `reply` directly in SQLite (simulating a reply that already passed
    // session reconcile and holds child lock while `steer` is inside `adapter.inspect()`), then
    // remove the child from `agents.json` so `inspect` observes `TargetNotFound`!
    {
        let mut store = Store::open(&sb.state_dir, 0).unwrap();
        let child_inst = store.get_instance(&child_inst_id).unwrap().unwrap();
        let ask_created_at = store.get_ask_record(&ask1_id).unwrap().unwrap().created_at;
        let commit = store.commit_reply(&patmat_store::CommitReplyParams {
            operation_id: "op_99999999999999999999999999999901",
            ask_id: &ask1_id,
            canonical_args: b"concurrent-reply",
            caller_inst: &child_inst,
            caller_by_address: &format!("{child_full_name}@{child_pane}"),
            explicit_target: None,
            live_roster: &[],
            kind: patmat_core::evidence::ReplyKind::Answer,
            body: "final answer before exit",
            now_ms: ask_created_at + 10,
        });
        assert!(commit.is_ok(), "concurrent commit_reply failed: {commit:?}");
    }
    {
        let p = sb.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        doc["result"]["agents"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a["pane_id"].as_str() != Some(child_pane.as_str()));
        fs::write(&p, doc.to_string()).unwrap();
    }

    // Release `adapter.inspect()` gate and join Thread 1.
    fs::write(sb.mock_state.join("release_agent_get"), "1").unwrap();
    let steer_out = steer_handle.join().unwrap();
    assert_eq!(steer_out.status.code(), Some(6));
    assert_eq!(parse_json(&steer_out)["error"]["code"], "target_gone");

    // Verify SINGLE legal terminal outcome (`answered` preserved, NEVER overwritten with `exited`),
    // while child instance ended & reservation released!
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let mt = store.get_managed_turn_by_ask_id(&ask1_id).unwrap().unwrap();
        assert_eq!(mt.state, ManagedTurnState::Closed);
        assert_eq!(
            mt.terminal_outcome,
            Some(ManagedTurnOutcome::Answered),
            "absent-check archive MUST NOT overwrite committed `answered` outcome"
        );
        let ask = store.get_ask_record(&ask1_id).unwrap().unwrap();
        assert_eq!(
            ask.reply.as_ref().map(|r| r.body.as_str()),
            Some("final answer before exit")
        );
        assert!(
            store
                .get_instance(&child_inst_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some()
        );
        assert!(
            store
                .get_spawn_reservation(&res1_id)
                .unwrap()
                .unwrap()
                .record
                .released_at
                .is_some()
        );
    }
}

#[test]
fn x4_steer_zero_persistence_of_unredacted_host_error_canary_and_wait60_hint() {
    let herdr_canary = "STEER_HOST_CANARY_HERDR_9911_SECRET";
    let hc_canary = "STEER_HOST_CANARY_HC_8822_SECRET";

    // Part A: Herdr steer error paths with canary in structured error message & raw stderr.
    {
        let sb = SteerStopSandbox::new();
        fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();
        fs::write(sb.mock_state.join("prompt_error_canary"), herdr_canary).unwrap();

        let sp = sb.run_as(
            "w1:p1",
            &[
                "spawn", "claude", "--name", "x4herdr", "--prompt", "init", "--json",
            ],
            None,
        );
        assert_eq!(sp.status.code(), Some(0));

        // 1. `steer_unsupported` -> SteerStatus::Unsupported
        fs::write(sb.mock_state.join("prompt_unsupported"), "1").unwrap();
        let r1 = sb.run_as("w1:p1", &["steer", "x4herdr", "--json", "note 1"], None);
        assert_eq!(r1.status.code(), Some(12));
        let j1 = parse_json(&r1);
        assert_eq!(j1["data"]["steer_status"], "unsupported");
        assert!(!j1.to_string().contains(herdr_canary));
        fs::remove_file(sb.mock_state.join("prompt_unsupported")).unwrap();

        // 2. `agent_blocked` -> Err(Blocked) persisted via finish_steer_op_err
        fs::write(sb.mock_state.join("prompt_blocked"), "1").unwrap();
        let r2 = sb.run_as("w1:p1", &["steer", "x4herdr", "--json", "note 2"], None);
        assert_eq!(r2.status.code(), Some(6));
        let j2 = parse_json(&r2);
        assert_eq!(j2["error"]["code"], "blocked");
        assert!(!j2.to_string().contains(herdr_canary));
        fs::remove_file(sb.mock_state.join("prompt_blocked")).unwrap();

        // 3. `agent_prompt_stalled` -> SteerStatus::Unknown (also checks STD-2 `--wait 60` hint!)
        fs::write(sb.mock_state.join("prompt_stalled"), "1").unwrap();
        let r3 = sb.run_as("w1:p1", &["steer", "x4herdr", "--json", "note 3"], None);
        assert_eq!(r3.status.code(), Some(7));
        let j3 = parse_json(&r3);
        assert_eq!(j3["data"]["steer_status"], "unknown");
        assert!(!j3.to_string().contains(herdr_canary));
        assert!(
            j3["error"]["next_step"]
                .as_str()
                .unwrap_or("")
                .contains("--wait 60"),
            "STD-2: expected `--wait 60` in steer unknown next_step: {j3}"
        );
        fs::remove_file(sb.mock_state.join("prompt_stalled")).unwrap();

        // 4. Raw non-JSON stderr with canary -> SteerStatus::Unknown
        fs::write(sb.mock_state.join("prompt_raw_stderr"), "1").unwrap();
        let r4 = sb.run_as("w1:p1", &["steer", "x4herdr", "--json", "note 4"], None);
        assert_eq!(r4.status.code(), Some(7));
        assert!(!parse_json(&r4).to_string().contains(herdr_canary));
        fs::remove_file(sb.mock_state.join("prompt_raw_stderr")).unwrap();

        sb.stop_daemon();
        assert_canary_absent_in_dir(&sb.state_dir, herdr_canary);
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let mut stmt = store
            .connection()
            .prepare("SELECT state, outcome_json FROM operations WHERE method = 'steer'")
            .unwrap();
        let outcomes: Vec<(String, String)> = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .unwrap()
            .filter_map(|r| r.ok())
            .filter_map(|(st, o)| o.map(|s| (st, s)))
            .collect();
        assert!(outcomes.len() >= 4, "expected persisted steer outcomes");
        for (op_state, outcome) in &outcomes {
            assert!(
                !outcome.contains(herdr_canary),
                "canary leaked into operations.outcome_json: {outcome}"
            );
            if op_state == "failed" {
                let err: patmat_core::error::PatmatError = serde_json::from_str(outcome)
                    .expect("persisted failed steer error must deserialize for replay");
                assert!(!err.message.contains(herdr_canary));
            } else {
                let res: patmat_proto::SteerResult = serde_json::from_str(outcome)
                    .expect("persisted steer result must deserialize for replay");
                assert!(!res.message.contains(herdr_canary));
            }
        }
    }

    // Part B: Herdr app (`hc`) steer error paths with canary in structured error message & raw stderr.
    {
        let sb = SteerStopSandbox::new();
        sb.install_mock_hc();
        fs::write(sb.mock_state.join("hc_send_canary"), hc_canary).unwrap();

        let sp = sb.run_hc_as(
            "t1",
            &[
                "spawn", "claude", "--name", "x4hc", "--prompt", "init hc", "--json",
            ],
            None,
        );
        assert_eq!(sp.status.code(), Some(0));

        // 1. `unsupported` with canary
        fs::write(sb.mock_state.join("hc_send_unsupported"), "1").unwrap();
        let h1 = sb.run_hc_as("t1", &["steer", "x4hc", "--json", "hc 1"], None);
        assert_eq!(h1.status.code(), Some(12));
        let hj1 = parse_json(&h1);
        assert_eq!(hj1["data"]["steer_status"], "unsupported");
        assert!(!hj1.to_string().contains(hc_canary));
        fs::remove_file(sb.mock_state.join("hc_send_unsupported")).unwrap();

        // 2. `blocked` with canary
        fs::write(sb.mock_state.join("hc_send_blocked"), "1").unwrap();
        let h2 = sb.run_hc_as("t1", &["steer", "x4hc", "--json", "hc 2"], None);
        assert_eq!(h2.status.code(), Some(6));
        let hj2 = parse_json(&h2);
        assert_eq!(hj2["error"]["code"], "blocked");
        assert!(!hj2.to_string().contains(hc_canary));
        fs::remove_file(sb.mock_state.join("hc_send_blocked")).unwrap();

        // 3. Generic host error with canary
        fs::write(sb.mock_state.join("hc_send_generic_err"), "1").unwrap();
        let h3 = sb.run_hc_as("t1", &["steer", "x4hc", "--json", "hc 3"], None);
        assert!(!h3.status.success());
        assert!(!parse_json(&h3).to_string().contains(hc_canary));
        fs::remove_file(sb.mock_state.join("hc_send_generic_err")).unwrap();

        // 4. Non-JSON raw stderr with canary
        fs::write(sb.mock_state.join("hc_send_raw_stderr"), "1").unwrap();
        let h4 = sb.run_hc_as("t1", &["steer", "x4hc", "--json", "hc 4"], None);
        assert_eq!(h4.status.code(), Some(7));
        let hj4 = parse_json(&h4);
        assert_eq!(hj4["data"]["steer_status"], "unknown");
        assert!(!hj4.to_string().contains(hc_canary));
        assert!(
            hj4["error"]["next_step"]
                .as_str()
                .unwrap_or("")
                .contains("--wait 60"),
            "STD-2: expected `--wait 60` in hc steer unknown next_step: {hj4}"
        );
        fs::remove_file(sb.mock_state.join("hc_send_raw_stderr")).unwrap();

        sb.stop_daemon();
        assert_canary_absent_in_dir(&sb.state_dir, hc_canary);
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let mut stmt = store
            .connection()
            .prepare("SELECT outcome_json FROM operations WHERE method = 'steer'")
            .unwrap();
        let outcomes: Vec<String> = stmt
            .query_map([], |r| r.get::<_, Option<String>>(0))
            .unwrap()
            .filter_map(|r| r.ok().flatten())
            .collect();
        assert!(outcomes.len() >= 4, "expected persisted hc steer outcomes");
        for outcome in &outcomes {
            assert!(
                !outcome.contains(hc_canary),
                "hc canary leaked into operations.outcome_json: {outcome}"
            );
        }
    }
}

#[test]
fn fix07_stop_on_idle_management_turn_preserves_state_and_valid_idle_parent_turn_sends_zero_ctrl_c()
{
    let sb = SteerStopSandbox::new();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    // 1. Parent (`w1:p1`) spawns child (`--no-prompt`), then management CLI starts Turn 1.
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "mgmt-guard",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc = parse_json(&sp);
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();

    let mut mgmt_cmd = sb.cmd(&["manage", "send", "mgmt-guard", "--json"]);
    mgmt_cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut mgmt_child = mgmt_cmd.spawn().unwrap();
    mgmt_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"management owned task on sub-agent")
        .unwrap();
    let mgmt_out = mgmt_child.wait_with_output().unwrap();
    assert!(
        mgmt_out.status.success(),
        "manage send failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mgmt_out.stdout),
        String::from_utf8_lossy(&mgmt_out.stderr)
    );
    let mgmt_ask_id = parse_json(&mgmt_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Child becomes `idle` on host while management Turn 1 is still `active` in SQLite!
    sb.set_herdr_agent_status(&child_pane, "idle");
    let before_mt = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        store
            .get_managed_turn_by_ask_id(&mgmt_ask_id)
            .unwrap()
            .expect("management managed_turn row must exist")
    };
    assert_eq!(before_mt.turn, 1);
    assert_eq!(before_mt.state, ManagedTurnState::Active);

    // Ensure wall clock strictly advances before unauthorized parent `stop` calls.
    thread::sleep(Duration::from_millis(25));

    // Parent attempts `stop` (both without `--turn` and with `--turn 1`):
    // MUST return `not_authorized`, send ZERO interrupts, and leave BOTH
    // `managed_turns.state` AND `managed_turns.updated_at` completely unchanged!
    for args in [
        vec!["stop", "mgmt-guard", "--json"],
        vec!["stop", "mgmt-guard", "--turn", "1", "--json"],
    ] {
        let stop_out = sb.run_as("w1:p1", &args, None);
        assert_eq!(
            stop_out.status.code(),
            Some(9),
            "parent stop on idle management turn must exit 9 (not_authorized): stdout={} stderr={}",
            String::from_utf8_lossy(&stop_out.stdout),
            String::from_utf8_lossy(&stop_out.stderr)
        );
        let stop_doc = parse_json(&stop_out);
        assert_eq!(stop_doc["error"]["code"], "not_authorized");

        let after_mt = {
            let store = Store::open_readonly(&sb.state_dir).unwrap();
            store
                .get_managed_turn_by_ask_id(&mgmt_ask_id)
                .unwrap()
                .unwrap()
        };
        assert_eq!(
            after_mt.state,
            ManagedTurnState::Active,
            "unauthorized parent stop MUST NOT mutate management turn state to awaiting_reply"
        );
        assert_eq!(
            after_mt.updated_at, before_mt.updated_at,
            "unauthorized parent stop MUST NOT mutate management turn updated_at"
        );
    }
    assert!(
        !sb.mock_state.join("interrupts.log").exists(),
        "unauthorized parent stop on idle management turn must send 0 interrupts"
    );

    // 2. Child replies to close Turn 1, then parent starts valid Turn 2 (`active`).
    //    Child goes `idle` without replying -> valid parent `stop` atomically transitions
    //    `active -> awaiting_reply` with ZERO `ctrl+c`!
    let rep1 = sb.run_as(
        &child_pane,
        &["reply", &mgmt_ask_id, "--json"],
        Some("management turn complete"),
    );
    assert!(
        rep1.status.success(),
        "child reply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep1.stdout),
        String::from_utf8_lossy(&rep1.stderr)
    );

    let ask2 = sb.run_as(
        "w1:p1",
        &["ask", "mgmt-guard", "-s", "parent turn 2", "--json"],
        Some("parent-owned turn 2"),
    );
    assert!(
        ask2.status.success(),
        "parent ask turn 2 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ask2.stdout),
        String::from_utf8_lossy(&ask2.stderr)
    );
    let ask2_id = parse_json(&ask2)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    sb.set_herdr_agent_status(&child_pane, "idle");
    let t2_before = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        store.get_managed_turn_by_ask_id(&ask2_id).unwrap().unwrap()
    };
    assert_eq!(t2_before.turn, 2);
    assert_eq!(t2_before.state, ManagedTurnState::Active);

    thread::sleep(Duration::from_millis(25));
    let stop2 = sb.run_as("w1:p1", &["stop", "mgmt-guard", "--json"], None);
    assert_eq!(
        stop2.status.code(),
        Some(11),
        "stop on idle parent turn must return OperationConflict (awaiting_reply): stdout={} stderr={}",
        String::from_utf8_lossy(&stop2.stdout),
        String::from_utf8_lossy(&stop2.stderr)
    );
    let stop2_doc = parse_json(&stop2);
    assert_eq!(stop2_doc["error"]["code"], "operation_conflict");
    assert!(
        stop2_doc["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("awaiting_reply"),
        "expected awaiting_reply explanation: {stop2_doc}"
    );
    assert!(
        !sb.mock_state.join("interrupts.log").exists(),
        "valid parent stop on already-idle turn MUST emit 0 Ctrl+C interrupts"
    );

    let t2_after = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        store.get_managed_turn_by_ask_id(&ask2_id).unwrap().unwrap()
    };
    assert_eq!(t2_after.state, ManagedTurnState::AwaitingReply);
    assert!(t2_after.updated_at > t2_before.updated_at);
}
