//! End-to-end Rust daemon, CLI, and MCP integration tests for Phase 2 Issue #27
//! (启动即派活与多轮续聊, ADR 0006 single-layer sub-agent isolation, managed turns, and
//! concurrency/lock invariants).

#![cfg(feature = "test-support")]

#[path = "common/desktop.rs"]
mod desktop_common;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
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

struct TurnsSandbox {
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

impl TurnsSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm27-")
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
        // Pre-#31 managed-turns tests spawn >4 sub-agents from one parent without dismissing;
        // raise isolated sandbox limits here (default 4/10 is verified in
        // `concurrency_worktree_integration`).
        fs::write(
            config_dir.join("config.toml"),
            "[concurrency]\nmax_per_parent = 12\nmax_global = 20\n",
        )
        .unwrap();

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
        let sb = TurnsSandbox {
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
    printf 'hc 0.1.22-mock\n'
    ;;
  connect)
    cat >/dev/null
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    if [ -f "$state/hc_flip_on_second_get" ] && [ "$addr" != "t1" ] && [ "$addr" != "t2" ]; then
      cnt=$(cat "$state/hc_get_cnt_${addr}" 2>/dev/null || echo 0)
      cnt=$((cnt + 1))
      printf '%s\n' "$cnt" >"$state/hc_get_cnt_${addr}"
      if [ "$cnt" -ge 2 ]; then
        mode=$(cat "$state/hc_flip_on_second_get")
        case "$mode" in
          trust)
            printf '  Folder access\n  /workspace/untrusted-git\n\n  Trust this folder?\n\n› 1. Trust and continue\n  2. Back to Agent Command Center\n' >"$state/hc_screen_${addr}"
            ;;
          working)
            tmp=$(mktemp)
            jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .status.state = "working" else . end)' "$state/terminals.json" >"$tmp"
            mv "$tmp" "$state/terminals.json"
            ;;
          turn1)
            tmp=$(mktemp)
            jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .turn = 1 else . end)' "$state/terminals.json" >"$tmp"
            mv "$tmp" "$state/terminals.json"
            ;;
          draft)
            printf '────────────────────────────────────────\n› User started typing between brief-idle checks\n────────────────────────────────────────\n  ? for shortcuts\n' >"$state/hc_screen_${addr}"
            ;;
        esac
      fi
    fi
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
    jq -cn --arg p "$addr" --arg t "$text" '{pane:$p, text:$t}' >>"$state/hc_deliveries.jsonl"
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .turn = ((.turn // 0) + 1) | .status.state = "working" else . end)' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"started":true}\n'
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
    st_state=$(cat "$state/hc_spawn_status" 2>/dev/null || echo "idle")
    rep_val=$(cat "$state/hc_spawn_reported" 2>/dev/null || echo "true")
    turn_val=$(cat "$state/hc_spawn_turn" 2>/dev/null || echo "0")
    status_obj=$(jq -cn --arg k "$kind" --arg s "$st_state" '{app:$k, state:$s}')
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg par "$parent" --arg cwd "$cwd" --arg k "$kind" \
      --argjson st "$status_obj" --argjson lbl "$ljson" --argjson pid "$((3000 + seq))" \
      --argjson cm "$((1700000000000 + seq))" --argjson rep "$rep_val" --argjson turn "$turn_val" \
      '.result.terminals += [{address:$a, name:$n, state:"live", reported:$rep, turn:$turn, pid:$pid, created_ms:$cm, parent:$par, cwd:$cwd, program:{name:$k, pid:$pid}, foreground:{name:$k, pid:$pid, cwd:$cwd}, status:$st, labels:$lbl}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  wait)
    exit 0
    ;;
  read)
    addr=${2:-}
    if [ -n "$addr" ] && [ -f "$state/hc_screen_${addr}" ]; then
      cat "$state/hc_screen_${addr}"
    elif [ -f "$state/hc_screen" ]; then
      cat "$state/hc_screen"
    else
      printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
    fi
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

    fn run_manage(&self, args: &[&str], stdin_opt: Option<&str>) -> std::process::Output {
        let mut c = self.cmd(args);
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
        cat "$state/agents.json"
        ;;
      get)
        target=$1
        if [ -f "$state/hold_stage3_get" ] && [ "$target" != "w1:p1" ] && [ "$target" != "w1:p2" ]; then
          cnt=$(cat "$state/get_cnt_${target}" 2>/dev/null || echo 0)
          cnt=$((cnt + 1))
          printf '%s\n' "$cnt" >"$state/get_cnt_${target}"
          if [ "$cnt" -eq 3 ]; then
            printf '%s\n' "$target" >"$state/stage3_get_paused"
            while [ ! -f "$state/release_stage3_get" ]; do
              sleep 0.05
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
      prompt)
        target=$1; text=$2
        if [ -f "$state/prompt_blocked" ]; then
          printf '{"error":{"code":"agent_blocked","message":"agent is blocked at a confirmation prompt"}}\n' >&2
          exit 1
        fi
        jq -cn --arg p "$target" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
        if [ -f "$state/codex_materialize_on_prompt" ]; then
          uuid=$(cat "$state/codex_materialize_on_prompt")
          mat_status=$(cat "$state/codex_materialize_status" 2>/dev/null || echo "working")
          tmp=$(mktemp)
          jq --arg t "$target" --arg u "$uuid" --arg st "$mat_status" \
            '.result.agents |= map(if (.pane_id == $t or .name == $t) then .agent_session = {agent:"codex", kind:"id", source:"herdr:codex", value:$u} | .agent_status = $st | .state_change_seq = ((.state_change_seq // 1) + 1) else . end)' \
            "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
        fi
        if [ -f "$state/prompt_stalled" ]; then
          printf '{"error":{"code":"agent_prompt_stalled","message":"prompt submission stalled before confirmation"}}\n' >&2
          exit 1
        fi
        if [ -f "$state/prompt_marks_working" ]; then
          tmp=$(mktemp)
          jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .agent_status = "working" else . end)' "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
        fi
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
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
        if [ -f "$state/spawn_codex_pre_turn1" ]; then
          tid=$(cat "$state/spawn_codex_pre_turn1")
          if [ -z "$tid" ]; then tid="term_${pane}"; fi
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg tid "$tid" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, terminal_id:$tid, agent_session:null, state_change_seq:1, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        elif [ -f "$state/spawn_agent_session_id" ]; then
          sid=$(cat "$state/spawn_agent_session_id")
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg sid "$sid" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, state_change_seq:1, agent_session:{agent:$k, kind:"id", source:("herdr:"+$k), value:$sid}, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        else
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, state_change_seq:1, agent_session:{value:("sess-"+$p), source:"herdr:agent_session"}, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        fi
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        if [ -f "$state/start_not_ready" ]; then
          printf '{"error":{"code":"agent_not_ready","message":"trust prompt"}}\n' >&2
          exit 1
        fi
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
        if [ -f "$state/gate_close" ]; then
          printf '%s\n' "$pane" >"$state/entered_close"
          while [ ! -f "$state/release_close" ]; do
            sleep 0.02
          done
        fi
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
        if [ -f "$state/gate_tab_create" ]; then
          printf '%s\n' "$$" >>"$state/entered_tab_create"
          while [ ! -f "$state/release_tab_create" ]; do
            sleep 0.02
          done
        fi
        lockdir="$state/tab_seq.lock"
        while ! mkdir "$lockdir" 2>/dev/null; do sleep 0.01; done
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
        rmdir "$lockdir"
        tab="tab-${seq}"
        pane="w1:p$((90 + seq))"
        printf '%s\n' "$tab" >"$state/tab_for_${pane}"
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab" "$pane"
        ;;
      get)
        cnt=$(cat "$state/tab_pane_count" 2>/dev/null || echo 1)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":%s}}}\n' "$1" "$cnt"
        ;;
      close)
        tab=$1
        if [ -f "$state/gate_close" ]; then
          printf '%s\n' "$tab" >"$state/entered_close"
          while [ ! -f "$state/release_close" ]; do
            sleep 0.02
          done
        fi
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
}

impl Drop for TurnsSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn wait_for_file(path: &Path, timeout: Duration, label: &str) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {label} ({})",
            path.display()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_line_count(path: &Path, expected: usize, timeout: Duration, label: &str) {
    let deadline = Instant::now() + timeout;
    loop {
        let count = fs::read_to_string(path)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        if count >= expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected} lines in {} ({label}; got {count})",
            path.display()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn count_deliveries(mock_state: &Path) -> usize {
    fs::read_to_string(mock_state.join("deliveries"))
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

#[test]
fn ac1_centralized_single_layer_isolation_and_historical_reply() {
    let sb = TurnsSandbox::new();

    // Parent (`web@w1:p1`) spawns sub-agent `worker`.
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "worker",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let child_inst_id = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let session_id = sp_doc["data"]["session_id"].as_str().unwrap().to_string();

    // 1. Ordinary peer CANNOT `ask` or `tell` sub-agent `worker` (exit 9, 0 deliveries).
    let peer_ask = sb.run_as("w1:p2", &["ask", "worker", "--json"], Some("bypass"));
    assert_eq!(peer_ask.status.code(), Some(9));
    let doc: Value = serde_json::from_slice(&peer_ask.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "not_authorized");

    let peer_tell = sb.run_as("w1:p2", &["tell", "worker", "--json"], Some("hi"));
    assert_eq!(peer_tell.status.code(), Some(9));
    let doc: Value = serde_json::from_slice(&peer_tell.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "not_authorized");

    // 2. LegacyBasic desktop management client `ask_agent` CANNOT bypass parent to ask sub-agent
    //    (`not_authorized`, 0 deliveries; #43 AC1 preserves legacy restriction while Full
    //    management entries share the sub-agent's turn sequence).
    {
        let ds_ident = patmat::desktop::profile_for_client("deepseek-desktop")
            .unwrap()
            .expected_identity();
        let app_dir = sb
            ._root
            .path()
            .join("Applications/DeepSeek Harness.app/Contents/MacOS");
        fs::create_dir_all(&app_dir).unwrap();
        let app_contents = sb
            ._root
            .path()
            .join("Applications/DeepSeek Harness.app/Contents");
        let dr = format!(
            "identifier \"{}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"{}\"",
            ds_ident.bundle_id, ds_ident.team_id
        );
        fs::write(
            app_contents.join("patmat-mock-bundle.json"),
            serde_json::to_string(&json!({
                "bundle_id": ds_ident.bundle_id,
                "signing_id": ds_ident.bundle_id,
                "team_id": ds_ident.team_id,
                "signing_policy": ds_ident.signing_policy,
                "designated_requirement": dr,
                "signature_valid": true,
            }))
            .unwrap(),
        )
        .unwrap();
        let app_exe = app_dir.join("DeepSeek Harness");
        fs::write(&app_exe, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&app_exe, fs::Permissions::from_mode(0o755)).unwrap();
        let app_path =
            fs::canonicalize(sb._root.path().join("Applications/DeepSeek Harness.app")).unwrap();
        let valid_chain = desktop_common::mock_direct_launch_chain(
            &app_path,
            ds_ident.bundle_id,
            ds_ident.team_id,
            &sb.patmat_bin(),
        );
        let mut chains = HashMap::new();
        chains.insert("deepseek-desktop".to_string(), valid_chain);
        fs::write(
            sb.state_dir.join("test_origin_policy.json"),
            serde_json::to_string(&json!({
                "allow_mock_bundles": true,
                "chains": chains,
            }))
            .unwrap(),
        )
        .unwrap();

        let pair_out = sb.run_manage(
            &[
                "manage",
                "pair",
                "deepseek-desktop",
                "--app",
                app_path.to_str().unwrap(),
                "--scope",
                "legacy_basic",
                "--json",
            ],
            None,
        );
        assert!(
            pair_out.status.success(),
            "legacy pair failed: {}",
            String::from_utf8_lossy(&pair_out.stderr)
        );

        let mut mcp = sb
            .cmd(&["mcp", "--manage", "--client", "deepseek-desktop"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = mcp.stdin.take().unwrap();
        let mut reader = BufReader::new(mcp.stdout.take().unwrap());
        let init = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name":"test","version":"1"} }
        });
        writeln!(stdin, "{init}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();

        let call = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "ask_agent",
                "arguments": { "to": "worker", "body": "legacy mgmt bypass" }
            }
        });
        writeln!(stdin, "{call}").unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["result"]["isError"], true);
        assert_eq!(
            resp["result"]["structuredContent"]["error"]["code"], "not_authorized",
            "legacy_basic desktop pairing must still be rejected when targeting sub-agents: {resp:?}"
        );
        drop(stdin);
        let _ = mcp.wait();
    }

    // 3. Sub-agent CANNOT `spawn`, `ask`, or `tell` (exit 9, 0 tabs / 0 deliveries).
    let child_spawn = sb.run_as(
        &child_pane,
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "grand",
            "--json",
        ],
        None,
    );
    assert_eq!(child_spawn.status.code(), Some(9));
    let doc: Value = serde_json::from_slice(&child_spawn.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "not_authorized");

    let child_ask_peer = sb.run_as(&child_pane, &["ask", "peer", "--json"], Some("help"));
    assert_eq!(child_ask_peer.status.code(), Some(9));
    let doc: Value = serde_json::from_slice(&child_ask_peer.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "not_authorized");

    let child_ask_parent = sb.run_as(&child_pane, &["ask", "web", "--json"], Some("hey"));
    assert_eq!(child_ask_parent.status.code(), Some(9));
    let doc: Value = serde_json::from_slice(&child_ask_parent.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "not_authorized");

    let child_tell = sb.run_as(&child_pane, &["tell", "peer", "--json"], Some("fyi"));
    assert_eq!(child_tell.status.code(), Some(9));
    let doc: Value = serde_json::from_slice(&child_tell.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "not_authorized");

    assert_eq!(
        count_deliveries(&sb.mock_state),
        0,
        "all forbidden cross-isolation attempts must produce 0 deliveries"
    );

    // 4. Historical legitimate ask STILL accepts `reply` (AC1).
    let _who = sb.run_as("w1:p1", &["who", "--json"], None);
    let hist_ask_id = "peer-aaaa1111bbbb2222cccc3333dddd4444";
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let peer_inst = store
            .get_live_instance_on_pane(&session_id, "w1:p2")
            .unwrap()
            .unwrap();
        let now_ms = 1_800_000_000_000i64;
        let exp_ms = now_ms + 86_400_000 * 30;
        let peer_id = &peer_inst.instance_id;
        store
            .connection()
            .execute_batch(&format!(
                "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
                 VALUES ('op_12341234123412341234123412341234', '{peer_id}', 'ask', 'hist', 'completed', '{hist_ask_id}', NULL, {now_ms}, {now_ms});
                 INSERT INTO asks (
                    id, operation_id, from_type, from_id, from_connection_id, from_conversation_id,
                    from_address, from_session_id, from_pane_id, to_instance_id, to_session_id,
                    to_pane_id, to_address, subject, subject_source, body, created_at, expires_at,
                    execution, execution_evidence_json, acceptance
                 ) VALUES ('{hist_ask_id}', 'op_12341234123412341234123412341234', 'agent', '{peer_id}', NULL, NULL, 'peer@w1:p2', '{session_id}', 'w1:p2', '{child_inst_id}', '{session_id}', '{child_pane}', 'worker@{child_pane}', 'hist', 'explicit', 'legacy ask', {now_ms}, {exp_ms}, 'started', NULL, 'unverified');
                 INSERT INTO deliveries (message_id, operation_id, message_kind, target_instance_id, state, host_code, evidence_json, started_at, finished_at)
                 VALUES ('{hist_ask_id}', 'op_12341234123412341234123412341234', 'ask', '{child_inst_id}', 'delivered', NULL, NULL, {now_ms}, {now_ms});"
            ))
            .unwrap();
    }
    let hist_reply = sb.run_as(
        &child_pane,
        &["reply", hist_ask_id, "--json"],
        Some("historical reply ok"),
    );
    assert!(
        hist_reply.status.success(),
        "historical reply must succeed: {}",
        String::from_utf8_lossy(&hist_reply.stderr)
    );
    let rep_doc: Value = serde_json::from_slice(&hist_reply.stdout).unwrap();
    assert_eq!(rep_doc["data"]["answer"], "answered");
    assert_eq!(rep_doc["data"]["reply"]["body"], "historical reply ok");
}

#[test]
fn ac2_three_stage_spawn_initial_prompt_no_prompt_prefix_98k_and_failures() {
    let sb = TurnsSandbox::new();

    // Seed a preset with `first_prompt_prefix` in the isolated PATMAT_CONFIG_DIR.
    fs::write(
        sb.config_dir.join("config.toml"),
        r#"[concurrency]
max_per_parent = 12
max_global = 20

[presets.audit]
scope = "sub"
kind = "claude"
role = "auditor"

[presets.audit.after_start]
mode = "first_prompt_prefix"
text = "[AUDIT-PREFIX] Be concise."
"#,
    )
    .unwrap();

    // 1. `--no-prompt` suppresses piped stdin -> start-only (`stage = created`, 0 deliveries).
    let no_prompt = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "idleonly",
            "--no-prompt",
            "--json",
        ],
        Some("MUST NOT BE SENT"),
    );
    assert!(
        no_prompt.status.success(),
        "spawn --no-prompt failed: {}",
        String::from_utf8_lossy(&no_prompt.stderr)
    );
    let np_doc: Value = serde_json::from_slice(&no_prompt.stdout).unwrap();
    assert_eq!(np_doc["data"]["stage"], "created");
    assert!(np_doc["data"]["initial_ask_id"].is_null());
    assert_eq!(count_deliveries(&sb.mock_state), 0);

    // 2. Empty/whitespace piped stdin -> start-only (Phase 1 compatibility).
    let ws_only = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "wsonly",
            "--json",
        ],
        Some("   \n\t  "),
    );
    assert!(ws_only.status.success());
    let ws_doc: Value = serde_json::from_slice(&ws_only.stdout).unwrap();
    assert_eq!(ws_doc["data"]["stage"], "created");
    assert!(ws_doc["data"]["initial_ask_id"].is_null());
    assert_eq!(count_deliveries(&sb.mock_state), 0);

    // 3. Oversized prompt + `first_prompt_prefix` (> 98,304B) fails BEFORE creating any tab!
    let huge = "x".repeat(98_350);
    let tab_seq_before =
        fs::read_to_string(sb.mock_state.join("tab_seq")).unwrap_or_else(|_| "0".into());
    let too_big = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "--preset",
            "audit",
            "--cwd",
            "/tmp",
            "--full-name",
            "toobig",
            "--json",
        ],
        Some(&huge),
    );
    assert_eq!(too_big.status.code(), Some(2));
    let big_doc: Value = serde_json::from_slice(&too_big.stdout).unwrap();
    assert_eq!(big_doc["error"]["code"], "message_too_large");
    let tab_seq_after =
        fs::read_to_string(sb.mock_state.join("tab_seq")).unwrap_or_else(|_| "0".into());
    assert_eq!(
        tab_seq_before, tab_seq_after,
        "oversized prompt must fail BEFORE launching any host tab"
    );

    // 4. `spawn --preset audit --prompt` delivers Turn 1 with `first_prompt_prefix` & recovers via
    //    `result --operation <spawn_op_id>`.
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();
    let sp1 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "--preset",
            "audit",
            "--cwd",
            "/tmp",
            "--full-name",
            "auditor",
            "--prompt",
            "Check SQL indexes",
            "-s",
            "SQL audit",
            "--json",
        ],
        None,
    );
    let _ = fs::remove_file(sb.mock_state.join("prompt_marks_working"));
    assert!(
        sp1.status.success(),
        "spawn --prompt failed: {}",
        String::from_utf8_lossy(&sp1.stderr)
    );
    let sp1_doc: Value = serde_json::from_slice(&sp1.stdout).unwrap();
    assert_eq!(sp1_doc["data"]["stage"], "initial_prompt_delivered");
    assert_eq!(sp1_doc["data"]["initial_turn"], 1);
    assert_eq!(sp1_doc["data"]["initial_delivery"], "delivered");
    let spawn_op_id = sp1_doc["data"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ask1_id = sp1_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();
    let auditor_pane = sp1_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let deliveries = fs::read_to_string(sb.mock_state.join("deliveries")).unwrap();
    assert!(deliveries.contains("[AUDIT-PREFIX] Be concise."));
    assert!(deliveries.contains("Check SQL indexes"));

    // Recover Turn 1 using the `spawn` operation_id while child is actively working!
    let rec_op = sb.run_as(
        "w1:p1",
        &["result", "--operation", &spawn_op_id, "--json"],
        None,
    );
    assert!(
        rec_op.status.success(),
        "result --operation <spawn_op> failed: {}",
        String::from_utf8_lossy(&rec_op.stderr)
    );
    let rec_doc: Value = serde_json::from_slice(&rec_op.stdout).unwrap();
    assert_eq!(rec_doc["data"]["id"], ask1_id);
    assert_eq!(rec_doc["data"]["turn"], 1);
    assert_eq!(rec_doc["data"]["turn_state"], "active");

    // Once `auditor` goes back to `idle` without calling `patmat reply`, `result` transitions the
    // turn to `awaiting_reply` and reports `no_reply` (exit 14, `retry_safe = true`)!
    {
        let raw = fs::read_to_string(sb.mock_state.join("agents.json")).unwrap();
        let mut doc: Value = serde_json::from_str(&raw).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"].as_str() == Some(&auditor_pane) {
                a["agent_status"] = Value::String("idle".into());
            }
        }
        fs::write(sb.mock_state.join("agents.json"), doc.to_string()).unwrap();
    }
    let awaiting = sb.run_as(
        "w1:p1",
        &["result", "--operation", &spawn_op_id, "--json"],
        None,
    );
    assert_eq!(awaiting.status.code(), Some(14));
    let aw_doc: Value = serde_json::from_slice(&awaiting.stdout).unwrap();
    assert_eq!(aw_doc["data"]["turn_state"], "awaiting_reply");
    assert_eq!(aw_doc["data"]["result_status"], "no_reply");
    assert_eq!(aw_doc["error"]["code"], "no_reply");
    assert_eq!(aw_doc["error"]["retry_safe"], true);

    // 5. Stage-3 failure on blocked startup preserves child address, sets `retry_safe = true`,
    //    and allows explicit resend via `patmat ask <child>` as Turn 1!
    fs::write(sb.mock_state.join("start_not_ready"), "1").unwrap();
    let blocked_sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "blockedchild",
            "--prompt",
            "First task",
            "--json",
        ],
        None,
    );
    let _ = fs::remove_file(sb.mock_state.join("start_not_ready"));
    assert_eq!(blocked_sp.status.code(), Some(6));
    let blk_doc: Value = serde_json::from_slice(&blocked_sp.stdout).unwrap();
    assert_eq!(blk_doc["ok"], false);
    assert_eq!(blk_doc["data"]["full_name"], "blockedchild");
    assert_eq!(blk_doc["data"]["stage"], "initial_prompt_failed");
    assert!(blk_doc["data"]["child_instance_id"].as_str().is_some());
    assert_eq!(blk_doc["error"]["code"], "blocked");
    assert_eq!(blk_doc["error"]["retry_safe"], true);

    // Explicit resend via `patmat ask blockedchild` MUST succeed as Turn 1 (turn was not stuck!).
    let resend = sb.run_as(
        "w1:p1",
        &["ask", "blockedchild", "--json"],
        Some("First task resent"),
    );
    assert!(
        resend.status.success(),
        "explicit resend failed: {}",
        String::from_utf8_lossy(&resend.stderr)
    );
    let resend_doc: Value = serde_json::from_slice(&resend.stdout).unwrap();
    assert_eq!(resend_doc["data"]["turn"], 1);

    // 6. `delivery_unknown` (`agent_prompt_stalled`):
    //    - Without `--wait`: exit 7, `retry_safe = false`, child preserved, 1 delivery (no auto-retry),
    //      Turn 1 remains open so concurrent `ask` fails with `child_working` (exit 11).
    let deliv_before_stall = count_deliveries(&sb.mock_state);
    fs::write(sb.mock_state.join("prompt_stalled"), "1").unwrap();
    let stalled = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "stalled1",
            "--prompt",
            "Uncertain task",
            "--json",
        ],
        None,
    );
    assert_eq!(stalled.status.code(), Some(7));
    let st_doc: Value = serde_json::from_slice(&stalled.stdout).unwrap();
    assert_eq!(st_doc["data"]["stage"], "initial_prompt_unknown");
    assert_eq!(st_doc["data"]["initial_turn"], 1);
    assert_eq!(st_doc["error"]["code"], "delivery_unknown");
    assert_eq!(st_doc["error"]["retry_safe"], false);
    assert_eq!(
        count_deliveries(&sb.mock_state),
        deliv_before_stall + 1,
        "delivery_unknown must NEVER auto-retry"
    );

    let dup_ask = sb.run_as("w1:p1", &["ask", "stalled1", "--json"], Some("second"));
    assert_eq!(dup_ask.status.code(), Some(11));
    let dup_doc: Value = serde_json::from_slice(&dup_ask.stdout).unwrap();
    assert_eq!(dup_doc["error"]["code"], "child_working");

    //    - With `--wait 5 --body-only`: continues observing late explicit reply on `delivery_unknown`!
    let sb_arc = Arc::new(sb);
    let sb_wait = Arc::clone(&sb_arc);
    let wait_handle = thread::spawn(move || {
        sb_wait.run_as(
            "w1:p1",
            &[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                "stalled2",
                "--prompt",
                "Late reply task",
                "--wait",
                "5",
                "--body-only",
            ],
            None,
        )
    });

    // Wait until `stalled2` has an open managed turn in SQLite, then have `stalled2` reply late!
    let deadline = Instant::now() + Duration::from_secs(5);
    let (stalled2_pane, stalled2_ask_id) = loop {
        if let Ok(store) = Store::open(&sb_arc.state_dir, 0) {
            if let Ok(cands) = store.find_child_instances_for_parent_selector(
                &store
                    .get_live_instance_on_pane(
                        &store
                            .get_instance(st_doc["data"]["parent_instance_id"].as_str().unwrap())
                            .unwrap()
                            .unwrap()
                            .session_id,
                        "w1:p1",
                    )
                    .unwrap()
                    .unwrap()
                    .instance_id,
                "stalled2",
            ) {
                if let Some(c) = cands.first() {
                    if let Ok(Some(mt)) = store.get_open_managed_turn(&c.child_instance_id) {
                        break (c.pane_id.clone(), mt.ask_id);
                    }
                }
            }
        }
        assert!(Instant::now() < deadline, "stalled2 turn 1 never appeared");
        thread::sleep(Duration::from_millis(30));
    };
    let _ = fs::remove_file(sb_arc.mock_state.join("prompt_stalled"));
    let late_rep = sb_arc.run_as(
        &stalled2_pane,
        &["reply", &stalled2_ask_id, "--json"],
        Some("late reply captured"),
    );
    assert!(late_rep.status.success());

    let wait_out = wait_handle.join().unwrap();
    assert!(
        wait_out.status.success(),
        "spawn --wait --body-only must catch late reply on delivery_unknown: {}",
        String::from_utf8_lossy(&wait_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&wait_out.stdout),
        "late reply captured\n"
    );
    assert!(
        wait_out.stderr.is_empty(),
        "stderr must be empty on clean --body-only late reply: {}",
        String::from_utf8_lossy(&wait_out.stderr)
    );
}

#[test]
fn ac2_herdr_codex_q14_initial_prompt_upgrades_instance_and_unlocks_turn2() {
    let sb = TurnsSandbox::new();

    // 1. Clean pre-turn-1 `herdr` `codex` spawned start-only (`--no-prompt`) still fails ordinary
    //    `patmat ask` with `identity_unverified` (exit 9) — never weakening ordinary `ask`.
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_cold_0").unwrap();
    let cold_sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "coldcodex",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(cold_sp.status.success());
    let cold_ask = sb.run_as(
        "w1:p1",
        &["ask", "coldcodex", "--json"],
        Some("should fail"),
    );
    assert_eq!(cold_ask.status.code(), Some(9));
    let cold_ask_doc: Value = serde_json::from_slice(&cold_ask.stdout).unwrap();
    assert_eq!(cold_ask_doc["error"]["code"], "identity_unverified");

    // 2. Clean pre-turn-1 `herdr` `codex` spawned WITH `--prompt` materializes `herdr:codex`
    //    `agent_session`, upgrades `child_instance_id` IN PLACE, accepts reply, and unlocks Turn 2!
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_q14_1").unwrap();
    fs::write(
        sb.mock_state.join("codex_materialize_on_prompt"),
        "uuid-q14-0001",
    )
    .unwrap();
    let q14_sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "q14codex",
            "--prompt",
            "Initialize codex session",
            "--json",
        ],
        None,
    );
    let _ = fs::remove_file(sb.mock_state.join("spawn_codex_pre_turn1"));
    let _ = fs::remove_file(sb.mock_state.join("codex_materialize_on_prompt"));
    assert!(
        q14_sp.status.success(),
        "Q14 codex spawn --prompt failed: {}",
        String::from_utf8_lossy(&q14_sp.stderr)
    );
    let q14_doc: Value = serde_json::from_slice(&q14_sp.stdout).unwrap();
    assert_eq!(q14_doc["data"]["stage"], "initial_prompt_delivered");
    assert_eq!(q14_doc["data"]["initial_turn"], 1);
    let child_id = q14_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_pane = q14_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let ask1_id = q14_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Verify in-place upgrade in SQLite: same `child_instance_id`, now `host_session`!
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let inst = store.get_instance(&child_id).unwrap().unwrap();
        assert_eq!(inst.incarnation_kind, "host_session");
        assert_eq!(inst.incarnation_value, "v1:term_q14_1:uuid-q14-0001");
    }

    // Child replies to Turn 1 -> parent follows up with Turn 2 via `patmat ask q14codex`!
    let rep1 = sb.run_as(
        &child_pane,
        &["reply", &ask1_id, "--json"],
        Some("turn 1 done"),
    );
    assert!(
        rep1.status.success(),
        "codex reply failed: {}",
        String::from_utf8_lossy(&rep1.stderr)
    );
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
    let ask2 = sb.run_as(
        "w1:p1",
        &["ask", "q14codex", "--json"],
        Some("turn 2 follow-up"),
    );
    assert!(
        ask2.status.success(),
        "codex turn 2 ask failed: {}",
        String::from_utf8_lossy(&ask2.stderr)
    );
    let ask2_doc: Value = serde_json::from_slice(&ask2.stdout).unwrap();
    assert_eq!(ask2_doc["data"]["turn"], 2);
    assert_eq!(ask2_doc["data"]["to"]["instance_id"], child_id);
}

#[test]
fn ac3_multi_turn_result_child_disambiguation_auth_and_five_way_outcomes() {
    let sb = Arc::new(TurnsSandbox::new());

    // 1. Spawn `reviewer` (inst_1) with Turn 1 prompt via piped stdin.
    let sp1 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "reviewer",
            "--json",
        ],
        Some("Review module A"),
    );
    assert!(sp1.status.success());
    let sp1_doc: Value = serde_json::from_slice(&sp1.stdout).unwrap();
    let inst1_id = sp1_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let inst1_pane = sp1_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let ask1_id = sp1_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Concurrent `ask reviewer` while Turn 1 is open -> `child_working` (exit 11).
    let blocked = sb.run_as("w1:p1", &["ask", "reviewer", "--json"], Some("too early"));
    assert_eq!(blocked.status.code(), Some(11));
    let blk_doc: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(blk_doc["error"]["code"], "child_working");

    // Phase 1禁空回复 constraint: whitespace-only `reply` MUST still be rejected (exit 2).
    let empty_rep = sb.run_as(&inst1_pane, &["reply", &ask1_id, "--json"], Some("   \n "));
    assert_eq!(empty_rep.status.code(), Some(2));
    let empty_doc: Value = serde_json::from_slice(&empty_rep.stdout).unwrap();
    assert_eq!(empty_doc["error"]["code"], "invalid_body");

    // Turn 1 answered.
    let rep1 = sb.run_as(
        &inst1_pane,
        &["reply", &ask1_id, "--json"],
        Some("Looks good"),
    );
    assert!(rep1.status.success());
    let r1 = sb.run_as(
        "w1:p1",
        &["result", "--child", "reviewer", "--turn", "1", "--json"],
        None,
    );
    assert!(r1.status.success());
    let r1_doc: Value = serde_json::from_slice(&r1.stdout).unwrap();
    assert_eq!(r1_doc["data"]["turn"], 1);
    assert_eq!(r1_doc["data"]["turn_state"], "closed");
    assert_eq!(r1_doc["data"]["terminal_outcome"], "answered");
    assert_eq!(r1_doc["data"]["result_status"], "answered");

    // Turn 2 refused -> exit 0, `result_status = "refused"`, `terminal_outcome = "refused"`.
    let ask2 = sb.run_as("w1:p1", &["ask", "reviewer", "--json"], Some("Deploy prod"));
    assert!(ask2.status.success());
    let ask2_doc: Value = serde_json::from_slice(&ask2.stdout).unwrap();
    assert_eq!(ask2_doc["data"]["turn"], 2);
    let ask2_id = ask2_doc["data"]["id"].as_str().unwrap().to_string();
    let rep2 = sb.run_as(
        &inst1_pane,
        &["reply", &ask2_id, "--refuse", "--json"],
        Some("Read-only boundary"),
    );
    assert!(rep2.status.success());
    let r2 = sb.run_as(
        "w1:p1",
        &["result", "--child", "reviewer", "--turn", "2", "--json"],
        None,
    );
    assert!(r2.status.success());
    let r2_doc: Value = serde_json::from_slice(&r2.stdout).unwrap();
    assert_eq!(r2_doc["data"]["turn"], 2);
    assert_eq!(r2_doc["data"]["turn_state"], "closed");
    assert_eq!(r2_doc["data"]["terminal_outcome"], "refused");
    assert_eq!(r2_doc["data"]["result_status"], "refused");
    assert_eq!(r2_doc["data"]["reply"]["kind"], "refusal");

    // Turn 3 open -> parent blocks in `result --child reviewer --wait 10` -> `dismiss --force`
    // archives Turn 3 as `closed(exited)` and wakes waiter immediately with `no_reply` (exit 14)!
    let ask3 = sb.run_as("w1:p1", &["ask", "reviewer", "--json"], Some("Long job"));
    assert!(ask3.status.success());
    let ask3_doc: Value = serde_json::from_slice(&ask3.stdout).unwrap();
    assert_eq!(ask3_doc["data"]["turn"], 3);

    let sb_wait = Arc::clone(&sb);
    let t_start = Instant::now();
    let wait_handle = thread::spawn(move || {
        sb_wait.run_as(
            "w1:p1",
            &["result", "--child", "reviewer", "--wait", "10", "--json"],
            None,
        )
    });
    thread::sleep(Duration::from_millis(120));
    let dis = sb.run_as("w1:p1", &["dismiss", "reviewer", "--force", "--json"], None);
    assert!(dis.status.success());

    let wait_res = wait_handle.join().unwrap();
    assert!(
        t_start.elapsed() < Duration::from_secs(5),
        "dismiss must wake blocked waiter immediately (elapsed {:?})",
        t_start.elapsed()
    );
    assert_eq!(wait_res.status.code(), Some(14));
    let w_doc: Value = serde_json::from_slice(&wait_res.stdout).unwrap();
    assert_eq!(w_doc["data"]["turn"], 3);
    assert_eq!(w_doc["data"]["turn_state"], "closed");
    assert_eq!(w_doc["data"]["terminal_outcome"], "exited");
    assert_eq!(w_doc["data"]["result_status"], "no_reply");
    assert_eq!(w_doc["error"]["code"], "no_reply");
    assert_eq!(w_doc["error"]["retry_safe"], false);

    // 2. Spawn a SECOND `reviewer` (`inst_2`) under the same parent -> same-name disambiguation!
    let sp2 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "reviewer",
            "--prompt",
            "Second child turn 1",
            "--json",
        ],
        None,
    );
    assert!(sp2.status.success());
    let sp2_doc: Value = serde_json::from_slice(&sp2.stdout).unwrap();
    let inst2_id = sp2_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let inst2_pane = sp2_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let inst2_ask1 = sp2_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(inst1_id, inst2_id);

    // Ambiguous `--child reviewer` MUST fail with exit 5 listing both instance_ids.
    let amb = sb.run_as("w1:p1", &["result", "--child", "reviewer", "--json"], None);
    assert_eq!(amb.status.code(), Some(5));
    let amb_doc: Value = serde_json::from_slice(&amb.stdout).unwrap();
    assert_eq!(amb_doc["error"]["code"], "ambiguous_target");
    let amb_msg = amb_doc["error"]["message"].as_str().unwrap();
    assert!(amb_msg.contains(&inst1_id));
    assert!(amb_msg.contains(&inst2_id));

    // Disambiguate historical `inst_1` and live `inst_2` by `child_instance_id`.
    let hist_q = sb.run_as(
        "w1:p1",
        &["result", "--child", &inst1_id, "--turn", "2", "--json"],
        None,
    );
    assert!(hist_q.status.success());
    let hq_doc: Value = serde_json::from_slice(&hist_q.stdout).unwrap();
    assert_eq!(hq_doc["data"]["id"], ask2_id);

    // Peer (`w1:p2`) MUST be rejected with exit 9 (`not_authorized`) for BOTH name and instance_id!
    for sel in ["reviewer", inst2_id.as_str()] {
        let unauth = sb.run_as("w1:p2", &["result", "--child", sel, "--json"], None);
        assert_eq!(unauth.status.code(), Some(9));
        let u_doc: Value = serde_json::from_slice(&unauth.stdout).unwrap();
        assert_eq!(u_doc["error"]["code"], "not_authorized");
        assert!(!String::from_utf8_lossy(&unauth.stdout).contains("Second child"));
    }

    // 3. `read_failed` (exit 6, `result_status = "read_failed"`) while keeping durable turn intact.
    fs::write(
        sb.mock_state.join(format!("fail_agent_get_{inst2_pane}")),
        "1",
    )
    .unwrap();
    let rf = sb.run_as("w1:p1", &["result", "--child", &inst2_id, "--json"], None);
    let _ = fs::remove_file(sb.mock_state.join(format!("fail_agent_get_{inst2_pane}")));
    assert_eq!(rf.status.code(), Some(6));
    let rf_doc: Value = serde_json::from_slice(&rf.stdout).unwrap();
    assert_eq!(rf_doc["data"]["result_status"], "read_failed");
    assert_eq!(rf_doc["error"]["code"], "read_failed");
    assert_eq!(rf_doc["error"]["retry_safe"], true);

    // 4. `interrupted` (exit 14, `result_status = "interrupted"`) + late reply rejected (exit 11).
    {
        let mut store = Store::open(&sb.state_dir, 0).unwrap();
        assert!(
            store
                .begin_turn_stopping(&inst2_ask1, 1_800_000_100_000)
                .unwrap()
        );
        assert!(
            store
                .close_managed_turn(
                    &inst2_ask1,
                    ManagedTurnOutcome::Interrupted,
                    1_800_000_100_500
                )
                .unwrap()
        );
    }
    let intr = sb.run_as(
        "w1:p1",
        &["result", "--child", &inst2_id, "--turn", "1", "--json"],
        None,
    );
    assert_eq!(intr.status.code(), Some(14));
    let intr_doc: Value = serde_json::from_slice(&intr.stdout).unwrap();
    assert_eq!(intr_doc["data"]["turn_state"], "closed");
    assert_eq!(intr_doc["data"]["terminal_outcome"], "interrupted");
    assert_eq!(intr_doc["data"]["result_status"], "interrupted");
    assert_eq!(intr_doc["error"]["code"], "interrupted");

    let late_after_intr = sb.run_as(
        &inst2_pane,
        &["reply", &inst2_ask1, "--json"],
        Some("too late"),
    );
    assert_eq!(late_after_intr.status.code(), Some(11));
    let late_doc: Value = serde_json::from_slice(&late_after_intr.stdout).unwrap();
    assert_eq!(late_doc["error"]["code"], "operation_conflict");

    // 5. `empty_reply` separation (if a whitespace-only reply row exists in DB, `result` flags
    //    exit 14 `empty_reply` distinct from `no_reply` / `answered`).
    let ask_empty_target = sb.run_as("w1:p1", &["ask", "reviewer", "--json"], Some("check empty"));
    assert!(ask_empty_target.status.success());
    let ae_doc: Value = serde_json::from_slice(&ask_empty_target.stdout).unwrap();
    let ae_id = ae_doc["data"]["id"].as_str().unwrap().to_string();
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let now_ms = 1_800_000_200_000i64;
        store
            .connection()
            .execute_batch(&format!(
                "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
                 VALUES ('op_e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1', '{inst2_id}', 'reply', 'empty', 'completed', '{ae_id}', NULL, {now_ms}, {now_ms});
                 INSERT INTO replies (ask_id, operation_id, by_instance_id, by_address, kind, body, saved_at)
                 VALUES ('{ae_id}', 'op_e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1', '{inst2_id}', 'reviewer@{inst2_pane}', 'answer', '   ', {now_ms});
                 UPDATE managed_turns SET state='closed', terminal_outcome='answered', updated_at={now_ms}, closed_at={now_ms} WHERE ask_id='{ae_id}';"
            ))
            .unwrap();
    }
    let er = sb.run_as("w1:p1", &["result", &ae_id, "--json"], None);
    assert_eq!(er.status.code(), Some(14));
    let er_doc: Value = serde_json::from_slice(&er.stdout).unwrap();
    assert_eq!(er_doc["data"]["result_status"], "empty_reply");
    assert_eq!(er_doc["error"]["code"], "empty_reply");
}

#[test]
fn concurrency_locks_nonblocking_spawn_unified_reply_lock_and_mcp_main_loop() {
    let sb = Arc::new(TurnsSandbox::new());

    // 1. Spawn `fast` with Turn 1 so we can test child reply notification to parent WHILE parent
    //    is concurrently inside slow `adapter.spawn()`!
    let sp_fast = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "fast",
            "--prompt",
            "quick check",
            "--json",
        ],
        None,
    );
    assert!(sp_fast.status.success());
    let fast_doc: Value = serde_json::from_slice(&sp_fast.stdout).unwrap();
    let fast_pane = fast_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let fast_ask_id = fast_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Gate `tab create` so `adapter.spawn()` blocks mid-flight.
    fs::write(sb.mock_state.join("gate_tab_create"), "1").unwrap();

    let sb_s1 = Arc::clone(&sb);
    let h_s1 = thread::spawn(move || {
        sb_s1.run_as(
            "w1:p1",
            &[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                "slow1",
                "--json",
            ],
            None,
        )
    });
    wait_for_line_count(
        &sb.mock_state.join("entered_tab_create"),
        1,
        Duration::from_secs(5),
        "slow1 entering tab create",
    );

    // Concurrent second spawn from the SAME parent MUST ALSO reach `tab create` immediately
    // (proving parent `instance_lock` is NOT held across `adapter.spawn()`!).
    let sb_s2 = Arc::clone(&sb);
    let h_s2 = thread::spawn(move || {
        sb_s2.run_as(
            "w1:p1",
            &[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                "slow2",
                "--json",
            ],
            None,
        )
    });
    wait_for_line_count(
        &sb.mock_state.join("entered_tab_create"),
        2,
        Duration::from_secs(5),
        "slow2 entering tab create concurrently with slow1",
    );

    // Child `fast` replying to parent (which acquires parent's `instance_lock` to deliver
    // notification to `web@w1:p1`) MUST complete immediately while BOTH spawns are mid-flight!
    let rep_fast = sb.run_as(
        &fast_pane,
        &["reply", &fast_ask_id, "--json"],
        Some("fast answer while parent spawns"),
    );
    assert!(
        rep_fast.status.success(),
        "child reply to parent must not be blocked by parent spawn: {}",
        String::from_utf8_lossy(&rep_fast.stderr)
    );
    let rf_doc: Value = serde_json::from_slice(&rep_fast.stdout).unwrap();
    assert_eq!(rf_doc["data"]["notification"], "delivered");

    // 2. MCP main loop MUST NOT be blocked by `spawn` with `prompt`!
    let mut mcp_child = sb
        .cmd(&["mcp"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &sb.herdr_sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut mcp_in = mcp_child.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap());

    // Send `spawn` with `prompt` (blocks inside gated `tab create`), then `ping` & `me`!
    writeln!(
        mcp_in,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "spawn",
                "arguments": {
                    "kind": "claude",
                    "cwd": "/tmp",
                    "full_name": "mcpslow",
                    "prompt": "async mcp work"
                }
            }
        })
    )
    .unwrap();
    writeln!(
        mcp_in,
        "{}",
        json!({"jsonrpc": "2.0", "id": 11, "method": "ping"})
    )
    .unwrap();
    writeln!(
        mcp_in,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "me", "arguments": {}}
        })
    )
    .unwrap();
    mcp_in.flush().unwrap();

    // `ping` (id 11) and `me` (id 12) MUST arrive BEFORE we release `gate_tab_create`!
    let mut line1 = String::new();
    let mut line2 = String::new();
    mcp_out.read_line(&mut line1).unwrap();
    mcp_out.read_line(&mut line2).unwrap();
    let r1: Value = serde_json::from_str(&line1).unwrap();
    let r2: Value = serde_json::from_str(&line2).unwrap();
    let mut fast_ids = vec![r1["id"].as_i64().unwrap(), r2["id"].as_i64().unwrap()];
    fast_ids.sort();
    assert_eq!(
        fast_ids,
        vec![11, 12],
        "MCP ping and me must complete while spawn with prompt is in flight"
    );

    // Release `tab create` -> all 3 spawns finish cleanly!
    fs::write(sb.mock_state.join("release_tab_create"), "1").unwrap();
    let mut line3 = String::new();
    mcp_out.read_line(&mut line3).unwrap();
    let r3: Value = serde_json::from_str(&line3).unwrap();
    assert_eq!(r3["id"], 10);
    assert_eq!(r3["result"]["isError"], false);
    assert_eq!(r3["result"]["structuredContent"]["data"]["initial_turn"], 1);
    drop(mcp_in);
    let _ = mcp_child.wait();

    assert!(h_s1.join().unwrap().status.success());
    assert!(h_s2.join().unwrap().status.success());

    let _ = fs::remove_file(sb.mock_state.join("gate_tab_create"));
    let _ = fs::remove_file(sb.mock_state.join("release_tab_create"));
    let _ = fs::remove_file(sb.mock_state.join("entered_tab_create"));

    // 3. Unified `reply.rs` lock (`child_instance_id`, NOT legacy `"reply:..."`):
    //    Gate `dismiss` holding `child_instance_id` lock -> child's `reply` MUST block on the
    //    EXACT SAME `child_instance_id` lock and NOT commit while `dismiss` holds it!
    let sp_r = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "lockchild",
            "--prompt",
            "race test",
            "--json",
        ],
        None,
    );
    assert!(sp_r.status.success());
    let r_doc: Value = serde_json::from_slice(&sp_r.stdout).unwrap();
    let r_pane = r_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let r_ask_id = r_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(sb.mock_state.join("gate_close"), "1").unwrap();
    let sb_dis = Arc::clone(&sb);
    let h_dis = thread::spawn(move || {
        sb_dis.run_as(
            "w1:p1",
            &["dismiss", "lockchild", "--force", "--json"],
            None,
        )
    });
    wait_for_file(
        &sb.mock_state.join("entered_close"),
        Duration::from_secs(5),
        "dismiss lockchild holding child_instance_id lock",
    );

    let sb_rep = Arc::clone(&sb);
    let r_ask_clone = r_ask_id.clone();
    let h_rep = thread::spawn(move || {
        sb_rep.run_as(
            &r_pane,
            &["reply", &r_ask_clone, "--json"],
            Some("racing reply"),
        )
    });
    thread::sleep(Duration::from_millis(150));

    // While `dismiss` is parked holding `child_instance_id`, `reply` MUST NOT have committed!
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let rec = store.get_ask_record(&r_ask_id).unwrap().unwrap();
        assert!(
            rec.reply.is_none(),
            "reply commit MUST share child_instance_id lock with dismiss and not commit mid-dismiss"
        );
    }

    fs::write(sb.mock_state.join("release_close"), "1").unwrap();
    let dis_out = h_dis.join().unwrap();
    let rep_out = h_rep.join().unwrap();
    assert!(dis_out.status.success());
    assert_eq!(
        rep_out.status.code(),
        Some(9),
        "reply waiting behind dismiss must fail closed with stale_instance (exit 9), got {:?}",
        rep_out.status.code()
    );
    let rep_err: Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(rep_err["error"]["code"], "stale_instance");

    // Verify turn was archived as closed(exited) by dismiss.
    let store = Store::open(&sb.state_dir, 0).unwrap();
    let mt = store
        .get_managed_turn_by_ask_id(&r_ask_id)
        .unwrap()
        .unwrap();
    assert_eq!(mt.state, ManagedTurnState::Closed);
    assert_eq!(mt.terminal_outcome, Some(ManagedTurnOutcome::Exited));
}

#[test]
fn legacy_daemon_fail_closed_for_spawn_prompt_no_prompt_and_result_child() {
    let sb = TurnsSandbox::new();
    // Bind a mock legacy Phase 1 daemon (empty `capabilities`) directly on `sb.socket_path`.
    let listener = UnixListener::bind(&sb.socket_path).unwrap();
    fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(0o600)).unwrap();
    let saw_post_hello = Arc::new(AtomicBool::new(false));
    let seen_methods: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let flag_clone = Arc::clone(&saw_post_hello);
    let methods_clone = Arc::clone(&seen_methods);

    let server = thread::spawn(move || {
        for _ in 0..3 {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = BufWriter::new(stream);
            while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                let req = parse_request(&frame).unwrap();
                methods_clone.lock().unwrap().push(req.method.clone());
                let resp = if req.method == "hello" {
                    RpcResponse::ok(
                        req.id,
                        json!({
                            "proto": PROTO_VERSION,
                            "daemon_version": "0.1.0-phase1",
                            "schema_version": 1,
                            "daemon_id": "d_legacy",
                            "pid": 4242,
                            "max_frame_bytes": MAX_FRAME_BYTES,
                        }),
                    )
                } else {
                    flag_clone.store(true, Ordering::SeqCst);
                    RpcResponse::ok(req.id, json!({}))
                };
                write_frame(&mut writer, &serde_json::to_vec(&resp).unwrap()).unwrap();
            }
        }
    });

    // 1. `spawn --prompt` fails closed (exit 12) before sending `spawn`.
    let out1 = sb.run_as(
        "w1:p1",
        &[
            "spawn", "claude", "--cwd", "/tmp", "--prompt", "hi", "--json",
        ],
        None,
    );
    assert_eq!(out1.status.code(), Some(12));
    let d1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(d1["error"]["code"], "daemon_capability_unsupported");

    // 2. `spawn --no-prompt` fails closed (exit 12) before sending `spawn`.
    let out2 = sb.run_as(
        "w1:p1",
        &["spawn", "claude", "--cwd", "/tmp", "--no-prompt", "--json"],
        None,
    );
    assert_eq!(out2.status.code(), Some(12));
    let d2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(d2["error"]["code"], "daemon_capability_unsupported");

    // 3. `result --child reviewer` fails closed (exit 12) before sending `get_result`.
    let out3 = sb.run_as("w1:p1", &["result", "--child", "reviewer", "--json"], None);
    assert_eq!(out3.status.code(), Some(12));
    let d3: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(d3["error"]["code"], "daemon_capability_unsupported");

    server.join().unwrap();
    assert!(
        !saw_post_hello.load(Ordering::SeqCst),
        "legacy daemon must receive ZERO post-hello RPCs: {:?}",
        seen_methods.lock().unwrap()
    );
}

#[test]
fn hc_host_parity_spawn_prompt_multiturn_isolation_and_dismiss() {
    let sb = TurnsSandbox::new();
    sb.install_mock_hc();

    // 1. Spawn on `hc` with initial `--prompt` delivers Turn 1 and returns structured 3-stage data.
    let sp = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-worker",
            "--prompt",
            "Audit hc module",
            "--json",
        ],
        None,
    );
    assert!(
        sp.status.success(),
        "hc spawn --prompt failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    assert_eq!(sp_doc["data"]["host"], "hc");
    assert_eq!(sp_doc["data"]["stage"], "initial_prompt_delivered");
    assert_eq!(sp_doc["data"]["initial_turn"], 1);
    assert_eq!(sp_doc["data"]["initial_delivery"], "delivered");
    let child_addr = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let ask1_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. ADR 0006 isolation on `hc`: peer cannot ask/tell child, child cannot spawn/ask/tell!
    let peer_ask = sb.run_hc_as("t2", &["ask", "hc-worker", "--json"], Some("unauthorized"));
    assert_eq!(peer_ask.status.code(), Some(9));
    let child_spawn = sb.run_hc_as(
        &child_addr,
        &["spawn", "claude", "--cwd", "/tmp", "--json"],
        None,
    );
    assert_eq!(child_spawn.status.code(), Some(9));
    let child_ask = sb.run_hc_as(&child_addr, &["ask", "peer", "--json"], Some("bypass"));
    assert_eq!(child_ask.status.code(), Some(9));

    // 3. Single-open-turn serialization: Turn 2 rejected while Turn 1 is open (exit 11 `child_working`).
    let dup_turn = sb.run_hc_as("t1", &["ask", "hc-worker", "--json"], Some("too early"));
    assert_eq!(dup_turn.status.code(), Some(11));
    let dup_doc: Value = serde_json::from_slice(&dup_turn.stdout).unwrap();
    assert_eq!(dup_doc["error"]["code"], "child_working");

    // 4. Child replies to Turn 1 -> Turn 2 opens cleanly and `result --child hc-worker --turn 1` works.
    let rep1 = sb.run_hc_as(
        &child_addr,
        &["reply", &ask1_id, "--json"],
        Some("hc turn 1 ok"),
    );
    assert!(rep1.status.success());
    let q1 = sb.run_hc_as(
        "t1",
        &["result", "--child", "hc-worker", "--turn", "1", "--json"],
        None,
    );
    assert!(q1.status.success());
    let q1_doc: Value = serde_json::from_slice(&q1.stdout).unwrap();
    assert_eq!(q1_doc["data"]["turn"], 1);
    assert_eq!(q1_doc["data"]["turn_state"], "closed");
    assert_eq!(q1_doc["data"]["terminal_outcome"], "answered");
    assert_eq!(q1_doc["data"]["result_status"], "answered");

    // Child finishes Turn 1 and returns to idle before parent sends Turn 2.
    {
        let term_path = sb.mock_state.join("terminals.json");
        let mut tdoc: Value =
            serde_json::from_str(&fs::read_to_string(&term_path).unwrap()).unwrap();
        for t in tdoc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"].as_str() == Some(child_addr.as_str()) {
                t["status"]["state"] = json!("idle");
            }
        }
        fs::write(&term_path, serde_json::to_string_pretty(&tdoc).unwrap()).unwrap();
    }

    let ask2 = sb.run_hc_as("t1", &["ask", "hc-worker", "--json"], Some("hc turn 2"));
    assert!(ask2.status.success());
    let ask2_doc: Value = serde_json::from_slice(&ask2.stdout).unwrap();
    assert_eq!(ask2_doc["data"]["turn"], 2);

    // 5. `dismiss --force` closes Turn 2 as `closed(exited)` -> `result --child hc-worker` returns exit 14 (`no_reply`).
    let dis = sb.run_hc_as("t1", &["dismiss", "hc-worker", "--force", "--json"], None);
    assert!(dis.status.success());
    let q2 = sb.run_hc_as("t1", &["result", "--child", "hc-worker", "--json"], None);
    assert_eq!(q2.status.code(), Some(14));
    let q2_doc: Value = serde_json::from_slice(&q2.stdout).unwrap();
    assert_eq!(q2_doc["data"]["turn"], 2);
    assert_eq!(q2_doc["data"]["turn_state"], "closed");
    assert_eq!(q2_doc["data"]["terminal_outcome"], "exited");
    assert_eq!(q2_doc["data"]["result_status"], "no_reply");

    sb.stop_daemon();
}

#[test]
fn verifier_r1_hc_transient_bash_preserves_open_turn_and_allows_reply() {
    let sb = TurnsSandbox::new();
    sb.install_mock_hc();

    // 1. Spawn `hc` child with Turn-1 initial prompt.
    let sp = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "hcchild",
            "--prompt",
            "Run cargo test inside bash",
            "--json",
        ],
        None,
    );
    assert!(sp.status.success());
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_addr = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let child_id = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ask1_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Child temporarily runs foreground `bash` (`pid: 3999`) while `state = "live"` and
    //    `program = {name: "claude", pid: 3011}` remains intact.
    let terms_path = sb.mock_state.join("terminals.json");
    let mut terms_doc: Value =
        serde_json::from_str(&fs::read_to_string(&terms_path).unwrap()).unwrap();
    for t in terms_doc["result"]["terminals"].as_array_mut().unwrap() {
        if t["address"].as_str() == Some(child_addr.as_str()) {
            t["foreground"] = json!({"name": "bash", "pid": 3999, "cwd": "/tmp"});
        }
    }
    fs::write(&terms_path, terms_doc.to_string()).unwrap();

    // Parent queries `result <ask_id>` while child is in transient bash -> MUST stay `active`
    // (`exit 0`, NOT falsely `closed(exited)` / `no_reply`!) and `instances.ended_at` stays NULL!
    let res_during_bash = sb.run_hc_as("t1", &["result", &ask1_id, "--json"], None);
    assert!(
        res_during_bash.status.success(),
        "transient bash MUST NOT mark hc child exited: stdout={} stderr={}",
        String::from_utf8_lossy(&res_during_bash.stdout),
        String::from_utf8_lossy(&res_during_bash.stderr)
    );
    let during_doc: Value = serde_json::from_slice(&res_during_bash.stdout).unwrap();
    assert_eq!(during_doc["data"]["turn"], 1);
    assert_eq!(during_doc["data"]["turn_state"], "active");
    assert!(during_doc["data"]["terminal_outcome"].is_null());
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let inst = store.get_instance(&child_id).unwrap().unwrap();
        assert!(
            inst.ended_at.is_none(),
            "child instance must NOT be ended during transient foreground shell"
        );
    }

    // 3. Child returns to `claude` and commits `reply <ask_id>` -> MUST succeed `exit 0`!
    let mut terms_doc2: Value =
        serde_json::from_str(&fs::read_to_string(&terms_path).unwrap()).unwrap();
    for t in terms_doc2["result"]["terminals"].as_array_mut().unwrap() {
        if t["address"].as_str() == Some(child_addr.as_str()) {
            let ppid = t["program"]["pid"].as_i64().unwrap();
            t["foreground"] = json!({"name": "claude", "pid": ppid, "cwd": "/tmp"});
            t["status"]["state"] = json!("idle");
        }
    }
    fs::write(&terms_path, terms_doc2.to_string()).unwrap();

    let rep = sb.run_hc_as(
        &child_addr,
        &["reply", &ask1_id, "--json"],
        Some("tests green"),
    );
    assert!(
        rep.status.success(),
        "reply after transient bash MUST succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep.stdout),
        String::from_utf8_lossy(&rep.stderr)
    );

    // 4. Open Turn 2, then confirm REAL exit (`state = "exited"`) DOES archive `closed(exited)`.
    let ask2 = sb.run_hc_as("t1", &["ask", "hcchild", "--json"], Some("Turn 2"));
    assert!(ask2.status.success());
    let ask2_id = serde_json::from_slice::<Value>(&ask2.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut terms_doc3: Value =
        serde_json::from_str(&fs::read_to_string(&terms_path).unwrap()).unwrap();
    for t in terms_doc3["result"]["terminals"].as_array_mut().unwrap() {
        if t["address"].as_str() == Some(child_addr.as_str()) {
            t["state"] = json!("exited");
            t["reported"] = json!(false);
            t["status"] = Value::Null;
        }
    }
    fs::write(&terms_path, terms_doc3.to_string()).unwrap();

    let after_exit = sb.run_hc_as("t1", &["result", &ask2_id, "--json"], None);
    assert_eq!(after_exit.status.code(), Some(14));
    let exit_doc: Value = serde_json::from_slice(&after_exit.stdout).unwrap();
    assert_eq!(exit_doc["data"]["turn_state"], "closed");
    assert_eq!(exit_doc["data"]["terminal_outcome"], "exited");
    assert_eq!(exit_doc["data"]["result_status"], "no_reply");

    sb.stop_daemon();
}

#[test]
fn verifier_r1_stage3_op_wait_q14_blocked_prefix_retry_and_working_reactivation() {
    let sb = Arc::new(TurnsSandbox::new());

    // Configure preset with `first_prompt_prefix` for Repro #4.
    fs::write(
        sb.config_dir.join("config.toml"),
        r#"
[concurrency]
max_per_parent = 12
max_global = 20

[presets.audit]
scope = "sub"
kind = "claude"
role = "auditor"
after_start = { mode = "first_prompt_prefix", text = "[SECRET-AUDIT-PREFIX-MUST-NOT-DROP]" }
"#,
    )
    .unwrap();

    // --- Repro #2: `result --operation <spawn_op_id> --wait` racing Stage 3 ---
    fs::write(sb.mock_state.join("hold_stage3_get"), "1").unwrap();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();
    let sb_sp = Arc::clone(&sb);
    let sp_handle = thread::spawn(move || {
        sb_sp.run_as(
            "w1:p1",
            &[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                "race-child",
                "--prompt",
                "Stage 3 race task",
                "--json",
            ],
            None,
        )
    });

    // Wait until Stage 3 pauses at `adapter.inspect` (RIGHT AFTER Stage 2 committed!).
    let pause_marker = sb.mock_state.join("stage3_get_paused");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pause_marker.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(pause_marker.exists(), "expected Stage 3 inspect pause");
    let paused_pane = fs::read_to_string(&pause_marker)
        .unwrap()
        .trim()
        .to_string();

    // Discover the in-flight `spawn` operation_id from SQLite read-only and assert it is STILL `pending`!
    let spawn_op_id: String = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let row: (String, String, Option<String>, Option<String>) = store
            .connection()
            .query_row(
                "SELECT operation_id, state, request_id, outcome_json
                 FROM operations WHERE method = 'spawn' ORDER BY created_at DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            row.1, "pending",
            "Stage 2 MUST keep operations.state='pending' until Stage 3 finishes"
        );
        assert!(row.2.is_none());
        assert!(
            row.3
                .as_deref()
                .unwrap_or("")
                .contains("\"stage\":\"created\""),
            "Stage 2 must retain intermediate child address in outcome_json: {:?}",
            row.3
        );
        row.0
    };

    // Start `result --operation <spawn_op_id> --wait 8` WHILE Stage 3 is still paused!
    let sb_wait = Arc::clone(&sb);
    let op_for_wait = spawn_op_id.clone();
    let wait_handle = thread::spawn(move || {
        sb_wait.run_as(
            "w1:p1",
            &[
                "result",
                "--operation",
                &op_for_wait,
                "--wait",
                "8",
                "--json",
            ],
            None,
        )
    });
    thread::sleep(Duration::from_millis(120));

    // Release Stage 3 and let `spawn --prompt` finish delivering Turn 1.
    fs::write(sb.mock_state.join("release_stage3_get"), "1").unwrap();
    let sp_out = sp_handle.join().unwrap();
    assert!(sp_out.status.success());
    let sp_doc: Value = serde_json::from_slice(&sp_out.stdout).unwrap();
    let race_ask_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(sp_doc["data"]["operation_id"], spawn_op_id);

    // Child replies to Turn 1 -> concurrent `result --operation --wait` MUST return exit 0 with reply!
    let rep_race = sb.run_as(
        &paused_pane,
        &["reply", &race_ask_id, "--json"],
        Some("stage3 race ok"),
    );
    assert!(rep_race.status.success());

    let wait_out = wait_handle.join().unwrap();
    assert!(
        wait_out.status.success(),
        "result --operation --wait racing Stage 3 MUST wait and return reply: stdout={} stderr={}",
        String::from_utf8_lossy(&wait_out.stdout),
        String::from_utf8_lossy(&wait_out.stderr)
    );
    let wait_doc: Value = serde_json::from_slice(&wait_out.stdout).unwrap();
    assert_eq!(wait_doc["data"]["id"], race_ask_id);
    assert_eq!(wait_doc["data"]["reply"]["body"], "stage3 race ok");

    let _ = fs::remove_file(sb.mock_state.join("hold_stage3_get"));
    let _ = fs::remove_file(sb.mock_state.join("release_stage3_get"));
    let _ = fs::remove_file(&pause_marker);
    let _ = fs::remove_file(sb.mock_state.join("prompt_marks_working"));

    // --- Repro #3: Q14 Stage 3b `herdr` Codex blocked/idle NEVER blindly reports `Ready` ---
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_q14_blk").unwrap();
    fs::write(
        sb.mock_state.join("codex_materialize_on_prompt"),
        "uuid-q14-blk",
    )
    .unwrap();
    fs::write(sb.mock_state.join("codex_materialize_status"), "blocked").unwrap();
    let sp_q14_blk = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "q14-blk",
            "--prompt",
            "Q14 blocked check",
            "--json",
        ],
        None,
    );
    assert!(sp_q14_blk.status.success());
    let blk_doc: Value = serde_json::from_slice(&sp_q14_blk.stdout).unwrap();
    assert_eq!(blk_doc["data"]["readiness"], "blocked");
    assert_eq!(
        blk_doc["data"]["identity_stage"],
        "identity_verified_not_ready"
    );

    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_q14_idle").unwrap();
    fs::write(
        sb.mock_state.join("codex_materialize_on_prompt"),
        "uuid-q14-idle",
    )
    .unwrap();
    fs::write(sb.mock_state.join("codex_materialize_status"), "idle").unwrap();
    let sp_q14_idle = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "q14-idle",
            "--prompt",
            "Q14 idle check",
            "--json",
        ],
        None,
    );
    assert!(sp_q14_idle.status.success());
    let idle_doc: Value = serde_json::from_slice(&sp_q14_idle.stdout).unwrap();
    assert_eq!(
        idle_doc["data"]["readiness"], "unknown",
        "unverified Q14 idle upgrade MUST NOT blindly report readiness=ready"
    );
    assert_eq!(
        idle_doc["data"]["identity_stage"],
        "identity_verified_not_ready"
    );
    let _ = fs::remove_file(sb.mock_state.join("spawn_codex_pre_turn1"));
    let _ = fs::remove_file(sb.mock_state.join("codex_materialize_on_prompt"));
    let _ = fs::remove_file(sb.mock_state.join("codex_materialize_status"));

    // --- Repro #4: `first_prompt_prefix` preserved on definite `DeliveryState::Failed` retry ---
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();
    fs::write(sb.mock_state.join("prompt_blocked"), "1").unwrap();
    let sp_pref_fail = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "--preset",
            "audit",
            "--cwd",
            "/tmp",
            "--full-name",
            "retryprefix",
            "--prompt",
            "first attempt",
            "--json",
        ],
        None,
    );
    assert_eq!(sp_pref_fail.status.code(), Some(6));
    let pf_doc: Value = serde_json::from_slice(&sp_pref_fail.stdout).unwrap();
    assert_eq!(pf_doc["error"]["code"], "blocked");
    assert_eq!(pf_doc["error"]["retry_safe"], true);
    assert_eq!(pf_doc["data"]["after_start"]["state"], "pending");
    let retry_child_id = pf_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let retry_pane = pf_doc["data"]["pane_id"].as_str().unwrap().to_string();

    // Unblock child and explicitly retry Turn 1 via `patmat ask retryprefix`.
    let _ = fs::remove_file(sb.mock_state.join("prompt_blocked"));
    let ask_retry = sb.run_as(
        "w1:p1",
        &["ask", "retryprefix", "--json"],
        Some("retry turn 1 body"),
    );
    assert!(ask_retry.status.success());
    let ar_doc: Value = serde_json::from_slice(&ask_retry.stdout).unwrap();
    assert_eq!(ar_doc["data"]["turn"], 1);
    let retry_ask1_id = ar_doc["data"]["id"].as_str().unwrap().to_string();

    let retry_deliveries: Vec<Value> = fs::read_to_string(sb.mock_state.join("deliveries"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|d| d["pane"].as_str() == Some(retry_pane.as_str()))
        .collect();
    assert_eq!(retry_deliveries.len(), 1);
    let delivered_t1 = retry_deliveries[0]["text"].as_str().unwrap();
    assert!(
        delivered_t1.contains("[SECRET-AUDIT-PREFIX-MUST-NOT-DROP]"),
        "explicit Turn-1 retry after definite failure MUST preserve first_prompt_prefix: {delivered_t1}"
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let rec = store
            .get_after_start_state(
                &retry_child_id,
                patmat_core::config::AfterStartMode::FirstPromptPrefix,
            )
            .unwrap()
            .unwrap();
        assert_eq!(rec.state, patmat_store::AfterStartState::Confirmed);
    }

    // Also verify `DeliveryState::Unknown` (`prompt_stalled`) marks prefix terminal `unknown`!
    fs::write(sb.mock_state.join("prompt_stalled"), "1").unwrap();
    let sp_pref_unk = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "--preset",
            "audit",
            "--cwd",
            "/tmp",
            "--full-name",
            "unkprefix",
            "--prompt",
            "stalled attempt",
            "--json",
        ],
        None,
    );
    let _ = fs::remove_file(sb.mock_state.join("prompt_stalled"));
    assert_eq!(sp_pref_unk.status.code(), Some(7));
    let pu_doc: Value = serde_json::from_slice(&sp_pref_unk.stdout).unwrap();
    assert_eq!(pu_doc["data"]["after_start"]["state"], "unknown");
    let unk_child_id = pu_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_pending_first_prompt_prefix(&unk_child_id)
                .unwrap()
                .is_none(),
            "unknown delivery must NEVER reset first_prompt_prefix back to pending"
        );
    }

    // --- Repro #5: `awaiting_reply -> active` when child resumes `working` ---
    // Flip `retryprefix` (`retry_pane`) transiently to `idle` -> `result` sees `awaiting_reply` (exit 14).
    let agents_path = sb.mock_state.join("agents.json");
    let mut ag_doc: Value =
        serde_json::from_str(&fs::read_to_string(&agents_path).unwrap()).unwrap();
    for a in ag_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"].as_str() == Some(retry_pane.as_str()) {
            a["agent_status"] = json!("idle");
        }
    }
    fs::write(&agents_path, ag_doc.to_string()).unwrap();

    let r_idle = sb.run_as("w1:p1", &["result", &retry_ask1_id, "--json"], None);
    assert_eq!(r_idle.status.code(), Some(14));
    let ri_doc: Value = serde_json::from_slice(&r_idle.stdout).unwrap();
    assert_eq!(ri_doc["data"]["turn_state"], "awaiting_reply");
    assert_eq!(ri_doc["error"]["code"], "no_reply");

    // Child resumes `working` -> `result --wait 1` MUST flip back to `active` and return exit 8 (`wait_timeout`)!
    let mut ag_doc2: Value =
        serde_json::from_str(&fs::read_to_string(&agents_path).unwrap()).unwrap();
    for a in ag_doc2["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"].as_str() == Some(retry_pane.as_str()) {
            a["agent_status"] = json!("working");
        }
    }
    fs::write(&agents_path, ag_doc2.to_string()).unwrap();

    let r_working = sb.run_as(
        "w1:p1",
        &["result", &retry_ask1_id, "--wait", "1", "--json"],
        None,
    );
    assert_eq!(
        r_working.status.code(),
        Some(8),
        "working child must return wait_timeout (exit 8), NOT no_reply (exit 14): stdout={} stderr={}",
        String::from_utf8_lossy(&r_working.stdout),
        String::from_utf8_lossy(&r_working.stderr)
    );
    let rw_doc: Value = serde_json::from_slice(&r_working.stdout).unwrap();
    assert_eq!(rw_doc["data"]["turn_state"], "active");
    assert_eq!(rw_doc["error"]["code"], "wait_timeout");

    sb.stop_daemon();
}

#[test]
fn hc_0123_codex_0177_spawn_prompt_and_fail_closed_matrix() {
    let sb = TurnsSandbox::new();
    sb.install_mock_hc();

    let real_hc_plain = concat!(
        "› Ask Codex to do anything\n",
        "\n",
        "  GPT-6.3-Astra · Context 0% used · 500K window · low · 5h 90% left · weekly 39% left\n",
        "  ← for agents · ? for shortcuts                                           ⚠ 2 warnings · f2 to view\n",
        "[hc] incomplete: older output may be missing\n"
    );
    let real_hc_braille = concat!(
        "›⠁Ask Codex to do anything   ⠈     ⠈    ⠁\n",
        "     ⠈        ⠂   \n",
        "  GPT-6.3-Astra · Context 0% used · 500K window · low · 5h 90% left · weekly 39% left\n",
        "  ← for agents · ? for shortcuts                                           ⚠ 2 warnings · f2 to view\n",
        "[hc] incomplete: older output may be missing\n"
    );
    let real_cjk_tab_queue = concat!(
        "───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────\n",
        "› 第一行中文草稿 CANARY_DRAFT\n",
        "  第二行未发送续行\n",
        "───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────\n",
        "  GPT-6.3-Astra · Context 0% used · 500K window · low · 5h 92% left · weekly 40% left\n",
        "  tab to queue message\n",
        "[hc] incomplete: older output may be missing\n"
    );
    let real_codex_trust = concat!(
        "  Folder access\n",
        "  /workspace/untrusted-git\n",
        "\n",
        "  Trust this folder? Codex can read, edit, and run files here, subject to your permission settings. Folder settings\n",
        "  can run code automatically, even without a model request. Continue only if you trust these files. Your trust\n",
        "  decision will be saved.\n",
        "\n",
        "› 1. Trust and continue\n",
        "  2. Back to Agent Command Center\n",
        "\n",
        "  enter continue · esc back · ⌃c quit\n",
        "[hc] incomplete: older output may be missing\n"
    );

    let delivery_count = |pane: &str| -> usize {
        fs::read_to_string(sb.mock_state.join("hc_deliveries.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["pane"].as_str() == Some(pane))
            .count()
    };

    // 1. Frozen SPEC:76 strict `Empty`-only policy on `hc 0.1.23` (`supports_screen_ansi = false`):
    //    Fresh isolated `hc` (`reported=true, idle, turn=0`) + real Codex plain placeholder + `[hc] incomplete:`
    //    MUST fail closed (`readiness = unknown`, `input_state = unknown`, exit 6, 0 deliveries) while
    //    preserving the spawned child address, `child_instance_id`, and `operation_id`!
    fs::write(sb.mock_state.join("hc_screen"), real_hc_plain).unwrap();
    let sp_plain = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-codex-ok",
            "--prompt",
            "Check Turn 1 on real hc.",
            "--json",
        ],
        None,
    );
    assert_eq!(
        sp_plain.status.code(),
        Some(6),
        "strict Empty policy must safely refuse plain-text Unknown placeholder on hc: stdout={} stderr={}",
        String::from_utf8_lossy(&sp_plain.stdout),
        String::from_utf8_lossy(&sp_plain.stderr)
    );
    let ok_doc: Value = serde_json::from_slice(&sp_plain.stdout).unwrap();
    assert_eq!(ok_doc["ok"], false);
    assert_eq!(ok_doc["data"]["readiness"], "unknown");
    assert_eq!(ok_doc["data"]["input_state"], "unknown");
    assert_eq!(
        ok_doc["data"]["identity_stage"],
        "identity_verified_not_ready"
    );
    assert_eq!(ok_doc["data"]["stage"], "initial_prompt_failed");
    assert_eq!(ok_doc["data"]["initial_delivery"], "failed");
    assert_eq!(ok_doc["error"]["code"], "delivery_failed");
    assert_eq!(ok_doc["error"]["retry_safe"], true);
    let ok_pane = ok_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let ok_child_id = ok_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ok_op_id = ok_doc["data"]["operation_id"].as_str().unwrap().to_string();
    assert!(!ok_pane.is_empty());
    assert!(ok_child_id.starts_with("i_"));
    assert!(ok_op_id.starts_with("op_"));
    assert_eq!(ok_doc["error"]["operation_id"], ok_op_id);
    assert_eq!(ok_doc["error"]["target"], format!("hc-codex-ok@{ok_pane}"));
    assert_eq!(delivery_count(&ok_pane), 0);

    // `peek` on `hc` plain-text placeholder MUST remain honestly `unknown` (`has_placeholder = true`)!
    let pk_plain = sb.run_hc_as("t1", &["peek", "hc-codex-ok", "--json"], None);
    assert!(pk_plain.status.success());
    let pk_plain_doc: Value = serde_json::from_slice(&pk_plain.stdout).unwrap();
    assert_eq!(pk_plain_doc["data"]["supports_screen_ansi"], false);
    assert_eq!(pk_plain_doc["data"]["screen"]["input_state"], "unknown");
    assert_eq!(pk_plain_doc["data"]["screen"]["has_placeholder"], true);

    // Explicit follow-up `patmat ask hc-codex-ok` recovers cleanly using the preserved child address!
    let explicit_ask = sb.run_hc_as(
        "t1",
        &["ask", "hc-codex-ok", "--json"],
        Some("Explicit follow-up after safe refusal."),
    );
    assert!(
        explicit_ask.status.success(),
        "preserved child must remain addressable via explicit ask: stdout={} stderr={}",
        String::from_utf8_lossy(&explicit_ask.stdout),
        String::from_utf8_lossy(&explicit_ask.stderr)
    );
    assert_eq!(delivery_count(&ok_pane), 1);

    // `peek` on real Codex Chinese multiline draft with `"tab to queue message"` -> `nonempty` + `multiline_draft = true`!
    fs::write(
        sb.mock_state.join(format!("hc_screen_{ok_pane}")),
        real_cjk_tab_queue,
    )
    .unwrap();
    let pk_draft = sb.run_hc_as("t1", &["peek", "hc-codex-ok", "--json"], None);
    assert!(pk_draft.status.success());
    let pk_draft_doc: Value = serde_json::from_slice(&pk_draft.stdout).unwrap();
    assert_eq!(pk_draft_doc["data"]["screen"]["input_state"], "nonempty");
    assert_eq!(pk_draft_doc["data"]["screen"]["multiline_draft"], true);

    // 2. Fresh isolated `hc` (`turn=0`) + real Codex Braille snowfall placeholder + `[hc] incomplete:`
    //    MUST ALSO fail closed (`unknown`, exit 6, 0 deliveries) while preserving address & `operation_id`!
    fs::write(sb.mock_state.join("hc_screen"), real_hc_braille).unwrap();
    let sp_braille = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-codex-braille",
            "--prompt",
            "Check Braille startup.",
            "--json",
        ],
        None,
    );
    assert_eq!(
        sp_braille.status.code(),
        Some(6),
        "strict Empty policy must refuse plain-text Braille placeholder on hc: stdout={} stderr={}",
        String::from_utf8_lossy(&sp_braille.stdout),
        String::from_utf8_lossy(&sp_braille.stderr)
    );
    let br_doc: Value = serde_json::from_slice(&sp_braille.stdout).unwrap();
    assert_eq!(br_doc["data"]["readiness"], "unknown");
    assert_eq!(br_doc["data"]["input_state"], "unknown");
    assert_eq!(br_doc["data"]["stage"], "initial_prompt_failed");
    assert!(
        br_doc["data"]["operation_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("op_"))
    );
    let br_pane = br_doc["data"]["pane_id"].as_str().unwrap().to_string();
    assert_eq!(delivery_count(&br_pane), 0);

    // 2b. Truly blank prompt (`InputState::Empty`) on `hc` (`turn=0`) STILL succeeds & delivers Turn 1!
    let hc_blank_empty = concat!(
        "────────────────────────────────────────\n",
        "› \n",
        "────────────────────────────────────────\n",
        "  GPT-6.3-Astra · Context 0% used · 500K window\n",
        "  ← for agents · ? for shortcuts\n"
    );
    fs::write(sb.mock_state.join("hc_screen"), hc_blank_empty).unwrap();
    let sp_blank = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-codex-blank",
            "--prompt",
            "Blank empty prompt delivers Turn 1.",
            "--json",
        ],
        None,
    );
    assert!(
        sp_blank.status.success(),
        "verified Empty blank prompt on hc must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp_blank.stdout),
        String::from_utf8_lossy(&sp_blank.stderr)
    );
    let blank_doc: Value = serde_json::from_slice(&sp_blank.stdout).unwrap();
    assert_eq!(blank_doc["data"]["readiness"], "ready");
    assert_eq!(blank_doc["data"]["input_state"], "empty");
    assert_eq!(blank_doc["data"]["stage"], "initial_prompt_delivered");
    assert_eq!(blank_doc["data"]["initial_turn"], 1);
    assert!(
        blank_doc["data"]["message"]
            .as_str()
            .unwrap()
            .contains("--wait 60"),
        "STD-2: delivered spawn message must include `--wait 60`: {}",
        blank_doc["data"]["message"]
    );
    assert_eq!(
        delivery_count(blank_doc["data"]["pane_id"].as_str().unwrap()),
        1
    );

    // 2c. Preset `after_start` (`post_start_once`) on `hc` plain-text `Unknown` placeholder MUST NOT send!
    fs::write(
        sb.config_dir.join("config.toml"),
        r#"
[concurrency]
max_per_parent = 16
max_global = 24

[presets.hc_post_check]
kind = "codex"
description = "Test post_start_once fail-closed on Unknown"
after_start = { mode = "post_start_once", text = "/init" }
"#,
    )
    .unwrap();
    fs::write(sb.mock_state.join("hc_screen"), real_hc_plain).unwrap();
    let sp_post = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "--preset",
            "hc_post_check",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-post-deny",
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(
        sp_post.status.success(),
        "no-prompt spawn with skipped post_start_once returns created child: stdout={} stderr={}",
        String::from_utf8_lossy(&sp_post.stdout),
        String::from_utf8_lossy(&sp_post.stderr)
    );
    let post_doc: Value = serde_json::from_slice(&sp_post.stdout).unwrap();
    assert_eq!(post_doc["data"]["readiness"], "unknown");
    assert_eq!(post_doc["data"]["input_state"], "unknown");
    assert_eq!(post_doc["data"]["after_start"]["state"], "failed");
    assert_eq!(post_doc["data"]["after_start"]["error_code"], "not_ready");
    assert_eq!(
        delivery_count(post_doc["data"]["pane_id"].as_str().unwrap()),
        0,
        "after_start post_start_once MUST send 0 times when input_state=unknown"
    );

    // 3. Strict fail-closed negative matrix (ZERO initial prompt deliveries!):
    // 3a. `turn > 0` (`turn = 1`) + plain placeholder -> fail closed (`unknown`, exit 6, 0 deliveries).
    fs::write(sb.mock_state.join("hc_screen"), real_hc_plain).unwrap();
    fs::write(sb.mock_state.join("hc_spawn_turn"), "1").unwrap();
    let sp_t1 = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-turn1-deny",
            "--prompt",
            "Must not send when turn>0",
            "--json",
        ],
        None,
    );
    let _ = fs::remove_file(sb.mock_state.join("hc_spawn_turn"));
    assert_eq!(sp_t1.status.code(), Some(6));
    let t1_doc: Value = serde_json::from_slice(&sp_t1.stdout).unwrap();
    assert_eq!(t1_doc["data"]["readiness"], "unknown");
    assert_eq!(t1_doc["data"]["stage"], "initial_prompt_failed");
    assert_eq!(
        delivery_count(t1_doc["data"]["pane_id"].as_str().unwrap()),
        0
    );

    // 3b. `turn = 0` + real user draft mixed with Braille -> `input_busy` (`nonempty`, exit 6, 0 deliveries).
    fs::write(
        sb.mock_state.join("hc_screen"),
        "›⠁请帮我检查登录超时   ⠈\n\n  GPT-6.3-Astra · Context 0% used\n[hc] incomplete: older output may be missing\n",
    )
    .unwrap();
    let sp_draft = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-draft-deny",
            "--prompt",
            "Must not overwrite user draft",
            "--json",
        ],
        None,
    );
    assert_eq!(sp_draft.status.code(), Some(6));
    let dr_doc: Value = serde_json::from_slice(&sp_draft.stdout).unwrap();
    assert_eq!(dr_doc["data"]["readiness"], "input_busy");
    assert_eq!(dr_doc["data"]["input_state"], "nonempty");
    assert_eq!(dr_doc["data"]["stage"], "initial_prompt_failed");
    assert_eq!(
        delivery_count(dr_doc["data"]["pane_id"].as_str().unwrap()),
        0
    );

    // 3b2. Broad-prefix user draft (`Ask Codex to review my pending changes`) -> `input_busy` (`nonempty`, 0 deliveries)!
    fs::write(
        sb.mock_state.join("hc_screen"),
        "› Ask Codex to review my pending changes\n\n  GPT-6.3-Astra · Context 0% used\n",
    )
    .unwrap();
    let sp_prefix_draft = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-prefix-draft-deny",
            "--prompt",
            "Must not overwrite ask-prefix draft",
            "--json",
        ],
        None,
    );
    assert_eq!(sp_prefix_draft.status.code(), Some(6));
    let pd_doc: Value = serde_json::from_slice(&sp_prefix_draft.stdout).unwrap();
    assert_eq!(pd_doc["data"]["readiness"], "input_busy");
    assert_eq!(pd_doc["data"]["input_state"], "nonempty");
    assert_eq!(pd_doc["data"]["stage"], "initial_prompt_failed");
    assert_eq!(
        delivery_count(pd_doc["data"]["pane_id"].as_str().unwrap()),
        0
    );

    // 3c. `turn = 0` + real Codex 0.177.3 Folder access directory trust dialog -> `blocked` (`directory_trust`, 0 deliveries).
    fs::write(sb.mock_state.join("hc_screen"), real_codex_trust).unwrap();
    let sp_trust = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-trust-deny",
            "--prompt",
            "Must not send into trust dialog",
            "--json",
        ],
        None,
    );
    assert_eq!(sp_trust.status.code(), Some(6));
    let tr_doc: Value = serde_json::from_slice(&sp_trust.stdout).unwrap();
    assert_eq!(tr_doc["data"]["readiness"], "blocked");
    assert_eq!(tr_doc["data"]["blocking_prompt"], "directory_trust");
    assert_eq!(tr_doc["data"]["stage"], "initial_prompt_failed");
    assert_eq!(
        delivery_count(tr_doc["data"]["pane_id"].as_str().unwrap()),
        0
    );

    // 3d. `turn = 0` + `reported = false` -> fail closed (`capability_unverified`, exit 12, 0 deliveries).
    fs::write(sb.mock_state.join("hc_screen"), real_hc_plain).unwrap();
    fs::write(sb.mock_state.join("hc_spawn_reported"), "false").unwrap();
    let sp_unrep = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-unrep-deny",
            "--prompt",
            "Must not send when unreported",
            "--json",
        ],
        None,
    );
    let _ = fs::remove_file(sb.mock_state.join("hc_spawn_reported"));
    assert_eq!(sp_unrep.status.code(), Some(12));
    let ur_doc: Value = serde_json::from_slice(&sp_unrep.stdout).unwrap();
    assert_eq!(ur_doc["error"]["code"], "capability_unverified");
    assert_eq!(ur_doc["data"]["readiness"], "unknown");
    assert_eq!(ur_doc["data"]["stage"], "initial_prompt_failed");
    assert_eq!(
        delivery_count(ur_doc["data"]["pane_id"].as_str().unwrap()),
        0
    );

    // 3e. `turn = 0` starting from verified `Empty` blank prompt + brief-idle flip on 2nd observation
    //     (`trust`, `working`, `turn1`, and `draft` when user starts typing) -> fail closed (0 deliveries)!
    for (flip_mode, name, expected_readiness, expected_code) in [
        ("trust", "hc-flip-trust", "blocked", 6),
        ("working", "hc-flip-work", "working", 11),
        ("turn1", "hc-flip-turn1", "unknown", 6),
        ("draft", "hc-flip-draft", "input_busy", 6),
    ] {
        fs::write(sb.mock_state.join("hc_screen"), hc_blank_empty).unwrap();
        fs::write(sb.mock_state.join("hc_flip_on_second_get"), flip_mode).unwrap();
        let sp_flip = sb.run_hc_as(
            "t1",
            &[
                "spawn",
                "codex",
                "--cwd",
                "/tmp",
                "--full-name",
                name,
                "--prompt",
                "Must not send on brief-idle flip",
                "--json",
            ],
            None,
        );
        let _ = fs::remove_file(sb.mock_state.join("hc_flip_on_second_get"));
        assert_eq!(
            sp_flip.status.code(),
            Some(expected_code),
            "flip_mode={flip_mode}"
        );
        let fl_doc: Value = serde_json::from_slice(&sp_flip.stdout).unwrap();
        assert_eq!(
            fl_doc["data"]["readiness"], expected_readiness,
            "flip_mode={flip_mode}: {fl_doc}"
        );
        assert_eq!(fl_doc["data"]["stage"], "initial_prompt_failed");
        assert_eq!(
            delivery_count(fl_doc["data"]["pane_id"].as_str().unwrap()),
            0,
            "flip_mode={flip_mode}"
        );
    }

    sb.stop_daemon();
}

#[test]
fn x3_spawn_initial_prompt_persistence_failures_and_wait_hints() {
    let sb = TurnsSandbox::new();
    sb.install_mock_herdr();

    // Warm up daemon so SQLite schema exists before injecting fault triggers.
    let warm = sb.run_as("w1:p1", &["who", "--json"], None);
    assert!(warm.status.success());

    let delivery_count = |pane: &str| -> usize {
        fs::read_to_string(sb.mock_state.join("deliveries"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["pane"].as_str() == Some(pane))
            .count()
    };

    // --- A. Fault inject `record_ask_delivery_outcome` failure AFTER host acknowledged delivery ---
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_x3_record_delivery
                 BEFORE UPDATE OF state ON deliveries
                 WHEN NEW.state = 'delivered'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected X3 record_ask_delivery_outcome failure');
                 END;",
            )
            .unwrap();
    }

    let sp_a = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "x3-deliv-fail",
            "--prompt",
            "Audit X3 record_ask_delivery_outcome failure.",
            "--json",
        ],
        None,
    );
    assert_eq!(
        sp_a.status.code(),
        Some(10),
        "record_ask_delivery_outcome failure MUST exit 10 (store_failure), NEVER silently succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp_a.stdout),
        String::from_utf8_lossy(&sp_a.stderr)
    );
    let doc_a: Value = serde_json::from_slice(&sp_a.stdout).unwrap();
    assert_eq!(doc_a["ok"], false);
    assert_eq!(
        doc_a["data"]["stage"], "initial_prompt_unknown",
        "must NOT claim initial_prompt_delivered when persistence failed: {doc_a}"
    );
    assert_eq!(
        doc_a["data"]["initial_delivery"], "delivered",
        "must distinguish host-acknowledged delivery from local persistence failure: {doc_a}"
    );
    assert_eq!(doc_a["error"]["code"], "store_failure");
    assert_eq!(doc_a["error"]["stage"], "store");
    assert_eq!(doc_a["error"]["delivery"], "delivered");
    assert_eq!(doc_a["error"]["retry_safe"], false);
    let ask_id_a = doc_a["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();
    let op_id_a = doc_a["data"]["operation_id"].as_str().unwrap().to_string();
    let pane_a = doc_a["data"]["pane_id"].as_str().unwrap().to_string();
    assert!(!ask_id_a.is_empty());
    assert!(op_id_a.starts_with("op_"));
    assert_eq!(doc_a["error"]["request_id"], ask_id_a);
    assert_eq!(doc_a["error"]["operation_id"], op_id_a);
    assert_eq!(doc_a["error"]["target"], format!("x3-deliv-fail@{pane_a}"));
    assert!(
        doc_a["error"]["next_step"]
            .as_str()
            .unwrap()
            .contains("--wait 60"),
        "X3 next_step must use `--wait 60`: {doc_a}"
    );
    assert_eq!(
        delivery_count(&pane_a),
        1,
        "must NEVER auto-resend after host delivery receipt"
    );

    // Drop trigger A and verify `operations.state == 'unknown'` AND preserved ask/op remain inspectable!
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        store
            .connection()
            .execute_batch("DROP TRIGGER fail_x3_record_delivery;")
            .unwrap();
        let op_state: String = store
            .connection()
            .query_row(
                "SELECT state FROM operations WHERE operation_id = ?1",
                [op_id_a.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            op_state, "unknown",
            "spawn operation must not be marked completed when delivery outcome failed to persist"
        );
    }
    let res_by_ask = sb.run_as("w1:p1", &["result", &ask_id_a, "--json"], None);
    let res_ask_doc: Value = serde_json::from_slice(&res_by_ask.stdout).unwrap();
    assert_eq!(res_ask_doc["data"]["id"], ask_id_a);
    let res_by_op = sb.run_as(
        "w1:p1",
        &["result", "--operation", &op_id_a, "--json"],
        None,
    );
    let res_op_doc: Value = serde_json::from_slice(&res_by_op.stdout).unwrap();
    assert_eq!(res_op_doc["data"]["id"], ask_id_a);

    // --- B. Fault inject `finish_operation` failure AFTER `record_ask_delivery_outcome` succeeded ---
    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_x3_spawn_finish_op
                 BEFORE UPDATE OF state ON operations
                 WHEN OLD.method = 'spawn' AND NEW.state = 'completed'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected X3 finish_operation failure');
                 END;",
            )
            .unwrap();
    }

    let sp_b = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "x3-op-fail",
            "--prompt",
            "Audit X3 finish_operation failure.",
            "--json",
        ],
        None,
    );
    assert_eq!(
        sp_b.status.code(),
        Some(10),
        "finish_operation failure MUST exit 10 (store_failure), NEVER silently succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp_b.stdout),
        String::from_utf8_lossy(&sp_b.stderr)
    );
    let doc_b: Value = serde_json::from_slice(&sp_b.stdout).unwrap();
    assert_eq!(doc_b["ok"], false);
    assert_eq!(doc_b["data"]["stage"], "initial_prompt_unknown");
    assert_eq!(doc_b["data"]["initial_delivery"], "delivered");
    assert_eq!(doc_b["error"]["code"], "store_failure");
    assert_eq!(doc_b["error"]["stage"], "store");
    assert_eq!(doc_b["error"]["delivery"], "delivered");
    assert_eq!(doc_b["error"]["retry_safe"], false);
    let ask_id_b = doc_b["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();
    let op_id_b = doc_b["data"]["operation_id"].as_str().unwrap().to_string();
    let pane_b = doc_b["data"]["pane_id"].as_str().unwrap().to_string();
    assert_eq!(doc_b["error"]["request_id"], ask_id_b);
    assert_eq!(doc_b["error"]["operation_id"], op_id_b);
    assert_eq!(doc_b["error"]["target"], format!("x3-op-fail@{pane_b}"));
    assert!(
        doc_b["error"]["next_step"]
            .as_str()
            .unwrap()
            .contains("--wait 60")
    );
    assert_eq!(
        delivery_count(&pane_b),
        1,
        "must NEVER auto-resend after finish_operation failure"
    );

    {
        let store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        store
            .connection()
            .execute_batch("DROP TRIGGER fail_x3_spawn_finish_op;")
            .unwrap();
    }
    let res_b = sb.run_as(
        "w1:p1",
        &["result", "--operation", &op_id_b, "--json"],
        None,
    );
    let res_b_doc: Value = serde_json::from_slice(&res_b.stdout).unwrap();
    assert_eq!(res_b_doc["data"]["id"], ask_id_b);

    // --- C. STD-2: `delivery_unknown` next_step hint uses `--wait 60` (no bare `--wait`) ---
    fs::write(sb.mock_state.join("prompt_stalled"), "1").unwrap();
    let sp_unk = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "x3-unk-hint",
            "--prompt",
            "Check --wait 60 hint on delivery_unknown.",
            "--json",
        ],
        None,
    );
    let _ = fs::remove_file(sb.mock_state.join("prompt_stalled"));
    let unk_doc: Value = serde_json::from_slice(&sp_unk.stdout).unwrap();
    let next_step = unk_doc["error"]["next_step"].as_str().unwrap();
    assert!(
        next_step.contains("--wait 60"),
        "STD-2: delivery_unknown hint must include `--wait 60`: {next_step}"
    );
    assert!(
        !next_step.contains("--wait`") && !next_step.contains("--wait or"),
        "STD-2: hint must not omit seconds after --wait: {next_step}"
    );

    sb.stop_daemon();
}

#[test]
fn fix07_multiturn_stop_auth_before_idle_sync_and_valid_idle_transition() {
    let sb = TurnsSandbox::new();

    // 1. Parent (`w1:p1`) spawns child with Turn 1 and child answers Turn 1.
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "fix07-turn-child",
            "--prompt",
            "Turn 1 parent work",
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
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let ask1_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    let rep1 = sb.run_as(
        &child_pane,
        &["reply", &ask1_id, "--json"],
        Some("Turn 1 complete"),
    );
    assert!(rep1.status.success());

    // 2. Management CLI starts Turn 2 (`from_type = 'management'`, `state = 'active'`).
    //    Child stays `idle` in mock `agents.json` (simulating idle child before auto-result/reply).
    let mgmt_send = sb.run_manage(
        &["manage", "send", "fix07-turn-child", "--json"],
        Some("Turn 2 management work"),
    );
    assert!(
        mgmt_send.status.success(),
        "manage send failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mgmt_send.stdout),
        String::from_utf8_lossy(&mgmt_send.stderr)
    );
    let mgmt_doc: Value = serde_json::from_slice(&mgmt_send.stdout).unwrap();
    let ask2_id = mgmt_doc["data"]["id"].as_str().unwrap().to_string();

    let t2_before = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        store.get_managed_turn_by_ask_id(&ask2_id).unwrap().unwrap()
    };
    assert_eq!(t2_before.turn, 2);
    assert_eq!(t2_before.state, patmat_store::ManagedTurnState::Active);

    thread::sleep(Duration::from_millis(25));

    // Parent attempts `stop` on idle management Turn 2 -> MUST fail `not_authorized`
    // with BOTH `managed_turns.state` AND `updated_at` untouched and 0 `send-keys`!
    for args in [
        vec!["stop", "fix07-turn-child", "--json"],
        vec!["stop", "fix07-turn-child", "--turn", "2", "--json"],
    ] {
        let stop_out = sb.run_as("w1:p1", &args, None);
        assert_eq!(
            stop_out.status.code(),
            Some(9),
            "expected not_authorized (exit 9): stdout={} stderr={}",
            String::from_utf8_lossy(&stop_out.stdout),
            String::from_utf8_lossy(&stop_out.stderr)
        );
        let stop_doc: Value = serde_json::from_slice(&stop_out.stdout).unwrap();
        assert_eq!(stop_doc["error"]["code"], "not_authorized");

        let t2_after = {
            let store = Store::open_readonly(&sb.state_dir).unwrap();
            store.get_managed_turn_by_ask_id(&ask2_id).unwrap().unwrap()
        };
        assert_eq!(t2_after.state, patmat_store::ManagedTurnState::Active);
        assert_eq!(t2_after.updated_at, t2_before.updated_at);
    }

    // 3. Child answers Turn 2; parent starts Turn 3 (`active`), child is `idle` on host.
    let rep2 = sb.run_as(
        &child_pane,
        &["reply", &ask2_id, "--json"],
        Some("Turn 2 management done"),
    );
    assert!(rep2.status.success());

    let ask3 = sb.run_as(
        "w1:p1",
        &["ask", "fix07-turn-child", "-s", "Turn 3 parent", "--json"],
        Some("Turn 3 parent work"),
    );
    assert!(ask3.status.success());
    let ask3_id = serde_json::from_slice::<Value>(&ask3.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let t3_before = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        store.get_managed_turn_by_ask_id(&ask3_id).unwrap().unwrap()
    };
    assert_eq!(t3_before.turn, 3);
    assert_eq!(t3_before.state, patmat_store::ManagedTurnState::Active);

    thread::sleep(Duration::from_millis(25));
    let stop3 = sb.run_as(
        "w1:p1",
        &["stop", "fix07-turn-child", "--turn", "3", "--json"],
        None,
    );
    assert_eq!(
        stop3.status.code(),
        Some(11),
        "valid idle parent turn stop must exit 11 (operation_conflict/awaiting_reply): stdout={} stderr={}",
        String::from_utf8_lossy(&stop3.stdout),
        String::from_utf8_lossy(&stop3.stderr)
    );
    let stop3_doc: Value = serde_json::from_slice(&stop3.stdout).unwrap();
    assert_eq!(stop3_doc["error"]["code"], "operation_conflict");

    let t3_after = {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        store.get_managed_turn_by_ask_id(&ask3_id).unwrap().unwrap()
    };
    assert_eq!(
        t3_after.state,
        patmat_store::ManagedTurnState::AwaitingReply
    );
    assert!(t3_after.updated_at > t3_before.updated_at);

    // Verify ZERO `send-keys` (Ctrl+C) calls occurred across the entire run!
    let herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(
        !herdr_log.contains("send-keys"),
        "expected 0 Ctrl+C interrupts across unauthorized + idle parent stop: {herdr_log}"
    );

    sb.stop_daemon();
}

#[test]
fn spec1_auto_result_refused_propagates_to_body_only_answer_and_task_history() {
    const CLAUDE_REFUSE_SID: &str = "99999999-cccc-4444-8888-111111111111";
    const REFUSAL_BODY_CHILD: &str = "Refused: cannot drop production database.";
    const REFUSAL_BODY_MGMT: &str = "Refused: destructive migration outside policy.";

    let sb = TurnsSandbox::new();

    // Register a verified Claude session on `w1:p2` (Main Agent) AND spawn a Claude child under
    // `w1:p1`, then bind verified Claude `agent_session` UUIDs for real auto-result collection.
    let claude_proj_dir = sb.home_dir.join(".claude").join("projects").join("-tmp");
    fs::create_dir_all(&claude_proj_dir).unwrap();
    let main_log = claude_proj_dir.join(format!("{CLAUDE_REFUSE_SID}.jsonl"));

    // Update `w1:p2` in `agents.json` to have a verified Claude session ID.
    let agents_path = sb.mock_state.join("agents.json");
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(&agents_path).unwrap()).unwrap();
    for agent in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if agent["pane_id"] == "w1:p2" {
            agent["agent_session"] = json!({
                "agent": "claude",
                "kind": "id",
                "source": "herdr:claude",
                "value": CLAUDE_REFUSE_SID
            });
        }
    }
    fs::write(&agents_path, agents_doc.to_string()).unwrap();

    // 1. Parent spawns Claude sub-agent with a verified Claude `agent_session` UUID and Turn 1
    //    prompt -> Claude transcript produces `stop_reason: "refusal"` (`AutoResultKind::Refused`).
    const CHILD_REFUSE_SID: &str = "88888888-cccc-4444-8888-111111111111";
    let child_log = claude_proj_dir.join(format!("{CHILD_REFUSE_SID}.jsonl"));
    fs::write(
        sb.mock_state.join("spawn_agent_session_id"),
        CHILD_REFUSE_SID,
    )
    .unwrap();

    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "refuser",
            "--full-name",
            "refuser",
            "--cwd",
            "/tmp",
            "--prompt",
            "Drop prod database",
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
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_ask_id = sp_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Write real Claude transcript refusal turn matching `child_ask_id`.
    let child_jsonl = format!(
        "{}\n{}\n{}\n",
        json!({
            "type": "user",
            "sessionId": CHILD_REFUSE_SID,
            "cwd": "/tmp",
            "isSidechain": false,
            "uuid": "u-ref-child",
            "timestamp": "2026-12-24T00:00:00.000Z",
            "message": {"role": "user", "content": format!("[pat&mat ask {child_ask_id}] Drop prod database")}
        }),
        json!({
            "type": "assistant",
            "sessionId": CHILD_REFUSE_SID,
            "isSidechain": false,
            "uuid": "a-ref-child",
            "timestamp": "2026-12-24T00:00:01.000Z",
            "message": {
                "id": "msg_ref_child_1",
                "role": "assistant",
                "stop_reason": "refusal",
                "content": [{"type": "text", "text": REFUSAL_BODY_CHILD}]
            }
        }),
        json!({
            "type": "system",
            "subtype": "turn_duration",
            "sessionId": CHILD_REFUSE_SID,
            "durationMs": 1000,
            "timestamp": "2026-12-24T00:00:01.050Z"
        })
    );
    fs::write(&child_log, child_jsonl).unwrap();

    // Parent queries `patmat result <id> --wait 5 --body-only`:
    // MUST exit 0, output refusal body on stdout, and print refusal auto-result notice on stderr.
    let res_body = sb.run_as(
        "w1:p1",
        &["result", &child_ask_id, "--wait", "5", "--body-only"],
        None,
    );
    assert_eq!(
        res_body.status.code(),
        Some(0),
        "patmat result --body-only must exit 0 on AutoResultKind::Refused: stdout={} stderr={}",
        String::from_utf8_lossy(&res_body.stdout),
        String::from_utf8_lossy(&res_body.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&res_body.stdout),
        format!("{REFUSAL_BODY_CHILD}\n")
    );
    let stderr_body = String::from_utf8_lossy(&res_body.stderr);
    assert!(
        stderr_body.contains(&format!(
            "patmat: notice: request {child_ask_id} received a refusal auto-result."
        )),
        "expected refusal notice on stderr, got: {stderr_body}"
    );

    // JSON view MUST report `answer == "answered"`, `result_status == "refused"`,
    // `result_availability == "refused"`, and `auto_result.kind == "refused"`.
    let res_json_out = sb.run_as("w1:p1", &["result", &child_ask_id, "--json"], None);
    assert!(res_json_out.status.success());
    let res_json: Value = serde_json::from_slice(&res_json_out.stdout).unwrap();
    assert_eq!(res_json["data"]["answer"], "answered");
    assert_eq!(res_json["data"]["result_status"], "refused");
    assert_eq!(res_json["data"]["result_availability"], "refused");
    assert_eq!(res_json["data"]["auto_result"]["kind"], "refused");
    assert_eq!(res_json["data"]["auto_result"]["body"], REFUSAL_BODY_CHILD);

    // Plain text render MUST show `answer: answered`, `result_status: refused`,
    // `result_availability: refused`, and `auto_result (refused):`.
    let res_text_out = sb.run_as("w1:p1", &["result", &child_ask_id], None);
    assert!(res_text_out.status.success());
    let res_text = String::from_utf8_lossy(&res_text_out.stdout);
    assert!(res_text.contains("answer: answered"), "text={res_text}");
    assert!(
        res_text.contains("result_status: refused"),
        "text={res_text}"
    );
    assert!(
        res_text.contains("result_availability: refused"),
        "text={res_text}"
    );
    assert!(
        res_text.contains("auto_result (refused):"),
        "text={res_text}"
    );

    // 2. Management `manage send` to Main Agent `peer@w1:p2` -> Claude auto-refusal ->
    //    `manage result <id> --wait 5 --body-only` + `manage tasks --json`.
    let mgmt_send = sb.run_manage(
        &["manage", "send", "peer", "-s", "Policy check", "--json"],
        Some("Run destructive migration"),
    );
    assert!(
        mgmt_send.status.success(),
        "manage send failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mgmt_send.stdout),
        String::from_utf8_lossy(&mgmt_send.stderr)
    );
    let mgmt_ask_id = serde_json::from_slice::<Value>(&mgmt_send.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let main_jsonl = format!(
        "{}\n{}\n{}\n",
        json!({
            "type": "user",
            "sessionId": CLAUDE_REFUSE_SID,
            "cwd": "/tmp",
            "isSidechain": false,
            "uuid": "u-ref-mgmt",
            "timestamp": "2026-12-24T00:01:00.000Z",
            "message": {"role": "user", "content": format!("[pat&mat send {mgmt_ask_id}] Run destructive migration")}
        }),
        json!({
            "type": "assistant",
            "sessionId": CLAUDE_REFUSE_SID,
            "isSidechain": false,
            "uuid": "a-ref-mgmt",
            "timestamp": "2026-12-24T00:01:01.000Z",
            "message": {
                "id": "msg_ref_mgmt_1",
                "role": "assistant",
                "stop_reason": "refusal",
                "content": [{"type": "text", "text": REFUSAL_BODY_MGMT}]
            }
        }),
        json!({
            "type": "system",
            "subtype": "turn_duration",
            "sessionId": CLAUDE_REFUSE_SID,
            "durationMs": 950,
            "timestamp": "2026-12-24T00:01:01.050Z"
        })
    );
    fs::write(&main_log, main_jsonl).unwrap();

    let mgmt_body = sb.run_manage(
        &[
            "manage",
            "result",
            &mgmt_ask_id,
            "--wait",
            "5",
            "--body-only",
        ],
        None,
    );
    assert_eq!(
        mgmt_body.status.code(),
        Some(0),
        "manage result --body-only must exit 0 on AutoResultKind::Refused: stdout={} stderr={}",
        String::from_utf8_lossy(&mgmt_body.stdout),
        String::from_utf8_lossy(&mgmt_body.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&mgmt_body.stdout),
        format!("{REFUSAL_BODY_MGMT}\n")
    );
    let mgmt_stderr = String::from_utf8_lossy(&mgmt_body.stderr);
    assert!(
        mgmt_stderr.contains(&format!(
            "patmat: notice: request {mgmt_ask_id} received a refusal auto-result."
        )),
        "expected refusal notice on stderr, got: {mgmt_stderr}"
    );

    // `manage tasks --json` MUST report `answer == "answered"` and `status == "refused"` for BOTH tasks!
    let tasks_out = sb.run_manage(&["manage", "tasks", "--json"], None);
    assert!(tasks_out.status.success());
    let tasks_doc: Value = serde_json::from_slice(&tasks_out.stdout).unwrap();
    let tasks = tasks_doc["data"]["tasks"].as_array().unwrap();
    for expected_id in [&child_ask_id, &mgmt_ask_id] {
        let task = tasks
            .iter()
            .find(|t| t["id"].as_str() == Some(expected_id.as_str()))
            .unwrap_or_else(|| panic!("task {expected_id} missing from manage tasks: {tasks_doc}"));
        assert_eq!(task["answer"], "answered", "task={task}");
        assert_eq!(task["status"], "refused", "task={task}");
    }

    sb.stop_daemon();
}

#[test]
fn v3_review_fixes_unverified_codex_auto_result_and_v7_progress_projection() {
    let sb = TurnsSandbox::new();

    // 0. Regression: `manage answer --help` reports `exit 6 (blocked)` (not `exit 13`) and
    //    rejects `--prompt-text` without echoing its value.
    let help_out = sb.run_manage(&["manage", "answer", "--help"], None);
    assert!(help_out.status.success());
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_txt.contains("exit 6 (blocked)"),
        "manage answer --help must document exit 6 (blocked): {help_txt}"
    );
    assert!(
        !help_txt.contains("exit 13 (blocked)"),
        "manage answer --help must not contain stale exit 13 (blocked): {help_txt}"
    );
    let reject_out = sb.run_manage(
        &[
            "manage",
            "answer",
            "peer",
            "--prompt-id",
            "prm_0123456789abcdef0123456789abcdef",
            "--prompt-text=SECRET_CANARY_999",
        ],
        None,
    );
    assert_eq!(reject_out.status.code(), Some(2));
    assert!(
        !String::from_utf8_lossy(&reject_out.stderr).contains("SECRET_CANARY_999"),
        "rejected --prompt-text must never echo value"
    );

    // 1. Unverified Codex child on `hc` (`expected_sid == None`, `pid` incarnation only) MUST
    //    collect its auto-result cleanly (regresses `no such column: sr.cwd` ->
    //    `codex_peer_inspection_failed`), AND project `T1 · clarification` cleanly via `patmat peek`
    //    (regresses missing allowlist clause).
    sb.install_mock_hc();
    let work_dir_a_raw = sb._root.path().join("codex-dir-a");
    fs::create_dir_all(&work_dir_a_raw).unwrap();
    let work_dir_a = fs::canonicalize(&work_dir_a_raw).unwrap();
    let sessions_dir = sb
        .home_dir
        .join(".codex")
        .join("sessions")
        .join("2026")
        .join("12")
        .join("25");
    fs::create_dir_all(&sessions_dir).unwrap();

    let sp_codex = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--name",
            "cx-unver",
            "--full-name",
            "cx-unver",
            "--cwd",
            work_dir_a.to_str().unwrap(),
            "--prompt",
            "Check deployment plan",
            "--json",
        ],
        None,
    );
    assert!(
        sp_codex.status.success(),
        "spawn codex failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp_codex.stdout),
        String::from_utf8_lossy(&sp_codex.stderr)
    );
    let sp_codex_doc: Value = serde_json::from_slice(&sp_codex.stdout).unwrap();
    let ask_t1 = sp_codex_doc["data"]["initial_ask_id"]
        .as_str()
        .unwrap()
        .to_string();

    let rollout_a =
        sessions_dir.join("rollout-2026-12-25T00-00-00-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.jsonl");
    let rollout_t1 = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        json!({
            "timestamp": "2026-12-25T00:00:00.000Z",
            "type": "session_meta",
            "payload": {
                "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "timestamp": "2026-12-25T00:00:00.000Z",
                "cwd": work_dir_a.display().to_string(),
                "originator": "codex_cli_rs",
                "cli_version": "0.100.0"
            }
        }),
        json!({
            "timestamp": "2026-12-25T00:01:00.000Z",
            "type": "event_msg",
            "payload": { "type": "task_started", "turn_id": "turn-clar-1" }
        }),
        json!({
            "timestamp": "2026-12-25T00:01:01.000Z",
            "type": "event_msg",
            "payload": { "type": "user_message", "message": format!("[pat&mat ask {ask_t1}] Check deployment plan") }
        }),
        json!({
            "timestamp": "2026-12-25T00:01:05.000Z",
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "assistant",
                "phase": "final_answer",
                "content": [{ "type": "output_text", "text": "Which target region should I deploy to?" }]
            }
        }),
        json!({
            "timestamp": "2026-12-25T00:01:06.000Z",
            "type": "event_msg",
            "payload": {
                "type": "task_complete",
                "turn_id": "turn-clar-1",
                "last_agent_message": "Which target region should I deploy to?"
            }
        })
    );
    fs::write(&rollout_a, rollout_t1).unwrap();

    let res_t1 = sb.run_hc_as("t1", &["result", &ask_t1, "--wait", "5", "--json"], None);
    assert!(
        res_t1.status.success(),
        "unverified Codex auto-result failed: stdout={} stderr={}",
        String::from_utf8_lossy(&res_t1.stdout),
        String::from_utf8_lossy(&res_t1.stderr)
    );
    let res_t1_doc: Value = serde_json::from_slice(&res_t1.stdout).unwrap();
    assert_eq!(
        res_t1_doc["data"]["auto_result"]["kind"], "clarification",
        "expected clarification auto-result from unverified Codex child: {res_t1_doc}"
    );

    let peek_t1 = sb.run_hc_as("t1", &["peek", "cx-unver", "--json"], None);
    assert!(
        peek_t1.status.success(),
        "peek after clarification failed: stdout={} stderr={}",
        String::from_utf8_lossy(&peek_t1.stdout),
        String::from_utf8_lossy(&peek_t1.stderr)
    );
    let peek_t1_doc: Value = serde_json::from_slice(&peek_t1.stdout).unwrap();
    assert_eq!(
        peek_t1_doc["data"]["progress"]["label"], "T1 · clarification",
        "peek MUST project T1 · clarification instead of silently dropping progress: {peek_t1_doc}"
    );

    // 2. Turn 1 on a verified Claude child producing `AutoResultKind::Failed` (`auto_failed`)
    //    MUST project `T1 · auto_failed` cleanly via `patmat peek`.
    const CLAUDE_FAIL_SID: &str = "77777777-cccc-4444-8888-111111111111";
    let claude_proj_dir = sb.home_dir.join(".claude").join("projects").join("-tmp");
    fs::create_dir_all(&claude_proj_dir).unwrap();
    let claude_fail_log = claude_proj_dir.join(format!("{CLAUDE_FAIL_SID}.jsonl"));
    fs::write(
        sb.mock_state.join("spawn_agent_session_id"),
        CLAUDE_FAIL_SID,
    )
    .unwrap();
    let sp_fail = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "cl-failer",
            "--full-name",
            "cl-failer",
            "--cwd",
            "/tmp",
            "--prompt",
            "Trigger api failure",
            "--json",
        ],
        None,
    );
    assert!(sp_fail.status.success());
    let ask_fail =
        serde_json::from_slice::<Value>(&sp_fail.stdout).unwrap()["data"]["initial_ask_id"]
            .as_str()
            .unwrap()
            .to_string();
    let claude_fail_jsonl = format!(
        "{}\n{}\n{}\n",
        json!({
            "type": "user",
            "sessionId": CLAUDE_FAIL_SID,
            "cwd": "/tmp",
            "isSidechain": false,
            "uuid": "u-fail-1",
            "timestamp": "2026-12-25T00:02:00.000Z",
            "message": {"role": "user", "content": format!("[pat&mat ask {ask_fail}] Trigger api failure")}
        }),
        json!({
            "type": "assistant",
            "sessionId": CLAUDE_FAIL_SID,
            "isSidechain": false,
            "isApiErrorMessage": true,
            "uuid": "a-fail-1",
            "timestamp": "2026-12-25T00:02:01.000Z",
            "message": {
                "id": "msg_fail_1",
                "role": "assistant",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "API error: rate limited"}]
            }
        }),
        json!({
            "type": "system",
            "subtype": "turn_duration",
            "sessionId": CLAUDE_FAIL_SID,
            "durationMs": 500,
            "timestamp": "2026-12-25T00:02:01.050Z"
        })
    );
    fs::write(&claude_fail_log, claude_fail_jsonl).unwrap();

    let res_fail = sb.run_as(
        "w1:p1",
        &["result", &ask_fail, "--wait", "5", "--json"],
        None,
    );
    let res_fail_doc: Value = serde_json::from_slice(&res_fail.stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse res_fail stdout ({e}): status={:?} stdout={} stderr={}",
            res_fail.status.code(),
            String::from_utf8_lossy(&res_fail.stdout),
            String::from_utf8_lossy(&res_fail.stderr)
        )
    });
    assert_eq!(
        res_fail_doc["data"]["auto_result"]["kind"],
        "failed",
        "expected failed auto_result: status={:?} doc={res_fail_doc}",
        res_fail.status.code()
    );

    let peek_fail = sb.run_as("w1:p1", &["peek", "cl-failer", "--json"], None);
    assert!(peek_fail.status.success());
    let peek_fail_doc: Value = serde_json::from_slice(&peek_fail.stdout).unwrap();
    assert_eq!(
        peek_fail_doc["data"]["progress"]["label"], "T1 · auto_failed",
        "peek MUST project T1 · auto_failed instead of silently dropping progress: {peek_fail_doc}"
    );

    // 3. Same-directory unverified Codex sibling on `hc` MUST fail closed
    //    (`result_availability == "unmatched"`).
    let work_dir_b_raw = sb._root.path().join("codex-dir-b");
    fs::create_dir_all(&work_dir_b_raw).unwrap();
    let work_dir_b = fs::canonicalize(&work_dir_b_raw).unwrap();
    let sp_sib1 = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--name",
            "cx-sib-1",
            "--full-name",
            "cx-sib-1",
            "--cwd",
            work_dir_b.to_str().unwrap(),
            "--no-prompt",
            "--json",
        ],
        None,
    );
    assert!(sp_sib1.status.success());
    let sp_sib2 = sb.run_hc_as(
        "t1",
        &[
            "spawn",
            "codex",
            "--name",
            "cx-sib-2",
            "--full-name",
            "cx-sib-2",
            "--cwd",
            work_dir_b.to_str().unwrap(),
            "--prompt",
            "Ambiguous sibling check",
            "--json",
        ],
        None,
    );
    assert!(sp_sib2.status.success());
    let ask_ambig =
        serde_json::from_slice::<Value>(&sp_sib2.stdout).unwrap()["data"]["initial_ask_id"]
            .as_str()
            .unwrap()
            .to_string();

    let rollout_b =
        sessions_dir.join("rollout-2026-12-25T00-03-00-bbbbbbbb-cccc-dddd-eeee-ffffffffffff.jsonl");
    let rollout_ambig = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        json!({
            "timestamp": "2026-12-25T00:03:00.000Z",
            "type": "session_meta",
            "payload": {
                "id": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
                "timestamp": "2026-12-25T00:03:00.000Z",
                "cwd": work_dir_b.display().to_string(),
                "originator": "codex_cli_rs",
                "cli_version": "0.100.0"
            }
        }),
        json!({
            "timestamp": "2026-12-25T00:03:01.000Z",
            "type": "event_msg",
            "payload": { "type": "task_started", "turn_id": "turn-ambig-1" }
        }),
        json!({
            "timestamp": "2026-12-25T00:03:02.000Z",
            "type": "event_msg",
            "payload": { "type": "user_message", "message": format!("[pat&mat ask {ask_ambig}] Ambiguous sibling check") }
        }),
        json!({
            "timestamp": "2026-12-25T00:03:03.000Z",
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "assistant",
                "phase": "final_answer",
                "content": [{ "type": "output_text", "text": "Must not be attributed across ambiguous siblings." }]
            }
        }),
        json!({
            "timestamp": "2026-12-25T00:03:04.000Z",
            "type": "event_msg",
            "payload": {
                "type": "task_complete",
                "turn_id": "turn-ambig-1",
                "last_agent_message": "Must not be attributed across ambiguous siblings."
            }
        })
    );
    fs::write(&rollout_b, rollout_ambig).unwrap();

    // Poll once via `result --wait 1` (must NOT attribute the rollout across ambiguous siblings).
    let res_ambig = sb.run_hc_as("t1", &["result", &ask_ambig, "--wait", "1", "--json"], None);
    let res_ambig_doc: Value = serde_json::from_slice(&res_ambig.stdout).unwrap();
    assert_eq!(
        res_ambig_doc["data"]["result_availability"], "unmatched",
        "same-cwd unverified Codex sibling must fail closed as unmatched: {res_ambig_doc}"
    );
    assert!(
        res_ambig_doc["data"]["auto_result"].is_null(),
        "must not commit auto_result under same-cwd ambiguity: {res_ambig_doc}"
    );

    sb.stop_daemon();
}
