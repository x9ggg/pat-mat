//! End-to-end Rust daemon integration tests for Issue #10 (`spawn` & `dismiss`; rulings Q3, Q4,
//! Q5, Q8, Q11, Q12, Q20, Q24, Q25).

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use patmat_proto::{MAX_FRAME_BYTES, PROTO_VERSION, read_frame, write_frame};
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

struct SpawnSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
}

impl SpawnSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm10-")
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
        SpawnSandbox {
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
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$state/agents.json")
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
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
        if [ -f "$state/gate_prompt" ]; then
          printf '%s\n' "$target" >"$state/entered_prompt"
          while [ ! -f "$state/release_prompt" ]; do
            sleep 0.02
          done
        fi
        jq -cn --arg p "$target" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
        if [ -f "$state/prompt_marks_working" ]; then
          tmp=$(mktemp)
          jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .agent_status = "working" else . end)' "$state/agents.json" >"$tmp"
          mv "$tmp" "$state/agents.json"
        fi
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        ;;
      read)
        target=$1
        if [ -f "$state/screen_${target}" ]; then
          cat "$state/screen_${target}"
        elif [ -f "$state/screen" ]; then
          cat "$state/screen"
        else
          printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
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
        tmp=$(mktemp)
        if [ -f "$state/omit_child_incarnation" ]; then
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, state_change_seq:1, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        elif [ -f "$state/spawn_codex_pre_turn1" ]; then
          tid=$(cat "$state/spawn_codex_pre_turn1")
          if [ -z "$tid" ]; then tid="term_${pane}"; fi
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg tid "$tid" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, terminal_id:$tid, agent_session:null, state_change_seq:1, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        elif [ -f "$state/spawn_malformed_session" ]; then
          bad_sess=$(cat "$state/spawn_malformed_session")
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --argjson bs "$bad_sess" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, terminal_id:"term_malformed", agent_session:$bs, state_change_seq:1, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        else
          jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" \
            '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, state_change_seq:1, agent_session:{value:("sess-"+$p), source:"herdr:agent_session"}, tokens:{}}]' \
            "$state/agents.json" >"$tmp"
        fi
        mv "$tmp" "$state/agents.json"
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
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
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
        write_exec(&self.bin_dir.join("herdr"), script);
    }

    fn install_mock_hc(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s | hc_term=%s | hc_scope=%s\n' "$*" "${HC_TERMINAL_ID:-}" "${HC_SCOPE:-}" >>"$state/hc.log"
case "${1:-}" in
  connect)
    cat >/dev/null
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    if [ "$addr" = "t2" ] && [ -f "$state/swap_t2_on_second_get" ]; then
      cnt=$(cat "$state/get_t2_count" 2>/dev/null || echo 0)
      cnt=$((cnt + 1))
      printf '%s\n' "$cnt" >"$state/get_t2_count"
      if [ "$cnt" -ge 2 ]; then
        cat "$state/swap_t2_on_second_get"
        exit 0
      fi
    fi
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0] // empty' "$state/terminals.json")
    if [ -z "$out" ]; then
      printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
    ;;
  send)
    addr=$2; text=$3
    jq -cn --arg p "$addr" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
    printf '{"started":true}\n'
    ;;
  label)
    printf '{"ok":true}\n'
    ;;
  run)
    shift
    name=""; cwd=""; labels="{}"
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) name=$2; shift 2 ;;
        --cwd) cwd=$2; shift 2 ;;
        --label)
          kv=$2; k=${kv%%=*}; v=${kv#*=}
          labels=$(jq -cn --argjson o "$labels" --arg k "$k" --arg v "$v" '$o + {($k): $v}')
          shift 2 ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    kind=${1:-}
    seq=$(cat "$state/hc_seq" 2>/dev/null || echo 0)
    seq=$((seq + 1))
    printf '%s\n' "$seq" >"$state/hc_seq"
    addr="t$((90 + seq))"
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg c "$cwd" --arg k "$kind" \
      --argjson l "$labels" --arg parent "${HC_TERMINAL_ID:-}" --argjson pid "$((6000 + seq))" --argjson cms "$((1700000000000 + seq))" \
      '.result.terminals += [{address:$a, name:$n, state:"live", reported:true, turn:1, pid:$pid, created_ms:$cms, parent:$parent, cwd:$c, foreground:{name:$k, cwd:$c}, status:{app:$k, state:"idle"}, labels:$l}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  wait)
    printf '{"ok":true}\n'
    ;;
  kill)
    addr=$2
    if [ ! -f "$state/kill_leaves_live" ]; then
      tmp=$(mktemp)
      jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .state = "exited" else . end)' "$state/terminals.json" >"$tmp"
      mv "$tmp" "$state/terminals.json"
    fi
    printf '{"ok":true}\n'
    ;;
  rm)
    addr=$2
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(select(.address != $a))' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("hc"), script);
    }

    fn rpc_call(&self, req: &Value) -> Value {
        self.rpc_call_with_timeout(req, None)
    }

    fn rpc_call_with_timeout(&self, req: &Value, timeout: Option<Duration>) -> Value {
        let stream = UnixStream::connect(&self.socket_path).unwrap();
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        let mut w = BufWriter::new(stream.try_clone().unwrap());
        let mut r = BufReader::new(stream);
        let hello = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello",
            "params": {
                "proto": PROTO_VERSION,
                "client_version": "0.1.0",
                "client_kind": "cli",
            }
        });
        write_frame(&mut w, &serde_json::to_vec(&hello).unwrap()).unwrap();
        let _hello_resp = read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap();
        write_frame(&mut w, &serde_json::to_vec(req).unwrap()).unwrap();
        let resp_bytes = read_frame(&mut r, MAX_FRAME_BYTES)
            .expect("IPC response must arrive within timeout without deadlocking")
            .unwrap();
        serde_json::from_slice(&resp_bytes).unwrap()
    }

    fn stop_daemon(&self) {
        for _ in 0..10 {
            let stop_out = self.cmd(&["daemon", "stop"]).output();
            if matches!(stop_out, Ok(ref o) if o.status.success()) {
                return;
            }
            if !self.socket_path.exists() {
                if !self.state_dir.join("daemon.lock").exists() {
                    return;
                }
                thread::sleep(std::time::Duration::from_millis(50));
                let _ = self.cmd(&["daemon", "stop"]).output();
                return;
            }
            thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

impl Drop for SpawnSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn spawn_operation_id_is_idempotent_on_replay_and_rejects_conflict() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
            {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp","tab_id":"t1","agent_session":{"value":"sess-web","source":"herdr:agent_session"},"tokens":{"name":"web"}}
        ]}}"#,
    )
    .unwrap();

    // Auto-start daemon via `who`
    let boot = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(boot.status.success());

    let my_pid = std::process::id();
    let op_id = "op_11111111111111111111111111111111";
    let spawn_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "spawn",
        "params": {
            "operation_id": op_id,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "cwd": "/tmp",
                "pid": my_pid
            },
            "args": {
                "kind": "claude",
                "full_name": "idem-child",
                "cwd": "/tmp"
            }
        }
    });

    // 1. First spawn succeeds and creates w1:p91.
    let r1 = sb.rpc_call(&spawn_req);
    assert_eq!(r1["result"]["full_name"], "idem-child");
    let cid1 = r1["result"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(r1["result"]["pane_id"], "w1:p91");

    // 2. Exact replay with same operation_id returns identical result WITHOUT calling `tab create` again!
    let r2 = sb.rpc_call(&spawn_req);
    assert_eq!(r2["result"]["child_instance_id"], cid1);
    assert_eq!(r2["result"]["pane_id"], "w1:p91");
    let log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    let tab_creates = log.lines().filter(|l| l.starts_with("tab create")).count();
    assert_eq!(tab_creates, 1, "idempotent replay must not spawn twice");

    // 3. Reusing same operation_id with different arguments returns `operation_conflict` (exit 11).
    let conflict_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "spawn",
        "params": {
            "operation_id": op_id,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "cwd": "/tmp",
                "pid": my_pid
            },
            "args": {
                "kind": "codex",
                "full_name": "other-child",
                "cwd": "/tmp"
            }
        }
    });
    let r3 = sb.rpc_call(&conflict_req);
    assert_eq!(r3["error"]["data"]["code"], "operation_conflict");
    assert_eq!(r3["error"]["data"]["exit_code"], 11);
}

#[test]
fn herdr_not_ready_spawn_records_ownership_and_missing_incarnation_fails_closed() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
            {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp","tab_id":"t1","agent_session":{"value":"sess-web","source":"herdr:agent_session"},"tokens":{"name":"web"}},
            {"pane_id":"w1:p2","name":"unverif","agent":"claude","agent_status":"working","cwd":"/tmp","tab_id":"t2","tokens":{"name":"unverif"}}
        ]}}"#,
    )
    .unwrap();

    // 1. Caller without incarnation evidence -> identity_unverified (exit 9).
    let unv = sb
        .cmd(&["spawn", "claude", "--cwd", "/tmp", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .output()
        .unwrap();
    assert_eq!(unv.status.code(), Some(9));
    let unv_doc: Value = serde_json::from_slice(&unv.stdout).unwrap();
    assert_eq!(unv_doc["error"]["code"], "identity_unverified");

    // 2. `agent_not_ready` on herdr returns readiness="blocked", preserves authoritative ownership,
    //    so parent can dismiss it later!
    fs::write(sb.mock_state.join("start_not_ready"), "1").unwrap();
    let blk = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "blocked-child",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        blk.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&blk.stderr)
    );
    let blk_doc: Value = serde_json::from_slice(&blk.stdout).unwrap();
    assert_eq!(blk_doc["ok"], true);
    assert_eq!(blk_doc["data"]["readiness"], "blocked");
    assert!(
        blk_doc["data"]["message"]
            .as_str()
            .unwrap()
            .contains("confirmation prompt")
    );

    // Parent can dismiss the blocked child.
    let dis = sb
        .cmd(&["dismiss", "blocked-child", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(dis.status.success());

    // 3. Child created without incarnation -> identity_unverified (exit 9) reporting created address.
    fs::remove_file(sb.mock_state.join("start_not_ready")).unwrap();
    fs::write(sb.mock_state.join("omit_child_incarnation"), "1").unwrap();
    let no_inc = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "noinc-child",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(no_inc.status.code(), Some(9));
    let no_inc_doc: Value = serde_json::from_slice(&no_inc.stdout).unwrap();
    assert_eq!(no_inc_doc["error"]["code"], "identity_unverified");
    assert!(
        no_inc_doc["error"]["target"]
            .as_str()
            .unwrap()
            .starts_with("w1:p")
    );
}

#[test]
fn hc_dismiss_refuses_rm_when_kill_does_not_terminate_child() {
    let sb = SpawnSandbox::new();
    sb.install_mock_hc();
    fs::write(
        sb.mock_state.join("terminals.json"),
        r#"{"result":{"terminals":[
            {"address":"t1","name":"app","state":"live","reported":true,"turn":1,"pid":3001,"created_ms":1700000000001,"cwd":"/tmp","foreground":{"name":"claude","cwd":"/tmp"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"app"}}
        ]}}"#,
    )
    .unwrap();

    let sp = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "stubborn",
            "--json",
        ])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(
        sp.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&sp.stderr)
    );

    // Simulate `hc kill` returning ok while terminal remains `state == "live"`:
    // daemon MUST return `operation_unknown` (exit 7) and MUST NOT call `hc rm` on a live terminal!
    fs::write(sb.mock_state.join("kill_leaves_live"), "1").unwrap();
    fs::write(sb.mock_state.join("hc.log"), "").unwrap();

    let dis = sb
        .cmd(&["dismiss", "stubborn", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert_eq!(dis.status.code(), Some(7));
    let dis_doc: Value = serde_json::from_slice(&dis.stdout).unwrap();
    assert_eq!(dis_doc["error"]["code"], "operation_unknown");

    let log = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap();
    assert!(log.contains("kill t91"));
    assert!(
        !log.contains("rm t91"),
        "hc rm must NOT run when termination was not confirmed"
    );
}

#[test]
fn mf04_hc_dismiss_refuses_to_kill_child_that_reverted_to_shell() {
    let sb = SpawnSandbox::new();
    // Custom mock `hc` that reports t91 live as claude during `connect` (roster) but reverted to
    // `zsh` (keeping same pid/created_ms + status.app!) during pre-closure `hc get t91`!
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/hc.log"
case "${1:-}" in
  connect)
    cat >/dev/null
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    if [ "$addr" = "t91" ] && [ -f "$state/flip_child_to_shell" ]; then
      printf '{"address":"t91","name":"child-sh","state":"live","reported":true,"turn":1,"pid":7001,"created_ms":1700000001000,"parent":"t1","cwd":"/tmp","foreground":{"name":"zsh","cwd":"/tmp"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"child-sh"}}\n'
      exit 0
    fi
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0] // empty' "$state/terminals.json")
    if [ -z "$out" ]; then
      printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
    ;;
  run)
    shift
    name="" cwd=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) name=$2; shift 2 ;;
        --cwd) cwd=$2; shift 2 ;;
        --label) shift 2 ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    kind=${1:-claude}
    tmp=$(mktemp)
    jq --arg a "t91" --arg n "$name" --arg c "$cwd" --arg k "$kind" --arg p "${HC_TERMINAL_ID:-}" \
      '.result.terminals += [{address:$a,name:$n,state:"live",reported:true,turn:1,pid:7001,created_ms:1700000001000,parent:$p,cwd:$c,foreground:{name:$k,cwd:$c},status:{app:$k,state:"idle"},labels:{"patmat.name":$n}}]' \
      "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"t91"}\n'
    ;;
  wait|kill|rm)
    printf '{"ok":true}\n'
    ;;
esac
"#;
    let p = sb.bin_dir.join("hc");
    fs::write(&p, script).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        sb.mock_state.join("terminals.json"),
        r#"{"result":{"terminals":[
            {"address":"t1","name":"app","state":"live","reported":true,"turn":1,"pid":3001,"created_ms":1700000000001,"cwd":"/tmp","foreground":{"name":"claude","cwd":"/tmp"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"app"}}
        ]}}"#,
    )
    .unwrap();

    let sp = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "child-sh",
            "--json",
        ])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(sp.status.success());

    // Flip `hc get t91` to return foreground=zsh with identical pid/created_ms + status.app!
    fs::write(sb.mock_state.join("flip_child_to_shell"), "1").unwrap();
    fs::write(sb.mock_state.join("hc.log"), "").unwrap();

    let dis = sb
        .cmd(&["dismiss", "child-sh", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert_eq!(
        dis.status.code(),
        Some(9),
        "reverted-to-shell child must be rejected with stale_instance (exit 9); stdout={}",
        String::from_utf8_lossy(&dis.stdout)
    );
    let dis_doc: Value = serde_json::from_slice(&dis.stdout).unwrap();
    assert_eq!(dis_doc["error"]["code"], "stale_instance");
    let log = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap();
    assert!(
        !log.contains("kill t91"),
        "MUST NOT run hc kill on a plain shell: {log}"
    );
}

#[test]
fn mf15_and_mf19b_spawn_dismiss_operation_validation_failed_replay_relative_cwd_and_tabs() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    let workdir = sb._root.path().join("agent-workdir");
    fs::create_dir_all(&workdir).unwrap();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "claude",
                        "agent_status": "working", "cwd": workdir.to_string_lossy(),
                        "tab_id": "t1",
                        "agent_session": {"value": "sess-web", "source": "herdr:agent_session"},
                        "tokens": {"name": "web"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "peer", "agent": "claude",
                        "agent_status": "idle", "cwd": "/tmp",
                        "tab_id": "t2",
                        "agent_session": {"value": "sess-peer", "source": "herdr:agent_session"},
                        "tokens": {"name": "peer"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // Start daemon.
    let who = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(who.status.success());

    let call = |method: &str, params: Value| -> Value {
        sb.rpc_call(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": method,
            "params": params
        }))
    };

    // 1. MF-15: Invalid operation_id rejected on both spawn and dismiss (exit 2).
    let bad_sp = call(
        "spawn",
        json!({
            "operation_id": "not-a-valid-op-id",
            "caller": {"host": "herdr", "pane_id": "w1:p1", "cwd": workdir.to_string_lossy()},
            "args": {"kind": "claude"}
        }),
    );
    assert_eq!(bad_sp["error"]["data"]["code"], "invalid_argument");

    let bad_dis = call(
        "dismiss",
        json!({
            "operation_id": "not-a-valid-op-id",
            "caller": {"host": "herdr", "pane_id": "w1:p1"},
            "args": {"full_name": "peer", "force": false}
        }),
    );
    assert_eq!(bad_dis["error"]["data"]["code"], "invalid_argument");

    // 2. MF-15 (relative caller.cwd) + MF-19b (tabs in --name / --role):
    //    caller.cwd is relative ("tmp"), so `--cwd "."` MUST fall back to absolute `agent_cwd`
    //    (workdir), NOT daemon's `/`; `--name "\t "` collapses to empty (no tab label) and
    //    `--role "a\t\tb "` normalizes to `"a b"`.
    let sp_op = "op_55555555555555555555555555555555";
    let sp_res = call(
        "spawn",
        json!({
            "operation_id": sp_op,
            "caller": {"host": "herdr", "pane_id": "w1:p1", "cwd": "tmp"},
            "args": {
                "kind": "claude",
                "full_name": "tab-child",
                "name": "\t ",
                "role": "  a\t\tb  ",
                "cwd": "."
            }
        }),
    );
    assert!(sp_res.get("result").is_some(), "spawn failed: {sp_res}");
    let canon_workdir = fs::canonicalize(&workdir).unwrap();
    assert_eq!(
        sp_res["result"]["cwd"].as_str().unwrap(),
        canon_workdir.to_string_lossy(),
        "relative caller.cwd must be ignored in favor of absolute agent_cwd"
    );
    assert_eq!(sp_res["result"]["display_name"], "tab-child");
    let log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    assert!(
        log.contains("role=a b"),
        "tabs in role must collapse to single space: {log}"
    );
    assert!(!log.contains('\t'), "must not emit raw tabs to host: {log}");

    // 3. MF-15: Replaying a FAILED dismiss operation returns the persisted `not_parent` error
    //    (NOT `operation_unknown`)!
    let fail_dis_op = "op_66666666666666666666666666666666";
    let fail_dis_params = json!({
        "operation_id": fail_dis_op,
        "caller": {"host": "herdr", "pane_id": "w1:p1"},
        "args": {"full_name": "peer", "force": false}
    });
    let d1 = call("dismiss", fail_dis_params.clone());
    assert_eq!(d1["error"]["data"]["code"], "not_parent");
    let d2 = call("dismiss", fail_dis_params);
    assert_eq!(
        d2["error"]["data"]["code"], "not_parent",
        "replaying failed dismiss must return recorded error, not operation_unknown: {d2}"
    );

    // 4. MF-15: Replaying a COMPLETED dismiss after the child is already closed returns the
    //    recorded DismissResult (NOT `target_not_found`)!
    let ok_dis_op = "op_77777777777777777777777777777777";
    let ok_dis_params = json!({
        "operation_id": ok_dis_op,
        "caller": {"host": "herdr", "pane_id": "w1:p1"},
        "args": {"full_name": "tab-child", "force": false}
    });
    let dc1 = call("dismiss", ok_dis_params.clone());
    assert!(dc1.get("result").is_some(), "dismiss failed: {dc1}");
    let dc2 = call("dismiss", ok_dis_params);
    assert_eq!(dc2["result"], dc1["result"]);
}

fn wait_for_file(path: &Path, timeout: Duration, label: &str) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        thread::sleep(Duration::from_millis(15));
    }
}

fn count_log_prefix(log_path: &Path, prefix: &str) -> usize {
    fs::read_to_string(log_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with(prefix))
        .count()
}

fn wait_for_log_prefix_count(log_path: &Path, prefix: &str, min_count: usize, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if count_log_prefix(log_path, prefix) >= min_count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {prefix} count >= {min_count} (current={})",
            count_log_prefix(log_path, prefix)
        );
        thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn f6_barrier_ask_enters_delivery_first_dismiss_waits_sees_working_and_rejects() {
    let sb = Arc::new(SpawnSandbox::new());
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
            {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp","tab_id":"t1","agent_session":{"value":"sess-web","source":"herdr:agent_session"},"tokens":{"name":"web"}}
        ]}}"#,
    )
    .unwrap();

    // Parent spawns idle child `bchild` at `w1:p91`.
    let sp = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "bchild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        sp.status.success(),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stderr)
    );

    // Arm barrier on `agent prompt`: `ask` enters delivery (holding `child_rec.instance_id` lock)
    // and flips `w1:p91` to `working` on release.
    fs::write(sb.mock_state.join("gate_prompt"), "1").unwrap();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    let sb_ask = Arc::clone(&sb);
    let ask_handle = thread::spawn(move || {
        sb_ask.run_with_stdin(
            &["ask", "bchild", "--json"],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
            "run full test suite",
        )
    });

    // 1. Deterministically wait until `ask` is inside `agent prompt` holding the instance lock.
    wait_for_file(
        &sb.mock_state.join("entered_prompt"),
        Duration::from_secs(20),
        "ask entering gated prompt",
    );

    let log_path = sb.mock_state.join("herdr.log");
    let lists_before_dismiss = count_log_prefix(&log_path, "agent list");
    let gets_before_dismiss = count_log_prefix(&log_path, "agent get w1:p91");

    // 2. Start `dismiss bchild` (no `--force`) while `ask` holds the unified `instance_id` lock.
    let sb_dis = Arc::clone(&sb);
    let dis_handle = thread::spawn(move || {
        sb_dis
            .cmd(&["dismiss", "bchild", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .output()
            .unwrap()
    });

    // Wait until `dismiss` finishes its two pre-lock `agent list` calls (identify_caller + roster
    // target resolution, where `bchild` still appeared `idle`) and parks on `instance_locks`.
    wait_for_log_prefix_count(
        &log_path,
        "agent list",
        lists_before_dismiss + 2,
        Duration::from_secs(20),
    );
    thread::sleep(Duration::from_millis(80));

    // While `ask` still holds the lock, `dismiss` MUST NOT inspect or close `w1:p91`!
    assert_eq!(
        count_log_prefix(&log_path, "agent get w1:p91"),
        gets_before_dismiss,
        "F6: dismiss must block on unified instance_id lock before pre-closure inspect"
    );
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // 3. Release `ask`; child becomes `working`, lock releases, `dismiss` inspects -> `child_working`!
    fs::write(sb.mock_state.join("release_prompt"), "1").unwrap();

    let ask_out = ask_handle.join().unwrap();
    let dis_out = dis_handle.join().unwrap();
    assert!(
        ask_out.status.success(),
        "ask must succeed: {}",
        String::from_utf8_lossy(&ask_out.stdout)
    );
    assert_eq!(
        dis_out.status.code(),
        Some(11),
        "dismiss must reject working child (exit 11): {}",
        String::from_utf8_lossy(&dis_out.stdout)
    );
    let dis_doc: Value = serde_json::from_slice(&dis_out.stdout).unwrap();
    assert_eq!(dis_doc["error"]["code"], "child_working");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);
}

#[test]
fn f6_barrier_dismiss_finishes_first_subsequent_ask_and_tell_never_deliver() {
    let sb = Arc::new(SpawnSandbox::new());
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
            {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp","tab_id":"t1","agent_session":{"value":"sess-web","source":"herdr:agent_session"},"tokens":{"name":"web"}}
        ]}}"#,
    )
    .unwrap();

    let sp = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "dchild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(sp.status.success());

    // Arm barrier on close so `dismiss` holds `child_rec.instance_id` lock before deleting child.
    fs::write(sb.mock_state.join("gate_close"), "1").unwrap();

    let sb_dis = Arc::clone(&sb);
    let dis_handle = thread::spawn(move || {
        sb_dis
            .cmd(&["dismiss", "dchild", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .output()
            .unwrap()
    });
    wait_for_file(
        &sb.mock_state.join("entered_close"),
        Duration::from_secs(20),
        "dismiss entering gated close",
    );

    let log_path = sb.mock_state.join("herdr.log");
    let lists_before_senders = count_log_prefix(&log_path, "agent list");

    // Start concurrent `ask` and `tell` while `dismiss` holds the instance lock (child still
    // visible in `agents.json` until `release_close`).
    let sb_ask = Arc::clone(&sb);
    let ask_handle = thread::spawn(move || {
        sb_ask.run_with_stdin(
            &["ask", "dchild", "--json"],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
            "must never deliver",
        )
    });
    let sb_tell = Arc::clone(&sb);
    let tell_handle = thread::spawn(move || {
        sb_tell.run_with_stdin(
            &["tell", "dchild", "--json"],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
            "notice must never deliver",
        )
    });

    // Both `ask` and `tell` perform 2 pre-lock `agent list` calls each, then block on `instance_locks`.
    wait_for_log_prefix_count(
        &log_path,
        "agent list",
        lists_before_senders + 4,
        Duration::from_secs(20),
    );
    thread::sleep(Duration::from_millis(80));
    assert!(
        !sb.mock_state.join("deliveries").exists(),
        "F6: ask/tell must block on unified instance_id lock while dismiss is closing"
    );

    // Release close: `dismiss` removes `dchild` and marks instance ended in SQLite.
    fs::write(sb.mock_state.join("release_close"), "1").unwrap();

    let dis_out = dis_handle.join().unwrap();
    let ask_out = ask_handle.join().unwrap();
    let tell_out = tell_handle.join().unwrap();
    assert!(
        dis_out.status.success(),
        "dismiss failed: {}",
        String::from_utf8_lossy(&dis_out.stdout)
    );
    assert_eq!(ask_out.status.code(), Some(9));
    assert_eq!(tell_out.status.code(), Some(9));
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let tell_doc: Value = serde_json::from_slice(&tell_out.stdout).unwrap();
    assert_eq!(ask_doc["error"]["code"], "stale_instance");
    assert_eq!(tell_doc["error"]["code"], "stale_instance");
    assert!(
        !sb.mock_state.join("deliveries").exists(),
        "closed child MUST receive 0 deliveries"
    );
}

#[test]
fn f6_barrier_manage_ask_and_reply_notification_share_dismiss_exclusion() {
    let sb = Arc::new(SpawnSandbox::new());
    sb.install_mock_herdr();

    let sock_main = sb.home_dir.join("herdr-main.sock");
    fs::write(&sock_main, "").unwrap();
    let canon_sock = fs::canonicalize(&sock_main)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(
        sb.mock_state.join("sessions.json"),
        json!({
            "sessions": [
                {"name": "main", "running": true, "socket_path": canon_sock}
            ]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        sb.state_dir.join("test_auth_policy.json"),
        json!({"mode": "approve"}).to_string(),
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
            {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp","tab_id":"t1","agent_session":{"value":"sess-web","source":"herdr:agent_session"},"tokens":{"name":"web"}},
            {"pane_id":"w1:p2","name":"peer","agent":"claude","agent_status":"idle","cwd":"/tmp","tab_id":"t2","agent_session":{"value":"sess-peer","source":"herdr:agent_session"},"tokens":{"name":"peer"}}
        ]}}"#,
    )
    .unwrap();

    // Part A: ADR 0006 still blocks ordinary peer `ask mchild` with exit 9 (`not_authorized`) and
    //         0 deliveries, while Phase 3 (#43) full management CLI `manage ask mchild` shares the
    //         unified `instance_id` lock exclusion with `dismiss` -> `dismiss` waits on the lock
    //         (`tab close == 0`), then rejects with `not_authorized` (exit 9) because Turn 1 is now
    //         owned by management!
    let sp_m = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "mchild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &canon_sock)
        .output()
        .unwrap();
    assert!(sp_m.status.success());

    let blocked_peer = sb.run_with_stdin(
        &["ask", "mchild", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p2"),
            ("HERDR_SOCKET_PATH", &canon_sock),
        ],
        "audit schema",
    );
    assert_eq!(blocked_peer.status.code(), Some(9));
    let blocked_peer_doc: Value = serde_json::from_slice(&blocked_peer.stdout).unwrap();
    assert_eq!(blocked_peer_doc["error"]["code"], "not_authorized");

    fs::write(sb.mock_state.join("gate_prompt"), "1").unwrap();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    let sb_mgr = Arc::clone(&sb);
    let mgr_handle = thread::spawn(move || {
        sb_mgr.run_with_stdin(&["manage", "ask", "mchild", "--json"], &[], "audit schema")
    });
    wait_for_file(
        &sb.mock_state.join("entered_prompt"),
        Duration::from_secs(20),
        "manage ask entering gated prompt",
    );

    let log_path = sb.mock_state.join("herdr.log");
    let lists_before = count_log_prefix(&log_path, "agent list");

    let sb_dis_m = Arc::clone(&sb);
    let sock_for_dis = canon_sock.clone();
    let dis_m_handle = thread::spawn(move || {
        sb_dis_m
            .cmd(&["dismiss", "mchild", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("HERDR_SOCKET_PATH", &sock_for_dis)
            .output()
            .unwrap()
    });
    wait_for_log_prefix_count(
        &log_path,
        "agent list",
        lists_before + 2,
        Duration::from_secs(20),
    );
    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        count_log_prefix(&log_path, "tab close"),
        0,
        "F6: dismiss must wait for manage ask on unified instance_id lock"
    );

    fs::write(sb.mock_state.join("release_prompt"), "1").unwrap();
    let mgr_out = mgr_handle.join().unwrap();
    let dis_m_out = dis_m_handle.join().unwrap();
    assert!(
        mgr_out.status.success(),
        "manage ask failed: {}",
        String::from_utf8_lossy(&mgr_out.stdout)
    );
    assert_eq!(dis_m_out.status.code(), Some(9));
    let dis_m_doc: Value = serde_json::from_slice(&dis_m_out.stdout).unwrap();
    assert_eq!(dis_m_doc["error"]["code"], "not_authorized");

    // Clean prompt gate files before Part B.
    let _ = fs::remove_file(sb.mock_state.join("gate_prompt"));
    let _ = fs::remove_file(sb.mock_state.join("entered_prompt"));
    let _ = fs::remove_file(sb.mock_state.join("release_prompt"));
    let _ = fs::remove_file(sb.mock_state.join("prompt_marks_working"));

    // Part B: ADR 0006 rejects new outbound `rchild -> ask peer` with exit 9 (`not_authorized`),
    // while historical legitimate asks STILL accept `reply`, AND `reply` notification shares the
    // unified `instance_id` lock exclusion with `dismiss` (0 deliveries after dismiss)!
    let sp_r = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "rchild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &canon_sock)
        .output()
        .unwrap();
    assert!(sp_r.status.success());
    let sp_r_doc: Value = serde_json::from_slice(&sp_r.stdout).unwrap();
    let rchild_pane = sp_r_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let rchild_inst_id = sp_r_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let session_id = sp_r_doc["data"]["session_id"].as_str().unwrap().to_string();

    // New outbound ask from sub-agent `rchild` MUST be rejected (ADR 0006, exit 9).
    let blocked_child_ask = sb.run_with_stdin(
        &["ask", "peer", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", &rchild_pane),
            ("HERDR_SOCKET_PATH", &canon_sock),
        ],
        "please confirm",
    );
    assert_eq!(blocked_child_ask.status.code(), Some(9));
    let blocked_child_doc: Value = serde_json::from_slice(&blocked_child_ask.stdout).unwrap();
    assert_eq!(blocked_child_doc["error"]["code"], "not_authorized");

    // Seed a pre-existing historical ask from `rchild` -> `peer` directly in SQLite (simulating
    // a pre-upgrade ask) so we verify BOTH AC1 (historical `reply` preserved) AND F6 (`reply`
    // notification shares `rchild`'s unified `instance_id` lock with `dismiss`).
    let _who_peer = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &canon_sock)
        .output()
        .unwrap();
    let ask_id = "rchild-11112222333344445555666677778888".to_string();
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let peer_inst = store
            .get_live_instance_on_pane(&session_id, "w1:p2")
            .unwrap()
            .expect("peer instance reconciled");
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let hist_op = "op_f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6";
        let expires_ms = now_ms + 86_400_000;
        let from_addr = format!("rchild@{rchild_pane}");
        let peer_id = &peer_inst.instance_id;
        store
            .connection()
            .execute_batch(&format!(
                "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
                 VALUES ('{hist_op}', '{rchild_inst_id}', 'ask', 'hist', 'completed', '{ask_id}', NULL, {now_ms}, {now_ms});
                 INSERT INTO asks (
                    id, operation_id, from_type, from_id, from_connection_id, from_conversation_id,
                    from_address, from_session_id, from_pane_id, to_instance_id, to_session_id,
                    to_pane_id, to_address, subject, subject_source, body, created_at, expires_at,
                    execution, execution_evidence_json, acceptance
                 ) VALUES ('{ask_id}', '{hist_op}', 'agent', '{rchild_inst_id}', NULL, NULL, '{from_addr}', '{session_id}', '{rchild_pane}', '{peer_id}', '{session_id}', 'w1:p2', 'peer@w1:p2', 'hist', 'explicit', 'please confirm', {now_ms}, {expires_ms}, 'started', NULL, 'unverified');
                 INSERT INTO deliveries (message_id, operation_id, message_kind, target_instance_id, state, host_code, evidence_json, started_at, finished_at)
                 VALUES ('{ask_id}', '{hist_op}', 'ask', '{peer_id}', 'delivered', NULL, NULL, {now_ms}, {now_ms});"
            ))
            .unwrap();
    }

    // Clear prior deliveries so we can assert ZERO notification deliveries to `rchild`.
    let _ = fs::remove_file(sb.mock_state.join("deliveries"));
    fs::write(sb.mock_state.join("gate_close"), "1").unwrap();

    let sb_dis_r = Arc::clone(&sb);
    let sock_for_dis_r = canon_sock.clone();
    let dis_r_handle = thread::spawn(move || {
        sb_dis_r
            .cmd(&["dismiss", "rchild", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("HERDR_SOCKET_PATH", &sock_for_dis_r)
            .output()
            .unwrap()
    });
    wait_for_file(
        &sb.mock_state.join("entered_close"),
        Duration::from_secs(20),
        "dismiss rchild entering gated close",
    );

    let sb_rep = Arc::clone(&sb);
    let sock_for_rep = canon_sock.clone();
    let ask_id_for_rep = ask_id.clone();
    let rep_handle = thread::spawn(move || {
        sb_rep.run_with_stdin(
            &["reply", "--re", &ask_id_for_rep, "--json"],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p2"),
                ("HERDR_SOCKET_PATH", &sock_for_rep),
            ],
            "confirmed",
        )
    });

    // Wait deterministically until the reply is durably committed in SQLite (proving `handle_reply`
    // has entered `attempt_agent_notification` and is parked on `rchild`'s `instance_id` lock).
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(store) = Store::open(&sb.state_dir, 0) {
            if let Ok(Some(rec)) = store.get_ask_record(&ask_id) {
                if rec.reply.is_some() {
                    break;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "reply never committed before timeout"
        );
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(80));
    assert!(
        !sb.mock_state.join("deliveries").exists(),
        "F6: reply notification must wait on unified instance_id lock during dismiss"
    );

    fs::write(sb.mock_state.join("release_close"), "1").unwrap();

    let dis_r_out = dis_r_handle.join().unwrap();
    let rep_out = rep_handle.join().unwrap();
    assert!(
        dis_r_out.status.success(),
        "dismiss rchild failed: {}",
        String::from_utf8_lossy(&dis_r_out.stdout)
    );
    assert!(
        rep_out.status.success(),
        "reply must still succeed durably: {}",
        String::from_utf8_lossy(&rep_out.stdout)
    );
    let rep_doc: Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(rep_doc["data"]["answer"], "answered");
    assert_eq!(rep_doc["data"]["notification"], "skipped");
    assert!(
        !sb.mock_state.join("deliveries").exists(),
        "reply notification must NOT deliver to dismissed requester"
    );
}

#[test]
fn f6_force_dismiss_requires_genuine_parent_and_replay_never_closes_twice() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
            {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp","tab_id":"t1","agent_session":{"value":"sess-web","source":"herdr:agent_session"},"tokens":{"name":"web"}},
            {"pane_id":"w1:p2","name":"peer","agent":"claude","agent_status":"working","cwd":"/tmp","tab_id":"t2","agent_session":{"value":"sess-peer","source":"herdr:agent_session"},"tokens":{"name":"peer"}},
            {"pane_id":"w1:p3","name":"forged","agent":"claude","agent_status":"idle","cwd":"/tmp","tab_id":"t3","agent_session":{"value":"sess-forged","source":"herdr:agent_session"},"tokens":{"name":"forged","parent":"w1:p1"}}
        ]}}"#,
    )
    .unwrap();

    // Parent (`w1:p1`) spawns `fchild`.
    let sp = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "fchild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(sp.status.success());

    let log_path = sb.mock_state.join("herdr.log");

    // 1. Non-parent peer (`w1:p2`) with `--force` -> `not_parent` (exit 9), 0 closes.
    let non_parent = sb
        .cmd(&["dismiss", "--force", "fchild", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .output()
        .unwrap();
    assert_eq!(non_parent.status.code(), Some(9));
    let np_doc: Value = serde_json::from_slice(&non_parent.stdout).unwrap();
    assert_eq!(np_doc["error"]["code"], "not_parent");

    // 2. Forged host `tokens.parent` with `--force` -> `not_parent` (exit 9), 0 closes.
    let forged = sb
        .cmd(&["dismiss", "--force", "forged", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(forged.status.code(), Some(9));
    let fg_doc: Value = serde_json::from_slice(&forged.stdout).unwrap();
    assert_eq!(fg_doc["error"]["code"], "not_parent");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // 3. Real parent dismisses via explicit `operation_id` -> closes ONCE.
    let dis_op = "op_88888888888888888888888888888888";
    let dis_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "dismiss",
        "params": {
            "operation_id": dis_op,
            "caller": {"host": "herdr", "pane_id": "w1:p1"},
            "args": {"full_name": "fchild", "force": false}
        }
    });
    let r1 = sb.rpc_call(&dis_req);
    assert!(r1.get("result").is_some(), "dismiss failed: {r1}");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 1);

    // Re-insert an agent with the same name & pane so any accidental re-execution would close it.
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    agents_doc["result"]["agents"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "pane_id": "w1:p91", "name": "fchild", "agent": "claude",
            "agent_status": "idle", "cwd": "/tmp", "tab_id": "tab-1",
            "agent_session": {"value": "sess-reused", "source": "herdr:agent_session"},
            "tokens": {"name": "fchild"}
        }));
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    // Replay completed dismiss -> identical result AND close count remains strictly 1!
    let r2 = sb.rpc_call(&dis_req);
    assert_eq!(r2["result"], r1["result"]);
    assert_eq!(
        count_log_prefix(&log_path, "tab close"),
        1,
        "replaying completed dismiss MUST NOT close again"
    );
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);
}

#[test]
fn f6_hc_final_host_check_detects_replaced_instance_zero_deliveries() {
    let sb = SpawnSandbox::new();
    sb.install_mock_hc();
    fs::write(
        sb.mock_state.join("terminals.json"),
        r#"{"result":{"terminals":[
            {"address":"t1","name":"app","state":"live","reported":true,"turn":1,"pid":3001,"created_ms":1700000000001,"cwd":"/tmp","foreground":{"name":"claude","cwd":"/tmp"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"app"}},
            {"address":"t2","name":"api","state":"live","reported":true,"turn":1,"pid":3002,"created_ms":1700000000002,"cwd":"/tmp","foreground":{"name":"claude","cwd":"/tmp"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"api"}}
        ]}}"#,
    )
    .unwrap();

    // On the 2nd `hc get t2` (i.e. inside `HcAdapter::deliver`'s final check right after `ask.rs`
    // passed its pre-Tx-A inspect!), replace `t2` with a brand-new live `delivery_eligible=true`
    // instance (different `pid`/`created_ms`).
    fs::write(
        sb.mock_state.join("swap_t2_on_second_get"),
        r#"{"address":"t2","name":"api","state":"live","reported":true,"turn":1,"pid":9999,"created_ms":1999999999999,"cwd":"/tmp","foreground":{"name":"claude","cwd":"/tmp"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"api"}}"#,
    )
    .unwrap();

    let ask_out = sb.run_with_stdin(
        &["ask", "api", "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        "must not hit replacement",
    );
    assert_eq!(
        ask_out.status.code(),
        Some(9),
        "replaced hc instance at final check must exit 9 (stale_instance): {}",
        String::from_utf8_lossy(&ask_out.stdout)
    );
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    assert_eq!(ask_doc["error"]["code"], "stale_instance");
    assert!(
        !sb.mock_state.join("deliveries").exists(),
        "F6: final host check catching replaced instance MUST produce 0 hc send deliveries"
    );

    // Reset counter and verify `tell` has the exact same 0-delivery protection.
    let _ = fs::remove_file(sb.mock_state.join("get_t2_count"));
    let tell_out = sb.run_with_stdin(
        &["tell", "api", "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        "notice must not hit replacement",
    );
    assert_eq!(tell_out.status.code(), Some(9));
    let tell_doc: Value = serde_json::from_slice(&tell_out.stdout).unwrap();
    assert_eq!(tell_doc["error"]["code"], "stale_instance");
    assert!(!sb.mock_state.join("deliveries").exists());
}

#[test]
fn f8_unnamed_codex_first_call_spawns_projects_name_and_sid_and_replay_does_not_remutate() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    let proj_dir = sb._root.path().join("myproj");
    fs::create_dir_all(&proj_dir).unwrap();

    // Unnamed Codex pane with verified native `herdr:codex` `agent_session` and empty `tokens`.
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1",
                        "name": null,
                        "agent": "codex",
                        "agent_status": "working",
                        "cwd": proj_dir.to_string_lossy(),
                        "tab_id": "t1",
                        "terminal_id": "term_cx1",
                        "agent_session": {
                            "agent": "codex",
                            "source": "herdr:codex",
                            "kind": "id",
                            "value": "uuid-cx-first"
                        },
                        "tokens": {}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // Start daemon with `who`? No — test FIRST call directly being `spawn` via CLI (auto-starts
    // daemon!), verifying unnamed Codex directly spawns without a prior `card` or `who`!
    let sp = sb
        .cmd(&["spawn", "claude", "--cwd", "/tmp", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-cx-first")
        .output()
        .unwrap();
    assert!(
        sp.status.success(),
        "unnamed Codex first spawn failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    assert_eq!(
        sp_doc["data"]["full_name"], "myproj-claude",
        "unnamed Codex must auto-name from cwd before deriving child name: {sp_doc}"
    );

    // Confirm `w1:p1` now carries projected `name=myproj` AND `tokens.sid=uuid-cx-first`!
    let agents_after: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    let parent_after = agents_after["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == "w1:p1")
        .unwrap();
    assert_eq!(parent_after["name"], "myproj");
    assert_eq!(parent_after["tokens"]["name"], "myproj");
    assert_eq!(parent_after["tokens"]["sid"], "uuid-cx-first");

    // Test idempotent replay NEVER mutates host card again (even if `tokens.sid` is stripped from
    // mock state before replay!).
    let sp_op = "op_99999999999999999999999999999991";
    let spawn_rpc = json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "spawn",
        "params": {
            "operation_id": sp_op,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "thread_id": "uuid-cx-first",
                "cwd": proj_dir.to_string_lossy()
            },
            "args": {
                "kind": "claude",
                "full_name": "cx-replay-child",
                "cwd": "/tmp"
            }
        }
    });
    let r1 = sb.rpc_call(&spawn_rpc);
    assert!(r1.get("result").is_some(), "rpc spawn failed: {r1}");

    // Clear `tokens.sid` on `w1:p1` in mock state to prove replay skips projection completely!
    let mut cleared: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in cleared["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == "w1:p1" {
            a["tokens"].as_object_mut().unwrap().remove("sid");
        }
    }
    fs::write(sb.mock_state.join("agents.json"), cleared.to_string()).unwrap();

    let log_path = sb.mock_state.join("herdr.log");
    let meta_before = count_log_prefix(&log_path, "pane report-metadata w1:p1");
    let rename_before = count_log_prefix(&log_path, "agent rename w1:p1");

    let r2 = sb.rpc_call(&spawn_rpc);
    assert_eq!(r2["result"], r1["result"]);
    assert_eq!(
        count_log_prefix(&log_path, "pane report-metadata w1:p1"),
        meta_before,
        "F8: idempotent spawn replay must NOT mutate host card metadata again"
    );
    assert_eq!(
        count_log_prefix(&log_path, "agent rename w1:p1"),
        rename_before
    );

    // Same check for `dismiss` replay: first dismiss projects `sid` onto `w1:p1`, then clearing
    // `tokens.sid` and replaying the exact same `dismiss` `operation_id` MUST NOT write metadata!
    let dis_op = "op_99999999999999999999999999999992";
    let dis_rpc = json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "dismiss",
        "params": {
            "operation_id": dis_op,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "thread_id": "uuid-cx-first"
            },
            "args": {
                "full_name": "cx-replay-child",
                "force": false
            }
        }
    });
    let d1 = sb.rpc_call(&dis_rpc);
    assert!(d1.get("result").is_some(), "rpc dismiss failed: {d1}");
    let meta_after_d1 = count_log_prefix(&log_path, "pane report-metadata w1:p1");
    assert_eq!(
        meta_after_d1,
        meta_before + 1,
        "first dismiss should project missing sid onto w1:p1"
    );

    // Strip `tokens.sid` again and replay `dis_op`: zero extra metadata writes!
    let mut cleared2: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in cleared2["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == "w1:p1" {
            a["tokens"].as_object_mut().unwrap().remove("sid");
        }
    }
    fs::write(sb.mock_state.join("agents.json"), cleared2.to_string()).unwrap();

    let d2 = sb.rpc_call(&dis_rpc);
    assert_eq!(d2["result"], d1["result"]);
    assert_eq!(
        count_log_prefix(&log_path, "pane report-metadata w1:p1"),
        meta_after_d1,
        "F8: idempotent dismiss replay must NOT mutate host card metadata again"
    );
}

#[test]
fn f8_shared_process_two_codex_threads_meta_switch_parent_authority_and_force() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    let dir_a = sb._root.path().join("alpha");
    let dir_b = sb._root.path().join("beta");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    // Two Codex panes in one session, both initially unnamed and unclaimed.
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": null, "agent": "codex",
                        "agent_status": "working", "cwd": dir_a.to_string_lossy(),
                        "tab_id": "t1", "terminal_id": "term_a",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-thr-a"
                        },
                        "tokens": {}
                    },
                    {
                        "pane_id": "w1:p2", "name": null, "agent": "codex",
                        "agent_status": "working", "cwd": dir_b.to_string_lossy(),
                        "tab_id": "t2", "terminal_id": "term_b",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-thr-b"
                        },
                        "tokens": {}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // Spawn ONE shared MCP process inheriting `HERDR_PANE_ID=w1:p1` and `CODEX_THREAD_ID=uuid-thr-a`,
    // switching threads solely via per-call `_meta.x-codex-turn-metadata.thread_id`!
    let mut mcp = sb
        .cmd(&["mcp"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-thr-a")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut mcp_in = BufWriter::new(mcp.stdin.take().unwrap());
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    let mut mcp_call = |id: u64, tool: &str, args: Value, thread_id: &str| -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": args,
                "_meta": {
                    "x-codex-turn-metadata": { "thread_id": thread_id }
                }
            }
        });
        writeln!(mcp_in, "{req}").unwrap();
        mcp_in.flush().unwrap();
        let mut line = String::new();
        mcp_out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    // 1. Thread A spawns `child-a` (projects `alpha` + `sid=uuid-thr-a` onto `w1:p1`).
    let r1 = mcp_call(
        1,
        "spawn",
        json!({"kind": "claude", "full_name": "child-a", "cwd": "/tmp"}),
        "uuid-thr-a",
    );
    assert_eq!(
        r1["result"]["isError"], false,
        "thread A spawn failed: {r1}"
    );

    // 2. Same MCP process (still inheriting HERDR_PANE_ID=w1:p1!) switches `_meta` to Thread B
    //    and spawns `child-b` -> MUST resolve `w1:p2`, project `beta` + `sid=uuid-thr-b` onto
    //    `w1:p2`, and NEVER overwrite `w1:p1`'s `sid=uuid-thr-a`!
    let r2 = mcp_call(
        2,
        "spawn",
        json!({"kind": "claude", "full_name": "child-b", "cwd": "/tmp"}),
        "uuid-thr-b",
    );
    assert_eq!(
        r2["result"]["isError"], false,
        "thread B spawn failed: {r2}"
    );

    let agents_mid: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    let p1 = agents_mid["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == "w1:p1")
        .unwrap();
    let p2 = agents_mid["result"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pane_id"] == "w1:p2")
        .unwrap();
    assert_eq!(p1["name"], "alpha");
    assert_eq!(p1["tokens"]["sid"], "uuid-thr-a");
    assert_eq!(p2["name"], "beta");
    assert_eq!(p2["tokens"]["sid"], "uuid-thr-b");

    // 3. Thread B attempts to dismiss Thread A's child (normal AND `--force`) -> `not_parent`!
    let r3 = mcp_call(
        3,
        "dismiss",
        json!({"full_name": "child-a", "force": false}),
        "uuid-thr-b",
    );
    assert_eq!(r3["result"]["isError"], true);
    assert_eq!(
        r3["result"]["structuredContent"]["error"]["code"],
        "not_parent"
    );
    let r4 = mcp_call(
        4,
        "dismiss",
        json!({"full_name": "child-a", "force": true}),
        "uuid-thr-b",
    );
    assert_eq!(r4["result"]["isError"], true);
    assert_eq!(
        r4["result"]["structuredContent"]["error"]["code"],
        "not_parent"
    );

    // 4. Thread B CAN dismiss its own child `child-b`, and Thread A CAN dismiss its own `child-a`.
    let r5 = mcp_call(
        5,
        "dismiss",
        json!({"full_name": "child-b", "force": false}),
        "uuid-thr-b",
    );
    assert_eq!(
        r5["result"]["isError"], false,
        "thread B dismiss own child failed: {r5}"
    );
    let r6 = mcp_call(
        6,
        "dismiss",
        json!({"full_name": "child-a", "force": false}),
        "uuid-thr-a",
    );
    assert_eq!(
        r6["result"]["isError"], false,
        "thread A dismiss own child failed: {r6}"
    );

    drop(mcp_in);
    let _ = mcp.wait();
}

#[test]
fn f8_codex_missing_trusted_agent_session_rejected_and_hc_never_writes_sid() {
    // Part 1: herdr Codex pane lacking trusted `agent_session` (bare `terminal_id` only, or
    // forged `source="patmat"`) MUST reject spawn & dismiss with ZERO card/sid metadata writes!
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": null, "agent": "codex",
                        "agent_status": "working", "cwd": "/tmp", "tab_id": "t1",
                        "terminal_id": "term_bare",
                        "tokens": {}
                    },
                    {
                        "pane_id": "w1:p2", "name": "peer", "agent": "claude",
                        "agent_status": "idle", "cwd": "/tmp", "tab_id": "t2",
                        "agent_session": {"value": "sess-peer", "source": "herdr:agent_session"},
                        "tokens": {"name": "peer"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    let sp_bad = sb
        .cmd(&["spawn", "claude", "--cwd", "/tmp", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-untrusted")
        .output()
        .unwrap();
    assert_eq!(sp_bad.status.code(), Some(9));
    let sp_bad_doc: Value = serde_json::from_slice(&sp_bad.stdout).unwrap();
    assert_eq!(sp_bad_doc["error"]["code"], "identity_unverified");

    let dis_bad = sb
        .cmd(&["dismiss", "peer", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-untrusted")
        .output()
        .unwrap();
    assert_eq!(dis_bad.status.code(), Some(9));
    let dis_bad_doc: Value = serde_json::from_slice(&dis_bad.stdout).unwrap();
    assert_eq!(dis_bad_doc["error"]["code"], "identity_unverified");

    let hlog = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(
        !hlog.contains("report-metadata"),
        "must not write metadata without trusted agent_session: {hlog}"
    );
    assert!(
        !hlog.contains("agent rename"),
        "must not rename without trusted agent_session: {hlog}"
    );
    assert!(
        !hlog.contains("tab create"),
        "must not spawn without trusted agent_session: {hlog}"
    );

    // Part 2: `hc` Codex caller carrying `CODEX_THREAD_ID` NEVER writes herdr `sid` metadata!
    let sb_hc = SpawnSandbox::new();
    sb_hc.install_mock_hc();
    fs::write(
        sb_hc.mock_state.join("terminals.json"),
        r#"{"result":{"terminals":[
            {"address":"t1","name":"cx","state":"live","reported":true,"turn":1,"pid":3101,"created_ms":1700000003101,"cwd":"/tmp","foreground":{"name":"codex","cwd":"/tmp"},"status":{"app":"codex","state":"working"},"labels":{"patmat.name":"cx"}}
        ]}}"#,
    )
    .unwrap();

    let sp_hc = sb_hc
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "hc-cx-child",
            "--json",
        ])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .env("CODEX_THREAD_ID", "uuid-hc-codex")
        .output()
        .unwrap();
    assert!(
        sp_hc.status.success(),
        "hc codex spawn failed: {}",
        String::from_utf8_lossy(&sp_hc.stdout)
    );
    let dis_hc = sb_hc
        .cmd(&["dismiss", "hc-cx-child", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .env("CODEX_THREAD_ID", "uuid-hc-codex")
        .output()
        .unwrap();
    assert!(
        dis_hc.status.success(),
        "hc codex dismiss failed: {}",
        String::from_utf8_lossy(&dis_hc.stdout)
    );
    let hc_log = fs::read_to_string(sb_hc.mock_state.join("hc.log")).unwrap();
    assert!(
        !hc_log.contains("sid")
            && !hc_log.contains("report-metadata")
            && !hc_log.contains("label t1"),
        "F8: hc path must NEVER write sid/herdr metadata: {hc_log}"
    );
}

#[test]
fn p1_hc_transient_shell_does_not_orphan_pending_ask_across_peer_who() {
    let sb = SpawnSandbox::new();
    sb.install_mock_hc();
    let my_pid = std::process::id();

    let both_live = json!({
        "result": {
            "terminals": [
                {
                    "address": "t1", "name": "alpha", "state": "live", "reported": true, "turn": 1,
                    "pid": my_pid, "created_ms": 1700000001000u64, "cwd": "/tmp",
                    "program": {"name": "codex", "pid": my_pid},
                    "foreground": {"name": "codex", "pid": my_pid, "cwd": "/tmp"},
                    "status": {"app": "codex", "state": "working"},
                    "labels": {"patmat.name": "alpha"}
                },
                {
                    "address": "t2", "name": "beta", "state": "live", "reported": true, "turn": 1,
                    "pid": 4002, "created_ms": 1700000002000u64, "cwd": "/tmp",
                    "foreground": {"name": "claude", "cwd": "/tmp"},
                    "status": {"app": "claude", "state": "idle"},
                    "labels": {"patmat.name": "beta"}
                }
            ]
        }
    });
    fs::write(sb.mock_state.join("terminals.json"), both_live.to_string()).unwrap();

    // 1. `t1` (alpha) asks `t2` (beta).
    let ask_out = sb.run_with_stdin(
        &["ask", "beta", "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        "check migration",
    );
    assert!(
        ask_out.status.success(),
        "ask failed: {}",
        String::from_utf8_lossy(&ask_out.stdout)
    );
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let ask_id = ask_doc["data"]["id"].as_str().unwrap().to_string();
    let orig_from_id = ask_doc["data"]["from"]["id"].as_str().unwrap().to_string();

    // 2. While `t1` temporarily executes a foreground shell command (`zsh`), peer `t2` runs `who`
    //    AND `reply`! `t1` must NOT be marked ended, and `reply` must NOT paste into `zsh`!
    let t1_in_shell = json!({
        "result": {
            "terminals": [
                {
                    "address": "t1", "name": "alpha", "state": "live", "reported": true, "turn": 1,
                    "pid": my_pid, "created_ms": 1700000001000u64, "cwd": "/tmp",
                    "program": {"name": "codex", "pid": my_pid},
                    "foreground": {"name": "zsh", "pid": my_pid, "cwd": "/tmp"},
                    "status": {"app": "codex", "state": "working"},
                    "labels": {"patmat.name": "alpha"}
                },
                {
                    "address": "t2", "name": "beta", "state": "live", "reported": true, "turn": 1,
                    "pid": 4002, "created_ms": 1700000002000u64, "cwd": "/tmp",
                    "foreground": {"name": "claude", "cwd": "/tmp"},
                    "status": {"app": "claude", "state": "idle"},
                    "labels": {"patmat.name": "beta"}
                }
            ]
        }
    });
    fs::write(
        sb.mock_state.join("terminals.json"),
        t1_in_shell.to_string(),
    )
    .unwrap();

    let who_out = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t2")
        .output()
        .unwrap();
    assert!(who_out.status.success());
    let who_arr: Value = serde_json::from_slice(&who_out.stdout).unwrap();
    assert_eq!(who_arr.as_array().unwrap().len(), 1);
    assert_eq!(who_arr[0]["pane_id"], "t2");

    let rep_out = sb.run_with_stdin(
        &["reply", "--re", &ask_id, "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t2")],
        "migration clean",
    );
    assert!(
        rep_out.status.success(),
        "reply failed: {}",
        String::from_utf8_lossy(&rep_out.stdout)
    );

    // 3. `t1`'s shell finishes and returns to `codex`: `t1` calls `result <ask_id>` and MUST still
    //    be authorized under the EXACT SAME `instance_id` (pending ask NOT orphaned)!
    fs::write(sb.mock_state.join("terminals.json"), both_live.to_string()).unwrap();
    let res_out = sb
        .cmd(&["result", &ask_id, "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(
        res_out.status.success(),
        "t1 must remain authorized to read its ask result after transient shell: {}",
        String::from_utf8_lossy(&res_out.stdout)
    );
    let res_doc: Value = serde_json::from_slice(&res_out.stdout).unwrap();
    assert_eq!(res_doc["data"]["from"]["id"], orig_from_id);
    assert_eq!(res_doc["data"]["reply"]["body"], "migration clean");
}

#[test]
fn p1_hc_transient_shell_does_not_orphan_pending_ask_across_manage_who() {
    let sb = SpawnSandbox::new();
    sb.install_mock_hc();
    fs::write(
        sb.state_dir.join("test_auth_policy.json"),
        json!({"mode": "approve"}).to_string(),
    )
    .unwrap();
    let my_pid = std::process::id();

    let both_live = json!({
        "result": {
            "terminals": [
                {
                    "address": "t1", "name": "alpha", "state": "live", "reported": true, "turn": 1,
                    "pid": my_pid, "created_ms": 1700000001000u64, "cwd": "/tmp",
                    "program": {"name": "codex", "pid": my_pid},
                    "foreground": {"name": "codex", "pid": my_pid, "cwd": "/tmp"},
                    "status": {"app": "codex", "state": "working"},
                    "labels": {"patmat.name": "alpha"}
                },
                {
                    "address": "t2", "name": "beta", "state": "live", "reported": true, "turn": 1,
                    "pid": 4002, "created_ms": 1700000002000u64, "cwd": "/tmp",
                    "foreground": {"name": "claude", "cwd": "/tmp"},
                    "status": {"app": "claude", "state": "idle"},
                    "labels": {"patmat.name": "beta"}
                }
            ]
        }
    });
    fs::write(sb.mock_state.join("terminals.json"), both_live.to_string()).unwrap();

    // 1. `t1` (alpha) asks `t2` (beta).
    let ask_out = sb.run_with_stdin(
        &["ask", "beta", "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        "check manage who seam",
    );
    assert!(
        ask_out.status.success(),
        "ask failed: {}",
        String::from_utf8_lossy(&ask_out.stdout)
    );
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let ask_id = ask_doc["data"]["id"].as_str().unwrap().to_string();
    let orig_from_id = ask_doc["data"]["from"]["id"].as_str().unwrap().to_string();

    // 2. While `t1` temporarily runs a foreground shell (`zsh`), `manage who --json` refreshes
    //    the hc roster. `t1` is hidden from visible agents, but MUST NOT be marked ended!
    let t1_in_shell = json!({
        "result": {
            "terminals": [
                {
                    "address": "t1", "name": "alpha", "state": "live", "reported": true, "turn": 1,
                    "pid": my_pid, "created_ms": 1700000001000u64, "cwd": "/tmp",
                    "program": {"name": "codex", "pid": my_pid},
                    "foreground": {"name": "zsh", "pid": my_pid, "cwd": "/tmp"},
                    "status": {"app": "codex", "state": "working"},
                    "labels": {"patmat.name": "alpha"}
                },
                {
                    "address": "t2", "name": "beta", "state": "live", "reported": true, "turn": 1,
                    "pid": 4002, "created_ms": 1700000002000u64, "cwd": "/tmp",
                    "foreground": {"name": "claude", "cwd": "/tmp"},
                    "status": {"app": "claude", "state": "idle"},
                    "labels": {"patmat.name": "beta"}
                }
            ]
        }
    });
    fs::write(
        sb.mock_state.join("terminals.json"),
        t1_in_shell.to_string(),
    )
    .unwrap();

    let manage_who_out = sb
        .cmd(&["manage", "who", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "")
        .output()
        .unwrap();
    assert!(
        manage_who_out.status.success(),
        "manage who failed: stdout={} stderr={}",
        String::from_utf8_lossy(&manage_who_out.stdout),
        String::from_utf8_lossy(&manage_who_out.stderr)
    );
    let manage_who_doc: Value = serde_json::from_slice(&manage_who_out.stdout).unwrap();
    let listed = manage_who_doc["data"]["agents"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["pane_id"], "t2");

    // 3. `t2` replies and `t1` returns to `codex`; `t1` must still hold `orig_from_id` and read
    //    the reply without being orphaned by `manage who`.
    let rep_out = sb.run_with_stdin(
        &["reply", "--re", &ask_id, "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t2")],
        "seam verified",
    );
    assert!(
        rep_out.status.success(),
        "reply failed: {}",
        String::from_utf8_lossy(&rep_out.stdout)
    );

    fs::write(sb.mock_state.join("terminals.json"), both_live.to_string()).unwrap();
    let res_out = sb
        .cmd(&["result", &ask_id, "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(
        res_out.status.success(),
        "t1 must remain authorized after manage who during transient shell: {}",
        String::from_utf8_lossy(&res_out.stdout)
    );
    let res_doc: Value = serde_json::from_slice(&res_out.stdout).unwrap();
    assert_eq!(res_doc["data"]["from"]["id"], orig_from_id);
    assert_eq!(res_doc["data"]["reply"]["body"], "seam verified");

    // 4. Confirmed exit control: once `t1` genuinely exits, `manage who` DOES mark `t1` ended.
    let t1_exited = json!({
        "result": {
            "terminals": [
                {
                    "address": "t1", "name": "alpha", "state": "exited", "reported": true, "turn": 1,
                    "pid": my_pid, "created_ms": 1700000001000u64, "cwd": "/tmp",
                    "program": {"name": "codex", "pid": my_pid},
                    "foreground": {"name": "codex", "pid": my_pid, "cwd": "/tmp"},
                    "status": {"app": "codex", "state": "idle"},
                    "labels": {"patmat.name": "alpha"}
                },
                {
                    "address": "t2", "name": "beta", "state": "live", "reported": true, "turn": 1,
                    "pid": 4002, "created_ms": 1700000002000u64, "cwd": "/tmp",
                    "foreground": {"name": "claude", "cwd": "/tmp"},
                    "status": {"app": "claude", "state": "idle"},
                    "labels": {"patmat.name": "beta"}
                }
            ]
        }
    });
    fs::write(sb.mock_state.join("terminals.json"), t1_exited.to_string()).unwrap();

    let manage_who_after_exit = sb
        .cmd(&["manage", "who", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "")
        .output()
        .unwrap();
    assert!(manage_who_after_exit.status.success());

    let store = Store::open(&sb.state_dir, 1_797_118_200_000).unwrap();
    let ended_at: Option<i64> = store
        .connection()
        .query_row(
            "SELECT ended_at FROM instances WHERE instance_id = ?1",
            [&orig_from_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        ended_at.is_some(),
        "confirmed exited t1 must be marked ended by manage who"
    );
}

#[test]
fn herdr_spawn_codex_pre_turn1_preserves_ruling_82_and_who_refresh_and_dismiss() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();

    let sock_main = sb.home_dir.join("herdr-main.sock");
    fs::write(&sock_main, "").unwrap();
    let canon_sock = fs::canonicalize(&sock_main)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(
        sb.mock_state.join("sessions.json"),
        json!({
            "sessions": [
                {"name": "main", "running": true, "socket_path": canon_sock}
            ]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        sb.state_dir.join("test_auth_policy.json"),
        json!({"mode": "approve"}).to_string(),
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "parent", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp", "tab_id": "t1",
                        "terminal_id": "term_parent",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-parent"
                        },
                        "tokens": {"name": "parent", "sid": "uuid-parent"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "peer", "agent": "claude",
                        "agent_status": "idle", "cwd": "/tmp", "tab_id": "t2",
                        "terminal_id": "term_peer",
                        "agent_session": {
                            "agent": "claude", "source": "herdr:claude",
                            "kind": "id", "value": "uuid-peer"
                        },
                        "tokens": {"name": "peer"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Spawn `codex` child with live herdr 0.9.5 pre-turn-1 state (`agent_session: null` + valid `terminal_id`).
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_b4_1").unwrap();
    let sp = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "b4child",
            "--name",
            "child",
            "--role",
            "worker",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &canon_sock)
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(
        sp.status.success(),
        "pre-turn-1 herdr codex spawn must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    assert_eq!(sp_doc["ok"], true);
    let child_id = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    assert_eq!(sp_doc["data"]["full_name"], "b4child");

    // Verify SQLite persisted `host_terminal` placeholder + active `spawn_relations`.
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let inst = store.get_instance(&child_id).unwrap().unwrap();
        assert_eq!(inst.kind, "codex");
        assert_eq!(inst.incarnation_kind, "host_terminal");
        assert_eq!(inst.incarnation_value, "term_b4_1");
        assert!(inst.ended_at.is_none());
        let rel = store
            .get_active_spawn_relation(&child_id)
            .unwrap()
            .expect("spawn_relations row must be active");
        assert_eq!(rel.child_instance_id, child_id);
    }

    // 2. Ruling #82 §② preserved: `ask`, `tell`, `manage ask` targeting pre-turn-1 `b4child` AND
    //    `card` / `reply` called by pre-turn-1 `b4child` MUST ALL fail closed with `identity_unverified`!
    let ask_unv = sb.run_with_stdin(
        &["ask", "b4child", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("HERDR_SOCKET_PATH", &canon_sock),
            ("CODEX_THREAD_ID", "uuid-parent"),
        ],
        "hello pre-turn-1",
    );
    assert_eq!(ask_unv.status.code(), Some(9));
    let ask_unv_doc: Value = serde_json::from_slice(&ask_unv.stdout).unwrap();
    assert_eq!(ask_unv_doc["error"]["code"], "identity_unverified");

    let tell_unv = sb.run_with_stdin(
        &["tell", "b4child", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("HERDR_SOCKET_PATH", &canon_sock),
            ("CODEX_THREAD_ID", "uuid-parent"),
        ],
        "notice pre-turn-1",
    );
    assert_eq!(tell_unv.status.code(), Some(9));
    let tell_unv_doc: Value = serde_json::from_slice(&tell_unv.stdout).unwrap();
    assert_eq!(tell_unv_doc["error"]["code"], "identity_unverified");

    let mgr_ask_unv = sb.run_with_stdin(
        &["manage", "ask", "b4child", "--json"],
        &[],
        "manage ask pre-turn-1",
    );
    assert_eq!(mgr_ask_unv.status.code(), Some(9));
    let mgr_ask_doc: Value = serde_json::from_slice(&mgr_ask_unv.stdout).unwrap();
    assert_eq!(mgr_ask_doc["error"]["code"], "identity_unverified");

    let card_unv = sb
        .cmd(&["card", "--role", "hijack", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", &child_pane)
        .env("HERDR_SOCKET_PATH", &canon_sock)
        .output()
        .unwrap();
    assert_eq!(card_unv.status.code(), Some(9));
    let card_unv_doc: Value = serde_json::from_slice(&card_unv.stdout).unwrap();
    assert_eq!(card_unv_doc["error"]["code"], "identity_unverified");

    let reply_unv = sb.run_with_stdin(
        &[
            "reply",
            "--re",
            "parent-00000000000000000000000000000001",
            "--json",
        ],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", &child_pane),
            ("HERDR_SOCKET_PATH", &canon_sock),
        ],
        "pre-turn-1 reply",
    );
    assert_eq!(reply_unv.status.code(), Some(9));
    let reply_unv_doc: Value = serde_json::from_slice(&reply_unv.stdout).unwrap();
    assert_eq!(reply_unv_doc["error"]["code"], "identity_unverified");

    assert!(
        !sb.mock_state.join("deliveries").exists(),
        "pre-turn-1 unverified codex child must receive 0 deliveries"
    );

    // 3. Peer `who` and `manage who` refreshes preserve the live `herdr:spawn_terminal` instance!
    let who_out = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .env("HERDR_SOCKET_PATH", &canon_sock)
        .output()
        .unwrap();
    assert!(who_out.status.success());
    let mgr_who_out = sb.cmd(&["manage", "who", "--json"]).output().unwrap();
    assert!(mgr_who_out.status.success());
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let inst = store.get_instance(&child_id).unwrap().unwrap();
        assert!(
            inst.ended_at.is_none(),
            "peer who and manage who MUST preserve pre-turn-1 herdr:spawn_terminal child"
        );
    }

    // 4. Pre-turn-1 `dismiss`: non-parent rejected (even with `--force`), busy child protected,
    //    and idle child dismissed cleanly by real parent!
    let log_path = sb.mock_state.join("herdr.log");
    let np_dis = sb
        .cmd(&["dismiss", "--force", "b4child", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .env("HERDR_SOCKET_PATH", &canon_sock)
        .output()
        .unwrap();
    assert_eq!(np_dis.status.code(), Some(9));
    let np_doc: Value = serde_json::from_slice(&np_dis.stdout).unwrap();
    assert_eq!(np_doc["error"]["code"], "not_parent");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // Mark pre-turn-1 child `working` -> normal dismiss rejects with exit 11 `child_working`.
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["agent_status"] = json!("working");
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    let busy_dis = sb
        .cmd(&["dismiss", "b4child", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &canon_sock)
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(busy_dis.status.code(), Some(11));
    let busy_doc: Value = serde_json::from_slice(&busy_dis.stdout).unwrap();
    assert_eq!(busy_doc["error"]["code"], "child_working");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);

    // Flip back to `idle` -> parent `dismiss b4child` succeeds, closes tab, ends `spawn_relations`!
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["agent_status"] = json!("idle");
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    let ok_dis = sb
        .cmd(&["dismiss", "b4child", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &canon_sock)
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(
        ok_dis.status.success(),
        "pre-turn-1 parent dismiss must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_dis.stdout),
        String::from_utf8_lossy(&ok_dis.stderr)
    );
    let ok_doc: Value = serde_json::from_slice(&ok_dis.stdout).unwrap();
    assert_eq!(ok_doc["data"]["child_instance_id"], child_id);
    assert_eq!(ok_doc["data"]["closed_tab"], true);
    assert_eq!(count_log_prefix(&log_path, "tab close"), 1);
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        assert!(
            store
                .get_active_spawn_relation(&child_id)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_instance(&child_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some()
        );
    }
}

#[test]
fn herdr_spawn_codex_pre_turn1_terminal_replacement_and_exit_fail_closed() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "parent", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp", "tab_id": "t1",
                        "terminal_id": "term_parent",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-parent"
                        },
                        "tokens": {"name": "parent", "sid": "uuid-parent"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "peer", "agent": "claude",
                        "agent_status": "idle", "cwd": "/tmp", "tab_id": "t2",
                        "terminal_id": "term_peer",
                        "agent_session": {
                            "agent": "claude", "source": "herdr:claude",
                            "kind": "id", "value": "uuid-peer"
                        },
                        "tokens": {"name": "peer"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    let log_path = sb.mock_state.join("herdr.log");

    // Case A: Replace `terminal_id` (`term_r1 -> term_r1_REPLACED`) WITHOUT running `who` first ->
    // parent `dismiss` (even with `--force`) MUST fail closed with `stale_instance` and 0 closes!
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_r1").unwrap();
    let sp1 = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "rchild1",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(sp1.status.success());
    let sp1_doc: Value = serde_json::from_slice(&sp1.stdout).unwrap();
    let cid1 = sp1_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pane1 = sp1_doc["data"]["pane_id"].as_str().unwrap().to_string();

    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == pane1 {
            a["terminal_id"] = json!("term_r1_REPLACED");
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    let dis1 = sb
        .cmd(&["dismiss", "--force", "rchild1", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(dis1.status.code(), Some(9));
    let dis1_doc: Value = serde_json::from_slice(&dis1.stdout).unwrap();
    assert_eq!(dis1_doc["error"]["code"], "stale_instance");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        assert!(
            store
                .get_instance(&cid1)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some(),
            "replaced terminal row must be marked ended"
        );
    }

    // Case B: Replace `terminal_id` (`term_r2 -> term_r2_REPLACED`) and run peer `who` ->
    // `who` marks `cid2` ended immediately, and subsequent parent `dismiss` fails `stale_instance`!
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_r2").unwrap();
    let sp2 = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "rchild2",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(sp2.status.success());
    let sp2_doc: Value = serde_json::from_slice(&sp2.stdout).unwrap();
    let cid2 = sp2_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pane2 = sp2_doc["data"]["pane_id"].as_str().unwrap().to_string();

    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == pane2 {
            a["terminal_id"] = json!("term_r2_REPLACED");
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    let who2 = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .output()
        .unwrap();
    assert!(who2.status.success());
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        assert!(
            store
                .get_instance(&cid2)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some(),
            "peer who must immediately mark replaced pre-turn-1 terminal ended"
        );
    }

    let dis2 = sb
        .cmd(&["dismiss", "rchild2", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(dis2.status.code(), Some(9));
    let dis2_doc: Value = serde_json::from_slice(&dis2.stdout).unwrap();
    assert_eq!(dis2_doc["error"]["code"], "stale_instance");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // Case C: Pane disappears from roster -> SPEC-W3: a single batch `who` roster miss MUST NOT
    // prematurely mark a reserved managed sub-agent ended; it transitions its reservation to
    // `orphan` (keeping quota occupied and `ended_at IS NULL`), and confirmed exit via direct
    // host `inspect` (or manual `dismiss --reservation`) marks `cid3` ended and releases quota.
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_exit1").unwrap();
    let sp3 = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "echild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(sp3.status.success());
    let sp3_doc: Value = serde_json::from_slice(&sp3.stdout).unwrap();
    let cid3 = sp3_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let res3 = sp3_doc["data"]["reservation_id"]
        .as_str()
        .unwrap()
        .to_string();
    let pane3 = sp3_doc["data"]["pane_id"].as_str().unwrap().to_string();

    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    agents_doc["result"]["agents"]
        .as_array_mut()
        .unwrap()
        .retain(|a| a["pane_id"] != pane3);
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    let who3 = sb
        .cmd(&["who", "--orphans", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .output()
        .unwrap();
    assert!(who3.status.success());
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        assert!(
            store
                .get_instance(&cid3)
                .unwrap()
                .unwrap()
                .ended_at
                .is_none(),
            "SPEC-W3: single batch peer who roster miss must NOT end reserved pre-turn-1 child"
        );
        let det3 = store.get_spawn_reservation(&res3).unwrap().unwrap();
        assert_eq!(det3.record.state.as_str(), "orphan");
        assert!(det3.record.released_at.is_none());
    }

    // Direct parent probe (`stop echild`) confirms exit via `adapter.inspect()` (`TargetNotFound`),
    // ending `cid3` and releasing `res3` atomically.
    let stop3 = sb
        .cmd(&["stop", "echild", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(stop3.status.code(), Some(6));
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        assert!(
            store
                .get_instance(&cid3)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some(),
            "confirmed inspect TargetNotFound must mark disappeared pre-turn-1 child ended"
        );
        let det3 = store.get_spawn_reservation(&res3).unwrap().unwrap();
        assert_eq!(det3.record.state.as_str(), "released");
        assert!(det3.record.released_at.is_some());
    }
}

#[test]
fn herdr_spawn_codex_turn1_upgrades_in_place_shares_f6_lock_and_allows_dismiss() {
    let sb = Arc::new(SpawnSandbox::new());
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "parent", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp", "tab_id": "t1",
                        "terminal_id": "term_parent",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-parent"
                        },
                        "tokens": {"name": "parent", "sid": "uuid-parent"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Spawn pre-turn-1 `codex` child `t1child` (`agent_session: null`, `terminal_id: term_t1`).
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_t1").unwrap();
    let sp = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "t1child",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(sp.status.success());
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let cid_spawn = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();

    // 2. Turn 1 initializes verified `herdr:codex` session on exact same `terminal_id: term_t1`.
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["agent_session"] = json!({
                "agent": "codex",
                "source": "herdr:codex",
                "kind": "id",
                "value": "uuid-t1-first"
            });
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    // 3. F6 barrier: `ask t1child` triggers in-place upgrade to `v1:term_t1:uuid-t1-first` and
    //    enters gated prompt holding `lock_for(&cid_spawn)`. Concurrent `dismiss t1child` MUST
    //    block on that EXACT SAME unified `instance_id` lock, then observe `working` and reject!
    fs::write(sb.mock_state.join("gate_prompt"), "1").unwrap();
    fs::write(sb.mock_state.join("prompt_marks_working"), "1").unwrap();

    let sb_ask = Arc::clone(&sb);
    let ask_handle = thread::spawn(move || {
        sb_ask.run_with_stdin(
            &["ask", "t1child", "--json"],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p1"),
                ("CODEX_THREAD_ID", "uuid-parent"),
            ],
            "execute turn 2 task",
        )
    });

    wait_for_file(
        &sb.mock_state.join("entered_prompt"),
        Duration::from_secs(20),
        "ask entering gated prompt after turn-1 upgrade",
    );

    let log_path = sb.mock_state.join("herdr.log");
    let lists_before_dismiss = count_log_prefix(&log_path, "agent list");
    let gets_before_dismiss = count_log_prefix(&log_path, &format!("agent get {child_pane}"));

    let sb_dis = Arc::clone(&sb);
    let dis_handle = thread::spawn(move || {
        sb_dis
            .cmd(&["dismiss", "t1child", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("CODEX_THREAD_ID", "uuid-parent")
            .output()
            .unwrap()
    });

    wait_for_log_prefix_count(
        &log_path,
        "agent list",
        lists_before_dismiss + 2,
        Duration::from_secs(20),
    );
    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        count_log_prefix(&log_path, &format!("agent get {child_pane}")),
        gets_before_dismiss,
        "F6: dismiss must block on unified upgraded instance_id lock before pre-closure inspect"
    );
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    fs::write(sb.mock_state.join("release_prompt"), "1").unwrap();
    let ask_out = ask_handle.join().unwrap();
    let dis_busy_out = dis_handle.join().unwrap();
    assert!(
        ask_out.status.success(),
        "post-turn-1 ask failed: {}",
        String::from_utf8_lossy(&ask_out.stdout)
    );
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    assert_eq!(
        ask_doc["data"]["to"]["instance_id"], cid_spawn,
        "turn-1 herdr:codex session MUST upgrade i_child IN PLACE with identical instance_id!"
    );

    assert_eq!(
        dis_busy_out.status.code(),
        Some(11),
        "dismiss after ask must observe working child (exit 11): {}",
        String::from_utf8_lossy(&dis_busy_out.stdout)
    );
    let dis_busy_doc: Value = serde_json::from_slice(&dis_busy_out.stdout).unwrap();
    assert_eq!(dis_busy_doc["error"]["code"], "child_working");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);

    // Verify upgraded SQLite state & preserved `spawn_relations`.
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let inst = store.get_instance(&cid_spawn).unwrap().unwrap();
        assert_eq!(inst.incarnation_kind, "host_session");
        assert_eq!(inst.incarnation_value, "v1:term_t1:uuid-t1-first");
        assert!(inst.ended_at.is_none());
        assert!(
            store
                .get_active_spawn_relation(&cid_spawn)
                .unwrap()
                .is_some()
        );
    }

    // 4. Child finishes working (`idle`) -> parent `dismiss t1child` succeeds cleanly!
    let mut idle_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in idle_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["agent_status"] = json!("idle");
        }
    }
    fs::write(sb.mock_state.join("agents.json"), idle_doc.to_string()).unwrap();

    let dis_ok = sb
        .cmd(&["dismiss", "t1child", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(
        dis_ok.status.success(),
        "post-turn-1 idle dismiss failed: {}",
        String::from_utf8_lossy(&dis_ok.stdout)
    );
    let dis_ok_doc: Value = serde_json::from_slice(&dis_ok.stdout).unwrap();
    assert_eq!(dis_ok_doc["data"]["child_instance_id"], cid_spawn);
    assert_eq!(dis_ok_doc["data"]["closed_tab"], true);
    assert_eq!(count_log_prefix(&log_path, "tab close"), 1);
}

#[test]
fn herdr_spawn_codex_post_upgrade_new_isolates_and_malformed_session_fails_closed() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "parent", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp", "tab_id": "t1",
                        "terminal_id": "term_parent",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-parent"
                        },
                        "tokens": {"name": "parent", "sid": "uuid-parent"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Spawn pre-turn-1 `codex` child `nchild` (`term_n1`).
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_n1").unwrap();
    let sp = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "nchild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(sp.status.success());
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let cid_1 = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();

    // 2. Turn 1 (`uuid-conv-1`) upgrades `cid_1` in place, and parent sends an `ask`.
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["agent_session"] = json!({
                "agent": "codex", "source": "herdr:codex",
                "kind": "id", "value": "uuid-conv-1"
            });
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    let ask_out = sb.run_with_stdin(
        &["ask", "nchild", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-parent"),
        ],
        "conv 1 question",
    );
    assert!(ask_out.status.success());
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    assert_eq!(ask_doc["data"]["to"]["instance_id"], cid_1);
    let ask_id = ask_doc["data"]["id"].as_str().unwrap().to_string();

    // 3. Child runs `/new` (`uuid-conv-2` on same `terminal_id: term_n1`):
    //    MUST create a NEW `instance_id` `cid_2 != cid_1`, isolate `reply`, AND fail closed on `dismiss`!
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["agent_session"] = json!({
                "agent": "codex", "source": "herdr:codex",
                "kind": "id", "value": "uuid-conv-2"
            });
            a["tokens"]["sid"] = json!("uuid-conv-2");
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    // New conversation attempting to reply to conv-1's ask MUST be rejected!
    let bad_reply = sb.run_with_stdin(
        &["reply", "--re", &ask_id, "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", &child_pane),
            ("CODEX_THREAD_ID", "uuid-conv-2"),
        ],
        "cross-conversation reply must fail",
    );
    assert!(
        !bad_reply.status.success(),
        "post-upgrade /new MUST NOT reply to old conversation's ask: {}",
        String::from_utf8_lossy(&bad_reply.stdout)
    );
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        let old_inst = store.get_instance(&cid_1).unwrap().unwrap();
        assert!(old_inst.ended_at.is_some());
        let new_inst = store
            .get_live_instance_on_pane(&old_inst.session_id, &child_pane)
            .unwrap()
            .unwrap();
        assert_ne!(new_inst.instance_id, cid_1);
        assert_eq!(new_inst.incarnation_value, "v1:term_n1:uuid-conv-2");
    }

    // Parent attempting to dismiss after `/new` MUST fail closed with `stale_instance` and 0 closes!
    let log_path = sb.mock_state.join("herdr.log");
    let dis_new = sb
        .cmd(&["dismiss", "--force", "nchild", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(dis_new.status.code(), Some(9));
    let dis_new_doc: Value = serde_json::from_slice(&dis_new.stdout).unwrap();
    assert_eq!(dis_new_doc["error"]["code"], "stale_instance");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // 4. Malformed `agent_session` at `spawn` time (MF-05) STILL fails closed with
    //    `created_unverified_incarnation` (`identity_unverified`) and inserts 0 `spawn_relations`!
    fs::remove_file(sb.mock_state.join("spawn_codex_pre_turn1")).unwrap();
    for (idx, bad_sess) in [
        r#"{"agent":"codex","source":"patmat","kind":"id","value":"forged"}"#,
        r#""not-an-object""#,
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(sb.mock_state.join("spawn_malformed_session"), bad_sess).unwrap();
        let cname = format!("badchild{idx}");
        let sp_bad = sb
            .cmd(&[
                "spawn",
                "codex",
                "--cwd",
                "/tmp",
                "--full-name",
                &cname,
                "--json",
            ])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("CODEX_THREAD_ID", "uuid-parent")
            .output()
            .unwrap();
        assert_eq!(
            sp_bad.status.code(),
            Some(9),
            "malformed agent_session {bad_sess} at spawn time must exit 9: {}",
            String::from_utf8_lossy(&sp_bad.stdout)
        );
        let sp_bad_doc: Value = serde_json::from_slice(&sp_bad.stdout).unwrap();
        assert_eq!(sp_bad_doc["error"]["code"], "identity_unverified");
        let bad_pane = sp_bad_doc["error"]["target"].as_str().unwrap().to_string();

        let store = Store::open(&sb.state_dir, 0).unwrap();
        let rel_count: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM spawn_relations sr
                 JOIN instances i ON i.instance_id = sr.child_instance_id
                 WHERE i.pane_id = ?1",
                [&bad_pane],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            rel_count, 0,
            "malformed spawn must record 0 spawn_relations rows"
        );
        let op_state_and_outcome: (String, String) = store
            .connection()
            .query_row(
                "SELECT state, outcome_json FROM operations
                 WHERE method = 'spawn' AND outcome_json LIKE ?1
                 ORDER BY created_at DESC LIMIT 1",
                [format!("%{cname}%")],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(op_state_and_outcome.0, "unknown");
        assert!(
            op_state_and_outcome
                .1
                .contains("\"status\":\"created_unverified_incarnation\""),
            "expected created_unverified_incarnation outcome, got {}",
            op_state_and_outcome.1
        );
    }
}

#[test]
fn s3_dismiss_query_failures_do_not_deadlock_and_daemon_recovers() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "parent", "agent": "claude",
                        "agent_status": "idle", "cwd": "/tmp", "tab_id": "t1",
                        "agent_session": {"value": "sess-parent", "source": "herdr:agent_session"},
                        "tokens": {"name": "parent"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Spawn a verified child on the live daemon and record `daemon_id`.
    let sp = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "dlchild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        sp.status.success(),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stdout)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_id = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    let status_before = sb.rpc_call_with_timeout(
        &json!({"jsonrpc": "2.0", "id": 10, "method": "daemon_status", "params": {}}),
        Some(Duration::from_secs(5)),
    );
    let daemon_id = status_before["result"]["daemon_id"]
        .as_str()
        .unwrap()
        .to_string();

    let db = Store::open(&sb.state_dir, 0).unwrap();
    let log_path = sb.mock_state.join("herdr.log");

    // 2. Deadlock path #1 (`dismiss.rs:get_active_spawn_relation`): corrupt `spawn_relations.created_at`
    //    so `get_active_spawn_relation` returns `Err(StoreFailure)` and invokes `fail_op`.
    //    Before S3 fix this self-deadlocked on `state.store()`.
    let orig_rel_created_at: i64 = db
        .connection()
        .query_row(
            "SELECT created_at FROM spawn_relations WHERE child_instance_id = ?1",
            [&child_id],
            |r| r.get(0),
        )
        .unwrap();
    db.connection()
        .execute(
            "UPDATE spawn_relations SET created_at = 'corrupt' WHERE child_instance_id = ?1",
            [&child_id],
        )
        .unwrap();

    let op_rel_fail = "op_dddddddddddddddddddddddddddddd01";
    let t0 = Instant::now();
    let resp_rel_fail = sb.rpc_call_with_timeout(
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "dismiss",
            "params": {
                "operation_id": op_rel_fail,
                "caller": {"host": "herdr", "pane_id": "w1:p1", "pid": std::process::id()},
                "args": {"full_name": "dlchild", "force": false}
            }
        }),
        Some(Duration::from_secs(5)),
    );
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "get_active_spawn_relation failure must return promptly without deadlock"
    );
    assert_eq!(
        resp_rel_fail["error"]["data"]["code"], "store_failure",
        "expected store_failure on get_active_spawn_relation fault, got: {resp_rel_fail}"
    );
    assert!(
        resp_rel_fail["error"]["data"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("select spawn_relation"),
        "fault must hit get_active_spawn_relation specifically: {resp_rel_fail}"
    );
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);
    let op_state_1: String = db
        .connection()
        .query_row(
            "SELECT state FROM operations WHERE operation_id = ?1",
            [op_rel_fail],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(op_state_1, "failed");

    // Restore `spawn_relations.created_at` and prove the SAME daemon is completely healthy!
    db.connection()
        .execute(
            "UPDATE spawn_relations SET created_at = ?1 WHERE child_instance_id = ?2",
            (orig_rel_created_at, &child_id),
        )
        .unwrap();
    let status_mid = sb.rpc_call_with_timeout(
        &json!({"jsonrpc": "2.0", "id": 12, "method": "daemon_status", "params": {}}),
        Some(Duration::from_secs(5)),
    );
    assert_eq!(status_mid["result"]["daemon_id"], daemon_id);

    // 3. Deadlock path #2 (`dismiss.rs:get_instance`): install an `AFTER INSERT ON operations`
    //    trigger for dismiss that corrupts `instances.last_seen_at` AFTER `reconcile_instance`
    //    and `reserve_operation` succeed, so `get_active_spawn_relation` passes and `get_instance`
    //    returns `Err(StoreFailure)` into `fail_op`.
    let orig_inst_last_seen: i64 = db
        .connection()
        .query_row(
            "SELECT last_seen_at FROM instances WHERE instance_id = ?1",
            [&child_id],
            |r| r.get(0),
        )
        .unwrap();
    db.connection()
        .execute_batch(&format!(
            "CREATE TRIGGER corrupt_child_after_reserve
             AFTER INSERT ON operations
             WHEN NEW.method = 'dismiss'
             BEGIN
               UPDATE instances SET last_seen_at = 'corrupt' WHERE instance_id = '{child_id}';
             END;"
        ))
        .unwrap();

    let op_inst_fail = "op_dddddddddddddddddddddddddddddd02";
    let t1 = Instant::now();
    let resp_inst_fail = sb.rpc_call_with_timeout(
        &json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "dismiss",
            "params": {
                "operation_id": op_inst_fail,
                "caller": {"host": "herdr", "pane_id": "w1:p1", "pid": std::process::id()},
                "args": {"full_name": "dlchild", "force": false}
            }
        }),
        Some(Duration::from_secs(5)),
    );
    assert!(
        t1.elapsed() < Duration::from_secs(5),
        "get_instance failure must return promptly without deadlock"
    );
    assert_eq!(
        resp_inst_fail["error"]["data"]["code"], "store_failure",
        "expected store_failure on get_instance fault, got: {resp_inst_fail}"
    );
    assert!(
        resp_inst_fail["error"]["data"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("get_instance"),
        "fault must hit get_instance specifically: {resp_inst_fail}"
    );
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);
    let op_state_2: String = db
        .connection()
        .query_row(
            "SELECT state FROM operations WHERE operation_id = ?1",
            [op_inst_fail],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(op_state_2, "failed");

    // 4. Clean up fault trigger & restore `last_seen_at`: a subsequent normal `dismiss` on the
    //    EXACT SAME daemon succeeds cleanly!
    db.connection()
        .execute_batch("DROP TRIGGER corrupt_child_after_reserve;")
        .unwrap();
    db.connection()
        .execute(
            "UPDATE instances SET last_seen_at = ?1 WHERE instance_id = ?2",
            (orig_inst_last_seen, &child_id),
        )
        .unwrap();

    let status_after = sb.rpc_call_with_timeout(
        &json!({"jsonrpc": "2.0", "id": 14, "method": "daemon_status", "params": {}}),
        Some(Duration::from_secs(5)),
    );
    assert_eq!(status_after["result"]["daemon_id"], daemon_id);

    let op_ok = "op_dddddddddddddddddddddddddddddd03";
    let resp_ok = sb.rpc_call_with_timeout(
        &json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "dismiss",
            "params": {
                "operation_id": op_ok,
                "caller": {"host": "herdr", "pane_id": "w1:p1", "pid": std::process::id()},
                "args": {"full_name": "dlchild", "force": false}
            }
        }),
        Some(Duration::from_secs(5)),
    );
    assert!(
        resp_ok["result"].is_object(),
        "subsequent dismiss on same daemon must succeed, got: {resp_ok}"
    );
    assert_eq!(resp_ok["result"]["child_instance_id"], child_id);
    assert_eq!(resp_ok["result"]["closed_tab"], true);
    assert_eq!(count_log_prefix(&log_path, "tab close"), 1);
}

#[test]
fn s3_dismiss_ownership_replacement_and_end_instance_failures_never_close_or_lose_evidence() {
    let sb = SpawnSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "parent", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp", "tab_id": "t1",
                        "terminal_id": "term_parent",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-parent"
                        },
                        "tokens": {"name": "parent", "sid": "uuid-parent"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Spawn a pre-turn-1 `herdr` `codex` child (`term_orig`).
    fs::write(sb.mock_state.join("spawn_codex_pre_turn1"), "term_orig").unwrap();
    let sp = sb
        .cmd(&[
            "spawn",
            "codex",
            "--cwd",
            "/tmp",
            "--full-name",
            "prechild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(
        sp.status.success(),
        "spawn failed: {}",
        String::from_utf8_lossy(&sp.stdout)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let orig_child_id = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();

    // Replace the pre-turn-1 terminal on `child_pane` with `term_replacement` (`term_Y != term_X`).
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["terminal_id"] = json!("term_replacement");
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    let db = Store::open(&sb.state_dir, 0).unwrap();
    let log_path = sb.mock_state.join("herdr.log");

    // 2. Inject `end_instance` write failure at `dismiss.rs:297`:
    //    MUST return observable `store_failure` retaining `stale_instance` business context,
    //    execute ZERO host closes, leave replacement target alive, NEVER escalate to
    //    `end_spawn_relation`, and NEVER delete historical parent-child evidence!
    db.connection()
        .execute_batch(
            "CREATE TRIGGER fail_end_instance
             BEFORE UPDATE OF ended_at ON instances
             WHEN NEW.ended_at IS NOT NULL
             BEGIN
               SELECT RAISE(ABORT, 'injected end_instance failure');
             END;",
        )
        .unwrap();

    let dis_end_fail = sb
        .cmd(&["dismiss", "--force", "prechild", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(
        dis_end_fail.status.code(),
        Some(10),
        "end_instance write failure must exit 10 store_failure; stdout={}",
        String::from_utf8_lossy(&dis_end_fail.stdout)
    );
    let end_fail_doc: Value = serde_json::from_slice(&dis_end_fail.stdout).unwrap();
    assert_eq!(end_fail_doc["error"]["code"], "store_failure");
    let end_fail_msg = end_fail_doc["error"]["message"].as_str().unwrap();
    assert!(
        end_fail_msg.contains("stale_instance")
            && end_fail_msg.contains("injected end_instance failure"),
        "end_instance error must preserve stale_instance context AND persistence failure: {end_fail_msg}"
    );
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // Replacement target MUST still be alive on host, and historical `spawn_relations` & `instances`
    // evidence MUST remain intact (NOT escalated to `end_spawn_relation`, NOT deleted)!
    let live_agents: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    assert!(
        live_agents["result"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["pane_id"] == child_pane && a["terminal_id"] == "term_replacement"),
        "replacement target must remain untouched on host"
    );
    let rel_after_end_fail: (i64, Option<i64>) = db
        .connection()
        .query_row(
            "SELECT COUNT(*), MAX(ended_at) FROM spawn_relations WHERE child_instance_id = ?1",
            [&orig_child_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        rel_after_end_fail.0, 1,
        "historical spawn_relation must be preserved"
    );
    assert!(
        rel_after_end_fail.1.is_none(),
        "end_instance failure must NEVER auto-escalate to end_spawn_relation"
    );
    let inst_still_exists: i64 = db
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM instances WHERE instance_id = ?1",
            [&orig_child_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(inst_still_exists, 1);

    // Drop `fail_end_instance` trigger.
    db.connection()
        .execute_batch("DROP TRIGGER fail_end_instance;")
        .unwrap();

    // 3. Inject `has_replaced_child_on_pane` query failure at `dismiss.rs:305` (with live stale row)
    //    AND `dismiss.rs:332` (after stale row is ended): BOTH must return `store_failure` (exit 10)
    //    with ZERO host closes!
    db.connection()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             PRAGMA legacy_alter_table = ON;
             ALTER TABLE spawn_relations RENAME TO spawn_relations_bak;",
        )
        .unwrap();

    // First call hits L305 (`existing = Some(inst)` -> `end_instance` succeeds -> `has_replaced_child_on_pane` fails).
    let dis_305 = sb
        .cmd(&["dismiss", "--force", "prechild", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(
        dis_305.status.code(),
        Some(10),
        "L305 has_replaced_child_on_pane failure must exit 10 store_failure; stdout={}",
        String::from_utf8_lossy(&dis_305.stdout)
    );
    let doc_305: Value = serde_json::from_slice(&dis_305.stdout).unwrap();
    assert_eq!(doc_305["error"]["code"], "store_failure");
    assert!(
        doc_305["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("check replaced child on pane"),
        "L305 fault must hit has_replaced_child_on_pane: {doc_305}"
    );
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // Second call hits L332 (`existing = None` because `orig_child_id` was ended -> `has_replaced_child_on_pane` fails).
    let dis_332 = sb
        .cmd(&["dismiss", "--force", "prechild", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(
        dis_332.status.code(),
        Some(10),
        "L332 has_replaced_child_on_pane failure must exit 10 store_failure; stdout={}",
        String::from_utf8_lossy(&dis_332.stdout)
    );
    let doc_332: Value = serde_json::from_slice(&dis_332.stdout).unwrap();
    assert_eq!(doc_332["error"]["code"], "store_failure");
    assert!(
        doc_332["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("check replaced child on pane"),
        "L332 fault must hit has_replaced_child_on_pane: {doc_332}"
    );
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // Restore `spawn_relations` -> now `dismiss` classifies replacement accurately as `stale_instance` with 0 closes!
    db.connection()
        .execute_batch(
            "ALTER TABLE spawn_relations_bak RENAME TO spawn_relations;
             PRAGMA legacy_alter_table = OFF;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
    let dis_stale = sb
        .cmd(&["dismiss", "--force", "prechild", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(dis_stale.status.code(), Some(9));
    let doc_stale: Value = serde_json::from_slice(&dis_stale.stdout).unwrap();
    assert_eq!(doc_stale["error"]["code"], "stale_instance");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // 4. Verified replacement child (`relation == None` path at `dismiss.rs:483` & `has_ended_spawn_relation`):
    //    Upgrade the replacement on `child_pane` to a verified session (`sess-rep-verified`), so
    //    `reconcile_instance` creates a new `child_rec` with `get_active_spawn_relation == Ok(None)`.
    //    Use a view over `spawn_relations_bak` that faults when `has_replaced_child_on_pane` scans
    //    `orig_child_id` -> MUST NOT deadlock, MUST return `store_failure` (exit 10), 0 host closes!
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == child_pane {
            a["agent_session"] = json!({
                "agent": "codex", "source": "herdr:codex",
                "kind": "id", "value": "uuid-replacement-verified"
            });
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    // First ensure the new replacement row is reconciled (`dismiss` would see `stale_instance` normally),
    // then install a view that errors ONLY when `orig_child_id` is inspected by `has_replaced_child_on_pane`.
    db.connection()
        .execute_batch(&format!(
            "PRAGMA foreign_keys = OFF;
             PRAGMA legacy_alter_table = ON;
             ALTER TABLE spawn_relations RENAME TO spawn_relations_bak;
             CREATE VIEW spawn_relations AS
             SELECT
               child_instance_id,
               parent_instance_id,
               session_id,
               operation_id,
               created_tab_id,
               created_at,
               ended_at
             FROM spawn_relations_bak
             WHERE CASE WHEN child_instance_id = '{orig_child_id}' THEN json('invalid') ELSE 1 END;"
        ))
        .unwrap();

    let op_483 = "op_eeeeeeeeeeeeeeeeeeeeeeeeeeeeee01";
    let t483 = Instant::now();
    let resp_483 = sb.rpc_call_with_timeout(
        &json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "dismiss",
            "params": {
                "operation_id": op_483,
                "caller": {
                    "host": "herdr",
                    "pane_id": "w1:p1",
                    "thread_id": "uuid-parent",
                    "pid": std::process::id()
                },
                "args": {"full_name": "prechild", "force": true}
            }
        }),
        Some(Duration::from_secs(5)),
    );
    assert!(t483.elapsed() < Duration::from_secs(5));
    assert_eq!(
        resp_483["error"]["data"]["code"], "store_failure",
        "L483 has_replaced_child_on_pane failure must return store_failure without deadlock: {resp_483}"
    );
    assert!(
        resp_483["error"]["data"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("check replaced child on pane"),
        "L483 fault must hit has_replaced_child_on_pane specifically: {resp_483}"
    );
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // 5. Restore `spawn_relations`, and test `has_ended_spawn_relation` DB error specifically
    //    (proving `get_active_spawn_relation` AND `has_replaced_child_on_pane` both succeed while
    //    `has_ended_spawn_relation` fails -> returns `store_failure` without deadlock & 0 closes!).
    //    We add an ended `spawn_relations` row for the current verified replacement instance on
    //    `child_pane` (higher rowid than `orig_child_id` so `has_replaced_child_on_pane`'s `LIMIT 1`
    //    matches `orig_child_id` first, then `has_ended_spawn_relation` evaluates the target row's
    //    faulting `session_id` expression!).
    db.connection()
        .execute_batch(
            "DROP VIEW spawn_relations;
             ALTER TABLE spawn_relations_bak RENAME TO spawn_relations;
             PRAGMA legacy_alter_table = OFF;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();

    let (rep_child_id, parent_inst_id, sess_id): (String, String, String) = db
        .connection()
        .query_row(
            "SELECT i.instance_id, sr.parent_instance_id, sr.session_id
             FROM instances i
             JOIN spawn_relations sr ON sr.child_instance_id = ?1
             WHERE i.pane_id = ?2 AND i.ended_at IS NULL",
            (&orig_child_id, &child_pane),
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let ended_rel_op = "op_eeeeeeeeeeeeeeeeeeeeeeeeeeeeee09";
    db.connection()
        .execute(
            "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES (?1, ?2, 'spawn', '00', 'completed', NULL, NULL, 1000, 1000)",
            (ended_rel_op, &parent_inst_id),
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT INTO spawn_relations (child_instance_id, parent_instance_id, session_id, operation_id, created_tab_id, created_at, ended_at)
             VALUES (?1, ?2, ?3, ?4, NULL, 1000, 123456)",
            (&rep_child_id, &parent_inst_id, &sess_id, ended_rel_op),
        )
        .unwrap();
    db.connection()
        .execute_batch(&format!(
            "PRAGMA foreign_keys = OFF;
             PRAGMA legacy_alter_table = ON;
             ALTER TABLE spawn_relations RENAME TO spawn_relations_bak;
             CREATE VIEW spawn_relations AS
             SELECT
               child_instance_id,
               parent_instance_id,
               CASE
                 WHEN child_instance_id = '{rep_child_id}' AND ended_at IS NOT NULL
                 THEN json('invalid')
                 ELSE session_id
               END AS session_id,
               operation_id,
               created_tab_id,
               created_at,
               ended_at
             FROM spawn_relations_bak;"
        ))
        .unwrap();

    let op_ended_err = "op_eeeeeeeeeeeeeeeeeeeeeeeeeeeeee02";
    let t_ended = Instant::now();
    let resp_ended_err = sb.rpc_call_with_timeout(
        &json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "dismiss",
            "params": {
                "operation_id": op_ended_err,
                "caller": {
                    "host": "herdr",
                    "pane_id": "w1:p1",
                    "thread_id": "uuid-parent",
                    "pid": std::process::id()
                },
                "args": {"full_name": "prechild", "force": true}
            }
        }),
        Some(Duration::from_secs(5)),
    );
    assert!(t_ended.elapsed() < Duration::from_secs(5));
    assert_eq!(
        resp_ended_err["error"]["data"]["code"], "store_failure",
        "has_ended_spawn_relation DB failure must return store_failure without deadlock: {resp_ended_err}"
    );
    assert!(
        resp_ended_err["error"]["data"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("check ended spawn relation"),
        "fault must hit has_ended_spawn_relation specifically: {resp_ended_err}"
    );
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);

    // 6. Restore `spawn_relations`, spawn a fresh verified child `endedchild`, mark its relation
    //    ended in SQLite (`ended_at IS NOT NULL`), and verify `has_ended_spawn_relation` returns
    //    `Ok(true)` -> `target_gone` (exit 6) with ZERO host closes!
    db.connection()
        .execute_batch(
            "DROP VIEW spawn_relations;
             ALTER TABLE spawn_relations_bak RENAME TO spawn_relations;
             PRAGMA legacy_alter_table = OFF;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();

    fs::remove_file(sb.mock_state.join("spawn_codex_pre_turn1")).unwrap();
    let sp2 = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "endedchild",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert!(sp2.status.success());
    let sp2_doc: Value = serde_json::from_slice(&sp2.stdout).unwrap();
    let ended_child_id = sp2_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    db.connection()
        .execute(
            "UPDATE spawn_relations SET ended_at = 123456 WHERE child_instance_id = ?1",
            [&ended_child_id],
        )
        .unwrap();
    let dis_gone = sb
        .cmd(&["dismiss", "--force", "endedchild", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("CODEX_THREAD_ID", "uuid-parent")
        .output()
        .unwrap();
    assert_eq!(dis_gone.status.code(), Some(6));
    let doc_gone: Value = serde_json::from_slice(&dis_gone.stdout).unwrap();
    assert_eq!(doc_gone["error"]["code"], "target_gone");
    assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
    assert_eq!(count_log_prefix(&log_path, "pane close"), 0);
}

#[test]
fn s3_post_projection_reconcile_failure_and_post_close_semantics() {
    // Part A: `spawn.rs:281-292` and `dismiss.rs:211` propagate `store_failure` when post-projection
    // `reconcile_instance` fails (with ZERO host spawn or close calls).
    {
        let sb = SpawnSandbox::new();
        sb.install_mock_herdr();
        fs::write(
            sb.mock_state.join("agents.json"),
            json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1", "name": null, "agent": "codex",
                            "agent_status": "idle", "cwd": "/tmp", "tab_id": "t1",
                            "terminal_id": "term_parent",
                            "agent_session": {
                                "agent": "codex", "source": "herdr:codex",
                                "kind": "id", "value": "uuid-proj-parent"
                            },
                            "tokens": {}
                        },
                        {
                            "pane_id": "w1:p2", "name": "peer", "agent": "claude",
                            "agent_status": "idle", "cwd": "/tmp", "tab_id": "t2",
                            "agent_session": {"value": "sess-peer", "source": "herdr:agent_session"},
                            "tokens": {"name": "peer"}
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();

        let warm = sb
            .cmd(&["who", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .output()
            .unwrap();
        assert!(
            warm.status.success(),
            "warm-up who failed: stdout={} stderr={}",
            String::from_utf8_lossy(&warm.stdout),
            String::from_utf8_lossy(&warm.stderr)
        );

        let db = Store::open(&sb.state_dir, 0).unwrap();
        // Fail ONLY the post-projection `reconcile_instance` update (when `current_name` transitions
        // from NULL to non-NULL after F8 assigns an auto-name).
        db.connection()
            .execute_batch(
                "CREATE TRIGGER fail_post_proj_reconcile
                 BEFORE UPDATE OF current_name ON instances
                 WHEN OLD.current_name IS NULL AND NEW.current_name IS NOT NULL
                 BEGIN
                   SELECT RAISE(ABORT, 'injected post-projection reconcile failure');
                 END;",
            )
            .unwrap();

        let log_path = sb.mock_state.join("herdr.log");

        // 1. `spawn` fails with `store_failure` (exit 10) and creates ZERO tabs/agents!
        let sp_fail = sb
            .cmd(&["spawn", "claude", "--cwd", "/tmp", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("CODEX_THREAD_ID", "uuid-proj-parent")
            .output()
            .unwrap();
        assert_eq!(
            sp_fail.status.code(),
            Some(10),
            "spawn post-projection reconcile failure must exit 10 store_failure; stdout={}",
            String::from_utf8_lossy(&sp_fail.stdout)
        );
        let sp_fail_doc: Value = serde_json::from_slice(&sp_fail.stdout).unwrap();
        assert_eq!(sp_fail_doc["error"]["code"], "store_failure");
        assert_eq!(count_log_prefix(&log_path, "tab create"), 0);
        assert_eq!(count_log_prefix(&log_path, "agent start"), 0);

        // Reset `w1:p1` name/tokens back to unclaimed so `dismiss` also triggers F8 auto-name projection.
        let mut agents_doc: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
                .unwrap();
        for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == "w1:p1" {
                a["name"] = Value::Null;
                a["tokens"] = json!({});
            }
        }
        fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

        // 2. `dismiss` fails with `store_failure` (exit 10) and performs ZERO host closes!
        let dis_fail = sb
            .cmd(&["dismiss", "peer", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("CODEX_THREAD_ID", "uuid-proj-parent")
            .output()
            .unwrap();
        assert_eq!(
            dis_fail.status.code(),
            Some(10),
            "dismiss post-projection reconcile failure must exit 10 store_failure; stdout={}",
            String::from_utf8_lossy(&dis_fail.stdout)
        );
        let dis_fail_doc: Value = serde_json::from_slice(&dis_fail.stdout).unwrap();
        assert_eq!(dis_fail_doc["error"]["code"], "store_failure");
        assert_eq!(count_log_prefix(&log_path, "tab close"), 0);
        assert_eq!(count_log_prefix(&log_path, "pane close"), 0);
    }

    // Part B: `dismiss.rs:731` preserves `OperationUnknown` even when persisting op state fails,
    // and `dismiss.rs:788-794` reports `StoreFailure` after confirmed host closure while replay
    // returns `OperationUnknown` with ZERO automatic re-close!
    {
        let sb = SpawnSandbox::new();
        sb.install_mock_hc();
        let test_pid = std::process::id();
        fs::write(
            sb.mock_state.join("terminals.json"),
            json!({
                "result": {
                    "terminals": [
                        {
                            "address": "t1", "name": "parent", "state": "live", "reported": true,
                            "turn": 1, "pid": test_pid, "created_ms": 1700000100000i64, "cwd": "/tmp",
                            "foreground": {"name": "claude", "cwd": "/tmp"},
                            "status": {"app": "claude", "state": "idle"},
                            "labels": {"patmat.name": "parent"}
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();

        let sp = sb
            .cmd(&[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                "unkchild",
                "--json",
            ])
            .env("HERDR_ENV", "0")
            .env("HC_TERMINAL_ID", "t1")
            .output()
            .unwrap();
        assert!(sp.status.success());

        let db = Store::open(&sb.state_dir, 0).unwrap();
        // Make `finish_operation(..., "unknown", ...)` fail while `hc kill` leaves terminal live!
        db.connection()
            .execute_batch(
                "CREATE TRIGGER fail_finish_unknown_op
                 BEFORE UPDATE OF state ON operations
                 WHEN NEW.state = 'unknown'
                 BEGIN
                   SELECT RAISE(ABORT, 'injected finish_operation unknown failure');
                 END;",
            )
            .unwrap();
        fs::write(sb.mock_state.join("kill_leaves_live"), "1").unwrap();
        fs::write(sb.mock_state.join("hc.log"), "").unwrap();

        let dis_unk = sb
            .cmd(&["dismiss", "unkchild", "--json"])
            .env("HERDR_ENV", "0")
            .env("HC_TERMINAL_ID", "t1")
            .output()
            .unwrap();
        assert_eq!(
            dis_unk.status.code(),
            Some(7),
            "OperationUnknown semantics must be preserved even if finish_operation fails; stdout={}",
            String::from_utf8_lossy(&dis_unk.stdout)
        );
        let unk_doc: Value = serde_json::from_slice(&dis_unk.stdout).unwrap();
        assert_eq!(unk_doc["error"]["code"], "operation_unknown");
        assert!(
            unk_doc["error"]["message"]
                .as_str()
                .unwrap()
                .contains("injected finish_operation unknown failure"),
            "persistence failure should also be surfaced in message: {unk_doc}"
        );
        let hc_log = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap();
        assert!(!hc_log.contains("rm t91"));
    }

    // Part C: `dismiss.rs:788-794` post-close `end_spawn_relation` failure returns `store_failure`
    // and replaying the same `operation_id` returns `operation_unknown` with ZERO auto-reclose!
    {
        let sb = SpawnSandbox::new();
        sb.install_mock_herdr();
        fs::write(
            sb.mock_state.join("agents.json"),
            json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1", "name": "parent", "agent": "claude",
                            "agent_status": "idle", "cwd": "/tmp", "tab_id": "t1",
                            "agent_session": {"value": "sess-parent", "source": "herdr:agent_session"},
                            "tokens": {"name": "parent"}
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();

        let sp = sb
            .cmd(&[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                "reclosechild",
                "--json",
            ])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .output()
            .unwrap();
        assert!(sp.status.success());

        let db = Store::open(&sb.state_dir, 0).unwrap();
        db.connection()
            .execute_batch(
                "CREATE TRIGGER fail_end_spawn_relation
                 BEFORE UPDATE OF ended_at ON spawn_relations
                 BEGIN
                   SELECT RAISE(ABORT, 'injected post-close end_spawn_relation failure');
                 END;",
            )
            .unwrap();

        let log_path = sb.mock_state.join("herdr.log");
        let op_post_close = "op_ffffffffffffffffffffffffffffff01";
        let resp1 = sb.rpc_call_with_timeout(
            &json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "dismiss",
                "params": {
                    "operation_id": op_post_close,
                    "caller": {"host": "herdr", "pane_id": "w1:p1", "pid": std::process::id()},
                    "args": {"full_name": "reclosechild", "force": false}
                }
            }),
            Some(Duration::from_secs(5)),
        );
        assert_eq!(
            resp1["error"]["data"]["code"], "store_failure",
            "post-close end_spawn_relation failure must return store_failure: {resp1}"
        );
        assert_eq!(
            count_log_prefix(&log_path, "tab close"),
            1,
            "host confirmed close happened exactly once"
        );

        // Drop trigger and replay the EXACT SAME `operation_id`: MUST return `operation_unknown`
        // with ZERO additional host close calls (no auto-reclose)!
        db.connection()
            .execute_batch("DROP TRIGGER fail_end_spawn_relation;")
            .unwrap();
        let resp2 = sb.rpc_call_with_timeout(
            &json!({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "dismiss",
                "params": {
                    "operation_id": op_post_close,
                    "caller": {"host": "herdr", "pane_id": "w1:p1", "pid": std::process::id()},
                    "args": {"full_name": "reclosechild", "force": false}
                }
            }),
            Some(Duration::from_secs(5)),
        );
        assert_eq!(
            resp2["error"]["data"]["code"], "operation_unknown",
            "replay after post-close persistence failure must return operation_unknown: {resp2}"
        );
        assert_eq!(
            count_log_prefix(&log_path, "tab close"),
            1,
            "replay must NEVER auto-reclose after host already closed"
        );
        assert_eq!(count_log_prefix(&log_path, "pane close"), 0);
    }
}

#[test]
fn spec_w5a_hc_transient_live_dismiss_diagnoses_accurately_and_never_kills_unverified() {
    let sb = SpawnSandbox::new();
    sb.install_mock_hc();

    // Seed parent `t1` (alpha) and peer `t2` (beta).
    let base_terms = json!({
        "result": {
            "terminals": [
                {
                    "address": "t1", "name": "alpha", "state": "live", "reported": true, "turn": 1,
                    "pid": 2001, "created_ms": 1700000010001u64, "cwd": "/tmp",
                    "foreground": {"name": "claude", "cwd": "/tmp"},
                    "status": {"app": "claude", "state": "idle"},
                    "labels": {"patmat.name": "alpha", "patmat.short": "Alpha"}
                },
                {
                    "address": "t2", "name": "beta", "state": "live", "reported": true, "turn": 1,
                    "pid": 2002, "created_ms": 1700000010002u64, "cwd": "/tmp",
                    "foreground": {"name": "claude", "cwd": "/tmp"},
                    "status": {"app": "claude", "state": "idle"},
                    "labels": {"patmat.name": "beta", "patmat.short": "Beta"}
                }
            ]
        }
    });
    fs::write(sb.mock_state.join("terminals.json"), base_terms.to_string()).unwrap();

    // 1. Spawn `hc` sub-agent `hcwork` from parent `t1`.
    let sp = sb
        .cmd(&[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "hcwork",
            "--name",
            "HCWork",
            "--json",
        ])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(
        sp.status.success(),
        "hc spawn failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_addr = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let res_id = sp_doc["data"]["reservation_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Snapshot the live child record before switching it to foreground shell.
    let terms_path = sb.mock_state.join("terminals.json");
    let live_terms_snapshot = fs::read_to_string(&terms_path).unwrap();
    let hc_log_path = sb.mock_state.join("hc.log");

    // 2. Mask `hcwork` behind a foreground `bash` command (still same `pid` + `created_ms` +
    //    `program.name = claude`, matching `extract_hc_transient_live` + `collect_preserved_live_panes`).
    {
        let mut doc: Value = serde_json::from_str(&live_terms_snapshot).unwrap();
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"].as_str() == Some(child_addr.as_str()) {
                t["reported"] = json!(false);
                t["status"] = Value::Null;
                t["program"] = json!({"name": "claude"});
                t["foreground"] = json!({"name": "bash", "pid": 99999, "cwd": "/tmp"});
            }
        }
        fs::write(&terms_path, doc.to_string()).unwrap();
    }

    let kills_before =
        count_log_prefix(&hc_log_path, "kill ") + count_log_prefix(&hc_log_path, "rm ");

    // 2a. Parent default `dismiss` by full_name, short_label, qualified `name@pane`, and pane_id
    //     MUST return `child_working` (exit 11), NOT `target_not_found`, with 0 kills!
    let qualified = format!("hcwork@{child_addr}");
    for sel in ["hcwork", "HCWork", qualified.as_str(), child_addr.as_str()] {
        let dis = sb
            .cmd(&["dismiss", sel, "--json"])
            .env("HERDR_ENV", "0")
            .env("HC_TERMINAL_ID", "t1")
            .output()
            .unwrap();
        assert_eq!(
            dis.status.code(),
            Some(11),
            "default dismiss on hc transient_live via {sel} must return exit 11 (child_working): stdout={} stderr={}",
            String::from_utf8_lossy(&dis.stdout),
            String::from_utf8_lossy(&dis.stderr)
        );
        let d_doc: Value = serde_json::from_slice(&dis.stdout).unwrap();
        assert_eq!(
            d_doc["error"]["code"], "child_working",
            "expected child_working for {sel}, got {d_doc}"
        );
    }

    // 2b. Parent `dismiss --force` while live incarnation cannot be verified MUST REFUSE to kill
    //     (`identity_unverified`, exit 9, 0 host kills)!
    for sel in ["hcwork", "HCWork", child_addr.as_str()] {
        let dis_f = sb
            .cmd(&["dismiss", sel, "--force", "--json"])
            .env("HERDR_ENV", "0")
            .env("HC_TERMINAL_ID", "t1")
            .output()
            .unwrap();
        assert_eq!(
            dis_f.status.code(),
            Some(9),
            "dismiss --force on unverified hc transient_live via {sel} must refuse with exit 9: stdout={} stderr={}",
            String::from_utf8_lossy(&dis_f.stdout),
            String::from_utf8_lossy(&dis_f.stderr)
        );
        let df_doc: Value = serde_json::from_slice(&dis_f.stdout).unwrap();
        assert_eq!(df_doc["error"]["code"], "identity_unverified");
        assert_eq!(df_doc["error"]["recovery"], "needs_user");
    }

    // 2c. Non-parent peer `t2` calling default AND `--force` dismiss on `t1`'s transient child
    //     MUST fail closed with `not_parent` (exit 9, 0 kills)!
    for args in [
        vec!["dismiss", "hcwork", "--json"],
        vec!["dismiss", "hcwork", "--force", "--json"],
        vec!["dismiss", "HCWork", "--force", "--json"],
        vec!["dismiss", child_addr.as_str(), "--force", "--json"],
    ] {
        let peer_dis = sb
            .cmd(&args)
            .env("HERDR_ENV", "0")
            .env("HC_TERMINAL_ID", "t2")
            .output()
            .unwrap();
        assert_eq!(
            peer_dis.status.code(),
            Some(9),
            "non-parent dismiss ({args:?}) must fail exit 9: stdout={}",
            String::from_utf8_lossy(&peer_dis.stdout)
        );
        let p_doc: Value = serde_json::from_slice(&peer_dis.stdout).unwrap();
        assert_eq!(p_doc["error"]["code"], "not_parent");
    }

    // 3. Negative identity evidence cases (PID reuse / mismatched `created_ms`, swapped CLI kind,
    //    reverted plain shell) MUST NEVER kill EVEN WITH `--force`!
    // 3a. Mismatched `created_ms` (PID reuse):
    {
        let mut doc: Value = serde_json::from_str(&live_terms_snapshot).unwrap();
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"].as_str() == Some(child_addr.as_str()) {
                t["reported"] = json!(false);
                t["status"] = Value::Null;
                t["created_ms"] = json!(1799999999999u64);
                t["program"] = json!({"name": "claude"});
                t["foreground"] = json!({"name": "bash", "pid": 99999, "cwd": "/tmp"});
            }
        }
        fs::write(&terms_path, doc.to_string()).unwrap();
    }
    let reuse_dis = sb
        .cmd(&["dismiss", &child_addr, "--force", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(!reuse_dis.status.success());

    // 3b. Different CLI kind (`codex` instead of `claude`):
    {
        let mut doc: Value = serde_json::from_str(&live_terms_snapshot).unwrap();
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"].as_str() == Some(child_addr.as_str()) {
                t["reported"] = json!(false);
                t["status"] = Value::Null;
                t["program"] = json!({"name": "codex"});
                t["foreground"] = json!({"name": "bash", "pid": 99999, "cwd": "/tmp"});
            }
        }
        fs::write(&terms_path, doc.to_string()).unwrap();
    }
    let swap_cli_dis = sb
        .cmd(&["dismiss", &child_addr, "--force", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(!swap_cli_dis.status.success());

    // 3c. Reverted to plain shell (`program.name = zsh`):
    {
        let mut doc: Value = serde_json::from_str(&live_terms_snapshot).unwrap();
        for t in doc["result"]["terminals"].as_array_mut().unwrap() {
            if t["address"].as_str() == Some(child_addr.as_str()) {
                t["reported"] = json!(false);
                t["status"] = Value::Null;
                t["program"] = json!({"name": "zsh"});
                t["foreground"] = json!({"name": "zsh", "pid": 99999, "cwd": "/tmp"});
            }
        }
        fs::write(&terms_path, doc.to_string()).unwrap();
    }
    let shell_dis = sb
        .cmd(&["dismiss", &child_addr, "--force", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(!shell_dis.status.success());

    assert_eq!(
        count_log_prefix(&hc_log_path, "kill ") + count_log_prefix(&hc_log_path, "rm "),
        kills_before,
        "ZERO hc kill/rm calls allowed while child identity is unverified or masked"
    );

    // 4. Child returns to verified live `claude` (`idle`) -> normal `dismiss` succeeds and frees quota!
    fs::write(&terms_path, &live_terms_snapshot).unwrap();
    let ok_dis = sb
        .cmd(&["dismiss", "hcwork", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(
        ok_dis.status.success(),
        "dismiss after foreground command finishes must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_dis.stdout),
        String::from_utf8_lossy(&ok_dis.stderr)
    );
    let store = Store::open_readonly(&sb.state_dir).unwrap();
    let det = store.get_spawn_reservation(&res_id).unwrap().unwrap();
    assert_eq!(det.record.state.as_str(), "released");
    assert!(det.record.released_at.is_some());
}
