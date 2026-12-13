//! End-to-end Rust daemon integration tests for Issue #10 (`spawn` & `dismiss`; rulings Q3, Q4,
//! Q5, Q8, Q11, Q12, Q20, Q24, Q25).

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

use patmat_proto::{MAX_FRAME_BYTES, PROTO_VERSION, read_frame, write_frame};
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
            .tempdir_in("/private/tmp")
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
        format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.bin_dir.display())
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
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0] // empty' "$state/terminals.json")
    if [ -z "$out" ]; then
      printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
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
        let stream = UnixStream::connect(&self.socket_path).unwrap();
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
        let resp_bytes = read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap();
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
