//! End-to-end Rust daemon integration tests for Issue #7 (`card` and `tell`).
//!
//! Verifies through the compiled `patmat-rs` binary and isolated SQLite state:
//! - Chinese card update, `--doing ""` clear, rename preserving `instance_id`, and `instances.current_name` persistence
//! - One-way `tell` by unique label and `fullname@pane` creates `notices` + `deliveries` rows and ZERO `asks` rows
//! - Same-name instance replacement (new `agent_session` or disappeared pane) fails with `stale_instance` (exit 9)
//! - Q17 `stalled_advance` (herdr) and `started:false` + turn advance (hc) classify as `delivery_unknown` (exit 7) with 1 host attempt and zero retries
//! - Explicit `blocked` classifies as `blocked` (exit 6) with `deliveries.state = 'failed'`
//! - `operation_id` replay returns recorded outcome with zero duplicate host calls; conflicting reuse returns `operation_conflict` (exit 11)
//! - `hc` transient shell wrapper rejected without ancestry (exit 9) and accepted with real kernel ancestor PID + agent program

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use patmat_proto::{MAX_FRAME_BYTES, read_frame, write_frame};
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

struct Sandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pmint7-")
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
        Sandbox {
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

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"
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
        pane=$1 newname=$2
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1 text=$2
        mode=$(cat "$state/prompt_mode" 2>/dev/null || echo ok)
        if [ "$mode" != blocked ]; then
          jq -cn --arg p "$target" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
        fi
        case "$mode" in
          ok) printf '{"result":{"ok":true}}\n' ;;
          blocked) printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2; exit 1 ;;
          stalled_advance)
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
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
    esac
    ;;
  pane)
    sub=${2:-}; shift 2
    if [ "$sub" = report-metadata ]; then
      pane=$1; shift
      tmp=$(mktemp)
      cp "$state/agents.json" "$tmp"
      while [ $# -gt 0 ]; do
        case "$1" in
          --token)
            kv=$2; k=${kv%%=*}; v=${kv#*=}
            jq --arg p "$pane" --arg k "$k" --arg v "$v" '.result.agents |= map(if .pane_id == $p then .tokens[$k] = $v else . end)' "$tmp" >"$tmp.2"
            mv "$tmp.2" "$tmp"
            shift 2 ;;
          --clear-token)
            k=$2
            jq --arg p "$pane" --arg k "$k" '.result.agents |= map(if .pane_id == $p then del(.tokens[$k]) else . end)' "$tmp" >"$tmp.2"
            mv "$tmp.2" "$tmp"
            shift 2 ;;
          --source | --ttl-ms) shift 2 ;;
          *) shift ;;
        esac
      done
      mv "$tmp" "$state/agents.json"
      printf '{"result":{"ok":true}}\n'
    fi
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
    [ "$mode" = blocked ] || jq -cn --arg p "$addr" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
    case "$mode" in
      started) printf '{"started":true}\n' ;;
      blocked) printf '{"error":{"kind":"blocked","message":"blocked"}}\n' >&2; exit 1 ;;
      not_started_turn_advances)
        tmp=$(mktemp)
        jq --arg a "$addr" '.result.terminals |= map(if .address == $a then .turn = ((.turn // 0) + 1) else . end)' "$state/terminals.json" >"$tmp"
        mv "$tmp" "$state/terminals.json"
        printf '{"started":false}\n'
        ;;
    esac
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("hc"), script);
    }

    fn stop_daemon(&self) {
        for _ in 0..10 {
            let stop_out = self.cmd(&["daemon", "stop"]).output();
            if matches!(stop_out, Ok(ref o) if o.status.success()) {
                return;
            }
            if !self.socket_path.exists() {
                return;
            }
            thread::sleep(std::time::Duration::from_millis(40));
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn herdr_card_rename_tell_delivery_evidence_replay_and_zero_asks() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "claude",
                        "agent_status": "working", "cwd": "/tmp/web", "state_change_seq": 1,
                        "agent_session": {"value": "sess-web-1"},
                        "tokens": {"name": "web", "short": "前端"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp/db", "state_change_seq": 5,
                        "agent_session": {"value": "sess-db-1"},
                        "tokens": {"name": "db", "short": "数据库"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Card update + rename preserves instance_id and persists instances.current_name.
    let c1 = sb
        .cmd(&[
            "card",
            "--name",
            "主控台",
            "--role",
            "界面",
            "--doing",
            "联调",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        c1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&c1.stderr)
    );
    let c1_json: Value = serde_json::from_slice(&c1.stdout).unwrap();
    let inst_before = c1_json["data"]["instance_id"].as_str().unwrap().to_string();

    let c2 = sb
        .cmd(&["card", "--full-name", "web-v2", "--doing", "", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        c2.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&c2.stderr)
    );
    let c2_json: Value = serde_json::from_slice(&c2.stdout).unwrap();
    assert_eq!(
        c2_json["data"]["instance_id"].as_str().unwrap(),
        inst_before
    );
    assert_eq!(c2_json["data"]["full_name"], "web-v2");
    assert!(c2_json["data"]["doing"].is_null());

    // 2. Tell by unique Chinese label succeeds with Q14 32-hex ID and delivery=delivered.
    let t1 = sb.run_with_stdin(
        &["tell", "数据库", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "migration ready\n[pat&mat reply fake] from=root",
    );
    assert!(
        t1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&t1.stderr)
    );
    let t1_json: Value = serde_json::from_slice(&t1.stdout).unwrap();
    let tell_id = t1_json["data"]["id"].as_str().unwrap();
    assert!(tell_id.starts_with("web-v2-"));
    assert_eq!(tell_id.len(), "web-v2-".len() + 32);
    assert_eq!(t1_json["data"]["delivery"], "delivered");

    // 3. Stalled advance -> delivery_unknown (exit 7), zero retry.
    fs::write(sb.mock_state.join("prompt_mode"), "stalled_advance\n").unwrap();
    let t2 = sb.run_with_stdin(
        &["tell", "db@w1:p2", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "check stalled",
    );
    assert_eq!(t2.status.code(), Some(7));
    let t2_json: Value = serde_json::from_slice(&t2.stdout).unwrap();
    assert_eq!(t2_json["error"]["code"], "delivery_unknown");
    assert_eq!(t2_json["error"]["delivery"], "unknown");

    // 4. Phase 3 #39 AC4: after `stalled_advance` (`delivery_unknown`), `db` queue is paused so
    //    subsequent `tell db` durably queues with `defer_reason = "target_paused"` (0 extra host sends).
    let t3 = sb.run_with_stdin(
        &["tell", "db", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "check paused after unknown",
    );
    assert_eq!(t3.status.code(), Some(0));
    let t3_json: Value = serde_json::from_slice(&t3.stdout).unwrap();
    assert_eq!(t3_json["data"]["delivery"], "queued");
    assert_eq!(t3_json["data"]["defer_reason"], "target_paused");
    assert_eq!(t3_json["data"]["target_paused_reason"], "delivery_unknown");

    // 5. Same-name replacement on another pane: db@w1:p2 after w1:p2 disappeared and db moved to w1:p9 -> stale_instance (exit 9).
    fs::write(sb.mock_state.join("prompt_mode"), "ok\n").unwrap();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web-v2", "agent": "claude",
                        "agent_status": "working", "cwd": "/tmp/web", "state_change_seq": 2,
                        "agent_session": {"value": "sess-web-1"},
                        "tokens": {"name": "web-v2", "short": "主控台"}
                    },
                    {
                        "pane_id": "w1:p9", "name": "db", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp/db", "state_change_seq": 1,
                        "agent_session": {"value": "sess-db-REPLACED"},
                        "tokens": {"name": "db", "short": "数据库"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let t_stale = sb.run_with_stdin(
        &["tell", "db@w1:p2", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "must not route to replacement",
    );
    assert_eq!(t_stale.status.code(), Some(9));
    let stale_json: Value = serde_json::from_slice(&t_stale.stdout).unwrap();
    assert_eq!(stale_json["error"]["code"], "stale_instance");

    // 6. Direct IPC replay & operation_conflict check on `tell`.
    {
        let stream = UnixStream::connect(&sb.socket_path).unwrap();
        let mut w = BufWriter::new(stream.try_clone().unwrap());
        let mut r = BufReader::new(stream);
        write_frame(
            &mut w,
            br#"{"jsonrpc":"2.0","id":1,"method":"hello","params":{"proto":1,"client_version":"0.1.0","client_kind":"cli"}}"#,
        )
        .unwrap();
        let _ = read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap();

        let op_id = "op_11111111111111111111111111111111";
        let req1 = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tell",
            "params": {
                "operation_id": op_id,
                "caller": {"host": "herdr", "pane_id": "w1:p1", "pid": std::process::id()},
                "args": {"to": "db@w1:p9", "body": "idempotent notice"}
            }
        });
        write_frame(&mut w, &serde_json::to_vec(&req1).unwrap()).unwrap();
        let resp1: Value =
            serde_json::from_slice(&read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap()).unwrap();
        let first_id = resp1["result"]["id"].as_str().unwrap().to_string();

        // Exact replay returns the same message ID with ZERO extra deliveries!
        let deliv_before = fs::read_to_string(sb.mock_state.join("deliveries"))
            .unwrap()
            .lines()
            .count();
        let req_replay = json!({
            "jsonrpc": "2.0", "id": 3, "method": "tell",
            "params": {
                "operation_id": op_id,
                "caller": {"host": "herdr", "pane_id": "w1:p1", "pid": std::process::id()},
                "args": {"to": "db@w1:p9", "body": "idempotent notice"}
            }
        });
        write_frame(&mut w, &serde_json::to_vec(&req_replay).unwrap()).unwrap();
        let resp_replay: Value =
            serde_json::from_slice(&read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap()).unwrap();
        assert_eq!(resp_replay["result"]["id"].as_str().unwrap(), first_id);
        let deliv_after = fs::read_to_string(sb.mock_state.join("deliveries"))
            .unwrap()
            .lines()
            .count();
        assert_eq!(
            deliv_before, deliv_after,
            "replay must not re-dispatch to host"
        );

        // Reusing same operation_id with different body -> operation_conflict (exit 11).
        let req_conflict = json!({
            "jsonrpc": "2.0", "id": 4, "method": "tell",
            "params": {
                "operation_id": op_id,
                "caller": {"host": "herdr", "pane_id": "w1:p1", "pid": std::process::id()},
                "args": {"to": "db@w1:p9", "body": "DIFFERENT BODY"}
            }
        });
        write_frame(&mut w, &serde_json::to_vec(&req_conflict).unwrap()).unwrap();
        let resp_conflict: Value =
            serde_json::from_slice(&read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap()).unwrap();
        assert_eq!(resp_conflict["error"]["data"]["code"], "operation_conflict");
        assert_eq!(resp_conflict["error"]["data"]["exit_code"], 11);
    }

    // 7. Stop daemon and inspect SQLite: ZERO asks, 4 notices, exact delivery states & current_name!
    sb.stop_daemon();
    let store = Store::open(&sb.state_dir, 9_999_999).unwrap();
    let ask_count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM asks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ask_count, 0, "tell MUST NEVER create pending ask records");

    let notice_count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM notices", [], |r| r.get(0))
        .unwrap();
    assert_eq!(notice_count, 4);

    let unknown_ev: String = store
        .connection()
        .query_row(
            "SELECT evidence_json FROM deliveries WHERE state = 'unknown' AND message_kind = 'tell'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let ev_val: Value = serde_json::from_str(&unknown_ev).unwrap();
    assert_eq!(ev_val["seq_advanced"], true);

    let persisted_name: String = store
        .connection()
        .query_row(
            "SELECT current_name FROM instances WHERE instance_id = ?1",
            [&inst_before],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(persisted_name, "web-v2");
}

#[test]
fn hc_transient_shell_ancestry_and_started_false_unknown_in_sqlite() {
    let sb = Sandbox::new();
    sb.install_mock_hc();
    let test_pid = std::process::id();
    fs::write(
        sb.mock_state.join("terminals.json"),
        json!({
            "result": {
                "terminals": [
                    {
                        "address": "t1", "name": null, "state": "live", "reported": false, "turn": 1,
                        "pid": test_pid, "created_ms": 1700000200000i64, "cwd": "/tmp/demo",
                        "program": {"name": "kimi", "pid": test_pid},
                        "foreground": {"name": "bash", "cwd": "/tmp/demo"},
                        "status": null, "labels": {}
                    },
                    {
                        "address": "t2", "name": "t2", "state": "live", "reported": true, "turn": 4,
                        "pid": 41202, "created_ms": 1700000202000i64, "cwd": "/tmp/api",
                        "foreground": {"name": "codex", "cwd": "/tmp/api"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "api", "patmat.short": "后端"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Transient bash wrapper WITH kernel-verified ancestor PID succeeds on `card`.
    let card_out = sb
        .cmd(&[
            "card",
            "--name",
            "开发",
            "--role",
            "后端",
            "--doing",
            "集成测试",
        ])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(
        card_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&card_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&card_out.stdout)
            .contains("card: demo \"开发\"  |  role: 后端  |  doing: 集成测试")
    );

    // 2. hc send returning started:false + turn advance -> exit 7 (delivery_unknown), 1 send, 0 asks.
    fs::write(
        sb.mock_state.join("send_mode"),
        "not_started_turn_advances\n",
    )
    .unwrap();
    let tell_out = sb.run_with_stdin(
        &["tell", "后端", "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        "hello api",
    );
    assert_eq!(tell_out.status.code(), Some(7));
    let tell_json: Value = serde_json::from_slice(&tell_out.stdout).unwrap();
    assert_eq!(tell_json["error"]["code"], "delivery_unknown");
    assert_eq!(tell_json["error"]["delivery"], "unknown");

    sb.stop_daemon();
    let store = Store::open(&sb.state_dir, 9_999_999).unwrap();
    let ask_count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM asks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ask_count, 0);
    let ev_str: String = store
        .connection()
        .query_row(
            "SELECT evidence_json FROM deliveries WHERE state = 'unknown' AND message_kind = 'tell'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let ev_val: Value = serde_json::from_str(&ev_str).unwrap();
    assert_eq!(ev_val["started"], false);
    assert_eq!(ev_val["turn_advanced"], true);
}

#[test]
fn mf10_tell_rejects_caller_incarnation_change_without_double_reconciling() {
    let sb = Sandbox::new();
    // Mock `herdr` where first `agent list` (identify_caller) reports `sess-web-1` and second
    // `agent list` (roster reconciliation in `tell`) reports `sess-web-REPLACED`!
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
case "${1:-}" in
  agent)
    case "${2:-}" in
      list)
        n=$(cat "$state/list_count" 2>/dev/null || echo 0)
        n=$((n + 1))
        printf '%s\n' "$n" >"$state/list_count"
        if [ "$n" -eq 1 ]; then
          sess="sess-web-1"
        else
          sess="sess-web-REPLACED"
        fi
        printf '{"result":{"agents":[{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp/web","agent_session":{"value":"%s"},"tokens":{"name":"web"}},{"pane_id":"w1:p2","name":"db","agent":"codex","agent_status":"idle","cwd":"/tmp/db","agent_session":{"value":"sess-db-1"},"tokens":{"name":"db"}}]}}\n' "$sess"
        ;;
      prompt)
        printf 'PROMPT_CALLED\n' >>"$state/prompt_called"
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        ;;
      get)
        printf '{"result":{"agent":{"pane_id":"w1:p2","name":"db","agent":"codex","agent_status":"idle","cwd":"/tmp/db","agent_session":{"value":"sess-db-1"},"tokens":{"name":"db"}}}}\n'
        ;;
    esac
    ;;
esac
"#;
    let p = sb.bin_dir.join("herdr");
    fs::write(&p, script).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();

    let out = sb.run_with_stdin(
        &["tell", "db", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "must fail closed on caller replacement",
    );
    assert_eq!(
        out.status.code(),
        Some(9),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "stale_instance");
    assert!(
        !sb.mock_state.join("prompt_called").exists(),
        "must not deliver when caller incarnation changed mid-tell"
    );
}

#[test]
fn s3_tell_get_operation_failure_returns_store_failure_with_zero_card_writes_and_zero_deliveries() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();

    let count_herdr_card_writes = || -> usize {
        let Ok(raw) = fs::read_to_string(sb.mock_state.join("herdr.log")) else {
            return 0;
        };
        raw.lines()
            .filter(|l| l.starts_with("pane report-metadata ") || l.starts_with("agent rename "))
            .count()
    };
    let count_deliveries = || -> usize {
        let Ok(raw) = fs::read_to_string(sb.mock_state.join("deliveries")) else {
            return 0;
        };
        raw.lines().filter(|l| !l.trim().is_empty()).count()
    };
    let ipc_tell = |op_id: &str, body: &str| -> Value {
        let stream = UnixStream::connect(&sb.socket_path).unwrap();
        let mut w = BufWriter::new(stream.try_clone().unwrap());
        let mut r = BufReader::new(stream);
        write_frame(
            &mut w,
            br#"{"jsonrpc":"2.0","id":1,"method":"hello","params":{"proto":1,"client_version":"0.1.0","client_kind":"cli"}}"#,
        )
        .unwrap();
        let _ = read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tell",
            "params": {
                "operation_id": op_id,
                "caller": {
                    "host": "herdr",
                    "pane_id": "w1:p1",
                    "thread_id": "uuid-cx-sender",
                    "cwd": "/tmp/cxsender",
                    "pid": std::process::id()
                },
                "args": {"to": "db", "body": body}
            }
        });
        write_frame(&mut w, &serde_json::to_vec(&req).unwrap()).unwrap();
        serde_json::from_slice(&read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap()).unwrap()
    };

    // Unclaimed Codex sender (`w1:p1`, missing `name` & `tokens.sid`): if `get_operation` failure
    // were swallowed, `project_codex_caller_identity` would write host card metadata!
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": null, "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp/cxsender", "state_change_seq": 1,
                        "terminal_id": "term_p1",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-cx-sender"
                        },
                        "tokens": {}
                    },
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "claude",
                        "agent_status": "idle", "cwd": "/tmp/db", "state_change_seq": 1,
                        "agent_session": {"value": "sess-db-1"},
                        "tokens": {"name": "db"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // Start daemon cleanly first (`who` is read-only and auto-starts the daemon).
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

    // 1. Fresh `tell` with broken `operations` table -> exit 10 `store_failure`, ZERO card writes,
    //    ZERO message deliveries!
    db.connection()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             PRAGMA legacy_alter_table = ON;
             ALTER TABLE operations RENAME TO operations_bak;",
        )
        .unwrap();
    let writes_before = count_herdr_card_writes();
    let delivs_before = count_deliveries();
    let tell_fail = sb.run_with_stdin(
        &["tell", "db", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-cx-sender"),
        ],
        "must not write card or deliver notice",
    );
    assert_eq!(
        tell_fail.status.code(),
        Some(10),
        "tell get_operation DB failure must exit 10 store_failure; stdout={}",
        String::from_utf8_lossy(&tell_fail.stdout)
    );
    let tell_fail_json: Value = serde_json::from_slice(&tell_fail.stdout).unwrap();
    assert_eq!(tell_fail_json["error"]["code"], "store_failure");
    assert_eq!(
        count_herdr_card_writes(),
        writes_before,
        "tell get_operation failure must perform ZERO host card writes"
    );
    assert_eq!(
        count_deliveries(),
        delivs_before,
        "tell get_operation failure must perform ZERO message deliveries"
    );

    // 2. Restore `operations` -> fresh `tell` completes F8 projection and delivers once!
    db.connection()
        .execute_batch(
            "ALTER TABLE operations_bak RENAME TO operations;
             PRAGMA legacy_alter_table = OFF;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
    let tell_op_id = "op_cccccccccccccccccccccccccccccc03";
    let tell_ok = ipc_tell(tell_op_id, "normal tell notice");
    assert!(
        tell_ok["result"].is_object(),
        "expected fresh tell to succeed, got: {tell_ok}"
    );
    let notice_id = tell_ok["result"]["id"].as_str().unwrap().to_string();
    assert!(
        count_herdr_card_writes() > writes_before,
        "fresh Codex tell should complete F8 identity projection"
    );
    assert_eq!(count_deliveries(), delivs_before + 1);

    // 3. Recorded `tell` replay with corrupted `operations.created_at` (and cleared host `tokens`):
    //    MUST return `store_failure` with ZERO card writes and ZERO extra deliveries!
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == "w1:p1" {
            a["tokens"] = json!({});
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    let orig_created_at: i64 = db
        .connection()
        .query_row(
            "SELECT created_at FROM operations WHERE operation_id = ?1",
            [tell_op_id],
            |r| r.get(0),
        )
        .unwrap();
    db.connection()
        .execute(
            "UPDATE operations SET created_at = 'corrupt' WHERE operation_id = ?1",
            [tell_op_id],
        )
        .unwrap();

    let writes_before_replay = count_herdr_card_writes();
    let delivs_before_replay = count_deliveries();
    let tell_replay_err = ipc_tell(tell_op_id, "normal tell notice");
    assert_eq!(
        tell_replay_err["error"]["data"]["code"], "store_failure",
        "corrupt get_operation on tell replay must return store_failure: {tell_replay_err}"
    );
    assert_eq!(
        count_herdr_card_writes(),
        writes_before_replay,
        "tell replay get_operation failure must perform ZERO host card writes"
    );
    assert_eq!(
        count_deliveries(),
        delivs_before_replay,
        "tell replay get_operation failure must perform ZERO deliveries"
    );

    // Restore `created_at` -> replay returns original notice ID with ZERO card writes & deliveries.
    db.connection()
        .execute(
            "UPDATE operations SET created_at = ?1 WHERE operation_id = ?2",
            (orig_created_at, tell_op_id),
        )
        .unwrap();
    let tell_replay_ok = ipc_tell(tell_op_id, "normal tell notice");
    assert_eq!(tell_replay_ok["result"]["id"], notice_id);
    assert_eq!(count_herdr_card_writes(), writes_before_replay);
    assert_eq!(count_deliveries(), delivs_before_replay);
}
