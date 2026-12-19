//! End-to-end Rust daemon integration tests for Issue #8 (`ask` and `reply`).
//!
//! Verifies through the compiled `patmat-rs` binary and isolated SQLite state:
//! - Concurrent asks + out-of-order replies restored by sender & explicit subject / escaped 80-scalar summary
//! - All Q15 CLI forms (`reply <id>`, `reply --re <id>`, `reply <target> --re <id>`, `--refuse`)
//!   and MCP `reply` (`{re, body}`, `{to, re, body}`, `{re, body, refuse: true}`)
//! - Unrecorded legacy 6-hex ID -> `legacy_unlinked` (exit 5), unknown ID -> `unknown_id` (exit 5)
//! - Impersonation -> `not_recipient` (exit 9, zero body/sender leak), wrong target -> `target_mismatch` (exit 9)
//! - Rename continuity (same incarnation keeps association) vs same-name replacement -> `stale_instance` (exit 9)
//! - Concurrent duplicate replies -> strictly ONE winner (exit 0), all others `already_answered` (exit 11),
//!   strictly 1 reply row & 1 notification
//! - `--refuse` as valid final answer (`kind="refusal"`, `answer="answered"`, `acceptance="unverified"`)
//! - Store write failure (Tx A / Tx C / reply commit) -> `store_failure` (exit 10), never reports success
//! - Post-commit notification failure (blocked, gone, or replaced requester) -> exit 0 with Q18 warning
//!   and persisted answer intact in SQLite
//! - Delivery/execution/answer/acceptance independence across both `herdr` and `hc`, including
//!   late reply after `delivery_unknown`

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use patmat_proto::{MAX_FRAME_BYTES, PROTO_VERSION, read_frame, write_frame};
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
            .prefix("pmint8-")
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

    fn deliveries(&self) -> Vec<Value> {
        let path = self.mock_state.join("deliveries");
        let Ok(raw) = fs::read_to_string(path) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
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
        if [ -f "$state/break_next_list" ]; then
          rm -f "$state/break_next_list"
          printf '{"error":{"code":"host_unavailable","message":"injected lookup failure"}}\n' >&2
          exit 1
        fi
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
        if [ "$mode" != blocked ] && [ "$mode" != rejected ]; then
          jq -cn --arg p "$target" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
        fi
        case "$mode" in
          ok) printf '{"result":{"ok":true}}\n' ;;
          blocked) printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2; exit 1 ;;
          rejected) printf '{"error":{"code":"rejected","message":"explicitly rejected"}}\n' >&2; exit 1 ;;
          stalled_advance)
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            printf '{"error":{"code":"agent_prompt_stalled","message":"stalled"}}\n' >&2
            exit 1
            ;;
          stalled_then_break_lookup)
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            printf '1\n' >"$state/break_next_list"
            printf '{"error":{"code":"agent_prompt_stalled","message":"stalled"}}\n' >&2
            exit 1
            ;;
        esac
        ;;
      read)
        target=$1
        if [ -f "$state/read_fail_${target}" ]; then
          printf '{"error":{"code":"read_failed","message":"injected screen read failure"}}\n' >&2
          exit 1
        fi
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
    if [ -f "$state/hc_get_fail_${addr}" ]; then
      printf '{"error":{"kind":"unavailable","message":"injected hc get transient failure"}}\n' >&2
      exit 1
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
    mode=$(cat "$state/send_mode" 2>/dev/null || echo started)
    if [ "$mode" != blocked ] && [ "$mode" != transient ]; then
      jq -cn --arg p "$addr" --arg t "$text" '{pane:$p, text:$t}' >>"$state/deliveries"
    fi
    case "$mode" in
      started) printf '{"started":true}\n' ;;
      blocked) printf '{"error":{"kind":"blocked","message":"blocked"}}\n' >&2; exit 1 ;;
      transient) printf '{"error":{"kind":"unavailable","message":"hc socket temporarily unreachable"}}\n' >&2; exit 1 ;;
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

#[track_caller]
fn assert_exit_code(out: &std::process::Output, expected: i32, ctx: &str) {
    assert_eq!(
        out.status.code(),
        Some(expected),
        "{ctx}: expected exit {expected}, got {:?}; stdout={}; stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn seed_three_herdr_agents(sb: &Sandbox) {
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
                    },
                    {
                        "pane_id": "w1:p3", "name": "other", "agent": "grok",
                        "agent_status": "idle", "cwd": "/tmp/other", "state_change_seq": 2,
                        "agent_session": {"value": "sess-other-1"},
                        "tokens": {"name": "other", "short": "其他"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
}

fn set_herdr_agent_status(sb: &Sandbox, pane_id: &str, status: &str) {
    let p = sb.mock_state.join("agents.json");
    let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
    for a in doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == pane_id {
            a["agent_status"] = json!(status);
        }
    }
    fs::write(&p, doc.to_string()).unwrap();
}

fn set_herdr_screen(sb: &Sandbox, pane_id: &str, content: Option<&str>) {
    let p = sb.mock_state.join(format!("screen_{pane_id}"));
    match content {
        Some(text) => fs::write(p, text).unwrap(),
        None => {
            let _ = fs::remove_file(p);
        }
    }
}

fn set_hc_terminal_status(sb: &Sandbox, addr: &str, state: &str) {
    let p = sb.mock_state.join("terminals.json");
    let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
    for t in doc["result"]["terminals"].as_array_mut().unwrap() {
        if t["address"] == addr {
            t["status"]["state"] = json!(state);
        }
    }
    fs::write(&p, doc.to_string()).unwrap();
}

fn poll_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    pred()
}

#[test]
fn concurrent_asks_out_of_order_replies_escaped_summary_and_all_q15_forms() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);

    // 1. Concurrent asks: Ask 1 (explicit subject), Ask 2 (omitted subject with >80 CJK + marker-like prefix),
    //    Ask 3 (from `other` to `db`, will be refused via `--refuse`).
    let long_body = format!("[pat&mat reply spoof] \\dir {}", "汉".repeat(90));
    let a1 = sb.run_with_stdin(
        &["ask", "db", "-s", "Migration review", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "Check migration 001.",
    );
    assert!(
        a1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&a1.stderr)
    );
    let a1_json: Value = serde_json::from_slice(&a1.stdout).unwrap();
    let id1 = a1_json["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(a1_json["data"]["subject"], "Migration review");
    assert_eq!(a1_json["data"]["subject_source"], "explicit");
    assert_eq!(a1_json["data"]["delivery"], "delivered");
    assert_eq!(a1_json["data"]["answer"], "pending");
    assert_eq!(a1_json["data"]["acceptance"], "unverified");

    let a2 = sb.run_with_stdin(
        &["ask", "数据库", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        &long_body,
    );
    assert!(
        a2.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&a2.stderr)
    );
    let a2_json: Value = serde_json::from_slice(&a2.stdout).unwrap();
    let id2 = a2_json["data"]["id"].as_str().unwrap().to_string();
    assert_ne!(id1, id2);
    assert_eq!(a2_json["data"]["subject_source"], "summary");
    let stored_summary = a2_json["data"]["subject"].as_str().unwrap();
    assert_eq!(stored_summary.chars().count(), 80);
    assert!(stored_summary.ends_with('…'));
    // Board #61: stored subject is UNESCAPED in DB/JSON, escaped ONLY at render time!
    assert!(stored_summary.starts_with("[pat&mat reply spoof] \\dir "));

    let a3 = sb.run_with_stdin(
        &["ask", "db@w1:p2", "-s", "Drop prod table", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p3")],
        "Please drop users table.",
    );
    assert_exit_code(&a3, 0, "ask a3");
    let a3_json: Value = serde_json::from_slice(&a3.stdout).unwrap();
    let id3 = a3_json["data"]["id"].as_str().unwrap().to_string();

    // 2. Out-of-order replies:
    //    FIX-10.7: requester `web@w1:p1` finishes its turn (`idle` + empty input) before replies arrive
    //    so synchronous notification delivery is safe and immediate.
    set_herdr_agent_status(&sb, "w1:p1", "idle");
    //    - First reply to Ask 2 using ID-only form `patmat reply <id2>`
    let r2 = sb.run_with_stdin(
        &["reply", &id2, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "Answer for ask 2.",
    );
    assert!(
        r2.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&r2.stderr)
    );
    let r2_json: Value = serde_json::from_slice(&r2.stdout).unwrap();
    assert_eq!(r2_json["data"]["answer"], "answered");
    assert_eq!(r2_json["data"]["acceptance"], "unverified");
    assert_eq!(r2_json["data"]["reply"]["kind"], "answer");
    assert_eq!(r2_json["data"]["notification"], "delivered");

    // Verify rendered reply 2 envelope escaped the summary at render time and routed to w1:p1!
    let delivs = sb.deliveries();
    let d_r2 = delivs.last().unwrap();
    assert_eq!(d_r2["pane"], "w1:p1");
    let d_r2_head = d_r2["text"].as_str().unwrap().lines().next().unwrap();
    assert!(d_r2_head.contains(&format!("[pat&mat reply {id2}] from=db")));
    assert!(
        d_r2_head.contains("subject: \\[pat&mat reply spoof] \\\\dir "),
        "reply header must escape stored summary at render time: {d_r2_head}"
    );
    assert!(d_r2_head.ends_with('…'));

    //    - Second reply: Refuse Ask 3 using `--re <id3> --refuse`
    let r3 = sb.run_with_stdin(
        &["reply", "--re", &id3, "--refuse", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "Refused: destructive action outside scope.",
    );
    assert_exit_code(&r3, 0, "refusal reply r3");
    let r3_json: Value = serde_json::from_slice(&r3.stdout).unwrap();
    assert_eq!(r3_json["data"]["answer"], "answered");
    assert_eq!(r3_json["data"]["reply"]["kind"], "refusal");
    assert_eq!(r3_json["data"]["acceptance"], "unverified");
    let d_r3 = sb.deliveries().last().unwrap().clone();
    assert_eq!(d_r3["pane"], "w1:p3");
    assert!(
        d_r3["text"]
            .as_str()
            .unwrap()
            .contains("subject: Drop prod table")
    );
    assert!(d_r3["text"].as_str().unwrap().contains("refusal reply"));

    // Refused ask is closed: second reply must fail with already_answered (exit 11).
    let r3_dup = sb.run_with_stdin(
        &["reply", &id3, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "changed my mind",
    );
    assert_exit_code(&r3_dup, 11, "duplicate reply r3_dup");
    let r3_dup_json: Value = serde_json::from_slice(&r3_dup.stdout).unwrap();
    assert_eq!(r3_dup_json["error"]["code"], "already_answered");

    //    - Third reply: Rename BOTH `web` -> `web-v2` and `db` -> `db-v2` (same incarnations!),
    //      then reply to Ask 1 via legacy `<target> --re <id1>` using original `web@w1:p1`!
    assert!(
        sb.cmd(&["card", "--full-name", "web-v2"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        sb.cmd(&["card", "--full-name", "db-v2"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p2")
            .output()
            .unwrap()
            .status
            .success()
    );

    let r1 = sb.run_with_stdin(
        &["reply", "web@w1:p1", "--re", &id1, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "Migration 001 looks good.",
    );
    assert!(
        r1.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&r1.stderr)
    );
    let d_r1 = sb.deliveries().last().unwrap().clone();
    assert_eq!(d_r1["pane"], "w1:p1");
    let d_r1_head = d_r1["text"].as_str().unwrap().lines().next().unwrap();
    assert!(d_r1_head.contains(&format!("[pat&mat reply {id1}] from=db-v2")));
    assert!(d_r1_head.contains("subject: Migration review"));
}

#[test]
fn rejects_unknown_legacy_impersonation_wrong_target_and_same_name_replacement() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);

    // Send one recorded ask from `web` to `db`.
    let ask_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Top Secret Subject", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "TOP_SECRET_ASK_PAYLOAD",
    );
    assert_exit_code(&ask_out, 0, "initial secret ask");
    let ask_id = serde_json::from_slice::<Value>(&ask_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let deliv_before = sb.deliveries().len();

    // 1. Unrecorded legacy 6-hex ID -> legacy_unlinked (exit 5), zero deliveries.
    let legacy = sb.run_with_stdin(
        &["reply", "web@w1:p1", "--re", "web-00a1b2", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "legacy reply",
    );
    assert_exit_code(&legacy, 5, "legacy_unlinked reply");
    assert_eq!(
        serde_json::from_slice::<Value>(&legacy.stdout).unwrap()["error"]["code"],
        "legacy_unlinked"
    );

    // 2. Unknown new-format ID -> unknown_id (exit 5), zero deliveries.
    let unk = sb.run_with_stdin(
        &["reply", "web-ffffffffffffffffffffffffffffffff", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "unknown reply",
    );
    assert_exit_code(&unk, 5, "unknown_id reply");
    assert_eq!(
        serde_json::from_slice::<Value>(&unk.stdout).unwrap()["error"]["code"],
        "unknown_id"
    );

    // 3. Impersonator `other` (w1:p3) -> not_recipient (exit 9), leaks ZERO body/subject/sender.
    let imp = sb.run_with_stdin(
        &["reply", &ask_id, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p3")],
        "forged answer",
    );
    assert_exit_code(&imp, 9, "impersonator reply");
    let imp_text = format!(
        "{}{}",
        String::from_utf8_lossy(&imp.stdout),
        String::from_utf8_lossy(&imp.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&imp.stdout).unwrap()["error"]["code"],
        "not_recipient"
    );
    assert!(!imp_text.contains("TOP_SECRET_ASK_PAYLOAD"));
    assert!(!imp_text.contains("Top Secret Subject"));
    assert!(!imp_text.contains("web@w1:p1"));

    // 4. Genuine recipient `db` with wrong explicit target `other` -> target_mismatch (exit 9).
    let wrong = sb.run_with_stdin(
        &["reply", "other", "--re", &ask_id, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "misrouted reply",
    );
    assert_exit_code(&wrong, 9, "wrong target reply");
    assert_eq!(
        serde_json::from_slice::<Value>(&wrong.stdout).unwrap()["error"]["code"],
        "target_mismatch"
    );

    // 5. Same-name replacement instance on the SAME pane (new agent_session) -> stale_instance (exit 9)!
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "claude",
                        "agent_status": "working", "cwd": "/tmp/web", "state_change_seq": 1,
                        "agent_session": {"value": "sess-web-1"},
                        "tokens": {"name": "web"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp/db", "state_change_seq": 1,
                        "agent_session": {"value": "sess-db-REPLACED"},
                        "tokens": {"name": "db"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let replaced = sb.run_with_stdin(
        &["reply", &ask_id, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "impostor replacement",
    );
    assert_exit_code(&replaced, 9, "replaced recipient reply");
    assert_eq!(
        serde_json::from_slice::<Value>(&replaced.stdout).unwrap()["error"]["code"],
        "stale_instance"
    );

    // Zero host deliveries across all 5 rejected attempts!
    assert_eq!(sb.deliveries().len(), deliv_before);
}

#[test]
fn concurrent_duplicate_replies_have_strictly_one_winner() {
    let sb = Arc::new(Sandbox::new());
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);

    let ask_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Race check", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "Race me.",
    );
    assert_exit_code(&ask_out, 0, "race check ask");
    let ask_id = serde_json::from_slice::<Value>(&ask_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // FIX-10.7: transition requester `w1:p1` to `idle` with empty input before replies race.
    set_herdr_agent_status(&sb, "w1:p1", "idle");

    let n_threads = 8;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::with_capacity(n_threads);
    for idx in 0..n_threads {
        let sb_c = Arc::clone(&sb);
        let b_c = Arc::clone(&barrier);
        let id_c = ask_id.clone();
        handles.push(thread::spawn(move || {
            b_c.wait();
            let out = sb_c.run_with_stdin(
                &["reply", &id_c, "--json"],
                &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
                &format!("answer from worker {idx}"),
            );
            (out.status.code().unwrap_or(-1), out.stdout)
        }));
    }

    let mut winners = 0usize;
    let mut already_answered = 0usize;
    for h in handles {
        let (code, stdout) = h.join().unwrap();
        let val: Value = serde_json::from_slice(&stdout).unwrap();
        if code == 0 {
            assert_eq!(val["ok"], true);
            winners += 1;
        } else {
            assert_eq!(code, 11, "unexpected failure code {code}: {val}");
            assert_eq!(val["error"]["code"], "already_answered");
            already_answered += 1;
        }
    }
    assert_eq!(winners, 1, "strictly ONE concurrent reply must win");
    assert_eq!(already_answered, n_threads - 1);

    // 1 ask delivery + strictly 1 reply notification delivery!
    assert_eq!(sb.deliveries().len(), 2);

    sb.stop_daemon();
    let store = Store::open(&sb.state_dir, 9_999_999).unwrap();
    let reply_rows: i64 = store
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM replies WHERE ask_id = ?1",
            [&ask_id],
            |r| r.get(0),
        )
        .unwrap();
    let notif_rows: i64 = store
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM notifications WHERE ask_id = ?1",
            [&ask_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reply_rows, 1);
    assert_eq!(notif_rows, 1);
}

#[test]
fn store_write_failure_never_reports_success_and_notification_failure_preserves_answer() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);

    // Create two asks cleanly.
    let ask1 = serde_json::from_slice::<Value>(
        &sb.run_with_stdin(
            &["ask", "db", "-s", "Store fail test", "--json"],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
            "body 1",
        )
        .stdout,
    )
    .unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask2 = serde_json::from_slice::<Value>(
        &sb.run_with_stdin(
            &["ask", "db", "-s", "Notify fail test", "--json"],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
            "body 2",
        )
        .stdout,
    )
    .unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Inject SQLite write failure on `replies` via trigger -> reply MUST fail with exit 10
    //    (`store_failure`) and send ZERO notifications!
    sb.stop_daemon();
    {
        let store = Store::open(&sb.state_dir, 5_000).unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_reply_insert BEFORE INSERT ON replies
                 BEGIN
                   SELECT RAISE(ABORT, 'injected disk full on replies');
                 END;",
            )
            .unwrap();
    }
    let deliv_before = sb.deliveries().len();
    let fail_rep = sb.run_with_stdin(
        &["reply", &ask1, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "must not be reported saved",
    );
    assert_exit_code(&fail_rep, 10, "injected reply store failure");
    let fail_json: Value = serde_json::from_slice(&fail_rep.stdout).unwrap();
    assert_eq!(fail_json["ok"], false);
    assert_eq!(fail_json["error"]["code"], "store_failure");
    assert_eq!(
        sb.deliveries().len(),
        deliv_before,
        "store write failure must NEVER send reply notification"
    );

    // Drop the trigger so subsequent writes succeed, and verify ask1 is still unanswered.
    sb.stop_daemon();
    {
        let store = Store::open(&sb.state_dir, 6_000).unwrap();
        store
            .connection()
            .execute_batch("DROP TRIGGER fail_reply_insert;")
            .unwrap();
        assert!(
            store
                .get_ask_record(&ask1)
                .unwrap()
                .unwrap()
                .reply
                .is_none()
        );
    }

    // 2. Notification failure (host rejects prompt after safe pre-send check) -> reply STILL
    //    exits 0, emits Q18 warning, and preserves the answer durably in SQLite!
    //    FIX-10.7: transition `w1:p1` to `idle` + empty input so pre-send protection passes and
    //    the host `prompt_mode=blocked` rejection path is exercised.
    set_herdr_agent_status(&sb, "w1:p1", "idle");
    fs::write(sb.mock_state.join("prompt_mode"), "blocked\n").unwrap();
    let blocked_rep = sb.run_with_stdin(
        &["reply", &ask1, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "saved despite blocked requester",
    );
    assert_eq!(
        blocked_rep.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&blocked_rep.stderr)
    );
    let blocked_json: Value = serde_json::from_slice(&blocked_rep.stdout).unwrap();
    assert_eq!(blocked_json["ok"], true);
    assert_eq!(blocked_json["data"]["answer"], "answered");
    assert_eq!(blocked_json["data"]["notification"], "failed");
    assert!(
        blocked_json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("Notification failed"))
    );

    // 3. Requester exited/gone before reply -> reply STILL exits 0, notification is `skipped`,
    //    zero host prompt calls to the missing pane, and answer is durably saved!
    fs::write(sb.mock_state.join("prompt_mode"), "ok\n").unwrap();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp/db", "state_change_seq": 5,
                        "agent_session": {"value": "sess-db-1"},
                        "tokens": {"name": "db"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let deliv_before_gone = sb.deliveries().len();
    let gone_rep = sb.run_with_stdin(
        &["reply", &ask2, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "saved despite offline requester",
    );
    assert_exit_code(&gone_rep, 0, "reply with offline requester");
    let gone_json: Value = serde_json::from_slice(&gone_rep.stdout).unwrap();
    assert_eq!(gone_json["ok"], true);
    assert_eq!(gone_json["data"]["answer"], "answered");
    assert_eq!(gone_json["data"]["notification"], "skipped");
    assert_eq!(sb.deliveries().len(), deliv_before_gone);

    // Inspect SQLite: both replies are durably persisted!
    sb.stop_daemon();
    let store = Store::open(&sb.state_dir, 9_999_999).unwrap();
    let rec1 = store.get_ask_record(&ask1).unwrap().unwrap();
    assert_eq!(rec1.reply.unwrap().body, "saved despite blocked requester");
    assert_eq!(rec1.notification_state.as_deref(), Some("failed"));
    let rec2 = store.get_ask_record(&ask2).unwrap().unwrap();
    assert_eq!(rec2.reply.unwrap().body, "saved despite offline requester");
    assert_eq!(rec2.notification_state.as_deref(), Some("skipped"));
}

#[test]
fn hc_delivery_unknown_then_reply_preserves_independent_dimensions() {
    let sb = Sandbox::new();
    sb.install_mock_hc();
    fs::write(
        sb.mock_state.join("terminals.json"),
        json!({
            "result": {
                "terminals": [
                    {
                        "address": "t1", "name": "t1", "state": "live", "reported": true, "turn": 1,
                        "pid": 5101, "created_ms": 1700000101000i64, "cwd": "/tmp/app",
                        "foreground": {"name": "claude", "cwd": "/tmp/app"},
                        "status": {"app": "claude", "state": "working"},
                        "labels": {"patmat.name": "app", "patmat.short": "主控"}
                    },
                    {
                        "address": "t2", "name": "t2", "state": "live", "reported": true, "turn": 2,
                        "pid": 5102, "created_ms": 1700000102000i64, "cwd": "/tmp/api",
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

    // 1. hc `started:false` + turn advance -> exit 7 (`delivery_unknown`), persists ask + request_id.
    fs::write(
        sb.mock_state.join("send_mode"),
        "not_started_turn_advances\n",
    )
    .unwrap();
    let ask_out = sb.run_with_stdin(
        &["ask", "后端", "-s", "Uncertain delivery", "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        "Did you get this?",
    );
    assert_exit_code(&ask_out, 7, "hc delivery_unknown ask");
    let ask_err: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    assert_eq!(ask_err["error"]["code"], "delivery_unknown");
    assert_eq!(ask_err["error"]["delivery"], "unknown");
    let ask_id = ask_err["error"]["request_id"].as_str().unwrap().to_string();

    // 2. Recipient `api` still replies cleanly via formal stdio MCP -> `delivery` stays `"unknown"`,
    //    `answer` becomes `"answered"`, `acceptance` stays `"unverified"` (Q17)!
    //    FIX-10.7: transition requester `t1` to `idle` so hc native notification delivers immediately.
    set_hc_terminal_status(&sb, "t1", "idle");
    fs::write(sb.mock_state.join("send_mode"), "started\n").unwrap();
    let mcp_input = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"reply","arguments":{"re":ask_id,"body":"Yes, received and done!"}}})
    );
    let rep_out = sb.run_with_stdin(
        &["mcp"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t2")],
        &mcp_input,
    );
    assert_exit_code(&rep_out, 0, "hc formal MCP reply after delivery_unknown");
    let frames: Vec<Value> = String::from_utf8_lossy(&rep_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["id"], 1);
    assert_eq!(frames[1]["id"], 2);
    let mcp_val = &frames[1]["result"];
    assert_eq!(mcp_val["isError"], false);
    assert_eq!(mcp_val["structuredContent"]["ok"], true);
    assert_eq!(mcp_val["structuredContent"]["data"]["delivery"], "unknown");
    assert_eq!(mcp_val["structuredContent"]["data"]["answer"], "answered");
    assert_eq!(
        mcp_val["structuredContent"]["data"]["acceptance"],
        "unverified"
    );
    assert_eq!(
        mcp_val["structuredContent"]["data"]["notification"],
        "delivered"
    );
}

fn ipc_call_raw(socket: &Path, method: &str, params: Value) -> Value {
    let stream = UnixStream::connect(socket).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = BufWriter::new(stream);
    let hello = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "hello",
        "params": {"proto": PROTO_VERSION, "client_version": "0.1.0", "client_kind": "cli"}
    });
    write_frame(&mut writer, &serde_json::to_vec(&hello).unwrap()).unwrap();
    let _hello_resp = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();

    let req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": method,
        "params": params
    });
    write_frame(&mut writer, &serde_json::to_vec(&req).unwrap()).unwrap();
    let resp_bytes = read_frame(&mut reader, MAX_FRAME_BYTES).unwrap().unwrap();
    serde_json::from_slice(&resp_bytes).unwrap()
}

#[test]
fn mf09_tx_a_and_tx_c_store_failures_return_store_failure_with_request_id() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);

    // Warm up daemon so sessions/instances exist.
    let warm = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_exit_code(&warm, 0, "mf09 warm-up who");

    // 1. Tx A fault injection (`BEFORE INSERT ON asks`) -> exit 10 `store_failure`, 0 deliveries!
    sb.stop_daemon();
    {
        let store = Store::open(&sb.state_dir, 5_000).unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_tx_a_ask BEFORE INSERT ON asks
                 BEGIN
                   SELECT RAISE(ABORT, 'injected Tx A disk full');
                 END;",
            )
            .unwrap();
    }
    let deliv_before = sb.deliveries().len();
    let tx_a = sb.run_with_stdin(
        &["ask", "db", "-s", "TxA fail", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "tx a body",
    );
    assert_exit_code(&tx_a, 10, "mf09 Tx A store failure");
    let tx_a_json: Value = serde_json::from_slice(&tx_a.stdout).unwrap();
    assert_eq!(tx_a_json["error"]["code"], "store_failure");
    assert_eq!(sb.deliveries().len(), deliv_before);

    // 2. Tx C fault injection on `deliver_or_host` Ok path (`BEFORE UPDATE ON deliveries` when
    //    transitioning from 'sending' to 'delivered') -> exit 10 `store_failure` WITH request_id!
    sb.stop_daemon();
    {
        let store = Store::open(&sb.state_dir, 6_000).unwrap();
        store
            .connection()
            .execute_batch(
                "DROP TRIGGER fail_tx_a_ask;
                 CREATE TRIGGER fail_tx_c_deliv BEFORE UPDATE ON deliveries
                 WHEN OLD.state = 'sending' AND NEW.state != 'sending'
                 BEGIN
                   SELECT RAISE(ABORT, 'injected Tx C disk full');
                 END;",
            )
            .unwrap();
    }
    let tx_c_ok = sb.run_with_stdin(
        &["ask", "db", "-s", "TxC ok fail", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "tx c ok body",
    );
    assert_exit_code(&tx_c_ok, 10, "mf09 Tx C ok-path store failure");
    let tx_c_ok_json: Value = serde_json::from_slice(&tx_c_ok.stdout).unwrap();
    assert_eq!(tx_c_ok_json["error"]["code"], "store_failure");
    assert!(tx_c_ok_json["error"]["request_id"].as_str().is_some());

    // 3. Verify Tx C on `deliver_or_host` Err path using a fresh `hc` sandbox where `hc` drops
    //    `reported` to false right before `hc send` (`CapabilityUnverified` Err) while Tx C trigger fires!
    sb.stop_daemon();
    let sb_hc = Sandbox::new();
    let flip_script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
case "${1:-}" in
  connect)
    cat >/dev/null
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    if [ "$addr" = "t2" ]; then
      n=$(cat "$state/t2_get_count" 2>/dev/null || echo 0)
      n=$((n + 1))
      printf '%s\n' "$n" >"$state/t2_get_count"
      if [ "$n" -ge 2 ]; then
        printf '{"address":"t2","name":"t2","state":"live","reported":false,"turn":2,"pid":5102,"created_ms":1700000102000,"cwd":"/tmp/api","foreground":{"name":"kimi","cwd":"/tmp/api"},"status":null,"labels":{"patmat.name":"api"}}\n'
        exit 0
      fi
    fi
    jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0]' "$state/terminals.json"
    ;;
esac
"#;
    let hc_bin = sb_hc.bin_dir.join("hc");
    fs::write(&hc_bin, flip_script).unwrap();
    fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        sb_hc.mock_state.join("terminals.json"),
        json!({
            "result": {
                "terminals": [
                    {
                        "address": "t1", "name": "t1", "state": "live", "reported": true, "turn": 1,
                        "pid": 5101, "created_ms": 1700000101000i64, "cwd": "/tmp/app",
                        "foreground": {"name": "claude", "cwd": "/tmp/app"},
                        "status": {"app": "claude", "state": "working"},
                        "labels": {"patmat.name": "app"}
                    },
                    {
                        "address": "t2", "name": "t2", "state": "live", "reported": true, "turn": 2,
                        "pid": 5102, "created_ms": 1700000102000i64, "cwd": "/tmp/api",
                        "foreground": {"name": "codex", "cwd": "/tmp/api"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "api"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let warm_hc = sb_hc
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert_exit_code(&warm_hc, 0, "mf09 hc warm-up who");
    sb_hc.stop_daemon();
    {
        let store = Store::open(&sb_hc.state_dir, 8_000).unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_tx_c_err BEFORE UPDATE ON deliveries
                 WHEN OLD.state = 'sending' AND NEW.state != 'sending'
                 BEGIN
                   SELECT RAISE(ABORT, 'injected Tx C disk full on Err branch');
                 END;",
            )
            .unwrap();
    }
    let tx_c_err = sb_hc.run_with_stdin(
        &["ask", "api", "-s", "TxC err fail", "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        "tx c err body",
    );
    assert_eq!(
        tx_c_err.status.code(),
        Some(10),
        "Tx C failure on deliver Err branch must return exit 10 store_failure, not swallow; stdout={}",
        String::from_utf8_lossy(&tx_c_err.stdout)
    );
    let tx_c_err_json: Value = serde_json::from_slice(&tx_c_err.stdout).unwrap();
    assert_eq!(tx_c_err_json["error"]["code"], "store_failure");
    assert!(tx_c_err_json["error"]["request_id"].as_str().is_some());
}

#[test]
fn mf11_reply_notification_skips_when_original_requester_instance_ended_and_reappeared() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);

    // 1. web asks db.
    let ask_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Disappear test", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "Check reappearance safety",
    );
    assert_exit_code(&ask_out, 0, "mf11 initial ask");
    let ask_json: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let ask_id = ask_json["data"]["id"].as_str().unwrap().to_string();

    // 2. web disappears from roster (roster refresh marks web's original instance `ended_at`!),
    //    then reappears on the SAME pane with the SAME incarnation string!
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp/db", "state_change_seq": 5,
                        "agent_session": {"value": "sess-db-1"},
                        "tokens": {"name": "db"}
                    },
                    {
                        "pane_id": "w1:p3", "name": "other", "agent": "claude",
                        "agent_status": "idle", "cwd": "/tmp/other", "state_change_seq": 1,
                        "agent_session": {"value": "sess-other-1"},
                        "tokens": {"name": "other"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    // Trigger roster reconciliation via `other` asking `db` so `w1:p1` is marked ended in SQLite.
    let _ = sb.run_with_stdin(
        &["tell", "db", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p3")],
        "trigger reconcile",
    );

    // Reappear w1:p1 with the exact same incarnation string `sess-web-1`!
    seed_three_herdr_agents(&sb);

    let deliv_before = sb.deliveries().len();
    let rep_out = sb.run_with_stdin(
        &["reply", &ask_id, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
        "answer saved, must not notify invalidated requester",
    );
    assert_exit_code(&rep_out, 0, "mf11 reply after requester reappeared");
    let rep_json: Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(rep_json["data"]["answer"], "answered");
    assert_eq!(
        rep_json["data"]["notification"], "skipped",
        "ended requester instance must be skipped even after reappearance"
    );
    assert_eq!(
        sb.deliveries().len(),
        deliv_before,
        "zero host notification deliveries allowed for invalidated requester instance"
    );
}

#[test]
fn mf15_ask_operation_id_replay_works_after_target_blocks_or_disappears() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);

    // Ensure daemon is running.
    let warm = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_exit_code(&warm, 0, "mf15 warm-up who");

    let op_id = "op_44444444444444444444444444444444";
    let params = json!({
        "operation_id": op_id,
        "caller": {"host": "herdr", "pane_id": "w1:p1", "cwd": "/tmp/web"},
        "args": {"to": "db", "subject": "Idempotent ask", "body": "Run migration"}
    });

    // 1. Initial ask succeeds.
    let r1 = ipc_call_raw(&sb.socket_path, "ask", params.clone());
    assert!(r1.get("result").is_some(), "r1={r1}");
    let ask_id = r1["result"]["id"].as_str().unwrap().to_string();
    let deliv_after_1 = sb.deliveries().len();

    // 2. Now `db` disappears from the roster completely!
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "claude",
                        "agent_status": "working", "cwd": "/tmp/web", "state_change_seq": 3,
                        "agent_session": {"value": "sess-web-1"},
                        "tokens": {"name": "web", "short": "前端"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 3. Replaying the exact same operation_id MUST return the recorded AskResult (NOT TargetNotFound!)
    //    with zero additional host deliveries!
    let r2 = ipc_call_raw(&sb.socket_path, "ask", params);
    assert!(
        r2.get("result").is_some(),
        "replay failed after target disappeared: {r2}"
    );
    assert_eq!(r2["result"]["id"], ask_id);
    assert_eq!(sb.deliveries().len(), deliv_after_1);

    // 4. Reusing the same operation_id with altered args MUST return `operation_conflict` (exit 11)
    //    even though the target is missing!
    let conflict_params = json!({
        "operation_id": op_id,
        "caller": {"host": "herdr", "pane_id": "w1:p1", "cwd": "/tmp/web"},
        "args": {"to": "nonexistent", "subject": "Altered", "body": "Different body"}
    });
    let r3 = ipc_call_raw(&sb.socket_path, "ask", conflict_params);
    assert_eq!(r3["error"]["data"]["code"], "operation_conflict");
}

fn run_formal_mcp_call(sb: &Sandbox, envs: &[(&str, &str)], name: &str, arguments: Value) -> Value {
    let input = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":arguments}})
    );
    let out = sb.run_with_stdin(&["mcp"], envs, &input);
    assert_eq!(
        out.status.code(),
        Some(0),
        "patmat-rs mcp exited {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let frames: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(frames.len(), 2, "expected initialize + tools/call frames");
    assert_eq!(frames[0]["id"], 1);
    assert_eq!(frames[1]["id"], 2);
    frames[1]["result"].clone()
}

fn count_herdr_prompt_calls(sb: &Sandbox) -> usize {
    fs::read_to_string(sb.mock_state.join("herdr.log"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("agent prompt "))
        .count()
}

fn assert_cli_mcp_failure_parity(cli: &Value, mcp_res: &Value, expect_data: bool, label: &str) {
    assert_eq!(mcp_res["isError"], true, "{label}: MCP must set isError");
    let mcp = &mcp_res["structuredContent"];
    assert_eq!(cli["ok"], false, "{label}: CLI ok must be false");
    assert_eq!(mcp["ok"], false, "{label}: MCP ok must be false");

    for field in [
        "code",
        "exit_code",
        "stage",
        "host",
        "target",
        "delivery",
        "next_step",
    ] {
        assert_eq!(
            cli["error"][field], mcp["error"][field],
            "{label}: CLI vs MCP mismatch on error.{field}: cli={cli} mcp={mcp}"
        );
    }

    if expect_data {
        let cli_data = cli
            .get("data")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{label}: CLI missing durable data: {cli}"));
        let mcp_data = mcp
            .get("data")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{label}: MCP missing durable data: {mcp}"));

        assert_eq!(
            cli["data"]["id"], cli["error"]["request_id"],
            "{label}: CLI data.id must match error.request_id"
        );
        assert_eq!(
            mcp["data"]["id"], mcp["error"]["request_id"],
            "{label}: MCP data.id must match error.request_id"
        );
        assert_eq!(
            cli["data"]["operation_id"], cli["error"]["operation_id"],
            "{label}: CLI data.operation_id must match error.operation_id"
        );
        assert_eq!(
            mcp["data"]["operation_id"], mcp["error"]["operation_id"],
            "{label}: MCP data.operation_id must match error.operation_id"
        );
        for key in [
            "delivery",
            "execution",
            "answer",
            "acceptance",
            "subject",
            "subject_source",
            "from",
            "to",
            "reply",
            "notification",
            "timed_out",
        ] {
            assert_eq!(
                cli_data.get(key),
                mcp_data.get(key),
                "{label}: CLI vs MCP mismatch on data.{key}: cli={cli} mcp={mcp}"
            );
        }
    } else {
        assert!(
            cli.get("data").is_none(),
            "{label}: CLI must NOT fabricate data: {cli}"
        );
        assert!(
            mcp.get("data").is_none(),
            "{label}: MCP must NOT fabricate data: {mcp}"
        );
    }
}

#[test]
fn f9_cli_and_formal_mcp_ask_failure_parity_and_late_reply_recovery() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];
    let other_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p3")];

    // (a) Phase 3 #39 AC2 + #40 AC1 + #41 AC1: `blocked` target status durably enqueues and defers
    //     (`delivery="queued"`, `defer_reason="target_blocked"`) with 0 host prompt calls on BOTH
    //     CLI (`web`) and formal MCP (`other`, distinct ordinary sender per #40 single-pending-slot),
    //     then automatically delivers merged once `db` unblocks to `idle`.
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "claude",
                        "agent_status": "working", "cwd": "/tmp/web", "state_change_seq": 1,
                        "agent_session": {"value": "sess-web-1"},
                        "tokens": {"name": "web"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "db", "agent": "codex",
                        "agent_status": "blocked", "cwd": "/tmp/db", "state_change_seq": 5,
                        "agent_session": {"value": "sess-db-1"},
                        "tokens": {"name": "db"}
                    },
                    {
                        "pane_id": "w1:p3", "name": "other", "agent": "grok",
                        "agent_status": "idle", "cwd": "/tmp/other", "state_change_seq": 2,
                        "agent_session": {"value": "sess-other-1"},
                        "tokens": {"name": "other"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let deliv_before_a = sb.deliveries().len();
    let prompts_before_a = count_herdr_prompt_calls(&sb);
    let cli_pre_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Pre blocked", "--json"],
        &web_env,
        "pre blocked body",
    );
    assert_exit_code(&cli_pre_out, 0, "f9 blocked target queues durably");
    let cli_pre: Value = serde_json::from_slice(&cli_pre_out.stdout).unwrap();
    let mcp_pre = run_formal_mcp_call(
        &sb,
        &other_env,
        "ask",
        json!({"to": "db", "subject": "Pre blocked", "body": "pre blocked body"}),
    );
    assert_eq!(cli_pre["ok"], true);
    assert_eq!(cli_pre["data"]["delivery"], "queued");
    assert_eq!(cli_pre["data"]["defer_reason"], "target_blocked");
    assert_eq!(mcp_pre["isError"], false);
    assert_eq!(mcp_pre["structuredContent"]["data"]["delivery"], "queued");
    assert_eq!(
        mcp_pre["structuredContent"]["data"]["defer_reason"],
        "queue_ahead"
    );
    assert_eq!(sb.deliveries().len(), deliv_before_a);
    assert_eq!(count_herdr_prompt_calls(&sb), prompts_before_a);

    // Switch target `db` back to `idle` and wait for both queued asks to drain merged in 1 host
    // input (#41 compatible peer batching).
    let cli_pre_id = cli_pre["data"]["id"].as_str().unwrap().to_string();
    let mcp_pre_id = mcp_pre["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    seed_three_herdr_agents(&sb);
    let wait_drain_deadline = Instant::now() + Duration::from_secs(5);
    while sb.deliveries().len() < deliv_before_a + 1 && Instant::now() < wait_drain_deadline {
        thread::sleep(Duration::from_millis(30));
    }
    let delivs_after_a = sb.deliveries();
    assert_eq!(
        delivs_after_a.len(),
        deliv_before_a + 1,
        "queued blocked peer asks must merge and deliver automatically in 1 host input once db returns to idle"
    );
    let merged_a = delivs_after_a[deliv_before_a]["text"].as_str().unwrap();
    assert!(merged_a.contains("[pat&mat batch count=2 origin=peer]"));
    assert!(merged_a.contains(&cli_pre_id));
    assert!(merged_a.contains(&mcp_pre_id));

    // (b) Post-persistence permanent rejection (admitted in Tx A, host prompt returns `rejected`):
    //     BOTH CLI and formal stdio MCP attach the durable `RequestRecord` in `data` and
    //     execute zero extra host deliveries during zero-wait recovery lookup.
    fs::write(sb.mock_state.join("prompt_mode"), "rejected\n").unwrap();
    let deliv_before_b = sb.deliveries().len();
    let prompts_before_b = count_herdr_prompt_calls(&sb);
    let cli_post_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Post rejected", "--json"],
        &web_env,
        "post rejected body",
    );
    assert_exit_code(&cli_post_out, 6, "f9 post-persistence rejected");
    let cli_post: Value = serde_json::from_slice(&cli_post_out.stdout).unwrap();
    assert_eq!(count_herdr_prompt_calls(&sb), prompts_before_b + 1);
    let mcp_post = run_formal_mcp_call(
        &sb,
        &web_env,
        "ask",
        json!({"to": "db", "subject": "Post rejected", "body": "post rejected body"}),
    );
    assert_cli_mcp_failure_parity(&cli_post, &mcp_post, true, "post-persistence rejected");
    assert_eq!(cli_post["error"]["code"], "delivery_failed");
    assert_eq!(cli_post["error"]["target"], "db@w1:p2");
    assert_eq!(cli_post["error"]["delivery"], "failed");
    assert_eq!(mcp_post["structuredContent"]["data"]["delivery"], "failed");
    assert_eq!(mcp_post["structuredContent"]["data"]["answer"], "pending");
    assert_eq!(count_herdr_prompt_calls(&sb), prompts_before_b + 2);
    assert_eq!(sb.deliveries().len(), deliv_before_b);

    // (c) `delivery_unknown` (exit 7): BOTH CLI and formal stdio MCP attach durable `data`
    //     with `delivery="unknown"` and strictly 1 host delivery each (zero extra retries).
    //     Under Phase 3 #39 AC4, `delivery_unknown` pauses ONLY the affected target (`other` vs `db`),
    //     so CLI tests `other` while MCP tests `db` (proving target pause isolation + CLI/MCP parity!).
    fs::write(sb.mock_state.join("prompt_mode"), "stalled_advance\n").unwrap();
    let deliv_before_c = sb.deliveries().len();
    let cli_unk_out = sb.run_with_stdin(
        &["ask", "other", "-s", "Uncertain delivery", "--json"],
        &web_env,
        "uncertain body",
    );
    assert_exit_code(&cli_unk_out, 7, "f9 delivery_unknown ask");
    let cli_unk: Value = serde_json::from_slice(&cli_unk_out.stdout).unwrap();
    assert_eq!(sb.deliveries().len(), deliv_before_c + 1);

    // Paused `other` defers subsequent asks without hitting the host!
    let paused_followup = sb.run_with_stdin(
        &["ask", "other", "-s", "Paused followup", "--json"],
        &web_env,
        "must stay paused",
    );
    assert_exit_code(&paused_followup, 0, "paused other defers follow-up");
    let paused_json: Value = serde_json::from_slice(&paused_followup.stdout).unwrap();
    assert_eq!(paused_json["data"]["delivery"], "queued");
    assert_eq!(paused_json["data"]["defer_reason"], "target_paused");
    assert_eq!(
        paused_json["data"]["target_paused_reason"],
        "delivery_unknown"
    );
    assert_eq!(sb.deliveries().len(), deliv_before_c + 1);

    // Unpaused `db` is unaffected by paused `other` and runs MCP `delivery_unknown` parity check!
    let mcp_unk = run_formal_mcp_call(
        &sb,
        &web_env,
        "ask",
        json!({"to": "db", "subject": "Uncertain delivery", "body": "uncertain body"}),
    );
    assert_eq!(cli_unk["error"]["code"], "delivery_unknown");
    assert_eq!(cli_unk["error"]["exit_code"], 7);
    assert_eq!(cli_unk["error"]["stage"], "delivery");
    assert_eq!(cli_unk["error"]["delivery"], "unknown");
    assert_eq!(mcp_unk["isError"], true);
    assert_eq!(
        mcp_unk["structuredContent"]["error"]["code"],
        "delivery_unknown"
    );
    assert_eq!(mcp_unk["structuredContent"]["error"]["exit_code"], 7);
    assert_eq!(mcp_unk["structuredContent"]["data"]["delivery"], "unknown");
    assert_eq!(mcp_unk["structuredContent"]["data"]["answer"], "pending");
    assert_eq!(
        sb.deliveries().len(),
        deliv_before_c + 2,
        "zero-wait durable lookup must NEVER add a host delivery"
    );
    let mcp_unk_id = mcp_unk["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // (e) Lookup failure during zero-wait recovery: preserve ORIGINAL `delivery_unknown` error,
    //     do NOT overwrite it with the lookup error, do NOT fabricate `data`, NEVER resend `ask`.
    //     Use a fresh sandbox so target queues are unpaused before `stalled_then_break_lookup`.
    let sb_lf = Sandbox::new();
    sb_lf.install_mock_herdr();
    seed_three_herdr_agents(&sb_lf);
    fs::write(
        sb_lf.mock_state.join("prompt_mode"),
        "stalled_then_break_lookup\n",
    )
    .unwrap();
    let deliv_before_e = sb_lf.deliveries().len();
    let prompts_before_e = count_herdr_prompt_calls(&sb_lf);
    let cli_lf_out = sb_lf.run_with_stdin(
        &["ask", "other", "-s", "Lookup fail", "--json"],
        &web_env,
        "lookup fail body",
    );
    assert_exit_code(&cli_lf_out, 7, "f9 delivery_unknown lookup failure");
    let cli_lf: Value = serde_json::from_slice(&cli_lf_out.stdout).unwrap();
    assert_eq!(sb_lf.deliveries().len(), deliv_before_e + 1);
    assert_eq!(count_herdr_prompt_calls(&sb_lf), prompts_before_e + 1);

    let mcp_lf = run_formal_mcp_call(
        &sb_lf,
        &web_env,
        "ask",
        json!({"to": "db", "subject": "Lookup fail", "body": "lookup fail body"}),
    );
    assert_eq!(cli_lf["error"]["code"], "delivery_unknown");
    assert_eq!(mcp_lf["isError"], true);
    assert_eq!(
        mcp_lf["structuredContent"]["error"]["code"],
        "delivery_unknown"
    );
    assert!(cli_lf["data"].is_null());
    assert!(mcp_lf["structuredContent"]["data"].is_null());
    assert!(cli_lf["error"]["request_id"].is_string());
    assert!(mcp_lf["structuredContent"]["error"]["request_id"].is_string());
    assert!(cli_lf["error"]["operation_id"].is_string());
    assert!(mcp_lf["structuredContent"]["error"]["operation_id"].is_string());
    assert_eq!(
        sb_lf.deliveries().len(),
        deliv_before_e + 2,
        "lookup failure must NEVER resend ask"
    );
    assert_eq!(count_herdr_prompt_calls(&sb_lf), prompts_before_e + 2);

    // Once transient lookup fault clears, `get_result` recovers the durable record cleanly with 0 deliveries.
    let mcp_lf_id = mcp_lf["structuredContent"]["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    let deliv_before_recover = sb_lf.deliveries().len();
    let rec_mcp = run_formal_mcp_call(&sb_lf, &web_env, "get_result", json!({"id": mcp_lf_id}));
    assert_eq!(rec_mcp["isError"], true);
    assert_eq!(
        rec_mcp["structuredContent"]["error"]["code"],
        "delivery_unknown"
    );
    assert_eq!(rec_mcp["structuredContent"]["data"]["id"], mcp_lf_id);
    assert_eq!(rec_mcp["structuredContent"]["data"]["delivery"], "unknown");
    assert!(
        rec_mcp["structuredContent"]["error"]["next_step"]
            .as_str()
            .unwrap_or("")
            .contains("--wait 60"),
        "STD-2: get_result delivery_unknown next_step must specify --wait 60: {rec_mcp}"
    );
    assert_eq!(sb_lf.deliveries().len(), deliv_before_recover);
    sb_lf.stop_daemon();

    // (f) Late reply arriving after `delivery_unknown` -> `get_result` recovery parity!
    fs::write(sb.mock_state.join("prompt_mode"), "ok\n").unwrap();
    let db_delivs_before_reply = sb
        .deliveries()
        .iter()
        .filter(|d| d["pane"] == "w1:p2")
        .count();
    let late_rep = run_formal_mcp_call(
        &sb,
        &db_env,
        "reply",
        json!({"re": mcp_unk_id, "body": "Late reply received cleanly!"}),
    );
    assert_eq!(late_rep["isError"], false);
    assert_eq!(late_rep["structuredContent"]["ok"], true);
    assert_eq!(late_rep["structuredContent"]["data"]["delivery"], "unknown");
    assert_eq!(late_rep["structuredContent"]["data"]["answer"], "answered");

    let deliv_before_get = sb.deliveries().len();
    let cli_get_out = sb.run_with_stdin(&["result", &mcp_unk_id, "--json"], &web_env, "");
    assert_exit_code(&cli_get_out, 0, "f9 result recovery after late reply");
    let cli_get: Value = serde_json::from_slice(&cli_get_out.stdout).unwrap();
    let mcp_get = run_formal_mcp_call(&sb, &web_env, "get_result", json!({"id": mcp_unk_id}));
    assert_eq!(mcp_get["isError"], false);
    assert_eq!(cli_get["ok"], true);
    assert_eq!(mcp_get["structuredContent"]["ok"], true);
    assert_eq!(cli_get["data"], mcp_get["structuredContent"]["data"]);
    assert_eq!(cli_get["data"]["delivery"], "unknown");
    assert_eq!(cli_get["data"]["answer"], "answered");
    assert_eq!(cli_get["data"]["acceptance"], "unverified");
    assert_eq!(
        cli_get["data"]["reply"]["body"],
        "Late reply received cleanly!"
    );
    assert_eq!(
        sb.deliveries().len(),
        deliv_before_get,
        "get_result recovery must execute zero host deliveries"
    );
    let db_delivs_after_reply = sb
        .deliveries()
        .iter()
        .filter(|d| d["pane"] == "w1:p2")
        .count();
    assert_eq!(
        db_delivs_after_reply, db_delivs_before_reply,
        "target pane delivery count must NEVER increase during recovery"
    );
}

#[test]
fn s3_ask_and_reply_get_operation_failure_returns_store_failure_with_zero_card_writes_and_zero_deliveries()
 {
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

    // Unclaimed Codex caller (`w1:p1`, missing `name` & `tokens.sid`) and unclaimed Codex
    // recipient (`w1:p2`, missing `tokens.sid`) on `herdr`: if `get_operation` error were
    // swallowed as `false`, `project_codex_caller_identity` would immediately write host cards!
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": null, "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp/cxweb", "state_change_seq": 1,
                        "terminal_id": "term_p1",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-cx-web"
                        },
                        "tokens": {}
                    },
                    {
                        "pane_id": "w1:p2", "name": "cxdb", "agent": "codex",
                        "agent_status": "idle", "cwd": "/tmp/cxdb", "state_change_seq": 1,
                        "terminal_id": "term_p2",
                        "agent_session": {
                            "agent": "codex", "source": "herdr:codex",
                            "kind": "id", "value": "uuid-cx-db"
                        },
                        "tokens": {}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // Start daemon cleanly before injecting DB query failures (`who` is read-only and auto-starts).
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

    // Keep one SQLite handle open to inject & restore faults without triggering Store::open checks.
    let db = Store::open(&sb.state_dir, 0).unwrap();

    // 1. Fresh `ask`: break `operations` table -> `get_operation` fails -> `store_failure` (exit 10),
    //    ZERO host card writes, ZERO message deliveries!
    db.connection()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             PRAGMA legacy_alter_table = ON;
             ALTER TABLE operations RENAME TO operations_bak;",
        )
        .unwrap();
    let writes_before = count_herdr_card_writes();
    let delivs_before = sb.deliveries().len();
    let ask_fail = sb.run_with_stdin(
        &["ask", "cxdb", "-s", "DB down ask", "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "uuid-cx-web"),
        ],
        "must not write card or deliver",
    );
    assert_eq!(
        ask_fail.status.code(),
        Some(10),
        "ask get_operation DB failure must exit 10 store_failure; stdout={}",
        String::from_utf8_lossy(&ask_fail.stdout)
    );
    let ask_fail_json: Value = serde_json::from_slice(&ask_fail.stdout).unwrap();
    assert_eq!(ask_fail_json["error"]["code"], "store_failure");
    assert_eq!(
        count_herdr_card_writes(),
        writes_before,
        "ask get_operation failure must cause ZERO host card writes"
    );
    assert_eq!(
        sb.deliveries().len(),
        delivs_before,
        "ask get_operation failure must cause ZERO message deliveries"
    );

    // 2. Restore `operations` -> normal fresh `ask` completes F8 identity projection and delivers!
    db.connection()
        .execute_batch(
            "ALTER TABLE operations_bak RENAME TO operations;
             PRAGMA legacy_alter_table = OFF;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
    let ask_op_id = "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01";
    let ask_ok = ipc_call_raw(
        &sb.socket_path,
        "ask",
        json!({
            "operation_id": ask_op_id,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "thread_id": "uuid-cx-web",
                "cwd": "/tmp/cxweb",
                "pid": std::process::id()
            },
            "args": {
                "to": "cxdb",
                "subject": "Fresh ask",
                "body": "normal ask succeeds"
            }
        }),
    );
    assert!(
        ask_ok["result"].is_object(),
        "expected fresh ask to succeed, got: {ask_ok}"
    );
    let ask_id = ask_ok["result"]["id"].as_str().unwrap().to_string();
    assert!(
        count_herdr_card_writes() > writes_before,
        "fresh Codex ask should complete F8 identity projection"
    );
    assert_eq!(sb.deliveries().len(), delivs_before + 1);

    // 3. Recorded `ask` replay with corrupted `operations.created_at` (causes `get_operation` Err):
    //    even after clearing `tokens.sid` on host so projection WOULD write if invoked, replay MUST
    //    fail closed with `store_failure`, ZERO card writes, ZERO extra deliveries!
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == "w1:p1" {
            a["tokens"] = json!({});
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc.to_string()).unwrap();

    let orig_ask_created_at: i64 = db
        .connection()
        .query_row(
            "SELECT created_at FROM operations WHERE operation_id = ?1",
            [ask_op_id],
            |r| r.get(0),
        )
        .unwrap();
    db.connection()
        .execute(
            "UPDATE operations SET created_at = 'corrupt' WHERE operation_id = ?1",
            [ask_op_id],
        )
        .unwrap();

    let writes_before_replay = count_herdr_card_writes();
    let delivs_before_replay = sb.deliveries().len();
    let ask_replay_err = ipc_call_raw(
        &sb.socket_path,
        "ask",
        json!({
            "operation_id": ask_op_id,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "thread_id": "uuid-cx-web",
                "cwd": "/tmp/cxweb",
                "pid": std::process::id()
            },
            "args": {
                "to": "cxdb",
                "subject": "Fresh ask",
                "body": "normal ask succeeds"
            }
        }),
    );
    assert_eq!(
        ask_replay_err["error"]["data"]["code"], "store_failure",
        "corrupt get_operation on ask replay must return store_failure: {ask_replay_err}"
    );
    assert_eq!(
        count_herdr_card_writes(),
        writes_before_replay,
        "ask replay get_operation failure must perform ZERO host card writes"
    );
    assert_eq!(
        sb.deliveries().len(),
        delivs_before_replay,
        "ask replay get_operation failure must perform ZERO deliveries"
    );

    // Restore `created_at` -> exact replay succeeds with ZERO card writes and ZERO extra deliveries!
    db.connection()
        .execute(
            "UPDATE operations SET created_at = ?1 WHERE operation_id = ?2",
            (orig_ask_created_at, ask_op_id),
        )
        .unwrap();
    let ask_replay_ok = ipc_call_raw(
        &sb.socket_path,
        "ask",
        json!({
            "operation_id": ask_op_id,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "thread_id": "uuid-cx-web",
                "cwd": "/tmp/cxweb",
                "pid": std::process::id()
            },
            "args": {
                "to": "cxdb",
                "subject": "Fresh ask",
                "body": "normal ask succeeds"
            }
        }),
    );
    assert_eq!(ask_replay_ok["result"]["id"], ask_id);
    assert_eq!(
        count_herdr_card_writes(),
        writes_before_replay,
        "valid ask replay must perform ZERO host card writes"
    );
    assert_eq!(sb.deliveries().len(), delivs_before_replay);

    // 4. `reply` from unclaimed Codex recipient (`w1:p2`): break `operations` -> `store_failure`
    //    (exit 10), ZERO host card writes, ZERO notifications/deliveries, ZERO reply rows!
    db.connection()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             PRAGMA legacy_alter_table = ON;
             ALTER TABLE operations RENAME TO operations_bak;",
        )
        .unwrap();
    let writes_before_reply = count_herdr_card_writes();
    let delivs_before_reply = sb.deliveries().len();
    let reply_fail = sb.run_with_stdin(
        &["reply", "--re", &ask_id, "--json"],
        &[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p2"),
            ("CODEX_THREAD_ID", "uuid-cx-db"),
        ],
        "must not write card or commit reply",
    );
    assert_eq!(
        reply_fail.status.code(),
        Some(10),
        "reply get_operation DB failure must exit 10 store_failure; stdout={}",
        String::from_utf8_lossy(&reply_fail.stdout)
    );
    let reply_fail_json: Value = serde_json::from_slice(&reply_fail.stdout).unwrap();
    assert_eq!(reply_fail_json["error"]["code"], "store_failure");
    assert_eq!(
        count_herdr_card_writes(),
        writes_before_reply,
        "reply get_operation failure must perform ZERO host card writes"
    );
    assert_eq!(
        sb.deliveries().len(),
        delivs_before_reply,
        "reply get_operation failure must perform ZERO notifications/deliveries"
    );
    let reply_rows: i64 = db
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM replies WHERE ask_id = ?1",
            [&ask_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reply_rows, 0);

    // 5. Restore `operations` -> normal `reply` succeeds and projects recipient card; then corrupt
    //    its `operations.created_at` and clear `tokens.sid` -> replay fails with `store_failure`,
    //    ZERO card writes, ZERO extra notifications!
    db.connection()
        .execute_batch(
            "ALTER TABLE operations_bak RENAME TO operations;
             PRAGMA legacy_alter_table = OFF;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
    let reply_op_id = "op_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb02";
    let reply_ok = ipc_call_raw(
        &sb.socket_path,
        "reply",
        json!({
            "operation_id": reply_op_id,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p2",
                "thread_id": "uuid-cx-db",
                "cwd": "/tmp/cxdb",
                "pid": std::process::id()
            },
            "args": {
                "re": ask_id,
                "body": "clean reply answer",
                "refuse": false
            }
        }),
    );
    assert!(
        reply_ok["result"].is_object(),
        "expected fresh reply to succeed, got: {reply_ok}"
    );
    assert!(
        count_herdr_card_writes() > writes_before_reply,
        "fresh Codex reply should complete F8 identity projection"
    );
    assert_eq!(sb.deliveries().len(), delivs_before_reply + 1);

    let mut agents_doc2: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for a in agents_doc2["result"]["agents"].as_array_mut().unwrap() {
        if a["pane_id"] == "w1:p2" {
            a["tokens"] = json!({});
        }
    }
    fs::write(sb.mock_state.join("agents.json"), agents_doc2.to_string()).unwrap();

    let orig_reply_created_at: i64 = db
        .connection()
        .query_row(
            "SELECT created_at FROM operations WHERE operation_id = ?1",
            [reply_op_id],
            |r| r.get(0),
        )
        .unwrap();
    db.connection()
        .execute(
            "UPDATE operations SET created_at = 'corrupt' WHERE operation_id = ?1",
            [reply_op_id],
        )
        .unwrap();

    let writes_before_rep_replay = count_herdr_card_writes();
    let delivs_before_rep_replay = sb.deliveries().len();
    let reply_replay_err = ipc_call_raw(
        &sb.socket_path,
        "reply",
        json!({
            "operation_id": reply_op_id,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p2",
                "thread_id": "uuid-cx-db",
                "cwd": "/tmp/cxdb",
                "pid": std::process::id()
            },
            "args": {
                "re": ask_id,
                "body": "clean reply answer",
                "refuse": false
            }
        }),
    );
    assert_eq!(
        reply_replay_err["error"]["data"]["code"], "store_failure",
        "corrupt get_operation on reply replay must return store_failure: {reply_replay_err}"
    );
    assert_eq!(
        count_herdr_card_writes(),
        writes_before_rep_replay,
        "reply replay get_operation failure must perform ZERO host card writes"
    );
    assert_eq!(
        sb.deliveries().len(),
        delivs_before_rep_replay,
        "reply replay get_operation failure must perform ZERO extra notifications"
    );

    db.connection()
        .execute(
            "UPDATE operations SET created_at = ?1 WHERE operation_id = ?2",
            (orig_reply_created_at, reply_op_id),
        )
        .unwrap();
    let reply_replay_ok = ipc_call_raw(
        &sb.socket_path,
        "reply",
        json!({
            "operation_id": reply_op_id,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p2",
                "thread_id": "uuid-cx-db",
                "cwd": "/tmp/cxdb",
                "pid": std::process::id()
            },
            "args": {
                "re": ask_id,
                "body": "clean reply answer",
                "refuse": false
            }
        }),
    );
    assert!(reply_replay_ok["result"].is_object());
    assert_eq!(count_herdr_card_writes(), writes_before_rep_replay);
    assert_eq!(sb.deliveries().len(), delivs_before_rep_replay);
}

#[test]
fn fix10_herdr_and_hc_input_protection_defers_and_delivers_once() {
    // FIX-10.7 & FIX-10.9 #1:
    // - herdr: working, confirmation dialog, single-line & multiline draft, and read_screen failure
    //   all defer to `pending` with 0 host prompt calls, then drain and deliver EXACTLY ONCE when safe.
    // - hc: transient inspect failure defers to `pending` (0 `hc send` calls) and delivers once on
    //   recovery, whereas definite post-claim host rejection finishes as `failed` (never retried).
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    let count_p1 = |sb: &Sandbox, needle: &str| -> usize {
        sb.deliveries()
            .into_iter()
            .filter(|d| {
                d["pane"] == "w1:p1" && d["text"].as_str().is_some_and(|t| t.contains(needle))
            })
            .count()
    };

    // 1. Requester `working` -> pending (0 host prompts) -> idle -> delivered once.
    let a_work = sb.run_with_stdin(
        &["ask", "db", "-s", "While working", "--json"],
        &web_env,
        "q1",
    );
    assert_exit_code(&a_work, 0, "ask while working");
    let id_work = serde_json::from_slice::<Value>(&a_work.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r_work = sb.run_with_stdin(&["reply", &id_work, "--json"], &db_env, "ans working");
    assert_exit_code(&r_work, 0, "reply while requester working");
    let r_work_j: Value = serde_json::from_slice(&r_work.stdout).unwrap();
    assert_eq!(r_work_j["data"]["notification"], "pending");
    thread::sleep(Duration::from_millis(220));
    assert_eq!(
        count_p1(&sb, &id_work),
        0,
        "working requester must receive 0 host prompt calls"
    );

    set_herdr_agent_status(&sb, "w1:p1", "idle");
    assert!(
        poll_until(Duration::from_secs(5), || count_p1(&sb, &id_work) == 1),
        "deferred working notification must deliver once requester becomes idle"
    );
    thread::sleep(Duration::from_millis(200));
    assert_eq!(count_p1(&sb, &id_work), 1, "must deliver EXACTLY ONCE");

    // 2. Confirmation dialog on `idle` requester -> pending (0 host prompts) -> cleared -> delivered once.
    set_herdr_screen(
        &sb,
        "w1:p1",
        Some("Allow running shell command?\n› 1. Yes, allow once\n  2. No, reject\n"),
    );
    let a_dlg = sb.run_with_stdin(
        &["ask", "db", "-s", "Confirm dialog", "--json"],
        &web_env,
        "q2",
    );
    assert_exit_code(&a_dlg, 0, "ask confirm dialog");
    let id_dlg = serde_json::from_slice::<Value>(&a_dlg.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r_dlg = sb.run_with_stdin(&["reply", &id_dlg, "--json"], &db_env, "ans dialog");
    assert_exit_code(&r_dlg, 0, "reply during confirm dialog");
    assert_eq!(
        serde_json::from_slice::<Value>(&r_dlg.stdout).unwrap()["data"]["notification"],
        "pending"
    );
    thread::sleep(Duration::from_millis(220));
    assert_eq!(
        count_p1(&sb, &id_dlg),
        0,
        "confirmation dialog must receive 0 host prompt calls"
    );
    set_herdr_screen(&sb, "w1:p1", None);
    assert!(
        poll_until(Duration::from_secs(5), || count_p1(&sb, &id_dlg) == 1),
        "deferred confirmation-dialog notification must deliver after dialog clears"
    );
    thread::sleep(Duration::from_millis(200));
    assert_eq!(count_p1(&sb, &id_dlg), 1);

    // 3. FIX-10.9 #1: Unsent single-line draft -> multiline draft -> stays `pending` (0 host prompts)
    //    -> draft cleared -> delivered EXACTLY ONCE!
    set_herdr_screen(
        &sb,
        "w1:p1",
        Some(
            "────────────────────────────────────────\n› half typed human draft\n────────────────────────────────────────\n  ? for shortcuts\n",
        ),
    );
    let a_draft = sb.run_with_stdin(
        &["ask", "db", "-s", "Human draft", "--json"],
        &web_env,
        "q3",
    );
    assert_exit_code(&a_draft, 0, "ask human draft");
    let id_draft = serde_json::from_slice::<Value>(&a_draft.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r_draft = sb.run_with_stdin(&["reply", &id_draft, "--json"], &db_env, "ans draft");
    assert_exit_code(&r_draft, 0, "reply during human draft");
    assert_eq!(
        serde_json::from_slice::<Value>(&r_draft.stdout).unwrap()["data"]["notification"],
        "pending"
    );
    thread::sleep(Duration::from_millis(220));
    assert_eq!(
        count_p1(&sb, &id_draft),
        0,
        "unsent single-line draft must receive 0 host prompt calls"
    );
    // Switch to a multiline draft: MUST still stay `pending` with 0 host prompts!
    set_herdr_screen(
        &sb,
        "w1:p1",
        Some(
            "────────────────────────────────────────\n› \n  continued second line of draft\n────────────────────────────────────────\n  ? for shortcuts\n",
        ),
    );
    thread::sleep(Duration::from_millis(320));
    assert_eq!(
        count_p1(&sb, &id_draft),
        0,
        "multiline draft must receive 0 host prompt calls"
    );
    // Clear draft -> delivered EXACTLY ONCE!
    set_herdr_screen(&sb, "w1:p1", None);
    assert!(
        poll_until(Duration::from_secs(5), || count_p1(&sb, &id_draft) == 1),
        "deferred draft notification must deliver once draft clears"
    );
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        count_p1(&sb, &id_draft),
        1,
        "draft notification must deliver EXACTLY ONCE"
    );

    // 4. `read_screen` failure -> `pending` (0 host prompts) -> recovers -> delivered EXACTLY ONCE!
    let rf = sb.mock_state.join("read_fail_w1:p1");
    fs::write(&rf, "1").unwrap();
    let a_rf = sb.run_with_stdin(&["ask", "db", "-s", "Read fail", "--json"], &web_env, "q4");
    assert_exit_code(&a_rf, 0, "ask read fail");
    let id_rf = serde_json::from_slice::<Value>(&a_rf.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r_rf = sb.run_with_stdin(&["reply", &id_rf, "--json"], &db_env, "ans read fail");
    assert_exit_code(&r_rf, 0, "reply during read_screen failure");
    assert_eq!(
        serde_json::from_slice::<Value>(&r_rf.stdout).unwrap()["data"]["notification"],
        "pending"
    );
    thread::sleep(Duration::from_millis(220));
    assert_eq!(
        count_p1(&sb, &id_rf),
        0,
        "read_screen failure must receive 0 host prompt calls"
    );
    fs::remove_file(&rf).unwrap();
    assert!(
        poll_until(Duration::from_secs(5), || count_p1(&sb, &id_rf) == 1),
        "deferred read_screen-fail notification must deliver once read_screen recovers"
    );
    thread::sleep(Duration::from_millis(200));
    assert_eq!(count_p1(&sb, &id_rf), 1);

    // 5. `hc`: transient inspect unreachability -> `pending` (0 sends) -> recovers -> delivered once;
    //    definite post-claim `hc send` rejection -> `failed` (never retried).
    sb.stop_daemon();
    let sb_hc = Sandbox::new();
    sb_hc.install_mock_hc();
    fs::write(
        sb_hc.mock_state.join("terminals.json"),
        json!({
            "result": {
                "terminals": [
                    {
                        "address": "t1", "name": "t1", "state": "live", "reported": true, "turn": 1,
                        "pid": 6101, "created_ms": 1700000101000i64, "cwd": "/tmp/hc1",
                        "foreground": {"name": "claude", "cwd": "/tmp/hc1"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "hc-req", "patmat.short": "Req"}
                    },
                    {
                        "address": "t2", "name": "t2", "state": "live", "reported": true, "turn": 2,
                        "pid": 6102, "created_ms": 1700000102000i64, "cwd": "/tmp/hc2",
                        "foreground": {"name": "codex", "cwd": "/tmp/hc2"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "hc-rep", "patmat.short": "Rep"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let hc1_env = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
    let hc2_env = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t2")];

    let ha1 = sb_hc.run_with_stdin(
        &["ask", "hc-rep", "-s", "HC transient", "--json"],
        &hc1_env,
        "hc q1",
    );
    assert_exit_code(&ha1, 0, "hc ask transient");
    let hid1 = serde_json::from_slice::<Value>(&ha1.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let hc_get_fail = sb_hc.mock_state.join("hc_get_fail_t1");
    fs::write(&hc_get_fail, "1").unwrap();
    let hr1 = sb_hc.run_with_stdin(&["reply", &hid1, "--json"], &hc2_env, "hc ans 1");
    assert_exit_code(&hr1, 0, "hc reply transient");
    assert_eq!(
        serde_json::from_slice::<Value>(&hr1.stdout).unwrap()["data"]["notification"],
        "pending"
    );
    thread::sleep(Duration::from_millis(220));
    assert_eq!(
        sb_hc
            .deliveries()
            .iter()
            .filter(|d| d["pane"] == "t1" && d["text"].as_str().is_some_and(|t| t.contains(&hid1)))
            .count(),
        0
    );
    fs::remove_file(&hc_get_fail).unwrap();
    assert!(
        poll_until(Duration::from_secs(5), || {
            sb_hc
                .deliveries()
                .iter()
                .filter(|d| {
                    d["pane"] == "t1" && d["text"].as_str().is_some_and(|t| t.contains(&hid1))
                })
                .count()
                == 1
        }),
        "hc transient notification must deliver once hc get recovers"
    );

    let ha2 = sb_hc.run_with_stdin(
        &["ask", "hc-rep", "-s", "HC definite fail", "--json"],
        &hc1_env,
        "hc q2",
    );
    assert_exit_code(&ha2, 0, "hc ask definite fail");
    let hid2 = serde_json::from_slice::<Value>(&ha2.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(sb_hc.mock_state.join("send_mode"), "blocked\n").unwrap();
    let hr2 = sb_hc.run_with_stdin(&["reply", &hid2, "--json"], &hc2_env, "hc ans 2");
    assert_exit_code(&hr2, 0, "hc reply definite fail");
    assert_eq!(
        serde_json::from_slice::<Value>(&hr2.stdout).unwrap()["data"]["notification"],
        "failed"
    );
    fs::write(sb_hc.mock_state.join("send_mode"), "started\n").unwrap();
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        sb_hc
            .deliveries()
            .iter()
            .filter(|d| d["pane"] == "t1" && d["text"].as_str().is_some_and(|t| t.contains(&hid2)))
            .count(),
        0,
        "hc definite failed notification must NEVER be retried"
    );
}

#[test]
fn fix10_crash_after_notification_claim_recovers_to_unknown_without_resend() {
    // FIX-10.9 #8: daemon crashes strictly AFTER CAS-claiming the notification job in SQLite and
    // BEFORE sending host prompt -> startup recovery transitions `claimed -> unknown`
    // (`interrupted_during_notify`) and NEVER re-sends!
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    let ask_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Crash after claim", "--json"],
        &web_env,
        "body",
    );
    assert_exit_code(&ask_out, 0, "ask before crash");
    let ask_id = serde_json::from_slice::<Value>(&ask_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    set_herdr_agent_status(&sb, "w1:p1", "idle");
    let crash_flag = sb.state_dir.join("test_notif_crash_after_claim.flag");
    let crash_marker = sb.state_dir.join("test_notif_crashed_after_claim.marker");
    fs::write(&crash_flag, format!("{ask_id}:success:1\n")).unwrap();

    // `reply` commits reply + CAS-claims notification job, then daemon exits 99 before host prompt!
    let _rep = sb.run_with_stdin(&["reply", &ask_id, "--json"], &db_env, "saved before crash");
    assert!(
        poll_until(Duration::from_secs(5), || crash_marker.exists()),
        "daemon must reach post-claim crash hook"
    );
    assert_eq!(
        sb.deliveries()
            .iter()
            .filter(|d| d["pane"] == "w1:p1")
            .count(),
        0,
        "crashed notification must have 0 host prompt deliveries"
    );

    // Next client call auto-starts a fresh daemon -> startup recovery runs immediately.
    let res = sb.run_with_stdin(&["result", &ask_id, "--json"], &web_env, "");
    assert_exit_code(&res, 0, "result after post-claim crash recovery");
    let res_j: Value = serde_json::from_slice(&res.stdout).unwrap();
    assert_eq!(res_j["data"]["answer"], "answered");
    assert_eq!(res_j["data"]["reply"]["body"], "saved before crash");
    assert_eq!(res_j["data"]["notification"], "unknown");

    thread::sleep(Duration::from_millis(300));
    assert_eq!(
        sb.deliveries()
            .iter()
            .filter(|d| d["pane"] == "w1:p1")
            .count(),
        0,
        "recovered `unknown` notification MUST NEVER be re-sent!"
    );

    sb.stop_daemon();
    let store = Store::open(&sb.state_dir, 9_999_999).unwrap();
    let (job_state, job_err): (String, Option<String>) = store
        .connection()
        .query_row(
            "SELECT state, error_code FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'success' AND revision_seq = 1",
            [&ask_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(job_state, "unknown");
    assert_eq!(job_err.as_deref(), Some("interrupted_during_notify"));
}

#[test]
fn fix10_delivery_unknown_target_pause_blocks_notification_bypass_until_resolved() {
    // FIX-10.9 #10: When target `web@w1:p1` is paused in `target_queue_states` for
    // `delivery_unknown`, even if `w1:p1` is `idle` with an empty input box, reply notifications
    // MUST stay `pending` with 0 host prompt calls (including across daemon restart) until the
    // human resolves `delivery_unknown` via `resolve_delivery`!
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    fs::write(
        sb.state_dir.join("test_auth_policy.json"),
        json!({ "mode": "approve" }).to_string(),
    )
    .unwrap();
    set_herdr_agent_status(&sb, "w1:p1", "idle");

    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];
    let other_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p3")];

    // 1. `web` asks `db` cleanly.
    let ask_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Paused target reply", "--json"],
        &web_env,
        "Please reply later",
    );
    assert_exit_code(&ask_out, 0, "ask from web to db");
    let ask_id = serde_json::from_slice::<Value>(&ask_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Trigger `delivery_unknown` targeting `web@w1:p1`, pausing `w1:p1` in `target_queue_states`.
    fs::write(sb.mock_state.join("prompt_mode"), "stalled_advance\n").unwrap();
    let unk_out = sb.run_with_stdin(
        &["ask", "web", "-s", "Uncertain prompt", "--json"],
        &other_env,
        "Did this land?",
    );
    assert_exit_code(
        &unk_out,
        7,
        "stalled ask to web must exit 7 delivery_unknown",
    );
    let unk_id = serde_json::from_slice::<Value>(&unk_out.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(sb.mock_state.join("prompt_mode"), "ok\n").unwrap();
    set_herdr_agent_status(&sb, "w1:p1", "idle");

    let count_reply_delivs = |sb: &Sandbox| -> usize {
        sb.deliveries()
            .into_iter()
            .filter(|d| {
                d["pane"] == "w1:p1" && d["text"].as_str().is_some_and(|t| t.contains(&ask_id))
            })
            .count()
    };

    // 3. `db` replies while `w1:p1` is `idle` + empty screen + `prompt_mode=ok`, BUT paused for
    //    `delivery_unknown` -> MUST stay `pending` with 0 host prompt calls!
    let rep_out = sb.run_with_stdin(
        &["reply", &ask_id, "--json"],
        &db_env,
        "Must NOT bypass delivery_unknown pause",
    );
    assert_exit_code(&rep_out, 0, "reply while requester paused");
    let rep_j: Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(rep_j["data"]["notification"], "pending");
    thread::sleep(Duration::from_millis(300));
    assert_eq!(
        count_reply_delivs(&sb),
        0,
        "paused delivery_unknown target MUST block notification bypass"
    );

    // 4. Restart daemon -> STILL paused with 0 host prompt calls!
    sb.stop_daemon();
    let res_still = sb.run_with_stdin(&["result", &ask_id, "--json"], &db_env, "");
    assert_exit_code(&res_still, 0, "bystander result check after restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&res_still.stdout).unwrap()["data"]["notification"],
        "pending"
    );
    thread::sleep(Duration::from_millis(300));
    assert_eq!(
        count_reply_delivs(&sb),
        0,
        "notification MUST remain blocked after daemon restart while delivery_unknown is unresolved"
    );

    // 5. Resolve `delivery_unknown` -> unpauses `w1:p1` -> deferred notification delivers EXACTLY ONCE!
    let resolve_out = sb
        .cmd(&[
            "manage",
            "resolve-delivery",
            &unk_id,
            "--action",
            "abandon",
            "--note",
            "verified manually",
            "--json",
        ])
        .output()
        .unwrap();
    assert_exit_code(&resolve_out, 0, "manage resolve-delivery abandon");

    assert!(
        poll_until(Duration::from_secs(5), || count_reply_delivs(&sb) == 1),
        "deferred reply notification must deliver once delivery_unknown pause is resolved"
    );
    thread::sleep(Duration::from_millis(250));
    assert_eq!(count_reply_delivs(&sb), 1, "must deliver EXACTLY ONCE");
}
