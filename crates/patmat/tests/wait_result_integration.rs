//! End-to-end Rust daemon & MCP stdio integration tests for Issue #9
//! (`[06] 等待与历史结果查询` + native Rust `patmat-rs mcp` takeover).
//!
//! Verifies through the compiled `patmat-rs` binary and isolated SQLite state:
//! - Reply arriving BEFORE wait starts (`result --wait`), AFTER timeout + reconnect (`result <id>`
//!   and `result --operation <op_id>`), and when notification failed (`notification="failed"` /
//!   `"skipped"`)
//! - Refusal (`--refuse`) returned as valid final answer (exit 0, `answer="answered"`,
//!   `reply.kind="refusal"`, `acceptance="unverified"`)
//! - Timing out (`exit 8`) or canceling (`SIGINT` -> `exit 130`) a wait does NOT cancel the
//!   underlying ask and cleanly releases daemon waiter resources (`active_waiters == 0`)
//! - Daemon restart preserves persisted asks/replies/delivery states and NEVER re-triggers
//!   duplicate notifications or auto-redispatches interrupted deliveries (`queued`->`failed`,
//!   `sending`->`unknown`, `claimed`->`unknown`); daemon stop during an active wait returns
//!   `daemon_stopping` (exit 4)
//! - Explicit `failed` (exit 6) vs `delivery_unknown` (exit 7) separation with concrete inspect
//!   next-step commands and zero auto-redispatch; late reply after `delivery_unknown` returns exit 0
//!   while preserving `delivery="unknown"`
//! - Q16 caller access control (requester, renamed requester, recipient allowed; unrelated peer,
//!   replaced incarnation, cross-session caller rejected with `not_authorized` exit 9 and zero leaks)
//! - Native Rust `patmat-rs mcp` stdio server: non-blocking wait (`ping`/`who` answer immediately
//!   while `get_result{wait_seconds}` is blocked), `notifications/cancelled` releases daemon waiter
//!   without cancelling ask, `ask{wait_seconds}`, client disconnect/death releases daemon waiter,
//!   outside-host/nested-host gating, and Q10 redacted `PATMAT_MCP_LOG`

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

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
            .prefix("pmint9-")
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

    fn daemon_status(&self) -> Value {
        let out = self.run_no_stdin(&["daemon", "status", "--json"], &[]);
        assert!(
            out.status.success(),
            "daemon status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn active_waiters(&self) -> u64 {
        self.daemon_status()["data"]["active_waiters"]
            .as_u64()
            .unwrap_or(0)
    }

    fn wait_for_waiters(&self, target: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.active_waiters() == target {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        self.active_waiters() == target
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
agents_file="$state/agents.json"
if [ -n "${HERDR_SOCKET_PATH:-}" ] && [ -f "$state/session_agents.json" ]; then
  if jq -e --arg s "$HERDR_SOCKET_PATH" 'has($s)' "$state/session_agents.json" >/dev/null 2>&1; then
    agents_file="$state/tmp_agents_$$.json"
    jq -c --arg s "$HERDR_SOCKET_PATH" '.[$s]' "$state/session_agents.json" >"$agents_file"
    trap 'rm -f "$agents_file"' EXIT
  fi
fi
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
        cat "$agents_file"
        ;;
      get)
        target=$1
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$agents_file")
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
          rejected) printf '{"error":{"code":"pane_closed","message":"pane closed"}}\n' >&2; exit 1 ;;
          stalled_advance)
            tmp=$(mktemp)
            jq --arg t "$target" '.result.agents |= map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            printf '{"error":{"code":"agent_prompt_stalled","message":"stalled"}}\n' >&2
            exit 1
            ;;
        esac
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
        for _ in 0..15 {
            let stop_out = self.cmd(&["daemon", "stop"]).output();
            if matches!(stop_out, Ok(ref o) if o.status.success()) {
                return;
            }
            if !self.socket_path.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(40));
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

#[test]
fn reply_before_wait_after_timeout_reconnect_notification_failure_and_refusal() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    // 1. Reply arrives BEFORE wait starts -> `result <id> --wait 10` returns immediately (exit 0).
    let a1 = sb.run_with_stdin(
        &["ask", "db", "-s", "Pre-replied", "--json"],
        &web_env,
        "Check schema.",
    );
    assert!(a1.status.success());
    let a1_json: Value = serde_json::from_slice(&a1.stdout).unwrap();
    let id1 = a1_json["data"]["id"].as_str().unwrap().to_string();

    // Pending immediate read (wait=0) returns exit 0 with answer="pending", acceptance="unverified".
    let pend = sb.run_no_stdin(&["result", &id1, "--json"], &web_env);
    assert_eq!(pend.status.code(), Some(0));
    let pend_json: Value = serde_json::from_slice(&pend.stdout).unwrap();
    assert_eq!(pend_json["ok"], true);
    assert_eq!(pend_json["data"]["delivery"], "delivered");
    assert_eq!(pend_json["data"]["answer"], "pending");
    assert_eq!(pend_json["data"]["acceptance"], "unverified");
    assert!(pend_json["data"]["reply"].is_null());

    // Recipient replies BEFORE requester waits.
    assert!(
        sb.run_with_stdin(&["reply", &id1], &db_env, "Schema verified.")
            .status
            .success()
    );
    let t0 = Instant::now();
    let res1 = sb.run_no_stdin(&["result", &id1, "--wait", "10", "--json"], &web_env);
    assert_eq!(res1.status.code(), Some(0));
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "reply-before-wait must return immediately"
    );
    let res1_json: Value = serde_json::from_slice(&res1.stdout).unwrap();
    assert_eq!(res1_json["ok"], true);
    assert_eq!(res1_json["data"]["answer"], "answered");
    assert_eq!(res1_json["data"]["acceptance"], "unverified");
    assert_eq!(res1_json["data"]["reply"]["kind"], "answer");
    assert_eq!(res1_json["data"]["reply"]["body"], "Schema verified.");
    assert_eq!(res1_json["data"]["notification"], "delivered");
    assert_eq!(res1_json["data"]["timed_out"], false);

    // 2. `ask --wait 1` times out (exit 8) -> ask remains open; late reply arrives;
    //    reconnected requester queries by BOTH `<id>` and `--operation <op_id>` cleanly!
    let a2 = sb.run_with_stdin(
        &["ask", "db", "-s", "Late reply", "--wait", "1", "--json"],
        &web_env,
        "Slow query.",
    );
    assert_eq!(
        a2.status.code(),
        Some(8),
        "timed-out ask --wait must exit 8"
    );
    let a2_json: Value = serde_json::from_slice(&a2.stdout).unwrap();
    assert_eq!(a2_json["ok"], false);
    assert_eq!(a2_json["error"]["code"], "wait_timeout");
    assert_eq!(a2_json["data"]["timed_out"], true);
    assert_eq!(a2_json["data"]["answer"], "pending");
    let id2 = a2_json["data"]["id"].as_str().unwrap().to_string();
    let op2 = a2_json["data"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Late reply arrives while requester notification is blocked -> reply exits 0 with notification="failed"!
    fs::write(sb.mock_state.join("prompt_mode"), "blocked\n").unwrap();
    let r2 = sb.run_with_stdin(
        &["reply", &id2, "--json"],
        &db_env,
        "Late answer after notification failed.",
    );
    assert_eq!(r2.status.code(), Some(0));
    let r2_json: Value = serde_json::from_slice(&r2.stdout).unwrap();
    assert_eq!(r2_json["data"]["notification"], "failed");
    fs::write(sb.mock_state.join("prompt_mode"), "ok\n").unwrap();

    // Reconnected requester queries by ID and by --operation, repeatedly -> zero extra deliveries!
    let deliv_before_reads = sb.deliveries().len();
    for query_args in [
        vec!["result", id2.as_str(), "--json"],
        vec!["result", "--operation", op2.as_str(), "--json"],
        vec!["result", id2.as_str(), "--json"],
    ] {
        let q = sb.run_no_stdin(&query_args, &web_env);
        assert_eq!(q.status.code(), Some(0));
        let qj: Value = serde_json::from_slice(&q.stdout).unwrap();
        assert_eq!(qj["ok"], true);
        assert_eq!(qj["data"]["id"], id2);
        assert_eq!(qj["data"]["answer"], "answered");
        assert_eq!(qj["data"]["acceptance"], "unverified");
        assert_eq!(qj["data"]["notification"], "failed");
        assert_eq!(
            qj["data"]["reply"]["body"],
            "Late answer after notification failed."
        );
    }
    assert_eq!(
        sb.deliveries().len(),
        deliv_before_reads,
        "repeated result queries must NEVER trigger notifications or follow-up work"
    );

    // 3. Refusal (`--refuse`) is a valid final answer (exit 0, kind="refusal", acceptance="unverified").
    let a3 = sb.run_with_stdin(
        &["ask", "db", "-s", "Risky change", "--json"],
        &web_env,
        "Drop table.",
    );
    let id3 = serde_json::from_slice::<Value>(&a3.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        sb.run_with_stdin(
            &["reply", &id3, "--refuse"],
            &db_env,
            "Refused: out of scope."
        )
        .status
        .success()
    );
    let q3 = sb.run_no_stdin(&["result", &id3, "--json"], &web_env);
    assert_eq!(q3.status.code(), Some(0));
    let q3j: Value = serde_json::from_slice(&q3.stdout).unwrap();
    assert_eq!(q3j["ok"], true);
    assert_eq!(q3j["data"]["answer"], "answered");
    assert_eq!(q3j["data"]["reply"]["kind"], "refusal");
    assert_eq!(q3j["data"]["reply"]["body"], "Refused: out of scope.");
    assert_eq!(q3j["data"]["acceptance"], "unverified");
}

#[test]
fn sigint_cancel_wait_releases_waiter_without_cancelling_ask_and_midwait_reply_wakes_immediately() {
    let sb = Arc::new(Sandbox::new());
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    // 1. Start text-mode `ask db --wait 30`: prints ask ID before blocking; SIGINT exits 130,
    //    releases daemon waiter (`active_waiters == 0`), and leaves the ask open!
    let mut child = sb
        .cmd(&["ask", "db", "-s", "Interruptible", "--wait", "30"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"Take your time.")
        .unwrap();

    // Read the first line printed before blocking (must carry admitted ask ID!).
    let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
    let mut first_line = String::new();
    stdout_reader.read_line(&mut first_line).unwrap();
    assert!(
        first_line.starts_with("Delivered ask web-"),
        "ask --wait must print admitted ask ID before blocking; got: {first_line}"
    );
    let ask_id = first_line.split_whitespace().nth(2).unwrap().to_string();

    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(10)),
        "daemon should show 1 active waiter"
    );

    // Send SIGINT to the waiting CLI process.
    let pid = child.id() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(130),
        "SIGINT during CLI wait must exit 130; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&ask_id),
        "interrupted wait stderr must print known ask ID"
    );
    assert!(
        sb.wait_for_waiters(0, Duration::from_secs(10)),
        "daemon must release waiter slot cleanly after SIGINT"
    );

    // Ask was NOT cancelled: recipient replies now, and requester retrieves it cleanly!
    assert!(
        sb.run_with_stdin(&["reply", &ask_id], &db_env, "Finished after Ctrl-C.")
            .status
            .success()
    );
    let q = sb.run_no_stdin(&["result", &ask_id, "--json"], &web_env);
    assert_eq!(q.status.code(), Some(0));
    let qj: Value = serde_json::from_slice(&q.stdout).unwrap();
    assert_eq!(qj["data"]["answer"], "answered");
    assert_eq!(qj["data"]["reply"]["body"], "Finished after Ctrl-C.");

    // 2. Mid-wait reply wakes `result --wait 15` immediately (< 3s).
    let a2 = sb.run_with_stdin(&["ask", "db", "--json"], &web_env, "Ping.");
    let id2 = serde_json::from_slice::<Value>(&a2.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let sb_c = Arc::clone(&sb);
    let id2_c = id2.clone();
    let replier = thread::spawn(move || {
        assert!(sb_c.wait_for_waiters(1, Duration::from_secs(10)));
        let r = sb_c.run_with_stdin(
            &["reply", &id2_c],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
            "Instant wakeup reply!",
        );
        assert!(r.status.success());
    });

    let t0 = Instant::now();
    let waited = sb.run_no_stdin(&["result", &id2, "--wait", "15", "--json"], &web_env);
    replier.join().unwrap();
    assert_eq!(waited.status.code(), Some(0));
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "waiter should wake immediately on reply commit, took {:?}",
        t0.elapsed()
    );
    let wj: Value = serde_json::from_slice(&waited.stdout).unwrap();
    assert_eq!(wj["ok"], true);
    assert_eq!(wj["data"]["answer"], "answered");
    assert_eq!(wj["data"]["reply"]["body"], "Instant wakeup reply!");
    assert_eq!(sb.active_waiters(), 0);
}

#[test]
fn daemon_restart_preserves_state_without_duplicate_notifications_or_redispatch() {
    let sb = Arc::new(Sandbox::new());
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    // Create 4 asks:
    // - ask1: answered & notification delivered
    // - ask2: answered & simulated crash mid-notification (`claimed`)
    // - ask3: simulated crash before send (`queued`)
    // - ask4: simulated crash mid-send (`sending`)
    let mut ids = Vec::new();
    for idx in 1..=4 {
        let out = sb.run_with_stdin(
            &["ask", "db", "-s", &format!("Restart {idx}"), "--json"],
            &web_env,
            &format!("Body {idx}"),
        );
        assert!(out.status.success());
        ids.push(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["data"]["id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    let (id1, id2, id3, id4) = (&ids[0], &ids[1], &ids[2], &ids[3]);

    assert!(
        sb.run_with_stdin(&["reply", id1], &db_env, "Answer 1")
            .status
            .success()
    );
    assert!(
        sb.run_with_stdin(&["reply", id2], &db_env, "Answer 2")
            .status
            .success()
    );

    // Also test daemon stop during an active wait -> wakes with `daemon_stopping` (exit 4).
    let sb_c = Arc::clone(&sb);
    let id3_c = id3.clone();
    let waiter_thread = thread::spawn(move || {
        sb_c.run_no_stdin(
            &["result", &id3_c, "--wait", "30", "--json"],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        )
    });
    assert!(sb.wait_for_waiters(1, Duration::from_secs(10)));
    sb.stop_daemon();
    let stopped_wait = waiter_thread.join().unwrap();
    assert_eq!(stopped_wait.status.code(), Some(4));
    let swj: Value = serde_json::from_slice(&stopped_wait.stdout).unwrap();
    assert_eq!(swj["error"]["code"], "daemon_stopping");

    // Simulate in-flight crash states in SQLite while daemon is stopped.
    {
        let store = Store::open(&sb.state_dir, 5_000).unwrap();
        store
            .connection()
            .execute(
                "UPDATE notifications SET state = 'claimed', finished_at = NULL WHERE ask_id = ?1",
                [id2],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE deliveries SET state = 'queued', finished_at = NULL WHERE message_id = ?1",
                [id3],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE deliveries SET state = 'sending', finished_at = NULL WHERE message_id = ?1",
                [id4],
            )
            .unwrap();
    }

    let deliveries_before_restart = sb.deliveries().len();

    // Reconnect (starts a fresh daemon instance that runs startup recovery).
    let r1 = sb.run_no_stdin(&["result", id1, "--json"], &web_env);
    assert_eq!(r1.status.code(), Some(0));
    let r1j: Value = serde_json::from_slice(&r1.stdout).unwrap();
    assert_eq!(r1j["data"]["reply"]["body"], "Answer 1");
    assert_eq!(r1j["data"]["notification"], "delivered");

    let r2 = sb.run_no_stdin(&["result", id2, "--json"], &web_env);
    assert_eq!(r2.status.code(), Some(0));
    let r2j: Value = serde_json::from_slice(&r2.stdout).unwrap();
    assert_eq!(r2j["data"]["reply"]["body"], "Answer 2");
    assert_eq!(r2j["data"]["notification"], "unknown");

    // Interrupted before send -> `failed` (exit 6, confirmed not delivered, zero auto-redispatch).
    let r3 = sb.run_no_stdin(&["result", id3, "--json"], &web_env);
    assert_eq!(r3.status.code(), Some(6));
    let r3j: Value = serde_json::from_slice(&r3.stdout).unwrap();
    assert_eq!(r3j["ok"], false);
    assert_eq!(r3j["data"]["delivery"], "failed");
    assert_eq!(r3j["error"]["code"], "delivery_failed");

    // Interrupted during send -> `unknown` (exit 7, concrete inspect guidance, zero auto-redispatch).
    let r4 = sb.run_no_stdin(&["result", id4, "--json"], &web_env);
    assert_eq!(r4.status.code(), Some(7));
    let r4j: Value = serde_json::from_slice(&r4.stdout).unwrap();
    assert_eq!(r4j["ok"], false);
    assert_eq!(r4j["data"]["delivery"], "unknown");
    assert_eq!(r4j["error"]["code"], "delivery_unknown");
    assert!(
        r4j["error"]["next_step"]
            .as_str()
            .unwrap()
            .contains(&format!("patmat result {id4}"))
    );

    assert_eq!(
        sb.deliveries().len(),
        deliveries_before_restart,
        "daemon restart must NEVER re-deliver notifications or auto-redispatch asks"
    );

    // Late reply to ask4 (delivery="unknown") -> result returns exit 0 and preserves delivery="unknown"!
    assert!(
        sb.run_with_stdin(&["reply", id4], &db_env, "Late answer on unknown delivery.")
            .status
            .success()
    );
    let r4_after = sb.run_no_stdin(&["result", id4, "--json"], &web_env);
    assert_eq!(r4_after.status.code(), Some(0));
    let r4_after_j: Value = serde_json::from_slice(&r4_after.stdout).unwrap();
    assert_eq!(r4_after_j["ok"], true);
    assert_eq!(r4_after_j["data"]["delivery"], "unknown");
    assert_eq!(r4_after_j["data"]["answer"], "answered");
    assert_eq!(
        r4_after_j["data"]["reply"]["body"],
        "Late answer on unknown delivery."
    );
    assert_eq!(r4_after_j["data"]["acceptance"], "unverified");
}

#[test]
fn failed_vs_delivery_unknown_separation_and_q16_access_control() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();
    seed_three_herdr_agents(&sb);
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];
    let other_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p3")];

    // 1. Explicit `failed` (host rejected post-admission) vs `delivery_unknown` (stalled_advance):
    fs::write(sb.mock_state.join("prompt_mode"), "rejected\n").unwrap();
    let fail_ask = sb.run_with_stdin(
        &["ask", "db", "-s", "Rejected ask", "--json"],
        &web_env,
        "Will fail.",
    );
    assert_eq!(fail_ask.status.code(), Some(6));
    let fail_id = serde_json::from_slice::<Value>(&fail_ask.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(sb.mock_state.join("prompt_mode"), "stalled_advance\n").unwrap();
    let deliv_before_stalled = sb.deliveries().len();
    let unk_ask = sb.run_with_stdin(
        &["ask", "db", "-s", "Stalled ask", "--json"],
        &web_env,
        "Uncertain delivery.",
    );
    assert_eq!(unk_ask.status.code(), Some(7));
    let unk_id = serde_json::from_slice::<Value>(&unk_ask.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        sb.deliveries().len(),
        deliv_before_stalled + 1,
        "stalled ask must send at most once (zero auto-retry)"
    );

    let res_fail = sb.run_no_stdin(&["result", &fail_id, "--json"], &web_env);
    assert_eq!(res_fail.status.code(), Some(6));
    let rfj: Value = serde_json::from_slice(&res_fail.stdout).unwrap();
    assert_eq!(rfj["data"]["delivery"], "failed");
    assert_eq!(rfj["error"]["code"], "delivery_failed");
    assert!(
        rfj["error"]["next_step"]
            .as_str()
            .unwrap()
            .contains("patmat who")
    );

    let res_unk = sb.run_no_stdin(&["result", &unk_id, "--json"], &web_env);
    assert_eq!(res_unk.status.code(), Some(7));
    let ruj: Value = serde_json::from_slice(&res_unk.stdout).unwrap();
    assert_eq!(ruj["data"]["delivery"], "unknown");
    assert_eq!(ruj["error"]["code"], "delivery_unknown");
    assert!(
        ruj["error"]["next_step"]
            .as_str()
            .unwrap()
            .contains(&format!("patmat result {unk_id}"))
    );
    assert_eq!(
        sb.deliveries().len(),
        deliv_before_stalled + 1,
        "querying delivery_unknown must NEVER auto-redispatch"
    );

    // 2. Access control (Q16): create a confidential ask from `web` to `db`.
    fs::write(sb.mock_state.join("prompt_mode"), "ok\n").unwrap();
    let sec_ask = sb.run_with_stdin(
        &["ask", "db", "-s", "CONFIDENTIAL_SUBJ", "--json"],
        &web_env,
        "CONFIDENTIAL_BODY",
    );
    assert!(sec_ask.status.success());
    let sec_json: Value = serde_json::from_slice(&sec_ask.stdout).unwrap();
    let sec_id = sec_json["data"]["id"].as_str().unwrap().to_string();
    let sec_op = sec_json["data"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert!(
        sb.run_with_stdin(&["reply", &sec_id], &db_env, "CONFIDENTIAL_REPLY")
            .status
            .success()
    );

    // Original requester (`web`) and original recipient (`db`) can both query cleanly.
    assert_eq!(
        sb.run_no_stdin(&["result", &sec_id, "--json"], &web_env)
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        sb.run_no_stdin(&["result", &sec_id, "--json"], &db_env)
            .status
            .code(),
        Some(0)
    );

    // Unrelated peer (`other` on w1:p3) MUST be rejected with `not_authorized` (exit 9) and ZERO leaks!
    for args in [
        vec!["result", sec_id.as_str(), "--json"],
        vec!["result", "--operation", sec_op.as_str(), "--json"],
    ] {
        let snoop = sb.run_no_stdin(&args, &other_env);
        assert_eq!(snoop.status.code(), Some(9));
        let sj: Value = serde_json::from_slice(&snoop.stdout).unwrap();
        assert_eq!(sj["error"]["code"], "not_authorized");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&snoop.stdout),
            String::from_utf8_lossy(&snoop.stderr)
        );
        assert!(!combined.contains("CONFIDENTIAL_SUBJ"));
        assert!(!combined.contains("CONFIDENTIAL_BODY"));
        assert!(!combined.contains("CONFIDENTIAL_REPLY"));
    }

    // Rename `web` -> `web-renamed` (SAME incarnation) -> STILL authorized!
    assert!(
        sb.run_no_stdin(&["card", "--full-name", "web-renamed"], &web_env)
            .status
            .success()
    );
    assert_eq!(
        sb.run_no_stdin(&["result", &sec_id, "--json"], &web_env)
            .status
            .code(),
        Some(0)
    );

    // Replacement instance on w1:p1 (NEW incarnation) -> rejected with `not_authorized` (exit 9)!
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "claude",
                        "agent_status": "working", "cwd": "/tmp/web", "state_change_seq": 1,
                        "agent_session": {"value": "sess-web-REPLACED"},
                        "tokens": {"name": "web"}
                    },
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
    let repl = sb.run_no_stdin(&["result", &sec_id, "--json"], &web_env);
    assert_eq!(repl.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&repl.stdout).unwrap()["error"]["code"],
        "not_authorized"
    );

    // Missing / legacy / unknown operation error codes.
    assert_eq!(
        sb.run_no_stdin(&["result", "web-00a1b2", "--json"], &db_env)
            .status
            .code(),
        Some(5)
    );
    assert_eq!(
        sb.run_no_stdin(
            &[
                "result",
                "--operation",
                "op_ffffffffffffffffffffffffffffffff",
                "--json"
            ],
            &db_env,
        )
        .status
        .code(),
        Some(7)
    );

    // Also verify hc `started:false` -> delivery_unknown (exit 7) on `result`.
    fs::write(
        sb.mock_state.join("send_mode"),
        "not_started_turn_advances\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("terminals.json"),
        json!({
            "result": {
                "terminals": [
                    {"address":"t1","name":"t1","state":"live","reported":true,"turn":1,"pid":2001,"created_ms":1700000001000i64,"cwd":"/tmp/app","foreground":{"name":"claude"},"status":{"app":"claude","state":"working"},"labels":{"patmat.name":"app"}},
                    {"address":"t2","name":"t2","state":"live","reported":true,"turn":4,"pid":2002,"created_ms":1700000002000i64,"cwd":"/tmp/api","foreground":{"name":"codex"},"status":{"app":"codex","state":"idle"},"labels":{"patmat.name":"api"}}
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let hc_env = [("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")];
    let hc_ask = sb.run_with_stdin(&["ask", "api", "--json"], &hc_env, "hc uncertain");
    assert_eq!(hc_ask.status.code(), Some(7));
    let hc_id = serde_json::from_slice::<Value>(&hc_ask.stdout).unwrap()["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    let hc_res = sb.run_no_stdin(&["result", &hc_id, "--json"], &hc_env);
    assert_eq!(hc_res.status.code(), Some(7));
    let hc_res_j: Value = serde_json::from_slice(&hc_res.stdout).unwrap();
    assert_eq!(hc_res_j["data"]["delivery"], "unknown");
    assert_eq!(hc_res_j["error"]["code"], "delivery_unknown");

    // Cross-host/cross-session caller (hc `t1`) MUST NOT read herdr ask `sec_id` (not_authorized exit 9).
    let cross = sb.run_no_stdin(&["result", &sec_id, "--json"], &hc_env);
    assert_eq!(cross.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&cross.stdout).unwrap()["error"]["code"],
        "not_authorized"
    );
    let cross_text = format!(
        "{}{}",
        String::from_utf8_lossy(&cross.stdout),
        String::from_utf8_lossy(&cross.stderr)
    );
    assert!(!cross_text.contains("CONFIDENTIAL_REPLY"));
}

#[test]
fn rust_mcp_stdio_nonblocking_wait_cancel_disconnect_and_redacted_log() {
    let sb = Arc::new(Sandbox::new());
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    let mcp_log = sb.mock_state.join("mcp.log");
    let secret_sentinel = "MCP_SECRET_SENTINEL_XYZ_9911";

    // Create two asks to exercise non-blocking wait + cancellation over one long-lived MCP server.
    let ask_a = sb.run_with_stdin(
        &["ask", "db", "-s", "MCP non-blocking", "--json"],
        &web_env,
        "Ask A",
    );
    let id_a = serde_json::from_slice::<Value>(&ask_a.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_b = sb.run_with_stdin(
        &["ask", "db", "-s", "MCP cancel", "--json"],
        &web_env,
        "Ask B",
    );
    let id_b = serde_json::from_slice::<Value>(&ask_b.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Launch native `patmat-rs mcp` interactively.
    let mut mcp = sb
        .cmd(&["mcp"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("PATMAT_MCP_LOG", &mcp_log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());

    let send_line = |w: &mut std::process::ChildStdin, v: Value| {
        writeln!(w, "{}", serde_json::to_string(&v).unwrap()).unwrap();
        w.flush().unwrap();
    };
    let read_json = |r: &mut BufReader<std::process::ChildStdout>| -> Value {
        let mut line = String::new();
        let n = r.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF from patmat-rs mcp");
        serde_json::from_str(line.trim()).unwrap()
    };

    // 1. `initialize` + `tools/list` (9 tools).
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    );
    let init_resp = read_json(&mut mcp_out);
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["version"], "0.1.0");

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    );
    let list_resp = read_json(&mut mcp_out);
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 9);

    // 2. Non-blocking wait: start `get_result{id: id_a, wait_seconds: 20}` (id=10), then
    //    IMMEDIATELY send `ping` (id=11) and `who` (id=12). Both MUST answer BEFORE id=10!
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"get_result","arguments":{"id":id_a,"wait_seconds":20}}}),
    );
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(10)),
        "MCP get_result wait must register in daemon"
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":11,"method":"ping"}),
    );
    let ping_resp = read_json(&mut mcp_out);
    assert_eq!(
        ping_resp["id"], 11,
        "ping must NOT be blocked by in-flight get_result wait"
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"who","arguments":{}}}),
    );
    let who_resp = read_json(&mut mcp_out);
    assert_eq!(
        who_resp["id"], 12,
        "who must NOT be blocked by in-flight get_result wait"
    );
    assert_eq!(who_resp["result"]["isError"], false);

    // Now recipient answers ask A -> id=10 completes immediately!
    assert!(
        sb.run_with_stdin(&["reply", &id_a], &db_env, secret_sentinel)
            .status
            .success()
    );
    let wait_resp = read_json(&mut mcp_out);
    assert_eq!(wait_resp["id"], 10);
    assert_eq!(wait_resp["result"]["isError"], false);
    assert_eq!(wait_resp["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        wait_resp["result"]["structuredContent"]["data"]["answer"],
        "answered"
    );
    assert_eq!(
        wait_resp["result"]["structuredContent"]["data"]["reply"]["body"],
        secret_sentinel
    );
    assert_eq!(
        wait_resp["result"]["structuredContent"]["data"]["acceptance"],
        "unverified"
    );

    // 3. `notifications/cancelled` cancels id=20 cleanly, releases daemon waiter, and leaves ask B open!
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"get_result","arguments":{"id":id_b,"wait_seconds":30}}}),
    );
    assert!(sb.wait_for_waiters(1, Duration::from_secs(10)));

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":20}}),
    );
    assert!(
        sb.wait_for_waiters(0, Duration::from_secs(10)),
        "notifications/cancelled must release daemon waiter immediately"
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":21,"method":"ping"}),
    );
    let after_cancel = read_json(&mut mcp_out);
    assert_eq!(
        after_cancel["id"], 21,
        "cancelled request must not wedge or emit spurious response before ping"
    );

    // Ask B is STILL open and answerable!
    assert!(
        sb.run_with_stdin(&["reply", &id_b], &db_env, "Answered after MCP cancel.")
            .status
            .success()
    );
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"get_result","arguments":{"id":id_b}}}),
    );
    let b_resp = read_json(&mut mcp_out);
    assert_eq!(b_resp["id"], 22);
    assert_eq!(b_resp["result"]["isError"], false);
    assert_eq!(
        b_resp["result"]["structuredContent"]["data"]["reply"]["body"],
        "Answered after MCP cancel."
    );

    // 4. MCP `ask{wait_seconds: 15}` submits ask AND waits for async reply!
    let sb_c = Arc::clone(&sb);
    let deliv_before_ask_wait = sb.deliveries().len();
    let async_replier = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let new_id = loop {
            let ds = sb_c.deliveries();
            if ds.len() > deliv_before_ask_wait {
                let text = ds.last().unwrap()["text"].as_str().unwrap();
                let head = text.lines().next().unwrap();
                // `[pat&mat ask <id>] ...`
                let id = head
                    .strip_prefix("[pat&mat ask ")
                    .unwrap()
                    .split(']')
                    .next()
                    .unwrap()
                    .to_string();
                break id;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for MCP ask delivery"
            );
            thread::sleep(Duration::from_millis(25));
        };
        let r = sb_c.run_with_stdin(
            &["reply", &new_id],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")],
            "MCP ask-wait reply!",
        );
        assert!(r.status.success());
    });

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","subject":"MCP ask wait","body":secret_sentinel,"wait_seconds":15}}}),
    );
    let ask_wait_resp = read_json(&mut mcp_out);
    async_replier.join().unwrap();
    assert_eq!(ask_wait_resp["id"], 30);
    assert_eq!(ask_wait_resp["result"]["isError"], false);
    assert_eq!(
        ask_wait_resp["result"]["structuredContent"]["data"]["answer"],
        "answered"
    );
    assert_eq!(
        ask_wait_resp["result"]["structuredContent"]["data"]["reply"]["body"],
        "MCP ask-wait reply!"
    );

    // Close MCP cleanly.
    drop(mcp_in);
    let status = mcp.wait().unwrap();
    assert!(status.success());

    // Verify Q10 redacted MCP log never leaked secret bodies/replies!
    let log_text = fs::read_to_string(&mcp_log).unwrap();
    assert!(log_text.contains("\"method\":\"tools/call:get_result\""));
    assert!(log_text.contains("\"method\":\"tools/call:ask\""));
    assert!(
        !log_text.contains(secret_sentinel),
        "PATMAT_MCP_LOG must never leak message/reply body"
    );

    // 5. Client disconnect/death while waiting: close BOTH stdin and stdout pipes ->
    //    `patmat-rs mcp` exits promptly and daemon `active_waiters` drops back to 0!
    let ask_c = sb.run_with_stdin(
        &["ask", "db", "-s", "MCP disconnect", "--json"],
        &web_env,
        "Ask C",
    );
    let id_c = serde_json::from_slice::<Value>(&ask_c.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut mcp2 = sb
        .cmd(&["mcp"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut mcp2_in = mcp2.stdin.take().unwrap();
    let mcp2_out = mcp2.stdout.take().unwrap();
    send_line(
        &mut mcp2_in,
        json!({"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"get_result","arguments":{"id":id_c,"wait_seconds":30}}}),
    );
    assert!(sb.wait_for_waiters(1, Duration::from_secs(10)));

    // Simulate dead client: close both stdin and stdout pipes!
    drop(mcp2_in);
    drop(mcp2_out);
    assert!(
        sb.wait_for_waiters(0, Duration::from_secs(10)),
        "client disconnect must release daemon waiter promptly"
    );
    let status2 = mcp2.wait().unwrap();
    assert!(status2.success());

    // Ask C is STILL open in the daemon!
    let c_check = sb.run_no_stdin(&["result", &id_c, "--json"], &web_env);
    assert_eq!(c_check.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&c_check.stdout).unwrap()["data"]["answer"],
        "pending"
    );
}

#[test]
fn mf08_result_by_operation_returns_request_expired_during_7_day_tombstone_window() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];

    let ask_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Expiry tombstone test", "--json"],
        &web_env,
        "expire me cleanly",
    );
    assert!(ask_out.status.success());
    let ask_json: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let ask_id = ask_json["data"]["id"].as_str().unwrap().to_string();
    let op_id = ask_json["data"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Stop daemon, force ask's `expires_at` into the past (1 day ago) and run cleanup at `now`!
    // Under MF-08, `run_cleanup` deletes the expired ask, creates a tombstone, and bumps
    // `operations.updated_at = now` so the detached operation survives for 7 more days.
    sb.stop_daemon();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let old_ts = now_ms - 100 * 86_400_000;
    {
        let mut store = Store::open(&sb.state_dir, now_ms).unwrap();
        store
            .connection()
            .execute_batch(&format!(
                "UPDATE operations SET created_at = {old_ts}, updated_at = {old_ts} WHERE operation_id = '{op_id}';
                 UPDATE asks SET created_at = {old_ts}, expires_at = {} WHERE id = '{ask_id}';",
                now_ms - 1_000
            ))
            .unwrap();
        let rep = store.run_cleanup(now_ms).unwrap();
        assert_eq!(rep.expired_asks, 1);
    }

    // Querying `patmat result --operation <op_id>` MUST return `request_expired` (exit 5),
    // NOT `operation_unknown` (exit 7)!
    let res = sb.run_no_stdin(&["result", "--operation", &op_id, "--json"], &web_env);
    assert_eq!(
        res.status.code(),
        Some(5),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&res.stdout),
        String::from_utf8_lossy(&res.stderr)
    );
    let doc: Value = serde_json::from_slice(&res.stdout).unwrap();
    assert_eq!(doc["error"]["code"], "request_expired");
    assert_eq!(doc["error"]["request_id"], ask_id);
    assert_eq!(doc["error"]["operation_id"], op_id);
}
