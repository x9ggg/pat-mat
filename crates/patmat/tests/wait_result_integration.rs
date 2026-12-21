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
  --version)
    printf 'herdr 0.9.5-mock\n'
    ;;
  integration)
    printf 'claude: current (/mock)\ncodex: current (/mock)\n'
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
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, state_change_seq:1, agent_session:{value:("sess-"+$p), source:"herdr:agent_session"}, tokens:{}}]' \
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
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
        ;;
      close)
        tab=$1
        tmp=$(mktemp)
        jq --arg t "$tab" '.result.agents |= map(select(.tab_id != $t))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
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

#[test]
fn reply_before_wait_after_timeout_reconnect_notification_failure_and_refusal() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    assert!(
        sb.run_no_stdin(&["daemon", "start", "--json"], &[])
            .status
            .success()
    );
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
    // FIX-10.7: requester `web@w1:p1` is idle with empty input so synchronous notification delivers
    // immediately (and step 2 `prompt_mode=blocked` exercises host rejection -> `failed`).
    set_herdr_agent_status(&sb, "w1:p1", "idle");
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

    // FIX-10.7: transition requester `w1:p1` to `idle` with empty input before replies arrive.
    set_herdr_agent_status(&sb, "w1:p1", "idle");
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
                "UPDATE notification_jobs SET state = 'claimed', claimed_at = 4000, finished_at = NULL WHERE task_id = ?1",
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

    // 1. `initialize` + `tools/list` (15 tools: Phase 1 9 tools + #21 `me` + #23 `list_presets` + #28 `peek` + #29 `steer`/`stop` + #30 `answer`).
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    );
    let init_resp = read_json(&mut mcp_out);
    assert_eq!(init_resp["id"], 1);
    assert_eq!(
        init_resp["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    );
    let list_resp = read_json(&mut mcp_out);
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 16);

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
    assert!(
        sb.run_no_stdin(&["daemon", "start", "--json"], &[])
            .status
            .success()
    );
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

fn kill_daemon_sigkill(sb: &Sandbox) {
    let pid = sb.daemon_status()["data"]["pid"].as_u64().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if unsafe { libc::kill(pid, 0) } != 0 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn assert_wait_drop_cli_mcp_parity(
    cli: &Value,
    mcp_res: &Value,
    expected_code: &str,
    expected_stage: &str,
    label: &str,
) {
    assert_eq!(
        mcp_res["isError"], true,
        "{label}: MCP isError must be true"
    );
    let mcp = &mcp_res["structuredContent"];
    assert_eq!(cli["ok"], false, "{label}: CLI ok must be false");
    assert_eq!(mcp["ok"], false, "{label}: MCP ok must be false");

    for (who, doc) in [("CLI", cli), ("MCP", mcp)] {
        assert_eq!(
            doc["error"]["code"], expected_code,
            "{label} ({who}): {doc}"
        );
        assert_eq!(doc["error"]["exit_code"], 4, "{label} ({who}): {doc}");
        assert_eq!(
            doc["error"]["stage"], expected_stage,
            "{label} ({who}): {doc}"
        );
        assert_eq!(doc["error"]["host"], "herdr", "{label} ({who}): {doc}");
        assert_eq!(doc["error"]["target"], "db@w1:p2", "{label} ({who}): {doc}");
        assert_eq!(
            doc["error"]["delivery"], "delivered",
            "{label} ({who}): {doc}"
        );
        let req_id = doc["error"]["request_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{label} ({who}): missing error.request_id: {doc}"));
        let op_id = doc["error"]["operation_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{label} ({who}): missing error.operation_id: {doc}"));
        assert_eq!(
            doc["data"]["id"], req_id,
            "{label} ({who}): preserved data.id must match error.request_id"
        );
        assert_eq!(
            doc["data"]["operation_id"], op_id,
            "{label} ({who}): preserved data.operation_id must match error.operation_id"
        );
        assert_eq!(doc["data"]["delivery"], "delivered");
        assert_eq!(doc["data"]["answer"], "pending");
        assert_eq!(doc["data"]["to"]["pane_id"], "w1:p2");
        let next_step = doc["error"]["next_step"].as_str().unwrap_or("");
        assert!(
            next_step.contains(&format!("patmat result {req_id}")),
            "{label} ({who}): expected recovery hint containing ask ID, got {next_step:?}"
        );
    }

    // Structural parity across CLI & MCP error metadata and preserved data fields.
    for field in ["code", "exit_code", "stage", "host", "target", "delivery"] {
        assert_eq!(
            cli["error"][field], mcp["error"][field],
            "{label}: CLI vs MCP mismatch on error.{field}"
        );
    }
    for field in [
        "delivery",
        "execution",
        "answer",
        "acceptance",
        "from",
        "to",
    ] {
        assert_eq!(
            cli["data"][field], mcp["data"][field],
            "{label}: CLI vs MCP mismatch on data.{field}"
        );
    }
}

#[test]
fn f9_wait_ipc_error_preserves_known_ask_record_in_cli_and_mcp() {
    let sb = Arc::new(Sandbox::new());
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    // Warm up daemon.
    assert!(
        sb.run_no_stdin(&["who", "--json"], &web_env)
            .status
            .success()
    );

    // --- Part 1: Abrupt daemon death (`SIGKILL` -> genuine `ipc_error`) while waiting ---
    // 1a. CLI `ask --wait 30 --json`
    let deliv_before_cli_kill = sb.deliveries().len();
    let sb_c = Arc::clone(&sb);
    let cli_handle = thread::spawn(move || {
        sb_c.run_with_stdin(
            &["ask", "db", "-s", "IPC drop wait", "--wait", "30", "--json"],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
            "wait across ipc drop",
        )
    });
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(10)),
        "CLI ask --wait must register waiter"
    );
    assert_eq!(sb.deliveries().len(), deliv_before_cli_kill + 1);
    kill_daemon_sigkill(&sb);
    let cli_kill_out = cli_handle.join().unwrap();
    assert_eq!(
        cli_kill_out.status.code(),
        Some(4),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&cli_kill_out.stdout),
        String::from_utf8_lossy(&cli_kill_out.stderr)
    );
    let cli_kill_json: Value = serde_json::from_slice(&cli_kill_out.stdout).unwrap();
    assert_eq!(
        sb.deliveries().len(),
        deliv_before_cli_kill + 1,
        "IPC drop during CLI wait must NEVER resend ask"
    );

    // 1b. Formal stdio MCP `tools/call ask { wait_seconds: 30 }`
    // Restart a fresh daemon before launching the async MCP wait so `wait_for_waiters` polls a live daemon.
    assert!(
        sb.run_no_stdin(&["who", "--json"], &web_env)
            .status
            .success()
    );
    let deliv_before_mcp_kill = sb.deliveries().len();
    let mut mcp = sb
        .cmd(&["mcp"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());
    writeln!(
        mcp_in,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})
    )
    .unwrap();
    mcp_in.flush().unwrap();
    let mut line = String::new();
    mcp_out.read_line(&mut line).unwrap();
    assert_eq!(serde_json::from_str::<Value>(line.trim()).unwrap()["id"], 1);

    writeln!(
        mcp_in,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","subject":"IPC drop wait","body":"wait across ipc drop","wait_seconds":30}}})
    )
    .unwrap();
    mcp_in.flush().unwrap();
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(10)),
        "MCP ask wait must register waiter"
    );
    assert_eq!(sb.deliveries().len(), deliv_before_mcp_kill + 1);
    kill_daemon_sigkill(&sb);

    line.clear();
    let n = mcp_out.read_line(&mut line).unwrap();
    assert!(
        n > 0,
        "expected JSON-RPC error response from MCP after SIGKILL"
    );
    let mcp_kill_frame: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(mcp_kill_frame["id"], 2);
    assert_eq!(
        sb.deliveries().len(),
        deliv_before_mcp_kill + 1,
        "IPC drop during MCP wait must NEVER resend ask"
    );
    assert_wait_drop_cli_mcp_parity(
        &cli_kill_json,
        &mcp_kill_frame["result"],
        "ipc_error",
        "ipc",
        "SIGKILL ipc_error during ask wait",
    );

    // Late reply after daemon restart recovers BOTH preserved asks cleanly!
    let cli_ask_id = cli_kill_json["data"]["id"].as_str().unwrap().to_string();
    let mcp_ask_id = mcp_kill_frame["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        sb.run_with_stdin(&["reply", &cli_ask_id], &db_env, "CLI late answer")
            .status
            .success()
    );
    assert!(
        sb.run_with_stdin(&["reply", &mcp_ask_id], &db_env, "MCP late answer")
            .status
            .success()
    );
    let cli_rec = sb.run_no_stdin(&["result", &cli_ask_id, "--json"], &web_env);
    assert_eq!(cli_rec.status.code(), Some(0));
    let cli_rec_j: Value = serde_json::from_slice(&cli_rec.stdout).unwrap();
    assert_eq!(cli_rec_j["data"]["reply"]["body"], "CLI late answer");

    writeln!(
        mcp_in,
        "{}",
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_result","arguments":{"id":mcp_ask_id}}})
    )
    .unwrap();
    mcp_in.flush().unwrap();
    line.clear();
    mcp_out.read_line(&mut line).unwrap();
    let mcp_rec_frame: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(mcp_rec_frame["id"], 3);
    assert_eq!(mcp_rec_frame["result"]["isError"], false);
    assert_eq!(
        mcp_rec_frame["result"]["structuredContent"]["data"]["reply"]["body"],
        "MCP late answer"
    );

    // --- Part 2: Graceful `daemon stop` (`daemon_stopping`) during bounded wait ---
    let deliv_before_cli_stop = sb.deliveries().len();
    let sb_c2 = Arc::clone(&sb);
    let cli_stop_handle = thread::spawn(move || {
        sb_c2.run_with_stdin(
            &["ask", "db", "-s", "Stop wait", "--wait", "30", "--json"],
            &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
            "wait across daemon stop",
        )
    });
    assert!(sb.wait_for_waiters(1, Duration::from_secs(10)));
    sb.stop_daemon();
    let cli_stop_out = cli_stop_handle.join().unwrap();
    assert_eq!(cli_stop_out.status.code(), Some(4));
    let cli_stop_json: Value = serde_json::from_slice(&cli_stop_out.stdout).unwrap();
    assert_eq!(sb.deliveries().len(), deliv_before_cli_stop + 1);

    assert!(
        sb.run_no_stdin(&["who", "--json"], &web_env)
            .status
            .success()
    );
    let deliv_before_mcp_stop = sb.deliveries().len();
    writeln!(
        mcp_in,
        "{}",
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","subject":"Stop wait","body":"wait across daemon stop","wait_seconds":30}}})
    )
    .unwrap();
    mcp_in.flush().unwrap();
    assert!(sb.wait_for_waiters(1, Duration::from_secs(10)));
    sb.stop_daemon();
    line.clear();
    mcp_out.read_line(&mut line).unwrap();
    let mcp_stop_frame: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(mcp_stop_frame["id"], 4);
    assert_eq!(sb.deliveries().len(), deliv_before_mcp_stop + 1);
    assert_wait_drop_cli_mcp_parity(
        &cli_stop_json,
        &mcp_stop_frame["result"],
        "daemon_stopping",
        "daemon",
        "daemon stop during ask wait",
    );

    drop(mcp_in);
    assert!(mcp.wait().unwrap().success());
}

#[test]
fn f13_formal_mcp_nine_tools_codex_thread_switch_ask_cancel_and_legacy_subcommands_rejected() {
    let sb = Arc::new(Sandbox::new());
    sb.install_mock_herdr();

    // 1. All 10 transitional `mcp-*` subcommands MUST be rejected (exit 2) with zero side effects!
    let bogus_log = sb.mock_state.join("legacy-mcp.log");
    for legacy_cmd in [
        "mcp-tools",
        "mcp-who",
        "mcp-card",
        "mcp-ask",
        "mcp-reply",
        "mcp-tell",
        "mcp-spawn",
        "mcp-dismiss",
        "mcp-doctor",
        "mcp-log",
    ] {
        let out = sb.run_no_stdin(
            &[legacy_cmd],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p1"),
                ("PATMAT_MCP_LOG", bogus_log.to_str().unwrap()),
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "legacy `{legacy_cmd}` must fail with exit 2; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("unknown patmat-rs subcommand: {legacy_cmd}")),
            "expected unknown subcommand error for `{legacy_cmd}`, got stderr={stderr:?}"
        );
    }
    assert!(
        !sb.socket_path.exists(),
        "rejected legacy mcp-* commands must never auto-start the daemon"
    );
    assert!(
        !bogus_log.exists(),
        "rejected legacy mcp-log must never write PATMAT_MCP_LOG"
    );

    // Seed two Codex threads sharing one MCP process + a peer `db` pane.
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "alpha", "agent": "codex",
                        "agent_status": "working", "cwd": "/tmp/alpha", "tab_id": "t1",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "kind": "id", "value": "thread-A", "source": "herdr:codex"},
                        "tokens": {"name": "alpha", "short": "甲", "sid": "thread-A"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "beta", "agent": "codex",
                        "agent_status": "working", "cwd": "/tmp/beta", "tab_id": "t2",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "kind": "id", "value": "thread-B", "source": "herdr:codex"},
                        "tokens": {"name": "beta", "short": "乙", "sid": "thread-B"}
                    },
                    {
                        "pane_id": "w1:p3", "name": "db", "agent": "claude",
                        "agent_status": "idle", "cwd": "/tmp/db", "tab_id": "t3",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "claude", "kind": "id", "value": "sess-db-1", "source": "herdr:claude"},
                        "tokens": {"name": "db", "short": "库"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // Launch ONE formal stdio `patmat-rs mcp` process (inheriting HERDR_PANE_ID=w1:p1).
    let mut mcp = sb
        .cmd(&["mcp"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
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

    // 2. `initialize` + `tools/list` -> exact 9 ordinary tools.
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    );
    assert_eq!(read_json(&mut mcp_out)["id"], 1);

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    );
    let list_resp = read_json(&mut mcp_out);
    let mut names: Vec<String> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "answer",
            "ask",
            "cancel_task",
            "card",
            "dismiss",
            "doctor",
            "get_result",
            "list_presets",
            "me",
            "peek",
            "reply",
            "spawn",
            "steer",
            "stop",
            "tell",
            "who"
        ]
    );

    // 3. Same MCP process switching Codex `_meta` thread (thread-A -> thread-B -> thread-A -> none).
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"who","arguments":{},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-A"}}}}),
    );
    let who_a = read_json(&mut mcp_out);
    assert_eq!(who_a["result"]["isError"], false, "who_a={who_a}");
    assert_eq!(who_a["result"]["structuredContent"]["data"]["me"], "w1:p1");

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"who","arguments":{},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-B"}}}}),
    );
    let who_b = read_json(&mut mcp_out);
    assert_eq!(who_b["result"]["isError"], false);
    assert_eq!(who_b["result"]["structuredContent"]["data"]["me"], "w1:p2");

    // `tell` from thread-B and then from thread-A on the SAME MCP process (proves zero caching).
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tell","arguments":{"to":"db","body":"from beta"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-B"}}}}),
    );
    let tell_b = read_json(&mut mcp_out);
    assert_eq!(tell_b["result"]["isError"], false);
    assert!(
        sb.deliveries().last().unwrap()["text"]
            .as_str()
            .unwrap()
            .contains("from=beta")
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"tell","arguments":{"to":"db","body":"from alpha"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-A"}}}}),
    );
    let tell_a = read_json(&mut mcp_out);
    assert_eq!(tell_a["result"]["isError"], false);
    assert!(
        sb.deliveries().last().unwrap()["text"]
            .as_str()
            .unwrap()
            .contains("from=alpha")
    );

    // Omitting `_meta` does NOT bleed `thread-B`; falls back to process pane `w1:p1`.
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"who","arguments":{}}}),
    );
    let who_none = read_json(&mut mcp_out);
    assert_eq!(who_none["result"]["isError"], false);
    assert_eq!(
        who_none["result"]["structuredContent"]["data"]["me"],
        "w1:p1"
    );

    // 4. Exercise remaining ordinary tools (`card`, `doctor`, `spawn`, `dismiss`, `ask`, `reply`,
    //    `get_result`) AND structured error responses!
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"card","arguments":{"name":"主控","role":"lead","doing":"mcp-test"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-A"}}}}),
    );
    let card_r = read_json(&mut mcp_out);
    assert_eq!(card_r["result"]["isError"], false);
    assert_eq!(
        card_r["result"]["structuredContent"]["data"]["short"],
        "主控"
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"doctor","arguments":{"no_start":true}}}),
    );
    let doc_r = read_json(&mut mcp_out);
    assert_eq!(doc_r["id"], 9);
    assert!(
        doc_r["result"]["structuredContent"]["data"]["checks"]
            .as_array()
            .is_some_and(|c| !c.is_empty())
    );

    // Spawn child under thread-B, reject non-parent dismiss from thread-A, dismiss from thread-B.
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"spawn","arguments":{"kind":"claude","cwd":"/tmp","full_name":"beta-helper","name":"助手"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-B"}}}}),
    );
    let spawn_r = read_json(&mut mcp_out);
    assert_eq!(spawn_r["result"]["isError"], false, "spawn_r={spawn_r}");
    assert_eq!(
        spawn_r["result"]["structuredContent"]["data"]["full_name"],
        "beta-helper"
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"dismiss","arguments":{"full_name":"beta-helper","force":true},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-A"}}}}),
    );
    let bad_dismiss = read_json(&mut mcp_out);
    assert_eq!(bad_dismiss["result"]["isError"], true);
    assert_eq!(
        bad_dismiss["result"]["structuredContent"]["error"]["code"],
        "not_parent"
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"dismiss","arguments":{"full_name":"beta-helper"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-B"}}}}),
    );
    let ok_dismiss = read_json(&mut mcp_out);
    assert_eq!(ok_dismiss["result"]["isError"], false);

    // Error responses: unknown tool (-32602), invalid argument, and unknown target.
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"mcp-who","arguments":{}}}),
    );
    let unk_tool = read_json(&mut mcp_out);
    assert_eq!(unk_tool["error"]["code"], -32602);

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","body":"bad","wait_seconds":99999}}}),
    );
    let bad_arg = read_json(&mut mcp_out);
    assert_eq!(bad_arg["result"]["isError"], true);
    assert_eq!(
        bad_arg["result"]["structuredContent"]["error"]["code"],
        "invalid_argument"
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"ask","arguments":{"to":"ghost","body":"hi"}}}),
    );
    let bad_target = read_json(&mut mcp_out);
    assert_eq!(bad_target["result"]["isError"], true);
    assert_eq!(
        bad_target["result"]["structuredContent"]["error"]["code"],
        "target_not_found"
    );

    // 5. `ask.wait_seconds` + `notifications/cancelled` + late reply -> `get_result` recovery!
    let deliv_before_cancel_ask = sb.deliveries().len();
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","subject":"Cancel ask wait","body":"Will cancel wait","wait_seconds":30},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-A"}}}}),
    );
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(10)),
        "ask with wait_seconds must register waiter in daemon"
    );
    assert_eq!(sb.deliveries().len(), deliv_before_cancel_ask + 1);
    let delivered_text = sb.deliveries().last().unwrap()["text"]
        .as_str()
        .unwrap()
        .to_string();
    let ask_id = delivered_text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("[pat&mat ask ")
        .unwrap()
        .split(']')
        .next()
        .unwrap()
        .to_string();

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":16}}),
    );
    assert!(
        sb.wait_for_waiters(0, Duration::from_secs(10)),
        "cancelling ask.wait_seconds must release daemon waiter immediately"
    );

    // Send a ping to confirm cancelled ask did not emit a spurious response or wedge MCP.
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":17,"method":"ping"}),
    );
    assert_eq!(read_json(&mut mcp_out)["id"], 17);

    // Recipient `db` submits a late reply via formal stdio MCP `tools/call reply`!
    let mut db_mcp = sb
        .cmd(&["mcp"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p3")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut w = db_mcp.stdin.take().unwrap();
        writeln!(
            w,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})
        )
        .unwrap();
        writeln!(
            w,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"reply","arguments":{"re":ask_id,"body":"Late reply after ask cancel!"}}})
        )
        .unwrap();
    }
    let db_out = db_mcp.wait_with_output().unwrap();
    assert!(db_out.status.success());
    let db_frames: Vec<Value> = String::from_utf8_lossy(&db_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(db_frames.len(), 2);
    assert_eq!(db_frames[1]["result"]["isError"], false);

    // Requester recovers the late reply via `get_result` on the original MCP process!
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"get_result","arguments":{"id":ask_id},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-A"}}}}),
    );
    let late_res = read_json(&mut mcp_out);
    assert_eq!(late_res["id"], 18);
    assert_eq!(late_res["result"]["isError"], false);
    assert_eq!(
        late_res["result"]["structuredContent"]["data"]["answer"],
        "answered"
    );
    assert_eq!(
        late_res["result"]["structuredContent"]["data"]["reply"]["body"],
        "Late reply after ask cancel!"
    );

    // 6. F9 + Q12: Durable zero-wait recovery on `delivery_unknown` preserves per-call `thread_override`
    //    (thread-B on w1:p2) instead of misidentifying as process pane w1:p1 (`not_authorized`).
    //    (Run after Step 5 because Phase 3 #39 AC4 pauses `db` after `delivery_unknown`.)
    fs::write(sb.mock_state.join("prompt_mode"), "stalled_advance\n").unwrap();
    let deliv_before_tb_unk = sb.deliveries().len();
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":70,"method":"tools/call","params":{"name":"ask","arguments":{"to":"db","subject":"Thread-B uncertain","body":"check thread override lookup"},"_meta":{"x-codex-turn-metadata":{"thread_id":"thread-B"}}}}),
    );
    let tb_unk = read_json(&mut mcp_out);
    assert_eq!(tb_unk["id"], 70);
    assert_eq!(tb_unk["result"]["isError"], true);
    assert_eq!(
        tb_unk["result"]["structuredContent"]["error"]["code"],
        "delivery_unknown"
    );
    assert_eq!(
        tb_unk["result"]["structuredContent"]["data"]["id"],
        tb_unk["result"]["structuredContent"]["error"]["request_id"],
        "thread-B durable recovery must succeed with thread_override: {tb_unk}"
    );
    assert_eq!(
        tb_unk["result"]["structuredContent"]["data"]["from"]["pane_id"],
        "w1:p2"
    );
    assert_eq!(sb.deliveries().len(), deliv_before_tb_unk + 1);
    fs::write(sb.mock_state.join("prompt_mode"), "ok\n").unwrap();

    drop(mcp_in);
    assert!(mcp.wait().unwrap().success());
}

/// Issue #40 AC1 + AC2 (`wait_result_integration`):
/// - Inline `patmat ask --wait 10` on a queued ask wakes IMMEDIATELY (never stalling to timeout)
///   when replaced via `--replace` (exit 14, `replaced`, `replaced_by == new_id`) or cancelled via
///   `patmat cancel` (exit 14, `cancelled`), releasing daemon waiters (`active_waiters == 0`).
/// - Ordinary MCP `get_result(wait_seconds=10)` and CLI `patmat result <tell_id> --wait 10` on
///   queued `ask` / `tell` items wake immediately on cancel/replace with clear terminal state.
#[test]
fn issue40_wait_wakes_immediately_on_cancel_replace_and_tell_wait() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    assert!(
        sb.run_no_stdin(&["daemon", "start", "--json"], &[])
            .status
            .success()
    );

    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let draft_screen = "› unsent user draft line\n";
    let idle_screen = "\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n  ? for shortcuts\n";
    fs::write(sb.mock_state.join("screen_w1:p2"), draft_screen).unwrap();

    // 1. `patmat ask db --wait 10 --json` queues behind `db`'s draft and enters wait;
    //    concurrent `patmat ask db --replace --json` wakes the original waiter immediately!
    let ask_wait_t = {
        let bin = sb.patmat_bin();
        let path_env = sb.path_env();
        let home = sb.home_dir.clone();
        let mock_state = sb.mock_state.clone();
        let state_dir = sb.state_dir.clone();
        let sock_path = sb.socket_path.clone();
        thread::spawn(move || {
            let t0 = Instant::now();
            let mut child = Command::new(bin)
                .args(["ask", "db", "-s", "WaitReplace", "--wait", "10", "--json"])
                .env_clear()
                .env("PATH", path_env)
                .env("HOME", home)
                .env("MOCK_STATE", mock_state)
                .env("PATMAT_TEST_MODE", "1")
                .env("PATMAT_STATE_DIR", state_dir)
                .env("PATMAT_SOCKET", sock_path)
                .env("HERDR_ENV", "1")
                .env("HERDR_PANE_ID", "w1:p1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"ORIGINAL_AWAITED_ASK")
                .unwrap();
            drop(child.stdin.take());
            (child.wait_with_output().unwrap(), t0.elapsed())
        })
    };
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(6)),
        "ask --wait on queued item must register daemon waiter"
    );

    let rep = sb.run_with_stdin(
        &["ask", "db", "-s", "Replacement", "--replace", "--json"],
        &web_env,
        "REPLACEMENT_ASK_BODY",
    );
    assert_eq!(rep.status.code(), Some(0));
    let rep_j: Value = serde_json::from_slice(&rep.stdout).unwrap();
    let new_id = rep_j["data"]["id"].as_str().unwrap().to_string();
    let old_id = rep_j["data"]["replaced_id"].as_str().unwrap().to_string();

    let (ask_wait_out, elapsed_rep) = ask_wait_t.join().unwrap();
    assert!(
        elapsed_rep < Duration::from_secs(5),
        "ask --wait must wake promptly on replace, took {elapsed_rep:?}"
    );
    assert_eq!(ask_wait_out.status.code(), Some(14));
    let aw_j: Value = serde_json::from_slice(&ask_wait_out.stdout).unwrap();
    assert_eq!(aw_j["error"]["code"], "replaced");
    assert_eq!(aw_j["data"]["id"], old_id);
    assert_eq!(aw_j["data"]["queue_state"], "replaced");
    assert_eq!(aw_j["data"]["replaced_by"], new_id);
    assert!(
        sb.wait_for_waiters(0, Duration::from_secs(4)),
        "waiter count must return to 0 after replace wakeup"
    );

    // 2. Ordinary MCP `get_result(wait_seconds=10)` on `new_id` wakes immediately when cancelled
    //    via `patmat cancel <new_id>`!
    let mut mcp = sb
        .cmd(&["mcp"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut mcp_in = mcp.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp.stdout.take().unwrap());
    let send_line = |w: &mut std::process::ChildStdin, v: Value| {
        writeln!(w, "{v}").unwrap();
        w.flush().unwrap();
    };
    let read_json = |r: &mut BufReader<std::process::ChildStdout>| -> Value {
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    );
    let _ = read_json(&mut mcp_out);

    let t_cancel_start = Instant::now();
    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_result","arguments":{"id":new_id,"wait_seconds":10}}}),
    );
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(6)),
        "MCP get_result(wait_seconds=10) must register waiter"
    );
    let can_out = sb.run_no_stdin(&["cancel", &new_id, "--json"], &web_env);
    assert_eq!(can_out.status.code(), Some(0));

    let mcp_cancel_res = read_json(&mut mcp_out);
    assert!(
        t_cancel_start.elapsed() < Duration::from_secs(5),
        "MCP waiter must wake promptly on cancel"
    );
    assert_eq!(mcp_cancel_res["result"]["isError"], true);
    assert_eq!(
        mcp_cancel_res["result"]["structuredContent"]["error"]["code"],
        "cancelled"
    );
    assert_eq!(
        mcp_cancel_res["result"]["structuredContent"]["data"]["queue_state"],
        "cancelled"
    );

    // 3. Queued `tell` awaited via `patmat result <tell_id> --wait 10` wakes immediately on
    //    MCP `cancel_task`!
    let tell_out = sb.run_with_stdin(&["tell", "db", "--json"], &web_env, "QUEUED_TELL_WAIT");
    assert_eq!(tell_out.status.code(), Some(0));
    let tell_id = serde_json::from_slice::<Value>(&tell_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let tell_wait_t = {
        let bin = sb.patmat_bin();
        let path_env = sb.path_env();
        let home = sb.home_dir.clone();
        let mock_state = sb.mock_state.clone();
        let state_dir = sb.state_dir.clone();
        let sock_path = sb.socket_path.clone();
        let tid = tell_id.clone();
        thread::spawn(move || {
            let t0 = Instant::now();
            let out = Command::new(bin)
                .args(["result", &tid, "--wait", "10", "--json"])
                .env_clear()
                .env("PATH", path_env)
                .env("HOME", home)
                .env("MOCK_STATE", mock_state)
                .env("PATMAT_TEST_MODE", "1")
                .env("PATMAT_STATE_DIR", state_dir)
                .env("PATMAT_SOCKET", sock_path)
                .env("HERDR_ENV", "1")
                .env("HERDR_PANE_ID", "w1:p1")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            (out, t0.elapsed())
        })
    };
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(6)),
        "result --wait on queued tell must register waiter"
    );

    send_line(
        &mut mcp_in,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cancel_task","arguments":{"id":tell_id}}}),
    );
    let mcp_ct = read_json(&mut mcp_out);
    assert_eq!(
        mcp_ct["result"]["isError"], false,
        "ordinary MCP cancel_task failed: {mcp_ct}"
    );
    assert_eq!(
        mcp_ct["result"]["structuredContent"]["data"]["queue_state"],
        "cancelled"
    );

    let (tw_out, tw_elapsed) = tell_wait_t.join().unwrap();
    assert!(
        tw_elapsed < Duration::from_secs(5),
        "tell waiter must wake promptly on cancel, took {tw_elapsed:?}"
    );
    assert_eq!(tw_out.status.code(), Some(14));
    let tw_j: Value = serde_json::from_slice(&tw_out.stdout).unwrap();
    assert_eq!(tw_j["error"]["code"], "cancelled");
    assert_eq!(tw_j["data"]["queue_state"], "cancelled");

    drop(mcp_in);
    assert!(mcp.wait().unwrap().success());
    assert!(sb.wait_for_waiters(0, Duration::from_secs(4)));

    // Clear draft and verify ZERO cancelled/replaced messages ever reached host!
    fs::write(sb.mock_state.join("screen_w1:p2"), idle_screen).unwrap();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(sb.deliveries().len(), 0);
}

#[test]
fn fix16_mcp_stdout_close_cancels_inflight_wait_while_stdin_eof_open_stdout_drains() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    seed_three_herdr_agents(&sb);
    assert!(
        sb.run_no_stdin(&["daemon", "start", "--json"], &[])
            .status
            .success()
    );
    let web_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let db_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    let ask1_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Fix16StdinEofDrain", "--json"],
        &web_env,
        "Drain with open stdout",
    );
    assert!(ask1_out.status.success());
    let ask1_id = serde_json::from_slice::<Value>(&ask1_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask2_out = sb.run_with_stdin(
        &["ask", "db", "-s", "Fix16StdoutClose", "--json"],
        &web_env,
        "Cancel waiter on broken stdout sink",
    );
    assert!(ask2_out.status.success());
    let ask2_id = serde_json::from_slice::<Value>(&ask2_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Clean stdin EOF with stdout STILL open (like `printf '...' | patmat mcp`) MUST preserve
    //    the in-flight wait and emit the answer once the reply arrives.
    {
        let mut mcp = sb
            .cmd(&["mcp"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = mcp.stdin.take().unwrap();
            writeln!(
                stdin,
                "{}",
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "get_result",
                        "arguments": { "id": ask1_id, "wait_seconds": 10 }
                    }
                })
            )
            .unwrap();
            stdin.flush().unwrap();
            // Drop stdin immediately (EOF) while keeping stdout open!
        }

        assert!(
            sb.wait_for_waiters(1, Duration::from_secs(6)),
            "piped stdin-EOF wait with open stdout must register waiter"
        );
        thread::sleep(Duration::from_millis(150));
        assert!(
            mcp.try_wait().unwrap().is_none(),
            "MCP process must NOT exit before draining in-flight wait while stdout is still open"
        );

        assert!(
            sb.run_with_stdin(
                &["reply", &ask1_id],
                &db_env,
                "Drained reply over open stdout"
            )
            .status
            .success()
        );
        let out = mcp.wait_with_output().unwrap();
        assert!(out.status.success());
        let resp: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["isError"], false);
        assert_eq!(
            resp["result"]["structuredContent"]["data"]["reply"]["body"],
            "Drained reply over open stdout"
        );
        assert!(sb.wait_for_waiters(0, Duration::from_secs(4)));
    }

    // 2. Closed stdout pipe + real sink write failure MUST cancel in-flight waits immediately
    //    without cancelling the underlying ask.
    {
        let mut mcp = sb
            .cmd(&["mcp"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = mcp.stdin.take().unwrap();
        let stdout = mcp.stdout.take().unwrap();

        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "get_result",
                    "arguments": { "id": ask2_id, "wait_seconds": 30 }
                }
            })
        )
        .unwrap();
        stdin.flush().unwrap();
        assert!(
            sb.wait_for_waiters(1, Duration::from_secs(6)),
            "expected active waiter before closing stdout"
        );

        // Close client's stdout read-end and send a `ping` to trigger a real `StdoutSink` write
        // failure (BrokenPipe), which must cancel all in-flight waits immediately.
        let t_close = Instant::now();
        drop(stdout);
        let _ = writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 11, "method": "ping"})
        );
        let _ = stdin.flush();
        drop(stdin);

        assert!(
            sb.wait_for_waiters(0, Duration::from_secs(5)),
            "broken MCP stdout sink must cancel in-flight wait and release daemon waiter promptly"
        );
        let status = mcp.wait().unwrap();
        assert!(status.success());
        assert!(
            t_close.elapsed() < Duration::from_secs(6),
            "MCP must exit promptly after stdout sink failure instead of waiting 30s, took {:?}",
            t_close.elapsed()
        );
    }

    // Underlying ask2 MUST remain open and accept a late reply cleanly!
    assert!(
        sb.run_with_stdin(
            &["reply", &ask2_id],
            &db_env,
            "Late reply after MCP stdout close"
        )
        .status
        .success()
    );
    let q2 = sb.run_no_stdin(&["result", &ask2_id, "--json"], &web_env);
    assert_eq!(q2.status.code(), Some(0));
    let q2j: Value = serde_json::from_slice(&q2.stdout).unwrap();
    assert_eq!(q2j["data"]["answer"], "answered");
    assert_eq!(
        q2j["data"]["reply"]["body"],
        "Late reply after MCP stdout close"
    );
}
