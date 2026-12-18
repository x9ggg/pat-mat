//! End-to-end integration tests for Phase 2 Issue #31:
//! - Atomic `spawn_reservations` concurrency quotas (default 4 per parent / 10 global,
//!   configurable via `~/.config/patmat/config.toml` under strict `PATMAT_TEST_MODE=1` isolation)
//! - Main Agents & native CLI subtasks excluded from pat&mat sub-agent limits
//! - Multi-threaded concurrent race tests (two parents racing last global slot; same parent racing
//!   per-parent cap) verifying zero host over-spawns
//! - Reservation retention across `creating` crash -> `orphan`, `unverified_identity`,
//!   `persist_failed`, `initial_prompt_failed`, and single roster omission (NEVER auto-killing)
//! - Orphan visibility (`who --orphans`, `me`, MCP `who`) & manual cleanup (`dismiss --reservation`,
//!   MCP `dismiss`), including authorization and live-child protection
//! - Real `git worktree` normalization (same worktree across subdirs/symlinks vs separate linked
//!   worktree vs non-Git nested dirs vs read-only `--preset review` / `-s read-only`), verifying
//!   `--cwd <worktree>` warnings in BOTH return text and structured `warnings` with zero auto
//!   creation/deletion of git worktrees
//! - Fail-closed `HelloResult.capabilities` gating (`spawn.reservations.v1`) on legacy daemons

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use patmat_core::VERSION;
use patmat_core::config::ConcurrencyConfig;
use patmat_proto::{
    HelloResult, MAX_FRAME_BYTES, PROTO_VERSION, RpcResponse, parse_request, read_frame,
    write_frame,
};
use patmat_store::{NewSpawnReservationParams, SpawnAdmission, SpawnReservationState, Store};
use serde_json::{Value, json};
use tempfile::TempDir;

struct ConcurrencySandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    root_path: PathBuf,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    config_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
}

impl ConcurrencySandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm31-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let root_path = root.path().to_path_buf();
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
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();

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
        // Three Main Agents: alice (w1:p1), bob (w1:p2), carol (w1:p3).
        fs::write(
            mock_state.join("agents.json"),
            r#"{"result":{"agents":[
                {"pane_id":"w1:p1","name":"alice","agent":"claude","agent_status":"idle","cwd":"/tmp","tab_id":"t1","state_change_seq":1,"agent_session":{"value":"sess-alice","source":"herdr:agent_session"},"tokens":{"name":"alice","short":"Alice","role":"lead"}},
                {"pane_id":"w1:p2","name":"bob","agent":"claude","agent_status":"idle","cwd":"/tmp","tab_id":"t2","state_change_seq":1,"agent_session":{"value":"sess-bob","source":"herdr:agent_session"},"tokens":{"name":"bob","short":"Bob","role":"backend"}},
                {"pane_id":"w1:p3","name":"carol","agent":"claude","agent_status":"idle","cwd":"/tmp","tab_id":"t3","state_change_seq":1,"agent_session":{"value":"sess-carol","source":"herdr:agent_session"},"tokens":{"name":"carol","short":"Carol","role":"infra"}}
            ]}}"#,
        )
        .unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        let sb = ConcurrencySandbox {
            _root: root,
            _sock_dir: sock_dir,
            root_path,
            bin_dir,
            home_dir,
            config_dir,
            mock_state,
            state_dir,
            socket_path,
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
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_CONFIG_DIR", &self.config_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }

    fn run_as(&self, pane: &str, args: &[&str]) -> Output {
        self.cmd(args)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", pane)
            .output()
            .unwrap()
    }

    fn run_mcp_as(&self, pane: &str, request_line: &str) -> Value {
        let mut child = self
            .cmd(&["mcp"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", pane)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(stdin, "{request_line}").unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "mcp failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        let first = text.lines().next().expect("mcp response line");
        serde_json::from_str(first).unwrap()
    }

    fn write_config(&self, toml: &str) {
        fs::write(self.config_dir.join("config.toml"), toml).unwrap();
    }

    fn stop_daemon(&self) {
        let _ = self.cmd(&["daemon", "stop"]).output();
    }

    fn count_lines(&self, name: &str) -> usize {
        fs::read_to_string(self.mock_state.join(name))
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"

# Portable lock helper for concurrent test invocations touching agents.json / seq files.
lock_state() {
  local ldir="$state/.lock"
  while ! mkdir "$ldir" 2>/dev/null; do
    sleep 0.01
  done
}
unlock_state() {
  rmdir "$state/.lock" 2>/dev/null || true
}

case "${1:-}" in
  --version)
    printf 'herdr 0.9.5-mock\n'
    exit 0
    ;;
  session)
    if [ "${2:-}" = list ]; then
      cat "$state/sessions.json"
      exit 0
    fi
    ;;
  pane)
    case "${2:-}" in
      get)
        pane=$3
        if [ -f "$state/fail_pane_get_timeout" ]; then
          rm -f "$state/fail_pane_get_timeout"
          printf '{"error":{"code":"timeout","message":"herdr timed out after 5s"}}\n' >&2
          exit 1
        fi
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws1"}}}\n' "$pane"
        exit 0
        ;;
      read)
        printf '{"result":{"text":"❯ \n"}}\n'
        exit 0
        ;;
      report-metadata)
        exit 0
        ;;
      close)
        pane=$3
        printf 'pane_close %s\n' "$pane" >>"$state/close.log"
        lock_state
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        unlock_state
        printf '{"result":{"ok":true}}\n'
        exit 0
        ;;
    esac
    ;;
  tab)
    case "${2:-}" in
      create)
        shift 2
        cwd="/tmp"
        while [ $# -gt 0 ]; do
          case "$1" in
            --cwd) cwd=$2; shift 2 ;;
            *) shift ;;
          esac
        done
        lock_state
        seq=$(cat "$state/tab_seq" 2>/dev/null || echo 10)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/tab_seq"
        printf '%s\n' "$cwd" >"$state/pane_cwd_w1_p${seq}"
        unlock_state
        printf '{"result":{"tab":{"tab_id":"tab-%s"},"root_pane":{"pane_id":"w1:p%s"}}}\n' "$seq" "$seq"
        exit 0
        ;;
      rename)
        exit 0
        ;;
      list)
        printf '{"result":{"tabs":[{"tab_id":"tab-11","pane_count":1}]}}\n'
        exit 0
        ;;
      close)
        tab=$3
        printf 'tab_close %s\n' "$tab" >>"$state/close.log"
        lock_state
        tmp=$(mktemp)
        jq --arg t "$tab" '.result.agents |= map(select(.tab_id != $t))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        unlock_state
        printf '{"result":{"ok":true}}\n'
        exit 0
        ;;
    esac
    ;;
  agent)
    case "${2:-}" in
      list)
        if [ -f "$state/fail_agent_list_after_n" ]; then
          lock_state
          cnt=$(cat "$state/fail_agent_list_after_n" 2>/dev/null || echo 0)
          if [ "$cnt" -le 0 ]; then
            rm -f "$state/fail_agent_list_after_n"
            unlock_state
            printf '{"error":{"code":"unavailable","message":"transient roster failure"}}\n' >&2
            exit 1
          else
            printf '%s\n' "$((cnt - 1))" >"$state/fail_agent_list_after_n"
          fi
          unlock_state
        fi
        lock_state
        cat "$state/agents.json"
        unlock_state
        exit 0
        ;;
      get)
        pane=$3
        lock_state
        entry=$(jq -c --arg p "$pane" '.result.agents[] | select(.pane_id == $p)' "$state/agents.json" | head -n1 || true)
        unlock_state
        if [ -z "$entry" ]; then
          printf '{"error":{"code":"agent_not_found","message":"not found"}}\n' >&2
          exit 1
        fi
        printf '{"result":{"agent":%s}}\n' "$entry"
        exit 0
        ;;
      rename)
        printf '{"result":{"ok":true}}\n'
        exit 0
        ;;
      prompt)
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        exit 0
        ;;
      read)
        printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        exit 0
        ;;
      start)
        name=$3
        shift 3
        kind="claude"
        pane="w1:p99"
        while [ $# -gt 0 ]; do
          case "$1" in
            --kind) kind=$2; shift 2 ;;
            --pane) pane=$2; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
          esac
        done
        printf '%s %s %s\n' "$name" "$kind" "$pane" >>"$state/start_calls.log"
        if [ -f "$state/slow_start_ms" ]; then
          ms=$(cat "$state/slow_start_ms")
          # Portable subsecond sleep using python3 if available, else 1s.
          if command -v python3 >/dev/null 2>&1; then
            python3 -c "import time; time.sleep(int('$ms') / 1000.0)"
          else
            sleep 1
          fi
        fi
        if [ -f "$state/fail_name_taken" ]; then
          printf '{"error":{"code":"agent_name_taken","message":"name already taken"}}\n' >&2
          exit 1
        fi
        if [ -f "$state/fail_exit_immediately" ]; then
          printf '{"error":{"code":"agent_exited","message":"exited"}}\n' >&2
          exit 1
        fi
        if [ -f "$state/fail_start_timeout" ]; then
          printf '{"error":{"code":"timeout","message":"herdr timed out waiting for start"}}\n' >&2
          exit 1
        fi
        pane_key=$(printf '%s' "$pane" | tr ':' '_')
        cwd=$(cat "$state/pane_cwd_${pane_key}" 2>/dev/null || echo "/tmp")
        tab_num=${pane#w1:p}
        status="idle"
        if [ -f "$state/start_not_ready" ]; then
          status="blocked"
        fi
        lock_state
        if [ -f "$state/spawn_unverified" ]; then
          entry=$(jq -cn --arg p "$pane" --arg n "$name" --arg k "$kind" --arg c "$cwd" --arg t "tab-$tab_num" --arg st "$status" \
            '{pane_id:$p, name:$n, agent:$k, agent_status:$st, cwd:$c, tab_id:$t, state_change_seq:1, tokens:{name:$n}}')
        else
          entry=$(jq -cn --arg p "$pane" --arg n "$name" --arg k "$kind" --arg c "$cwd" --arg t "tab-$tab_num" --arg tid "term-$tab_num" --arg st "$status" --arg sid "sess-$name-$tab_num" \
            '{pane_id:$p, name:$n, agent:$k, agent_status:$st, cwd:$c, tab_id:$t, terminal_id:$tid, state_change_seq:1, agent_session:{agent:$k, kind:"id", value:$sid, source:("herdr:" + $k)}, tokens:{name:$n}}')
        fi
        tmp=$(mktemp)
        jq --argjson e "$entry" '.result.agents += [$e]' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        unlock_state
        if [ -f "$state/start_not_ready" ]; then
          printf '{"error":{"code":"agent_not_ready","message":"blocked at confirmation"}}\n' >&2
          exit 1
        fi
        printf '{"result":{"ok":true}}\n'
        exit 0
        ;;
    esac
    ;;
esac

printf '{"error":{"code":"unsupported","message":"unexpected mock herdr call: %s"}}\n' "$*" >&2
exit 1
"#;
        let p = self.bin_dir.join("herdr");
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

impl Drop for ConcurrencySandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn ac1_default_4_per_parent_10_global_config_override_and_main_agents_excluded() {
    let sb = ConcurrencySandbox::new();

    // Verify 3 live Main Agents do NOT consume any sub-agent quota (`me --json` is read-only).
    let me0 = sb.run_as("w1:p1", &["me", "--json"]);
    assert!(me0.status.success());
    let me0_doc: Value = serde_json::from_slice(&me0.stdout).unwrap();
    assert_eq!(me0_doc["data"]["capacity"]["parent_used"], 0);
    assert_eq!(me0_doc["data"]["capacity"]["parent_limit"], 4);
    assert_eq!(me0_doc["data"]["capacity"]["parent_remaining"], 4);
    assert_eq!(me0_doc["data"]["capacity"]["global_used"], 0);
    assert_eq!(me0_doc["data"]["capacity"]["global_limit"], 10);
    assert_eq!(me0_doc["data"]["capacity"]["global_remaining"], 10);
    assert_eq!(
        me0_doc["data"]["capacity"]["scope"],
        "patmat_subagents_only"
    );

    // 1. Alice (w1:p1) spawns 4 sub-agents (default per-parent limit = 4); each shows remaining capacity.
    for i in 1..=4usize {
        let name = format!("alice-c{i}");
        let out = sb.run_as(
            "w1:p1",
            &[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                &name,
                "--no-prompt",
                "--json",
            ],
        );
        assert!(
            out.status.success(),
            "alice spawn #{i} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["data"]["capacity"]["parent_used"], i);
        assert_eq!(doc["data"]["capacity"]["parent_limit"], 4);
        assert_eq!(doc["data"]["capacity"]["parent_remaining"], 4 - i);
        assert_eq!(doc["data"]["capacity"]["global_used"], i);
        assert_eq!(doc["data"]["capacity"]["global_limit"], 10);
        assert_eq!(doc["data"]["capacity"]["global_remaining"], 10 - i);
        assert!(
            doc["data"]["reservation_id"]
                .as_str()
                .unwrap()
                .starts_with("res_")
        );
        assert!(
            doc["data"]["message"]
                .as_str()
                .unwrap()
                .contains(&format!("parent {i}/4 ({} remaining)", 4 - i))
        );
    }

    // 2. Alice's 5th spawn MUST fail with Busy (exit 4) and ZERO extra host `agent start` calls.
    let starts_before = sb.count_lines("start_calls.log");
    let over_parent = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "alice-c5",
            "--json",
        ],
    );
    assert_eq!(over_parent.status.code(), Some(4));
    let op_doc: Value = serde_json::from_slice(&over_parent.stdout).unwrap();
    assert_eq!(op_doc["error"]["code"], "busy");
    assert_eq!(op_doc["error"]["retry_safe"], true);
    assert!(op_doc["error"]["message"].as_str().unwrap().contains("4/4"));
    assert!(
        op_doc["error"]["message"]
            .as_str()
            .unwrap()
            .contains("native CLI subtasks")
    );
    assert_eq!(
        sb.count_lines("start_calls.log"),
        starts_before,
        "rejected per-parent quota check must perform 0 host starts"
    );

    // 3. Bob spawns 4 (global 8/10) and Carol spawns 2 (global 10/10).
    for i in 1..=4usize {
        let name = format!("bob-c{i}");
        let out = sb.run_as(
            "w1:p2",
            &[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                &name,
                "--no-prompt",
                "--json",
            ],
        );
        assert!(out.status.success(), "bob spawn #{i} failed");
    }
    for i in 1..=2usize {
        let name = format!("carol-c{i}");
        let out = sb.run_as(
            "w1:p3",
            &[
                "spawn",
                "claude",
                "--cwd",
                "/tmp",
                "--full-name",
                &name,
                "--no-prompt",
                "--json",
            ],
        );
        assert!(out.status.success(), "carol spawn #{i} failed");
    }

    // 4. Carol's 3rd spawn hits GLOBAL 10/10 even though Carol is only at 2/4!
    let starts_at_10 = sb.count_lines("start_calls.log");
    let over_global = sb.run_as(
        "w1:p3",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "carol-c3",
            "--json",
        ],
    );
    assert_eq!(over_global.status.code(), Some(4));
    let og_doc: Value = serde_json::from_slice(&over_global.stdout).unwrap();
    assert_eq!(og_doc["error"]["code"], "busy");
    assert!(
        og_doc["error"]["message"]
            .as_str()
            .unwrap()
            .contains("10/10")
    );
    assert_eq!(sb.count_lines("start_calls.log"), starts_at_10);

    // 5. Dismissing one of Alice's children frees a slot immediately for both Alice & global!
    let dis = sb.run_as("w1:p1", &["dismiss", "alice-c1", "--json"]);
    assert!(
        dis.status.success(),
        "dismiss alice-c1 failed: {}",
        String::from_utf8_lossy(&dis.stderr)
    );
    let carol3 = sb.run_as(
        "w1:p3",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "carol-c3",
            "--no-prompt",
            "--json",
        ],
    );
    assert!(
        carol3.status.success(),
        "carol-c3 after alice dismiss failed: {}",
        String::from_utf8_lossy(&carol3.stderr)
    );
    let c3_doc: Value = serde_json::from_slice(&carol3.stdout).unwrap();
    assert_eq!(c3_doc["data"]["capacity"]["parent_used"], 3);
    assert_eq!(c3_doc["data"]["capacity"]["global_used"], 10);
    assert_eq!(c3_doc["data"]["capacity"]["global_remaining"], 0);

    // 6. Custom config.toml `[concurrency]` overrides work in isolated PATMAT_CONFIG_DIR.
    sb.write_config("[concurrency]\nmax_per_parent = 1\nmax_global = 2\n");
    let custom_block = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "alice-over-custom",
            "--json",
        ],
    );
    assert_eq!(custom_block.status.code(), Some(4));
    let cb_doc: Value = serde_json::from_slice(&custom_block.stdout).unwrap();
    assert!(cb_doc["error"]["message"].as_str().unwrap().contains("3/1"));
}

#[test]
fn ac2_concurrent_two_parents_race_last_global_slot_and_same_parent_race_per_parent_cap() {
    // Part A: Two distinct parents (alice & bob) race concurrently for the LAST global slot!
    {
        let sb = Arc::new(ConcurrencySandbox::new());
        sb.write_config("[concurrency]\nmax_per_parent = 4\nmax_global = 1\n");
        // Slow down host `agent start` so both requests overlap during `creating` phase!
        fs::write(sb.mock_state.join("slow_start_ms"), "250").unwrap();
        // Warm up daemon so both threads race inside `spawn` admission rather than daemon boot.
        assert!(sb.run_as("w1:p1", &["who"]).status.success());

        let barrier = Arc::new(Barrier::new(2));
        let spawn_one = |pane: &'static str, name: &'static str| {
            let sb_c = Arc::clone(&sb);
            let bar = Arc::clone(&barrier);
            thread::spawn(move || {
                bar.wait();
                sb_c.run_as(
                    pane,
                    &[
                        "spawn",
                        "claude",
                        "--cwd",
                        "/tmp",
                        "--full-name",
                        name,
                        "--no-prompt",
                        "--json",
                    ],
                )
            })
        };

        let h1 = spawn_one("w1:p1", "race-alice");
        let h2 = spawn_one("w1:p2", "race-bob");
        let o1 = h1.join().unwrap();
        let o2 = h2.join().unwrap();

        let ok_count = usize::from(o1.status.success()) + usize::from(o2.status.success());
        let busy_count =
            usize::from(o1.status.code() == Some(4)) + usize::from(o2.status.code() == Some(4));
        assert_eq!(
            ok_count, 1,
            "at most 1 of 2 parents racing the last global slot may succeed (o1={:?}, o2={:?})",
            o1.status, o2.status
        );
        assert_eq!(
            busy_count, 1,
            "the losing parent must receive exit 4 (busy)"
        );
        assert_eq!(
            sb.count_lines("start_calls.log"),
            1,
            "host adapter.spawn() must be invoked AT MOST ONCE when racing the last global slot"
        );
    }

    // Part B: 5 concurrent spawns from ONE parent racing `max_per_parent = 2` admit EXACTLY 2!
    {
        let sb = Arc::new(ConcurrencySandbox::new());
        sb.write_config("[concurrency]\nmax_per_parent = 2\nmax_global = 10\n");
        fs::write(sb.mock_state.join("slow_start_ms"), "200").unwrap();
        assert!(sb.run_as("w1:p1", &["who"]).status.success());

        let barrier = Arc::new(Barrier::new(5));
        let mut handles = Vec::new();
        for idx in 1..=5usize {
            let sb_c = Arc::clone(&sb);
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let name = format!("burst-{idx}");
                bar.wait();
                sb_c.run_as(
                    "w1:p1",
                    &[
                        "spawn",
                        "claude",
                        "--cwd",
                        "/tmp",
                        "--full-name",
                        &name,
                        "--no-prompt",
                        "--json",
                    ],
                )
            }));
        }
        let mut ok_count = 0usize;
        let mut busy_count = 0usize;
        for h in handles {
            let out = h.join().unwrap();
            if out.status.success() {
                ok_count += 1;
            } else if out.status.code() == Some(4) {
                busy_count += 1;
            } else {
                panic!(
                    "unexpected exit {:?}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
        assert_eq!(ok_count, 2, "exactly max_per_parent=2 spawns must succeed");
        assert_eq!(busy_count, 3, "the remaining 3 spawns must fail with busy");
        assert_eq!(
            sb.count_lines("start_calls.log"),
            2,
            "host must receive strictly 2 start calls"
        );
    }
}

#[test]
fn ac1_failure_paths_unverified_persist_failed_prompt_failed_orphan_and_manual_cleanup() {
    let sb = ConcurrencySandbox::new();
    sb.write_config("[concurrency]\nmax_per_parent = 3\nmax_global = 10\n");

    // 1. Definite non-creation (`agent_name_taken`) and confirmed immediate exit (`target_gone`)
    //    MUST release their reservations immediately (0 quota leaked!).
    fs::write(sb.mock_state.join("fail_name_taken"), "1").unwrap();
    let taken = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "dup1",
            "--json",
        ],
    );
    assert_eq!(taken.status.code(), Some(11));
    fs::remove_file(sb.mock_state.join("fail_name_taken")).unwrap();

    fs::write(sb.mock_state.join("fail_exit_immediately"), "1").unwrap();
    let gone = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "gone1",
            "--json",
        ],
    );
    assert_eq!(gone.status.code(), Some(6));
    fs::remove_file(sb.mock_state.join("fail_exit_immediately")).unwrap();

    let me_after_clean_fails = sb.run_as("w1:p1", &["me", "--json"]);
    let me_doc: Value = serde_json::from_slice(&me_after_clean_fails.stdout).unwrap();
    assert_eq!(
        me_doc["data"]["capacity"]["parent_used"], 0,
        "definite non-creation and confirmed immediate exit must release quota"
    );
    // Snapshot host closes from Step 1's clean pre-launch tab cleanup; NONE of the orphan,
    // unverified, persist_failed, roster-omission, or manual cleanup steps below may close any pane/tab!
    let closes_before_orphans = sb.count_lines("close.log");

    // 2. `unverified_identity`: pane created without `agent_session` -> exit 9, reservation kept
    //    in `unverified_identity` occupying slot 1/3!
    fs::write(sb.mock_state.join("spawn_unverified"), "1").unwrap();
    let unv = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "unv1",
            "--json",
        ],
    );
    fs::remove_file(sb.mock_state.join("spawn_unverified")).unwrap();
    assert_eq!(unv.status.code(), Some(9));
    let unv_doc: Value = serde_json::from_slice(&unv.stdout).unwrap();
    assert_eq!(unv_doc["error"]["code"], "identity_unverified");

    // 3. `persist_failed`: inject SQLite trigger failing `INSERT INTO spawn_relations` -> exit 10,
    //    reservation kept in `persist_failed` occupying slot 2/3!
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_spawn_rel_31
                 BEFORE INSERT ON spawn_relations
                 BEGIN
                   SELECT RAISE(ABORT, 'injected persist failure #31');
                 END;",
            )
            .unwrap();
    }
    let pf = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "pf1",
            "--json",
        ],
    );
    {
        let store = Store::open(&sb.state_dir, 0).unwrap();
        store
            .connection()
            .execute_batch("DROP TRIGGER fail_spawn_rel_31;")
            .unwrap();
    }
    assert_eq!(pf.status.code(), Some(10));
    let pf_doc: Value = serde_json::from_slice(&pf.stdout).unwrap();
    assert_eq!(pf_doc["error"]["code"], "store_failure");

    // 4. Stage-3 `initial_prompt_failed`: child created, initial prompt blocked -> exit 6,
    //    reservation STAYS `active` occupying slot 3/3!
    fs::write(sb.mock_state.join("start_not_ready"), "1").unwrap();
    let ipf = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "ipf1",
            "--prompt",
            "Hello",
            "--json",
        ],
    );
    fs::remove_file(sb.mock_state.join("start_not_ready")).unwrap();
    assert_eq!(ipf.status.code(), Some(6));
    let ipf_doc: Value = serde_json::from_slice(&ipf.stdout).unwrap();
    assert_eq!(ipf_doc["data"]["stage"], "initial_prompt_failed");
    assert_eq!(ipf_doc["data"]["capacity"]["parent_used"], 3);
    assert_eq!(ipf_doc["data"]["capacity"]["parent_remaining"], 0);
    let ipf_res_id = ipf_doc["data"]["reservation_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 5. Alice is now at 3/3 (1 unverified + 1 persist_failed + 1 prompt-failed active) -> 4th MUST fail!
    let full = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "over4",
            "--json",
        ],
    );
    assert_eq!(full.status.code(), Some(4));
    let full_doc: Value = serde_json::from_slice(&full.stdout).unwrap();
    assert_eq!(full_doc["error"]["code"], "busy");
    assert!(
        full_doc["error"]["message"]
            .as_str()
            .unwrap()
            .contains("orphan")
    );

    // 6. Orphan visibility via `patmat who --orphans --json` AND MCP `who({ orphans: true })`:
    let orphans_out = sb.run_as("w1:p1", &["who", "--orphans", "--json"]);
    assert!(orphans_out.status.success());
    let orphans_doc: Value = serde_json::from_slice(&orphans_out.stdout).unwrap();
    let orphan_list = orphans_doc["data"]["orphan_reservations"]
        .as_array()
        .unwrap();
    assert_eq!(
        orphan_list.len(),
        2,
        "must list both unverified_identity and persist_failed"
    );
    let unv_res = orphan_list
        .iter()
        .find(|r| r["state"] == "unverified_identity")
        .unwrap();
    let pf_res = orphan_list
        .iter()
        .find(|r| r["state"] == "persist_failed")
        .unwrap();
    let unv_res_id = unv_res["reservation_id"].as_str().unwrap().to_string();
    let pf_res_id = pf_res["reservation_id"].as_str().unwrap().to_string();
    let pf_pane = pf_res["pane_id"].as_str().unwrap().to_string();
    assert_eq!(unv_res["live_on_host"], true);
    assert_eq!(pf_res["live_on_host"], true);

    // Also verify plain CLI text (`patmat who --orphans` without `--json`) shows capacity, orphan, and manual cleanup hint.
    let orphans_text = sb.run_as("w1:p1", &["who", "--orphans"]);
    assert!(orphans_text.status.success());
    let ot_stdout = String::from_utf8_lossy(&orphans_text.stdout);
    assert!(ot_stdout.contains(&unv_res_id));
    assert!(ot_stdout.contains(&pf_res_id));
    assert!(ot_stdout.contains("patmat dismiss --reservation"));
    assert!(ot_stdout.contains("never auto-kills"));

    let mcp_orphans = sb.run_mcp_as(
        "w1:p1",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"who","arguments":{"orphans":true}}}"#,
    );
    assert_eq!(mcp_orphans["result"]["isError"], false);
    assert_eq!(
        mcp_orphans["result"]["structuredContent"]["data"]["orphan_reservations"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 7. Authorization & safety gates on manual cleanup (ZERO host close calls!):
    //    (a) Live peer `bob` CANNOT release `alice`'s reservation even with `--force` -> exit 9!
    let bob_steal = sb.run_as(
        "w1:p2",
        &["dismiss", "--reservation", &unv_res_id, "--force", "--json"],
    );
    assert_eq!(bob_steal.status.code(), Some(9));
    let bs_doc: Value = serde_json::from_slice(&bob_steal.stdout).unwrap();
    assert_eq!(bs_doc["error"]["code"], "not_parent");

    //    (b) Active live child reservation CANNOT be released behind `dismiss`'s back -> exit 11!
    let active_rel = sb.run_as(
        "w1:p1",
        &["dismiss", "--reservation", &ipf_res_id, "--force", "--json"],
    );
    assert_eq!(active_rel.status.code(), Some(11));
    let ar_doc: Value = serde_json::from_slice(&active_rel.stdout).unwrap();
    assert_eq!(ar_doc["error"]["code"], "child_working");

    //    (c) Live unverified pane WITHOUT `--force` refuses cleanly (NeedsUser, never kills)!
    let unv_no_force = sb.run_as(
        "w1:p1",
        &["dismiss", "--reservation", &unv_res_id, "--json"],
    );
    assert_eq!(unv_no_force.status.code(), Some(11));
    let unf_doc: Value = serde_json::from_slice(&unv_no_force.stdout).unwrap();
    assert_eq!(unf_doc["error"]["code"], "operation_conflict");
    assert_eq!(unf_doc["error"]["recovery"], "needs_user");

    //    (d) Owner WITH `--force` via MCP releases quota ONLY (`host_terminated = false`, 0 kills)!
    let mcp_rel = sb.run_mcp_as(
        "w1:p1",
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "dismiss",
                "arguments": { "reservation_id": unv_res_id, "force": true }
            }
        })
        .to_string(),
    );
    assert_eq!(mcp_rel["result"]["isError"], false);
    assert_eq!(
        mcp_rel["result"]["structuredContent"]["data"]["host_terminated"],
        false
    );
    assert_eq!(
        mcp_rel["result"]["structuredContent"]["data"]["capacity"]["parent_used"],
        2
    );

    //    (e) Once user manually closes `pf_pane` (removed from roster), owner releases WITHOUT `--force`!
    {
        let raw = fs::read_to_string(sb.mock_state.join("agents.json")).unwrap();
        let mut doc: Value = serde_json::from_str(&raw).unwrap();
        doc["result"]["agents"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a["pane_id"].as_str() != Some(&pf_pane));
        fs::write(sb.mock_state.join("agents.json"), doc.to_string()).unwrap();
    }
    let pf_rel = sb.run_as("w1:p1", &["dismiss", "--reservation", &pf_res_id, "--json"]);
    assert!(
        pf_rel.status.success(),
        "manual release of closed persist_failed reservation failed: {}",
        String::from_utf8_lossy(&pf_rel.stderr)
    );
    let pfr_doc: Value = serde_json::from_slice(&pf_rel.stdout).unwrap();
    assert_eq!(pfr_doc["data"]["host_pane_still_live"], false);
    assert_eq!(pfr_doc["data"]["host_terminated"], false);
    assert_eq!(pfr_doc["data"]["capacity"]["parent_used"], 1);

    // 8. Single roster miss on active child `ipf1`: `who` transitions it to `orphan` WITHOUT killing
    //    anything AND WITHOUT prematurely releasing quota; then manual release cleans it up!
    let ipf_pane = ipf_doc["data"]["pane_id"].as_str().unwrap().to_string();
    {
        let raw = fs::read_to_string(sb.mock_state.join("agents.json")).unwrap();
        let mut doc: Value = serde_json::from_str(&raw).unwrap();
        doc["result"]["agents"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a["pane_id"].as_str() != Some(&ipf_pane));
        fs::write(sb.mock_state.join("agents.json"), doc.to_string()).unwrap();
    }
    let who_miss = sb.run_as("w1:p1", &["who", "--orphans", "--json"]);
    assert!(who_miss.status.success());
    let wm_doc: Value = serde_json::from_slice(&who_miss.stdout).unwrap();
    assert_eq!(wm_doc["data"]["capacity"]["parent_used"], 1);
    assert_eq!(
        wm_doc["data"]["orphan_reservations"][0]["reservation_id"],
        ipf_res_id
    );
    assert_eq!(wm_doc["data"]["orphan_reservations"][0]["state"], "orphan");
    assert_eq!(
        sb.count_lines("close.log"),
        closes_before_orphans,
        "orphan visibility, roster omission, and manual reservation cleanup MUST NEVER kill any host terminal"
    );

    // Manual release frees the final slot cleanly.
    let ipf_rel = sb.run_as(
        "w1:p1",
        &["dismiss", "--reservation", &ipf_res_id, "--json"],
    );
    assert!(ipf_rel.status.success());
    let ir_doc: Value = serde_json::from_slice(&ipf_rel.stdout).unwrap();
    assert_eq!(ir_doc["data"]["capacity"]["parent_used"], 0);
    assert_eq!(ir_doc["data"]["capacity"]["parent_remaining"], 3);

    // 9. Daemon crash with an in-flight `creating` reservation -> restart marks `orphan` cleanly!
    sb.stop_daemon();
    let crash_res_id = {
        let mut store = Store::open(&sb.state_dir, 1_700_000_000_000).unwrap();
        let alice_inst: String = store
            .connection()
            .query_row(
                "SELECT instance_id FROM instances WHERE pane_id = 'w1:p1' AND ended_at IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let sess_id: String = store
            .connection()
            .query_row(
                "SELECT session_id FROM workspace_sessions LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let op_id = "op_deadbeefdeadbeefdeadbeefdeadbeef";
        let res_id = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: op_id,
                    parent_instance_id: &alice_inst,
                    session_id: &sess_id,
                    canonical_args: b"{}",
                    kind: "codex",
                    worktree_root: Some("/tmp/crash"),
                    is_write_task: true,
                    now_ms: 1_700_000_000_000,
                },
                &ConcurrencyConfig::default(),
                || [0xca; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            _ => panic!("expected reserved slot"),
        };
        assert!(
            store
                .mark_spawn_reservation_creating(&res_id, 1_700_000_000_001)
                .unwrap()
        );
        res_id
    };
    let after_restart = sb.run_as("w1:p1", &["who", "--orphans", "--json"]);
    assert!(after_restart.status.success());
    let ar2_doc: Value = serde_json::from_slice(&after_restart.stdout).unwrap();
    assert_eq!(
        ar2_doc["data"]["orphan_reservations"][0]["reservation_id"],
        crash_res_id
    );
    assert_eq!(ar2_doc["data"]["orphan_reservations"][0]["state"], "orphan");
    let store_check = Store::open(&sb.state_dir, 0).unwrap();
    let rec = store_check
        .get_spawn_reservation(&crash_res_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec.record.state, SpawnReservationState::Orphan);

    // 10. Host spawn timeout (`fail_start_timeout`) -> uncertain outcome MUST stay `orphan` (NOT released!),
    //     and once parent `alice` exits (`ended_at IS NOT NULL`), peer `bob` can clean up `alice`'s
    //     dead-parent orphans to recover global quota (still with 0 host kills!).
    let _ = sb.run_as(
        "w1:p1",
        &["dismiss", "--reservation", &crash_res_id, "--json"],
    );
    fs::write(sb.mock_state.join("fail_start_timeout"), "1").unwrap();
    let to_out = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--cwd",
            "/tmp",
            "--full-name",
            "to1",
            "--json",
        ],
    );
    fs::remove_file(sb.mock_state.join("fail_start_timeout")).unwrap();
    assert_eq!(to_out.status.code(), Some(4));
    let orphans_after_to = sb.run_as("w1:p2", &["who", "--orphans", "--json"]);
    let oat_doc: Value = serde_json::from_slice(&orphans_after_to.stdout).unwrap();
    let to_res_id = oat_doc["data"]["orphan_reservations"][0]["reservation_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(oat_doc["data"]["orphan_reservations"][0]["state"], "orphan");
    // While alice is still live, bob CANNOT release alice's timeout orphan:
    let bob_early = sb.run_as(
        "w1:p2",
        &["dismiss", "--reservation", &to_res_id, "--force", "--json"],
    );
    assert_eq!(bob_early.status.code(), Some(9));
    // Simulate alice exiting -> `who` marks alice's instance ended -> now bob CAN clean up alice's orphan!
    {
        let raw = fs::read_to_string(sb.mock_state.join("agents.json")).unwrap();
        let mut doc: Value = serde_json::from_str(&raw).unwrap();
        doc["result"]["agents"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a["pane_id"].as_str() != Some("w1:p1"));
        fs::write(sb.mock_state.join("agents.json"), doc.to_string()).unwrap();
    }
    assert!(sb.run_as("w1:p2", &["who"]).status.success());
    let bob_cleanup = sb.run_as("w1:p2", &["dismiss", "--reservation", &to_res_id, "--json"]);
    assert!(
        bob_cleanup.status.success(),
        "bob must be able to clean up ended parent's orphan: {}",
        String::from_utf8_lossy(&bob_cleanup.stderr)
    );
    let bc_doc: Value = serde_json::from_slice(&bob_cleanup.stdout).unwrap();
    assert_eq!(bc_doc["data"]["host_terminated"], false);
    assert_eq!(bc_doc["data"]["capacity"]["global_used"], 0);
}

#[test]
fn ac3_real_git_worktree_normalization_write_vs_readonly_and_nested_directory_conflicts() {
    let sb = ConcurrencySandbox::new();
    sb.write_config("[concurrency]\nmax_per_parent = 8\nmax_global = 16\n");

    // Set up a REAL Git repository, a nested subdir, a symlink, and a REAL linked `git worktree`!
    let repo_dir = sb.root_path.join("myrepo");
    fs::create_dir_all(&repo_dir).unwrap();
    run_git(&repo_dir, &["init", "-b", "main"]);
    run_git(&repo_dir, &["config", "user.email", "test@example.com"]);
    run_git(&repo_dir, &["config", "user.name", "Test User"]);
    fs::create_dir_all(repo_dir.join("crates/api")).unwrap();
    fs::write(repo_dir.join("README.md"), "hello\n").unwrap();
    fs::write(repo_dir.join("crates/api/lib.rs"), "// api\n").unwrap();
    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "initial"]);

    let wt2_dir = sb.root_path.join("myrepo-wt2");
    run_git(
        &repo_dir,
        &[
            "worktree",
            "add",
            wt2_dir.to_str().unwrap(),
            "-b",
            "feat-wt2",
        ],
    );
    let repo_symlink = sb.root_path.join("link-to-repo");
    std::os::unix::fs::symlink(&repo_dir, &repo_symlink).unwrap();

    let canon_repo = fs::canonicalize(&repo_dir)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let canon_wt2 = fs::canonicalize(&wt2_dir)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let worktree_list_before = run_git(&repo_dir, &["worktree", "list", "--porcelain"]);

    // 1. First write task (`--preset implement`) inside subdir `<repo>/crates/api` -> NO conflict!
    let sp1 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "--preset",
            "implement",
            "--cwd",
            repo_dir.join("crates/api").to_str().unwrap(),
            "--full-name",
            "writer1",
            "--no-prompt",
            "--json",
        ],
    );
    assert!(
        sp1.status.success(),
        "writer1 failed: {}",
        String::from_utf8_lossy(&sp1.stderr)
    );
    let sp1_doc: Value = serde_json::from_slice(&sp1.stdout).unwrap();
    assert_eq!(sp1_doc["data"]["worktree_root"], canon_repo);
    assert_eq!(sp1_doc["data"]["is_write_task"], true);
    assert!(
        !sp1_doc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("worktree")),
        "first write task must have no worktree overlap warning: {sp1_doc}"
    );

    // 2. Read-only `--preset review` AND direct read-only flag (`codex -- -s read-only`) in the
    //    SAME worktree -> ZERO overlap warning!
    let rev = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "--preset",
            "review",
            "--cwd",
            repo_dir.to_str().unwrap(),
            "--full-name",
            "reviewer1",
            "--no-prompt",
            "--json",
        ],
    );
    assert!(rev.status.success());
    let rev_doc: Value = serde_json::from_slice(&rev.stdout).unwrap();
    assert_eq!(rev_doc["data"]["worktree_root"], canon_repo);
    assert_eq!(rev_doc["data"]["is_write_task"], false);
    assert!(
        !rev_doc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("--cwd <worktree>")),
        "read-only review preset must not trigger write overlap warning: {rev_doc}"
    );

    let ro_flag = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "codex",
            "--cwd",
            repo_dir.to_str().unwrap(),
            "--full-name",
            "roflag1",
            "--no-prompt",
            "--json",
            "--",
            "-s",
            "read-only",
        ],
    );
    assert!(ro_flag.status.success());
    let ro_doc: Value = serde_json::from_slice(&ro_flag.stdout).unwrap();
    assert_eq!(ro_doc["data"]["is_write_task"], false);
    assert!(
        !ro_doc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("--cwd <worktree>"))
    );

    // 3. Second write task via SYMLINK to repo (different string `cwd`, SAME normalized worktree
    //    root!) -> MUST trigger warning in BOTH return text (`message`) AND structured `warnings`,
    //    with `--cwd <worktree>` example!
    let sp2 = sb.run_as(
        "w1:p2",
        &[
            "spawn",
            "--preset",
            "implement",
            "--cwd",
            repo_symlink.to_str().unwrap(),
            "--full-name",
            "writer2",
            "--no-prompt",
            "--json",
        ],
    );
    assert!(sp2.status.success());
    let sp2_doc: Value = serde_json::from_slice(&sp2.stdout).unwrap();
    assert_eq!(sp2_doc["data"]["worktree_root"], canon_repo);
    assert_eq!(sp2_doc["data"]["is_write_task"], true);
    let sp2_warnings = sp2_doc["warnings"].as_array().unwrap();
    let wt_warn = sp2_warnings
        .iter()
        .filter_map(Value::as_str)
        .find(|w| w.contains("--cwd <worktree>"))
        .expect("structured warnings must include --cwd <worktree> overlap warning");
    assert!(wt_warn.contains(&canon_repo));
    assert!(wt_warn.contains("does not automatically create or delete git worktrees"));
    let sp2_msg = sp2_doc["data"]["message"].as_str().unwrap();
    assert!(
        sp2_msg.contains("--cwd <worktree>"),
        "return text (message) must ALSO include --cwd <worktree> example: {sp2_msg}"
    );
    assert!(sp2_msg.contains(&canon_repo));

    // Also verify plain CLI text (stdout + stderr) & MCP text surface the `--cwd <worktree>` warning!
    let cli_overlap = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "--preset",
            "implement",
            "--cwd",
            repo_dir.to_str().unwrap(),
            "--full-name",
            "writer-cli-txt",
            "--no-prompt",
        ],
    );
    assert!(cli_overlap.status.success());
    let cli_stdout = String::from_utf8_lossy(&cli_overlap.stdout);
    let cli_stderr = String::from_utf8_lossy(&cli_overlap.stderr);
    assert!(cli_stdout.contains("--cwd <worktree>"));
    assert!(cli_stdout.contains("Capacity (pat&mat sub-agents only"));
    assert!(cli_stderr.contains("patmat: warning:"));
    assert!(cli_stderr.contains("--cwd <worktree>"));

    let mcp_overlap = sb.run_mcp_as(
        "w1:p1",
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "spawn",
                "arguments": {
                    "preset": "implement",
                    "cwd": repo_dir.to_str().unwrap(),
                    "full_name": "writer3",
                    "no_prompt": true
                }
            }
        })
        .to_string(),
    );
    assert_eq!(mcp_overlap["result"]["isError"], false);
    assert!(
        mcp_overlap["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("--cwd <worktree>")
    );
    assert!(
        mcp_overlap["result"]["structuredContent"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("--cwd <worktree>"))
    );

    // 4. Write task in the SEPARATE linked git worktree (`myrepo-wt2`) -> ZERO conflict warning!
    let sp_wt2 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "--preset",
            "implement",
            "--cwd",
            wt2_dir.to_str().unwrap(),
            "--full-name",
            "writer-wt2",
            "--no-prompt",
            "--json",
        ],
    );
    assert!(sp_wt2.status.success());
    let wt2_doc: Value = serde_json::from_slice(&sp_wt2.stdout).unwrap();
    assert_eq!(wt2_doc["data"]["worktree_root"], canon_wt2);
    assert_ne!(canon_wt2, canon_repo);
    assert!(
        !wt2_doc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("--cwd <worktree>")),
        "separate linked git worktree must NOT trigger overlap warning: {wt2_doc}"
    );

    // 5. Non-Git parent/child nested directory overlap vs sibling prefix non-overlap!
    let plain_root = sb.root_path.join("ws");
    let plain_sub = plain_root.join("svc-a");
    let plain_sibling = sb.root_path.join("ws2");
    fs::create_dir_all(&plain_sub).unwrap();
    fs::create_dir_all(&plain_sibling).unwrap();

    let p1 = sb.run_as(
        "w1:p3",
        &[
            "spawn",
            "claude",
            "--cwd",
            plain_root.to_str().unwrap(),
            "--full-name",
            "plain1",
            "--no-prompt",
            "--json",
        ],
    );
    assert!(p1.status.success());

    let p_nested = sb.run_as(
        "w1:p3",
        &[
            "spawn",
            "claude",
            "--cwd",
            plain_sub.to_str().unwrap(),
            "--full-name",
            "plain-nested",
            "--no-prompt",
            "--json",
        ],
    );
    assert!(p_nested.status.success());
    let pn_doc: Value = serde_json::from_slice(&p_nested.stdout).unwrap();
    assert!(
        pn_doc["warnings"].as_array().unwrap().iter().any(|w| w
            .as_str()
            .unwrap_or("")
            .contains("overlapping directory")
            && w.as_str().unwrap_or("").contains("--cwd <worktree>")),
        "nested non-git subdirectory must trigger overlapping directory warning: {pn_doc}"
    );

    let p_sib = sb.run_as(
        "w1:p3",
        &[
            "spawn",
            "claude",
            "--cwd",
            plain_sibling.to_str().unwrap(),
            "--full-name",
            "plain-sib",
            "--no-prompt",
            "--json",
        ],
    );
    assert!(p_sib.status.success());
    let ps_doc: Value = serde_json::from_slice(&p_sib.stdout).unwrap();
    assert!(
        !ps_doc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("--cwd <worktree>")),
        "sibling prefix directory (/ws vs /ws2) must NOT false-positive: {ps_doc}"
    );

    // 6. Git worktree list MUST be completely unchanged (pat&mat never creates or deletes worktrees!).
    let worktree_list_after = run_git(&repo_dir, &["worktree", "list", "--porcelain"]);
    assert_eq!(
        worktree_list_before, worktree_list_after,
        "pat&mat MUST NEVER create or delete git worktrees"
    );
}

#[test]
fn legacy_daemon_without_spawn_reservations_capability_fails_closed() {
    let sb = ConcurrencySandbox::new();
    let rpc_received = Arc::new(AtomicBool::new(false));
    let rpc_flag = Arc::clone(&rpc_received);
    let sock_path = sb.socket_path.clone();

    let listener = UnixListener::bind(&sock_path).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = BufWriter::new(stream);
            while let Ok(Some(frame)) = read_frame(&mut reader, MAX_FRAME_BYTES) {
                let req = parse_request(&frame).unwrap();
                let resp = if req.method == "hello" {
                    let hello = HelloResult {
                        proto: PROTO_VERSION,
                        daemon_version: VERSION.to_string(),
                        schema_version: 2,
                        daemon_id: "d_legacy31".into(),
                        pid: std::process::id(),
                        max_frame_bytes: MAX_FRAME_BYTES,
                        build_revision: None,
                        daemon_executable: None,
                        daemon_binary_sha256: None,
                        // Deliberately OMIT `spawn.reservations.v1`!
                        capabilities: vec!["who.query.v1".into()],
                    };
                    RpcResponse::ok(req.id, serde_json::to_value(hello).unwrap())
                } else {
                    rpc_flag.store(true, Ordering::SeqCst);
                    RpcResponse::ok(req.id, json!({}))
                };
                let bytes = serde_json::to_vec(&resp).unwrap();
                let _ = write_frame(&mut writer, &bytes);
            }
        }
    });

    // 1. CLI `who --orphans --json` fails closed (exit 12) before sending RPC.
    let o1 = sb.run_as("w1:p1", &["who", "--orphans", "--json"]);
    assert_eq!(o1.status.code(), Some(12));
    let d1: Value = serde_json::from_slice(&o1.stdout).unwrap();
    assert_eq!(d1["error"]["code"], "daemon_capability_unsupported");

    // 2. CLI `dismiss --reservation res_abc --json` fails closed (exit 12).
    let o2 = sb.run_as("w1:p1", &["dismiss", "--reservation", "res_abc", "--json"]);
    assert_eq!(o2.status.code(), Some(12));
    let d2: Value = serde_json::from_slice(&o2.stdout).unwrap();
    assert_eq!(d2["error"]["code"], "daemon_capability_unsupported");

    // 3. MCP `who({ orphans: true })` fails closed (exit_code 12).
    let m1 = sb.run_mcp_as(
        "w1:p1",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"who","arguments":{"orphans":true}}}"#,
    );
    assert_eq!(m1["result"]["isError"], true);
    assert_eq!(
        m1["result"]["structuredContent"]["error"]["code"],
        "daemon_capability_unsupported"
    );

    // 4. MCP `dismiss({ reservation_id: "res_abc" })` fails closed (exit_code 12).
    let m2 = sb.run_mcp_as(
        "w1:p1",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dismiss","arguments":{"reservation_id":"res_abc"}}}"#,
    );
    assert_eq!(m2["result"]["isError"], true);
    assert_eq!(
        m2["result"]["structuredContent"]["error"]["code"],
        "daemon_capability_unsupported"
    );

    assert!(
        !rpc_received.load(Ordering::SeqCst),
        "legacy daemon must NEVER receive unsupported who --orphans or release_reservation RPCs"
    );
    drop(server);
    let _ = fs::remove_file(&sock_path);
}

#[test]
fn verifier_r1_all_six_findings_e2e() {
    let sb = ConcurrencySandbox::new();
    let ws_a = sb.root_path.join("r1-a");
    let ws_b = sb.root_path.join("r1-b");
    let ws_c = sb.root_path.join("r1-c");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();
    fs::create_dir_all(&ws_c).unwrap();

    // Warm up daemon & parent identity.
    assert!(sb.run_as("w1:p1", &["who"]).status.success());

    // Helper: replace an agent's incarnation in mock `agents.json` on the same pane (simulating
    // child exit + new agent started on the reused pane BEFORE any `who` runs).
    let replace_pane_incarnation = |pane: &str, new_name: &str, new_sess: &str| {
        let path = sb.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let arr = doc["result"]["agents"].as_array_mut().unwrap();
        for item in arr.iter_mut() {
            if item["pane_id"] == pane {
                item["name"] = json!(new_name);
                item["terminal_id"] = json!(format!("term-{new_sess}"));
                item["agent_session"]["value"] = json!(new_sess);
            }
        }
        fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
    };

    // -------------------------------------------------------------------------
    // Finding 1 (P0) Path A: same-pane replacement reconciled by `card` BEFORE `who`
    // MUST atomically release the replaced child's reservation (zero quota deadlock).
    // -------------------------------------------------------------------------
    let s1 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "c1",
            "--cwd",
            ws_a.to_str().unwrap(),
            "--no-prompt",
            "--json",
        ],
    );
    assert!(
        s1.status.success(),
        "spawn c1 failed: {}",
        String::from_utf8_lossy(&s1.stderr)
    );
    let j1: Value = serde_json::from_slice(&s1.stdout).unwrap();
    let pane1 = j1["data"]["pane_id"].as_str().unwrap().to_string();
    assert_eq!(j1["data"]["capacity"]["parent_used"], 1);

    replace_pane_incarnation(&pane1, "fresh-main-1", "sess-rep-1");
    // Trigger `card` on the replacement pane BEFORE `who`:
    let card_rep = sb.run_as(&pane1, &["card", "--doing", "new work"]);
    assert!(
        card_rep.status.success(),
        "replacement card failed: {}",
        String::from_utf8_lossy(&card_rep.stderr)
    );
    let who_after_a = sb.run_as("w1:p1", &["who", "--orphans", "--json"]);
    assert!(who_after_a.status.success());
    let wa: Value = serde_json::from_slice(&who_after_a.stdout).unwrap();
    assert_eq!(
        wa["data"]["capacity"]["parent_used"], 0,
        "reconcile_instance_full Replaced via `card` must release quota immediately: {wa}"
    );
    assert_eq!(wa["data"]["capacity"]["global_used"], 0);
    assert!(
        wa["data"]["orphan_reservations"]
            .as_array()
            .is_none_or(|a| a.is_empty()),
        "expected empty orphan_reservations: {wa}"
    );

    // -------------------------------------------------------------------------
    // Finding 1 (P0) Path B: same-pane replacement hit by `dismiss <pane>` BEFORE `who`
    // MUST return `stale_instance` (exit 9, 0 host closes) AND atomically release quota.
    // -------------------------------------------------------------------------
    let s2 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "c2",
            "--cwd",
            ws_b.to_str().unwrap(),
            "--no-prompt",
            "--json",
        ],
    );
    assert!(s2.status.success());
    let j2: Value = serde_json::from_slice(&s2.stdout).unwrap();
    let pane2 = j2["data"]["pane_id"].as_str().unwrap().to_string();
    assert_eq!(j2["data"]["capacity"]["parent_used"], 1);

    replace_pane_incarnation(&pane2, "fresh-main-2", "sess-rep-2");
    let closes_before_rep_dismiss = sb.count_lines("close.log");
    let dis_rep = sb.run_as("w1:p1", &["dismiss", &pane2, "--json"]);
    assert_eq!(dis_rep.status.code(), Some(9));
    let dis_rep_json: Value = serde_json::from_slice(&dis_rep.stdout).unwrap();
    assert_eq!(dis_rep_json["error"]["code"], "stale_instance");
    assert_eq!(
        sb.count_lines("close.log"),
        closes_before_rep_dismiss,
        "stale_instance dismiss must perform ZERO host closes"
    );
    let me_after_b = sb.run_as("w1:p1", &["me", "--json"]);
    assert!(me_after_b.status.success());
    let mb: Value = serde_json::from_slice(&me_after_b.stdout).unwrap();
    assert_eq!(
        mb["data"]["capacity"]["parent_used"], 0,
        "dismiss stale_instance must release replaced child's reservation: {mb}"
    );

    // -------------------------------------------------------------------------
    // Finding 1 (P0) Path C: if `instances.ended_at` is already set while reservation is still
    // `active` and another pane occupies the slot, `dismiss --reservation --force` MUST NOT
    // deadlock with `child_working` (exit 11) and must release without closing the host pane.
    // -------------------------------------------------------------------------
    let s3 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "c3",
            "--cwd",
            ws_c.to_str().unwrap(),
            "--no-prompt",
            "--json",
        ],
    );
    assert!(s3.status.success());
    let j3: Value = serde_json::from_slice(&s3.stdout).unwrap();
    let res3 = j3["data"]["reservation_id"].as_str().unwrap().to_string();
    let child3_inst = j3["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    {
        // Simulate instance already ended (e.g. via `get_result` path) before reservation updated.
        let mut store = patmat_store::Store::open(&sb.state_dir, 9_000_000_000_000).unwrap();
        let _ = store.end_instance_and_archive_turns(&child3_inst, 9_000_000_000_000);
    }
    let closes_before_c3 = sb.count_lines("close.log");
    let rel3 = sb.run_as(
        "w1:p1",
        &["dismiss", "--reservation", &res3, "--force", "--json"],
    );
    assert!(
        rel3.status.success(),
        "ended child active reservation must not deadlock with ChildWorking: stdout={} stderr={}",
        String::from_utf8_lossy(&rel3.stdout),
        String::from_utf8_lossy(&rel3.stderr)
    );
    assert_eq!(sb.count_lines("close.log"), closes_before_c3);
    {
        // Finding 4: `spawn_relations.ended_at` MUST also be closed!
        let store = patmat_store::Store::open(&sb.state_dir, 9_000_000_000_001).unwrap();
        let rel_row = store.get_spawn_relation_any(&child3_inst).unwrap().unwrap();
        assert!(
            rel_row.ended_at.is_some(),
            "manual reservation release must close spawn_relations.ended_at"
        );
    }

    // -------------------------------------------------------------------------
    // Finding 2 (P0): `herdr pane get <parent>` timeout BEFORE tab create MUST release
    // reservation cleanly (NOT leave orphan) AND NEVER store parent `w1:p1` in `pane_id`.
    // -------------------------------------------------------------------------
    fs::write(sb.mock_state.join("fail_pane_get_timeout"), "1").unwrap();
    let s_pg = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "pg-timeout",
            "--cwd",
            ws_a.to_str().unwrap(),
            "--no-prompt",
            "--json",
        ],
    );
    assert!(!s_pg.status.success(), "pane get timeout spawn must fail");
    let who_after_pg = sb.run_as("w1:p1", &["who", "--orphans", "--json"]);
    assert!(who_after_pg.status.success());
    let wpg: Value = serde_json::from_slice(&who_after_pg.stdout).unwrap();
    assert_eq!(
        wpg["data"]["capacity"]["parent_used"], 0,
        "pre-creation `herdr pane get` timeout must release reservation immediately: {wpg}"
    );
    assert_eq!(wpg["data"]["capacity"]["orphan_count"], 0);
    assert!(
        wpg["data"]["orphan_reservations"]
            .as_array()
            .is_none_or(|a| a.is_empty()),
        "parent pane w1:p1 must NEVER become an orphan reservation: {wpg}"
    );

    // -------------------------------------------------------------------------
    // Finding 3 (P0): live `active` child MUST reject `dismiss --reservation --force` EVEN WHEN
    // `roster_snapshot` transiently fails (`host_pane_still_live == None`), preventing bypass and
    // `global_legacy` double-count contradictions.
    // -------------------------------------------------------------------------
    let s4 = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "c4-live",
            "--cwd",
            ws_a.to_str().unwrap(),
            "--no-prompt",
            "--json",
        ],
    );
    assert!(s4.status.success());
    let j4: Value = serde_json::from_slice(&s4.stdout).unwrap();
    let res4 = j4["data"]["reservation_id"].as_str().unwrap().to_string();
    let pane4 = j4["data"]["pane_id"].as_str().unwrap().to_string();
    assert_eq!(j4["data"]["capacity"]["parent_used"], 1);

    // Cause the 2nd `herdr agent list` (the read-only `roster_snapshot` inside
    // `handle_release_reservation`, AFTER caller auth's 1st `agent list`) to fail -> `None`!
    fs::write(sb.mock_state.join("fail_agent_list_after_n"), "1").unwrap();
    let bypass_attempt = sb.run_as(
        "w1:p1",
        &["dismiss", "--reservation", &res4, "--force", "--json"],
    );
    assert_eq!(
        bypass_attempt.status.code(),
        Some(11),
        "active live child must reject --force when roster_snapshot fails (None): stdout={} stderr={}",
        String::from_utf8_lossy(&bypass_attempt.stdout),
        String::from_utf8_lossy(&bypass_attempt.stderr)
    );
    let bypass_json: Value = serde_json::from_slice(&bypass_attempt.stdout).unwrap();
    assert_eq!(bypass_json["error"]["code"], "child_working");
    let _ = fs::remove_file(sb.mock_state.join("fail_agent_list_after_n"));

    // Cleanly dismiss `c4-live` via normal `patmat dismiss` (Finding 4 atomic single-tx release).
    let dis4 = sb.run_as("w1:p1", &["dismiss", &pane4, "--json"]);
    assert!(dis4.status.success());
    let me_after_dis4 = sb.run_as("w1:p1", &["me", "--json"]);
    let md4: Value = serde_json::from_slice(&me_after_dis4.stdout).unwrap();
    assert_eq!(md4["data"]["capacity"]["parent_used"], 0);
    assert_eq!(md4["data"]["capacity"]["global_used"], 0);

    // -------------------------------------------------------------------------
    // Finding 5 (P1): `persist_failed` unbound child terminal MUST NOT bypass ADR 0006
    // single-layer isolation (cannot `spawn` grandchild or `ask` parent) until manually released.
    // -------------------------------------------------------------------------
    // Lock SQLite briefly on a separate writer connection while `spawn` commits -> `persist_failed`
    // (or seed an active unbound `persist_failed` reservation pointing at a live terminal pane).
    // Seed a live unbound child terminal `w1:p88` in `agents.json` and a `persist_failed`
    // reservation for `(sess_id, pane_id='w1:p88', child_instance_id=NULL)` via public Store API:
    {
        let path = sb.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        doc["result"]["agents"].as_array_mut().unwrap().push(json!({
            "pane_id": "w1:p88",
            "tab_id": "tab-88",
            "name": "unbound-child",
            "agent": "claude",
            "agent_status": "idle",
            "cwd": ws_b.to_string_lossy(),
            "terminal_id": "term-unbound-88",
            "state_change_seq": 1,
            "agent_session": {
                "agent": "claude",
                "kind": "id",
                "value": "sess-unbound-88",
                "source": "herdr:claude"
            },
            "tokens": { "name": "unbound-child" }
        }));
        fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
    }
    let pf_res_id = {
        let mut store = patmat_store::Store::open(&sb.state_dir, 9_100_000_000_000).unwrap();
        let res3_det = store.get_spawn_reservation(&res3).unwrap().unwrap();
        let parent_inst = res3_det.record.parent_instance_id;
        let sess_id = res3_det.record.session_id;
        let op_pf = patmat_core::ids::format_id(patmat_core::ids::IdKind::Operation, [0x99; 16]);
        let rid = match store
            .reserve_spawn_operation_and_slot(
                &patmat_store::NewSpawnReservationParams {
                    operation_id: &op_pf,
                    parent_instance_id: &parent_inst,
                    session_id: &sess_id,
                    kind: "claude",
                    worktree_root: Some(ws_b.to_str().unwrap()),
                    is_write_task: true,
                    canonical_args: b"pf-unbound",
                    now_ms: 9_100_000_000_000,
                },
                &patmat_core::ConcurrencyConfig::default(),
                || [0x98; 16],
            )
            .unwrap()
        {
            patmat_store::SpawnAdmission::Reserved { reservation, .. } => {
                reservation.reservation_id
            }
            _ => panic!("expected Reserved"),
        };
        store
            .mark_spawn_reservation_state(
                &rid,
                patmat_store::SpawnReservationState::PersistFailed,
                Some("w1:p88"),
                9_100_000_000_001,
            )
            .unwrap();
        rid
    };

    // Unbound `persist_failed` child `w1:p88` tries to spawn a grandchild -> MUST fail exit 9!
    let grandchild = sb.run_as(
        "w1:p88",
        &[
            "spawn",
            "claude",
            "--name",
            "grandchild",
            "--cwd",
            ws_c.to_str().unwrap(),
            "--no-prompt",
            "--json",
        ],
    );
    assert_eq!(
        grandchild.status.code(),
        Some(9),
        "persist_failed unbound child terminal MUST NOT spawn grandchild: stdout={} stderr={}",
        String::from_utf8_lossy(&grandchild.stdout),
        String::from_utf8_lossy(&grandchild.stderr)
    );
    let gj: Value = serde_json::from_slice(&grandchild.stdout).unwrap();
    assert_eq!(gj["error"]["code"], "not_authorized");

    // Unbound `persist_failed` child `w1:p88` tries to release its OWN reservation -> MUST fail exit 9!
    let self_rel = sb.run_as(
        "w1:p88",
        &["dismiss", "--reservation", &pf_res_id, "--force", "--json"],
    );
    assert_eq!(self_rel.status.code(), Some(9));
    let srj: Value = serde_json::from_slice(&self_rel.stdout).unwrap();
    assert_eq!(srj["error"]["code"], "not_authorized");

    // Inbound ADR 0006 isolation (R2): peer `bob` (`w1:p2`) MUST NOT `ask` or `tell` unbound
    // `persist_failed` child `w1:p88`, and `manage ask` MUST NOT bypass parent to message `w1:p88`.
    let run_stdin = |pane: Option<&str>, args: &[&str], body: &str| -> Output {
        let mut c = sb.cmd(args);
        if let Some(p) = pane {
            c.env("HERDR_ENV", "1").env("HERDR_PANE_ID", p);
        }
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let peer_ask = run_stdin(
        Some("w1:p2"),
        &["ask", "w1:p88", "--json"],
        "peer ask probe",
    );
    assert_eq!(
        peer_ask.status.code(),
        Some(9),
        "peer `ask` to unbound persist_failed child MUST fail exit 9: stdout={} stderr={}",
        String::from_utf8_lossy(&peer_ask.stdout),
        String::from_utf8_lossy(&peer_ask.stderr)
    );
    let paj: Value = serde_json::from_slice(&peer_ask.stdout).unwrap();
    assert_eq!(paj["error"]["code"], "not_authorized");

    let peer_tell = run_stdin(
        Some("w1:p2"),
        &["tell", "w1:p88", "--json"],
        "peer tell probe",
    );
    assert_eq!(
        peer_tell.status.code(),
        Some(9),
        "peer `tell` to unbound persist_failed child MUST fail exit 9: stdout={} stderr={}",
        String::from_utf8_lossy(&peer_tell.stdout),
        String::from_utf8_lossy(&peer_tell.stderr)
    );
    let ptj: Value = serde_json::from_slice(&peer_tell.stdout).unwrap();
    assert_eq!(ptj["error"]["code"], "not_authorized");

    fs::write(
        sb.state_dir.join("test_auth_policy.json"),
        r#"{"mode":"approve"}"#,
    )
    .unwrap();
    let mgr_ask = run_stdin(
        None,
        &["manage", "ask", "w1:p88", "--json"],
        "manage ask probe",
    );
    assert_eq!(
        mgr_ask.status.code(),
        Some(9),
        "`manage ask` to unbound persist_failed child MUST fail exit 9: stdout={} stderr={}",
        String::from_utf8_lossy(&mgr_ask.stdout),
        String::from_utf8_lossy(&mgr_ask.stderr)
    );
    let maj: Value = serde_json::from_slice(&mgr_ask.stdout).unwrap();
    assert_eq!(maj["error"]["code"], "not_authorized");
    assert!(
        maj["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("sub-agent"),
        "manage ask must fail on ADR 0006 sub-agent isolation: {maj}"
    );
    let herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(
        !herdr_log.contains("agent tell w1:p88") && !herdr_log.contains("send-keys w1:p88"),
        "blocked inbound ask/tell/manage must NEVER deliver to w1:p88: {herdr_log}"
    );

    // Parent manually releases `pf_res_id` with `--force` (pane is live -> 0 host closes).
    let closes_before_pf = sb.count_lines("close.log");
    let parent_rel = sb.run_as(
        "w1:p1",
        &["dismiss", "--reservation", &pf_res_id, "--force", "--json"],
    );
    assert!(
        parent_rel.status.success(),
        "parent release of persist_failed reservation failed: {}",
        String::from_utf8_lossy(&parent_rel.stderr)
    );
    assert_eq!(sb.count_lines("close.log"), closes_before_pf);

    sb.stop_daemon();
}

#[test]
fn spec_w3_batch_roster_miss_preserves_subagent_turn_and_quota_until_confirmed() {
    let sb = ConcurrencySandbox::new();
    sb.write_config(
        r#"
[concurrency]
max_per_parent = 1
max_global = 1
"#,
    );

    // 1. Spawn child `c1` occupying 1/1 quota, then open Turn 1 via `ask`.
    let sp = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "c1",
            "--cwd",
            "/tmp",
            "--no-prompt",
            "--json",
        ],
    );
    assert!(
        sp.status.success(),
        "spawn c1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp.stdout),
        String::from_utf8_lossy(&sp.stderr)
    );
    let sp_doc: Value = serde_json::from_slice(&sp.stdout).unwrap();
    let child_pane = sp_doc["data"]["pane_id"].as_str().unwrap().to_string();
    let child_inst_id = sp_doc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let child_full_name = sp_doc["data"]["full_name"].as_str().unwrap().to_string();
    let res1_id = sp_doc["data"]["reservation_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut ask_cmd = sb.cmd(&["ask", &child_full_name, "--json"]);
    ask_cmd
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut ask_child = ask_cmd.spawn().unwrap();
    ask_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"keep working on turn 1")
        .unwrap();
    let ask_out = ask_child.wait_with_output().unwrap();
    assert!(
        ask_out.status.success(),
        "ask c1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ask_out.stdout),
        String::from_utf8_lossy(&ask_out.stderr)
    );
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let ask1_id = ask_doc["data"]["id"].as_str().unwrap().to_string();

    // Save the full agents.json snapshot before simulating a transient roster omission.
    let saved_agents = fs::read_to_string(sb.mock_state.join("agents.json")).unwrap();
    {
        let mut doc: Value = serde_json::from_str(&saved_agents).unwrap();
        doc["result"]["agents"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a["pane_id"].as_str() != Some(child_pane.as_str()));
        fs::write(sb.mock_state.join("agents.json"), doc.to_string()).unwrap();
    }

    // 2. Run batch roster refresh (`who --orphans`) AND peer `tell` while `c1` is omitted:
    //    - `c1` reservation transitions `active -> orphan`, keeping quota 1/1 occupied!
    //    - `c1`'s `instances.ended_at` MUST stay NULL and Turn 1 MUST stay `active` (NOT `exited`)!
    let who_miss = sb.run_as("w1:p1", &["who", "--orphans", "--json"]);
    assert!(who_miss.status.success());
    let wm_doc: Value = serde_json::from_slice(&who_miss.stdout).unwrap();
    assert_eq!(wm_doc["data"]["capacity"]["parent_used"], 1);
    assert_eq!(wm_doc["data"]["capacity"]["global_used"], 1);
    assert_eq!(
        wm_doc["data"]["orphan_reservations"][0]["reservation_id"],
        res1_id
    );
    assert_eq!(wm_doc["data"]["orphan_reservations"][0]["state"], "orphan");

    let mut tell_cmd = sb.cmd(&["tell", "bob", "--json"]);
    tell_cmd
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut tell_child = tell_cmd.spawn().unwrap();
    tell_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"peer ping during child roster miss")
        .unwrap();
    let tell_out = tell_child.wait_with_output().unwrap();
    assert!(tell_out.status.success());

    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        assert!(
            store
                .get_instance(&child_inst_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_none(),
            "batch roster miss MUST NOT end reserved sub-agent instance"
        );
        let mt = store.get_managed_turn_by_ask_id(&ask1_id).unwrap().unwrap();
        assert_eq!(
            mt.state,
            patmat_core::evidence::ManagedTurnState::Active,
            "batch roster miss MUST NOT archive open managed turn as exited"
        );
        assert!(mt.terminal_outcome.is_none());
    }

    // Quota is still full (1/1) -> spawning another child MUST be rejected!
    let sp_blocked = sb.run_as(
        "w1:p1",
        &[
            "spawn",
            "claude",
            "--name",
            "c2",
            "--cwd",
            "/tmp",
            "--no-prompt",
            "--json",
        ],
    );
    assert_eq!(sp_blocked.status.code(), Some(4));
    let sp_blk_doc: Value = serde_json::from_slice(&sp_blocked.stdout).unwrap();
    assert_eq!(sp_blk_doc["error"]["code"], "busy");

    // 3. `c1` reappears on the roster with the EXACT SAME incarnation -> `who` restores its
    //    reservation from `orphan` back to `active`, preserves `child_inst_id`, and `c1`
    //    completes Turn 1 via `reply` cleanly!
    fs::write(sb.mock_state.join("agents.json"), &saved_agents).unwrap();
    let who_rec = sb.run_as("w1:p1", &["who", "--orphans", "--json"]);
    assert!(who_rec.status.success());
    let wr_doc: Value = serde_json::from_slice(&who_rec.stdout).unwrap();
    assert_eq!(wr_doc["data"]["capacity"]["parent_used"], 1);
    assert_eq!(wr_doc["data"]["capacity"]["orphan_count"], 0);
    assert_eq!(
        wr_doc["data"]
            .get("orphan_reservations")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        0,
        "reappeared live child reservation must restore from orphan to active: {wr_doc}"
    );
    {
        let store = Store::open_readonly(&sb.state_dir).unwrap();
        let det = store.get_spawn_reservation(&res1_id).unwrap().unwrap();
        assert_eq!(det.record.state, SpawnReservationState::Active);
    }

    let mut rep_cmd = sb.cmd(&["reply", &ask1_id, "--json"]);
    rep_cmd
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", &child_pane)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut rep_child = rep_cmd.spawn().unwrap();
    rep_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"recovered turn 1 reply")
        .unwrap();
    let rep_out = rep_child.wait_with_output().unwrap();
    assert!(
        rep_out.status.success(),
        "child MUST still reply to Turn 1 after transient roster miss recovery: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_out.stdout),
        String::from_utf8_lossy(&rep_out.stderr)
    );

    // 4. Genuine disappearance + manual `dismiss --reservation` cleanly ends instance & frees 1/1 quota.
    {
        let mut doc: Value = serde_json::from_str(&saved_agents).unwrap();
        doc["result"]["agents"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a["pane_id"].as_str() != Some(child_pane.as_str()));
        fs::write(sb.mock_state.join("agents.json"), doc.to_string()).unwrap();
    }
    let who_gone = sb.run_as("w1:p1", &["who", "--orphans", "--json"]);
    assert!(who_gone.status.success());
    let rel = sb.run_as("w1:p1", &["dismiss", "--reservation", &res1_id, "--json"]);
    assert!(rel.status.success());
    let rel_doc: Value = serde_json::from_slice(&rel.stdout).unwrap();
    assert_eq!(rel_doc["data"]["capacity"]["parent_used"], 0);
    assert_eq!(rel_doc["data"]["capacity"]["global_used"], 0);

    sb.stop_daemon();
}
