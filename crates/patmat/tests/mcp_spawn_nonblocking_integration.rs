//! End-to-end integration tests for SPEC-W7: all valid MCP `spawn` calls (including without
//! `prompt`) execute asynchronously on bounded worker threads so the MCP main loop never blocks.
//!
//! Covers:
//! - No-prompt `spawn` does NOT block concurrent lightweight MCP calls (`ping`, `me`, `who`,
//!   `list_presets`) while host creation is in flight.
//! - Piped stdin EOF drains in-flight no-prompt `spawn` workers cleanly before exiting.
//! - Concurrent no-prompt `spawn` calls on one MCP process strictly preserve per-call Codex
//!   `thread_override` ownership without cross-contamination.
//! - `notifications/cancelled` during an in-flight no-prompt `spawn` suppresses the MCP response
//!   per MCP 2025-06-18 without duplicating child creation.
//! - Unreachable daemon returns a structured MCP error with ZERO direct host fallback.

#![cfg(feature = "test-support")]

#[path = "common/desktop.rs"]
mod desktop_common;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

struct McpSpawnSandbox {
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

impl McpSpawnSandbox {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .prefix("patmat-t4-root-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("patmat-t4-sock-")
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
            mock_state.join("agents.json"),
            r#"{"result":{"agents":[
                {"pane_id":"w1:p1","name":"alice","agent":"codex","agent_status":"working","cwd":"/tmp/alice","tab_id":"t1","state_change_seq":1,"agent_session":{"value":"sess-alice","source":"herdr:agent_session"},"tokens":{"name":"alice","short":"甲","sid":"thread-A"}},
                {"pane_id":"w1:p2","name":"bob","agent":"codex","agent_status":"working","cwd":"/tmp/bob","tab_id":"t2","state_change_seq":1,"agent_session":{"value":"sess-bob","source":"herdr:agent_session"},"tokens":{"name":"bob","short":"乙","sid":"thread-B"}}
            ]}}"#,
        )
        .unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        let sb = McpSpawnSandbox {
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

    fn spawn_mcp(&self, pane: &str) -> McpSession {
        self.spawn_mcp_with_socket(pane, &self.socket_path)
    }

    fn spawn_mcp_with_socket(&self, pane: &str, socket_path: &Path) -> McpSession {
        let mut child = self
            .cmd(&["mcp"])
            .env("PATMAT_SOCKET", socket_path)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", pane)
            .env("HERDR_SOCKET_PATH", &self.herdr_sock)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = line.trim().to_string();
                        if !trimmed.is_empty() && tx.send(trimmed).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        McpSession {
            child,
            stdin: Some(stdin),
            rx,
        }
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s | env_pane=%s\n' "$*" "${HERDR_PANE_ID:-}" >>"$state/herdr.log"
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
      read)
        printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        ;;
      rename)
        pane=$1; newname=$2
        alock="$state/agents.lock"
        while ! mkdir "$alock" 2>/dev/null; do sleep 0.01; done
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" \
          '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        rmdir "$alock"
        printf '{"result":{"ok":true}}\n'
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
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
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

    fn stop_daemon(&self) {
        // Release any active mock gate before stopping so daemon drains cleanly even on panic.
        let _ = fs::remove_file(self.mock_state.join("gate_tab_create"));
        let _ = fs::write(self.mock_state.join("release_tab_create"), "1");
        for _ in 0..15 {
            let stop_out = self.cmd(&["daemon", "stop"]).output();
            if matches!(stop_out, Ok(ref o) if o.status.success()) {
                return;
            }
            if !self.socket_path.exists() && !self.state_dir.join("daemon.lock").exists() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for McpSpawnSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

struct McpSession {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<String>,
}

impl McpSession {
    fn send(&mut self, msg: Value) {
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    fn close_stdin(&mut self) {
        self.stdin.take();
    }

    fn recv_timeout(&self, timeout: Duration, label: &str) -> Value {
        let line = self
            .rx
            .recv_timeout(timeout)
            .unwrap_or_else(|e| panic!("timed out waiting for MCP response ({label}): {e}"));
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("invalid JSON-RPC frame ({label}): {e}: {line}"))
    }

    fn try_recv_timeout(&self, timeout: Duration) -> Option<Value> {
        self.rx
            .recv_timeout(timeout)
            .ok()
            .map(|line| serde_json::from_str(&line).unwrap())
    }

    fn finish(mut self, timeout: Duration) -> std::process::ExitStatus {
        self.close_stdin();
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("timed out waiting for MCP child process to exit");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        self.stdin.take();
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn wait_for_file_lines(path: &Path, min_lines: usize, timeout: Duration, label: &str) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(content) = fs::read_to_string(path) {
            if content.lines().count() >= min_lines {
                return;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "timed out waiting for {min_lines} line(s) in {} ({label})",
        path.display()
    );
}

#[test]
fn no_prompt_spawn_does_not_block_concurrent_lightweight_mcp_calls() {
    let sb = McpSpawnSandbox::new();
    let mut mcp = sb.spawn_mcp("w1:p1");

    // Warm up daemon before gating `tab create`.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18"}
    }));
    let init = mcp.recv_timeout(Duration::from_secs(10), "initialize");
    assert_eq!(init["id"], 1);

    fs::write(sb.mock_state.join("gate_tab_create"), "1").unwrap();

    // Send a NO-PROMPT `spawn` (no `prompt`, no `wait_seconds`).
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "spawn",
            "arguments": {
                "kind": "claude",
                "cwd": "/tmp",
                "full_name": "noprompt-slow"
            }
        }
    }));

    wait_for_file_lines(
        &sb.mock_state.join("entered_tab_create"),
        1,
        Duration::from_secs(10),
        "no-prompt spawn entering gated tab create",
    );

    // While `gate_tab_create` is STILL held, send lightweight MCP requests on the SAME stream.
    mcp.send(json!({"jsonrpc": "2.0", "id": 11, "method": "ping"}));
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {"name": "me", "arguments": {}}
    }));
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": {"name": "who", "arguments": {"json": true}}
    }));
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "tools/call",
        "params": {"name": "list_presets", "arguments": {"scope": "sub"}}
    }));

    let mut fast: HashMap<i64, Value> = HashMap::new();
    for _ in 0..4 {
        let resp = mcp.recv_timeout(
            Duration::from_secs(10),
            "lightweight call while no-prompt spawn is in flight",
        );
        let id = resp["id"].as_i64().unwrap();
        assert_ne!(
            id, 10,
            "gated spawn must not have completed before gate release"
        );
        fast.insert(id, resp);
    }

    assert!(
        fast.contains_key(&11),
        "ping must complete while spawn runs"
    );
    assert_eq!(fast[&12]["result"]["isError"], false);
    assert_eq!(
        fast[&12]["result"]["structuredContent"]["data"]["pane_id"],
        "w1:p1"
    );
    assert_eq!(fast[&13]["result"]["isError"], false);
    assert_eq!(
        fast[&13]["result"]["structuredContent"]["data"]["me"],
        "w1:p1"
    );
    assert_eq!(fast[&14]["result"]["isError"], false);
    assert_eq!(fast[&14]["result"]["structuredContent"]["ok"], true);

    // Release gate -> no-prompt spawn finishes cleanly.
    fs::write(sb.mock_state.join("release_tab_create"), "1").unwrap();
    let spawn_resp = mcp.recv_timeout(Duration::from_secs(10), "no-prompt spawn completion");
    assert_eq!(spawn_resp["id"], 10);
    assert_eq!(spawn_resp["result"]["isError"], false, "{spawn_resp}");
    assert_eq!(spawn_resp["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        spawn_resp["result"]["structuredContent"]["data"]["full_name"],
        "noprompt-slow"
    );
    assert!(
        spawn_resp["result"]["structuredContent"]["data"]["initial_turn"].is_null(),
        "no-prompt spawn must not create an initial turn: {spawn_resp}"
    );

    let status = mcp.finish(Duration::from_secs(10));
    assert!(status.success());
}

#[test]
fn no_prompt_spawn_drains_cleanly_on_stdin_eof() {
    let sb = McpSpawnSandbox::new();
    fs::write(sb.mock_state.join("gate_tab_create"), "1").unwrap();

    let mut mcp = sb.spawn_mcp("w1:p1");
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "spawn",
            "arguments": {
                "kind": "claude",
                "cwd": "/tmp",
                "full_name": "eof-drain-child",
                "no_prompt": true
            }
        }
    }));
    // Close stdin immediately (like `printf '...' | patmat mcp`) while stdout remains open.
    mcp.close_stdin();

    wait_for_file_lines(
        &sb.mock_state.join("entered_tab_create"),
        1,
        Duration::from_secs(10),
        "EOF-piped no-prompt spawn entering gated tab create",
    );

    // MCP server must wait for the in-flight worker instead of exiting early.
    thread::sleep(Duration::from_millis(120));
    assert!(
        mcp.child.try_wait().unwrap().is_none(),
        "MCP server exited prematurely before draining in-flight no-prompt spawn"
    );

    // Release gate -> worker emits response and MCP exits 0.
    fs::write(sb.mock_state.join("release_tab_create"), "1").unwrap();
    let resp = mcp.recv_timeout(Duration::from_secs(10), "drained EOF spawn response");
    assert_eq!(resp["id"], 20);
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    assert_eq!(
        resp["result"]["structuredContent"]["data"]["full_name"],
        "eof-drain-child"
    );

    let status = mcp.finish(Duration::from_secs(10));
    assert!(status.success());
}

#[test]
fn concurrent_no_prompt_spawns_preserve_per_call_codex_thread_override() {
    let sb = McpSpawnSandbox::new();
    let mut mcp = sb.spawn_mcp("w1:p1");

    // Pre-start daemon cleanly.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "me", "arguments": {}}
    }));
    let warm = mcp.recv_timeout(Duration::from_secs(10), "warmup me");
    assert_eq!(warm["result"]["isError"], false);

    fs::write(sb.mock_state.join("gate_tab_create"), "1").unwrap();

    // Launch TWO concurrent no-prompt spawns on the SAME MCP process with DIFFERENT Codex threads.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {
            "name": "spawn",
            "arguments": {"kind": "claude", "cwd": "/tmp", "full_name": "child-from-b"},
            "_meta": {"x-codex-turn-metadata": {"thread_id": "thread-B"}}
        }
    }));
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "tools/call",
        "params": {
            "name": "spawn",
            "arguments": {"kind": "claude", "cwd": "/tmp", "full_name": "child-from-a"},
            "_meta": {"x-codex-turn-metadata": {"thread_id": "thread-A"}}
        }
    }));

    wait_for_file_lines(
        &sb.mock_state.join("entered_tab_create"),
        2,
        Duration::from_secs(10),
        "both concurrent no-prompt spawns entering gated tab create",
    );

    // Concurrent `me` with `thread-B` still resolves immediately while both spawns wait.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 32,
        "method": "tools/call",
        "params": {
            "name": "me",
            "arguments": {},
            "_meta": {"x-codex-turn-metadata": {"thread_id": "thread-B"}}
        }
    }));
    let me_b = mcp.recv_timeout(Duration::from_secs(10), "concurrent me thread-B");
    assert_eq!(me_b["id"], 32);
    assert_eq!(me_b["result"]["isError"], false);
    assert_eq!(
        me_b["result"]["structuredContent"]["data"]["pane_id"],
        "w1:p2"
    );

    // Release gate -> both spawns finish cleanly.
    fs::write(sb.mock_state.join("release_tab_create"), "1").unwrap();
    let mut spawn_resps: HashMap<i64, Value> = HashMap::new();
    for _ in 0..2 {
        let r = mcp.recv_timeout(Duration::from_secs(10), "concurrent spawn completion");
        spawn_resps.insert(r["id"].as_i64().unwrap(), r);
    }
    assert_eq!(
        spawn_resps[&30]["result"]["isError"], false,
        "{}",
        spawn_resps[&30]
    );
    assert_eq!(
        spawn_resps[&31]["result"]["isError"], false,
        "{}",
        spawn_resps[&31]
    );

    // Verify strict per-call parent ownership via `dismiss`:
    // - thread-A CANNOT dismiss child-from-b (`not_parent`), thread-B CAN.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 33,
        "method": "tools/call",
        "params": {
            "name": "dismiss",
            "arguments": {"full_name": "child-from-b", "force": true},
            "_meta": {"x-codex-turn-metadata": {"thread_id": "thread-A"}}
        }
    }));
    let r33 = mcp.recv_timeout(Duration::from_secs(10), "thread-A dismiss child-from-b");
    assert_eq!(r33["result"]["isError"], true);
    assert_eq!(
        r33["result"]["structuredContent"]["error"]["code"],
        "not_parent"
    );

    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 34,
        "method": "tools/call",
        "params": {
            "name": "dismiss",
            "arguments": {"full_name": "child-from-b"},
            "_meta": {"x-codex-turn-metadata": {"thread_id": "thread-B"}}
        }
    }));
    let r34 = mcp.recv_timeout(Duration::from_secs(10), "thread-B dismiss child-from-b");
    assert_eq!(r34["result"]["isError"], false, "{r34}");

    // - thread-B CANNOT dismiss child-from-a (`not_parent`), thread-A CAN.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 35,
        "method": "tools/call",
        "params": {
            "name": "dismiss",
            "arguments": {"full_name": "child-from-a", "force": true},
            "_meta": {"x-codex-turn-metadata": {"thread_id": "thread-B"}}
        }
    }));
    let r35 = mcp.recv_timeout(Duration::from_secs(10), "thread-B dismiss child-from-a");
    assert_eq!(r35["result"]["isError"], true);
    assert_eq!(
        r35["result"]["structuredContent"]["error"]["code"],
        "not_parent"
    );

    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 36,
        "method": "tools/call",
        "params": {
            "name": "dismiss",
            "arguments": {"full_name": "child-from-a"},
            "_meta": {"x-codex-turn-metadata": {"thread_id": "thread-A"}}
        }
    }));
    let r36 = mcp.recv_timeout(Duration::from_secs(10), "thread-A dismiss child-from-a");
    assert_eq!(r36["result"]["isError"], false, "{r36}");

    let status = mcp.finish(Duration::from_secs(10));
    assert!(status.success());
}

#[test]
fn cancelled_no_prompt_spawn_suppresses_response_without_duplicate_spawn() {
    let sb = McpSpawnSandbox::new();
    let mut mcp = sb.spawn_mcp("w1:p1");

    // Warm up daemon.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "me", "arguments": {}}
    }));
    assert_eq!(
        mcp.recv_timeout(Duration::from_secs(10), "warmup me")["result"]["isError"],
        false
    );

    fs::write(sb.mock_state.join("gate_tab_create"), "1").unwrap();

    // Start no-prompt spawn and wait until the daemon has already started host tab creation.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 40,
        "method": "tools/call",
        "params": {
            "name": "spawn",
            "arguments": {"kind": "claude", "cwd": "/tmp", "full_name": "cancel-once"}
        }
    }));
    wait_for_file_lines(
        &sb.mock_state.join("entered_tab_create"),
        1,
        Duration::from_secs(10),
        "spawn entering tab create before cancel",
    );

    // Cancel request 40 via MCP `notifications/cancelled`, then ping to verify server processed it.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": 40}
    }));
    mcp.send(json!({"jsonrpc": "2.0", "id": 41, "method": "ping"}));
    let pong = mcp.recv_timeout(Duration::from_secs(10), "ping after cancel");
    assert_eq!(pong["id"], 41);

    // Release gate so the already-submitted daemon spawn completes once.
    fs::write(sb.mock_state.join("release_tab_create"), "1").unwrap();

    // Poll `who` on the same MCP connection until `cancel-once` appears, ensuring NO response
    // with `id == 40` is ever emitted.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut req_id = 42i64;
    let mut found_child = false;
    while Instant::now() < deadline {
        mcp.send(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": "who", "arguments": {"json": true}}
        }));
        let resp = mcp.recv_timeout(Duration::from_secs(10), "who after cancelled spawn");
        assert_ne!(
            resp["id"], 40,
            "MCP must NOT emit a response for cancelled spawn request 40: {resp}"
        );
        assert_eq!(resp["id"], req_id);
        let agents = resp["result"]["structuredContent"]["data"]["agents"]
            .as_array()
            .unwrap();
        let matches: Vec<&Value> = agents
            .iter()
            .filter(|a| a["name"] == "cancel-once")
            .collect();
        if !matches.is_empty() {
            assert_eq!(
                matches.len(),
                1,
                "cancelled spawn must never duplicate child creation"
            );
            found_child = true;
            break;
        }
        req_id += 1;
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        found_child,
        "already-submitted spawn should complete once in daemon"
    );

    // Verify no delayed response for id 40 arrives, and mock herdr saw exactly 1 tab create / start.
    if let Some(extra) = mcp.try_recv_timeout(Duration::from_millis(200)) {
        panic!("unexpected extra MCP response after cancelled spawn: {extra}");
    }
    let log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    let tab_creates = log.lines().filter(|l| l.starts_with("tab create ")).count();
    let agent_starts = log
        .lines()
        .filter(|l| l.starts_with("agent start cancel-once "))
        .count();
    assert_eq!(tab_creates, 1, "expected exactly 1 tab create; log:\n{log}");
    assert_eq!(
        agent_starts, 1,
        "expected exactly 1 agent start; log:\n{log}"
    );

    // Parent can cleanly dismiss the child.
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {"name": "dismiss", "arguments": {"full_name": "cancel-once"}}
    }));
    let dis = mcp.recv_timeout(Duration::from_secs(10), "dismiss cancel-once");
    assert_eq!(dis["id"], 99);
    assert_eq!(dis["result"]["isError"], false, "{dis}");

    let status = mcp.finish(Duration::from_secs(10));
    assert!(status.success());
}

#[test]
fn no_prompt_spawn_daemon_unreachable_returns_structured_error_with_zero_host_fallback() {
    let sb = McpSpawnSandbox::new();
    let bad_dir = tempfile::Builder::new()
        .prefix("patmat-t4-bad-")
        .tempdir_in(if cfg!(target_os = "macos") {
            std::path::PathBuf::from("/private/tmp")
        } else if cfg!(unix) {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        })
        .unwrap();
    fs::set_permissions(bad_dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let bad_sock = bad_dir.path().join("d.sock");

    let mut mcp = sb.spawn_mcp_with_socket("w1:p1", &bad_sock);
    mcp.send(json!({
        "jsonrpc": "2.0",
        "id": 50,
        "method": "tools/call",
        "params": {
            "name": "spawn",
            "arguments": {"kind": "claude", "cwd": "/tmp", "full_name": "never-created"}
        }
    }));
    mcp.send(json!({"jsonrpc": "2.0", "id": 51, "method": "ping"}));

    let mut responses: HashMap<i64, Value> = HashMap::new();
    for _ in 0..2 {
        let r = mcp.recv_timeout(Duration::from_secs(10), "unreachable daemon spawn+ping");
        responses.insert(r["id"].as_i64().unwrap(), r);
    }
    assert!(responses.contains_key(&51));
    let sp = &responses[&50];
    assert_eq!(sp["result"]["isError"], true);
    assert_eq!(sp["result"]["structuredContent"]["ok"], false);
    assert_eq!(
        sp["result"]["structuredContent"]["error"]["code"],
        "auth_denied"
    );

    let status = mcp.finish(Duration::from_secs(10));
    assert!(status.success());

    assert!(
        !sb.mock_state.join("herdr.log").exists(),
        "unreachable daemon must perform ZERO direct host calls"
    );
}

#[test]
fn fix16_mcp_auth_latch_consistency_and_scope_aware_initialize_instructions() {
    use desktop_common::{
        DesktopSandbox, mock_direct_launch_chain, mock_helper_launch_chain, mock_process_node,
        mock_process_node_with_role, mock_signed_sig, mock_unsigned_sig,
    };
    use patmat::desktop::claude::{
        CLIENT_ID as CLAUDE_CLIENT_ID, DISCLAIMER_HELPER_RELATIVE_PATH,
        DISCLAIMER_HELPER_SIGNING_ID, EXPECTED_BUNDLE_ID as CLAUDE_BUNDLE_ID,
        EXPECTED_TEAM_ID as CLAUDE_TEAM_ID,
    };
    use patmat::desktop::deepseek::{
        CLIENT_ID as DEEPSEEK_CLIENT_ID, EXPECTED_BUNDLE_ID as DEEPSEEK_BUNDLE_ID,
        EXPECTED_TEAM_ID as DEEPSEEK_TEAM_ID,
    };
    use patmat::desktop::{
        PeerArgvContext, ProcessArgvRole, SigningPolicy, classify_process_argv_with_peer,
    };

    let sb = DesktopSandbox::new();
    sb.seed_two_host_roster();
    sb.approve_cli_auth();

    let claude_app = sb.create_mock_app(
        "Claude",
        CLAUDE_BUNDLE_ID,
        CLAUDE_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let deepseek_app = sb.create_mock_app(
        "DeepSeek Harness",
        DEEPSEEK_BUNDLE_ID,
        DEEPSEEK_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let disclaimer_exe = claude_app.join(DISCLAIMER_HELPER_RELATIVE_PATH);
    let peer_exe = fs::canonicalize(sb.patmat_bin()).unwrap_or_else(|_| sb.patmat_bin());
    let peer_ctx = PeerArgvContext {
        canonical_peer_executable: &peer_exe,
        trusted_patmat_executable: &peer_exe,
    };
    let disclaimer_str = disclaimer_exe.to_string_lossy().into_owned();
    let peer_str = peer_exe.to_string_lossy().into_owned();
    let disclaimer_role = classify_process_argv_with_peer(
        &disclaimer_exe,
        &[
            &disclaimer_str,
            "--pgroup",
            "--",
            &peer_str,
            "mcp",
            "--manage",
            "--client",
            CLAUDE_CLIENT_ID,
        ],
        Some(&peer_ctx),
        |p| Some(p.to_path_buf()),
    );
    assert_eq!(disclaimer_role, Some(ProcessArgvRole::ClaudeDisclaimerMcp));
    let disclaimer_sig = mock_signed_sig(
        DISCLAIMER_HELPER_SIGNING_ID,
        CLAUDE_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
        false,
    );
    let disclaimer_node = mock_process_node_with_role(
        0,
        0,
        0,
        disclaimer_exe,
        true,
        disclaimer_sig,
        disclaimer_role,
    );
    let claude_valid_chain = mock_helper_launch_chain(
        &claude_app,
        CLAUDE_BUNDLE_ID,
        CLAUDE_TEAM_ID,
        vec![disclaimer_node],
        &sb.patmat_bin(),
    );
    let deepseek_valid_chain = mock_direct_launch_chain(
        &deepseek_app,
        DEEPSEEK_BUNDLE_ID,
        DEEPSEEK_TEAM_ID,
        &sb.patmat_bin(),
    );
    sb.set_mock_chains(&[
        (CLAUDE_CLIENT_ID, claude_valid_chain.clone()),
        (DEEPSEEK_CLIENT_ID, deepseek_valid_chain.clone()),
    ]);

    // 1. Before pairing: `initialize` instructions MUST reflect unauthorized state and never claim
    //    3 legacy or 13 full management tools.
    {
        let mut unauth_mcp = sb.spawn_manage_mcp(CLAUDE_CLIENT_ID, &[]);
        let init = unauth_mcp.initialize();
        let instr = init["result"]["instructions"]
            .as_str()
            .expect("instructions string");
        assert!(
            instr.contains("unauthorized"),
            "unpaired initialize instructions should reflect unauthorized state: {instr}"
        );
        assert!(
            !instr.contains("send_message") && !instr.contains("ask_agent"),
            "unpaired initialize instructions must not advertise tool access: {instr}"
        );
        unauth_mcp.close_and_wait();
    }

    // 2. Pair both clients (default `legacy_basic` scope): `initialize` instructions MUST describe
    //    ONLY the 3 legacy tools and MUST NOT claim all 13 Phase 3 operations.
    assert!(
        sb.pair_desktop(CLAUDE_CLIENT_ID, &claude_app)
            .status
            .success()
    );
    assert!(
        sb.pair_desktop(DEEPSEEK_CLIENT_ID, &deepseek_app)
            .status
            .success()
    );
    {
        let mut legacy_mcp = sb.spawn_manage_mcp(CLAUDE_CLIENT_ID, &[]);
        let init = legacy_mcp.initialize();
        let instr = init["result"]["instructions"]
            .as_str()
            .expect("legacy instructions string");
        for base_op in ["list_agents", "ask_agent", "get_result"] {
            assert!(
                instr.contains(base_op),
                "legacy initialize instructions must mention {base_op}: {instr}"
            );
        }
        for full_only in [
            "peek_agent",
            "send_message",
            "start_agent",
            "interrupt_agent",
            "answer_dialog",
            "rename_agent",
            "close_agent",
            "list_tasks",
            "cancel_task",
            "resolve_delivery",
        ] {
            assert!(
                !instr.contains(full_only),
                "legacy initialize instructions MUST NOT claim Full-only tool {full_only}: {instr}"
            );
        }
        let tools = legacy_mcp.tools_list(2)["result"]["tools"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(tools, 3);
        legacy_mcp.close_and_wait();
    }

    // 3. Upgrade both clients to `full` scope -> `initialize` instructions reflect all 13 ops.
    assert!(
        sb.run_cmd(
            &["manage", "upgrade", CLAUDE_CLIENT_ID, "--json"],
            &[],
            None
        )
        .status
        .success()
    );
    assert!(
        sb.run_cmd(
            &["manage", "upgrade", DEEPSEEK_CLIENT_ID, "--json"],
            &[],
            None
        )
        .status
        .success()
    );
    {
        let mut full_mcp = sb.spawn_manage_mcp(CLAUDE_CLIENT_ID, &[]);
        let init = full_mcp.initialize();
        let instr = init["result"]["instructions"]
            .as_str()
            .expect("full instructions string");
        for op in [
            "list_agents",
            "peek_agent",
            "ask_agent",
            "send_message",
            "start_agent",
            "interrupt_agent",
            "answer_dialog",
            "rename_agent",
            "close_agent",
            "list_tasks",
            "get_result",
            "cancel_task",
            "resolve_delivery",
        ] {
            assert!(
                instr.contains(op),
                "full-scope initialize instructions must include {op}: {instr}"
            );
        }
        assert_eq!(
            full_mcp.tools_list(2)["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            13
        );
        full_mcp.close_and_wait();
    }

    // 4. Single cancelled per-op local confirmation (`auth_denied` on ambiguous-provenance
    //    `deepseek-desktop`) MUST NOT permanently kill the MCP session on EITHER sync OR async paths!
    fs::write(
        sb.state_dir().join("test_sensitive_auth_policy.json"),
        serde_json::to_string(&json!({ "mode": "deny" })).unwrap(),
    )
    .unwrap();
    {
        let mut ds_mcp = sb.spawn_manage_mcp(DEEPSEEK_CLIENT_ID, &[]);
        let _ = ds_mcp.initialize();
        assert_eq!(
            ds_mcp.tools_list(2)["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            13
        );

        // 4a. Sync sensitive call (`send_message` with wait_seconds=0) denied by local cancel ->
        //     session MUST remain alive!
        let sync_cancel = ds_mcp.call_tool(
            3,
            "send_message",
            json!({
                "to": "herdr/alpha/web@w1:p1",
                "body": "sync cancel check",
                "wait_seconds": 0
            }),
            None,
        );
        assert_eq!(sync_cancel["result"]["isError"], true);
        assert_eq!(
            sync_cancel["result"]["structuredContent"]["error"]["code"],
            "auth_denied"
        );
        let after_sync = ds_mcp.call_tool(4, "list_agents", json!({}), None);
        assert_eq!(
            after_sync["result"]["isError"], false,
            "single sync local confirmation cancel must NOT kill MCP session: {after_sync}"
        );

        // 4b. Async sensitive call (`send_message` with wait_seconds=5 -> PreparedCall::AsyncWait)
        //     denied by local cancel -> session MUST remain alive!
        let async_cancel = ds_mcp.call_tool(
            5,
            "send_message",
            json!({
                "to": "herdr/alpha/web@w1:p1",
                "body": "async cancel check",
                "wait_seconds": 5
            }),
            None,
        );
        assert_eq!(async_cancel["result"]["isError"], true);
        assert_eq!(
            async_cancel["result"]["structuredContent"]["error"]["code"],
            "auth_denied"
        );
        let after_async = ds_mcp.call_tool(6, "list_agents", json!({}), None);
        assert_eq!(
            after_async["result"]["isError"], false,
            "single async local confirmation cancel must NOT kill MCP session: {after_async}"
        );
        assert_eq!(
            ds_mcp.tools_list(7)["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            13,
            "tools/list must still expose 13 tools after single cancelled confirmation"
        );

        // 4c. Async `interrupt_agent` denied by local cancel -> session STILL remains alive!
        let async_int_cancel = ds_mcp.call_tool(
            8,
            "interrupt_agent",
            json!({ "to": "herdr/alpha/web@w1:p1" }),
            None,
        );
        assert_eq!(async_int_cancel["result"]["isError"], true);
        assert_eq!(
            async_int_cancel["result"]["structuredContent"]["error"]["code"],
            "auth_denied"
        );
        let after_int = ds_mcp.call_tool(9, "list_agents", json!({}), None);
        assert_eq!(
            after_int["result"]["isError"], false,
            "cancelled async interrupt_agent must NOT kill MCP session: {after_int}"
        );

        ds_mcp.close_and_wait();
    }

    // 5. Real session invalidation on ASYNC `auth_denied` (origin chain fails while credential
    //    file remains intact) MUST latch permanent invalidation just like the sync path — even if
    //    the valid origin chain is subsequently restored while this MCP process remains open!
    {
        let mut async_latch_mcp = sb.spawn_manage_mcp(CLAUDE_CLIENT_ID, &[]);
        let _ = async_latch_mcp.initialize();
        assert_eq!(
            async_latch_mcp.tools_list(2)["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            13
        );

        let unsigned_helper = mock_process_node(
            0,
            0,
            0,
            claude_app.join("Contents/Frameworks/Helper.app/Contents/MacOS/Helper"),
            true,
            mock_unsigned_sig(),
        );
        let bad_chain = mock_helper_launch_chain(
            &claude_app,
            CLAUDE_BUNDLE_ID,
            CLAUDE_TEAM_ID,
            vec![unsigned_helper],
            &sb.patmat_bin(),
        );
        sb.set_mock_chains(&[
            (CLAUDE_CLIENT_ID, bad_chain),
            (DEEPSEEK_CLIENT_ID, deepseek_valid_chain.clone()),
        ]);

        // Async call (`send_message` with `wait_seconds: 5`) hits real `auth_denied` -> latches!
        let async_denied = async_latch_mcp.call_tool(
            3,
            "send_message",
            json!({
                "to": "herdr/alpha/web@w1:p1",
                "body": "should fail origin check and latch",
                "wait_seconds": 5
            }),
            None,
        );
        assert_eq!(async_denied["result"]["isError"], true);
        assert_eq!(
            async_denied["result"]["structuredContent"]["error"]["code"],
            "auth_denied"
        );

        // Restore valid launch chain while the SAME MCP process is STILL open!
        sb.set_mock_chains(&[
            (CLAUDE_CLIENT_ID, claude_valid_chain.clone()),
            (DEEPSEEK_CLIENT_ID, deepseek_valid_chain.clone()),
        ]);

        // Because the async worker latched permanent invalidation on real `auth_denied`,
        // `tools/list` MUST stay `[]` and subsequent `list_agents` MUST stay rejected!
        assert_eq!(
            async_latch_mcp.tools_list(4)["result"]["tools"],
            json!([]),
            "async auth_denied on truly invalid session must latch tools/list to [] even after origin is restored"
        );
        let after_restore = async_latch_mcp.call_tool(5, "list_agents", json!({}), None);
        assert_eq!(after_restore["result"]["isError"], true);
        assert_eq!(
            after_restore["result"]["structuredContent"]["error"]["code"], "auth_denied",
            "async auth_denied latch must stay sticky after origin is restored: {after_restore}"
        );
        async_latch_mcp.close_and_wait();
    }

    // 6. Async `credential_revoked` latches permanently even after re-pair + re-upgrade.
    {
        let mut rev_mcp = sb.spawn_manage_mcp(CLAUDE_CLIENT_ID, &[]);
        let _ = rev_mcp.initialize();
        assert_eq!(
            rev_mcp.tools_list(2)["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            13
        );
        assert!(sb.revoke_desktop(CLAUDE_CLIENT_ID).status.success());

        let async_rev = rev_mcp.call_tool(
            3,
            "send_message",
            json!({
                "to": "herdr/alpha/web@w1:p1",
                "body": "revoked async call",
                "wait_seconds": 5
            }),
            None,
        );
        assert_eq!(async_rev["result"]["isError"], true);
        assert_eq!(
            async_rev["result"]["structuredContent"]["error"]["code"],
            "credential_revoked"
        );

        assert!(
            sb.pair_desktop(CLAUDE_CLIENT_ID, &claude_app)
                .status
                .success()
        );
        assert!(
            sb.run_cmd(
                &["manage", "upgrade", CLAUDE_CLIENT_ID, "--json"],
                &[],
                None
            )
            .status
            .success()
        );
        assert_eq!(
            rev_mcp.tools_list(4)["result"]["tools"],
            json!([]),
            "async credential_revoked must stay latched after re-pair + re-upgrade"
        );
        let after_repair = rev_mcp.call_tool(5, "list_agents", json!({}), None);
        assert_eq!(after_repair["result"]["isError"], true);
        assert_eq!(
            after_repair["result"]["structuredContent"]["error"]["code"],
            "credential_revoked"
        );
        rev_mcp.close_and_wait();
    }
}
