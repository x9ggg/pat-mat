//! End-to-end Rust integration tests for the resident daemon (Issue #6, rulings Q1–Q13, Q20, Q28).
//!
//! Exercises the compiled `patmat-rs` binary in isolated `test-support` sandboxes:
//! - 32 concurrent clients cold-starting -> single daemon ID, single `daemon.lock`, single SQLite DB
//! - Client exit leaves daemon alive; `daemon status` / `stop` never auto-start
//! - Daemon unreachable / missing / stale socket / protocol mismatch / oversized frame -> explicit failure
//! - Multi-session herdr isolation & environment scrubbing (terminal A starts daemon, terminal B calls)
//! - Caller verification: forged endpoint, shell-only caller, Codex thread disambiguation & switching
//! - `hc` R1 regression & edge-case roster verification

#![cfg(feature = "test-support")]

#[path = "common/relay_http.rs"]
mod relay_http;

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;

use patmat_proto::{MAX_FRAME_BYTES, read_frame, rpc_code, write_frame};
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
            .prefix("pmint-")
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

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s | sock=%s | pane=%s\n' "$*" "${HERDR_SOCKET_PATH:-}" "${HERDR_PANE_ID:-}" >>"$state/herdr.log"
case "${1:-}" in
  session)
    if [ "${2:-}" = list ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  agent)
    case "${2:-}" in
      list)
        if [ -n "${HERDR_SOCKET_PATH:-}" ] && [ -f "$state/session_agents.json" ]; then
          jq -c --arg s "$HERDR_SOCKET_PATH" '.[$s] // {"result":{"agents":[]}}' "$state/session_agents.json"
        else
          cat "$state/agents.json"
        fi
        ;;
    esac
    ;;
  pane)
    if [ "${2:-}" = get ]; then
      if [ -f "$state/pane_exists_${3}" ]; then
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"w1"}}}\n' "$3"
      else
        printf '{"error":{"code":"not_found","message":"no pane"}}\n' >&2
        exit 1
      fi
    fi
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("herdr"), script);
    }

    fn stop_daemon(&self) {
        // Retry briefly in case a daemon is mid-startup when a test panics/exits, so no stray
        // `patmat-rs daemon run` process can outlive the sandbox Drop guard.
        for _ in 0..10 {
            let stop_out = self.cmd(&["daemon", "stop"]).output();
            if matches!(stop_out, Ok(ref o) if o.status.success()) {
                return;
            }
            if !self.socket_path.exists() {
                // Check if daemon.lock is held by a daemon still starting up.
                let lock_path = self.state_dir.join("daemon.lock");
                if !lock_path.exists() {
                    return;
                }
                let status_out = self.cmd(&["daemon", "status"]).output();
                if matches!(status_out, Ok(ref o) if !o.status.success()) {
                    // Wait a tick once more in case it finishes binding, then exit if still absent.
                    thread::sleep(std::time::Duration::from_millis(50));
                    let _ = self.cmd(&["daemon", "stop"]).output();
                    return;
                }
            }
            thread::sleep(std::time::Duration::from_millis(50));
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
fn concurrent_32_clients_share_one_daemon_and_client_exit_preserves_it() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp/web","agent_session":{"value":"sess-1"},"tokens":{"name":"web","short":"前端"}}]}}"#,
    )
    .unwrap();

    // `daemon status` must NOT auto-start a daemon.
    let st_before = sb.cmd(&["daemon", "status"]).output().unwrap();
    assert_eq!(st_before.status.code(), Some(4));
    assert!(!sb.socket_path.exists());

    // Launch 32 concurrent cold-start clients (mix of CLI `who` and formal stdio MCP `tools/call who`).
    let barrier = Arc::new(Barrier::new(32));
    let mut handles = Vec::new();
    for i in 0..32 {
        let b = Arc::clone(&barrier);
        let bin = sb.patmat_bin();
        let path_env = sb.path_env();
        let home = sb.home_dir.clone();
        let mock_state = sb.mock_state.clone();
        let state_dir = sb.state_dir.clone();
        let sock = sb.socket_path.clone();
        handles.push(thread::spawn(move || {
            let is_mcp = i % 2 == 1;
            b.wait();
            let mut cmd = Command::new(bin);
            cmd.env_clear();
            cmd.env("PATH", path_env);
            cmd.env("HOME", home);
            cmd.env("MOCK_STATE", mock_state);
            cmd.env("PATMAT_TEST_MODE", "1");
            cmd.env("PATMAT_STATE_DIR", state_dir);
            cmd.env("PATMAT_SOCKET", sock);
            cmd.env("HERDR_ENV", "1");
            cmd.env("HERDR_PANE_ID", "w1:p1");
            let out = if is_mcp {
                cmd.args(["mcp"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut child = cmd.spawn().unwrap();
                {
                    let mut stdin = child.stdin.take().unwrap();
                    writeln!(
                        stdin,
                        "{}",
                        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})
                    )
                    .unwrap();
                    writeln!(
                        stdin,
                        "{}",
                        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"who","arguments":{"json":true}}})
                    )
                    .unwrap();
                }
                child.wait_with_output().unwrap()
            } else {
                cmd.args(["who", "--json"]);
                cmd.output().unwrap()
            };
            (is_mcp, out)
        }));
    }

    let mut failed = Vec::new();
    for h in handles {
        let (is_mcp, out) = h.join().unwrap();
        if !out.status.success() {
            failed.push(format!(
                "is_mcp={is_mcp} code={:?} stdout={} stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
            continue;
        }
        if is_mcp {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let frames: Vec<Value> = stdout
                .lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .collect();
            let mcp_ok = frames.len() == 2
                && frames[0]["id"] == 1
                && frames[0]["result"]["serverInfo"]["name"] == "patmat"
                && frames[1]["id"] == 2
                && frames[1]["result"]["isError"] == false
                && frames[1]["result"]["structuredContent"]["ok"] == true
                && frames[1]["result"]["structuredContent"]["data"]["agents"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|a| a["pane_id"] == "w1:p1"));
            if !mcp_ok {
                failed.push(format!("invalid MCP stdio who response: stdout={stdout}"));
            }
        } else {
            let cli_ok = serde_json::from_slice::<Value>(&out.stdout)
                .ok()
                .and_then(|v| v.as_array().cloned())
                .is_some_and(|arr| arr.iter().any(|a| a["pane_id"] == "w1:p1"));
            if !cli_ok {
                failed.push(format!(
                    "invalid CLI who --json output: stdout={}",
                    String::from_utf8_lossy(&out.stdout)
                ));
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} of 32 concurrent clients failed:\n{}",
        failed.len(),
        failed.join("\n")
    );

    // All 32 client processes have exited; daemon must still be alive with one consistent daemon_id.
    let st1 = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
    assert!(st1.status.success());
    let j1: Value = serde_json::from_slice(&st1.stdout).unwrap();
    let id1 = j1["data"]["daemon_id"].as_str().unwrap().to_string();
    let pid1 = j1["data"]["pid"].as_u64().unwrap();

    // Another client connects to the exact same daemon_id & pid.
    let st2 = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
    assert!(st2.status.success());
    let j2: Value = serde_json::from_slice(&st2.stdout).unwrap();
    assert_eq!(j2["data"]["daemon_id"].as_str().unwrap(), id1);
    assert_eq!(j2["data"]["pid"].as_u64().unwrap(), pid1);

    // SQLite database exists in state_dir.
    assert!(sb.state_dir.join("state.sqlite3").exists());
    assert!(sb.state_dir.join("daemon.lock").exists());

    // Graceful stop removes socket and stops daemon; subsequent status fails exit 4 without auto-start.
    let stop = sb.cmd(&["daemon", "stop"]).output().unwrap();
    assert!(stop.status.success());
    assert!(!sb.socket_path.exists());
    let st_after = sb.cmd(&["daemon", "status"]).output().unwrap();
    assert_eq!(st_after.status.code(), Some(4));
}

#[test]
fn multi_session_isolation_scrubs_starter_identity_and_rejects_forged_endpoint() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();

    let sock_a = sb.home_dir.join("herdr-a.sock");
    let sock_b = sb.home_dir.join("herdr-b.sock");
    fs::write(&sock_a, "").unwrap();
    fs::write(&sock_b, "").unwrap();

    let sessions = json!({
        "sessions": [
            {"name": "alpha", "running": true, "socket_path": sock_a.to_string_lossy()},
            {"name": "beta", "running": true, "socket_path": sock_b.to_string_lossy()},
        ]
    });
    fs::write(sb.mock_state.join("sessions.json"), sessions.to_string()).unwrap();

    let session_agents = json!({
        sock_a.to_string_lossy().to_string(): {
            "result": {"agents": [
                {"pane_id": "w1:p1", "name": "alice", "agent": "claude", "agent_status": "working", "cwd": "/tmp/a", "tokens": {"name": "alice"}}
            ]}
        },
        sock_b.to_string_lossy().to_string(): {
            "result": {"agents": [
                {"pane_id": "w2:p1", "name": "bob", "agent": "codex", "agent_status": "idle", "cwd": "/tmp/b", "tokens": {"name": "bob"}}
            ]}
        }
    });
    fs::write(
        sb.mock_state.join("session_agents.json"),
        session_agents.to_string(),
    )
    .unwrap();

    // Terminal A starts the daemon with its own HERDR_PANE_ID & HERDR_SOCKET_PATH.
    let out_a = sb
        .cmd(&["who"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", &sock_a)
        .output()
        .unwrap();
    assert!(
        out_a.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    let txt_a = String::from_utf8_lossy(&out_a.stdout);
    assert!(txt_a.contains("alice (me)"));
    assert!(!txt_a.contains("bob"));

    // Terminal B calls the SAME daemon from session beta — daemon must NOT inherit A's pane or socket!
    let out_b = sb
        .cmd(&["who"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w2:p1")
        .env("HERDR_SOCKET_PATH", &sock_b)
        .output()
        .unwrap();
    assert!(
        out_b.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let txt_b = String::from_utf8_lossy(&out_b.stdout);
    assert!(txt_b.contains("bob (me)"));
    assert!(!txt_b.contains("alice"));

    // Verify mock herdr NEVER saw an inherited HERDR_PANE_ID from the daemon process.
    let log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    for line in log.lines() {
        assert!(
            line.ends_with("pane="),
            "daemon leaked inherited HERDR_PANE_ID into host subprocess: {line}"
        );
    }

    // Forged endpoint not in discovered sessions -> rejected with identity_unverified (exit 9).
    let forged = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", "/tmp/forged-herdr.sock")
        .output()
        .unwrap();
    assert_eq!(forged.status.code(), Some(9));
    let err_doc: Value = serde_json::from_slice(&forged.stdout).unwrap();
    assert_eq!(err_doc["error"]["code"], "identity_unverified");

    // Plain-shell caller (pane exists in session, not running an agent) -> identity_unverified (exit 9).
    fs::write(sb.mock_state.join("pane_exists_w1:p9"), "").unwrap();
    let shell_caller = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p9")
        .env("HERDR_SOCKET_PATH", &sock_a)
        .output()
        .unwrap();
    assert_eq!(shell_caller.status.code(), Some(9));
    let shell_err: Value = serde_json::from_slice(&shell_caller.stdout).unwrap();
    assert_eq!(shell_err["error"]["code"], "identity_unverified");
}

#[test]
fn stale_socket_recovery_and_protocol_mismatch_and_oversized_frame() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp/web","tokens":{}}]}}"#,
    )
    .unwrap();

    // Create a stale socket file (bind and drop listener without unlinking).
    {
        let listener = UnixListener::bind(&sb.socket_path).unwrap();
        drop(listener);
    }
    assert!(sb.socket_path.exists());

    // Auto-start must detect stale socket under daemon.lock, replace it, and serve `who`.
    let out = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Send a wrong protocol version in `hello` -> daemon returns -32001 (PROTOCOL_MISMATCH).
    {
        let stream = UnixStream::connect(&sb.socket_path).unwrap();
        let mut w = BufWriter::new(stream.try_clone().unwrap());
        let mut r = BufReader::new(stream);
        let bad_hello = br#"{"jsonrpc":"2.0","id":1,"method":"hello","params":{"proto":99,"client_version":"9.9.9","client_kind":"cli"}}"#;
        write_frame(&mut w, bad_hello).unwrap();
        let resp_bytes = read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap();
        let resp: Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(resp["error"]["code"], rpc_code::PROTOCOL_MISMATCH);
    }

    // Send an oversized frame (> 1 MiB) -> daemon returns -32004 (FRAME_TOO_LARGE) and closes connection.
    {
        let stream = UnixStream::connect(&sb.socket_path).unwrap();
        let mut w = BufWriter::new(stream.try_clone().unwrap());
        let mut r = BufReader::new(stream);
        let huge = vec![b'a'; MAX_FRAME_BYTES + 128];
        let _ = write_frame(&mut w, &huge);
        let resp_bytes = read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap();
        let resp: Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(resp["error"]["code"], rpc_code::FRAME_TOO_LARGE);
        // Connection closed afterwards.
        assert!(read_frame(&mut r, MAX_FRAME_BYTES).unwrap().is_none());
    }
}

#[test]
fn detached_daemon_closes_inherited_pipe_fds_so_caller_reaches_eof() {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;
    use std::os::unix::process::CommandExt;

    let sb = Sandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp/web","tokens":{}}]}}"#,
    )
    .unwrap();

    // Create a pipe with FD_CLOEXEC set in the parent test process so sibling parallel test
    // threads spawning child processes can NEVER inherit `write_fd` and hold it open. Then clear
    // FD_CLOEXEC on `write_fd` strictly inside our child's `pre_exec` right before `exec`,
    // simulating a caller leaking an extra FD >= 3 into `patmat-rs who`, which then auto-starts
    // the detached `patmat-rs daemon run` process.
    let mut fds = [0 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let read_fd = fds[0];
    let write_fd = fds[1];
    unsafe {
        for fd in [read_fd, write_fd] {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            assert!(flags >= 0);
            assert_eq!(libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC), 0);
        }
    }

    let mut cmd = sb.cmd(&["who", "--json"]);
    cmd.env("HERDR_ENV", "1").env("HERDR_PANE_ID", "w1:p1");
    unsafe {
        cmd.pre_exec(move || {
            // Child closes only the read end and clears FD_CLOEXEC on write_fd strictly inside
            // this forked child so ONLY `patmat-rs who` inherits write_fd (>= 3) across exec and
            // passes it through to `spawn_detached_daemon`.
            libc::close(read_fd);
            let flags = libc::fcntl(write_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(write_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().unwrap();
    // Parent closes its copy of write_fd immediately after the client exits.
    unsafe {
        libc::close(write_fd);
    }
    assert!(
        out.status.success(),
        "who failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Daemon MUST still be alive AND must have closed the inherited write_fd so reading from
    // read_fd hits immediate EOF instead of blocking forever.
    let mut reader = unsafe { fs::File::from_raw_fd(read_fd) };
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let res = reader.read_to_end(&mut buf);
        let _ = tx.send(res.map(|_| buf));
    });
    let eof = rx
        .recv_timeout(std::time::Duration::from_secs(3))
        .expect("timed out waiting for EOF: detached daemon leaked inherited pipe FD >= 3!")
        .unwrap();
    assert!(eof.is_empty());

    // Confirm the resident daemon is still alive after EOF.
    let st = sb.cmd(&["daemon", "status"]).output().unwrap();
    assert!(
        st.status.success(),
        "daemon should remain alive after client EOF"
    );
}

#[test]
fn passive_daemon_status_and_stop_create_zero_dirs_and_reject_unsafe_runtime_paths() {
    use std::os::unix::fs::symlink;

    let root = tempfile::Builder::new()
        .prefix("patmat-t4-")
        .tempdir_in(if cfg!(target_os = "macos") {
            std::path::PathBuf::from("/private/tmp")
        } else if cfg!(unix) {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        })
        .unwrap();
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"));
    let home = root.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Neither `absent_state` nor `absent_rt` (nor `absent_rt`'s parent) exists yet.
    let absent_state = root.path().join("absent-state");
    let absent_rt_parent = root.path().join("absent-parent");
    let absent_rt = absent_rt_parent.join("rt");
    let absent_sock = absent_rt.join("d.sock");

    let run_cmd = |args: &[&str], state: &Path, sock: &Path| {
        let mut c = Command::new(&bin);
        c.args(args);
        c.env_clear();
        c.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
        c.env("HOME", &home);
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", state);
        c.env("PATMAT_SOCKET", sock);
        c.output().unwrap()
    };

    // 1. `daemon status`, `daemon status --json`, `daemon stop`, and `doctor --no-start` must
    //    create ZERO directories or lock files when runtime_dir and state_dir are absent.
    let st_plain = run_cmd(&["daemon", "status"], &absent_state, &absent_sock);
    assert_eq!(st_plain.status.code(), Some(4));
    assert!(!absent_rt_parent.exists());
    assert!(!absent_rt.exists());
    assert!(!absent_state.exists());

    let st_json = run_cmd(&["daemon", "status", "--json"], &absent_state, &absent_sock);
    assert_eq!(st_json.status.code(), Some(4));
    let st_doc: Value = serde_json::from_slice(&st_json.stdout).unwrap();
    assert_eq!(st_doc["ok"], false);
    assert_eq!(st_doc["error"]["code"], "daemon_unavailable");
    assert!(!absent_rt_parent.exists());
    assert!(!absent_rt.exists());
    assert!(!absent_state.exists());

    let stop_out = run_cmd(&["daemon", "stop"], &absent_state, &absent_sock);
    assert_eq!(stop_out.status.code(), Some(4));
    assert!(!absent_rt_parent.exists());
    assert!(!absent_rt.exists());
    assert!(!absent_state.exists());
    assert!(!absent_state.join("daemon.lock").exists());
    assert!(!absent_state.join("spawn.lock").exists());

    let doc_out = run_cmd(
        &["doctor", "--no-start", "--json"],
        &absent_state,
        &absent_sock,
    );
    assert!(
        !doc_out.stdout.is_empty(),
        "doctor --no-start --json should emit a JSON report"
    );
    assert!(!absent_rt_parent.exists());
    assert!(!absent_rt.exists());
    assert!(!absent_state.exists());

    // 2. Bad permissions on existing runtime_dir -> rejected with auth_denied (exit 9), no chmod.
    let bad_perms_rt = root.path().join("bad-perms-rt");
    fs::create_dir(&bad_perms_rt).unwrap();
    fs::set_permissions(&bad_perms_rt, fs::Permissions::from_mode(0o755)).unwrap();
    let bad_perms_sock = bad_perms_rt.join("d.sock");

    let st_bad_perms = run_cmd(
        &["daemon", "status", "--json"],
        &absent_state,
        &bad_perms_sock,
    );
    assert_eq!(st_bad_perms.status.code(), Some(9));
    let bp_doc: Value = serde_json::from_slice(&st_bad_perms.stdout).unwrap();
    assert_eq!(bp_doc["error"]["code"], "auth_denied");
    assert_eq!(
        fs::symlink_metadata(&bad_perms_rt)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "passive daemon status must never chmod runtime_dir"
    );
    let stop_bad_perms = run_cmd(&["daemon", "stop"], &absent_state, &bad_perms_sock);
    assert_eq!(stop_bad_perms.status.code(), Some(9));

    // 3. Symlinked runtime_dir -> rejected with daemon_unavailable (exit 4) mentioning symlink.
    let real_rt = root.path().join("real-rt");
    fs::create_dir(&real_rt).unwrap();
    fs::set_permissions(&real_rt, fs::Permissions::from_mode(0o700)).unwrap();
    let link_rt = root.path().join("link-rt");
    symlink(&real_rt, &link_rt).unwrap();
    let link_rt_sock = link_rt.join("d.sock");

    let st_link = run_cmd(
        &["daemon", "status", "--json"],
        &absent_state,
        &link_rt_sock,
    );
    assert_eq!(st_link.status.code(), Some(4));
    let link_doc: Value = serde_json::from_slice(&st_link.stdout).unwrap();
    assert_eq!(link_doc["error"]["code"], "daemon_unavailable");
    assert!(
        link_doc["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("symlink"),
        "expected symlink rejection message, got {link_doc}"
    );
    let stop_link = run_cmd(&["daemon", "stop"], &absent_state, &link_rt_sock);
    assert_eq!(stop_link.status.code(), Some(4));

    // 4. Non-directory runtime_dir (regular file) -> rejected with daemon_unavailable (exit 4).
    let file_rt = root.path().join("file-rt");
    fs::write(&file_rt, "not-a-dir").unwrap();
    let file_rt_sock = file_rt.join("d.sock");

    let st_file = run_cmd(
        &["daemon", "status", "--json"],
        &absent_state,
        &file_rt_sock,
    );
    assert_eq!(st_file.status.code(), Some(4));
    let file_doc: Value = serde_json::from_slice(&st_file.stdout).unwrap();
    assert_eq!(file_doc["error"]["code"], "daemon_unavailable");
    assert!(
        file_doc["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("not a directory"),
        "expected non-directory rejection message, got {file_doc}"
    );
    let stop_file = run_cmd(&["daemon", "stop"], &absent_state, &file_rt_sock);
    assert_eq!(stop_file.status.code(), Some(4));

    // 5. Symlinked socket inside valid 0700 runtime_dir -> rejected mentioning symlink.
    let sym_sock_path = real_rt.join("d.sock");
    symlink(root.path().join("target.sock"), &sym_sock_path).unwrap();
    let st_sym_sock = run_cmd(
        &["daemon", "status", "--json"],
        &absent_state,
        &sym_sock_path,
    );
    assert_eq!(st_sym_sock.status.code(), Some(4));
    let sym_doc: Value = serde_json::from_slice(&st_sym_sock.stdout).unwrap();
    assert_eq!(sym_doc["error"]["code"], "daemon_unavailable");
    assert!(
        sym_doc["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("symlink"),
        "expected symlinked socket rejection message, got {sym_doc}"
    );
    let stop_sym_sock = run_cmd(&["daemon", "stop"], &absent_state, &sym_sock_path);
    assert_eq!(stop_sym_sock.status.code(), Some(4));

    // 6. Active `daemon restart` still creates private 0700 dirs and starts cleanly; then stop.
    let restart_out = run_cmd(&["daemon", "restart"], &absent_state, &absent_sock);
    assert!(
        restart_out.status.success(),
        "daemon restart should still start from missing dirs: stderr={}",
        String::from_utf8_lossy(&restart_out.stderr)
    );
    assert!(absent_rt.is_dir());
    assert!(absent_state.is_dir());
    assert_eq!(
        fs::symlink_metadata(&absent_rt)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let st_live = run_cmd(&["daemon", "status"], &absent_state, &absent_sock);
    assert!(st_live.status.success());
    let stop_live = run_cmd(&["daemon", "stop"], &absent_state, &absent_sock);
    assert!(stop_live.status.success());
}

struct ChildKillGuard(std::process::Child);
impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn issue47_service_lifecycle_manual_stop_relogin_and_zero_wake_status() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"s1"},"tokens":{"name":"web"}}]}}"#,
    )
    .unwrap();
    let service_dir = sb.state_dir.join("service-isolated");
    fs::create_dir_all(&service_dir).unwrap();

    // 1. Cold-start via explicit `patmat daemon start --json` -> generation 1, explicit_start.
    let start1 = sb
        .cmd(&["daemon", "start", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .env("PATMAT_LOGIN_SESSION_ID", "login-sess-1")
        .output()
        .unwrap();
    assert!(
        start1.status.success(),
        "daemon start failed: stderr={}",
        String::from_utf8_lossy(&start1.stderr)
    );
    let d1: Value = serde_json::from_slice(&start1.stdout).unwrap();
    assert_eq!(d1["ok"], true);
    assert_eq!(d1["data"]["started"], true);
    assert_eq!(d1["data"]["already_running"], false);
    assert_eq!(d1["data"]["generation"], 1);
    assert_eq!(d1["data"]["start_mode"], "explicit_start");
    let pid1 = d1["data"]["pid"].as_u64().unwrap();
    let id1 = d1["data"]["daemon_id"].as_str().unwrap().to_string();

    // 2. Idempotent second `daemon start` returns the EXACT same single dispatcher.
    let start2 = sb
        .cmd(&["daemon", "start", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .env("PATMAT_LOGIN_SESSION_ID", "login-sess-1")
        .output()
        .unwrap();
    assert!(start2.status.success());
    let d2: Value = serde_json::from_slice(&start2.stdout).unwrap();
    assert_eq!(d2["data"]["started"], false);
    assert_eq!(d2["data"]["already_running"], true);
    assert_eq!(d2["data"]["pid"], pid1);
    assert_eq!(d2["data"]["daemon_id"], id1);

    // 3. Register an independent Main Agent execution handle backed by a real live child process.
    let exec_child = ChildKillGuard(
        Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let exec_pid = exec_child.0.id();
    let (exec_start_us, _) = patmat_host::process::process_start_time_and_ppid(exec_pid as i32)
        .expect("start time for independent child");
    let handles_dir = sb.state_dir.join("exec-handles");
    fs::create_dir_all(&handles_dir).unwrap();
    fs::set_permissions(&handles_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let handle_path = handles_dir.join("exec_main_1.json");
    let desc = patmat_core::reattach::ExecutionReattachDescriptor {
        schema_version: patmat_core::reattach::REATTACH_DESCRIPTOR_SCHEMA_VERSION,
        handle_id: "exec_main_1".into(),
        instance_id: "i_main_1".into(),
        owner_kind: patmat_core::reattach::ExecutionOwnerKind::IndependentMainAgent,
        transport: patmat_core::reattach::ExecutionTransportKind::HostTerminal,
        host: patmat_core::identity::HostKind::Herdr,
        session_name: "dev".into(),
        endpoint: "/tmp/herdr.sock".into(),
        host_generation: "g1".into(),
        pane_id: "w1:p1".into(),
        agent_kind: "codex".into(),
        wrapper_pid: None,
        wrapper_start_time_us: None,
        exec_pid,
        exec_start_time_us: i64::try_from(exec_start_us).unwrap(),
        acp_session_id: None,
        active_turn: Some(1),
        active_request_id: Some("req-exec-1".into()),
        reattach_socket: None,
        last_event_seq: 5,
        last_daemon_generation: 1,
        detached_at_ms: None,
        updated_at_ms: 1_700_000_000_000,
        invariants: patmat_core::reattach::ExecutionSideInvariants::REQUIRED,
    };
    fs::write(&handle_path, serde_json::to_vec_pretty(&desc).unwrap()).unwrap();
    fs::set_permissions(&handle_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 4. Zero-wake `daemon status --json` while running reports process, login item, version,
    //    uptime, available hosts, preserved handles, and wake operations.
    let st_run = sb
        .cmd(&["daemon", "status", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    assert!(st_run.status.success());
    let st_doc: Value = serde_json::from_slice(&st_run.stdout).unwrap();
    assert_eq!(st_doc["ok"], true);
    assert_eq!(st_doc["data"]["state"], "running");
    assert_eq!(st_doc["data"]["generation"], 1);
    assert!(st_doc["data"]["uptime_ms"].as_i64().is_some());
    assert!(st_doc["data"]["login_item"].is_object());
    assert!(
        st_doc["data"]["available_hosts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["host"] == "herdr" && h["installed"] == true)
    );
    assert_eq!(st_doc["data"]["preserved_exec_handles"], 1);
    assert!(
        !st_doc["data"]["wake_operations"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 5. Manual `daemon stop --json` pauses scheduling AND preserves the independent child process!
    let stop = sb
        .cmd(&["daemon", "stop", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .env("PATMAT_LOGIN_SESSION_ID", "login-sess-1")
        .output()
        .unwrap();
    assert!(stop.status.success());
    let stop_doc: Value = serde_json::from_slice(&stop.stdout).unwrap();
    assert_eq!(stop_doc["data"]["paused_by_manual_stop"], true);
    assert_eq!(stop_doc["data"]["preserved_exec_handles"], 1);
    assert_eq!(
        unsafe { libc::kill(exec_pid as libc::pid_t, 0) },
        0,
        "manual daemon stop must preserve independent execution child process alive"
    );

    // 6. Simulated service-manager restart (`--service-restart`) AND same-session `--login-autostart`
    //    MUST exit 0 immediately WITHOUT relaunching the daemon!
    for flag in ["--service-restart", "--login-autostart"] {
        let sup = sb
            .cmd(&["daemon", "run", flag])
            .env("PATMAT_SERVICE_DIR", &service_dir)
            .env("PATMAT_LOGIN_SESSION_ID", "login-sess-1")
            .output()
            .unwrap();
        assert_eq!(
            sup.status.code(),
            Some(0),
            "manual stop suppression for {flag} must exit 0 cleanly: stderr={}",
            String::from_utf8_lossy(&sup.stderr)
        );
        assert!(
            !sb.socket_path.exists(),
            "{flag} must NOT relaunch daemon within same login session after manual stop"
        );
    }

    // 7. Zero-wake `daemon status --json` while manually stopped reports full passive diagnostics
    //    (exits 4, does NOT wake daemon).
    let st_paused = sb
        .cmd(&["daemon", "status", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    assert_eq!(st_paused.status.code(), Some(4));
    assert!(
        !sb.socket_path.exists(),
        "daemon status must never wake daemon"
    );
    let sp_doc: Value = serde_json::from_slice(&st_paused.stdout).unwrap();
    assert_eq!(sp_doc["ok"], false);
    assert_eq!(sp_doc["error"]["code"], "daemon_unavailable");
    assert_eq!(sp_doc["data"]["state"], "paused_by_manual_stop");
    assert_eq!(sp_doc["data"]["paused_by_manual_stop"], true);
    assert_eq!(sp_doc["data"]["preserved_exec_handles"], 1);
    assert!(
        !sp_doc["data"]["repair_guidance"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 8. Next active call (`who --json`) wakes the daemon on demand -> generation 2, and
    //    reattaches the surviving independent execution handle cleanly!
    let who = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .env("PATMAT_LOGIN_SESSION_ID", "login-sess-1")
        .output()
        .unwrap();
    assert!(
        who.status.success(),
        "active who must wake daemon after manual stop: stderr={}",
        String::from_utf8_lossy(&who.stderr)
    );
    let st_woken = sb
        .cmd(&["daemon", "status", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    let sw_doc: Value = serde_json::from_slice(&st_woken.stdout).unwrap();
    assert_eq!(sw_doc["data"]["generation"], 2);
    assert_eq!(sw_doc["data"]["start_mode"], "on_demand");
    let updated_handle: patmat_core::reattach::ExecutionReattachDescriptor =
        serde_json::from_str(&fs::read_to_string(&handle_path).unwrap()).unwrap();
    assert_eq!(updated_handle.last_daemon_generation, 2);
    assert_eq!(updated_handle.detached_at_ms, None);

    // 9. Manual stop again, then re-login (`PATMAT_LOGIN_SESSION_ID=login-sess-2`) -> login
    //    auto-start IS allowed and starts generation 3!
    let stop2 = sb
        .cmd(&["daemon", "stop"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .env("PATMAT_LOGIN_SESSION_ID", "login-sess-1")
        .output()
        .unwrap();
    assert!(stop2.status.success());

    let _relogin_fg = ChildKillGuard(
        sb.cmd(&["daemon", "run", "--login-autostart"])
            .env("PATMAT_SERVICE_DIR", &service_dir)
            .env("PATMAT_LOGIN_SESSION_ID", "login-sess-2")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut started_gen3 = false;
    for _ in 0..40 {
        let out = sb
            .cmd(&["daemon", "status", "--json"])
            .env("PATMAT_SERVICE_DIR", &service_dir)
            .output()
            .unwrap();
        if out.status.success() {
            let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(doc["data"]["generation"], 3);
            assert_eq!(doc["data"]["start_mode"], "login_autostart");
            started_gen3 = true;
            break;
        }
        thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        started_gen3,
        "re-login with new PATMAT_LOGIN_SESSION_ID must allow --login-autostart"
    );
    let stop3 = sb.cmd(&["daemon", "stop"]).output().unwrap();
    assert!(stop3.status.success());
}

#[test]
fn issue47_upgrade_restart_handoff_crash_recovery_and_foreground_isolation() {
    let sb = Sandbox::new();
    sb.install_mock_herdr();
    let sock_b = sb.mock_state.join("herdr-b.sock");
    fs::write(&sock_b, "mock-b").unwrap();
    fs::write(
        sb.mock_state.join("session_agents.json"),
        serde_json::to_string(&json!({
            sock_b.to_string_lossy().as_ref(): {
                "result": { "agents": [{
                    "pane_id": "w2:p1", "name": "api", "agent": "codex",
                    "agent_status": "idle", "cwd": "/tmp/api",
                    "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "sb-1"},
                    "tokens": {"name": "api"}
                }]}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[{"pane_id":"w2:p1","name":"api","agent":"codex","agent_status":"idle","cwd":"/tmp/api","agent_session":{"agent":"codex","source":"herdr:codex","kind":"id","value":"sb-1"},"tokens":{"name":"api"}}]}}"#,
    )
    .unwrap();

    // 1. Foreground `daemon run` started with dirty starter terminal identity MUST scrub it
    //    before handling any requests!
    let mut fg_guard = ChildKillGuard(
        sb.cmd(&["daemon", "run"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w9:p9")
            .env("HERDR_SOCKET_PATH", "/tmp/dirty-starter.sock")
            .env("CODEX_THREAD_ID", "dirty-starter-thread")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut ready_id = String::new();
    for _ in 0..40 {
        let out = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
        if out.status.success() {
            let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(doc["data"]["start_mode"], "foreground_debug");
            assert_eq!(doc["data"]["generation"], 1);
            ready_id = doc["data"]["daemon_id"].as_str().unwrap().to_string();
            break;
        }
        thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        !ready_id.is_empty(),
        "foreground daemon run did not become ready"
    );

    // Request from session B resolves strictly per-request and never sees starter w9:p9.
    let who_b = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w2:p1")
        .env("HERDR_SOCKET_PATH", &sock_b)
        .output()
        .unwrap();
    assert!(who_b.status.success());
    let herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(
        !herdr_log.contains("w9:p9") && !herdr_log.contains("dirty-starter.sock"),
        "foreground daemon leaked starter identity into host subprocess env: {herdr_log}"
    );

    // 2. Concurrent restart/upgrade handoff racing with parallel callers -> single dispatcher,
    //    monotonic generation bump, zero overlapping daemons.
    let barrier = Arc::new(Barrier::new(9));
    let bin = sb.patmat_bin();
    let path_env = sb.path_env();
    let home = sb.home_dir.clone();
    let mock = sb.mock_state.clone();
    let state_dir = sb.state_dir.clone();
    let sock = sb.socket_path.clone();

    let b_restart = Arc::clone(&barrier);
    let (r_bin, r_path, r_home, r_mock, r_state, r_sock) = (
        bin.clone(),
        path_env.clone(),
        home.clone(),
        mock.clone(),
        state_dir.clone(),
        sock.clone(),
    );
    let restart_handle = thread::spawn(move || {
        b_restart.wait();
        let mut c = Command::new(&r_bin);
        c.args(["daemon", "restart", "--json"]);
        c.env_clear();
        c.env("PATH", &r_path);
        c.env("HOME", &r_home);
        c.env("MOCK_STATE", &r_mock);
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", &r_state);
        c.env("PATMAT_SOCKET", &r_sock);
        c.output().unwrap()
    });

    let mut caller_handles = Vec::new();
    for _ in 0..8 {
        let b_c = Arc::clone(&barrier);
        let (c_bin, c_path, c_home, c_mock, c_state, c_sock) = (
            bin.clone(),
            path_env.clone(),
            home.clone(),
            mock.clone(),
            state_dir.clone(),
            sock.clone(),
        );
        caller_handles.push(thread::spawn(move || {
            b_c.wait();
            let mut c = Command::new(&c_bin);
            c.args(["who", "--json"]);
            c.env_clear();
            c.env("PATH", &c_path);
            c.env("HOME", &c_home);
            c.env("MOCK_STATE", &c_mock);
            c.env("PATMAT_TEST_MODE", "1");
            c.env("PATMAT_STATE_DIR", &c_state);
            c.env("PATMAT_SOCKET", &c_sock);
            c.env("HERDR_ENV", "1");
            c.env("HERDR_PANE_ID", "w2:p1");
            c.output().unwrap()
        }));
    }

    let restart_out = restart_handle.join().unwrap();
    for h in caller_handles {
        let _ = h.join().unwrap();
    }
    let _ = fg_guard.0.wait();
    assert!(
        restart_out.status.success(),
        "daemon restart failed: stderr={}",
        String::from_utf8_lossy(&restart_out.stderr)
    );
    let rdoc: Value = serde_json::from_slice(&restart_out.stdout).unwrap();
    assert_eq!(rdoc["data"]["restarted"], true);
    assert_eq!(rdoc["data"]["previous_daemon_id"], ready_id);
    assert_eq!(rdoc["data"]["generation"], 2);
    assert_eq!(rdoc["data"]["start_mode"], "restart");
    let pid_gen2 = rdoc["data"]["pid"].as_u64().unwrap() as i32;

    // 3. Crash recovery (SIGKILL leaves stale socket + service-state.json in Running state):
    //    passive status detects crash without waking; daemon start recovers & logs redacted error.
    unsafe {
        libc::kill(pid_gen2, libc::SIGKILL);
    }
    for _ in 0..40 {
        if unsafe { libc::kill(pid_gen2, 0) } != 0 {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(25));
    }
    let st_crashed = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
    assert_eq!(st_crashed.status.code(), Some(4));
    let sc_doc: Value = serde_json::from_slice(&st_crashed.stdout).unwrap();
    assert_eq!(sc_doc["data"]["state"], "crashed");

    let recovered = sb.cmd(&["daemon", "start", "--json"]).output().unwrap();
    assert!(recovered.status.success());
    let rec_doc: Value = serde_json::from_slice(&recovered.stdout).unwrap();
    assert_eq!(rec_doc["data"]["generation"], 3);
    let st_rec = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
    let sr_doc: Value = serde_json::from_slice(&st_rec.stdout).unwrap();
    assert_eq!(
        sr_doc["data"]["last_error"]["code"],
        "daemon_crash_recovered"
    );
}

#[test]
fn issue47_wait_timeout_and_disconnect_release_waiters() {
    let sb = Sandbox::new();
    let herdr_script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
case "${1:-}" in
  agent)
    case "${2:-}" in
      list) cat "$state/agents.json" ;;
      get)
        case "${3:-}" in
          w1:p1 | web) printf '{"result":{"agent":{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"s-web"},"tokens":{"name":"web"}}}}\n' ;;
          w1:p2 | db) printf '{"result":{"agent":{"pane_id":"w1:p2","name":"db","agent":"claude","agent_status":"idle","cwd":"/tmp/db","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"s-db"},"tokens":{"name":"db"}}}}\n' ;;
          *) printf '{"error":{"code":"not_found","message":"no agent"}}\n' >&2; exit 1 ;;
        esac
        ;;
      prompt) printf '{"result":{"delivered":true}}\n' ;;
    esac
    ;;
  pane)
    if [ "${2:-}" = get ]; then
      printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"w1"}}}\n' "$3"
    fi
    ;;
esac
"#;
    write_exec(&sb.bin_dir.join("herdr"), herdr_script);
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
          {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"s-web"},"tokens":{"name":"web"}},
          {"pane_id":"w1:p2","name":"db","agent":"claude","agent_status":"idle","cwd":"/tmp/db","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"s-db"},"tokens":{"name":"db"}}
        ]}}"#,
    )
    .unwrap();

    // Admit an unanswered ask so `result --wait` blocks waiting for a reply.
    let mut ask_child = sb
        .cmd(&["ask", "db", "-s", "wait-cleanup-test", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    ask_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"please wait test")
        .unwrap();
    drop(ask_child.stdin.take());
    let ask_out = ask_child.wait_with_output().unwrap();
    assert!(
        ask_out.status.success(),
        "ask failed: stderr={}",
        String::from_utf8_lossy(&ask_out.stderr)
    );
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let ask_id = ask_doc["data"]["id"].as_str().unwrap().to_string();

    // 1. Timeout releases wait slot (`active_waiters == 0`).
    let wait_timeout = sb
        .cmd(&["result", &ask_id, "--wait", "1", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(wait_timeout.status.code(), Some(8));
    let st1: Value = serde_json::from_slice(
        &sb.cmd(&["daemon", "status", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(
        st1["data"]["active_waiters"], 0,
        "wait timeout must release active_waiters immediately: {st1}"
    );

    // 2. Abrupt client disconnect (`SIGKILL`) releases wait slot (`active_waiters == 0`).
    let mut waiter = ChildKillGuard(
        sb.cmd(&["result", &ask_id, "--wait", "30", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut saw_waiter = false;
    for _ in 0..40 {
        let st: Value = serde_json::from_slice(
            &sb.cmd(&["daemon", "status", "--json"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        if st["data"]["active_waiters"] == 1 {
            saw_waiter = true;
            break;
        }
        thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        saw_waiter,
        "daemon should report active_waiters == 1 while waiting"
    );

    let _ = waiter.0.kill();
    let _ = waiter.0.wait();

    let mut released = false;
    for _ in 0..60 {
        let st: Value = serde_json::from_slice(
            &sb.cmd(&["daemon", "status", "--json"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        if st["data"]["active_waiters"] == 0 {
            released = true;
            break;
        }
        thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        released,
        "abrupt waiter disconnect must release daemon active_waiters promptly"
    );
}

fn install_issue48_rich_mock_herdr(sb: &Sandbox) {
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"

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
      prompt)
        target=$1 text=$2
        pane=$(jq -r --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0].pane_id // $t' "$state/agents.json")
        jq -cn --arg pane "$pane" --arg text "$text" '{pane: $pane, text: $text}' >>"$state/deliveries"
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(if .pane_id == $p then .state_change_seq = ((.state_change_seq // 0) + 1) | .agent_status = "working" else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        ;;
      read)
        target=$1; shift
        read_lines=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --lines) read_lines=$2; shift 2 ;;
            *) shift ;;
          esac
        done
        if [ -f "$state/screen_${target}" ]; then
          if [ -n "$read_lines" ]; then
            tail -n "$read_lines" "$state/screen_${target}"
          else
            cat "$state/screen_${target}"
          fi
        else
          printf '› \n'
        fi
        ;;
      send-keys)
        target=$1; shift
        printf '%s %s\n' "$target" "$*" >>"$state/herdr_send_keys.log"
        if [ -f "$state/screen_after_keys_${target}" ]; then
          cp "$state/screen_after_keys_${target}" "$state/screen_${target}"
          rm -f "$state/screen_after_keys_${target}"
        fi
        if [ -f "$state/status_after_keys_${target}" ]; then
          st=$(cat "$state/status_after_keys_${target}")
          rm -f "$state/status_after_keys_${target}"
        else
          st="idle"
        fi
        tmp=$(mktemp)
        jq --arg p "$target" --arg st "$st" \
          '.result.agents |= map(if .pane_id == $p then .agent_status = $st | .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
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
        seq=$(cat "$state/spawn_seq" 2>/dev/null || echo 0)
        seq=$((seq + 1))
        printf '%s\n' "$seq" >"$state/spawn_seq"
        tab_id=$(cat "$state/tab_for_${pane}" 2>/dev/null || echo "tab-${seq}")
        sess_val="sess-${pane}-${name}-${seq}"
        tmp=$(mktemp)
        jq --arg n "$name" --arg k "$kind" --arg p "$pane" --arg tab "$tab_id" --arg sv "$sess_val" \
          '.result.agents += [{pane_id:$p, name:$n, agent:$k, agent_status:"idle", cwd:"/tmp", tab_id:$tab, terminal_id:("term_" + $p + "_" + $sv), state_change_seq:1, agent_session:{agent:$k, source:("herdr:" + $k), kind:"id", value:$sv}, tokens:{}}]' \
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
              kv=$2
              k=${kv%%=*}
              v=${kv#*=}
              tmp2=$(mktemp)
              jq --arg p "$pane" --arg k "$k" --arg v "$v" \
                '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) + {($k): $v}) else . end)' "$tmp" >"$tmp2"
              mv "$tmp2" "$tmp"
              shift 2
              ;;
            --clear-token)
              k=$2
              tmp2=$(mktemp)
              jq --arg p "$pane" --arg k "$k" \
                '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) | del(.[$k])) else . end)' "$tmp" >"$tmp2"
              mv "$tmp2" "$tmp"
              shift 2
              ;;
            --source) shift 2 ;;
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
        tab_id="tab-new-${seq}"
        pane_id="w1:p$((90 + seq))"
        printf '%s\n' "$tab_id" >"$state/tab_for_${pane_id}"
        printf '{"result":{"tab":{"tab_id":"%s"},"root_pane":{"pane_id":"%s"}}}\n' "$tab_id" "$pane_id"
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
      rename)
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
esac
"#;
    write_exec(&sb.bin_dir.join("herdr"), script);
}

fn seed_issue48_herdr_roster(sb: &Sandbox) {
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
          {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","tab_id":"t1","terminal_id":"term_p1","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-web"},"tokens":{"name":"web","short":"前端"}},
          {"pane_id":"w1:p2","name":"db","agent":"claude","agent_status":"idle","cwd":"/tmp/db","tab_id":"t2","terminal_id":"term_p2","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-db"},"tokens":{"name":"db","short":"数据库"}},
          {"pane_id":"w1:p3","name":"ops","agent":"claude","agent_status":"idle","cwd":"/tmp/ops","tab_id":"t3","terminal_id":"term_p3","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-ops"},"tokens":{"name":"ops","short":"运维"}}
        ]}}"#,
    )
    .unwrap();
}

fn run_with_optional_stdin(
    sb: &Sandbox,
    args: &[&str],
    envs: &[(&str, &str)],
    stdin_body: Option<&str>,
) -> std::process::Output {
    let mut cmd = sb.cmd(args);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    if let Some(body) = stdin_body {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    } else {
        cmd.output().unwrap()
    }
}

fn count_deliveries(sb: &Sandbox) -> usize {
    fs::read_to_string(sb.mock_state.join("deliveries"))
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

#[test]
fn issue48_ordinary_collab_and_parent_child_parity_direct_vs_private_relay_cli_and_mcp() {
    let sb = Sandbox::new();
    install_issue48_rich_mock_herdr(&sb);
    seed_issue48_herdr_roster(&sb);
    relay_http::write_config_toml(
        &sb.state_dir,
        "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\n",
    );

    let start_out = sb.cmd(&["daemon", "start", "--json"]).output().unwrap();
    assert!(
        start_out.status.success(),
        "daemon start failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );
    let st: Value = serde_json::from_slice(
        &sb.cmd(&["daemon", "status", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(st["data"]["relay_enabled"], true);
    assert_eq!(st["data"]["relay_allowed_hosts"], json!(["herdr"]));

    // Verify private directory & descriptor permissions (0700 / 0600).
    let relay_dir = sb.state_dir.join("relay");
    let desc_path = relay_dir.join("relay.json");
    assert_eq!(
        fs::symlink_metadata(&relay_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&desc_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let p1_direct = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let p1_relay = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
    ];
    let p2_relay = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p2"),
        ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
    ];

    // 1. Direct IPC vs host-permitted Private File-Relay parity (`me`, `who`, `card`, `ask`, `reply`, `result`, `tell`).
    let me_direct: Value = serde_json::from_slice(
        &run_with_optional_stdin(&sb, &["me", "--json"], &p1_direct, None).stdout,
    )
    .unwrap();
    let me_relay: Value = serde_json::from_slice(
        &run_with_optional_stdin(&sb, &["me", "--json"], &p1_relay, None).stdout,
    )
    .unwrap();
    assert_eq!(me_direct["ok"], true);
    assert_eq!(me_relay["ok"], true);
    assert_eq!(me_direct["data"]["pane_id"], "w1:p1");
    assert_eq!(me_relay["data"]["pane_id"], me_direct["data"]["pane_id"]);
    assert_eq!(me_relay["data"]["agent"], me_direct["data"]["agent"]);

    let who_direct: Value = serde_json::from_slice(
        &run_with_optional_stdin(&sb, &["who", "--json"], &p1_direct, None).stdout,
    )
    .unwrap();
    let who_relay: Value = serde_json::from_slice(
        &run_with_optional_stdin(&sb, &["who", "--json"], &p1_relay, None).stdout,
    )
    .unwrap();
    assert_eq!(who_direct.as_array().unwrap().len(), 3);
    assert_eq!(
        who_relay.as_array().unwrap().len(),
        who_direct.as_array().unwrap().len()
    );
    assert_eq!(who_relay, who_direct);

    // Real OS-level `EACCES` (`chmod 0000` on d.sock) without PATMAT_TEST_RESTRICT_DIRECT_IPC
    // also transparently uses host-permitted private file-relay!
    fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(0o000)).unwrap();
    let who_os_eacces = run_with_optional_stdin(&sb, &["who", "--json"], &p1_direct, None);
    fs::set_permissions(&sb.socket_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        who_os_eacces.status.success(),
        "real OS EACCES on socket should use host-permitted relay: stderr={}",
        String::from_utf8_lossy(&who_os_eacces.stderr)
    );
    let who_os_json: Value = serde_json::from_slice(&who_os_eacces.stdout).unwrap();
    assert_eq!(who_os_json.as_array().unwrap().len(), 3);

    // `card`, `tell`, `ask`, `reply`, `result` over Private File-Relay preserve sender, target, IDs, reply path.
    let card_out = run_with_optional_stdin(
        &sb,
        &["card", "--name", "web", "--doing", "relay-work", "--json"],
        &p1_relay,
        None,
    );
    assert!(card_out.status.success());

    let tell_out = run_with_optional_stdin(
        &sb,
        &["tell", "db", "--json"],
        &p1_relay,
        Some("relay-tell-note"),
    );
    assert!(
        tell_out.status.success(),
        "relay tell failed: {}",
        String::from_utf8_lossy(&tell_out.stderr)
    );
    // Mock `herdr agent prompt` flips `db` to `working`; return `db` to `idle` so subsequent
    // `ask` calls deliver directly instead of queueing behind a simulated active turn.
    seed_issue48_herdr_roster(&sb);

    let ask_relay_out = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "RelayParity", "--json"],
        &p1_relay,
        Some("Check schema via relay"),
    );
    assert!(
        ask_relay_out.status.success(),
        "relay ask failed: {}",
        String::from_utf8_lossy(&ask_relay_out.stderr)
    );
    let ask_relay_json: Value = serde_json::from_slice(&ask_relay_out.stdout).unwrap();
    let ask_id = ask_relay_json["data"]["id"].as_str().unwrap().to_string();
    assert!(ask_id.starts_with("web-"), "unexpected ask_id: {ask_id}");
    assert_eq!(ask_relay_json["data"]["from"]["pane_id"], "w1:p1");
    assert_eq!(ask_relay_json["data"]["to"]["pane_id"], "w1:p2");
    assert!(
        ask_relay_json["data"]["operation_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("op_"))
    );

    // Reply via relay from `w1:p2` and query via BOTH direct IPC and relay!
    let rep_relay_out = run_with_optional_stdin(
        &sb,
        &["reply", &ask_id, "--json"],
        &p2_relay,
        Some("Schema verified over relay"),
    );
    assert!(
        rep_relay_out.status.success(),
        "relay reply failed: {}",
        String::from_utf8_lossy(&rep_relay_out.stderr)
    );
    seed_issue48_herdr_roster(&sb);
    let res_direct: Value = serde_json::from_slice(
        &run_with_optional_stdin(&sb, &["result", &ask_id, "--json"], &p1_direct, None).stdout,
    )
    .unwrap();
    let res_relay: Value = serde_json::from_slice(
        &run_with_optional_stdin(&sb, &["result", &ask_id, "--json"], &p1_relay, None).stdout,
    )
    .unwrap();
    assert_eq!(res_direct["data"]["answer"], "answered");
    assert_eq!(
        res_direct["data"]["reply"]["body"],
        "Schema verified over relay"
    );
    assert_eq!(res_relay["data"]["answer"], "answered");
    assert_eq!(
        res_relay["data"]["reply"]["body"],
        res_direct["data"]["reply"]["body"]
    );
    assert_eq!(res_relay["data"]["from"]["pane_id"], "w1:p1");
    assert_eq!(res_relay["data"]["to"]["pane_id"], "w1:p2");

    // 2. Ordinary MCP (`patmat mcp`) uses the exact same relay & shared auth judgment.
    let mcp_input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"me\",\"arguments\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ask\",\"arguments\":{\"to\":\"db\",\"subject\":\"McpRelay\",\"body\":\"Ask via MCP relay\"}}}\n"
    );
    let mcp_out = run_with_optional_stdin(&sb, &["mcp"], &p1_relay, Some(mcp_input));
    assert!(mcp_out.status.success());
    let mcp_lines: Vec<Value> = String::from_utf8_lossy(&mcp_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 2);
    assert_eq!(mcp_lines[0]["result"]["isError"], false);
    assert_eq!(
        mcp_lines[0]["result"]["structuredContent"]["data"]["pane_id"],
        "w1:p1"
    );
    assert_eq!(mcp_lines[1]["result"]["isError"], false);
    let mcp_ask_id = mcp_lines[1]["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        mcp_ask_id.starts_with("web-"),
        "unexpected mcp_ask_id: {mcp_ask_id}"
    );

    // 3. Already-permitted parent/child ops (`spawn`, `peek`, `answer`, `steer`, `stop`, `dismiss`)
    //    succeed over Private File-Relay, while isolation & parent ownership are enforced identically!
    let sp_out = run_with_optional_stdin(
        &sb,
        &[
            "spawn",
            "claude",
            "--full-name",
            "worker-r",
            "--cwd",
            "/tmp",
            "--prompt",
            "Initial task over relay",
            "--json",
        ],
        &p1_relay,
        None,
    );
    assert!(
        sp_out.status.success(),
        "relay spawn failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sp_out.stdout),
        String::from_utf8_lossy(&sp_out.stderr)
    );
    let sp_json: Value = serde_json::from_slice(&sp_out.stdout).unwrap();
    let child_pane = sp_json["data"]["pane_id"].as_str().unwrap().to_string();
    assert!(!child_pane.is_empty());

    // Set child screen to an approval dialog so parent can `peek` + `answer` over relay.
    fs::write(
        sb.mock_state.join(format!("screen_{child_pane}")),
        "Do you want to run `git status`?\n› 1. Allow once\n  2. Deny\n",
    )
    .unwrap();
    let mut agents_doc: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("agents.json")).unwrap())
            .unwrap();
    for ag in agents_doc["result"]["agents"].as_array_mut().unwrap() {
        if ag["pane_id"] == child_pane {
            ag["agent_status"] = json!("blocked");
        }
    }
    fs::write(
        sb.mock_state.join("agents.json"),
        serde_json::to_string(&agents_doc).unwrap(),
    )
    .unwrap();

    // Non-parent peer (`w1:p2`) MUST be rejected on child ops over relay (shared auth judgment!).
    let peer_peek = run_with_optional_stdin(&sb, &["peek", "worker-r", "--json"], &p2_relay, None);
    assert!(!peer_peek.status.success());
    let peer_peek_json: Value = serde_json::from_slice(&peer_peek.stdout).unwrap();
    assert_eq!(peer_peek_json["error"]["code"], "not_parent");

    // Spawned sub-agent MUST be blocked from outbound `ask`/`spawn` over relay too!
    let child_relay = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", child_pane.as_str()),
        ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
    ];
    let child_ask = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "Forbidden", "--json"],
        &child_relay,
        Some("subagent cannot ask peer"),
    );
    assert!(!child_ask.status.success());
    let child_ask_json: Value = serde_json::from_slice(&child_ask.stdout).unwrap();
    assert_eq!(child_ask_json["error"]["code"], "not_authorized");

    // Parent `peek` -> `answer` -> `stop` -> `steer` -> `dismiss` all succeed over relay!
    let pk_out = run_with_optional_stdin(&sb, &["peek", "worker-r", "--json"], &p1_relay, None);
    assert!(
        pk_out.status.success(),
        "relay peek failed: {}",
        String::from_utf8_lossy(&pk_out.stderr)
    );
    let pk_json: Value = serde_json::from_slice(&pk_out.stdout).unwrap();
    let prompt_id = pk_json["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.mock_state
            .join(format!("screen_after_keys_{child_pane}")),
        "Working...\n",
    )
    .unwrap();
    fs::write(
        sb.mock_state
            .join(format!("status_after_keys_{child_pane}")),
        "working",
    )
    .unwrap();
    let ans_out = run_with_optional_stdin(
        &sb,
        &[
            "answer",
            "worker-r",
            "--prompt-id",
            &prompt_id,
            "--choice",
            "1",
            "--json",
        ],
        &p1_relay,
        None,
    );
    assert!(
        ans_out.status.success(),
        "relay answer failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ans_out.stdout),
        String::from_utf8_lossy(&ans_out.stderr)
    );

    let steer_out = run_with_optional_stdin(
        &sb,
        &["steer", "worker-r", "--json"],
        &p1_relay,
        Some("Follow-up steer over relay"),
    );
    assert!(
        steer_out.status.success(),
        "relay steer failed: stdout={} stderr={}",
        String::from_utf8_lossy(&steer_out.stdout),
        String::from_utf8_lossy(&steer_out.stderr)
    );

    let stop_out = run_with_optional_stdin(&sb, &["stop", "worker-r", "--json"], &p1_relay, None);
    assert!(
        stop_out.status.success(),
        "relay stop failed: stdout={} stderr={}",
        String::from_utf8_lossy(&stop_out.stdout),
        String::from_utf8_lossy(&stop_out.stderr)
    );

    let dismiss_out =
        run_with_optional_stdin(&sb, &["dismiss", "worker-r", "--json"], &p1_relay, None);
    assert!(
        dismiss_out.status.success(),
        "relay dismiss failed: stdout={} stderr={}",
        String::from_utf8_lossy(&dismiss_out.stdout),
        String::from_utf8_lossy(&dismiss_out.stderr)
    );

    assert!(
        relay_http::wait_relay_dirs_empty(&sb.state_dir, std::time::Duration::from_secs(2)),
        "expected clean relay directories, leftover: {:?}",
        relay_http::relay_residue_files(&sb.state_dir)
    );
}

#[test]
fn issue48_relay_rejects_bad_perms_wrong_target_expired_forged_replayed_oversized() {
    let sb = Sandbox::new();
    install_issue48_rich_mock_herdr(&sb);
    seed_issue48_herdr_roster(&sb);
    relay_http::write_config_toml(
        &sb.state_dir,
        "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\nmax_request_bytes = 2048\n",
    );
    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let desc = relay_http::read_relay_descriptor(&sb.state_dir);
    let now = relay_http::now_utc_ms();
    let valid_caller = json!({
        "host": "herdr",
        "pane_id": "w1:p1",
        "socket_path": null,
        "hc_terminal_socket": null,
        "hc_scope": null,
        "thread_id": null,
        "cwd": null,
        "pid": null
    });
    let who_params = json!({
        "operation_id": null,
        "caller": valid_caller,
        "args": { "query": [], "scope": "all", "orphans": false }
    });

    // 1. Unsafe request file mode `0644` -> rejected with `auth_denied` and deleted.
    let bad_mode_id = relay_http::new_relay_id();
    let bad_mode_env = relay_http::build_signed_relay_envelope(
        &desc,
        bad_mode_id.clone(),
        relay_http::new_nonce(),
        "cli",
        "who",
        patmat_core::identity::HostKind::Herdr,
        Some("w1:p1".into()),
        None,
        now,
        now + 30_000,
        who_params.clone(),
    );
    let bad_mode_resp = relay_http::send_raw_relay_bytes(
        &sb.state_dir,
        &bad_mode_id,
        &serde_json::to_vec(&bad_mode_env).unwrap(),
        0o644,
        false,
        std::time::Duration::from_secs(3),
    )
    .expect("expected error response for 0644 relay request");
    assert_eq!(
        bad_mode_resp.response["error"]["data"]["code"],
        "auth_denied"
    );

    // 2. Symlinked `.req.json` -> rejected with `auth_denied`, symlink unlinked, target untouched.
    let outside_target = sb.home_dir.join("do-not-touch.json");
    fs::write(&outside_target, b"{\"secret\":true}").unwrap();
    fs::set_permissions(&outside_target, fs::Permissions::from_mode(0o600)).unwrap();
    let sym_id = relay_http::new_relay_id();
    let sym_path = sb
        .state_dir
        .join("relay/requests")
        .join(format!("{sym_id}.req.json"));
    std::os::unix::fs::symlink(&outside_target, &sym_path).unwrap();
    let sym_resp_path = sb
        .state_dir
        .join("relay/responses")
        .join(format!("{sym_id}.resp.json"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !sym_resp_path.exists() && std::time::Instant::now() < deadline {
        thread::sleep(std::time::Duration::from_millis(15));
    }
    let sym_resp: patmat_core::transport::RelayResponseEnvelope =
        serde_json::from_str(&fs::read_to_string(&sym_resp_path).unwrap()).unwrap();
    let _ = fs::remove_file(&sym_resp_path);
    assert_eq!(sym_resp.response["error"]["data"]["code"], "auth_denied");
    assert!(
        outside_target.exists(),
        "symlink target must remain untouched"
    );
    assert!(
        fs::symlink_metadata(&sym_path).is_err(),
        "symlink must be removed"
    );

    // 3. Unsafe `relay/` dir (`0755`) and `relay.json` (`0644`) refused by client!
    let p1_relay = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
    ];
    let relay_dir = sb.state_dir.join("relay");
    fs::set_permissions(&relay_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let bad_dir_out = run_with_optional_stdin(&sb, &["who", "--json"], &p1_relay, None);
    fs::set_permissions(&relay_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!bad_dir_out.status.success());
    let bad_dir_json: Value = serde_json::from_slice(&bad_dir_out.stdout).unwrap();
    assert_eq!(bad_dir_json["error"]["code"], "auth_denied");

    let desc_path = relay_dir.join("relay.json");
    fs::set_permissions(&desc_path, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_desc_out = run_with_optional_stdin(&sb, &["who", "--json"], &p1_relay, None);
    fs::set_permissions(&desc_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!bad_desc_out.status.success());
    let bad_desc_json: Value = serde_json::from_slice(&bad_desc_out.stdout).unwrap();
    assert_eq!(bad_desc_json["error"]["code"], "auth_denied");

    // 4. Forged MAC, tampered params, wrong daemon_id -> all `auth_denied` (zero deliveries).
    let deliveries_before = count_deliveries(&sb);
    let mut forged = relay_http::build_signed_relay_envelope(
        &desc,
        relay_http::new_relay_id(),
        relay_http::new_nonce(),
        "cli",
        "who",
        patmat_core::identity::HostKind::Herdr,
        Some("w1:p1".into()),
        None,
        now,
        now + 30_000,
        who_params.clone(),
    );
    forged.auth_mac = "0".repeat(64);
    let forged_resp = relay_http::send_relay_envelope(
        &sb.state_dir,
        &forged,
        false,
        std::time::Duration::from_secs(3),
    );
    assert_eq!(forged_resp.response["error"]["data"]["code"], "auth_denied");

    let mut tampered = relay_http::build_signed_relay_envelope(
        &desc,
        relay_http::new_relay_id(),
        relay_http::new_nonce(),
        "cli",
        "who",
        patmat_core::identity::HostKind::Herdr,
        Some("w1:p1".into()),
        None,
        now,
        now + 30_000,
        who_params.clone(),
    );
    tampered.params["args"]["peers"] = json!(true);
    let tampered_resp = relay_http::send_relay_envelope(
        &sb.state_dir,
        &tampered,
        false,
        std::time::Duration::from_secs(3),
    );
    assert_eq!(
        tampered_resp.response["error"]["data"]["code"],
        "auth_denied"
    );

    let mut wrong_daemon = relay_http::build_signed_relay_envelope(
        &desc,
        relay_http::new_relay_id(),
        relay_http::new_nonce(),
        "cli",
        "who",
        patmat_core::identity::HostKind::Herdr,
        Some("w1:p1".into()),
        None,
        now,
        now + 30_000,
        who_params.clone(),
    );
    wrong_daemon.daemon_id = "dmn_00000000000000000000000000000000".to_string();
    let wrong_daemon_resp = relay_http::send_relay_envelope(
        &sb.state_dir,
        &wrong_daemon,
        false,
        std::time::Duration::from_secs(3),
    );
    assert_eq!(
        wrong_daemon_resp.response["error"]["data"]["code"],
        "auth_denied"
    );

    // 5. Expired request -> `request_expired`.
    let expired = relay_http::build_signed_relay_envelope(
        &desc,
        relay_http::new_relay_id(),
        relay_http::new_nonce(),
        "cli",
        "who",
        patmat_core::identity::HostKind::Herdr,
        Some("w1:p1".into()),
        None,
        now - 120_000,
        now - 60_000,
        who_params.clone(),
    );
    let expired_resp = relay_http::send_relay_envelope(
        &sb.state_dir,
        &expired,
        false,
        std::time::Duration::from_secs(3),
    );
    assert_eq!(
        expired_resp.response["error"]["data"]["code"],
        "request_expired"
    );

    // 6. Wrong target: mismatched envelope pane vs caller claims -> `auth_denied`;
    //    non-recipient pane replying to an ask -> `not_authorized`.
    let mismatched = relay_http::build_signed_relay_envelope(
        &desc,
        relay_http::new_relay_id(),
        relay_http::new_nonce(),
        "cli",
        "who",
        patmat_core::identity::HostKind::Herdr,
        Some("w1:p2".into()), // envelope says p2 while caller claims p1!
        None,
        now,
        now + 30_000,
        who_params.clone(),
    );
    let mismatched_resp = relay_http::send_relay_envelope(
        &sb.state_dir,
        &mismatched,
        false,
        std::time::Duration::from_secs(3),
    );
    assert_eq!(
        mismatched_resp.response["error"]["data"]["code"],
        "auth_denied"
    );

    let ask_out = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "WrongTargetCheck", "--json"],
        &p1_relay,
        Some("target db only"),
    );
    assert!(ask_out.status.success());
    let ask_id = serde_json::from_slice::<Value>(&ask_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let p3_relay = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p3"),
        ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
    ];
    let wrong_replier = run_with_optional_stdin(
        &sb,
        &["reply", &ask_id, "--json"],
        &p3_relay,
        Some("forged reply from ops"),
    );
    assert!(!wrong_replier.status.success());
    let wrong_rep_json: Value = serde_json::from_slice(&wrong_replier.stdout).unwrap();
    assert_eq!(wrong_rep_json["error"]["code"], "not_recipient");

    // 7. Replay: first valid signed request succeeds; re-using same nonce OR same relay_id -> `auth_denied`.
    let first_id = relay_http::new_relay_id();
    let first_nonce = relay_http::new_nonce();
    let first_env = relay_http::build_signed_relay_envelope(
        &desc,
        first_id.clone(),
        first_nonce.clone(),
        "cli",
        "who",
        patmat_core::identity::HostKind::Herdr,
        Some("w1:p1".into()),
        None,
        now,
        now + 30_000,
        who_params.clone(),
    );
    let first_resp = relay_http::send_relay_envelope(
        &sb.state_dir,
        &first_env,
        true,
        std::time::Duration::from_secs(3),
    );
    assert!(
        first_resp.response["error"].is_null(),
        "first valid relay call failed: {first_resp:?}"
    );

    // Same nonce, new relay_id -> replay rejected!
    let replay_nonce = relay_http::build_signed_relay_envelope(
        &desc,
        relay_http::new_relay_id(),
        first_nonce,
        "cli",
        "who",
        patmat_core::identity::HostKind::Herdr,
        Some("w1:p1".into()),
        None,
        now,
        now + 30_000,
        who_params.clone(),
    );
    let replay_nonce_resp = relay_http::send_relay_envelope(
        &sb.state_dir,
        &replay_nonce,
        true,
        std::time::Duration::from_secs(3),
    );
    assert_eq!(
        replay_nonce_resp.response["error"]["data"]["code"],
        "auth_denied"
    );

    // Same relay_id, new nonce -> replay rejected!
    let replay_id = relay_http::build_signed_relay_envelope(
        &desc,
        first_id,
        relay_http::new_nonce(),
        "cli",
        "who",
        patmat_core::identity::HostKind::Herdr,
        Some("w1:p1".into()),
        None,
        now,
        now + 30_000,
        who_params,
    );
    let replay_id_resp = relay_http::send_relay_envelope(
        &sb.state_dir,
        &replay_id,
        true,
        std::time::Duration::from_secs(3),
    );
    assert_eq!(
        replay_id_resp.response["error"]["data"]["code"],
        "auth_denied"
    );

    // 8. Oversized request (> 2048 bytes) -> `message_too_large`.
    let big_id = relay_http::new_relay_id();
    let big_payload = vec![b'x'; 4096];
    let big_resp = relay_http::send_raw_relay_bytes(
        &sb.state_dir,
        &big_id,
        &big_payload,
        0o600,
        false,
        std::time::Duration::from_secs(3),
    )
    .expect("expected message_too_large response");
    assert_eq!(
        big_resp.response["error"]["data"]["code"],
        "message_too_large"
    );

    // Only the single legitimate `ask` created a host delivery (zero from rejected calls).
    assert_eq!(count_deliveries(&sb), deliveries_before + 1);
}

#[test]
fn issue48_no_channel_switch_or_auto_resend_on_unknown_write_outcome() {
    let sb = Sandbox::new();
    install_issue48_rich_mock_herdr(&sb);
    seed_issue48_herdr_roster(&sb);
    relay_http::write_config_toml(
        &sb.state_dir,
        "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\n",
    );
    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    // Case A: Direct IPC write succeeds then drops before response -> MUST return `operation_unknown`
    // (exit 7, retry_safe=false), MUST NOT switch to relay, and MUST NOT resend (<= 1 delivery).
    fs::write(sb.state_dir.join("test_drop_after_write.flag"), "1").unwrap();
    let direct_envs = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let direct_out = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "UnknownDirect", "--json"],
        &direct_envs,
        Some("Must not switch channel or resend"),
    );
    assert_eq!(
        direct_out.status.code(),
        Some(7),
        "expected exit 7 (operation_unknown): stdout={} stderr={}",
        String::from_utf8_lossy(&direct_out.stdout),
        String::from_utf8_lossy(&direct_out.stderr)
    );
    let direct_json: Value = serde_json::from_slice(&direct_out.stdout).unwrap();
    assert_eq!(direct_json["error"]["code"], "operation_unknown");
    assert_eq!(direct_json["error"]["retry_safe"], false);
    assert!(
        direct_json["error"]["operation_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("op_"))
    );
    thread::sleep(std::time::Duration::from_millis(250));
    let deliveries_after_direct = count_deliveries(&sb);
    assert!(
        deliveries_after_direct <= 1,
        "must NEVER resend on unknown write outcome; deliveries={deliveries_after_direct}"
    );
    let daemon_log = fs::read_to_string(sb.state_dir.join("logs/daemon.log")).unwrap_or_default();
    assert!(
        !daemon_log.contains("\"stage\":\"relay\""),
        "Direct IPC unknown outcome MUST NOT switch to private file-relay! log={daemon_log}"
    );

    // Case B: Private File-Relay publishes request then loses response -> `operation_unknown`
    // (exit 7, retry_safe=false), ZERO duplicate delivery.
    fs::write(sb.state_dir.join("test_relay_drop_after_publish.flag"), "1").unwrap();
    let relay_envs = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
    ];
    let relay_out = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "UnknownRelay", "--json"],
        &relay_envs,
        Some("Must not resend over relay"),
    );
    assert_eq!(relay_out.status.code(), Some(7));
    let relay_json: Value = serde_json::from_slice(&relay_out.stdout).unwrap();
    assert_eq!(relay_json["error"]["code"], "operation_unknown");
    assert_eq!(relay_json["error"]["retry_safe"], false);
    thread::sleep(std::time::Duration::from_millis(300));
    let deliveries_after_relay = count_deliveries(&sb);
    assert!(
        deliveries_after_relay <= deliveries_after_direct + 1,
        "relay unknown outcome must NEVER auto-resend: before={deliveries_after_direct} after={deliveries_after_relay}"
    );
}

#[test]
fn issue48_host_forbids_relay_fails_explicitly() {
    // Case A: Default config (relay disabled) -> explicit `not_authorized`, zero relay.json, zero host calls.
    {
        let sb = Sandbox::new();
        install_issue48_rich_mock_herdr(&sb);
        seed_issue48_herdr_roster(&sb);
        assert!(
            sb.cmd(&["daemon", "start", "--json"])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(!sb.state_dir.join("relay/relay.json").exists());

        let out = run_with_optional_stdin(
            &sb,
            &["who", "--json"],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p1"),
                ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
            ],
            None,
        );
        assert!(!out.status.success());
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["error"]["code"], "not_authorized");
        assert!(!sb.mock_state.join("herdr.log").exists());
    }

    // Case B: Config permits `herdr` only, caller is `hc` -> explicit `not_authorized`, zero `hc` calls.
    {
        let sb = Sandbox::new();
        install_issue48_rich_mock_herdr(&sb);
        seed_issue48_herdr_roster(&sb);
        write_exec(
            &sb.bin_dir.join("hc"),
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >>\"${MOCK_STATE:?}/hc.log\"\nprintf '{\"terminals\":[]}\\n'\n",
        );
        relay_http::write_config_toml(
            &sb.state_dir,
            "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\n",
        );
        assert!(
            sb.cmd(&["daemon", "start", "--json"])
                .output()
                .unwrap()
                .status
                .success()
        );

        let out = run_with_optional_stdin(
            &sb,
            &["who", "--json"],
            &[
                ("HC_TERMINAL_ID", "term-1"),
                ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
            ],
            None,
        );
        assert!(!out.status.success());
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["error"]["code"], "not_authorized");
        assert!(!sb.mock_state.join("hc.log").exists());
    }

    // Case C: Config permits `herdr`, live host `herdr session list` explicitly sets `"allow_private_relay": false`.
    {
        let sb = Sandbox::new();
        install_issue48_rich_mock_herdr(&sb);
        seed_issue48_herdr_roster(&sb);
        fs::write(
            sb.mock_state.join("sessions.json"),
            r#"{"sessions":[{"name":"default","running":true,"socket_path":"/tmp/herdr-forbid.sock","allow_private_relay":false}]}"#,
        )
        .unwrap();
        relay_http::write_config_toml(
            &sb.state_dir,
            "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\n",
        );
        assert!(
            sb.cmd(&["daemon", "start", "--json"])
                .output()
                .unwrap()
                .status
                .success()
        );

        let out = run_with_optional_stdin(
            &sb,
            &["who", "--json"],
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p1"),
                ("HERDR_SOCKET_PATH", "/tmp/herdr-forbid.sock"),
                ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
            ],
            None,
        );
        assert!(!out.status.success());
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["error"]["code"], "not_authorized");
        let log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
        assert!(
            !log.contains("agent list"),
            "host-forbidden relay must reject BEFORE executing host operations: {log}"
        );
    }
}

#[test]
fn issue48_relay_requester_exit_cancel_and_timeout_cleanup_while_tasks_continue() {
    let sb = Sandbox::new();
    install_issue48_rich_mock_herdr(&sb);
    seed_issue48_herdr_roster(&sb);
    relay_http::write_config_toml(
        &sb.state_dir,
        "[relay]\nenabled = true\nallowed_hosts = [\"herdr\"]\n",
    );
    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let p1_relay = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("PATMAT_TEST_RESTRICT_DIRECT_IPC", "1"),
    ];
    let p2_direct = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    // Submit ask1 via relay so we have a real pending task.
    let ask1_out = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "SurviveExit", "--json"],
        &p1_relay,
        Some("Keep task alive on requester exit"),
    );
    assert!(ask1_out.status.success());
    let ask1_id = serde_json::from_slice::<Value>(&ask1_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Timeout via relay (`--wait 1`) releases waiter slot & cleans all temporary relay files.
    let wait_to = run_with_optional_stdin(
        &sb,
        &["result", &ask1_id, "--wait", "1", "--json"],
        &p1_relay,
        None,
    );
    assert_eq!(wait_to.status.code(), Some(8));
    let st_to: Value = serde_json::from_slice(
        &sb.cmd(&["daemon", "status", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(st_to["data"]["active_waiters"], 0);
    assert!(
        relay_http::wait_relay_dirs_empty(&sb.state_dir, std::time::Duration::from_secs(2)),
        "timeout left relay residue: {:?}",
        relay_http::relay_residue_files(&sb.state_dir)
    );

    // 2. Abrupt requester exit (`SIGKILL`) during relay `--wait 30` releases waiter slot,
    //    sweeps all temporary relay files, AND leaves already-submitted ask1 alive to receive late reply!
    let mut waiter_cmd = sb.cmd(&["result", &ask1_id, "--wait", "30", "--json"]);
    for &(k, v) in &p1_relay {
        waiter_cmd.env(k, v);
    }
    let mut waiter = ChildKillGuard(
        waiter_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let mut saw_waiter = false;
    for _ in 0..60 {
        let st: Value = serde_json::from_slice(
            &sb.cmd(&["daemon", "status", "--json"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        if st["data"]["active_waiters"] == 1 {
            saw_waiter = true;
            break;
        }
        thread::sleep(std::time::Duration::from_millis(40));
    }
    assert!(
        saw_waiter,
        "daemon should report active_waiters == 1 for relay waiter"
    );

    let _ = waiter.0.kill();
    let _ = waiter.0.wait();

    let mut released = false;
    for _ in 0..80 {
        let st: Value = serde_json::from_slice(
            &sb.cmd(&["daemon", "status", "--json"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        if st["data"]["active_waiters"] == 0 {
            released = true;
            break;
        }
        thread::sleep(std::time::Duration::from_millis(40));
    }
    assert!(
        released,
        "SIGKILL on restricted relay waiter must release active_waiters promptly"
    );
    assert!(
        relay_http::wait_relay_dirs_empty(&sb.state_dir, std::time::Duration::from_secs(3)),
        "SIGKILL on restricted relay waiter left residue: {:?}",
        relay_http::relay_residue_files(&sb.state_dir)
    );

    // Already-submitted ask1 MUST continue and accept a late reply!
    let late_rep = run_with_optional_stdin(
        &sb,
        &["reply", &ask1_id, "--json"],
        &p2_direct,
        Some("Late answer after requester SIGKILL"),
    );
    assert!(late_rep.status.success());
    let late_res: Value = serde_json::from_slice(
        &run_with_optional_stdin(&sb, &["result", &ask1_id, "--json"], &p1_relay, None).stdout,
    )
    .unwrap();
    assert_eq!(late_res["data"]["answer"], "answered");
    assert_eq!(
        late_res["data"]["reply"]["body"],
        "Late answer after requester SIGKILL"
    );

    // 3. MCP `notifications/cancelled` over relay releases waiter slot & cleans temporary files,
    //    while already-submitted ask2 continues!
    let ask2_out = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "SurviveCancel", "--json"],
        &p1_relay,
        Some("Keep task alive on MCP cancel"),
    );
    assert!(ask2_out.status.success());
    let ask2_id = serde_json::from_slice::<Value>(&ask2_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut mcp_cmd = sb.cmd(&["mcp"]);
    for &(k, v) in &p1_relay {
        mcp_cmd.env(k, v);
    }
    let mut mcp_child = ChildKillGuard(
        mcp_cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    {
        let stdin = mcp_child.0.stdin.as_mut().unwrap();
        let req_line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"tools/call\",\"params\":{{\"name\":\"get_result\",\"arguments\":{{\"id\":\"{ask2_id}\",\"wait_seconds\":30}}}}}}\n"
        );
        stdin.write_all(req_line.as_bytes()).unwrap();
        stdin.flush().unwrap();

        let mut saw_mcp_waiter = false;
        for _ in 0..60 {
            let st: Value = serde_json::from_slice(
                &sb.cmd(&["daemon", "status", "--json"])
                    .output()
                    .unwrap()
                    .stdout,
            )
            .unwrap();
            if st["data"]["active_waiters"] == 1 {
                saw_mcp_waiter = true;
                break;
            }
            thread::sleep(std::time::Duration::from_millis(40));
        }
        assert!(
            saw_mcp_waiter,
            "MCP relay get_result should register active_waiters == 1"
        );

        stdin
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":77}}\n",
            )
            .unwrap();
        stdin.flush().unwrap();
    }

    let mut mcp_released = false;
    for _ in 0..80 {
        let st: Value = serde_json::from_slice(
            &sb.cmd(&["daemon", "status", "--json"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        if st["data"]["active_waiters"] == 0 {
            mcp_released = true;
            break;
        }
        thread::sleep(std::time::Duration::from_millis(40));
    }
    assert!(
        mcp_released,
        "MCP cancellation over relay must release waiter promptly"
    );
    drop(mcp_child.0.stdin.take());
    let _ = mcp_child.0.wait();

    assert!(
        relay_http::wait_relay_dirs_empty(&sb.state_dir, std::time::Duration::from_secs(3)),
        "MCP cancel over relay left residue: {:?}",
        relay_http::relay_residue_files(&sb.state_dir)
    );

    let late_rep2 = run_with_optional_stdin(
        &sb,
        &["reply", &ask2_id, "--json"],
        &p2_direct,
        Some("Late answer after MCP cancel"),
    );
    assert!(late_rep2.status.success());
    let late_res2: Value = serde_json::from_slice(
        &run_with_optional_stdin(&sb, &["result", &ask2_id, "--json"], &p1_relay, None).stdout,
    )
    .unwrap();
    assert_eq!(late_res2["data"]["answer"], "answered");
    assert_eq!(
        late_res2["data"]["reply"]["body"],
        "Late answer after MCP cancel"
    );
}

fn parse_http_status_and_body(raw: &[u8]) -> (u16, String, Value) {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .map_or((text.as_str(), ""), |(h, b)| (h, b));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let json = serde_json::from_str(body).unwrap_or(Value::Null);
    (status, text, json)
}

fn build_http_rpc_request(
    addr: &str,
    token: &str,
    body: &str,
    content_length_override: Option<usize>,
) -> String {
    let cl = content_length_override.unwrap_or(body.len());
    format!(
        "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {cl}\r\nConnection: close\r\n\r\n{body}"
    )
}

fn wait_for_daemon_waiters(sb: &Sandbox, expected: u64, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        let out = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
        if out.status.success() {
            if let Ok(st) = serde_json::from_slice::<Value>(&out.stdout) {
                if st["data"]["active_waiters"].as_u64() == Some(expected) {
                    return true;
                }
            }
        }
        thread::sleep(std::time::Duration::from_millis(30));
    }
    false
}

#[test]
fn fix16_http_absolute_read_deadline_blocks_slowloris_without_truncating_long_poll() {
    use std::io::Read;
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let sb = Sandbox::new();
    install_issue48_rich_mock_herdr(&sb);
    seed_issue48_herdr_roster(&sb);
    relay_http::write_config_toml(
        &sb.state_dir,
        "[network]\nenabled = true\nlisten = \"127.0.0.1:0\"\n",
    );
    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let runtime_dir = sb.socket_path.parent().unwrap();
    let addr = fs::read_to_string(runtime_dir.join("loopback.addr"))
        .unwrap()
        .trim()
        .to_string();
    let token = fs::read_to_string(runtime_dir.join("loopback.token"))
        .unwrap()
        .trim()
        .to_string();
    let origin = format!("http://{addr}");
    let bearer = format!("Bearer {token}");

    let p1_direct = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let p2_direct = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p2")];

    // Submit an unanswered ask so we can verify legitimate `get_result(wait_seconds)` long-polling
    // over loopback HTTP survives past `HTTP_REQUEST_READ_DEADLINE` (5s).
    let ask_out = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "Fix16LongPoll", "--json"],
        &p1_direct,
        Some("Answer after 5.6s"),
    );
    assert!(ask_out.status.success());
    let ask_id = serde_json::from_slice::<Value>(&ask_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Run slowloris headers, slowloris body, and legitimate 9s long-poll concurrently (~6s total).
    let addr_h = addr.clone();
    let slow_head_t = thread::spawn(move || {
        let mut writer = TcpStream::connect(&addr_h).unwrap();
        let mut reader = writer.try_clone().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_secs(12)))
            .unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let done_r = Arc::clone(&done);
        let t0 = Instant::now();
        let r_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = reader.read_to_end(&mut buf);
            done_r.store(true, Ordering::SeqCst);
            (buf, t0.elapsed())
        });
        let trickle = format!(
            "POST /rpc HTTP/1.1\r\nHost: {addr_h}\r\nX-Slowloris: {}",
            "a".repeat(64)
        );
        for &b in trickle.as_bytes() {
            if done.load(Ordering::SeqCst) || writer.write_all(&[b]).is_err() {
                break;
            }
            let _ = writer.flush();
            thread::sleep(Duration::from_millis(350));
        }
        let (raw, elapsed) = r_handle.join().unwrap();
        (parse_http_status_and_body(&raw), elapsed)
    });

    let addr_b = addr.clone();
    let token_b = token.clone();
    let slow_body_t = thread::spawn(move || {
        let mut writer = TcpStream::connect(&addr_b).unwrap();
        let mut reader = writer.try_clone().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_secs(12)))
            .unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let done_r = Arc::clone(&done);
        let t0 = Instant::now();
        let r_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = reader.read_to_end(&mut buf);
            done_r.store(true, Ordering::SeqCst);
            (buf, t0.elapsed())
        });
        let head = build_http_rpc_request(&addr_b, &token_b, "", Some(200));
        writer.write_all(head.as_bytes()).unwrap();
        let _ = writer.flush();
        for _ in 0..200 {
            if done.load(Ordering::SeqCst) || writer.write_all(b"{").is_err() {
                break;
            }
            let _ = writer.flush();
            thread::sleep(Duration::from_millis(350));
        }
        let (raw, elapsed) = r_handle.join().unwrap();
        (parse_http_status_and_body(&raw), elapsed)
    });

    let addr_p = addr.clone();
    let token_p = token.clone();
    let ask_id_p = ask_id.clone();
    let long_poll_t = thread::spawn(move || {
        let body = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "get_result",
            "params": {
                "operation_id": null,
                "caller": {
                    "host": "herdr",
                    "pane_id": "w1:p1",
                    "socket_path": null,
                    "hc_terminal_socket": null,
                    "hc_scope": null,
                    "thread_id": null,
                    "cwd": null,
                    "pid": null
                },
                "args": {
                    "id": ask_id_p,
                    "wait_seconds": 9
                }
            }
        }))
        .unwrap();
        let req = build_http_rpc_request(&addr_p, &token_p, &body, None);
        let mut stream = TcpStream::connect(&addr_p).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        parse_http_status_and_body(&raw)
    });

    assert!(
        wait_for_daemon_waiters(&sb, 1, Duration::from_secs(5)),
        "HTTP get_result(wait_seconds=9) must register active_waiters == 1"
    );

    // Wait past `HTTP_REQUEST_READ_DEADLINE` (5s) before replying so we prove long-polling is NOT
    // truncated by the request read deadline.
    thread::sleep(Duration::from_millis(5_600));
    let mid_st: Value = serde_json::from_slice(
        &sb.cmd(&["daemon", "status", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(
        mid_st["data"]["active_waiters"], 1,
        "legitimate HTTP long-poll must remain active past 5s request read deadline: {mid_st}"
    );

    let rep = run_with_optional_stdin(
        &sb,
        &["reply", &ask_id, "--json"],
        &p2_direct,
        Some("Long-poll survived absolute read deadline!"),
    );
    assert!(rep.status.success());

    let ((sh_status, sh_raw, _), sh_elapsed) = slow_head_t.join().unwrap();
    assert_eq!(
        sh_status, 408,
        "slowloris headers must be rejected with HTTP 408, got: {sh_raw}"
    );
    assert!(
        sh_elapsed < Duration::from_secs(9),
        "slowloris headers must terminate near 5s deadline, took {sh_elapsed:?}"
    );

    let ((sb_status, sb_raw, _), sb_elapsed) = slow_body_t.join().unwrap();
    assert_eq!(
        sb_status, 408,
        "slowloris body must be rejected with HTTP 408, got: {sb_raw}"
    );
    assert!(
        sb_elapsed < Duration::from_secs(9),
        "slowloris body must terminate near 5s deadline, took {sb_elapsed:?}"
    );

    let (lp_status, lp_raw, lp_json) = long_poll_t.join().unwrap();
    assert_eq!(
        lp_status, 200,
        "legitimate get_result(wait_seconds=9) over HTTP must succeed after 5.6s, got: {lp_raw}"
    );
    assert_eq!(lp_json["result"]["answer"], "answered");
    assert_eq!(
        lp_json["result"]["reply"]["body"],
        "Long-poll survived absolute read deadline!"
    );
    assert!(wait_for_daemon_waiters(&sb, 0, Duration::from_secs(3)));

    // Confirm normal HTTP requests still succeed cleanly afterwards.
    let who_body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "who",
        "params": {
            "operation_id": null,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "socket_path": null,
                "hc_terminal_socket": null,
                "hc_scope": null,
                "thread_id": null,
                "cwd": null,
                "pid": null
            },
            "args": { "query": [], "scope": "all", "orphans": false }
        }
    }))
    .unwrap();
    let (who_status, who_json) = relay_http::http_rpc_call(
        &addr,
        "POST",
        "/rpc",
        Some(&addr),
        Some(&origin),
        Some(&bearer),
        Some("application/json"),
        &who_body,
        None,
    );
    assert_eq!(
        who_status, 200,
        "post-slowloris HTTP who failed: {who_json}"
    );
}

#[test]
fn fix16_http_16_cap_isolates_capacity_while_direct_ipc_succeeds() {
    use std::net::TcpStream;
    use std::time::Duration;

    let sb = Sandbox::new();
    install_issue48_rich_mock_herdr(&sb);
    seed_issue48_herdr_roster(&sb);
    relay_http::write_config_toml(
        &sb.state_dir,
        "[network]\nenabled = true\nlisten = \"127.0.0.1:0\"\n",
    );
    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let runtime_dir = sb.socket_path.parent().unwrap();
    let addr = fs::read_to_string(runtime_dir.join("loopback.addr"))
        .unwrap()
        .trim()
        .to_string();
    let token = fs::read_to_string(runtime_dir.join("loopback.token"))
        .unwrap()
        .trim()
        .to_string();
    let origin = format!("http://{addr}");
    let bearer = format!("Bearer {token}");

    let p1_direct = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let ask_out = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "Fix16HttpCap", "--json"],
        &p1_direct,
        Some("Hold 16 HTTP wait connections"),
    );
    assert!(ask_out.status.success());
    let ask_id = serde_json::from_slice::<Value>(&ask_out.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let wait_body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "get_result",
        "params": {
            "operation_id": null,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "socket_path": null,
                "hc_terminal_socket": null,
                "hc_scope": null,
                "thread_id": null,
                "cwd": null,
                "pid": null
            },
            "args": {
                "id": ask_id,
                "wait_seconds": 30
            }
        }
    }))
    .unwrap();
    let wait_req = build_http_rpc_request(&addr, &token, &wait_body, None);

    // 1. Saturate all 16 loopback HTTP connection slots with active long-polling requests.
    let mut held_streams = Vec::with_capacity(16);
    for _ in 0..16 {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(wait_req.as_bytes()).unwrap();
        s.flush().unwrap();
        held_streams.push(s);
    }
    assert!(
        wait_for_daemon_waiters(&sb, 16, Duration::from_secs(8)),
        "expected all 16 HTTP wait connections to become active"
    );

    // 2. The 17th loopback HTTP connection MUST be rejected with HTTP 503 (`busy`).
    let who_body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 17,
        "method": "who",
        "params": {
            "operation_id": null,
            "caller": {
                "host": "herdr",
                "pane_id": "w1:p1",
                "socket_path": null,
                "hc_terminal_socket": null,
                "hc_scope": null,
                "thread_id": null,
                "cwd": null,
                "pid": null
            },
            "args": { "query": [], "scope": "all", "orphans": false }
        }
    }))
    .unwrap();
    let (st_17, json_17) = relay_http::http_rpc_call(
        &addr,
        "POST",
        "/rpc",
        Some(&addr),
        Some(&origin),
        Some(&bearer),
        Some("application/json"),
        &who_body,
        None,
    );
    assert_eq!(
        st_17, 503,
        "17th HTTP connection beyond cap 16 must return 503 Service Unavailable: {json_17}"
    );
    assert_eq!(json_17["error"]["data"]["code"], "busy");

    // 3. While all 16 HTTP slots remain saturated, direct local IPC MUST still succeed cleanly
    //    (direct IPC retains >= 48 slots out of the global 64 ceiling).
    let ipc_who = run_with_optional_stdin(&sb, &["who", "--json"], &p1_direct, None);
    assert!(
        ipc_who.status.success(),
        "direct IPC `who` must succeed while HTTP 16-cap is saturated: stderr={}",
        String::from_utf8_lossy(&ipc_who.stderr)
    );
    let ipc_me = run_with_optional_stdin(&sb, &["me", "--json"], &p1_direct, None);
    assert!(
        ipc_me.status.success(),
        "direct IPC `me` must succeed while HTTP 16-cap is saturated: stderr={}",
        String::from_utf8_lossy(&ipc_me.stderr)
    );
    let ipc_status = sb.cmd(&["daemon", "status", "--json"]).output().unwrap();
    assert!(ipc_status.status.success());

    // 4. Close all 16 HTTP client streams -> disconnect probe releases waiters and RAII permits
    //    release both HTTP & global connection counters so fresh HTTP requests succeed again!
    drop(held_streams);
    assert!(
        wait_for_daemon_waiters(&sb, 0, Duration::from_secs(8)),
        "closing all 16 HTTP sockets must release active_waiters promptly via PeerDisconnectProbe::TcpStream"
    );

    // Briefly retry until worker threads finish dropping HttpConnectionPermit after waiter release.
    let mut recovered = false;
    for _ in 0..40 {
        let (st_after, _) = relay_http::http_rpc_call(
            &addr,
            "POST",
            "/rpc",
            Some(&addr),
            Some(&origin),
            Some(&bearer),
            Some("application/json"),
            &who_body,
            None,
        );
        if st_after == 200 {
            recovered = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        recovered,
        "HTTP requests must recover to 200 OK after saturated connections disconnect and drop RAII permits"
    );
}

fn fix15_now_utc_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn fix15_wait_for_file(path: &Path, timeout: std::time::Duration) -> Option<String> {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path) {
            return Some(raw.trim().to_string());
        }
        thread::sleep(std::time::Duration::from_millis(15));
    }
    None
}

fn fix15_is_daemon_lock_held(state_dir: &Path) -> bool {
    use std::os::unix::io::AsRawFd;
    let lock_path = state_dir.join("daemon.lock");
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    else {
        return false;
    };
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        false
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK)
    }
}

fn fix15_spawn_daemon_stop_thread(
    sb: &Sandbox,
) -> (
    Arc<std::sync::atomic::AtomicBool>,
    thread::JoinHandle<std::process::Output>,
) {
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_t = Arc::clone(&done);
    let bin = sb.patmat_bin();
    let path_env = sb.path_env();
    let home = sb.home_dir.clone();
    let mock_state = sb.mock_state.clone();
    let state_dir = sb.state_dir.clone();
    let sock = sb.socket_path.clone();
    let handle = thread::spawn(move || {
        let mut c = Command::new(bin);
        c.args(["daemon", "stop", "--json"]);
        c.env_clear();
        c.env("PATH", path_env);
        c.env("HOME", home);
        c.env("MOCK_STATE", mock_state);
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", state_dir);
        c.env("PATMAT_SOCKET", sock);
        let out = c.output().unwrap();
        done_t.store(true, std::sync::atomic::Ordering::SeqCst);
        out
    });
    (done, handle)
}

fn fix15_write_codex_rollout(
    home_dir: &Path,
    filename: &str,
    sid: &str,
    cwd: &str,
    turn_id: &str,
    marker: &str,
    final_answer: &str,
) -> PathBuf {
    let dir = home_dir.join(".codex/sessions/2026/12/18");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(filename);
    let lines = [
        json!({
            "timestamp": "2026-12-18T00:00:00.000Z",
            "type": "session_meta",
            "payload": {
                "id": sid,
                "timestamp": "2026-12-18T00:00:00.000Z",
                "cwd": cwd,
                "originator": "codex_cli_rs",
                "cli_version": "0.100.0"
            }
        }),
        json!({
            "timestamp": "2026-12-18T00:01:00.000Z",
            "type": "event_msg",
            "payload": { "type": "task_started", "turn_id": turn_id }
        }),
        json!({
            "timestamp": "2026-12-18T00:01:01.000Z",
            "type": "event_msg",
            "payload": { "type": "user_message", "message": format!("{marker} please complete") }
        }),
        json!({
            "timestamp": "2026-12-18T00:01:05.000Z",
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "assistant",
                "phase": "final_answer",
                "content": [{ "type": "output_text", "text": final_answer }]
            }
        }),
        json!({
            "timestamp": "2026-12-18T00:01:06.000Z",
            "type": "event_msg",
            "payload": {
                "type": "task_complete",
                "turn_id": turn_id,
                "last_agent_message": final_answer
            }
        }),
    ];
    let mut content = String::new();
    for line in &lines {
        content.push_str(&line.to_string());
        content.push('\n');
    }
    fs::write(&path, content).unwrap();
    path
}

fn fix15_install_stallable_mock_herdr(sb: &Sandbox) {
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"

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
      prompt)
        target=$1 text=$2
        if [ -f "$state/prompt_stall.flag" ]; then
          printf '{"error":{"code":"agent_prompt_stalled","message":"simulated stalled ack"}}\n' >&2
          exit 1
        fi
        pane=$(jq -r --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0].pane_id // $t' "$state/agents.json")
        jq -cn --arg pane "$pane" --arg text "$text" '{pane: $pane, text: $text}' >>"$state/deliveries"
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(if .pane_id == $p then .state_change_seq = ((.state_change_seq // 0) + 1) | .agent_status = "working" else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true,"agent_status":"working"}}\n'
        ;;
      read)
        target=$1; shift
        if [ -f "$state/screen_${target}" ]; then
          cat "$state/screen_${target}"
        else
          printf '› \n'
        fi
        ;;
    esac
    ;;
  pane)
    sub=${2:-}; shift 2
    case "$sub" in
      get)
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"ws1"}}}\n' "$1"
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
    write_exec(&sb.bin_dir.join("herdr"), script);
}

#[test]
fn fix15_daemon_stop_drains_admitted_auto_result_and_blocks_new_mutations() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let sb = Sandbox::new();
    install_issue48_rich_mock_herdr(&sb);
    let sid_a = "11111111-2222-3333-4444-555555555551";
    let sid_b = "11111111-2222-3333-4444-555555555552";
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1",
                        "name": "web",
                        "agent": "claude",
                        "agent_status": "idle",
                        "cwd": "/tmp/web",
                        "tab_id": "t1",
                        "terminal_id": "term_p1",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-web"},
                        "tokens": {"name": "web"}
                    },
                    {
                        "pane_id": "w1:p2",
                        "name": "c1",
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": "/tmp/c1",
                        "tab_id": "t2",
                        "terminal_id": "term_p2",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": sid_a},
                        "tokens": {"name": "c1"}
                    },
                    {
                        "pane_id": "w1:p3",
                        "name": "c2",
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": "/tmp/c2",
                        "tab_id": "t3",
                        "terminal_id": "term_p3",
                        "state_change_seq": 1,
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": sid_b},
                        "tokens": {"name": "c2"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // Bootstrap SQLite workspace session & instances cleanly via `who`, then stop daemon.
    let p1_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        run_with_optional_stdin(&sb, &["who", "--json"], &p1_env, None)
            .status
            .success()
    );
    assert!(
        sb.cmd(&["daemon", "stop", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    // Seed two open `auto_result` tasks (A then B by `created_at ASC`) and matching completed
    // Codex transcripts on disk while the daemon is stopped.
    let now_ms = fix15_now_utc_ms();
    let ask_a = "ask-fix15-auto-a";
    let ask_b = "ask-fix15-auto-b";
    let marker_a = format!("[pat&mat send {ask_a}]");
    let marker_b = format!("[pat&mat send {ask_b}]");
    let path_a = fix15_write_codex_rollout(
        &sb.home_dir,
        "rollout-fix15-a.jsonl",
        sid_a,
        "/tmp/c1",
        "turn_fix15_a",
        &marker_a,
        "VERIFIED_FIX15_ANSWER_A",
    );
    let path_b = fix15_write_codex_rollout(
        &sb.home_dir,
        "rollout-fix15-b.jsonl",
        sid_b,
        "/tmp/c2",
        "turn_fix15_b",
        &marker_b,
        "VERIFIED_FIX15_ANSWER_B",
    );

    {
        let store = patmat_store::Store::open(&sb.state_dir, now_ms).unwrap();
        let conn = store.connection();
        let (sess_id, inst_a): (String, String) = conn
            .query_row(
                "SELECT session_id, instance_id FROM instances WHERE pane_id = 'w1:p2' AND ended_at IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let inst_b: String = conn
            .query_row(
                "SELECT instance_id FROM instances WHERE pane_id = 'w1:p3' AND ended_at IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();

        for (idx, (ask_id, op_id, inst_id, pane, name, cwd, sid, marker, tpath, created)) in [
            (
                ask_a,
                "op_fix15_auto_a",
                inst_a.as_str(),
                "w1:p2",
                "c1",
                "/tmp/c1",
                sid_a,
                marker_a.as_str(),
                path_a.to_string_lossy().into_owned(),
                now_ms,
            ),
            (
                ask_b,
                "op_fix15_auto_b",
                inst_b.as_str(),
                "w1:p3",
                "c2",
                "/tmp/c2",
                sid_b,
                marker_b.as_str(),
                path_b.to_string_lossy().into_owned(),
                now_ms + 10,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            conn.execute(
                "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at) \
                 VALUES(?1, 'mgr:cli:test', 'send_message', ?2, 'completed', ?3, NULL, ?4, ?4)",
                (op_id, format!("sha{idx}"), ask_id, created),
            )
            .unwrap();
            conn.execute(
                "INSERT INTO asks(id, operation_id, from_type, from_id, from_address, to_instance_id, to_session_id, to_pane_id, to_address, subject, subject_source, body, created_at, expires_at, execution, acceptance) \
                 VALUES(?1, ?2, 'management', 'mgr:cli:test', 'mgr:cli:test', ?3, ?4, ?5, ?6, 'Fix15Auto', 'explicit', 'compute', ?7, ?8, 'started', 'unverified')",
                (ask_id, op_id, inst_id, &sess_id, pane, name, created, created + 3_600_000),
            )
            .unwrap();
            conn.execute(
                "INSERT INTO deliveries(message_id, operation_id, message_kind, target_instance_id, state, started_at, finished_at) \
                 VALUES(?1, ?2, 'ask', ?3, 'delivered', ?4, ?4)",
                (ask_id, op_id, inst_id, created),
            )
            .unwrap();
            conn.execute(
                "INSERT INTO task_results_meta(ask_id, task_kind, result_mode, target_cwd, target_kind, target_name, codex_session_id, input_marker, transcript_path, transcript_baseline_offset, result_source, result_availability, updated_at) \
                 VALUES(?1, 'management_send', 'auto_result', ?2, 'codex', ?3, ?4, ?5, ?6, 0, 'none', 'pending', ?7)",
                (ask_id, cwd, name, sid, marker, tpath, created),
            )
            .unwrap();
        }
    }

    // Arm the one-shot barrier for candidate A before starting the daemon.
    let arm_path = sb.state_dir.join("test_barrier_auto_result.arm");
    let reached_path = sb.state_dir.join("test_barrier_auto_result.reached");
    let release_path = sb.state_dir.join("test_barrier_auto_result.release");
    fs::write(&arm_path, ask_a).unwrap();

    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let reached = fix15_wait_for_file(&reached_path, Duration::from_secs(5))
        .expect("auto-result-obs must reach barrier for candidate A");
    assert_eq!(reached, ask_a);

    // Initiate `daemon stop` while candidate A is parked inside its admitted `MutationGuard`.
    let (stop_done, stop_handle) = fix15_spawn_daemon_stop_thread(&sb);
    thread::sleep(Duration::from_millis(250));
    assert!(
        !stop_done.load(Ordering::SeqCst),
        "daemon stop MUST wait for already-admitted auto_result mutation instead of exiting mid-flight"
    );
    assert!(
        fix15_is_daemon_lock_held(&sb.state_dir),
        "daemon.lock MUST stay held while admitted auto_result mutation is draining"
    );

    // Release barrier: A commits cleanly, B is rejected by `try_enter_mutation()`, then daemon stops.
    fs::write(&release_path, "go").unwrap();
    let stop_out = stop_handle.join().unwrap();
    assert!(
        stop_out.status.success(),
        "daemon stop failed: stderr={}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    assert!(!sb.socket_path.exists());
    assert!(!fix15_is_daemon_lock_held(&sb.state_dir));

    // Verify A committed cleanly and B never started after stopping was set.
    let store = patmat_store::Store::open(&sb.state_dir, now_ms + 5_000).unwrap();
    let rec_a = store.get_ask_record(ask_a).unwrap().unwrap();
    let meta_a = rec_a.task_meta.expect("task_meta for A");
    assert!(
        meta_a.auto_result_saved_at.is_some(),
        "already-admitted auto_result candidate A must finish committing before daemon stop exits"
    );
    assert_eq!(
        meta_a.auto_result_body.as_deref(),
        Some("VERIFIED_FIX15_ANSWER_A")
    );

    let rec_b = store.get_ask_record(ask_b).unwrap().unwrap();
    let meta_b = rec_b.task_meta.expect("task_meta for B");
    assert!(
        meta_b.auto_result_saved_at.is_none(),
        "candidate B MUST NOT start or commit after daemon stopping was set"
    );
}

#[test]
fn fix15_daemon_stop_drains_admitted_parent_exit_monitor_and_startup_recovery() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    // Exercise BOTH background paths:
    // 1. `parent-exit-mon` (`test_parent_monitor_config.json` enabled, parent initially active)
    // 2. Startup `parent-exit-rec` (no monitor config, parent already marked ended in SQLite)
    for (mode, barrier_name, mark_parent_ended_before_start, enable_monitor_cfg) in [
        ("parent-exit-mon", "parent_exit_mon", false, true),
        ("parent-exit-rec", "parent_exit_rec", true, false),
    ] {
        let sb = Sandbox::new();
        install_issue48_rich_mock_herdr(&sb);
        fs::write(
            sb.mock_state.join("agents.json"),
            r#"{"result":{"agents":[
              {"pane_id":"w1:p1","name":"parent","agent":"claude","agent_status":"idle","cwd":"/tmp/p","tab_id":"t1","terminal_id":"term_p1","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-parent"},"tokens":{"name":"parent"}},
              {"pane_id":"w1:p2","name":"sub1","agent":"claude","agent_status":"idle","cwd":"/tmp/s1","tab_id":"tab-sub1","terminal_id":"term_p2","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-sub1"},"tokens":{"name":"sub1"}},
              {"pane_id":"w1:p3","name":"sub2","agent":"claude","agent_status":"idle","cwd":"/tmp/s2","tab_id":"tab-sub2","terminal_id":"term_p3","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-sub2"},"tokens":{"name":"sub2"}}
            ]}}"#,
        )
        .unwrap();

        let p1_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
        assert!(
            sb.cmd(&["daemon", "start", "--json"])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            run_with_optional_stdin(&sb, &["who", "--json"], &p1_env, None)
                .status
                .success()
        );
        assert!(
            sb.cmd(&["daemon", "stop", "--json"])
                .output()
                .unwrap()
                .status
                .success()
        );

        let now_ms = fix15_now_utc_ms();
        let (parent_id, sub1_id, sub2_id) = {
            let store = patmat_store::Store::open(&sb.state_dir, now_ms).unwrap();
            let conn = store.connection();
            let (sess_id, parent_id): (String, String) = conn
                .query_row(
                    "SELECT session_id, instance_id FROM instances WHERE pane_id = 'w1:p1' AND ended_at IS NULL",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            let sub1_id: String = conn
                .query_row(
                    "SELECT instance_id FROM instances WHERE pane_id = 'w1:p2' AND ended_at IS NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let sub2_id: String = conn
                .query_row(
                    "SELECT instance_id FROM instances WHERE pane_id = 'w1:p3' AND ended_at IS NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap();

            for (child_id, op_id, tab_id, ts) in [
                (&sub1_id, "op_fix15_spawn_sub1", "tab-sub1", now_ms),
                (&sub2_id, "op_fix15_spawn_sub2", "tab-sub2", now_ms + 1),
            ] {
                conn.execute(
                    "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at) \
                     VALUES(?1, ?2, 'spawn', '00', 'completed', NULL, NULL, ?3, ?3)",
                    (op_id, &parent_id, ts),
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO spawn_relations(child_instance_id, parent_instance_id, session_id, operation_id, created_tab_id, created_at, ended_at) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                    (child_id, &parent_id, &sess_id, op_id, tab_id, ts),
                )
                .unwrap();
            }

            if mark_parent_ended_before_start {
                conn.execute(
                    "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                    (now_ms + 5, &parent_id),
                )
                .unwrap();
            }
            (parent_id, sub1_id, sub2_id)
        };

        // Remove parent from live host roster so host probe confirms `ConfirmedExited`,
        // while BOTH owned sub-agents remain live on the host.
        fs::write(
            sb.mock_state.join("agents.json"),
            r#"{"result":{"agents":[
              {"pane_id":"w1:p2","name":"sub1","agent":"claude","agent_status":"idle","cwd":"/tmp/s1","tab_id":"tab-sub1","terminal_id":"term_p2","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-sub1"},"tokens":{"name":"sub1"}},
              {"pane_id":"w1:p3","name":"sub2","agent":"claude","agent_status":"idle","cwd":"/tmp/s2","tab_id":"tab-sub2","terminal_id":"term_p3","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-sub2"},"tokens":{"name":"sub2"}}
            ]}}"#,
        )
        .unwrap();

        if enable_monitor_cfg {
            fs::write(
                sb.state_dir.join("test_parent_monitor_config.json"),
                r#"{"poll_interval_ms": 40}"#,
            )
            .unwrap();
        }
        let arm_path = sb
            .state_dir
            .join(format!("test_barrier_{barrier_name}.arm"));
        let reached_path = sb
            .state_dir
            .join(format!("test_barrier_{barrier_name}.reached"));
        let release_path = sb
            .state_dir
            .join(format!("test_barrier_{barrier_name}.release"));
        fs::write(&arm_path, "").unwrap();
        let _ = fs::remove_file(sb.mock_state.join("herdr.log"));

        assert!(
            sb.cmd(&["daemon", "start", "--json"])
                .output()
                .unwrap()
                .status
                .success()
        );
        let admitted_child_id = fix15_wait_for_file(&reached_path, Duration::from_secs(5))
            .unwrap_or_else(|| panic!("{mode} must reach child cleanup barrier"));
        assert!(
            admitted_child_id == sub1_id || admitted_child_id == sub2_id,
            "{mode}: unexpected barrier child id {admitted_child_id}"
        );
        let (admitted_pane, admitted_tab, other_child_id, other_pane, other_tab) =
            if admitted_child_id == sub1_id {
                ("w1:p2", "tab-sub1", sub2_id.as_str(), "w1:p3", "tab-sub2")
            } else {
                ("w1:p3", "tab-sub2", sub1_id.as_str(), "w1:p2", "tab-sub1")
            };

        let (stop_done, stop_handle) = fix15_spawn_daemon_stop_thread(&sb);
        thread::sleep(Duration::from_millis(250));
        assert!(
            !stop_done.load(Ordering::SeqCst),
            "{mode}: daemon stop MUST wait for already-admitted parent-exit cleanup mutation"
        );
        assert!(
            fix15_is_daemon_lock_held(&sb.state_dir),
            "{mode}: daemon.lock MUST stay held while parent-exit cleanup drains"
        );

        fs::write(&release_path, "go").unwrap();
        let stop_out = stop_handle.join().unwrap();
        assert!(
            stop_out.status.success(),
            "{mode}: daemon stop failed: stderr={}",
            String::from_utf8_lossy(&stop_out.stderr)
        );
        assert!(!sb.socket_path.exists());
        assert!(!fix15_is_daemon_lock_held(&sb.state_dir));

        let herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
        assert!(
            herdr_log.contains(&format!("close {admitted_pane}"))
                || herdr_log.contains(&format!("close {admitted_tab}")),
            "{mode}: already-admitted child must complete host dismiss before exit; log=\n{herdr_log}"
        );
        assert!(
            !herdr_log.contains(&format!("close {other_pane}"))
                && !herdr_log.contains(&format!("close {other_tab}")),
            "{mode}: remaining child MUST NOT receive any host dismiss after stopping; log=\n{herdr_log}"
        );

        let store = patmat_store::Store::open(&sb.state_dir, now_ms + 5_000).unwrap();
        let parent_rec = store.get_instance(&parent_id).unwrap().unwrap();
        assert!(
            parent_rec.ended_at.is_some(),
            "{mode}: parent must be ended"
        );
        let admitted_rec = store.get_instance(&admitted_child_id).unwrap().unwrap();
        assert!(
            admitted_rec.ended_at.is_some(),
            "{mode}: already-admitted child must be finalized in SQLite before exit"
        );
        let other_rec = store.get_instance(other_child_id).unwrap().unwrap();
        assert!(
            other_rec.ended_at.is_none(),
            "{mode}: unstarted second child MUST remain un-mutated after stopping"
        );
    }
}

#[test]
fn fix15_daemon_stop_drains_admitted_verify_unknowns_and_blocks_next_item() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let sb = Sandbox::new();
    fix15_install_stallable_mock_herdr(&sb);
    seed_issue48_herdr_roster(&sb);

    // 1. Trigger two real `delivery_unknown` items (on `db`/`w1:p2` and `ops`/`w1:p3`) whose
    //    immediate auto-verification stays `pending` (seq not advanced, no marker on screen).
    let p1_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::write(sb.mock_state.join("prompt_stall.flag"), "1").unwrap();

    let unk1 = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", "Fix15Unk1", "--json"],
        &p1_env,
        Some("First unknown payload"),
    );
    assert_eq!(
        unk1.status.code(),
        Some(7),
        "expected delivery_unknown exit 7: stdout={} stderr={}",
        String::from_utf8_lossy(&unk1.stdout),
        String::from_utf8_lossy(&unk1.stderr)
    );
    let unk1_j: Value = serde_json::from_slice(&unk1.stdout).unwrap();
    let msg1 = unk1_j["error"]["request_id"]
        .as_str()
        .or_else(|| unk1_j["data"]["id"].as_str())
        .expect("msg1 request_id")
        .to_string();

    let unk2 = run_with_optional_stdin(
        &sb,
        &["ask", "ops", "-s", "Fix15Unk2", "--json"],
        &p1_env,
        Some("Second unknown payload"),
    );
    assert_eq!(
        unk2.status.code(),
        Some(7),
        "expected delivery_unknown exit 7: stdout={} stderr={}",
        String::from_utf8_lossy(&unk2.stdout),
        String::from_utf8_lossy(&unk2.stderr)
    );
    let unk2_j: Value = serde_json::from_slice(&unk2.stdout).unwrap();
    let msg2 = unk2_j["error"]["request_id"]
        .as_str()
        .or_else(|| unk2_j["data"]["id"].as_str())
        .expect("msg2 request_id")
        .to_string();

    assert!(
        sb.cmd(&["daemon", "stop", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    // 2. Prepare live host evidence (advanced `state_change_seq` + submitted marker above empty
    //    composer) for BOTH `w1:p2` and `w1:p3`, arm the `verify_unknowns` barrier, and restart.
    let _ = fs::remove_file(sb.mock_state.join("prompt_stall.flag"));
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
          {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","tab_id":"t1","terminal_id":"term_p1","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-web"},"tokens":{"name":"web","short":"前端"}},
          {"pane_id":"w1:p2","name":"db","agent":"claude","agent_status":"working","cwd":"/tmp/db","tab_id":"t2","terminal_id":"term_p2","state_change_seq":5,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-db"},"tokens":{"name":"db","short":"数据库"}},
          {"pane_id":"w1:p3","name":"ops","agent":"claude","agent_status":"working","cwd":"/tmp/ops","tab_id":"t3","terminal_id":"term_p3","state_change_seq":5,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-ops"},"tokens":{"name":"ops","short":"运维"}}
        ]}}"#,
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("screen_w1:p2"),
        format!("[pat&mat ask {msg1}]\nWorking on request...\n──────────────────────────\n› \n──────────────────────────\n"),
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("screen_w1:p3"),
        format!("[pat&mat ask {msg2}]\nWorking on request...\n──────────────────────────\n› \n──────────────────────────\n"),
    )
    .unwrap();

    let arm_path = sb.state_dir.join("test_barrier_verify_unknowns.arm");
    let reached_path = sb.state_dir.join("test_barrier_verify_unknowns.reached");
    let release_path = sb.state_dir.join("test_barrier_verify_unknowns.release");
    fs::write(&arm_path, "").unwrap();
    let _ = fs::remove_file(sb.mock_state.join("herdr.log"));

    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let admitted_msg = fix15_wait_for_file(&reached_path, Duration::from_secs(5))
        .expect("startup verify-unknowns thread must reach barrier");
    assert!(
        admitted_msg == msg1 || admitted_msg == msg2,
        "unexpected verify-unknowns message id {admitted_msg}"
    );
    let (other_msg, other_pane) = if admitted_msg == msg1 {
        (msg2.as_str(), "w1:p3")
    } else {
        (msg1.as_str(), "w1:p2")
    };

    let (stop_done, stop_handle) = fix15_spawn_daemon_stop_thread(&sb);
    thread::sleep(Duration::from_millis(250));
    assert!(
        !stop_done.load(Ordering::SeqCst),
        "daemon stop MUST wait for already-admitted verify-unknowns mutation"
    );
    assert!(
        fix15_is_daemon_lock_held(&sb.state_dir),
        "daemon.lock MUST remain held while verify-unknowns drains"
    );

    fs::write(&release_path, "go").unwrap();
    let stop_out = stop_handle.join().unwrap();
    assert!(
        stop_out.status.success(),
        "daemon stop failed: stderr={}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    assert!(!sb.socket_path.exists());
    assert!(!fix15_is_daemon_lock_held(&sb.state_dir));

    // Verify admitted item committed `auto_confirmed_received`, while second item was never probed
    // or updated after stopping was set.
    let herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    assert!(
        !herdr_log.contains(&format!("agent get {other_pane}"))
            && !herdr_log.contains(&format!("agent read {other_pane}")),
        "second unknown item MUST NOT trigger any host probe after stopping; log=\n{herdr_log}"
    );

    let store = patmat_store::Store::open(&sb.state_dir, fix15_now_utc_ms()).unwrap();
    let conn = store.connection();
    let admitted_state: String = conn
        .query_row(
            "SELECT resolution_state FROM delivery_resolutions WHERE message_id = ?1",
            [admitted_msg.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        admitted_state, "auto_confirmed_received",
        "already-admitted verify-unknowns item must finish DB update before daemon exit"
    );
    let other_state: String = conn
        .query_row(
            "SELECT resolution_state FROM delivery_resolutions WHERE message_id = ?1",
            [other_msg],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        other_state, "pending",
        "unadmitted second verify-unknowns item must remain pending after daemon stop"
    );
}

#[test]
fn fix15_shutdown_drain_timeout_logs_redacted_count_and_recovers_claimed_to_unknown() {
    use std::time::{Duration, Instant};

    let sb = Sandbox::new();
    install_issue48_rich_mock_herdr(&sb);
    // Start with `db` (`w1:p2`) working so `ask` enqueues cleanly without immediate host prompt.
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
          {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","tab_id":"t1","terminal_id":"term_p1","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-web"},"tokens":{"name":"web","short":"前端"}},
          {"pane_id":"w1:p2","name":"db","agent":"claude","agent_status":"working","cwd":"/tmp/db","tab_id":"t2","terminal_id":"term_p2","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-db"},"tokens":{"name":"db","short":"数据库"}}
        ]}}"#,
    )
    .unwrap();
    // Bound drain timeout to 250ms in this isolated test-mode sandbox to test timeout handling fast.
    fs::write(
        sb.state_dir.join("test_ipc_config.json"),
        r#"{"shutdown_drain_timeout_ms": 250}"#,
    )
    .unwrap();

    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let secret_body = "TOP_SECRET_FIX15_BODY_DO_NOT_LEAK_9911";
    let secret_subj = "SECRET_FIX15_SUBJ_8822";
    let p1_env = [("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")];
    let ask_out = run_with_optional_stdin(
        &sb,
        &["ask", "db", "-s", secret_subj, "--json"],
        &p1_env,
        Some(secret_body),
    );
    assert!(
        ask_out.status.success(),
        "queued ask failed: stderr={}",
        String::from_utf8_lossy(&ask_out.stderr)
    );
    let ask_j: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let ask_id = ask_j["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(ask_j["data"]["queue_state"], "queued");

    // Arm the post-claim barrier, then flip `db` to `idle` so the queue worker claims `ask_id`
    // (`state='sending'`, `claim_state='claimed'`) inside its `MutationGuard` and parks.
    let arm_path = sb.state_dir.join("test_barrier_queue_after_claim.arm");
    let reached_path = sb.state_dir.join("test_barrier_queue_after_claim.reached");
    fs::write(&arm_path, &ask_id).unwrap();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
          {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","tab_id":"t1","terminal_id":"term_p1","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-web"},"tokens":{"name":"web","short":"前端"}},
          {"pane_id":"w1:p2","name":"db","agent":"claude","agent_status":"idle","cwd":"/tmp/db","tab_id":"t2","terminal_id":"term_p2","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-db"},"tokens":{"name":"db","short":"数据库"}}
        ]}}"#,
    )
    .unwrap();

    let reached = fix15_wait_for_file(&reached_path, Duration::from_secs(5))
        .expect("queue worker must reach post-claim barrier");
    assert_eq!(reached, ask_id);

    // Do NOT release the barrier: `daemon stop` must hit the 250ms drain timeout, log ONLY the
    // redacted undrained count, and exit cleanly without forging completed or safe-unsent.
    let t0 = Instant::now();
    let stop_out = sb.cmd(&["daemon", "stop", "--json"]).output().unwrap();
    let stop_elapsed = t0.elapsed();
    assert!(
        stop_out.status.success(),
        "daemon stop must finish after drain timeout: stderr={}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    assert!(
        stop_elapsed >= Duration::from_millis(200) && stop_elapsed < Duration::from_secs(5),
        "expected drain timeout near 250ms, took {stop_elapsed:?}"
    );
    assert!(!sb.socket_path.exists());
    assert!(!fix15_is_daemon_lock_held(&sb.state_dir));

    // Verify strictly redacted logging in BOTH `daemon.log` and `service-state.json`.
    let daemon_log = fs::read_to_string(sb.state_dir.join("logs/daemon.log")).unwrap();
    let drain_line = daemon_log
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["method"] == "shutdown_drain_timeout")
        .unwrap_or_else(|| {
            panic!("expected shutdown_drain_timeout entry in daemon.log:\n{daemon_log}")
        });
    assert_eq!(drain_line["error_code"], "shutdown_drain_timeout");
    assert_eq!(drain_line["stage"], "daemon:undrained=1");
    assert!(drain_line["request_id"].is_null());

    let svc_state_raw = fs::read_to_string(sb.state_dir.join("service-state.json")).unwrap();
    let svc_state: Value = serde_json::from_str(&svc_state_raw).unwrap();
    assert_eq!(svc_state["last_error"]["code"], "shutdown_drain_timeout");
    assert!(
        svc_state["last_error"]["summary"]
            .as_str()
            .is_some_and(|s| s.contains("1 active mutation(s)")),
        "service-state last_error must report redacted undrained count: {svc_state}"
    );

    let state_dir_str = sb.state_dir.display().to_string();
    for (label, text) in [
        ("daemon.log", daemon_log.as_str()),
        ("service-state.json", svc_state_raw.as_str()),
    ] {
        assert!(!text.contains(secret_body), "{label} leaked body secret");
        assert!(!text.contains(secret_subj), "{label} leaked subject");
        assert!(!text.contains(&ask_id), "{label} leaked ask_id");
        assert!(
            !text.contains(&state_dir_str),
            "{label} leaked local state_dir path"
        );
    }

    // Restart daemon: the undrained claimed item MUST recover conservatively to `delivery_unknown`
    // (NEVER forged as `delivered` or `queued`/safe-unsent, and ZERO host prompt calls!).
    assert!(
        sb.cmd(&["daemon", "start", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let res_out = run_with_optional_stdin(&sb, &["result", &ask_id, "--json"], &p1_env, None);
    assert_eq!(
        res_out.status.code(),
        Some(7),
        "undrained claimed item must recover to delivery_unknown (exit 7): stdout={} stderr={}",
        String::from_utf8_lossy(&res_out.stdout),
        String::from_utf8_lossy(&res_out.stderr)
    );
    let res_j: Value = serde_json::from_slice(&res_out.stdout).unwrap();
    assert_eq!(res_j["data"]["delivery"], "unknown");
    assert_eq!(res_j["data"]["queue_state"], "delivery_unknown");
    assert_eq!(res_j["data"]["target_paused_reason"], "delivery_unknown");
    assert_eq!(
        count_deliveries(&sb),
        0,
        "recovered undrained claimed item must never be auto-resent"
    );
}
