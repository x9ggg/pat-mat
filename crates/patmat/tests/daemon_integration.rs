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

    // Create a pipe whose write-end does NOT have FD_CLOEXEC set, simulating a shell or
    // multi-threaded caller leaking an extra FD >= 3 into `patmat-rs who`, which then
    // auto-starts the detached `patmat-rs daemon run` process.
    let mut fds = [0 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let read_fd = fds[0];
    let write_fd = fds[1];
    // Explicitly ensure write_fd is NOT FD_CLOEXEC so the child inherits it across exec.
    unsafe {
        let flags = libc::fcntl(write_fd, libc::F_GETFD);
        assert!(flags >= 0);
        assert_eq!(
            libc::fcntl(write_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC),
            0
        );
    }

    let mut cmd = sb.cmd(&["who", "--json"]);
    cmd.env("HERDR_ENV", "1").env("HERDR_PANE_ID", "w1:p1");
    unsafe {
        cmd.pre_exec(move || {
            // Child closes only the read end; it inherits write_fd (>= 3) across exec and
            // passes it through to `spawn_detached_daemon`.
            libc::close(read_fd);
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
        .tempdir_in("/private/tmp")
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
