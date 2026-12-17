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
    assert!(!st_doc["data"]["wake_operations"].as_array().unwrap().is_empty());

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
    assert!(!sb.socket_path.exists(), "daemon status must never wake daemon");
    let sp_doc: Value = serde_json::from_slice(&st_paused.stdout).unwrap();
    assert_eq!(sp_doc["ok"], false);
    assert_eq!(sp_doc["error"]["code"], "daemon_unavailable");
    assert_eq!(sp_doc["data"]["state"], "paused_by_manual_stop");
    assert_eq!(sp_doc["data"]["paused_by_manual_stop"], true);
    assert_eq!(sp_doc["data"]["preserved_exec_handles"], 1);
    assert!(!sp_doc["data"]["repair_guidance"].as_array().unwrap().is_empty());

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
    assert!(!ready_id.is_empty(), "foreground daemon run did not become ready");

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
    let st1: Value =
        serde_json::from_slice(&sb.cmd(&["daemon", "status", "--json"]).output().unwrap().stdout)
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
            &sb.cmd(&["daemon", "status", "--json"]).output().unwrap().stdout,
        )
        .unwrap();
        if st["data"]["active_waiters"] == 1 {
            saw_waiter = true;
            break;
        }
        thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(saw_waiter, "daemon should report active_waiters == 1 while waiting");

    let _ = waiter.0.kill();
    let _ = waiter.0.wait();

    let mut released = false;
    for _ in 0..60 {
        let st: Value = serde_json::from_slice(
            &sb.cmd(&["daemon", "status", "--json"]).output().unwrap().stdout,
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
