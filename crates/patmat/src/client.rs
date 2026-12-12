//! Thin IPC client with serialized on-demand daemon startup (`spawn.lock`), environment
//! allowlist scrubbing, same-UID verification, and explicit no-fallback errors (rulings Q4–Q7).

use std::fs::OpenOptions;
use std::io::{BufReader, BufWriter};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_proto::{
    ClientKind, DaemonStatusResult, HelloParams, HelloResult, MAX_FRAME_BYTES, PROTO_VERSION,
    RpcRequest, RpcResponse, read_frame, rpc_code, write_frame,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::paths::{RuntimePaths, open_private_lock_file};
use crate::sys::{FlockGuard, verify_peer_credentials};

const STARTUP_DEADLINE: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const HELLO_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Daemon startup environment allowlist (rulings Q4).
const DAEMON_ENV_ALLOWLIST: &[&str] = &[
    "HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR",
];

/// An authenticated IPC connection to the local per-user daemon.
pub struct DaemonClient {
    reader: BufReader<UnixStream>,
    writer: BufWriter<UnixStream>,
    hello: HelloResult,
    next_id: u64,
}

impl DaemonClient {
    /// Connect to an already-running daemon without starting one (`status`, `stop`, `doctor --no-start`).
    pub fn connect_existing(paths: &RuntimePaths, kind: ClientKind) -> Result<Self, PatmatError> {
        paths.verify_socket_path_safe()?;
        let stream =
            UnixStream::connect(&paths.socket_path).map_err(|_| daemon_unavailable(paths))?;
        Self::handshake(stream, paths.uid, kind)
    }

    /// Connect to the daemon, automatically starting it on demand under `spawn.lock` if absent
    /// (rulings Q4, Q7). Never falls back to direct host calls.
    pub fn connect_or_start(paths: &RuntimePaths, kind: ClientKind) -> Result<Self, PatmatError> {
        // 1. Fast path: try connecting and completing hello.
        if paths.socket_path.exists() {
            paths.verify_socket_path_safe()?;
            match UnixStream::connect(&paths.socket_path) {
                Ok(stream) => return Self::handshake(stream, paths.uid, kind),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(_) => return Err(daemon_unavailable(paths)),
            }
        }

        // 2. Ensure private directories and acquire `spawn.lock` exclusively (rulings Q7).
        paths.ensure_private_dirs()?;
        let spawn_lock_file = open_private_lock_file(&paths.spawn_lock, paths.uid)?;
        let _spawn_guard = FlockGuard::lock_exclusive_blocking(spawn_lock_file)?;

        // 3. Reconnect and repeat hello under `spawn.lock` in case a peer just started it.
        if paths.socket_path.exists() {
            paths.verify_socket_path_safe()?;
            match UnixStream::connect(&paths.socket_path) {
                Ok(stream) => return Self::handshake(stream, paths.uid, kind),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(_) => return Err(daemon_unavailable(paths)),
            }
        }

        // 4. Start exactly one detached daemon with scrubbed environment (rulings Q4).
        spawn_detached_daemon(paths)?;

        // 5. Poll readiness every 50 ms until the 5-second deadline (rulings Q7).
        let deadline = Instant::now() + STARTUP_DEADLINE;
        loop {
            if paths.socket_path.exists() {
                paths.verify_socket_path_safe()?;
                match UnixStream::connect(&paths.socket_path) {
                    Ok(stream) => return Self::handshake(stream, paths.uid, kind),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                        ) => {}
                    Err(_) => return Err(daemon_unavailable(paths)),
                }
            }
            if Instant::now() >= deadline {
                return Err(daemon_unavailable(paths));
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn handshake(
        stream: UnixStream,
        expected_uid: u32,
        kind: ClientKind,
    ) -> Result<Self, PatmatError> {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(HELLO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HELLO_TIMEOUT));

        // Verify peer UID before exchanging application data (rulings Q5).
        verify_peer_credentials(&stream, expected_uid)?;

        let writer_stream = stream.try_clone().map_err(|e| {
            PatmatError::new(ErrorCode::IpcError, format!("socket clone failed: {e}"))
                .with_stage("ipc")
        })?;
        let mut client = DaemonClient {
            reader: BufReader::new(stream),
            writer: BufWriter::new(writer_stream),
            hello: HelloResult {
                proto: 0,
                daemon_version: String::new(),
                schema_version: 0,
                daemon_id: String::new(),
                pid: 0,
                max_frame_bytes: MAX_FRAME_BYTES,
            },
            next_id: 1,
        };

        let hello_params = HelloParams {
            proto: PROTO_VERSION,
            client_version: VERSION.to_string(),
            client_kind: kind,
        };
        let hello: HelloResult = client.call_with_timeout("hello", &hello_params, HELLO_TIMEOUT)?;
        if hello.proto != PROTO_VERSION {
            return Err(PatmatError::new(
                ErrorCode::ProtocolMismatch,
                format!(
                    "client protocol {}, daemon protocol {}.",
                    PROTO_VERSION, hello.proto
                ),
            )
            .with_stage("ipc")
            .with_next_step("Restart the daemon with the matching installation."));
        }
        client.hello = hello;
        Ok(client)
    }

    pub fn hello(&self) -> &HelloResult {
        &self.hello
    }

    pub fn call<P: Serialize, R: DeserializeOwned>(
        &mut self,
        method: &str,
        params: &P,
    ) -> Result<R, PatmatError> {
        self.call_with_timeout(method, params, DEFAULT_CALL_TIMEOUT)
    }

    pub fn call_with_timeout<P: Serialize, R: DeserializeOwned>(
        &mut self,
        method: &str,
        params: &P,
        timeout: Duration,
    ) -> Result<R, PatmatError> {
        let _ = self.reader.get_ref().set_read_timeout(Some(timeout));
        let _ = self.writer.get_ref().set_write_timeout(Some(timeout));

        let id = self.next_id;
        self.next_id += 1;

        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: Value::from(id),
            method: method.to_string(),
            params: serde_json::to_value(params).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, format!("serialize params: {e}"))
            })?,
        };
        let encoded = serde_json::to_vec(&req).map_err(|e| {
            PatmatError::new(ErrorCode::InternalError, format!("encode request: {e}"))
        })?;
        if encoded.len() > MAX_FRAME_BYTES {
            return Err(PatmatError::new(
                ErrorCode::MessageTooLarge,
                format!("IPC request exceeds {MAX_FRAME_BYTES} bytes"),
            )
            .with_stage("ipc"));
        }
        write_frame(&mut self.writer, &encoded).map_err(|e| {
            PatmatError::new(ErrorCode::IpcError, format!("IPC write failed: {e}"))
                .with_stage("ipc")
        })?;

        let frame = read_frame(&mut self.reader, MAX_FRAME_BYTES)
            .map_err(|e| {
                PatmatError::new(ErrorCode::IpcError, format!("IPC read failed: {e}"))
                    .with_stage("ipc")
            })?
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::IpcError,
                    "daemon closed the IPC connection before answering",
                )
                .with_stage("ipc")
            })?;

        let resp: RpcResponse = serde_json::from_slice(&frame).map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("invalid IPC response JSON: {e}"),
            )
            .with_stage("ipc")
        })?;

        if let Some(err) = resp.error {
            if err.code == rpc_code::PROTOCOL_MISMATCH {
                return Err(PatmatError::new(ErrorCode::ProtocolMismatch, err.message)
                    .with_stage("ipc")
                    .with_next_step("Restart the daemon with the matching installation."));
            }
            return Err(err.into_patmat_error());
        }

        let val = resp.result.unwrap_or(Value::Null);
        serde_json::from_value(val).map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("unexpected IPC result shape: {e}"),
            )
            .with_stage("ipc")
        })
    }

    pub fn daemon_status(&mut self) -> Result<DaemonStatusResult, PatmatError> {
        self.call("daemon_status", &serde_json::json!({}))
    }

    pub fn daemon_stop(&mut self) -> Result<Value, PatmatError> {
        self.call("daemon_stop", &serde_json::json!({}))
    }
}

/// Spawn the current `patmat-rs` binary as a detached daemon with `setsid`, `cwd=/`, null
/// stdin/stdout, stderr redirected to the private daemon log, and an allowlisted environment
/// (explicitly scrubbing all `HERDR_*`, `HC_*`, `CODEX_*`, `CLAUDE_*`, `GEMINI_*`, `DSH_HOME`,
/// `PATMAT_MCP_LOG`, `PATMAT_BIN`, etc. per rulings Q4).
fn spawn_detached_daemon(paths: &RuntimePaths) -> Result<(), PatmatError> {
    let exe = std::env::current_exe().map_err(|e| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("cannot resolve current executable: {e}"),
        )
        .with_stage("daemon")
    })?;

    let log_path = paths.log_dir.join("daemon-stderr.log");
    let stderr_file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&log_path)
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("cannot open daemon log {}: {e}", log_path.display()),
            )
            .with_stage("daemon")
        })?;

    let mut cmd = Command::new(exe);
    cmd.args(["daemon", "run"]);
    cmd.current_dir("/");
    cmd.env_clear();

    for &key in DAEMON_ENV_ALLOWLIST {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    // Isolated test overrides are forwarded ONLY in `test-support` isolated test mode (rulings Q4, Q6).
    #[cfg(feature = "test-support")]
    if paths.test_mode {
        cmd.env("PATMAT_TEST_MODE", "1");
        cmd.env("PATMAT_STATE_DIR", &paths.state_dir);
        cmd.env("PATMAT_SOCKET", &paths.socket_path);
        if let Ok(ms) = std::env::var("MOCK_STATE") {
            cmd.env("MOCK_STATE", ms);
        }
    }

    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::from(stderr_file));

    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    cmd.spawn().map_err(|e| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to start patmat daemon: {e}"),
        )
        .with_stage("daemon")
    })?;

    Ok(())
}

pub fn daemon_unavailable(paths: &RuntimePaths) -> PatmatError {
    PatmatError::new(
        ErrorCode::DaemonUnavailable,
        format!(
            "cannot reach the patmat daemon at {}.",
            paths.socket_path.display()
        ),
    )
    .with_stage("daemon")
    .with_next_step("Run patmat doctor --no-start, then patmat daemon run to diagnose.")
}

/// Wait until `daemon.lock` is no longer held (used by `patmat daemon stop` / `restart`, rulings Q7).
pub fn wait_for_daemon_lock_release(
    paths: &RuntimePaths,
    timeout: Duration,
) -> Result<(), PatmatError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(file) = open_private_lock_file(&paths.daemon_lock, paths.uid) {
            if let Ok(Some(_guard)) = FlockGuard::try_lock_exclusive(file) {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                "timed out waiting for patmat daemon to release daemon.lock",
            )
            .with_stage("daemon"));
        }
        thread::sleep(Duration::from_millis(25));
    }
}
