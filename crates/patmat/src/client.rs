//! Thin IPC client with serialized on-demand daemon startup (`spawn.lock`), environment
//! allowlist scrubbing, same-UID verification, and explicit no-fallback errors (rulings Q4–Q7).

use std::fs::OpenOptions;
use std::io::{BufReader, BufWriter};
use std::net::Shutdown;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::service::{DaemonStartMode, DaemonStopReason};
use patmat_proto::{
    ClientKind, DaemonStatusResult, DaemonStopParams, FrameError, HelloParams, HelloResult,
    MAX_FRAME_BYTES, PROTO_VERSION, RpcRequest, RpcResponse, capability, read_frame_cancellable,
    rpc_code, write_frame,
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
pub(crate) const DAEMON_ENV_ALLOWLIST: &[&str] = &[
    "HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR",
];

/// Cancellation token allowing a caller (e.g. MCP `notifications/cancelled` or client disconnect)
/// to abort a blocked IPC wait cleanly and shut down the socket so the daemon releases its waiter.
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    stream: Arc<Mutex<Option<UnixStream>>>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(s) = self
            .stream
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            let _ = s.shutdown(Shutdown::Both);
        }
    }

    fn bind_stream(&self, s: Option<UnixStream>) {
        let mut guard = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        *guard = s;
        if self.is_cancelled() {
            if let Some(ref stream) = *guard {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}

struct StreamBindGuard<'a>(&'a CancelToken);
impl Drop for StreamBindGuard<'_> {
    fn drop(&mut self) {
        self.0.bind_stream(None);
    }
}

/// Outcome of a cancellable IPC call, distinguishing user/client interruption from normal errors.
pub enum CancellableCall<R> {
    Ok(R),
    Err(PatmatError),
    Cancelled,
}

enum RichCancellableCall<R> {
    Ok(R),
    Err(PatmatError, Option<Value>),
    Cancelled,
}

/// An authenticated IPC connection to the local per-user daemon.
pub struct DaemonClient {
    reader: BufReader<UnixStream>,
    writer: BufWriter<UnixStream>,
    hello: HelloResult,
    next_id: u64,
}

impl DaemonClient {
    /// Connect to an already-running daemon without starting one or creating any runtime
    /// directories or lock files (`status`, `stop`, `doctor --no-start`).
    pub fn connect_existing(paths: &RuntimePaths, kind: ClientKind) -> Result<Self, PatmatError> {
        if !paths.verify_existing_socket_path_safe()? {
            return Err(daemon_unavailable(paths));
        }
        let stream =
            UnixStream::connect(&paths.socket_path).map_err(|_| daemon_unavailable(paths))?;
        Self::handshake(stream, paths.uid, kind)
    }

    /// Connect to the daemon, automatically starting it on demand under `spawn.lock` if absent
    /// (rulings Q4, Q7). Never falls back to direct host calls.
    pub fn connect_or_start(paths: &RuntimePaths, kind: ClientKind) -> Result<Self, PatmatError> {
        let (client, _) = Self::connect_or_start_with_mode(paths, kind, DaemonStartMode::OnDemand)?;
        Ok(client)
    }

    /// Explicitly start the daemon (`patmat daemon start`) under `spawn.lock`.
    /// Returns `(client, already_running)`.
    pub fn start_explicit(
        paths: &RuntimePaths,
        kind: ClientKind,
    ) -> Result<(Self, bool), PatmatError> {
        Self::connect_or_start_with_mode(paths, kind, DaemonStartMode::ExplicitStart)
    }

    fn connect_or_start_with_mode(
        paths: &RuntimePaths,
        kind: ClientKind,
        start_mode: DaemonStartMode,
    ) -> Result<(Self, bool), PatmatError> {
        // 1. Fast path: try connecting and completing hello.
        if paths.socket_path.exists() {
            paths.verify_socket_path_safe()?;
            match UnixStream::connect(&paths.socket_path) {
                Ok(stream) => return Ok((Self::handshake(stream, paths.uid, kind)?, true)),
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
                Ok(stream) => return Ok((Self::handshake(stream, paths.uid, kind)?, true)),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(_) => return Err(daemon_unavailable(paths)),
            }
        }

        // 4. Start exactly one detached daemon with scrubbed environment (rulings Q4).
        spawn_detached_daemon(paths, start_mode)?;

        // 5. Poll readiness every 50 ms until the 5-second deadline (rulings Q7).
        let client = Self::poll_ready_after_spawn(paths, kind)?;
        Ok((client, false))
    }

    /// Serialized single-dispatcher restart / upgrade handoff (`patmat daemon restart`):
    /// holds `spawn.lock` across stop, `daemon.lock` release, respawn, and `hello` readiness so
    /// concurrent clients can NEVER observe or spawn a second overlapping dispatcher.
    pub fn restart_handoff(
        paths: &RuntimePaths,
        kind: ClientKind,
        stop_timeout: Duration,
    ) -> Result<(Self, Option<String>), PatmatError> {
        paths.ensure_private_dirs()?;
        paths.verify_socket_path_safe()?;
        let spawn_lock_file = open_private_lock_file(&paths.spawn_lock, paths.uid)?;
        let _spawn_guard = FlockGuard::lock_exclusive_blocking(spawn_lock_file)?;

        let mut stopped_id = None;
        if paths.socket_path.exists() {
            if let Ok(stream) = UnixStream::connect(&paths.socket_path) {
                if let Ok(mut old) = Self::handshake(stream, paths.uid, kind) {
                    stopped_id = Some(old.hello().daemon_id.clone());
                    old.daemon_stop_with_reason(DaemonStopReason::RestartHandoff)?;
                    drop(old);
                    wait_for_daemon_lock_release(paths, stop_timeout)?;
                }
            }
        } else {
            // Ensure any exiting daemon releasing daemon.lock finishes before respawn.
            let _ = wait_for_daemon_lock_release(paths, Duration::from_secs(2));
        }

        spawn_detached_daemon(paths, DaemonStartMode::Restart)?;
        let client = Self::poll_ready_after_spawn(paths, kind)?;
        Ok((client, stopped_id))
    }

    fn poll_ready_after_spawn(
        paths: &RuntimePaths,
        kind: ClientKind,
    ) -> Result<Self, PatmatError> {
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
                build_revision: None,
                daemon_executable: None,
                daemon_binary_sha256: None,
                capabilities: Vec::new(),
            },
            next_id: 1,
        };

        let hello_params = HelloParams {
            proto: PROTO_VERSION,
            client_version: VERSION.to_string(),
            client_kind: kind,
            // Omitted on the wire when empty so Phase 1 daemons (`deny_unknown_fields`) accept
            // the handshake cleanly; new features gate on `hello.capabilities` before calling.
            capabilities: Vec::new(),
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

    /// Returns true if the connected daemon advertised `cap` during `hello`.
    #[allow(dead_code)]
    pub fn supports_capability(&self, cap: &str) -> bool {
        self.hello.supports(cap)
    }

    /// Fail closed with `DaemonCapabilityUnsupported` (exit 12) when the connected daemon does
    /// not advertise `cap`. Callers must invoke this before sending any RPC or field that depends
    /// on new daemon behavior so unsupported fields are never silently dropped on an older daemon.
    pub fn require_capability(&self, cap: &str, feature: &str) -> Result<(), PatmatError> {
        self.hello.require_capability(cap, feature)
    }

    /// Perform an RPC call only after confirming the daemon advertises every required capability.
    #[allow(dead_code)]
    pub fn call_with_capabilities<P: Serialize, R: DeserializeOwned>(
        &mut self,
        required_caps: &[&str],
        feature: &str,
        method: &str,
        params: &P,
    ) -> Result<R, PatmatError> {
        self.hello.require_all(required_caps, feature)?;
        self.call(method, params)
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
        match self.call_cancellable_inner(method, params, timeout, None, || false) {
            RichCancellableCall::Ok(r) => Ok(r),
            RichCancellableCall::Err(e, _) => Err(e),
            RichCancellableCall::Cancelled => Err(PatmatError::new(
                ErrorCode::IpcError,
                "IPC request interrupted",
            )
            .with_stage("ipc")),
        }
    }

    /// Execute an RPC call and preserve any extra JSON payload attached to an application
    /// `RpcError.data` (e.g. `pending_item` for `PendingSlotOccupied`, Issue #40 AC1).
    pub fn call_with_timeout_rich<P: Serialize, R: DeserializeOwned>(
        &mut self,
        method: &str,
        params: &P,
        timeout: Duration,
    ) -> Result<R, (PatmatError, Option<Value>)> {
        match self.call_cancellable_inner(method, params, timeout, None, || false) {
            RichCancellableCall::Ok(r) => Ok(r),
            RichCancellableCall::Err(e, data) => Err((e, data)),
            RichCancellableCall::Cancelled => Err((
                PatmatError::new(ErrorCode::IpcError, "IPC request interrupted").with_stage("ipc"),
                None,
            )),
        }
    }

    pub fn call_cancellable<P: Serialize, R: DeserializeOwned>(
        &mut self,
        method: &str,
        params: &P,
        timeout: Duration,
        cancel: Option<&CancelToken>,
        is_interrupted: impl Fn() -> bool,
    ) -> CancellableCall<R> {
        match self.call_cancellable_inner(method, params, timeout, cancel, is_interrupted) {
            RichCancellableCall::Ok(r) => CancellableCall::Ok(r),
            RichCancellableCall::Err(e, _) => CancellableCall::Err(e),
            RichCancellableCall::Cancelled => CancellableCall::Cancelled,
        }
    }

    fn call_cancellable_inner<P: Serialize, R: DeserializeOwned>(
        &mut self,
        method: &str,
        params: &P,
        timeout: Duration,
        cancel: Option<&CancelToken>,
        is_interrupted: impl Fn() -> bool,
    ) -> RichCancellableCall<R> {
        let _ = self.reader.get_ref().set_read_timeout(Some(timeout));
        let _ = self.writer.get_ref().set_write_timeout(Some(timeout));

        let id = self.next_id;
        self.next_id += 1;

        let params_val = match serde_json::to_value(params) {
            Ok(v) => v,
            Err(e) => {
                return RichCancellableCall::Err(
                    PatmatError::new(ErrorCode::InternalError, format!("serialize params: {e}")),
                    None,
                );
            }
        };
        let req = RpcRequest {
            jsonrpc: "2.0".into(),
            id: Value::from(id),
            method: method.to_string(),
            params: params_val,
        };
        let encoded = match serde_json::to_vec(&req) {
            Ok(b) => b,
            Err(e) => {
                return RichCancellableCall::Err(
                    PatmatError::new(ErrorCode::InternalError, format!("encode request: {e}")),
                    None,
                );
            }
        };
        if encoded.len() > MAX_FRAME_BYTES {
            return RichCancellableCall::Err(
                PatmatError::new(
                    ErrorCode::MessageTooLarge,
                    format!("IPC request exceeds {MAX_FRAME_BYTES} bytes"),
                )
                .with_stage("ipc"),
                None,
            );
        }

        let _bind_guard = cancel.map(|c| {
            c.bind_stream(self.reader.get_ref().try_clone().ok());
            StreamBindGuard(c)
        });
        if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
            return RichCancellableCall::Cancelled;
        }

        if let Err(e) = write_frame(&mut self.writer, &encoded) {
            if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
                return RichCancellableCall::Cancelled;
            }
            return RichCancellableCall::Err(
                PatmatError::new(ErrorCode::IpcError, format!("IPC write failed: {e}"))
                    .with_stage("ipc"),
                None,
            );
        }

        let frame = match read_frame_cancellable(&mut self.reader, MAX_FRAME_BYTES, || {
            cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted()
        }) {
            Ok(Some(f)) => f,
            Ok(None) => {
                if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
                    return RichCancellableCall::Cancelled;
                }
                return RichCancellableCall::Err(
                    PatmatError::new(
                        ErrorCode::IpcError,
                        "daemon closed the IPC connection before answering",
                    )
                    .with_stage("ipc"),
                    None,
                );
            }
            Err(FrameError::Io(e))
                if e.kind() == std::io::ErrorKind::Interrupted
                    || cancel.is_some_and(CancelToken::is_cancelled)
                    || is_interrupted() =>
            {
                if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
                    return RichCancellableCall::Cancelled;
                }
                return RichCancellableCall::Err(
                    PatmatError::new(ErrorCode::IpcError, format!("IPC read failed: {e}"))
                        .with_stage("ipc"),
                    None,
                );
            }
            Err(e) => {
                if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
                    return RichCancellableCall::Cancelled;
                }
                return RichCancellableCall::Err(
                    PatmatError::new(ErrorCode::IpcError, format!("IPC read failed: {e}"))
                        .with_stage("ipc"),
                    None,
                );
            }
        };

        let resp: RpcResponse = match serde_json::from_slice(&frame) {
            Ok(r) => r,
            Err(e) => {
                return RichCancellableCall::Err(
                    PatmatError::new(
                        ErrorCode::IpcError,
                        format!("invalid IPC response JSON: {e}"),
                    )
                    .with_stage("ipc"),
                    None,
                );
            }
        };

        if let Some(err) = resp.error {
            if err.code == rpc_code::PROTOCOL_MISMATCH {
                return RichCancellableCall::Err(
                    PatmatError::new(ErrorCode::ProtocolMismatch, err.message)
                        .with_stage("ipc")
                        .with_next_step("Restart the daemon with the matching installation."),
                    err.data,
                );
            }
            let raw_data = err.data.clone();
            return RichCancellableCall::Err(err.into_patmat_error(), raw_data);
        }

        let val = resp.result.unwrap_or(Value::Null);
        match serde_json::from_value(val) {
            Ok(r) => RichCancellableCall::Ok(r),
            Err(e) => RichCancellableCall::Err(
                PatmatError::new(
                    ErrorCode::IpcError,
                    format!("unexpected IPC result shape: {e}"),
                )
                .with_stage("ipc"),
                None,
            ),
        }
    }

    pub fn daemon_status(&mut self) -> Result<DaemonStatusResult, PatmatError> {
        self.call("daemon_status", &serde_json::json!({}))
    }

    pub fn daemon_stop(&mut self) -> Result<Value, PatmatError> {
        self.daemon_stop_with_reason(DaemonStopReason::ManualStop)
    }

    pub fn daemon_stop_with_reason(
        &mut self,
        reason: DaemonStopReason,
    ) -> Result<Value, PatmatError> {
        if self.supports_capability(capability::SERVICE_LIFECYCLE_V1) {
            self.call(
                "daemon_stop",
                &DaemonStopParams {
                    reason: Some(reason),
                },
            )
        } else {
            self.call("daemon_stop", &serde_json::json!({}))
        }
    }
}

/// Spawn the current `patmat-rs` binary as a detached daemon with `setsid`, `cwd=/`, null
/// stdin/stdout, stderr redirected to the private daemon log, and an allowlisted environment
/// (explicitly scrubbing all `HERDR_*`, `HC_*`, `CODEX_*`, `CLAUDE_*`, `GEMINI_*`, `DSH_HOME`,
/// `PATMAT_MCP_LOG`, `PATMAT_BIN`, etc. per rulings Q4).
fn spawn_detached_daemon(
    paths: &RuntimePaths,
    start_mode: DaemonStartMode,
) -> Result<(), PatmatError> {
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
    cmd.args(["daemon", "run", "--start-mode", start_mode.as_str()]);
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
        cmd.env("PATMAT_CONFIG_DIR", &paths.config_dir);
        if let Ok(sdir) = std::env::var("PATMAT_SERVICE_DIR") {
            cmd.env("PATMAT_SERVICE_DIR", sdir);
        }
        if let Ok(sess) = std::env::var("PATMAT_LOGIN_SESSION_ID") {
            cmd.env("PATMAT_LOGIN_SESSION_ID", sess);
        }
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
