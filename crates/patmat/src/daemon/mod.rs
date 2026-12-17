//! Resident daemon server: lifetime `flock`, stale-socket validation, bounded IPC worker
//! threads, same-UID handshake, periodic cleanup, and graceful shutdown (rulings Q1, Q4–Q10).

pub mod dsh;
pub mod handlers;
pub mod state;

use std::fs;
use std::io::{BufReader, BufWriter, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::ids::{IdKind, format_id, hex};
use patmat_host::process::HostExecEnv;
use patmat_proto::{
    FrameError, HelloParams, HelloResult, MAX_FRAME_BYTES, PROTO_VERSION, RpcError, RpcResponse,
    parse_request, read_frame, rpc_code, write_frame,
};
use patmat_store::Store;
use sha2::{Digest, Sha256};

const fn resolve_build_revision(raw: Option<&'static str>) -> &'static str {
    match raw {
        Some(rev) => {
            if rev.is_empty() {
                "unknown"
            } else {
                rev
            }
        }
        None => "unknown",
    }
}

/// Compile-time git revision embedded by `build.rs` (fallback `"unknown"`).
pub const BUILD_REVISION: &str = resolve_build_revision(option_env!("PATMAT_BUILD_REVISION"));

/// Stream a file through SHA-256 using a fixed 64 KiB buffer so hashing the executable never
/// allocates a multi-megabyte `Vec<u8>`.
fn sha256_file_hex(path: &std::path::Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(hex(&hasher.finalize()))
}

/// Cached immutable identity `(canonical_executable, sha256_hex)` of the currently running
/// `patmat-rs` binary, computed once so client and daemon identities are reported consistently.
pub fn current_binary_identity() -> (Option<String>, Option<String>) {
    static CACHED: OnceLock<(Option<String>, Option<String>)> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            let Ok(exe) = std::env::current_exe() else {
                return (None, None);
            };
            let canonical = fs::canonicalize(&exe).unwrap_or(exe);
            let exe_str = canonical.to_string_lossy().into_owned();
            let sha = sha256_file_hex(&canonical);
            (Some(exe_str), sha)
        })
        .clone()
}

use crate::daemon::state::{DaemonState, MAX_IPC_CONNECTIONS};
use crate::paths::{RuntimePaths, open_private_lock_file, set_private_umask};
use crate::sys::{
    FlockGuard, RedactedLogEntry, append_redacted_log, close_inherited_fds, now_utc_ms, random_16,
    verify_peer_credentials,
};

const HELLO_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_CONN_TIMEOUT: Duration = Duration::from_secs(60);
const DESKTOP_CONTROL_POLL_SLICE: Duration = Duration::from_millis(250);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

fn effective_idle_conn_timeout(#[allow(unused_variables)] paths: &RuntimePaths) -> Duration {
    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let cfg_path = paths.state_dir.join("test_ipc_config.json");
        if let Ok(raw) = fs::read_to_string(&cfg_path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(ms) = v.get("idle_timeout_ms").and_then(|x| x.as_u64()) {
                    return Duration::from_millis(ms.max(50));
                }
            }
        }
    }
    IDLE_CONN_TIMEOUT
}

enum DesktopControlPoll {
    Readable,
    Disconnected,
    Timeout,
}

fn poll_desktop_control_wait(
    fd: std::os::unix::io::RawFd,
    timeout: Duration,
) -> DesktopControlPoll {
    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return DesktopControlPoll::Disconnected;
        }
        if rc == 0 {
            return DesktopControlPoll::Timeout;
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            return DesktopControlPoll::Readable;
        }
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return DesktopControlPoll::Disconnected;
        }
        return DesktopControlPoll::Timeout;
    }
}

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_term_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    SIGNAL_STOP.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_term_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_term_signal as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

/// Scrub inherited terminal, coding-agent, and management caller identity variables directly
/// inside the foreground daemon process before spawning any worker threads (Issue #35 item 85;
/// Q4, Q28). Protects even direct `patmat daemon run` invocations launched from inside a
/// `herdr` pane or Herdr app terminal so the resident daemon never inherits caller identity.
fn scrub_daemon_inherited_env(test_mode: bool) {
    let prefixes = [
        "HERDR_",
        "HC_",
        "CODEX_",
        "CLAUDE_",
        "GEMINI_",
        "PATMAT_MANAGE_",
    ];
    let exact = [
        "CLAUDECODE",
        "DSH_HOME",
        "PATMAT_MCP_LOG",
        "PATMAT_BIN",
        "TERM_PROGRAM",
        "TERM_SESSION_ID",
    ];
    let keys_to_remove: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .filter(|k| {
            if test_mode && matches!(k.as_str(), "PATMAT_TEST_MODE" | "PATMAT_STATE_DIR" | "PATMAT_SOCKET" | "PATMAT_CONFIG_DIR" | "MOCK_STATE") {
                return false;
            }
            prefixes.iter().any(|p| k.starts_with(p)) || exact.contains(&k.as_str())
        })
        .collect();
    for key in keys_to_remove {
        // SAFETY: Called once at the very beginning of `run_foreground()` while the daemon process
        // is strictly single-threaded (before binding the socket or spawning any worker threads).
        unsafe {
            std::env::remove_var(&key);
        }
    }
}

/// Run the daemon in the foreground until graceful stop or fatal error (rulings Q4, Q7, Q9).
pub fn run_foreground() -> Result<(), PatmatError> {
    // Close any inherited FDs >= 3 immediately after exec (before opening daemon.lock, SQLite, or
    // the listener socket) so callers waiting on pipe EOF can never hang on the resident daemon.
    close_inherited_fds();
    set_private_umask();
    install_signal_handlers();

    let paths = RuntimePaths::resolve()?;
    // Issue #35 item 85: scrub any inherited terminal/agent identity variables BEFORE spawning
    // any threads or invoking host adapters, even when launched directly via `patmat daemon run`.
    scrub_daemon_inherited_env(paths.test_mode);
    paths.ensure_private_dirs()?;

    // 1. Acquire permanent lifetime `daemon.lock` (never unlinked, rulings Q7).
    let lock_file = open_private_lock_file(&paths.daemon_lock, paths.uid)?;
    let _daemon_lock = match FlockGuard::try_lock_exclusive(lock_file)? {
        Some(guard) => guard,
        None => {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!(
                    "another patmat daemon already holds {}",
                    paths.daemon_lock.display()
                ),
            )
            .with_stage("daemon"));
        }
    };

    // 2. Open and migrate SQLite before binding the socket (rulings Q9).
    let started_at_ms = now_utc_ms();
    let mut store = Store::open(&paths.state_dir, started_at_ms)?;
    // Run startup cleanup with configured `[retention]` policy (Issue #33); invalid config falls
    // back to safe defaults with a redacted warning without blocking daemon startup (rulings Q10).
    let daemon_log = paths.log_dir.join("daemon.log");
    let (startup_cfg, cfg_warn) = handlers::card::load_patmat_config_or_warn(&paths);
    if cfg_warn.is_some() {
        append_redacted_log(
            &daemon_log,
            true,
            &RedactedLogEntry {
                direction: "internal",
                method: "cleanup_config",
                request_id: None,
                operation_id: None,
                host: None,
                stage: Some("config"),
                error_code: Some(ErrorCode::InvalidArgument.as_str()),
                duration_ms: None,
                byte_count: None,
            },
        );
    }
    store.set_retention_policy(startup_cfg.retention.clone());
    if let Err(err) = store.run_cleanup_with_policy(started_at_ms, &startup_cfg.retention) {
        append_redacted_log(
            &daemon_log,
            true,
            &RedactedLogEntry {
                direction: "internal",
                method: "cleanup",
                request_id: None,
                operation_id: None,
                host: None,
                stage: Some("store"),
                error_code: Some(err.code.as_str()),
                duration_ms: None,
                byte_count: None,
            },
        );
    }

    // 3. Validate runtime directory and remove a stale socket ONLY after holding daemon.lock
    //    and confirming no listener answers (rulings Q7).
    paths.verify_socket_path_safe()?;
    if paths.socket_path.exists() {
        match UnixStream::connect(&paths.socket_path) {
            Ok(_) => {
                // Live listener despite lock — never unlink!
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!(
                        "socket {} is already accepting connections",
                        paths.socket_path.display()
                    ),
                )
                .with_stage("daemon"));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(&paths.socket_path).map_err(|rm_err| {
                    PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!(
                            "failed to remove stale socket {}: {rm_err}",
                            paths.socket_path.display()
                        ),
                    )
                    .with_stage("daemon")
                })?;
            }
            Err(e) => {
                // Never unlink on EACCES or unexpected errors (rulings Q7).
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!(
                        "cannot probe existing socket {}: {e}",
                        paths.socket_path.display()
                    ),
                )
                .with_stage("daemon"));
            }
        }
    }

    // 4. Resolve host binaries from the daemon's sanitized environment (rulings Q4).
    let startup_path = std::env::var("PATH").unwrap_or_default();
    let home = std::env::var("HOME").ok();
    let mock_state = if paths.test_mode {
        std::env::var("MOCK_STATE").ok()
    } else {
        None
    };
    let exec_env =
        HostExecEnv::resolve(&startup_path, home.as_deref(), mock_state, !paths.test_mode);

    // Pre-compute immutable binary identity before binding the listener socket so the first
    // `hello` handshake (bounded by Q5's 2s `HELLO_TIMEOUT`) never stalls on executable I/O or
    // SHA-256 hashing under CPU/disk contention.
    let _ = current_binary_identity();

    // 5. Bind listener socket with mode 0600 (rulings Q6, Q9 step 8).
    let listener = UnixListener::bind(&paths.socket_path).map_err(|e| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to bind {}: {e}", paths.socket_path.display()),
        )
        .with_stage("daemon")
    })?;
    fs::set_permissions(&paths.socket_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        let _ = fs::remove_file(&paths.socket_path);
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to chmod 0600 {}: {e}", paths.socket_path.display()),
        )
        .with_stage("daemon")
    })?;
    listener.set_nonblocking(true).map_err(|e| {
        let _ = fs::remove_file(&paths.socket_path);
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to configure listener: {e}"),
        )
        .with_stage("daemon")
    })?;

    let daemon_id = format_id(IdKind::Daemon, random_16());
    let state = Arc::new(DaemonState::new(
        daemon_id,
        started_at_ms,
        paths.clone(),
        store,
        exec_env,
    ));

    append_redacted_log(
        &daemon_log,
        true,
        &RedactedLogEntry {
            direction: "internal",
            method: "daemon_start",
            request_id: None,
            operation_id: None,
            host: None,
            stage: Some("daemon"),
            error_code: None,
            duration_ms: None,
            byte_count: None,
        },
    );

    let mut last_cleanup = Instant::now();
    let mut last_selftest_prune = Instant::now();

    // 6. Accept loop: non-blocking poll so SIGTERM/SIGINT and `daemon_stop` wake cleanly.
    while !state.is_stopping() && !SIGNAL_STOP.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let prev = state.active_connections.fetch_add(1, Ordering::SeqCst);
                if prev >= MAX_IPC_CONNECTIONS {
                    state.active_connections.fetch_sub(1, Ordering::SeqCst);
                    let busy = RpcResponse::err(
                        serde_json::Value::Null,
                        RpcError::application(
                            &PatmatError::new(
                                ErrorCode::Busy,
                                "daemon connection capacity exhausted; retry shortly",
                            )
                            .with_stage("ipc"),
                        ),
                    );
                    let mut w = BufWriter::new(stream);
                    if let Ok(bytes) = serde_json::to_vec(&busy) {
                        let _ = write_frame(&mut w, &bytes);
                    }
                    continue;
                }
                let st = Arc::clone(&state);
                let log_path = daemon_log.clone();
                if thread::Builder::new()
                    .name("ipc-worker".into())
                    .spawn(move || {
                        handle_connection(st, stream, &log_path);
                    })
                    .is_err()
                {
                    state.active_connections.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if last_cleanup.elapsed() >= CLEANUP_INTERVAL {
                    let (cleanup_cfg, cfg_warn) =
                        handlers::card::load_patmat_config_or_warn(&state.paths);
                    if cfg_warn.is_some() {
                        append_redacted_log(
                            &daemon_log,
                            true,
                            &RedactedLogEntry {
                                direction: "internal",
                                method: "cleanup_config",
                                request_id: None,
                                operation_id: None,
                                host: None,
                                stage: Some("config"),
                                error_code: Some(ErrorCode::InvalidArgument.as_str()),
                                duration_ms: None,
                                byte_count: None,
                            },
                        );
                    }
                    let mut store = state.store();
                    store.set_retention_policy(cleanup_cfg.retention.clone());
                    let _ = store.run_cleanup_with_policy(now_utc_ms(), &cleanup_cfg.retention);
                    drop(store);
                    last_cleanup = Instant::now();
                }
                if last_selftest_prune.elapsed() >= Duration::from_secs(2) {
                    state.dsh.prune_inactive_runs(&state);
                    last_selftest_prune = Instant::now();
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(25));
            }
        }
    }

    // 7. Graceful shutdown: mark stopping (wakes all waiters immediately), drain active mutations
    //    within 60s and let woken waiters emit `daemon_stopping` (up to 2s), remove only our socket.
    state.request_stop();
    state.dsh.shutdown_all(&state);
    let drain_deadline = Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
    while state.active_mutations.load(Ordering::SeqCst) > 0 && Instant::now() < drain_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let waiter_deadline = Instant::now() + Duration::from_secs(2);
    while state.active_waiters.load(Ordering::SeqCst) > 0 && Instant::now() < waiter_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    drop(listener);
    if paths.verify_socket_path_safe().is_ok() {
        let _ = fs::remove_file(&paths.socket_path);
    }
    append_redacted_log(
        &daemon_log,
        true,
        &RedactedLogEntry {
            direction: "internal",
            method: "daemon_stop",
            request_id: None,
            operation_id: None,
            host: None,
            stage: Some("daemon"),
            error_code: None,
            duration_ms: None,
            byte_count: None,
        },
    );
    Ok(())
}

struct ConnGuard {
    state: Arc<DaemonState>,
    ipc_conn_id: u64,
}
impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(mgmt_conn_id) = self.state.management.on_ipc_disconnect(self.ipc_conn_id) {
            let mut store = self.state.store();
            let _ = store.close_management_connection(&mgmt_conn_id, now_utc_ms());
        }
        self.state.dsh.prune_inactive_runs(&self.state);
        self.state.active_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

fn handle_connection(state: Arc<DaemonState>, stream: UnixStream, daemon_log: &std::path::Path) {
    let ipc_conn_id = state.next_ipc_conn_id.fetch_add(1, Ordering::Relaxed);
    let _guard = ConnGuard {
        state: Arc::clone(&state),
        ipc_conn_id,
    };
    let _ = stream.set_nonblocking(false);

    // 1. Authenticate peer UID BEFORE exchanging application data (rulings Q5).
    let peer = match verify_peer_credentials(&stream, state.paths.uid) {
        Ok(c) => c,
        Err(err) => {
            append_redacted_log(
                daemon_log,
                true,
                &RedactedLogEntry {
                    direction: "in",
                    method: "peer_auth",
                    request_id: None,
                    operation_id: None,
                    host: None,
                    stage: Some("ipc"),
                    error_code: Some(err.code.as_str()),
                    duration_ms: None,
                    byte_count: None,
                },
            );
            return;
        }
    };

    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut writer = BufWriter::new(writer_stream);

    // 2. First request MUST be `hello` within 2s (rulings Q5).
    let _ = reader.get_ref().set_read_timeout(Some(HELLO_TIMEOUT));
    let _ = writer.get_ref().set_write_timeout(Some(HELLO_TIMEOUT));

    let hello_frame = match read_frame(&mut reader, MAX_FRAME_BYTES) {
        Ok(Some(f)) => f,
        Ok(None) => return,
        Err(FrameError::TooLarge { limit }) => {
            let resp = RpcResponse::err(
                serde_json::Value::Null,
                RpcError::new(
                    rpc_code::FRAME_TOO_LARGE,
                    format!("frame exceeds {limit} bytes"),
                ),
            );
            send_response(&mut writer, &resp);
            return;
        }
        Err(_) => return,
    };

    let hello_req = match parse_request(&hello_frame) {
        Ok(r) => r,
        Err(resp) => {
            send_response(&mut writer, &resp);
            return;
        }
    };

    if hello_req.method != "hello" {
        let resp = RpcResponse::err(
            hello_req.id,
            RpcError::new(rpc_code::INVALID_REQUEST, "first request must be hello"),
        );
        send_response(&mut writer, &resp);
        return;
    }

    let hello_params: HelloParams = match serde_json::from_value(hello_req.params) {
        Ok(p) => p,
        Err(e) => {
            let resp = RpcResponse::err(
                hello_req.id,
                RpcError::new(
                    rpc_code::INVALID_PARAMS,
                    format!("invalid hello params: {e}"),
                ),
            );
            send_response(&mut writer, &resp);
            return;
        }
    };

    if hello_params.proto != PROTO_VERSION {
        let resp = RpcResponse::err(
            hello_req.id,
            RpcError {
                code: rpc_code::PROTOCOL_MISMATCH,
                message: format!(
                    "client protocol {}, daemon protocol {}. Restart the daemon with the matching installation.",
                    hello_params.proto, PROTO_VERSION
                ),
                data: Some(serde_json::json!({
                    "client_proto": hello_params.proto,
                    "daemon_proto": PROTO_VERSION,
                    "daemon_pid": state.pid,
                })),
            },
        );
        send_response(&mut writer, &resp);
        return;
    }

    let schema_version = state.store().schema_version();
    let (daemon_executable, daemon_binary_sha256) = current_binary_identity();
    let hello_res = HelloResult {
        proto: PROTO_VERSION,
        daemon_version: VERSION.to_string(),
        schema_version,
        daemon_id: state.daemon_id.clone(),
        pid: state.pid,
        max_frame_bytes: MAX_FRAME_BYTES,
        build_revision: Some(BUILD_REVISION.to_string()),
        daemon_executable,
        daemon_binary_sha256,
        capabilities: patmat_proto::DAEMON_CAPABILITIES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    let ok_hello = RpcResponse::ok(
        hello_req.id,
        serde_json::to_value(hello_res).unwrap_or(serde_json::Value::Null),
    );
    if !send_response(&mut writer, &ok_hello) {
        return;
    }

    // 3. Process subsequent requests on this connection (one outstanding request at a time).
    let idle_timeout = effective_idle_conn_timeout(&state.paths);
    let _ = reader.get_ref().set_read_timeout(Some(idle_timeout));
    let _ = writer.get_ref().set_write_timeout(Some(idle_timeout));

    loop {
        // Registered Desktop MCP control connections remain live across idle periods (rulings Q22),
        // while still waking promptly for incoming keepalive `ping`s, peer EOF/disconnect, or
        // daemon shutdown. Non-desktop connections retain the Q5 60s idle timeout.
        if reader.buffer().is_empty() && state.management.is_desktop_control_conn(ipc_conn_id) {
            let poll_slice = idle_timeout.min(DESKTOP_CONTROL_POLL_SLICE);
            loop {
                if state.is_stopping() {
                    return;
                }
                match poll_desktop_control_wait(reader.get_ref().as_raw_fd(), poll_slice) {
                    DesktopControlPoll::Readable => break,
                    DesktopControlPoll::Disconnected => return,
                    DesktopControlPoll::Timeout => continue,
                }
            }
        }
        let frame = match read_frame(&mut reader, MAX_FRAME_BYTES) {
            Ok(Some(f)) => f,
            Ok(None) => return,
            Err(FrameError::TooLarge { limit }) => {
                let resp = RpcResponse::err(
                    serde_json::Value::Null,
                    RpcError::new(
                        rpc_code::FRAME_TOO_LARGE,
                        format!("frame exceeds {limit} bytes"),
                    ),
                );
                send_response(&mut writer, &resp);
                return;
            }
            Err(_) => return,
        };

        let start = Instant::now();
        let byte_count = frame.len();
        let req = match parse_request(&frame) {
            Ok(r) => r,
            Err(resp) => {
                if !send_response(&mut writer, &resp) {
                    return;
                }
                continue;
            }
        };
        let method_name = req.method.clone();
        let is_dsh_launch = method_name == "selftest"
            && req.params.get("action").and_then(serde_json::Value::as_str) == Some("dsh_launch");
        let peer_fd = reader.get_ref().as_raw_fd();
        let resp = handlers::dispatch(
            &state,
            hello_params.client_kind,
            ipc_conn_id,
            peer,
            peer_fd,
            req,
        );
        #[cfg(feature = "test-support")]
        if is_dsh_launch
            && resp.error.is_none()
            && state.paths.test_mode
            && dsh::lifecycle::consume_test_fault_drop_ipc_after_publish(&state.paths.state_dir)
        {
            return;
        }
        #[cfg(not(feature = "test-support"))]
        let _ = is_dsh_launch;
        let err_code = resp
            .error
            .as_ref()
            .and_then(|e| e.data.as_ref())
            .and_then(|d| d.get("code"))
            .and_then(|c| c.as_str())
            .map(str::to_string);

        if err_code.is_some() {
            append_redacted_log(
                daemon_log,
                true,
                &RedactedLogEntry {
                    direction: "out",
                    method: &method_name,
                    request_id: None,
                    operation_id: None,
                    host: None,
                    stage: Some("ipc"),
                    error_code: err_code.as_deref(),
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    byte_count: Some(byte_count),
                },
            );
        }

        if !send_response(&mut writer, &resp) {
            return;
        }
        if method_name == "daemon_stop" {
            return;
        }
    }
}

fn send_response(writer: &mut BufWriter<UnixStream>, resp: &RpcResponse) -> bool {
    let Ok(bytes) = serde_json::to_vec(resp) else {
        return false;
    };
    write_frame(writer, &bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn sha256_file_hex_streams_identically_to_in_memory_digest() {
        let dir = TempDir::new().unwrap();
        for (name, data) in [
            ("empty.bin", Vec::new()),
            ("small.bin", b"patmat-binary-identity".to_vec()),
            (
                "multichunk.bin",
                (0..(64 * 1024 * 3 + 137))
                    .map(|i| (i % 251) as u8)
                    .collect::<Vec<u8>>(),
            ),
        ] {
            let path = dir.path().join(name);
            fs::write(&path, &data).unwrap();
            let expected = hex(&Sha256::digest(&data));
            assert_eq!(sha256_file_hex(&path).as_deref(), Some(expected.as_str()));
        }
        assert!(sha256_file_hex(&dir.path().join("missing.bin")).is_none());

        let (exe, sha) = current_binary_identity();
        let exe_path = exe.expect("current_exe should resolve");
        let expected = sha256_file_hex(std::path::Path::new(&exe_path));
        assert_eq!(sha, expected);
        assert_eq!(sha.as_deref().map(str::len), Some(64));
    }
}
