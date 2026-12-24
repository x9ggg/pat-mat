//! Resident daemon server: lifetime `flock`, stale-socket validation, bounded IPC worker
//! threads, same-UID handshake, periodic cleanup, and graceful shutdown (rulings Q1, Q4–Q10).

pub mod auto_result;
pub mod dsh;
pub mod handlers;
pub mod http;
pub mod notifications;
pub mod queue;
pub mod reattach;
pub mod relay;
pub mod state;

use std::fs;
use std::io::{BufReader, BufWriter, Read};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::ids::{IdKind, format_id, hex};
use patmat_core::service::{
    DaemonStartMode, DaemonStopReason, LastDaemonError, ServiceLifecycleRecord, ServiceRunState,
};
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

use crate::client::DAEMON_ENV_ALLOWLIST;
use crate::daemon::reattach::ExecutionReattachRegistry;
use crate::daemon::state::{DaemonState, MAX_IPC_CONNECTIONS, QueueResumeGateState};
use crate::paths::{RuntimePaths, open_private_lock_file, set_private_umask};
use crate::service::{QueueResumeGateStore, ServiceStateStore, current_login_session_id};
use crate::sys::{
    FlockGuard, LocalIpcListener, LocalIpcStream, RedactedLogEntry, append_redacted_log,
    close_inherited_fds, ipc_stream_raw_handle, now_utc_ms, random_16, verify_peer_credentials,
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

fn effective_shutdown_drain_timeout(#[allow(unused_variables)] paths: &RuntimePaths) -> Duration {
    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let cfg_path = paths.state_dir.join("test_ipc_config.json");
        if let Ok(raw) = fs::read_to_string(&cfg_path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(ms) = v.get("shutdown_drain_timeout_ms").and_then(|x| x.as_u64()) {
                    return Duration::from_millis(ms.clamp(50, 60_000));
                }
            }
        }
    }
    SHUTDOWN_DRAIN_TIMEOUT
}

enum DesktopControlPoll {
    Readable,
    Disconnected,
    Timeout,
}

#[cfg(unix)]
fn poll_desktop_control_wait(stream: &LocalIpcStream, timeout: Duration) -> DesktopControlPoll {
    let fd = stream.as_raw_fd();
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

#[cfg(windows)]
fn poll_desktop_control_wait(stream: &LocalIpcStream, timeout: Duration) -> DesktopControlPoll {
    match stream.poll_readable(timeout) {
        patmat::transport_windows::WindowsPipePoll::Readable => DesktopControlPoll::Readable,
        patmat::transport_windows::WindowsPipePoll::Disconnected => {
            DesktopControlPoll::Disconnected
        }
        patmat::transport_windows::WindowsPipePoll::Timeout => DesktopControlPoll::Timeout,
    }
}

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_term_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    SIGNAL_STOP.store(false, Ordering::SeqCst);
    #[cfg(unix)]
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
    #[cfg(windows)]
    patmat::sys_windows::install_ctrl_c_handler(&SIGNAL_STOP);
}

/// Startup options for `patmat daemon run` (foreground debug, login auto-start, on-demand,
/// explicit start, restart handoff, and service-manager restart suppression; ADR 0009, Q23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaemonRunOptions {
    pub start_mode: DaemonStartMode,
    /// Set by service-manager supervision restarts so manual `daemon stop` suppresses immediate
    /// relaunch within the same login session.
    pub service_restart: bool,
}

impl Default for DaemonRunOptions {
    fn default() -> Self {
        Self {
            start_mode: DaemonStartMode::ForegroundDebug,
            service_restart: false,
        }
    }
}

fn env_key_matches_allowlist(key: &str, allowlist: &[&str], case_insensitive: bool) -> bool {
    if case_insensitive {
        allowlist
            .iter()
            .any(|allowed| key.eq_ignore_ascii_case(allowed))
    } else {
        allowlist.contains(&key)
    }
}

fn should_keep_daemon_env_key(
    key: &str,
    #[allow(unused_variables)] test_mode: bool,
    case_insensitive: bool,
) -> bool {
    const EXTRA_XDG_ALLOWLIST: &[&str] = &["XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"];
    #[cfg(feature = "test-support")]
    const TEST_MODE_ALLOWLIST: &[&str] = &[
        "PATMAT_TEST_MODE",
        "PATMAT_STATE_DIR",
        "PATMAT_SOCKET",
        "PATMAT_CONFIG_DIR",
        "PATMAT_SERVICE_DIR",
        "PATMAT_LOGIN_SESSION_ID",
        "MOCK_STATE",
    ];

    #[cfg(target_os = "linux")]
    let keep_linux = env_key_matches_allowlist(
        key,
        crate::client::LINUX_DAEMON_SESSION_ENV_ALLOWLIST,
        case_insensitive,
    );
    #[cfg(not(target_os = "linux"))]
    let keep_linux = false;

    let keep_base = env_key_matches_allowlist(key, DAEMON_ENV_ALLOWLIST, case_insensitive)
        || env_key_matches_allowlist(key, EXTRA_XDG_ALLOWLIST, case_insensitive)
        || keep_linux;
    #[cfg(feature = "test-support")]
    let keep_test =
        test_mode && env_key_matches_allowlist(key, TEST_MODE_ALLOWLIST, case_insensitive);
    #[cfg(not(feature = "test-support"))]
    let keep_test = false;

    keep_base || keep_test
}

/// Scrub inherited starter terminal / agent identity environment variables while single-threaded
/// at daemon entry so `patmat daemon run` (foreground debug or service-manager launch) isolates
/// starter terminal identity identically to `spawn_detached_daemon` (Issue #35 item 85, Issue #47 AC1, rulings Q4).
fn scrub_starter_identity_env(test_mode: bool) {
    let case_insensitive = cfg!(windows);
    let keys: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .collect();
    for key in keys {
        if !should_keep_daemon_env_key(key.as_str(), test_mode, case_insensitive) {
            // SAFETY: invoked at daemon startup BEFORE any worker threads are spawned.
            unsafe {
                std::env::remove_var(&key);
            }
        }
    }
}

fn is_daemon_service_error(code: &str) -> bool {
    matches!(
        code,
        "daemon_unavailable"
            | "daemon_stopping"
            | "ipc_error"
            | "internal_error"
            | "host_unavailable"
            | "store_error"
            | "schema_too_new"
            | "auth_denied"
            | "protocol_mismatch"
    )
}
/// Run the daemon in the foreground until graceful stop or fatal error (rulings Q4, Q7, Q9).
#[allow(dead_code)]
pub fn run_foreground() -> Result<(), PatmatError> {
    run_foreground_with_options(DaemonRunOptions::default())
}

/// Run the daemon in the foreground with explicit lifecycle options (Issue #47 AC1 & AC2).
pub fn run_foreground_with_options(opts: DaemonRunOptions) -> Result<(), PatmatError> {
    // Close any inherited FDs >= 3 immediately after exec (before opening daemon.lock, SQLite, or
    // the listener socket) so callers waiting on pipe EOF can never hang on the resident daemon.
    close_inherited_fds();
    set_private_umask();
    install_signal_handlers();

    let paths = RuntimePaths::resolve()?;
    // Isolate starter terminal/agent identity unconditionally before spawning any thread
    // (Issue #35 item 85, Issue #47 AC1, rulings Q4).
    scrub_starter_identity_env(paths.test_mode);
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

    // 1b. Enforce single-dispatcher generation & manual-stop suppression policy (ADR 0009, Q23).
    let prev_record = ServiceStateStore::load_readonly(&paths).ok().flatten();
    let login_session_id = current_login_session_id(paths.test_mode);
    let daemon_log = paths.log_dir.join("daemon.log");

    if let Some(ref prev) = prev_record {
        let suppress = (opts.service_restart
            && prev.should_suppress_service_restart(login_session_id.as_deref()))
            || (opts.start_mode == DaemonStartMode::LoginAutostart
                && !prev.should_allow_login_autostart(login_session_id.as_deref()));
        if suppress {
            append_redacted_log(
                &daemon_log,
                true,
                &RedactedLogEntry {
                    direction: "internal",
                    method: "daemon_start_suppressed",
                    request_id: None,
                    operation_id: None,
                    host: None,
                    stage: Some("daemon"),
                    error_code: None,
                    duration_ms: None,
                    byte_count: None,
                },
            );
            // Exit 0 cleanly so launchd (`SuccessfulExit=false`) and systemd (`Restart=on-failure`)
            // do NOT relaunch after manual `patmat daemon stop`.
            return Ok(());
        }
    }

    let generation = prev_record
        .as_ref()
        .map_or(1, ServiceLifecycleRecord::next_generation);

    // 2. Open and migrate SQLite before binding the socket (rulings Q9).
    let started_at_ms = now_utc_ms();
    let mut initial_last_error: Option<LastDaemonError> = None;
    if prev_record
        .as_ref()
        .is_some_and(|r| r.state == ServiceRunState::Running)
    {
        initial_last_error = Some(LastDaemonError::redacted(
            started_at_ms,
            "daemon_crash_recovered",
            Some("daemon".to_string()),
            Some("startup_recovery".to_string()),
            "previous daemon process exited uncleanly; recovered single-dispatcher lock",
            Some(
                "Run `patmat doctor --no-start` or inspect daemon logs if crashes recur."
                    .to_string(),
            ),
        ));
    }

    let mut store = Store::open(&paths.state_dir, started_at_ms)?;
    // Run startup cleanup with configured `[retention]` policy (Issue #33); invalid config falls
    // back to safe defaults with a redacted warning without blocking daemon startup (rulings Q10).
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
        initial_last_error = Some(LastDaemonError::redacted(
            started_at_ms,
            err.code.as_str(),
            Some("store".to_string()),
            Some("cleanup".to_string()),
            "startup retention cleanup reported an error",
            Some("Run `patmat doctor --no-start` to inspect store health.".to_string()),
        ));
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

    // 2b. Load persisted pre-reinstall queue pause gate (NEVER auto-cleared on startup/re-login!).
    //     Distinguish absent gate (`Ok(None)`) vs read/parse/permission/size failure (`Err`):
    //     any load failure enters `QueueResumeGateState::LoadFailed`, failing closed (`Some(None)`)
    //     to forbid ALL queued dispatch until repaired (FIX-05.4).
    //     Cross-service-switch execution handle reconciliation runs right after `DaemonState::new`
    //     so detached `dsh` ACP bridges can reattach with live host/process/session/turn checks
    //     BEFORE binding the IPC socket or resuming target queues (ADR 0009, #45, #47).
    let (queue_resume_gate_state, gate_load_error) = match QueueResumeGateStore::load_readonly(
        &paths.state_dir,
        paths.uid,
    ) {
        Ok(Some(gate)) => (QueueResumeGateState::Loaded(gate), None),
        Ok(None) => (QueueResumeGateState::None, None),
        Err(reason) => {
            append_redacted_log(
                &daemon_log,
                true,
                &RedactedLogEntry {
                    direction: "internal",
                    method: "load_queue_resume_gate",
                    request_id: None,
                    operation_id: None,
                    host: None,
                    stage: Some("daemon"),
                    error_code: Some(ErrorCode::DaemonUnavailable.as_str()),
                    duration_ms: None,
                    byte_count: None,
                },
            );
            let err_rec = LastDaemonError::redacted(
                    now_utc_ms(),
                    ErrorCode::DaemonUnavailable.as_str(),
                    Some("daemon".to_string()),
                    Some("load_queue_resume_gate".to_string()),
                    "queue-resume-gate.json failed to load or validate; failing closed and pausing all queued dispatch until repaired",
                    Some(
                        "Inspect or repair queue-resume-gate.json permissions/JSON, then run `patmat daemon resume-queue --dry-run`."
                            .to_string(),
                    ),
                );
            (QueueResumeGateState::LoadFailed { reason }, Some(err_rec))
        }
    };

    // 3. Validate runtime directory and remove a stale socket ONLY after holding daemon.lock
    //    and confirming no listener answers (rulings Q7).
    paths.verify_socket_path_safe()?;
    if paths.socket_path.exists() {
        match LocalIpcStream::connect(&paths.socket_path) {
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
    let (binary_path, binary_sha256) = current_binary_identity();

    let daemon_id = format_id(IdKind::Daemon, random_16());
    let startup_last_error = gate_load_error.or_else(|| initial_last_error.clone());
    let state = Arc::new(
        DaemonState::new(
            daemon_id.clone(),
            started_at_ms,
            paths.clone(),
            store,
            exec_env,
        )
        .with_lifecycle_context(
            generation,
            opts.start_mode,
            login_session_id.clone(),
            startup_last_error,
            queue_resume_gate_state,
            Vec::new(),
        ),
    );
    state.queue.attach(Arc::downgrade(&state));
    let reattach_decisions =
        state
            .dsh
            .reconcile_and_reattach_on_startup(&state, generation, started_at_ms);
    state.set_reattach_decisions(reattach_decisions);
    state.queue.resume_unpaused_targets(&state);
    auto_result::start_auto_result_observer(Arc::clone(&state));
    handlers::manage_close::start_parent_exit_monitor(Arc::clone(&state));
    handlers::manage_close::reconcile_ended_parents_on_startup(Arc::clone(&state));
    let discovery_observer = match handlers::manage::start_discovery_observer(Arc::clone(&state)) {
        Ok(observer) => observer,
        Err(err) => {
            state.request_stop_with_reason(DaemonStopReason::CrashOrUnclean);
            state.dsh.notify_reply_queues();
            let _ = state.wait_for_active_mutations_drain(effective_shutdown_drain_timeout(&paths));
            state.dsh.shutdown_all(&state);
            let _ = ExecutionReattachRegistry::detach_surviving_on_stop(
                &paths,
                state.generation,
                now_utc_ms(),
            );
            return Err(err);
        }
    };

    // 4b. Initialize optional host-permitted private file-relay & loopback-only HTTP entry BEFORE
    //     binding the primary IPC socket so `relay.json`, `loopback.token`, and `loopback.addr`
    //     are guaranteed published the instant `patmat daemon start` succeeds.
    let relay_handle = match relay::start_private_relay_server(
        Arc::clone(&state),
        startup_cfg.relay.clone(),
        daemon_log.clone(),
    ) {
        Ok(h) => h,
        Err(err) => {
            state.record_last_error(LastDaemonError::redacted(
                now_utc_ms(),
                err.code.as_str(),
                Some("relay".to_string()),
                Some("relay_start".to_string()),
                "private file-relay failed to start and remains disabled",
                Some(
                    "Check `[relay]` settings and runtime directory permissions (`0700`)."
                        .to_string(),
                ),
            ));
            append_redacted_log(
                &daemon_log,
                true,
                &RedactedLogEntry {
                    direction: "internal",
                    method: "relay_start",
                    request_id: None,
                    operation_id: None,
                    host: None,
                    stage: Some("relay"),
                    error_code: Some(err.code.as_str()),
                    duration_ms: None,
                    byte_count: None,
                },
            );
            None
        }
    };

    let http_handle = match http::start_loopback_http_server(
        Arc::clone(&state),
        startup_cfg.network.clone(),
        daemon_log.clone(),
    ) {
        Ok(h) => h,
        Err(err) => {
            state.record_last_error(LastDaemonError::redacted(
                now_utc_ms(),
                err.code.as_str(),
                Some("loopback_http".to_string()),
                Some("loopback_http_start".to_string()),
                "loopback HTTP entry failed to start and remains disabled",
                Some(
                    "Check `[network]` loopback bind address and runtime directory permissions."
                        .to_string(),
                ),
            ));
            append_redacted_log(
                &daemon_log,
                true,
                &RedactedLogEntry {
                    direction: "internal",
                    method: "loopback_http_start",
                    request_id: None,
                    operation_id: None,
                    host: None,
                    stage: Some("loopback_http"),
                    error_code: Some(err.code.as_str()),
                    duration_ms: None,
                    byte_count: None,
                },
            );
            None
        }
    };

    // 5. Bind listener socket/pipe with owner-only permissions (rulings Q6, Q9 step 8).
    #[cfg(feature = "test-support")]
    crate::daemon::state::test_wait_background_barrier(&state, "before_listener_bind", "bind");

    let bind_res: Result<LocalIpcListener, PatmatError> = (|| {
        #[allow(unused_mut)]
        let mut listener = LocalIpcListener::bind(&paths.socket_path).map_err(|e| {
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to bind {}: {e}", paths.socket_path.display()),
            )
            .with_stage("daemon")
        })?;
        #[cfg(unix)]
        fs::set_permissions(&paths.socket_path, fs::Permissions::from_mode(0o600)).map_err(
            |e| {
                let _ = fs::remove_file(&paths.socket_path);
                PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("failed to chmod 0600 {}: {e}", paths.socket_path.display()),
                )
                .with_stage("daemon")
            },
        )?;
        listener.set_nonblocking(true).map_err(|e| {
            let _ = fs::remove_file(&paths.socket_path);
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to configure listener: {e}"),
            )
            .with_stage("daemon")
        })?;
        Ok(listener)
    })();
    #[allow(unused_mut)]
    let mut listener = match bind_res {
        Ok(l) => l,
        Err(err) => {
            state.request_stop_with_reason(DaemonStopReason::CrashOrUnclean);
            state.dsh.notify_reply_queues();
            let shutdown_deadline = Instant::now() + effective_shutdown_drain_timeout(&paths);
            let _ = discovery_observer.shutdown(shutdown_deadline);
            let _ = state.wait_for_active_mutations_drain(
                shutdown_deadline.saturating_duration_since(Instant::now()),
            );
            state.dsh.shutdown_all(&state);
            let _ = ExecutionReattachRegistry::detach_surviving_on_stop(
                &paths,
                state.generation,
                now_utc_ms(),
            );
            if let Some(h) = relay_handle {
                h.shutdown();
            }
            if let Some(h) = http_handle {
                h.shutdown();
            }
            return Err(err);
        }
    };

    let running_record = ServiceLifecycleRecord {
        generation,
        state: ServiceRunState::Running,
        daemon_id: Some(daemon_id),
        pid: Some(state.pid),
        version: Some(VERSION.to_string()),
        binary_path: binary_path.clone(),
        binary_sha256: binary_sha256.clone(),
        start_mode: Some(opts.start_mode),
        started_at_ms: Some(started_at_ms),
        stopped_at_ms: None,
        stop_reason: None,
        paused_by_manual_stop: false,
        login_session_id: login_session_id.clone(),
        preserved_exec_handles: state.preserved_exec_handle_count(),
        last_error: state.last_error(),
        ..ServiceLifecycleRecord::default()
    };
    let _ = ServiceStateStore::save_atomic(&paths, &running_record);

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
                let _ = state.wait_stop_timeout(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = state.wait_stop_timeout(Duration::from_millis(25));
            }
        }
    }

    // 7. Graceful shutdown (FIX-15 / STD-12 / S-H2):
    //    1. Mark stopping (`request_stop_with_reason`), rejecting new mutations and claims.
    //    2. Wake discovery, host watchers, waiters, queue workers, and background loops immediately.
    let stop_reason = state.stop_reason().unwrap_or(DaemonStopReason::Signal);
    state.request_stop_with_reason(stop_reason);
    state.dsh.notify_reply_queues();

    //    3. Stop discovery observer + host watchers (reaping subprocesses) and wait for already-
    //       admitted short-lived `active_mutations` to drain within the SAME shutdown deadline cap
    //       (preserving `SHUTDOWN_DRAIN_TIMEOUT` without extending daemon stop latency) BEFORE
    //       detaching live `dsh` ACP sessions.
    let drain_started = Instant::now();
    let shutdown_deadline = drain_started + effective_shutdown_drain_timeout(&paths);
    if discovery_observer.shutdown(shutdown_deadline).is_err() {
        append_redacted_log(
            &daemon_log,
            true,
            &RedactedLogEntry {
                direction: "internal",
                method: "discovery_shutdown_timeout",
                request_id: None,
                operation_id: None,
                host: None,
                stage: Some("daemon"),
                error_code: Some("shutdown_drain_timeout"),
                duration_ms: Some(drain_started.elapsed().as_millis() as u64),
                byte_count: None,
            },
        );
    }
    let undrained_mutations = state.wait_for_active_mutations_drain(
        shutdown_deadline.saturating_duration_since(Instant::now()),
    );
    if undrained_mutations > 0 {
        let drain_stage = format!("daemon:undrained={undrained_mutations}");
        state.record_last_error(LastDaemonError::redacted(
            now_utc_ms(),
            "shutdown_drain_timeout",
            Some("daemon".to_string()),
            Some("shutdown_drain".to_string()),
            &format!(
                "daemon shutdown drain timed out with {undrained_mutations} active mutation(s) still in flight; claimed deliveries will recover to unknown on restart"
            ),
            Some(
                "Restart the daemon to reconcile any claimed deliveries as delivery_unknown."
                    .to_string(),
            ),
        ));
        append_redacted_log(
            &daemon_log,
            true,
            &RedactedLogEntry {
                direction: "internal",
                method: "shutdown_drain_timeout",
                request_id: None,
                operation_id: None,
                host: None,
                stage: Some(drain_stage.as_str()),
                error_code: Some("shutdown_drain_timeout"),
                duration_ms: Some(drain_started.elapsed().as_millis() as u64),
                byte_count: None,
            },
        );
    }

    //       Let woken waiters emit `daemon_stopping` cleanly (up to 2s).
    let waiter_deadline = Instant::now() + Duration::from_secs(2);
    while state.active_waiters.load(Ordering::SeqCst) > 0 && Instant::now() < waiter_deadline {
        thread::sleep(Duration::from_millis(10));
    }

    //    4. Safely detach surviving formal `dsh` ACP execution handles (persisting latest
    //       event_seq, active_turn, and active_request_id without closing `dsh`), and shut down
    //       ephemeral selftest probes (ADR 0009, #45, #47).
    state.dsh.shutdown_all(&state);

    //    5. Persist surviving execution handles as detached on disk.
    let stopped_at_ms = now_utc_ms();
    let preserved_exec_handles = ExecutionReattachRegistry::detach_surviving_on_stop(
        &paths,
        state.generation,
        stopped_at_ms,
    );

    //    6. Stop listeners, remove only our socket, persist final lifecycle state, and ONLY THEN
    //       release `daemon.lock` when `_daemon_lock` drops on function return.
    drop(listener);
    if let Some(h) = relay_handle {
        h.shutdown();
    }
    if let Some(h) = http_handle {
        h.shutdown();
    }
    if paths.verify_socket_path_safe().is_ok() {
        let _ = fs::remove_file(&paths.socket_path);
    }
    let stopped_record = ServiceLifecycleRecord {
        generation: state.generation,
        state: ServiceRunState::Stopped,
        daemon_id: Some(state.daemon_id.clone()),
        pid: Some(state.pid),
        version: Some(VERSION.to_string()),
        binary_path,
        binary_sha256,
        start_mode: Some(state.start_mode),
        started_at_ms: Some(state.started_at_ms),
        stopped_at_ms: Some(now_utc_ms()),
        stop_reason: Some(stop_reason),
        paused_by_manual_stop: stop_reason == DaemonStopReason::ManualStop,
        login_session_id: state.login_session_id.clone(),
        preserved_exec_handles,
        last_error: state.last_error(),
        ..ServiceLifecycleRecord::default()
    };
    let _ = ServiceStateStore::save_atomic(&paths, &stopped_record);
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

fn handle_connection(
    state: Arc<DaemonState>,
    stream: LocalIpcStream,
    daemon_log: &std::path::Path,
) {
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
                match poll_desktop_control_wait(reader.get_ref(), poll_slice) {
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
        let peer_fd = ipc_stream_raw_handle(reader.get_ref());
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

        if let Some(ref code) = err_code {
            if is_daemon_service_error(code) {
                state.record_last_error(LastDaemonError::redacted(
                    now_utc_ms(),
                    code.as_str(),
                    Some("ipc".to_string()),
                    Some(method_name.clone()),
                    &format!("daemon returned '{code}' for {method_name}"),
                    Some("Run `patmat doctor --no-start` for repair guidance.".to_string()),
                ));
            }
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
                    error_code: Some(code.as_str()),
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    byte_count: if handlers::should_redact_logged_byte_count(&method_name) {
                        None
                    } else {
                        Some(byte_count)
                    },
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

fn send_response(writer: &mut BufWriter<LocalIpcStream>, resp: &RpcResponse) -> bool {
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

    #[test]
    fn daemon_env_allowlist_matches_windows_mixed_case_keys_and_scrubs_identity_vars() {
        for win_key in [
            "Path",
            "SystemRoot",
            "WinDir",
            "ComSpec",
            "UserProfile",
            "AppData",
            "LocalAppData",
            "Temp",
            "Tmp",
            "PATH",
        ] {
            assert!(
                should_keep_daemon_env_key(win_key, false, true),
                "Windows case-insensitive allowlist must preserve {win_key}"
            );
        }
        // Unix matching stays strictly case-sensitive.
        assert!(should_keep_daemon_env_key("PATH", false, false));
        assert!(!should_keep_daemon_env_key("Path", false, false));
        assert!(!should_keep_daemon_env_key("SystemRoot", false, false));

        // Starter terminal / agent identity variables are always scrubbed on every OS.
        for scrubbed in [
            "HERDR_ENV",
            "herdr_env",
            "HC_TERMINAL_ID",
            "hc_terminal_id",
            "TMUX",
            "CODEX_THREAD_ID",
            "PATMAT_MANAGE_SESSION",
            "Path_Extra",
        ] {
            assert!(
                !should_keep_daemon_env_key(scrubbed, false, true),
                "Windows allowlist must scrub {scrubbed}"
            );
            assert!(
                !should_keep_daemon_env_key(scrubbed, false, false),
                "Unix allowlist must scrub {scrubbed}"
            );
        }
    }
}
