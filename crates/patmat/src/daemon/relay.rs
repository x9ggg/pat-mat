//! Host-permitted private file-relay server for restricted ordinary clients
//! (Phase 3 Issue #48; ADR 0005, Q8).
//!
//! Security invariants:
//! - Disabled by default (`[relay].enabled = false`). When disabled, `relay/relay.json` is never
//!   published (any stale descriptor is removed) and no relay watcher thread runs.
//! - Private `0700` directories (`relay/`, `requests/`, `responses/`, `leases/`) and `0600`
//!   non-symlink same-UID files (`O_NOFOLLOW`) enforced on every read/write/sweep.
//! - Fresh 256-bit per-daemon-incarnation CSPRNG `mac_key` authenticates every request and
//!   response envelope via HMAC-SHA256 (`constant_time_eq_bytes`); never logged or stored in SQLite.
//! - Strictly enforces anti-replay (`seen_nonces`), expiry & skew bounds (`daemon_now_ms`),
//!   envelope-vs-caller consistency, host explicit permission (config + live host `private_relay_policy`),
//!   and requester `flock` lease liveness.
//! - Unconditionally rejects ALL management capabilities, management sessions, `ManageCli`/`ManageMcp`,
//!   `auth` payloads, `daemon_stop`, and `selftest` (global management requires direct verifiable IPC).
//! - Sets `peer.pid = None` so self-reported PIDs can never be treated as kernel-verified authority.
//! - Releases daemon waiter slots immediately on requester exit/cancel/timeout via `PeerDisconnectProbe::RelayLease`
//!   and sweeps all temporary files cleanly while already-submitted tasks continue.

use std::collections::HashMap;
#[cfg(not(unix))]
use std::fs;
#[cfg(unix)]
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::{CallerClaims, HostKind};
use patmat_core::ids::{IdKind, hex, is_id};
use patmat_core::transport::{
    MAX_RELAY_CLOCK_SKEW_MS, MAX_RELAY_WAIT_TTL_SECS, RELAY_PROTOCOL_VERSION, RelayConfig,
    RelayDescriptor, RelayRequestEnvelope, RelayResponseEnvelope, TransportChannel,
    constant_time_eq_bytes, evaluate_relay_permission, is_valid_lowercase_hex,
    relay_request_signing_input, relay_response_signing_input,
    validate_relay_request_timing_and_ids,
};
use patmat_proto::{
    ClientKind, DAEMON_CAPABILITIES, MAX_FRAME_BYTES, Method, RpcError, RpcRequest, RpcResponse,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::daemon::handlers;
use crate::daemon::state::{DaemonState, MAX_IPC_CONNECTIONS};
use crate::paths::{
    RuntimePaths, ensure_private_dir, verify_existing_private_dir, verify_private_regular_file,
};
use crate::sys::{
    PeerCreds, PeerDisconnectProbe, RedactedLogEntry, append_redacted_log, daemon_now_ms,
    hmac_sha256_hex, is_relay_lease_held, now_utc_ms, random_16, random_32,
};

const RELAY_POLL_INTERVAL: Duration = Duration::from_millis(15);
const RELAY_SWEEP_INTERVAL: Duration = Duration::from_millis(350);
/// Hard cap on tracked unexpired relay nonces/IDs in memory; if full after pruning, new requests
/// receive `Busy` rather than evicting unexpired nonces (prevents replay-table flooding).
const MAX_SEEN_RELAY_KEYS: usize = 8_192;
/// Grace window for unleased rejection responses (e.g. direct-file security tests) before sweep.
const UNLEASED_RESPONSE_GRACE: Duration = Duration::from_secs(5);
/// Grace window after a leased client releases its lock before sweeping an unread response file.
const LEASED_RESPONSE_GRACE: Duration = Duration::from_millis(250);
/// Grace window before sweeping stray `.tmp.*` files while running.
const STALE_TEMP_GRACE: Duration = Duration::from_secs(5);

struct RelayServerInner {
    state: Arc<DaemonState>,
    config: RelayConfig,
    mac_key: [u8; 32],
    daemon_log: PathBuf,
    seen_keys: Mutex<HashMap<String, i64>>,
    written_responses: Mutex<HashMap<String, (Instant, bool)>>,
}

/// Active daemon-side private file-relay handle. Joined and cleaned up on daemon shutdown.
pub struct RelayServerHandle {
    inner: Arc<RelayServerInner>,
    watcher: Option<JoinHandle<()>>,
}

impl RelayServerHandle {
    /// Stop the relay watcher, remove `relay.json`, and sweep all temporary relay files.
    pub fn shutdown(mut self) {
        if let Some(handle) = self.watcher.take() {
            let _ = handle.join();
        }
        cleanup_relay_on_shutdown(&self.inner.state.paths);
        self.inner.state.set_relay_status(false, Vec::new());
    }
}

/// Remove any stale `relay/relay.json` when private file-relay is disabled (without creating
/// `relay/` when absent).
pub fn ensure_relay_disabled_clean(paths: &RuntimePaths) {
    let relay_dir = paths.relay_dir();
    if let Ok(true) = verify_existing_private_dir(&relay_dir, paths.uid) {
        let desc = paths.relay_descriptor_path();
        if let Ok(meta) = fs::symlink_metadata(&desc) {
            if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                let _ = fs::remove_file(&desc);
            }
        }
        sweep_all_relay_entries(paths, true);
    }
}

/// Start the private file-relay watcher ONLY when explicitly enabled in daemon configuration.
pub fn start_private_relay_server(
    state: Arc<DaemonState>,
    config: RelayConfig,
    daemon_log: PathBuf,
) -> Result<Option<RelayServerHandle>, PatmatError> {
    if !config.enabled || config.allowed_hosts.is_empty() {
        ensure_relay_disabled_clean(&state.paths);
        state.set_relay_status(false, Vec::new());
        return Ok(None);
    }

    ensure_relay_dirs(&state.paths)?;
    sweep_all_relay_entries(&state.paths, true);

    let mac_key = random_32();
    let max_request_bytes = config.effective_max_request_bytes();
    let descriptor = RelayDescriptor {
        version: RELAY_PROTOCOL_VERSION,
        daemon_id: state.daemon_id.clone(),
        daemon_version: VERSION.to_string(),
        schema_version: state.schema_version,
        daemon_pid: state.pid,
        generation: state.generation,
        allowed_hosts: config.allowed_hosts.clone(),
        max_frame_bytes: MAX_FRAME_BYTES,
        max_request_bytes,
        default_ttl_ms: config.request_ttl_ms(),
        max_ttl_ms: (MAX_RELAY_WAIT_TTL_SECS * 1000) as i64,
        capabilities: DAEMON_CAPABILITIES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        mac_key_hex: hex(&mac_key),
    };
    let desc_bytes = serde_json::to_vec(&descriptor).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("serialize relay descriptor: {e}"),
        )
        .with_stage("relay")
    })?;
    write_private_file_atomic(
        &state.paths.relay_dir(),
        &state.paths.relay_descriptor_path(),
        "relay-desc",
        &desc_bytes,
    )?;

    let allowed_names: Vec<String> = config
        .allowed_hosts
        .iter()
        .map(|h| h.as_str().to_string())
        .collect();
    state.set_relay_status(true, allowed_names);

    let inner = Arc::new(RelayServerInner {
        state,
        config,
        mac_key,
        daemon_log,
        seen_keys: Mutex::new(HashMap::new()),
        written_responses: Mutex::new(HashMap::new()),
    });

    let watch_inner = Arc::clone(&inner);
    let watcher = thread::Builder::new()
        .name("relay-watcher".into())
        .spawn(move || run_relay_watcher(watch_inner))
        .map_err(|e| {
            cleanup_relay_on_shutdown(&inner.state.paths);
            inner.state.set_relay_status(false, Vec::new());
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to start private relay watcher thread: {e}"),
            )
            .with_stage("relay")
        })?;

    Ok(Some(RelayServerHandle {
        inner,
        watcher: Some(watcher),
    }))
}

fn ensure_relay_dirs(paths: &RuntimePaths) -> Result<(), PatmatError> {
    ensure_private_dir(&paths.relay_dir(), paths.uid)?;
    ensure_private_dir(&paths.relay_requests_dir(), paths.uid)?;
    ensure_private_dir(&paths.relay_responses_dir(), paths.uid)?;
    ensure_private_dir(&paths.relay_leases_dir(), paths.uid)?;
    Ok(())
}

fn verify_relay_dirs_safe(paths: &RuntimePaths) -> Result<(), PatmatError> {
    for dir in [
        paths.relay_dir(),
        paths.relay_requests_dir(),
        paths.relay_responses_dir(),
        paths.relay_leases_dir(),
    ] {
        if !verify_existing_private_dir(&dir, paths.uid)? {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("private relay directory {} is missing", dir.display()),
            )
            .with_stage("relay"));
        }
    }
    Ok(())
}

fn run_relay_watcher(inner: Arc<RelayServerInner>) {
    let mut last_sweep = Instant::now();
    while !inner.state.is_stopping() {
        if let Err(err) = verify_relay_dirs_safe(&inner.state.paths) {
            append_redacted_log(
                &inner.daemon_log,
                true,
                &RedactedLogEntry {
                    direction: "internal",
                    method: "relay_dir_check",
                    request_id: None,
                    operation_id: None,
                    host: None,
                    stage: Some("relay"),
                    error_code: Some(err.code.as_str()),
                    duration_ms: None,
                    byte_count: None,
                },
            );
            thread::sleep(RELAY_SWEEP_INTERVAL);
            continue;
        }

        poll_relay_requests(&inner);

        if last_sweep.elapsed() >= RELAY_SWEEP_INTERVAL {
            sweep_live_relay_residue(&inner);
            last_sweep = Instant::now();
        }
        thread::sleep(RELAY_POLL_INTERVAL);
    }
}

fn poll_relay_requests(inner: &Arc<RelayServerInner>) {
    let req_dir = inner.state.paths.relay_requests_dir();
    let Ok(entries) = fs::read_dir(&req_dir) else {
        return;
    };

    for entry in entries.filter_map(Result::ok) {
        if inner.state.is_stopping() {
            return;
        }
        let file_name_os = entry.file_name();
        let Some(file_name) = file_name_os.to_str() else {
            continue;
        };
        if file_name.starts_with('.') {
            continue;
        }
        let req_path = entry.path();
        let Some(relay_id) = file_name.strip_suffix(".req.json") else {
            remove_non_dir_entry_safe(&req_path);
            continue;
        };
        if !is_id(IdKind::Relay, relay_id) {
            remove_non_dir_entry_safe(&req_path);
            append_redacted_log(
                &inner.daemon_log,
                true,
                &RedactedLogEntry {
                    direction: "in",
                    method: "relay_invalid_filename",
                    request_id: None,
                    operation_id: None,
                    host: None,
                    stage: Some("relay"),
                    error_code: Some(ErrorCode::AuthDenied.as_str()),
                    duration_ms: None,
                    byte_count: None,
                },
            );
            continue;
        }

        // Validate file type, symlink safety, UID, 0600 permissions, and byte limit BEFORE claiming/reading.
        let max_bytes = inner.config.effective_max_request_bytes() as u64;
        match verify_private_regular_file(&req_path, inner.state.paths.uid, max_bytes, "relay") {
            Ok(_) => {}
            Err(err) => {
                // Remove symlink or unsafe request file without ever following symlinks.
                remove_non_dir_entry_safe(&req_path);
                let _ = write_signed_error_response(inner, relay_id, "", &err, false);
                append_redacted_log(
                    &inner.daemon_log,
                    true,
                    &RedactedLogEntry {
                        direction: "in",
                        method: "relay_file_check",
                        request_id: None,
                        operation_id: None,
                        host: None,
                        stage: Some("relay"),
                        error_code: Some(err.code.as_str()),
                        duration_ms: None,
                        byte_count: None,
                    },
                );
                continue;
            }
        }

        let processing_path =
            req_dir.join(format!(".processing.{relay_id}.{}.json", hex(&random_16())));
        if fs::rename(&req_path, &processing_path).is_err() {
            continue;
        }

        let prev = inner
            .state
            .active_connections
            .fetch_add(1, Ordering::SeqCst);
        if prev >= MAX_IPC_CONNECTIONS {
            inner
                .state
                .active_connections
                .fetch_sub(1, Ordering::SeqCst);
            let _ = fs::remove_file(&processing_path);
            let busy = PatmatError::new(
                ErrorCode::Busy,
                "daemon connection capacity exhausted; retry shortly",
            )
            .with_stage("relay");
            let _ = write_signed_error_response(inner, relay_id, "", &busy, false);
            continue;
        }

        let worker_inner = Arc::clone(inner);
        let worker_relay_id = relay_id.to_string();
        let worker_path = processing_path.clone();
        if thread::Builder::new()
            .name("relay-worker".into())
            .spawn(move || {
                process_claimed_relay_file(worker_inner, worker_relay_id, worker_path);
            })
            .is_err()
        {
            inner
                .state
                .active_connections
                .fetch_sub(1, Ordering::SeqCst);
            let _ = fs::remove_file(&processing_path);
        }
    }
}

struct RelayWorkerGuard {
    state: Arc<DaemonState>,
}
impl Drop for RelayWorkerGuard {
    fn drop(&mut self) {
        self.state.active_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

fn process_claimed_relay_file(
    inner: Arc<RelayServerInner>,
    filename_relay_id: String,
    processing_path: PathBuf,
) {
    let _conn_guard = RelayWorkerGuard {
        state: Arc::clone(&inner.state),
    };
    let start = Instant::now();
    let max_bytes = inner.config.effective_max_request_bytes();

    // Open with O_NOFOLLOW, verify fstat, read bounded bytes, and delete immediately so no
    // request body sits on disk while the handler runs.
    let raw_bytes =
        match read_private_file_bounded(&processing_path, inner.state.paths.uid, max_bytes) {
            Ok(b) => {
                let _ = fs::remove_file(&processing_path);
                b
            }
            Err(err) => {
                let _ = fs::remove_file(&processing_path);
                let _ = write_signed_error_response(&inner, &filename_relay_id, "", &err, false);
                log_relay_outcome(
                    &inner,
                    "relay_read",
                    None,
                    Some(err.code.as_str()),
                    start,
                    0,
                );
                return;
            }
        };
    let byte_count = raw_bytes.len();

    let envelope: RelayRequestEnvelope = match serde_json::from_slice(&raw_bytes) {
        Ok(env) => env,
        Err(_) => {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "malformed private file-relay request envelope",
            )
            .with_stage("relay");
            let _ = write_signed_error_response(&inner, &filename_relay_id, "", &err, false);
            log_relay_outcome(
                &inner,
                "relay_parse",
                None,
                Some(err.code.as_str()),
                start,
                byte_count,
            );
            return;
        }
    };

    let nonce_for_resp = envelope.nonce.clone();
    let method_for_log = envelope.method.clone();
    let host_for_log = Some(envelope.host.as_str().to_string());

    // 1. Filename/envelope ID consistency and daemon incarnation binding.
    if envelope.relay_id != filename_relay_id {
        let err = PatmatError::new(
            ErrorCode::AuthDenied,
            "private file-relay envelope relay_id does not match filename",
        )
        .with_stage("relay");
        let _ =
            write_signed_error_response(&inner, &filename_relay_id, &nonce_for_resp, &err, false);
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some(err.code.as_str()),
            start,
            byte_count,
        );
        return;
    }

    // 2. Reject management client kinds and forbidden methods BEFORE any other work so management
    //    escalation attempts ALWAYS receive crisp `not_authorized` diagnostics.
    let parsed_kind = match envelope.client_kind.as_str() {
        "cli" => Some(ClientKind::Cli),
        "mcp" => Some(ClientKind::Mcp),
        "doctor" => Some(ClientKind::Doctor),
        _ => None,
    };
    let Some(client_kind) = parsed_kind else {
        let err = PatmatError::new(
            ErrorCode::NotAuthorized,
            "management and restricted client kinds are forbidden over private file-relay; global management requires direct verifiable IPC.",
        )
        .with_stage("auth");
        let _ =
            write_signed_error_response(&inner, &filename_relay_id, &nonce_for_resp, &err, false);
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some(err.code.as_str()),
            start,
            byte_count,
        );
        return;
    };

    let parsed_method = Method::parse(&envelope.method);
    let Some(method) = parsed_method
        .filter(|&m| handlers::is_allowed_on_private_relay(m, &envelope.params, client_kind))
    else {
        let err = PatmatError::new(
            ErrorCode::NotAuthorized,
            handlers::non_direct_transport_denial_message(
                TransportChannel::PrivateFileRelay,
                parsed_method,
                &envelope.method,
                &envelope.params,
            ),
        )
        .with_stage("auth");
        let _ =
            write_signed_error_response(&inner, &filename_relay_id, &nonce_for_resp, &err, false);
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some(err.code.as_str()),
            start,
            byte_count,
        );
        return;
    };

    // 3. Daemon incarnation check + HMAC-SHA256 authenticity verification (rejects forged/tampered).
    if envelope.daemon_id != inner.state.daemon_id {
        let err = PatmatError::new(
            ErrorCode::AuthDenied,
            "private file-relay request targets a different or stale daemon incarnation",
        )
        .with_stage("relay");
        let _ =
            write_signed_error_response(&inner, &filename_relay_id, &nonce_for_resp, &err, false);
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some(err.code.as_str()),
            start,
            byte_count,
        );
        return;
    }

    let params_bytes = match serde_json::to_vec(&envelope.params) {
        Ok(b) => b,
        Err(_) => {
            let err = PatmatError::new(ErrorCode::InternalError, "serialize relay params")
                .with_stage("relay");
            let _ = write_signed_error_response(
                &inner,
                &filename_relay_id,
                &nonce_for_resp,
                &err,
                false,
            );
            return;
        }
    };
    let params_sha_hex = hex(&Sha256::digest(&params_bytes));
    let expected_mac = hmac_sha256_hex(
        &inner.mac_key,
        &relay_request_signing_input(&envelope, &params_sha_hex),
    );
    if !is_valid_lowercase_hex(&envelope.auth_mac, 64)
        || !constant_time_eq_bytes(envelope.auth_mac.as_bytes(), expected_mac.as_bytes())
    {
        let err = PatmatError::new(
            ErrorCode::AuthDenied,
            "forged or tampered private file-relay request (MAC verification failed)",
        )
        .with_stage("relay");
        let _ =
            write_signed_error_response(&inner, &filename_relay_id, &nonce_for_resp, &err, false);
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some(err.code.as_str()),
            start,
            byte_count,
        );
        return;
    }

    // 4. Timing, ID format, expiry, and clock-skew verification.
    let now_ms = daemon_now_ms(&inner.state.paths);
    let max_ttl_ms = (MAX_RELAY_WAIT_TTL_SECS * 1000) as i64;
    if let Err(err) = validate_relay_request_timing_and_ids(&envelope, now_ms, max_ttl_ms) {
        let _ =
            write_signed_error_response(&inner, &filename_relay_id, &nonce_for_resp, &err, false);
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some(err.code.as_str()),
            start,
            byte_count,
        );
        return;
    }

    // 5. Anti-replay verification (atomic insert under mutex).
    if let Err(err) = check_and_record_relay_nonce(&inner, &envelope, now_ms) {
        let _ =
            write_signed_error_response(&inner, &filename_relay_id, &nonce_for_resp, &err, false);
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some(err.code.as_str()),
            start,
            byte_count,
        );
        return;
    }

    // 6. Verify envelope-vs-caller consistency & ALWAYS query live host relay policy.
    //    Separates "allowed without business caller" (`Presets`/`Doctor`) from host policy
    //    enforcement: constructs a policy-query-only routing context from verified consistent
    //    host/endpoint info without ever fabricating agent identity or business permissions.
    let verified = match verify_envelope_caller_consistency(&envelope) {
        Ok(v) => v,
        Err(err) => {
            let _ = write_signed_error_response(
                &inner,
                &filename_relay_id,
                &nonce_for_resp,
                &err,
                false,
            );
            log_relay_outcome(
                &inner,
                &method_for_log,
                host_for_log.as_deref(),
                Some(err.code.as_str()),
                start,
                byte_count,
            );
            return;
        }
    };
    let host_policy = inner
        .state
        .adapter(envelope.host)
        .private_relay_policy(&verified.policy_query);
    if let Err(err) = evaluate_relay_permission(&inner.config, envelope.host, host_policy) {
        let _ =
            write_signed_error_response(&inner, &filename_relay_id, &nonce_for_resp, &err, false);
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some(err.code.as_str()),
            start,
            byte_count,
        );
        return;
    }
    if !verified.has_business_caller && !method_allows_absent_caller_on_relay(method) {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "method '{}' requires caller claims over private file-relay",
                method.as_str()
            ),
        )
        .with_stage("relay");
        let _ =
            write_signed_error_response(&inner, &filename_relay_id, &nonce_for_resp, &err, false);
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some(err.code.as_str()),
            start,
            byte_count,
        );
        return;
    }

    // 7. Verify requester flock lease is alive before dispatching (prevents running work for a
    //    requester that already exited or crashed before pickup).
    let lease_path = inner
        .state
        .paths
        .relay_leases_dir()
        .join(format!("{}.lease", envelope.relay_id));
    if !is_relay_lease_held(&lease_path, inner.state.paths.uid) {
        // Check if lease exists with unsafe permissions/symlink vs simply absent/exited.
        if let Ok(meta) = fs::symlink_metadata(&lease_path) {
            #[cfg(unix)]
            let unsafe_lease = meta.file_type().is_symlink()
                || !meta.file_type().is_file()
                || meta.uid() != inner.state.paths.uid
                || (meta.permissions().mode() & 0o077) != 0;
            #[cfg(windows)]
            let unsafe_lease = meta.file_type().is_symlink()
                || !meta.file_type().is_file()
                || patmat::sys_windows::verify_owner_only_path(&lease_path, "relay").is_err();
            #[cfg(not(any(unix, windows)))]
            let unsafe_lease = meta.file_type().is_symlink() || !meta.file_type().is_file();
            remove_non_dir_entry_safe(&lease_path);
            if unsafe_lease {
                let err = PatmatError::new(
                    ErrorCode::AuthDenied,
                    "private file-relay lease file failed ownership/permission check",
                )
                .with_stage("relay");
                let _ = write_signed_error_response(
                    &inner,
                    &filename_relay_id,
                    &nonce_for_resp,
                    &err,
                    false,
                );
                log_relay_outcome(
                    &inner,
                    &method_for_log,
                    host_for_log.as_deref(),
                    Some(err.code.as_str()),
                    start,
                    byte_count,
                );
                return;
            }
        }
        // Requester already exited/cancelled before pickup -> abort cleanly with zero residue!
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            Some("requester_disconnected"),
            start,
            byte_count,
        );
        return;
    }

    // 8. Dispatch through the exact same daemon authorization & handler pipeline as Direct IPC
    //    and MCP, with `peer.pid = None` (never trusting self-reported PID).
    let disconnect = PeerDisconnectProbe::RelayLease {
        lease_path: lease_path.clone(),
        expected_uid: inner.state.paths.uid,
        expires_at_ms: envelope.expires_at_ms,
    };
    #[cfg(unix)]
    let gid = unsafe { libc::getegid() };
    #[cfg(not(unix))]
    let gid = inner.state.paths.uid;
    let peer = PeerCreds {
        uid: inner.state.paths.uid,
        gid,
        pid: None,
    };
    let rpc_req = RpcRequest {
        jsonrpc: "2.0".into(),
        id: Value::from(1u64),
        method: envelope.method.clone(),
        params: envelope.params,
    };
    let resp = handlers::dispatch_on_transport(
        &inner.state,
        client_kind,
        0,
        peer,
        &disconnect,
        TransportChannel::PrivateFileRelay,
        rpc_req,
    );

    let err_code = resp
        .error
        .as_ref()
        .and_then(|e| e.data.as_ref())
        .and_then(|d| d.get("code"))
        .and_then(Value::as_str)
        .map(str::to_string);

    // If requester exited/cancelled during execution, skip writing an orphan response file and
    // clean up the unlocked lease immediately.
    if disconnect.is_disconnected(&inner.state.paths) {
        if !is_relay_lease_held(&lease_path, inner.state.paths.uid) {
            remove_non_dir_entry_safe(&lease_path);
        }
        log_relay_outcome(
            &inner,
            &method_for_log,
            host_for_log.as_deref(),
            err_code.as_deref().or(Some("requester_disconnected")),
            start,
            byte_count,
        );
        return;
    }

    let _ = write_signed_rpc_response(&inner, &filename_relay_id, &nonce_for_resp, &resp, true);
    log_relay_outcome(
        &inner,
        &method_for_log,
        host_for_log.as_deref(),
        err_code.as_deref(),
        start,
        byte_count,
    );
}

/// Verified routing context extracted from a private file-relay envelope strictly for querying
/// live host relay policy (FIX-08).
///
/// `policy_query` carries ONLY verified consistent `host` and optional `session_endpoint`; it
/// NEVER fabricates `pane_id`, `thread_id`, `pid`, `cwd`, or any agent identity/permissions.
#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedRelayCaller {
    has_business_caller: bool,
    policy_query: CallerClaims,
}

fn method_allows_absent_caller_on_relay(method: Method) -> bool {
    matches!(method, Method::Presets | Method::Doctor)
}

fn policy_query_claims_for_endpoint(
    host: HostKind,
    session_endpoint: Option<&str>,
) -> CallerClaims {
    let endpoint = session_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut routing = CallerClaims {
        host: Some(host),
        ..CallerClaims::default()
    };
    match host {
        HostKind::Herdr => routing.socket_path = endpoint,
        HostKind::Hc => routing.hc_terminal_socket = endpoint,
    }
    routing
}

fn verify_envelope_caller_consistency(
    envelope: &RelayRequestEnvelope,
) -> Result<VerifiedRelayCaller, PatmatError> {
    if !envelope.params.is_object() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "private file-relay request params must be a JSON object",
        )
        .with_stage("relay"));
    }
    let Some(caller_val) = envelope.params.get("caller") else {
        if envelope.pane_id.is_some() {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "private file-relay envelope pane_id does not match absent caller claims",
            )
            .with_stage("relay"));
        }
        return Ok(VerifiedRelayCaller {
            has_business_caller: false,
            policy_query: policy_query_claims_for_endpoint(
                envelope.host,
                envelope.session_endpoint.as_deref(),
            ),
        });
    };
    if caller_val.is_null() {
        if envelope.pane_id.is_some() {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "private file-relay envelope pane_id does not match null caller claims",
            )
            .with_stage("relay"));
        }
        return Ok(VerifiedRelayCaller {
            has_business_caller: false,
            policy_query: policy_query_claims_for_endpoint(
                envelope.host,
                envelope.session_endpoint.as_deref(),
            ),
        });
    }
    let claims: CallerClaims = serde_json::from_value(caller_val.clone()).map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            "invalid caller claims inside private file-relay request",
        )
        .with_stage("relay")
    })?;
    if claims.host != Some(envelope.host) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "private file-relay envelope host does not match caller claims",
        )
        .with_stage("relay"));
    }
    if claims.pane_id != envelope.pane_id {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "private file-relay envelope pane_id does not match caller claims",
        )
        .with_stage("relay"));
    }
    let claimed_endpoint = match envelope.host {
        HostKind::Herdr => claims.socket_path.as_deref(),
        HostKind::Hc => claims.hc_terminal_socket.as_deref(),
    };
    if claimed_endpoint != envelope.session_endpoint.as_deref() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "private file-relay envelope session_endpoint does not match caller claims",
        )
        .with_stage("relay"));
    }
    Ok(VerifiedRelayCaller {
        has_business_caller: true,
        policy_query: policy_query_claims_for_endpoint(envelope.host, claimed_endpoint),
    })
}

fn check_and_record_relay_nonce(
    inner: &RelayServerInner,
    envelope: &RelayRequestEnvelope,
    now_ms: i64,
) -> Result<(), PatmatError> {
    let mut map = inner.seen_keys.lock().unwrap_or_else(|e| e.into_inner());
    let prune_cutoff = now_ms.saturating_sub(MAX_RELAY_CLOCK_SKEW_MS);
    map.retain(|_, exp| *exp >= prune_cutoff);

    let nonce_key = format!("n:{}", envelope.nonce);
    let id_key = format!("r:{}", envelope.relay_id);
    if map.contains_key(&nonce_key) || map.contains_key(&id_key) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "replayed private file-relay request rejected",
        )
        .with_stage("relay"));
    }
    if map.len() + 2 > MAX_SEEN_RELAY_KEYS {
        return Err(PatmatError::new(
            ErrorCode::Busy,
            "private file-relay replay registry full; retry shortly",
        )
        .with_stage("relay"));
    }
    map.insert(nonce_key, envelope.expires_at_ms);
    map.insert(id_key, envelope.expires_at_ms);
    Ok(())
}

fn write_signed_error_response(
    inner: &RelayServerInner,
    relay_id: &str,
    nonce: &str,
    err: &PatmatError,
    had_lease: bool,
) -> Result<(), PatmatError> {
    let rpc = RpcResponse::err(
        Value::from(1u64),
        RpcError::application(&err.clone().normalized()),
    );
    write_signed_rpc_response(inner, relay_id, nonce, &rpc, had_lease)
}

fn write_signed_rpc_response(
    inner: &RelayServerInner,
    relay_id: &str,
    nonce: &str,
    rpc_resp: &RpcResponse,
    had_lease: bool,
) -> Result<(), PatmatError> {
    let resp_dir = inner.state.paths.relay_responses_dir();
    if !verify_existing_private_dir(&resp_dir, inner.state.paths.uid)? {
        return Err(PatmatError::new(
            ErrorCode::DaemonUnavailable,
            "relay responses directory missing",
        )
        .with_stage("relay"));
    }
    let response_val = serde_json::to_value(rpc_resp).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("serialize rpc response: {e}"),
        )
        .with_stage("relay")
    })?;
    let response_bytes = serde_json::to_vec(&response_val).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("encode rpc response: {e}"),
        )
        .with_stage("relay")
    })?;
    let response_sha_hex = hex(&Sha256::digest(&response_bytes));
    let mut env = RelayResponseEnvelope {
        version: RELAY_PROTOCOL_VERSION,
        relay_id: relay_id.to_string(),
        nonce: nonce.to_string(),
        daemon_id: inner.state.daemon_id.clone(),
        created_at_ms: now_utc_ms(),
        response: response_val,
        auth_mac: String::new(),
    };
    env.auth_mac = hmac_sha256_hex(
        &inner.mac_key,
        &relay_response_signing_input(&env, &response_sha_hex),
    );
    let payload = serde_json::to_vec(&env).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("serialize relay response envelope: {e}"),
        )
        .with_stage("relay")
    })?;
    let target = resp_dir.join(format!("{relay_id}.resp.json"));
    write_private_file_atomic(&resp_dir, &target, relay_id, &payload)?;
    inner
        .written_responses
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(relay_id.to_string(), (Instant::now(), had_lease));
    Ok(())
}

fn log_relay_outcome(
    inner: &RelayServerInner,
    method: &str,
    host: Option<&str>,
    error_code: Option<&str>,
    start: Instant,
    byte_count: usize,
) {
    append_redacted_log(
        &inner.daemon_log,
        true,
        &RedactedLogEntry {
            direction: "out",
            method,
            request_id: None,
            operation_id: None,
            host,
            stage: Some("relay"),
            error_code,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            byte_count: if handlers::should_redact_logged_byte_count(method) {
                None
            } else {
                Some(byte_count)
            },
        },
    );
}

fn sweep_live_relay_residue(inner: &RelayServerInner) {
    let paths = &inner.state.paths;
    let uid = paths.uid;

    // 1. Remove any unlocked/orphan lease files.
    if let Ok(entries) = fs::read_dir(paths.relay_leases_dir()) {
        for entry in entries.filter_map(Result::ok) {
            let p = entry.path();
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with('.') {
                if file_older_than(&p, STALE_TEMP_GRACE) {
                    remove_non_dir_entry_safe(&p);
                }
                continue;
            }
            if !is_relay_lease_held(&p, uid) {
                remove_non_dir_entry_safe(&p);
            }
        }
    }

    // 2. Remove abandoned/expired response files whose client has disconnected/exited.
    if let Ok(entries) = fs::read_dir(paths.relay_responses_dir()) {
        let mut tracked = inner
            .written_responses
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut still_present = Vec::new();
        for entry in entries.filter_map(Result::ok) {
            let p = entry.path();
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with('.') {
                if file_older_than(&p, STALE_TEMP_GRACE) {
                    remove_non_dir_entry_safe(&p);
                }
                continue;
            }
            let Some(relay_id) = name_str.strip_suffix(".resp.json") else {
                remove_non_dir_entry_safe(&p);
                continue;
            };
            let lease_path = paths.relay_leases_dir().join(format!("{relay_id}.lease"));
            if is_relay_lease_held(&lease_path, uid) {
                still_present.push(relay_id.to_string());
                continue;
            }
            let should_remove = match tracked.get(relay_id) {
                Some((written_at, true)) => written_at.elapsed() >= LEASED_RESPONSE_GRACE,
                Some((written_at, false)) => written_at.elapsed() >= UNLEASED_RESPONSE_GRACE,
                None => file_older_than(&p, LEASED_RESPONSE_GRACE),
            };
            if should_remove {
                remove_non_dir_entry_safe(&p);
                tracked.remove(relay_id);
            } else {
                still_present.push(relay_id.to_string());
            }
        }
        tracked.retain(|k, _| still_present.iter().any(|s| s == k));
    }

    // 3. Remove stale temp files in requests/.
    if let Ok(entries) = fs::read_dir(paths.relay_requests_dir()) {
        for entry in entries.filter_map(Result::ok) {
            let p = entry.path();
            if entry
                .file_name()
                .to_str()
                .is_some_and(|s| s.starts_with(".tmp."))
                && file_older_than(&p, STALE_TEMP_GRACE)
            {
                remove_non_dir_entry_safe(&p);
            }
        }
    }
}

fn cleanup_relay_on_shutdown(paths: &RuntimePaths) {
    let desc = paths.relay_descriptor_path();
    remove_non_dir_entry_safe(&desc);
    sweep_all_relay_entries(paths, true);
}

fn sweep_all_relay_entries(paths: &RuntimePaths, include_hidden: bool) {
    for dir in [
        paths.relay_requests_dir(),
        paths.relay_responses_dir(),
        paths.relay_leases_dir(),
    ] {
        let Ok(true) = verify_existing_private_dir(&dir, paths.uid) else {
            continue;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            if !include_hidden
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|s| s.starts_with('.'))
            {
                continue;
            }
            remove_non_dir_entry_safe(&entry.path());
        }
    }
}

fn file_older_than(path: &Path, age: Duration) -> bool {
    fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|elapsed| elapsed >= age)
}

fn remove_non_dir_entry_safe(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_dir() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Read a private `0600` non-symlink same-UID regular file with a hard byte ceiling (`O_NOFOLLOW`).
#[cfg(windows)]
pub fn read_private_file_bounded(
    path: &Path,
    _expected_uid: u32,
    max_bytes: usize,
) -> Result<Vec<u8>, PatmatError> {
    let meta =
        patmat::sys_windows::verify_private_regular_file_windows(path, max_bytes as u64, "relay")?;
    let file =
        patmat::sys_windows::open_private_file_windows(path, true, false, false, false, false)
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("cannot open private relay file {}: {e}", path.display()),
                )
                .with_stage("relay")
            })?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf).map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("failed reading relay file {}: {e}", path.display()),
        )
        .with_stage("relay")
    })?;
    if buf.len() > max_bytes {
        return Err(PatmatError::new(
            ErrorCode::MessageTooLarge,
            format!("relay file exceeds {max_bytes}-byte limit"),
        )
        .with_stage("relay"));
    }
    Ok(buf)
}

#[cfg(unix)]
pub fn read_private_file_bounded(
    path: &Path,
    expected_uid: u32,
    max_bytes: usize,
) -> Result<Vec<u8>, PatmatError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("cannot open private relay file {}: {e}", path.display()),
            )
            .with_stage("relay")
        })?;
    let meta = file.metadata().map_err(|e| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot stat private relay file {}: {e}", path.display()),
        )
        .with_stage("relay")
    })?;
    if !meta.file_type().is_file() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("relay path {} is not a regular file", path.display()),
        )
        .with_stage("relay"));
    }
    if meta.uid() != expected_uid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("relay file {} is owned by another user", path.display()),
        )
        .with_stage("relay"));
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "relay file {} has unsafe permissions {:04o}; expected 0600",
                path.display(),
                meta.permissions().mode() & 0o777
            ),
        )
        .with_stage("relay"));
    }
    if meta.len() > max_bytes as u64 {
        return Err(PatmatError::new(
            ErrorCode::MessageTooLarge,
            format!("relay file exceeds {max_bytes}-byte limit"),
        )
        .with_stage("relay"));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf).map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("failed reading relay file {}: {e}", path.display()),
        )
        .with_stage("relay")
    })?;
    if buf.len() > max_bytes {
        return Err(PatmatError::new(
            ErrorCode::MessageTooLarge,
            format!("relay file exceeds {max_bytes}-byte limit"),
        )
        .with_stage("relay"));
    }
    Ok(buf)
}

#[cfg(windows)]
fn replace_relay_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    patmat::sys_windows::replace_file_atomic_windows(src, dst)
}

#[cfg(not(windows))]
fn replace_relay_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

/// Write a private `0600` regular file atomically via `O_CREAT | O_EXCL | O_NOFOLLOW` (or
/// owner-only Win32 `CreateFileW` + `MoveFileExW`) without ever deleting an existing target prior
/// to atomic replacement.
pub fn write_private_file_atomic(
    dir: &Path,
    target: &Path,
    prefix: &str,
    payload: &[u8],
) -> Result<(), PatmatError> {
    write_private_file_atomic_with_replacer(dir, target, prefix, payload, replace_relay_file_atomic)
}

fn write_private_file_atomic_with_replacer<F>(
    dir: &Path,
    target: &Path,
    prefix: &str,
    payload: &[u8],
    replace_fn: F,
) -> Result<(), PatmatError>
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    let tmp_path = dir.join(format!(".tmp.{prefix}.{}", hex(&random_16())));
    #[cfg(windows)]
    let mut file =
        patmat::sys_windows::open_private_file_windows(&tmp_path, false, true, false, true, false)
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::IpcError,
                    format!(
                        "cannot create private temp file {}: {e}",
                        tmp_path.display()
                    ),
                )
                .with_stage("relay")
            })?;
    #[cfg(unix)]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!(
                    "cannot create private temp file {}: {e}",
                    tmp_path.display()
                ),
            )
            .with_stage("relay")
        })?;
    if let Err(e) = file.write_all(payload).and_then(|_| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(PatmatError::new(
            ErrorCode::IpcError,
            format!("cannot write private temp file {}: {e}", tmp_path.display()),
        )
        .with_stage("relay"));
    }
    drop(file);
    #[cfg(unix)]
    if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PatmatError::new(
            ErrorCode::IpcError,
            format!("cannot chmod 0600 {}: {e}", tmp_path.display()),
        )
        .with_stage("relay"));
    }
    if let Err(e) = replace_fn(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PatmatError::new(
            ErrorCode::IpcError,
            format!("cannot publish private file {}: {e}", target.display()),
        )
        .with_stage("relay"));
    }
    Ok(())
}

/// Decode a 64-character lowercase hex string into a 32-byte key.
pub fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    if !is_valid_lowercase_hex(hex_str, 64) {
        return None;
    }
    let bytes = hex_str.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = from_hex_nibble(bytes[2 * i])?;
        let lo = from_hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_envelope(
        method: &str,
        host: HostKind,
        pane_id: Option<&str>,
        session_endpoint: Option<&str>,
        params: Value,
    ) -> RelayRequestEnvelope {
        RelayRequestEnvelope {
            version: RELAY_PROTOCOL_VERSION,
            relay_id: "rly_0123456789abcdef0123456789abcdef".into(),
            nonce: "fedcba9876543210fedcba9876543210".into(),
            daemon_id: "d_0123456789abcdef0123456789abcdef".into(),
            client_kind: "cli".into(),
            method: method.into(),
            host,
            pane_id: pane_id.map(str::to_string),
            session_endpoint: session_endpoint.map(str::to_string),
            created_at_ms: 100_000,
            expires_at_ms: 130_000,
            params,
            auth_mac: "0".repeat(64),
        }
    }

    #[test]
    fn fix08_absent_and_null_caller_build_policy_query_context_without_fabricating_identity() {
        // Absent caller on `presets` -> policy_query has host only, zero agent identity.
        let env_absent = sample_envelope("presets", HostKind::Herdr, None, None, json!({}));
        let res = verify_envelope_caller_consistency(&env_absent).unwrap();
        assert!(!res.has_business_caller);
        assert_eq!(res.policy_query.host, Some(HostKind::Herdr));
        assert_eq!(res.policy_query.pane_id, None);
        assert_eq!(res.policy_query.socket_path, None);
        assert_eq!(res.policy_query.hc_terminal_socket, None);
        assert_eq!(res.policy_query.pid, None);
        assert_eq!(res.policy_query.thread_id, None);

        // `caller: null` on `doctor` for `hc` with endpoint -> policy_query carries verified
        // host + hc_terminal_socket only, zero agent identity.
        let env_null = sample_envelope(
            "doctor",
            HostKind::Hc,
            None,
            Some("/tmp/hc-custom.sock"),
            json!({"caller": null, "no_start": true}),
        );
        let res_null = verify_envelope_caller_consistency(&env_null).unwrap();
        assert!(!res_null.has_business_caller);
        assert_eq!(res_null.policy_query.host, Some(HostKind::Hc));
        assert_eq!(
            res_null.policy_query.hc_terminal_socket.as_deref(),
            Some("/tmp/hc-custom.sock")
        );
        assert_eq!(res_null.policy_query.pane_id, None);
        assert_eq!(res_null.policy_query.socket_path, None);

        // Absent/null caller with non-null envelope.pane_id -> auth_denied mismatch.
        let env_pane_mismatch =
            sample_envelope("presets", HostKind::Herdr, Some("w1:p1"), None, json!({}));
        assert_eq!(
            verify_envelope_caller_consistency(&env_pane_mismatch)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        let env_null_pane_mismatch = sample_envelope(
            "doctor",
            HostKind::Hc,
            Some("t1"),
            None,
            json!({"caller": null}),
        );
        assert_eq!(
            verify_envelope_caller_consistency(&env_null_pane_mismatch)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
    }

    #[test]
    fn fix08_caller_consistency_and_structure_error_codes() {
        // Non-object params -> invalid_argument.
        let non_obj = sample_envelope("presets", HostKind::Herdr, None, None, json!(["bad"]));
        assert_eq!(
            verify_envelope_caller_consistency(&non_obj)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        // Malformed caller object -> invalid_argument.
        let bad_caller = sample_envelope(
            "who",
            HostKind::Herdr,
            Some("w1:p1"),
            None,
            json!({"caller": {"unknown_field": 123}}),
        );
        assert_eq!(
            verify_envelope_caller_consistency(&bad_caller)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        // Host mismatch -> auth_denied.
        let host_mismatch = sample_envelope(
            "who",
            HostKind::Herdr,
            Some("w1:p1"),
            None,
            json!({"caller": {"host": "hc", "pane_id": "w1:p1"}}),
        );
        assert_eq!(
            verify_envelope_caller_consistency(&host_mismatch)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // Endpoint mismatch -> auth_denied.
        let ep_mismatch = sample_envelope(
            "who",
            HostKind::Herdr,
            Some("w1:p1"),
            Some("/tmp/a.sock"),
            json!({"caller": {"host": "herdr", "pane_id": "w1:p1", "socket_path": "/tmp/b.sock"}}),
        );
        assert_eq!(
            verify_envelope_caller_consistency(&ep_mismatch)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // Matching caller -> has_business_caller = true, policy_query strips identity fields.
        let valid = sample_envelope(
            "who",
            HostKind::Herdr,
            Some("w1:p1"),
            Some("/tmp/a.sock"),
            json!({
                "caller": {
                    "host": "herdr",
                    "pane_id": "w1:p1",
                    "socket_path": "/tmp/a.sock",
                    "pid": 1234,
                    "thread_id": "th_1",
                    "cwd": "/tmp"
                }
            }),
        );
        let verified = verify_envelope_caller_consistency(&valid).unwrap();
        assert!(verified.has_business_caller);
        assert_eq!(verified.policy_query.host, Some(HostKind::Herdr));
        assert_eq!(
            verified.policy_query.socket_path.as_deref(),
            Some("/tmp/a.sock")
        );
        assert_eq!(verified.policy_query.pane_id, None);
        assert_eq!(verified.policy_query.pid, None);
        assert_eq!(verified.policy_query.thread_id, None);
        assert_eq!(verified.policy_query.cwd, None);

        // Only Presets & Doctor allow absent business caller on relay.
        assert!(method_allows_absent_caller_on_relay(Method::Presets));
        assert!(method_allows_absent_caller_on_relay(Method::Doctor));
        assert!(!method_allows_absent_caller_on_relay(Method::Who));
        assert!(!method_allows_absent_caller_on_relay(Method::Me));
        assert!(!method_allows_absent_caller_on_relay(Method::Ask));
        assert!(!method_allows_absent_caller_on_relay(Method::ListAgents));
    }

    #[test]
    fn write_private_file_atomic_replaces_existing_and_preserves_target_on_replace_failure() {
        let dir = tempfile::TempDir::new().unwrap();
        let target = dir.path().join("relay.json");

        write_private_file_atomic(dir.path(), &target, "desc", b"v1-original").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v1-original");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        #[cfg(windows)]
        patmat::sys_windows::verify_owner_only_path(&target, "relay").unwrap();

        let err = write_private_file_atomic_with_replacer(
            dir.path(),
            &target,
            "desc",
            b"v2-failed",
            |_src, _dst| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected replace failure",
                ))
            },
        )
        .expect_err("injected replace failure must return error");
        assert_eq!(err.code, ErrorCode::IpcError);
        assert_eq!(
            fs::read(&target).unwrap(),
            b"v1-original",
            "existing target file must stay intact when replacement fails"
        );
        let stray: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp."))
            .collect();
        assert!(stray.is_empty(), "temp file must be removed: {stray:?}");

        write_private_file_atomic(dir.path(), &target, "desc", b"v2-published").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2-published");
        #[cfg(windows)]
        patmat::sys_windows::verify_owner_only_path(&target, "relay").unwrap();
    }
}
