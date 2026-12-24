//! Thin IPC client with serialized on-demand daemon startup (`spawn.lock`), environment
//! allowlist scrubbing, same-UID verification, and explicit no-fallback errors (rulings Q4–Q7).

#[cfg(not(unix))]
use std::fs::{self, File};
#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter};
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, format_id, hex};
use patmat_core::service::{DaemonStartMode, DaemonStopReason};
use patmat_core::transport::{
    RELAY_PROTOCOL_VERSION, RelayDescriptor, RelayRequestEnvelope, RelayResponseEnvelope,
    constant_time_eq_bytes, is_valid_lowercase_hex, relay_request_signing_input,
    relay_response_signing_input,
};
use patmat_proto::{
    ClientKind, DaemonPrepareUninstallParams, DaemonPrepareUninstallResult,
    DaemonResumeQueueParams, DaemonResumeQueueResult, DaemonStatusResult, DaemonStopParams,
    DaemonWorkInventoryResult, FrameError, HelloParams, HelloResult, MAX_FRAME_BYTES, Method,
    PROTO_VERSION, RpcRequest, RpcResponse, capability, read_frame_cancellable, rpc_code,
    write_frame,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::daemon::handlers::is_allowed_on_private_relay;
use crate::daemon::relay::{decode_hex_32, read_private_file_bounded, write_private_file_atomic};
use crate::paths::{
    PrivatePathCheckError, RuntimePaths, open_private_lock_file, open_private_lock_file_classified,
    verify_existing_private_dir, verify_private_regular_file,
};
use crate::sys::{
    FlockGuard, LocalIpcStream, daemon_now_ms, hmac_sha256_hex, random_16, verify_peer_credentials,
};

const STARTUP_DEADLINE: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const HELLO_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Daemon startup environment allowlist (rulings Q4).
/// Includes non-identity CLI transcript/data directory overrides (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`,
/// `ANTIGRAVITY_CLI_DATA_DIR`, `AGY_APP_DATA_DIR`, `GROK_HOME`) so Codex, AGY, Claude, and Grok
/// transcript discovery works in both custom-home and isolated test environments (#43/#44/#45).
pub(crate) const DAEMON_ENV_ALLOWLIST: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "ANTIGRAVITY_CLI_DATA_DIR",
    "AGY_APP_DATA_DIR",
    "GROK_HOME",
];

/// Linux-only non-identity desktop/XDG session variables needed by the detached daemon to locate
/// `XDG_RUNTIME_DIR` sockets, `systemd --user` bus, and graphical Polkit agents (Issue #50).
/// Terminal/agent identity variables (`HERDR_*`, `HC_*`, `TMUX`, `SSH_TTY`, `CODEX_THREAD_ID`,
/// `PATMAT_MANAGE*`, etc.) remain strictly scrubbed.
#[cfg(target_os = "linux")]
pub(crate) const LINUX_DAEMON_SESSION_ENV_ALLOWLIST: &[&str] = &[
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "XDG_SESSION_TYPE",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
];

/// Cancellation token allowing a caller (e.g. MCP `notifications/cancelled` or client disconnect)
/// to abort a blocked IPC wait cleanly and shut down the socket so the daemon releases its waiter.
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    stream: Arc<Mutex<Option<LocalIpcStream>>>,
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

    fn bind_stream(&self, s: Option<LocalIpcStream>) {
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

struct RelayClient {
    paths: RuntimePaths,
    client_kind: ClientKind,
    host: HostKind,
    descriptor: RelayDescriptor,
    mac_key: [u8; 32],
}

struct RelayRequestGuard {
    _lock: FlockGuard,
    lease_path: PathBuf,
    resp_path: PathBuf,
}

impl Drop for RelayRequestGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.resp_path);
        let _ = fs::remove_file(&self.lease_path);
    }
}

enum ClientTransport {
    Direct {
        reader: BufReader<LocalIpcStream>,
        writer: BufWriter<LocalIpcStream>,
        #[cfg(feature = "test-support")]
        test_state_dir: Option<PathBuf>,
    },
    PrivateRelay(Box<RelayClient>),
}

/// An authenticated IPC connection to the local per-user daemon (direct local IPC by default, or
/// host-permitted private file-relay strictly for restricted ordinary clients).
pub struct DaemonClient {
    transport: ClientTransport,
    hello: HelloResult,
    next_id: u64,
}

fn is_os_direct_ipc_restricted(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error().is_some_and(|code| {
            matches!(
                code,
                libc::EPERM | libc::EACCES | libc::EROFS | libc::EOPNOTSUPP
            )
        })
    }
    #[cfg(not(unix))]
    {
        err.raw_os_error()
            .is_some_and(|code| matches!(code, 5 | 19))
    }
}

/// Structured internal classification for pre-write direct-IPC connection failures (FIX-17.4).
///
/// Replaces English error-message substring checks so private file-relay fallback is eligible
/// ONLY on genuine OS-level direct-IPC access restrictions observed BEFORE any request write
/// begins. Directory/socket replacement, unsafe permissions/DACL, `auth_denied`, handshake or
/// post-write errors, and management operations NEVER fall back to relay.
#[derive(Debug)]
enum DirectConnectFailure {
    Restricted {
        #[allow(dead_code)]
        io: std::io::Error,
        error: PatmatError,
    },
    Integrity(PatmatError),
    Other(PatmatError),
}

impl DirectConnectFailure {
    fn into_patmat_error(self) -> PatmatError {
        match self {
            DirectConnectFailure::Restricted { error, .. }
            | DirectConnectFailure::Integrity(error)
            | DirectConnectFailure::Other(error) => error,
        }
    }

    fn allows_ordinary_relay_fallback(&self) -> bool {
        matches!(self, DirectConnectFailure::Restricted { .. })
    }
}

fn classify_path_check_failure(
    kind: ClientKind,
    err: PrivatePathCheckError,
) -> DirectConnectFailure {
    match err {
        PrivatePathCheckError::Integrity(e) => DirectConnectFailure::Integrity(e),
        PrivatePathCheckError::OsIo { io, error } => {
            if is_os_direct_ipc_restricted(&io) {
                if matches!(kind, ClientKind::ManageCli | ClientKind::ManageMcp) {
                    DirectConnectFailure::Other(management_direct_ipc_required_err())
                } else {
                    DirectConnectFailure::Restricted { io, error }
                }
            } else {
                DirectConnectFailure::Other(error)
            }
        }
    }
}

fn classify_direct_connect_io_error(
    paths: &RuntimePaths,
    kind: ClientKind,
    err: std::io::Error,
) -> DirectConnectFailure {
    if is_os_direct_ipc_restricted(&err) {
        if matches!(kind, ClientKind::ManageCli | ClientKind::ManageMcp) {
            DirectConnectFailure::Other(management_direct_ipc_required_err())
        } else {
            let error = PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!(
                    "cannot reach the patmat daemon at {}: {err}",
                    paths.socket_path.display()
                ),
            )
            .with_stage("daemon");
            DirectConnectFailure::Restricted { io: err, error }
        }
    } else {
        DirectConnectFailure::Other(daemon_unavailable(paths))
    }
}

fn test_simulated_direct_ipc_restricted(#[allow(unused_variables)] paths: &RuntimePaths) -> bool {
    #[cfg(feature = "test-support")]
    {
        paths.test_mode && std::env::var("PATMAT_TEST_RESTRICT_DIRECT_IPC").as_deref() == Ok("1")
    }
    #[cfg(not(feature = "test-support"))]
    {
        false
    }
}

fn management_direct_ipc_required_err() -> PatmatError {
    PatmatError::new(
        ErrorCode::AuthDenied,
        "direct local IPC is restricted; global management and management sessions strictly require a direct verifiable local IPC connection and cannot use private file-relay.",
    )
    .with_stage("auth")
    .with_recovery(ErrorRecovery::NeedsUser)
    .with_retry_safe(false)
}

fn direct_only_ordinary_ipc_required_err() -> PatmatError {
    PatmatError::new(
        ErrorCode::NotAuthorized,
        "direct local IPC is restricted; prompt-bounded text answers strictly require a direct verifiable local IPC connection and cannot fall back to private file-relay.",
    )
    .with_stage("auth")
    .with_recovery(ErrorRecovery::NeedsUser)
    .with_retry_safe(false)
}

fn client_kind_wire_str(kind: ClientKind) -> &'static str {
    match kind {
        ClientKind::Cli => "cli",
        ClientKind::Mcp => "mcp",
        ClientKind::ManageCli => "manage_cli",
        ClientKind::ManageMcp => "manage_mcp",
        ClientKind::Doctor => "doctor",
        ClientKind::Selftest => "selftest",
    }
}

impl RelayClient {
    fn open(
        paths: &RuntimePaths,
        client_kind: ClientKind,
        host: HostKind,
    ) -> Result<(Self, HelloResult), PatmatError> {
        if !matches!(
            client_kind,
            ClientKind::Cli | ClientKind::Mcp | ClientKind::Doctor
        ) {
            return Err(management_direct_ipc_required_err());
        }

        // Verify relay directory structure strictly (0700, same UID, non-symlink).
        // Missing relay dir means the host/daemon has not permitted private file-relay.
        for dir in [
            paths.relay_dir(),
            paths.relay_requests_dir(),
            paths.relay_responses_dir(),
            paths.relay_leases_dir(),
        ] {
            if !verify_existing_private_dir(&dir, paths.uid)? {
                return Err(PatmatError::new(
                    ErrorCode::NotAuthorized,
                    format!(
                        "direct local IPC is restricted and private file-relay is not permitted for host '{}'.",
                        host.as_str()
                    ),
                )
                .with_stage("relay")
                .with_host(host.as_str())
                .with_recovery(ErrorRecovery::NeedsUser)
                .with_retry_safe(false)
                .with_next_step("Restore direct IPC access to patmatd.sock, or explicitly enable [relay] for this host in config.toml."));
            }
        }

        let desc_path = paths.relay_descriptor_path();
        if fs::symlink_metadata(&desc_path).is_err() {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "direct local IPC is restricted and private file-relay is not permitted for host '{}'.",
                    host.as_str()
                ),
            )
            .with_stage("relay")
            .with_host(host.as_str())
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
            .with_next_step("Restore direct IPC access to patmatd.sock, or explicitly enable [relay] for this host in config.toml."));
        }
        verify_private_regular_file(&desc_path, paths.uid, 65_536, "relay")?;
        let raw_desc = read_private_file_bounded(&desc_path, paths.uid, 65_536)?;
        let descriptor: RelayDescriptor = serde_json::from_slice(&raw_desc).map_err(|_| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                "malformed private file-relay descriptor",
            )
            .with_stage("relay")
        })?;
        if descriptor.version != RELAY_PROTOCOL_VERSION {
            return Err(PatmatError::new(
                ErrorCode::ProtocolMismatch,
                format!(
                    "private file-relay version {} is unsupported (expected {RELAY_PROTOCOL_VERSION})",
                    descriptor.version
                ),
            )
            .with_stage("relay"));
        }
        if !descriptor.allowed_hosts.contains(&host) {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "direct local IPC is restricted and private file-relay is not permitted for host '{}'.",
                    host.as_str()
                ),
            )
            .with_stage("relay")
            .with_host(host.as_str())
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false));
        }
        let mac_key = decode_hex_32(&descriptor.mac_key_hex).ok_or_else(|| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                "private file-relay descriptor contains an invalid MAC key",
            )
            .with_stage("relay")
        })?;

        let hello = HelloResult {
            proto: PROTO_VERSION,
            daemon_version: descriptor.daemon_version.clone(),
            schema_version: descriptor.schema_version,
            daemon_id: descriptor.daemon_id.clone(),
            pid: descriptor.daemon_pid,
            max_frame_bytes: descriptor.max_frame_bytes,
            build_revision: None,
            daemon_executable: None,
            daemon_binary_sha256: None,
            capabilities: descriptor.capabilities.clone(),
        };
        Ok((
            RelayClient {
                paths: paths.clone(),
                client_kind,
                host,
                descriptor,
                mac_key,
            },
            hello,
        ))
    }

    fn call_cancellable_raw(
        &mut self,
        method: &str,
        params_val: Value,
        timeout: Duration,
        cancel: Option<&CancelToken>,
        is_interrupted: impl Fn() -> bool,
    ) -> CancellableCall<RpcResponse> {
        // Defense-in-depth client check: never emit management/daemon-control methods OR
        // prompt-bounded restricted text answers over private file-relay (zero persistence!).
        let parsed_method = Method::parse(method);
        let allowed = parsed_method
            .is_some_and(|m| is_allowed_on_private_relay(m, &params_val, self.client_kind));
        if !allowed {
            let msg = if parsed_method == Some(Method::Answer) {
                "prompt-bounded text answers are forbidden over private file-relay to guarantee zero persistence; direct verifiable IPC is required."
                    .to_string()
            } else {
                format!(
                    "method '{method}' is not permitted over private file-relay; global management requires direct verifiable IPC."
                )
            };
            return CancellableCall::Err(
                PatmatError::new(ErrorCode::NotAuthorized, msg)
                    .with_stage("auth")
                    .with_retry_safe(false),
            );
        }

        if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
            return CancellableCall::Cancelled;
        }

        // Re-verify relay directories right before writing (guards against runtime chmod/symlink).
        for dir in [
            self.paths.relay_dir(),
            self.paths.relay_requests_dir(),
            self.paths.relay_responses_dir(),
            self.paths.relay_leases_dir(),
        ] {
            match verify_existing_private_dir(&dir, self.paths.uid) {
                Ok(true) => {}
                Ok(false) => {
                    return CancellableCall::Err(
                        PatmatError::new(
                            ErrorCode::NotAuthorized,
                            "private file-relay directory is unavailable",
                        )
                        .with_stage("relay")
                        .with_retry_safe(false),
                    );
                }
                Err(err) => return CancellableCall::Err(err),
            }
        }

        let relay_id = format_id(IdKind::Relay, random_16());
        let nonce = hex(&random_16());
        let leases_dir = self.paths.relay_leases_dir();
        let lease_path = leases_dir.join(format!("{relay_id}.lease"));
        let resp_path = self
            .paths
            .relay_responses_dir()
            .join(format!("{relay_id}.resp.json"));

        // Atomically create & exclusively flock a hidden lease file BEFORE renaming into leases/
        // so the daemon never observes an unlocked brand-new lease.
        let tmp_lease = leases_dir.join(format!(".tmp.lease.{}", hex(&random_16())));
        #[cfg(unix)]
        let lease_res = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_lease);
        #[cfg(windows)]
        let lease_res = patmat::sys_windows::open_private_file_windows(
            &tmp_lease, true, true, false, true, false,
        );
        let lease_file: File = match lease_res {
            Ok(f) => f,
            Err(e) => {
                return CancellableCall::Err(
                    PatmatError::new(
                        ErrorCode::IpcError,
                        format!("failed creating private relay lease: {e}"),
                    )
                    .with_stage("relay")
                    .with_retry_safe(false),
                );
            }
        };
        #[cfg(unix)]
        let _ = fs::set_permissions(&tmp_lease, fs::Permissions::from_mode(0o600));
        let lock_guard = match FlockGuard::try_lock_exclusive(lease_file) {
            Ok(Some(g)) => g,
            Ok(None) => {
                let _ = fs::remove_file(&tmp_lease);
                return CancellableCall::Err(
                    PatmatError::new(ErrorCode::Busy, "private relay lease lock contention")
                        .with_stage("relay")
                        .with_retry_safe(false),
                );
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_lease);
                return CancellableCall::Err(e);
            }
        };
        if let Err(e) = fs::rename(&tmp_lease, &lease_path) {
            let _ = fs::remove_file(&tmp_lease);
            return CancellableCall::Err(
                PatmatError::new(
                    ErrorCode::IpcError,
                    format!("failed publishing private relay lease: {e}"),
                )
                .with_stage("relay")
                .with_retry_safe(false),
            );
        }
        let _guard = RelayRequestGuard {
            _lock: lock_guard,
            lease_path: lease_path.clone(),
            resp_path: resp_path.clone(),
        };

        let pane_id = params_val
            .get("caller")
            .and_then(|c| c.get("pane_id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let session_endpoint = params_val
            .get("caller")
            .and_then(|c| match self.host {
                HostKind::Herdr => c.get("socket_path"),
                HostKind::Hc => c.get("hc_terminal_socket"),
            })
            .and_then(Value::as_str)
            .map(str::to_string);

        let created_at_ms = daemon_now_ms(&self.paths);
        let requested_ttl_ms = (timeout.as_millis() as i64)
            .max(self.descriptor.default_ttl_ms)
            .min(self.descriptor.max_ttl_ms);
        let expires_at_ms = created_at_ms.saturating_add(requested_ttl_ms);

        let params_bytes = match serde_json::to_vec(&params_val) {
            Ok(b) => b,
            Err(e) => {
                return CancellableCall::Err(
                    PatmatError::new(ErrorCode::InternalError, format!("serialize params: {e}"))
                        .with_stage("relay"),
                );
            }
        };
        let params_sha_hex = hex(&Sha256::digest(&params_bytes));
        let mut env = RelayRequestEnvelope {
            version: RELAY_PROTOCOL_VERSION,
            relay_id: relay_id.clone(),
            nonce: nonce.clone(),
            daemon_id: self.descriptor.daemon_id.clone(),
            client_kind: client_kind_wire_str(self.client_kind).to_string(),
            method: method.to_string(),
            host: self.host,
            pane_id,
            session_endpoint,
            created_at_ms,
            expires_at_ms,
            params: params_val,
            auth_mac: String::new(),
        };
        env.auth_mac = hmac_sha256_hex(
            &self.mac_key,
            &relay_request_signing_input(&env, &params_sha_hex),
        );

        let encoded = match serde_json::to_vec(&env) {
            Ok(b) => b,
            Err(e) => {
                return CancellableCall::Err(
                    PatmatError::new(
                        ErrorCode::InternalError,
                        format!("encode relay request: {e}"),
                    )
                    .with_stage("relay"),
                );
            }
        };
        if encoded.len() > self.descriptor.max_request_bytes {
            return CancellableCall::Err(
                PatmatError::new(
                    ErrorCode::MessageTooLarge,
                    format!(
                        "private file-relay request exceeds {} bytes",
                        self.descriptor.max_request_bytes
                    ),
                )
                .with_stage("relay"),
            );
        }

        let req_target = self
            .paths
            .relay_requests_dir()
            .join(format!("{relay_id}.req.json"));
        if let Err(err) = write_private_file_atomic(
            &self.paths.relay_requests_dir(),
            &req_target,
            &relay_id,
            &encoded,
        ) {
            return CancellableCall::Err(err);
        }

        // Test-only post-publish unknown-outcome fault hook (never switches channel or resends!).
        #[cfg(feature = "test-support")]
        if self.paths.test_mode {
            let fault = self
                .paths
                .state_dir
                .join("test_relay_drop_after_publish.flag");
            if fault.exists() {
                let _ = fs::remove_file(&fault);
                return CancellableCall::Err(
                    PatmatError::new(
                        ErrorCode::IpcError,
                        "private file-relay lost response after publishing request (outcome unknown)",
                    )
                    .with_stage("relay")
                    .with_retry_safe(false),
                );
            }
        }

        // Wait for daemon response file. Once published, NEVER auto-resend or switch channels.
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
                return CancellableCall::Cancelled;
            }
            if fs::symlink_metadata(&resp_path).is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                return CancellableCall::Err(
                    PatmatError::new(
                        ErrorCode::IpcError,
                        "private file-relay timed out waiting for daemon response",
                    )
                    .with_stage("relay")
                    .with_retry_safe(false),
                );
            }
            thread::sleep(Duration::from_millis(15));
        }

        if let Err(err) =
            verify_private_regular_file(&resp_path, self.paths.uid, MAX_FRAME_BYTES as u64, "relay")
        {
            return CancellableCall::Err(err);
        }
        let resp_bytes =
            match read_private_file_bounded(&resp_path, self.paths.uid, MAX_FRAME_BYTES) {
                Ok(b) => b,
                Err(err) => return CancellableCall::Err(err),
            };
        let _ = fs::remove_file(&resp_path);

        let resp_env: RelayResponseEnvelope = match serde_json::from_slice(&resp_bytes) {
            Ok(r) => r,
            Err(e) => {
                return CancellableCall::Err(
                    PatmatError::new(
                        ErrorCode::IpcError,
                        format!("invalid private file-relay response JSON: {e}"),
                    )
                    .with_stage("relay")
                    .with_retry_safe(false),
                );
            }
        };
        if resp_env.version != RELAY_PROTOCOL_VERSION
            || resp_env.relay_id != relay_id
            || resp_env.daemon_id != self.descriptor.daemon_id
            || (!resp_env.nonce.is_empty() && resp_env.nonce != nonce)
        {
            return CancellableCall::Err(
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    "private file-relay response envelope identity mismatch",
                )
                .with_stage("relay")
                .with_retry_safe(false),
            );
        }
        let inner_bytes = match serde_json::to_vec(&resp_env.response) {
            Ok(b) => b,
            Err(e) => {
                return CancellableCall::Err(
                    PatmatError::new(
                        ErrorCode::IpcError,
                        format!("re-encode relay response: {e}"),
                    )
                    .with_stage("relay"),
                );
            }
        };
        let inner_sha_hex = hex(&Sha256::digest(&inner_bytes));
        let expected_mac = hmac_sha256_hex(
            &self.mac_key,
            &relay_response_signing_input(&resp_env, &inner_sha_hex),
        );
        if !is_valid_lowercase_hex(&resp_env.auth_mac, 64)
            || !constant_time_eq_bytes(resp_env.auth_mac.as_bytes(), expected_mac.as_bytes())
        {
            return CancellableCall::Err(
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    "private file-relay response failed MAC authentication",
                )
                .with_stage("relay")
                .with_retry_safe(false),
            );
        }

        let rpc_resp: RpcResponse = match serde_json::from_value(resp_env.response) {
            Ok(r) => r,
            Err(e) => {
                return CancellableCall::Err(
                    PatmatError::new(
                        ErrorCode::IpcError,
                        format!("invalid RPC response inside private file-relay envelope: {e}"),
                    )
                    .with_stage("relay")
                    .with_retry_safe(false),
                );
            }
        };
        CancellableCall::Ok(rpc_resp)
    }

    fn call_cancellable_rich<R: DeserializeOwned>(
        &mut self,
        method: &str,
        params_val: Value,
        timeout: Duration,
        cancel: Option<&CancelToken>,
        is_interrupted: impl Fn() -> bool,
    ) -> RichCancellableCall<R> {
        match self.call_cancellable_raw(method, params_val, timeout, cancel, is_interrupted) {
            CancellableCall::Ok(rpc_resp) => decode_rpc_response_rich(rpc_resp),
            CancellableCall::Err(e) => RichCancellableCall::Err(e, None),
            CancellableCall::Cancelled => RichCancellableCall::Cancelled,
        }
    }
}

fn decode_rpc_response_rich<R: DeserializeOwned>(resp: RpcResponse) -> RichCancellableCall<R> {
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

impl DaemonClient {
    /// Connect to an already-running daemon without starting one or creating any runtime
    /// directories or lock files (`status`, `stop`, `doctor --no-start`).
    /// Strictly direct local IPC ONLY (never uses private file-relay).
    pub fn connect_existing(paths: &RuntimePaths, kind: ClientKind) -> Result<Self, PatmatError> {
        if test_simulated_direct_ipc_restricted(paths) {
            if matches!(kind, ClientKind::ManageCli | ClientKind::ManageMcp) {
                return Err(management_direct_ipc_required_err());
            }
            return Err(daemon_unavailable(paths));
        }
        if !paths.verify_existing_socket_path_safe()? {
            return Err(daemon_unavailable(paths));
        }
        let stream = LocalIpcStream::connect(&paths.socket_path).map_err(|e| {
            if is_os_direct_ipc_restricted(&e)
                && matches!(kind, ClientKind::ManageCli | ClientKind::ManageMcp)
            {
                management_direct_ipc_required_err()
            } else {
                daemon_unavailable(paths)
            }
        })?;
        Self::handshake(stream, paths, kind)
    }

    /// Connect to the daemon strictly over direct local IPC, automatically starting it on demand
    /// under `spawn.lock` if absent (rulings Q4, Q7). Never falls back to direct host calls or
    /// private file-relay. Used for management clients, selftest, and explicit daemon lifecycle.
    pub fn connect_or_start(paths: &RuntimePaths, kind: ClientKind) -> Result<Self, PatmatError> {
        if test_simulated_direct_ipc_restricted(paths) {
            if matches!(kind, ClientKind::ManageCli | ClientKind::ManageMcp) {
                return Err(management_direct_ipc_required_err());
            }
            return Err(daemon_unavailable(paths));
        }
        let (client, _) = Self::connect_or_start_with_mode(paths, kind, DaemonStartMode::OnDemand)?;
        Ok(client)
    }

    /// Connect to the daemon strictly over direct local IPC for privacy-sensitive ordinary
    /// operations (such as prompt-bounded `answer` with `prompt_text`) that MUST NEVER fall back
    /// to private file-relay. When direct local IPC is restricted (including
    /// `PATMAT_TEST_RESTRICT_DIRECT_IPC=1`), returns `ErrorCode::NotAuthorized` (exit 9, stage
    /// `"auth"`, `retry_safe = false`) without probing or touching the relay directory.
    pub fn connect_or_start_direct_only_ordinary(
        paths: &RuntimePaths,
        kind: ClientKind,
    ) -> Result<Self, PatmatError> {
        if !matches!(kind, ClientKind::Cli | ClientKind::Mcp | ClientKind::Doctor) {
            return Self::connect_or_start(paths, kind);
        }
        if test_simulated_direct_ipc_restricted(paths) {
            return Err(direct_only_ordinary_ipc_required_err());
        }
        match Self::connect_or_start_with_mode_classified(paths, kind, DaemonStartMode::OnDemand) {
            Ok((client, _)) => Ok(client),
            Err(failure) if failure.allows_ordinary_relay_fallback() => {
                Err(direct_only_ordinary_ipc_required_err())
            }
            Err(failure) => Err(failure.into_patmat_error()),
        }
    }

    /// Connect to the daemon for ordinary collaboration and already-permitted parent/child
    /// operations (`ClientKind::Cli | ClientKind::Mcp`):
    /// - Direct local IPC is ALWAYS preferred first.
    /// - ONLY when direct local IPC fails BEFORE any request write due to direct-connect
    ///   restriction (`EPERM`/`EACCES`/`EROFS`/`EOPNOTSUPP`, or `test-support` restriction) AND
    ///   the host explicitly permits private file-relay (`relay/relay.json` `0600` allowlisting
    ///   `caller_host`), falls back cleanly to private file-relay.
    /// - NEVER falls back on unsafe directory/symlink integrity errors (`0755` / symlink), NEVER
    ///   switches channels after a write begins, and NEVER permits management over relay.
    pub fn connect_or_start_ordinary(
        paths: &RuntimePaths,
        kind: ClientKind,
        caller_host: Option<HostKind>,
    ) -> Result<Self, PatmatError> {
        if !matches!(kind, ClientKind::Cli | ClientKind::Mcp | ClientKind::Doctor) {
            return Self::connect_or_start(paths, kind);
        }

        if test_simulated_direct_ipc_restricted(paths) {
            return Self::open_restricted_relay(paths, kind, caller_host);
        }

        match Self::connect_or_start_with_mode_classified(paths, kind, DaemonStartMode::OnDemand) {
            Ok((client, _)) => Ok(client),
            Err(failure) if failure.allows_ordinary_relay_fallback() => {
                Self::open_restricted_relay(paths, kind, caller_host)
            }
            Err(failure) => Err(failure.into_patmat_error()),
        }
    }

    fn open_restricted_relay(
        paths: &RuntimePaths,
        kind: ClientKind,
        caller_host: Option<HostKind>,
    ) -> Result<Self, PatmatError> {
        let Some(host) = caller_host else {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                "direct local IPC is restricted and caller host is unknown; private file-relay requires an explicit host-permitted context.",
            )
            .with_stage("relay")
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false));
        };
        let (relay, hello) = RelayClient::open(paths, kind, host)?;
        Ok(DaemonClient {
            transport: ClientTransport::PrivateRelay(Box::new(relay)),
            hello,
            next_id: 1,
        })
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
        Self::connect_or_start_with_mode_classified(paths, kind, start_mode)
            .map_err(DirectConnectFailure::into_patmat_error)
    }

    fn connect_or_start_with_mode_classified(
        paths: &RuntimePaths,
        kind: ClientKind,
        start_mode: DaemonStartMode,
    ) -> Result<(Self, bool), DirectConnectFailure> {
        // 1. Fast path: verify existing runtime/socket path strictly read-only, connect, and complete hello.
        if paths
            .verify_existing_socket_path_safe_classified()
            .map_err(|e| classify_path_check_failure(kind, e))?
        {
            match LocalIpcStream::connect(&paths.socket_path) {
                Ok(stream) => {
                    return Ok((
                        Self::handshake(stream, paths, kind)
                            .map_err(DirectConnectFailure::Other)?,
                        true,
                    ));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(e) => return Err(classify_direct_connect_io_error(paths, kind, e)),
            }
        }

        // 2. Ensure private directories and acquire `spawn.lock` exclusively (rulings Q7).
        paths
            .ensure_private_dirs_classified()
            .map_err(|e| classify_path_check_failure(kind, e))?;
        let spawn_lock_file = open_private_lock_file_classified(&paths.spawn_lock, paths.uid)
            .map_err(|e| classify_path_check_failure(kind, e))?;
        let _spawn_guard = FlockGuard::lock_exclusive_blocking(spawn_lock_file)
            .map_err(DirectConnectFailure::Other)?;

        // 3. Reconnect and repeat hello under `spawn.lock` in case a peer just started it.
        if paths
            .verify_existing_socket_path_safe_classified()
            .map_err(|e| classify_path_check_failure(kind, e))?
        {
            match LocalIpcStream::connect(&paths.socket_path) {
                Ok(stream) => {
                    return Ok((
                        Self::handshake(stream, paths, kind)
                            .map_err(DirectConnectFailure::Other)?,
                        true,
                    ));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(e) => return Err(classify_direct_connect_io_error(paths, kind, e)),
            }
        }

        // 4. Start exactly one detached daemon with scrubbed environment (rulings Q4).
        spawn_detached_daemon(paths, start_mode).map_err(DirectConnectFailure::Other)?;

        // 5. Poll readiness every 50 ms until the 5-second deadline (rulings Q7).
        let client = Self::poll_ready_after_spawn_classified(paths, kind)?;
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
            if let Ok(stream) = LocalIpcStream::connect(&paths.socket_path) {
                if let Ok(mut old) = Self::handshake(stream, paths, kind) {
                    stopped_id = Some(old.hello().daemon_id.clone());
                    old.daemon_stop_with_reason(DaemonStopReason::RestartHandoff)?;
                    drop(old);
                }
            }
        }
        // Always ensure any stopping daemon has released `daemon.lock` before respawning, even
        // when `socket_path` still existed mid-shutdown and connect/handshake failed.
        if stopped_id.is_some() {
            wait_for_daemon_lock_release(paths, stop_timeout)?;
        } else {
            let _ = wait_for_daemon_lock_release(paths, stop_timeout.min(Duration::from_secs(5)));
        }

        spawn_detached_daemon(paths, DaemonStartMode::Restart)?;
        let client = Self::poll_ready_after_spawn(paths, kind)?;
        Ok((client, stopped_id))
    }

    fn poll_ready_after_spawn(paths: &RuntimePaths, kind: ClientKind) -> Result<Self, PatmatError> {
        Self::poll_ready_after_spawn_classified(paths, kind)
            .map_err(DirectConnectFailure::into_patmat_error)
    }

    fn poll_ready_after_spawn_classified(
        paths: &RuntimePaths,
        kind: ClientKind,
    ) -> Result<Self, DirectConnectFailure> {
        let deadline = Instant::now() + STARTUP_DEADLINE;
        loop {
            if paths
                .verify_existing_socket_path_safe_classified()
                .map_err(|e| classify_path_check_failure(kind, e))?
            {
                match LocalIpcStream::connect(&paths.socket_path) {
                    Ok(stream) => {
                        return Self::handshake(stream, paths, kind)
                            .map_err(DirectConnectFailure::Other);
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                        ) => {}
                    Err(e) => return Err(classify_direct_connect_io_error(paths, kind, e)),
                }
            }
            if Instant::now() >= deadline {
                return Err(DirectConnectFailure::Other(daemon_unavailable(paths)));
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn handshake(
        stream: LocalIpcStream,
        paths: &RuntimePaths,
        kind: ClientKind,
    ) -> Result<Self, PatmatError> {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(HELLO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HELLO_TIMEOUT));

        // Verify peer UID before exchanging application data (rulings Q5).
        verify_peer_credentials(&stream, paths.uid)?;

        let writer_stream = stream.try_clone().map_err(|e| {
            PatmatError::new(ErrorCode::IpcError, format!("socket clone failed: {e}"))
                .with_stage("ipc")
        })?;
        let mut client = DaemonClient {
            transport: ClientTransport::Direct {
                reader: BufReader::new(stream),
                writer: BufWriter::new(writer_stream),
                #[cfg(feature = "test-support")]
                test_state_dir: paths.test_mode.then(|| paths.state_dir.clone()),
            },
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
    ) -> Result<R, Box<(PatmatError, Option<Value>)>> {
        match self.call_cancellable_inner(method, params, timeout, None, || false) {
            RichCancellableCall::Ok(r) => Ok(r),
            RichCancellableCall::Err(e, data) => Err(Box::new((e, data))),
            RichCancellableCall::Cancelled => Err(Box::new((
                PatmatError::new(ErrorCode::IpcError, "IPC request interrupted").with_stage("ipc"),
                None,
            ))),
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
        let params_val = match serde_json::to_value(params) {
            Ok(v) => v,
            Err(e) => {
                return RichCancellableCall::Err(
                    PatmatError::new(ErrorCode::InternalError, format!("serialize params: {e}")),
                    None,
                );
            }
        };

        // Once a transport is established, EVERY call executes strictly once on that transport:
        // NEVER switches channels and NEVER auto-resends on unknown write/read outcomes (Issue #48 AC1).
        match &mut self.transport {
            ClientTransport::PrivateRelay(relay) => {
                relay.call_cancellable_rich(method, params_val, timeout, cancel, is_interrupted)
            }
            ClientTransport::Direct {
                reader,
                writer,
                #[cfg(feature = "test-support")]
                test_state_dir,
            } => {
                let _ = reader.get_ref().set_read_timeout(Some(timeout));
                let _ = writer.get_ref().set_write_timeout(Some(timeout));

                let id = self.next_id;
                self.next_id += 1;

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
                            PatmatError::new(
                                ErrorCode::InternalError,
                                format!("encode request: {e}"),
                            ),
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
                    c.bind_stream(reader.get_ref().try_clone().ok());
                    StreamBindGuard(c)
                });
                if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
                    return RichCancellableCall::Cancelled;
                }

                if let Err(e) = write_frame(writer, &encoded) {
                    if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
                        return RichCancellableCall::Cancelled;
                    }
                    return RichCancellableCall::Err(
                        PatmatError::new(ErrorCode::IpcError, format!("IPC write failed: {e}"))
                            .with_stage("ipc")
                            .with_retry_safe(false),
                        None,
                    );
                }

                // Test-only post-write drop hook proving Direct IPC NEVER switches to private
                // file-relay or auto-resends when write outcome becomes unknown (Issue #48 AC1).
                #[cfg(feature = "test-support")]
                if method != "hello" {
                    if let Some(sd) = test_state_dir.as_ref() {
                        let fault = sd.join("test_drop_after_write.flag");
                        if fault.exists() {
                            let _ = fs::remove_file(&fault);
                            let _ = reader.get_ref().shutdown(Shutdown::Both);
                            return RichCancellableCall::Err(
                                PatmatError::new(
                                    ErrorCode::IpcError,
                                    "IPC connection dropped after write (outcome unknown; must not switch channel or auto-resend)",
                                )
                                .with_stage("ipc")
                                .with_retry_safe(false),
                                None,
                            );
                        }
                    }
                }

                let frame = match read_frame_cancellable(reader, MAX_FRAME_BYTES, || {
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
                            .with_stage("ipc")
                            .with_retry_safe(false),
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
                                .with_stage("ipc")
                                .with_retry_safe(false),
                            None,
                        );
                    }
                    Err(e) => {
                        if cancel.is_some_and(CancelToken::is_cancelled) || is_interrupted() {
                            return RichCancellableCall::Cancelled;
                        }
                        return RichCancellableCall::Err(
                            PatmatError::new(ErrorCode::IpcError, format!("IPC read failed: {e}"))
                                .with_stage("ipc")
                                .with_retry_safe(false),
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
                            .with_stage("ipc")
                            .with_retry_safe(false),
                            None,
                        );
                    }
                };

                decode_rpc_response_rich(resp)
            }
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

    pub fn daemon_work_inventory(&mut self) -> Result<DaemonWorkInventoryResult, PatmatError> {
        self.call("daemon_work_inventory", &serde_json::json!({}))
    }

    pub fn daemon_prepare_uninstall(
        &mut self,
        continue_with_active_work: bool,
        purge_data: bool,
    ) -> Result<DaemonPrepareUninstallResult, PatmatError> {
        self.call(
            "daemon_prepare_uninstall",
            &DaemonPrepareUninstallParams {
                continue_with_active_work,
                purge_data,
            },
        )
    }

    pub fn daemon_resume_queue(
        &mut self,
        confirm: bool,
        confirmed_by: Option<String>,
    ) -> Result<DaemonResumeQueueResult, PatmatError> {
        self.call(
            "daemon_resume_queue",
            &DaemonResumeQueueParams {
                confirm,
                confirmed_by,
            },
        )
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
    #[cfg(unix)]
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
    #[cfg(windows)]
    let stderr_file =
        patmat::sys_windows::open_private_file_windows(&log_path, false, true, true, false, true)
            .map_err(|e| {
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("cannot open daemon log {}: {e}", log_path.display()),
            )
            .with_stage("daemon")
        })?;

    let mut cmd = Command::new(exe);
    cmd.args(["daemon", "run", "--start-mode", start_mode.as_str()]);
    #[cfg(unix)]
    cmd.current_dir("/");
    #[cfg(windows)]
    cmd.current_dir(&paths.state_dir);
    cmd.env_clear();

    for &key in DAEMON_ENV_ALLOWLIST {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    #[cfg(target_os = "linux")]
    for &key in LINUX_DAEMON_SESSION_ENV_ALLOWLIST {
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

    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    #[cfg(windows)]
    cmd.creation_flags(patmat::sys_windows::DETACHED_DAEMON_CREATION_FLAGS);

    #[cfg(windows)]
    let spawn_res = patmat::sys_windows::with_non_inheritable_stdio_handles_windows(|| cmd.spawn());
    #[cfg(not(windows))]
    let spawn_res = cmd.spawn();

    spawn_res.map_err(|e| {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::effective_uid;
    use tempfile::TempDir;

    fn test_paths(state_dir: PathBuf, runtime_dir: PathBuf) -> RuntimePaths {
        RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid: effective_uid(),
        }
    }

    #[cfg(unix)]
    fn seed_valid_relay_descriptor(paths: &RuntimePaths, allowed_hosts: Vec<HostKind>) {
        use std::os::unix::fs::PermissionsExt;
        for dir in [
            paths.state_dir.clone(),
            paths.relay_dir(),
            paths.relay_requests_dir(),
            paths.relay_responses_dir(),
            paths.relay_leases_dir(),
        ] {
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let desc = RelayDescriptor {
            version: RELAY_PROTOCOL_VERSION,
            daemon_id: "d_0123456789abcdef0123456789abcdef".into(),
            daemon_version: VERSION.to_string(),
            schema_version: 5,
            daemon_pid: std::process::id(),
            generation: 1,
            allowed_hosts,
            max_frame_bytes: MAX_FRAME_BYTES,
            max_request_bytes: MAX_FRAME_BYTES,
            default_ttl_ms: 30_000,
            max_ttl_ms: 60_000,
            capabilities: Vec::new(),
            mac_key_hex: "ab".repeat(32),
        };
        let path = paths.relay_descriptor_path();
        fs::write(&path, serde_json::to_vec(&desc).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn fix17_4_direct_connect_failure_classifies_without_string_matching() {
        let tmp = TempDir::new().unwrap();
        let paths = test_paths(tmp.path().join("state"), tmp.path().join("run"));

        // 1. Genuine OS PermissionDenied (even with Windows/non-English message text) -> Restricted
        //    for ordinary clients, Other(AuthDenied) for management clients.
        let win_denied = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Access is denied. (os error 5)",
        );
        let ordinary_fail = classify_direct_connect_io_error(&paths, ClientKind::Cli, win_denied);
        assert!(ordinary_fail.allows_ordinary_relay_fallback());

        let win_denied_mgmt = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Access is denied. (os error 5)",
        );
        let mgmt_fail =
            classify_direct_connect_io_error(&paths, ClientKind::ManageCli, win_denied_mgmt);
        assert!(!mgmt_fail.allows_ordinary_relay_fallback());
        assert_eq!(mgmt_fail.into_patmat_error().code, ErrorCode::AuthDenied);

        // 2. Integrity rejection is NEVER eligible for relay fallback — even if its message
        //    literally contains "Permission denied" or "Operation not permitted"!
        let integrity = classify_path_check_failure(
            ClientKind::Cli,
            PrivatePathCheckError::Integrity(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                "refusing symlinked socket path /tmp/Permission denied/Operation not permitted/d.sock",
            )),
        );
        assert!(!integrity.allows_ordinary_relay_fallback());
        assert_eq!(
            integrity.into_patmat_error().code,
            ErrorCode::DaemonUnavailable
        );

        let dacl_integrity = classify_path_check_failure(
            ClientKind::Cli,
            PrivatePathCheckError::Integrity(PatmatError::new(
                ErrorCode::AuthDenied,
                "unsafe Windows ACL (Permission denied)",
            )),
        );
        assert!(!dacl_integrity.allows_ordinary_relay_fallback());
        assert_eq!(
            dacl_integrity.into_patmat_error().code,
            ErrorCode::AuthDenied
        );

        // 3. Non-restricted OS I/O error -> Other (no fallback).
        let conn_refused = std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "Permission denied decoy text",
        );
        let other = classify_direct_connect_io_error(&paths, ClientKind::Cli, conn_refused);
        assert!(!other.allows_ordinary_relay_fallback());

        // 4. OsIo PermissionDenied from path inspection -> Restricted for ordinary, AuthDenied for mgmt.
        let path_perm = classify_path_check_failure(
            ClientKind::Mcp,
            PrivatePathCheckError::OsIo {
                io: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "localized denial"),
                error: PatmatError::new(ErrorCode::DaemonUnavailable, "cannot inspect"),
            },
        );
        assert!(path_perm.allows_ordinary_relay_fallback());

        let path_perm_mgmt = classify_path_check_failure(
            ClientKind::ManageMcp,
            PrivatePathCheckError::OsIo {
                io: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "localized denial"),
                error: PatmatError::new(ErrorCode::DaemonUnavailable, "cannot inspect"),
            },
        );
        assert!(!path_perm_mgmt.allows_ordinary_relay_fallback());
        assert_eq!(
            path_perm_mgmt.into_patmat_error().code,
            ErrorCode::AuthDenied
        );
    }

    #[cfg(unix)]
    #[test]
    fn fix17_4_ordinary_connect_forbids_fallback_on_integrity_and_allows_real_os_restriction() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // 1. Symlinked socket inside a directory literally named "Permission denied" MUST NOT
        //    trigger relay fallback (old substring check would have fallen back!).
        {
            let tmp = TempDir::new().unwrap();
            let state_dir = tmp.path().join("state");
            let rt_dir = tmp.path().join("Permission denied");
            fs::create_dir_all(&rt_dir).unwrap();
            fs::set_permissions(&rt_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let paths = test_paths(state_dir, rt_dir.clone());
            seed_valid_relay_descriptor(&paths, vec![HostKind::Herdr]);
            symlink(tmp.path().join("elsewhere.sock"), &paths.socket_path).unwrap();

            let err = match DaemonClient::connect_or_start_ordinary(
                &paths,
                ClientKind::Cli,
                Some(HostKind::Herdr),
            ) {
                Ok(_) => panic!("symlinked socket must NEVER fall back to relay"),
                Err(e) => e,
            };
            assert_eq!(err.code, ErrorCode::DaemonUnavailable);
            assert!(err.message.contains("symlink"));
        }

        // 2. Unsafe 0755 runtime_dir MUST NOT fall back to relay.
        {
            let tmp = TempDir::new().unwrap();
            let state_dir = tmp.path().join("state");
            let rt_dir = tmp.path().join("open-rt");
            fs::create_dir_all(&rt_dir).unwrap();
            fs::set_permissions(&rt_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let paths = test_paths(state_dir, rt_dir);
            seed_valid_relay_descriptor(&paths, vec![HostKind::Herdr]);

            let err = match DaemonClient::connect_or_start_ordinary(
                &paths,
                ClientKind::Cli,
                Some(HostKind::Herdr),
            ) {
                Ok(_) => panic!("0755 runtime_dir must NEVER fall back to relay"),
                Err(e) => e,
            };
            assert_eq!(err.code, ErrorCode::AuthDenied);
        }

        // 3. Real OS EACCES inspecting runtime_dir (`chmod 0000` on parent):
        //    - Ordinary `Cli` falls back cleanly to PrivateRelay.
        //    - Management `ManageCli` / `ManageMcp` fail closed with `AuthDenied` and NEVER use relay.
        {
            let tmp = TempDir::new().unwrap();
            let state_dir = tmp.path().join("state");
            let locked_parent = tmp.path().join("locked-parent");
            let rt_dir = locked_parent.join("rt");
            fs::create_dir_all(&rt_dir).unwrap();
            fs::set_permissions(&rt_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let paths = test_paths(state_dir, rt_dir);
            seed_valid_relay_descriptor(&paths, vec![HostKind::Herdr]);

            fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o000)).unwrap();

            let ordinary_res = DaemonClient::connect_or_start_ordinary(
                &paths,
                ClientKind::Cli,
                Some(HostKind::Herdr),
            );
            let mgmt_cli_res = DaemonClient::connect_or_start_ordinary(
                &paths,
                ClientKind::ManageCli,
                Some(HostKind::Herdr),
            );
            let mgmt_mcp_res = DaemonClient::connect_or_start_ordinary(
                &paths,
                ClientKind::ManageMcp,
                Some(HostKind::Herdr),
            );

            // Always restore permissions before assertions/drop so TempDir cleanup succeeds.
            let _ = fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o700));

            let ordinary = ordinary_res.expect("genuine OS EACCES should fall back to relay");
            assert!(matches!(
                ordinary.transport,
                ClientTransport::PrivateRelay(_)
            ));
            assert_eq!(
                mgmt_cli_res.err().expect("ManageCli must fail").code,
                ErrorCode::AuthDenied
            );
            assert_eq!(
                mgmt_mcp_res.err().expect("ManageMcp must fail").code,
                ErrorCode::AuthDenied
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn m4_private_relay_blocks_answer_prompt_text_before_file_write_and_preserves_loopback() {
        use std::os::unix::fs::PermissionsExt;

        use crate::daemon::handlers::{is_allowed_on_loopback_http, is_allowed_on_private_relay};

        let choice_params = serde_json::json!({
            "caller": {"host": "herdr"},
            "args": {
                "child": "worker",
                "prompt_id": "prm_0123456789abcdef0123456789abcdef",
                "choice": "1"
            }
        });
        let text_canary = "CANARY_RELAY_CLIENT_BLOCKED_TEXT_99";
        let text_params = serde_json::json!({
            "caller": {"host": "herdr"},
            "args": {
                "child": "worker",
                "prompt_id": "prm_0123456789abcdef0123456789abcdef",
                "prompt_text": text_canary
            }
        });
        let null_text_params = serde_json::json!({
            "caller": {"host": "herdr"},
            "args": {
                "child": "worker",
                "prompt_id": "prm_0123456789abcdef0123456789abcdef",
                "choice": "1",
                "prompt_text": null
            }
        });
        let malformed_args_params = serde_json::json!({
            "caller": {"host": "herdr"},
            "args": "not-an-object"
        });

        // Private relay allows structured choice-only Answer, blocks ANY prompt_text/malformed args.
        assert!(is_allowed_on_private_relay(
            Method::Answer,
            &choice_params,
            ClientKind::Cli
        ));
        assert!(is_allowed_on_private_relay(
            Method::Answer,
            &choice_params,
            ClientKind::Mcp
        ));
        for blocked in [&text_params, &null_text_params, &malformed_args_params] {
            assert!(!is_allowed_on_private_relay(
                Method::Answer,
                blocked,
                ClientKind::Cli
            ));
            assert!(!is_allowed_on_private_relay(
                Method::Answer,
                blocked,
                ClientKind::Mcp
            ));
        }

        // Loopback HTTP also forbids Method::Answer carrying prompt_text / malformed args while
        // preserving choice-only ordinary collaboration semantics.
        assert!(is_allowed_on_loopback_http(
            Method::Answer,
            &choice_params,
            ClientKind::Cli
        ));
        assert!(is_allowed_on_loopback_http(
            Method::Answer,
            &choice_params,
            ClientKind::Mcp
        ));
        for blocked in [&text_params, &null_text_params, &malformed_args_params] {
            assert!(!is_allowed_on_loopback_http(
                Method::Answer,
                blocked,
                ClientKind::Cli
            ));
            assert!(!is_allowed_on_loopback_http(
                Method::Answer,
                blocked,
                ClientKind::Mcp
            ));
        }
        assert!(!is_allowed_on_loopback_http(
            Method::Answer,
            &text_params,
            ClientKind::ManageCli
        ));

        // End-to-end client-side RelayClient defense: rejects before touching relay dirs or writing files.
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let rt_dir = tmp.path().join("rt");
        fs::create_dir_all(&rt_dir).unwrap();
        fs::set_permissions(&rt_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let paths = test_paths(state_dir, rt_dir);
        seed_valid_relay_descriptor(&paths, vec![HostKind::Herdr]);

        let (mut relay, _) =
            RelayClient::open(&paths, ClientKind::Cli, HostKind::Herdr).expect("open relay");
        let res =
            relay.call_cancellable_raw("answer", text_params, Duration::from_secs(2), None, || {
                false
            });
        let CancellableCall::Err(err) = res else {
            panic!("RelayClient MUST reject Method::Answer with prompt_text before writing files");
        };
        assert_eq!(err.code, ErrorCode::NotAuthorized);
        assert!(
            !err.message.contains(text_canary),
            "relay rejection error must NEVER echo prompt_text canary"
        );
        for dir in [
            paths.relay_requests_dir(),
            paths.relay_responses_dir(),
            paths.relay_leases_dir(),
        ] {
            let entries: Vec<_> = fs::read_dir(&dir).unwrap().filter_map(Result::ok).collect();
            assert!(
                entries.is_empty(),
                "zero relay files may be created when prompt_text is blocked: {dir:?} -> {entries:?}"
            );
        }
    }
}
