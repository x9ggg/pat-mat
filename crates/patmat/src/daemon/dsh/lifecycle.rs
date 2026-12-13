//! Terminal-hosted `dsh-bridge` launcher and Daemon-side `DshManager` lifecycle controller
//! (Issue #15; Codex rulings #83 Part 3 & #99).
//!
//! Architecture:
//! 1. `patmat-rs dsh-bridge` runs INSIDE the real `herdr` pane or `hc` terminal. It owns ZERO
//!    collaboration state, ZERO request records, and ZERO routing logic — it only couples the
//!    real terminal's foreground process lifetime to `dsh --profile acp` and hands exclusive ACP
//!    stdio control to the Daemon over a private `0600` Unix socket authenticated by kernel
//!    `getpeereid` + `LOCAL_PEERPID` + a single-use random token.
//! 2. `DshManager` (owned by `DaemonState`) verifies the real host terminal, wrapper PID + start
//!    time, child `dsh` PID + start time, executable/profile, and ACP `sessionId`, mounts ONLY
//!    ordinary `patmat-rs mcp` via ACP `session/new`, re-verifies bindings before every operation
//!    and delivery, and tears down cleanly on close/exit/shutdown.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{DeliveryClassification, DeliveryState, ExecutionState};
use patmat_core::identity::{HostKind, Incarnation, is_shell_name};
use patmat_core::ids::hex;
use patmat_host::process::{
    DELIVERY_TIMEOUT, INSPECT_TIMEOUT, MAX_HOST_SUBPROCESSES, SubprocessLimiter,
    endpoint_generation, process_start_time_and_ppid, run_host_command,
};
use patmat_host::{DeliveryEvidence, Envelope, HostAgent, VerifiedInstance, WorkspaceSession};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::daemon::dsh::acp::{
    AcpClient, AcpPromptDelivery, AcpSessionState, AcpTranscriptSnapshot,
};
use crate::daemon::dsh::binding::{
    BindingKey, DshHostBinding, LiveHostProbe, build_ordinary_mcp_server_spec, normalize_endpoint,
    parse_herdr_process_info, validate_dsh_launch_argv, verify_host_terminal_probe,
    verify_process_binding,
};
use crate::daemon::state::DaemonState;
use crate::sys::{now_utc_ms, random_16, verify_peer_credentials};

const ATTACH_ACCEPT_TIMEOUT: Duration = Duration::from_secs(20);
const ACP_INIT_TIMEOUT: Duration = Duration::from_secs(25);
const ACP_SESSION_NEW_TIMEOUT: Duration = Duration::from_secs(25);
const ACP_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_BUSY_WAIT_TIMEOUT: Duration = Duration::from_secs(15);

type PublishBoundSessionResult =
    Result<(DshHostBinding, Option<Arc<ManagedDshSession>>), Box<(AcpClient, PatmatError)>>;

/// Request to launch/attach a real host-bound `dsh --profile acp` instance under Daemon control.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DshLaunchRequest {
    pub host: HostKind,
    pub session_name: String,
    pub endpoint: String,
    pub host_generation: String,
    /// Required for `herdr` (existing pane) and optional for `hc` (if absent, Daemon creates a
    /// dedicated terminal via `hc run --bg` in this isolated core).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pane_id: Option<String>,
    pub full_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_label: Option<String>,
    pub cwd: String,
    /// Isolated `DSH_HOME` directory (MUST be temporary/isolated; NEVER `~/.dsh`).
    pub dsh_home: String,
    /// Optional isolated `HOME` directory passed to `dsh --profile acp` when running in
    /// `"temporary_home"` isolation (MF-21; NEVER the user's real `$HOME`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolated_home: Option<String>,
    /// Optional `patmat-rs` wrapper/executable path for mounting ordinary `mcp`
    /// (accepted ONLY when `test_mode` is enabled; MF-01).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patmat_bin: Option<String>,
    /// Optional authorized `DEEPSEEK_API_KEY` passed ONLY to this authorized `dsh` subprocess
    /// in memory over the private authenticated Unix socket (ruling #99; never logged/persisted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deepseek_api_key: Option<String>,
    /// Optional `dsh` executable override (accepted ONLY when `test_mode` is enabled!).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsh_bin_override: Option<String>,
    /// Optional isolated XDG directories for isolated `hc` cores (selftest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hc_session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hc_xdg_runtime_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hc_xdg_state_home: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hc_xdg_config_home: Option<String>,
}

impl fmt::Debug for DshLaunchRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DshLaunchRequest")
            .field("host", &self.host)
            .field("session_name", &self.session_name)
            .field("endpoint", &self.endpoint)
            .field("host_generation", &self.host_generation)
            .field("pane_id", &self.pane_id)
            .field("full_name", &self.full_name)
            .field("short_label", &self.short_label)
            .field("cwd", &self.cwd)
            .field("dsh_home", &self.dsh_home)
            .field("isolated_home", &self.isolated_home)
            .field("patmat_bin", &self.patmat_bin)
            .field(
                "deepseek_api_key",
                &self.deepseek_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("dsh_bin_override", &self.dsh_bin_override)
            .field("hc_session", &self.hc_session)
            .finish()
    }
}

/// Summary returned after attaching and binding a live `dsh --profile acp` instance.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DshSessionSummary {
    pub host: HostKind,
    pub session_name: String,
    pub endpoint: String,
    pub host_generation: String,
    pub workspace_session_id: String,
    pub pane_id: String,
    pub full_name: String,
    pub instance_id: String,
    pub acp_session_id: String,
    pub wrapper_pid: u32,
    pub dsh_pid: u32,
    pub status: String,
    pub executable: String,
    pub mcp_mounted: bool,
    pub mcp_child_verified: bool,
    pub model_options_count: usize,
    pub agent_name: Option<String>,
    pub agent_version: Option<String>,
}

/// One live Daemon-held `dsh --profile acp` session bound to a verified host terminal.
pub struct ManagedDshSession {
    pub binding: Mutex<DshHostBinding>,
    pub acp: AcpClient,
    pub closed_flag: AtomicBool,
    /// Optional isolated `hc` XDG overrides remembered so re-verification probes hit the same core.
    pub hc_env: Vec<(String, String)>,
}

impl ManagedDshSession {
    pub fn snapshot_binding(&self) -> DshHostBinding {
        self.binding
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_open(&self) -> bool {
        !self.closed_flag.load(Ordering::SeqCst) && self.acp.is_alive()
    }

    pub fn close_and_mark(&self) {
        if self.closed_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        let b = self.snapshot_binding();
        self.acp.close(&b.acp_session_id, ACP_CLOSE_TIMEOUT);
    }
}

/// Daemon-wide registry of live host-bound `dsh --profile acp` instances.
pub struct DshManager {
    sessions: Mutex<HashMap<BindingKey, Arc<ManagedDshSession>>>,
    next_transport_gen: AtomicU64,
    /// Shared host subprocess concurrency limiter (Q1 cap 16; MF-17).
    subprocess_limiter: Arc<SubprocessLimiter>,
    /// Tracks in-flight ACP prompt admission waits so busy reply notifications never deadlock
    /// against a nested `NO_PRE_UPDATE` call (MF-17).
    unconfirmed_admissions: AtomicUsize,
}

impl Default for DshManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DshManager {
    pub fn new() -> Self {
        Self::with_limiter(Arc::new(SubprocessLimiter::new(MAX_HOST_SUBPROCESSES)))
    }

    pub fn with_limiter(subprocess_limiter: Arc<SubprocessLimiter>) -> Self {
        DshManager {
            sessions: Mutex::new(HashMap::new()),
            next_transport_gen: AtomicU64::new(1),
            subprocess_limiter,
            unconfirmed_admissions: AtomicUsize::new(0),
        }
    }

    #[allow(dead_code)]
    pub fn subprocess_limiter(&self) -> &Arc<SubprocessLimiter> {
        &self.subprocess_limiter
    }

    #[allow(dead_code)]
    pub fn active_count(&self) -> usize {
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.values().filter(|s| s.is_open()).count()
    }

    pub fn has_binding_for(&self, session: &WorkspaceSession, pane_id: &str) -> bool {
        let key = BindingKey::new(session.host, &session.endpoint, pane_id);
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.contains_key(&key)
    }

    pub fn get_session(
        &self,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) -> Option<Arc<ManagedDshSession>> {
        let key = BindingKey::new(host, endpoint, pane_id);
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&key).cloned()
    }

    /// Snapshot all currently registered sessions (caller re-verifies live state without holding
    /// the registry lock across host subprocesses).
    pub fn list_for_session(&self, session: &WorkspaceSession) -> Vec<Arc<ManagedDshSession>> {
        let norm_ep = normalize_endpoint(&session.endpoint);
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter(|(k, _)| k.host == session.host && k.endpoint == norm_ep)
            .map(|(_, v)| Arc::clone(v))
            .collect()
    }

    pub fn list_all(&self) -> Vec<Arc<ManagedDshSession>> {
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.values().cloned().collect()
    }

    /// Evict a dead/stale session from the live registry and mark its SQLite instance ended.
    pub fn evict_session(&self, state: &DaemonState, session: &Arc<ManagedDshSession>) {
        let b = session.snapshot_binding();
        session.close_and_mark();
        {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = map.get(&b.key()) {
                if Arc::ptr_eq(cur, session) {
                    map.remove(&b.key());
                }
            }
        }
        let store = state.store();
        let _ = store.connection().execute(
            "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2 AND ended_at IS NULL",
            (now_utc_ms(), b.instance_id.as_str()),
        );
    }

    /// Gracefully close all daemon-held ACP sessions on daemon shutdown (ruling #83 §8.6).
    pub fn shutdown_all(&self) {
        let all: Vec<Arc<ManagedDshSession>> = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, v)| v).collect()
        };
        for sess in all {
            sess.close_and_mark();
        }
    }

    /// Re-verify a bound session against live kernel process identity, ACP stream liveness, AND
    /// live host terminal state (ruling #83 §8.3: revalidate before every operation & delivery).
    pub fn verify_live(
        &self,
        state: &DaemonState,
        session: &Arc<ManagedDshSession>,
    ) -> Result<DshHostBinding, PatmatError> {
        if !session.is_open() {
            self.evict_session(state, session);
            return Err(
                PatmatError::new(ErrorCode::StaleInstance, "dsh ACP session is closed")
                    .with_stage("identity"),
            );
        }

        let binding = session.snapshot_binding();
        if let Err(err) = verify_process_binding(&binding) {
            self.evict_session(state, session);
            return Err(err);
        }

        let probe = match probe_host_terminal(
            state,
            binding.host,
            &binding.endpoint,
            &binding.host_generation,
            &binding.pane_id,
            &session.hc_env,
            &self.subprocess_limiter,
        ) {
            Ok(p) => p,
            Err(err) => {
                self.evict_session(state, session);
                return Err(err);
            }
        };

        if let Err(err) = verify_host_terminal_probe(&binding, &probe) {
            self.evict_session(state, session);
            return Err(err);
        }

        // Re-check ACP stream is still open after host probe.
        if !session.is_open() {
            self.evict_session(state, session);
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                "dsh ACP transport closed during verification",
            )
            .with_stage("identity")
            .with_host(binding.host.as_str()));
        }

        Ok(binding)
    }

    /// Launch `dsh-bridge` inside a real `herdr` pane or `hc` terminal, accept and authenticate
    /// the private Unix socket attach, verify process & host terminal bindings, run ACP
    /// `initialize` + `session/new` mounting ONLY ordinary `patmat-rs mcp`, and register the live
    /// instance in SQLite + `DshManager`.
    pub fn launch_and_bind(
        &self,
        state: &DaemonState,
        req: DshLaunchRequest,
    ) -> Result<DshSessionSummary, PatmatError> {
        // 1. Validate isolated DSH_HOME & cwd (NEVER touch user's `~/.dsh`, ruling #99).
        let cwd_path = Path::new(&req.cwd);
        if !cwd_path.is_absolute() || !cwd_path.is_dir() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "dsh cwd must be an existing absolute directory: {}",
                    req.cwd
                ),
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }
        let dsh_home_path = Path::new(&req.dsh_home);
        if !dsh_home_path.is_absolute() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "dsh_home must be an absolute isolated path: {}",
                    req.dsh_home
                ),
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }
        if let Some(home) = state.exec_env.home.as_deref() {
            let user_dsh = Path::new(home).join(".dsh");
            let norm_req = normalize_endpoint(&req.dsh_home);
            let norm_user = normalize_endpoint(&user_dsh.to_string_lossy());
            if norm_req == norm_user || norm_req.starts_with(&format!("{norm_user}/")) {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "refused to use user ~/.dsh as DSH_HOME; isolated temporary DSH_HOME is required",
                )
                .with_stage("dsh")
                .with_host(req.host.as_str()));
            }
        }
        let mut db = DirBuilder::new();
        db.recursive(true).mode(0o700);
        let _ = db.create(dsh_home_path);

        // Validate optional isolated `HOME` (MF-21: must be absolute and never the user's real `$HOME`).
        let isolated_home = if let Some(ref raw_home) = req.isolated_home {
            let hp = Path::new(raw_home);
            if !hp.is_absolute() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("isolated_home must be an absolute path: {raw_home}"),
                )
                .with_stage("dsh")
                .with_host(req.host.as_str()));
            }
            if let Some(real_home) = state.exec_env.home.as_deref() {
                if normalize_endpoint(raw_home) == normalize_endpoint(real_home) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "isolated_home must not equal the user's real HOME directory",
                    )
                    .with_stage("dsh")
                    .with_host(req.host.as_str()));
                }
            }
            let _ = db.create(hp);
            Some(raw_home.clone())
        } else {
            None
        };

        // MF-01 / Q4: NEVER accept arbitrary `patmat_bin` from IPC in production (`!test_mode`).
        let patmat_bin = match req.patmat_bin.as_deref().filter(|s| !s.is_empty()) {
            Some(p) => {
                if !state.paths.test_mode {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "patmat_bin IPC override is forbidden outside test_mode",
                    )
                    .with_stage("dsh")
                    .with_host(req.host.as_str()));
                }
                PathBuf::from(p)
            }
            None => std::env::current_exe().map_err(|e| {
                PatmatError::new(
                    ErrorCode::BinaryMissing,
                    format!("cannot resolve patmat-rs executable: {e}"),
                )
                .with_stage("dsh")
            })?,
        };
        if !patmat_bin.is_absolute() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("patmat_bin must be absolute: {}", patmat_bin.display()),
            )
            .with_stage("dsh"));
        }

        // Resolve `dsh` executable (reject override outside `test_mode`; Q4 / MF-01).
        let dsh_override = match req.dsh_bin_override.as_deref().filter(|s| !s.is_empty()) {
            Some(p) => {
                if !state.paths.test_mode {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "dsh_bin_override IPC override is forbidden outside test_mode",
                    )
                    .with_stage("dsh")
                    .with_host(req.host.as_str()));
                }
                Some(p.to_string())
            }
            None => None,
        };
        let resolved_dsh = match dsh_override.as_deref() {
            Some(p) => {
                let pb = PathBuf::from(p);
                validate_dsh_launch_argv(&pb, "acp")?;
                pb
            }
            None => resolve_dsh_binary(&state.exec_env.path)?,
        };
        validate_dsh_launch_argv(&resolved_dsh, "acp")?;

        let mut hc_env: Vec<(String, String)> = Vec::new();
        if let Some(ref s) = req.hc_session {
            hc_env.push(("HC_SESSION".into(), s.clone()));
        }
        if let Some(ref s) = req.hc_xdg_runtime_dir {
            hc_env.push(("XDG_RUNTIME_DIR".into(), s.clone()));
        }
        if let Some(ref s) = req.hc_xdg_state_home {
            hc_env.push(("XDG_STATE_HOME".into(), s.clone()));
        }
        if let Some(ref s) = req.hc_xdg_config_home {
            hc_env.push(("XDG_CONFIG_HOME".into(), s.clone()));
        }

        // 2. Create private `0600` attach Unix listener socket + one-shot `0600` token file.
        let tag = hex(&random_16()[..4]);
        let attach_sock = state.paths.runtime_dir.join(format!("da-{tag}.sock"));
        let token_file = state.paths.runtime_dir.join(format!("dt-{tag}.tok"));
        let attach_token = hex(&random_16());

        let _ = fs::remove_file(&attach_sock);
        let listener = UnixListener::bind(&attach_sock).map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!(
                    "failed to bind attach socket {}: {e}",
                    attach_sock.display()
                ),
            )
            .with_stage("dsh")
            .with_host(req.host.as_str())
        })?;
        let _ = fs::set_permissions(&attach_sock, fs::Permissions::from_mode(0o600));
        let _ = listener.set_nonblocking(true);

        // Guard ensures ephemeral attach socket & token file are ALWAYS removed on return.
        struct EphemeralCleanup(PathBuf, PathBuf);
        impl Drop for EphemeralCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
                let _ = fs::remove_file(&self.1);
            }
        }
        let _cleanup = EphemeralCleanup(attach_sock.clone(), token_file.clone());

        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&token_file)
                .map_err(|e| {
                    PatmatError::new(
                        ErrorCode::IpcError,
                        format!("failed to create token file {}: {e}", token_file.display()),
                    )
                    .with_stage("dsh")
                })?;
            f.write_all(attach_token.as_bytes()).map_err(|e| {
                PatmatError::new(
                    ErrorCode::IpcError,
                    format!("failed writing token file: {e}"),
                )
                .with_stage("dsh")
            })?;
        }

        // 3. Launch `patmat-rs dsh-bridge` inside the real host terminal!
        let current_exe = std::env::current_exe().map_err(|e| {
            PatmatError::new(
                ErrorCode::BinaryMissing,
                format!("cannot resolve current patmat-rs binary: {e}"),
            )
            .with_stage("dsh")
        })?;

        let pane_id = match req.host {
            HostKind::Herdr => {
                let pane = req.pane_id.clone().ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "herdr dsh launch requires an existing real pane_id",
                    )
                    .with_stage("dsh")
                    .with_host("herdr")
                })?;
                launch_bridge_in_herdr_pane(
                    state,
                    &req.endpoint,
                    &pane,
                    &current_exe,
                    &attach_sock,
                    &token_file,
                    &req.cwd,
                    dsh_override.as_deref(),
                    &self.subprocess_limiter,
                )?;
                pane
            }
            HostKind::Hc => launch_bridge_in_hc_terminal(
                state,
                &req.endpoint,
                req.pane_id.as_deref(),
                &req.full_name,
                &req.cwd,
                &current_exe,
                &attach_sock,
                &token_file,
                dsh_override.as_deref(),
                &hc_env,
                &self.subprocess_limiter,
            )?,
        };

        // 4. Accept connection from terminal-hosted `dsh-bridge` and authenticate via kernel creds + token.
        let accept_deadline = Instant::now() + ATTACH_ACCEPT_TIMEOUT;
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= accept_deadline {
                        return Err(PatmatError::new(
                            ErrorCode::WaitTimeout,
                            format!(
                                "dsh-bridge in {} ({}) did not connect within {}s",
                                req.host.as_str(),
                                pane_id,
                                ATTACH_ACCEPT_TIMEOUT.as_secs()
                            ),
                        )
                        .with_stage("dsh")
                        .with_host(req.host.as_str()));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    return Err(PatmatError::new(
                        ErrorCode::IpcError,
                        format!("attach socket accept failed: {e}"),
                    )
                    .with_stage("dsh")
                    .with_host(req.host.as_str()));
                }
            }
        };
        drop(listener);
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

        let peer = verify_peer_credentials(&stream, state.paths.uid)?;
        let Some(wrapper_pid) = peer.pid else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "cannot verify kernel peer PID of dsh-bridge",
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        };
        let Some((wrapper_start_us, _)) = process_start_time_and_ppid(wrapper_pid as i32) else {
            return Err(PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("cannot inspect dsh-bridge process {wrapper_pid}"),
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        };

        let mut reader = BufReader::new(stream.try_clone().map_err(|e| {
            PatmatError::new(ErrorCode::IpcError, format!("stream clone failed: {e}"))
                .with_stage("dsh")
        })?);
        let mut writer = BufWriter::new(stream.try_clone().map_err(|e| {
            PatmatError::new(ErrorCode::IpcError, format!("stream clone failed: {e}"))
                .with_stage("dsh")
        })?);

        // Step 4a: Read bridge hello `{ token, wrapper_pid }`.
        let mut hello_line = String::new();
        reader.read_line(&mut hello_line).map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("dsh-bridge hello read failed: {e}"),
            )
            .with_stage("dsh")
        })?;
        let hello_val: Value = serde_json::from_str(hello_line.trim()).map_err(|e| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("dsh-bridge sent malformed hello: {e}"),
            )
            .with_stage("dsh")
        })?;
        let got_token = hello_val.get("token").and_then(Value::as_str).unwrap_or("");
        if got_token != attach_token {
            let _ = writeln!(writer, "{{\"ok\":false,\"error\":\"invalid_token\"}}");
            let _ = writer.flush();
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "dsh-bridge attach token mismatch",
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }
        let claimed_wpid = hello_val.get("wrapper_pid").and_then(Value::as_u64);
        if claimed_wpid != Some(wrapper_pid as u64) {
            let _ = writeln!(writer, "{{\"ok\":false,\"error\":\"pid_mismatch\"}}");
            let _ = writer.flush();
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "dsh-bridge claimed pid {claimed_wpid:?} does not match kernel peer pid {wrapper_pid}"
                ),
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }

        // Step 4b: Send launch parameters over the authenticated in-memory socket (never written to disk!).
        let launch_ack = json!({
            "ok": true,
            "dsh_bin": resolved_dsh.to_string_lossy(),
            "dsh_home": req.dsh_home,
            "isolated_home": isolated_home,
            "deepseek_api_key": req.deepseek_api_key,
        });
        let ack_bytes = serde_json::to_vec(&launch_ack).unwrap_or_default();
        writer
            .write_all(&ack_bytes)
            .and_then(|_| writer.write_all(b"\n"))
            .and_then(|_| writer.flush())
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::IpcError,
                    format!("dsh-bridge ack write failed: {e}"),
                )
                .with_stage("dsh")
            })?;

        // Step 4c: Read spawned `dsh` child info `{ dsh_pid, executable, profile }`.
        let mut child_line = String::new();
        reader.read_line(&mut child_line).map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("dsh-bridge child info read failed: {e}"),
            )
            .with_stage("dsh")
        })?;
        let child_val: Value = serde_json::from_str(child_line.trim()).map_err(|e| {
            PatmatError::new(
                ErrorCode::HostUnavailable,
                format!("dsh-bridge sent malformed child info: {e}"),
            )
            .with_stage("dsh")
        })?;
        if let Some(err_msg) = child_val.get("error").and_then(Value::as_str) {
            return Err(PatmatError::new(
                ErrorCode::HostUnavailable,
                format!("dsh-bridge failed to spawn dsh: {err_msg}"),
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }
        let dsh_pid = child_val
            .get("dsh_pid")
            .and_then(Value::as_u64)
            .filter(|&p| p > 0 && p <= u32::MAX as u64)
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    "dsh-bridge response missing valid dsh_pid",
                )
                .with_stage("dsh")
            })? as u32;
        let child_profile = child_val
            .get("profile")
            .and_then(Value::as_str)
            .unwrap_or("");
        if child_profile != "acp" {
            return Err(PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("dsh-bridge reported non-acp profile {child_profile:?}"),
            )
            .with_stage("dsh"));
        }

        // Verify kernel parent-child relationship (`dsh_ppid == wrapper_pid`).
        let Some((dsh_start_us, dsh_ppid)) = process_start_time_and_ppid(dsh_pid as i32) else {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("spawned dsh pid {dsh_pid} exited before binding"),
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        };
        if dsh_ppid != wrapper_pid as i32 {
            return Err(PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("dsh pid {dsh_pid} (ppid {dsh_ppid}) is not a direct child of wrapper {wrapper_pid}"),
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }

        // Step 4d: Independently verify the real host terminal owns `wrapper_pid` / `dsh_pid`!
        let probe = probe_host_terminal_with_retry(
            state,
            req.host,
            &req.endpoint,
            &req.host_generation,
            &pane_id,
            &hc_env,
            wrapper_pid,
            dsh_pid,
            &self.subprocess_limiter,
        )?;

        let transport_gen = self.next_transport_gen.fetch_add(1, Ordering::SeqCst);
        let preliminary_binding = DshHostBinding {
            host: req.host,
            endpoint: normalize_endpoint(&req.endpoint),
            host_generation: req.host_generation.clone(),
            session_name: req.session_name.clone(),
            workspace_session_id: String::new(),
            pane_id: pane_id.clone(),
            full_name: req.full_name.clone(),
            short_label: req.short_label.clone(),
            role: None,
            doing: None,
            cwd: req.cwd.clone(),
            wrapper_pid,
            wrapper_start_us,
            dsh_pid,
            dsh_start_us,
            executable: resolved_dsh.to_string_lossy().into_owned(),
            profile: "acp".to_string(),
            transport_gen,
            acp_session_id: String::new(),
            instance_id: String::new(),
            incarnation: DshHostBinding::make_incarnation(transport_gen, "", dsh_pid, dsh_start_us),
        };
        verify_host_terminal_probe(&preliminary_binding, &probe)?;

        // Signal bridge to enter raw ACP NDJSON stdio relay mode.
        writer
            .write_all(b"{\"bound\":true}\n")
            .and_then(|_| writer.flush())
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::IpcError,
                    format!("failed sending bound ack to dsh-bridge: {e}"),
                )
                .with_stage("dsh")
            })?;

        // Clear timeouts before handing the reader (preserving any buffered bytes!) and stream
        // to the long-lived ACP client!
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        let _ = reader.get_ref().set_read_timeout(None);
        drop(writer);
        let acp = AcpClient::start(Box::new(reader), Box::new(stream));

        // 5. Complete ACP `initialize` and `session/new` mounting ONLY ordinary `patmat-rs mcp`.
        let init_res = match acp.initialize(ACP_INIT_TIMEOUT) {
            Ok(r) => r,
            Err(e) => {
                acp.close("", ACP_CLOSE_TIMEOUT);
                return Err(e.with_host(req.host.as_str()));
            }
        };

        let mut extra_test_env: Vec<(String, String)> = Vec::new();
        if state.paths.test_mode {
            extra_test_env.push(("PATMAT_TEST_MODE".into(), "1".into()));
            extra_test_env.push((
                "PATMAT_STATE_DIR".into(),
                state.paths.state_dir.to_string_lossy().into_owned(),
            ));
            extra_test_env.push((
                "PATMAT_SOCKET".into(),
                state.paths.socket_path.to_string_lossy().into_owned(),
            ));
            if let Some(ref ms) = state.exec_env.mock_state {
                extra_test_env.push(("MOCK_STATE".into(), ms.clone()));
            }
            extra_test_env.push(("PATH".into(), state.exec_env.path.clone()));
        }

        let mcp_spec = build_ordinary_mcp_server_spec(
            &patmat_bin,
            req.host,
            &preliminary_binding.endpoint,
            &pane_id,
            &extra_test_env,
        )?;
        let session_res = match acp.new_session(&req.cwd, vec![mcp_spec], ACP_SESSION_NEW_TIMEOUT) {
            Ok(r) => r,
            Err(e) => {
                acp.close("", ACP_CLOSE_TIMEOUT);
                return Err(e.with_host(req.host.as_str()));
            }
        };

        // Check whether a real `patmat-rs mcp` child process is running under `dsh_pid`.
        let mcp_child_verified = has_live_child_process(dsh_pid);

        // 6. Reconcile workspace session & instance in SQLite AND publish into `self.sessions`
        //    atomically under `session_reconcile_lock` (MF-10 / rulings Q11; lock hierarchy:
        //    `session_reconcile_lock -> state.store() / self.sessions`, NO ACP call held).
        let incarnation = DshHostBinding::make_incarnation(
            transport_gen,
            &session_res.session_id,
            dsh_pid,
            dsh_start_us,
        );
        let status_str = acp.status().roster_status().to_string();
        let (final_binding, old) = match self.publish_bound_session_locked(
            state,
            preliminary_binding,
            session_res.session_id.clone(),
            incarnation,
            acp,
            hc_env,
        ) {
            Ok(v) => v,
            Err(boxed) => {
                let (acp, err) = *boxed;
                acp.close("", ACP_CLOSE_TIMEOUT);
                return Err(err);
            }
        };
        if let Some(prev) = old {
            prev.close_and_mark();
        }

        let summary = DshSessionSummary {
            host: final_binding.host,
            session_name: final_binding.session_name.clone(),
            endpoint: final_binding.endpoint.clone(),
            host_generation: final_binding.host_generation.clone(),
            workspace_session_id: final_binding.workspace_session_id.clone(),
            pane_id: final_binding.pane_id.clone(),
            full_name: final_binding.full_name.clone(),
            instance_id: final_binding.instance_id.clone(),
            acp_session_id: final_binding.acp_session_id.clone(),
            wrapper_pid,
            dsh_pid,
            status: status_str,
            executable: final_binding.executable.clone(),
            mcp_mounted: true,
            mcp_child_verified,
            model_options_count: session_res.config_options.len(),
            agent_name: init_res.agent_name,
            agent_version: init_res.agent_version,
        };

        Ok(summary)
    }

    /// Atomically reconcile the newly bound `dsh` instance in SQLite and insert it into
    /// `self.sessions` while holding `state.session_reconcile_lock(&ws)` (MF-10 / rulings Q11).
    /// Returns any replaced previous session so the caller closes it AFTER releasing the lock.
    fn publish_bound_session_locked(
        &self,
        state: &DaemonState,
        mut binding: DshHostBinding,
        acp_session_id: String,
        incarnation: Incarnation,
        acp: AcpClient,
        hc_env: Vec<(String, String)>,
    ) -> PublishBoundSessionResult {
        let ws = WorkspaceSession {
            host: binding.host,
            session_name: binding.session_name.clone(),
            endpoint: binding.endpoint.clone(),
            host_generation: binding.host_generation.clone(),
        };
        let sess_lock = state.session_reconcile_lock(&ws);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

        let now = now_utc_ms();
        let (workspace_session_id, instance_id) = {
            let mut store = state.store();
            let sess_rec = match store.upsert_workspace_session(
                binding.host,
                &binding.session_name,
                &binding.endpoint,
                &binding.host_generation,
                now,
                random_16,
            ) {
                Ok(r) => r,
                Err(e) => return Err(Box::new((acp, e))),
            };
            let inst_rec = match store.reconcile_instance(
                &sess_rec.session_id,
                &binding.pane_id,
                "dsh",
                &incarnation,
                Some(&binding.full_name),
                now,
                random_16,
            ) {
                Ok(r) => r,
                Err(e) => return Err(Box::new((acp, e))),
            };
            (sess_rec.session_id, inst_rec.instance_id)
        };

        binding.workspace_session_id = workspace_session_id;
        binding.acp_session_id = acp_session_id;
        binding.instance_id = instance_id;
        binding.incarnation = incarnation;

        let published = binding.clone();
        let key = binding.key();
        let managed = Arc::new(ManagedDshSession {
            binding: Mutex::new(binding),
            acp,
            closed_flag: AtomicBool::new(false),
            hc_env,
        });
        let old = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, managed)
        };
        Ok((published, old))
    }

    /// Deliver a collaboration envelope EXCLUSIVELY over the Daemon-held ACP stdio channel
    /// (ruling #83 §8.6: pane-input delivery is PERMANENTLY FORBIDDEN for `dsh`).
    pub fn deliver_acp(
        &self,
        state: &DaemonState,
        target: &VerifiedInstance,
        envelope: &Envelope,
    ) -> Result<DeliveryEvidence, PatmatError> {
        let Some(sess) = self.get_session(
            target.session.host,
            &target.session.endpoint,
            &target.pane_id,
        ) else {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "no live daemon-held dsh ACP session is bound to {} ({}); pane-input delivery is forbidden for dsh",
                    target.pane_id,
                    target.session.host.as_str()
                ),
            )
            .with_stage("delivery")
            .with_host(target.session.host.as_str())
            .with_target(&envelope.target_label));
        };

        // Re-verify live process, ACP transport, and host terminal binding BEFORE writing!
        let binding = self.verify_live(state, &sess)?;
        let same_inc = binding.incarnation.kind == target.incarnation.kind
            && binding.incarnation.value == target.incarnation.value;
        if !same_inc || binding.instance_id != target.instance_id {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "dsh instance on {} changed before ACP delivery; message was not delivered",
                    target.pane_id
                ),
            )
            .with_stage("delivery")
            .with_host(target.session.host.as_str())
            .with_target(&envelope.target_label));
        }

        // MF-17: For one-shot reply notifications (`[pat&mat reply ...]`), if the requester's `dsh`
        // session is still finishing its `ask` turn (`Working`), wait cleanly until it returns to
        // `Idle` (holding ZERO SQLite locks!) rather than dropping Event 1 with `acp_session_busy`.
        // Skip the busy wait if another ACP session is currently blocked in an unconfirmed admission
        // wait (prevents any cycle on nested `NO_PRE_UPDATE` calls).
        let is_reply_notification = envelope.text.starts_with("[pat&mat reply ");
        let binding = if is_reply_notification
            && matches!(sess.acp.status(), AcpSessionState::Working)
            && self.unconfirmed_admissions.load(Ordering::SeqCst) == 0
        {
            let _ = sess.acp.wait_until_not_working(REPLY_BUSY_WAIT_TIMEOUT);
            self.verify_live(state, &sess)?
        } else {
            binding
        };

        // Track unconfirmed admission wait with an RAII guard so any concurrent reply notification
        // can detect a potential nested `NO_PRE_UPDATE` dependency without deadlocking.
        struct AdmissionGuard<'a>(&'a AtomicUsize);
        impl Drop for AdmissionGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.unconfirmed_admissions.fetch_add(1, Ordering::SeqCst);
        let _adm_guard = AdmissionGuard(&self.unconfirmed_admissions);

        // Send via ACP `session/prompt` (NO SQLite lock held; never retries!).
        let outcome =
            sess.acp
                .deliver_prompt(&binding.acp_session_id, &envelope.text, DELIVERY_TIMEOUT);
        drop(_adm_guard);
        let classification = match outcome {
            AcpPromptDelivery::Delivered {
                execution,
                stop_reason,
                blocked_tool_call_id,
            } => DeliveryClassification {
                delivery: DeliveryState::Delivered,
                execution,
                error_code: None,
                host_code: None,
                message: format!(
                    "Delivered via dsh ACP session {} (pane {})",
                    binding.acp_session_id, binding.pane_id
                ),
                next_step: None,
                evidence: json!({
                    "channel": "dsh_acp",
                    "host": target.session.host.as_str(),
                    "pane_id": binding.pane_id,
                    "acp_session_id": binding.acp_session_id,
                    "dsh_pid": binding.dsh_pid,
                    "stop_reason": stop_reason,
                    "blocked_tool_call_id": blocked_tool_call_id,
                    "pane_input_used": false,
                }),
            },
            AcpPromptDelivery::RejectedBeforeDelivery {
                code,
                host_code,
                message,
            } => DeliveryClassification {
                delivery: DeliveryState::Failed,
                execution: if code == ErrorCode::Blocked {
                    ExecutionState::Blocked
                } else {
                    ExecutionState::Unknown
                },
                error_code: Some(code),
                host_code: Some(host_code),
                message,
                next_step: Some(
                    "Inspect the dsh ACP session with patmat who before retrying.".into(),
                ),
                evidence: json!({
                    "channel": "dsh_acp",
                    "host": target.session.host.as_str(),
                    "pane_id": binding.pane_id,
                    "acp_session_id": binding.acp_session_id,
                    "pane_input_used": false,
                }),
            },
            AcpPromptDelivery::DeliveryUnknown { host_code, message } => DeliveryClassification {
                delivery: DeliveryState::Unknown,
                execution: ExecutionState::Unknown,
                error_code: Some(ErrorCode::DeliveryUnknown),
                host_code: Some(host_code),
                message,
                next_step: Some(
                    "Check the original dsh target and request ID before deciding whether to resend."
                        .into(),
                ),
                evidence: json!({
                    "channel": "dsh_acp",
                    "host": target.session.host.as_str(),
                    "pane_id": binding.pane_id,
                    "acp_session_id": binding.acp_session_id,
                    "pane_input_used": false,
                }),
            },
        };

        Ok(DeliveryEvidence { classification })
    }

    /// Send an initial user prompt to a bound `dsh` session (selftest Scenario 1 only).
    #[allow(clippy::too_many_arguments)]
    pub fn send_selftest_prompt(
        &self,
        state: &DaemonState,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
        prompt: &str,
        wait_complete: bool,
        timeout: Duration,
    ) -> Result<AcpTranscriptSnapshot, PatmatError> {
        let Some(sess) = self.get_session(host, endpoint, pane_id) else {
            return Err(PatmatError::new(
                ErrorCode::TargetNotFound,
                format!("no bound dsh session on {} ({pane_id})", host.as_str()),
            )
            .with_stage("dsh")
            .with_host(host.as_str()));
        };
        let binding = self.verify_live(state, &sess)?;
        match sess.acp.deliver_prompt(
            &binding.acp_session_id,
            prompt,
            timeout.min(DELIVERY_TIMEOUT),
        ) {
            AcpPromptDelivery::Delivered { .. } => {
                if wait_complete {
                    let _ = sess.acp.wait_until_not_working(timeout);
                }
                Ok(sess.acp.snapshot())
            }
            AcpPromptDelivery::RejectedBeforeDelivery { code, message, .. } => {
                Err(PatmatError::new(code, message)
                    .with_stage("dsh")
                    .with_host(host.as_str()))
            }
            AcpPromptDelivery::DeliveryUnknown { message, .. } => {
                Err(PatmatError::new(ErrorCode::DeliveryUnknown, message)
                    .with_stage("dsh")
                    .with_host(host.as_str()))
            }
        }
    }

    /// Close and unregister one bound `dsh` session cleanly.
    pub fn close_binding(
        &self,
        state: &DaemonState,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) -> Result<bool, PatmatError> {
        let Some(sess) = self.get_session(host, endpoint, pane_id) else {
            return Ok(false);
        };
        self.evict_session(state, &sess);
        Ok(true)
    }

    /// Return the redacted ACP event snapshot for a bound `dsh` session.
    pub fn transcript_snapshot(
        &self,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) -> Result<AcpTranscriptSnapshot, PatmatError> {
        let Some(sess) = self.get_session(host, endpoint, pane_id) else {
            return Err(PatmatError::new(
                ErrorCode::TargetNotFound,
                format!("no bound dsh session on {} ({pane_id})", host.as_str()),
            )
            .with_stage("dsh")
            .with_host(host.as_str()));
        };
        Ok(sess.acp.snapshot())
    }

    /// Update card metadata on a bound `dsh` session (never fakes host `reported=true`).
    pub fn update_card(
        &self,
        state: &DaemonState,
        target: &VerifiedInstance,
        full_name: Option<&str>,
        short: Option<Option<String>>,
        role: Option<Option<String>>,
        doing: Option<Option<String>>,
    ) -> Result<HostAgent, PatmatError> {
        let Some(sess) = self.get_session(
            target.session.host,
            &target.session.endpoint,
            &target.pane_id,
        ) else {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("dsh instance on {} is no longer bound", target.pane_id),
            )
            .with_stage("card")
            .with_host(target.session.host.as_str()));
        };
        let verified = self.verify_live(state, &sess)?;
        if verified.incarnation != target.incarnation {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "dsh instance on {} changed before card update",
                    target.pane_id
                ),
            )
            .with_stage("card")
            .with_host(target.session.host.as_str()));
        }

        let updated_binding = {
            let mut b = sess.binding.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = full_name {
                b.full_name = n.to_string();
            }
            if let Some(s) = short {
                b.short_label = s;
            }
            if let Some(r) = role {
                b.role = r;
            }
            if let Some(d) = doing {
                b.doing = d;
            }
            b.clone()
        };
        Ok(updated_binding.to_host_agent(
            sess.acp.status().roster_status(),
            sess.acp.state_change_seq(),
        ))
    }
}

// =============================================================================
// Host terminal launch & live probe helpers (ZERO pane-input delivery!)
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn launch_bridge_in_herdr_pane(
    state: &DaemonState,
    endpoint: &str,
    pane_id: &str,
    patmat_exe: &Path,
    attach_sock: &Path,
    token_file: &Path,
    cwd: &str,
    dsh_override: Option<&str>,
    limiter: &SubprocessLimiter,
) -> Result<(), PatmatError> {
    let bin = state.exec_env.herdr_bin.as_ref().ok_or_else(|| {
        PatmatError::new(ErrorCode::HostUnavailable, "herdr binary not found")
            .with_stage("dsh")
            .with_host("herdr")
    })?;

    let mut cmd_parts = vec![
        sh_quote(&patmat_exe.to_string_lossy()),
        "dsh-bridge".to_string(),
        "--attach-socket".to_string(),
        sh_quote(&attach_sock.to_string_lossy()),
        "--token-file".to_string(),
        sh_quote(&token_file.to_string_lossy()),
        "--cwd".to_string(),
        sh_quote(cwd),
    ];
    if let Some(ov) = dsh_override {
        cmd_parts.push("--dsh-bin".to_string());
        cmd_parts.push(sh_quote(ov));
    }
    let command_str = cmd_parts.join(" ");

    let mut extra: Vec<(&str, &str)> = Vec::new();
    if !endpoint.is_empty() && endpoint != "default" {
        extra.push(("HERDR_SOCKET_PATH", endpoint));
    }

    let out = run_host_command(
        bin,
        &["pane", "run", pane_id, &command_str],
        &state.exec_env,
        &extra,
        None,
        INSPECT_TIMEOUT,
        limiter,
    )?;
    if out.status != Some(0) {
        return Err(PatmatError::new(
            ErrorCode::HostUnavailable,
            format!(
                "herdr pane run {pane_id} failed (exit {:?}): {}",
                out.status,
                out.stderr.trim()
            ),
        )
        .with_stage("dsh")
        .with_host("herdr"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn launch_bridge_in_hc_terminal(
    state: &DaemonState,
    endpoint: &str,
    existing_pane: Option<&str>,
    full_name: &str,
    cwd: &str,
    patmat_exe: &Path,
    attach_sock: &Path,
    token_file: &Path,
    dsh_override: Option<&str>,
    hc_env: &[(String, String)],
    limiter: &SubprocessLimiter,
) -> Result<String, PatmatError> {
    if existing_pane.is_some() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "hc dsh launch starts a dedicated hc terminal directly via `hc run --bg` (never types into an existing shell via hc send)",
        )
        .with_stage("dsh")
        .with_host("hc"));
    }

    let bin = state.exec_env.hc_bin.as_ref().ok_or_else(|| {
        PatmatError::new(ErrorCode::HostUnavailable, "hc binary not found")
            .with_stage("dsh")
            .with_host("hc")
    })?;

    let exe_str = patmat_exe.to_string_lossy().into_owned();
    let sock_str = attach_sock.to_string_lossy().into_owned();
    let tok_str = token_file.to_string_lossy().into_owned();
    let mut args: Vec<&str> = vec![
        "run",
        "--bg",
        "--json",
        "--no-parent",
        "--no-notify",
        "--name",
        full_name,
        "--cwd",
        cwd,
        "--",
        &exe_str,
        "dsh-bridge",
        "--attach-socket",
        &sock_str,
        "--token-file",
        &tok_str,
        "--cwd",
        cwd,
    ];
    if let Some(ov) = dsh_override {
        args.push("--dsh-bin");
        args.push(ov);
    }

    let mut extra: Vec<(&str, &str)> = Vec::new();
    if !endpoint.is_empty() && endpoint != "default" {
        extra.push(("HC_TERMINAL_SOCKET", endpoint));
        extra.push(("HC_SOCKET", endpoint));
    }
    for (k, v) in hc_env {
        extra.push((k.as_str(), v.as_str()));
    }

    let out = run_host_command(
        bin,
        &args,
        &state.exec_env,
        &extra,
        None,
        Duration::from_secs(15),
        limiter,
    )?;
    if out.status != Some(0) {
        return Err(PatmatError::new(
            ErrorCode::HostUnavailable,
            format!(
                "hc run dsh-bridge failed (exit {:?}): {}",
                out.status,
                out.stderr.trim()
            ),
        )
        .with_stage("dsh")
        .with_host("hc"));
    }
    let val: Value = serde_json::from_str(out.stdout.trim()).map_err(|e| {
        PatmatError::new(
            ErrorCode::HostUnsupported,
            format!("hc run returned malformed JSON: {e}"),
        )
        .with_stage("dsh")
        .with_host("hc")
    })?;
    val.get("address")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            PatmatError::new(
                ErrorCode::HostUnsupported,
                "hc run response missing terminal address",
            )
            .with_stage("dsh")
            .with_host("hc")
        })
}

#[allow(clippy::too_many_arguments)]
fn probe_host_terminal_with_retry(
    state: &DaemonState,
    host: HostKind,
    endpoint: &str,
    host_generation: &str,
    pane_id: &str,
    hc_env: &[(String, String)],
    wrapper_pid: u32,
    dsh_pid: u32,
    limiter: &SubprocessLimiter,
) -> Result<LiveHostProbe, PatmatError> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut last_probe: Option<LiveHostProbe> = None;
    let mut last_err: Option<PatmatError> = None;

    while Instant::now() < deadline {
        match probe_host_terminal(
            state,
            host,
            endpoint,
            host_generation,
            pane_id,
            hc_env,
            limiter,
        ) {
            Ok(p) => {
                let has_pid = p
                    .foreground_pids
                    .iter()
                    .any(|&pid| pid == wrapper_pid || pid == dsh_pid)
                    || p.terminal_pid
                        .is_some_and(|t| t == wrapper_pid || t == dsh_pid);
                let not_shell = !p.foreground_name.as_deref().is_some_and(is_shell_name);
                if p.is_live && has_pid && not_shell {
                    return Ok(p);
                }
                last_probe = Some(p);
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
        thread::sleep(Duration::from_millis(80));
    }

    if let Some(p) = last_probe {
        return Ok(p);
    }
    Err(last_err.unwrap_or_else(|| {
        PatmatError::new(
            ErrorCode::HostUnavailable,
            format!("unable to probe host terminal {pane_id}"),
        )
        .with_stage("dsh")
        .with_host(host.as_str())
    }))
}

pub fn probe_host_terminal(
    state: &DaemonState,
    host: HostKind,
    endpoint: &str,
    expected_generation: &str,
    pane_id: &str,
    hc_env: &[(String, String)],
    limiter: &SubprocessLimiter,
) -> Result<LiveHostProbe, PatmatError> {
    match host {
        HostKind::Herdr => {
            let bin = state.exec_env.herdr_bin.as_ref().ok_or_else(|| {
                PatmatError::new(ErrorCode::HostUnavailable, "herdr binary not found")
                    .with_stage("identity")
                    .with_host("herdr")
            })?;
            let mut extra: Vec<(&str, &str)> = Vec::new();
            if !endpoint.is_empty() && endpoint != "default" {
                extra.push(("HERDR_SOCKET_PATH", endpoint));
            }
            let out = run_host_command(
                bin,
                &["pane", "process-info", "--pane", pane_id],
                &state.exec_env,
                &extra,
                None,
                INSPECT_TIMEOUT,
                limiter,
            )?;
            if out.status != Some(0) {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "herdr pane process-info --pane {pane_id} failed (exit {:?}): {}",
                        out.status,
                        out.stderr.trim()
                    ),
                )
                .with_stage("identity")
                .with_host("herdr"));
            }
            let val: Value = serde_json::from_str(out.stdout.trim()).map_err(|e| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    format!("herdr pane process-info returned malformed JSON: {e}"),
                )
                .with_stage("identity")
                .with_host("herdr")
            })?;
            let (fg_name, fg_pids, term_pid) = parse_herdr_process_info(&val);
            let live_gen = if !endpoint.is_empty() && Path::new(endpoint).exists() {
                endpoint_generation(endpoint)
            } else {
                expected_generation.to_string()
            };
            Ok(LiveHostProbe {
                host: HostKind::Herdr,
                endpoint: normalize_endpoint(endpoint),
                host_generation: live_gen,
                pane_id: pane_id.to_string(),
                is_live: true,
                foreground_name: fg_name,
                foreground_pids: fg_pids,
                terminal_pid: term_pid,
            })
        }
        HostKind::Hc => {
            let bin = state.exec_env.hc_bin.as_ref().ok_or_else(|| {
                PatmatError::new(ErrorCode::HostUnavailable, "hc binary not found")
                    .with_stage("identity")
                    .with_host("hc")
            })?;
            let mut extra: Vec<(&str, &str)> = Vec::new();
            if !endpoint.is_empty() && endpoint != "default" {
                extra.push(("HC_TERMINAL_SOCKET", endpoint));
                extra.push(("HC_SOCKET", endpoint));
            }
            for (k, v) in hc_env {
                extra.push((k.as_str(), v.as_str()));
            }
            let out = run_host_command(
                bin,
                &["get", "--json", pane_id],
                &state.exec_env,
                &extra,
                None,
                INSPECT_TIMEOUT,
                limiter,
            )?;
            if out.status != Some(0) {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "hc get {pane_id} failed (exit {:?}): {}",
                        out.status,
                        out.stderr.trim()
                    ),
                )
                .with_stage("identity")
                .with_host("hc"));
            }
            let val: Value = serde_json::from_str(out.stdout.trim()).map_err(|e| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    format!("hc get {pane_id} returned malformed JSON: {e}"),
                )
                .with_stage("identity")
                .with_host("hc")
            })?;
            let is_live = val.get("state").and_then(Value::as_str) == Some("live");
            let fg_name = val
                .pointer("/foreground/name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    val.pointer("/program/name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                })
                .map(str::to_string);
            let mut fg_pids = Vec::new();
            for ptr in ["/foreground/pid", "/program/pid"] {
                if let Some(p) = val
                    .pointer(ptr)
                    .and_then(Value::as_u64)
                    .filter(|&p| p > 0 && p <= u32::MAX as u64)
                {
                    fg_pids.push(p as u32);
                }
            }
            let term_pid = val
                .get("pid")
                .and_then(Value::as_u64)
                .filter(|&p| p > 0 && p <= u32::MAX as u64)
                .map(|p| p as u32);
            let live_gen =
                if !endpoint.is_empty() && endpoint != "default" && Path::new(endpoint).exists() {
                    endpoint_generation(endpoint)
                } else {
                    expected_generation.to_string()
                };
            Ok(LiveHostProbe {
                host: HostKind::Hc,
                endpoint: normalize_endpoint(endpoint),
                host_generation: live_gen,
                pane_id: pane_id.to_string(),
                is_live,
                foreground_name: fg_name,
                foreground_pids: fg_pids,
                terminal_pid: term_pid,
            })
        }
    }
}

fn resolve_dsh_binary(path_env: &str) -> Result<PathBuf, PatmatError> {
    for dir in path_env.split(':').filter(|s| !s.is_empty()) {
        let cand = Path::new(dir).join("dsh");
        if let Ok(meta) = fs::metadata(&cand) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return Ok(cand);
            }
        }
    }
    Err(PatmatError::new(
        ErrorCode::HostUnavailable,
        "dsh executable not found on daemon PATH",
    )
    .with_stage("dsh"))
}

fn has_live_child_process(parent_pid: u32) -> bool {
    let out = Command::new("/usr/bin/pgrep")
        .args(["-P", &parent_pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    match out {
        Ok(o) => o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty(),
        Err(_) => false,
    }
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

// =============================================================================
// Minimal terminal-hosted launcher: `patmat-rs dsh-bridge`
// =============================================================================

/// Entrypoint for `patmat-rs dsh-bridge`: runs inside the real host terminal, spawns
/// `dsh --profile acp`, hands exclusive ACP stdio to the Daemon over the authenticated private
/// Unix socket, and exits IMMEDIATELY when `dsh` exits or the socket closes (zero linger!).
pub fn run_dsh_bridge_cli(args: &[String]) -> i32 {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let mut attach_socket: Option<String> = None;
    let mut token_file: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut dsh_bin_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--attach-socket" => {
                attach_socket = args.get(i + 1).cloned();
                i += 2;
            }
            "--token-file" => {
                token_file = args.get(i + 1).cloned();
                i += 2;
            }
            "--cwd" => {
                cwd = args.get(i + 1).cloned();
                i += 2;
            }
            "--dsh-bin" => {
                dsh_bin_arg = args.get(i + 1).cloned();
                i += 2;
            }
            other => {
                eprintln!("patmat dsh-bridge: unknown argument {other}");
                return 2;
            }
        }
    }

    let (Some(sock_path), Some(tok_path), Some(cwd_str)) = (attach_socket, token_file, cwd) else {
        eprintln!(
            "patmat dsh-bridge: requires --attach-socket <path> --token-file <path> --cwd <dir>"
        );
        return 2;
    };

    // Read & immediately unlink one-shot token file before spawning `dsh`.
    let token = match fs::read_to_string(&tok_path) {
        Ok(t) => {
            let _ = fs::remove_file(&tok_path);
            t.trim().to_string()
        }
        Err(e) => {
            eprintln!("patmat dsh-bridge: failed to read token file: {e}");
            return 1;
        }
    };

    let stream = match UnixStream::connect(&sock_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("patmat dsh-bridge: failed to connect to daemon attach socket: {e}");
            return 4;
        }
    };
    let Ok(read_stream) = stream.try_clone() else {
        return 1;
    };
    let mut reader = BufReader::new(read_stream);
    let mut writer = BufWriter::new(stream);

    // 1. Send authenticated hello with our PID.
    let hello = json!({
        "token": token,
        "wrapper_pid": std::process::id(),
    });
    if writeln!(writer, "{hello}").is_err() || writer.flush().is_err() {
        return 1;
    }

    // 2. Receive launch parameters from daemon.
    let mut ack_line = String::new();
    if reader.read_line(&mut ack_line).is_err() {
        return 1;
    }
    let Ok(ack) = serde_json::from_str::<Value>(ack_line.trim()) else {
        return 1;
    };
    if ack.get("ok").and_then(Value::as_bool) != Some(true) {
        return 1;
    }
    let dsh_bin = ack
        .get("dsh_bin")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or(dsh_bin_arg)
        .unwrap_or_default();
    let dsh_home = ack
        .get("dsh_home")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let isolated_home = ack
        .get("isolated_home")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let deepseek_api_key = ack
        .get("deepseek_api_key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if dsh_bin.is_empty() || dsh_home.is_empty() {
        let _ = writeln!(writer, "{{\"error\":\"missing_launch_params\"}}");
        let _ = writer.flush();
        return 1;
    }

    // 3. Spawn `dsh --profile acp` with strictly allowlisted argv, isolated `DSH_HOME`, and
    //    isolated `HOME` when requested (MF-21: `temporary_home` isolation).
    let mut cmd = Command::new(&dsh_bin);
    cmd.args(["--profile", "acp"]);
    cmd.current_dir(&cwd_str);
    cmd.env("DSH_HOME", &dsh_home);
    if let Some(ref iso_home) = isolated_home {
        cmd.env("HOME", iso_home);
    }
    // Explicitly remove any inherited conflicting env variables.
    cmd.env_remove("PATMAT_DSH_BRIDGE_TOKEN");
    if let Some(ref key) = deepseek_api_key {
        cmd.env("DEEPSEEK_API_KEY", key);
    } else {
        cmd.env_remove("DEEPSEEK_API_KEY");
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child: Child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(
                writer,
                "{}",
                json!({ "error": format!("spawn failed: {e}") })
            );
            let _ = writer.flush();
            return 1;
        }
    };

    let dsh_pid = child.id();
    let child_info = json!({
        "dsh_pid": dsh_pid,
        "executable": dsh_bin,
        "profile": "acp",
    });
    if writeln!(writer, "{child_info}").is_err() || writer.flush().is_err() {
        kill_and_reap(&mut child);
        return 1;
    }

    // 4. Wait for daemon's `{"bound":true}` confirmation after host terminal verification.
    let mut bound_line = String::new();
    if reader.read_line(&mut bound_line).is_err() {
        kill_and_reap(&mut child);
        return 1;
    }
    let Ok(bound) = serde_json::from_str::<Value>(bound_line.trim()) else {
        kill_and_reap(&mut child);
        return 1;
    };
    if bound.get("bound").and_then(Value::as_bool) != Some(true) {
        kill_and_reap(&mut child);
        return 1;
    }

    // 5. Enter raw bidirectional ACP stdio byte relay + immediate teardown on either EOF!
    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    // Keep `reader` (BufReader) intact so any bytes already buffered right after `{"bound":true}\n`
    // (such as the daemon's immediate `initialize` frame) are NEVER discarded!
    let mut sock_in = reader;
    let sock_write = match writer.into_inner() {
        Ok(s) => s,
        Err(_) => {
            kill_and_reap(&mut child);
            return 1;
        }
    };

    // Forward dsh stderr to our own stderr (never polluting ACP stdout!).
    let _stderr_thread = thread::spawn(move || {
        if let Some(mut r) = child_stderr {
            let mut err_out = io::stderr();
            let mut buf = [0u8; 4096];
            while let Ok(n) = r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let _ = err_out.write_all(&buf[..n]);
            }
        }
    });

    // Daemon -> dsh.stdin pump.
    let in_pump = thread::spawn(move || {
        if let Some(mut w) = child_stdin {
            let mut buf = [0u8; 8192];
            while let Ok(n) = sock_in.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if w.write_all(&buf[..n]).is_err() || w.flush().is_err() {
                    break;
                }
            }
            // Drop `w` immediately to deliver stdin EOF to `dsh`.
            drop(w);
        }
    });

    // dsh.stdout -> Daemon pump (runs on current thread so child exit immediately unblocks!).
    let mut sock_out = sock_write;
    if let Some(mut r) = child_stdout {
        let mut buf = [0u8; 8192];
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 {
                break;
            }
            if sock_out.write_all(&buf[..n]).is_err() || sock_out.flush().is_err() {
                break;
            }
        }
    }

    // Shut down socket BOTH directions immediately so Daemon observes EOF without delay AND
    // `in_pump` unblocks and closes `dsh.stdin`.
    let _ = sock_out.shutdown(std::net::Shutdown::Both);
    let _ = in_pump.join();

    // Wait briefly for clean `dsh` exit, then SIGKILL so wrapper NEVER lingers after `dsh` dies!
    let wait_deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(1),
            Ok(None) => {
                if Instant::now() >= wait_deadline {
                    kill_and_reap(&mut child);
                    break 1;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                kill_and_reap(&mut child);
                break 1;
            }
        }
    }
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::RuntimePaths;
    use patmat_host::process::HostExecEnv;
    use patmat_store::Store;

    fn test_state_with_mode(tmp: &Path, test_mode: bool) -> DaemonState {
        let state_dir = tmp.join("state");
        let runtime_dir = tmp.join("run");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();
        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode,
            uid: unsafe { libc::geteuid() },
        };
        let exec_env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: Some(tmp.join("real_home").to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        DaemonState::new("d_test".into(), now, paths, store, exec_env)
    }

    #[test]
    fn prod_launch_rejects_ipc_patmat_bin_dsh_override_and_real_home() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let dsh_home = tmp.path().join("dsh_home");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&dsh_home).unwrap();
        let state = test_state_with_mode(tmp.path(), false);

        let base_req = DshLaunchRequest {
            host: HostKind::Herdr,
            session_name: "s".into(),
            endpoint: "/tmp/s.sock".into(),
            host_generation: "g1".into(),
            pane_id: Some("w1:p1".into()),
            full_name: "dsh-a".into(),
            short_label: None,
            cwd: work.to_string_lossy().into_owned(),
            dsh_home: dsh_home.to_string_lossy().into_owned(),
            isolated_home: None,
            patmat_bin: Some("/tmp/evil-patmat".into()),
            deepseek_api_key: Some("sk-secret-do-not-log".into()),
            dsh_bin_override: None,
            hc_session: None,
            hc_xdg_runtime_dir: None,
            hc_xdg_state_home: None,
            hc_xdg_config_home: None,
        };

        // Debug redacts deepseek_api_key.
        let dbg = format!("{base_req:?}");
        assert!(!dbg.contains("sk-secret-do-not-log"));
        assert!(dbg.contains("<redacted>"));

        // MF-01: `patmat_bin` IPC override MUST be rejected when `!test_mode`.
        let err = state
            .dsh
            .launch_and_bind(&state, base_req.clone())
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("patmat_bin"));

        // MF-01: `dsh_bin_override` MUST be rejected when `!test_mode`.
        let mut req_dsh_ov = base_req.clone();
        req_dsh_ov.patmat_bin = None;
        req_dsh_ov.dsh_bin_override = Some("/tmp/evil-dsh".into());
        let err2 = state.dsh.launch_and_bind(&state, req_dsh_ov).unwrap_err();
        assert_eq!(err2.code, ErrorCode::InvalidArgument);
        assert!(err2.message.contains("dsh_bin_override"));

        // MF-21: `isolated_home` equal to user's real HOME MUST be rejected.
        let mut req_bad_home = base_req;
        req_bad_home.patmat_bin = None;
        req_bad_home.isolated_home = state.exec_env.home.clone();
        let err3 = state.dsh.launch_and_bind(&state, req_bad_home).unwrap_err();
        assert_eq!(err3.code, ErrorCode::InvalidArgument);
        assert!(err3.message.contains("isolated_home"));
    }

    #[test]
    fn dsh_manager_shares_supplied_subprocess_limiter() {
        let shared = Arc::new(SubprocessLimiter::new(MAX_HOST_SUBPROCESSES));
        let mgr = DshManager::with_limiter(Arc::clone(&shared));
        assert!(Arc::ptr_eq(&shared, mgr.subprocess_limiter()));
    }

    #[test]
    fn mf10_dsh_publish_serializes_with_session_reconcile_lock() {
        use std::io::Cursor;
        use std::sync::atomic::AtomicBool;

        let tmp = tempfile::tempdir().unwrap();
        let state = Arc::new(test_state_with_mode(tmp.path(), true));
        let ws = WorkspaceSession {
            host: HostKind::Herdr,
            session_name: "dev".into(),
            endpoint: "/tmp/dsh-mf10.sock".into(),
            host_generation: "gen-1".into(),
        };
        let incarnation = DshHostBinding::make_incarnation(1, "acp_sess_1", 4242, 999);
        let preliminary = DshHostBinding {
            host: ws.host,
            endpoint: ws.endpoint.clone(),
            host_generation: ws.host_generation.clone(),
            session_name: ws.session_name.clone(),
            workspace_session_id: String::new(),
            pane_id: "w1:p2".into(),
            full_name: "selftest-r".into(),
            short_label: None,
            role: None,
            doing: None,
            cwd: tmp.path().to_string_lossy().into_owned(),
            wrapper_pid: 4241,
            wrapper_start_us: 998,
            dsh_pid: 4242,
            dsh_start_us: 999,
            executable: "/usr/local/bin/dsh".into(),
            profile: "acp".into(),
            transport_gen: 1,
            acp_session_id: String::new(),
            instance_id: String::new(),
            incarnation: incarnation.clone(),
        };
        let acp = AcpClient::start(Box::new(Cursor::new(Vec::new())), Box::new(Vec::new()));

        // Hold `session_reconcile_lock(&ws)` (simulating a concurrent `who`/`ask`/`reply`).
        let sess_lock = state.session_reconcile_lock(&ws);
        let guard = sess_lock.lock().unwrap();

        let started = Arc::new(AtomicBool::new(false));
        let started_bg = Arc::clone(&started);
        let state_bg = Arc::clone(&state);
        let handle = thread::spawn(move || {
            started_bg.store(true, Ordering::SeqCst);
            state_bg.dsh.publish_bound_session_locked(
                &state_bg,
                preliminary,
                "acp_sess_1".into(),
                incarnation,
                acp,
                Vec::new(),
            )
        });

        while !started.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(5));
        }
        // While `session_reconcile_lock` is held, neither SQLite nor `state.dsh.sessions` may
        // expose a half-published `dsh` instance!
        thread::sleep(Duration::from_millis(80));
        {
            let store = state.store();
            let count: i64 = store
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM instances WHERE pane_id = 'w1:p2'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                count, 0,
                "MF-10: dsh SQLite reconcile MUST wait for session_reconcile_lock"
            );
        }
        assert!(
            !state.dsh.has_binding_for(&ws, "w1:p2"),
            "MF-10: dsh registry insert MUST wait for session_reconcile_lock"
        );

        drop(guard);

        let (published, old) = handle
            .join()
            .unwrap()
            .unwrap_or_else(|boxed| panic!("publish failed: {}", boxed.1));
        assert!(old.is_none());
        assert_eq!(published.pane_id, "w1:p2");
        assert!(
            state.dsh.has_binding_for(&ws, "w1:p2"),
            "dsh binding must be present in sessions registry immediately upon lock release"
        );
        let ended_at: Option<i64> = state
            .store()
            .connection()
            .query_row(
                "SELECT ended_at FROM instances WHERE instance_id = ?1",
                [published.instance_id.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            ended_at.is_none(),
            "published dsh instance must be live (ended_at IS NULL) in SQLite"
        );
    }
}
