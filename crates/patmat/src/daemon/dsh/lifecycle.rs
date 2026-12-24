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

use crate::sys::{LocalIpcListener, LocalIpcStream};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
#[cfg(unix)]
use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{
    DeliveryClassification, DeliveryState, ExecutionState, NotificationState,
};
use patmat_core::identity::{HostKind, Incarnation, is_shell_name};
use patmat_core::ids::hex;
use patmat_core::queue::DeliveryDeferReason;
use patmat_core::readiness::StartupIdentityStage;
use patmat_core::reattach::{
    ContinuityGapKind, DetachedTaskStatus, ExecutionOwnerKind, ExecutionReattachDescriptor,
    ExecutionSideInvariants, ExecutionTransportKind, REATTACH_DESCRIPTOR_SCHEMA_VERSION,
    ReattachDecision, ReattachObservation, verify_reattach_continuity,
};
use patmat_core::results::{
    SUPPRESSED_BY_INITIATOR_PULL, extract_transcript_session_id_from_stored,
};
use patmat_core::screen::InputState;
use patmat_core::spawn::{candidate_spawn_names, is_hc_reserved_name};
use patmat_host::process::{
    DELIVERY_TIMEOUT, INSPECT_TIMEOUT, MAX_HOST_SUBPROCESSES, SubprocessLimiter,
    endpoint_generation, process_start_time_and_ppid, run_host_command,
};
use patmat_host::{
    CloseEvidence, DeliveryEvidence, Envelope, HostAgent, HostSpawnReadiness, SpawnEvidence,
    SpawnSpec, VerifiedInstance, WorkspaceSession,
};
use patmat_store::{
    InstanceRecord, NotificationJobCasKey, NotificationJobClaimResult, NotificationJobRecord,
    NotificationJobState, NotificationKind, SessionRecord, is_notification_seq_gated,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::daemon::dsh::acp::{
    AcpClient, AcpPromptDelivery, AcpSessionState, AcpTranscriptSnapshot, AcpTurnOutcome,
    select_deepseek_account_model_value, verify_selected_model_current_value,
};
use crate::daemon::dsh::auth;
pub use crate::daemon::dsh::auth::{
    BoundInstanceGrant, DshDeliveryAudit, KnownDshInstanceReservation, LaunchResourceState,
    ObservedInstanceAudit, SelftestOp, SelftestRunBeginRequest, SelftestRunBeginResult,
    SelftestRunRegistry, SelftestRunResourcesResult, VerifiedSelftestPeer,
};
use crate::daemon::dsh::binding::{
    BindingKey, DshHostBinding, LiveHostProbe, build_ordinary_mcp_server_spec, normalize_endpoint,
    parse_herdr_process_info, validate_dsh_launch_argv, verify_host_terminal_probe,
    verify_process_binding,
};
use crate::daemon::dsh::bridge::{
    BridgeInitialMetadata, probe_detached_bridge, reattach_detached_bridge,
    shutdown_detached_bridge, verify_bridge_socket_safe,
};
use crate::daemon::reattach::{
    DefaultLocalReattachVerifier, ExecutionReattachRegistry, ExecutionReattachVerifier,
};
use crate::daemon::state::DaemonState;
use crate::service::is_pid_alive;
use crate::sys::{now_utc_ms, random_16, verify_peer_credentials};

#[cfg(feature = "test-support")]
#[derive(Clone, Debug, Default, Deserialize)]
struct TestDshFaultConfig {
    #[serde(default)]
    attach_timeout_ms: Option<u64>,
    #[serde(default)]
    fail_stage: Option<String>,
    #[serde(default)]
    force_pane_input_attempt: bool,
    #[serde(default)]
    close_returns_false: bool,
}

#[cfg(feature = "test-support")]
fn read_test_dsh_fault(state_dir: &Path) -> Option<TestDshFaultConfig> {
    let p = state_dir.join("test_dsh_fault.json");
    let raw = fs::read_to_string(p).ok()?;
    serde_json::from_str(&raw).ok()
}

#[cfg(feature = "test-support")]
pub(crate) fn test_fault_force_pane_input_attempt(state_dir: &Path) -> bool {
    read_test_dsh_fault(state_dir).is_some_and(|c| c.force_pane_input_attempt)
}

#[cfg(feature = "test-support")]
pub(crate) fn consume_test_fault_drop_ipc_after_publish(state_dir: &Path) -> bool {
    let p = state_dir.join("test_dsh_fault.json");
    let Ok(raw) = fs::read_to_string(&p) else {
        return false;
    };
    let Ok(mut val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    if val.get("drop_ipc_after_publish").and_then(Value::as_bool) != Some(true) {
        return false;
    }
    if let Some(obj) = val.as_object_mut() {
        obj.insert("drop_ipc_after_publish".into(), Value::Bool(false));
    }
    let _ = fs::write(&p, serde_json::to_string(&val).unwrap_or_default());
    true
}

#[cfg(feature = "test-support")]
fn effective_attach_accept_timeout(state: &DaemonState) -> Duration {
    if state.paths.test_mode {
        if let Some(ms) =
            read_test_dsh_fault(&state.paths.state_dir).and_then(|c| c.attach_timeout_ms)
        {
            return Duration::from_millis(ms.clamp(25, 20_000));
        }
    }
    ATTACH_ACCEPT_TIMEOUT
}

#[cfg(not(feature = "test-support"))]
fn effective_attach_accept_timeout(_state: &DaemonState) -> Duration {
    ATTACH_ACCEPT_TIMEOUT
}

#[cfg(feature = "test-support")]
fn test_fault_fail_stage(state: &DaemonState, stage: &str) -> bool {
    state.paths.test_mode
        && read_test_dsh_fault(&state.paths.state_dir)
            .and_then(|c| c.fail_stage)
            .as_deref()
            == Some(stage)
}

#[cfg(not(feature = "test-support"))]
fn test_fault_fail_stage(_state: &DaemonState, _stage: &str) -> bool {
    false
}

#[cfg(feature = "test-support")]
fn test_fault_close_returns_false(state: &DaemonState) -> bool {
    state.paths.test_mode
        && read_test_dsh_fault(&state.paths.state_dir).is_some_and(|c| c.close_returns_false)
}

#[cfg(not(feature = "test-support"))]
fn test_fault_close_returns_false(_state: &DaemonState) -> bool {
    false
}

const ATTACH_ACCEPT_TIMEOUT: Duration = Duration::from_secs(20);
const ACP_INIT_TIMEOUT: Duration = Duration::from_secs(25);
const ACP_SESSION_NEW_TIMEOUT: Duration = Duration::from_secs(25);
const ACP_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const HC_CORE_STATUS_BUDGET: Duration = Duration::from_secs(3);
pub(crate) const HC_CORE_STATUS_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1200);
pub(crate) const HC_CORE_STATUS_MAX_ATTEMPTS: usize = 3;
pub(crate) const HC_CORE_STATUS_RETRY_DELAY: Duration = Duration::from_millis(80);
pub(crate) const HC_TERMINAL_PID_BACKFILL_BUDGET: Duration = Duration::from_secs(2);
pub(crate) const HC_TERMINAL_PID_BACKFILL_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1200);
pub(crate) const HC_TERMINAL_PID_BACKFILL_MAX_ATTEMPTS: usize = 4;
pub(crate) const HC_TERMINAL_PID_BACKFILL_RETRY_DELAY: Duration = Duration::from_millis(50);
const DEFAULT_REPLY_NOTIFY_QUEUE_CAP: usize = 32;
const DEFAULT_REPLY_NOTIFY_TTL: Duration = Duration::from_secs(300);
const WORKER_IDLE_GRACE: Duration = Duration::from_secs(2);
const OFFICIAL_DEEPSEEK_ISSUER: &str = "https://platform.deepseek.com";
const MAX_CREDENTIALS_FILE_BYTES: u64 = 256 * 1024;
const MAX_CRED_PIPE_BYTES: usize = 4096;
#[cfg(unix)]
const CREDENTIAL_PIPE_CHILD_FD: i32 = 3;

/// In-memory secret string that overwrites its buffer with zeros on drop and never prints its
/// contents in `Debug` output (Codex ruling #184 §1.1).
pub struct ZeroizingSecret(Vec<u8>);

impl ZeroizingSecret {
    pub fn from_string(s: String) -> Self {
        ZeroizingSecret(s.into_bytes())
    }

    #[cfg(unix)]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSecret(<redacted>)")
    }
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable pointer to a byte within the slice.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(s: &mut String) {
    // SAFETY: Writing all 0x00 bytes keeps the buffer valid UTF-8 (NUL is valid UTF-8).
    let bytes = unsafe { s.as_bytes_mut() };
    zeroize_bytes(bytes);
    s.clear();
}

type PublishBoundSessionResult =
    Result<(DshHostBinding, Option<Arc<ManagedDshSession>>), Box<(AcpClient, PatmatError)>>;

/// Request to launch/attach a real host-bound `dsh --profile acp` instance under Daemon control.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DshLaunchRequest {
    /// Authenticated selftest run ID (F3: required for `Method::Selftest` IPC calls).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Short-lived selftest run authorization token (F3: redacted in Debug, never logged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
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
    /// Explicitly opt into read-only in-memory reuse of the local DeepSeek account grant
    /// (`deepseek-account-platform/default` + optional `device`) via a dedicated Cordis
    /// `CredentialProvider` inside the ephemeral ACP profile (Codex ruling #184 §1.1).
    /// Ignored when `deepseek_api_key` is provided (API key always takes priority).
    #[serde(default)]
    pub use_existing_auth: bool,
    /// Require explicit ACP `session/set_config_option` model selection to `deepseek-account`
    /// (`deepseek-flash`, falling back only to `deepseek-v4-flash`; never Pro) before binding
    /// (Codex ruling #184 §1.3). Automatically enforced when `use_existing_auth` is active.
    #[serde(default)]
    pub require_account_model: bool,
    /// Optional local `.credentials.yaml` source override (accepted ONLY when `test_mode` is
    /// enabled, for synthetic credential tests without ever touching `~/.dsh`!).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_auth_source_override: Option<String>,
    /// Optional `dsh` executable override (accepted ONLY when `test_mode` is enabled!).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsh_bin_override: Option<String>,
    /// Optional isolated XDG directories for isolated `hc` cores (selftest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hc_session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hc_core_id: Option<String>,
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
            .field("run_id", &self.run_id)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "<redacted>"),
            )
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
            .field("use_existing_auth", &self.use_existing_auth)
            .field("require_account_model", &self.require_account_model)
            .field(
                "existing_auth_source_override",
                &self.existing_auth_source_override,
            )
            .field("dsh_bin_override", &self.dsh_bin_override)
            .field("hc_session", &self.hc_session)
            .field("hc_core_id", &self.hc_core_id)
            .finish()
    }
}

/// Summary returned after attaching and binding a live `dsh --profile acp` instance.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DshSessionSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    pub host: HostKind,
    pub session_name: String,
    pub endpoint: String,
    pub host_generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_id: Option<String>,
    pub workspace_session_id: String,
    pub pane_id: String,
    pub full_name: String,
    pub instance_id: String,
    pub acp_session_id: String,
    pub wrapper_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper_start_us: Option<u64>,
    pub dsh_pid: u32,
    pub status: String,
    pub executable: String,
    pub mcp_mounted: bool,
    pub mcp_child_verified: bool,
    pub model_options_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_model: Option<String>,
    #[serde(default)]
    pub auth_mode: String,
    #[serde(default)]
    pub pane_input_writes: u64,
    #[serde(default)]
    pub forbidden_pane_input_attempts: u64,
    pub agent_name: Option<String>,
    pub agent_version: Option<String>,
}

/// One pending async notification queued for a busy bound `dsh` ACP session (FIX-10.5 / #205 B1).
///
/// Keyed by exact `NotificationJobCasKey` (`(task_id, notification_kind, revision_seq)`) so a
/// stale FIFO item from generation A can NEVER claim or overwrite a newer generation B
/// (`correction`, etc.).
#[derive(Clone, Debug)]
struct QueuedDshReplyNotification {
    cas_key: NotificationJobCasKey,
    job_seq: i64,
    expected_instance_id: String,
    expected_incarnation: Incarnation,
    expected_acp_session_id: String,
    envelope: Envelope,
    expires_at: Instant,
}

#[derive(Debug)]
struct ReplyQueueInner {
    queue: VecDeque<QueuedDshReplyNotification>,
    in_progress_key: Option<NotificationJobCasKey>,
    worker_running: bool,
    closed: bool,
}

/// Bounded per-session FIFO reply notification queue (FIX-10.5 / #205 B1).
///
/// Serves strictly as an in-memory dispatch cache; SQLite `notification_jobs` is the recovery
/// source of truth across daemon restarts.
pub struct DshReplyQueue {
    inner: Mutex<ReplyQueueInner>,
    cv: Condvar,
}

impl DshReplyQueue {
    fn new() -> Self {
        DshReplyQueue {
            inner: Mutex::new(ReplyQueueInner {
                queue: VecDeque::new(),
                in_progress_key: None,
                worker_running: false,
                closed: false,
            }),
            cv: Condvar::new(),
        }
    }

    pub fn notify_all(&self) {
        let _g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }

    pub fn pending_count(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.queue.len() + usize::from(g.in_progress_key.is_some())
    }

    pub fn contains_key(&self, key: &NotificationJobCasKey) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.in_progress_key.as_ref() == Some(key)
            || g.queue.iter().any(|existing| existing.cas_key == *key)
    }

    fn is_empty_and_idle(&self) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.queue.is_empty() && g.in_progress_key.is_none()
    }

    fn close_and_drain(&self) -> Vec<QueuedDshReplyNotification> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        let drained: Vec<QueuedDshReplyNotification> = g.queue.drain(..).collect();
        self.cv.notify_all();
        drained
    }
}

/// Outcome of delivering or queueing a `dsh` notification job (FIX-10.5 / #205 B1).
pub enum DshReplyNotifyResult {
    Delivered {
        brief: String,
    },
    Pending {
        brief: String,
        queued_in_reply_worker: bool,
        newly_enqueued: bool,
    },
    Deferred {
        brief: String,
        defer_reason: DeliveryDeferReason,
    },
    Suppressed,
    NotDelivered {
        state: NotificationState,
        detail: Option<String>,
    },
    AlreadyClaimed,
}

fn effective_reply_queue_limits(state: &DaemonState) -> (usize, Duration) {
    #[cfg(any(test, feature = "test-support"))]
    if state.paths.test_mode {
        let cfg_path = state.paths.state_dir.join("test_dsh_notify_config.json");
        if let Ok(raw) = fs::read_to_string(&cfg_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                let cap = v
                    .get("queue_cap")
                    .and_then(Value::as_u64)
                    .map(|n| (n as usize).clamp(1, 64))
                    .unwrap_or(DEFAULT_REPLY_NOTIFY_QUEUE_CAP);
                let ttl = v
                    .get("ttl_ms")
                    .and_then(Value::as_u64)
                    .map(|ms| Duration::from_millis(ms.clamp(50, 300_000)))
                    .unwrap_or(DEFAULT_REPLY_NOTIFY_TTL);
                return (cap, ttl);
            }
        }
    }
    let _ = state;
    (DEFAULT_REPLY_NOTIFY_QUEUE_CAP, DEFAULT_REPLY_NOTIFY_TTL)
}

/// Upper bound on SQLite `pending` rows scanned for the FIFO predecessor check (matches the
/// `D/notifications.rs` per-target drain window).
const FIFO_PREDECESSOR_SCAN_LIMIT: usize = 64;

/// Wake the shared per-target `D/queue.rs` worker for the instance currently bound to `sess`
/// (follows formal `rebind_instance_id` via `nudge_instance_id`). Callers MUST NOT hold
/// `reply_queue`, `store`, or any gate lock.
fn nudge_reply_queue_target(state: &DaemonState, sess: &ManagedDshSession) {
    let inst_id = sess
        .nudge_instance_id
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    state.queue.nudge_target(&inst_id);
}

/// SPEC-2 (FIX-27): `BlockedApproval` is a recoverable pre-claim defer, NEVER a terminal failure.
///
/// Releases ALL unclaimed RAM FIFO entries (their `queue_cap` occupancy and TTL clocks) back to
/// durable SQLite `pending` WITHOUT writing SQLite, keeps `closed = false` and `in_progress_key`
/// untouched, then nudges the shared per-target `D/queue.rs` worker. Clearing the whole FIFO (not
/// just the head) keeps recovery in strict SQLite `seq ASC` order, and re-entry after approval
/// gets a fresh `expires_at` so approval wait time never counts against the `Working` TTL.
fn release_blocked_reply_queue_to_pending(state: &DaemonState, sess: &ManagedDshSession) {
    {
        let mut q = sess
            .reply_queue
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        q.queue.clear();
        sess.reply_queue.cv.notify_all();
    }
    nudge_reply_queue_target(state, sess);
}

/// True iff an older ungated SQLite `pending` notification for `target_instance_id` is NOT yet
/// owned by this session's RAM FIFO, so delivering `job` now would overtake it (FIFO, FIX-27).
///
/// Snapshots `queue_resume_gate` BEFORE locking `store` and releases `store` BEFORE touching
/// `reply_queue` (FIX-20 canonical lock order). Transient store errors never block delivery.
fn has_unowned_pending_notification_predecessor(
    state: &DaemonState,
    sess: &ManagedDshSession,
    target_instance_id: &str,
    job: &NotificationJobRecord,
) -> bool {
    let notif_cutoff = crate::daemon::handlers::control::notification_cutoff_from_gate_state(
        &state.queue_resume_gate_state(),
    );
    if matches!(notif_cutoff, Some(None)) {
        return false;
    }
    let pending = {
        let store = state.store();
        store
            .list_pending_notification_jobs_for_target(
                target_instance_id,
                notif_cutoff,
                FIFO_PREDECESSOR_SCAN_LIMIT,
            )
            .unwrap_or_default()
    };
    let own_key = job.cas_key();
    pending.iter().take_while(|p| p.seq < job.seq).any(|p| {
        let key = p.cas_key();
        key != own_key && !sess.reply_queue.contains_key(&key)
    })
}

#[cfg(test)]
type WorkerPreReserveHook = Arc<dyn Fn() + Send + Sync>;

#[cfg(test)]
fn worker_pre_reserve_hooks() -> &'static Mutex<HashMap<String, WorkerPreReserveHook>> {
    static HOOKS: OnceLock<Mutex<HashMap<String, WorkerPreReserveHook>>> = OnceLock::new();
    HOOKS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Test-only one-shot hook fired by `run_reply_notification_worker` right before Step 5 slot
/// reservation for `instance_id` (deterministic Idle-check -> reserve race injection).
#[cfg(test)]
fn run_worker_pre_reserve_hook_for_test(instance_id: &str) {
    let hook = worker_pre_reserve_hooks()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(instance_id);
    if let Some(h) = hook {
        h();
    }
}

/// One live Daemon-held `dsh --profile acp` session bound to a verified host terminal.
pub struct ManagedDshSession {
    pub binding: Mutex<DshHostBinding>,
    pub acp: AcpClient,
    pub closed_flag: AtomicBool,
    pub reply_queue: Arc<DshReplyQueue>,
    /// Optional isolated `hc` XDG overrides remembered so re-verification probes hit the same core.
    pub hc_env: Vec<(String, String)>,
    /// Authenticated selftest `run_id` that launched & owns this binding (F3 + F10a).
    pub owner_run_id: Option<String>,
    /// Verified `hc` core generation ID (for replacement-safe close checks, F10b).
    pub core_id: Option<String>,
    /// Ownership class governing whether this execution instance survives Daemon stop/restart (#45 AC3).
    pub owner_kind: ExecutionOwnerKind,
    /// Persisted `ExecutionReattachDescriptor.handle_id` for surviving formal execution instances.
    pub handle_id: Mutex<Option<String>>,
    /// Mutable instance ID shared with the ACP state listener so queue nudges follow rebinding.
    pub nudge_instance_id: Arc<Mutex<String>>,
    /// Private `0600` detached bridge socket path for surviving formal execution instances.
    pub reattach_socket: Option<String>,
    /// Per-instance isolated `0700` `DSH_HOME` directory (cleaned up ONLY on verified close/dismiss).
    pub dsh_home: Option<String>,
    /// Optional `herdr` tab created for formal launch (for verified close/dismiss cleanup).
    pub herdr_tab_id: Option<String>,
    /// Latest `(active_turn, active_request_id)` synced to `dsh-bridge` and reattach descriptor.
    pub active_turn_ctx: Mutex<(Option<i64>, Option<String>)>,
}

impl ManagedDshSession {
    pub fn snapshot_binding(&self) -> DshHostBinding {
        self.binding
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn snapshot_with_queue(&self) -> AcpTranscriptSnapshot {
        let mut snap = self.acp.snapshot();
        snap.pending_notifications = self.reply_queue.pending_count();
        snap
    }

    pub fn is_open(&self) -> bool {
        !self.closed_flag.load(Ordering::SeqCst) && self.acp.is_alive()
    }

    /// Build a strictly redacted [`ExecutionReattachDescriptor`] for this surviving `dsh` session.
    pub fn build_reattach_descriptor(
        &self,
        daemon_generation: u64,
        detached_at_ms: Option<i64>,
        now_ms: i64,
    ) -> Option<ExecutionReattachDescriptor> {
        let handle_id = self
            .handle_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        let reattach_socket = self.reattach_socket.as_ref()?.clone();
        let b = self.snapshot_binding();
        let (active_turn, active_request_id) = self
            .active_turn_ctx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Some(ExecutionReattachDescriptor {
            schema_version: REATTACH_DESCRIPTOR_SCHEMA_VERSION,
            handle_id,
            instance_id: b.instance_id,
            owner_kind: self.owner_kind,
            transport: ExecutionTransportKind::DetachedAcpBridge,
            host: b.host,
            session_name: b.session_name,
            endpoint: b.endpoint,
            host_generation: b.host_generation,
            pane_id: b.pane_id,
            agent_kind: "dsh".to_string(),
            wrapper_pid: Some(b.wrapper_pid),
            wrapper_start_time_us: i64::try_from(b.wrapper_start_us).ok(),
            exec_pid: b.dsh_pid,
            exec_start_time_us: i64::try_from(b.dsh_start_us).unwrap_or(0),
            acp_session_id: Some(b.acp_session_id),
            active_turn,
            active_request_id,
            reattach_socket: Some(reattach_socket),
            last_event_seq: self.acp.last_turn_event_seq(),
            last_daemon_generation: daemon_generation,
            detached_at_ms,
            updated_at_ms: now_ms,
            invariants: ExecutionSideInvariants::REQUIRED,
        })
    }

    /// Sync active `(turn, request_id)` to BOTH detached `dsh-bridge` RAM and persisted
    /// `ExecutionReattachDescriptor` BEFORE writing a prompt so crash/stop recovery stays exact.
    pub fn sync_turn_context(
        &self,
        state: &DaemonState,
        active_turn: Option<i64>,
        active_request_id: Option<&str>,
    ) {
        {
            let mut g = self
                .active_turn_ctx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *g = (active_turn, active_request_id.map(str::to_string));
        }
        if self.reattach_socket.is_some() {
            let _ = self.acp.send_bridge_control(&json!({
                "__patmat_bridge_ctl": "set_turn_context",
                "active_turn": active_turn,
                "active_request_id": active_request_id,
            }));
            if let Some(desc) = self.build_reattach_descriptor(state.generation, None, now_utc_ms())
            {
                let _ = ExecutionReattachRegistry::register(&state.paths, &desc);
            }
        }
    }

    /// Detach ONLY Daemon's socket side on Daemon stop/restart WITHOUT closing `dsh`,
    /// preserving in-flight and blocked turns for the next Daemon generation (#45 AC3; ADR 0009).
    pub fn detach_for_daemon_stop(&self, state: &DaemonState, now_ms: i64) {
        if self.closed_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(desc) = self.build_reattach_descriptor(state.generation, Some(now_ms), now_ms) {
            let _ = ExecutionReattachRegistry::register(&state.paths, &desc);
        }
        let _ = self.reply_queue.close_and_drain();
        self.acp.detach_without_closing();
    }

    pub fn close_and_mark(&self) {
        if self.closed_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.reply_queue.close_and_drain();
        let b = self.snapshot_binding();
        if self.reattach_socket.is_some() {
            let _ = self
                .acp
                .send_bridge_control(&json!({ "__patmat_bridge_ctl": "shutdown" }));
        }
        self.acp.close(&b.acp_session_id, ACP_CLOSE_TIMEOUT);
        if let Some(ref sock) = self.reattach_socket {
            let _ = shutdown_detached_bridge(Path::new(sock), crate::paths::effective_uid());
        }
    }

    pub fn close_and_drain_notifications(&self, state: &DaemonState, reason: &str) {
        let drained = self.reply_queue.close_and_drain();
        if !drained.is_empty() {
            let now = now_utc_ms();
            let mut store = state.store();
            for item in drained {
                let _ = store.skip_pending_notification_job(&item.cas_key, reason, now);
            }
        }
        if let Some(hid) = self
            .handle_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            let _ = ExecutionReattachRegistry::unregister(&state.paths, &hid);
        }
        self.close_and_mark();
    }
}

/// Outcome of verified `close_binding_checked` (F10b).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshCloseOutcome {
    pub closed: bool,
    /// `"closed"` or `"already_gone"`.
    pub status: String,
    /// Explicitly true ONLY when the exact owned target was closed or verified gone.
    pub target_gone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
}

/// Exported `(acp_session_id, ndjson_bytes, truncated)` snapshot for a live `dsh` instance.
pub type DshTurnEventsExport = (String, Vec<u8>, bool);

/// Outcome of publishing a newly launched formal `dsh` session into `DshManager`.
type PublishedFormalSession = (
    DshHostBinding,
    Arc<ManagedDshSession>,
    Option<Arc<ManagedDshSession>>,
);

/// Daemon-wide registry of live host-bound `dsh --profile acp` instances, authenticated selftest
/// run contexts (F3), per-run resource ownership (F10b), and real delivery audit (F10a).
pub struct DshManager {
    sessions: Mutex<HashMap<BindingKey, Arc<ManagedDshSession>>>,
    next_transport_gen: AtomicU64,
    /// Shared host subprocess concurrency limiter (Q1 cap 16; MF-17).
    subprocess_limiter: Arc<SubprocessLimiter>,
    /// In-memory authenticated selftest run contexts, per-run resources, and delivery audit.
    runs: Mutex<SelftestRunRegistry>,
    /// Weak back-reference to owning `DaemonState` for deferred post-outage reattach (#46 AC2).
    daemon_state: OnceLock<Weak<DaemonState>>,
    /// Current daemon startup generation used for deferred reattach fencing.
    daemon_generation: AtomicU64,
    /// Surviving detached handle IDs whose host was temporarily unreachable at daemon startup.
    deferred_reattach_handles: Mutex<HashSet<String>>,
    /// Serializes deferred reattach probes so concurrent host calls never double-attach.
    deferred_reattach_lock: Mutex<()>,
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
            runs: Mutex::new(SelftestRunRegistry::default()),
            daemon_state: OnceLock::new(),
            daemon_generation: AtomicU64::new(0),
            deferred_reattach_handles: Mutex::new(HashSet::new()),
            deferred_reattach_lock: Mutex::new(()),
        }
    }

    /// Look up a live `ManagedDshSession` by daemon `instance_id`.
    pub fn get_by_instance_id(&self, instance_id: &str) -> Option<Arc<ManagedDshSession>> {
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.values()
            .find(|s| s.snapshot_binding().instance_id == instance_id)
            .cloned()
    }

    /// Return `(acp_session_id, current_turn_events_offset)` for a live `dsh` instance so
    /// pre-delivery auto-result baseline capture excludes all prior turns (#45 AC1).
    pub fn current_turn_events_offset_for_instance(
        &self,
        instance_id: &str,
        expected_sid: Option<&str>,
    ) -> Option<(String, u64)> {
        let sess = self.get_by_instance_id(instance_id)?;
        let binding = sess.snapshot_binding();
        if let Some(want) = expected_sid {
            if binding.acp_session_id != want {
                return None;
            }
        }
        Some((
            binding.acp_session_id,
            sess.acp.current_turn_events_offset(),
        ))
    }

    /// Export `(acp_session_id, ndjson_bytes, truncated)` for a live `dsh` instance, plus check
    /// whether any OTHER live `dsh` session shares the exact same `acp_session_id` (fail closed!).
    pub fn export_turn_events_for_instance(
        &self,
        instance_id: &str,
        expected_sid: Option<&str>,
    ) -> Result<Option<DshTurnEventsExport>, &'static str> {
        let all: Vec<Arc<ManagedDshSession>> = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        let Some(target) = all
            .iter()
            .find(|s| s.snapshot_binding().instance_id == instance_id)
        else {
            return Ok(None);
        };
        let binding = target.snapshot_binding();
        if let Some(want) = expected_sid {
            if binding.acp_session_id != want {
                return Err("session_id_mismatch");
            }
        }
        // Fail closed if another live session duplicates the exact same `acp_session_id`.
        let dup = all.iter().any(|other| {
            let ob = other.snapshot_binding();
            ob.instance_id != instance_id && ob.acp_session_id == binding.acp_session_id
        });
        if dup {
            return Err("duplicate_session_id");
        }
        let (sid, bytes, truncated) = target.acp.export_turn_events();
        let resolved_sid = if sid.is_empty() {
            binding.acp_session_id
        } else {
            sid
        };
        Ok(Some((resolved_sid, bytes, truncated)))
    }

    pub fn delivery_audit_for_run(&self, run_id: &str) -> Option<DshDeliveryAudit> {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .audit_for_run(run_id)
    }

    pub fn is_known_dsh_instance(&self, instance_id: &str) -> bool {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_known_dsh_instance(instance_id)
    }

    pub fn record_forbidden_pane_input_attempt(
        &self,
        instance_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) {
        let mut reg = self.runs.lock().unwrap_or_else(|e| e.into_inner());
        let owner = reg.owner_run_for_target(instance_id, host, endpoint, pane_id);
        reg.record_forbidden_pane_input_attempt(
            owner.as_deref(),
            host,
            endpoint,
            pane_id,
            instance_id,
        );
    }

    #[allow(dead_code)]
    pub fn record_dsh_pane_input_write(
        &self,
        run_id: Option<&str>,
        instance_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) {
        let mut reg = self.runs.lock().unwrap_or_else(|e| e.into_inner());
        let resolved = run_id
            .map(str::to_string)
            .or_else(|| reg.owner_run_for_target(instance_id, host, endpoint, pane_id));
        reg.record_dsh_pane_input_write(resolved.as_deref(), host, endpoint, pane_id, instance_id);
    }

    pub fn observed_audit_for(&self, run_id: Option<&str>) -> ObservedInstanceAudit {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observed_audit_for(run_id)
    }

    #[cfg(all(test, unix))]
    pub fn record_bound_instance_for_test(&self, run_id: &str, binding: &DshHostBinding) {
        let reservation = KnownDshInstanceReservation::acquire(&self.runs, binding.host)
            .expect("test known_dsh_instances capacity exhausted");
        reservation.commit_bound_instance(Some(run_id), binding, None);
    }

    #[cfg(all(test, unix))]
    pub fn set_known_dsh_instances_cap_for_test(&self, cap: usize) {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_known_dsh_instances_cap_for_test(cap);
    }

    #[cfg(all(test, unix))]
    pub fn known_dsh_instance_count(&self) -> usize {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .known_dsh_instance_count()
    }

    #[cfg(all(test, unix))]
    pub fn pending_dsh_reservations(&self) -> usize {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_dsh_reservations()
    }

    #[cfg(all(test, unix))]
    pub fn known_dsh_instances_cap(&self) -> usize {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .known_dsh_instances_cap()
    }

    #[cfg(all(test, unix))]
    pub fn tracked_run_count_for_test(&self) -> usize {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tracked_run_count()
    }

    #[cfg(all(test, unix))]
    pub fn prune_inactive_runs_at_for_test(&self, state: &DaemonState, now_ms: i64) -> usize {
        let grants = self
            .runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .collect_inactive_run_bindings(now_ms);
        self.evict_matching_grants(state, grants)
    }

    pub fn begin_selftest_run(
        &self,
        state: &DaemonState,
        peer: VerifiedSelftestPeer,
        req: SelftestRunBeginRequest,
    ) -> Result<SelftestRunBeginResult, PatmatError> {
        self.prune_inactive_runs(state);
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .begin_run(state, peer, req)
    }

    pub fn authorize_selftest_op(
        &self,
        state: &DaemonState,
        run_id: Option<&str>,
        auth_token: Option<&str>,
        peer: &VerifiedSelftestPeer,
        op: SelftestOp,
    ) -> Result<String, PatmatError> {
        self.prune_inactive_runs(state);
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .authorize_op(run_id, auth_token, peer, op, now_utc_ms())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_selftest_resource(
        &self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        host_generation: &str,
        core_id: Option<String>,
        pane_id: &str,
        kind: &str,
    ) -> Result<(), PatmatError> {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .register_resource(
                run_id,
                host,
                endpoint,
                host_generation,
                core_id,
                pane_id,
                kind,
                now_utc_ms(),
            )
    }

    pub fn run_resources(&self, run_id: &str) -> Option<SelftestRunResourcesResult> {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resources_for_run(run_id)
    }

    pub fn require_owned_binding(
        &self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) -> Result<BoundInstanceGrant, PatmatError> {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .require_owned_binding(run_id, host, endpoint, pane_id)
    }

    pub fn require_owned_ordinary_pane(
        &self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) -> Result<(), PatmatError> {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .require_owned_ordinary_pane(run_id, host, endpoint, pane_id)
    }

    pub fn owned_binding_grants(&self, run_id: &str) -> Vec<BoundInstanceGrant> {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owned_binding_grants(run_id)
    }

    pub fn verify_launch_scope_for_run(
        &self,
        run_id: &str,
        req: &DshLaunchRequest,
    ) -> Result<auth::VerifiedLaunchPaths, PatmatError> {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verify_launch_scope(
                run_id,
                req.host,
                &req.endpoint,
                req.pane_id.as_deref(),
                &req.cwd,
                &req.dsh_home,
                req.isolated_home.as_deref(),
                req.use_existing_auth,
                now_utc_ms(),
            )
    }

    /// Revoke `run_id` and safely close any live `dsh` bindings still owned by that exact run.
    pub fn revoke_selftest_run(&self, state: &DaemonState, run_id: &str) -> usize {
        let grants = self
            .runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .revoke_run(run_id);
        self.evict_matching_grants(state, grants)
    }

    /// Prune expired selftest runs or runs whose coordinator process exited / changed identity,
    /// closing any live `dsh` ACP bindings they still owned (never touching replacement sessions).
    pub fn prune_inactive_runs(&self, state: &DaemonState) {
        let grants = self
            .runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .collect_inactive_run_bindings(now_utc_ms());
        let _ = self.evict_matching_grants(state, grants);
    }

    fn evict_matching_grants(&self, state: &DaemonState, grants: Vec<BoundInstanceGrant>) -> usize {
        let mut closed = 0usize;
        for grant in grants {
            if let Some(sess) = self.get_session(grant.host, &grant.endpoint, &grant.pane_id) {
                let live = sess.snapshot_binding();
                if grant.matches_binding(&live) {
                    self.evict_session(state, &sess);
                    closed += 1;
                }
            }
        }
        closed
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

    /// Wake all sleeping per-session `DshReplyQueue` workers (e.g. immediately on daemon stop so
    /// surviving sessions exit their wait loops without detaching ACP prematurely).
    pub fn notify_reply_queues(&self) {
        for sess in self.list_all() {
            sess.reply_queue.notify_all();
        }
    }

    /// True iff a live bound `dsh` session for `instance_id` currently owns `key` inside its
    /// bounded in-memory `DshReplyQueue` (queued or in progress).
    pub fn is_notification_queued_for_instance(
        &self,
        instance_id: &str,
        key: &NotificationJobCasKey,
    ) -> bool {
        self.get_by_instance_id(instance_id)
            .is_some_and(|sess| sess.reply_queue.contains_key(key))
    }

    /// True iff `instance_id` has a surviving detached `dsh` bridge handle awaiting deferred
    /// startup reattach after temporary host unreachability (prevents prematurely skipping
    /// pending notifications before the host recovers).
    pub fn has_deferred_reattach_for_instance(&self, instance_id: &str) -> bool {
        let handle_id = format!("dsh_{instance_id}");
        self.deferred_reattach_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&handle_id)
    }

    /// Evict a dead/stale session from the live registry and mark its SQLite instance ended.
    pub fn evict_session(&self, state: &DaemonState, session: &Arc<ManagedDshSession>) {
        let b = session.snapshot_binding();
        session.close_and_drain_notifications(state, "acp_closed");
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

    /// Gracefully handle all daemon-held ACP sessions on daemon shutdown:
    /// - Surviving formal execution instances (`IndependentMainAgent` / `ManagedSubAgent`) DETACH
    ///   cleanly without killing `dsh` or cancelling/closing ACP sessions (#45 AC3; ADR 0009).
    /// - Ephemeral selftest probes shut down completely (preserving #15 teardown guarantees).
    pub fn shutdown_all(&self, state: &DaemonState) {
        let now = now_utc_ms();
        let all: Vec<Arc<ManagedDshSession>> = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, v)| v).collect()
        };
        for sess in all {
            if sess.owner_kind.survives_daemon_stop() && sess.reattach_socket.is_some() {
                sess.detach_for_daemon_stop(state, now);
            } else {
                sess.close_and_drain_notifications(state, "daemon_stopping");
            }
        }
    }

    /// Reconcile persisted surviving execution handles on Daemon startup and reattach verified
    /// detached `dsh --profile acp` bridges into `self.sessions` BEFORE accepting IPC traffic or
    /// resuming target delivery queues (#45 AC3; ADR 0009).
    ///
    /// Guarantees:
    /// - Verifies all 4 continuity axes (host, process, ACP session, turn/request/event_seq) plus
    ///   single-dispatcher monotonic `daemon_generation` fencing.
    /// - NEVER silently recreates a session or re-dispatches work on any `ContinuityGap`.
    /// - Immediately sweeps auto-results when any reattached turn completed while detached.
    pub fn reconcile_and_reattach_on_startup(
        &self,
        state: &Arc<DaemonState>,
        new_daemon_generation: u64,
        now_ms: i64,
    ) -> Vec<ReattachDecision> {
        let _ = self.daemon_state.set(Arc::downgrade(state));
        self.daemon_generation
            .store(new_daemon_generation, Ordering::SeqCst);

        let prior_descriptors: HashMap<String, ExecutionReattachDescriptor> =
            ExecutionReattachRegistry::list_readonly(&state.paths)
                .into_iter()
                .map(|d| (d.handle_id.clone(), d))
                .collect();
        if prior_descriptors.is_empty() {
            return Vec::new();
        }

        let verifier = DshStartupReattachVerifier {
            state: state.as_ref(),
            limiter: &self.subprocess_limiter,
        };
        let mut decisions = ExecutionReattachRegistry::reconcile_on_startup_with(
            &state.paths,
            new_daemon_generation,
            now_ms,
            &verifier,
        );

        let mut should_sweep_auto_results = false;
        let mut deferred_ids: Vec<String> = Vec::new();
        for decision in &mut decisions {
            let (handle_id, task_status) = match decision {
                ReattachDecision::Reattached {
                    handle_id,
                    task_status,
                    ..
                } => (handle_id.clone(), *task_status),
                ReattachDecision::ContinuityGap {
                    handle_id,
                    gap: ContinuityGapKind::PaneMismatch,
                    detail,
                    ..
                } => {
                    // When the host was temporarily unreachable during startup while the detached
                    // `dsh` bridge & process remained alive, defer reattach until the host recovers
                    // (strictly NEVER deferring confirmed pane replacements!).
                    if detail.contains("__host_missing:") {
                        if let Some(desc) = prior_descriptors.get(handle_id) {
                            if desc.owner_kind.survives_daemon_stop()
                                && desc.transport == ExecutionTransportKind::DetachedAcpBridge
                                && is_pid_alive(desc.exec_pid)
                                && desc.reattach_socket.as_deref().is_some_and(|sock| {
                                    verify_bridge_socket_safe(Path::new(sock), state.paths.uid)
                                        && probe_detached_bridge(Path::new(sock), state.paths.uid)
                                            .is_ok_and(|p| p.ok && p.dsh_pid == desc.exec_pid)
                                })
                            {
                                deferred_ids.push(handle_id.clone());
                            }
                        }
                    }
                    continue;
                }
                ReattachDecision::ContinuityGap { .. } => continue,
            };
            let Some(desc) = prior_descriptors.get(&handle_id) else {
                continue;
            };
            if desc.transport != ExecutionTransportKind::DetachedAcpBridge {
                continue;
            }
            let Some(sock) = desc.reattach_socket.as_deref() else {
                continue;
            };
            let Some(expected_sid) = desc.acp_session_id.as_deref() else {
                continue;
            };
            match self.attach_verified_detached_session(
                state,
                desc,
                Path::new(sock),
                new_daemon_generation,
                expected_sid,
            ) {
                Ok(()) => {
                    if matches!(
                        task_status,
                        DetachedTaskStatus::CompletedWhileDetached | DetachedTaskStatus::Idle
                    ) {
                        should_sweep_auto_results = true;
                    }
                }
                Err(err) => {
                    *decision = ReattachDecision::ContinuityGap {
                        handle_id: desc.handle_id.clone(),
                        instance_id: desc.instance_id.clone(),
                        gap: ContinuityGapKind::BridgeUnreachable,
                        detail: err.message,
                        allow_silent_redispatch: false,
                    };
                }
            }
        }

        if !deferred_ids.is_empty() {
            let mut deferred = self
                .deferred_reattach_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for hid in deferred_ids {
                deferred.insert(hid);
            }
        }

        if should_sweep_auto_results {
            crate::daemon::auto_result::observe_open_auto_results_sweep(state);
        }

        decisions
    }

    /// Re-verify and reattach any surviving detached `dsh` handles that were deferred during
    /// daemon startup because their host was temporarily unreachable (#46 AC2).
    ///
    /// Fast O(1) no-op when no handles are deferred. Still enforces all 4 continuity axes and
    /// never silently recreates or re-dispatches on any gap.
    pub fn try_reattach_deferred_handles(&self) {
        let has_deferred = !self
            .deferred_reattach_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty();
        if !has_deferred {
            return;
        }
        let Some(state) = self.daemon_state.get().and_then(Weak::upgrade) else {
            return;
        };
        if state.is_stopping() {
            return;
        }
        let _guard = self
            .deferred_reattach_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let pending: Vec<String> = self
            .deferred_reattach_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect();
        if pending.is_empty() {
            return;
        }

        let daemon_gen = self.daemon_generation.load(Ordering::SeqCst).max(1);
        let descriptors: HashMap<String, ExecutionReattachDescriptor> =
            ExecutionReattachRegistry::list_readonly(&state.paths)
                .into_iter()
                .map(|d| (d.handle_id.clone(), d))
                .collect();
        let verifier = DshStartupReattachVerifier {
            state: state.as_ref(),
            limiter: &self.subprocess_limiter,
        };

        let mut resolved_ids: Vec<String> = Vec::new();
        let mut reattached_instance_ids: Vec<String> = Vec::new();
        let mut should_sweep_auto_results = false;
        let now_ms = now_utc_ms();

        for handle_id in pending {
            let Some(mut desc) = descriptors.get(&handle_id).cloned() else {
                resolved_ids.push(handle_id);
                continue;
            };
            if self.get_by_instance_id(&desc.instance_id).is_some() {
                resolved_ids.push(handle_id);
                continue;
            }
            let obs = verifier.observe_handle(&desc);
            let mut decision = verify_reattach_continuity(&desc, daemon_gen, &obs);
            match &decision {
                ReattachDecision::Reattached {
                    latest_event_seq,
                    task_status,
                    ..
                } => {
                    let status_copy = *task_status;
                    desc.last_daemon_generation = daemon_gen;
                    desc.last_event_seq = *latest_event_seq;
                    desc.detached_at_ms = None;
                    desc.updated_at_ms = now_ms;
                    let _ = ExecutionReattachRegistry::register(&state.paths, &desc);
                    if let (Some(sock), Some(expected_sid)) = (
                        desc.reattach_socket.as_deref(),
                        desc.acp_session_id.as_deref(),
                    ) {
                        match self.attach_verified_detached_session(
                            &state,
                            &desc,
                            Path::new(sock),
                            daemon_gen,
                            expected_sid,
                        ) {
                            Ok(()) => {
                                reattached_instance_ids.push(desc.instance_id.clone());
                                if matches!(
                                    status_copy,
                                    DetachedTaskStatus::CompletedWhileDetached
                                        | DetachedTaskStatus::Idle
                                ) {
                                    should_sweep_auto_results = true;
                                }
                            }
                            Err(err) => {
                                decision = ReattachDecision::ContinuityGap {
                                    handle_id: desc.handle_id.clone(),
                                    instance_id: desc.instance_id.clone(),
                                    gap: ContinuityGapKind::BridgeUnreachable,
                                    detail: err.message,
                                    allow_silent_redispatch: false,
                                };
                            }
                        }
                    }
                    state.upsert_reattach_decision(decision);
                    resolved_ids.push(handle_id);
                }
                ReattachDecision::ContinuityGap {
                    gap: ContinuityGapKind::PaneMismatch,
                    detail,
                    ..
                } if detail.contains("__host_missing:")
                    && obs.exec_alive
                    && obs.bridge_reachable =>
                {
                    // Host is still transiently unreachable; keep deferred for next probe.
                }
                ReattachDecision::ContinuityGap { .. } => {
                    state.upsert_reattach_decision(decision);
                    resolved_ids.push(handle_id);
                }
            }
        }

        if !resolved_ids.is_empty() {
            let mut deferred = self
                .deferred_reattach_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for hid in resolved_ids {
                deferred.remove(&hid);
            }
        }
        if should_sweep_auto_results {
            crate::daemon::auto_result::observe_open_auto_results_sweep(&state);
        }
        for inst_id in reattached_instance_ids {
            state.queue.nudge_target(&inst_id);
        }
    }

    fn attach_verified_detached_session(
        &self,
        state: &Arc<DaemonState>,
        desc: &ExecutionReattachDescriptor,
        reattach_socket: &Path,
        new_daemon_generation: u64,
        expected_sid: &str,
    ) -> Result<(), PatmatError> {
        let (inst, sess_rec) = {
            let store = state.store();
            let inst = store.get_instance(&desc.instance_id)?.ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "persisted dsh instance {} missing from store during reattach",
                        desc.instance_id
                    ),
                )
                .with_stage("reattach")
            })?;
            let sess = store.get_session(&inst.session_id)?.ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "workspace session {} missing for reattached dsh instance {}",
                        inst.session_id, desc.instance_id
                    ),
                )
                .with_stage("reattach")
            })?;
            (inst, sess)
        };
        if inst.ended_at.is_some() {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "dsh instance {} is already ended in store",
                    desc.instance_id
                ),
            )
            .with_stage("reattach"));
        }

        let capacity_reservation = KnownDshInstanceReservation::acquire(&self.runs, desc.host)?;
        let (reader, writer, shutdown_clone, resp) = reattach_detached_bridge(
            reattach_socket,
            state.paths.uid,
            new_daemon_generation,
            expected_sid,
        )?;
        let acp =
            AcpClient::start_reattached(reader, writer, resp.seed).with_shutdown_hook(move || {
                let _ = shutdown_clone.shutdown(std::net::Shutdown::Both);
            });

        let transport_gen = parse_dsh_incarnation_transport_gen(&inst.incarnation_value)
            .unwrap_or_else(|| self.next_transport_gen.fetch_add(1, Ordering::SeqCst));
        let _ = self
            .next_transport_gen
            .fetch_max(transport_gen.saturating_add(1), Ordering::SeqCst);

        let wrapper_pid = desc.wrapper_pid.unwrap_or(0);
        let wrapper_start_us = desc
            .wrapper_start_time_us
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);
        let dsh_start_us = u64::try_from(desc.exec_start_time_us).unwrap_or(0);
        let incarnation = Incarnation {
            kind: inst.incarnation_kind.clone(),
            value: inst.incarnation_value.clone(),
            source: "daemon:dsh_acp".to_string(),
        };
        let full_name = if !resp.full_name.is_empty() {
            resp.full_name.clone()
        } else {
            inst.current_name
                .clone()
                .unwrap_or_else(|| desc.pane_id.clone())
        };
        let cwd = if !resp.cwd.is_empty() {
            resp.cwd.clone()
        } else {
            "/".to_string()
        };
        let binding = DshHostBinding {
            host: desc.host,
            endpoint: normalize_endpoint(&desc.endpoint),
            host_generation: desc.host_generation.clone(),
            session_name: sess_rec.session_name,
            workspace_session_id: sess_rec.session_id,
            pane_id: desc.pane_id.clone(),
            full_name,
            short_label: resp.short_label,
            role: resp.role,
            doing: resp.doing,
            cwd,
            wrapper_pid,
            wrapper_start_us,
            dsh_pid: desc.exec_pid,
            dsh_start_us,
            executable: resp.executable,
            profile: "acp".to_string(),
            transport_gen,
            acp_session_id: expected_sid.to_string(),
            instance_id: desc.instance_id.clone(),
            incarnation,
        };

        let reply_queue = Arc::new(DshReplyQueue::new());
        {
            let q_wake = Arc::clone(&reply_queue);
            let weak_state = Arc::downgrade(state);
            let inst_id = binding.instance_id.clone();
            acp.add_state_listener(Arc::new(move || {
                q_wake.notify_all();
                if let Some(st) = weak_state.upgrade() {
                    st.queue.nudge_target(&inst_id);
                }
            }));
        }

        let key = binding.key();
        let published = binding.clone();
        let managed = Arc::new(ManagedDshSession {
            binding: Mutex::new(binding),
            acp,
            closed_flag: AtomicBool::new(false),
            reply_queue,
            hc_env: resp.hc_env,
            owner_run_id: None,
            core_id: resp.core_id.clone(),
            owner_kind: desc.owner_kind,
            handle_id: Mutex::new(Some(desc.handle_id.clone())),
            nudge_instance_id: Arc::new(Mutex::new(desc.instance_id.clone())),
            reattach_socket: Some(reattach_socket.to_string_lossy().into_owned()),
            dsh_home: if resp.dsh_home.is_empty() {
                None
            } else {
                Some(resp.dsh_home)
            },
            herdr_tab_id: None,
            active_turn_ctx: Mutex::new((resp.active_turn, resp.active_request_id)),
        });
        {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, managed);
        }
        capacity_reservation.commit_bound_instance(None, &published, resp.core_id);
        Ok(())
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
        ensure_private_non_symlink_dir(dsh_home_path, "dsh_home", req.host, state.paths.uid)?;

        // Validate optional isolated `HOME` (MF-21: must be absolute and never the user's real `$HOME`).
        // Always ensure a dedicated isolated HOME exists so `dsh` never inherits the user's real HOME.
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
            ensure_private_non_symlink_dir(hp, "isolated_home", req.host, state.paths.uid)?;
            raw_home.clone()
        } else {
            let fallback_home = dsh_home_path.join("isolated_home");
            ensure_private_non_symlink_dir(
                &fallback_home,
                "isolated_home",
                req.host,
                state.paths.uid,
            )?;
            fallback_home.to_string_lossy().into_owned()
        };

        // Reject `existing_auth_source_override` outside `test_mode` (MF-01 / ruling #184 §1.1).
        let existing_auth_source_override = match req
            .existing_auth_source_override
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            Some(p) => {
                if !state.paths.test_mode {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "existing_auth_source_override IPC override is forbidden outside test_mode",
                    )
                    .with_stage("dsh")
                    .with_host(req.host.as_str()));
                }
                Some(p.to_string())
            }
            None => None,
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

        let current_exe = std::env::current_exe().map_err(|e| {
            PatmatError::new(
                ErrorCode::BinaryMissing,
                format!("cannot resolve current patmat-rs binary: {e}"),
            )
            .with_stage("dsh")
        })?;

        let herdr_pane = if req.host == HostKind::Herdr {
            Some(req.pane_id.clone().ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "herdr dsh launch requires an existing real pane_id",
                )
                .with_stage("dsh")
                .with_host("herdr")
            })?)
        } else {
            None
        };
        let validated_explicit_hc_core_id = if req.host == HostKind::Hc {
            match req.hc_core_id.as_deref() {
                Some(raw) => Some(
                    valid_hc_core_id(Some(raw))
                        .map(str::to_string)
                        .ok_or_else(|| {
                            PatmatError::new(
                                ErrorCode::IdentityUnverified,
                                format!(
                                    "refused hc dsh launch: invalid or unknown expected hc_core_id ({raw:?})"
                                ),
                            )
                            .with_stage("dsh")
                            .with_host("hc")
                        })?,
                ),
                None => None,
            }
        } else {
            None
        };

        // S4: Atomically reserve a slot in `SelftestRunRegistry::known_dsh_instances` AFTER
        // parameter & authorization validation and BEFORE credential provisioning, attach-socket
        // creation, or ANY daemon-initiated host command/launch. The registry mutex is released
        // immediately on return from `acquire` and NEVER held across host commands, attach, ACP
        // handshake, or SQLite access; any mid-launch error automatically drops this RAII guard
        // and restores capacity.
        let capacity_reservation = KnownDshInstanceReservation::acquire(&self.runs, req.host)?;

        // Resolve authentication mode (Codex ruling #184 §1.1 & §1.2):
        // - `DEEPSEEK_API_KEY` ALWAYS takes priority (never silently fall back to existing auth!).
        // - `use_existing_auth` extracts ONLY `deepseek-account-platform/default` (+ optional
        //   `device`) into memory and provisions the zero-secret read-only Cordis
        //   `CredentialProvider` inside `$DSH_HOME/profiles/acp/`.
        // - Otherwise runs with zero credentials.
        let api_key_opt = req
            .deepseek_api_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string);
        let (auth_mode, mut account_credentials_secret, enforce_account_model) =
            resolve_launch_and_bind_auth_with(
                LaunchBindAuthContext {
                    host: req.host,
                    has_api_key: api_key_opt.is_some(),
                    use_existing_auth: req.use_existing_auth,
                    require_account_model: req.require_account_model,
                },
                require_existing_account_transport,
                || {
                    extract_readonly_account_credentials(
                        state.exec_env.home.as_deref(),
                        existing_auth_source_override.as_deref(),
                        state.paths.uid,
                    )
                },
                || provision_readonly_credential_profile(dsh_home_path, state.paths.uid),
            )?;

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
        let listener = LocalIpcListener::bind(&attach_sock).map_err(|e| {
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
        #[cfg(unix)]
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

        write_dsh_attach_token_file(&token_file, &attach_token, "dsh")?;

        // 3. Launch `patmat-rs dsh-bridge` inside the real host terminal!

        /// Ephemeral resource guard created IMMEDIATELY when `hc run --bg` succeeds (F10b).
        /// Verifies core generation + terminal + process instance before closing on any mid-launch
        /// failure, and hands off ownership explicitly ONLY after binding publish succeeds.
        struct HcTerminalLaunchGuard<'a> {
            state: &'a DaemonState,
            manager: &'a DshManager,
            run_id: Option<String>,
            endpoint: String,
            host_generation: String,
            expected_core_id: Option<String>,
            pane_id: String,
            hc_env: Vec<(String, String)>,
            expected_processes: Vec<(u32, Option<u64>)>,
            disarmed: bool,
        }

        impl HcTerminalLaunchGuard<'_> {
            fn record_process(&mut self, pid: u32, start_us: Option<u64>) {
                if pid == 0 {
                    return;
                }
                if let Some(existing) = self.expected_processes.iter_mut().find(|(p, _)| *p == pid)
                {
                    if existing.1.is_none() && start_us.is_some() {
                        existing.1 = start_us;
                    }
                } else {
                    self.expected_processes.push((pid, start_us));
                }
            }

            fn handoff_to_binding(&mut self) {
                self.disarmed = true;
            }
        }

        impl Drop for HcTerminalLaunchGuard<'_> {
            fn drop(&mut self) {
                if self.disarmed {
                    return;
                }
                let res = cleanup_unhanded_hc_terminal(
                    self.state,
                    &self.endpoint,
                    &self.host_generation,
                    self.expected_core_id.as_deref(),
                    &self.pane_id,
                    &self.hc_env,
                    &self.expected_processes,
                    &self.manager.subprocess_limiter,
                );
                if let Some(ref rid) = self.run_id {
                    let mut reg = self.manager.runs.lock().unwrap_or_else(|e| e.into_inner());
                    match res {
                        Ok(()) => reg.mark_launch_terminal_cleanup(
                            rid,
                            HostKind::Hc,
                            &self.endpoint,
                            &self.pane_id,
                            true,
                            None,
                        ),
                        Err(err) => reg.mark_launch_terminal_cleanup(
                            rid,
                            HostKind::Hc,
                            &self.endpoint,
                            &self.pane_id,
                            false,
                            Some(err),
                        ),
                    }
                }
            }
        }

        let owner_run_id = req.run_id.clone();
        let mut resolved_core_id: Option<String> = None;
        let mut hc_guard: Option<HcTerminalLaunchGuard<'_>> = None;

        let pane_id = match req.host {
            HostKind::Herdr => {
                let pane = herdr_pane.expect("validated herdr pane_id before reservation");
                launch_bridge_in_herdr_pane(
                    state,
                    &req.endpoint,
                    &pane,
                    &current_exe,
                    &attach_sock,
                    None,
                    &token_file,
                    &req.cwd,
                    dsh_override.as_deref(),
                    &self.subprocess_limiter,
                )?;
                if let Some(ref rid) = owner_run_id {
                    self.runs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .register_launching_terminal(
                            rid,
                            HostKind::Herdr,
                            &req.endpoint,
                            &req.host_generation,
                            None,
                            &pane,
                            "herdr_pane",
                            None,
                            None,
                        );
                }
                pane
            }
            HostKind::Hc => {
                // S2 + P5: Obtain a trustworthy expected core ID AND verify socket incarnation
                // BEFORE creating an `hc` terminal (reject missing or `"unknown"` sentinel).
                if let Some(sock_fail) =
                    verify_socket_incarnation(&req.endpoint, Some(&req.host_generation))
                {
                    return Err(PatmatError::new(
                        if sock_fail.observation == HcCoreObservation::Replaced {
                            ErrorCode::StaleInstance
                        } else {
                            ErrorCode::IdentityUnverified
                        },
                        format!(
                            "refused hc dsh launch before terminal creation: {}",
                            sock_fail
                                .detail
                                .unwrap_or_else(|| "unable to verify hc socket incarnation".into())
                        ),
                    )
                    .with_stage("dsh")
                    .with_host("hc"));
                }
                let verified_expected_core = match validated_explicit_hc_core_id {
                    Some(core_id) => core_id,
                    None => probe_hc_core_id_fresh(
                        state,
                        &req.endpoint,
                        Some(&req.host_generation),
                        &hc_env,
                        &self.subprocess_limiter,
                    )?,
                };
                resolved_core_id = Some(verified_expected_core.clone());

                let launched = launch_bridge_in_hc_terminal(
                    state,
                    &req.endpoint,
                    &req.host_generation,
                    &verified_expected_core,
                    req.pane_id.as_deref(),
                    &req.full_name,
                    &req.cwd,
                    &current_exe,
                    &attach_sock,
                    None,
                    None,
                    &token_file,
                    dsh_override.as_deref(),
                    &hc_env,
                    &self.subprocess_limiter,
                )?;
                let terminal_start_us = launched.terminal_start_us;
                // F10b: Immediately register terminal ownership under `run_id` AND arm the
                // ephemeral `HcTerminalLaunchGuard` before attach/handshake can fail or drop!
                if let Some(ref rid) = owner_run_id {
                    self.runs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .register_launching_terminal(
                            rid,
                            HostKind::Hc,
                            &req.endpoint,
                            &req.host_generation,
                            resolved_core_id.clone(),
                            &launched.pane_id,
                            "hc_terminal",
                            launched.terminal_pid,
                            terminal_start_us,
                        );
                }
                let mut guard = HcTerminalLaunchGuard {
                    state,
                    manager: self,
                    run_id: owner_run_id.clone(),
                    endpoint: req.endpoint.clone(),
                    host_generation: req.host_generation.clone(),
                    expected_core_id: resolved_core_id.clone(),
                    pane_id: launched.pane_id.clone(),
                    hc_env: hc_env.clone(),
                    expected_processes: Vec::new(),
                    disarmed: false,
                };
                if let Some(tpid) = launched.terminal_pid {
                    guard.record_process(tpid, terminal_start_us);
                }
                hc_guard = Some(guard);
                launched.pane_id
            }
        };

        // 4. Accept connection from terminal-hosted `dsh-bridge` and authenticate via kernel creds + token.
        let attach_timeout = effective_attach_accept_timeout(state);
        let accept_deadline = Instant::now() + attach_timeout;
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= accept_deadline {
                        return Err(PatmatError::new(
                            ErrorCode::WaitTimeout,
                            format!(
                                "dsh-bridge in {} ({}) did not connect within {}ms",
                                req.host.as_str(),
                                pane_id,
                                attach_timeout.as_millis()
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
        if let Some(ref mut guard) = hc_guard {
            guard.record_process(wrapper_pid, Some(wrapper_start_us));
        }
        if let Some(ref rid) = owner_run_id {
            self.runs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_launching_terminal_pids(
                    rid,
                    req.host,
                    &req.endpoint,
                    &pane_id,
                    Some(wrapper_pid),
                    Some(wrapper_start_us),
                    None,
                    None,
                );
        }
        if test_fault_fail_stage(state, "handshake") {
            return Err(PatmatError::new(
                ErrorCode::IpcError,
                "injected test fault: dsh-bridge handshake failure",
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }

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
        if !patmat_core::transport::constant_time_eq_bytes(
            got_token.as_bytes(),
            attach_token.as_bytes(),
        ) {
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
        let test_env_map: serde_json::Map<String, Value> = if state.paths.test_mode {
            let mut m = serde_json::Map::new();
            for key in [
                "FAKE_ACP_LOG",
                "FAKE_ACP_MODE",
                "FAKE_ACP_HOLD_MS",
                "FAKE_FORGED_TOKEN",
                "FAKE_ACP_CONFIG_OPTIONS",
                "FAKE_ACP_SET_CONFIG_MODE",
                "MOCK_STATE",
                "PATMAT_TEST_MODE",
                "PATMAT_STATE_DIR",
                "PATMAT_SOCKET",
            ] {
                if let Ok(v) = std::env::var(key) {
                    if !v.is_empty() {
                        m.insert(key.to_string(), Value::String(v));
                    }
                }
            }
            m
        } else {
            serde_json::Map::new()
        };
        let launch_ack = json!({
            "ok": true,
            "dsh_bin": resolved_dsh.to_string_lossy(),
            "dsh_home": req.dsh_home,
            "isolated_home": isolated_home,
            "path": state.exec_env.path,
            "deepseek_api_key": api_key_opt,
            "account_credentials_json": account_credentials_secret.as_ref().map(ZeroizingSecret::as_str),
            "test_env": test_env_map,
        });
        let mut ack_bytes = serde_json::to_vec(&launch_ack).unwrap_or_default();
        // Drop daemon-side secret immediately after serializing to the private socket buffer.
        drop(account_credentials_secret.take());
        let write_res = writer
            .write_all(&ack_bytes)
            .and_then(|_| writer.write_all(b"\n"))
            .and_then(|_| writer.flush());
        zeroize_bytes(&mut ack_bytes);
        write_res.map_err(|e| {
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
        if let Some(ref mut guard) = hc_guard {
            guard.record_process(dsh_pid, Some(dsh_start_us));
        }
        if let Some(ref rid) = owner_run_id {
            self.runs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_launching_terminal_pids(
                    rid,
                    req.host,
                    &req.endpoint,
                    &pane_id,
                    Some(wrapper_pid),
                    Some(wrapper_start_us),
                    Some(dsh_pid),
                    Some(dsh_start_us),
                );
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
        // to the long-lived ACP client! Wrap the writer side so dropping it on `AcpClient::close`
        // issues `shutdown(Shutdown::Both)` to deliver immediate EOF to `dsh-bridge` even while
        // the reader thread still holds a cloned FD of the same Unix socket.
        struct ShutdownOnDropUnixStream(LocalIpcStream);
        impl Write for ShutdownOnDropUnixStream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }
        impl Drop for ShutdownOnDropUnixStream {
            fn drop(&mut self) {
                let _ = self.0.shutdown(std::net::Shutdown::Both);
            }
        }
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        let _ = reader.get_ref().set_read_timeout(None);
        drop(writer);
        let acp = AcpClient::start(Box::new(reader), Box::new(ShutdownOnDropUnixStream(stream)));

        // 5. Complete ACP `initialize` and `session/new` mounting ONLY ordinary `patmat-rs mcp`.
        if test_fault_fail_stage(state, "acp_initialize") {
            acp.close("", ACP_CLOSE_TIMEOUT);
            return Err(PatmatError::new(
                ErrorCode::HostUnsupported,
                "injected test fault: ACP initialize failure",
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }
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
        if test_fault_fail_stage(state, "acp_session_new") {
            acp.close("", ACP_CLOSE_TIMEOUT);
            return Err(PatmatError::new(
                ErrorCode::HostUnsupported,
                "injected test fault: ACP session/new failure",
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }
        let session_res = match acp.new_session(&req.cwd, vec![mcp_spec], ACP_SESSION_NEW_TIMEOUT) {
            Ok(r) => r,
            Err(e) => {
                acp.close("", ACP_CLOSE_TIMEOUT);
                return Err(e.with_host(req.host.as_str()));
            }
        };

        // Step 5b (Codex ruling #184 §1.3): On the account path (or whenever explicitly requested),
        // parse grouped `configOptions` (`id="model"`, `group="deepseek-account"`), select
        // `deepseek-flash` (fallback `deepseek-v4-flash`; NEVER Pro), call `set_config_option()`,
        // and strictly verify returned `currentValue` BEFORE publishing the binding!
        let selected_model = if enforce_account_model {
            let chosen = match select_deepseek_account_model_value(&session_res.config_options) {
                Ok(v) => v,
                Err(e) => {
                    acp.close(&session_res.session_id, ACP_CLOSE_TIMEOUT);
                    return Err(e.with_host(req.host.as_str()));
                }
            };
            let set_resp = match acp.set_config_option(
                &session_res.session_id,
                "model",
                &chosen,
                ACP_SESSION_NEW_TIMEOUT,
            ) {
                Ok(v) => v,
                Err(e) => {
                    acp.close(&session_res.session_id, ACP_CLOSE_TIMEOUT);
                    return Err(e.with_host(req.host.as_str()));
                }
            };
            if let Err(e) = verify_selected_model_current_value(&set_resp, &chosen) {
                acp.close(&session_res.session_id, ACP_CLOSE_TIMEOUT);
                return Err(e.with_host(req.host.as_str()));
            }
            Some(chosen)
        } else {
            None
        };

        // Check whether a real `patmat-rs mcp` child process is running under `dsh_pid`.
        let mcp_child_verified = has_live_child_process(dsh_pid);

        // 6. Reconcile workspace session & instance in SQLite AND publish into `self.sessions`
        //    atomically under `session_reconcile_lock` (MF-10 / rulings Q11; lock hierarchy:
        //    `session_reconcile_lock -> state.store() / self.sessions`, NO ACP call held).
        if test_fault_fail_stage(state, "publish_binding") {
            acp.close(&session_res.session_id, ACP_CLOSE_TIMEOUT);
            return Err(PatmatError::new(
                ErrorCode::InternalError,
                "injected test fault: binding publish failure",
            )
            .with_stage("dsh")
            .with_host(req.host.as_str()));
        }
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
            owner_run_id.clone(),
            resolved_core_id.clone(),
            capacity_reservation,
        ) {
            Ok(v) => v,
            Err(boxed) => {
                let (acp, err) = *boxed;
                acp.close(&session_res.session_id, ACP_CLOSE_TIMEOUT);
                return Err(err);
            }
        };
        // F10b: Binding publish succeeded (and `capacity_reservation` was atomically converted
        // into a permanent historical `dsh` ID + run ownership record inside
        // `publish_bound_session_locked`) — explicitly hand off terminal cleanup responsibility
        // from the ephemeral launch guard to the published run/binding registry!
        if let Some(ref mut guard) = hc_guard {
            guard.handoff_to_binding();
        }
        if let Some(prev) = old {
            prev.close_and_drain_notifications(state, "instance_replaced");
        }

        let obs = self.observed_audit_for(owner_run_id.as_deref());
        let summary = DshSessionSummary {
            run_id: owner_run_id,
            host: final_binding.host,
            session_name: final_binding.session_name.clone(),
            endpoint: final_binding.endpoint.clone(),
            host_generation: final_binding.host_generation.clone(),
            core_id: resolved_core_id,
            workspace_session_id: final_binding.workspace_session_id.clone(),
            pane_id: final_binding.pane_id.clone(),
            full_name: final_binding.full_name.clone(),
            instance_id: final_binding.instance_id.clone(),
            acp_session_id: final_binding.acp_session_id.clone(),
            wrapper_pid,
            wrapper_start_us: Some(wrapper_start_us),
            dsh_pid,
            status: status_str,
            executable: final_binding.executable.clone(),
            mcp_mounted: true,
            mcp_child_verified,
            model_options_count: session_res.config_options.len(),
            selected_model,
            auth_mode,
            pane_input_writes: obs.pane_input_writes,
            forbidden_pane_input_attempts: obs.forbidden_pane_input_attempts,
            agent_name: init_res.agent_name,
            agent_version: init_res.agent_version,
        };

        Ok(summary)
    }

    /// Formally launch a production `dsh --profile acp` instance as EITHER an independent Main
    /// Agent (`start_agent`, `ExecutionOwnerKind::IndependentMainAgent`) OR a parent-owned
    /// Sub-Agent (`spawn dsh`, `ExecutionOwnerKind::ManagedSubAgent`) on `herdr` or `hc` (#45 AC2/AC3).
    ///
    /// Hard guarantees:
    /// - Launches strictly via `dsh --profile acp` inside a real host terminal (`herdr tab create` +
    ///   `herdr pane run`, or `hc run --bg`) with detached `--reattach-socket` so execution survives
    ///   Daemon disconnect, manual `daemon stop`, and Daemon restart.
    /// - ZERO pane text or key injections (`pane_input_writes == 0`).
    /// - Per-instance `0700` isolated `DSH_HOME`/`isolated_home` (NEVER writes to `~/.dsh`).
    /// - Mounts ONLY ordinary `patmat-rs mcp` via ACP `session/new`.
    /// - Registers an `ExecutionReattachDescriptor` (`0600`) for cross-restart continuity.
    pub fn launch_formal_instance(
        &self,
        state: &Arc<DaemonState>,
        session: &WorkspaceSession,
        parent: Option<&VerifiedInstance>,
        spec: &SpawnSpec,
        owner_kind: ExecutionOwnerKind,
    ) -> Result<SpawnEvidence, PatmatError> {
        let stage = if parent.is_some() {
            "spawn"
        } else {
            "start_agent"
        };
        if !spec.args.is_empty() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "dsh runs strictly via `--profile acp` over the Daemon ACP adapter and does not accept arbitrary CLI flags.",
            )
            .with_stage("validation")
            .with_host(session.host.as_str())
            .with_next_step(
                "Remove raw CLI flags after `--` and retry launching `dsh` via ACP defaults.",
            ));
        }
        let cwd_path = Path::new(&spec.cwd);
        if !cwd_path.is_absolute() || !cwd_path.is_dir() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "dsh cwd must be an existing absolute directory: {}",
                    spec.cwd
                ),
            )
            .with_stage("validation")
            .with_host(session.host.as_str())
            .with_next_step("Pass an existing absolute directory path via `--cwd`."));
        }

        // Resolve non-colliding `full_name` against augmented live roster (host + live `dsh`).
        let now = now_utc_ms();
        let adapter = state.adapter(session.host);
        let raw_roster = adapter.roster(session, now)?;
        let live_roster = crate::daemon::dsh::augment_roster(state, session, raw_roster);
        let existing_names: Vec<String> = live_roster
            .into_iter()
            .filter(|a| a.listed)
            .filter_map(|a| a.name)
            .collect();
        let candidates = candidate_spawn_names(&spec.base_name, spec.explicit_name.is_some());
        let mut chosen_name: Option<String> = None;
        for cand in &candidates {
            if session.host == HostKind::Hc && is_hc_reserved_name(cand) {
                continue;
            }
            if existing_names.iter().any(|n| n == cand) {
                if spec.explicit_name.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!(
                            "another live agent is already named '{cand}' in {}/{}",
                            session.host.as_str(),
                            session.session_name
                        ),
                    )
                    .with_stage("validation")
                    .with_host(session.host.as_str()));
                }
                continue;
            }
            chosen_name = Some(cand.clone());
            break;
        }
        let chosen_name = chosen_name.ok_or_else(|| {
            PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "all candidate names derived from '{}' are already in use on {}/{}",
                    spec.base_name,
                    session.host.as_str(),
                    session.session_name
                ),
            )
            .with_stage("validation")
            .with_host(session.host.as_str())
        })?;

        // Resolve `dsh` binary (`PATMAT_TEST_DSH_BIN` allowed strictly in `test_mode`, else PATH).
        let test_dsh_override = if state.paths.test_mode {
            std::env::var("PATMAT_TEST_DSH_BIN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        } else {
            None
        };
        let resolved_dsh = match test_dsh_override.as_deref() {
            Some(p) => {
                let pb = PathBuf::from(p);
                validate_dsh_launch_argv(&pb, "acp")?;
                pb
            }
            None => resolve_dsh_binary(&state.exec_env.path)?,
        };
        validate_dsh_launch_argv(&resolved_dsh, "acp")?;

        let current_exe = std::env::current_exe().map_err(|e| {
            PatmatError::new(
                ErrorCode::BinaryMissing,
                format!("cannot resolve current patmat-rs binary: {e}"),
            )
            .with_stage(stage)
            .with_host(session.host.as_str())
        })?;

        let capacity_reservation = KnownDshInstanceReservation::acquire(&self.runs, session.host)?;

        // Provision per-instance `0700` isolated `dsh_home` + `isolated_home` (NEVER `~/.dsh`).
        let tag = hex(&random_16()[..4]);
        let dsh_homes_root = state.paths.state_dir.join("dsh-homes");
        ensure_private_non_symlink_dir(
            &dsh_homes_root,
            "dsh_homes",
            session.host,
            state.paths.uid,
        )?;
        let dsh_home_path = dsh_homes_root.join(format!("dh-{tag}"));
        ensure_private_non_symlink_dir(&dsh_home_path, "dsh_home", session.host, state.paths.uid)?;
        let isolated_home_path = dsh_home_path.join("isolated_home");
        ensure_private_non_symlink_dir(
            &isolated_home_path,
            "isolated_home",
            session.host,
            state.paths.uid,
        )?;
        let dsh_home_str = dsh_home_path.to_string_lossy().into_owned();
        let isolated_home_str = isolated_home_path.to_string_lossy().into_owned();

        // Guard removes per-instance `dsh_home` automatically if launch fails before publish.
        struct DshHomeGuard {
            state_dir: PathBuf,
            path: PathBuf,
            uid: u32,
            disarmed: bool,
        }
        impl Drop for DshHomeGuard {
            fn drop(&mut self) {
                if !self.disarmed {
                    let _ = remove_owned_dsh_home(&self.state_dir, &self.path, self.uid);
                }
            }
        }
        let mut dsh_home_guard = DshHomeGuard {
            state_dir: state.paths.state_dir.clone(),
            path: dsh_home_path.clone(),
            uid: state.paths.uid,
            disarmed: false,
        };

        // Resolve formal authentication with strict credential isolation:
        // - `DEEPSEEK_API_KEY` always wins if set.
        // - In `test_mode`, NEVER read real `~/.dsh/.credentials.yaml` (only explicit
        //   `PATMAT_TEST_DSH_AUTH_SOURCE` if provided, else `zero_credential`).
        // - In production (`!test_mode`), extract read-only `deepseek-account-platform/default`
        //   into memory if `~/.dsh/.credentials.yaml` exists, else `zero_credential`.
        let api_key_opt = std::env::var("DEEPSEEK_API_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let test_auth_source = if api_key_opt.is_none() && state.paths.test_mode {
            std::env::var("PATMAT_TEST_DSH_AUTH_SOURCE").ok()
        } else {
            None
        };
        let (mut account_credentials_secret, enforce_account_model) =
            resolve_formal_launch_auth_with(
                FormalLaunchAuthContext {
                    host: session.host,
                    has_api_key: api_key_opt.is_some(),
                    test_mode: state.paths.test_mode,
                    test_auth_source: test_auth_source.as_deref(),
                    home: state.exec_env.home.as_deref(),
                },
                require_existing_account_transport,
                |home, src| extract_readonly_account_credentials(home, src, state.paths.uid),
                || provision_readonly_credential_profile(&dsh_home_path, state.paths.uid),
            )?;

        // Create private `0600` ephemeral attach socket + token file AND persistent reattach socket.
        let attach_sock = state.paths.runtime_dir.join(format!("da-{tag}.sock"));
        let reattach_sock = state.paths.runtime_dir.join(format!("db-{tag}.sock"));
        let token_file = state.paths.runtime_dir.join(format!("dt-{tag}.tok"));
        let attach_token = hex(&random_16());

        let _ = fs::remove_file(&attach_sock);
        let listener = LocalIpcListener::bind(&attach_sock).map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!(
                    "failed to bind attach socket {}: {e}",
                    attach_sock.display()
                ),
            )
            .with_stage(stage)
            .with_host(session.host.as_str())
        })?;
        #[cfg(unix)]
        let _ = fs::set_permissions(&attach_sock, fs::Permissions::from_mode(0o600));
        let _ = listener.set_nonblocking(true);

        struct EphemeralCleanup(PathBuf, PathBuf);
        impl Drop for EphemeralCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
                let _ = fs::remove_file(&self.1);
            }
        }
        let _cleanup = EphemeralCleanup(attach_sock.clone(), token_file.clone());

        write_dsh_attach_token_file(&token_file, &attach_token, stage)?;

        // Launch guards for clean mid-launch rollback (never leaving orphaned tabs/terminals).
        struct HerdrTabRollback<'a> {
            state: &'a DaemonState,
            endpoint: String,
            tab_id: Option<String>,
            limiter: &'a SubprocessLimiter,
            disarmed: bool,
        }
        impl Drop for HerdrTabRollback<'_> {
            fn drop(&mut self) {
                if self.disarmed {
                    return;
                }
                if let (Some(tab_id), Some(bin)) = (
                    self.tab_id.as_deref(),
                    self.state.exec_env.herdr_bin.as_ref(),
                ) {
                    let mut extra: Vec<(&str, &str)> = Vec::new();
                    if !self.endpoint.is_empty() && self.endpoint != "default" {
                        extra.push(("HERDR_SOCKET_PATH", &self.endpoint));
                    }
                    let _ = run_host_command(
                        bin,
                        &["tab", "close", tab_id],
                        &self.state.exec_env,
                        &extra,
                        None,
                        INSPECT_TIMEOUT,
                        self.limiter,
                    );
                }
            }
        }

        struct FormalHcRollback<'a> {
            state: &'a DaemonState,
            endpoint: String,
            host_generation: String,
            expected_core_id: Option<String>,
            pane_id: String,
            expected_processes: Vec<(u32, Option<u64>)>,
            limiter: &'a SubprocessLimiter,
            disarmed: bool,
        }
        impl Drop for FormalHcRollback<'_> {
            fn drop(&mut self) {
                if self.disarmed {
                    return;
                }
                let _ = cleanup_unhanded_hc_terminal(
                    self.state,
                    &self.endpoint,
                    &self.host_generation,
                    self.expected_core_id.as_deref(),
                    &self.pane_id,
                    &[],
                    &self.expected_processes,
                    self.limiter,
                );
            }
        }

        let mut created_herdr_tab_id: Option<String> = None;
        let mut herdr_rollback: Option<HerdrTabRollback<'_>> = None;
        let mut hc_rollback: Option<FormalHcRollback<'_>> = None;
        let mut resolved_core_id: Option<String> = None;

        let tab_label = spec
            .short
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&chosen_name);

        let pane_id = match session.host {
            HostKind::Herdr => {
                let (tab_id, new_pane) = create_herdr_tab_for_dsh(
                    state,
                    session,
                    parent.map(|p| p.pane_id.as_str()),
                    &spec.cwd,
                    tab_label,
                    &self.subprocess_limiter,
                )?;
                created_herdr_tab_id = tab_id.clone();
                herdr_rollback = Some(HerdrTabRollback {
                    state,
                    endpoint: session.endpoint.clone(),
                    tab_id,
                    limiter: &self.subprocess_limiter,
                    disarmed: false,
                });
                launch_bridge_in_herdr_pane(
                    state,
                    &session.endpoint,
                    &new_pane,
                    &current_exe,
                    &attach_sock,
                    Some(&reattach_sock),
                    &token_file,
                    &spec.cwd,
                    test_dsh_override.as_deref(),
                    &self.subprocess_limiter,
                )?;
                new_pane
            }
            HostKind::Hc => {
                if let Some(sock_fail) =
                    verify_socket_incarnation(&session.endpoint, Some(&session.host_generation))
                {
                    return Err(PatmatError::new(
                        if sock_fail.observation == HcCoreObservation::Replaced {
                            ErrorCode::StaleInstance
                        } else {
                            ErrorCode::IdentityUnverified
                        },
                        format!(
                            "refused hc dsh launch before terminal creation: {}",
                            sock_fail
                                .detail
                                .unwrap_or_else(|| "unable to verify hc socket incarnation".into())
                        ),
                    )
                    .with_stage(stage)
                    .with_host("hc"));
                }
                let verified_core = probe_hc_core_id_fresh(
                    state,
                    &session.endpoint,
                    Some(&session.host_generation),
                    &[],
                    &self.subprocess_limiter,
                )?;
                resolved_core_id = Some(verified_core.clone());

                let parent_ctx = parent.map(|p| (p.pane_id.as_str(), spec.hc_scope.as_deref()));
                let launched = launch_bridge_in_hc_terminal(
                    state,
                    &session.endpoint,
                    &session.host_generation,
                    &verified_core,
                    None,
                    &chosen_name,
                    &spec.cwd,
                    &current_exe,
                    &attach_sock,
                    Some(&reattach_sock),
                    parent_ctx,
                    &token_file,
                    test_dsh_override.as_deref(),
                    &[],
                    &self.subprocess_limiter,
                )?;
                let mut expected_processes = Vec::new();
                if let Some(tpid) = launched.terminal_pid {
                    expected_processes.push((tpid, launched.terminal_start_us));
                }
                hc_rollback = Some(FormalHcRollback {
                    state,
                    endpoint: session.endpoint.clone(),
                    host_generation: session.host_generation.clone(),
                    expected_core_id: resolved_core_id.clone(),
                    pane_id: launched.pane_id.clone(),
                    expected_processes,
                    limiter: &self.subprocess_limiter,
                    disarmed: false,
                });
                launched.pane_id
            }
        };

        // Accept bridge attach & verify kernel peer credentials + token + wrapper PID.
        let attach_timeout = effective_attach_accept_timeout(state);
        let accept_deadline = Instant::now() + attach_timeout;
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= accept_deadline {
                        return Err(PatmatError::new(
                            ErrorCode::WaitTimeout,
                            format!(
                                "dsh-bridge in {} ({}) did not connect within {}ms",
                                session.host.as_str(),
                                pane_id,
                                attach_timeout.as_millis()
                            ),
                        )
                        .with_stage(stage)
                        .with_host(session.host.as_str()));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    return Err(PatmatError::new(
                        ErrorCode::IpcError,
                        format!("attach socket accept failed: {e}"),
                    )
                    .with_stage(stage)
                    .with_host(session.host.as_str()));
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
            .with_stage(stage)
            .with_host(session.host.as_str()));
        };
        let Some((wrapper_start_us, _)) = process_start_time_and_ppid(wrapper_pid as i32) else {
            return Err(PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("cannot inspect dsh-bridge process {wrapper_pid}"),
            )
            .with_stage(stage)
            .with_host(session.host.as_str()));
        };
        if let Some(ref mut rb) = hc_rollback {
            rb.expected_processes
                .push((wrapper_pid, Some(wrapper_start_us)));
        }

        let mut reader = BufReader::new(stream.try_clone().map_err(|e| {
            PatmatError::new(ErrorCode::IpcError, format!("stream clone failed: {e}"))
                .with_stage(stage)
        })?);
        let mut writer = BufWriter::new(stream.try_clone().map_err(|e| {
            PatmatError::new(ErrorCode::IpcError, format!("stream clone failed: {e}"))
                .with_stage(stage)
        })?);

        let mut hello_line = String::new();
        reader.read_line(&mut hello_line).map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("dsh-bridge hello read failed: {e}"),
            )
            .with_stage(stage)
        })?;
        let hello_val: Value = serde_json::from_str(hello_line.trim()).map_err(|e| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("dsh-bridge sent malformed hello: {e}"),
            )
            .with_stage(stage)
        })?;
        let got_token = hello_val.get("token").and_then(Value::as_str).unwrap_or("");
        if !patmat_core::transport::constant_time_eq_bytes(
            got_token.as_bytes(),
            attach_token.as_bytes(),
        ) || hello_val.get("wrapper_pid").and_then(Value::as_u64) != Some(wrapper_pid as u64)
        {
            let _ = writeln!(writer, "{{\"ok\":false,\"error\":\"auth_failed\"}}");
            let _ = writer.flush();
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "dsh-bridge attach authentication failed",
            )
            .with_stage(stage)
            .with_host(session.host.as_str()));
        }

        let test_env_map: serde_json::Map<String, Value> = if state.paths.test_mode {
            let mut m = serde_json::Map::new();
            for key in [
                "FAKE_ACP_LOG",
                "FAKE_ACP_MODE",
                "FAKE_ACP_HOLD_MS",
                "FAKE_FORGED_TOKEN",
                "FAKE_ACP_CONFIG_OPTIONS",
                "FAKE_ACP_SET_CONFIG_MODE",
                "MOCK_STATE",
                "PATMAT_TEST_MODE",
                "PATMAT_STATE_DIR",
                "PATMAT_SOCKET",
            ] {
                if let Ok(v) = std::env::var(key) {
                    if !v.is_empty() {
                        m.insert(key.to_string(), Value::String(v));
                    }
                }
            }
            m
        } else {
            serde_json::Map::new()
        };

        let bridge_meta = BridgeInitialMetadata {
            daemon_generation: state.generation,
            full_name: chosen_name.clone(),
            short_label: spec.short.clone(),
            role: spec.role.clone(),
            doing: None,
            hc_env: Vec::new(),
            core_id: resolved_core_id.clone(),
            dsh_home: dsh_home_str.clone(),
            executable: resolved_dsh.to_string_lossy().into_owned(),
            cwd: spec.cwd.clone(),
        };
        let launch_ack = json!({
            "ok": true,
            "daemon_generation": state.generation,
            "dsh_bin": resolved_dsh.to_string_lossy(),
            "dsh_home": dsh_home_str,
            "isolated_home": isolated_home_str,
            "path": state.exec_env.path,
            "deepseek_api_key": api_key_opt,
            "account_credentials_json": account_credentials_secret.as_ref().map(ZeroizingSecret::as_str),
            "test_env": test_env_map,
            "bridge_meta": bridge_meta,
        });
        let mut ack_bytes = serde_json::to_vec(&launch_ack).unwrap_or_default();
        drop(account_credentials_secret.take());
        let write_res = writer
            .write_all(&ack_bytes)
            .and_then(|_| writer.write_all(b"\n"))
            .and_then(|_| writer.flush());
        zeroize_bytes(&mut ack_bytes);
        write_res.map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("dsh-bridge ack write failed: {e}"),
            )
            .with_stage(stage)
        })?;

        let mut child_line = String::new();
        reader.read_line(&mut child_line).map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("dsh-bridge child info read failed: {e}"),
            )
            .with_stage(stage)
        })?;
        let child_val: Value = serde_json::from_str(child_line.trim()).map_err(|e| {
            PatmatError::new(
                ErrorCode::HostUnavailable,
                format!("dsh-bridge sent malformed child info: {e}"),
            )
            .with_stage(stage)
        })?;
        if let Some(err_msg) = child_val.get("error").and_then(Value::as_str) {
            return Err(PatmatError::new(
                ErrorCode::HostUnavailable,
                format!("dsh-bridge failed to spawn dsh: {err_msg}"),
            )
            .with_stage(stage)
            .with_host(session.host.as_str()));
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
                .with_stage(stage)
            })? as u32;
        if child_val.get("profile").and_then(Value::as_str) != Some("acp") {
            return Err(PatmatError::new(
                ErrorCode::IdentityUnverified,
                "dsh-bridge reported non-acp profile",
            )
            .with_stage(stage));
        }

        let Some((dsh_start_us, dsh_ppid)) = process_start_time_and_ppid(dsh_pid as i32) else {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("spawned dsh pid {dsh_pid} exited before binding"),
            )
            .with_stage(stage)
            .with_host(session.host.as_str()));
        };
        if dsh_ppid != wrapper_pid as i32 {
            return Err(PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("dsh pid {dsh_pid} (ppid {dsh_ppid}) is not a direct child of wrapper {wrapper_pid}"),
            )
            .with_stage(stage)
            .with_host(session.host.as_str()));
        }
        if let Some(ref mut rb) = hc_rollback {
            rb.expected_processes.push((dsh_pid, Some(dsh_start_us)));
        }

        let probe = probe_host_terminal_with_retry(
            state,
            session.host,
            &session.endpoint,
            &session.host_generation,
            &pane_id,
            &[],
            wrapper_pid,
            dsh_pid,
            &self.subprocess_limiter,
        )?;
        let transport_gen = self.next_transport_gen.fetch_add(1, Ordering::SeqCst);
        let preliminary_binding = DshHostBinding {
            host: session.host,
            endpoint: normalize_endpoint(&session.endpoint),
            host_generation: session.host_generation.clone(),
            session_name: session.session_name.clone(),
            workspace_session_id: String::new(),
            pane_id: pane_id.clone(),
            full_name: chosen_name.clone(),
            short_label: spec.short.clone(),
            role: spec.role.clone(),
            doing: None,
            cwd: spec.cwd.clone(),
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

        writer
            .write_all(b"{\"bound\":true}\n")
            .and_then(|_| writer.flush())
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::IpcError,
                    format!("failed sending bound ack to dsh-bridge: {e}"),
                )
                .with_stage(stage)
            })?;

        struct FormalShutdownStream(LocalIpcStream);
        impl Write for FormalShutdownStream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }
        impl Drop for FormalShutdownStream {
            fn drop(&mut self) {
                let _ = self.0.shutdown(std::net::Shutdown::Both);
            }
        }
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        let _ = reader.get_ref().set_read_timeout(None);
        let shutdown_clone = stream.try_clone().map_err(|e| {
            PatmatError::new(ErrorCode::IpcError, format!("stream clone failed: {e}"))
                .with_stage(stage)
        })?;
        drop(writer);
        let acp = AcpClient::start(Box::new(reader), Box::new(FormalShutdownStream(stream)))
            .with_shutdown_hook(move || {
                let _ = shutdown_clone.shutdown(std::net::Shutdown::Both);
            });

        // ACP `initialize` + `session/new` (mounting ONLY ordinary `patmat-rs mcp`!).
        let _init_res = match acp.initialize(ACP_INIT_TIMEOUT) {
            Ok(r) => r,
            Err(e) => {
                let _ = acp.send_bridge_control(&json!({ "__patmat_bridge_ctl": "shutdown" }));
                acp.close("", ACP_CLOSE_TIMEOUT);
                return Err(e.with_host(session.host.as_str()));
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
            &current_exe,
            session.host,
            &preliminary_binding.endpoint,
            &pane_id,
            &extra_test_env,
        )?;
        let session_res = match acp.new_session(&spec.cwd, vec![mcp_spec], ACP_SESSION_NEW_TIMEOUT)
        {
            Ok(r) => r,
            Err(e) => {
                let _ = acp.send_bridge_control(&json!({ "__patmat_bridge_ctl": "shutdown" }));
                acp.close("", ACP_CLOSE_TIMEOUT);
                return Err(e.with_host(session.host.as_str()));
            }
        };

        if enforce_account_model {
            let chosen = match select_deepseek_account_model_value(&session_res.config_options) {
                Ok(v) => v,
                Err(e) => {
                    let _ = acp.send_bridge_control(&json!({ "__patmat_bridge_ctl": "shutdown" }));
                    acp.close(&session_res.session_id, ACP_CLOSE_TIMEOUT);
                    return Err(e.with_host(session.host.as_str()));
                }
            };
            let set_resp = match acp.set_config_option(
                &session_res.session_id,
                "model",
                &chosen,
                ACP_SESSION_NEW_TIMEOUT,
            ) {
                Ok(v) => v,
                Err(e) => {
                    let _ = acp.send_bridge_control(&json!({ "__patmat_bridge_ctl": "shutdown" }));
                    acp.close(&session_res.session_id, ACP_CLOSE_TIMEOUT);
                    return Err(e.with_host(session.host.as_str()));
                }
            };
            if let Err(e) = verify_selected_model_current_value(&set_resp, &chosen) {
                let _ = acp.send_bridge_control(&json!({ "__patmat_bridge_ctl": "shutdown" }));
                acp.close(&session_res.session_id, ACP_CLOSE_TIMEOUT);
                return Err(e.with_host(session.host.as_str()));
            }
        }

        // Wait briefly for detached `dsh-bridge` to bind `reattach_sock` (`0600`).
        let reattach_deadline = Instant::now() + Duration::from_secs(3);
        while !verify_bridge_socket_safe(&reattach_sock, state.paths.uid)
            && Instant::now() < reattach_deadline
        {
            thread::sleep(Duration::from_millis(15));
        }

        let incarnation = DshHostBinding::make_incarnation(
            transport_gen,
            &session_res.session_id,
            dsh_pid,
            dsh_start_us,
        );
        let reattach_sock_str = reattach_sock.to_string_lossy().into_owned();
        let (final_binding, managed_sess, old) = match self.publish_formal_session_locked(
            state,
            preliminary_binding,
            session_res.session_id.clone(),
            incarnation,
            acp,
            resolved_core_id,
            owner_kind,
            reattach_sock_str,
            dsh_home_str,
            created_herdr_tab_id.clone(),
            capacity_reservation,
        ) {
            Ok(v) => v,
            Err(boxed) => {
                let (acp, err) = *boxed;
                let _ = acp.send_bridge_control(&json!({ "__patmat_bridge_ctl": "shutdown" }));
                acp.close(&session_res.session_id, ACP_CLOSE_TIMEOUT);
                return Err(err);
            }
        };

        // Persist `ExecutionReattachDescriptor` (`0600`) for cross-restart continuity (#45 AC3).
        if let Some(desc) =
            managed_sess.build_reattach_descriptor(state.generation, None, now_utc_ms())
        {
            let _ = ExecutionReattachRegistry::register(&state.paths, &desc);
        }

        // Disarm rollback guards now that ownership is durably published!
        dsh_home_guard.disarmed = true;
        if let Some(ref mut rb) = herdr_rollback {
            rb.disarmed = true;
        }
        if let Some(ref mut rb) = hc_rollback {
            rb.disarmed = true;
        }
        if let Some(prev) = old {
            prev.close_and_drain_notifications(state, "instance_replaced");
        }

        let seq = managed_sess.acp.state_change_seq();
        let status_str = managed_sess.acp.status().roster_status();
        let child_agent = final_binding.to_host_agent(status_str, seq);

        Ok(SpawnEvidence {
            pane_id: final_binding.pane_id,
            tab_id: created_herdr_tab_id,
            name: final_binding.full_name,
            readiness: HostSpawnReadiness::Ready,
            identity_stage: StartupIdentityStage::IdentityVerifiedInputSafe,
            input_state: InputState::Empty,
            blocking_prompt: None,
            background_working: false,
            brief_idle_confirmed: true,
            update_dialog_skipped: false,
            reported: false,
            safe_for_post_start_once: true,
            child_agent: Some(child_agent),
            native_parent: parent.map(|p| p.pane_id.clone()),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_formal_session_locked(
        &self,
        state: &Arc<DaemonState>,
        mut binding: DshHostBinding,
        acp_session_id: String,
        incarnation: Incarnation,
        acp: AcpClient,
        core_id: Option<String>,
        owner_kind: ExecutionOwnerKind,
        reattach_socket: String,
        dsh_home: String,
        herdr_tab_id: Option<String>,
        capacity_reservation: KnownDshInstanceReservation<'_>,
    ) -> Result<PublishedFormalSession, Box<(AcpClient, PatmatError)>> {
        let ws = WorkspaceSession {
            host: binding.host,
            session_name: binding.session_name.clone(),
            endpoint: binding.endpoint.clone(),
            host_generation: binding.host_generation.clone(),
        };
        let sess_lock = state.session_reconcile_lock(&ws);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

        let now = now_utc_ms();
        let db_res: Result<(String, String), PatmatError> = {
            let mut store = state.store();
            match store.upsert_workspace_session(
                binding.host,
                &binding.session_name,
                &binding.endpoint,
                &binding.host_generation,
                now,
                random_16,
            ) {
                Ok(sess_rec) => store
                    .reconcile_instance(
                        &sess_rec.session_id,
                        &binding.pane_id,
                        "dsh",
                        &incarnation,
                        Some(&binding.full_name),
                        now,
                        random_16,
                    )
                    .map(|inst_rec| (sess_rec.session_id, inst_rec.instance_id)),
                Err(e) => Err(e),
            }
        };
        let (workspace_session_id, instance_id) = match db_res {
            Ok(ids) => ids,
            Err(e) => return Err(Box::new((acp, e))),
        };

        binding.workspace_session_id = workspace_session_id;
        binding.acp_session_id = acp_session_id;
        binding.instance_id = instance_id.clone();
        binding.incarnation = incarnation;

        let handle_id = format!("dsh_{instance_id}");
        let nudge_instance_id = Arc::new(Mutex::new(instance_id.clone()));
        let reply_queue = Arc::new(DshReplyQueue::new());
        {
            let q_wake = Arc::clone(&reply_queue);
            let weak_state = Arc::downgrade(state);
            let nudge_inst = Arc::clone(&nudge_instance_id);
            acp.add_state_listener(Arc::new(move || {
                q_wake.notify_all();
                if let Some(st) = weak_state.upgrade() {
                    let cur_id = nudge_inst.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    st.queue.nudge_target(&cur_id);
                }
            }));
        }
        let published = binding.clone();
        let key = binding.key();
        let managed = Arc::new(ManagedDshSession {
            binding: Mutex::new(binding),
            acp,
            closed_flag: AtomicBool::new(false),
            reply_queue,
            hc_env: Vec::new(),
            owner_run_id: None,
            core_id: core_id.clone(),
            owner_kind,
            handle_id: Mutex::new(Some(handle_id)),
            nudge_instance_id,
            reattach_socket: Some(reattach_socket),
            dsh_home: Some(dsh_home),
            herdr_tab_id,
            active_turn_ctx: Mutex::new((None, None)),
        });
        let old = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, Arc::clone(&managed))
        };
        capacity_reservation.commit_bound_instance(None, &published, core_id);
        Ok((published, managed, old))
    }

    /// Rebind a freshly launched formal `dsh` session to the authoritative `instance_id` committed
    /// by `commit_started_main_agent` or `commit_spawn_child_with_after_start_and_op_state`,
    /// atomically swapping the persisted reattach descriptor and syncing `dsh-bridge` metadata.
    pub fn rebind_instance_id(
        &self,
        state: &DaemonState,
        session: &WorkspaceSession,
        pane_id: &str,
        new_instance_id: &str,
    ) {
        let Some(sess) = self.get_session(session.host, &session.endpoint, pane_id) else {
            return;
        };
        let old_instance_id = {
            let mut b = sess.binding.lock().unwrap_or_else(|e| e.into_inner());
            if b.instance_id == new_instance_id {
                return;
            }
            let prev = b.instance_id.clone();
            b.instance_id = new_instance_id.to_string();
            prev
        };
        {
            let mut n = sess
                .nudge_instance_id
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *n = new_instance_id.to_string();
        }
        let old_handle_id = {
            let mut hid = sess.handle_id.lock().unwrap_or_else(|e| e.into_inner());
            let prev = hid.clone();
            if sess.reattach_socket.is_some() {
                *hid = Some(format!("dsh_{new_instance_id}"));
            }
            prev
        };
        {
            let mut runs = self.runs.lock().unwrap_or_else(|e| e.into_inner());
            runs.rebind_known_dsh_instance(&old_instance_id, new_instance_id);
        }
        if let Some(old_hid) = old_handle_id {
            let _ = ExecutionReattachRegistry::unregister(&state.paths, &old_hid);
        }
        if let Some(desc) = sess.build_reattach_descriptor(state.generation, None, now_utc_ms()) {
            let _ = ExecutionReattachRegistry::register(&state.paths, &desc);
        }
    }

    /// Ownership-verified cleanup & shutdown of a formal `dsh` instance (`dismiss` / verified
    /// teardown, #45 AC4): verifies role (`expected_owner_kind`), host/endpoint/host_generation,
    /// `instance_id`, `incarnation`, and live host terminal process identity BEFORE closing so a
    /// replacement instance on the same pane/terminal is NEVER touched!
    #[allow(clippy::too_many_arguments)]
    pub fn close_formal_instance_checked(
        &self,
        state: &DaemonState,
        expected_instance_id: &str,
        expected_owner_kind: ExecutionOwnerKind,
        expected_host: HostKind,
        expected_endpoint: &str,
        expected_host_generation: &str,
        expected_pane_id: &str,
        expected_incarnation: &Incarnation,
        created_tab_id: Option<&str>,
    ) -> Result<CloseEvidence, PatmatError> {
        let sess = self
            .get_by_instance_id(expected_instance_id)
            .or_else(|| self.get_session(expected_host, expected_endpoint, expected_pane_id));
        let Some(sess) = sess else {
            // Check whether an unattached surviving detached `dsh` descriptor still exists on disk
            // (e.g. after a host-unreachable restart) and tear it down safely after strict
            // ownership, process, and host-terminal verification (#46 AC2).
            let handle_id = format!("dsh_{expected_instance_id}");
            self.deferred_reattach_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&handle_id);
            let mut closed_tab = false;
            let mut closed_tab_id = None;
            if let Some(desc) = ExecutionReattachRegistry::list_readonly(&state.paths)
                .into_iter()
                .find(|d| d.handle_id == handle_id || d.instance_id == expected_instance_id)
            {
                if desc.owner_kind != expected_owner_kind {
                    return Err(PatmatError::new(
                        ErrorCode::NotAuthorized,
                        format!(
                            "dsh instance {} has role {} (expected {}); refusing cleanup",
                            desc.instance_id,
                            desc.owner_kind.as_str(),
                            expected_owner_kind.as_str()
                        ),
                    )
                    .with_stage("dismiss")
                    .with_host(expected_host.as_str()));
                }
                let exact_desc = desc.instance_id == expected_instance_id
                    && desc.host == expected_host
                    && normalize_endpoint(&desc.endpoint) == normalize_endpoint(expected_endpoint)
                    && desc.host_generation == expected_host_generation
                    && desc.pane_id == expected_pane_id;
                if exact_desc {
                    let mut hc_env = Vec::new();
                    let mut bridge_verified = false;
                    if let Some(ref sock) = desc.reattach_socket {
                        if verify_bridge_socket_safe(Path::new(sock), state.paths.uid) {
                            if let Ok(probe) =
                                probe_detached_bridge(Path::new(sock), state.paths.uid)
                            {
                                if probe.ok && probe.dsh_pid == desc.exec_pid {
                                    hc_env = probe.hc_env;
                                    bridge_verified = true;
                                }
                            }
                        }
                    }
                    let wrapper_pid = desc.wrapper_pid.unwrap_or(0);
                    let tmp_binding = DshHostBinding {
                        host: desc.host,
                        endpoint: normalize_endpoint(&desc.endpoint),
                        host_generation: desc.host_generation.clone(),
                        session_name: desc.session_name.clone(),
                        workspace_session_id: String::new(),
                        pane_id: desc.pane_id.clone(),
                        full_name: String::new(),
                        short_label: None,
                        role: None,
                        doing: None,
                        cwd: String::new(),
                        wrapper_pid,
                        wrapper_start_us: desc
                            .wrapper_start_time_us
                            .and_then(|v| u64::try_from(v).ok())
                            .unwrap_or(0),
                        dsh_pid: desc.exec_pid,
                        dsh_start_us: u64::try_from(desc.exec_start_time_us).unwrap_or(0),
                        executable: String::new(),
                        profile: "acp".to_string(),
                        transport_gen: 1,
                        acp_session_id: desc.acp_session_id.clone().unwrap_or_default(),
                        instance_id: desc.instance_id.clone(),
                        incarnation: expected_incarnation.clone(),
                    };
                    let host_still_ours = probe_host_terminal(
                        state,
                        desc.host,
                        &desc.endpoint,
                        &desc.host_generation,
                        &desc.pane_id,
                        &hc_env,
                        &self.subprocess_limiter,
                    )
                    .ok()
                    .is_some_and(|p| verify_host_terminal_probe(&tmp_binding, &p).is_ok());
                    if bridge_verified {
                        if let Some(ref sock) = desc.reattach_socket {
                            let _ = shutdown_detached_bridge(Path::new(sock), state.paths.uid);
                        }
                    }
                    if host_still_ours {
                        match desc.host {
                            HostKind::Hc => {
                                let expected_procs = vec![
                                    (tmp_binding.wrapper_pid, Some(tmp_binding.wrapper_start_us)),
                                    (tmp_binding.dsh_pid, Some(tmp_binding.dsh_start_us)),
                                ];
                                let _ = cleanup_unhanded_hc_terminal(
                                    state,
                                    &desc.endpoint,
                                    &desc.host_generation,
                                    None,
                                    &desc.pane_id,
                                    &hc_env,
                                    &expected_procs,
                                    &self.subprocess_limiter,
                                );
                            }
                            HostKind::Herdr => {
                                let tab_to_close = created_tab_id.map(str::to_string);
                                let closed = close_herdr_pane_or_tab_checked(
                                    state,
                                    &desc.endpoint,
                                    &desc.host_generation,
                                    &desc.pane_id,
                                    tab_to_close.as_deref(),
                                    tmp_binding.wrapper_pid,
                                    tmp_binding.dsh_pid,
                                    &self.subprocess_limiter,
                                );
                                if closed && tab_to_close.is_some() {
                                    closed_tab = true;
                                    closed_tab_id = tab_to_close;
                                }
                            }
                        }
                    }
                }
                let _ = ExecutionReattachRegistry::unregister(&state.paths, &desc.handle_id);
            } else {
                let _ = ExecutionReattachRegistry::unregister(&state.paths, &handle_id);
            }
            return Ok(CloseEvidence {
                closed_tab,
                closed_tab_id,
            });
        };

        let binding = sess.snapshot_binding();
        if sess.owner_kind != expected_owner_kind {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "dsh instance {} has role {} (expected {}); refusing cleanup",
                    binding.instance_id,
                    sess.owner_kind.as_str(),
                    expected_owner_kind.as_str()
                ),
            )
            .with_stage("dismiss")
            .with_host(expected_host.as_str()));
        }

        let exact_match = binding.instance_id == expected_instance_id
            && binding.host == expected_host
            && normalize_endpoint(&binding.endpoint) == normalize_endpoint(expected_endpoint)
            && binding.host_generation == expected_host_generation
            && binding.pane_id == expected_pane_id
            && binding.incarnation.kind == expected_incarnation.kind
            && binding.incarnation.value == expected_incarnation.value;
        if !exact_match {
            // Replacement instance now occupies the pane — NEVER touch it!
            let _ = ExecutionReattachRegistry::unregister(
                &state.paths,
                &format!("dsh_{expected_instance_id}"),
            );
            return Ok(CloseEvidence {
                closed_tab: false,
                closed_tab_id: None,
            });
        }

        // Re-verify live host terminal STILL hosts our exact `wrapper_pid`/`dsh_pid` BEFORE any
        // host close command is issued!
        let host_still_ours = probe_host_terminal(
            state,
            binding.host,
            &binding.endpoint,
            &binding.host_generation,
            &binding.pane_id,
            &sess.hc_env,
            &self.subprocess_limiter,
        )
        .ok()
        .is_some_and(|p| verify_host_terminal_probe(&binding, &p).is_ok());

        // Remove ONLY if this exact instance is still registered at `key`.
        {
            let key = binding.key();
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = map.get(&key) {
                if cur.snapshot_binding().instance_id == expected_instance_id {
                    map.remove(&key);
                }
            }
        }

        // Gracefully close ACP session, bridge, and reattach descriptor.
        sess.close_and_drain_notifications(state, "dismissed");

        let mut closed_tab = false;
        let mut closed_tab_id: Option<String> = None;

        if host_still_ours {
            match binding.host {
                HostKind::Hc => {
                    let expected_procs = vec![
                        (binding.wrapper_pid, Some(binding.wrapper_start_us)),
                        (binding.dsh_pid, Some(binding.dsh_start_us)),
                    ];
                    let _ = cleanup_unhanded_hc_terminal(
                        state,
                        &binding.endpoint,
                        &binding.host_generation,
                        sess.core_id.as_deref(),
                        &binding.pane_id,
                        &sess.hc_env,
                        &expected_procs,
                        &self.subprocess_limiter,
                    );
                }
                HostKind::Herdr => {
                    let tab_to_close = created_tab_id
                        .map(str::to_string)
                        .or_else(|| sess.herdr_tab_id.clone());
                    let closed = close_herdr_pane_or_tab_checked(
                        state,
                        &binding.endpoint,
                        &binding.host_generation,
                        &binding.pane_id,
                        tab_to_close.as_deref(),
                        binding.wrapper_pid,
                        binding.dsh_pid,
                        &self.subprocess_limiter,
                    );
                    if closed && tab_to_close.is_some() {
                        closed_tab = true;
                        closed_tab_id = tab_to_close;
                    }
                }
            }
        }

        // Clean up per-instance isolated `dsh_home` (strictly scoped under `state_dir/dsh-homes/`).
        if let Some(ref dh) = sess.dsh_home {
            let _ = remove_owned_dsh_home(&state.paths.state_dir, Path::new(dh), state.paths.uid);
        }

        Ok(CloseEvidence {
            closed_tab,
            closed_tab_id,
        })
    }

    /// Atomically reconcile the newly bound `dsh` instance in SQLite, insert it into
    /// `self.sessions`, and convert `capacity_reservation` into a permanent historical `dsh` ID
    /// (plus run ownership record) while holding `state.session_reconcile_lock(&ws)`
    /// (MF-10 / rulings Q11 / S4). Lock hierarchy: `session_reconcile_lock` -> (`state.store()`,
    /// released) -> (`self.sessions`, released) -> (`self.runs`, released). Returns any replaced
    /// previous session so the caller closes it AFTER releasing the lock.
    #[allow(clippy::too_many_arguments)]
    fn publish_bound_session_locked(
        &self,
        state: &DaemonState,
        mut binding: DshHostBinding,
        acp_session_id: String,
        incarnation: Incarnation,
        acp: AcpClient,
        hc_env: Vec<(String, String)>,
        owner_run_id: Option<String>,
        core_id: Option<String>,
        capacity_reservation: KnownDshInstanceReservation<'_>,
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
        // Keep `state.store()` strictly scoped so it is ALWAYS released BEFORE any error return
        // (and therefore BEFORE `capacity_reservation`'s Drop acquires `self.runs`).
        let db_res: Result<(String, String), PatmatError> = {
            let mut store = state.store();
            match store.upsert_workspace_session(
                binding.host,
                &binding.session_name,
                &binding.endpoint,
                &binding.host_generation,
                now,
                random_16,
            ) {
                Ok(sess_rec) => store
                    .reconcile_instance(
                        &sess_rec.session_id,
                        &binding.pane_id,
                        "dsh",
                        &incarnation,
                        Some(&binding.full_name),
                        now,
                        random_16,
                    )
                    .map(|inst_rec| (sess_rec.session_id, inst_rec.instance_id)),
                Err(e) => Err(e),
            }
        };
        let (workspace_session_id, instance_id) = match db_res {
            Ok(ids) => ids,
            Err(e) => return Err(Box::new((acp, e))),
        };

        binding.workspace_session_id = workspace_session_id;
        binding.acp_session_id = acp_session_id;
        binding.instance_id = instance_id;
        binding.incarnation = incarnation;

        let reply_queue = Arc::new(DshReplyQueue::new());
        let nudge_instance_id = Arc::new(Mutex::new(binding.instance_id.clone()));
        {
            // FIX-27: selftest sessions MUST also nudge `D/queue.rs` on every ACP state change so
            // notifications deferred to SQLite `pending` (approval-blocked / queue-cap) recover
            // once unblocked instead of stranding when the per-target worker already exited.
            let q_wake = Arc::clone(&reply_queue);
            let weak_state = state.queue.daemon_handle();
            let nudge_inst = Arc::clone(&nudge_instance_id);
            acp.add_state_listener(Arc::new(move || {
                q_wake.notify_all();
                if let Some(st) = weak_state.as_ref().and_then(Weak::upgrade) {
                    let cur_id = nudge_inst.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    st.queue.nudge_target(&cur_id);
                }
            }));
        }
        let published = binding.clone();
        let key = binding.key();
        let managed = Arc::new(ManagedDshSession {
            binding: Mutex::new(binding),
            acp,
            closed_flag: AtomicBool::new(false),
            reply_queue,
            hc_env,
            owner_run_id: owner_run_id.clone(),
            core_id: core_id.clone(),
            owner_kind: ExecutionOwnerKind::EphemeralSelftest,
            handle_id: Mutex::new(None),
            nudge_instance_id,
            reattach_socket: None,
            dsh_home: None,
            herdr_tab_id: None,
            active_turn_ctx: Mutex::new((None, None)),
        });
        let old = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, managed)
        };
        // S4: Atomically convert the reserved slot into a permanent historical `dsh` instance ID
        // (and attach run ownership) with neither `state.store()` nor `self.sessions` held.
        capacity_reservation.commit_bound_instance(owner_run_id.as_deref(), &published, core_id);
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

        // Sync active `(turn, request_id)` to detached bridge + persisted reattach descriptor
        // BEFORE sending so stop/crash recovery knows exact turn/request continuity (#45 AC3).
        if sess.owner_kind.survives_daemon_stop() && sess.reattach_socket.is_some() {
            if let Some(req_id) = extract_request_id_from_marker(&envelope.marker) {
                let active_turn = {
                    let store = state.store();
                    store
                        .get_ask_record(&req_id)
                        .ok()
                        .flatten()
                        .and_then(|a| a.turn)
                };
                sess.sync_turn_context(state, active_turn, Some(&req_id));
            }
        }

        // Send via ACP `session/prompt` (NO SQLite lock held; single-inflight enforced atomically;
        // never retries on delivery_unknown; reply notifications use the bounded async queue path).
        let outcome =
            sess.acp
                .deliver_prompt(&binding.acp_session_id, &envelope.text, DELIVERY_TIMEOUT);
        let (outcome_label, dispatched) = match &outcome {
            AcpPromptDelivery::Delivered { .. } => ("delivered", true),
            AcpPromptDelivery::RejectedBeforeDelivery { .. } => ("rejected_before_delivery", false),
            AcpPromptDelivery::DeliveryUnknown { .. } => ("delivery_unknown", true),
        };
        {
            let mut reg = self.runs.lock().unwrap_or_else(|e| e.into_inner());
            let run_id = sess.owner_run_id.as_deref();
            reg.record_acp_delivery(
                run_id,
                target.session.host,
                &binding.endpoint,
                &binding.pane_id,
                &binding.instance_id,
                outcome_label,
                dispatched,
            );
        }
        // F10a: Derive `pane_input_used` from actual observed delivery-boundary audit state
        // bound to this run/instance (never hardcoded `false`).
        let obs = self.observed_audit_for(sess.owner_run_id.as_deref());
        let pane_input_used = obs.pane_input_writes > 0;
        let classification = match outcome {
            AcpPromptDelivery::Delivered {
                prompt_id,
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
                    "transport_channel": "dsh_acp",
                    "run_id": sess.owner_run_id,
                    "host": target.session.host.as_str(),
                    "pane_id": binding.pane_id,
                    "instance_id": binding.instance_id,
                    "acp_session_id": binding.acp_session_id,
                    "acp_prompt_id": prompt_id,
                    "dsh_pid": binding.dsh_pid,
                    "stop_reason": stop_reason,
                    "blocked_tool_call_id": blocked_tool_call_id,
                    "pane_input_used": pane_input_used,
                    "pane_input_writes": obs.pane_input_writes,
                    "forbidden_pane_input_attempts": obs.forbidden_pane_input_attempts,
                    "acp_deliveries": obs.acp_deliveries,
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
                    "transport_channel": "dsh_acp",
                    "run_id": sess.owner_run_id,
                    "host": target.session.host.as_str(),
                    "pane_id": binding.pane_id,
                    "instance_id": binding.instance_id,
                    "acp_session_id": binding.acp_session_id,
                    "pane_input_used": pane_input_used,
                    "pane_input_writes": obs.pane_input_writes,
                    "forbidden_pane_input_attempts": obs.forbidden_pane_input_attempts,
                    "acp_deliveries": obs.acp_deliveries,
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
                    "transport_channel": "dsh_acp",
                    "run_id": sess.owner_run_id,
                    "host": target.session.host.as_str(),
                    "pane_id": binding.pane_id,
                    "instance_id": binding.instance_id,
                    "acp_session_id": binding.acp_session_id,
                    "pane_input_used": pane_input_used,
                    "pane_input_writes": obs.pane_input_writes,
                    "forbidden_pane_input_attempts": obs.forbidden_pane_input_attempts,
                    "acp_deliveries": obs.acp_deliveries,
                }),
            },
        };

        Ok(DeliveryEvidence { classification })
    }

    /// Deliver a notification job to a bound `dsh` ACP requester if immediately idle and FIFO
    /// queue is empty, OR enqueue it into the session's bounded FIFO async notification queue so
    /// nested MCP `reply` calls return immediately with `notification=pending` (FIX-10.5 / #205 B1).
    ///
    /// Guarantees:
    /// - Holds ZERO SQLite transactions, store guards, or cross-instance delivery locks during
    ///   idle waits or ACP I/O.
    /// - Enforces `target_queue_states` (`delivery_unknown`) pauses and the FIX-05 × FIX-10
    ///   pre-reinstall `paused_notification_cutoff` under `queue_gate_lock -> queue_resume_gate -> store`.
    /// - Keyed by exact `NotificationJobCasKey` (`(task_id, notification_kind, revision_seq)`) so
    ///   a stale generation A can NEVER claim or overwrite generation B (`correction`).
    /// - Preserves SQLite `pending` rows across daemon stop for surviving formal `dsh` sessions so
    ///   post-restart ACP reattach recovers unsent notifications without re-running original tasks.
    /// - Never auto-retries on `unknown`.
    #[allow(clippy::too_many_arguments)]
    pub fn notify_or_enqueue_reply(
        &self,
        state: &Arc<DaemonState>,
        job: &NotificationJobRecord,
        orig_session: &SessionRecord,
        orig_inst: &InstanceRecord,
        req_pane: &str,
        envelope: Envelope,
    ) -> DshReplyNotifyResult {
        self.try_reattach_deferred_handles();
        let cas_key = job.cas_key();
        let fallback_name = orig_inst
            .current_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(req_pane);
        let fallback_brief = format!("{fallback_name} (dsh, pending)");

        let Some(sess) = self
            .get_session(orig_session.host, &orig_session.endpoint, req_pane)
            .or_else(|| self.get_by_instance_id(&orig_inst.instance_id))
        else {
            if self.has_deferred_reattach_for_instance(&orig_inst.instance_id) {
                return DshReplyNotifyResult::Deferred {
                    brief: fallback_brief,
                    defer_reason: DeliveryDeferReason::TargetUnreachable,
                };
            }
            let mut store = state.store();
            let _ = store.skip_pending_notification_job(&cas_key, "requester_gone", now_utc_ms());
            return DshReplyNotifyResult::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(format!(
                    "Original dsh requester on {req_pane} is no longer live; notification skipped."
                )),
            };
        };

        let binding = match self.verify_live(state, &sess) {
            Ok(b) => b,
            Err(e) => {
                let reason = if e.code == ErrorCode::TargetNotFound {
                    "requester_gone"
                } else {
                    e.code.as_str()
                };
                let mut store = state.store();
                let _ = store.skip_pending_notification_job(&cas_key, reason, now_utc_ms());
                return DshReplyNotifyResult::NotDelivered {
                    state: NotificationState::Skipped,
                    detail: Some(e.message),
                };
            }
        };

        let same_inc = binding.incarnation.kind == orig_inst.incarnation_kind
            && binding.incarnation.value == orig_inst.incarnation_value;
        if binding.instance_id != orig_inst.instance_id || !same_inc {
            let mut store = state.store();
            let _ = store.skip_pending_notification_job(&cas_key, "stale_instance", now_utc_ms());
            return DshReplyNotifyResult::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(
                    "Original dsh requester is no longer the same live instance; notification skipped."
                        .into(),
                ),
            };
        }

        let display_name = if binding.full_name.is_empty() {
            binding.pane_id.as_str()
        } else {
            binding.full_name.as_str()
        };
        let brief = format!(
            "{display_name} (dsh, {})",
            sess.acp.status().roster_status()
        );

        // Enforce target pause (`delivery_unknown`) and FIX-05 × FIX-10 pre-reinstall notification
        // cutoff BEFORE reserving ACP or enqueuing into the bounded RAM FIFO (keeping job `pending`
        // in SQLite with 0 ACP prompts and no spurious TTL expiration while paused/gated!).
        // Snapshots `queue_resume_gate` BEFORE locking `store` (FIX-20 canonical lock order).
        if let Some(defer_reason) =
            precheck_dsh_notification_pause_or_gate(state, &orig_inst.instance_id, job.seq)
        {
            return DshReplyNotifyResult::Deferred {
                brief,
                defer_reason,
            };
        }

        // FIX-27 FIFO: never overtake an older ungated SQLite `pending` notification (e.g. one
        // deferred by `BlockedApproval` / `queue_cap`) that the RAM FIFO does not own yet; stay
        // `pending` so `D/queue.rs` re-enters them strictly in `seq ASC` order.
        if has_unowned_pending_notification_predecessor(state, &sess, &orig_inst.instance_id, job) {
            return DshReplyNotifyResult::Deferred {
                brief,
                defer_reason: DeliveryDeferReason::QueueAhead,
            };
        }

        // Fast path: when FIFO queue is completely empty and idle, atomically reserve the ACP slot.
        if sess.reply_queue.is_empty_and_idle() {
            match sess.acp.try_reserve_prompt_slot(&binding.acp_session_id) {
                Ok(slot) => {
                    let claim_res = {
                        let _gate_guard = state
                            .queue_gate_lock
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let notif_cutoff =
                            crate::daemon::handlers::control::notification_cutoff_from_gate_state(
                                &state.queue_resume_gate_state(),
                            );
                        let mut store = state.store();
                        store.claim_notification_job_for_target(
                            &cas_key,
                            &orig_inst.instance_id,
                            now_utc_ms(),
                            notif_cutoff,
                        )
                    };
                    match claim_res {
                        Ok(NotificationJobClaimResult::Claimed(_)) => {}
                        Ok(NotificationJobClaimResult::TargetEnded) => {
                            drop(slot);
                            return DshReplyNotifyResult::NotDelivered {
                                state: NotificationState::Skipped,
                                detail: Some(
                                    "Original dsh requester already ended; notification skipped."
                                        .into(),
                                ),
                            };
                        }
                        Ok(NotificationJobClaimResult::TargetPaused { .. }) => {
                            drop(slot);
                            return DshReplyNotifyResult::Deferred {
                                brief,
                                defer_reason: DeliveryDeferReason::TargetPaused,
                            };
                        }
                        Ok(NotificationJobClaimResult::GatePaused { .. }) => {
                            drop(slot);
                            return DshReplyNotifyResult::Deferred {
                                brief,
                                defer_reason: DeliveryDeferReason::QueueResumeGatePaused,
                            };
                        }
                        Ok(NotificationJobClaimResult::NotPending {
                            current_state: NotificationJobState::Skipped,
                            error_code,
                        }) if error_code.as_deref() == Some(SUPPRESSED_BY_INITIATOR_PULL) => {
                            drop(slot);
                            return DshReplyNotifyResult::Suppressed;
                        }
                        Ok(
                            NotificationJobClaimResult::NotPending { .. }
                            | NotificationJobClaimResult::NotFound
                            | NotificationJobClaimResult::TargetMismatch { .. },
                        ) => {
                            drop(slot);
                            return DshReplyNotifyResult::AlreadyClaimed;
                        }
                        Err(e) => {
                            drop(slot);
                            return DshReplyNotifyResult::NotDelivered {
                                state: NotificationState::Unknown,
                                detail: Some(e.message),
                            };
                        }
                    }

                    #[cfg(feature = "test-support")]
                    {
                        crate::daemon::notifications::maybe_test_crash_after_notification_claim(
                            state, &cas_key,
                        );
                        crate::daemon::notifications::maybe_test_pause_after_notification_claim_no_lock(
                            state, &cas_key,
                        );
                    }

                    let outcome = sess.acp.deliver_reserved_prompt(
                        slot,
                        &binding.acp_session_id,
                        &envelope.text,
                        DELIVERY_TIMEOUT,
                    );
                    let (outcome_label, dispatched) = match &outcome {
                        AcpPromptDelivery::Delivered { .. } => ("delivered", true),
                        AcpPromptDelivery::RejectedBeforeDelivery { .. } => {
                            ("rejected_before_delivery", false)
                        }
                        AcpPromptDelivery::DeliveryUnknown { .. } => ("delivery_unknown", true),
                    };
                    self.runs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_acp_delivery(
                            sess.owner_run_id.as_deref(),
                            binding.host,
                            &binding.endpoint,
                            &binding.pane_id,
                            &binding.instance_id,
                            outcome_label,
                            dispatched,
                        );
                    let (nstate, err_code, detail) = classify_acp_notification_outcome(outcome);
                    let _ = crate::daemon::notifications::finish_notification_job_with_hooks(
                        state,
                        &cas_key,
                        NotificationJobState::from(nstate),
                        err_code.as_deref(),
                        now_utc_ms(),
                    );
                    return if nstate == NotificationState::Delivered {
                        DshReplyNotifyResult::Delivered { brief }
                    } else {
                        DshReplyNotifyResult::NotDelivered {
                            state: nstate,
                            detail,
                        }
                    };
                }
                Err(rej) if rej.code == ErrorCode::Blocked => {
                    // SPEC-2 (FIX-27): pre-claim `BlockedApproval` is recoverable. Write NOTHING
                    // to SQLite (stays `pending`, 0 ACP prompts, never auto-approved); the caller
                    // nudges / backs off the shared `D/queue.rs` worker until unblocked.
                    return DshReplyNotifyResult::Deferred {
                        brief,
                        defer_reason: DeliveryDeferReason::TargetBlocked,
                    };
                }
                Err(rej) if rej.code == ErrorCode::StaleInstance => {
                    let mut store = state.store();
                    let _ =
                        store.skip_pending_notification_job(&cas_key, &rej.host_code, now_utc_ms());
                    return DshReplyNotifyResult::NotDelivered {
                        state: NotificationState::Skipped,
                        detail: Some(rej.message),
                    };
                }
                Err(_) => {
                    // Busy -> enqueue below!
                }
            }
        }

        // SPEC-2 (FIX-27): never buffer into the RAM FIFO while approval-blocked (that would start
        // a TTL clock and occupy `queue_cap` during a human wait). Stay SQLite `pending` instead.
        if matches!(sess.acp.status(), AcpSessionState::BlockedApproval { .. }) {
            return DshReplyNotifyResult::Deferred {
                brief,
                defer_reason: DeliveryDeferReason::TargetBlocked,
            };
        }

        // Enqueue into bounded per-session FIFO async queue and return immediately (`pending`).
        let (queue_cap, ttl) = effective_reply_queue_limits(state);
        let expected_inc = Incarnation {
            kind: orig_inst.incarnation_kind.clone(),
            value: orig_inst.incarnation_value.clone(),
            source: binding.incarnation.source.clone(),
        };
        let item = QueuedDshReplyNotification {
            cas_key: cas_key.clone(),
            job_seq: job.seq,
            expected_instance_id: orig_inst.instance_id.clone(),
            expected_incarnation: expected_inc,
            expected_acp_session_id: binding.acp_session_id.clone(),
            envelope,
            expires_at: Instant::now() + ttl,
        };

        let need_spawn = {
            let mut q = sess
                .reply_queue
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.closed || state.is_stopping() {
                let preserves_for_restart = state.is_stopping()
                    && sess.owner_kind.survives_daemon_stop()
                    && sess.reattach_socket.is_some();
                drop(q);
                if preserves_for_restart {
                    return DshReplyNotifyResult::Deferred {
                        brief,
                        defer_reason: DeliveryDeferReason::TargetWorking,
                    };
                }
                let mut store = state.store();
                let _ = store.skip_pending_notification_job(&cas_key, "acp_closed", now_utc_ms());
                return DshReplyNotifyResult::NotDelivered {
                    state: NotificationState::Skipped,
                    detail: Some("dsh ACP session is closing; notification skipped.".into()),
                };
            }
            if q.in_progress_key.as_ref() == Some(&cas_key)
                || q.queue.iter().any(|existing| existing.cas_key == cas_key)
            {
                return DshReplyNotifyResult::Pending {
                    brief,
                    queued_in_reply_worker: true,
                    newly_enqueued: false,
                };
            }
            // Drop any older superseded FIFO entries for the same task when a newer `Correction`
            // generation enters the memory cache (SQLite already superseded them).
            if cas_key.notification_kind == NotificationKind::Correction {
                q.queue.retain(|existing| {
                    !(existing.cas_key.task_id == cas_key.task_id
                        && existing.cas_key.revision_seq < cas_key.revision_seq)
                });
            }
            if q.queue.len() >= queue_cap {
                // SPEC-2 (FIX-27): a full RAM FIFO is back-pressure, not failure. Keep SQLite
                // `pending`; `D/queue.rs` backs off and the reply worker nudges on completion.
                drop(q);
                return DshReplyNotifyResult::Deferred {
                    brief,
                    defer_reason: DeliveryDeferReason::QueueAhead,
                };
            }
            q.queue.push_back(item);
            let spawn = !q.worker_running;
            if spawn {
                q.worker_running = true;
            }
            sess.reply_queue.cv.notify_all();
            spawn
        };

        if need_spawn {
            let st = Arc::clone(state);
            let s_arc = Arc::clone(&sess);
            if thread::Builder::new()
                .name("dsh-reply-notify".into())
                .spawn(move || run_reply_notification_worker(st, s_arc))
                .is_err()
            {
                let drained = {
                    let mut q = sess
                        .reply_queue
                        .inner
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    q.worker_running = false;
                    let drained: Vec<_> = q.queue.drain(..).collect();
                    sess.reply_queue.cv.notify_all();
                    drained
                };
                let mut store = state.store();
                for dropped in drained {
                    let _ = store.fail_pending_notification_job(
                        &dropped.cas_key,
                        "notify_worker_spawn_failed",
                        now_utc_ms(),
                    );
                }
                return DshReplyNotifyResult::NotDelivered {
                    state: NotificationState::Failed,
                    detail: Some("failed to start dsh async notification worker".into()),
                };
            }
        }

        DshReplyNotifyResult::Pending {
            brief,
            queued_in_reply_worker: true,
            newly_enqueued: true,
        }
    }

    /// Send an initial user prompt to a bound `dsh` session (selftest only).
    /// Checks actual `prompt_id`-keyed turn completion when `wait_complete=true` (#205 B2).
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
            AcpPromptDelivery::Delivered {
                prompt_id,
                execution,
                blocked_tool_call_id,
                ..
            } => {
                if wait_complete {
                    if execution == ExecutionState::Blocked {
                        return Err(PatmatError::new(
                            ErrorCode::Blocked,
                            format!(
                                "dsh ACP prompt {prompt_id} blocked awaiting manual approval (toolCallId={})",
                                blocked_tool_call_id.as_deref().unwrap_or("unknown")
                            ),
                        )
                        .with_stage("dsh")
                        .with_host(host.as_str()));
                    }
                    match sess.acp.wait_for_prompt_completion(prompt_id, timeout) {
                        AcpTurnOutcome::Completed { .. } => Ok(sess.snapshot_with_queue()),
                        AcpTurnOutcome::RpcError { code, message } => Err(PatmatError::new(
                            ErrorCode::HostUnsupported,
                            format!("dsh ACP prompt {prompt_id} failed (code {code}): {message}"),
                        )
                        .with_stage("dsh")
                        .with_host(host.as_str())),
                        AcpTurnOutcome::Blocked { tool_call_id } => Err(PatmatError::new(
                            ErrorCode::Blocked,
                            format!(
                                "dsh ACP prompt {prompt_id} blocked awaiting manual approval (toolCallId={tool_call_id})"
                            ),
                        )
                        .with_stage("dsh")
                        .with_host(host.as_str())),
                        AcpTurnOutcome::Closed { reason } => Err(PatmatError::new(
                            ErrorCode::StaleInstance,
                            format!(
                                "dsh ACP session closed before prompt {prompt_id} completed: {reason}"
                            ),
                        )
                        .with_stage("dsh")
                        .with_host(host.as_str())),
                        AcpTurnOutcome::TimedOut => Err(PatmatError::new(
                            ErrorCode::WaitTimeout,
                            format!(
                                "dsh ACP prompt {prompt_id} did not finish within {}ms",
                                timeout.as_millis()
                            ),
                        )
                        .with_stage("dsh")
                        .with_host(host.as_str())),
                    }
                } else {
                    Ok(sess.snapshot_with_queue())
                }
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

    /// Close and unregister one bound `dsh` session after verifying run ownership, core/host
    /// generation, terminal, and process instance (F3 + F10b: NEVER kill replacement resources).
    #[allow(clippy::too_many_arguments)]
    pub fn close_binding_checked(
        &self,
        state: &DaemonState,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
        expected_instance_id: Option<&str>,
        expected_host_generation: Option<&str>,
    ) -> Result<DshCloseOutcome, PatmatError> {
        let grant = self.require_owned_binding(run_id, host, endpoint, pane_id)?;
        if let Some(exp_inst) = expected_instance_id.filter(|s| !s.is_empty()) {
            if grant.instance_id != exp_inst {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "refused close on {} ({pane_id}): expected instance {exp_inst}, owned instance is {}",
                        host.as_str(),
                        grant.instance_id
                    ),
                )
                .with_stage("dsh")
                .with_host(host.as_str()));
            }
        }
        if let Some(exp_gen) = expected_host_generation.filter(|s| !s.is_empty()) {
            if grant.host_generation != exp_gen {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "refused close on {} ({pane_id}): expected host_generation {exp_gen}, owned is {}",
                        host.as_str(),
                        grant.host_generation
                    ),
                )
                .with_stage("dsh")
                .with_host(host.as_str()));
            }
        }

        if test_fault_close_returns_false(state) {
            return Ok(DshCloseOutcome {
                closed: false,
                status: "not_closed".to_string(),
                target_gone: false,
                instance_id: Some(grant.instance_id),
            });
        }

        let Some(sess) = self.get_session(host, endpoint, pane_id) else {
            // Session was already evicted from `self.sessions`; verify via kernel evidence
            // (NEVER treating `process_start_time_and_ppid() == None` alone as exited!) before
            // confirming `already_gone` (F10b + S2/P5).
            match observe_process_identity(grant.dsh_pid, grant.dsh_start_us) {
                ProcessIdentityObservation::SameProcessAlive => {
                    return Err(PatmatError::new(
                        ErrorCode::InternalError,
                        format!(
                            "dsh binding on {} ({pane_id}) missing from registry while owned pid {} is still alive",
                            host.as_str(),
                            grant.dsh_pid
                        ),
                    )
                    .with_stage("dsh")
                    .with_host(host.as_str()));
                }
                ProcessIdentityObservation::Unverified => {
                    return Err(PatmatError::new(
                        ErrorCode::IdentityUnverified,
                        format!(
                            "dsh binding on {} ({pane_id}) missing from registry and kernel could not confirm owned pid {} exited",
                            host.as_str(),
                            grant.dsh_pid
                        ),
                    )
                    .with_stage("dsh")
                    .with_host(host.as_str()));
                }
                ProcessIdentityObservation::ConfirmedExited
                | ProcessIdentityObservation::ReplacedOrReused => {
                    self.runs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .mark_binding_closed(run_id, host, endpoint, pane_id);
                    return Ok(DshCloseOutcome {
                        closed: false,
                        status: "already_gone".to_string(),
                        target_gone: true,
                        instance_id: Some(grant.instance_id),
                    });
                }
            }
        };

        let live = sess.snapshot_binding();
        if !grant.matches_binding(&live) {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "refused close on {} ({pane_id}): binding was replaced (owned {}, live {})",
                    host.as_str(),
                    grant.instance_id,
                    live.instance_id
                ),
            )
            .with_stage("dsh")
            .with_host(host.as_str()));
        }

        // Verify live host/core generation before closing so replacement or unverified host
        // instances are never treated as verified targets (S2 + P5).
        if host == HostKind::Hc {
            let core_probe = probe_hc_core_observation(
                state,
                &live.endpoint,
                Some(&live.host_generation),
                sess.core_id.as_deref(),
                &sess.hc_env,
                &self.subprocess_limiter,
            );
            match core_probe.observation {
                HcCoreObservation::Verified(_) => {}
                HcCoreObservation::Replaced => {
                    return Err(PatmatError::new(
                        ErrorCode::StaleInstance,
                        format!(
                            "refused close on hc ({pane_id}): {}",
                            core_probe
                                .detail
                                .unwrap_or_else(|| "core generation changed".to_string())
                        ),
                    )
                    .with_stage("dsh")
                    .with_host("hc"));
                }
                HcCoreObservation::Unverified => {
                    return Err(PatmatError::new(
                        ErrorCode::IdentityUnverified,
                        format!(
                            "refused close on hc ({pane_id}): {}",
                            core_probe.detail.unwrap_or_else(|| {
                                "unable to verify hc core generation".to_string()
                            })
                        ),
                    )
                    .with_stage("dsh")
                    .with_host("hc"));
                }
                HcCoreObservation::ConfirmedGone => {
                    // Original core is explicitly confirmed gone: release only the exact local ACP
                    // handle owned by this daemon without claiming host terminal disappearance.
                    self.evict_session(state, &sess);
                    self.runs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .mark_binding_closed(run_id, host, endpoint, pane_id);
                    return Ok(DshCloseOutcome {
                        closed: true,
                        status: "closed".to_string(),
                        target_gone: false,
                        instance_id: Some(live.instance_id),
                    });
                }
            }
        } else if let Some(sock_fail) =
            verify_socket_incarnation(&live.endpoint, Some(&live.host_generation))
        {
            let code = if sock_fail.observation == HcCoreObservation::Replaced {
                ErrorCode::StaleInstance
            } else {
                ErrorCode::IdentityUnverified
            };
            return Err(PatmatError::new(
                code,
                format!(
                    "refused close on {} ({pane_id}): {}",
                    host.as_str(),
                    sock_fail
                        .detail
                        .unwrap_or_else(|| "host socket generation unverified".to_string())
                ),
            )
            .with_stage("dsh")
            .with_host(host.as_str()));
        }

        // Verify kernel process identity: refuse if PID was reused by a different process or if
        // kernel identity could not be verified (NEVER treat `proc_pidinfo == None` alone as gone).
        match observe_process_identity(live.dsh_pid, live.dsh_start_us) {
            ProcessIdentityObservation::SameProcessAlive
            | ProcessIdentityObservation::ConfirmedExited => {}
            ProcessIdentityObservation::ReplacedOrReused => {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "refused close on {} ({pane_id}): dsh pid {} was replaced (start time changed)",
                        host.as_str(),
                        live.dsh_pid
                    ),
                )
                .with_stage("dsh")
                .with_host(host.as_str()));
            }
            ProcessIdentityObservation::Unverified => {
                return Err(PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    format!(
                        "refused close on {} ({pane_id}): cannot verify kernel identity of dsh pid {}",
                        host.as_str(),
                        live.dsh_pid
                    ),
                )
                .with_stage("dsh")
                .with_host(host.as_str()));
            }
        }

        self.evict_session(state, &sess);
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_binding_closed(run_id, host, endpoint, pane_id);
        Ok(DshCloseOutcome {
            closed: true,
            status: "closed".to_string(),
            target_gone: true,
            instance_id: Some(live.instance_id),
        })
    }

    /// Close and unregister one bound `dsh` session cleanly (internal/unscoped helper).
    #[allow(dead_code)]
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
        if sess.reattach_socket.is_some() {
            let _ = sess.acp.send_bridge_control(&json!({
                "__patmat_bridge_ctl": "update_metadata",
                "full_name": updated_binding.full_name,
                "short_label": updated_binding.short_label,
                "role": updated_binding.role,
                "doing": updated_binding.doing,
            }));
        }
        Ok(updated_binding.to_host_agent(
            sess.acp.status().roster_status(),
            sess.acp.state_change_seq(),
        ))
    }
}

/// Snapshot the pre-reinstall notification cutoff BEFORE acquiring `store` so lock acquisition
/// strictly obeys the canonical lock order
/// `instance_locks -> queue_gate_lock -> queue_resume_gate -> store` (FIX-20).
///
/// Returns `Some(DeliveryDeferReason::TargetPaused)` when `target_instance_id` is paused (e.g.
/// `delivery_unknown`), `Some(DeliveryDeferReason::QueueResumeGatePaused)` when `job_seq` is
/// gated by the snapshotted notification cutoff, or `None` when eligible to proceed to claim.
pub(crate) fn precheck_dsh_notification_pause_or_gate(
    state: &DaemonState,
    target_instance_id: &str,
    job_seq: i64,
) -> Option<DeliveryDeferReason> {
    let notif_cutoff = crate::daemon::handlers::control::notification_cutoff_from_gate_state(
        &state.queue_resume_gate_state(),
    );
    let target_paused = {
        let store = state.store();
        store
            .get_target_queue_state(target_instance_id)
            .ok()
            .flatten()
            .is_some_and(|tqs| tqs.paused_reason.is_some())
    };
    if target_paused {
        Some(DeliveryDeferReason::TargetPaused)
    } else if is_notification_seq_gated(job_seq, notif_cutoff) {
        Some(DeliveryDeferReason::QueueResumeGatePaused)
    } else {
        None
    }
}

fn classify_acp_notification_outcome(
    outcome: AcpPromptDelivery,
) -> (NotificationState, Option<String>, Option<String>) {
    match outcome {
        AcpPromptDelivery::Delivered { .. } => (NotificationState::Delivered, None, None),
        AcpPromptDelivery::RejectedBeforeDelivery {
            code,
            host_code,
            message,
        } => (
            NotificationState::Failed,
            Some(if code == ErrorCode::DeliveryFailed {
                host_code
            } else {
                code.as_str().to_string()
            }),
            Some(message),
        ),
        AcpPromptDelivery::DeliveryUnknown { host_code, message } => {
            (NotificationState::Unknown, Some(host_code), Some(message))
        }
    }
}

/// Per-session background drain worker for queued `dsh` ACP notifications (FIX-10.5 / #205 B1).
///
/// Guarantees:
/// - Holds ZERO SQLite locks, cross-instance delivery locks, or `MutationGuard`s during idle waits
///   or condvar sleeps; acquires `state.try_enter_mutation()` strictly per delivery unit (FIX-15).
/// - Uses exact `NotificationJobCasKey` on every claim, skip, fail, and finish so a stale FIFO
///   generation A can NEVER claim or overwrite generation B (`correction`).
/// - Preserves SQLite `pending` rows when `state.is_stopping()` on surviving formal `dsh` sessions
///   so post-restart ACP reattach recovers confirmed-unsent notifications without re-running tasks.
fn run_reply_notification_worker(state: Arc<DaemonState>, sess: Arc<ManagedDshSession>) {
    let mut empty_since: Option<Instant> = None;

    loop {
        // 1. Inspect queue head under short queue lock (NO SQLite lock, NO host subprocesses,
        //    NO MutationGuard held across condvar sleeps).
        let front = {
            let mut q = sess
                .reply_queue
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            loop {
                if q.closed || state.is_stopping() {
                    let drained: Vec<QueuedDshReplyNotification> = q.queue.drain(..).collect();
                    q.worker_running = false;
                    drop(q);
                    let preserves_for_restart = state.is_stopping()
                        && sess.owner_kind.survives_daemon_stop()
                        && sess.reattach_socket.is_some();
                    if !drained.is_empty() && !preserves_for_restart {
                        let reason = if state.is_stopping() {
                            "daemon_stopping"
                        } else {
                            "acp_closed"
                        };
                        let now = now_utc_ms();
                        let mut store = state.store();
                        for item in drained {
                            let _ = store.skip_pending_notification_job(&item.cas_key, reason, now);
                        }
                    }
                    return;
                }

                if let Some(head) = q.queue.front() {
                    empty_since = None;
                    // SPEC-2 (FIX-27): check `BlockedApproval` BEFORE TTL so a long human approval
                    // wait (or the post-approval `Working` tail) never `notification_timeout`-kills
                    // unclaimed notifications: release the whole RAM FIFO back to SQLite `pending`.
                    if matches!(sess.acp.status(), AcpSessionState::BlockedApproval { .. }) {
                        q.queue.clear();
                        sess.reply_queue.cv.notify_all();
                        drop(q);
                        nudge_reply_queue_target(&state, &sess);
                        break None;
                    }
                    let now_inst = Instant::now();
                    if now_inst >= head.expires_at {
                        let expired = q.queue.pop_front().expect("front checked");
                        drop(q);
                        if let Ok(_mut_guard) = state.try_enter_mutation() {
                            let mut store = state.store();
                            let _ = store.fail_pending_notification_job(
                                &expired.cas_key,
                                "notification_timeout",
                                now_utc_ms(),
                            );
                        }
                        break None;
                    }

                    // If ACP is currently Working, sleep on the queue condvar (woken immediately
                    // by ACP state listener on Idle/Blocked/Closed, on daemon stop, or on TTL expiry).
                    if matches!(sess.acp.status(), AcpSessionState::Working) {
                        let wait_dur = head
                            .expires_at
                            .saturating_duration_since(now_inst)
                            .min(Duration::from_millis(250));
                        let (next_q, _) = sess
                            .reply_queue
                            .cv
                            .wait_timeout(q, wait_dur)
                            .unwrap_or_else(|e| e.into_inner());
                        q = next_q;
                        continue;
                    }

                    break Some(head.clone());
                }

                // Queue is empty: wait briefly for burst notifications before exiting worker cleanly.
                let start = *empty_since.get_or_insert_with(Instant::now);
                let rem = WORKER_IDLE_GRACE.saturating_sub(start.elapsed());
                if rem.is_zero() || !sess.is_open() {
                    q.worker_running = false;
                    return;
                }
                let (next_q, _) = sess
                    .reply_queue
                    .cv
                    .wait_timeout(q, rem.min(Duration::from_millis(250)))
                    .unwrap_or_else(|e| e.into_inner());
                q = next_q;
            }
        };

        let Some(front) = front else {
            continue;
        };

        // Acquire per-unit FIX-15 mutation guard strictly for this single dispatch work unit.
        let Ok(_mut_guard) = state.try_enter_mutation() else {
            continue;
        };

        // 2. Verify session has not been replaced in DshManager registry.
        let cur_binding = sess.snapshot_binding();
        let still_registered = state
            .dsh
            .get_session(
                cur_binding.host,
                &cur_binding.endpoint,
                &cur_binding.pane_id,
            )
            .is_some_and(|cur| Arc::ptr_eq(&cur, &sess));
        if !still_registered {
            let drained = sess.reply_queue.close_and_drain();
            let now = now_utc_ms();
            let mut store = state.store();
            for item in drained {
                let _ =
                    store.skip_pending_notification_job(&item.cas_key, "instance_replaced", now);
            }
            continue;
        }

        // 3. Handle ACP states without unnecessary probes: `Closed` is terminal, while
        //    `BlockedApproval` is a recoverable pre-claim defer (SPEC-2 / FIX-27).
        match sess.acp.status() {
            AcpSessionState::BlockedApproval { .. } => {
                release_blocked_reply_queue_to_pending(&state, &sess);
                continue;
            }
            AcpSessionState::Closed { .. } => {
                let drained = sess.reply_queue.close_and_drain();
                let now = now_utc_ms();
                let mut store = state.store();
                for item in drained {
                    let _ = store.skip_pending_notification_job(&item.cas_key, "acp_closed", now);
                }
                continue;
            }
            AcpSessionState::Working => continue,
            AcpSessionState::Idle => {}
        }

        // 4. Re-verify live process identity, ACP stream, and host terminal binding.
        let binding = match state.dsh.verify_live(&state, &sess) {
            Ok(b) => b,
            Err(_) => {
                let drained = sess.reply_queue.close_and_drain();
                let now = now_utc_ms();
                let mut store = state.store();
                for item in drained {
                    let _ =
                        store.skip_pending_notification_job(&item.cas_key, "requester_gone", now);
                }
                continue;
            }
        };

        let same_inc = binding.incarnation.kind == front.expected_incarnation.kind
            && binding.incarnation.value == front.expected_incarnation.value;
        if binding.instance_id != front.expected_instance_id
            || !same_inc
            || binding.acp_session_id != front.expected_acp_session_id
        {
            let popped = {
                let mut q = sess
                    .reply_queue
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if q.queue.front().is_some_and(|h| h.cas_key == front.cas_key) {
                    q.queue.pop_front()
                } else {
                    None
                }
            };
            if let Some(item) = popped {
                let mut store = state.store();
                let _ = store.skip_pending_notification_job(
                    &item.cas_key,
                    "stale_instance",
                    now_utc_ms(),
                );
            }
            continue;
        }

        // 4b. Respect `target_queue_states` pause (`delivery_unknown`) and FIX-05 × FIX-10
        //     pre-reinstall notification cutoff: pop from RAM cache while keeping `pending` in
        //     SQLite so unpause / `resume-queue --confirm` wakes `queue.rs` cleanly!
        //     Uses `precheck_dsh_notification_pause_or_gate` (`queue_resume_gate -> store`, FIX-20).
        let paused_or_gated =
            precheck_dsh_notification_pause_or_gate(&state, &binding.instance_id, front.job_seq)
                .is_some();
        if paused_or_gated {
            let mut q = sess
                .reply_queue
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.queue.front().is_some_and(|h| h.cas_key == front.cas_key) {
                let _ = q.queue.pop_front();
            }
            continue;
        }

        #[cfg(test)]
        run_worker_pre_reserve_hook_for_test(&binding.instance_id);

        // 5. Atomically reserve the ACP prompt slot (shared with selftest prompts — zero race!).
        let slot = match sess.acp.try_reserve_prompt_slot(&binding.acp_session_id) {
            Ok(s) => s,
            Err(rej) if rej.code == ErrorCode::Busy => {
                // Another prompt atomically claimed the slot first; wait for Idle again.
                continue;
            }
            Err(rej) if rej.code == ErrorCode::Blocked => {
                // SPEC-2 (FIX-27): Idle-check -> reserve race lost to `BlockedApproval`; no slot
                // was reserved, so release RAM occupancy and keep SQLite `pending`.
                release_blocked_reply_queue_to_pending(&state, &sess);
                continue;
            }
            Err(rej) => {
                let popped = {
                    let mut q = sess
                        .reply_queue
                        .inner
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if q.queue.front().is_some_and(|h| h.cas_key == front.cas_key) {
                        q.queue.pop_front()
                    } else {
                        None
                    }
                };
                if let Some(item) = popped {
                    let mut store = state.store();
                    let _ = store.skip_pending_notification_job(
                        &item.cas_key,
                        &rej.host_code,
                        now_utc_ms(),
                    );
                }
                continue;
            }
        };

        // Pop item and mark `in_progress_key = Some(cas_key)` before claiming in SQLite.
        let popped = {
            let mut q = sess
                .reply_queue
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.closed || state.is_stopping() {
                None
            } else if q.queue.front().is_some_and(|h| h.cas_key == front.cas_key) {
                let item = q.queue.pop_front();
                q.in_progress_key = item.as_ref().map(|it| it.cas_key.clone());
                item
            } else {
                None
            }
        };
        let Some(item) = popped else {
            drop(slot);
            continue;
        };

        // 6. Atomically CAS-claim the EXACT generation in SQLite under
        //    `queue_gate_lock -> queue_resume_gate -> store` (released immediately BEFORE ACP write!).
        let claim_res = {
            let _gate_guard = state
                .queue_gate_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let notif_cutoff =
                crate::daemon::handlers::control::notification_cutoff_from_gate_state(
                    &state.queue_resume_gate_state(),
                );
            let mut store = state.store();
            store.claim_notification_job_for_target(
                &item.cas_key,
                &binding.instance_id,
                now_utc_ms(),
                notif_cutoff,
            )
        };
        if !matches!(claim_res, Ok(NotificationJobClaimResult::Claimed(_))) {
            drop(slot);
            let mut q = sess
                .reply_queue
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            q.in_progress_key = None;
            sess.reply_queue.cv.notify_all();
            continue;
        }

        #[cfg(feature = "test-support")]
        {
            crate::daemon::notifications::maybe_test_crash_after_notification_claim(
                &state,
                &item.cas_key,
            );
            crate::daemon::notifications::maybe_test_pause_after_notification_claim_no_lock(
                &state,
                &item.cas_key,
            );
        }

        // 7. Write ONCE to ACP with ZERO SQLite locks held; NEVER auto-retry on `unknown`!
        let outcome = sess.acp.deliver_reserved_prompt(
            slot,
            &binding.acp_session_id,
            &item.envelope.text,
            DELIVERY_TIMEOUT,
        );
        let (outcome_label, dispatched) = match &outcome {
            AcpPromptDelivery::Delivered { .. } => ("delivered", true),
            AcpPromptDelivery::RejectedBeforeDelivery { .. } => ("rejected_before_delivery", false),
            AcpPromptDelivery::DeliveryUnknown { .. } => ("delivery_unknown", true),
        };
        state
            .dsh
            .runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_acp_delivery(
                sess.owner_run_id.as_deref(),
                binding.host,
                &binding.endpoint,
                &binding.pane_id,
                &binding.instance_id,
                outcome_label,
                dispatched,
            );
        let (nstate, err_code, _detail) = classify_acp_notification_outcome(outcome);
        let _ = crate::daemon::notifications::finish_notification_job_with_hooks(
            &state,
            &item.cas_key,
            NotificationJobState::from(nstate),
            err_code.as_deref(),
            now_utc_ms(),
        );

        {
            let mut q = sess
                .reply_queue
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            q.in_progress_key = None;
            sess.reply_queue.cv.notify_all();
        }

        // FIX-27: backfill SQLite `pending` overflow (`queue_cap`) / deferred rows immediately
        // instead of waiting for the next `D/queue.rs` backoff tick (all locks released).
        if crate::daemon::notifications::has_actionable_pending_notifications(
            &state,
            &binding.instance_id,
        ) {
            nudge_reply_queue_target(&state, &sess);
        }
    }
}

// =============================================================================
// Cross-restart execution-side reattach verifier (#45 AC3; ADR 0009)
// =============================================================================

struct DshStartupReattachVerifier<'a> {
    state: &'a DaemonState,
    limiter: &'a SubprocessLimiter,
}

impl ExecutionReattachVerifier for DshStartupReattachVerifier<'_> {
    fn observe_handle(&self, desc: &ExecutionReattachDescriptor) -> ReattachObservation {
        if desc.transport != ExecutionTransportKind::DetachedAcpBridge {
            let local = DefaultLocalReattachVerifier {
                expected_uid: self.state.paths.uid,
            };
            return local.observe_handle(desc);
        }

        // 1. Verify OS execution process (`dsh`) + wrapper process (`dsh-bridge`) + parent-child link.
        let exec_alive = is_pid_alive(desc.exec_pid);
        let (mut observed_exec_start, exec_ppid) = if exec_alive {
            match i32::try_from(desc.exec_pid)
                .ok()
                .and_then(process_start_time_and_ppid)
            {
                Some((st, ppid)) => (i64::try_from(st).ok(), Some(ppid)),
                None => (None, None),
            }
        } else {
            (None, None)
        };

        let (mut observed_wrapper_alive, observed_wrapper_start) = match desc.wrapper_pid {
            Some(wpid) => {
                let alive = is_pid_alive(wpid);
                let start = if alive {
                    i32::try_from(wpid)
                        .ok()
                        .and_then(process_start_time_and_ppid)
                        .and_then(|(st, _)| i64::try_from(st).ok())
                } else {
                    None
                };
                // Enforce direct parent-child lineage (`dsh_ppid == wrapper_pid`).
                let lineage_ok =
                    alive && exec_ppid.is_some_and(|pp| i32::try_from(wpid).ok() == Some(pp));
                (Some(lineage_ok), start)
            }
            None => (None, None),
        };

        // 2. Verify private `0600` non-symlink bridge socket + live read-only `{"op":"probe"}`.
        let (
            bridge_socket_safe,
            mut bridge_reachable,
            mut observed_acp_session_id,
            observed_turn,
            observed_request_id,
            mut latest_event_seq,
            mut task_status,
            mut hc_env,
        ) = match desc.reattach_socket.as_deref() {
            Some(sock) => {
                let safe = verify_bridge_socket_safe(Path::new(sock), self.state.paths.uid);
                if !safe {
                    (
                        false,
                        false,
                        None,
                        None,
                        None,
                        0,
                        DetachedTaskStatus::Idle,
                        Vec::new(),
                    )
                } else {
                    match probe_detached_bridge(Path::new(sock), self.state.paths.uid) {
                        Ok(probe) if probe.ok => {
                            if probe.dsh_pid != desc.exec_pid {
                                observed_exec_start = None;
                            }
                            if let Some(wpid) = desc.wrapper_pid {
                                if probe.wrapper_pid != wpid {
                                    observed_wrapper_alive = Some(false);
                                }
                            }
                            (
                                true,
                                true,
                                if probe.acp_session_id.is_empty() {
                                    None
                                } else {
                                    Some(probe.acp_session_id)
                                },
                                probe.active_turn,
                                probe.active_request_id,
                                probe.latest_event_seq,
                                probe.task_status,
                                probe.hc_env,
                            )
                        }
                        _ => (
                            true,
                            false,
                            None,
                            None,
                            None,
                            0,
                            DetachedTaskStatus::Idle,
                            Vec::new(),
                        ),
                    }
                }
            }
            None => (
                false,
                false,
                None,
                None,
                None,
                0,
                DetachedTaskStatus::Idle,
                Vec::new(),
            ),
        };

        let mut observed_host_gen = desc.host_generation.clone();
        let mut observed_pane_id = desc.pane_id.clone();

        // 3. Cross-check SQLite persisted binding continuity (`instances` row still live & matching).
        let store_binding_ok = {
            let store = self.state.store();
            match store.get_instance(&desc.instance_id) {
                Ok(Some(inst)) => {
                    let stored_sid = extract_transcript_session_id_from_stored(
                        "dsh",
                        &inst.incarnation_kind,
                        &inst.incarnation_value,
                    );
                    inst.ended_at.is_none()
                        && inst.kind == "dsh"
                        && inst.pane_id == desc.pane_id
                        && stored_sid == desc.acp_session_id
                }
                _ => false,
            }
        };
        if !store_binding_ok && bridge_reachable {
            observed_acp_session_id = Some("__store_binding_mismatch__".to_string());
        }

        // 4. Verify live host terminal (`herdr` / `hc`) still hosts exact `wrapper_pid`/`dsh_pid`
        //    under the unchanged `host_generation` and `pane_id`.
        if exec_alive && bridge_reachable {
            let tmp_binding = DshHostBinding {
                host: desc.host,
                endpoint: normalize_endpoint(&desc.endpoint),
                host_generation: desc.host_generation.clone(),
                session_name: desc.session_name.clone(),
                workspace_session_id: String::new(),
                pane_id: desc.pane_id.clone(),
                full_name: String::new(),
                short_label: None,
                role: None,
                doing: None,
                cwd: String::new(),
                wrapper_pid: desc.wrapper_pid.unwrap_or(0),
                wrapper_start_us: desc
                    .wrapper_start_time_us
                    .and_then(|v| u64::try_from(v).ok())
                    .unwrap_or(0),
                dsh_pid: desc.exec_pid,
                dsh_start_us: u64::try_from(desc.exec_start_time_us).unwrap_or(0),
                executable: String::new(),
                profile: "acp".to_string(),
                transport_gen: 1,
                acp_session_id: desc.acp_session_id.clone().unwrap_or_default(),
                instance_id: desc.instance_id.clone(),
                incarnation: Incarnation {
                    kind: "dsh_acp".into(),
                    value: String::new(),
                    source: "daemon:dsh_acp".into(),
                },
            };
            match probe_host_terminal(
                self.state,
                desc.host,
                &desc.endpoint,
                &desc.host_generation,
                &desc.pane_id,
                &hc_env,
                self.limiter,
            ) {
                Ok(host_probe) => {
                    if host_probe.host_generation != desc.host_generation {
                        observed_host_gen = host_probe.host_generation;
                    } else if verify_host_terminal_probe(&tmp_binding, &host_probe).is_err() {
                        observed_pane_id = format!("__host_replaced:{}__", desc.pane_id);
                    }
                }
                Err(_) => {
                    observed_pane_id = format!("__host_missing:{}__", desc.pane_id);
                }
            }
        }
        let _ = (
            &mut bridge_reachable,
            &mut latest_event_seq,
            &mut task_status,
            &mut hc_env,
        );

        ReattachObservation {
            host: desc.host,
            endpoint: desc.endpoint.clone(),
            host_generation: observed_host_gen,
            pane_id: observed_pane_id,
            exec_alive,
            observed_exec_start_time_us: observed_exec_start,
            observed_wrapper_alive,
            observed_wrapper_start_time_us: observed_wrapper_start,
            observed_acp_session_id,
            observed_turn,
            observed_request_id,
            bridge_socket_safe,
            bridge_reachable,
            latest_event_seq,
            task_status,
        }
    }
}

fn extract_request_id_from_marker(marker: &str) -> Option<String> {
    let trimmed = marker.trim();
    let inner = trimmed.strip_prefix("[pat&mat ")?.strip_suffix(']')?;
    let mut parts = inner.split_whitespace();
    let kind = parts.next()?;
    let id = parts.next()?;
    if matches!(kind, "ask" | "send" | "steer") && !id.is_empty() {
        Some(id.to_string())
    } else {
        None
    }
}

fn parse_dsh_incarnation_transport_gen(inc_value: &str) -> Option<u64> {
    let mut parts = inc_value.trim().split(':');
    if parts.next()? != "v1" {
        return None;
    }
    parts.next()?.parse::<u64>().ok()
}

// =============================================================================
// Host terminal launch & live probe helpers (ZERO pane-input delivery!)
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn create_herdr_tab_for_dsh(
    state: &DaemonState,
    session: &WorkspaceSession,
    parent_pane_id: Option<&str>,
    cwd: &str,
    tab_label: &str,
    limiter: &SubprocessLimiter,
) -> Result<(Option<String>, String), PatmatError> {
    let bin = state.exec_env.herdr_bin.as_ref().ok_or_else(|| {
        PatmatError::new(ErrorCode::HostUnavailable, "herdr binary not found")
            .with_stage("dsh")
            .with_host("herdr")
    })?;
    let mut extra: Vec<(&str, &str)> = Vec::new();
    if !session.endpoint.is_empty() && session.endpoint != "default" {
        extra.push(("HERDR_SOCKET_PATH", &session.endpoint));
    }

    let ws_id: Option<String> = if let Some(pp) = parent_pane_id {
        let out = run_host_command(
            bin,
            &["pane", "get", pp],
            &state.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            limiter,
        )?;
        if out.status == Some(0) {
            serde_json::from_str::<Value>(&out.stdout)
                .ok()
                .and_then(|v| {
                    v.pointer("/result/pane/workspace_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
        } else {
            None
        }
    } else {
        let out = run_host_command(
            bin,
            &["workspace", "list"],
            &state.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            limiter,
        );
        out.ok()
            .filter(|o| o.status == Some(0))
            .and_then(|o| serde_json::from_str::<Value>(&o.stdout).ok())
            .and_then(|v| {
                let arr = v.pointer("/result/workspaces").and_then(Value::as_array)?;
                arr.iter()
                    .find(|w| w.get("focused").and_then(Value::as_bool) == Some(true))
                    .or_else(|| arr.first())
                    .and_then(|w| w.get("workspace_id").and_then(Value::as_str))
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
    };

    let mut tab_args: Vec<&str> = vec!["tab", "create"];
    if let Some(ref ws) = ws_id {
        tab_args.push("--workspace");
        tab_args.push(ws.as_str());
    }
    tab_args.extend(["--cwd", cwd, "--label", tab_label, "--no-focus"]);
    let out = run_host_command(
        bin,
        &tab_args,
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
                "herdr tab create failed (exit {:?}): {}",
                out.status,
                out.stderr.trim()
            ),
        )
        .with_stage("dsh")
        .with_host("herdr"));
    }
    let val: Value = serde_json::from_str(&out.stdout).map_err(|e| {
        PatmatError::new(
            ErrorCode::HostUnsupported,
            format!("herdr tab create returned invalid JSON: {e}"),
        )
        .with_stage("dsh")
        .with_host("herdr")
    })?;
    let tab_id = val
        .pointer("/result/tab/tab_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let pane_id = val
        .pointer("/result/root_pane/pane_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            PatmatError::new(
                ErrorCode::HostUnsupported,
                "herdr tab create response missing result.root_pane.pane_id",
            )
            .with_stage("dsh")
            .with_host("herdr")
        })?
        .to_string();
    Ok((tab_id, pane_id))
}

#[allow(clippy::too_many_arguments)]
fn close_herdr_pane_or_tab_checked(
    state: &DaemonState,
    endpoint: &str,
    expected_host_gen: &str,
    pane_id: &str,
    tab_id: Option<&str>,
    expected_wrapper_pid: u32,
    expected_dsh_pid: u32,
    limiter: &SubprocessLimiter,
) -> bool {
    let Some(bin) = state.exec_env.herdr_bin.as_ref() else {
        return false;
    };
    // Wait briefly for `dsh-bridge` to finish exiting before closing the pane/tab.
    let deadline = Instant::now() + Duration::from_millis(400);
    while (is_pid_alive(expected_wrapper_pid) || is_pid_alive(expected_dsh_pid))
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(20));
    }

    // Re-check pane is NOT running an unrelated replacement process!
    if let Ok(probe) = probe_host_terminal(
        state,
        HostKind::Herdr,
        endpoint,
        expected_host_gen,
        pane_id,
        &[],
        limiter,
    ) {
        if probe.host_generation != expected_host_gen {
            return false;
        }
        let fg_is_shell = probe.foreground_name.as_deref().is_none_or(is_shell_name);
        let has_unrelated_fg = !fg_is_shell
            && probe.foreground_pids.iter().any(|&pid| {
                pid != expected_wrapper_pid
                    && pid != expected_dsh_pid
                    && !patmat_host::process::is_process_descendant(
                        expected_wrapper_pid as i32,
                        pid as i32,
                    )
            });
        if has_unrelated_fg {
            return false;
        }
    }

    let mut extra: Vec<(&str, &str)> = Vec::new();
    if !endpoint.is_empty() && endpoint != "default" {
        extra.push(("HERDR_SOCKET_PATH", endpoint));
    }
    if let Some(tid) = tab_id {
        if let Ok(o) = run_host_command(
            bin,
            &["tab", "close", tid],
            &state.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            limiter,
        ) {
            if o.status == Some(0) {
                return true;
            }
        }
    }
    run_host_command(
        bin,
        &["pane", "close", pane_id],
        &state.exec_env,
        &extra,
        None,
        INSPECT_TIMEOUT,
        limiter,
    )
    .is_ok_and(|o| o.status == Some(0))
}

#[allow(clippy::too_many_arguments)]
fn launch_bridge_in_herdr_pane(
    state: &DaemonState,
    endpoint: &str,
    pane_id: &str,
    patmat_exe: &Path,
    attach_sock: &Path,
    reattach_sock: Option<&Path>,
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
    if let Some(rs) = reattach_sock {
        cmd_parts.push("--reattach-socket".to_string());
        cmd_parts.push(sh_quote(&rs.to_string_lossy()));
    }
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

struct HcLaunchedTerminal {
    pane_id: String,
    terminal_pid: Option<u32>,
    terminal_start_us: Option<u64>,
}

/// Explicit internal observation for an `hc` core incarnation (S2 + P5).
/// Replaces ambiguous `Option<String>` in both daemon and selftest coordinator security decisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HcCoreObservation {
    Verified(String),
    Replaced,
    /// Reserved for explicit, unambiguous host-level proof that the original core has exited;
    /// current `hc server status` offers no such proof, so failures stay `Unverified`.
    #[allow(dead_code)]
    ConfirmedGone,
    Unverified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HcCoreProbeResult {
    pub(crate) observation: HcCoreObservation,
    pub(crate) detail: Option<String>,
}

/// Kernel process observation distinguishing confirmed `ESRCH` exit from query failures (S2 + P5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProcessIdentityObservation {
    SameProcessAlive,
    ReplacedOrReused,
    ConfirmedExited,
    Unverified,
}

/// Outcome of verifying `hc get` observed PIDs against expected `(pid, start_us)` tuples.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HcTerminalProcessMatch {
    MatchedAlive,
    MatchedFinishedExited,
    LiveProcessExitedRace,
    Refused(String),
}

/// Reject missing, empty, or `"unknown"` sentinel `hc` core IDs uniformly (S2 + P5).
pub(crate) fn valid_hc_core_id(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
}

/// Verify a recorded `"sock:<dev>:<ino>"` endpoint generation against live filesystem metadata.
/// Returns `Some(HcCoreProbeResult)` when a concrete socket endpoint has a non-`"sock:"`
/// generation or when the socket is missing, replaced, symlinked, or uninspectable; returns
/// `None` when verified (or when `endpoint` is empty/`"default"` or `expected_socket_gen` is
/// `None`).
pub(crate) fn verify_socket_incarnation(
    endpoint: &str,
    expected_socket_gen: Option<&str>,
) -> Option<HcCoreProbeResult> {
    if endpoint.is_empty() || endpoint == "default" {
        return None;
    }
    let expected_sock = expected_socket_gen?;
    if !expected_sock.starts_with("sock:") {
        return Some(HcCoreProbeResult {
            observation: HcCoreObservation::Unverified,
            detail: Some(format!(
                "unverified host socket generation for {endpoint} (expected sock:<dev>:<ino>, got {expected_sock:?})"
            )),
        });
    }
    match fs::symlink_metadata(endpoint) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Some(HcCoreProbeResult {
                    observation: HcCoreObservation::Replaced,
                    detail: Some(format!("host socket path replaced by symlink ({endpoint})")),
                });
            }
            #[cfg(unix)]
            let live_sock_gen = format!("sock:{}:{}", meta.dev(), meta.ino());
            #[cfg(not(unix))]
            let live_sock_gen = patmat_host::process::endpoint_generation(endpoint);
            if live_sock_gen != expected_sock {
                return Some(HcCoreProbeResult {
                    observation: HcCoreObservation::Replaced,
                    detail: Some(format!(
                        "socket generation changed ({expected_sock} -> {live_sock_gen})"
                    )),
                });
            }
            None
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(HcCoreProbeResult {
            observation: HcCoreObservation::Unverified,
            detail: Some(format!(
                "expected host socket disappeared ({endpoint}, expected {expected_sock})"
            )),
        }),
        Err(e) => Some(HcCoreProbeResult {
            observation: HcCoreObservation::Unverified,
            detail: Some(format!("cannot inspect host socket {endpoint}: {e}")),
        }),
    }
}

/// Parse `/core/id` from `hc server status --json`, rejecting invalid JSON, empty strings, and `"unknown"`.
pub(crate) fn parse_hc_core_status_json(stdout: &str) -> Result<String, String> {
    let val: Value = serde_json::from_str(stdout.trim())
        .map_err(|e| format!("hc server status returned malformed JSON: {e}"))?;
    valid_hc_core_id(val.pointer("/core/id").and_then(Value::as_str))
        .map(str::to_string)
        .ok_or_else(|| "hc server status missing valid /core/id (empty or unknown)".to_string())
}

/// Returns `true` ONLY when `hc` returned a structured JSON `not_found` error (NEVER matches broad
/// free-text substrings like `"socket not found"` or `"hc not found"`!).
pub(crate) fn is_structured_hc_not_found(stdout: &str, stderr: &str) -> bool {
    for raw in [stderr, stdout] {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if let Some(err) = v.get("error") {
                if err.as_str() == Some("not_found")
                    || err.get("kind").and_then(Value::as_str) == Some("not_found")
                    || err.get("code").and_then(Value::as_str) == Some("not_found")
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Returns `true` ONLY when `hc kill` returned a structured JSON `not_found` / `finished` error.
pub(crate) fn is_structured_hc_already_finished(stdout: &str, stderr: &str) -> bool {
    for raw in [stderr, stdout] {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if let Some(err) = v.get("error") {
                let kind = err
                    .as_str()
                    .or_else(|| err.get("kind").and_then(Value::as_str))
                    .or_else(|| err.get("code").and_then(Value::as_str));
                if matches!(kind, Some("not_found" | "finished" | "already_finished")) {
                    return true;
                }
            }
        }
    }
    false
}

/// Inspect kernel identity of `pid` against `expected_start_us` without treating
/// `process_start_time_and_ppid() == None` alone as confirmed process exit.
pub(crate) fn observe_process_identity(
    pid: u32,
    expected_start_us: u64,
) -> ProcessIdentityObservation {
    if pid == 0 || pid > i32::MAX as u32 {
        return ProcessIdentityObservation::Unverified;
    }
    if let Some((cur_start, _)) = process_start_time_and_ppid(pid as i32) {
        return if cur_start == expected_start_us {
            ProcessIdentityObservation::SameProcessAlive
        } else {
            ProcessIdentityObservation::ReplacedOrReused
        };
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            ProcessIdentityObservation::ConfirmedExited
        } else {
            ProcessIdentityObservation::Unverified
        }
    }
    #[cfg(not(unix))]
    {
        if !crate::service::is_pid_alive(pid) {
            ProcessIdentityObservation::ConfirmedExited
        } else {
            ProcessIdentityObservation::Unverified
        }
    }
}

/// Verify observed PIDs from `hc get --json` against expected `(pid, start_us)` identities,
/// failing closed on missing PIDs, replaced processes, PID reuse, or unverified kernel identity.
pub(crate) fn verify_hc_terminal_process_identity(
    pane_id: &str,
    observed_pids: &[u32],
    expected_processes: &[(u32, Option<u64>)],
    is_live: bool,
) -> HcTerminalProcessMatch {
    if expected_processes.is_empty() {
        return HcTerminalProcessMatch::Refused(format!(
            "expected process pid missing for hc terminal {pane_id}"
        ));
    }
    let exp_pids: Vec<u32> = expected_processes.iter().map(|(p, _)| *p).collect();
    if observed_pids.is_empty() {
        return HcTerminalProcessMatch::Refused(format!(
            "hc get response missing process pid (expected {exp_pids:?})"
        ));
    }

    let mut found_finished_exited = false;
    let mut found_live_exited_race = false;
    let mut reused_err: Option<String> = None;
    let mut unverified_err: Option<String> = None;

    for &(exp_pid, exp_start_opt) in expected_processes {
        for &obs in observed_pids {
            if obs == exp_pid {
                if let Some(exp_start) = exp_start_opt {
                    match observe_process_identity(obs, exp_start) {
                        ProcessIdentityObservation::SameProcessAlive => {
                            return HcTerminalProcessMatch::MatchedAlive;
                        }
                        ProcessIdentityObservation::ConfirmedExited => {
                            if !is_live {
                                found_finished_exited = true;
                            } else {
                                found_live_exited_race = true;
                            }
                        }
                        ProcessIdentityObservation::ReplacedOrReused => {
                            reused_err = Some(format!(
                                "terminal process pid {obs} was reused (start time changed)"
                            ));
                        }
                        ProcessIdentityObservation::Unverified => {
                            unverified_err = Some(format!(
                                "cannot verify kernel identity of terminal pid {obs}"
                            ));
                        }
                    }
                } else {
                    unverified_err = Some(format!(
                        "expected process start time missing for terminal pid {obs}"
                    ));
                }
            } else if patmat_host::process::is_process_descendant(obs as i32, exp_pid as i32)
                || patmat_host::process::is_process_descendant(exp_pid as i32, obs as i32)
            {
                if let Some(exp_start) = exp_start_opt {
                    match observe_process_identity(exp_pid, exp_start) {
                        ProcessIdentityObservation::SameProcessAlive => {
                            return HcTerminalProcessMatch::MatchedAlive;
                        }
                        ProcessIdentityObservation::ReplacedOrReused => {
                            reused_err = Some(format!(
                                "terminal ancestor/descendant pid {exp_pid} was reused (start time changed)"
                            ));
                        }
                        ProcessIdentityObservation::ConfirmedExited
                        | ProcessIdentityObservation::Unverified => {
                            unverified_err = Some(format!(
                                "cannot verify kernel identity of related pid {exp_pid}"
                            ));
                        }
                    }
                } else {
                    unverified_err = Some(format!(
                        "expected process start time missing for related pid {exp_pid}"
                    ));
                }
            }
        }
    }

    if found_finished_exited {
        return HcTerminalProcessMatch::MatchedFinishedExited;
    }
    if found_live_exited_race {
        return HcTerminalProcessMatch::LiveProcessExitedRace;
    }
    if let Some(err) = reused_err {
        return HcTerminalProcessMatch::Refused(err);
    }
    if let Some(err) = unverified_err {
        return HcTerminalProcessMatch::Refused(err);
    }
    HcTerminalProcessMatch::Refused(format!(
        "terminal process replaced (expected {exp_pids:?}, observed {observed_pids:?})"
    ))
}

/// Probe `hc` core incarnation against `expected_core_id` and optional socket generation within a
/// single bounded retry budget, returning an explicit [`HcCoreObservation`] (S2 + P5).
pub(crate) fn probe_hc_core_observation_with_runner<F>(
    endpoint: &str,
    expected_socket_gen: Option<&str>,
    expected_core_id: Option<&str>,
    mut run_status: F,
) -> HcCoreProbeResult
where
    F: FnMut(Duration) -> Result<(Option<i32>, String, String), String>,
{
    let Some(expected_id) = valid_hc_core_id(expected_core_id) else {
        return HcCoreProbeResult {
            observation: HcCoreObservation::Unverified,
            detail: Some("expected hc core_id is missing or unknown".to_string()),
        };
    };

    if let Some(sock_fail) = verify_socket_incarnation(endpoint, expected_socket_gen) {
        return sock_fail;
    }

    let deadline = Instant::now() + HC_CORE_STATUS_BUDGET;
    let mut last_err = "hc server status did not return a verified core id".to_string();

    for attempt in 0..HC_CORE_STATUS_MAX_ATTEMPTS {
        if attempt > 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            thread::sleep(HC_CORE_STATUS_RETRY_DELAY.min(rem));
            if let Some(sock_fail) = verify_socket_incarnation(endpoint, expected_socket_gen) {
                return sock_fail;
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let attempt_timeout = rem.min(HC_CORE_STATUS_ATTEMPT_TIMEOUT);
        match run_status(attempt_timeout) {
            Ok((Some(0), stdout, _stderr)) => match parse_hc_core_status_json(&stdout) {
                Ok(live_id) => {
                    if live_id == expected_id {
                        if let Some(sock_fail) =
                            verify_socket_incarnation(endpoint, expected_socket_gen)
                        {
                            return sock_fail;
                        }
                        return HcCoreProbeResult {
                            observation: HcCoreObservation::Verified(live_id),
                            detail: None,
                        };
                    }
                    return HcCoreProbeResult {
                        observation: HcCoreObservation::Replaced,
                        detail: Some(format!(
                            "core generation changed ({expected_id} -> {live_id})"
                        )),
                    };
                }
                Err(parse_err) => {
                    last_err = parse_err;
                }
            },
            Ok((status, _stdout, stderr)) => {
                let trimmed = stderr.trim();
                last_err = if trimmed.is_empty() {
                    format!("hc server status exited with status {status:?}")
                } else {
                    format!("hc server status failed (exit {status:?}): {trimmed}")
                };
            }
            Err(err) => {
                last_err = format!("hc server status invocation failed: {err}");
            }
        }
    }

    HcCoreProbeResult {
        observation: HcCoreObservation::Unverified,
        detail: Some(last_err),
    }
}

fn probe_hc_core_observation(
    state: &DaemonState,
    endpoint: &str,
    expected_socket_gen: Option<&str>,
    expected_core_id: Option<&str>,
    hc_env: &[(String, String)],
    limiter: &SubprocessLimiter,
) -> HcCoreProbeResult {
    let Some(bin) = state.exec_env.hc_bin.as_ref() else {
        return HcCoreProbeResult {
            observation: HcCoreObservation::Unverified,
            detail: Some("hc binary not found".to_string()),
        };
    };
    let mut extra: Vec<(&str, &str)> = Vec::new();
    if !endpoint.is_empty() && endpoint != "default" {
        extra.push(("HC_TERMINAL_SOCKET", endpoint));
        extra.push(("HC_SOCKET", endpoint));
    }
    for (k, v) in hc_env {
        extra.push((k.as_str(), v.as_str()));
    }
    probe_hc_core_observation_with_runner(
        endpoint,
        expected_socket_gen,
        expected_core_id,
        |timeout| {
            run_host_command(
                bin,
                &["server", "status", "--json"],
                &state.exec_env,
                &extra,
                None,
                timeout,
                limiter,
            )
            .map(|o| (o.status, o.stdout, o.stderr))
            .map_err(|e| e.message)
        },
    )
}

/// Extract a valid positive process PID from an `hc run --bg --json` or `hc get --json` payload.
/// Prefers top-level `/pid` (emitted by `hc 0.1.23` `hc get --json`), falling back to
/// `/process/pid`, `/foreground/pid`, and `/program/pid`.
pub(crate) fn extract_hc_terminal_pid(val: &Value) -> Option<u32> {
    ["/pid", "/process/pid", "/foreground/pid", "/program/pid"]
        .iter()
        .find_map(|ptr| {
            val.pointer(ptr)
                .and_then(Value::as_u64)
                .filter(|&p| p > 0 && p <= i32::MAX as u64)
                .map(|p| p as u32)
        })
}

/// Outcome of inspecting a single `hc get --json <addr>` payload for live PID backfill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HcGetBackfillPayload {
    /// Strict `address == expected_addr`, `state == "live"`, and a valid positive PID was extracted.
    LivePid(u32),
    /// Strict `address == expected_addr` and `state == "live"`, but no valid PID is present yet.
    LiveMissingPid,
    /// Payload rejected (missing/non-string/mismatched `address` or `state != "live"`).
    Rejected,
}

/// Strictly validate an `hc get --json <addr>` payload for PID backfill:
/// - Fails closed unless `"address"` is a JSON string equal to `expected_addr`.
/// - Fails closed unless `"state"` is `"live"` strictly BEFORE extracting any PID (preventing
///   PID-reuse races where `process_start_time_and_ppid` would inspect a recycled OS PID after
///   `hc` reaped a `"finished"` terminal).
/// - Extracts a valid positive PID via [`extract_hc_terminal_pid`].
pub(crate) fn inspect_hc_get_payload_for_pid_backfill(
    val: &Value,
    expected_addr: &str,
) -> HcGetBackfillPayload {
    if val.get("address").and_then(Value::as_str) != Some(expected_addr) {
        return HcGetBackfillPayload::Rejected;
    }
    if val.get("state").and_then(Value::as_str) != Some("live") {
        return HcGetBackfillPayload::Rejected;
    }
    match extract_hc_terminal_pid(val) {
        Some(pid) => HcGetBackfillPayload::LivePid(pid),
        None => HcGetBackfillPayload::LiveMissingPid,
    }
}

/// Outcome of verifying a single `hc get --json <addr>` response for PID backfill,
/// bracketed by pre-`hc get` socket incarnation verification and post-`hc get` core verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HcBackfillSingleResponse {
    /// Socket and core incarnation verified around `hc get`; `(pid, start_us)` is safe to persist.
    Verified { pid: u32, start_us: Option<u64> },
    /// Payload has strict matching `address` and `state == "live"` but no PID yet.
    PendingPid,
    /// Payload itself was rejected (missing/non-string/mismatched `address` or `state != "live"`).
    PayloadRejected,
    /// Pre-`hc get` socket check or post-`hc get` core identity check failed.
    CoreOrSocketRejected,
}

/// Verify a single `hc get --json <addr>` payload for PID backfill:
/// 1. Requires `pre_get_socket_ok` (socket incarnation verified immediately BEFORE `hc get`),
/// 2. Requires valid `expected_core_id`,
/// 3. Strictly validates `address == expected_addr`, `state == "live"`, and positive PID via
///    [`inspect_hc_get_payload_for_pid_backfill`] BEFORE calling `process_start_time_and_ppid`,
/// 4. Immediately captures kernel `process_start_time_and_ppid(pid)`,
/// 5. Post-verifies socket incarnation and core ID via [`probe_hc_core_observation_with_runner`].
pub(crate) fn verify_hc_get_backfill_response_with_runner<FStatus>(
    pre_get_socket_ok: bool,
    val: &Value,
    expected_addr: &str,
    endpoint: &str,
    expected_socket_gen: Option<&str>,
    expected_core_id: Option<&str>,
    run_status: FStatus,
) -> HcBackfillSingleResponse
where
    FStatus: FnMut(Duration) -> Result<(Option<i32>, String, String), String>,
{
    if !pre_get_socket_ok {
        return HcBackfillSingleResponse::CoreOrSocketRejected;
    }
    let Some(expected_id) = valid_hc_core_id(expected_core_id) else {
        return HcBackfillSingleResponse::CoreOrSocketRejected;
    };
    let pid = match inspect_hc_get_payload_for_pid_backfill(val, expected_addr) {
        HcGetBackfillPayload::LivePid(pid) => pid,
        HcGetBackfillPayload::LiveMissingPid => return HcBackfillSingleResponse::PendingPid,
        HcGetBackfillPayload::Rejected => return HcBackfillSingleResponse::PayloadRejected,
    };
    let start_us = process_start_time_and_ppid(pid as i32).map(|(st, _)| st);
    let core_probe = probe_hc_core_observation_with_runner(
        endpoint,
        expected_socket_gen,
        Some(expected_id),
        run_status,
    );
    match core_probe.observation {
        HcCoreObservation::Verified(live_id) if live_id == expected_id => {
            HcBackfillSingleResponse::Verified { pid, start_us }
        }
        _ => HcBackfillSingleResponse::CoreOrSocketRejected,
    }
}

/// Backfill `(process_pid, process_start_us)` from `hc get --json <pane_id>` when
/// `hc run --bg --json` omits `"pid"` (real `hc 0.1.23` contract).
///
/// Fails closed (returns `(None, None)`) unless:
/// 1. `expected_core_id` is valid (non-empty, not `"unknown"`),
/// 2. socket incarnation stays unchanged before & after probing,
/// 3. `hc get --json <pane_id>` exits 0 with valid JSON, strict string `address == pane_id`,
///    `state == "live"`, and a valid positive PID (retrying briefly while `state == "live"` if
///    `pid` is momentarily absent),
/// 4. core identity is verified via `probe_hc_core_observation_with_runner` as
///    `HcCoreObservation::Verified(live_id)` matching `expected_core_id`.
///
/// Immediately captures kernel `process_start_time_and_ppid(pid)` so later fail-closed cleanup
/// verifies both PID and start time without weakening `verify_hc_terminal_process_identity`.
pub(crate) fn backfill_hc_terminal_process_identity_with_runner<FGet, FStatus>(
    endpoint: &str,
    expected_socket_gen: Option<&str>,
    expected_core_id: Option<&str>,
    pane_id: &str,
    mut run_get: FGet,
    run_status: FStatus,
) -> (Option<u32>, Option<u64>)
where
    FGet: FnMut(Duration) -> Result<(Option<i32>, String, String), String>,
    FStatus: FnMut(Duration) -> Result<(Option<i32>, String, String), String>,
{
    let Some(expected_id) = valid_hc_core_id(expected_core_id) else {
        return (None, None);
    };
    if verify_socket_incarnation(endpoint, expected_socket_gen).is_some() {
        return (None, None);
    }

    let deadline = Instant::now() + HC_TERMINAL_PID_BACKFILL_BUDGET;
    let mut observed_val: Option<Value> = None;

    for attempt in 0..HC_TERMINAL_PID_BACKFILL_MAX_ATTEMPTS {
        if attempt > 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            thread::sleep(HC_TERMINAL_PID_BACKFILL_RETRY_DELAY.min(rem));
            if verify_socket_incarnation(endpoint, expected_socket_gen).is_some() {
                return (None, None);
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let attempt_timeout = rem.min(HC_TERMINAL_PID_BACKFILL_ATTEMPT_TIMEOUT);
        match run_get(attempt_timeout) {
            Ok((Some(0), stdout, _stderr)) => {
                let Ok(val) = serde_json::from_str::<Value>(stdout.trim()) else {
                    return (None, None);
                };
                match inspect_hc_get_payload_for_pid_backfill(&val, pane_id) {
                    HcGetBackfillPayload::LivePid(_) => {
                        observed_val = Some(val);
                        break;
                    }
                    HcGetBackfillPayload::LiveMissingPid => {
                        // Terminal is live with matching address; retry briefly for PID.
                    }
                    HcGetBackfillPayload::Rejected => {
                        return (None, None);
                    }
                }
            }
            Ok(_) | Err(_) => {
                return (None, None);
            }
        }
    }

    let Some(val) = observed_val else {
        return (None, None);
    };

    match verify_hc_get_backfill_response_with_runner(
        true,
        &val,
        pane_id,
        endpoint,
        expected_socket_gen,
        Some(expected_id),
        run_status,
    ) {
        HcBackfillSingleResponse::Verified { pid, start_us } => (Some(pid), start_us),
        _ => (None, None),
    }
}

fn backfill_hc_terminal_process_identity(
    state: &DaemonState,
    endpoint: &str,
    expected_socket_gen: Option<&str>,
    expected_core_id: Option<&str>,
    pane_id: &str,
    hc_env: &[(String, String)],
    limiter: &SubprocessLimiter,
) -> (Option<u32>, Option<u64>) {
    let Some(bin) = state.exec_env.hc_bin.as_ref() else {
        return (None, None);
    };
    let mut extra: Vec<(&str, &str)> = Vec::new();
    if !endpoint.is_empty() && endpoint != "default" {
        extra.push(("HC_TERMINAL_SOCKET", endpoint));
        extra.push(("HC_SOCKET", endpoint));
    }
    for (k, v) in hc_env {
        extra.push((k.as_str(), v.as_str()));
    }
    backfill_hc_terminal_process_identity_with_runner(
        endpoint,
        expected_socket_gen,
        expected_core_id,
        pane_id,
        |timeout| {
            run_host_command(
                bin,
                &["get", "--json", pane_id],
                &state.exec_env,
                &extra,
                None,
                timeout,
                limiter,
            )
            .map(|o| (o.status, o.stdout, o.stderr))
            .map_err(|e| e.message)
        },
        |timeout| {
            run_host_command(
                bin,
                &["server", "status", "--json"],
                &state.exec_env,
                &extra,
                None,
                timeout,
                limiter,
            )
            .map(|o| (o.status, o.stdout, o.stderr))
            .map_err(|e| e.message)
        },
    )
}

/// Obtain a trustworthy initial `hc` core ID BEFORE creating a new `hc` terminal when caller did
/// not supply `hc_core_id`. Fails closed on missing binary, status failure, invalid JSON, empty ID,
/// or `"unknown"` sentinel (S2 + P5).
fn probe_hc_core_id_fresh(
    state: &DaemonState,
    endpoint: &str,
    expected_socket_gen: Option<&str>,
    hc_env: &[(String, String)],
    limiter: &SubprocessLimiter,
) -> Result<String, PatmatError> {
    let bin = state.exec_env.hc_bin.as_ref().ok_or_else(|| {
        PatmatError::new(
            ErrorCode::HostUnavailable,
            "refused hc dsh launch: hc binary not found",
        )
        .with_stage("dsh")
        .with_host("hc")
    })?;
    if let Some(sock_fail) = verify_socket_incarnation(endpoint, expected_socket_gen) {
        return Err(PatmatError::new(
            if sock_fail.observation == HcCoreObservation::Replaced {
                ErrorCode::StaleInstance
            } else {
                ErrorCode::IdentityUnverified
            },
            format!(
                "refused hc dsh launch before terminal creation: {}",
                sock_fail
                    .detail
                    .unwrap_or_else(|| "unable to verify hc socket incarnation".into())
            ),
        )
        .with_stage("dsh")
        .with_host("hc"));
    }
    let mut extra: Vec<(&str, &str)> = Vec::new();
    if !endpoint.is_empty() && endpoint != "default" {
        extra.push(("HC_TERMINAL_SOCKET", endpoint));
        extra.push(("HC_SOCKET", endpoint));
    }
    for (k, v) in hc_env {
        extra.push((k.as_str(), v.as_str()));
    }

    let deadline = Instant::now() + HC_CORE_STATUS_BUDGET;
    let mut last_err = "hc server status did not return a valid /core/id".to_string();
    for attempt in 0..HC_CORE_STATUS_MAX_ATTEMPTS {
        if attempt > 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            thread::sleep(HC_CORE_STATUS_RETRY_DELAY.min(rem));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let timeout = rem.min(HC_CORE_STATUS_ATTEMPT_TIMEOUT);
        match run_host_command(
            bin,
            &["server", "status", "--json"],
            &state.exec_env,
            &extra,
            None,
            timeout,
            limiter,
        ) {
            Ok(out) if out.status == Some(0) => match parse_hc_core_status_json(&out.stdout) {
                Ok(id) => return Ok(id),
                Err(e) => last_err = e,
            },
            Ok(out) => {
                let trimmed = out.stderr.trim();
                last_err = if trimmed.is_empty() {
                    format!("hc server status exited with status {:?}", out.status)
                } else {
                    format!("hc server status failed (exit {:?}): {trimmed}", out.status)
                };
            }
            Err(e) => last_err = e.message,
        }
    }

    Err(PatmatError::new(
        ErrorCode::IdentityUnverified,
        format!("refused hc dsh launch: unable to obtain trustworthy hc core_id ({last_err})"),
    )
    .with_stage("dsh")
    .with_host("hc"))
}

/// Build a `dsh`-stage filesystem error, attaching `host` only when one is known (the
/// terminal-hosted `dsh-bridge` has no daemon-side host binding).
fn dsh_fs_error(
    code: ErrorCode,
    message: impl Into<String>,
    host: Option<HostKind>,
) -> PatmatError {
    attach_optional_host(PatmatError::new(code, message).with_stage("dsh"), host)
}

fn attach_optional_host(err: PatmatError, host: Option<HostKind>) -> PatmatError {
    match host {
        Some(h) => err.with_host(h.as_str()),
        None => err,
    }
}

#[cfg(unix)]
fn validate_private_non_symlink_dir_metadata(
    path: &Path,
    meta: &fs::Metadata,
    label: &str,
    host: Option<HostKind>,
    expected_uid: u32,
) -> Result<(), PatmatError> {
    if meta.file_type().is_symlink() {
        return Err(dsh_fs_error(
            ErrorCode::AuthDenied,
            format!(
                "{label} must not be or traverse a symlink: {}",
                path.display()
            ),
            host,
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(dsh_fs_error(
            ErrorCode::InvalidArgument,
            format!("{label} path is not a directory: {}", path.display()),
            host,
        ));
    }
    if meta.uid() != expected_uid {
        return Err(dsh_fs_error(
            ErrorCode::AuthDenied,
            format!(
                "{label} directory {} is owned by uid {}, expected {expected_uid}",
                path.display(),
                meta.uid()
            ),
            host,
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(dsh_fs_error(
            ErrorCode::AuthDenied,
            format!(
                "{label} directory {} has insecure permissions (mode {mode:04o}); owner-only 0700 required",
                path.display()
            ),
            host,
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_no_ancestor_symlink(
    existing: &Path,
    requested: &Path,
    label: &str,
    host: Option<HostKind>,
) -> Result<(), PatmatError> {
    let expected = auth::normalize_system_prefix_path(existing).ok_or_else(|| {
        dsh_fs_error(
            ErrorCode::AuthDenied,
            format!(
                "{label} must not contain '..' path traversal: {}",
                requested.display()
            ),
            host,
        )
    })?;
    let canon = fs::canonicalize(existing).map_err(|e| {
        dsh_fs_error(
            ErrorCode::AuthDenied,
            format!("cannot canonicalize {label} ({}): {e}", existing.display()),
            host,
        )
    })?;
    if canon != expected {
        return Err(dsh_fs_error(
            ErrorCode::AuthDenied,
            format!(
                "{label} must not be or traverse a symlink: {}",
                requested.display()
            ),
            host,
        ));
    }
    Ok(())
}

/// Create or verify a private (`0700`) non-symlink directory owned by `expected_uid`, rejecting
/// any live or dangling symlink at the target or along any ancestor (including existing
/// intermediate symlink ancestors), rejecting insecure permissions or wrong ownership without
/// auto-`chmod` of pre-existing directories, and propagating every creation / permission error
/// (F3 + S2 + FIX-28). Missing components are created one at a time (never a recursive
/// `create_dir_all`), protected on a no-follow handle, and on any failure ONLY the components
/// newly created by this call whose identity still matches are rolled back.
pub(crate) fn ensure_private_non_symlink_dir(
    path: &Path,
    label: &str,
    host: HostKind,
    expected_uid: u32,
) -> Result<(), PatmatError> {
    let mut ops = native_private_fs(Some(host), expected_uid);
    ops.ensure_private_dir_layer(path, label).map(|_| ())
}

// =============================================================================
// FIX-28: fail-closed private directory layers, managed plugin artifacts, and identity-matched
// rollback shared by the Daemon-side launch paths and the terminal-hosted `dsh-bridge`.
// =============================================================================

/// Kind of filesystem object newly created by [`PrivateFsOps`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrivateObjectKind {
    Directory,
    RegularFile,
}

/// Stable kernel identity pinned right after creation so rollback NEVER removes a pre-existing
/// or swapped object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrivateObjectId {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    #[cfg(windows)]
    Windows(patmat_core::windows_file_identity::WindowsFileIdentity),
}

/// A filesystem object newly created by this process (eligible for identity-matched rollback).
#[derive(Clone, Debug, PartialEq, Eq)]
struct CreatedPrivateObject {
    path: PathBuf,
    kind: PrivateObjectKind,
    id: PrivateObjectId,
}

/// Cross-platform seam for every private filesystem mutation performed before a `dsh` child
/// process may be spawned (Unix: no-follow handles + `fchmod`; Windows: FIX-21
/// `patmat::sys_windows` handle-bound owner-only DACL entrypoints).
trait PrivateFsOps {
    /// Ensure `path` is an owner-only, non-symlink private directory. Returns the components newly
    /// created by this call (top-down). On error, every component created by this call has already
    /// been rolled back (identity-matched) and nothing pre-existing was modified.
    fn ensure_private_dir_layer(
        &mut self,
        path: &Path,
        label: &str,
    ) -> Result<Vec<CreatedPrivateObject>, PatmatError>;

    /// Exclusively create a brand-new owner-only file holding exactly `content`, or accept an
    /// already-present owner-only regular file whose content is byte-identical (a managed artifact
    /// from an earlier provisioning). NEVER removes, truncates, or overwrites any pre-existing
    /// object. Returns `Some` only when the file was newly created by this call.
    fn write_managed_private_file(
        &mut self,
        path: &Path,
        content: &[u8],
    ) -> Result<Option<CreatedPrivateObject>, PatmatError>;

    /// Remove `obj` strictly when the object currently at its path still has the pinned identity
    /// and kind (directories only when empty). Returns `true` when removed.
    fn remove_if_identity_matches(&mut self, obj: &CreatedPrivateObject) -> bool;
}

/// Roll back newly created objects in reverse creation order (identity-matched only).
fn rollback_created_private_objects<O: PrivateFsOps>(
    ops: &mut O,
    created: Vec<CreatedPrivateObject>,
) {
    for obj in created.into_iter().rev() {
        let _ = ops.remove_if_identity_matches(&obj);
    }
}

/// Result of the read-only pre-creation probe of one private directory layer (Unix).
#[cfg(unix)]
enum PrivateDirLayerProbe {
    /// The leaf already exists and passed full type/owner/permission/symlink verification.
    Existing,
    /// The leaf is missing; these components (top-down) must be created.
    Missing(Vec<PathBuf>),
}

#[cfg(unix)]
fn probe_private_dir_layer(
    path: &Path,
    label: &str,
    host: Option<HostKind>,
    expected_uid: u32,
) -> Result<PrivateDirLayerProbe, PatmatError> {
    if !path.is_absolute() {
        return Err(dsh_fs_error(
            ErrorCode::InvalidArgument,
            format!("{label} must be an absolute path: {}", path.display()),
            host,
        ));
    }
    if auth::normalize_system_prefix_path(path).is_none() {
        return Err(dsh_fs_error(
            ErrorCode::AuthDenied,
            format!(
                "{label} must not contain '..' path traversal: {}",
                path.display()
            ),
            host,
        ));
    }

    let symlink_err = || {
        dsh_fs_error(
            ErrorCode::AuthDenied,
            format!(
                "{label} must not be or traverse a symlink: {}",
                path.display()
            ),
            host,
        )
    };
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur = path;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(symlink_err());
                }
                verify_no_ancestor_symlink(cur, path, label, host)?;
                if cur == path {
                    validate_private_non_symlink_dir_metadata(
                        path,
                        &meta,
                        label,
                        host,
                        expected_uid,
                    )?;
                    return Ok(PrivateDirLayerProbe::Existing);
                }
                if !meta.file_type().is_dir() {
                    return Err(dsh_fs_error(
                        ErrorCode::InvalidArgument,
                        format!("{label} path is not a directory: {}", cur.display()),
                        host,
                    ));
                }
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                let Some(parent) = cur.parent() else {
                    return Err(dsh_fs_error(
                        ErrorCode::AuthDenied,
                        format!(
                            "{label} has no verifiable parent directory: {}",
                            path.display()
                        ),
                        host,
                    ));
                };
                cur = parent;
            }
            Err(e) => {
                return Err(dsh_fs_error(
                    ErrorCode::AuthDenied,
                    format!("cannot inspect {label} ({}): {e}", cur.display()),
                    host,
                ));
            }
        }
    }
    missing.reverse();
    Ok(PrivateDirLayerProbe::Missing(missing))
}

#[cfg(unix)]
fn post_validate_private_dir_layer(
    path: &Path,
    label: &str,
    host: Option<HostKind>,
    expected_uid: u32,
) -> Result<(), PatmatError> {
    let post_meta = fs::symlink_metadata(path).map_err(|e| {
        dsh_fs_error(
            ErrorCode::AuthDenied,
            format!(
                "cannot verify created {label} directory {}: {e}",
                path.display()
            ),
            host,
        )
    })?;
    verify_no_ancestor_symlink(path, path, label, host)?;
    validate_private_non_symlink_dir_metadata(path, &post_meta, label, host, expected_uid)
}

fn refuse_unmanaged_object(path: &Path, why: &str, host: Option<HostKind>) -> PatmatError {
    dsh_fs_error(
        ErrorCode::AuthDenied,
        format!(
            "refusing to overwrite pre-existing unmanaged object at {} ({why}); it was preserved untouched",
            path.display()
        ),
        host,
    )
}

/// Raw Unix filesystem primitives used by [`UnixPrivateFs`] (fault-injection seam for tests).
#[cfg(unix)]
trait UnixFsPrims {
    /// Non-recursive `mkdir(path, 0700)`.
    fn mkdir_private(&mut self, path: &Path) -> io::Result<()>;
    /// `open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
    fn open_dir_no_follow(&mut self, path: &Path) -> io::Result<fs::File>;
    /// Handle-bound `fchmod(file, mode)`.
    fn set_mode(&mut self, file: &fs::File, path: &Path, mode: u32) -> io::Result<()>;
    /// `open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)`.
    fn create_file_exclusive(&mut self, path: &Path) -> io::Result<fs::File>;
    /// Write `content` fully and `fsync`.
    fn write_all(&mut self, file: &mut fs::File, path: &Path, content: &[u8]) -> io::Result<()>;
}

#[cfg(unix)]
struct RealUnixFsPrims;

#[cfg(unix)]
impl UnixFsPrims for RealUnixFsPrims {
    fn mkdir_private(&mut self, path: &Path) -> io::Result<()> {
        let mut db = DirBuilder::new();
        db.mode(0o700);
        db.create(path)
    }

    fn open_dir_no_follow(&mut self, path: &Path) -> io::Result<fs::File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }

    fn set_mode(&mut self, file: &fs::File, _path: &Path, mode: u32) -> io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(mode))
    }

    fn create_file_exclusive(&mut self, path: &Path) -> io::Result<fs::File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }

    fn write_all(&mut self, file: &mut fs::File, _path: &Path, content: &[u8]) -> io::Result<()> {
        file.write_all(content)?;
        file.sync_all()
    }
}

#[cfg(unix)]
fn unix_object_id(meta: &fs::Metadata) -> PrivateObjectId {
    PrivateObjectId::Unix {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

/// Unix [`PrivateFsOps`]: top-down `mkdir(0700)` + no-follow handle `fstat`/`fchmod`
/// verification, `O_EXCL | O_NOFOLLOW` managed files, and `(dev, ino)`-matched rollback.
#[cfg(unix)]
struct UnixPrivateFs<P: UnixFsPrims> {
    prims: P,
    host: Option<HostKind>,
    expected_uid: u32,
}

#[cfg(unix)]
impl<P: UnixFsPrims> UnixPrivateFs<P> {
    fn create_one_private_dir(
        &mut self,
        dir: &Path,
        label: &str,
        created: &mut Vec<CreatedPrivateObject>,
    ) -> Result<(), PatmatError> {
        match self.prims.mkdir_private(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                // Concurrently created by another actor: verify it exactly like any pre-existing
                // layer and NEVER record it as ours (so it is never rolled back).
                let meta = fs::symlink_metadata(dir).map_err(|e| {
                    dsh_fs_error(
                        ErrorCode::AuthDenied,
                        format!("cannot inspect {label} directory {}: {e}", dir.display()),
                        self.host,
                    )
                })?;
                return validate_private_non_symlink_dir_metadata(
                    dir,
                    &meta,
                    label,
                    self.host,
                    self.expected_uid,
                );
            }
            Err(e) => {
                return Err(dsh_fs_error(
                    ErrorCode::IpcError,
                    format!(
                        "failed to create isolated {label} directory {}: {e}",
                        dir.display()
                    ),
                    self.host,
                ));
            }
        }
        let meta = fs::symlink_metadata(dir).map_err(|e| {
            dsh_fs_error(
                ErrorCode::AuthDenied,
                format!(
                    "cannot verify created {label} directory {}: {e}",
                    dir.display()
                ),
                self.host,
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(dsh_fs_error(
                ErrorCode::AuthDenied,
                format!(
                    "newly created {label} directory {} was replaced by a non-directory",
                    dir.display()
                ),
                self.host,
            ));
        }
        let id = unix_object_id(&meta);
        created.push(CreatedPrivateObject {
            path: dir.to_path_buf(),
            kind: PrivateObjectKind::Directory,
            id,
        });
        self.protect_new_dir(dir, id, label)
    }

    fn protect_new_dir(
        &mut self,
        dir: &Path,
        id: PrivateObjectId,
        label: &str,
    ) -> Result<(), PatmatError> {
        let handle = self.prims.open_dir_no_follow(dir).map_err(|e| {
            dsh_fs_error(
                ErrorCode::AuthDenied,
                format!(
                    "cannot open newly created {label} directory {} without following symlinks: {e}",
                    dir.display()
                ),
                self.host,
            )
        })?;
        let host = self.host;
        let inspect = |handle: &fs::File| {
            handle.metadata().map_err(|e| {
                dsh_fs_error(
                    ErrorCode::AuthDenied,
                    format!(
                        "cannot inspect newly created {label} directory {}: {e}",
                        dir.display()
                    ),
                    host,
                )
            })
        };
        if unix_object_id(&inspect(&handle)?) != id {
            return Err(dsh_fs_error(
                ErrorCode::AuthDenied,
                format!(
                    "newly created {label} directory {} changed identity before protection",
                    dir.display()
                ),
                self.host,
            ));
        }
        self.prims.set_mode(&handle, dir, 0o700).map_err(|e| {
            dsh_fs_error(
                ErrorCode::IpcError,
                format!(
                    "failed to set owner-only 0700 permissions on isolated {label} directory {}: {e}",
                    dir.display()
                ),
                self.host,
            )
        })?;
        let meta = inspect(&handle)?;
        validate_private_non_symlink_dir_metadata(dir, &meta, label, self.host, self.expected_uid)
    }

    fn finish_new_managed_file(
        &mut self,
        file: &mut fs::File,
        path: &Path,
        content: &[u8],
        created_meta: &fs::Metadata,
    ) -> Result<(), PatmatError> {
        if !created_meta.file_type().is_file() || created_meta.uid() != self.expected_uid {
            return Err(dsh_fs_error(
                ErrorCode::AuthDenied,
                format!(
                    "newly created private file {} is not a regular file owned by the current user",
                    path.display()
                ),
                self.host,
            ));
        }
        self.prims.set_mode(file, path, 0o600).map_err(|e| {
            dsh_fs_error(
                ErrorCode::IpcError,
                format!(
                    "failed to set owner-only 0600 permissions on private file {}: {e}",
                    path.display()
                ),
                self.host,
            )
        })?;
        self.prims.write_all(file, path, content).map_err(|e| {
            dsh_fs_error(
                ErrorCode::InternalError,
                format!("failed writing private file {}: {e}", path.display()),
                self.host,
            )
        })?;
        let post = file.metadata().map_err(|e| {
            dsh_fs_error(
                ErrorCode::AuthDenied,
                format!("cannot verify private file {}: {e}", path.display()),
                self.host,
            )
        })?;
        if (post.permissions().mode() & 0o077) != 0 || post.len() != content.len() as u64 {
            return Err(dsh_fs_error(
                ErrorCode::AuthDenied,
                format!(
                    "private file {} failed post-write owner-only/size verification",
                    path.display()
                ),
                self.host,
            ));
        }
        Ok(())
    }
}

/// Verify a pre-existing object at a managed artifact path WITHOUT modifying it: it is accepted
/// only when it is an owner-only regular non-symlink file owned by `expected_uid` whose content is
/// byte-identical to `content`; anything else is refused and preserved untouched.
#[cfg(unix)]
fn verify_existing_managed_file_unix(
    path: &Path,
    content: &[u8],
    expected_uid: u32,
    host: Option<HostKind>,
) -> Result<(), PatmatError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                refuse_unmanaged_object(path, "symlink", host)
            } else {
                refuse_unmanaged_object(
                    path,
                    &format!("cannot open without following symlinks: {e}"),
                    host,
                )
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|e| refuse_unmanaged_object(path, &format!("cannot inspect: {e}"), host))?;
    if !meta.file_type().is_file() {
        return Err(refuse_unmanaged_object(path, "not a regular file", host));
    }
    if meta.uid() != expected_uid {
        return Err(refuse_unmanaged_object(
            path,
            "not owned by the current user",
            host,
        ));
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        return Err(refuse_unmanaged_object(
            path,
            "permissions are not owner-only",
            host,
        ));
    }
    let mismatch =
        || refuse_unmanaged_object(path, "content differs from the managed artifact", host);
    if meta.len() != content.len() as u64 {
        return Err(mismatch());
    }
    let mut existing = Vec::with_capacity(content.len());
    (&mut file)
        .take(content.len() as u64 + 1)
        .read_to_end(&mut existing)
        .map_err(|e| refuse_unmanaged_object(path, &format!("cannot read: {e}"), host))?;
    if existing != content {
        return Err(mismatch());
    }
    Ok(())
}

#[cfg(unix)]
fn remove_created_object_unix(obj: &CreatedPrivateObject) -> bool {
    let Ok(meta) = fs::symlink_metadata(&obj.path) else {
        return false;
    };
    if meta.file_type().is_symlink() || unix_object_id(&meta) != obj.id {
        return false;
    }
    match obj.kind {
        PrivateObjectKind::Directory if meta.file_type().is_dir() => {
            fs::remove_dir(&obj.path).is_ok()
        }
        PrivateObjectKind::RegularFile if meta.file_type().is_file() => {
            fs::remove_file(&obj.path).is_ok()
        }
        _ => false,
    }
}

#[cfg(unix)]
impl<P: UnixFsPrims> PrivateFsOps for UnixPrivateFs<P> {
    fn ensure_private_dir_layer(
        &mut self,
        path: &Path,
        label: &str,
    ) -> Result<Vec<CreatedPrivateObject>, PatmatError> {
        let missing = match probe_private_dir_layer(path, label, self.host, self.expected_uid)? {
            PrivateDirLayerProbe::Existing => return Ok(Vec::new()),
            PrivateDirLayerProbe::Missing(missing) => missing,
        };
        let mut created = Vec::new();
        for dir in &missing {
            if let Err(err) = self.create_one_private_dir(dir, label, &mut created) {
                rollback_created_private_objects(self, created);
                return Err(err);
            }
        }
        if let Err(err) = post_validate_private_dir_layer(path, label, self.host, self.expected_uid)
        {
            rollback_created_private_objects(self, created);
            return Err(err);
        }
        Ok(created)
    }

    fn write_managed_private_file(
        &mut self,
        path: &Path,
        content: &[u8],
    ) -> Result<Option<CreatedPrivateObject>, PatmatError> {
        let mut file = match self.prims.create_file_exclusive(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                verify_existing_managed_file_unix(path, content, self.expected_uid, self.host)?;
                return Ok(None);
            }
            Err(e) => {
                return Err(dsh_fs_error(
                    ErrorCode::InternalError,
                    format!("failed creating private file {}: {e}", path.display()),
                    self.host,
                ));
            }
        };
        // Identity is pinned from the freshly created handle; if even that fails the object can
        // not be proven ours, so it is left in place (fail-closed, never a blind unlink).
        let created_meta = file.metadata().map_err(|e| {
            dsh_fs_error(
                ErrorCode::InternalError,
                format!(
                    "cannot inspect newly created private file {}: {e}",
                    path.display()
                ),
                self.host,
            )
        })?;
        let created = CreatedPrivateObject {
            path: path.to_path_buf(),
            kind: PrivateObjectKind::RegularFile,
            id: unix_object_id(&created_meta),
        };
        if let Err(err) = self.finish_new_managed_file(&mut file, path, content, &created_meta) {
            drop(file);
            let _ = self.remove_if_identity_matches(&created);
            return Err(err);
        }
        Ok(Some(created))
    }

    fn remove_if_identity_matches(&mut self, obj: &CreatedPrivateObject) -> bool {
        remove_created_object_unix(obj)
    }
}

/// Windows [`PrivateFsOps`] built strictly on the FIX-21 `patmat::sys_windows` handle-bound
/// owner-only entrypoints and `patmat_core::windows_file_identity` identity-pinned deletes.
#[cfg(windows)]
struct WindowsPrivateFs {
    host: Option<HostKind>,
}

#[cfg(windows)]
impl PrivateFsOps for WindowsPrivateFs {
    fn ensure_private_dir_layer(
        &mut self,
        path: &Path,
        label: &str,
    ) -> Result<Vec<CreatedPrivateObject>, PatmatError> {
        if !path.is_absolute() {
            return Err(dsh_fs_error(
                ErrorCode::InvalidArgument,
                format!("{label} must be an absolute path: {}", path.display()),
                self.host,
            ));
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(dsh_fs_error(
                ErrorCode::AuthDenied,
                format!(
                    "{label} must not contain '..' path traversal: {}",
                    path.display()
                ),
                self.host,
            ));
        }
        // Per-component owner-only `SECURITY_ATTRIBUTES` creation + handle-bound DACL/reparse/
        // identity verification with internal identity-matched rollback (never `create_dir_all`,
        // and never Unix `fs::canonicalize` equality against non-verbatim Windows paths).
        // Returns ONLY the exact directories newly created in this call (excluding pre-existing
        // and concurrently `AlreadyExists`-created directories).
        let (_inspected, created_dirs) =
            match patmat::sys_windows::ensure_private_dir_tree_with_created_windows(path, "dsh") {
                Ok(res) => res,
                Err(mut err) => {
                    err.message = format!(
                        "failed to create isolated {label} directory {}: {}",
                        path.display(),
                        err.message
                    );
                    return Err(attach_optional_host(err, self.host));
                }
            };
        Ok(created_dirs
            .into_iter()
            .map(|(dir, id)| CreatedPrivateObject {
                path: dir,
                kind: PrivateObjectKind::Directory,
                id: PrivateObjectId::Windows(id),
            })
            .collect())
    }

    fn write_managed_private_file(
        &mut self,
        path: &Path,
        content: &[u8],
    ) -> Result<Option<CreatedPrivateObject>, PatmatError> {
        let probe_limit = (content.len() as u64).saturating_add(1);
        match patmat::sys_windows::read_existing_private_file_bounded_windows(
            path,
            probe_limit,
            "dsh",
        ) {
            Ok(Some((existing, _))) => {
                if existing.as_slice() == content {
                    return Ok(None);
                }
                return Err(refuse_unmanaged_object(
                    path,
                    "content differs from the managed artifact",
                    self.host,
                ));
            }
            Ok(None) => {}
            Err(err) => return Err(refuse_unmanaged_object(path, &err.message, self.host)),
        }
        // `CREATE_NEW` + owner-only DACL verified on the handle before any byte is written;
        // a racing object makes creation fail instead of being overwritten.
        let inspected =
            patmat::sys_windows::write_private_file_exclusive_windows(path, content, true, "dsh")
                .map_err(|mut err| {
                err.message = format!(
                    "failed creating private file {}: {}",
                    path.display(),
                    err.message
                );
                attach_optional_host(err, self.host)
            })?;
        Ok(Some(CreatedPrivateObject {
            path: path.to_path_buf(),
            kind: PrivateObjectKind::RegularFile,
            id: PrivateObjectId::Windows(inspected.identity),
        }))
    }

    fn remove_if_identity_matches(&mut self, obj: &CreatedPrivateObject) -> bool {
        let PrivateObjectId::Windows(id) = obj.id;
        match obj.kind {
            PrivateObjectKind::Directory => matches!(
                patmat_core::windows_file_identity::remove_empty_dir_if_identity_matches(
                    &obj.path, id
                ),
                Ok(true)
            ),
            PrivateObjectKind::RegularFile => matches!(
                patmat_core::windows_file_identity::remove_regular_file_if_identity_matches(
                    &obj.path,
                    Some(id)
                ),
                Ok(true)
            ),
        }
    }
}

#[cfg(unix)]
fn native_private_fs(host: Option<HostKind>, expected_uid: u32) -> UnixPrivateFs<RealUnixFsPrims> {
    UnixPrivateFs {
        prims: RealUnixFsPrims,
        host,
        expected_uid,
    }
}

#[cfg(windows)]
fn native_private_fs(host: Option<HostKind>, _expected_uid: u32) -> WindowsPrivateFs {
    WindowsPrivateFs { host }
}

fn current_private_fs_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(windows)]
    {
        patmat::sys_windows::effective_uid()
    }
}

/// Create a fresh ephemeral `dsh` attach-token secret file fail-closed before writing the token.
///
/// On Unix, uses `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600`.
/// On Windows, uses `open_private_file_windows(..., create_new = true)` (`CreateFileW` with
/// atomic owner-only `SECURITY_ATTRIBUTES` + `FILE_FLAG_OPEN_REPARSE_POINT` + DACL/identity
/// verification + fail-closed rollback before any secret byte is written).
fn write_dsh_attach_token_file(
    token_file: &Path,
    attach_token: &str,
    stage: &str,
) -> Result<(), PatmatError> {
    #[cfg(unix)]
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(token_file)
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("failed to create token file {}: {e}", token_file.display()),
            )
            .with_stage(stage)
        })?;
    #[cfg(windows)]
    let mut f =
        patmat::sys_windows::open_private_file_windows(token_file, false, true, false, true, false)
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::IpcError,
                    format!("failed to create token file {}: {e}", token_file.display()),
                )
                .with_stage(stage)
            })?;
    if let Err(e) = f.write_all(attach_token.as_bytes()) {
        drop(f);
        let _ = fs::remove_file(token_file);
        return Err(PatmatError::new(
            ErrorCode::IpcError,
            format!("failed writing token file: {e}"),
        )
        .with_stage(stage));
    }
    Ok(())
}

fn is_symlink_or_reparse_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn remove_dir_tree_no_follow(dir: &Path) -> io::Result<()> {
    let dir_meta = fs::symlink_metadata(dir)?;
    if is_symlink_or_reparse_meta(&dir_meta) || !dir_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to recursively remove symlink, reparse point, or non-directory",
        ));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if is_symlink_or_reparse_meta(&meta) {
            // Unlink symlink / Windows junction itself without following into target.
            #[cfg(windows)]
            {
                use std::os::windows::fs::{FileTypeExt, MetadataExt};
                const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
                if meta.file_type().is_symlink_dir()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
                {
                    fs::remove_dir(&p)?;
                } else {
                    fs::remove_file(&p)?;
                }
            }
            #[cfg(not(windows))]
            {
                fs::remove_file(&p)?;
            }
        } else if meta.is_dir() {
            remove_dir_tree_no_follow(&p)?;
        } else {
            fs::remove_file(&p)?;
        }
    }
    fs::remove_dir(dir)
}

/// Safely remove an owned formal per-instance `dsh_home` directory strictly under
/// `<state_dir>/dsh-homes/dh-<tag>` without following symlinks or Windows junctions (S6 / FIX-06).
fn remove_owned_dsh_home(
    state_dir: &Path,
    candidate: &Path,
    expected_uid: u32,
) -> Result<(), PatmatError> {
    use std::path::Component;

    let deny = |msg: String| PatmatError::new(ErrorCode::AuthDenied, msg).with_stage("dsh");

    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(deny(
                "refusing dsh_home cleanup containing relative traversal component".into(),
            ));
        }
    }

    let root = state_dir.join("dsh-homes");
    let rel = candidate.strip_prefix(&root).map_err(|_| {
        deny("refusing dsh_home cleanup outside trusted state_dir/dsh-homes".into())
    })?;
    let mut comps = rel.components();
    let Some(Component::Normal(leaf_os)) = comps.next() else {
        return Err(deny(
            "refusing dsh_home cleanup: candidate must be a direct child of dsh-homes".into(),
        ));
    };
    if comps.next().is_some() {
        return Err(deny(
            "refusing dsh_home cleanup: nested subpaths are not allowed".into(),
        ));
    }
    let Some(leaf) = leaf_os.to_str() else {
        return Err(deny(
            "refusing dsh_home cleanup: non-UTF-8 directory name".into(),
        ));
    };
    if !leaf.starts_with("dh-")
        || leaf.len() <= 3
        || !leaf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(deny(
            "refusing dsh_home cleanup: directory name does not match dh-<tag>".into(),
        ));
    }

    let root_meta = fs::symlink_metadata(&root)
        .map_err(|e| deny(format!("dsh-homes root unavailable: {e}")))?;
    if is_symlink_or_reparse_meta(&root_meta) || !root_meta.is_dir() {
        return Err(deny(
            "refusing dsh_home cleanup: dsh-homes root is symlink/reparse or not a directory"
                .into(),
        ));
    }
    #[cfg(unix)]
    if root_meta.uid() != expected_uid {
        return Err(deny(
            "refusing dsh_home cleanup: dsh-homes root owner mismatch".into(),
        ));
    }
    #[cfg(windows)]
    {
        let _ = expected_uid;
        patmat::sys_windows::verify_owner_only_path(&root, "dsh")?;
    }

    let cand_meta = match fs::symlink_metadata(candidate) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(deny(format!("dsh_home stat failed: {e}"))),
    };
    if is_symlink_or_reparse_meta(&cand_meta) || !cand_meta.is_dir() {
        return Err(deny(
            "refusing dsh_home cleanup: target is symlink/reparse or not a directory".into(),
        ));
    }
    #[cfg(unix)]
    if cand_meta.uid() != expected_uid {
        return Err(deny(
            "refusing dsh_home cleanup: target owner mismatch".into(),
        ));
    }
    #[cfg(windows)]
    patmat::sys_windows::verify_owner_only_path(candidate, "dsh")?;

    let canon_root = fs::canonicalize(&root)
        .map_err(|e| deny(format!("dsh-homes root canonicalize failed: {e}")))?;
    let canon_parent = candidate
        .parent()
        .ok_or_else(|| deny("dsh_home missing parent".into()))
        .and_then(|p| {
            fs::canonicalize(p)
                .map_err(|e| deny(format!("dsh_home parent canonicalize failed: {e}")))
        })?;
    if canon_parent != canon_root {
        return Err(deny(
            "refusing dsh_home cleanup: canonical parent escapes dsh-homes".into(),
        ));
    }

    remove_dir_tree_no_follow(candidate).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("dsh_home cleanup failed: {e}"),
        )
        .with_stage("dsh")
    })
}

const MAX_BRIDGE_TOKEN_FILE_BYTES: u64 = 256;

/// Read and safely unlink the one-shot `dsh-bridge` attach token without following symlinks,
/// FIFOs, or Windows reparse points, bounding read size and never leaking token bytes (S6 / FIX-06).
fn read_and_unlink_private_bridge_token(
    tok_path: &Path,
    expected_uid: u32,
) -> Result<String, String> {
    use std::path::Component;

    if tok_path.as_os_str().is_empty() {
        return Err("empty token file path".into());
    }
    for comp in tok_path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("token file path must not contain '..'".into());
        }
    }
    let Some(parent) = tok_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err("token file path missing parent directory".into());
    };
    let parent_meta =
        fs::symlink_metadata(parent).map_err(|e| format!("parent directory stat failed: {e}"))?;
    if is_symlink_or_reparse_meta(&parent_meta) || !parent_meta.is_dir() {
        return Err("token file parent directory is symlink/reparse or not a directory".into());
    }
    #[cfg(unix)]
    {
        if parent_meta.uid() != expected_uid || (parent_meta.permissions().mode() & 0o077) != 0 {
            return Err("token file parent directory fails owner-only permission check".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(tok_path)
            .map_err(|e| format!("open failed: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
        if !meta.file_type().is_file() {
            return Err("token file is not a regular file".into());
        }
        if meta.uid() != expected_uid || (meta.permissions().mode() & 0o077) != 0 {
            return Err("token file fails owner-only permission check".into());
        }
        if meta.len() > MAX_BRIDGE_TOKEN_FILE_BYTES {
            return Err("token file exceeds maximum size".into());
        }
        let mut raw = String::new();
        file.take(MAX_BRIDGE_TOKEN_FILE_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|e| format!("read failed: {e}"))?;
        if raw.len() as u64 > MAX_BRIDGE_TOKEN_FILE_BYTES {
            return Err("token file exceeds maximum size".into());
        }
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_control())
        {
            return Err("token file content failed format validation".into());
        }
        // Only unlink if the path still refers to the exact validated inode (prevents unlinking
        // a concurrently swapped file).
        if let Ok(cur_meta) = fs::symlink_metadata(tok_path) {
            if !cur_meta.file_type().is_symlink()
                && cur_meta.dev() == meta.dev()
                && cur_meta.ino() == meta.ino()
            {
                let _ = fs::remove_file(tok_path);
            }
        }
        Ok(trimmed)
    }
    #[cfg(windows)]
    {
        use patmat_core::windows_file_identity::remove_regular_file_if_identity_matches;
        static WINDOWS_BRIDGE_TOKEN_CONSUME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        let _ = expected_uid;
        patmat::sys_windows::verify_owner_only_path(parent, "dsh-bridge").map_err(|e| e.message)?;
        let verified =
            patmat::sys_windows::open_existing_private_file_windows(tok_path, "dsh-bridge")
                .map_err(|e| e.message)?
                .ok_or_else(|| "bridge token file is missing".to_string())?;
        let identity = verified.inspected.identity;
        if verified.inspected.file_size > MAX_BRIDGE_TOKEN_FILE_BYTES {
            return Err("token file exceeds maximum size".into());
        }
        let mut file = verified.file;
        let mut raw = String::new();
        std::io::Read::by_ref(&mut file)
            .take(MAX_BRIDGE_TOKEN_FILE_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|_| "bridge token read failed".to_string())?;
        if raw.len() as u64 > MAX_BRIDGE_TOKEN_FILE_BYTES {
            return Err("token file exceeds maximum size".into());
        }
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_control())
        {
            return Err("token file content failed format validation".into());
        }
        // Keep `file` open across handle-pinned identity removal so concurrent readers observe
        // delete-pending and cannot also consume the same one-shot token.
        let _consume_guard = WINDOWS_BRIDGE_TOKEN_CONSUME_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let removed = remove_regular_file_if_identity_matches(tok_path, Some(identity))
            .map_err(|_| "bridge token identity check or removal failed".to_string())?;
        if !removed {
            return Err("bridge token disappeared before removal".into());
        }
        drop(file);
        Ok(trimmed)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (tok_path, expected_uid);
        Err("unsupported platform for private token reading".into())
    }
}

/// Cleanup helper invoked by `HcTerminalLaunchGuard::drop` on any mid-launch failure after
/// `hc run --bg` succeeded (F10b + S2/P5). Verifies core incarnation (`HcCoreObservation`),
/// socket generation, terminal record, and process `(pid, start_us)` BEFORE issuing `hc kill` /
/// `hc rm`, so replacement or unverified resources are NEVER killed.
#[allow(clippy::too_many_arguments)]
fn cleanup_unhanded_hc_terminal(
    state: &DaemonState,
    endpoint: &str,
    expected_host_gen: &str,
    expected_core_id: Option<&str>,
    pane_id: &str,
    hc_env: &[(String, String)],
    expected_processes: &[(u32, Option<u64>)],
    limiter: &SubprocessLimiter,
) -> Result<(), String> {
    let Some(bin) = state.exec_env.hc_bin.as_ref() else {
        return Err(format!(
            "cannot clean up hc terminal {pane_id}: hc binary not found"
        ));
    };

    // 1. Fail-closed verification of hc core incarnation + socket generation via HcCoreObservation.
    let core_probe = probe_hc_core_observation(
        state,
        endpoint,
        Some(expected_host_gen),
        expected_core_id,
        hc_env,
        limiter,
    );
    match core_probe.observation {
        HcCoreObservation::Verified(_) => {}
        HcCoreObservation::Replaced => {
            return Err(format!(
                "refused mid-launch cleanup of hc terminal {pane_id}: {}",
                core_probe
                    .detail
                    .unwrap_or_else(|| "hc core generation replaced".to_string())
            ));
        }
        HcCoreObservation::ConfirmedGone => {
            return Err(format!(
                "refused mid-launch cleanup of hc terminal {pane_id}: {}",
                core_probe
                    .detail
                    .unwrap_or_else(|| "hc core is gone; terminal removal unconfirmed".to_string())
            ));
        }
        HcCoreObservation::Unverified => {
            return Err(format!(
                "refused mid-launch cleanup of hc terminal {pane_id}: {}",
                core_probe
                    .detail
                    .unwrap_or_else(|| "unable to verify hc core generation".to_string())
            ));
        }
    }

    if expected_processes.is_empty() {
        return Err(format!(
            "refused mid-launch cleanup of hc terminal {pane_id}: expected process pid missing"
        ));
    }

    let mut extra: Vec<(&str, &str)> = Vec::new();
    if !endpoint.is_empty() && endpoint != "default" {
        extra.push(("HC_TERMINAL_SOCKET", endpoint));
        extra.push(("HC_SOCKET", endpoint));
    }
    for (k, v) in hc_env {
        extra.push((k.as_str(), v.as_str()));
    }

    // 2. Inspect target terminal BEFORE killing/removing to confirm it still belongs to our launch.
    let mut needs_kill = false;
    for attempt in 0..2 {
        let get_out = run_host_command(
            bin,
            &["get", "--json", pane_id],
            &state.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            limiter,
        )
        .map_err(|e| {
            format!(
                "hc get {pane_id} during launch cleanup failed: {}",
                e.message
            )
        })?;

        if get_out.status != Some(0) {
            if is_structured_hc_not_found(&get_out.stdout, &get_out.stderr) {
                // Explicit structured `not_found` from our verified core.
                return Ok(());
            }
            return Err(format!(
                "hc get {pane_id} failed during launch cleanup (exit {:?}): {}",
                get_out.status,
                get_out.stderr.trim()
            ));
        }

        let val: Value = serde_json::from_str(get_out.stdout.trim()).map_err(|e| {
            format!("hc get {pane_id} returned malformed JSON during launch cleanup: {e}")
        })?;
        let is_live = val.get("state").and_then(Value::as_str) == Some("live");
        let mut observed_pids = Vec::new();
        for ptr in ["/pid", "/process/pid", "/foreground/pid", "/program/pid"] {
            if let Some(p) = val
                .pointer(ptr)
                .and_then(Value::as_u64)
                .filter(|&p| p > 0 && p <= u32::MAX as u64)
            {
                observed_pids.push(p as u32);
            }
        }
        match verify_hc_terminal_process_identity(
            pane_id,
            &observed_pids,
            expected_processes,
            is_live,
        ) {
            HcTerminalProcessMatch::MatchedAlive => {
                needs_kill = is_live;
                break;
            }
            HcTerminalProcessMatch::MatchedFinishedExited => {
                needs_kill = false;
                break;
            }
            HcTerminalProcessMatch::LiveProcessExitedRace => {
                if attempt == 0 {
                    thread::sleep(Duration::from_millis(30));
                    continue;
                }
                return Err(format!(
                    "refused mid-launch cleanup of hc terminal {pane_id}: hc get reported live terminal while kernel reported process exited"
                ));
            }
            HcTerminalProcessMatch::Refused(reason) => {
                return Err(format!(
                    "refused mid-launch cleanup of hc terminal {pane_id}: {reason}"
                ));
            }
        }
    }

    // Re-check socket incarnation immediately before issuing destructive host commands.
    if let Some(sock_fail) = verify_socket_incarnation(endpoint, Some(expected_host_gen)) {
        return Err(format!(
            "refused mid-launch cleanup of hc terminal {pane_id}: {}",
            sock_fail
                .detail
                .unwrap_or_else(|| "socket generation changed before kill/rm".to_string())
        ));
    }

    // 3. Kill (if live) and remove the verified ephemeral hc terminal.
    if needs_kill {
        let kill_out = run_host_command(
            bin,
            &["kill", pane_id],
            &state.exec_env,
            &extra,
            None,
            Duration::from_secs(10),
            limiter,
        )
        .map_err(|e| format!("hc kill {pane_id} failed: {}", e.message))?;
        if kill_out.status != Some(0)
            && !is_structured_hc_already_finished(&kill_out.stdout, &kill_out.stderr)
        {
            return Err(format!(
                "hc kill {pane_id} failed (exit {:?}): {}",
                kill_out.status,
                kill_out.stderr.trim()
            ));
        }
    }

    let rm_out = run_host_command(
        bin,
        &["rm", pane_id],
        &state.exec_env,
        &extra,
        None,
        Duration::from_secs(10),
        limiter,
    )
    .map_err(|e| format!("hc rm {pane_id} failed: {}", e.message))?;
    if rm_out.status != Some(0) && !is_structured_hc_not_found(&rm_out.stdout, &rm_out.stderr) {
        return Err(format!(
            "hc rm {pane_id} failed (exit {:?}): {}",
            rm_out.status,
            rm_out.stderr.trim()
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn launch_bridge_in_hc_terminal(
    state: &DaemonState,
    endpoint: &str,
    expected_host_gen: &str,
    expected_core_id: &str,
    existing_pane: Option<&str>,
    full_name: &str,
    cwd: &str,
    patmat_exe: &Path,
    attach_sock: &Path,
    reattach_sock: Option<&Path>,
    parent_ctx: Option<(&str, Option<&str>)>,
    token_file: &Path,
    dsh_override: Option<&str>,
    hc_env: &[(String, String)],
    limiter: &SubprocessLimiter,
) -> Result<HcLaunchedTerminal, PatmatError> {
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
    let reattach_str = reattach_sock.map(|p| p.to_string_lossy().into_owned());
    let tok_str = token_file.to_string_lossy().into_owned();
    let mut args: Vec<&str> = vec!["run", "--bg", "--json"];
    if parent_ctx.is_none() {
        args.push("--no-parent");
    }
    args.extend([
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
    ]);
    if let Some(ref rs) = reattach_str {
        args.push("--reattach-socket");
        args.push(rs.as_str());
    }
    if let Some(ov) = dsh_override {
        args.push("--dsh-bin");
        args.push(ov);
    }

    let mut extra: Vec<(&str, &str)> = Vec::new();
    if !endpoint.is_empty() && endpoint != "default" {
        extra.push(("HC_TERMINAL_SOCKET", endpoint));
        extra.push(("HC_SOCKET", endpoint));
    }
    if let Some((parent_pane, hc_scope)) = parent_ctx {
        extra.push(("HC_TERMINAL_ID", parent_pane));
        if let Some(scope) = hc_scope.filter(|s| !s.is_empty()) {
            extra.push(("HC_SCOPE", scope));
        }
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
    let pane_id = val
        .get("address")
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
        })?;
    let run_pid = extract_hc_terminal_pid(&val);
    let (terminal_pid, terminal_start_us) = if let Some(pid) = run_pid {
        let start_us = process_start_time_and_ppid(pid as i32).map(|(st, _)| st);
        (Some(pid), start_us)
    } else {
        backfill_hc_terminal_process_identity(
            state,
            endpoint,
            Some(expected_host_gen),
            Some(expected_core_id),
            &pane_id,
            hc_env,
            limiter,
        )
    };
    Ok(HcLaunchedTerminal {
        pane_id,
        terminal_pid,
        terminal_start_us,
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
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        #[cfg(windows)]
        let names = ["dsh.exe", "dsh.cmd", "dsh.bat", "dsh"];
        #[cfg(not(windows))]
        let names = ["dsh"];
        for name in names {
            let cand = dir.join(name);
            if let Ok(meta) = fs::metadata(&cand) {
                #[cfg(unix)]
                let exec = meta.is_file() && (meta.permissions().mode() & 0o111) != 0;
                #[cfg(not(unix))]
                let exec = meta.is_file();
                if exec {
                    return Ok(cand);
                }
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
    let mut fs_ops = native_private_fs(None, current_private_fs_uid());
    run_dsh_bridge_cli_with_ops(args, &mut fs_ops)
}

/// [`run_dsh_bridge_cli`] with an injectable private filesystem seam (FIX-28): every isolated
/// directory layer is prepared and verified fail-closed BEFORE any child process is spawned.
fn run_dsh_bridge_cli_with_ops<O: PrivateFsOps>(args: &[String], fs_ops: &mut O) -> i32 {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let mut attach_socket: Option<String> = None;
    let mut reattach_socket: Option<String> = None;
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
            "--reattach-socket" => {
                reattach_socket = args.get(i + 1).cloned();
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

    // Read & unlink one-shot token file strictly via non-following private-file checks before
    // spawning `dsh` (S6 / FIX-06).
    let expected_uid = crate::paths::effective_uid();
    let token = match read_and_unlink_private_bridge_token(Path::new(&tok_path), expected_uid) {
        Ok(t) => t,
        Err(reason) => {
            eprintln!("patmat dsh-bridge: failed to read token file: {reason}");
            return 1;
        }
    };

    let stream = match LocalIpcStream::connect(Path::new(&sock_path)) {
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
        zeroize_string(&mut ack_line);
        return 1;
    }
    let parsed_ack = serde_json::from_str::<Value>(ack_line.trim());
    zeroize_string(&mut ack_line);
    let Ok(ack) = parsed_ack else {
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
        .map(str::to_string)
        .unwrap_or_else(|| {
            Path::new(&dsh_home)
                .join("isolated_home")
                .to_string_lossy()
                .into_owned()
        });
    let env_path = std::env::var_os("PATH");
    let allowed_path = resolve_dsh_bridge_allowed_path(
        ack.get("path").and_then(Value::as_str),
        env_path.as_deref(),
        cfg!(windows),
    );
    let mut deepseek_api_key = ack
        .get("deepseek_api_key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| ZeroizingSecret::from_string(s.to_string()));
    let mut account_credentials = ack
        .get("account_credentials_json")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| ZeroizingSecret::from_string(s.to_string()));
    let test_env: Vec<(String, String)> = ack
        .get("test_env")
        .and_then(Value::as_object)
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|vs| (k.clone(), vs.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let bridge_meta = ack
        .get("bridge_meta")
        .cloned()
        .and_then(|v| {
            serde_json::from_value::<crate::daemon::dsh::bridge::BridgeInitialMetadata>(v).ok()
        })
        .unwrap_or_else(|| crate::daemon::dsh::bridge::BridgeInitialMetadata {
            daemon_generation: ack
                .get("daemon_generation")
                .and_then(Value::as_u64)
                .unwrap_or(1),
            dsh_home: dsh_home.clone(),
            executable: dsh_bin.clone(),
            ..Default::default()
        });
    drop(ack);

    if dsh_bin.is_empty() || dsh_home.is_empty() {
        let _ = writeln!(writer, "{{\"error\":\"missing_launch_params\"}}");
        let _ = writer.flush();
        return 1;
    }

    // FIX-28: ensure EVERY isolated layer (`DSH_HOME`, isolated `HOME`, isolated `TMPDIR`, plus
    // the isolated `AppData` root / `Roaming` / `Local` on Windows) exists as an owner-only
    // private directory BEFORE spawning anything. Creation / permission / DACL errors are NEVER
    // ignored: fail closed with a sanitized error and roll back ONLY newly created layers.
    let layers = dsh_bridge_private_dir_layers(&dsh_home, &isolated_home, cfg!(windows));
    if let Err(err) = prepare_dsh_bridge_private_dirs(fs_ops, &layers) {
        let mut secrets: Vec<&str> = vec![token.as_str()];
        if let Some(key) = deepseek_api_key.as_ref() {
            secrets.push(key.as_str());
        }
        if let Some(creds) = account_credentials.as_ref() {
            secrets.push(creds.as_str());
        }
        let msg = sanitize_dsh_bridge_error(&err, &secrets);
        drop(secrets);
        drop(account_credentials.take());
        drop(deepseek_api_key.take());
        eprintln!("patmat dsh-bridge: {msg}");
        let _ = writeln!(writer, "{}", json!({ "error": msg }));
        let _ = writer.flush();
        return 1;
    }
    let isolated_tmp = Path::new(&dsh_home).join("tmp");

    // 3. Spawn `dsh --profile acp` with strictly allowlisted argv, `env_clear()` + explicit
    //    environment allowlist (Codex ruling #184 §1.1), isolated `DSH_HOME`/`HOME`/`TMPDIR`
    //    (plus isolated `USERPROFILE`/`TEMP`/`TMP`/`APPDATA`/`LOCALAPPDATA` and minimal system
    //    allowlist on Windows), and optional private inherited pipe FD for in-memory read-only
    //    account credentials.
    let mut cmd = Command::new(&dsh_bin);
    cmd.args(["--profile", "acp"]);
    cmd.current_dir(&cwd_str);
    cmd.env_clear();
    for (k, v) in build_dsh_bridge_child_env(
        allowed_path.as_deref(),
        &isolated_home,
        &dsh_home,
        &isolated_tmp,
        cfg!(windows),
        |k| std::env::var_os(k),
    ) {
        cmd.env(k, v);
    }
    for (k, v) in &test_env {
        cmd.env(k, v);
    }

    #[cfg(unix)]
    let mut cred_pipe_read_fd: Option<i32> = None;
    if let Some(ref key) = deepseek_api_key {
        cmd.env("DEEPSEEK_API_KEY", key.as_str());
    } else if let Some(ref creds) = account_credentials {
        #[cfg(unix)]
        match create_credential_pipe(creds.as_bytes()) {
            Ok(read_fd) => {
                cred_pipe_read_fd = Some(read_fd);
                cmd.env("PATMAT_DSH_CRED_FD", CREDENTIAL_PIPE_CHILD_FD.to_string());
                // SAFETY: `pre_exec` runs between `fork` and `exec` and only invokes
                // async-signal-safe POSIX `dup2`/`fcntl` syscalls to place `read_fd` on
                // child FD 3 with `FD_CLOEXEC` cleared.
                unsafe {
                    cmd.pre_exec(move || {
                        if read_fd == CREDENTIAL_PIPE_CHILD_FD {
                            let flags = libc::fcntl(CREDENTIAL_PIPE_CHILD_FD, libc::F_GETFD);
                            if flags < 0 {
                                return Err(io::Error::last_os_error());
                            }
                            if libc::fcntl(
                                CREDENTIAL_PIPE_CHILD_FD,
                                libc::F_SETFD,
                                flags & !libc::FD_CLOEXEC,
                            ) < 0
                            {
                                return Err(io::Error::last_os_error());
                            }
                        } else if libc::dup2(read_fd, CREDENTIAL_PIPE_CHILD_FD) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            Err(e) => {
                let _ = writeln!(
                    writer,
                    "{}",
                    json!({ "error": format!("credential pipe setup failed: {e}") })
                );
                let _ = writer.flush();
                return 1;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = creds;
            let _ = writeln!(
                writer,
                "{}",
                json!({ "error": "in-memory POSIX credential pipe is unavailable on Windows" })
            );
            let _ = writer.flush();
            return 1;
        }
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let spawn_res = cmd.spawn();
    // Always close parent's copy of the credential pipe read FD and zeroize secrets immediately!
    #[cfg(unix)]
    if let Some(rfd) = cred_pipe_read_fd {
        unsafe {
            libc::close(rfd);
        }
    }
    drop(account_credentials.take());
    drop(deepseek_api_key.take());

    let mut child: Child = match spawn_res {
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

    // If launched with `--reattach-socket` for a surviving execution instance (Main Agent or
    // managed Sub-Agent), enter detached reattachable bridge mode so `dsh` survives Daemon
    // disconnect, manual `daemon stop`, and Daemon restart without losing in-flight turns (#45 AC3).
    if let Some(reattach_path) = reattach_socket.as_deref().filter(|s| !s.is_empty()) {
        return crate::daemon::dsh::bridge::run_detached_bridge_loop(
            Path::new(reattach_path),
            sock_in,
            sock_write,
            child,
            child_stdin,
            child_stdout,
            bridge_meta,
        );
    }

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

const DSH_BRIDGE_UNIX_DEFAULT_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";
const DSH_BRIDGE_COMMON_ENV_ALLOWLIST: &[&str] = &[
    "LANG", "LC_ALL", "LC_CTYPE", "TERM", "USER", "LOGNAME", "TZ",
];
const DSH_BRIDGE_WINDOWS_ENV_ALLOWLIST: &[&str] = &["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"];

fn resolve_dsh_bridge_allowed_path(
    ack_path: Option<&str>,
    env_path: Option<&std::ffi::OsStr>,
    is_windows: bool,
) -> Option<std::ffi::OsString> {
    ack_path
        .filter(|s| !s.is_empty())
        .map(std::ffi::OsString::from)
        .or_else(|| {
            env_path
                .filter(|s| !s.is_empty())
                .map(std::ffi::OsStr::to_os_string)
        })
        .or_else(|| {
            if is_windows {
                None
            } else {
                Some(std::ffi::OsString::from(DSH_BRIDGE_UNIX_DEFAULT_PATH))
            }
        })
}

fn dsh_bridge_isolated_appdata_dirs(isolated_home: &str) -> (PathBuf, PathBuf, PathBuf) {
    let root = Path::new(isolated_home).join("AppData");
    let roaming = root.join("Roaming");
    let local = root.join("Local");
    (root, roaming, local)
}

/// Every isolated private directory layer the bridge hands to `dsh`, parents before children.
fn dsh_bridge_private_dir_layers(
    dsh_home: &str,
    isolated_home: &str,
    is_windows: bool,
) -> Vec<(PathBuf, &'static str)> {
    let mut layers = vec![
        (PathBuf::from(dsh_home), "dsh_home"),
        (PathBuf::from(isolated_home), "isolated_home"),
        (Path::new(dsh_home).join("tmp"), "isolated_tmp"),
    ];
    if is_windows {
        let (root, roaming, local) = dsh_bridge_isolated_appdata_dirs(isolated_home);
        layers.push((root, "isolated_appdata_root"));
        layers.push((roaming, "isolated_appdata"));
        layers.push((local, "isolated_localappdata"));
    }
    layers
}

/// Ensure all bridge layers in order; on the first failure roll back (identity-matched, reverse
/// order) ONLY the directories newly created by this call and return the error.
fn prepare_dsh_bridge_private_dirs<O: PrivateFsOps>(
    ops: &mut O,
    layers: &[(PathBuf, &'static str)],
) -> Result<Vec<CreatedPrivateObject>, PatmatError> {
    let mut created = Vec::new();
    for (path, label) in layers {
        match ops.ensure_private_dir_layer(path, label) {
            Ok(objs) => created.extend(objs),
            Err(err) => {
                rollback_created_private_objects(ops, created);
                return Err(err);
            }
        }
    }
    Ok(created)
}

/// Render a bridge preparation error with every known secret (attach token, API key, account
/// credential payload) redacted as defense-in-depth.
fn sanitize_dsh_bridge_error(err: &PatmatError, secrets: &[&str]) -> String {
    let mut msg = format!(
        "isolated private directory preparation failed ({}): {}",
        err.code.as_str(),
        err.message
    );
    for secret in secrets.iter().filter(|s| !s.trim().is_empty()) {
        msg = msg.replace(secret, "<redacted>");
    }
    msg
}

fn build_dsh_bridge_child_env<F>(
    allowed_path: Option<&std::ffi::OsStr>,
    isolated_home: &str,
    dsh_home: &str,
    isolated_tmp: &Path,
    is_windows: bool,
    mut lookup_env: F,
) -> Vec<(String, std::ffi::OsString)>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let mut env_pairs: Vec<(String, std::ffi::OsString)> = Vec::new();
    if let Some(path) = allowed_path.filter(|s| !s.is_empty()) {
        env_pairs.push(("PATH".to_string(), path.to_os_string()));
    }
    env_pairs.push(("HOME".to_string(), std::ffi::OsString::from(isolated_home)));
    env_pairs.push(("DSH_HOME".to_string(), std::ffi::OsString::from(dsh_home)));
    env_pairs.push((
        "TMPDIR".to_string(),
        isolated_tmp.as_os_str().to_os_string(),
    ));
    env_pairs.push((
        "DSH_TELEMETRY_DISABLED".to_string(),
        std::ffi::OsString::from("1"),
    ));
    if is_windows {
        let (_root, isolated_appdata, isolated_localappdata) =
            dsh_bridge_isolated_appdata_dirs(isolated_home);
        env_pairs.push((
            "USERPROFILE".to_string(),
            std::ffi::OsString::from(isolated_home),
        ));
        env_pairs.push(("TEMP".to_string(), isolated_tmp.as_os_str().to_os_string()));
        env_pairs.push(("TMP".to_string(), isolated_tmp.as_os_str().to_os_string()));
        env_pairs.push(("APPDATA".to_string(), isolated_appdata.into_os_string()));
        env_pairs.push((
            "LOCALAPPDATA".to_string(),
            isolated_localappdata.into_os_string(),
        ));
    }
    for safe_var in DSH_BRIDGE_COMMON_ENV_ALLOWLIST {
        if let Some(val) = lookup_env(safe_var).filter(|v| !v.is_empty()) {
            env_pairs.push(((*safe_var).to_string(), val));
        }
    }
    if is_windows {
        for win_var in DSH_BRIDGE_WINDOWS_ENV_ALLOWLIST {
            if let Some(val) = lookup_env(win_var).filter(|v| !v.is_empty()) {
                env_pairs.push(((*win_var).to_string(), val));
            }
        }
    }
    env_pairs
}

// =============================================================================
// Read-Only In-Memory Account Credential Adapter & Ephemeral Cordis Plugin
// (Codex ruling #184 §1.1: NEVER redirect `dsh-credentials-local` to `~/.dsh`,
//  NEVER write plaintext credential copies to disk!)
// =============================================================================

/// Create an anonymous POSIX pipe (`FD_CLOEXEC` on both ends), write `payload` into it, close the
/// write end immediately so the child observes EOF after draining, and return `read_fd`.
#[cfg(unix)]
fn create_credential_pipe(payload: &[u8]) -> Result<i32, String> {
    if payload.is_empty() || payload.len() > MAX_CRED_PIPE_BYTES {
        return Err(format!(
            "in-memory credential payload size {} out of bounds (1..={MAX_CRED_PIPE_BYTES})",
            payload.len()
        ));
    }
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe() failed: {}", io::Error::last_os_error()));
    }
    let read_fd = fds[0];
    let write_fd = fds[1];
    for fd in [read_fd, write_fd] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return Err(format!("fcntl(FD_CLOEXEC) failed: {err}"));
        }
    }

    let mut written = 0usize;
    while written < payload.len() {
        let n = unsafe {
            libc::write(
                write_fd,
                payload[written..].as_ptr().cast::<libc::c_void>(),
                payload.len() - written,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            unsafe {
                libc::close(write_fd);
                libc::close(read_fd);
            }
            return Err(format!("pipe write failed: {err}"));
        }
        written += n as usize;
    }
    unsafe {
        libc::close(write_fd);
    }
    Ok(read_fd)
}

/// Read-only in-memory Cordis `CredentialProvider` plugin written (with ZERO secrets!) into the
/// ephemeral `$DSH_HOME/profiles/acp/` profile directory (Codex ruling #184 §1.1).
const READONLY_CREDENTIAL_PLUGIN_MJS: &str = r#"import { readFileSync, closeSync } from "node:fs";
import { Service } from "@deepseek-ai/cordis";
import { CredentialProvider, parseCredentialKey } from "@deepseek-ai/dsh-credentials";

const ALLOWED_KEYS = new Set([
  "deepseek-account-platform/default",
  "deepseek-account-platform/device",
]);
const OFFICIAL_ISSUER = "https://platform.deepseek.com";

export default class PatmatReadonlyCredentialProvider extends CredentialProvider {
  constructor(ctx, config) {
    super(ctx);
    this.config = config;
    const records = new Map();
    let closed = false;

    const clearMemory = () => {
      records.clear();
    };

    this[Service.init] = async function* () {
      const fdRaw = process.env.PATMAT_DSH_CRED_FD;
      delete process.env.PATMAT_DSH_CRED_FD;
      if (fdRaw !== undefined && fdRaw !== "") {
        const fd = Number.parseInt(fdRaw, 10);
        if (!Number.isInteger(fd) || fd < 3) {
          throw new Error("patmat-readonly-credentials: invalid credential fd");
        }
        let raw;
        try {
          raw = readFileSync(fd, "utf8");
        } finally {
          try {
            closeSync(fd);
          } catch {}
        }
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object" && parsed.records && typeof parsed.records === "object") {
          for (const [key, rec] of Object.entries(parsed.records)) {
            if (!ALLOWED_KEYS.has(key)) continue;
            parseCredentialKey(key);
            if (key === "deepseek-account-platform/default") {
              if (!rec || rec.kind !== "grant" || !rec.payload || rec.payload.issuer !== OFFICIAL_ISSUER) {
                continue;
              }
            }
            records.set(key, structuredClone(rec));
          }
        }
      }
      yield () => {
        closed = true;
        clearMemory();
      };
    };

    this.resolve = (_ref) => Promise.resolve(undefined);
    this.describe = (_ref) => Promise.resolve({ configured: false, writable: false });
    this.set = async (ref, _value) => {
      throw new Error(`patmat-readonly-credentials: read-only provider refused set("${ref}")`);
    };
    this.unset = async (ref) => {
      throw new Error(`patmat-readonly-credentials: read-only provider refused unset("${ref}")`);
    };
    this.readRecord = (key) => {
      if (closed) return Promise.resolve(undefined);
      const rec = records.get(key);
      return Promise.resolve(rec === undefined ? undefined : structuredClone(rec));
    };
    this.describeRecord = (key) => {
      if (closed) return Promise.resolve({ configured: false, writable: false });
      const rec = records.get(key);
      if (rec === undefined) return Promise.resolve({ configured: false, writable: false });
      return Promise.resolve({ configured: true, kind: rec.kind, writable: false });
    };
    this.listRecords = () => {
      if (closed) return Promise.resolve([]);
      return Promise.resolve(
        [...records].map(([key, rec]) => ({ key: parseCredentialKey(key), kind: rec.kind }))
      );
    };
    this.modifyRecord = async (key, _mutate) => {
      throw new Error(`patmat-readonly-credentials: read-only provider refused modifyRecord("${key}")`);
    };
    this.deleteRecord = async (key) => {
      const had = records.delete(key);
      clearMemory();
      process.stderr.write(`[patmat-readonly-credentials] auth_invalidated key=${key} cleared_in_memory=${had}\n`);
      if (had) this.notifyRecordUpdated(key);
    };
  }
}
"#;

const READONLY_PROFILE_PATCH_YML: &str = r#"- id: credentials
  disabled: true

- id: deepseek-account
  config:
    platformOrigin: https://platform.deepseek.com
    harnessOrigin: https://harness.deepseek.com
    inferenceOrigin: https://api.deepseek.com
    allowLoopbackHttp: false

- id: llm-deepseek-account
  config:
    baseURL: https://api.deepseek.com/anthropic

- insert:
    - id: patmat-readonly-credentials
      name: ./patmat-readonly-credentials.mjs
"#;

/// Managed zero-secret artifacts of the ephemeral `$DSH_HOME/profiles/acp/` overlay.
const READONLY_PROFILE_ARTIFACTS: [(&str, &str); 2] = [
    (
        "patmat-readonly-credentials.mjs",
        READONLY_CREDENTIAL_PLUGIN_MJS,
    ),
    ("cordis.patch.yml", READONLY_PROFILE_PATCH_YML),
];

/// Provision the ephemeral `$DSH_HOME/profiles/acp/` overlay (`0700` dirs, `0600` files, ZERO
/// secrets written to disk) so `dsh --profile acp` mounts `PatmatReadonlyCredentialProvider`
/// instead of `dsh-credentials-local` and enforces official DeepSeek origins.
///
/// FIX-28: every directory layer and BOTH plugin files are prepared and verified before this
/// returns (and therefore before any host terminal / `dsh` child process is launched). Pre-existing
/// unmanaged objects are refused and preserved untouched (no unconditional `remove_file`), and on
/// any failure ONLY objects newly created by this call are rolled back (identity-matched).
pub fn provision_readonly_credential_profile(
    dsh_home: &Path,
    expected_uid: u32,
) -> Result<(), PatmatError> {
    let mut ops = native_private_fs(None, expected_uid);
    provision_readonly_credential_profile_with_ops(&mut ops, dsh_home).map(|_| ())
}

fn provision_readonly_credential_profile_with_ops<O: PrivateFsOps>(
    ops: &mut O,
    dsh_home: &Path,
) -> Result<Vec<CreatedPrivateObject>, PatmatError> {
    let mut created = Vec::new();
    match stage_readonly_credential_profile(ops, dsh_home, &mut created) {
        Ok(()) => Ok(created),
        Err(err) => {
            rollback_created_private_objects(ops, created);
            Err(err)
        }
    }
}

fn stage_readonly_credential_profile<O: PrivateFsOps>(
    ops: &mut O,
    dsh_home: &Path,
    created: &mut Vec<CreatedPrivateObject>,
) -> Result<(), PatmatError> {
    let profiles_dir = dsh_home.join("profiles");
    let acp_dir = profiles_dir.join("acp");
    created.extend(ops.ensure_private_dir_layer(&profiles_dir, "dsh_profiles")?);
    created.extend(ops.ensure_private_dir_layer(&acp_dir, "dsh_acp_profile")?);
    for (name, content) in READONLY_PROFILE_ARTIFACTS {
        if let Some(obj) =
            ops.write_managed_private_file(&acp_dir.join(name), content.as_bytes())?
        {
            created.push(obj);
        }
    }
    Ok(())
}

/// Facts about the credential source captured from the OPENED reading handle (never from a
/// separate path probe), so the permission/type/reparse decision is bound to the exact object
/// that is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CredentialSourceHandleFacts {
    is_regular_file: bool,
    is_symlink_or_reparse: bool,
    owner_matches: bool,
    owner_only: bool,
    unix_mode: Option<u32>,
    len: u64,
}

/// Fail-closed decision on handle-bound credential source facts. ANY probe / metadata / DACL
/// error is a rejection (never `unwrap_or(false)`). Returns the verified length.
fn verify_credential_source_handle_facts(
    probe: io::Result<CredentialSourceHandleFacts>,
) -> Result<u64, PatmatError> {
    let deny = |msg: String| PatmatError::new(ErrorCode::AuthDenied, msg).with_stage("dsh");
    let facts = probe.map_err(|_| {
        deny(
            "failed to inspect existing dsh credentials file metadata on the opened handle (fail-closed)"
                .to_string(),
        )
    })?;
    if facts.is_symlink_or_reparse {
        return Err(deny(
            "existing dsh credentials file must not be a symlink or reparse point".to_string(),
        ));
    }
    if !facts.is_regular_file {
        return Err(deny(
            "existing dsh credentials source must be a regular file".to_string(),
        ));
    }
    if !facts.owner_matches {
        return Err(deny(
            "existing dsh credentials file is not owned by the current user".to_string(),
        ));
    }
    if !facts.owner_only {
        return Err(deny(match facts.unix_mode {
            Some(mode) => format!(
                "existing dsh credentials file has insecure permissions (mode {mode:04o}); owner-only 0600 required"
            ),
            None => {
                "existing dsh credentials file has an insecure (non owner-only) DACL".to_string()
            }
        }));
    }
    if facts.len > MAX_CREDENTIALS_FILE_BYTES {
        return Err(deny(
            "existing dsh credentials file exceeds bounded size limit".to_string(),
        ));
    }
    Ok(facts.len)
}

/// Open the credential source relative to a no-follow handle on its verified parent directory
/// (`openat(O_NOFOLLOW | O_NONBLOCK)`), eliminating path-check-to-open TOCTOU.
#[cfg(unix)]
fn open_credential_source_no_follow(
    cred_path: &Path,
    parent: &Path,
    parent_meta: &fs::Metadata,
    expected_uid: u32,
) -> Result<fs::File, PatmatError> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let deny = |msg: &str| PatmatError::new(ErrorCode::AuthDenied, msg).with_stage("dsh");
    let Some(name) = cred_path.file_name() else {
        return Err(deny("dsh credentials source path has no file name"));
    };
    let parent_dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|_| {
            deny(
                "existing dsh credentials parent path must be a real directory (symlinks rejected)",
            )
        })?;
    let opened_parent = parent_dir
        .metadata()
        .map_err(|_| deny("failed to inspect existing dsh credentials directory handle"))?;
    if !opened_parent.file_type().is_dir()
        || opened_parent.dev() != parent_meta.dev()
        || opened_parent.ino() != parent_meta.ino()
    {
        return Err(deny(
            "existing dsh credentials directory changed identity during verification",
        ));
    }
    if opened_parent.uid() != expected_uid {
        return Err(deny(
            "existing dsh credentials directory is not owned by the current user",
        ));
    }
    let c_name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| deny("dsh credentials source file name must not contain NUL bytes"))?;
    // SAFETY: `parent_dir` is a live directory descriptor and `c_name` a valid NUL-terminated C
    // string for the duration of the call; no mode argument is needed without `O_CREAT`.
    let fd = unsafe {
        libc::openat(
            parent_dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return Err(deny(if err.raw_os_error() == Some(libc::ELOOP) {
            "existing dsh credentials file must not be a symlink"
        } else {
            "existing dsh credentials file is missing or unreadable"
        }));
    }
    // SAFETY: `fd` is a freshly opened descriptor exclusively owned by the returned `File`.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn credential_source_handle_facts(
    file: &fs::File,
    _cred_path: &Path,
    expected_uid: u32,
) -> io::Result<CredentialSourceHandleFacts> {
    let meta = file.metadata()?;
    let mode = meta.permissions().mode() & 0o777;
    Ok(CredentialSourceHandleFacts {
        is_regular_file: meta.file_type().is_file(),
        is_symlink_or_reparse: meta.file_type().is_symlink(),
        owner_matches: meta.uid() == expected_uid,
        owner_only: (mode & 0o077) == 0,
        unix_mode: Some(mode),
        len: meta.len(),
    })
}

/// Open the credential source with FIX-21 handle-bound non-reparse / regular-file / identity /
/// owner-only DACL verification (`open_existing_private_file_windows`).
#[cfg(windows)]
fn open_credential_source_no_follow(
    cred_path: &Path,
    parent: &Path,
    _parent_meta: &fs::Metadata,
    _expected_uid: u32,
) -> Result<fs::File, PatmatError> {
    patmat::sys_windows::verify_owner_only_path(parent, "dsh")?;
    match patmat::sys_windows::open_existing_private_file_windows(cred_path, "dsh") {
        Ok(Some(verified)) => Ok(verified.file),
        Ok(None) => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "existing dsh credentials file is missing or unreadable",
        )
        .with_stage("dsh")),
        Err(err) => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "existing dsh credentials file failed handle-bound reparse/owner-only verification: {}",
                err.message
            ),
        )
        .with_stage("dsh")),
    }
}

#[cfg(windows)]
fn credential_source_handle_facts(
    file: &fs::File,
    cred_path: &Path,
    _expected_uid: u32,
) -> io::Result<CredentialSourceHandleFacts> {
    let inspected =
        patmat::sys_windows::verify_owner_only_file_handle_windows(file, cred_path, "dsh")
            .map_err(|err| io::Error::other(err.message))?;
    Ok(CredentialSourceHandleFacts {
        is_regular_file: inspected.kind
            == patmat_core::windows_file_identity::WindowsObjectKind::RegularFile,
        is_symlink_or_reparse: false,
        owner_matches: true,
        owner_only: true,
        unix_mode: None,
        len: inspected.file_size,
    })
}

/// Verify that the current platform implements secure in-memory transport for read-only existing
/// DeepSeek account credentials (`PATMAT_DSH_CRED_FD` POSIX pipe).
///
/// Unix platforms support the FD pipe and return `Ok(())`. Non-Unix platforms (Windows) fail early
/// with [`ErrorCode::AuthDenied`] before reading any credential file, generating the read-only
/// account plugin, or forwarding `account_credentials_json` to the bridge.
pub(crate) fn require_existing_account_transport() -> Result<(), PatmatError> {
    require_existing_account_transport_for_platform(cfg!(unix))
}

pub(crate) fn require_existing_account_transport_for_platform(
    unix_credential_pipe_supported: bool,
) -> Result<(), PatmatError> {
    if unix_credential_pipe_supported {
        return Ok(());
    }

    Err(PatmatError::new(
        ErrorCode::AuthDenied,
        "read-only existing DeepSeek account authentication is unavailable on Windows; secure credential transport is not implemented",
    )
    .with_stage("dsh"))
}

struct LaunchBindAuthContext {
    host: HostKind,
    has_api_key: bool,
    use_existing_auth: bool,
    require_account_model: bool,
}

struct FormalLaunchAuthContext<'a> {
    host: HostKind,
    has_api_key: bool,
    test_mode: bool,
    test_auth_source: Option<&'a str>,
    home: Option<&'a str>,
}

fn prepare_readonly_existing_account_credentials_with<FTransport, FExtract, FProvision>(
    host: HostKind,
    require_transport: FTransport,
    extract: FExtract,
    provision: FProvision,
) -> Result<ZeroizingSecret, PatmatError>
where
    FTransport: FnOnce() -> Result<(), PatmatError>,
    FExtract: FnOnce() -> Result<ZeroizingSecret, PatmatError>,
    FProvision: FnOnce() -> Result<(), PatmatError>,
{
    require_transport().map_err(|e| e.with_host(host.as_str()))?;
    let secret = extract().map_err(|e| e.with_host(host.as_str()))?;
    provision().map_err(|e| e.with_host(host.as_str()))?;
    Ok(secret)
}

fn resolve_launch_and_bind_auth_with<FTransport, FExtract, FProvision>(
    ctx: LaunchBindAuthContext,
    require_transport: FTransport,
    extract: FExtract,
    provision: FProvision,
) -> Result<(String, Option<ZeroizingSecret>, bool), PatmatError>
where
    FTransport: FnOnce() -> Result<(), PatmatError>,
    FExtract: FnOnce() -> Result<ZeroizingSecret, PatmatError>,
    FProvision: FnOnce() -> Result<(), PatmatError>,
{
    if ctx.has_api_key {
        Ok(("api_key".to_string(), None, ctx.require_account_model))
    } else if ctx.use_existing_auth {
        let secret = prepare_readonly_existing_account_credentials_with(
            ctx.host,
            require_transport,
            extract,
            provision,
        )?;
        Ok(("existing_account_readonly".to_string(), Some(secret), true))
    } else {
        Ok((
            "zero_credential".to_string(),
            None,
            ctx.require_account_model,
        ))
    }
}

enum DefaultCredentialsProbe {
    Absent,
    Present,
    InspectionError(String),
}

fn probe_default_dsh_credentials(home_dir: &str) -> DefaultCredentialsProbe {
    let dsh_dir = Path::new(home_dir).join(".dsh");
    let default_creds = dsh_dir.join(".credentials.yaml");
    match fs::symlink_metadata(&default_creds) {
        Ok(_) => DefaultCredentialsProbe::Present,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Confirm `.dsh` itself is truly absent or a real directory (not a file, symlink,
            // junction, or unreadable directory — on Windows `ERROR_PATH_NOT_FOUND` also maps to
            // `ErrorKind::NotFound`).
            match fs::symlink_metadata(&dsh_dir) {
                Err(dir_err) if dir_err.kind() == std::io::ErrorKind::NotFound => {
                    DefaultCredentialsProbe::Absent
                }
                Ok(meta) if meta.file_type().is_dir() => DefaultCredentialsProbe::Absent,
                Ok(_) => DefaultCredentialsProbe::InspectionError(format!(
                    "cannot inspect read-only DeepSeek account credentials: {} is not a regular directory",
                    dsh_dir.display()
                )),
                Err(dir_err) => DefaultCredentialsProbe::InspectionError(format!(
                    "cannot inspect read-only DeepSeek account directory {}: {dir_err}",
                    dsh_dir.display()
                )),
            }
        }
        Err(meta_err) => DefaultCredentialsProbe::InspectionError(format!(
            "cannot inspect read-only DeepSeek account credentials at {}: {meta_err}",
            default_creds.display()
        )),
    }
}

fn resolve_formal_launch_auth_with<FTransport, FExtract, FProvision>(
    ctx: FormalLaunchAuthContext<'_>,
    require_transport: FTransport,
    extract: FExtract,
    provision: FProvision,
) -> Result<(Option<ZeroizingSecret>, bool), PatmatError>
where
    FTransport: FnOnce() -> Result<(), PatmatError>,
    FExtract: FnOnce(Option<&str>, Option<&str>) -> Result<ZeroizingSecret, PatmatError>,
    FProvision: FnOnce() -> Result<(), PatmatError>,
{
    if ctx.has_api_key {
        Ok((None, false))
    } else if ctx.test_mode {
        if let Some(src) = ctx
            .test_auth_source
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let secret = prepare_readonly_existing_account_credentials_with(
                ctx.host,
                require_transport,
                || extract(ctx.home, Some(src)),
                provision,
            )?;
            Ok((Some(secret), true))
        } else {
            Ok((None, false))
        }
    } else if let Some(home_dir) = ctx.home {
        match probe_default_dsh_credentials(home_dir) {
            DefaultCredentialsProbe::Absent => Ok((None, false)),
            DefaultCredentialsProbe::Present => {
                let secret = prepare_readonly_existing_account_credentials_with(
                    ctx.host,
                    require_transport,
                    || extract(Some(home_dir), None),
                    provision,
                )?;
                Ok((Some(secret), true))
            }
            DefaultCredentialsProbe::InspectionError(msg) => {
                require_transport().map_err(|e| e.with_host(ctx.host.as_str()))?;
                Err(PatmatError::new(ErrorCode::AuthDenied, msg)
                    .with_stage("dsh")
                    .with_host(ctx.host.as_str()))
            }
        }
    } else {
        Ok((None, false))
    }
}

/// Trusted local read-only credential adapter (Codex ruling #184 §1.1):
/// Opens the user's `~/.dsh/.credentials.yaml` (or `source_override` in `test_mode`), verifies
/// UID, owner-only permissions (`0600`), regular file, and zero symlinks, and extracts ONLY
/// `deepseek-account-platform/default` (official issuer `https://platform.deepseek.com`) plus
/// optional `deepseek-account-platform/device` into a [`ZeroizingSecret`] JSON payload.
///
/// FIX-28: every permission/type/reparse decision is made on the OPENED reading handle (Unix:
/// `openat(O_NOFOLLOW)` under a no-follow parent handle + `fstat`; Windows: FIX-21
/// `open_existing_private_file_windows` + `verify_owner_only_file_handle_windows`), and every
/// probe error fails closed.
///
/// NEVER writes, migrates, copies, or exposes `refs` / API keys / other records.
pub fn extract_readonly_account_credentials(
    real_home: Option<&str>,
    source_override: Option<&str>,
    expected_uid: u32,
) -> Result<ZeroizingSecret, PatmatError> {
    let cred_path = if let Some(ov) = source_override.filter(|s| !s.is_empty()) {
        PathBuf::from(ov)
    } else {
        let Some(home) = real_home.filter(|s| !s.is_empty()) else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "cannot resolve user HOME for read-only dsh existing-auth check",
            )
            .with_stage("dsh"));
        };
        Path::new(home).join(".dsh").join(".credentials.yaml")
    };

    if !cred_path.is_absolute() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "dsh credentials source path must be absolute",
        )
        .with_stage("dsh"));
    }

    // Verify parent directory is a real directory owned by expected_uid (NO symlink!).
    let Some(parent) = cred_path.parent() else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "dsh credentials source path has no parent directory",
        )
        .with_stage("dsh"));
    };
    let parent_meta = fs::symlink_metadata(parent).map_err(|_| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            "existing dsh credentials directory is missing or inaccessible",
        )
        .with_stage("dsh")
    })?;
    if !parent_meta.file_type().is_dir() || parent_meta.file_type().is_symlink() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "existing dsh credentials parent path must be a real directory (symlinks rejected)",
        )
        .with_stage("dsh"));
    }
    #[cfg(unix)]
    if parent_meta.uid() != expected_uid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "existing dsh credentials directory is not owned by the current user",
        )
        .with_stage("dsh"));
    }

    // Open the target refusing symlinks / reparse points, then decide on the opened handle.
    let file = open_credential_source_no_follow(&cred_path, parent, &parent_meta, expected_uid)?;
    let verified_len = verify_credential_source_handle_facts(credential_source_handle_facts(
        &file,
        &cred_path,
        expected_uid,
    ))?;

    let mut raw_bytes =
        Vec::with_capacity((verified_len as usize).min(MAX_CREDENTIALS_FILE_BYTES as usize));
    file.take(MAX_CREDENTIALS_FILE_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .map_err(|_| {
            zeroize_bytes(&mut raw_bytes);
            PatmatError::new(
                ErrorCode::AuthDenied,
                "failed reading existing dsh credentials file",
            )
            .with_stage("dsh")
        })?;
    if raw_bytes.len() as u64 > MAX_CREDENTIALS_FILE_BYTES {
        zeroize_bytes(&mut raw_bytes);
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "existing dsh credentials file exceeds bounded size limit",
        )
        .with_stage("dsh"));
    }

    let parsed = parse_dsh_credentials_yaml_readonly(&raw_bytes);
    zeroize_bytes(&mut raw_bytes);
    parsed
}

/// Parse ONLY `version: 1` `records` entries (`deepseek-account-platform/default` and optional
/// `deepseek-account-platform/device`) from raw `.credentials.yaml` bytes.
/// Completely ignores `refs` and all other records; NEVER logs or quotes secret values on error.
fn parse_dsh_credentials_yaml_readonly(raw: &[u8]) -> Result<ZeroizingSecret, PatmatError> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            "existing dsh credentials file is not valid UTF-8",
        )
        .with_stage("dsh")
    })?;

    let mut doc_version: Option<i64> = None;
    let mut in_records = false;
    let mut records_indent: Option<usize> = None;
    let mut current_record_key: Option<String> = None;
    let mut record_field_indent: Option<usize> = None;
    let mut in_payload = false;
    let mut payload_indent: Option<usize> = None;

    let mut default_kind: Option<String> = None;
    let mut default_version: Option<i64> = None;
    let mut default_token: Option<String> = None;
    let mut default_issuer: Option<String> = None;

    let mut device_kind: Option<String> = None;
    let mut device_id: Option<String> = None;

    for raw_line in text.lines() {
        let stripped_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = stripped_cr.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = stripped_cr.len() - stripped_cr.trim_start_matches(' ').len();

        // Top-level mapping entries (indent == 0).
        if indent == 0 {
            in_records = false;
            records_indent = None;
            current_record_key = None;
            record_field_indent = None;
            in_payload = false;
            payload_indent = None;

            if let Some((k, v)) = split_yaml_kv(trimmed) {
                let key = unquote_yaml_scalar(k);
                let val = unquote_yaml_scalar(strip_yaml_comment(v));
                if key == "version" {
                    doc_version = val.parse::<i64>().ok();
                } else if key == "records" {
                    in_records = true;
                }
            }
            continue;
        }

        if !in_records {
            continue;
        }

        // First indented line inside `records:` defines the record-key indentation level.
        let rec_indent = *records_indent.get_or_insert(indent);
        if indent < rec_indent {
            in_records = false;
            continue;
        }
        if indent == rec_indent {
            current_record_key = None;
            record_field_indent = None;
            in_payload = false;
            payload_indent = None;
            if let Some((k, v)) = split_yaml_kv(trimmed) {
                let key = unquote_yaml_scalar(k);
                let rest = strip_yaml_comment(v).trim();
                if key == "deepseek-account-platform/default"
                    || key == "deepseek-account-platform/device"
                {
                    if rest.starts_with('{') && rest.ends_with('}') {
                        // Optional flow/JSON inline record support.
                        if let Ok(obj) = serde_json::from_str::<Value>(rest) {
                            apply_inline_record_value(
                                &key,
                                &obj,
                                &mut default_kind,
                                &mut default_version,
                                &mut default_token,
                                &mut default_issuer,
                                &mut device_kind,
                                &mut device_id,
                            );
                        }
                    } else {
                        current_record_key = Some(key);
                    }
                }
            }
            continue;
        }

        let Some(ref active_key) = current_record_key else {
            continue;
        };

        let fld_indent = *record_field_indent.get_or_insert(indent);
        if indent == fld_indent {
            in_payload = false;
            payload_indent = None;
            if let Some((k, v)) = split_yaml_kv(trimmed) {
                let field = unquote_yaml_scalar(k);
                let rest = strip_yaml_comment(v).trim();
                if field == "kind" {
                    let kind_val = unquote_yaml_scalar(rest);
                    if active_key == "deepseek-account-platform/default" {
                        default_kind = Some(kind_val);
                    } else if active_key == "deepseek-account-platform/device" {
                        device_kind = Some(kind_val);
                    }
                } else if field == "payload" {
                    if rest.starts_with('{') && rest.ends_with('}') {
                        if let Ok(obj) = serde_json::from_str::<Value>(rest) {
                            apply_inline_payload_value(
                                active_key,
                                &obj,
                                &mut default_version,
                                &mut default_token,
                                &mut default_issuer,
                                &mut device_id,
                            );
                        }
                    } else {
                        in_payload = true;
                    }
                }
            }
            continue;
        }

        if in_payload && indent > fld_indent {
            let p_indent = *payload_indent.get_or_insert(indent);
            if indent == p_indent {
                if let Some((k, v)) = split_yaml_kv(trimmed) {
                    let pfield = unquote_yaml_scalar(k);
                    let pval = unquote_yaml_scalar(strip_yaml_comment(v));
                    if active_key == "deepseek-account-platform/default" {
                        match pfield.as_str() {
                            "version" => default_version = pval.parse::<i64>().ok(),
                            "token" => default_token = Some(pval),
                            "issuer" => default_issuer = Some(pval),
                            _ => {}
                        }
                    } else if active_key == "deepseek-account-platform/device" && pfield == "id" {
                        device_id = Some(pval);
                    }
                }
            }
        }
    }

    // Zeroize temporary token on any failure path.
    let validate_and_build = || -> Result<ZeroizingSecret, PatmatError> {
        if doc_version != Some(1) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "existing dsh credentials document must use version: 1 (refusing migration or unknown version)",
            )
            .with_stage("dsh"));
        }
        if default_kind.as_deref() != Some("grant") {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "existing dsh credentials do not contain a valid deepseek-account-platform/default grant",
            )
            .with_stage("dsh"));
        }
        if default_version != Some(1) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "deepseek-account-platform/default grant payload version must equal 1",
            )
            .with_stage("dsh"));
        }
        let Some(ref issuer) = default_issuer else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "deepseek-account-platform/default grant missing issuer",
            )
            .with_stage("dsh"));
        };
        if issuer != OFFICIAL_DEEPSEEK_ISSUER {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "deepseek-account-platform/default grant issuer is not the official DeepSeek platform issuer ({OFFICIAL_DEEPSEEK_ISSUER})"
                ),
            )
            .with_stage("dsh"));
        }
        let Some(ref token) = default_token else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "deepseek-account-platform/default grant missing token",
            )
            .with_stage("dsh"));
        };
        if token.is_empty() || !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "deepseek-account-platform/default grant token is empty or malformed",
            )
            .with_stage("dsh"));
        }

        let mut records_map = serde_json::Map::new();
        records_map.insert(
            "deepseek-account-platform/default".to_string(),
            json!({
                "kind": "grant",
                "payload": {
                    "version": 1,
                    "token": token,
                    "issuer": issuer,
                }
            }),
        );
        if device_kind.as_deref() == Some("grant") {
            if let Some(ref did) = device_id {
                if !did.is_empty() && did.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                    records_map.insert(
                        "deepseek-account-platform/device".to_string(),
                        json!({
                            "kind": "grant",
                            "payload": { "id": did }
                        }),
                    );
                }
            }
        }

        let json_str = serde_json::to_string(&json!({ "records": records_map })).map_err(|_| {
            PatmatError::new(
                ErrorCode::InternalError,
                "failed serializing in-memory account credentials",
            )
            .with_stage("dsh")
        })?;
        if json_str.len() > MAX_CRED_PIPE_BYTES {
            let mut s = json_str;
            zeroize_string(&mut s);
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "extracted account credentials exceed bounded in-memory transfer limit",
            )
            .with_stage("dsh"));
        }
        Ok(ZeroizingSecret::from_string(json_str))
    };

    let res = validate_and_build();
    if let Some(ref mut tok) = default_token {
        zeroize_string(tok);
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn apply_inline_record_value(
    key: &str,
    obj: &Value,
    default_kind: &mut Option<String>,
    default_version: &mut Option<i64>,
    default_token: &mut Option<String>,
    default_issuer: &mut Option<String>,
    device_kind: &mut Option<String>,
    device_id: &mut Option<String>,
) {
    if let Some(k) = obj.get("kind").and_then(Value::as_str) {
        if key == "deepseek-account-platform/default" {
            *default_kind = Some(k.to_string());
        } else if key == "deepseek-account-platform/device" {
            *device_kind = Some(k.to_string());
        }
    }
    if let Some(p) = obj.get("payload") {
        apply_inline_payload_value(
            key,
            p,
            default_version,
            default_token,
            default_issuer,
            device_id,
        );
    }
}

fn apply_inline_payload_value(
    key: &str,
    p: &Value,
    default_version: &mut Option<i64>,
    default_token: &mut Option<String>,
    default_issuer: &mut Option<String>,
    device_id: &mut Option<String>,
) {
    if key == "deepseek-account-platform/default" {
        if let Some(v) = p.get("version").and_then(Value::as_i64) {
            *default_version = Some(v);
        }
        if let Some(t) = p.get("token").and_then(Value::as_str) {
            *default_token = Some(t.to_string());
        }
        if let Some(iss) = p.get("issuer").and_then(Value::as_str) {
            *default_issuer = Some(iss.to_string());
        }
    } else if key == "deepseek-account-platform/device" {
        if let Some(id) = p.get("id").and_then(Value::as_str) {
            *device_id = Some(id.to_string());
        }
    }
}

fn split_yaml_kv(trimmed: &str) -> Option<(&str, &str)> {
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b':' => {
                let next = bytes.get(idx + 1).copied();
                if next.is_none() || next == Some(b' ') || next == Some(b'\t') {
                    return Some((trimmed[..idx].trim(), trimmed[idx + 1..].trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_yaml_comment(val: &str) -> &str {
    let trimmed = val.trim();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        // Scan until matching quote; drop trailing comment after quote.
        let quote = trimmed.as_bytes()[0];
        let bytes = trimmed.as_bytes();
        let mut i = 1;
        let mut escaped = false;
        while i < bytes.len() {
            if quote == b'"' {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    return &trimmed[..=i];
                }
            } else if bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                return &trimmed[..=i];
            }
            i += 1;
        }
        return trimmed;
    }
    // Unquoted scalar: strip `#` preceded by whitespace.
    let bytes = trimmed.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return trimmed[..i].trim_end();
        }
    }
    trimmed
}

fn unquote_yaml_scalar(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        if let Ok(decoded) = serde_json::from_str::<String>(trimmed) {
            return decoded;
        }
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].replace("''", "'");
    }
    trimmed.to_string()
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;
    use crate::daemon::dsh::auth::MAX_KNOWN_DSH_INSTANCES;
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
            config_dir: state_dir.join("config"),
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
        fs::set_permissions(&dsh_home, fs::Permissions::from_mode(0o700)).unwrap();
        let state = test_state_with_mode(tmp.path(), false);

        let base_req = DshLaunchRequest {
            run_id: None,
            auth_token: Some("secret-run-token-do-not-log".into()),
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
            use_existing_auth: false,
            require_account_model: false,
            existing_auth_source_override: None,
            dsh_bin_override: None,
            hc_session: None,
            hc_core_id: None,
            hc_xdg_runtime_dir: None,
            hc_xdg_state_home: None,
            hc_xdg_config_home: None,
        };

        // Debug redacts deepseek_api_key AND auth_token.
        let dbg = format!("{base_req:?}");
        assert!(!dbg.contains("sk-secret-do-not-log"));
        assert!(!dbg.contains("secret-run-token-do-not-log"));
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
            let reservation =
                KnownDshInstanceReservation::acquire(&state_bg.dsh.runs, HostKind::Herdr).unwrap();
            state_bg.dsh.publish_bound_session_locked(
                &state_bg,
                preliminary,
                "acp_sess_1".into(),
                incarnation,
                acp,
                Vec::new(),
                None,
                None,
                reservation,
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
        assert_eq!(state.dsh.known_dsh_instance_count(), 1);
        assert_eq!(state.dsh.pending_dsh_reservations(), 0);
        assert!(state.dsh.is_known_dsh_instance(&published.instance_id));
    }

    #[test]
    fn readonly_credential_extractor_validates_permissions_symlinks_issuer_and_strips_refs() {
        let tmp = tempfile::tempdir().unwrap();
        let dsh_dir = tmp.path().join(".dsh");
        fs::create_dir_all(&dsh_dir).unwrap();
        fs::set_permissions(&dsh_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let creds_file = dsh_dir.join(".credentials.yaml");
        let uid = unsafe { libc::geteuid() };

        // 1. Valid version-1 document with refs (MUST be stripped!) + other records (MUST be stripped!)
        //    + official deepseek-account-platform/default + device.
        let yaml = r#"version: 1
refs:
  DEEPSEEK_API_KEY: sk-should-never-leak
  OPENAI_API_KEY: sk-openai-never-leak
records:
  other-plugin/secret:
    kind: grant
    payload:
      token: other-secret
  deepseek-account-platform/default:
    kind: grant
    payload:
      version: 1
      token: "dsh_mock_synthetic_token_123"
      issuer: https://platform.deepseek.com
  deepseek-account-platform/device:
    kind: grant
    payload:
      id: 11111111-2222-4333-8444-555555555555
"#;
        fs::write(&creds_file, yaml).unwrap();
        fs::set_permissions(&creds_file, fs::Permissions::from_mode(0o600)).unwrap();

        let extracted =
            extract_readonly_account_credentials(Some(&tmp.path().to_string_lossy()), None, uid)
                .unwrap();
        let dbg = format!("{extracted:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("dsh_mock_synthetic_token_123"));

        let val: Value = serde_json::from_str(extracted.as_str()).unwrap();
        assert!(!extracted.as_str().contains("sk-should-never-leak"));
        assert!(!extracted.as_str().contains("sk-openai-never-leak"));
        assert!(!extracted.as_str().contains("other-secret"));
        assert_eq!(
            val.pointer("/records/deepseek-account-platform~1default/payload/token")
                .and_then(Value::as_str),
            Some("dsh_mock_synthetic_token_123")
        );
        assert_eq!(
            val.pointer("/records/deepseek-account-platform~1device/payload/id")
                .and_then(Value::as_str),
            Some("11111111-2222-4333-8444-555555555555")
        );

        // 2. Rejects insecure permissions (0644).
        fs::set_permissions(&creds_file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            extract_readonly_account_credentials(Some(&tmp.path().to_string_lossy()), None, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        fs::set_permissions(&creds_file, fs::Permissions::from_mode(0o600)).unwrap();

        // 3. Rejects non-official issuer without touching the file!
        let bad_issuer = r#"version: 1
records:
  deepseek-account-platform/default:
    kind: grant
    payload:
      version: 1
      token: dsh_mock_evil_issuer_tok
      issuer: https://evil.example.com
"#;
        fs::write(&creds_file, bad_issuer).unwrap();
        let err =
            extract_readonly_account_credentials(Some(&tmp.path().to_string_lossy()), None, uid)
                .unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(!err.message.contains("dsh_mock_evil_issuer_tok"));
        assert_eq!(fs::read_to_string(&creds_file).unwrap(), bad_issuer);

        // 4. Rejects unversioned flat layout (never migrates!).
        let flat = "DEEPSEEK_API_KEY: sk-flat\n";
        fs::write(&creds_file, flat).unwrap();
        assert_eq!(
            extract_readonly_account_credentials(Some(&tmp.path().to_string_lossy()), None, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        assert_eq!(fs::read_to_string(&creds_file).unwrap(), flat);

        // 5. Rejects symlinked credentials file!
        let real_target = tmp.path().join("target.yaml");
        fs::write(&real_target, yaml).unwrap();
        fs::set_permissions(&real_target, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&creds_file).unwrap();
        std::os::unix::fs::symlink(&real_target, &creds_file).unwrap();
        assert_eq!(
            extract_readonly_account_credentials(Some(&tmp.path().to_string_lossy()), None, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
    }

    #[test]
    fn prod_launch_rejects_existing_auth_source_override_outside_test_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let dsh_home = tmp.path().join("dsh_home");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&dsh_home).unwrap();
        fs::set_permissions(&dsh_home, fs::Permissions::from_mode(0o700)).unwrap();
        let state = test_state_with_mode(tmp.path(), false);

        let req = DshLaunchRequest {
            run_id: None,
            auth_token: None,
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
            patmat_bin: None,
            deepseek_api_key: None,
            use_existing_auth: true,
            require_account_model: true,
            existing_auth_source_override: Some("/tmp/fake.yaml".into()),
            dsh_bin_override: None,
            hc_session: None,
            hc_core_id: None,
            hc_xdg_runtime_dir: None,
            hc_xdg_state_home: None,
            hc_xdg_config_home: None,
        };
        let err = state.dsh.launch_and_bind(&state, req).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("existing_auth_source_override"));
    }

    #[test]
    fn s2_ensure_private_non_symlink_dir_enforces_uid_mode_type_without_auto_chmod() {
        let tmp = tempfile::tempdir().unwrap();
        let uid = unsafe { libc::geteuid() };

        // 1. Existing 0700 real directory owned by expected_uid succeeds.
        let ok_dir = tmp.path().join("ok_0700");
        fs::create_dir(&ok_dir).unwrap();
        fs::set_permissions(&ok_dir, fs::Permissions::from_mode(0o700)).unwrap();
        ensure_private_non_symlink_dir(&ok_dir, "dsh_home", HostKind::Hc, uid).unwrap();

        // 2. Existing 0755 and 0777 directories are rejected WITHOUT auto-chmod.
        for (name, bad_mode) in [("bad_0755", 0o755u32), ("bad_0777", 0o777u32)] {
            let p = tmp.path().join(name);
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(bad_mode)).unwrap();
            let err =
                ensure_private_non_symlink_dir(&p, "isolated_home", HostKind::Hc, uid).unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert!(
                err.message.contains("insecure permissions"),
                "unexpected err: {err:?}"
            );
            let mode_after = fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode_after, bad_mode,
                "ensure_private_non_symlink_dir must NEVER auto-chmod existing dir {name}"
            );
        }

        // 3. Wrong owner UID is rejected for BOTH existing and newly created directories.
        let wrong_uid = uid.wrapping_add(1);
        let err_uid_existing =
            ensure_private_non_symlink_dir(&ok_dir, "dsh_home", HostKind::Hc, wrong_uid)
                .unwrap_err();
        assert_eq!(err_uid_existing.code, ErrorCode::AuthDenied);
        assert!(err_uid_existing.message.contains("owned by uid"));

        let new_wrong_uid = tmp.path().join("new_wrong_uid");
        let err_uid_new =
            ensure_private_non_symlink_dir(&new_wrong_uid, "dsh_home", HostKind::Hc, wrong_uid)
                .unwrap_err();
        assert_eq!(err_uid_new.code, ErrorCode::AuthDenied);
        assert!(err_uid_new.message.contains("owned by uid"));

        // 4. Non-directory (regular file), valid symlink, and dangling symlink are all rejected.
        let reg_file = tmp.path().join("not_a_dir");
        fs::write(&reg_file, b"file").unwrap();
        assert_eq!(
            ensure_private_non_symlink_dir(&reg_file, "dsh_home", HostKind::Hc, uid)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        let valid_link = tmp.path().join("valid_link");
        std::os::unix::fs::symlink(&ok_dir, &valid_link).unwrap();
        assert_eq!(
            ensure_private_non_symlink_dir(&valid_link, "dsh_home", HostKind::Hc, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        let dangling_link = tmp.path().join("dangling_link");
        std::os::unix::fs::symlink(tmp.path().join("does_not_exist"), &dangling_link).unwrap();
        assert_eq!(
            ensure_private_non_symlink_dir(&dangling_link, "dsh_home", HostKind::Hc, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 4b. Intermediate ancestor symlinks (`<dir>/sym/existing_0700_sub` and
        //     `<dir>/sym/existing_0700_sub/new_dir`) MUST be rejected with `AuthDenied` and
        //     must NEVER create directories through `sym`!
        let real_parent = tmp.path().join("real_parent");
        let existing_0700_sub = real_parent.join("existing_0700_sub");
        fs::create_dir_all(&existing_0700_sub).unwrap();
        fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&existing_0700_sub, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_parent = tmp.path().join("sym_parent");
        std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();

        let via_sym_existing = sym_parent.join("existing_0700_sub");
        assert_eq!(
            ensure_private_non_symlink_dir(&via_sym_existing, "dsh_home", HostKind::Hc, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied,
            "existing 0700 dir behind intermediate symlink must be rejected"
        );
        let via_sym_new = sym_parent.join("existing_0700_sub").join("new_dir");
        assert_eq!(
            ensure_private_non_symlink_dir(&via_sym_new, "isolated_home", HostKind::Hc, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied,
            "new dir beneath existing dir behind intermediate symlink must be rejected"
        );
        assert!(
            !existing_0700_sub.join("new_dir").exists(),
            "ensure_private_non_symlink_dir must NEVER create directories through an intermediate symlink"
        );

        // 5. Newly created directory succeeds with 0700 mode.
        let created_dir = tmp.path().join("created").join("nested");
        ensure_private_non_symlink_dir(&created_dir, "dsh_home", HostKind::Hc, uid).unwrap();
        let meta = fs::symlink_metadata(&created_dir).unwrap();
        assert!(meta.file_type().is_dir() && !meta.file_type().is_symlink());
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.permissions().mode() & 0o077, 0);
    }

    #[test]
    fn s2_p5_hc_core_observation_retries_transient_failure_and_fails_closed_on_faults() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("core.sock");
        fs::write(&sock, b"sock").unwrap();
        let meta = fs::symlink_metadata(&sock).unwrap();
        let sock_gen = format!("sock:{}:{}", meta.dev(), meta.ino());
        let sock_str = sock.to_string_lossy().into_owned();

        // 1. Transient failure once -> recovers on attempt 2 -> Verified.
        let mut calls = 0usize;
        let recovered = probe_hc_core_observation_with_runner(
            &sock_str,
            Some(&sock_gen),
            Some("core-1"),
            |_| {
                calls += 1;
                if calls == 1 {
                    Ok((Some(1), String::new(), "temporary busy".to_string()))
                } else {
                    Ok((
                        Some(0),
                        r#"{"core":{"id":"core-1"}}"#.to_string(),
                        String::new(),
                    ))
                }
            },
        );
        assert_eq!(
            recovered.observation,
            HcCoreObservation::Verified("core-1".into())
        );
        assert_eq!(calls, 2);

        // 2. Persistent failure, timeout/invocation error, invalid JSON, empty ID, and `"unknown"`
        //    all return `Unverified` (NEVER `Verified` or `ConfirmedGone`).
        for (label, resp) in [
            (
                "nonzero_exit",
                Ok((Some(1), String::new(), "core unreachable".to_string())),
            ),
            ("timeout_err", Err("timed out".to_string())),
            (
                "invalid_json",
                Ok((Some(0), "not-json{".to_string(), String::new())),
            ),
            (
                "missing_id",
                Ok((Some(0), r#"{"core":{}}"#.to_string(), String::new())),
            ),
            (
                "empty_id",
                Ok((Some(0), r#"{"core":{"id":""}}"#.to_string(), String::new())),
            ),
            (
                "unknown_sentinel",
                Ok((
                    Some(0),
                    r#"{"core":{"id":"unknown"}}"#.to_string(),
                    String::new(),
                )),
            ),
        ] {
            let mut attempts = 0usize;
            let obs = probe_hc_core_observation_with_runner(
                &sock_str,
                Some(&sock_gen),
                Some("core-1"),
                |_| {
                    attempts += 1;
                    resp.clone()
                },
            );
            assert_eq!(
                obs.observation,
                HcCoreObservation::Unverified,
                "case {label} must fail closed as Unverified: {obs:?}"
            );
            assert_eq!(attempts, HC_CORE_STATUS_MAX_ATTEMPTS);
        }

        // 3. Missing or `"unknown"` expected_core_id fails closed immediately with 0 calls.
        for bad_expected in [None, Some(""), Some("unknown"), Some("UNKNOWN")] {
            let mut invoked = 0usize;
            let obs = probe_hc_core_observation_with_runner(
                &sock_str,
                Some(&sock_gen),
                bad_expected,
                |_| {
                    invoked += 1;
                    Ok((
                        Some(0),
                        r#"{"core":{"id":"unknown"}}"#.to_string(),
                        String::new(),
                    ))
                },
            );
            assert_eq!(obs.observation, HcCoreObservation::Unverified);
            assert_eq!(invoked, 0);
        }

        // 4. Replaced core ID fails closed immediately as `Replaced` without retrying.
        let mut repl_calls = 0usize;
        let repl = probe_hc_core_observation_with_runner(
            &sock_str,
            Some(&sock_gen),
            Some("core-1"),
            |_| {
                repl_calls += 1;
                Ok((
                    Some(0),
                    r#"{"core":{"id":"core-2"}}"#.to_string(),
                    String::new(),
                ))
            },
        );
        assert_eq!(repl.observation, HcCoreObservation::Replaced);
        assert_eq!(repl_calls, 1);

        // 5. Socket replaced (different inode) -> `Replaced` without invoking status!
        let sock_replaced = tmp.path().join("core_repl.sock");
        fs::write(&sock_replaced, b"new").unwrap();
        fs::rename(&sock_replaced, &sock).unwrap();
        let mut sock_repl_calls = 0usize;
        let obs_sock_repl = probe_hc_core_observation_with_runner(
            &sock_str,
            Some(&sock_gen),
            Some("core-1"),
            |_| {
                sock_repl_calls += 1;
                Ok((
                    Some(0),
                    r#"{"core":{"id":"core-1"}}"#.to_string(),
                    String::new(),
                ))
            },
        );
        assert_eq!(obs_sock_repl.observation, HcCoreObservation::Replaced);
        assert_eq!(sock_repl_calls, 0);

        // 6. Socket disappears -> `Unverified` (NEVER `ConfirmedGone` and NEVER downgraded!).
        fs::remove_file(&sock).unwrap();
        let mut sock_gone_calls = 0usize;
        let obs_sock_gone = probe_hc_core_observation_with_runner(
            &sock_str,
            Some(&sock_gen),
            Some("core-1"),
            |_| {
                sock_gone_calls += 1;
                Ok((
                    Some(0),
                    r#"{"core":{"id":"core-1"}}"#.to_string(),
                    String::new(),
                ))
            },
        );
        assert_eq!(obs_sock_gone.observation, HcCoreObservation::Unverified);
        assert_eq!(sock_gone_calls, 0);
    }

    #[test]
    fn s2_p5_structured_not_found_and_pid_reuse_verification_fail_closed() {
        // Structured JSON `not_found` accepted; broad free-text substrings rejected.
        assert!(is_structured_hc_not_found("", r#"{"error":"not_found"}"#));
        assert!(is_structured_hc_not_found(
            "",
            r#"{"error":{"kind":"not_found","message":"no terminal t1"}}"#
        ));
        assert!(is_structured_hc_not_found(
            "",
            r#"{"error":{"code":"not_found","message":"missing"}}"#
        ));
        assert!(!is_structured_hc_not_found("", "socket not found"));
        assert!(!is_structured_hc_not_found("", "hc: command not found"));
        assert!(!is_structured_hc_not_found(
            "",
            r#"{"error":{"kind":"internal","message":"core not found"}}"#
        ));

        // Process verification rejects missing, replaced, and reused PIDs.
        let my_pid = std::process::id();
        let (my_start_us, _) =
            process_start_time_and_ppid(my_pid as i32).expect("current pid metadata");
        assert_eq!(
            verify_hc_terminal_process_identity("t1", &[my_pid], &[], true),
            HcTerminalProcessMatch::Refused(
                "expected process pid missing for hc terminal t1".into()
            )
        );
        assert!(matches!(
            verify_hc_terminal_process_identity("t1", &[], &[(my_pid, Some(my_start_us))], true),
            HcTerminalProcessMatch::Refused(_)
        ));
        assert!(matches!(
            verify_hc_terminal_process_identity(
                "t1",
                &[my_pid],
                &[(my_pid, Some(my_start_us.wrapping_add(1)))],
                true
            ),
            HcTerminalProcessMatch::Refused(msg) if msg.contains("reused")
        ));
        assert!(matches!(
            verify_hc_terminal_process_identity("t1", &[999_999], &[(my_pid, Some(my_start_us))], true),
            HcTerminalProcessMatch::Refused(msg) if msg.contains("replaced")
        ));
        assert_eq!(
            verify_hc_terminal_process_identity(
                "t1",
                &[my_pid],
                &[(my_pid, Some(my_start_us))],
                true
            ),
            HcTerminalProcessMatch::MatchedAlive
        );

        // Missing expected start_us MUST fail closed (Refused) for live, finished, and descendant matches.
        assert!(matches!(
            verify_hc_terminal_process_identity("t1", &[my_pid], &[(my_pid, None)], true),
            HcTerminalProcessMatch::Refused(msg) if msg.contains("start time missing")
        ));
        assert!(matches!(
            verify_hc_terminal_process_identity("t1", &[my_pid], &[(my_pid, None)], false),
            HcTerminalProcessMatch::Refused(msg) if msg.contains("start time missing")
        ));
        struct ChildReaper(std::process::Child);
        impl Drop for ChildReaper {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let child = ChildReaper(
            Command::new("/bin/sleep")
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sleep child"),
        );
        let child_pid = child.0.id();
        assert!(matches!(
            verify_hc_terminal_process_identity("t1", &[child_pid], &[(my_pid, None)], true),
            HcTerminalProcessMatch::Refused(msg) if msg.contains("start time missing")
        ));
        assert_eq!(
            verify_hc_terminal_process_identity(
                "t1",
                &[child_pid],
                &[(child_pid, None), (my_pid, Some(my_start_us))],
                true
            ),
            HcTerminalProcessMatch::MatchedAlive
        );
        drop(child);

        // Concrete socket endpoints MUST fail closed when `expected_socket_gen` is non-`"sock:"`.
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("concrete.sock");
        fs::write(&sock, b"s").unwrap();
        let sock_meta = fs::symlink_metadata(&sock).unwrap();
        let valid_gen = format!("sock:{}:{}", sock_meta.dev(), sock_meta.ino());
        let sock_str = sock.to_string_lossy().into_owned();
        assert!(verify_socket_incarnation(&sock_str, Some(&valid_gen)).is_none());
        for bad_gen in ["logical:/tmp/concrete.sock", "", "unknown", "gen-1"] {
            let res = verify_socket_incarnation(&sock_str, Some(bad_gen))
                .expect("non-sock generation on concrete endpoint MUST fail closed");
            assert_eq!(
                res.observation,
                HcCoreObservation::Unverified,
                "bad_gen={bad_gen:?}: {res:?}"
            );
        }
        // Non-concrete endpoints (`""` or `"default"`) skip socket-file verification.
        assert!(verify_socket_incarnation("", Some("logical:none")).is_none());
        assert!(verify_socket_incarnation("default", Some("logical:default")).is_none());
    }

    #[test]
    fn r2_extract_hc_terminal_pid_boundary_cases() {
        // Out-of-range / non-positive / non-integer values MUST return None.
        assert_eq!(extract_hc_terminal_pid(&json!({"pid": 0})), None);
        assert_eq!(extract_hc_terminal_pid(&json!({"pid": -1})), None);
        assert_eq!(
            extract_hc_terminal_pid(&json!({"pid": (i32::MAX as u64) + 1})),
            None
        );
        assert_eq!(extract_hc_terminal_pid(&json!({"pid": "4242"})), None);
        assert_eq!(extract_hc_terminal_pid(&json!({"pid": null})), None);

        // Inclusive valid boundaries [1, i32::MAX].
        assert_eq!(extract_hc_terminal_pid(&json!({"pid": 1})), Some(1));
        assert_eq!(
            extract_hc_terminal_pid(&json!({"pid": i32::MAX as u64})),
            Some(i32::MAX as u32)
        );

        // Null or out-of-range top-level `/pid` falls back to `/process/pid`, `/foreground/pid`,
        // and `/program/pid` in precedence order.
        assert_eq!(
            extract_hc_terminal_pid(&json!({"pid": null, "foreground": {"pid": 4242}})),
            Some(4242)
        );
        assert_eq!(
            extract_hc_terminal_pid(&json!({"pid": 0, "foreground": {"pid": 4242}})),
            Some(4242)
        );
        assert_eq!(
            extract_hc_terminal_pid(&json!({"pid": -1, "process": {"pid": 4243}})),
            Some(4243)
        );
        assert_eq!(
            extract_hc_terminal_pid(
                &json!({"pid": (i32::MAX as u64) + 1, "program": {"pid": 4244}})
            ),
            Some(4244)
        );
    }

    #[test]
    fn r2_hc_terminal_pid_backfill_retries_live_and_fails_closed_on_core_or_socket_mismatch() {
        let my_pid = std::process::id();
        let (my_start_us, _) =
            process_start_time_and_ppid(my_pid as i32).expect("current pid metadata");
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("hc.sock");
        fs::write(&sock, b"s1").unwrap();
        let sock_meta = fs::symlink_metadata(&sock).unwrap();
        let sock_gen = format!("sock:{}:{}", sock_meta.dev(), sock_meta.ino());
        let sock_str = sock.to_string_lossy().into_owned();

        // 1. Momentary missing `pid` while `state == "live"` recovers on retry and captures
        //    verified `(Some(pid), Some(start_us))` once core status matches.
        let mut get_calls = 0usize;
        let mut status_calls = 0usize;
        let res = backfill_hc_terminal_process_identity_with_runner(
            &sock_str,
            Some(&sock_gen),
            Some("core-r2-1"),
            "t1",
            |_| {
                get_calls += 1;
                if get_calls == 1 {
                    Ok((
                        Some(0),
                        r#"{"address":"t1","state":"live"}"#.into(),
                        String::new(),
                    ))
                } else {
                    Ok((
                        Some(0),
                        format!(r#"{{"address":"t1","state":"live","pid":{my_pid}}}"#),
                        String::new(),
                    ))
                }
            },
            |_| {
                status_calls += 1;
                Ok((
                    Some(0),
                    r#"{"core":{"id":"core-r2-1"}}"#.into(),
                    String::new(),
                ))
            },
        );
        assert_eq!(res, (Some(my_pid), Some(my_start_us)));
        assert_eq!(get_calls, 2);
        assert_eq!(status_calls, 1);

        // 2. Falls back to `/foreground/pid` when top-level `/pid` is absent.
        let res_fg = backfill_hc_terminal_process_identity_with_runner(
            &sock_str,
            Some(&sock_gen),
            Some("core-r2-1"),
            "t1",
            |_| {
                Ok((
                    Some(0),
                    format!(r#"{{"address":"t1","state":"live","foreground":{{"pid":{my_pid}}}}}"#),
                    String::new(),
                ))
            },
            |_| {
                Ok((
                    Some(0),
                    r#"{"core":{"id":"core-r2-1"}}"#.into(),
                    String::new(),
                ))
            },
        );
        assert_eq!(res_fg, (Some(my_pid), Some(my_start_us)));

        // 3. Permanent missing `pid` while live exhausts bounded retries and returns `(None, None)`.
        let mut missing_calls = 0usize;
        let res_missing = backfill_hc_terminal_process_identity_with_runner(
            &sock_str,
            Some(&sock_gen),
            Some("core-r2-1"),
            "t1",
            |_| {
                missing_calls += 1;
                Ok((
                    Some(0),
                    r#"{"address":"t1","state":"live"}"#.into(),
                    String::new(),
                ))
            },
            |_| panic!("status probe should not run when no pid was observed"),
        );
        assert_eq!(res_missing, (None, None));
        assert_eq!(missing_calls, HC_TERMINAL_PID_BACKFILL_MAX_ATTEMPTS);

        // 4. Non-live terminal (with or without `pid` — prevents PID-reuse TOCTOU), non-zero exit,
        //    malformed JSON, and missing/non-string/mismatched `address` all fail closed
        //    immediately on attempt 1 with ZERO `hc server status` probes.
        for (label, resp) in [
            (
                "finished_no_pid",
                Ok((
                    Some(0),
                    r#"{"address":"t1","state":"finished"}"#.into(),
                    String::new(),
                )),
            ),
            (
                "finished_with_pid",
                Ok((
                    Some(0),
                    format!(r#"{{"address":"t1","state":"finished","pid":{my_pid}}}"#),
                    String::new(),
                )),
            ),
            (
                "missing_state_with_pid",
                Ok((
                    Some(0),
                    format!(r#"{{"address":"t1","pid":{my_pid}}}"#),
                    String::new(),
                )),
            ),
            (
                "nonzero_exit",
                Ok((Some(1), String::new(), r#"{"error":"backend_busy"}"#.into())),
            ),
            (
                "malformed_json",
                Ok((Some(0), "not-json".into(), String::new())),
            ),
            (
                "addr_mismatch",
                Ok((
                    Some(0),
                    format!(r#"{{"address":"t99","state":"live","pid":{my_pid}}}"#),
                    String::new(),
                )),
            ),
            (
                "missing_addr",
                Ok((
                    Some(0),
                    format!(r#"{{"state":"live","pid":{my_pid}}}"#),
                    String::new(),
                )),
            ),
            (
                "null_addr",
                Ok((
                    Some(0),
                    format!(r#"{{"address":null,"state":"live","pid":{my_pid}}}"#),
                    String::new(),
                )),
            ),
            (
                "int_addr",
                Ok((
                    Some(0),
                    format!(r#"{{"address":123,"state":"live","pid":{my_pid}}}"#),
                    String::new(),
                )),
            ),
        ] {
            let mut calls = 0usize;
            let got = backfill_hc_terminal_process_identity_with_runner(
                &sock_str,
                Some(&sock_gen),
                Some("core-r2-1"),
                "t1",
                |_| {
                    calls += 1;
                    resp.clone()
                },
                |_| panic!("case={label}: status probe must not run on rejected hc get"),
            );
            assert_eq!(got, (None, None), "case={label}");
            assert_eq!(calls, 1, "case={label} must fail closed immediately");
        }

        // 4b. Single-response verification helper MUST reject when pre-`hc get` socket check
        //     failed (`pre_get_socket_ok == false`) without probing core status or returning PID.
        let valid_live_payload = json!({"address": "t1", "state": "live", "pid": my_pid});
        let pre_sock_rej = verify_hc_get_backfill_response_with_runner(
            false,
            &valid_live_payload,
            "t1",
            &sock_str,
            Some(&sock_gen),
            Some("core-r2-1"),
            |_| panic!("status probe must not run when pre-hc-get socket check failed"),
        );
        assert_eq!(pre_sock_rej, HcBackfillSingleResponse::CoreOrSocketRejected);

        // 5. Replaced/unknown/failing core status MUST reject the observed PID (fail closed!).
        for (label, status_resp) in [
            (
                "core_replaced",
                Ok((
                    Some(0),
                    r#"{"core":{"id":"core-REPLACED"}}"#.into(),
                    String::new(),
                )),
            ),
            (
                "core_unknown",
                Ok((
                    Some(0),
                    r#"{"core":{"id":"unknown"}}"#.into(),
                    String::new(),
                )),
            ),
            ("status_error", Ok((Some(1), String::new(), "err".into()))),
        ] {
            let got = backfill_hc_terminal_process_identity_with_runner(
                &sock_str,
                Some(&sock_gen),
                Some("core-r2-1"),
                "t1",
                |_| {
                    Ok((
                        Some(0),
                        format!(r#"{{"address":"t1","state":"live","pid":{my_pid}}}"#),
                        String::new(),
                    ))
                },
                |_| status_resp.clone(),
            );
            assert_eq!(
                got,
                (None, None),
                "case={label} must refuse unverified/replaced core PID"
            );
        }

        // 6. Socket inode replaced or missing MUST fail closed without even trusting `hc get`!
        let sock_new = tmp.path().join("hc_new.sock");
        fs::write(&sock_new, b"s2").unwrap();
        fs::rename(&sock_new, &sock).unwrap();
        let got_repl_sock = backfill_hc_terminal_process_identity_with_runner(
            &sock_str,
            Some(&sock_gen),
            Some("core-r2-1"),
            "t1",
            |_| panic!("hc get must not run after socket inode changed"),
            |_| panic!("hc status must not run after socket inode changed"),
        );
        assert_eq!(got_repl_sock, (None, None));
    }

    pub(crate) struct MockHerdrDshHarness {
        pub tmp: tempfile::TempDir,
        pub state_dir: PathBuf,
        pub runtime_dir: PathBuf,
        pub ws_root: PathBuf,
        pub work_dir: PathBuf,
        pub mock_state: PathBuf,
        pub herdr_bin: PathBuf,
        pub hc_bin: PathBuf,
        pub dsh_bin: PathBuf,
        pub sock_path: PathBuf,
        pub sock_gen: String,
    }

    impl MockHerdrDshHarness {
        pub(crate) fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let state_dir = tmp.path().join("state");
            let runtime_dir = tmp.path().join("run");
            let ws_root = tmp.path().join("iso_ws");
            let work_dir = ws_root.join("work");
            let bin_dir = tmp.path().join("bin");
            let mock_state = tmp.path().join("mock_state");
            let panes_dir = mock_state.join("panes");
            for d in [
                &state_dir,
                &runtime_dir,
                &ws_root,
                &work_dir,
                &bin_dir,
                &mock_state,
                &panes_dir,
            ] {
                fs::create_dir_all(d).unwrap();
                fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
            }

            let sock_file = tmp.path().join("herdr.sock");
            fs::write(&sock_file, b"").unwrap();
            let sock_path = fs::canonicalize(&sock_file).unwrap();
            let sock_gen = endpoint_generation(&sock_path.to_string_lossy());

            let dsh_bin = bin_dir.join("dsh");
            fs::write(&dsh_bin, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&dsh_bin, fs::Permissions::from_mode(0o755)).unwrap();

            let hc_bin = bin_dir.join("hc");
            let hc_script = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 1\n",
                mock_state.join("hc_invocations.log").display()
            );
            fs::write(&hc_bin, hc_script).unwrap();
            fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();

            let agents_json = json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p10",
                            "name": "alice",
                            "agent": "claude",
                            "agent_status": "idle",
                            "terminal_id": "term_10",
                            "agent_session": {
                                "agent": "claude",
                                "source": "herdr:claude",
                                "kind": "id",
                                "value": "sess-alice-1"
                            },
                            "tokens": { "name": "alice" }
                        },
                        {
                            "pane_id": "w1:p11",
                            "name": "bob",
                            "agent": "codex",
                            "agent_status": "idle",
                            "terminal_id": "term_11",
                            "agent_session": {
                                "agent": "codex",
                                "source": "herdr:codex",
                                "kind": "id",
                                "value": "sess-bob-1"
                            },
                            "tokens": { "name": "bob" }
                        }
                    ]
                }
            });
            fs::write(mock_state.join("agents.json"), agents_json.to_string()).unwrap();
            fs::write(mock_state.join("mode.txt"), "ok").unwrap();

            let herdr_bin = bin_dir.join("herdr");
            let herdr_script = format!(
                r#"#!/usr/bin/env python3
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

STATE = Path({mock_state:?})
SOCK = {sock_str:?}
DSH_BIN = {dsh_str:?}
WRITE_LOCK = threading.Lock()
PERM_EVENTS = {{}}
PERM_OUTCOMES = {{}}

def send_json(wf, obj):
    with WRITE_LOCK:
        wf.write(json.dumps(obj) + "\n")
        wf.flush()

def wait_gate(path, timeout=30.0):
    if not path or path == "-":
        return
    dl = time.time() + timeout
    while time.time() < dl and not os.path.exists(path):
        time.sleep(0.01)

def handle_mock_prompt(wf, req_id, sid, text):
    # FIX-27 directives: MOCK_HOLD <gate> | MOCK_PERMISSION <pre_gate|-> <post_gate|-> |
    # MOCK_REJECT (definite pre-execution -32602) | MOCK_UNKNOWN (ambiguous -32000).
    if "MOCK_REJECT" in text:
        send_json(wf, {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32602, "message": "mock invalid params"}}}})
        return
    if "MOCK_UNKNOWN" in text:
        send_json(wf, {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32000, "message": "mock ambiguous failure"}}}})
        return
    send_json(wf, {{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": sid, "update": {{"sessionUpdate": "agent_thought_chunk", "content": {{"type": "text", "text": "working"}}}}}}}})
    hold = re.search(r"MOCK_HOLD\s+(\S+)", text)
    perm = re.search(r"MOCK_PERMISSION\s+(\S+)\s+(\S+)", text)
    if hold:
        wait_gate(hold.group(1))
    elif perm:
        wait_gate(perm.group(1))
        perm_id = "perm-" + str(req_id)
        ev = threading.Event()
        PERM_EVENTS[perm_id] = ev
        send_json(wf, {{"jsonrpc": "2.0", "id": perm_id, "method": "session/request_permission", "params": {{"sessionId": sid, "toolCall": {{"toolCallId": "tc-" + perm_id, "title": "Run mock tool"}}, "options": [{{"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"}}, {{"optionId": "reject-once", "name": "Reject", "kind": "reject_once"}}]}}}})
        ev.wait(30.0)
        with (STATE / "perm_outcomes.log").open("a") as f:
            f.write(json.dumps(PERM_OUTCOMES.get(perm_id)) + "\n")
        wait_gate(perm.group(2))
    send_json(wf, {{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}})

def safe_pane(p):
    return p.replace(":", "_").replace("/", "_")

def run_bridge(pane_id, attach_sock, token_file, mode):
    child = None
    sock = None
    try:
        if mode == "delay_handshake":
            time.sleep(0.15)
        tok = Path(token_file).read_text().strip()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(15.0)
        sock.connect(attach_sock)
        if mode == "fail_attach":
            sock.sendall((json.dumps({{"token": "bad-token", "wrapper_pid": os.getpid()}}) + "\n").encode())
            # Keep the mock bridge process alive until the daemon reads the bad token and closes
            # the socket; exiting immediately races `/proc/<pid>/stat` inspection on Linux.
            try:
                sock.recv(1)
            except Exception:
                pass
            return
        child = subprocess.Popen(
            ["/bin/sleep", "30"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        pane_file = STATE / "panes" / (safe_pane(pane_id) + ".json")
        tmp_file = STATE / "panes" / (safe_pane(pane_id) + f".{{os.getpid()}}.tmp")
        tmp_file.write_text(json.dumps({{"wrapper_pid": os.getpid(), "dsh_pid": child.pid}}))
        os.replace(tmp_file, pane_file)

        rf = sock.makefile("r", encoding="utf-8", newline="\n")
        wf = sock.makefile("w", encoding="utf-8", newline="\n")
        wf.write(json.dumps({{"token": tok, "wrapper_pid": os.getpid()}}) + "\n")
        wf.flush()
        ack_line = rf.readline()
        if not ack_line:
            return
        wf.write(json.dumps({{"dsh_pid": child.pid, "executable": DSH_BIN, "profile": "acp"}}) + "\n")
        wf.flush()
        bound_line = rf.readline()
        if not bound_line:
            return
        sock.settimeout(30.0)
        for line in rf:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            req_id = msg.get("id")
            method = msg.get("method", "")
            if not method and req_id in PERM_EVENTS:
                PERM_OUTCOMES[req_id] = msg.get("result")
                PERM_EVENTS.pop(req_id).set()
                continue
            if method == "initialize":
                if mode == "fail_initialize":
                    wf.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32000, "message": "mock initialize failure"}}}}) + "\n")
                    wf.flush()
                    return
                wf.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"protocolVersion": 1, "agentInfo": {{"name": "mock-dsh", "version": "0.1"}}}}}}) + "\n")
                wf.flush()
            elif method == "session/new":
                if mode == "fail_session_new":
                    wf.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32000, "message": "mock session/new failure"}}}}) + "\n")
                    wf.flush()
                    return
                wf.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{"sessionId": "acp-mock-" + pane_id}}}}) + "\n")
                wf.flush()
            elif method == "session/prompt":
                with (STATE / "acp_prompts.log").open("a") as f:
                    f.write(json.dumps({{"pane_id": pane_id, "params": msg.get("params")}}) + "\n")
                params = msg.get("params") or {{}}
                text = "\n".join(b.get("text", "") for b in params.get("prompt", []) if b.get("type") == "text")
                if "MOCK_" in text:
                    threading.Thread(target=handle_mock_prompt, args=(wf, req_id, params.get("sessionId", ""), text), daemon=True).start()
                    continue
                send_json(wf, {{"jsonrpc": "2.0", "id": req_id, "result": {{"stopReason": "end_turn"}}}})
            elif method == "session/close":
                wf.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}}) + "\n")
                wf.flush()
                return
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        if child is not None:
            try:
                child.terminate()
                child.wait(timeout=2.0)
            except Exception:
                try:
                    child.kill()
                except Exception:
                    pass

def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(1)
    if args[0] == "__bridge__":
        run_bridge(args[1], args[2], args[3], args[4])
        return
    if args[0] == "session" and len(args) >= 2 and args[1] == "list":
        print(json.dumps({{"sessions": [{{"name": "dev", "socket_path": SOCK, "running": True, "pid": 4242}}]}}))
        return
    if args[0] == "agent" and len(args) >= 2 and args[1] == "list":
        print((STATE / "agents.json").read_text())
        return
    if args[0] == "agent" and len(args) >= 3 and args[1] == "get":
        pane_id = args[2]
        agents = json.loads((STATE / "agents.json").read_text()).get("result", {{}}).get("agents", [])
        for a in agents:
            if a.get("pane_id") == pane_id:
                print(json.dumps({{"result": {{"agent": a}}}}))
                return
        print(json.dumps({{"result": {{}}}}))
        return
    if args[0] == "agent" and len(args) >= 2 and args[1] == "prompt":
        with (STATE / "agent_prompt.log").open("a") as f:
            f.write(json.dumps(args[2:]) + "\n")
        print(json.dumps({{"result": {{"agent_status": "working"}}}}))
        return
    if args[0] == "agent" and len(args) >= 2 and args[1] == "read":
        print("\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n  ? for shortcuts")
        return
    if args[0] == "pane" and len(args) >= 4 and args[1] == "run":
        pane_id = args[2]
        cmd_str = args[3]
        with (STATE / "pane_run.log").open("a") as f:
            f.write(pane_id + "\n")
        parts = shlex.split(cmd_str)
        attach_sock = ""
        token_file = ""
        i = 0
        while i < len(parts):
            if parts[i] == "--attach-socket" and i + 1 < len(parts):
                attach_sock = parts[i + 1]
                i += 2
            elif parts[i] == "--token-file" and i + 1 < len(parts):
                token_file = parts[i + 1]
                i += 2
            else:
                i += 1
        mode = (STATE / "mode.txt").read_text().strip()
        if mode == "attach_timeout":
            return
        subprocess.Popen(
            [sys.executable, __file__, "__bridge__", pane_id, attach_sock, token_file, mode],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return
    if args[0] == "pane" and len(args) >= 4 and args[1] == "process-info" and args[2] == "--pane":
        pane_id = args[3]
        pane_file = STATE / "panes" / (safe_pane(pane_id) + ".json")
        if not pane_file.exists():
            sys.exit(1)
        info = json.loads(pane_file.read_text())
        print(json.dumps({{"foreground_processes": [{{"name": "patmat-rs", "pid": info["wrapper_pid"]}}, {{"name": "dsh", "pid": info["dsh_pid"]}}]}}))
        return
    print(json.dumps({{"result": {{"ok": True}}}}))

if __name__ == "__main__":
    main()
"#,
                mock_state = mock_state.to_string_lossy(),
                sock_str = sock_path.to_string_lossy(),
                dsh_str = dsh_bin.to_string_lossy(),
            );
            fs::write(&herdr_bin, herdr_script).unwrap();
            fs::set_permissions(&herdr_bin, fs::Permissions::from_mode(0o755)).unwrap();

            MockHerdrDshHarness {
                tmp,
                state_dir,
                runtime_dir,
                ws_root,
                work_dir,
                mock_state,
                herdr_bin,
                hc_bin,
                dsh_bin,
                sock_path,
                sock_gen,
            }
        }

        pub(crate) fn set_mode(&self, mode: &str) {
            fs::write(self.mock_state.join("mode.txt"), mode).unwrap();
        }

        pub(crate) fn pane_run_count(&self) -> usize {
            fs::read_to_string(self.mock_state.join("pane_run.log"))
                .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0)
        }

        pub(crate) fn hc_invocation_count(&self) -> usize {
            fs::read_to_string(self.mock_state.join("hc_invocations.log"))
                .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0)
        }

        pub(crate) fn acp_prompt_lines(&self) -> Vec<String> {
            fs::read_to_string(self.mock_state.join("acp_prompts.log"))
                .map(|s| {
                    s.lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        }

        pub(crate) fn build_daemon_state(&self, daemon_id: &str) -> DaemonState {
            let now = now_utc_ms();
            let store = Store::open(&self.state_dir, now).unwrap();
            let paths = RuntimePaths {
                daemon_lock: self.state_dir.join("daemon.lock"),
                spawn_lock: self.state_dir.join("spawn.lock"),
                log_dir: self.state_dir.join("logs"),
                backups_dir: self.state_dir.join("backups"),
                credentials_dir: self.state_dir.join("credentials"),
                config_dir: self.state_dir.join("config"),
                socket_path: self.runtime_dir.join("d.sock"),
                state_dir: self.state_dir.clone(),
                runtime_dir: self.runtime_dir.clone(),
                test_mode: true,
                uid: unsafe { libc::geteuid() },
            };
            let exec_env = HostExecEnv {
                path: "/usr/bin:/bin".into(),
                home: Some(
                    self.tmp
                        .path()
                        .join("real_home")
                        .to_string_lossy()
                        .into_owned(),
                ),
                mock_state: Some(self.mock_state.to_string_lossy().into_owned()),
                herdr_bin: Some(self.herdr_bin.clone()),
                hc_bin: Some(self.hc_bin.clone()),
            };
            DaemonState::new(daemon_id.into(), now, paths, store, exec_env)
        }

        pub(crate) fn herdr_launch_request(
            &self,
            run_id: Option<String>,
            auth_token: Option<String>,
            pane_id: &str,
            full_name: &str,
        ) -> DshLaunchRequest {
            let dsh_home = self.ws_root.join(format!("dsh_home_{full_name}"));
            let iso_home = self.ws_root.join(format!("iso_home_{full_name}"));
            for d in [&dsh_home, &iso_home] {
                fs::create_dir_all(d).unwrap();
                fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
            }
            DshLaunchRequest {
                run_id,
                auth_token,
                host: HostKind::Herdr,
                session_name: "dev".into(),
                endpoint: self.sock_path.to_string_lossy().into_owned(),
                host_generation: self.sock_gen.clone(),
                pane_id: Some(pane_id.into()),
                full_name: full_name.into(),
                short_label: Some(full_name.into()),
                cwd: self.work_dir.to_string_lossy().into_owned(),
                dsh_home: dsh_home.to_string_lossy().into_owned(),
                isolated_home: Some(iso_home.to_string_lossy().into_owned()),
                patmat_bin: Some(self.dsh_bin.to_string_lossy().into_owned()),
                deepseek_api_key: None,
                use_existing_auth: false,
                require_account_model: false,
                existing_auth_source_override: None,
                dsh_bin_override: Some(self.dsh_bin.to_string_lossy().into_owned()),
                hc_session: None,
                hc_core_id: None,
                hc_xdg_runtime_dir: None,
                hc_xdg_state_home: None,
                hc_xdg_config_home: None,
            }
        }
    }

    #[test]
    fn s4_known_dsh_capacity_default_concurrent_launch_and_invariant() {
        use std::sync::Barrier;

        // 1. Default cap is 4096 and fresh registry starts at 0 known + 0 pending.
        let default_reg = SelftestRunRegistry::default();
        assert_eq!(MAX_KNOWN_DSH_INSTANCES, 4096);
        assert_eq!(
            default_reg.known_dsh_instances_cap(),
            MAX_KNOWN_DSH_INSTANCES
        );
        assert_eq!(default_reg.known_dsh_instance_count(), 0);
        assert_eq!(default_reg.pending_dsh_reservations(), 0);

        // 2. Registry-level concurrent race with cap = 1 across 8 threads -> exact 1 winner.
        let reg_mutex = Arc::new(Mutex::new(
            SelftestRunRegistry::with_known_dsh_instances_cap(1),
        ));
        let race_barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for idx in 0..8usize {
            let rm = Arc::clone(&reg_mutex);
            let bar = Arc::clone(&race_barrier);
            handles.push(thread::spawn(move || {
                bar.wait();
                match KnownDshInstanceReservation::acquire(&rm, HostKind::Herdr) {
                    Ok(res) => {
                        {
                            let g = rm.lock().unwrap();
                            assert!(
                                g.known_dsh_instance_count() + g.pending_dsh_reservations()
                                    <= g.known_dsh_instances_cap(),
                                "invariant breached while holding reservation"
                            );
                            assert_eq!(g.pending_dsh_reservations(), 1);
                        }
                        let inc = DshHostBinding::make_incarnation(1, "acp-race", 100, 100);
                        let binding = DshHostBinding {
                            host: HostKind::Herdr,
                            session_name: "dev".into(),
                            workspace_session_id: "ws_1".into(),
                            endpoint: "/tmp/race.sock".into(),
                            host_generation: "sock:1:1".into(),
                            pane_id: format!("w1:p{idx}"),
                            instance_id: format!("i_race_{idx}"),
                            acp_session_id: "acp-race".into(),
                            wrapper_pid: 100,
                            wrapper_start_us: 100,
                            dsh_pid: 101,
                            dsh_start_us: 101,
                            full_name: format!("dsh-{idx}"),
                            short_label: None,
                            role: None,
                            doing: None,
                            cwd: "/tmp".into(),
                            executable: "/usr/local/bin/dsh".into(),
                            profile: "acp".into(),
                            transport_gen: 1,
                            incarnation: inc,
                        };
                        res.commit_bound_instance(None, &binding, None);
                        Ok(binding.instance_id)
                    }
                    Err(e) => Err(e),
                }
            }));
        }
        let mut wins = Vec::new();
        let mut rejects = Vec::new();
        for h in handles {
            match h.join().unwrap() {
                Ok(id) => wins.push(id),
                Err(e) => rejects.push(e),
            }
        }
        assert_eq!(wins.len(), 1, "cap=1 race must produce exact 1 winner");
        assert_eq!(rejects.len(), 7);
        for err in &rejects {
            assert_eq!(err.code, ErrorCode::Busy);
            assert!(err.message.to_ascii_lowercase().contains("restart"));
            assert!(
                err.next_step
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("restart")
            );
        }
        {
            let g = reg_mutex.lock().unwrap();
            assert_eq!(g.known_dsh_instance_count(), 1);
            assert_eq!(g.pending_dsh_reservations(), 0);
            assert!(g.is_known_dsh_instance(&wins[0]));
        }

        // 2b. Cap=0 rejects immediately without underflow; already-known IDs are never double-counted.
        let zero_reg = Mutex::new(SelftestRunRegistry::with_known_dsh_instances_cap(0));
        assert_eq!(
            KnownDshInstanceReservation::acquire(&zero_reg, HostKind::Hc)
                .err()
                .expect("cap=0 must reject")
                .code,
            ErrorCode::Busy
        );
        let dedup_reg = Mutex::new(SelftestRunRegistry::with_known_dsh_instances_cap(2));
        let make_simple_binding = |id: &str| DshHostBinding {
            host: HostKind::Herdr,
            session_name: "dev".into(),
            workspace_session_id: "ws_1".into(),
            endpoint: "/tmp/dedup.sock".into(),
            host_generation: "sock:1:1".into(),
            pane_id: "w1:p1".into(),
            instance_id: id.into(),
            acp_session_id: "acp-dedup".into(),
            wrapper_pid: 100,
            wrapper_start_us: 100,
            dsh_pid: 101,
            dsh_start_us: 101,
            full_name: "dsh-dedup".into(),
            short_label: None,
            role: None,
            doing: None,
            cwd: "/tmp".into(),
            executable: "/usr/local/bin/dsh".into(),
            profile: "acp".into(),
            transport_gen: 1,
            incarnation: DshHostBinding::make_incarnation(1, "acp-dedup", 101, 101),
        };
        KnownDshInstanceReservation::acquire(&dedup_reg, HostKind::Herdr)
            .unwrap()
            .commit_bound_instance(None, &make_simple_binding("i_dedup_1"), None);
        KnownDshInstanceReservation::acquire(&dedup_reg, HostKind::Herdr)
            .unwrap()
            .commit_bound_instance(None, &make_simple_binding("i_dedup_1"), None);
        {
            let g = dedup_reg.lock().unwrap();
            assert_eq!(
                g.known_dsh_instance_count(),
                1,
                "existing known dsh ID must not be double-counted"
            );
            assert_eq!(g.pending_dsh_reservations(), 0);
        }
        // Remaining 1 slot is still available because `i_dedup_1` was only counted once.
        KnownDshInstanceReservation::acquire(&dedup_reg, HostKind::Herdr)
            .unwrap()
            .commit_bound_instance(None, &make_simple_binding("i_dedup_2"), None);
        assert_eq!(
            KnownDshInstanceReservation::acquire(&dedup_reg, HostKind::Herdr)
                .err()
                .expect("cap=2 must now be full")
                .code,
            ErrorCode::Busy
        );

        // 3. Real concurrent `DshManager::launch_and_bind` with cap = 1 -> exact 1 success,
        //    1 clean rejection, and exact 1 host `pane run` (zero bridge/terminal started for loser).
        let harness = MockHerdrDshHarness::new();
        harness.set_mode("delay_handshake");
        let state = Arc::new(harness.build_daemon_state("d_s4_concurrent"));
        state.dsh.set_known_dsh_instances_cap_for_test(1);

        let req_a = harness.herdr_launch_request(None, None, "w1:p1", "dsh-a");
        let req_b = harness.herdr_launch_request(None, None, "w1:p2", "dsh-b");

        let bar = Arc::new(Barrier::new(2));
        let st_a = Arc::clone(&state);
        let bar_a = Arc::clone(&bar);
        let ta = thread::spawn(move || {
            bar_a.wait();
            st_a.dsh.launch_and_bind(&st_a, req_a)
        });
        let st_b = Arc::clone(&state);
        let bar_b = Arc::clone(&bar);
        let tb = thread::spawn(move || {
            bar_b.wait();
            st_b.dsh.launch_and_bind(&st_b, req_b)
        });

        let res_a = ta.join().unwrap();
        let res_b = tb.join().unwrap();

        let (winner, loser) = match (res_a, res_b) {
            (Ok(ok), Err(err)) | (Err(err), Ok(ok)) => (ok, err),
            (Ok(a), Ok(b)) => panic!("cap=1 MUST NOT allow two launches to succeed: {a:?}, {b:?}"),
            (Err(a), Err(b)) => {
                panic!("cap=1 MUST allow exactly one launch to succeed: {a:?}, {b:?}")
            }
        };

        assert_eq!(loser.code, ErrorCode::Busy);
        assert!(
            loser.message.to_ascii_lowercase().contains("restart")
                && loser.message.to_ascii_lowercase().contains("blocklist"),
            "rejection error must advise restarting daemon to release historical dsh blocklist: {loser:?}"
        );
        assert!(
            loser
                .next_step
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("patmat daemon restart"),
            "next_step must provide actionable restart guidance: {loser:?}"
        );
        assert_eq!(
            harness.pane_run_count(),
            1,
            "rejected concurrent launch MUST start zero new bridge/terminal/ACP bindings"
        );
        assert_eq!(state.dsh.known_dsh_instance_count(), 1);
        assert_eq!(state.dsh.pending_dsh_reservations(), 0);
        assert!(state.dsh.is_known_dsh_instance(&winner.instance_id));

        // 4. Subsequent sequential launch while full also fails cleanly with ZERO host calls.
        let req_c = harness.herdr_launch_request(None, None, "w1:p3", "dsh-c");
        let err_c = state.dsh.launch_and_bind(&state, req_c).unwrap_err();
        assert_eq!(err_c.code, ErrorCode::Busy);
        assert_eq!(harness.pane_run_count(), 1);
        assert_eq!(state.dsh.known_dsh_instance_count(), 1);
        assert_eq!(state.dsh.pending_dsh_reservations(), 0);

        state.dsh.shutdown_all(&state);
    }

    #[test]
    fn s4_mid_launch_failures_attach_initialize_publish_release_reservation_completely() {
        let harness = MockHerdrDshHarness::new();
        let state = harness.build_daemon_state("d_s4_mid_fail");
        state.dsh.set_known_dsh_instances_cap_for_test(1);

        // 1. Mid-launch failure during attach/handshake releases reservation completely.
        harness.set_mode("fail_attach");
        let err_attach = state
            .dsh
            .launch_and_bind(
                &state,
                harness.herdr_launch_request(None, None, "w1:p1", "dsh-fail-attach"),
            )
            .unwrap_err();
        assert_eq!(err_attach.code, ErrorCode::AuthDenied);
        assert_eq!(state.dsh.known_dsh_instance_count(), 0);
        assert_eq!(state.dsh.pending_dsh_reservations(), 0);

        // 2. Mid-launch failure during ACP `initialize` and `session/new` release reservation completely.
        harness.set_mode("fail_initialize");
        let err_init = state
            .dsh
            .launch_and_bind(
                &state,
                harness.herdr_launch_request(None, None, "w1:p1", "dsh-fail-init"),
            )
            .unwrap_err();
        assert_ne!(err_init.code, ErrorCode::Busy);
        assert_eq!(state.dsh.known_dsh_instance_count(), 0);
        assert_eq!(state.dsh.pending_dsh_reservations(), 0);

        harness.set_mode("fail_session_new");
        let err_snew = state
            .dsh
            .launch_and_bind(
                &state,
                harness.herdr_launch_request(None, None, "w1:p1", "dsh-fail-snew"),
            )
            .unwrap_err();
        assert_ne!(err_snew.code, ErrorCode::Busy);
        assert_eq!(state.dsh.known_dsh_instance_count(), 0);
        assert_eq!(state.dsh.pending_dsh_reservations(), 0);

        // 3. Mid-launch failure during SQLite publish inside `publish_bound_session_locked`
        //    releases reservation completely (and MUST NOT deadlock with `state.store()`).
        harness.set_mode("ok");
        {
            let store = state.store();
            store
                .connection()
                .execute_batch(
                    "CREATE TRIGGER s4_fail_dsh_publish \
                     BEFORE INSERT ON instances \
                     BEGIN SELECT RAISE(ABORT, 's4_injected_publish_fail'); END;",
                )
                .unwrap();
        }
        let err_pub = state
            .dsh
            .launch_and_bind(
                &state,
                harness.herdr_launch_request(None, None, "w1:p1", "dsh-fail-pub"),
            )
            .unwrap_err();
        assert_eq!(err_pub.code, ErrorCode::StoreFailure);
        assert_eq!(state.dsh.known_dsh_instance_count(), 0);
        assert_eq!(state.dsh.pending_dsh_reservations(), 0);
        {
            let store = state.store();
            store
                .connection()
                .execute_batch("DROP TRIGGER s4_fail_dsh_publish;")
                .unwrap();
        }

        // 4. Under `test-support`, also verify injected `attach_timeout_ms` & `publish_binding` faults.
        #[cfg(feature = "test-support")]
        {
            let fault_path = state.paths.state_dir.join("test_dsh_fault.json");
            harness.set_mode("attach_timeout");
            fs::write(&fault_path, r#"{"attach_timeout_ms": 80}"#).unwrap();
            let err_to = state
                .dsh
                .launch_and_bind(
                    &state,
                    harness.herdr_launch_request(None, None, "w1:p1", "dsh-fail-timeout"),
                )
                .unwrap_err();
            assert_eq!(err_to.code, ErrorCode::WaitTimeout);
            assert_eq!(state.dsh.known_dsh_instance_count(), 0);
            assert_eq!(state.dsh.pending_dsh_reservations(), 0);

            harness.set_mode("ok");
            fs::write(&fault_path, r#"{"fail_stage": "publish_binding"}"#).unwrap();
            let err_pf = state
                .dsh
                .launch_and_bind(
                    &state,
                    harness.herdr_launch_request(None, None, "w1:p1", "dsh-fail-stage"),
                )
                .unwrap_err();
            assert_eq!(err_pf.code, ErrorCode::InternalError);
            assert_eq!(state.dsh.known_dsh_instance_count(), 0);
            assert_eq!(state.dsh.pending_dsh_reservations(), 0);
            let _ = fs::remove_file(&fault_path);
        }

        // 5. Subsequent normal launch on the exact same `cap = 1` manager SUCCEEDS cleanly!
        harness.set_mode("ok");
        let summary = state
            .dsh
            .launch_and_bind(
                &state,
                harness.herdr_launch_request(None, None, "w1:p1", "dsh-recovered"),
            )
            .unwrap();
        assert_eq!(state.dsh.known_dsh_instance_count(), 1);
        assert_eq!(state.dsh.pending_dsh_reservations(), 0);
        assert!(state.dsh.is_known_dsh_instance(&summary.instance_id));

        state.dsh.shutdown_all(&state);
    }

    #[test]
    fn fix20_fast_notification_vs_uninstall_both_orderings() {
        use std::sync::{Barrier, mpsc};

        use patmat_core::service::{QueuePauseReason, UninstallWorkSummary};
        use patmat_store::{
            EnqueueNotificationJobParams, NotificationJobEnqueueOutcome, NotificationJobState,
            NotificationKind, NotificationTaskKind,
        };

        use crate::daemon::handlers::control::{handle_prepare_uninstall, handle_resume_queue};
        use crate::service::QueueResumeGateStore;

        let harness = MockHerdrDshHarness::new();
        let state = Arc::new(harness.build_daemon_state("d_fix20_fast_notif"));
        state.queue.attach(Arc::downgrade(&state));

        let summary = state
            .dsh
            .launch_and_bind(
                &state,
                harness.herdr_launch_request(None, None, "w1:p1", "dsh-fix20"),
            )
            .expect("launch and bind mock dsh");
        let (orig_inst, orig_session) = {
            let store = state.store();
            let inst = store
                .get_instance(&summary.instance_id)
                .unwrap()
                .expect("dsh instance row");
            let sess = store
                .get_session(&inst.session_id)
                .unwrap()
                .expect("dsh session row");
            (inst, sess)
        };
        let dsh_sess = state
            .dsh
            .get_by_instance_id(&orig_inst.instance_id)
            .expect("live managed dsh session");

        let enqueue_job = |task_id: &str| {
            let payload = json!({
                "target_address": "worker@w1:p99",
                "target_kind": "claude",
                "target_pane_id": "w1:p99",
                "subject": format!("subject-{task_id}"),
                "actual_outcome": "ask_exited",
                "close_reason": "target_gone",
            })
            .to_string();
            let mut store = state.store();
            match store
                .enqueue_notification_job(&EnqueueNotificationJobParams {
                    task_id,
                    task_kind: NotificationTaskKind::Ask,
                    notification_kind: NotificationKind::TargetClosed,
                    revision_seq: 1,
                    target_instance_id: &orig_inst.instance_id,
                    close_reason: Some("target_gone"),
                    payload_json: Some(&payload),
                    now_ms: now_utc_ms(),
                })
                .unwrap()
            {
                NotificationJobEnqueueOutcome::Enqueued(rec)
                | NotificationJobEnqueueOutcome::AlreadyExists(rec) => rec,
            }
        };
        let make_envelope = |task_id: &str| Envelope {
            marker: format!("pm_fix20_{task_id}"),
            text: format!("[patmat notification] task={task_id} body=fix20"),
            seq_before: None,
            target_label: orig_inst.pane_id.clone(),
        };
        let count_acp_prompts_for = |task_id: &str| -> usize {
            harness
                .acp_prompt_lines()
                .iter()
                .filter(|line| line.contains(task_id))
                .count()
        };
        let wait_job_state = |cas_key: &patmat_store::NotificationJobCasKey,
                              expected: NotificationJobState| {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let cur = {
                    let store = state.store();
                    store
                        .get_notification_job(cas_key)
                        .unwrap()
                        .map(|j| j.state)
                };
                if cur == Some(expected) {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for job {:?} to reach {:?} (cur={:?})",
                    cas_key,
                    expected,
                    cur
                );
                thread::sleep(Duration::from_millis(15));
            }
        };
        // FIX-27: selftest ACP state listeners now also nudge the shared `D/queue.rs` worker,
        // which may (a) take RAM-FIFO ownership of a just-gated old job while a racing prompt
        // holds the ACP slot, so a post-uninstall new job queues behind it, or (b) drain the
        // freshly committed new job itself before this direct call (`AlreadyClaimed`). Either
        // way the new job is delivered EXACTLY once and the gated old job is never claimed.
        let assert_new_job_delivers_once =
            |res: DshReplyNotifyResult, job: &NotificationJobRecord, task_id: &str| {
                let label = match &res {
                    DshReplyNotifyResult::Delivered { .. } => "delivered",
                    DshReplyNotifyResult::Pending { .. } => "pending",
                    DshReplyNotifyResult::Deferred { .. } => "deferred",
                    DshReplyNotifyResult::Suppressed => "suppressed",
                    DshReplyNotifyResult::NotDelivered { .. } => "not_delivered",
                    DshReplyNotifyResult::AlreadyClaimed => "already_claimed",
                };
                assert!(
                    matches!(
                        res,
                        DshReplyNotifyResult::Delivered { .. }
                            | DshReplyNotifyResult::AlreadyClaimed
                            | DshReplyNotifyResult::Pending {
                                queued_in_reply_worker: true,
                                ..
                            }
                    ),
                    "post-uninstall new job {task_id} must deliver exactly once (got {label})"
                );
                wait_job_state(&job.cas_key(), NotificationJobState::Delivered);
                assert_eq!(count_acp_prompts_for(task_id), 1);
            };
        // Let any listener-nudged `D/queue.rs` worker from a previous step exit first, so only
        // the racing fast notification can act on a freshly enqueued old job.
        let wait_queue_worker_quiescent = || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while state
                .queue
                .is_worker_active_for_test(&orig_inst.instance_id)
                || !dsh_sess.reply_queue.is_empty_and_idle()
                || dsh_sess.acp.status().roster_status() != "idle"
            {
                assert!(Instant::now() < deadline, "queue worker did not quiesce");
                thread::sleep(Duration::from_millis(10));
            }
        };

        // =====================================================================
        // Ordering A: uninstall arms gate BEFORE fast notification runs
        // =====================================================================
        let job_old_a = enqueue_job("ask_fix20_old_a");
        let prep_a = handle_prepare_uninstall(
            &state,
            json!({ "continue_with_active_work": true, "purge_data": false }),
        )
        .expect("prepare_uninstall ordering A");
        assert_eq!(prep_a["allowed"], true);
        assert_eq!(prep_a["max_notification_seq"], job_old_a.seq);

        // Old job MUST defer cleanly with zero ACP prompts (zero old-item gate bypass).
        let res_old_a = state.dsh.notify_or_enqueue_reply(
            &state,
            &job_old_a,
            &orig_session,
            &orig_inst,
            &orig_inst.pane_id,
            make_envelope("ask_fix20_old_a"),
        );
        assert!(
            matches!(
                res_old_a,
                DshReplyNotifyResult::Deferred {
                    defer_reason: DeliveryDeferReason::QueueResumeGatePaused,
                    ..
                }
            ),
            "expected QueueResumeGatePaused for old job"
        );
        assert_eq!(count_acp_prompts_for("ask_fix20_old_a"), 0);
        assert_eq!(
            state
                .store()
                .get_notification_job(&job_old_a.cas_key())
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Pending
        );

        // New post-uninstall job (`seq > cutoff`) MUST deliver ONCE (at most once).
        let job_new_a = enqueue_job("ask_fix20_new_a");
        assert!(job_new_a.seq > job_old_a.seq);
        let res_new_a = state.dsh.notify_or_enqueue_reply(
            &state,
            &job_new_a,
            &orig_session,
            &orig_inst,
            &orig_inst.pane_id,
            make_envelope("ask_fix20_new_a"),
        );
        assert!(
            matches!(res_new_a, DshReplyNotifyResult::Delivered { .. }),
            "expected Delivered for post-uninstall new job"
        );
        assert_eq!(count_acp_prompts_for("ask_fix20_new_a"), 1);
        assert_eq!(count_acp_prompts_for("ask_fix20_old_a"), 0);
        // Re-attempting the already-delivered new job MUST NOT duplicate delivery.
        let res_new_a_dup = state.dsh.notify_or_enqueue_reply(
            &state,
            &job_new_a,
            &orig_session,
            &orig_inst,
            &orig_inst.pane_id,
            make_envelope("ask_fix20_new_a"),
        );
        assert!(matches!(
            res_new_a_dup,
            DshReplyNotifyResult::AlreadyClaimed
        ));
        assert_eq!(count_acp_prompts_for("ask_fix20_new_a"), 1);

        // Confirm resume MUST wake worker and deliver `job_old_a` ONCE (no missed wakeup).
        let conf_a = handle_resume_queue(&state, json!({ "confirm": true }))
            .expect("confirm resume ordering A");
        assert_eq!(conf_a["confirmed"], true);
        wait_job_state(&job_old_a.cas_key(), NotificationJobState::Delivered);
        assert_eq!(count_acp_prompts_for("ask_fix20_old_a"), 1);
        assert_eq!(count_acp_prompts_for("ask_fix20_new_a"), 1);

        // =====================================================================
        // Ordering B1: fast notification passes precheck BEFORE uninstall arms gate,
        //              then uninstall wins `queue_gate_lock` before claim
        // =====================================================================
        wait_queue_worker_quiescent();
        let job_old_b1 = enqueue_job("ask_fix20_old_b1");
        let gate_guard = state.queue_gate_lock.lock().unwrap();
        let (tx_b1, rx_b1) = mpsc::channel();
        {
            let st = Arc::clone(&state);
            let job = job_old_b1.clone();
            let sess_rec = orig_session.clone();
            let inst_rec = orig_inst.clone();
            let env = make_envelope("ask_fix20_old_b1");
            thread::spawn(move || {
                let res = st.dsh.notify_or_enqueue_reply(
                    &st,
                    &job,
                    &sess_rec,
                    &inst_rec,
                    &inst_rec.pane_id,
                    env,
                );
                let _ = tx_b1.send(res);
            });
        }
        // Wait until the fast-path thread passes `precheck_dsh_notification_pause_or_gate`
        // (proving it does NOT block on `queue_gate_lock` or invert locks), reserves the ACP
        // prompt slot, and parks on `queue_gate_lock` right before claim.
        let slot_deadline = Instant::now() + Duration::from_secs(5);
        while dsh_sess.acp.status().roster_status() != "working" {
            assert!(
                Instant::now() < slot_deadline,
                "timed out waiting for fast notification to pass precheck and reserve ACP slot"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let armed_b1 = QueueResumeGateStore::arm_with_cutoffs(
            &state.paths.state_dir,
            state.paths.uid,
            QueuePauseReason::UninstallPreservedData,
            now_utc_ms(),
            Some("test".into()),
            UninstallWorkSummary::default(),
            Some(0),
            Some(job_old_b1.seq),
            Some(1),
        )
        .expect("arm gate while holding queue_gate_lock");
        state.set_queue_resume_gate(Some(armed_b1));
        drop(gate_guard);

        let res_old_b1 = rx_b1
            .recv_timeout(Duration::from_secs(5))
            .expect("fast notification must not deadlock/hang after uninstall releases gate lock");
        assert!(
            matches!(
                res_old_b1,
                DshReplyNotifyResult::Deferred {
                    defer_reason: DeliveryDeferReason::QueueResumeGatePaused,
                    ..
                }
            ),
            "expected claim-time GatePaused after uninstall won queue_gate_lock"
        );
        assert_eq!(count_acp_prompts_for("ask_fix20_old_b1"), 0);
        // ACP prompt slot MUST have been released cleanly so a new post-uninstall job delivers ONCE.
        assert_eq!(dsh_sess.acp.status().roster_status(), "idle");
        let job_new_b1 = enqueue_job("ask_fix20_new_b1");
        let res_new_b1 = state.dsh.notify_or_enqueue_reply(
            &state,
            &job_new_b1,
            &orig_session,
            &orig_inst,
            &orig_inst.pane_id,
            make_envelope("ask_fix20_new_b1"),
        );
        assert_new_job_delivers_once(res_new_b1, &job_new_b1, "ask_fix20_new_b1");
        assert_eq!(count_acp_prompts_for("ask_fix20_old_b1"), 0);

        handle_resume_queue(&state, json!({ "confirm": true }))
            .expect("confirm resume ordering B1");
        wait_job_state(&job_old_b1.cas_key(), NotificationJobState::Delivered);
        assert_eq!(count_acp_prompts_for("ask_fix20_old_b1"), 1);

        // =====================================================================
        // Ordering B2: true concurrent Barrier race between fast notification
        //              and `handle_prepare_uninstall` across multiple rounds
        // =====================================================================
        for round in 0..8usize {
            wait_queue_worker_quiescent();
            let old_id = format!("ask_fix20_race_old_{round}");
            let new_id = format!("ask_fix20_race_new_{round}");
            let job_old = enqueue_job(&old_id);
            let barrier = Arc::new(Barrier::new(2));
            let (tx_n, rx_n) = mpsc::channel();
            let (tx_u, rx_u) = mpsc::channel();

            {
                let st = Arc::clone(&state);
                let b = Arc::clone(&barrier);
                let job = job_old.clone();
                let sess_rec = orig_session.clone();
                let inst_rec = orig_inst.clone();
                let env = make_envelope(&old_id);
                thread::spawn(move || {
                    b.wait();
                    let res = st.dsh.notify_or_enqueue_reply(
                        &st,
                        &job,
                        &sess_rec,
                        &inst_rec,
                        &inst_rec.pane_id,
                        env,
                    );
                    let _ = tx_n.send(res);
                });
            }
            {
                let st = Arc::clone(&state);
                let b = Arc::clone(&barrier);
                thread::spawn(move || {
                    b.wait();
                    let res = handle_prepare_uninstall(
                        &st,
                        json!({ "continue_with_active_work": true, "purge_data": false }),
                    );
                    let _ = tx_u.send(res);
                });
            }

            let notify_res = rx_n
                .recv_timeout(Duration::from_secs(10))
                .expect("fast notification deadlocked/hung in concurrent race");
            let prep_res = rx_u
                .recv_timeout(Duration::from_secs(10))
                .expect("prepare_uninstall deadlocked/hung in concurrent race")
                .expect("prepare_uninstall succeeded");
            assert_eq!(prep_res["allowed"], true);

            match notify_res {
                DshReplyNotifyResult::Delivered { .. } => {
                    assert_eq!(count_acp_prompts_for(&old_id), 1);
                }
                DshReplyNotifyResult::Deferred {
                    defer_reason: DeliveryDeferReason::QueueResumeGatePaused,
                    ..
                } => {
                    // Uninstall won before claim -> ZERO old-item gate bypass!
                    assert_eq!(count_acp_prompts_for(&old_id), 0);
                }
                _ => panic!("unexpected race outcome in round {round}"),
            }

            // New job created strictly AFTER uninstall MUST deliver AT MOST ONCE.
            let job_new = enqueue_job(&new_id);
            let res_new = state.dsh.notify_or_enqueue_reply(
                &state,
                &job_new,
                &orig_session,
                &orig_inst,
                &orig_inst.pane_id,
                make_envelope(&new_id),
            );
            assert_new_job_delivers_once(res_new, &job_new, &new_id);

            // Confirm resume MUST deliver any deferred `job_old` ONCE without missed wakeup.
            handle_resume_queue(&state, json!({ "confirm": true }))
                .expect("confirm resume after race round");
            wait_job_state(&job_old.cas_key(), NotificationJobState::Delivered);
            assert_eq!(count_acp_prompts_for(&old_id), 1);
            assert_eq!(count_acp_prompts_for(&new_id), 1);
        }

        state.request_stop();
        state.dsh.shutdown_all(&state);
    }

    // =========================================================================
    // FIX-27 (SPEC-2): pre-claim `BlockedApproval` / RAM `queue_cap` keep SQLite `pending`
    // and recover via `D/queue.rs` backoff/nudge. Mock bridge directives (see harness):
    // `MOCK_HOLD <gate>`, `MOCK_PERMISSION <pre_gate|-> <post_gate|->`, `MOCK_REJECT`,
    // `MOCK_UNKNOWN`. All observation is read-only SQLite (never an initiator pull).
    // =========================================================================

    use crate::daemon::dsh::acp::AcpPermissionOutcome;
    use crate::daemon::notifications::{NotificationDrainStep, NotificationOutcome};
    use patmat_store::{
        EnqueueNotificationJobParams, NotificationJobEnqueueOutcome, NotificationTaskKind,
    };

    const FIX27_WAIT: Duration = Duration::from_secs(8);

    struct Fix27Fixture {
        harness: MockHerdrDshHarness,
        state: Arc<DaemonState>,
        sess: Arc<ManagedDshSession>,
        orig_inst: InstanceRecord,
        orig_session: SessionRecord,
    }

    impl Fix27Fixture {
        fn new(daemon_id: &str, attach_queue: bool, notify_cfg: Option<&str>) -> Self {
            let harness = MockHerdrDshHarness::new();
            if let Some(cfg) = notify_cfg {
                fs::write(harness.state_dir.join("test_dsh_notify_config.json"), cfg).unwrap();
            }
            let state = Arc::new(harness.build_daemon_state(daemon_id));
            if attach_queue {
                state.queue.attach(Arc::downgrade(&state));
            }
            let summary = state
                .dsh
                .launch_and_bind(
                    &state,
                    harness.herdr_launch_request(None, None, "w1:p1", "dsh-fix27"),
                )
                .expect("launch and bind mock dsh");
            let (orig_inst, orig_session) = {
                let store = state.store();
                let inst = store
                    .get_instance(&summary.instance_id)
                    .unwrap()
                    .expect("dsh instance row");
                let sess = store
                    .get_session(&inst.session_id)
                    .unwrap()
                    .expect("dsh session row");
                (inst, sess)
            };
            let sess = state
                .dsh
                .get_by_instance_id(&orig_inst.instance_id)
                .expect("live managed dsh session");
            Fix27Fixture {
                harness,
                state,
                sess,
                orig_inst,
                orig_session,
            }
        }

        fn gate(&self, name: &str) -> PathBuf {
            self.harness.work_dir.join(name)
        }

        fn open_gate(&self, gate: &Path) {
            fs::write(gate, "go").unwrap();
        }

        fn enqueue(
            &self,
            task_id: &str,
            kind: NotificationKind,
            revision_seq: i64,
        ) -> NotificationJobRecord {
            let payload = json!({
                "target_address": "worker@w1:p99",
                "target_kind": "claude",
                "target_pane_id": "w1:p99",
                "subject": format!("subject-{task_id}"),
                "actual_outcome": "ask_exited",
                "close_reason": "target_gone",
            })
            .to_string();
            let is_closed = kind == NotificationKind::TargetClosed;
            let mut store = self.state.store();
            match store
                .enqueue_notification_job(&EnqueueNotificationJobParams {
                    task_id,
                    task_kind: NotificationTaskKind::Ask,
                    notification_kind: kind,
                    revision_seq,
                    target_instance_id: &self.orig_inst.instance_id,
                    close_reason: is_closed.then_some("target_gone"),
                    payload_json: is_closed.then_some(payload.as_str()),
                    now_ms: now_utc_ms(),
                })
                .unwrap()
            {
                NotificationJobEnqueueOutcome::Enqueued(rec)
                | NotificationJobEnqueueOutcome::AlreadyExists(rec) => rec,
            }
        }

        fn job(&self, key: &NotificationJobCasKey) -> NotificationJobRecord {
            self.state
                .store()
                .get_notification_job(key)
                .unwrap()
                .expect("notification job row")
        }

        fn wait_job_state(&self, key: &NotificationJobCasKey, expected: NotificationJobState) {
            let deadline = Instant::now() + FIX27_WAIT;
            loop {
                let cur = self.job(key).state;
                if cur == expected {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {key:?} -> {expected:?} (cur={cur:?})"
                );
                thread::sleep(Duration::from_millis(10));
            }
        }

        fn wait_until(&self, what: &str, mut cond: impl FnMut() -> bool) {
            let deadline = Instant::now() + FIX27_WAIT;
            while !cond() {
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn wait_status(&self, roster: &str) {
            self.wait_until(&format!("ACP status {roster}"), || {
                self.sess.acp.status().roster_status() == roster
            });
        }

        fn prompt_lines(&self) -> Vec<String> {
            self.harness.acp_prompt_lines()
        }

        fn prompts_for(&self, marker: &str) -> usize {
            self.prompt_lines()
                .iter()
                .filter(|l| l.contains(marker))
                .count()
        }

        fn prompt_index(&self, marker: &str) -> Option<usize> {
            self.prompt_lines().iter().position(|l| l.contains(marker))
        }

        fn perm_outcomes(&self) -> usize {
            fs::read_to_string(self.harness.mock_state.join("perm_outcomes.log"))
                .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0)
        }

        fn start_turn(&self, prompt: &str) {
            let b = self.sess.snapshot_binding();
            self.state
                .dsh
                .send_selftest_prompt(
                    &self.state,
                    b.host,
                    &b.endpoint,
                    &b.pane_id,
                    prompt,
                    false,
                    Duration::from_secs(5),
                )
                .expect("selftest turn admitted");
        }

        fn notify(&self, job: &NotificationJobRecord, text: &str) -> DshReplyNotifyResult {
            self.state.dsh.notify_or_enqueue_reply(
                &self.state,
                job,
                &self.orig_session,
                &self.orig_inst,
                &self.orig_inst.pane_id,
                Envelope {
                    marker: format!("pm_fix27_{}", job.task_id),
                    text: format!("[patmat notification] task={} {text}", job.task_id),
                    seq_before: None,
                    target_label: self.orig_inst.pane_id.clone(),
                },
            )
        }

        /// Simulates the HUMAN approving the pending ACP permission (the daemon never does).
        fn approve(&self) {
            let perm = self
                .sess
                .acp
                .pending_permission()
                .expect("pending ACP permission");
            self.sess
                .acp
                .respond_permission(
                    &perm.request_id,
                    AcpPermissionOutcome::Selected {
                        option_id: "allow-once".into(),
                    },
                )
                .expect("respond permission");
        }

        fn finish(self) {
            self.state.request_stop();
            self.state.dsh.shutdown_all(&self.state);
        }
    }

    fn is_deferred(res: &DshReplyNotifyResult, reason: DeliveryDeferReason) -> bool {
        matches!(res, DshReplyNotifyResult::Deferred { defer_reason, .. } if *defer_reason == reason)
    }

    #[test]
    fn fix27_first_encounter_blocked_stays_pending_zero_prompt_then_recovers() {
        let fx = Fix27Fixture::new("d_fix27_first_blocked", true, None);
        fx.start_turn("MOCK_PERMISSION - -");
        fx.wait_status("blocked");

        let job = fx.enqueue("ask_fix27_first_blocked", NotificationKind::TargetClosed, 1);
        let key = job.cas_key();
        // Direct DshManager path: fast-path `try_reserve_prompt_slot` -> `Blocked` -> defer.
        assert!(is_deferred(
            &fx.notify(&job, "direct"),
            DeliveryDeferReason::TargetBlocked
        ));
        // Synchronous business-commit path: `Pending { TargetBlocked, dsh_owned: false }`.
        match crate::daemon::notifications::attempt_deliver_notification_job(&fx.state, &key, None)
        {
            NotificationOutcome::Pending {
                defer_reason: Some(DeliveryDeferReason::TargetBlocked),
                dsh_owned: false,
                ..
            } => {}
            _ => panic!("expected Pending(TargetBlocked) while approval-blocked"),
        }
        thread::sleep(Duration::from_millis(300));
        assert_eq!(fx.job(&key).state, NotificationJobState::Pending);
        assert_eq!(fx.prompts_for("ask_fix27_first_blocked"), 0);
        assert_eq!(fx.sess.reply_queue.pending_count(), 0);
        assert_eq!(fx.perm_outcomes(), 0, "daemon MUST NEVER auto-approve");

        fx.approve();
        fx.wait_job_state(&key, NotificationJobState::Delivered);
        thread::sleep(Duration::from_millis(150));
        assert_eq!(fx.prompts_for("ask_fix27_first_blocked"), 1);
        fx.finish();
    }

    #[test]
    fn fix27_enqueued_then_blocked_releases_ram_stays_pending_and_recovers() {
        let fx = Fix27Fixture::new("d_fix27_enqueued_blocked", true, None);
        let g1 = fx.gate("g_enq_blocked");
        fx.start_turn(&format!("MOCK_PERMISSION {} -", g1.display()));
        fx.wait_status("working");

        let j1 = fx.enqueue("ask_fix27_enq_blk_a", NotificationKind::TargetClosed, 1);
        let j2 = fx.enqueue("ask_fix27_enq_blk_b", NotificationKind::TargetClosed, 1);
        for j in [&j1, &j2] {
            match crate::daemon::notifications::attempt_deliver_notification_job(
                &fx.state,
                &j.cas_key(),
                None,
            ) {
                NotificationOutcome::Pending {
                    dsh_owned: true, ..
                } => {}
                _ => panic!("expected RAM FIFO enqueue while Working"),
            }
        }
        assert_eq!(fx.sess.reply_queue.pending_count(), 2);

        fx.open_gate(&g1);
        fx.wait_status("blocked");
        fx.wait_until("RAM FIFO released on BlockedApproval", || {
            fx.sess.reply_queue.pending_count() == 0
        });
        thread::sleep(Duration::from_millis(250));
        for j in [&j1, &j2] {
            assert_eq!(fx.job(&j.cas_key()).state, NotificationJobState::Pending);
        }
        assert_eq!(fx.prompts_for("ask_fix27_enq_blk_"), 0);
        assert_eq!(fx.perm_outcomes(), 0);

        fx.approve();
        fx.wait_job_state(&j1.cas_key(), NotificationJobState::Delivered);
        fx.wait_job_state(&j2.cas_key(), NotificationJobState::Delivered);
        thread::sleep(Duration::from_millis(150));
        assert_eq!(fx.prompts_for("ask_fix27_enq_blk_a"), 1);
        assert_eq!(fx.prompts_for("ask_fix27_enq_blk_b"), 1);
        assert!(
            fx.prompt_index("ask_fix27_enq_blk_a") < fx.prompt_index("ask_fix27_enq_blk_b"),
            "recovery MUST preserve FIFO order"
        );
        fx.finish();
    }

    #[test]
    fn fix27_reserved_slot_race_blocked_releases_slot_stays_pending_and_recovers() {
        use std::sync::atomic::AtomicBool;

        let fx = Fix27Fixture::new("d_fix27_slot_race", true, None);
        let g1 = fx.gate("g_slot_race");
        fx.start_turn(&format!("MOCK_HOLD {}", g1.display()));
        fx.wait_status("working");

        let job = fx.enqueue("ask_fix27_slot_race", NotificationKind::TargetClosed, 1);
        let key = job.cas_key();
        assert!(matches!(
            fx.notify(&job, "race"),
            DshReplyNotifyResult::Pending {
                queued_in_reply_worker: true,
                ..
            }
        ));

        // Inject `BlockedApproval` between the worker's Step 3 Idle check and Step 5 reserve.
        let fired = Arc::new(AtomicBool::new(false));
        {
            let st = Arc::clone(&fx.state);
            let s = Arc::clone(&fx.sess);
            let f = Arc::clone(&fired);
            let b = fx.sess.snapshot_binding();
            worker_pre_reserve_hooks().lock().unwrap().insert(
                fx.orig_inst.instance_id.clone(),
                Arc::new(move || {
                    st.dsh
                        .send_selftest_prompt(
                            &st,
                            b.host,
                            &b.endpoint,
                            &b.pane_id,
                            "MOCK_PERMISSION - -",
                            false,
                            Duration::from_secs(5),
                        )
                        .expect("inject approval block");
                    let dl = Instant::now() + Duration::from_secs(5);
                    while s.acp.status().roster_status() != "blocked" && Instant::now() < dl {
                        thread::sleep(Duration::from_millis(5));
                    }
                    f.store(true, Ordering::SeqCst);
                }),
            );
        }

        fx.open_gate(&g1);
        fx.wait_until("pre-reserve race hook fired", || {
            fired.load(Ordering::SeqCst)
        });
        fx.wait_until("RAM slot released after reserve lost to Blocked", || {
            fx.sess.reply_queue.pending_count() == 0
        });
        thread::sleep(Duration::from_millis(250));
        assert_eq!(fx.sess.acp.status().roster_status(), "blocked");
        assert_eq!(fx.job(&key).state, NotificationJobState::Pending);
        assert_eq!(fx.prompts_for("ask_fix27_slot_race"), 0);
        assert_eq!(fx.perm_outcomes(), 0);

        fx.approve();
        fx.wait_job_state(&key, NotificationJobState::Delivered);
        thread::sleep(Duration::from_millis(150));
        assert_eq!(fx.prompts_for("ask_fix27_slot_race"), 1);
        fx.finish();
    }

    #[test]
    fn fix27_queue_cap_one_two_notifications_recover_fifo_each_once() {
        let fx = Fix27Fixture::new(
            "d_fix27_queue_cap",
            true,
            Some(r#"{"queue_cap": 1, "ttl_ms": 15000}"#),
        );
        let g1 = fx.gate("g_queue_cap");
        fx.start_turn(&format!("MOCK_HOLD {}", g1.display()));
        fx.wait_status("working");

        let j1 = fx.enqueue("ask_fix27_qcap_1", NotificationKind::TargetClosed, 1);
        let j2 = fx.enqueue("ask_fix27_qcap_2", NotificationKind::TargetClosed, 1);
        match crate::daemon::notifications::attempt_deliver_notification_job(
            &fx.state,
            &j1.cas_key(),
            None,
        ) {
            NotificationOutcome::Pending {
                dsh_owned: true, ..
            } => {}
            _ => panic!("1st notification must occupy the single RAM slot"),
        }
        match crate::daemon::notifications::attempt_deliver_notification_job(
            &fx.state,
            &j2.cas_key(),
            None,
        ) {
            NotificationOutcome::Pending {
                defer_reason: Some(DeliveryDeferReason::QueueAhead),
                dsh_owned: false,
                ..
            } => {}
            _ => panic!("2nd notification over queue_cap=1 must defer as QueueAhead (not fail)"),
        }
        assert_eq!(fx.sess.reply_queue.pending_count(), 1);
        thread::sleep(Duration::from_millis(200));
        assert_eq!(fx.job(&j1.cas_key()).state, NotificationJobState::Pending);
        assert_eq!(fx.job(&j2.cas_key()).state, NotificationJobState::Pending);
        assert_eq!(fx.sess.reply_queue.pending_count(), 1, "RAM stays bounded");

        fx.open_gate(&g1);
        fx.wait_job_state(&j1.cas_key(), NotificationJobState::Delivered);
        fx.wait_job_state(&j2.cas_key(), NotificationJobState::Delivered);
        thread::sleep(Duration::from_millis(150));
        assert_eq!(fx.prompts_for("ask_fix27_qcap_1"), 1);
        assert_eq!(fx.prompts_for("ask_fix27_qcap_2"), 1);
        assert!(fx.prompt_index("ask_fix27_qcap_1") < fx.prompt_index("ask_fix27_qcap_2"));
        fx.finish();
    }

    #[test]
    fn fix27_newer_notification_never_overtakes_older_unowned_pending() {
        // No `D/queue.rs` attach: deterministic manual drive of the FIFO predecessor check.
        let fx = Fix27Fixture::new("d_fix27_fifo_pred", false, None);
        let j_old = fx.enqueue("ask_fix27_pred_old", NotificationKind::TargetClosed, 1);
        let j_new = fx.enqueue("ask_fix27_pred_new", NotificationKind::TargetClosed, 1);
        assert!(j_old.seq < j_new.seq);

        assert!(is_deferred(
            &fx.notify(&j_new, "new"),
            DeliveryDeferReason::QueueAhead
        ));
        assert_eq!(fx.prompts_for("ask_fix27_pred_new"), 0);
        assert_eq!(
            fx.job(&j_new.cas_key()).state,
            NotificationJobState::Pending
        );

        assert!(matches!(
            fx.notify(&j_old, "old"),
            DshReplyNotifyResult::Delivered { .. }
        ));
        assert!(matches!(
            fx.notify(&j_new, "new"),
            DshReplyNotifyResult::Delivered { .. }
        ));
        assert_eq!(fx.prompts_for("ask_fix27_pred_old"), 1);
        assert_eq!(fx.prompts_for("ask_fix27_pred_new"), 1);
        assert!(fx.prompt_index("ask_fix27_pred_old") < fx.prompt_index("ask_fix27_pred_new"));
        fx.finish();
    }

    #[test]
    fn fix27_approval_wait_exceeding_ttl_not_killed_then_recovers() {
        let fx = Fix27Fixture::new(
            "d_fix27_ttl_approval",
            true,
            Some(r#"{"queue_cap": 4, "ttl_ms": 800}"#),
        );
        let g1 = fx.gate("g_ttl_pre");
        let g2 = fx.gate("g_ttl_post");
        fx.start_turn(&format!(
            "MOCK_PERMISSION {} {}",
            g1.display(),
            g2.display()
        ));
        fx.wait_status("working");

        let job = fx.enqueue("ask_fix27_ttl_approval", NotificationKind::TargetClosed, 1);
        let key = job.cas_key();
        assert!(matches!(
            fx.notify(&job, "ttl"),
            DshReplyNotifyResult::Pending {
                queued_in_reply_worker: true,
                ..
            }
        ));
        // Burn part of the Working TTL (leaving generous headroom for CI scheduling jitter before
        // the mock bridge emits `session/request_permission`), then enter a long approval wait (> 3x TTL).
        thread::sleep(Duration::from_millis(150));
        fx.open_gate(&g1);
        fx.wait_status("blocked");
        thread::sleep(Duration::from_millis(2500));
        let row = fx.job(&key);
        assert_eq!(
            row.state,
            NotificationJobState::Pending,
            "approval wait MUST NOT be TTL-killed (error_code={:?})",
            row.error_code
        );
        assert_eq!(fx.prompts_for("ask_fix27_ttl_approval"), 0);

        // Approval -> `Working` tail (tool continues): MUST NOT be instantly TTL-killed.
        fx.approve();
        fx.wait_status("working");
        thread::sleep(Duration::from_millis(150));
        assert_eq!(fx.job(&key).state, NotificationJobState::Pending);
        fx.open_gate(&g2);
        fx.wait_job_state(&key, NotificationJobState::Delivered);
        thread::sleep(Duration::from_millis(150));
        assert_eq!(fx.prompts_for("ask_fix27_ttl_approval"), 1);
        fx.finish();
    }

    #[test]
    fn fix27_normal_working_timeout_still_fails_with_notification_timeout() {
        let fx = Fix27Fixture::new(
            "d_fix27_working_ttl",
            true,
            Some(r#"{"queue_cap": 4, "ttl_ms": 200}"#),
        );
        let g1 = fx.gate("g_working_ttl");
        fx.start_turn(&format!("MOCK_HOLD {}", g1.display()));
        fx.wait_status("working");

        let job = fx.enqueue("ask_fix27_working_ttl", NotificationKind::TargetClosed, 1);
        let key = job.cas_key();
        assert!(matches!(
            fx.notify(&job, "working"),
            DshReplyNotifyResult::Pending {
                queued_in_reply_worker: true,
                ..
            }
        ));
        fx.wait_job_state(&key, NotificationJobState::Failed);
        assert_eq!(
            fx.job(&key).error_code.as_deref(),
            Some("notification_timeout")
        );
        fx.open_gate(&g1);
        fx.wait_status("idle");
        thread::sleep(Duration::from_millis(400));
        assert_eq!(fx.prompts_for("ask_fix27_working_ttl"), 0);
        assert_eq!(fx.job(&key).state, NotificationJobState::Failed);
        fx.finish();
    }

    #[test]
    fn fix27_correction_supersedes_blocked_stale_generation_without_write_back() {
        let fx = Fix27Fixture::new("d_fix27_correction", false, None);
        let g1 = fx.gate("g_correction");
        fx.start_turn(&format!("MOCK_PERMISSION {} -", g1.display()));
        fx.wait_status("working");

        let task = "ask_fix27_corr";
        let gen_a = fx.enqueue(task, NotificationKind::Success, 1);
        assert!(matches!(
            fx.notify(&gen_a, "GEN_A_STALE"),
            DshReplyNotifyResult::Pending {
                queued_in_reply_worker: true,
                ..
            }
        ));
        // Correction commit supersedes generation A in SQLite and enqueues generation B.
        assert!(
            fx.state
                .store()
                .skip_pending_notification_job(
                    &gen_a.cas_key(),
                    "superseded_by_correction",
                    now_utc_ms()
                )
                .unwrap()
        );
        let gen_b = fx.enqueue(task, NotificationKind::Correction, 2);
        assert!(matches!(
            fx.notify(&gen_b, "GEN_B_FRESH"),
            DshReplyNotifyResult::Pending {
                queued_in_reply_worker: true,
                ..
            }
        ));
        assert_eq!(fx.sess.reply_queue.pending_count(), 1, "stale A dropped");

        fx.open_gate(&g1);
        fx.wait_status("blocked");
        fx.wait_until("RAM FIFO released", || {
            fx.sess.reply_queue.pending_count() == 0
        });
        assert_eq!(
            fx.job(&gen_b.cas_key()).state,
            NotificationJobState::Pending
        );
        // A stale retry of generation A can neither claim nor write back: the durable path
        // refuses it outright, and the raw defer path writes NOTHING to SQLite.
        assert!(matches!(
            crate::daemon::notifications::attempt_deliver_notification_job(
                &fx.state,
                &gen_a.cas_key(),
                None
            ),
            NotificationOutcome::AlreadyClaimed
        ));
        assert!(is_deferred(
            &fx.notify(&gen_a, "GEN_A_STALE"),
            DeliveryDeferReason::TargetBlocked
        ));
        assert_eq!(
            fx.job(&gen_a.cas_key()).error_code.as_deref(),
            Some("superseded_by_correction")
        );

        fx.approve();
        fx.wait_status("idle");
        assert!(matches!(
            fx.notify(&gen_a, "GEN_A_STALE"),
            DshReplyNotifyResult::AlreadyClaimed
        ));
        assert!(matches!(
            fx.notify(&gen_b, "GEN_B_FRESH"),
            DshReplyNotifyResult::Delivered { .. }
        ));
        let a = fx.job(&gen_a.cas_key());
        assert_eq!(a.state, NotificationJobState::Skipped);
        assert_eq!(a.error_code.as_deref(), Some("superseded_by_correction"));
        assert_eq!(
            fx.job(&gen_b.cas_key()).state,
            NotificationJobState::Delivered
        );
        assert_eq!(fx.prompts_for("GEN_A_STALE"), 0);
        assert_eq!(fx.prompts_for("GEN_B_FRESH"), 1);
        fx.finish();
    }

    #[test]
    fn fix27_initiator_success_pull_suppresses_blocked_pending_notification() {
        let fx = Fix27Fixture::new("d_fix27_suppress", false, None);
        fx.start_turn("MOCK_PERMISSION - -");
        fx.wait_status("blocked");

        let job = fx.enqueue("ask_fix27_suppress", NotificationKind::Success, 1);
        let key = job.cas_key();
        assert!(is_deferred(
            &fx.notify(&job, "SUPPRESS_ME"),
            DeliveryDeferReason::TargetBlocked
        ));
        assert_eq!(fx.job(&key).state, NotificationJobState::Pending);
        // Original initiator claims the success result while the notification is still unsent.
        assert!(
            fx.state
                .store()
                .suppress_pending_success_notification_job("ask_fix27_suppress", 1, now_utc_ms())
                .unwrap()
        );

        fx.approve();
        fx.wait_status("idle");
        assert!(matches!(
            fx.notify(&job, "SUPPRESS_ME"),
            DshReplyNotifyResult::Suppressed
        ));
        assert!(matches!(
            crate::daemon::notifications::attempt_deliver_notification_job(&fx.state, &key, None),
            NotificationOutcome::Suppressed
        ));
        let row = fx.job(&key);
        assert_eq!(row.state, NotificationJobState::Skipped);
        assert_eq!(
            row.error_code.as_deref(),
            Some(SUPPRESSED_BY_INITIATOR_PULL)
        );
        assert_eq!(fx.prompts_for("SUPPRESS_ME"), 0);
        fx.finish();
    }

    #[test]
    fn fix27_post_block_delivery_unknown_never_retried_and_rejection_fails() {
        let fx = Fix27Fixture::new("d_fix27_unknown", false, None);
        fx.start_turn("MOCK_PERMISSION - -");
        fx.wait_status("blocked");

        let j_unknown = fx.enqueue("ask_fix27_unknown", NotificationKind::TargetClosed, 1);
        let j_reject = fx.enqueue("ask_fix27_reject", NotificationKind::TargetClosed, 1);
        assert!(is_deferred(
            &fx.notify(&j_unknown, "MOCK_UNKNOWN"),
            DeliveryDeferReason::TargetBlocked
        ));
        assert!(matches!(
            fx.notify(&j_reject, "MOCK_REJECT"),
            DshReplyNotifyResult::Deferred { .. }
        ));
        assert_eq!(
            fx.job(&j_unknown.cas_key()).state,
            NotificationJobState::Pending
        );
        assert_eq!(
            fx.job(&j_reject.cas_key()).state,
            NotificationJobState::Pending
        );

        fx.approve();
        fx.wait_status("idle");
        // Dispatched with ambiguous outcome -> `unknown`, NEVER auto-retried.
        assert!(matches!(
            fx.notify(&j_unknown, "MOCK_UNKNOWN"),
            DshReplyNotifyResult::NotDelivered {
                state: NotificationState::Unknown,
                ..
            }
        ));
        // Attempted delivery explicitly rejected before execution -> `failed`.
        assert!(matches!(
            fx.notify(&j_reject, "MOCK_REJECT"),
            DshReplyNotifyResult::NotDelivered {
                state: NotificationState::Failed,
                ..
            }
        ));
        assert_eq!(
            fx.job(&j_unknown.cas_key()).state,
            NotificationJobState::Unknown
        );
        assert_eq!(
            fx.job(&j_reject.cas_key()).state,
            NotificationJobState::Failed
        );
        assert!(matches!(
            fx.notify(&j_unknown, "MOCK_UNKNOWN"),
            DshReplyNotifyResult::AlreadyClaimed
        ));
        assert!(matches!(
            crate::daemon::notifications::drain_one_pending_notification_for_target(
                &fx.state,
                &fx.orig_inst.instance_id,
            ),
            NotificationDrainStep::NoWorkOrDshOwned
        ));
        thread::sleep(Duration::from_millis(200));
        assert_eq!(fx.prompts_for("ask_fix27_unknown"), 1);
        assert_eq!(fx.prompts_for("ask_fix27_reject"), 1);
        fx.finish();
    }
    // -----------------------------------------------------------------------------------------
    // FIX-28: fail-closed private directory layers, managed plugin artifacts, identity-matched
    // rollback, zero child processes on failure, and handle-bound credential source reads.
    // -----------------------------------------------------------------------------------------

    const FIX28_TOKEN: &str = "fix28-attach-token-SECRET-0123456789";
    const FIX28_API_KEY: &str = "sk-fix28-api-key-SECRET-abcdef";

    /// Fault-injecting Unix primitives: delegate to the real syscalls except at chosen paths.
    #[derive(Default)]
    struct Fix28FaultyPrims {
        fail_mkdir_at: Option<PathBuf>,
        fail_set_mode_at: Option<PathBuf>,
        fail_create_file_at: Option<PathBuf>,
        fail_write_at: Option<PathBuf>,
        fault_text: String,
    }

    impl Fix28FaultyPrims {
        fn fault(&self) -> io::Error {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("injected fault {}", self.fault_text),
            )
        }
    }

    impl UnixFsPrims for Fix28FaultyPrims {
        fn mkdir_private(&mut self, path: &Path) -> io::Result<()> {
            if self.fail_mkdir_at.as_deref() == Some(path) {
                return Err(self.fault());
            }
            RealUnixFsPrims.mkdir_private(path)
        }

        fn open_dir_no_follow(&mut self, path: &Path) -> io::Result<fs::File> {
            RealUnixFsPrims.open_dir_no_follow(path)
        }

        fn set_mode(&mut self, file: &fs::File, path: &Path, mode: u32) -> io::Result<()> {
            if self.fail_set_mode_at.as_deref() == Some(path) {
                return Err(self.fault());
            }
            RealUnixFsPrims.set_mode(file, path, mode)
        }

        fn create_file_exclusive(&mut self, path: &Path) -> io::Result<fs::File> {
            if self.fail_create_file_at.as_deref() == Some(path) {
                return Err(self.fault());
            }
            RealUnixFsPrims.create_file_exclusive(path)
        }

        fn write_all(
            &mut self,
            file: &mut fs::File,
            path: &Path,
            content: &[u8],
        ) -> io::Result<()> {
            if self.fail_write_at.as_deref() == Some(path) {
                // Simulate a torn write: half the bytes land, then the device fails.
                file.write_all(&content[..content.len() / 2])?;
                return Err(self.fault());
            }
            RealUnixFsPrims.write_all(file, path, content)
        }
    }

    fn fix28_uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn fix28_faulty_fs(prims: Fix28FaultyPrims) -> UnixPrivateFs<Fix28FaultyPrims> {
        UnixPrivateFs {
            prims,
            host: None,
            expected_uid: fix28_uid(),
        }
    }

    fn fix28_private_tempdir() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        tmp
    }

    fn fix28_private_dir(path: &Path) -> PathBuf {
        let mut db = DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        path.to_path_buf()
    }

    fn fix28_mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn fix28_unix_dir_layer_creation_failure_fails_closed_and_rolls_back_only_new_parents() {
        let tmp = fix28_private_tempdir();
        let base = fix28_private_dir(&tmp.path().join("pre_existing"));
        let keep = base.join("keep.txt");
        fs::write(&keep, "KEEP").unwrap();
        let leaf = base.join("a").join("b").join("c");

        let mut ops = fix28_faulty_fs(Fix28FaultyPrims {
            fail_mkdir_at: Some(leaf.clone()),
            ..Default::default()
        });
        let err = ops
            .ensure_private_dir_layer(&leaf, "isolated_home")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::IpcError);
        assert!(
            err.message
                .contains("failed to create isolated isolated_home directory"),
            "{err:?}"
        );
        assert!(
            !base.join("a").exists(),
            "newly created parents must be rolled back"
        );
        assert!(base.is_dir(), "pre-existing ancestor must be preserved");
        assert_eq!(fs::read_to_string(&keep).unwrap(), "KEEP");
    }

    #[test]
    fn fix28_unix_dir_layer_chmod_failure_is_never_ignored_and_rolls_back() {
        let tmp = fix28_private_tempdir();
        let parent = tmp.path().join("x");
        let leaf = parent.join("y");
        for fail_at in [leaf.clone(), parent.clone()] {
            let mut ops = fix28_faulty_fs(Fix28FaultyPrims {
                fail_set_mode_at: Some(fail_at.clone()),
                ..Default::default()
            });
            let err = ops
                .ensure_private_dir_layer(&leaf, "isolated_tmp")
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::IpcError, "{err:?}");
            assert!(err.message.contains("owner-only 0700"), "{err:?}");
            assert!(
                !parent.exists(),
                "chmod failure at {} must roll back every newly created component",
                fail_at.display()
            );
        }

        // Control: real primitives create every component as an exact 0700 directory.
        let mut ops = native_private_fs(None, fix28_uid());
        let created = ops.ensure_private_dir_layer(&leaf, "isolated_tmp").unwrap();
        assert_eq!(
            created.iter().map(|c| c.path.clone()).collect::<Vec<_>>(),
            vec![parent.clone(), leaf.clone()]
        );
        assert_eq!(fix28_mode(&parent), 0o700);
        assert_eq!(fix28_mode(&leaf), 0o700);
        assert!(
            ops.ensure_private_dir_layer(&leaf, "isolated_tmp")
                .unwrap()
                .is_empty(),
            "an existing verified layer must not be recorded as newly created"
        );
    }

    #[test]
    fn fix28_rollback_never_removes_swapped_or_pre_existing_objects() {
        let tmp = fix28_private_tempdir();
        let mut ops = native_private_fs(None, fix28_uid());

        // 1. Matching identity -> removed.
        let fresh = tmp.path().join("fresh");
        let created = ops.ensure_private_dir_layer(&fresh, "dsh_home").unwrap();
        assert_eq!(created.len(), 1);
        rollback_created_private_objects(&mut ops, created);
        assert!(!fresh.exists());

        // 2. Swapped for a different directory (distinct inode) -> preserved.
        let layer = tmp.path().join("layer");
        let created = ops.ensure_private_dir_layer(&layer, "dsh_home").unwrap();
        let replacement = fix28_private_dir(&tmp.path().join("replacement"));
        fs::remove_dir(&layer).unwrap();
        fs::rename(&replacement, &layer).unwrap();
        rollback_created_private_objects(&mut ops, created);
        assert!(layer.is_dir(), "swapped directory must never be removed");

        // 3. Swapped for a regular file / symlink -> preserved.
        let file_obj = tmp.path().join("file_obj");
        let created = ops.ensure_private_dir_layer(&file_obj, "dsh_home").unwrap();
        fs::remove_dir(&file_obj).unwrap();
        fs::write(&file_obj, "user data").unwrap();
        rollback_created_private_objects(&mut ops, created);
        assert_eq!(fs::read_to_string(&file_obj).unwrap(), "user data");
    }

    /// Run the real `dsh-bridge` CLI against a fake Daemon attach socket. Returns the exit code
    /// and the first line the bridge sent after the launch ack (`{"error":..}` or child info).
    fn fix28_run_bridge<O: PrivateFsOps>(
        tmp: &Path,
        dsh_home: &Path,
        iso_home: &Path,
        ops: &mut O,
    ) -> (i32, String, bool) {
        let sock = tmp.join("attach.sock");
        let tok = tmp.join("attach.tok");
        let marker = tmp.join("dsh-spawned.marker");
        let dsh_bin = tmp.join("fake-dsh");
        fs::write(
            &dsh_bin,
            format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&dsh_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&tok, FIX28_TOKEN).unwrap();
        fs::set_permissions(&tok, fs::Permissions::from_mode(0o600)).unwrap();

        let _ = fs::remove_file(&sock);
        let listener = LocalIpcListener::bind(&sock).unwrap();
        let ack = json!({
            "ok": true,
            "dsh_bin": dsh_bin,
            "dsh_home": dsh_home,
            "isolated_home": iso_home,
            "deepseek_api_key": FIX28_API_KEY,
            "path": "/usr/bin:/bin",
        });
        let daemon = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut hello = String::new();
            reader.read_line(&mut hello).unwrap();
            assert!(hello.contains(FIX28_TOKEN));
            writeln!(writer, "{ack}").unwrap();
            writer.flush().unwrap();
            let mut reply = String::new();
            let _ = reader.read_line(&mut reply);
            reply
        });
        let args: Vec<String> = vec![
            "--attach-socket".into(),
            sock.to_string_lossy().into_owned(),
            "--token-file".into(),
            tok.to_string_lossy().into_owned(),
            "--cwd".into(),
            tmp.to_string_lossy().into_owned(),
        ];
        let code = run_dsh_bridge_cli_with_ops(&args, ops);
        let reply = daemon.join().unwrap();
        (code, reply, marker.exists())
    }

    #[test]
    fn fix28_bridge_per_layer_failure_fails_closed_zero_child_and_no_secret_leak() {
        // Positive control: all layers are created private and the child IS spawned.
        {
            let tmp = fix28_private_tempdir();
            let dsh_home = tmp.path().join("dh");
            let iso = dsh_home.join("isolated_home");
            let mut ops = native_private_fs(None, fix28_uid());
            let (_code, reply, _) = fix28_run_bridge(tmp.path(), &dsh_home, &iso, &mut ops);
            assert!(reply.contains("dsh_pid"), "control must spawn dsh: {reply}");
            for d in [&dsh_home, &iso, &dsh_home.join("tmp")] {
                assert_eq!(fix28_mode(d), 0o700, "{}", d.display());
            }
        }

        for (label, fault) in [
            ("dsh_home", "mkdir"),
            ("dsh_home", "chmod"),
            ("isolated_home", "mkdir"),
            ("isolated_home", "chmod"),
            ("isolated_tmp", "mkdir"),
            ("isolated_tmp", "chmod"),
        ] {
            let tmp = fix28_private_tempdir();
            let dsh_home = tmp.path().join("dh");
            let iso = dsh_home.join("isolated_home");
            let target = match label {
                "dsh_home" => dsh_home.clone(),
                "isolated_home" => iso.clone(),
                _ => dsh_home.join("tmp"),
            };
            let mut prims = Fix28FaultyPrims {
                fault_text: format!("leak={FIX28_API_KEY} token={FIX28_TOKEN}"),
                ..Default::default()
            };
            if fault == "mkdir" {
                prims.fail_mkdir_at = Some(target);
            } else {
                prims.fail_set_mode_at = Some(target);
            }
            let mut ops = fix28_faulty_fs(prims);
            let (code, reply, spawned) = fix28_run_bridge(tmp.path(), &dsh_home, &iso, &mut ops);
            let ctx = format!("{label}/{fault}: {reply}");
            assert_eq!(code, 1, "{ctx}");
            assert!(reply.contains("\"error\""), "{ctx}");
            assert!(reply.contains(label), "{ctx}");
            assert!(!reply.contains("dsh_pid"), "zero child process: {ctx}");
            assert!(!spawned, "zero child process: {ctx}");
            assert!(
                !reply.contains(FIX28_API_KEY) && !reply.contains(FIX28_TOKEN),
                "secrets must be redacted: {ctx}"
            );
            assert!(reply.contains("<redacted>"), "{ctx}");
            assert!(
                !dsh_home.exists(),
                "every newly created layer must be rolled back: {ctx}"
            );
        }
    }

    #[test]
    fn fix28_bridge_preexisting_non_directory_layer_is_preserved_and_fails_closed() {
        let tmp = fix28_private_tempdir();
        let dsh_home = fix28_private_dir(&tmp.path().join("dh"));
        let iso = dsh_home.join("isolated_home");
        let tmp_layer = dsh_home.join("tmp");
        fs::write(&tmp_layer, "user data").unwrap();

        let mut ops = native_private_fs(None, fix28_uid());
        let (code, reply, spawned) = fix28_run_bridge(tmp.path(), &dsh_home, &iso, &mut ops);
        assert_eq!(code, 1);
        assert!(reply.contains("isolated_tmp"), "{reply}");
        assert!(!spawned && !reply.contains("dsh_pid"), "{reply}");
        assert_eq!(fs::read_to_string(&tmp_layer).unwrap(), "user data");
        assert!(
            !iso.exists(),
            "newly created isolated_home must be rolled back"
        );
        assert!(dsh_home.is_dir(), "pre-existing DSH_HOME must be preserved");

        // Broad pre-existing layer permissions are rejected WITHOUT auto-chmod.
        fs::remove_file(&tmp_layer).unwrap();
        fs::create_dir(&tmp_layer).unwrap();
        fs::set_permissions(&tmp_layer, fs::Permissions::from_mode(0o755)).unwrap();
        let (code, reply, spawned) = fix28_run_bridge(tmp.path(), &dsh_home, &iso, &mut ops);
        assert_eq!(code, 1);
        assert!(reply.contains("insecure permissions"), "{reply}");
        assert!(!spawned && !reply.contains("dsh_pid"), "{reply}");
        assert_eq!(fix28_mode(&tmp_layer), 0o755);
    }

    #[test]
    fn fix28_profile_provisioning_creates_private_artifacts_and_reuses_identical_ones() {
        let tmp = fix28_private_tempdir();
        let dsh_home = fix28_private_dir(&tmp.path().join("dh"));
        let acp = dsh_home.join("profiles").join("acp");
        provision_readonly_credential_profile(&dsh_home, fix28_uid()).unwrap();
        assert_eq!(fix28_mode(&dsh_home.join("profiles")), 0o700);
        assert_eq!(fix28_mode(&acp), 0o700);
        for (name, content) in READONLY_PROFILE_ARTIFACTS {
            let p = acp.join(name);
            assert_eq!(fix28_mode(&p), 0o600, "{name}");
            assert_eq!(fs::read_to_string(&p).unwrap(), content, "{name}");
        }

        // Re-provisioning keeps the identical managed artifacts in place (no remove/overwrite).
        let ino_before = fs::symlink_metadata(acp.join("cordis.patch.yml"))
            .unwrap()
            .ino();
        provision_readonly_credential_profile(&dsh_home, fix28_uid()).unwrap();
        let ino_after = fs::symlink_metadata(acp.join("cordis.patch.yml"))
            .unwrap()
            .ino();
        assert_eq!(ino_before, ino_after);
    }

    #[test]
    fn fix28_profile_refuses_and_preserves_preexisting_unmanaged_objects() {
        let mjs = "patmat-readonly-credentials.mjs";
        let patch = "cordis.patch.yml";

        // (a) First artifact path holds a different user file.
        {
            let tmp = fix28_private_tempdir();
            let dsh_home = fix28_private_dir(&tmp.path().join("dh"));
            let acp = fix28_private_dir(&dsh_home.join("profiles").join("acp"));
            fs::write(acp.join(mjs), "export default 'user plugin';\n").unwrap();
            fs::set_permissions(acp.join(mjs), fs::Permissions::from_mode(0o600)).unwrap();
            let err = provision_readonly_credential_profile(&dsh_home, fix28_uid()).unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert!(err.message.contains("preserved untouched"), "{err:?}");
            assert_eq!(
                fs::read_to_string(acp.join(mjs)).unwrap(),
                "export default 'user plugin';\n"
            );
            assert!(
                !acp.join(patch).exists(),
                "second artifact must never be written"
            );
        }

        // (b) Second artifact path is a symlink: refused, link + victim preserved, first rolled back.
        {
            let tmp = fix28_private_tempdir();
            let dsh_home = fix28_private_dir(&tmp.path().join("dh"));
            let acp = fix28_private_dir(&dsh_home.join("profiles").join("acp"));
            let victim = tmp.path().join("victim.yml");
            fs::write(&victim, "KEEP_VICTIM").unwrap();
            std::os::unix::fs::symlink(&victim, acp.join(patch)).unwrap();
            let err = provision_readonly_credential_profile(&dsh_home, fix28_uid()).unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert!(err.message.contains("symlink"), "{err:?}");
            assert!(
                fs::symlink_metadata(acp.join(patch))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP_VICTIM");
            assert!(
                !acp.join(mjs).exists(),
                "managed first artifact must be rolled back"
            );
            assert!(acp.is_dir(), "pre-existing profile dir must be preserved");
        }

        // (c) Identical content but broad permissions: refused WITHOUT chmod.
        {
            let tmp = fix28_private_tempdir();
            let dsh_home = fix28_private_dir(&tmp.path().join("dh"));
            let acp = fix28_private_dir(&dsh_home.join("profiles").join("acp"));
            fs::write(acp.join(mjs), READONLY_CREDENTIAL_PLUGIN_MJS).unwrap();
            fs::set_permissions(acp.join(mjs), fs::Permissions::from_mode(0o644)).unwrap();
            let err = provision_readonly_credential_profile(&dsh_home, fix28_uid()).unwrap_err();
            assert!(err.message.contains("not owner-only"), "{err:?}");
            assert_eq!(fix28_mode(&acp.join(mjs)), 0o644);
        }

        // (d) Second artifact path is a directory with user content: refused and preserved.
        {
            let tmp = fix28_private_tempdir();
            let dsh_home = fix28_private_dir(&tmp.path().join("dh"));
            let acp = fix28_private_dir(&dsh_home.join("profiles").join("acp"));
            let user_dir = fix28_private_dir(&acp.join(patch));
            fs::write(user_dir.join("notes"), "n").unwrap();
            let err = provision_readonly_credential_profile(&dsh_home, fix28_uid()).unwrap_err();
            assert!(err.message.contains("not a regular file"), "{err:?}");
            assert_eq!(fs::read_to_string(user_dir.join("notes")).unwrap(), "n");
            assert!(!acp.join(mjs).exists());
        }
    }

    #[test]
    fn fix28_second_plugin_failure_rolls_back_first_managed_file_and_new_dirs() {
        for fault in ["create", "chmod", "write"] {
            let tmp = fix28_private_tempdir();
            let dsh_home = fix28_private_dir(&tmp.path().join("dh"));
            let acp = dsh_home.join("profiles").join("acp");
            let second = acp.join("cordis.patch.yml");
            let mut prims = Fix28FaultyPrims::default();
            match fault {
                "create" => prims.fail_create_file_at = Some(second.clone()),
                "chmod" => prims.fail_set_mode_at = Some(second.clone()),
                _ => prims.fail_write_at = Some(second.clone()),
            }
            let mut ops = fix28_faulty_fs(prims);
            let err = provision_readonly_credential_profile_with_ops(&mut ops, &dsh_home)
                .expect_err(fault);
            assert!(err.message.contains("cordis.patch.yml"), "{fault}: {err:?}");
            assert!(
                !acp.join("patmat-readonly-credentials.mjs").exists(),
                "{fault}"
            );
            assert!(!second.exists(), "{fault}");
            assert!(
                !dsh_home.join("profiles").exists(),
                "{fault}: newly created profile dirs must be rolled back"
            );
            assert!(dsh_home.is_dir(), "{fault}: DSH_HOME must be preserved");
        }

        // Pre-existing profile dirs + unrelated user file are preserved on failure.
        let tmp = fix28_private_tempdir();
        let dsh_home = fix28_private_dir(&tmp.path().join("dh"));
        let acp = fix28_private_dir(&dsh_home.join("profiles").join("acp"));
        fs::write(acp.join("user-notes.txt"), "KEEP").unwrap();
        let mut ops = fix28_faulty_fs(Fix28FaultyPrims {
            fail_write_at: Some(acp.join("cordis.patch.yml")),
            ..Default::default()
        });
        assert!(provision_readonly_credential_profile_with_ops(&mut ops, &dsh_home).is_err());
        assert!(acp.is_dir());
        assert_eq!(
            fs::read_to_string(acp.join("user-notes.txt")).unwrap(),
            "KEEP"
        );
        assert!(!acp.join("patmat-readonly-credentials.mjs").exists());
        assert!(!acp.join("cordis.patch.yml").exists());
    }

    #[test]
    fn fix28_launch_with_unmanaged_plugin_object_fails_closed_before_any_host_command() {
        let h = MockHerdrDshHarness::new();
        let mut state = h.build_daemon_state("d_fix28");
        // Log EVERY herdr invocation so "zero child process" covers probes, not only `pane run`.
        let herdr_log = h.mock_state.join("fix28_herdr_calls.log");
        let wrapper = h.tmp.path().join("bin").join("herdr-fix28-wrapper");
        fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
                herdr_log.display(),
                h.herdr_bin.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        state.exec_env.herdr_bin = Some(wrapper);

        let secret_token = "dsh_mock_fix28_secret_token_value";
        let cred_dir = fix28_private_dir(&h.tmp.path().join("cred_src"));
        let cred = cred_dir.join(".credentials.yaml");
        fs::write(
            &cred,
            format!(
                "version: 1\nrecords:\n  deepseek-account-platform/default:\n    kind: grant\n    payload:\n      version: 1\n      token: {secret_token}\n      issuer: https://platform.deepseek.com\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&cred, fs::Permissions::from_mode(0o600)).unwrap();

        let mut req = h.herdr_launch_request(None, None, "w1:p10", "fix28dsh");
        req.use_existing_auth = true;
        req.existing_auth_source_override = Some(cred.to_string_lossy().into_owned());
        let acp = fix28_private_dir(&Path::new(&req.dsh_home).join("profiles").join("acp"));
        let user_patch = acp.join("cordis.patch.yml");
        fs::write(&user_patch, "user: keep-me\n").unwrap();
        fs::set_permissions(&user_patch, fs::Permissions::from_mode(0o600)).unwrap();

        let err = state.dsh.launch_and_bind(&state, req).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied, "{err:?}");
        assert!(err.message.contains("preserved untouched"), "{err:?}");
        let wire = serde_json::to_string(&err).unwrap();
        assert!(!wire.contains(secret_token) && !format!("{err:?}").contains(secret_token));
        assert_eq!(h.pane_run_count(), 0, "zero host spawn");
        assert_eq!(h.hc_invocation_count(), 0);
        assert!(
            fs::read_to_string(&herdr_log)
                .unwrap_or_default()
                .trim()
                .is_empty(),
            "zero herdr child processes before plugin preparation succeeds"
        );
        assert_eq!(fs::read_to_string(&user_patch).unwrap(), "user: keep-me\n");
        assert!(!acp.join("patmat-readonly-credentials.mjs").exists());
        assert_eq!(state.dsh.pending_dsh_reservations(), 0);
        assert_eq!(state.dsh.known_dsh_instance_count(), 0);
    }

    #[test]
    fn fix28_credential_source_handle_bound_rejects_fifo_dir_symlink_parent_and_broad_perms() {
        let uid = fix28_uid();
        let tmp = fix28_private_tempdir();
        let home = tmp.path().to_string_lossy().into_owned();
        let dsh_dir = fix28_private_dir(&tmp.path().join(".dsh"));
        let creds = dsh_dir.join(".credentials.yaml");
        let yaml = "version: 1\nrecords:\n  deepseek-account-platform/default:\n    kind: grant\n    payload:\n      version: 1\n      token: dsh_mock_fix28_tok\n      issuer: https://platform.deepseek.com\n";

        // 1. FIFO: the open never blocks (O_NONBLOCK) and the handle-bound type check rejects it.
        let c_path = std::ffi::CString::new(creds.to_string_lossy().into_owned()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let err = extract_readonly_account_credentials(Some(&home), None, uid).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(err.message.contains("regular file"), "{err:?}");
        fs::remove_file(&creds).unwrap();

        // 2. Directory at the credential path.
        fs::create_dir(&creds).unwrap();
        let err = extract_readonly_account_credentials(Some(&home), None, uid).unwrap_err();
        assert!(err.message.contains("regular file"), "{err:?}");
        fs::remove_dir(&creds).unwrap();

        // 3. Broad permissions decided on the opened handle.
        fs::write(&creds, yaml).unwrap();
        fs::set_permissions(&creds, fs::Permissions::from_mode(0o640)).unwrap();
        let err = extract_readonly_account_credentials(Some(&home), None, uid).unwrap_err();
        assert!(err.message.contains("0640"), "{err:?}");
        assert!(!err.message.contains("dsh_mock_fix28_tok"));

        // 4. Wrong expected owner on the handle-bound parent / file.
        fs::set_permissions(&creds, fs::Permissions::from_mode(0o600)).unwrap();
        let err = extract_readonly_account_credentials(Some(&home), None, uid.wrapping_add(1))
            .unwrap_err();
        assert!(err.message.contains("not owned"), "{err:?}");

        // 5. Control: valid owner-only regular file is read through the verified handle.
        let ok = extract_readonly_account_credentials(Some(&home), None, uid).unwrap();
        assert!(ok.as_str().contains("dsh_mock_fix28_tok"));

        // 6. Symlinked credential file and symlinked parent directory are both rejected.
        let real = tmp.path().join("real.yaml");
        fs::write(&real, yaml).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&creds).unwrap();
        std::os::unix::fs::symlink(&real, &creds).unwrap();
        let err = extract_readonly_account_credentials(Some(&home), None, uid).unwrap_err();
        assert!(err.message.contains("symlink"), "{err:?}");

        let home2 = fix28_private_dir(&tmp.path().join("home2"));
        std::os::unix::fs::symlink(&dsh_dir, home2.join(".dsh")).unwrap();
        let err = extract_readonly_account_credentials(Some(&home2.to_string_lossy()), None, uid)
            .unwrap_err();
        assert!(err.message.contains("symlinks rejected"), "{err:?}");

        // 7. Missing credential file fails closed.
        fs::remove_file(&creds).unwrap();
        let err = extract_readonly_account_credentials(Some(&home), None, uid).unwrap_err();
        assert!(err.message.contains("missing or unreadable"), "{err:?}");
    }
}

#[cfg(test)]
mod dsh_bridge_platform_env_and_auth_tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};

    #[test]
    fn resolve_dsh_bridge_allowed_path_respects_platform_fallback() {
        // Unix keeps the historical default fallback only when both ack and env PATH are absent/empty.
        assert_eq!(
            resolve_dsh_bridge_allowed_path(
                Some("/custom/bin"),
                Some(OsStr::new("/env/bin")),
                false
            ),
            Some(OsString::from("/custom/bin"))
        );
        assert_eq!(
            resolve_dsh_bridge_allowed_path(Some(""), Some(OsStr::new("/env/bin")), false),
            Some(OsString::from("/env/bin"))
        );
        assert_eq!(
            resolve_dsh_bridge_allowed_path(None, None, false),
            Some(OsString::from(DSH_BRIDGE_UNIX_DEFAULT_PATH))
        );
        assert_eq!(
            resolve_dsh_bridge_allowed_path(Some(""), Some(OsStr::new("")), false),
            Some(OsString::from(DSH_BRIDGE_UNIX_DEFAULT_PATH))
        );

        // Windows prefers ack PATH, then ambient PATH, and NEVER falls back to Unix PATH.
        let win_ack = r"C:\Program Files\Nodejs;D:\工具\bin";
        let win_env = r"C:\Windows\System32;C:\Windows";
        assert_eq!(
            resolve_dsh_bridge_allowed_path(Some(win_ack), Some(OsStr::new(win_env)), true),
            Some(OsString::from(win_ack))
        );
        assert_eq!(
            resolve_dsh_bridge_allowed_path(Some(""), Some(OsStr::new(win_env)), true),
            Some(OsString::from(win_env))
        );
        assert_eq!(resolve_dsh_bridge_allowed_path(None, None, true), None);
        assert_eq!(
            resolve_dsh_bridge_allowed_path(Some(""), Some(OsStr::new("")), true),
            None
        );
    }

    #[test]
    fn build_dsh_bridge_child_env_windows_allowlist_and_strict_isolation() {
        let mut ambient: BTreeMap<&str, &str> = BTreeMap::new();
        ambient.insert("SYSTEMROOT", r"C:\Windows");
        ambient.insert("WINDIR", r"C:\Windows");
        ambient.insert("COMSPEC", r"C:\Windows\System32\cmd.exe");
        ambient.insert("PATHEXT", ".COM;.EXE;.BAT;.CMD");
        ambient.insert("LANG", "en_US.UTF-8");
        ambient.insert("TZ", "UTC");
        ambient.insert("TERM", "");
        // Hostile / real-user / credential vars that MUST NEVER be inherited.
        ambient.insert("HOME", r"C:\Users\real-user");
        ambient.insert("USERPROFILE", r"C:\Users\real-user");
        ambient.insert("APPDATA", r"C:\Users\real-user\AppData\Roaming");
        ambient.insert("LOCALAPPDATA", r"C:\Users\real-user\AppData\Local");
        ambient.insert("HOMEDRIVE", "C:");
        ambient.insert("HOMEPATH", r"\Users\real-user");
        ambient.insert("TEMP", r"C:\Users\real-user\AppData\Local\Temp");
        ambient.insert("TMP", r"C:\Users\real-user\AppData\Local\Temp");
        ambient.insert("TMPDIR", r"C:\Users\real-user\tmp");
        ambient.insert("PATMAT_MANAGE_TOKEN", "secret-mgmt-token");
        ambient.insert("PATMAT_BEARER_TOKEN", "secret-bearer-token");
        ambient.insert("DEEPSEEK_API_KEY", "sk-real-user-secret");
        ambient.insert("HTTP_PROXY", "http://proxy.invalid:8080");
        ambient.insert("NODE_OPTIONS", "--require=/evil.js");

        let isolated_home = r"D:\patmat-iso\home";
        let dsh_home = r"D:\patmat-iso\dsh";
        let isolated_tmp = Path::new(r"D:\patmat-iso\dsh\tmp");
        let (_root, expected_appdata, expected_localappdata) =
            dsh_bridge_isolated_appdata_dirs(isolated_home);

        // 1. Without PATH fallback on Windows, PATH is omitted (never Unix `/opt/homebrew/bin:...`).
        let pairs_no_path =
            build_dsh_bridge_child_env(None, isolated_home, dsh_home, isolated_tmp, true, |k| {
                ambient.get(k).map(OsString::from)
            });
        let map_no_path: BTreeMap<String, OsString> = pairs_no_path.into_iter().collect();
        assert!(!map_no_path.contains_key("PATH"));

        // 2. With explicit Windows PATH, validate allowlist + strict account/config/temp isolation.
        let win_path = r"C:\Windows\System32;C:\Program Files\dsh";
        let pairs = build_dsh_bridge_child_env(
            Some(OsStr::new(win_path)),
            isolated_home,
            dsh_home,
            isolated_tmp,
            true,
            |k| ambient.get(k).map(OsString::from),
        );
        let map: BTreeMap<String, OsString> = pairs.into_iter().collect();

        assert_eq!(map.get("PATH"), Some(&OsString::from(win_path)));
        assert_eq!(map.get("HOME"), Some(&OsString::from(isolated_home)));
        assert_eq!(map.get("USERPROFILE"), Some(&OsString::from(isolated_home)));
        assert_eq!(map.get("DSH_HOME"), Some(&OsString::from(dsh_home)));
        assert_eq!(
            map.get("TEMP"),
            Some(&isolated_tmp.as_os_str().to_os_string())
        );
        assert_eq!(
            map.get("TMP"),
            Some(&isolated_tmp.as_os_str().to_os_string())
        );
        assert_eq!(
            map.get("TMPDIR"),
            Some(&isolated_tmp.as_os_str().to_os_string())
        );
        assert_eq!(map.get("APPDATA"), Some(&expected_appdata.into_os_string()));
        assert_eq!(
            map.get("LOCALAPPDATA"),
            Some(&expected_localappdata.into_os_string())
        );
        assert_eq!(
            map.get("DSH_TELEMETRY_DISABLED"),
            Some(&OsString::from("1"))
        );
        assert_eq!(map.get("SYSTEMROOT"), Some(&OsString::from(r"C:\Windows")));
        assert_eq!(map.get("WINDIR"), Some(&OsString::from(r"C:\Windows")));
        assert_eq!(
            map.get("COMSPEC"),
            Some(&OsString::from(r"C:\Windows\System32\cmd.exe"))
        );
        assert_eq!(
            map.get("PATHEXT"),
            Some(&OsString::from(".COM;.EXE;.BAT;.CMD"))
        );
        assert_eq!(map.get("LANG"), Some(&OsString::from("en_US.UTF-8")));
        assert_eq!(map.get("TZ"), Some(&OsString::from("UTC")));
        assert!(!map.contains_key("TERM"));

        for forbidden in [
            "HOMEDRIVE",
            "HOMEPATH",
            "PATMAT_MANAGE_TOKEN",
            "PATMAT_BEARER_TOKEN",
            "DEEPSEEK_API_KEY",
            "HTTP_PROXY",
            "NODE_OPTIONS",
        ] {
            assert!(
                !map.contains_key(forbidden),
                "Windows dsh child env must never inherit {forbidden}: {map:?}"
            );
        }
        for (k, v) in &map {
            let s = v.to_string_lossy();
            assert!(
                !s.contains("real-user") && !s.contains("secret") && !s.contains("/opt/homebrew"),
                "Windows dsh child env var {k} leaked disallowed value: {s}"
            );
        }
    }

    #[test]
    fn build_dsh_bridge_child_env_unix_omits_windows_only_vars() {
        let mut ambient: BTreeMap<&str, &str> = BTreeMap::new();
        ambient.insert("SYSTEMROOT", r"C:\Windows");
        ambient.insert("WINDIR", r"C:\Windows");
        ambient.insert("COMSPEC", r"C:\Windows\System32\cmd.exe");
        ambient.insert("PATHEXT", ".EXE");
        ambient.insert("USERPROFILE", "/real/user");
        ambient.insert("APPDATA", "/real/appdata");
        ambient.insert("LOCALAPPDATA", "/real/localappdata");
        ambient.insert("PATMAT_MANAGE_TOKEN", "secret-mgmt-token");
        ambient.insert("LANG", "C.UTF-8");

        let pairs = build_dsh_bridge_child_env(
            Some(OsStr::new("/usr/bin:/bin")),
            "/iso/home",
            "/iso/dsh",
            Path::new("/iso/dsh/tmp"),
            false,
            |k| ambient.get(k).map(OsString::from),
        );
        let map: BTreeMap<String, OsString> = pairs.into_iter().collect();

        assert_eq!(map.get("PATH"), Some(&OsString::from("/usr/bin:/bin")));
        assert_eq!(map.get("HOME"), Some(&OsString::from("/iso/home")));
        assert_eq!(map.get("DSH_HOME"), Some(&OsString::from("/iso/dsh")));
        assert_eq!(map.get("TMPDIR"), Some(&OsString::from("/iso/dsh/tmp")));
        assert_eq!(
            map.get("DSH_TELEMETRY_DISABLED"),
            Some(&OsString::from("1"))
        );
        assert_eq!(map.get("LANG"), Some(&OsString::from("C.UTF-8")));

        for omitted in [
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "TEMP",
            "TMP",
            "PATMAT_MANAGE_TOKEN",
        ] {
            assert!(
                !map.contains_key(omitted),
                "Unix dsh child env should not include {omitted}: {map:?}"
            );
        }
    }

    #[test]
    fn attach_token_constant_time_comparison_semantics() {
        let expected = "0123456789abcdef0123456789abcdef";
        assert!(patmat_core::transport::constant_time_eq_bytes(
            expected.as_bytes(),
            expected.as_bytes(),
        ));
        // Same-length mismatch at first, middle, and final byte.
        assert!(!patmat_core::transport::constant_time_eq_bytes(
            b"1123456789abcdef0123456789abcdef",
            expected.as_bytes(),
        ));
        assert!(!patmat_core::transport::constant_time_eq_bytes(
            b"0123456789abcdef1123456789abcdef",
            expected.as_bytes(),
        ));
        assert!(!patmat_core::transport::constant_time_eq_bytes(
            b"0123456789abcdef0123456789abcdee",
            expected.as_bytes(),
        ));
        // Prefix, extended, and empty mismatches.
        assert!(!patmat_core::transport::constant_time_eq_bytes(
            b"0123456789abcdef",
            expected.as_bytes(),
        ));
        assert!(!patmat_core::transport::constant_time_eq_bytes(
            b"0123456789abcdef0123456789abcdef0",
            expected.as_bytes(),
        ));
        assert!(!patmat_core::transport::constant_time_eq_bytes(
            b"",
            expected.as_bytes(),
        ));
    }

    #[test]
    fn write_dsh_attach_token_file_creates_private_file_and_refuses_existing_or_link() {
        let dir = tempfile::TempDir::new().unwrap();
        let token_path = dir.path().join("dt-unit.tok");
        let secret = "0123456789abcdef0123456789abcdef";

        write_dsh_attach_token_file(&token_path, secret, "dsh").unwrap();
        assert_eq!(fs::read_to_string(&token_path).unwrap(), secret);
        #[cfg(unix)]
        assert_eq!(
            fs::symlink_metadata(&token_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        #[cfg(windows)]
        patmat::sys_windows::verify_owner_only_path(&token_path, "dsh").unwrap();

        // Pre-existing file must fail closed without overwriting the secret.
        let dup_err = write_dsh_attach_token_file(&token_path, "different-secret", "dsh")
            .expect_err("existing token file must be rejected");
        assert_eq!(dup_err.code, ErrorCode::IpcError);
        assert_eq!(fs::read_to_string(&token_path).unwrap(), secret);

        // Symlink / NTFS junction at token path must fail closed without touching target.
        #[cfg(unix)]
        {
            let victim = dir.path().join("victim.txt");
            fs::write(&victim, "KEEP_VICTIM").unwrap();
            let link = dir.path().join("dt-link.tok");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            let err = write_dsh_attach_token_file(&link, "attacker-token", "dsh")
                .expect_err("symlinked token path must be rejected");
            assert_eq!(err.code, ErrorCode::IpcError);
            assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP_VICTIM");
        }
        #[cfg(windows)]
        {
            let victim_dir = dir.path().join("victim-dir");
            fs::create_dir(&victim_dir).unwrap();
            let junction = dir.path().join("dt-junction.tok");
            let mklink = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    junction.to_str().unwrap(),
                    victim_dir.to_str().unwrap(),
                ])
                .output()
                .expect("spawn cmd mklink /J");
            assert!(mklink.status.success(), "mklink /J failed");
            let err = write_dsh_attach_token_file(&junction, "attacker-token", "dsh")
                .expect_err("NTFS junction at token path must be rejected");
            assert_eq!(err.code, ErrorCode::IpcError);
            let _ = fs::remove_dir(&junction);
        }
    }

    #[test]
    fn fix28_credential_source_handle_facts_fail_closed_on_probe_error_reparse_and_broad_acl() {
        let ok = CredentialSourceHandleFacts {
            is_regular_file: true,
            is_symlink_or_reparse: false,
            owner_matches: true,
            owner_only: true,
            unix_mode: Some(0o600),
            len: 42,
        };
        assert_eq!(verify_credential_source_handle_facts(Ok(ok)).unwrap(), 42);

        // Any probe / metadata / DACL error fails closed (never `unwrap_or(false)`).
        let err = verify_credential_source_handle_facts(Err(io::Error::other(
            "GetSecurityInfo failed secret=sk-never-echo",
        )))
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(err.message.contains("fail-closed"), "{err:?}");
        assert!(!err.message.contains("sk-never-echo"));

        let cases: [(CredentialSourceHandleFacts, &str); 6] = [
            (
                CredentialSourceHandleFacts {
                    is_symlink_or_reparse: true,
                    ..ok
                },
                "reparse point",
            ),
            (
                CredentialSourceHandleFacts {
                    is_regular_file: false,
                    ..ok
                },
                "regular file",
            ),
            (
                CredentialSourceHandleFacts {
                    owner_matches: false,
                    ..ok
                },
                "not owned",
            ),
            (
                CredentialSourceHandleFacts {
                    owner_only: false,
                    unix_mode: Some(0o644),
                    ..ok
                },
                "0644",
            ),
            (
                CredentialSourceHandleFacts {
                    owner_only: false,
                    unix_mode: None,
                    ..ok
                },
                "DACL",
            ),
            (
                CredentialSourceHandleFacts {
                    len: MAX_CREDENTIALS_FILE_BYTES + 1,
                    ..ok
                },
                "bounded size",
            ),
        ];
        for (facts, needle) in cases {
            let err = verify_credential_source_handle_facts(Ok(facts)).unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert!(err.message.contains(needle), "{needle}: {err:?}");
        }
    }

    #[test]
    fn fix28_bridge_private_dir_layers_cover_every_isolated_layer_per_platform() {
        let unix = dsh_bridge_private_dir_layers("/iso/dsh", "/iso/home", false);
        assert_eq!(
            unix,
            vec![
                (PathBuf::from("/iso/dsh"), "dsh_home"),
                (PathBuf::from("/iso/home"), "isolated_home"),
                (Path::new("/iso/dsh").join("tmp"), "isolated_tmp"),
            ]
        );

        let (root, roaming, local) = dsh_bridge_isolated_appdata_dirs(r"D:\iso\home");
        let win = dsh_bridge_private_dir_layers(r"D:\iso\dsh", r"D:\iso\home", true);
        assert_eq!(
            win,
            vec![
                (PathBuf::from(r"D:\iso\dsh"), "dsh_home"),
                (PathBuf::from(r"D:\iso\home"), "isolated_home"),
                (Path::new(r"D:\iso\dsh").join("tmp"), "isolated_tmp"),
                (root, "isolated_appdata_root"),
                (roaming, "isolated_appdata"),
                (local, "isolated_localappdata"),
            ],
            "Windows must harden AppData root before Roaming/Local children"
        );
    }

    #[test]
    fn fix28_sanitize_dsh_bridge_error_redacts_every_secret() {
        let err = PatmatError::new(
            ErrorCode::IpcError,
            "failed to create isolated isolated_tmp directory /x: denied tok-AAA key=sk-BBB {\"records\":1}",
        );
        let msg = sanitize_dsh_bridge_error(&err, &["tok-AAA", "sk-BBB", "{\"records\":1}", ""]);
        assert!(msg.contains("isolated_tmp"));
        assert!(!msg.contains("tok-AAA") && !msg.contains("sk-BBB") && !msg.contains("records"));
        assert_eq!(msg.matches("<redacted>").count(), 3);
    }

    /// Native Windows coverage of the FIX-21 handle-bound entrypoints used by FIX-28.
    #[cfg(windows)]
    #[test]
    fn fix28_windows_private_fs_layers_managed_files_and_identity_rollback() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut ops = native_private_fs(None, current_private_fs_uid());

        // Normal non-verbatim Windows paths (e.g. `C:\Users\...\Temp\...`) MUST pass without
        // false-rejection against `\\?\` canonicalized paths.
        let non_verbatim_base = tmp
            .path()
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .map(PathBuf::from)
            .unwrap_or_else(|| tmp.path().to_path_buf());
        assert!(
            !non_verbatim_base.to_string_lossy().starts_with(r"\\?\"),
            "test base path should be a normal non-verbatim Windows path: {}",
            non_verbatim_base.display()
        );

        let root = non_verbatim_base.join("dh");
        let leaf = root.join("profiles");
        let created = ops.ensure_private_dir_layer(&leaf, "dsh_profiles").unwrap();
        assert_eq!(
            created,
            vec![
                CreatedPrivateObject {
                    path: root.clone(),
                    kind: PrivateObjectKind::Directory,
                    id: PrivateObjectId::Windows(
                        patmat_core::windows_file_identity::inspect_dir_identity(&root)
                            .unwrap()
                            .identity
                    ),
                },
                CreatedPrivateObject {
                    path: leaf.clone(),
                    kind: PrivateObjectKind::Directory,
                    id: PrivateObjectId::Windows(
                        patmat_core::windows_file_identity::inspect_dir_identity(&leaf)
                            .unwrap()
                            .identity
                    ),
                },
            ]
        );
        patmat::sys_windows::verify_owner_only_path(&root, "dsh").unwrap();
        patmat::sys_windows::verify_owner_only_path(&leaf, "dsh").unwrap();
        assert!(
            ops.ensure_private_dir_layer(&leaf, "dsh_profiles")
                .unwrap()
                .is_empty()
        );

        // Partial extension records ONLY the newly created child, not pre-existing ancestors.
        let child = leaf.join("acp");
        let child_created = ops
            .ensure_private_dir_layer(&child, "dsh_acp_profile")
            .unwrap();
        assert_eq!(child_created.len(), 1);
        assert_eq!(child_created[0].path, child);
        rollback_created_private_objects(&mut ops, child_created);
        assert!(!child.exists());
        assert!(
            leaf.is_dir(),
            "pre-existing parent must survive child rollback"
        );

        // Relative paths, `..` traversal, and NTFS directory junctions are rejected fail-closed.
        let rel_err = ops
            .ensure_private_dir_layer(Path::new(r"relative\dsh"), "dsh_home")
            .unwrap_err();
        assert_eq!(rel_err.code, ErrorCode::InvalidArgument);
        let trav_err = ops
            .ensure_private_dir_layer(&leaf.join("..").join("escape"), "dsh_home")
            .unwrap_err();
        assert_eq!(trav_err.code, ErrorCode::AuthDenied);

        let victim_dir = non_verbatim_base.join("junction-victim");
        fs::create_dir(&victim_dir).unwrap();
        let junction = non_verbatim_base.join("junction-layer");
        let mklink = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junction.to_str().unwrap(),
                victim_dir.to_str().unwrap(),
            ])
            .output()
            .expect("spawn cmd mklink /J");
        assert!(mklink.status.success(), "mklink /J failed");
        let junc_err = ops
            .ensure_private_dir_layer(&junction, "dsh_home")
            .unwrap_err();
        assert_eq!(junc_err.code, ErrorCode::AuthDenied);
        let junc_sub_err = ops
            .ensure_private_dir_layer(&junction.join("nested"), "dsh_home")
            .unwrap_err();
        assert_eq!(junc_sub_err.code, ErrorCode::AuthDenied);
        assert!(!victim_dir.join("nested").exists());
        let _ = fs::remove_dir(&junction);

        let file = leaf.join("cordis.patch.yml");
        let obj = ops
            .write_managed_private_file(&file, b"managed")
            .unwrap()
            .expect("newly created managed file");
        assert!(
            ops.write_managed_private_file(&file, b"managed")
                .unwrap()
                .is_none()
        );
        let err = ops
            .write_managed_private_file(&file, b"different")
            .unwrap_err();
        assert!(err.message.contains("preserved untouched"), "{err:?}");
        assert_eq!(fs::read(&file).unwrap(), b"managed");

        assert!(ops.remove_if_identity_matches(&obj));
        rollback_created_private_objects(&mut ops, created);
        assert!(!root.exists());
    }

    #[test]
    fn existing_account_transport_capability_allows_unix_and_rejects_windows_early() {
        assert!(require_existing_account_transport_for_platform(true).is_ok());

        let win_err = require_existing_account_transport_for_platform(false).unwrap_err();
        assert_eq!(win_err.code, ErrorCode::AuthDenied);
        assert_eq!(win_err.stage.as_deref(), Some("dsh"));
        assert!(
            win_err.message.contains("Windows")
                && win_err
                    .message
                    .contains("secure credential transport is not implemented"),
            "unexpected capability error: {win_err:?}"
        );

        #[cfg(unix)]
        assert!(require_existing_account_transport().is_ok());

        #[cfg(not(unix))]
        {
            let err = require_existing_account_transport().unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert_eq!(err.stage.as_deref(), Some("dsh"));
            assert!(err.message.contains("Windows"), "{err:?}");
        }
    }

    #[test]
    fn launch_and_bind_auth_resolution_rejects_windows_existing_auth_before_reading_or_provisioning()
     {
        // 1. Windows explicit existing-auth fails BEFORE reading credentials or generating plugin.
        for host in [HostKind::Herdr, HostKind::Hc] {
            let mut extract_calls = 0usize;
            let mut provision_calls = 0usize;
            let err = resolve_launch_and_bind_auth_with(
                LaunchBindAuthContext {
                    host,
                    has_api_key: false,
                    use_existing_auth: true,
                    require_account_model: false,
                },
                || require_existing_account_transport_for_platform(false),
                || {
                    extract_calls += 1;
                    Ok(ZeroizingSecret::from_string(
                        "{\"should_never_read\":true}".into(),
                    ))
                },
                || {
                    provision_calls += 1;
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert_eq!(err.stage.as_deref(), Some("dsh"));
            assert_eq!(err.host.as_deref(), Some(host.as_str()));
            assert!(err.message.contains("Windows"), "{err:?}");
            assert_eq!(extract_calls, 0, "must fail before reading credentials");
            assert_eq!(
                provision_calls, 0,
                "must fail before generating account plugin"
            );
        }

        // 2. DEEPSEEK_API_KEY priority is completely unchanged even when use_existing_auth is set
        //    on a platform without existing-account transport.
        let mut transport_calls = 0usize;
        let mut extract_calls = 0usize;
        let mut provision_calls = 0usize;
        let (mode, secret, enforce) = resolve_launch_and_bind_auth_with(
            LaunchBindAuthContext {
                host: HostKind::Herdr,
                has_api_key: true,
                use_existing_auth: true,
                require_account_model: false,
            },
            || {
                transport_calls += 1;
                require_existing_account_transport_for_platform(false)
            },
            || {
                extract_calls += 1;
                Ok(ZeroizingSecret::from_string("{}".into()))
            },
            || {
                provision_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(mode, "api_key");
        assert!(secret.is_none());
        assert!(!enforce);
        assert_eq!(transport_calls, 0);
        assert_eq!(extract_calls, 0);
        assert_eq!(provision_calls, 0);

        // 3. Zero-credential mode remains unaffected when neither API key nor existing-auth is requested.
        let (mode, secret, enforce) = resolve_launch_and_bind_auth_with(
            LaunchBindAuthContext {
                host: HostKind::Hc,
                has_api_key: false,
                use_existing_auth: false,
                require_account_model: false,
            },
            || require_existing_account_transport_for_platform(false),
            || panic!("zero-credential mode must not read account credentials"),
            || panic!("zero-credential mode must not provision account plugin"),
        )
        .unwrap();
        assert_eq!(mode, "zero_credential");
        assert!(secret.is_none());
        assert!(!enforce);

        // 4. Unix synthetic credentials path continues to extract and provision cleanly.
        #[cfg(unix)]
        {
            let tmp = tempfile::TempDir::new().unwrap();
            let uid = unsafe { libc::geteuid() };
            let home_dir = tmp.path().join("home");
            let dsh_dir = home_dir.join(".dsh");
            let dsh_home = tmp.path().join("dsh_home");
            fs::create_dir_all(&dsh_dir).unwrap();
            fs::create_dir_all(&dsh_home).unwrap();
            fs::set_permissions(&dsh_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&dsh_home, fs::Permissions::from_mode(0o700)).unwrap();
            let creds = dsh_dir.join(".credentials.yaml");
            fs::write(
                &creds,
                "version: 1\nrecords:\n  deepseek-account-platform/default:\n    kind: grant\n    payload:\n      version: 1\n      token: dsh_mock_unix_launch_bind_tok\n      issuer: https://platform.deepseek.com\n",
            )
            .unwrap();
            fs::set_permissions(&creds, fs::Permissions::from_mode(0o600)).unwrap();

            let (mode, secret, enforce) = resolve_launch_and_bind_auth_with(
                LaunchBindAuthContext {
                    host: HostKind::Herdr,
                    has_api_key: false,
                    use_existing_auth: true,
                    require_account_model: false,
                },
                require_existing_account_transport,
                || {
                    extract_readonly_account_credentials(
                        Some(&home_dir.to_string_lossy()),
                        None,
                        uid,
                    )
                },
                || provision_readonly_credential_profile(&dsh_home, uid),
            )
            .unwrap();
            assert_eq!(mode, "existing_account_readonly");
            assert!(enforce);
            assert!(
                secret
                    .expect("synthetic credential payload")
                    .as_str()
                    .contains("dsh_mock_unix_launch_bind_tok")
            );
            assert!(dsh_home.join("profiles/acp/cordis.patch.yml").is_file());
            assert!(
                dsh_home
                    .join("profiles/acp/patmat-readonly-credentials.mjs")
                    .is_file()
            );
        }
    }

    #[test]
    fn formal_launch_auth_resolution_windows_early_rejection_and_zero_credential_semantics() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home_with_creds = tmp.path().join("home_with_creds");
        let dsh_dir = home_with_creds.join(".dsh");
        fs::create_dir_all(&dsh_dir).unwrap();
        let creds_path = dsh_dir.join(".credentials.yaml");
        fs::write(&creds_path, "not-even-read-on-windows\n").unwrap();
        let home_without_creds = tmp.path().join("home_without_creds");
        fs::create_dir_all(&home_without_creds).unwrap();

        let home_with_str = home_with_creds.to_string_lossy().into_owned();
        let home_without_str = home_without_creds.to_string_lossy().into_owned();
        let creds_str = creds_path.to_string_lossy().into_owned();

        // 1. DEEPSEEK_API_KEY always wins in both test_mode and production, even on Windows.
        for (test_mode, test_src, home) in [
            (true, Some(creds_str.as_str()), Some(home_with_str.as_str())),
            (false, None, Some(home_with_str.as_str())),
        ] {
            let (secret, enforce) = resolve_formal_launch_auth_with(
                FormalLaunchAuthContext {
                    host: HostKind::Herdr,
                    has_api_key: true,
                    test_mode,
                    test_auth_source: test_src,
                    home,
                },
                || panic!("API key path must not check existing-account transport"),
                |_, _| panic!("API key path must not extract credentials"),
                || panic!("API key path must not provision account plugin"),
            )
            .unwrap();
            assert!(secret.is_none());
            assert!(!enforce);
        }

        // 2. test_mode with explicit PATMAT_TEST_DSH_AUTH_SOURCE fails BEFORE reading or provisioning.
        let mut extract_calls = 0usize;
        let mut provision_calls = 0usize;
        let err = resolve_formal_launch_auth_with(
            FormalLaunchAuthContext {
                host: HostKind::Hc,
                has_api_key: false,
                test_mode: true,
                test_auth_source: Some(&creds_str),
                home: Some(&home_without_str),
            },
            || require_existing_account_transport_for_platform(false),
            |_, _| {
                extract_calls += 1;
                Ok(ZeroizingSecret::from_string("{}".into()))
            },
            || {
                provision_calls += 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert_eq!(err.stage.as_deref(), Some("dsh"));
        assert_eq!(err.host.as_deref(), Some("hc"));
        assert!(err.message.contains("Windows"), "{err:?}");
        assert_eq!(extract_calls, 0);
        assert_eq!(provision_calls, 0);

        // 3. test_mode without PATMAT_TEST_DSH_AUTH_SOURCE (or blank) keeps zero-credential mode.
        for empty_src in [None, Some(""), Some("   ")] {
            let (secret, enforce) = resolve_formal_launch_auth_with(
                FormalLaunchAuthContext {
                    host: HostKind::Herdr,
                    has_api_key: false,
                    test_mode: true,
                    test_auth_source: empty_src,
                    home: Some(&home_with_str),
                },
                || panic!("zero-credential test_mode must not require existing-account transport"),
                |_, _| panic!("zero-credential test_mode must not read credentials"),
                || panic!("zero-credential test_mode must not provision plugin"),
            )
            .unwrap();
            assert!(secret.is_none());
            assert!(!enforce);
        }

        // 4. Production mode when ~/.dsh/.credentials.yaml EXISTS: MUST NOT silently downgrade to
        //    zero credentials, and MUST error BEFORE reading content or provisioning plugin.
        let mut prod_extract_calls = 0usize;
        let mut prod_provision_calls = 0usize;
        let prod_err = resolve_formal_launch_auth_with(
            FormalLaunchAuthContext {
                host: HostKind::Herdr,
                has_api_key: false,
                test_mode: false,
                test_auth_source: None,
                home: Some(&home_with_str),
            },
            || require_existing_account_transport_for_platform(false),
            |_, _| {
                prod_extract_calls += 1;
                Ok(ZeroizingSecret::from_string("{}".into()))
            },
            || {
                prod_provision_calls += 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(prod_err.code, ErrorCode::AuthDenied);
        assert_eq!(prod_err.stage.as_deref(), Some("dsh"));
        assert_eq!(prod_err.host.as_deref(), Some("herdr"));
        assert!(prod_err.message.contains("Windows"), "{prod_err:?}");
        assert_eq!(
            prod_extract_calls, 0,
            "production Windows rejection must happen before reading credentials"
        );
        assert_eq!(
            prod_provision_calls, 0,
            "production Windows rejection must happen before provisioning account plugin"
        );

        // 5. Production mode when ~/.dsh/.credentials.yaml is ABSENT (or home is None): preserves
        //    existing zero-credential behavior on Windows.
        for home_opt in [Some(home_without_str.as_str()), None] {
            let (secret, enforce) = resolve_formal_launch_auth_with(
                FormalLaunchAuthContext {
                    host: HostKind::Herdr,
                    has_api_key: false,
                    test_mode: false,
                    test_auth_source: None,
                    home: home_opt,
                },
                || panic!("absent credentials must preserve zero-credential mode"),
                |_, _| panic!("absent credentials must not read credentials"),
                || panic!("absent credentials must not provision plugin"),
            )
            .unwrap();
            assert!(secret.is_none());
            assert!(!enforce);
        }

        // 6. Unix formal launch extracts synthetic credentials and provisions plugin cleanly.
        #[cfg(unix)]
        {
            let uid = unsafe { libc::geteuid() };
            let unix_home = tmp.path().join("unix_prod_home");
            let unix_dsh = unix_home.join(".dsh");
            let dsh_home = tmp.path().join("unix_dsh_home");
            fs::create_dir_all(&unix_dsh).unwrap();
            fs::create_dir_all(&dsh_home).unwrap();
            fs::set_permissions(&unix_dsh, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&dsh_home, fs::Permissions::from_mode(0o700)).unwrap();
            let unix_creds = unix_dsh.join(".credentials.yaml");
            fs::write(
                &unix_creds,
                "version: 1\nrecords:\n  deepseek-account-platform/default:\n    kind: grant\n    payload:\n      version: 1\n      token: dsh_mock_unix_formal_tok\n      issuer: https://platform.deepseek.com\n",
            )
            .unwrap();
            fs::set_permissions(&unix_creds, fs::Permissions::from_mode(0o600)).unwrap();

            let unix_home_str = unix_home.to_string_lossy().into_owned();
            let (secret, enforce) = resolve_formal_launch_auth_with(
                FormalLaunchAuthContext {
                    host: HostKind::Herdr,
                    has_api_key: false,
                    test_mode: false,
                    test_auth_source: None,
                    home: Some(&unix_home_str),
                },
                require_existing_account_transport,
                |home, src| extract_readonly_account_credentials(home, src, uid),
                || provision_readonly_credential_profile(&dsh_home, uid),
            )
            .unwrap();
            assert!(enforce);
            assert!(
                secret
                    .expect("synthetic credential payload")
                    .as_str()
                    .contains("dsh_mock_unix_formal_tok")
            );
            assert!(dsh_home.join("profiles/acp/cordis.patch.yml").is_file());
        }

        // 7. Non-`NotFound` metadata errors (`.dsh` is a regular file, dangling symlink, or
        //    unreadable `.dsh`) MUST fail closed instead of silently downgrading to zero-credential.
        let home_file_dsh = tmp.path().join("home_file_dsh");
        fs::create_dir_all(&home_file_dsh).unwrap();
        fs::write(home_file_dsh.join(".dsh"), "not-a-directory").unwrap();
        let home_file_dsh_str = home_file_dsh.to_string_lossy().into_owned();

        // 7a. On Windows transport check, fails early with Windows AuthDenied before reading/provisioning.
        let win_file_dsh_err = resolve_formal_launch_auth_with(
            FormalLaunchAuthContext {
                host: HostKind::Herdr,
                has_api_key: false,
                test_mode: false,
                test_auth_source: None,
                home: Some(&home_file_dsh_str),
            },
            || require_existing_account_transport_for_platform(false),
            |_, _| panic!("must not extract credentials when .dsh is a regular file"),
            || panic!("must not provision plugin when .dsh is a regular file"),
        )
        .unwrap_err();
        assert_eq!(win_file_dsh_err.code, ErrorCode::AuthDenied);
        assert_eq!(win_file_dsh_err.stage.as_deref(), Some("dsh"));
        assert_eq!(win_file_dsh_err.host.as_deref(), Some("herdr"));
        assert!(
            win_file_dsh_err.message.contains("Windows"),
            "{win_file_dsh_err:?}"
        );

        // 7b. On Unix transport check, fails closed with AuthDenied instead of zero-credential fallback.
        let unix_file_dsh_err = resolve_formal_launch_auth_with(
            FormalLaunchAuthContext {
                host: HostKind::Hc,
                has_api_key: false,
                test_mode: false,
                test_auth_source: None,
                home: Some(&home_file_dsh_str),
            },
            || require_existing_account_transport_for_platform(true),
            |_, _| panic!("must fail closed before extracting when .dsh is a regular file"),
            || panic!("must fail closed before provisioning when .dsh is a regular file"),
        )
        .unwrap_err();
        assert_eq!(unix_file_dsh_err.code, ErrorCode::AuthDenied);
        assert_eq!(unix_file_dsh_err.stage.as_deref(), Some("dsh"));
        assert_eq!(unix_file_dsh_err.host.as_deref(), Some("hc"));

        // 7c. Empty existing `.dsh` regular directory without `.credentials.yaml` preserves zero-credential.
        let home_empty_dsh_dir = tmp.path().join("home_empty_dsh_dir");
        fs::create_dir_all(home_empty_dsh_dir.join(".dsh")).unwrap();
        let home_empty_dsh_str = home_empty_dsh_dir.to_string_lossy().into_owned();
        let (empty_secret, empty_enforce) = resolve_formal_launch_auth_with(
            FormalLaunchAuthContext {
                host: HostKind::Herdr,
                has_api_key: false,
                test_mode: false,
                test_auth_source: None,
                home: Some(&home_empty_dsh_str),
            },
            || panic!("absent credentials in regular .dsh dir must stay zero-credential"),
            |_, _| panic!("absent credentials in regular .dsh dir must not extract"),
            || panic!("absent credentials in regular .dsh dir must not provision"),
        )
        .unwrap();
        assert!(empty_secret.is_none());
        assert!(!empty_enforce);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // 7d. Dangling symlink at `~/.dsh/.credentials.yaml` MUST fail closed (never downgrade).
            let uid = unsafe { libc::geteuid() };
            let home_dangling = tmp.path().join("home_dangling_creds");
            let dsh_dangling = home_dangling.join(".dsh");
            fs::create_dir_all(&dsh_dangling).unwrap();
            fs::set_permissions(&dsh_dangling, fs::Permissions::from_mode(0o700)).unwrap();
            symlink(
                tmp.path().join("does-not-exist.yaml"),
                dsh_dangling.join(".credentials.yaml"),
            )
            .unwrap();
            let home_dangling_str = home_dangling.to_string_lossy().into_owned();

            let win_dangling_err = resolve_formal_launch_auth_with(
                FormalLaunchAuthContext {
                    host: HostKind::Herdr,
                    has_api_key: false,
                    test_mode: false,
                    test_auth_source: None,
                    home: Some(&home_dangling_str),
                },
                || require_existing_account_transport_for_platform(false),
                |_, _| panic!("Windows must reject dangling symlink before reading"),
                || panic!("Windows must reject dangling symlink before provisioning"),
            )
            .unwrap_err();
            assert_eq!(win_dangling_err.code, ErrorCode::AuthDenied);
            assert!(win_dangling_err.message.contains("Windows"));

            let unix_dangling_err = resolve_formal_launch_auth_with(
                FormalLaunchAuthContext {
                    host: HostKind::Herdr,
                    has_api_key: false,
                    test_mode: false,
                    test_auth_source: None,
                    home: Some(&home_dangling_str),
                },
                require_existing_account_transport,
                |home, src| extract_readonly_account_credentials(home, src, uid),
                || panic!("Unix must reject dangling symlink before provisioning"),
            )
            .unwrap_err();
            assert_eq!(unix_dangling_err.code, ErrorCode::AuthDenied);
            assert_eq!(unix_dangling_err.stage.as_deref(), Some("dsh"));
            assert_eq!(unix_dangling_err.host.as_deref(), Some("herdr"));

            // 7e. Unreadable `.dsh` directory (PermissionDenied, when non-root) MUST fail closed.
            if uid != 0 {
                let home_unreadable = tmp.path().join("home_unreadable_dsh");
                let dsh_unreadable = home_unreadable.join(".dsh");
                fs::create_dir_all(&dsh_unreadable).unwrap();
                fs::set_permissions(&dsh_unreadable, fs::Permissions::from_mode(0o000)).unwrap();
                let home_unreadable_str = home_unreadable.to_string_lossy().into_owned();

                let perm_err = resolve_formal_launch_auth_with(
                    FormalLaunchAuthContext {
                        host: HostKind::Herdr,
                        has_api_key: false,
                        test_mode: false,
                        test_auth_source: None,
                        home: Some(&home_unreadable_str),
                    },
                    require_existing_account_transport,
                    |_, _| panic!("PermissionDenied must fail closed before extracting"),
                    || panic!("PermissionDenied must fail closed before provisioning"),
                )
                .unwrap_err();
                // Restore permissions before assertions so TempDir cleanup succeeds.
                let _ = fs::set_permissions(&dsh_unreadable, fs::Permissions::from_mode(0o700));
                assert_eq!(perm_err.code, ErrorCode::AuthDenied);
                assert_eq!(perm_err.stage.as_deref(), Some("dsh"));
                assert_eq!(perm_err.host.as_deref(), Some("herdr"));
            }
        }
    }

    /// Verify `extract_readonly_account_credentials` stays independently usable on Windows AND
    /// preserves strict parent-directory DACL rejection (ordinary inherited-ACL parent +
    /// strictly hardened owner-only credentials file MUST still be rejected).
    #[cfg(windows)]
    #[test]
    fn fix28_windows_extract_readonly_account_credentials_preserves_strict_parent_acl_rejection() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().to_path_buf();
        let dsh_dir = home.join(".dsh");
        fs::create_dir(&dsh_dir).unwrap();
        let creds = dsh_dir.join(".credentials.yaml");
        let token = "dsh_mock_win_acl_parent_reject_tok";
        fs::write(
            &creds,
            format!(
                "version: 1\nrecords:\n  deepseek-account-platform/default:\n    kind: grant\n    payload:\n      version: 1\n      token: {token}\n      issuer: https://platform.deepseek.com\n"
            ),
        )
        .unwrap();
        // Strictly harden ONLY the credential file while leaving `.dsh` with ordinary inherited ACLs.
        patmat::sys_windows::apply_owner_only_dacl(&creds).unwrap();
        patmat::sys_windows::verify_owner_only_path(&creds, "dsh").unwrap();
        assert!(
            patmat::sys_windows::verify_owner_only_path(&dsh_dir, "dsh").is_err(),
            "ordinary fs::create_dir parent must retain inherited (non-protected) ACL"
        );

        let home_str = home.to_string_lossy().into_owned();
        let err = extract_readonly_account_credentials(
            Some(&home_str),
            None,
            current_private_fs_uid(),
        )
        .expect_err(
            "inherited-ACL parent directory must still be rejected even with strict file ACL",
        );
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(
            !err.message.contains(token),
            "error must never echo secret token"
        );

        // Once the parent directory also has a strict protected owner-only DACL, the independent
        // extractor continues to work for security tests.
        patmat::sys_windows::apply_owner_only_dacl(&dsh_dir).unwrap();
        let extracted =
            extract_readonly_account_credentials(Some(&home_str), None, current_private_fs_uid())
                .expect(
                    "strict owner-only parent + file must remain readable via standalone extractor",
                );
        assert!(extracted.as_str().contains(token));
    }

    #[cfg(unix)]
    #[test]
    fn s6_remove_owned_dsh_home_and_private_bridge_token_enforce_no_symlink_and_bounds() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let homes_root = state_dir.join("dsh-homes");
        fs::create_dir_all(&homes_root).unwrap();
        fs::set_permissions(&homes_root, fs::Permissions::from_mode(0o700)).unwrap();

        let outside_victim = tmp.path().join("outside-victim");
        fs::create_dir_all(&outside_victim).unwrap();
        fs::write(outside_victim.join("keep.txt"), "precious").unwrap();

        let uid = current_private_fs_uid();
        // 1. Symlink child inside dsh-homes -> refused; outside victim untouched!
        let link_home = homes_root.join("dh-symlink");
        symlink(&outside_victim, &link_home).unwrap();
        assert!(remove_owned_dsh_home(&state_dir, &link_home, uid).is_err());
        assert!(outside_victim.join("keep.txt").is_file());

        // 2. Non-`dh-` name and `..` traversal -> refused!
        let bad_name = homes_root.join("other-dir");
        fs::create_dir_all(&bad_name).unwrap();
        assert!(remove_owned_dsh_home(&state_dir, &bad_name, uid).is_err());
        assert!(bad_name.is_dir());
        assert!(
            remove_owned_dsh_home(
                &state_dir,
                &homes_root.join("..").join("outside-victim"),
                uid
            )
            .is_err()
        );
        assert!(outside_victim.join("keep.txt").is_file());

        // 3. Legitimate `dh-` dir containing an internal symlink removes ONLY the dir and symlink,
        //    NEVER following the symlink into `outside_victim`!
        let legit = homes_root.join("dh-0123456789abcdef");
        fs::create_dir_all(&legit).unwrap();
        fs::write(legit.join("inner.txt"), "temp").unwrap();
        symlink(&outside_victim, legit.join("escape")).unwrap();
        remove_owned_dsh_home(&state_dir, &legit, uid).unwrap();
        assert!(!legit.exists());
        assert!(outside_victim.join("keep.txt").is_file());

        // 4. `read_and_unlink_private_bridge_token` rejects symlink & wide permissions without
        //    unlinking the victim file!
        let priv_dir = tmp.path().join("priv-tok");
        fs::create_dir_all(&priv_dir).unwrap();
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let victim_tok = tmp.path().join("victim.tok");
        fs::write(&victim_tok, "secret-token-value\n").unwrap();
        let link_tok = priv_dir.join("bridge.tok");
        symlink(&victim_tok, &link_tok).unwrap();
        assert!(read_and_unlink_private_bridge_token(&link_tok, uid).is_err());
        assert!(victim_tok.is_file());

        let wide_tok = priv_dir.join("wide.tok");
        fs::write(&wide_tok, "valid-token-123\n").unwrap();
        fs::set_permissions(&wide_tok, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_and_unlink_private_bridge_token(&wide_tok, uid).is_err());

        let ok_tok = priv_dir.join("ok.tok");
        fs::write(&ok_tok, "valid-token-123\n").unwrap();
        fs::set_permissions(&ok_tok, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_and_unlink_private_bridge_token(&ok_tok, uid).unwrap(),
            "valid-token-123"
        );
        assert!(!ok_tok.exists());
    }

    #[cfg(windows)]
    #[test]
    fn s6_windows_private_bridge_token_read_unlink_identity_and_concurrency() {
        use patmat::sys_windows::{
            create_private_dir_new_windows, open_existing_private_file_windows,
            write_private_file_exclusive_windows,
        };
        use patmat_core::windows_file_identity::remove_regular_file_if_identity_matches;
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::TempDir::new().unwrap();
        let priv_dir = tmp.path().join("priv-tok");
        create_private_dir_new_windows(&priv_dir).unwrap();

        // 1. Valid token read and identity-bound unlink succeeds once.
        let ok_tok = priv_dir.join("ok.tok");
        let secret = "win-valid-token-xyz-987654";
        write_private_file_exclusive_windows(
            &ok_tok,
            format!("{secret}\n").as_bytes(),
            true,
            "dsh",
        )
        .unwrap();
        assert_eq!(
            read_and_unlink_private_bridge_token(&ok_tok, 0).unwrap(),
            secret
        );
        assert!(!ok_tok.exists());

        // 2. Missing file returns error cleanly.
        let missing_err = read_and_unlink_private_bridge_token(&priv_dir.join("missing.tok"), 0)
            .expect_err("missing token must fail");
        assert!(!missing_err.contains(secret));

        // 3. Oversized (> 256 bytes) token fails closed without leaking token bytes.
        let big_tok = priv_dir.join("big.tok");
        let big_payload = "A".repeat((MAX_BRIDGE_TOKEN_FILE_BYTES + 16) as usize);
        write_private_file_exclusive_windows(&big_tok, big_payload.as_bytes(), true, "dsh")
            .unwrap();
        let big_err = read_and_unlink_private_bridge_token(&big_tok, 0)
            .expect_err("oversized token must fail");
        assert!(!big_err.contains(&big_payload));

        // 4. Invalid UTF-8 and illegal token characters fail closed without leaking bytes.
        let non_utf8_tok = priv_dir.join("non-utf8.tok");
        write_private_file_exclusive_windows(&non_utf8_tok, &[0xff, 0xfe, 0x00, 0x80], true, "dsh")
            .unwrap();
        assert!(read_and_unlink_private_bridge_token(&non_utf8_tok, 0).is_err());

        let bad_fmt_tok = priv_dir.join("bad-fmt.tok");
        let bad_fmt = "secret with space";
        write_private_file_exclusive_windows(&bad_fmt_tok, bad_fmt.as_bytes(), true, "dsh")
            .unwrap();
        let bad_fmt_err = read_and_unlink_private_bridge_token(&bad_fmt_tok, 0)
            .expect_err("space in token must fail format check");
        assert!(!bad_fmt_err.contains(bad_fmt));

        // 5. Directory, junction (reparse point), and broad DACL fail closed.
        let dir_tok = priv_dir.join("dir.tok");
        create_private_dir_new_windows(&dir_tok).unwrap();
        assert!(read_and_unlink_private_bridge_token(&dir_tok, 0).is_err());

        let victim_dir = tmp.path().join("victim-dir");
        fs::create_dir_all(&victim_dir).unwrap();
        let junc_tok = priv_dir.join("junc.tok");
        let mk_junc = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junc_tok.to_str().unwrap(),
                victim_dir.to_str().unwrap(),
            ])
            .status();
        if mk_junc.is_ok_and(|s| s.success()) {
            assert!(read_and_unlink_private_bridge_token(&junc_tok, 0).is_err());
            let _ = fs::remove_dir(&junc_tok);
        }

        let broad_tok = priv_dir.join("broad.tok");
        let broad_secret = "broad-dacl-secret-token";
        write_private_file_exclusive_windows(&broad_tok, broad_secret.as_bytes(), true, "dsh")
            .unwrap();
        let icacls = std::process::Command::new("icacls")
            .args([broad_tok.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
            .output();
        if icacls.is_ok_and(|o| o.status.success()) {
            let broad_err = read_and_unlink_private_bridge_token(&broad_tok, 0)
                .expect_err("broad DACL token must fail closed");
            assert!(!broad_err.contains(broad_secret));
        }

        // 6. Identity swap after open refuses removal and preserves replacement file intact.
        let swap_tok = priv_dir.join("swap.tok");
        write_private_file_exclusive_windows(&swap_tok, b"orig-token-1\n", true, "dsh").unwrap();
        let verified = open_existing_private_file_windows(&swap_tok, "dsh-bridge")
            .unwrap()
            .expect("swap token must open");
        let orig_identity = verified.inspected.identity;
        drop(verified);
        let removed_orig =
            remove_regular_file_if_identity_matches(&swap_tok, Some(orig_identity)).unwrap();
        assert!(removed_orig);
        write_private_file_exclusive_windows(&swap_tok, b"replacement-precious\n", true, "dsh")
            .unwrap();
        assert!(
            remove_regular_file_if_identity_matches(&swap_tok, Some(orig_identity)).is_err(),
            "stale identity removal must fail closed on swapped file"
        );
        assert_eq!(
            fs::read_to_string(&swap_tok).unwrap(),
            "replacement-precious\n"
        );

        // 7. Two concurrent readers MUST NOT both succeed in consuming the same one-shot token.
        let race_tok = Arc::new(priv_dir.join("race.tok"));
        let race_secret = "one-shot-concurrent-secret";
        write_private_file_exclusive_windows(
            race_tok.as_ref(),
            format!("{race_secret}\n").as_bytes(),
            true,
            "dsh",
        )
        .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let p = Arc::clone(&race_tok);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                read_and_unlink_private_bridge_token(p.as_ref(), 0)
            }));
        }
        let results: Vec<Result<String, String>> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ok_count = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(
            ok_count, 1,
            "exactly one concurrent reader may consume one-shot token: {results:?}"
        );
        for res in &results {
            if let Err(err) = res {
                assert!(!err.contains(race_secret));
            }
        }
        assert!(!race_tok.exists());
    }
}
