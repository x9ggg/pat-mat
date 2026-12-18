//! Authenticated selftest run context, kernel peer executable verification, per-run resource
//! ownership, and per-run delivery audit registry (F3, F10a, F10b).
//!
//! Security invariants (F3):
//! - `ClientKind::Selftest` NEVER establishes authority on its own.
//! - Every `Method::Selftest` call MUST pass kernel peer PID + process creation time + trusted
//!   `patmat-rs` executable identity verification (with pre/post TOCTOU recheck).
//! - Production builds (`!cfg!(feature = "test-support")` or `!state.paths.test_mode`) NEVER
//!   honor test fixture allowlists or TTL overrides.
//! - Every post-`run_begin` selftest action MUST present a valid, unexpired, non-revoked
//!   `(run_id, auth_token)` bound to the exact coordinator process (PID + start_time + executable),
//!   daemon incarnation (in-memory only -> invalidated on daemon restart), allowed hosts, allowed
//!   operations, verified isolated workspace root, and exact owned host resources/instances.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::HostKind;
use patmat_core::ids::{hex, validate_opaque_id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::daemon::dsh::binding::{BindingKey, DshHostBinding, normalize_endpoint};
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

/// Default short-lived selftest run authorization TTL (10 minutes).
pub const DEFAULT_SELFTEST_RUN_TTL_SECS: u64 = 600;
/// Maximum allowed selftest run authorization TTL (30 minutes; covers max `--timeout 900` + setup).
pub const MAX_SELFTEST_RUN_TTL_SECS: u64 = 1_800;
/// Maximum retained audit records per run (bounded memory; never stores message bodies or secrets).
const MAX_AUDIT_RECORDS_PER_RUN: usize = 256;
/// Retention window for revoked/expired `SelftestRunGrant` tombstones before eviction (bounded memory).
const REVOKED_RUN_RETENTION_MS: i64 = 5 * 60 * 1000;
/// Hard cap on retained revoked `SelftestRunGrant` tombstones in a long-lived daemon.
const MAX_RETAINED_REVOKED_RUNS: usize = 32;
/// Conservative hard cap on historical `dsh` instance IDs retained in memory for the lifetime
/// of one daemon process (S4). Historical IDs are permanently retained until daemon exit (never
/// evicted via LRU or TTL) so post-eviction pane-input blocking (F10a) remains exact without
/// adding SQLite queries to the ordinary ask/reply/tell hot path.
pub const MAX_KNOWN_DSH_INSTANCES: usize = 4096;

/// Allowed operations that can be granted to a single authenticated selftest run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelftestOp {
    DshLaunch,
    DshPrompt,
    DshEvents,
    DshClose,
    DshList,
    DshWho,
    DshAudit,
    DshGetResult,
    AskWaiterCount,
    ObservePendingWait,
    RegisterResource,
    RunResources,
    RunEnd,
}

/// One redacted delivery-boundary audit event bound to `(run_id, host, instance, channel)` (F10a).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshDeliveryAuditRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    pub host: HostKind,
    pub endpoint: String,
    pub pane_id: String,
    pub instance_id: String,
    /// `"dsh_acp"`, `"pane_input_rejected"`, or `"host_pane_input"`.
    pub channel: String,
    /// `"delivered"`, `"rejected_before_delivery"`, `"delivery_unknown"`,
    /// `"forbidden_pane_input_rejected"`, `"pane_write_executed"`.
    pub outcome: String,
    pub pane_input_used: bool,
    pub at_ms: i64,
}

/// Real delivery-path proof audit for `dsh` (Codex ruling #184 §1B & F10a).
///
/// Tracks ACP deliveries, forbidden pane-input attempts (intercepted before execution),
/// actual pane-input writes (must remain 0 for `dsh`), and per-attempt redacted records.
/// Always scoped per `run_id` when queried by selftest (never accumulates across runs).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshDeliveryAudit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    pub acp_deliveries: u64,
    pub pane_input_writes: u64,
    #[serde(default)]
    pub forbidden_pane_input_attempts: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<DshDeliveryAuditRecord>,
}

impl DshDeliveryAudit {
    pub fn for_run(run_id: &str) -> Self {
        DshDeliveryAudit {
            run_id: Some(run_id.to_string()),
            acp_deliveries: 0,
            pane_input_writes: 0,
            forbidden_pane_input_attempts: 0,
            records: Vec::new(),
        }
    }

    pub fn push_record(&mut self, rec: DshDeliveryAuditRecord) {
        if self.records.len() >= MAX_AUDIT_RECORDS_PER_RUN {
            self.records.remove(0);
        }
        self.records.push(rec);
    }
}

/// Observed delivery counters for a single `(run_id, instance_id)` used to populate SQLite
/// delivery evidence (`pane_input_used`) from real runtime audit state instead of hardcoded `false`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObservedInstanceAudit {
    pub acp_deliveries: u64,
    pub pane_input_writes: u64,
    pub forbidden_pane_input_attempts: u64,
}

/// Lifecycle state of a host/terminal resource owned by an authenticated selftest run (F10b).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchResourceState {
    Launching,
    Bound,
    CleanedOnLaunchFailure,
    CleanupFailedRetained,
    Closed,
}

/// One host/terminal resource tracked under an authenticated selftest run (F3 + F10b).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedRunResource {
    pub host: HostKind,
    pub endpoint: String,
    pub host_generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_id: Option<String>,
    pub pane_id: String,
    /// `"hc_terminal"`, `"herdr_pane"`, or `"ordinary_pane"`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_start_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper_start_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsh_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsh_start_us: Option<u64>,
    pub state: LaunchResourceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_error: Option<String>,
}

/// Exact bound `dsh` instance ownership record preventing cross-run access or replacement misuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundInstanceGrant {
    pub host: HostKind,
    pub endpoint: String,
    pub host_generation: String,
    pub pane_id: String,
    pub instance_id: String,
    pub acp_session_id: String,
    pub wrapper_pid: u32,
    pub wrapper_start_us: u64,
    pub dsh_pid: u32,
    pub dsh_start_us: u64,
}

impl BoundInstanceGrant {
    pub fn from_binding(b: &DshHostBinding) -> Self {
        BoundInstanceGrant {
            host: b.host,
            endpoint: normalize_endpoint(&b.endpoint),
            host_generation: b.host_generation.clone(),
            pane_id: b.pane_id.clone(),
            instance_id: b.instance_id.clone(),
            acp_session_id: b.acp_session_id.clone(),
            wrapper_pid: b.wrapper_pid,
            wrapper_start_us: b.wrapper_start_us,
            dsh_pid: b.dsh_pid,
            dsh_start_us: b.dsh_start_us,
        }
    }

    pub fn matches_binding(&self, b: &DshHostBinding) -> bool {
        self.host == b.host
            && self.endpoint == normalize_endpoint(&b.endpoint)
            && self.host_generation == b.host_generation
            && self.pane_id == b.pane_id
            && self.instance_id == b.instance_id
            && self.acp_session_id == b.acp_session_id
            && self.wrapper_pid == b.wrapper_pid
            && self.wrapper_start_us == b.wrapper_start_us
            && self.dsh_pid == b.dsh_pid
            && self.dsh_start_us == b.dsh_start_us
    }
}

/// Kernel-verified identity of the connected selftest coordinator process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSelftestPeer {
    pub uid: u32,
    pub pid: u32,
    pub start_time_us: u64,
    pub canonical_executable: PathBuf,
    pub binary_dev_ino: (u64, u64),
}

/// Result returned to the verified selftest coordinator on `run_begin`.
#[derive(Clone, Serialize, Deserialize)]
pub struct SelftestRunBeginResult {
    pub run_id: String,
    pub auth_token: String,
    pub expires_at_ms: i64,
    pub daemon_id: String,
    pub coordinator_pid: u32,
}

impl fmt::Debug for SelftestRunBeginResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelftestRunBeginResult")
            .field("run_id", &self.run_id)
            .field("auth_token", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("daemon_id", &self.daemon_id)
            .field("coordinator_pid", &self.coordinator_pid)
            .finish()
    }
}

/// Snapshot of resources & bindings owned by one selftest run (`run_resources` RPC).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SelftestRunResourcesResult {
    pub run_id: String,
    pub resources: Vec<OwnedRunResource>,
    pub audit: DshDeliveryAudit,
}

/// Parameters accepted by `run_begin`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelftestRunBeginRequest {
    pub run_id: String,
    pub allowed_hosts: Vec<HostKind>,
    pub allowed_ops: Vec<SelftestOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    #[serde(default)]
    pub allow_existing_auth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Test-only millisecond TTL override (strictly rejected outside `test-support` + `test_mode`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
}

struct SelftestRunGrant {
    #[allow(dead_code)]
    run_id: String,
    token_sha256: [u8; 32],
    coordinator: VerifiedSelftestPeer,
    allowed_hosts: Vec<HostKind>,
    allowed_ops: HashSet<SelftestOp>,
    allowed_workspace_root: Option<PathBuf>,
    allow_existing_auth: bool,
    #[allow(dead_code)]
    created_at_ms: i64,
    expires_at_ms: i64,
    revoked: bool,
    revoked_at_ms: Option<i64>,
    owned_bindings: HashMap<BindingKey, BoundInstanceGrant>,
    resources: Vec<OwnedRunResource>,
    owned_ordinary_panes: HashSet<BindingKey>,
    audit: DshDeliveryAudit,
}

/// In-memory daemon registry of authenticated selftest runs, per-run resource ownership, and
/// per-run delivery audits. Never persisted across daemon restarts -> restart automatically
/// invalidates every prior run authorization and resets the bounded historical `dsh` blocklist.
pub struct SelftestRunRegistry {
    runs: HashMap<String, SelftestRunGrant>,
    global_audit: DshDeliveryAudit,
    /// Tracks every `instance_id` ever bound as `dsh` so post-eviction pane-input attempts
    /// against stale `dsh` instances are still recognized and audited. Permanently retained
    /// until daemon exit (never evicted via LRU or TTL; S4).
    known_dsh_instances: HashSet<String>,
    /// Hard cap on `known_dsh_instances.len() + pending_reservations` (S4).
    known_dsh_instances_cap: usize,
    /// In-flight `dsh` launches holding an atomic capacity reservation before binding publication.
    pending_reservations: usize,
    /// Maps `instance_id -> run_id` so delivery audit records bind accurately to `run_id`.
    instance_to_run: HashMap<String, String>,
    /// Maps `BindingKey -> run_id` for active or recently launched `dsh` panes.
    binding_to_run: HashMap<BindingKey, String>,
}

impl Default for SelftestRunRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII atomic slot reservation for [`SelftestRunRegistry::known_dsh_instances`] (S4).
///
/// Acquired under the registry mutex BEFORE any daemon-initiated host launch operation (never
/// holding the lock across host commands, attach, ACP handshake, or SQLite). Dropping an
/// uncommitted reservation automatically releases the slot; [`Self::commit_bound_instance`]
/// atomically converts the reservation into a permanent historical `dsh` instance ID while
/// strictly maintaining `known_dsh_instances.len() + pending_reservations <= cap`.
pub struct KnownDshInstanceReservation<'a> {
    registry: &'a Mutex<SelftestRunRegistry>,
    active: bool,
}

impl<'a> KnownDshInstanceReservation<'a> {
    pub fn acquire(
        registry: &'a Mutex<SelftestRunRegistry>,
        host: HostKind,
    ) -> Result<Self, PatmatError> {
        let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
        reg.try_reserve_known_dsh_slot(host)?;
        drop(reg);
        Ok(KnownDshInstanceReservation {
            registry,
            active: true,
        })
    }

    /// Atomically convert this reserved slot into a permanent historical `dsh` instance ID and
    /// (when `run_id` is `Some`) record run binding ownership.
    pub fn commit_bound_instance(
        mut self,
        run_id: Option<&str>,
        binding: &DshHostBinding,
        core_id: Option<String>,
    ) {
        debug_assert!(self.active, "cannot commit an inactive reservation");
        if !self.active {
            return;
        }
        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        reg.commit_reserved_bound_instance(run_id, binding, core_id);
        self.active = false;
    }
}

impl Drop for KnownDshInstanceReservation<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        reg.release_known_dsh_slot();
        self.active = false;
    }
}

#[cfg(feature = "test-support")]
#[derive(Clone, Debug, Deserialize)]
struct TestSelftestPolicy {
    #[serde(default)]
    allowed_executables: Vec<String>,
}

/// Cross-platform kernel process start time (microseconds) and parent PID lookup.
#[cfg(target_os = "macos")]
pub fn process_start_time_and_ppid_verified(pid: i32) -> Option<(u64, i32)> {
    patmat_host::process::process_start_time_and_ppid(pid)
}

#[cfg(target_os = "linux")]
pub fn process_start_time_and_ppid_verified(pid: i32) -> Option<(u64, i32)> {
    if pid <= 0 {
        return None;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After `(comm) `, field 0 is state (3), field 1 is ppid (4), field 19 is starttime (22).
    let ppid = fields.get(1)?.parse::<i32>().ok()?;
    let start_ticks = fields.get(19)?.parse::<u64>().ok()?;
    Some((start_ticks.max(1), ppid))
}

#[cfg(windows)]
pub fn process_start_time_and_ppid_verified(pid: i32) -> Option<(u64, i32)> {
    if pid <= 0 {
        return None;
    }
    let (start_us, ppid) = patmat::sys_windows::query_process_creation_and_ppid(pid as u32)?;
    Some((start_us, ppid as i32))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn process_start_time_and_ppid_verified(_pid: i32) -> Option<(u64, i32)> {
    None
}

/// Cross-platform kernel executable path lookup for a running PID.
#[cfg(target_os = "macos")]
pub fn process_executable_path_verified(pid: i32) -> Option<PathBuf> {
    if pid <= 0 {
        return None;
    }
    let mut buf = [0u8; 4096];
    let rc = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if rc <= 0 {
        return None;
    }
    let slice = &buf[..(rc as usize).min(buf.len())];
    let text = String::from_utf8(slice.to_vec()).ok()?;
    if text.is_empty() {
        None
    } else {
        Some(PathBuf::from(text))
    }
}

#[cfg(target_os = "linux")]
pub fn process_executable_path_verified(pid: i32) -> Option<PathBuf> {
    if pid <= 0 {
        return None;
    }
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(windows)]
pub fn process_executable_path_verified(pid: i32) -> Option<PathBuf> {
    if pid <= 0 {
        return None;
    }
    patmat::sys_windows::query_process_executable_path(pid as u32)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn process_executable_path_verified(_pid: i32) -> Option<PathBuf> {
    None
}

fn canonical_exe_and_dev_ino(path: &Path) -> Option<(PathBuf, (u64, u64))> {
    let canon = fs::canonicalize(path).ok()?;
    let meta = fs::metadata(&canon).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        Some((canon, (meta.dev(), meta.ino())))
    }
    #[cfg(not(unix))]
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        Some((canon, (meta.len(), mtime)))
    }
}

/// Check if a previously verified coordinator process is still alive with the exact same start time
/// and executable identity (catches coordinator exit, PID reuse, and `execve` replacement).
pub fn coordinator_is_alive_same_process(coord: &VerifiedSelftestPeer) -> bool {
    let Some((start_now, _)) = process_start_time_and_ppid_verified(coord.pid as i32) else {
        return false;
    };
    if start_now != coord.start_time_us {
        return false;
    }
    let Some(exe_now) = process_executable_path_verified(coord.pid as i32) else {
        return false;
    };
    let Some((canon_now, dev_ino_now)) = canonical_exe_and_dev_ino(&exe_now) else {
        return false;
    };
    canon_now == coord.canonical_executable && dev_ino_now == coord.binary_dev_ino
}

/// Verify that the connected Unix socket peer is a trusted `patmat-rs` coordinator process using
/// kernel UID + PID + process creation time + canonical executable identity (with pre/post TOCTOU
/// recheck). Production builds NEVER read any test allowlist file.
pub fn verify_selftest_peer(
    state: &DaemonState,
    peer: PeerCreds,
) -> Result<VerifiedSelftestPeer, PatmatError> {
    if peer.uid != state.paths.uid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "selftest peer uid {} does not match daemon uid {}",
                peer.uid, state.paths.uid
            ),
        )
        .with_stage("auth"));
    }
    let Some(pid) = peer.pid.filter(|&p| p > 0) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "selftest IPC peer lacks kernel-verified PID",
        )
        .with_stage("auth"));
    };

    let Some((start_before, _)) = process_start_time_and_ppid_verified(pid as i32) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot verify kernel process start time for selftest peer pid {pid}"),
        )
        .with_stage("auth"));
    };
    if start_before == 0 {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("invalid kernel process start time for selftest peer pid {pid}"),
        )
        .with_stage("auth"));
    }

    let Some(raw_peer_exe) = process_executable_path_verified(pid as i32) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot resolve kernel executable path for selftest peer pid {pid}"),
        )
        .with_stage("auth"));
    };
    let Some((peer_canon, peer_dev_ino)) = canonical_exe_and_dev_ino(&raw_peer_exe) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot canonicalize executable path for selftest peer pid {pid}"),
        )
        .with_stage("auth"));
    };

    let daemon_raw = std::env::current_exe().map_err(|_| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            "cannot resolve daemon trusted patmat-rs executable",
        )
        .with_stage("auth")
    })?;
    let Some((daemon_canon, daemon_dev_ino)) = canonical_exe_and_dev_ino(&daemon_raw) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "cannot verify daemon trusted patmat-rs executable identity",
        )
        .with_stage("auth"));
    };

    // Test-harness allowlist ONLY when compiled with `test-support` AND running in isolated
    // `test_mode`. Production builds NEVER permit any non-`patmat-rs` executable.
    let exe_trusted = {
        let base = peer_canon == daemon_canon && peer_dev_ino == daemon_dev_ino;
        #[cfg(feature = "test-support")]
        {
            base || (state.paths.test_mode
                && is_test_harness_exe_allowlisted(
                    &state.paths.state_dir,
                    state.paths.uid,
                    &peer_canon,
                    peer_dev_ino,
                ))
        }
        #[cfg(not(feature = "test-support"))]
        {
            base
        }
    };

    if !exe_trusted {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "selftest IPC peer pid {pid} executable is not the trusted patmat-rs coordinator binary"
            ),
        )
        .with_stage("auth"));
    }

    // Post-check TOCTOU verification: confirm PID start time and executable did not change.
    let Some((start_after, _)) = process_start_time_and_ppid_verified(pid as i32) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("selftest peer pid {pid} exited during identity verification"),
        )
        .with_stage("auth"));
    };
    if start_after != start_before {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("selftest peer pid {pid} changed start time during verification (PID reuse)"),
        )
        .with_stage("auth"));
    }
    let Some(raw_after) = process_executable_path_verified(pid as i32) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("selftest peer pid {pid} executable disappeared during verification"),
        )
        .with_stage("auth"));
    };
    let Some((canon_after, dev_ino_after)) = canonical_exe_and_dev_ino(&raw_after) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("selftest peer pid {pid} executable became unverifiable"),
        )
        .with_stage("auth"));
    };
    if canon_after != peer_canon || dev_ino_after != peer_dev_ino {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("selftest peer pid {pid} executable changed during verification"),
        )
        .with_stage("auth"));
    }

    Ok(VerifiedSelftestPeer {
        uid: peer.uid,
        pid,
        start_time_us: start_before,
        canonical_executable: peer_canon,
        binary_dev_ino: peer_dev_ino,
    })
}

#[cfg(feature = "test-support")]
fn is_test_harness_exe_allowlisted(
    state_dir: &Path,
    expected_uid: u32,
    peer_canon: &Path,
    peer_dev_ino: (u64, u64),
) -> bool {
    let policy_path = state_dir.join("test_selftest_policy.json");
    let Ok(meta) = fs::symlink_metadata(&policy_path) else {
        return false;
    };
    #[cfg(unix)]
    if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != expected_uid {
        return false;
    }
    #[cfg(windows)]
    {
        let _ = expected_uid;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || patmat::sys_windows::verify_owner_only_path(&policy_path, "auth").is_err()
        {
            return false;
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = expected_uid;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
    }
    let Ok(raw) = fs::read_to_string(&policy_path) else {
        return false;
    };
    let Ok(policy) = serde_json::from_str::<TestSelftestPolicy>(&raw) else {
        return false;
    };
    policy.allowed_executables.iter().any(|entry| {
        let p = Path::new(entry);
        p.is_absolute()
            && canonical_exe_and_dev_ino(p)
                .is_some_and(|(canon, dev_ino)| canon == peer_canon && dev_ino == peer_dev_ino)
    })
}

/// Validate that a selftest `workspace_root` is an existing, non-symlink, owner-only isolated
/// directory that cannot overlap `/`, `/tmp`, `/private/tmp`, real `$HOME`, or `~/.dsh`.
pub fn validate_isolated_workspace_root(
    state: &DaemonState,
    raw_root: &str,
) -> Result<PathBuf, PatmatError> {
    let path = Path::new(raw_root);
    if raw_root.is_empty() || raw_root.contains('\0') || !path.is_absolute() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "selftest workspace_root must be a non-empty absolute directory path",
        )
        .with_stage("auth"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "selftest workspace_root must not contain '..' components",
        )
        .with_stage("auth"));
    }
    let lmeta = fs::symlink_metadata(path).map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("selftest workspace_root does not exist: {raw_root}"),
        )
        .with_stage("auth")
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_dir() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "selftest workspace_root must be a real directory (symlinks rejected)",
        )
        .with_stage("auth"));
    }
    #[cfg(unix)]
    {
        if lmeta.uid() != state.paths.uid {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "selftest workspace_root is not owned by the current user",
            )
            .with_stage("auth"));
        }
        let mode = lmeta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("selftest workspace_root must be owner-only (0700), found mode {mode:04o}"),
            )
            .with_stage("auth"));
        }
    }
    #[cfg(windows)]
    {
        let _ = state.paths.uid;
        patmat::sys_windows::verify_owner_only_path(path, "auth")?;
    }
    let canon = fs::canonicalize(path).map_err(|e| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("cannot canonicalize selftest workspace_root: {e}"),
        )
        .with_stage("auth")
    })?;
    let canon_str = canon.to_string_lossy();
    if matches!(
        canon_str.as_ref(),
        "/" | "/tmp" | "/private/tmp" | "/Users" | "/home" | "/var" | "/private/var"
    ) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("selftest workspace_root {canon_str} is too broad; must be a dedicated isolated directory"),
        )
        .with_stage("auth"));
    }
    if let Some(real_home) = state.exec_env.home.as_deref().filter(|s| !s.is_empty()) {
        let home_canon = fs::canonicalize(real_home).unwrap_or_else(|_| PathBuf::from(real_home));
        let user_dsh = home_canon.join(".dsh");
        if canon == home_canon
            || home_canon.starts_with(&canon)
            || canon == user_dsh
            || canon.starts_with(&user_dsh)
        {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "selftest workspace_root must be isolated from real HOME and ~/.dsh",
            )
            .with_stage("auth"));
        }
    }
    Ok(canon)
}

/// Verified canonical launch paths returned by [`SelftestRunRegistry::verify_launch_scope`] so
/// `launch_and_bind` operates on the exact canonical paths validated against `workspace_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLaunchPaths {
    pub cwd: PathBuf,
    pub dsh_home: PathBuf,
    pub isolated_home: Option<PathBuf>,
}

/// Clean `.` / redundant separators, reject `..`, and normalize only macOS system symlink
/// prefixes (`/tmp` -> `/private/tmp`, `/var` -> `/private/var`) so comparing against
/// `fs::canonicalize()` detects any non-system symlink traversal along an existing path.
pub(crate) fn normalize_system_prefix_path(path: &Path) -> Option<PathBuf> {
    let mut cleaned = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => return None,
            Component::CurDir => continue,
            other => cleaned.push(other.as_os_str()),
        }
    }
    #[cfg(target_os = "macos")]
    {
        for (alias, real) in [("/tmp", "/private/tmp"), ("/var", "/private/var")] {
            if let Ok(rest) = cleaned.strip_prefix(alias) {
                return Some(if rest.as_os_str().is_empty() {
                    PathBuf::from(real)
                } else {
                    Path::new(real).join(rest)
                });
            }
        }
    }
    Some(cleaned)
}

/// Verify that `raw` is an absolute path strictly contained inside the run's verified isolated
/// `workspace_root` (no `..` traversal, no symlink escape).
pub fn verify_path_within_workspace(
    workspace_root: &Path,
    raw: &str,
    label: &str,
    must_exist: bool,
) -> Result<PathBuf, PatmatError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{label} must be a non-empty absolute path"),
        )
        .with_stage("auth"));
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{label} must be an absolute path: {raw}"),
        )
        .with_stage("auth"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("{label} must not contain '..' path traversal"),
        )
        .with_stage("auth"));
    }
    match fs::symlink_metadata(path) {
        Ok(lmeta) => {
            if lmeta.file_type().is_symlink() {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("{label} must not be a symlink"),
                )
                .with_stage("auth"));
            }
            if must_exist && !lmeta.file_type().is_dir() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "{label} must be an existing directory inside the verified selftest workspace"
                    ),
                )
                .with_stage("auth"));
            }
            let canon = fs::canonicalize(path).map_err(|_| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("cannot canonicalize {label}: {raw}"),
                )
                .with_stage("auth")
            })?;
            let expected = normalize_system_prefix_path(path).ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("{label} must not contain '..' path traversal"),
                )
                .with_stage("auth")
            })?;
            if canon != expected {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("{label} must not traverse a symlink component"),
                )
                .with_stage("auth"));
            }
            if !canon.starts_with(workspace_root) {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "{label} ({}) escapes verified selftest workspace {}",
                        canon.display(),
                        workspace_root.display()
                    ),
                )
                .with_stage("auth"));
            }
            return Ok(canon);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("cannot inspect {label} ({raw}): {e}"),
            )
            .with_stage("auth"));
        }
    }

    if must_exist {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{label} must be an existing directory inside the verified selftest workspace"),
        )
        .with_stage("auth"));
    }

    // Walk up to the nearest existing ancestor via `symlink_metadata` (never following symlinks),
    // failing closed on any live/dangling symlink or non-NotFound IO error, and verifying the
    // nearest existing real directory ancestor resides inside `workspace_root`.
    let mut suffix_parts = Vec::new();
    let mut cur = path;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!("{label} must not traverse a symlink component"),
                    )
                    .with_stage("auth"));
                }
                if !meta.file_type().is_dir() {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!("ancestor of {label} is not a directory"),
                    )
                    .with_stage("auth"));
                }
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "{label} has no verifiable existing ancestor inside selftest workspace"
                        ),
                    )
                    .with_stage("auth"));
                };
                suffix_parts.push(name.to_os_string());
                let Some(parent) = cur.parent() else {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!("{label} escapes verified selftest workspace"),
                    )
                    .with_stage("auth"));
                };
                cur = parent;
            }
            Err(e) => {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("cannot inspect ancestor of {label}: {e}"),
                )
                .with_stage("auth"));
            }
        }
    }
    let ancestor_canon = fs::canonicalize(cur).map_err(|_| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot canonicalize ancestor of {label}"),
        )
        .with_stage("auth")
    })?;
    let ancestor_expected = normalize_system_prefix_path(cur).ok_or_else(|| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!("{label} must not contain '..' path traversal"),
        )
        .with_stage("auth")
    })?;
    if ancestor_canon != ancestor_expected {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("{label} must not traverse a symlink component"),
        )
        .with_stage("auth"));
    }
    if !ancestor_canon.starts_with(workspace_root) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "{label} ({}) escapes verified selftest workspace {}",
                raw,
                workspace_root.display()
            ),
        )
        .with_stage("auth"));
    }
    let mut resolved = ancestor_canon;
    for part in suffix_parts.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn generate_auth_token() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&random_16());
    bytes[16..].copy_from_slice(&random_16());
    hex(&bytes)
}

impl SelftestRunRegistry {
    pub fn new() -> Self {
        Self::with_capacity_inner(MAX_KNOWN_DSH_INSTANCES)
    }

    fn with_capacity_inner(known_dsh_instances_cap: usize) -> Self {
        SelftestRunRegistry {
            runs: HashMap::new(),
            global_audit: DshDeliveryAudit::default(),
            known_dsh_instances: HashSet::new(),
            known_dsh_instances_cap,
            pending_reservations: 0,
            instance_to_run: HashMap::new(),
            binding_to_run: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub fn with_known_dsh_instances_cap(cap: usize) -> Self {
        Self::with_capacity_inner(cap)
    }

    #[cfg(test)]
    pub fn set_known_dsh_instances_cap_for_test(&mut self, cap: usize) {
        assert!(
            self.known_dsh_instances
                .len()
                .saturating_add(self.pending_reservations)
                <= cap,
            "cannot shrink known_dsh_instances_cap ({cap}) below current usage ({} known + {} pending)",
            self.known_dsh_instances.len(),
            self.pending_reservations
        );
        self.known_dsh_instances_cap = cap;
    }

    /// Atomically reserve one slot for an in-flight `dsh` launch under the registry mutex,
    /// strictly enforcing `known_dsh_instances.len() + pending_reservations <= cap` (S4).
    fn try_reserve_known_dsh_slot(&mut self, host: HostKind) -> Result<(), PatmatError> {
        let occupied = self
            .known_dsh_instances
            .len()
            .saturating_add(self.pending_reservations);
        if occupied >= self.known_dsh_instances_cap {
            return Err(PatmatError::new(
                ErrorCode::Busy,
                format!(
                    "historical dsh instance blocklist capacity exhausted ({} historical + {} pending >= cap {}); restart the patmat daemon to release the historical dsh blocklist before launching new dsh bindings",
                    self.known_dsh_instances.len(),
                    self.pending_reservations,
                    self.known_dsh_instances_cap,
                ),
            )
            .with_stage("dsh")
            .with_host(host.as_str())
            .with_next_step(
                "Restart the patmat daemon (patmat daemon restart) to release the historical dsh blocklist, then retry.",
            ));
        }
        self.pending_reservations += 1;
        debug_assert!(
            self.known_dsh_instances
                .len()
                .saturating_add(self.pending_reservations)
                <= self.known_dsh_instances_cap
        );
        Ok(())
    }

    fn release_known_dsh_slot(&mut self) {
        debug_assert!(
            self.pending_reservations > 0,
            "release_known_dsh_slot called with pending_reservations == 0"
        );
        self.pending_reservations = self.pending_reservations.saturating_sub(1);
    }

    /// Mint a short-lived selftest run authorization bound to `run_id`, verified coordinator
    /// process, allowed hosts/ops, isolated workspace root, and explicit auth permission.
    pub fn begin_run(
        &mut self,
        state: &DaemonState,
        peer: VerifiedSelftestPeer,
        req: SelftestRunBeginRequest,
    ) -> Result<SelftestRunBeginResult, PatmatError> {
        validate_opaque_id(&req.run_id)?;
        if req.allowed_hosts.is_empty() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "selftest run_begin requires at least one allowed host",
            )
            .with_stage("auth"));
        }
        if req.allowed_ops.is_empty() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "selftest run_begin requires at least one allowed op",
            )
            .with_stage("auth"));
        }
        if let Some(existing) = self.runs.get(&req.run_id) {
            if !existing.revoked && now_utc_ms() < existing.expires_at_ms {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("selftest run_id {} is already active", req.run_id),
                )
                .with_stage("auth"));
            }
        }

        let allowed_ops: HashSet<SelftestOp> = req.allowed_ops.into_iter().collect();
        let allowed_workspace_root = match req.workspace_root.as_deref() {
            Some(root) => Some(validate_isolated_workspace_root(state, root)?),
            None => {
                if allowed_ops.contains(&SelftestOp::DshLaunch) {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        "selftest run granting dsh_launch requires a verified isolated workspace_root",
                    )
                    .with_stage("auth"));
                }
                None
            }
        };

        // Short-lived TTL; `ttl_ms` override is strictly forbidden outside `test-support` + `test_mode`.
        let ttl_ms: i64 = if let Some(ms) = req.ttl_ms {
            #[cfg(feature = "test-support")]
            {
                if !state.paths.test_mode {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "ttl_ms override is forbidden outside test_mode",
                    )
                    .with_stage("auth"));
                }
                ms.clamp(10, MAX_SELFTEST_RUN_TTL_SECS * 1000) as i64
            }
            #[cfg(not(feature = "test-support"))]
            {
                let _ = ms;
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "ttl_ms override is forbidden in production builds",
                )
                .with_stage("auth"));
            }
        } else {
            let secs = req
                .ttl_secs
                .unwrap_or(DEFAULT_SELFTEST_RUN_TTL_SECS)
                .clamp(1, MAX_SELFTEST_RUN_TTL_SECS);
            (secs as i64).saturating_mul(1000)
        };

        let now = now_utc_ms();
        self.evict_stale_revoked_runs(now);
        let expires_at_ms = now.saturating_add(ttl_ms);
        let auth_token = generate_auth_token();
        let token_sha256 = sha256_bytes(auth_token.as_bytes());
        let coordinator_pid = peer.pid;

        let grant = SelftestRunGrant {
            run_id: req.run_id.clone(),
            token_sha256,
            coordinator: peer,
            allowed_hosts: req.allowed_hosts,
            allowed_ops,
            allowed_workspace_root,
            allow_existing_auth: req.allow_existing_auth,
            created_at_ms: now,
            expires_at_ms,
            revoked: false,
            revoked_at_ms: None,
            owned_bindings: HashMap::new(),
            resources: Vec::new(),
            owned_ordinary_panes: HashSet::new(),
            audit: DshDeliveryAudit::for_run(&req.run_id),
        };
        self.runs.insert(req.run_id.clone(), grant);

        Ok(SelftestRunBeginResult {
            run_id: req.run_id,
            auth_token,
            expires_at_ms,
            daemon_id: state.daemon_id.clone(),
            coordinator_pid,
        })
    }

    /// Authenticate a post-`run_begin` selftest operation against `run_id`, `auth_token`,
    /// verified coordinator process identity, expiry, revocation, and operation allowlist.
    pub fn authorize_op(
        &self,
        run_id: Option<&str>,
        auth_token: Option<&str>,
        peer: &VerifiedSelftestPeer,
        op: SelftestOp,
        now_ms: i64,
    ) -> Result<String, PatmatError> {
        let Some(run_id) = run_id.filter(|s| !s.is_empty()) else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "selftest operation requires authenticated run_id and auth_token",
            )
            .with_stage("auth"));
        };
        let Some(token) = auth_token.filter(|s| !s.is_empty()) else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "selftest operation requires authenticated auth_token",
            )
            .with_stage("auth"));
        };
        let Some(grant) = self.runs.get(run_id) else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("unknown or invalidated selftest run authorization {run_id}"),
            )
            .with_stage("auth"));
        };
        if grant.revoked {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("selftest run authorization {run_id} has been revoked"),
            )
            .with_stage("auth"));
        }
        if now_ms >= grant.expires_at_ms {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("selftest run authorization {run_id} has expired"),
            )
            .with_stage("auth"));
        }
        let got_hash = sha256_bytes(token.as_bytes());
        if !ct_eq_32(&got_hash, &grant.token_sha256) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "selftest run auth_token mismatch",
            )
            .with_stage("auth"));
        }
        if grant.coordinator != *peer {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "selftest peer pid {} does not match authorized coordinator pid {} for run {}",
                    peer.pid, grant.coordinator.pid, run_id
                ),
            )
            .with_stage("auth"));
        }
        if !grant.allowed_ops.contains(&op) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "selftest operation {:?} is not granted to run {}",
                    op, run_id
                ),
            )
            .with_stage("auth"));
        }
        Ok(run_id.to_string())
    }

    /// Validate that `run_id` is authorized to execute `dsh_launch` for the requested host,
    /// workspace paths, existing-auth flag, and pane (preventing cross-run hijack or escaping
    /// the verified isolated workspace BEFORE any host command or credential read occurs).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_launch_scope(
        &self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: Option<&str>,
        cwd: &str,
        dsh_home: &str,
        isolated_home: Option<&str>,
        use_existing_auth: bool,
        now_ms: i64,
    ) -> Result<VerifiedLaunchPaths, PatmatError> {
        let Some(grant) = self.runs.get(run_id) else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("selftest run {run_id} is not active"),
            )
            .with_stage("auth")
            .with_host(host.as_str()));
        };
        if !grant.allowed_hosts.contains(&host) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "selftest run {run_id} is not authorized for host {}",
                    host.as_str()
                ),
            )
            .with_stage("auth")
            .with_host(host.as_str()));
        }
        if use_existing_auth && !grant.allow_existing_auth {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "selftest run {run_id} was not authorized for --allow-existing-auth credential reuse"
                ),
            )
            .with_stage("auth")
            .with_host(host.as_str()));
        }
        let Some(ref ws_root) = grant.allowed_workspace_root else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("selftest run {run_id} has no verified isolated workspace_root"),
            )
            .with_stage("auth")
            .with_host(host.as_str()));
        };

        let canon_cwd = verify_path_within_workspace(ws_root, cwd, "dsh cwd", true)
            .map_err(|e| e.with_host(host.as_str()))?;
        let canon_dsh_home = verify_path_within_workspace(ws_root, dsh_home, "dsh_home", false)
            .map_err(|e| e.with_host(host.as_str()))?;
        let canon_isolated_home = if let Some(ih) = isolated_home {
            Some(
                verify_path_within_workspace(ws_root, ih, "isolated_home", false)
                    .map_err(|e| e.with_host(host.as_str()))?,
            )
        } else {
            None
        };

        // Prevent launching on a pane already owned by a different active selftest run.
        if let Some(pane) = pane_id.filter(|s| !s.is_empty()) {
            let key = BindingKey::new(host, endpoint, pane);
            for (other_id, other) in &self.runs {
                if other_id == run_id || other.revoked || now_ms >= other.expires_at_ms {
                    continue;
                }
                if other.owned_bindings.contains_key(&key)
                    || other.owned_ordinary_panes.contains(&key)
                    || other.resources.iter().any(|r| {
                        r.host == key.host
                            && r.endpoint == key.endpoint
                            && r.pane_id == key.pane_id
                            && matches!(
                                r.state,
                                LaunchResourceState::Launching | LaunchResourceState::Bound
                            )
                    })
                {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "pane {pane} on {} is already owned by another active selftest run",
                            host.as_str()
                        ),
                    )
                    .with_stage("auth")
                    .with_host(host.as_str()));
                }
            }
        }
        Ok(VerifiedLaunchPaths {
            cwd: canon_cwd,
            dsh_home: canon_dsh_home,
            isolated_home: canon_isolated_home,
        })
    }

    /// Register a host pane/resource created by the coordinator for this run (e.g. isolated herdr
    /// panes or ordinary Codex/agy/claude/grok panes for S4 `ask_waiter_count` / `observe_pending_wait`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_resource(
        &mut self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        host_generation: &str,
        core_id: Option<String>,
        pane_id: &str,
        kind: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        let norm_ep = normalize_endpoint(endpoint);
        let key = BindingKey::new(host, &norm_ep, pane_id);

        // Verify host is authorized for this run and pane is not claimed by another active run.
        {
            let Some(grant) = self.runs.get(run_id) else {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("selftest run {run_id} is not active"),
                )
                .with_stage("auth"));
            };
            if !grant.allowed_hosts.contains(&host) {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "selftest run {run_id} is not authorized for host {}",
                        host.as_str()
                    ),
                )
                .with_stage("auth")
                .with_host(host.as_str()));
            }
        }
        for (other_id, other) in &self.runs {
            if other_id == run_id || other.revoked || now_ms >= other.expires_at_ms {
                continue;
            }
            if other.owned_bindings.contains_key(&key) || other.owned_ordinary_panes.contains(&key)
            {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "resource {pane_id} on {} is already owned by another active selftest run",
                        host.as_str()
                    ),
                )
                .with_stage("auth")
                .with_host(host.as_str()));
            }
        }

        let Some(grant) = self.runs.get_mut(run_id) else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("selftest run {run_id} is not active"),
            )
            .with_stage("auth"));
        };
        grant.owned_ordinary_panes.insert(key);
        if !grant.resources.iter().any(|r| {
            r.host == host && r.endpoint == norm_ep && r.pane_id == pane_id && r.kind == kind
        }) {
            grant.resources.push(OwnedRunResource {
                host,
                endpoint: norm_ep,
                host_generation: host_generation.to_string(),
                core_id,
                pane_id: pane_id.to_string(),
                kind: kind.to_string(),
                instance_id: None,
                acp_session_id: None,
                terminal_pid: None,
                terminal_start_us: None,
                wrapper_pid: None,
                wrapper_start_us: None,
                dsh_pid: None,
                dsh_start_us: None,
                state: LaunchResourceState::Launching,
                cleanup_error: None,
            });
        }
        Ok(())
    }

    /// Record an `hc_terminal` (or herdr launch target) immediately upon host creation BEFORE
    /// waiting for attach/handshake so mid-launch failures and RPC drops preserve full ownership.
    #[allow(clippy::too_many_arguments)]
    pub fn register_launching_terminal(
        &mut self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        host_generation: &str,
        core_id: Option<String>,
        pane_id: &str,
        kind: &str,
        terminal_pid: Option<u32>,
        terminal_start_us: Option<u64>,
    ) {
        let norm_ep = normalize_endpoint(endpoint);
        let key = BindingKey::new(host, &norm_ep, pane_id);
        self.binding_to_run.insert(key, run_id.to_string());
        if let Some(grant) = self.runs.get_mut(run_id) {
            if let Some(existing) = grant
                .resources
                .iter_mut()
                .find(|r| r.host == host && r.endpoint == norm_ep && r.pane_id == pane_id)
            {
                existing.host_generation = host_generation.to_string();
                if core_id.is_some() {
                    existing.core_id = core_id;
                }
                if terminal_pid.is_some() {
                    existing.terminal_pid = terminal_pid;
                }
                if terminal_start_us.is_some() {
                    existing.terminal_start_us = terminal_start_us;
                }
                existing.state = LaunchResourceState::Launching;
                existing.cleanup_error = None;
            } else {
                grant.resources.push(OwnedRunResource {
                    host,
                    endpoint: norm_ep,
                    host_generation: host_generation.to_string(),
                    core_id,
                    pane_id: pane_id.to_string(),
                    kind: kind.to_string(),
                    instance_id: None,
                    acp_session_id: None,
                    terminal_pid,
                    terminal_start_us,
                    wrapper_pid: None,
                    wrapper_start_us: None,
                    dsh_pid: None,
                    dsh_start_us: None,
                    state: LaunchResourceState::Launching,
                    cleanup_error: None,
                });
            }
        }
    }

    /// Update verified wrapper/dsh process identity on an in-flight launching terminal record.
    #[allow(clippy::too_many_arguments)]
    pub fn update_launching_terminal_pids(
        &mut self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
        wrapper_pid: Option<u32>,
        wrapper_start_us: Option<u64>,
        dsh_pid: Option<u32>,
        dsh_start_us: Option<u64>,
    ) {
        let norm_ep = normalize_endpoint(endpoint);
        if let Some(grant) = self.runs.get_mut(run_id) {
            if let Some(rec) = grant
                .resources
                .iter_mut()
                .find(|r| r.host == host && r.endpoint == norm_ep && r.pane_id == pane_id)
            {
                if wrapper_pid.is_some() {
                    rec.wrapper_pid = wrapper_pid;
                }
                if wrapper_start_us.is_some() {
                    rec.wrapper_start_us = wrapper_start_us;
                }
                if dsh_pid.is_some() {
                    rec.dsh_pid = dsh_pid;
                }
                if dsh_start_us.is_some() {
                    rec.dsh_start_us = dsh_start_us;
                }
            }
        }
    }

    /// Mark an in-flight launching terminal as cleaned or cleanup-failed when mid-launch aborts.
    pub fn mark_launch_terminal_cleanup(
        &mut self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
        cleaned: bool,
        error: Option<String>,
    ) {
        let norm_ep = normalize_endpoint(endpoint);
        if let Some(grant) = self.runs.get_mut(run_id) {
            if let Some(rec) = grant
                .resources
                .iter_mut()
                .find(|r| r.host == host && r.endpoint == norm_ep && r.pane_id == pane_id)
            {
                rec.state = if cleaned {
                    LaunchResourceState::CleanedOnLaunchFailure
                } else {
                    LaunchResourceState::CleanupFailedRetained
                };
                rec.cleanup_error = error;
            }
        }
    }

    /// Atomically convert a previously reserved slot into a permanent historical `dsh` instance
    /// ID and (when `run_id` is `Some`) promote the launching terminal to a bound `dsh` instance
    /// owned by `run_id` after binding publication.
    fn commit_reserved_bound_instance(
        &mut self,
        run_id: Option<&str>,
        binding: &DshHostBinding,
        core_id: Option<String>,
    ) {
        debug_assert!(
            self.pending_reservations > 0,
            "commit_reserved_bound_instance called without an active reservation"
        );
        // Decrement pending BEFORE inserting into `known_dsh_instances` so the invariant
        // `known_dsh_instances.len() + pending_reservations <= cap` is NEVER exceeded even
        // transiently (and an already-known ID is never double-counted).
        self.pending_reservations = self.pending_reservations.saturating_sub(1);
        if !binding.instance_id.is_empty() {
            self.known_dsh_instances.insert(binding.instance_id.clone());
        }
        debug_assert!(
            self.known_dsh_instances
                .len()
                .saturating_add(self.pending_reservations)
                <= self.known_dsh_instances_cap
        );
        if let Some(rid) = run_id {
            self.record_run_bound_ownership(rid, binding, core_id);
        }
    }

    fn record_run_bound_ownership(
        &mut self,
        run_id: &str,
        binding: &DshHostBinding,
        core_id: Option<String>,
    ) {
        let key = binding.key();
        if !binding.instance_id.is_empty() {
            self.instance_to_run
                .insert(binding.instance_id.clone(), run_id.to_string());
        }
        self.binding_to_run.insert(key.clone(), run_id.to_string());

        if let Some(grant) = self.runs.get_mut(run_id) {
            grant
                .owned_bindings
                .insert(key, BoundInstanceGrant::from_binding(binding));
            let norm_ep = normalize_endpoint(&binding.endpoint);
            if let Some(rec) = grant.resources.iter_mut().find(|r| {
                r.host == binding.host && r.endpoint == norm_ep && r.pane_id == binding.pane_id
            }) {
                rec.host_generation = binding.host_generation.clone();
                if core_id.is_some() {
                    rec.core_id = core_id;
                }
                rec.instance_id = Some(binding.instance_id.clone());
                rec.acp_session_id = Some(binding.acp_session_id.clone());
                rec.wrapper_pid = Some(binding.wrapper_pid);
                rec.wrapper_start_us = Some(binding.wrapper_start_us);
                rec.dsh_pid = Some(binding.dsh_pid);
                rec.dsh_start_us = Some(binding.dsh_start_us);
                rec.state = LaunchResourceState::Bound;
                rec.cleanup_error = None;
            } else {
                grant.resources.push(OwnedRunResource {
                    host: binding.host,
                    endpoint: norm_ep,
                    host_generation: binding.host_generation.clone(),
                    core_id,
                    pane_id: binding.pane_id.clone(),
                    kind: if binding.host == HostKind::Hc {
                        "hc_terminal".to_string()
                    } else {
                        "herdr_pane".to_string()
                    },
                    instance_id: Some(binding.instance_id.clone()),
                    acp_session_id: Some(binding.acp_session_id.clone()),
                    terminal_pid: None,
                    terminal_start_us: None,
                    wrapper_pid: Some(binding.wrapper_pid),
                    wrapper_start_us: Some(binding.wrapper_start_us),
                    dsh_pid: Some(binding.dsh_pid),
                    dsh_start_us: Some(binding.dsh_start_us),
                    state: LaunchResourceState::Bound,
                    cleanup_error: None,
                });
            }
        }
    }

    /// Return the exact `BoundInstanceGrant` owned by `run_id` for `(host, endpoint, pane_id)`,
    /// rejecting access from any other run with `ErrorCode::AuthDenied` and returning
    /// `ErrorCode::TargetGone` if this exact run already closed/cleaned the binding (and no other
    /// active run owns that pane).
    pub fn require_owned_binding(
        &self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) -> Result<BoundInstanceGrant, PatmatError> {
        let key = BindingKey::new(host, endpoint, pane_id);
        let Some(grant) = self.runs.get(run_id) else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("selftest run {run_id} is not active"),
            )
            .with_stage("auth")
            .with_host(host.as_str()));
        };
        if let Some(owned) = grant.owned_bindings.get(&key) {
            return Ok(owned.clone());
        }
        let owned_by_other = self
            .binding_to_run
            .get(&key)
            .is_some_and(|owner| owner != run_id);
        let norm_ep = normalize_endpoint(endpoint);
        let previously_closed_by_run = !owned_by_other
            && grant.resources.iter().any(|r| {
                r.host == host
                    && r.endpoint == norm_ep
                    && r.pane_id == pane_id
                    && matches!(
                        r.state,
                        LaunchResourceState::Closed | LaunchResourceState::CleanedOnLaunchFailure
                    )
            });
        if previously_closed_by_run {
            return Err(PatmatError::new(
                ErrorCode::TargetGone,
                format!(
                    "dsh binding on {} ({pane_id}) owned by run {run_id} is already closed",
                    host.as_str()
                ),
            )
            .with_stage("identity")
            .with_host(host.as_str()));
        }
        Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "selftest run {run_id} does not own dsh binding on {} ({pane_id})",
                host.as_str()
            ),
        )
        .with_stage("auth")
        .with_host(host.as_str()))
    }

    /// Verify that `run_id` owns the ordinary (non-`dsh`) pane referenced by `AskWaiterCount` /
    /// `ObservePendingWait` so parallel selftests cannot cross-observe each other's asks.
    pub fn require_owned_ordinary_pane(
        &self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) -> Result<(), PatmatError> {
        let key = BindingKey::new(host, endpoint, pane_id);
        let Some(grant) = self.runs.get(run_id) else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("selftest run {run_id} is not active"),
            )
            .with_stage("auth")
            .with_host(host.as_str()));
        };
        if grant.owned_ordinary_panes.contains(&key) || grant.owned_bindings.contains_key(&key) {
            return Ok(());
        }
        Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "selftest run {run_id} does not own host pane {pane_id} on {}",
                host.as_str()
            ),
        )
        .with_stage("auth")
        .with_host(host.as_str()))
    }

    /// Mark a binding owned by `run_id` as closed (keeping ownership history for diagnostics).
    pub fn mark_binding_closed(
        &mut self,
        run_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) {
        let key = BindingKey::new(host, endpoint, pane_id);
        let norm_ep = normalize_endpoint(endpoint);
        if let Some(grant) = self.runs.get_mut(run_id) {
            grant.owned_bindings.remove(&key);
            if let Some(rec) = grant
                .resources
                .iter_mut()
                .find(|r| r.host == host && r.endpoint == norm_ep && r.pane_id == pane_id)
            {
                rec.state = LaunchResourceState::Closed;
            }
        }
    }

    /// Return all binding keys currently owned by `run_id` (for run-scoped `dsh_list`).
    pub fn owned_binding_grants(&self, run_id: &str) -> Vec<BoundInstanceGrant> {
        self.runs
            .get(run_id)
            .map(|g| g.owned_bindings.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Snapshot all tracked host/terminal resources and per-run delivery audit for `run_id`.
    pub fn resources_for_run(&self, run_id: &str) -> Option<SelftestRunResourcesResult> {
        self.runs.get(run_id).map(|g| SelftestRunResourcesResult {
            run_id: run_id.to_string(),
            resources: g.resources.clone(),
            audit: g.audit.clone(),
        })
    }

    /// Resolve which `run_id` owns a given `instance_id` or `(host, endpoint, pane_id)`.
    pub fn owner_run_for_target(
        &self,
        instance_id: &str,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
    ) -> Option<String> {
        if !instance_id.is_empty() {
            if let Some(rid) = self.instance_to_run.get(instance_id) {
                return Some(rid.clone());
            }
        }
        let key = BindingKey::new(host, endpoint, pane_id);
        self.binding_to_run.get(&key).cloned()
    }

    pub fn is_known_dsh_instance(&self, instance_id: &str) -> bool {
        !instance_id.is_empty() && self.known_dsh_instances.contains(instance_id)
    }

    /// Rebind an in-flight formal `dsh` launch's provisional `instance_id` to its final committed
    /// SQLite `instance_id` (preserving exact `known_dsh_instances` capacity accounting).
    pub fn rebind_known_dsh_instance(&mut self, old_id: &str, new_id: &str) {
        if old_id == new_id || new_id.is_empty() {
            return;
        }
        self.known_dsh_instances.remove(old_id);
        self.known_dsh_instances.insert(new_id.to_string());
        if let Some(rid) = self.instance_to_run.remove(old_id) {
            self.instance_to_run.insert(new_id.to_string(), rid);
        }
    }

    /// Record a real ACP delivery dispatch for `(run_id, host, endpoint, pane_id, instance_id)`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_acp_delivery(
        &mut self,
        run_id: Option<&str>,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
        instance_id: &str,
        outcome: &str,
        dispatched: bool,
    ) {
        let rec = DshDeliveryAuditRecord {
            run_id: run_id.map(str::to_string),
            host,
            endpoint: normalize_endpoint(endpoint),
            pane_id: pane_id.to_string(),
            instance_id: instance_id.to_string(),
            channel: "dsh_acp".to_string(),
            outcome: outcome.to_string(),
            pane_input_used: false,
            at_ms: now_utc_ms(),
        };
        if dispatched {
            self.global_audit.acp_deliveries = self.global_audit.acp_deliveries.saturating_add(1);
        }
        self.global_audit.push_record(rec.clone());
        if let Some(rid) = run_id {
            if let Some(grant) = self.runs.get_mut(rid) {
                if dispatched {
                    grant.audit.acp_deliveries = grant.audit.acp_deliveries.saturating_add(1);
                }
                grant.audit.push_record(rec);
            }
        }
    }

    /// Record a forbidden pane-input attempt against a `dsh` target that was intercepted BEFORE
    /// host execution (increments `forbidden_pane_input_attempts`, keeps `pane_input_writes` at 0).
    pub fn record_forbidden_pane_input_attempt(
        &mut self,
        run_id: Option<&str>,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
        instance_id: &str,
    ) {
        let rec = DshDeliveryAuditRecord {
            run_id: run_id.map(str::to_string),
            host,
            endpoint: normalize_endpoint(endpoint),
            pane_id: pane_id.to_string(),
            instance_id: instance_id.to_string(),
            channel: "pane_input_rejected".to_string(),
            outcome: "forbidden_pane_input_rejected".to_string(),
            pane_input_used: false,
            at_ms: now_utc_ms(),
        };
        self.global_audit.forbidden_pane_input_attempts = self
            .global_audit
            .forbidden_pane_input_attempts
            .saturating_add(1);
        self.global_audit.push_record(rec.clone());
        if let Some(rid) = run_id {
            if let Some(grant) = self.runs.get_mut(rid) {
                grant.audit.forbidden_pane_input_attempts =
                    grant.audit.forbidden_pane_input_attempts.saturating_add(1);
                grant.audit.push_record(rec);
            }
        }
    }

    /// Record an actual pane-input write if one ever occurred on a `dsh` target (normally 0;
    /// exposed for audit completeness and unit testing of `pane_input_used` derivation).
    #[allow(dead_code)]
    pub fn record_dsh_pane_input_write(
        &mut self,
        run_id: Option<&str>,
        host: HostKind,
        endpoint: &str,
        pane_id: &str,
        instance_id: &str,
    ) {
        let rec = DshDeliveryAuditRecord {
            run_id: run_id.map(str::to_string),
            host,
            endpoint: normalize_endpoint(endpoint),
            pane_id: pane_id.to_string(),
            instance_id: instance_id.to_string(),
            channel: "host_pane_input".to_string(),
            outcome: "pane_write_executed".to_string(),
            pane_input_used: true,
            at_ms: now_utc_ms(),
        };
        self.global_audit.pane_input_writes = self.global_audit.pane_input_writes.saturating_add(1);
        self.global_audit.push_record(rec.clone());
        if let Some(rid) = run_id {
            if let Some(grant) = self.runs.get_mut(rid) {
                grant.audit.pane_input_writes = grant.audit.pane_input_writes.saturating_add(1);
                grant.audit.push_record(rec);
            }
        }
    }

    /// Return observed audit counts for one run (or global fallback if unbound) to derive
    /// SQLite `pane_input_used` from real audit state rather than hardcoded `false`.
    pub fn observed_audit_for(&self, run_id: Option<&str>) -> ObservedInstanceAudit {
        let src = run_id
            .and_then(|rid| self.runs.get(rid))
            .map(|g| &g.audit)
            .unwrap_or(&self.global_audit);
        ObservedInstanceAudit {
            acp_deliveries: src.acp_deliveries,
            pane_input_writes: src.pane_input_writes,
            forbidden_pane_input_attempts: src.forbidden_pane_input_attempts,
        }
    }

    /// Per-run delivery audit (strictly isolated to `run_id`, never accumulating across runs).
    pub fn audit_for_run(&self, run_id: &str) -> Option<DshDeliveryAudit> {
        self.runs.get(run_id).map(|g| g.audit.clone())
    }

    /// Revoke a run authorization and return all `BoundInstanceGrant`s it still owned so the
    /// caller can close/evict them cleanly outside the registry lock.
    pub fn revoke_run(&mut self, run_id: &str) -> Vec<BoundInstanceGrant> {
        let now = now_utc_ms();
        let remaining = self.revoke_run_at(run_id, now);
        self.evict_stale_revoked_runs(now);
        remaining
    }

    fn revoke_run_at(&mut self, run_id: &str, now_ms: i64) -> Vec<BoundInstanceGrant> {
        let Some(grant) = self.runs.get_mut(run_id) else {
            return Vec::new();
        };
        grant.revoked = true;
        if grant.revoked_at_ms.is_none() {
            grant.revoked_at_ms = Some(now_ms);
        }
        let remaining: Vec<BoundInstanceGrant> =
            grant.owned_bindings.drain().map(|(_, v)| v).collect();
        for r in &mut grant.resources {
            if r.state == LaunchResourceState::Bound {
                r.state = LaunchResourceState::Closed;
            }
        }
        remaining
    }

    /// Evict stale revoked/expired `SelftestRunGrant` tombstones and prune secondary lookup maps
    /// so long-lived daemon memory remains strictly bounded.
    fn evict_stale_revoked_runs(&mut self, now_ms: i64) {
        let mut evicted_any = false;
        self.runs.retain(|_, grant| {
            if !grant.revoked {
                return true;
            }
            let revoked_at = grant.revoked_at_ms.unwrap_or(grant.expires_at_ms);
            let keep = now_ms.saturating_sub(revoked_at) < REVOKED_RUN_RETENTION_MS;
            if !keep {
                evicted_any = true;
            }
            keep
        });

        let mut revoked_ids: Vec<(i64, String)> = self
            .runs
            .iter()
            .filter(|(_, g)| g.revoked)
            .map(|(rid, g)| (g.revoked_at_ms.unwrap_or(g.created_at_ms), rid.clone()))
            .collect();
        if revoked_ids.len() > MAX_RETAINED_REVOKED_RUNS {
            revoked_ids.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let excess = revoked_ids.len() - MAX_RETAINED_REVOKED_RUNS;
            for (_, rid) in revoked_ids.into_iter().take(excess) {
                self.runs.remove(&rid);
                evicted_any = true;
            }
        }

        if evicted_any {
            let runs = &self.runs;
            self.instance_to_run.retain(|_, rid| runs.contains_key(rid));
            self.binding_to_run.retain(|_, rid| runs.contains_key(rid));
        }
    }

    /// Prune expired runs or runs whose coordinator process exited / changed identity, returning
    /// any still-owned `BoundInstanceGrant`s so `DshManager` evicts and closes them cleanly.
    pub fn collect_inactive_run_bindings(&mut self, now_ms: i64) -> Vec<BoundInstanceGrant> {
        let mut stale_ids = Vec::new();
        for (rid, grant) in &self.runs {
            if grant.revoked {
                continue;
            }
            if now_ms >= grant.expires_at_ms
                || !coordinator_is_alive_same_process(&grant.coordinator)
            {
                stale_ids.push(rid.clone());
            }
        }
        let mut to_close = Vec::new();
        for rid in stale_ids {
            to_close.extend(self.revoke_run_at(&rid, now_ms));
        }
        self.evict_stale_revoked_runs(now_ms);
        to_close
    }

    #[cfg(test)]
    pub(crate) fn tracked_run_count(&self) -> usize {
        self.runs.len()
    }

    #[cfg(test)]
    pub(crate) fn known_dsh_instance_count(&self) -> usize {
        self.known_dsh_instances.len()
    }

    #[cfg(test)]
    pub(crate) fn pending_dsh_reservations(&self) -> usize {
        self.pending_reservations
    }

    #[cfg(test)]
    pub(crate) fn known_dsh_instances_cap(&self) -> usize {
        self.known_dsh_instances_cap
    }
}
