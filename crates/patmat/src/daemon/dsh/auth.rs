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
use patmat_core::windows_file_identity::{WindowsFileIdKind, WindowsFileIdentity};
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

/// Kernel-backed on-disk identity of an executable binary.
///
/// - Unix (`macOS` / `Linux`): `(dev, ino)` from `symlink_metadata` on the canonical regular file.
/// - Windows: full [`WindowsFileIdentity`] (ID kind, volume serial, and full 128-bit file ID
///   low/high bits) from `inspect_regular_file_identity` (which also enforces non-reparse regular
///   disk file handles).
/// - [`ExecutableFileIdentity::Unknown`]: unverified / unsupported identity; always rejected
///   fail-closed by verification helpers (never falls back to `(len, mtime)`).
#[allow(dead_code)] // Cross-platform variants are constructed per-OS and in unit tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecutableFileIdentity {
    Unix { dev: u64, ino: u64 },
    Windows(WindowsFileIdentity),
    Unknown,
}

impl ExecutableFileIdentity {
    /// Returns `true` iff this identity carries a verified non-zero kernel file identifier.
    pub fn is_known(&self) -> bool {
        match self {
            Self::Unix { ino, .. } => *ino != 0,
            Self::Windows(id) => match id.kind {
                WindowsFileIdKind::FileId128 => {
                    !(id.volume_serial == 0 && id.file_id_lo == 0 && id.file_id_hi == 0)
                }
                WindowsFileIdKind::FileIndex64 => {
                    !(id.volume_serial == 0 && id.file_id_lo == 0)
                        && id.file_id_hi == 0
                        && id.volume_serial <= u64::from(u32::MAX)
                }
            },
            Self::Unknown => false,
        }
    }

    /// Fail-closed equality check: returns `true` ONLY when both identities are known-valid and
    /// every field (including Windows ID kind, volume serial, and full 128-bit file ID high/low
    /// bits) matches identically.
    pub fn matches_verified(&self, other: &Self) -> bool {
        self.is_known() && other.is_known() && self == other
    }
}

/// Kernel-verified identity of the connected selftest coordinator process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSelftestPeer {
    pub uid: u32,
    pub pid: u32,
    pub start_time_us: u64,
    pub canonical_executable: PathBuf,
    pub binary_identity: ExecutableFileIdentity,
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
///
/// Reuses [`patmat_host::process::process_start_time_and_ppid`] so every platform inherits the
/// audited liveness and identity checks (Windows dual `WaitForSingleObject` pre/post-snapshot
/// liveness probe + microsecond conversion; Linux zombie `Z`/`X`/`x` and zero-ticks filtering;
/// macOS `proc_pidinfo`).
pub fn process_start_time_and_ppid_verified(pid: i32) -> Option<(u64, i32)> {
    patmat_host::process::process_start_time_and_ppid(pid)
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

fn canonical_exe_and_identity(path: &Path) -> Option<(PathBuf, ExecutableFileIdentity)> {
    let canon = fs::canonicalize(path).ok()?;
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(&canon).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        let identity = ExecutableFileIdentity::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        };
        if !identity.is_known() {
            return None;
        }
        Some((canon, identity))
    }
    #[cfg(windows)]
    {
        let inspected =
            patmat_core::windows_file_identity::inspect_regular_file_identity(&canon).ok()?;
        if inspected.kind != patmat_core::windows_file_identity::WindowsObjectKind::RegularFile {
            return None;
        }
        let identity = ExecutableFileIdentity::Windows(inspected.identity);
        if !identity.is_known() {
            return None;
        }
        Some((canon, identity))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = canon;
        None
    }
}

trait SelftestPeerProbe {
    fn process_start_time_and_ppid(&mut self, pid: i32) -> Option<(u64, i32)>;
    fn process_executable_path(&mut self, pid: i32) -> Option<PathBuf>;
    fn canonical_exe_and_identity(
        &mut self,
        path: &Path,
    ) -> Option<(PathBuf, ExecutableFileIdentity)>;
    fn daemon_executable_path(&mut self) -> Option<PathBuf>;
}

struct OsSelftestPeerProbe;

impl SelftestPeerProbe for OsSelftestPeerProbe {
    fn process_start_time_and_ppid(&mut self, pid: i32) -> Option<(u64, i32)> {
        process_start_time_and_ppid_verified(pid)
    }

    fn process_executable_path(&mut self, pid: i32) -> Option<PathBuf> {
        process_executable_path_verified(pid)
    }

    fn canonical_exe_and_identity(
        &mut self,
        path: &Path,
    ) -> Option<(PathBuf, ExecutableFileIdentity)> {
        canonical_exe_and_identity(path)
    }

    fn daemon_executable_path(&mut self) -> Option<PathBuf> {
        std::env::current_exe().ok()
    }
}

/// Check if a previously verified coordinator process is still alive with the exact same start time
/// and executable identity (catches coordinator exit, PID reuse, and `execve` replacement).
pub fn coordinator_is_alive_same_process(coord: &VerifiedSelftestPeer) -> bool {
    let mut probe = OsSelftestPeerProbe;
    coordinator_is_alive_same_process_with(coord, &mut probe)
}

fn coordinator_is_alive_same_process_with<P: SelftestPeerProbe>(
    coord: &VerifiedSelftestPeer,
    probe: &mut P,
) -> bool {
    if coord.pid == 0 || coord.start_time_us == 0 || !coord.binary_identity.is_known() {
        return false;
    }
    let Ok(pid_i32) = i32::try_from(coord.pid) else {
        return false;
    };
    let Some((start_now, _)) = probe.process_start_time_and_ppid(pid_i32) else {
        return false;
    };
    if start_now == 0 || start_now != coord.start_time_us {
        return false;
    }
    let Some(exe_now) = probe.process_executable_path(pid_i32) else {
        return false;
    };
    let Some((canon_now, identity_now)) = probe.canonical_exe_and_identity(&exe_now) else {
        return false;
    };
    if canon_now != coord.canonical_executable
        || !coord.binary_identity.matches_verified(&identity_now)
    {
        return false;
    }
    // Post-check TOCTOU verification: confirm coordinator did not exit or get recycled while
    // resolving and inspecting its executable identity.
    let Some((start_after, _)) = probe.process_start_time_and_ppid(pid_i32) else {
        return false;
    };
    start_after == coord.start_time_us
}

/// Verify that the connected IPC peer is a trusted `patmat-rs` coordinator process using
/// kernel UID + PID + process creation time + canonical executable identity (with pre/post TOCTOU
/// recheck). Production builds NEVER read any test allowlist file.
pub fn verify_selftest_peer(
    state: &DaemonState,
    peer: PeerCreds,
) -> Result<VerifiedSelftestPeer, PatmatError> {
    let mut probe = OsSelftestPeerProbe;
    verify_selftest_peer_with(state, peer, &mut probe)
}

fn verify_selftest_peer_with<P: SelftestPeerProbe>(
    state: &DaemonState,
    peer: PeerCreds,
    probe: &mut P,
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
    let Ok(pid_i32) = i32::try_from(pid) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("invalid selftest IPC peer pid {pid}"),
        )
        .with_stage("auth"));
    };

    let Some((start_before, _)) = probe.process_start_time_and_ppid(pid_i32) else {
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

    let Some(raw_peer_exe) = probe.process_executable_path(pid_i32) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot resolve kernel executable path for selftest peer pid {pid}"),
        )
        .with_stage("auth"));
    };
    let Some((peer_canon, peer_identity)) = probe.canonical_exe_and_identity(&raw_peer_exe) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot canonicalize executable path for selftest peer pid {pid}"),
        )
        .with_stage("auth"));
    };
    if !peer_identity.is_known() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot verify kernel executable identity for selftest peer pid {pid}"),
        )
        .with_stage("auth"));
    }

    let Some(daemon_raw) = probe.daemon_executable_path() else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "cannot resolve daemon trusted patmat-rs executable",
        )
        .with_stage("auth"));
    };
    let Some((daemon_canon, daemon_identity)) = probe.canonical_exe_and_identity(&daemon_raw)
    else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "cannot verify daemon trusted patmat-rs executable identity",
        )
        .with_stage("auth"));
    };
    if !daemon_identity.is_known() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "cannot verify daemon trusted patmat-rs executable identity",
        )
        .with_stage("auth"));
    }

    // Test-harness allowlist ONLY when compiled with `test-support` AND running in isolated
    // `test_mode`. Production builds NEVER permit any non-`patmat-rs` executable.
    let exe_trusted = {
        let base = peer_canon == daemon_canon && daemon_identity.matches_verified(&peer_identity);
        #[cfg(feature = "test-support")]
        {
            base || (state.paths.test_mode
                && is_test_harness_exe_allowlisted_with(
                    &state.paths.state_dir,
                    state.paths.uid,
                    &peer_canon,
                    peer_identity,
                    probe,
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
    let Some((start_after, _)) = probe.process_start_time_and_ppid(pid_i32) else {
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
    let Some(raw_after) = probe.process_executable_path(pid_i32) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("selftest peer pid {pid} executable disappeared during verification"),
        )
        .with_stage("auth"));
    };
    let Some((canon_after, identity_after)) = probe.canonical_exe_and_identity(&raw_after) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("selftest peer pid {pid} executable became unverifiable"),
        )
        .with_stage("auth"));
    };
    if canon_after != peer_canon || !peer_identity.matches_verified(&identity_after) {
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
        binary_identity: peer_identity,
    })
}

#[cfg(feature = "test-support")]
fn is_test_harness_exe_allowlisted_with<P: SelftestPeerProbe>(
    state_dir: &Path,
    expected_uid: u32,
    peer_canon: &Path,
    peer_identity: ExecutableFileIdentity,
    probe: &mut P,
) -> bool {
    if !peer_identity.is_known() {
        return false;
    }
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
            && probe
                .canonical_exe_and_identity(p)
                .is_some_and(|(canon, identity)| {
                    canon == peer_canon && identity.matches_verified(&peer_identity)
                })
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

    #[cfg(all(test, unix))]
    pub fn with_known_dsh_instances_cap(cap: usize) -> Self {
        Self::with_capacity_inner(cap)
    }

    #[cfg(all(test, unix))]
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
        if peer.pid == 0 || peer.start_time_us == 0 || !peer.binary_identity.is_known() {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "selftest peer lacks verified kernel process or executable identity",
            )
            .with_stage("auth"));
        }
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
        if grant.coordinator != *peer
            || grant.coordinator.start_time_us == 0
            || !grant
                .coordinator
                .binary_identity
                .matches_verified(&peer.binary_identity)
        {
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
        self.collect_inactive_run_bindings_with(now_ms, coordinator_is_alive_same_process)
    }

    fn collect_inactive_run_bindings_with<F>(
        &mut self,
        now_ms: i64,
        mut is_alive: F,
    ) -> Vec<BoundInstanceGrant>
    where
        F: FnMut(&VerifiedSelftestPeer) -> bool,
    {
        let mut stale_ids = Vec::new();
        for (rid, grant) in &self.runs {
            if grant.revoked {
                continue;
            }
            if now_ms >= grant.expires_at_ms || !is_alive(&grant.coordinator) {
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

    #[cfg(all(test, unix))]
    pub(crate) fn tracked_run_count(&self) -> usize {
        self.runs.len()
    }

    #[cfg(all(test, unix))]
    pub(crate) fn known_dsh_instance_count(&self) -> usize {
        self.known_dsh_instances.len()
    }

    #[cfg(all(test, unix))]
    pub(crate) fn pending_dsh_reservations(&self) -> usize {
        self.pending_reservations
    }

    #[cfg(all(test, unix))]
    pub(crate) fn known_dsh_instances_cap(&self) -> usize {
        self.known_dsh_instances_cap
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::Write;
    use std::time::{Duration, UNIX_EPOCH};

    use tempfile::TempDir;

    fn test_uid() -> u32 {
        #[cfg(unix)]
        {
            unsafe { libc::geteuid() }
        }
        #[cfg(windows)]
        {
            patmat::sys_windows::effective_uid()
        }
        #[cfg(not(any(unix, windows)))]
        {
            1000
        }
    }

    fn make_test_daemon_state(test_mode: bool) -> (TempDir, DaemonState) {
        let tmp = TempDir::new().expect("create temp dir");
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        fs::create_dir_all(&state_dir).expect("create state dir");
        fs::create_dir_all(&runtime_dir).expect("create runtime dir");
        let now = now_utc_ms();
        let store = patmat_store::Store::open(&state_dir, now).expect("open store");
        let paths = crate::paths::RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: runtime_dir.join("patmat.sock"),
            state_dir,
            runtime_dir,
            uid: test_uid(),
            test_mode,
        };
        let exec_env = patmat_host::process::HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: None,
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let state = DaemonState::new("d_auth_test".into(), now, paths, store, exec_env);
        (tmp, state)
    }

    fn make_win_id_128(volume_serial: u64, lo: u64, hi: u64) -> ExecutableFileIdentity {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&lo.to_le_bytes());
        bytes[8..].copy_from_slice(&hi.to_le_bytes());
        ExecutableFileIdentity::Windows(
            WindowsFileIdentity::from_file_id_128(volume_serial, bytes)
                .expect("non-zero 128-bit Windows file identity"),
        )
    }

    fn make_win_id_64(volume_serial: u32, lo: u64) -> ExecutableFileIdentity {
        let high_half = (lo >> 32) as u32;
        let low_half = lo as u32;
        ExecutableFileIdentity::Windows(
            WindowsFileIdentity::from_file_index_64(volume_serial, high_half, low_half)
                .expect("non-zero 64-bit Windows file identity"),
        )
    }

    fn make_binding(instance_id: &str) -> DshHostBinding {
        DshHostBinding {
            host: HostKind::Herdr,
            endpoint: "default".into(),
            host_generation: "gen1".into(),
            session_name: "s1".into(),
            workspace_session_id: "ws1".into(),
            pane_id: "w1:p1".into(),
            full_name: "dsh-agent".into(),
            short_label: None,
            role: None,
            doing: None,
            cwd: "/tmp".into(),
            wrapper_pid: 4100,
            wrapper_start_us: 100_000,
            dsh_pid: 4200,
            dsh_start_us: 200_000,
            executable: "/usr/local/bin/dsh".into(),
            profile: "acp".into(),
            transport_gen: 1,
            acp_session_id: "sess1".into(),
            instance_id: instance_id.into(),
            incarnation: DshHostBinding::make_incarnation(1, "sess1", 4200, 200_000),
        }
    }

    fn begin_run_with_binding(
        state: &DaemonState,
        peer: VerifiedSelftestPeer,
        run_id: &str,
        instance_id: &str,
    ) -> (SelftestRunRegistry, SelftestRunBeginResult) {
        let mut reg = SelftestRunRegistry::new();
        let begin = reg
            .begin_run(
                state,
                peer,
                SelftestRunBeginRequest {
                    run_id: run_id.into(),
                    allowed_hosts: vec![HostKind::Herdr],
                    allowed_ops: vec![SelftestOp::DshAudit, SelftestOp::RunEnd],
                    workspace_root: None,
                    allow_existing_auth: false,
                    ttl_secs: Some(60),
                    ttl_ms: None,
                },
            )
            .expect("begin run");
        let binding = make_binding(instance_id);
        let reg_mutex = Mutex::new(reg);
        let reservation = KnownDshInstanceReservation::acquire(&reg_mutex, HostKind::Herdr)
            .expect("reserve slot");
        reservation.commit_bound_instance(Some(run_id), &binding, None);
        let reg = reg_mutex.into_inner().expect("unwrap registry");
        (reg, begin)
    }

    struct MockProbe {
        start_responses: VecDeque<Option<(u64, i32)>>,
        default_start: Option<(u64, i32)>,
        exe_responses: VecDeque<Option<PathBuf>>,
        default_exe: Option<PathBuf>,
        daemon_exe: Option<PathBuf>,
        path_id_queues: HashMap<PathBuf, VecDeque<Option<(PathBuf, ExecutableFileIdentity)>>>,
        path_ids: HashMap<PathBuf, Option<(PathBuf, ExecutableFileIdentity)>>,
        use_real_fs_identity: bool,
    }

    impl MockProbe {
        fn matching(start_us: u64, exe: PathBuf, identity: ExecutableFileIdentity) -> Self {
            let mut path_ids = HashMap::new();
            path_ids.insert(exe.clone(), Some((exe.clone(), identity)));
            Self {
                start_responses: VecDeque::new(),
                default_start: Some((start_us, 1)),
                exe_responses: VecDeque::new(),
                default_exe: Some(exe.clone()),
                daemon_exe: Some(exe),
                path_id_queues: HashMap::new(),
                path_ids,
                use_real_fs_identity: false,
            }
        }
    }

    impl SelftestPeerProbe for MockProbe {
        fn process_start_time_and_ppid(&mut self, _pid: i32) -> Option<(u64, i32)> {
            if let Some(next) = self.start_responses.pop_front() {
                next
            } else {
                self.default_start
            }
        }

        fn process_executable_path(&mut self, _pid: i32) -> Option<PathBuf> {
            if let Some(next) = self.exe_responses.pop_front() {
                next
            } else {
                self.default_exe.clone()
            }
        }

        fn canonical_exe_and_identity(
            &mut self,
            path: &Path,
        ) -> Option<(PathBuf, ExecutableFileIdentity)> {
            if self.use_real_fs_identity {
                return canonical_exe_and_identity(path);
            }
            if let Some(queue) = self.path_id_queues.get_mut(path) {
                if let Some(next) = queue.pop_front() {
                    return next;
                }
            }
            self.path_ids.get(path).cloned().flatten()
        }

        fn daemon_executable_path(&mut self) -> Option<PathBuf> {
            self.daemon_exe.clone()
        }
    }

    /// Mirrors `patmat_host::process::process_start_time_and_ppid`'s Linux `/proc/<pid>/stat`
    /// filtering rules so zombie (`Z`/`X`/`x`) and zero-ticks edge cases run on every host OS.
    fn parse_linux_stat_like_host(raw: &str, clk_tck: u64) -> Option<(u64, i32)> {
        let rparen = raw.rfind(')')?;
        let rest = raw.get(rparen + 1..)?.trim_start();
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 20 {
            return None;
        }
        if matches!(fields[0], "Z" | "X" | "x") {
            return None;
        }
        let ppid = fields[1].parse::<i32>().ok()?;
        let start_ticks = fields[19].parse::<u64>().ok()?;
        if start_ticks == 0 {
            return None;
        }
        let hz = if clk_tck > 0 { clk_tck } else { 100 };
        let start_us = ((u128::from(start_ticks).saturating_mul(1_000_000)) / u128::from(hz))
            .min(u128::from(u64::MAX)) as u64;
        Some((start_us.max(1), ppid))
    }

    fn make_linux_stat_line(
        pid: i32,
        comm: &str,
        state: char,
        ppid: i32,
        start_ticks: u64,
    ) -> String {
        format!(
            "{pid} ({comm}) {state} {ppid} {ppid} {ppid} 0 {ppid} 4194304 0 0 0 0 1 1 0 0 20 0 1 0 {start_ticks} 1000 100\n"
        )
    }

    #[test]
    fn process_exited_is_rejected_in_verify_coordinator_and_registry() {
        let (tmp, state) = make_test_daemon_state(true);
        let exe = tmp.path().join("patmat-rs");
        let id = make_win_id_128(0xABCD_EF01_2345_6789, 10, 20);
        let peer_creds = PeerCreds {
            uid: state.paths.uid,
            gid: 0,
            pid: Some(4242),
        };

        // 1. Exited before pre-check -> AuthDenied.
        let mut exited_pre = MockProbe::matching(500_000, exe.clone(), id);
        exited_pre.default_start = None;
        let err = verify_selftest_peer_with(&state, peer_creds, &mut exited_pre).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);

        // 2. Exited between pre-check and post-check (TOCTOU) -> AuthDenied.
        let mut exited_mid = MockProbe::matching(500_000, exe.clone(), id);
        exited_mid.start_responses.push_back(Some((500_000, 1)));
        exited_mid.start_responses.push_back(None);
        let err = verify_selftest_peer_with(&state, peer_creds, &mut exited_mid).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(err.message.contains("exited during identity verification"));

        // 3. Baseline verification succeeds when live, then coordinator check fails when exited
        //    either before or mid-check, and registry revokes the run + collects its bindings.
        let mut live_probe = MockProbe::matching(500_000, exe.clone(), id);
        let verified = verify_selftest_peer_with(&state, peer_creds, &mut live_probe)
            .expect("live peer must verify");
        assert!(coordinator_is_alive_same_process_with(
            &verified,
            &mut live_probe
        ));

        let mut exited_coord = MockProbe::matching(500_000, exe.clone(), id);
        exited_coord.default_start = None;
        assert!(!coordinator_is_alive_same_process_with(
            &verified,
            &mut exited_coord
        ));

        let mut exited_coord_post = MockProbe::matching(500_000, exe.clone(), id);
        exited_coord_post
            .start_responses
            .push_back(Some((500_000, 1)));
        exited_coord_post.start_responses.push_back(None);
        assert!(!coordinator_is_alive_same_process_with(
            &verified,
            &mut exited_coord_post
        ));

        let (mut reg, _begin) = begin_run_with_binding(&state, verified, "run_exited", "inst_1");
        let evicted = reg.collect_inactive_run_bindings_with(now_utc_ms(), |coord| {
            coordinator_is_alive_same_process_with(coord, &mut exited_coord)
        });
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].instance_id, "inst_1");

        // 4. Real OS exited child process returns None from `process_start_time_and_ppid_verified`.
        #[cfg(unix)]
        let exited_pid = {
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "exit 0"])
                .spawn()
                .expect("spawn short-lived unix child");
            let pid = child.id();
            let _ = child.wait();
            pid
        };
        #[cfg(windows)]
        let exited_pid = {
            let mut child = std::process::Command::new("cmd.exe")
                .args(["/C", "exit", "0"])
                .spawn()
                .expect("spawn short-lived windows child");
            let pid = child.id();
            let _ = child.wait();
            pid
        };
        #[cfg(any(unix, windows))]
        {
            assert_eq!(
                process_start_time_and_ppid_verified(exited_pid as i32),
                None
            );
            let dead_peer = VerifiedSelftestPeer {
                uid: state.paths.uid,
                pid: exited_pid,
                start_time_us: 1,
                canonical_executable: exe,
                binary_identity: id,
            };
            assert!(!coordinator_is_alive_same_process(&dead_peer));
        }
    }

    #[test]
    fn liveness_probe_failure_fails_closed() {
        assert_eq!(process_start_time_and_ppid_verified(0), None);
        assert_eq!(process_start_time_and_ppid_verified(-1), None);

        let (tmp, state) = make_test_daemon_state(true);
        let exe = tmp.path().join("patmat-rs");
        let id = make_win_id_128(0x1111_2222_3333_4444, 7, 8);
        let peer_creds = PeerCreds {
            uid: state.paths.uid,
            gid: 0,
            pid: Some(7777),
        };

        // 1. Out-of-range PID (> i32::MAX) fails closed.
        let mut live_probe = MockProbe::matching(900_000, exe.clone(), id);
        let overflow_creds = PeerCreds {
            uid: state.paths.uid,
            gid: 0,
            pid: Some(u32::MAX),
        };
        assert_eq!(
            verify_selftest_peer_with(&state, overflow_creds, &mut live_probe)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        let verified = verify_selftest_peer_with(&state, peer_creds, &mut live_probe)
            .expect("baseline verify");

        let mut overflow_coord = verified.clone();
        overflow_coord.pid = u32::MAX;
        assert!(!coordinator_is_alive_same_process_with(
            &overflow_coord,
            &mut live_probe
        ));

        // 2. Zero start timestamp from broken liveness probe fails closed on both verify and
        //    coordinator liveness checks.
        let mut zero_start = MockProbe::matching(0, exe.clone(), id);
        let err = verify_selftest_peer_with(&state, peer_creds, &mut zero_start).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(err.message.contains("invalid kernel process start time"));
        assert!(!coordinator_is_alive_same_process_with(
            &verified,
            &mut zero_start
        ));

        let mut zero_coord = verified.clone();
        zero_coord.start_time_us = 0;
        assert!(!coordinator_is_alive_same_process_with(
            &zero_coord,
            &mut zero_start
        ));

        // 3. Executable path probe failure (pre-check and post-check) fails closed.
        let mut exe_fail_pre = MockProbe::matching(900_000, exe.clone(), id);
        exe_fail_pre.default_exe = None;
        assert_eq!(
            verify_selftest_peer_with(&state, peer_creds, &mut exe_fail_pre)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        assert!(!coordinator_is_alive_same_process_with(
            &verified,
            &mut exe_fail_pre
        ));

        let mut exe_fail_post = MockProbe::matching(900_000, exe.clone(), id);
        exe_fail_post.exe_responses.push_back(Some(exe));
        exe_fail_post.exe_responses.push_back(None);
        let err = verify_selftest_peer_with(&state, peer_creds, &mut exe_fail_post).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(err.message.contains("disappeared during verification"));
    }

    #[test]
    fn pid_reuse_start_time_mismatch_is_rejected() {
        let (tmp, state) = make_test_daemon_state(true);
        let exe = tmp.path().join("patmat-rs");
        let id = make_win_id_128(0x5555_6666_7777_8888, 99, 100);
        let peer_creds = PeerCreds {
            uid: state.paths.uid,
            gid: 0,
            pid: Some(5555),
        };

        // 1. PID reused between pre-check and post-check in `verify_selftest_peer_with`.
        let mut reused_mid = MockProbe::matching(1_000_000, exe.clone(), id);
        reused_mid.start_responses.push_back(Some((1_000_000, 1)));
        reused_mid.start_responses.push_back(Some((2_000_000, 1)));
        let err = verify_selftest_peer_with(&state, peer_creds, &mut reused_mid).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(err.message.contains("PID reuse"));

        // 2. Baseline verify succeeds with original start time.
        let mut live_probe = MockProbe::matching(1_000_000, exe.clone(), id);
        let verified =
            verify_selftest_peer_with(&state, peer_creds, &mut live_probe).expect("verify peer");

        // 3. Coordinator liveness check rejects PID reuse on both pre-check and post-check.
        let mut reused_pre = MockProbe::matching(2_000_000, exe.clone(), id);
        assert!(!coordinator_is_alive_same_process_with(
            &verified,
            &mut reused_pre
        ));

        let mut reused_post = MockProbe::matching(1_000_000, exe, id);
        reused_post.start_responses.push_back(Some((1_000_000, 1)));
        reused_post.start_responses.push_back(Some((2_000_000, 1)));
        assert!(!coordinator_is_alive_same_process_with(
            &verified,
            &mut reused_post
        ));

        // 4. `authorize_op` rejects same PID + exe + token when start_time_us differs.
        let (mut reg, begin) =
            begin_run_with_binding(&state, verified.clone(), "run_pid_reuse", "inst_reuse");
        let mut recycled_peer = verified;
        recycled_peer.start_time_us = 2_000_000;
        let auth_err = reg
            .authorize_op(
                Some(&begin.run_id),
                Some(&begin.auth_token),
                &recycled_peer,
                SelftestOp::DshAudit,
                now_utc_ms(),
            )
            .unwrap_err();
        assert_eq!(auth_err.code, ErrorCode::AuthDenied);

        // 5. `collect_inactive_run_bindings_with` revokes the run on PID reuse.
        let evicted = reg.collect_inactive_run_bindings_with(now_utc_ms(), |coord| {
            coordinator_is_alive_same_process_with(coord, &mut reused_pre)
        });
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].instance_id, "inst_reuse");
    }

    #[test]
    fn linux_zombie_dead_states_and_zero_ticks_are_rejected() {
        let (tmp, state) = make_test_daemon_state(true);
        let exe = tmp.path().join("patmat-rs");
        let id = ExecutableFileIdentity::Unix { dev: 42, ino: 4242 };
        let peer_creds = PeerCreds {
            uid: state.paths.uid,
            gid: 0,
            pid: Some(6161),
        };

        // Verify live sleeping/running processes parse to positive microseconds (and match
        // `sys_linux` on Unix targets).
        for live_state in ['S', 'R'] {
            let line = make_linux_stat_line(6161, "patmat (rs)", live_state, 1200, 12_345);
            let parsed = parse_linux_stat_like_host(&line, 100);
            assert_eq!(parsed, Some((123_450_000, 1200)));
            #[cfg(unix)]
            {
                let sl = crate::sys_linux::parse_proc_stat(&line).expect("sys_linux parse");
                assert!(!sl.is_zombie_or_dead());
                assert_eq!(
                    crate::sys_linux::ticks_to_us(sl.start_time_ticks, 100),
                    Some(123_450_000)
                );
            }
        }

        let live_parsed = parse_linux_stat_like_host(
            &make_linux_stat_line(6161, "patmat-rs", 'S', 1200, 12_345),
            100,
        )
        .expect("live linux stat");
        let mut live_probe = MockProbe::matching(live_parsed.0, exe.clone(), id);
        let verified = verify_selftest_peer_with(&state, peer_creds, &mut live_probe)
            .expect("live linux peer verifies");

        // Zombie ('Z') and dead ('X', 'x') states MUST be rejected in pre-check, post-check
        // TOCTOU, and coordinator liveness verification.
        for bad_state in ['Z', 'X', 'x'] {
            let line = make_linux_stat_line(6161, "patmat-rs", bad_state, 1200, 12_345);
            let probe_out = parse_linux_stat_like_host(&line, 100);
            assert_eq!(
                probe_out, None,
                "Linux state '{bad_state}' must be filtered out"
            );
            #[cfg(unix)]
            {
                let sl = crate::sys_linux::parse_proc_stat(&line).expect("sys_linux parse");
                assert!(sl.is_zombie_or_dead());
            }

            let mut bad_probe = MockProbe::matching(live_parsed.0, exe.clone(), id);
            bad_probe.default_start = probe_out;
            assert_eq!(
                verify_selftest_peer_with(&state, peer_creds, &mut bad_probe)
                    .unwrap_err()
                    .code,
                ErrorCode::AuthDenied
            );
            assert!(!coordinator_is_alive_same_process_with(
                &verified,
                &mut bad_probe
            ));

            // Transitions from live 'S' to zombie/dead between pre-check and post-check.
            let mut toctou_probe = MockProbe::matching(live_parsed.0, exe.clone(), id);
            toctou_probe.start_responses.push_back(Some(live_parsed));
            toctou_probe.start_responses.push_back(probe_out);
            assert_eq!(
                verify_selftest_peer_with(&state, peer_creds, &mut toctou_probe)
                    .unwrap_err()
                    .code,
                ErrorCode::AuthDenied
            );
        }

        // Zero starttime ticks MUST be rejected even for an otherwise live ('S') state.
        let zero_ticks_line = make_linux_stat_line(6161, "patmat-rs", 'S', 1200, 0);
        let zero_out = parse_linux_stat_like_host(&zero_ticks_line, 100);
        assert_eq!(zero_out, None, "zero start_ticks must be rejected");
        #[cfg(unix)]
        {
            let sl = crate::sys_linux::parse_proc_stat(&zero_ticks_line).expect("sys_linux parse");
            assert_eq!(
                crate::sys_linux::ticks_to_us(sl.start_time_ticks, 100),
                None
            );
        }
        let mut zero_probe = MockProbe::matching(live_parsed.0, exe, id);
        zero_probe.default_start = zero_out;
        assert_eq!(
            verify_selftest_peer_with(&state, peer_creds, &mut zero_probe)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        assert!(!coordinator_is_alive_same_process_with(
            &verified,
            &mut zero_probe
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_native_zombie_process_is_rejected_by_verified_probe() {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn short-lived linux child");
        let pid = child.id() as i32;
        let stat_path = format!("/proc/{pid}/stat");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut saw_zombie = false;
        while std::time::Instant::now() < deadline {
            if let Ok(raw) = fs::read_to_string(&stat_path) {
                if let Ok(parsed) = crate::sys_linux::parse_proc_stat(&raw) {
                    if parsed.state == 'Z' {
                        saw_zombie = true;
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let probe_result = process_start_time_and_ppid_verified(pid);
        let _ = child.wait();
        assert!(
            saw_zombie,
            "child pid {pid} should reach zombie state before reap"
        );
        assert_eq!(
            probe_result, None,
            "process_start_time_and_ppid_verified must reject Linux zombie process"
        );
    }

    #[test]
    fn same_size_same_mtime_different_executable_is_rejected() {
        let (tmp, state) = make_test_daemon_state(true);
        let exe_a = tmp.path().join("patmat-rs-a");
        let exe_b = tmp.path().join("patmat-rs-b");
        let fixed_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let payload = b"same-length-binary-payload-v1";

        for path in [&exe_a, &exe_b] {
            let mut f = fs::File::create(path).expect("create fake executable");
            f.write_all(payload).expect("write payload");
            f.flush().expect("flush payload");
            f.set_modified(fixed_mtime).expect("set fixed mtime");
        }

        // Confirm identical file length AND identical mtime on disk.
        let meta_a = fs::metadata(&exe_a).expect("metadata a");
        let meta_b = fs::metadata(&exe_b).expect("metadata b");
        assert_eq!(meta_a.len(), meta_b.len());
        assert_eq!(
            meta_a.modified().expect("mtime a"),
            meta_b.modified().expect("mtime b")
        );

        let (canon_a, id_a) = canonical_exe_and_identity(&exe_a).expect("real identity for exe_a");
        let (canon_b, id_b) = canonical_exe_and_identity(&exe_b).expect("real identity for exe_b");
        assert_ne!(canon_a, canon_b);
        assert_ne!(id_a, id_b);
        assert!(!id_a.matches_verified(&id_b));

        #[cfg(unix)]
        {
            assert!(matches!(id_a, ExecutableFileIdentity::Unix { .. }));
            assert!(matches!(id_b, ExecutableFileIdentity::Unix { .. }));
        }
        #[cfg(windows)]
        {
            assert!(matches!(id_a, ExecutableFileIdentity::Windows(_)));
            assert!(matches!(id_b, ExecutableFileIdentity::Windows(_)));
        }

        let peer_creds = PeerCreds {
            uid: state.paths.uid,
            gid: 0,
            pid: Some(8181),
        };

        // 1. Peer running `exe_b` against daemon `exe_a` is rejected.
        let mut real_fs_mismatch = MockProbe {
            start_responses: VecDeque::new(),
            default_start: Some((700_000, 1)),
            exe_responses: VecDeque::new(),
            default_exe: Some(exe_b.clone()),
            daemon_exe: Some(exe_a.clone()),
            path_id_queues: HashMap::new(),
            path_ids: HashMap::new(),
            use_real_fs_identity: true,
        };
        assert_eq!(
            verify_selftest_peer_with(&state, peer_creds, &mut real_fs_mismatch)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 2. Verify `exe_a` succeeds, then replace `exe_a` IN PLACE with `exe_b` (SAME canonical
        //    path, SAME size, SAME mtime, DIFFERENT kernel file object!) -> coordinator check
        //    MUST return false!
        let mut real_fs_match = MockProbe {
            start_responses: VecDeque::new(),
            default_start: Some((700_000, 1)),
            exe_responses: VecDeque::new(),
            default_exe: Some(exe_a.clone()),
            daemon_exe: Some(exe_a.clone()),
            path_id_queues: HashMap::new(),
            path_ids: HashMap::new(),
            use_real_fs_identity: true,
        };
        let verified_a = verify_selftest_peer_with(&state, peer_creds, &mut real_fs_match)
            .expect("exe_a verifies");
        assert!(coordinator_is_alive_same_process_with(
            &verified_a,
            &mut real_fs_match
        ));

        #[cfg(windows)]
        fs::remove_file(&exe_a).expect("remove exe_a before rename on Windows");
        fs::rename(&exe_b, &exe_a).expect("replace exe_a in-place with exe_b");

        let (canon_replaced, id_replaced) =
            canonical_exe_and_identity(&exe_a).expect("replaced identity");
        assert_eq!(canon_replaced, canon_a);
        assert_eq!(id_replaced, id_b);
        assert_ne!(id_replaced, id_a);
        assert!(
            !coordinator_is_alive_same_process_with(&verified_a, &mut real_fs_match),
            "in-place replacement with same-size same-mtime file must invalidate coordinator"
        );

        // 3. Windows identity seam check on all hosts: same canonical path / same size / same
        //    mtime with different volume serial or ID kind (`FileId128` vs `FileIndex64` sharing
        //    identical numeric volume serial and low 64 bits) MUST be rejected.
        let same_path = tmp.path().join("patmat-rs.exe");
        let win_128 = make_win_id_128(0x1234_5678, 0x0000_0003_0000_0004, 0);
        let win_64_same_lo = make_win_id_64(0x1234_5678, 0x0000_0003_0000_0004);
        let win_128_other_vol = make_win_id_128(0x8765_4321, 0x0000_0003_0000_0004, 0);
        assert!(!win_128.matches_verified(&win_64_same_lo));
        assert!(!win_128.matches_verified(&win_128_other_vol));

        for swapped in [win_64_same_lo, win_128_other_vol] {
            let mut probe = MockProbe::matching(700_000, same_path.clone(), win_128);
            probe.path_id_queues.insert(
                same_path.clone(),
                VecDeque::from([
                    Some((same_path.clone(), win_128)),
                    Some((same_path.clone(), win_128)),
                    Some((same_path.clone(), swapped)),
                ]),
            );
            let err = verify_selftest_peer_with(&state, peer_creds, &mut probe).unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert!(
                err.message
                    .contains("executable changed during verification")
            );
        }
    }

    #[test]
    fn windows_128bit_file_id_high_bits_mismatch_is_rejected() {
        let (tmp, state) = make_test_daemon_state(true);
        let exe = tmp.path().join("patmat-rs.exe");
        let vol = 0x1122_3344_5566_7788u64;
        let lo = 0x0102_0304_0506_0708u64;
        let id_hi_1 = make_win_id_128(vol, lo, 0x0000_0000_0000_0001);
        let id_hi_2 = make_win_id_128(vol, lo, 0x0000_0000_0000_0002);

        assert_ne!(id_hi_1, id_hi_2);
        assert!(id_hi_1.matches_verified(&id_hi_1));
        assert!(!id_hi_1.matches_verified(&id_hi_2));

        let peer_creds = PeerCreds {
            uid: state.paths.uid,
            gid: 0,
            pid: Some(9191),
        };

        // 1. Exact matching 128-bit identity (including high bits) succeeds.
        let mut match_probe = MockProbe::matching(800_000, exe.clone(), id_hi_1);
        let verified = verify_selftest_peer_with(&state, peer_creds, &mut match_probe)
            .expect("matching 128-bit identity must succeed");
        assert_eq!(verified.binary_identity, id_hi_1);
        assert!(coordinator_is_alive_same_process_with(
            &verified,
            &mut match_probe
        ));

        // 2. Peer differs from daemon ONLY in the high 64 bits of the 128-bit file ID -> reject.
        let mut mismatch_daemon = MockProbe::matching(800_000, exe.clone(), id_hi_1);
        mismatch_daemon.path_id_queues.insert(
            exe.clone(),
            VecDeque::from([
                Some((exe.clone(), id_hi_2)), // peer
                Some((exe.clone(), id_hi_1)), // daemon
            ]),
        );
        let err = verify_selftest_peer_with(&state, peer_creds, &mut mismatch_daemon).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(
            err.message
                .contains("not the trusted patmat-rs coordinator binary")
        );

        // 3. Post-check TOCTOU swap changing ONLY the high 64 bits -> reject.
        let mut toctou_hi = MockProbe::matching(800_000, exe.clone(), id_hi_1);
        toctou_hi.path_id_queues.insert(
            exe.clone(),
            VecDeque::from([
                Some((exe.clone(), id_hi_1)), // peer pre-check
                Some((exe.clone(), id_hi_1)), // daemon
                Some((exe.clone(), id_hi_2)), // peer post-check
            ]),
        );
        let err = verify_selftest_peer_with(&state, peer_creds, &mut toctou_hi).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(
            err.message
                .contains("executable changed during verification")
        );

        // 4. Coordinator liveness check rejects high-bit change at the same path.
        let mut live_hi_2 = MockProbe::matching(800_000, exe, id_hi_2);
        assert!(!coordinator_is_alive_same_process_with(
            &verified,
            &mut live_hi_2
        ));

        // 5. `authorize_op` and `collect_inactive_run_bindings_with` reject high-bit mismatch.
        let (mut reg, begin) =
            begin_run_with_binding(&state, verified.clone(), "run_hi_bits", "inst_hi");
        let mut peer_hi_2 = verified;
        peer_hi_2.binary_identity = id_hi_2;
        assert_eq!(
            reg.authorize_op(
                Some(&begin.run_id),
                Some(&begin.auth_token),
                &peer_hi_2,
                SelftestOp::DshAudit,
                now_utc_ms(),
            )
            .unwrap_err()
            .code,
            ErrorCode::AuthDenied
        );
        let evicted = reg.collect_inactive_run_bindings_with(now_utc_ms(), |coord| {
            coordinator_is_alive_same_process_with(coord, &mut live_hi_2)
        });
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].instance_id, "inst_hi");
    }

    #[test]
    fn unknown_and_malformed_identities_fail_closed() {
        let (tmp, state) = make_test_daemon_state(true);
        let exe = tmp.path().join("patmat-rs");
        let valid_id = make_win_id_128(0xAAAA_BBBB_CCCC_DDDD, 1, 2);
        let peer_creds = PeerCreds {
            uid: state.paths.uid,
            gid: 0,
            pid: Some(3131),
        };

        let invalid_identities = [
            ExecutableFileIdentity::Unknown,
            ExecutableFileIdentity::Unix { dev: 0, ino: 0 },
            ExecutableFileIdentity::Unix { dev: 7, ino: 0 },
            ExecutableFileIdentity::Windows(WindowsFileIdentity {
                kind: WindowsFileIdKind::FileId128,
                volume_serial: 0,
                file_id_lo: 0,
                file_id_hi: 0,
            }),
            ExecutableFileIdentity::Windows(WindowsFileIdentity {
                kind: WindowsFileIdKind::FileIndex64,
                volume_serial: 0,
                file_id_lo: 0,
                file_id_hi: 0,
            }),
            ExecutableFileIdentity::Windows(WindowsFileIdentity {
                kind: WindowsFileIdKind::FileIndex64,
                volume_serial: 1,
                file_id_lo: 1,
                file_id_hi: 1,
            }),
            ExecutableFileIdentity::Windows(WindowsFileIdentity {
                kind: WindowsFileIdKind::FileIndex64,
                volume_serial: u64::from(u32::MAX) + 1,
                file_id_lo: 1,
                file_id_hi: 0,
            }),
        ];

        let mut valid_probe = MockProbe::matching(600_000, exe.clone(), valid_id);
        let verified_valid =
            verify_selftest_peer_with(&state, peer_creds, &mut valid_probe).expect("valid peer");

        for bad_id in invalid_identities {
            assert!(
                !bad_id.is_known(),
                "{bad_id:?} must not be treated as known"
            );
            assert!(
                !bad_id.matches_verified(&bad_id),
                "identical unknown/malformed identities must never match: {bad_id:?}"
            );

            // Both peer and daemon reporting `bad_id` MUST still fail closed!
            let mut both_bad = MockProbe::matching(600_000, exe.clone(), bad_id);
            assert_eq!(
                verify_selftest_peer_with(&state, peer_creds, &mut both_bad)
                    .unwrap_err()
                    .code,
                ErrorCode::AuthDenied
            );

            // Only daemon reporting `bad_id` fails closed.
            let mut daemon_bad = MockProbe::matching(600_000, exe.clone(), valid_id);
            daemon_bad.path_id_queues.insert(
                exe.clone(),
                VecDeque::from([Some((exe.clone(), valid_id)), Some((exe.clone(), bad_id))]),
            );
            assert_eq!(
                verify_selftest_peer_with(&state, peer_creds, &mut daemon_bad)
                    .unwrap_err()
                    .code,
                ErrorCode::AuthDenied
            );

            // Post-check turning into `bad_id` fails closed.
            let mut post_bad = MockProbe::matching(600_000, exe.clone(), valid_id);
            post_bad.path_id_queues.insert(
                exe.clone(),
                VecDeque::from([
                    Some((exe.clone(), valid_id)),
                    Some((exe.clone(), valid_id)),
                    Some((exe.clone(), bad_id)),
                ]),
            );
            assert_eq!(
                verify_selftest_peer_with(&state, peer_creds, &mut post_bad)
                    .unwrap_err()
                    .code,
                ErrorCode::AuthDenied
            );

            // Coordinator check fails closed whether stored coord or live probe is `bad_id`.
            let bad_coord = VerifiedSelftestPeer {
                uid: state.paths.uid,
                pid: 3131,
                start_time_us: 600_000,
                canonical_executable: exe.clone(),
                binary_identity: bad_id,
            };
            assert!(!coordinator_is_alive_same_process_with(
                &bad_coord,
                &mut both_bad
            ));
            assert!(!coordinator_is_alive_same_process_with(
                &verified_valid,
                &mut both_bad
            ));

            // `begin_run` refuses to mint a grant for an unknown/malformed peer identity.
            let mut reg = SelftestRunRegistry::new();
            assert_eq!(
                reg.begin_run(
                    &state,
                    bad_coord,
                    SelftestRunBeginRequest {
                        run_id: "run_bad_id".into(),
                        allowed_hosts: vec![HostKind::Herdr],
                        allowed_ops: vec![SelftestOp::DshAudit],
                        workspace_root: None,
                        allow_existing_auth: false,
                        ttl_secs: Some(60),
                        ttl_ms: None,
                    },
                )
                .unwrap_err()
                .code,
                ErrorCode::AuthDenied
            );
        }

        // Unresolvable identity (`None` from identity resolver) fails closed on pre-check,
        // daemon check, post-check, and coordinator liveness check.
        let mut none_probe = MockProbe::matching(600_000, exe.clone(), valid_id);
        none_probe.path_ids.insert(exe.clone(), None);
        assert_eq!(
            verify_selftest_peer_with(&state, peer_creds, &mut none_probe)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        assert!(!coordinator_is_alive_same_process_with(
            &verified_valid,
            &mut none_probe
        ));

        let mut post_none = MockProbe::matching(600_000, exe.clone(), valid_id);
        post_none.path_id_queues.insert(
            exe.clone(),
            VecDeque::from([
                Some((exe.clone(), valid_id)),
                Some((exe.clone(), valid_id)),
                None,
            ]),
        );
        assert_eq!(
            verify_selftest_peer_with(&state, peer_creds, &mut post_none)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // Real filesystem: directory and nonexistent path fail closed (`None`).
        assert_eq!(canonical_exe_and_identity(tmp.path()), None);
        assert_eq!(
            canonical_exe_and_identity(&tmp.path().join("does-not-exist")),
            None
        );
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn test_allowlist_verifies_full_windows_identity_high_bits_and_rejects_unknown() {
        let (tmp, state) = make_test_daemon_state(true);
        let daemon_exe = tmp.path().join("patmat-rs.exe");
        let harness_exe = tmp.path().join("test-harness.exe");

        let policy_path = state.paths.state_dir.join("test_selftest_policy.json");
        fs::write(
            &policy_path,
            serde_json::json!({
                "allowed_executables": [harness_exe.to_string_lossy()],
            })
            .to_string(),
        )
        .expect("write test_selftest_policy.json");
        #[cfg(unix)]
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).expect("chmod policy");
        #[cfg(windows)]
        patmat::sys_windows::apply_owner_only_dacl(&policy_path).expect("harden policy dacl");

        let daemon_id = make_win_id_128(0x1000_0000_0000_0001, 10, 1);
        let harness_id_hi_1 = make_win_id_128(0x2000_0000_0000_0002, 20, 1);
        let harness_id_hi_2 = make_win_id_128(0x2000_0000_0000_0002, 20, 2);
        let harness_id_64_same_lo = make_win_id_64(0x2000_0002, 20);
        let harness_id_128_same_lo = make_win_id_128(0x2000_0002, 20, 0);

        let peer_creds = PeerCreds {
            uid: state.paths.uid,
            gid: 0,
            pid: Some(4545),
        };

        // 1. Allowlisted harness with exact matching 128-bit identity succeeds in `test_mode`.
        let mut ok_probe = MockProbe::matching(555_000, daemon_exe.clone(), daemon_id);
        ok_probe.default_exe = Some(harness_exe.clone());
        ok_probe.path_ids.insert(
            harness_exe.clone(),
            Some((harness_exe.clone(), harness_id_hi_1)),
        );
        let verified = verify_selftest_peer_with(&state, peer_creds, &mut ok_probe)
            .expect("allowlisted harness with matching full WindowsFileIdentity must verify");
        assert_eq!(verified.canonical_executable, harness_exe);
        assert_eq!(verified.binary_identity, harness_id_hi_1);

        // 2. Outside `test_mode`, the allowlist MUST NEVER be consulted.
        let (_tmp_prod, prod_state) = make_test_daemon_state(false);
        assert_eq!(
            verify_selftest_peer_with(&prod_state, peer_creds, &mut ok_probe)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 3. Peer differs from allowlisted file ONLY in the high 64 bits -> rejected.
        let mut hi_mismatch = MockProbe::matching(555_000, daemon_exe.clone(), daemon_id);
        hi_mismatch.default_exe = Some(harness_exe.clone());
        hi_mismatch.path_id_queues.insert(
            harness_exe.clone(),
            VecDeque::from([
                Some((harness_exe.clone(), harness_id_hi_2)), // peer
                Some((harness_exe.clone(), harness_id_hi_1)), // allowlist entry
            ]),
        );
        assert_eq!(
            verify_selftest_peer_with(&state, peer_creds, &mut hi_mismatch)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 4. Peer `FileId128` vs allowlist `FileIndex64` with same numeric volume/lo -> rejected.
        let mut kind_mismatch = MockProbe::matching(555_000, daemon_exe.clone(), daemon_id);
        kind_mismatch.default_exe = Some(harness_exe.clone());
        kind_mismatch.path_id_queues.insert(
            harness_exe.clone(),
            VecDeque::from([
                Some((harness_exe.clone(), harness_id_128_same_lo)), // peer
                Some((harness_exe.clone(), harness_id_64_same_lo)),  // allowlist entry
            ]),
        );
        assert_eq!(
            verify_selftest_peer_with(&state, peer_creds, &mut kind_mismatch)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 5. Post-check TOCTOU swap of allowlisted harness's high 64 bits -> rejected.
        let mut post_swap = MockProbe::matching(555_000, daemon_exe.clone(), daemon_id);
        post_swap.default_exe = Some(harness_exe.clone());
        post_swap.path_id_queues.insert(
            harness_exe.clone(),
            VecDeque::from([
                Some((harness_exe.clone(), harness_id_hi_1)), // peer pre-check
                Some((harness_exe.clone(), harness_id_hi_1)), // allowlist entry
                Some((harness_exe.clone(), harness_id_hi_2)), // peer post-check
            ]),
        );
        assert_eq!(
            verify_selftest_peer_with(&state, peer_creds, &mut post_swap)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 6. Unknown identity in allowlist entry or peer -> rejected fail-closed.
        let mut unknown_allowlist = MockProbe::matching(555_000, daemon_exe, daemon_id);
        unknown_allowlist.default_exe = Some(harness_exe.clone());
        unknown_allowlist.path_id_queues.insert(
            harness_exe.clone(),
            VecDeque::from([
                Some((harness_exe.clone(), harness_id_hi_1)),
                Some((harness_exe.clone(), ExecutableFileIdentity::Unknown)),
            ]),
        );
        assert_eq!(
            verify_selftest_peer_with(&state, peer_creds, &mut unknown_allowlist)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        assert!(!is_test_harness_exe_allowlisted_with(
            &state.paths.state_dir,
            state.paths.uid,
            &harness_exe,
            ExecutableFileIdentity::Unknown,
            &mut unknown_allowlist,
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_native_verified_probe_and_executable_identity_end_to_end() {
        let (_tmp, state) = make_test_daemon_state(true);
        let my_pid = std::process::id();
        let (start_us, _ppid) = process_start_time_and_ppid_verified(my_pid as i32)
            .expect("current live Windows process must report microsecond start time");
        assert!(start_us > 0);

        let my_exe = std::env::current_exe().expect("current_exe");
        let (canon, identity) =
            canonical_exe_and_identity(&my_exe).expect("current Windows executable identity");
        assert!(canon.is_absolute());
        assert!(matches!(identity, ExecutableFileIdentity::Windows(_)));
        assert!(identity.is_known());

        let verified = verify_selftest_peer(
            &state,
            PeerCreds {
                uid: state.paths.uid,
                gid: state.paths.uid,
                pid: Some(my_pid),
            },
        )
        .expect("current Windows process must verify against itself");
        assert_eq!(verified.binary_identity, identity);
        assert!(coordinator_is_alive_same_process(&verified));
    }
}
