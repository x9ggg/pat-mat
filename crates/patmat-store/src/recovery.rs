//! Live & strictly read-only active-work inventory for uninstall protection, plus atomic
//! post-reinstall queue-resume eligibility filtering (Phase 3 Issue #46; ADR 0008, ADR 0009).
//!
//! Guarantees:
//! - Strictly redacted: NEVER reads prompt bodies, reply bodies, rendered envelopes, or screen
//!   text; surfaces ONLY IDs, categories, target addresses, and redacted status summaries.
//! - Strictly zero-write read-only inspection (`docs/privacy-and-retention.md` §5; ADR 0009;
//!   FIX-22): ALL read-only paths (no WAL, empty WAL, valid WAL, degraded stale-WAL display, and
//!   offline recovery eligibility preview) open `state.sqlite3` and `state.sqlite3-wal` strictly
//!   read-only without following symlinks or Windows reparse points (`O_NOFOLLOW` on Unix;
//!   `open_regular_file_no_reparse` on Windows), verify file object identity/size/mtime before,
//!   during, and after reading to catch same-size same-mtime swaps and concurrent mutations,
//!   overlay valid committed WAL frames purely in RAM, and query via
//!   `sqlite3_deserialize(..., SQLITE_DESERIALIZE_READONLY)` — NEVER reopening paths via SQLite
//!   URIs and performing ZERO filesystem writes or `-shm` creation in `state_dir`, `PATMAT_HOME`,
//!   or `TMPDIR`/`/tmp`!
//! - Queue-resume eligibility confirmation NEVER unpauses or bypasses `delivery_unknown` items:
//!   only confirmed-unsent eligible queued items on live unpaused targets are eligible to resume.

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::fs;
#[cfg(any(unix, windows))]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::SystemTime;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::queue::parse_management_client_auth_scope;
use patmat_core::service::{UninstallWorkCategory, UninstallWorkItem, UninstallWorkSummary};
use patmat_core::windows_file_identity::WindowsFileIdentity;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::notifications::{
    NOTIFICATION_JOBS_SCHEMA_VERSION, NotificationJobCasKey, NotificationKind,
    count_pending_notification_jobs_in_conn, max_notification_job_seq_in_conn,
    skip_pending_notification_job_in_tx,
};
use crate::queue::{
    DeliveryQueueItem, QueueCancelMode, check_management_auth_active_in_tx, decode_queue_item_row,
    queue_fifo_order_by, queue_item_select_cols, terminate_queued_items_for_ended_target_in_tx,
    transition_queued_item_terminal_in_tx,
};
use crate::{Store, retention_days_to_ms, store_err, table_exists_ro, wal_sidecar_path};

const MAX_WAL_SNAP_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SQLITE_WAL_MAGIC_LE: u32 = 0x377f_0682;
const SQLITE_WAL_MAGIC_BE: u32 = 0x377f_0683;
const SQLITE_WAL_FORMAT_VERSION: u32 = 3_007_000;
const SQLITE_WAL_HEADER_BYTES: usize = 32;
const SQLITE_WAL_FRAME_HEADER_BYTES: usize = 24;

/// Snapshot of live/persisted running, queued, and `delivery_unknown` work for uninstall impact
/// checks and pre-reinstall queue/notification gate arming (FIX-05 × FIX-10).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveWorkSnapshot {
    pub summary: UninstallWorkSummary,
    pub max_queue_seq: Option<i64>,
    /// Monotonic `COALESCE(MAX(seq), 0)` upper bound over `notification_jobs` captured ONLY on
    /// complete, verified snapshots (`Some(0)` when empty or pre-v6 table absent; `None` on
    /// absent DB, unreadable DB, or degraded stale-WAL fallback so callers fail closed).
    pub max_notification_seq: Option<i64>,
    /// Best-effort count of currently `pending` v6 `notification_jobs` observed in this snapshot
    /// (`0` when absent, unreadable, or pre-v6).
    pub pending_notification_count: usize,
    pub db_exists: bool,
    pub db_readable: bool,
    pub warning: Option<String>,
}

/// Atomic eligibility result produced when the user explicitly confirms resuming an old queue
/// after uninstall/reinstall (`patmat daemon resume-queue --confirm`, #46 AC3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueResumeEligibility {
    /// Confirmed-unsent queued items on live unpaused targets that MAY now resume in FIFO order.
    pub eligible_queued_ids: Vec<String>,
    /// Distinct live unpaused `target_instance_id`s to nudge after confirming the gate.
    pub eligible_target_ids: Vec<String>,
    /// Queued management items cancelled because their authorization was revoked before resume.
    pub excluded_revoked_ids: Vec<String>,
    /// Queued items terminated (`ended_target_gone`) because their target exited before resume.
    pub excluded_ended_ids: Vec<String>,
    /// Unresolved `delivery_unknown` items that MUST remain isolated & paused for `resolve_delivery`.
    pub isolated_delivery_unknown_ids: Vec<String>,
}

/// Eligibility breakdown for gated `pending` v6 `notification_jobs` under
/// `paused_notification_cutoff` (independent of `delivery_queue.seq`; FIX-05 × FIX-10).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationResumeEligibility {
    /// Gated `pending` notification job `seq`s targeting live, unpaused instances that MAY be
    /// re-verified and delivered once the user confirms resume.
    pub eligible_job_seqs: Vec<i64>,
    /// Distinct live, unpaused `target_instance_id`s to nudge after confirming resume.
    pub eligible_target_ids: Vec<String>,
    /// Gated `pending` notification job `seq`s targeting already-ended instances (`skipped` /
    /// `stale_instance` on prepare; NEVER redirected).
    pub excluded_ended_job_seqs: Vec<i64>,
    /// Gated `pending` notification job `seq`s targeting instances paused in
    /// `target_queue_states` (e.g. unresolved `delivery_unknown`); MUST stay `pending`.
    pub paused_target_job_seqs: Vec<i64>,
}

/// Combined strictly read-only resume eligibility snapshot covering both `delivery_queue` and
/// `notification_jobs` under independent cutoffs (shared by online daemon preview and offline CLI
/// `patmat daemon resume-queue --dry-run`; FIX-22 / FIX-29).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResumeEligibilitySnapshot {
    pub queue: QueueResumeEligibility,
    pub notifications: NotificationResumeEligibility,
    /// Independent `COALESCE(MAX(seq), 0)` upper bound over `delivery_queue` captured on a
    /// complete verified snapshot (`Some(0)` when empty or pre-v3; `None` when DB is absent).
    pub max_queue_seq: Option<i64>,
    /// Independent `COALESCE(MAX(seq), 0)` upper bound over `notification_jobs` captured on a
    /// complete verified snapshot (`Some(0)` when empty or pre-v6; `None` when DB is absent).
    pub max_notification_seq: Option<i64>,
    pub db_exists: bool,
    pub db_readable: bool,
    pub source: String,
}

impl ResumeEligibilitySnapshot {
    /// Distinct live, unpaused target instance IDs eligible to resume across both
    /// `delivery_queue` and `notification_jobs` (preserving queue-first order).
    pub fn merged_eligible_target_ids(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(
            self.queue
                .eligible_target_ids
                .len()
                .saturating_add(self.notifications.eligible_target_ids.len()),
        );
        let mut seen = HashSet::new();
        for target in self
            .queue
            .eligible_target_ids
            .iter()
            .chain(self.notifications.eligible_target_ids.iter())
        {
            if seen.insert(target.clone()) {
                out.push(target.clone());
            }
        }
        out
    }
}

fn effective_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        1
    }
}

/// Stable kernel object identifier for detecting same-size, same-mtime file swaps across
/// pre-probe, handle read, and post-probe checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnapshotObjectId {
    #[cfg_attr(not(unix), allow(dead_code))]
    Unix { dev: u64, ino: u64 },
    #[cfg_attr(not(windows), allow(dead_code))]
    Windows(WindowsFileIdentity),
}

/// File identity + size + timestamp signature compared before, during, and after reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStatSignature {
    object_id: SnapshotObjectId,
    len: u64,
    mtime: Option<SystemTime>,
    ctime: Option<(i64, i64)>,
}

enum ProbeFileResult {
    Absent,
    Present(FileStatSignature),
    #[cfg_attr(not(windows), allow(dead_code))]
    ChangedDuringProbe(String),
}

enum ReadFileAttempt {
    Absent,
    Read {
        bytes: Vec<u8>,
        sig: FileStatSignature,
    },
    ChangedMidRead(String),
}

trait SnapshotFs {
    fn probe_regular_file(
        &self,
        path: &Path,
        label: &str,
        expected_uid: u32,
    ) -> Result<ProbeFileResult, String>;

    fn read_regular_file(
        &self,
        path: &Path,
        label: &str,
        expected_uid: u32,
        max_bytes: u64,
    ) -> Result<ReadFileAttempt, String>;
}

struct OsSnapshotFs;

#[cfg(unix)]
fn signature_from_unix_metadata(meta: &fs::Metadata) -> FileStatSignature {
    FileStatSignature {
        object_id: SnapshotObjectId::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        len: meta.len(),
        mtime: meta.modified().ok(),
        ctime: Some((meta.ctime(), meta.ctime_nsec())),
    }
}

impl SnapshotFs for OsSnapshotFs {
    fn probe_regular_file(
        &self,
        path: &Path,
        label: &str,
        expected_uid: u32,
    ) -> Result<ProbeFileResult, String> {
        #[cfg(unix)]
        {
            let meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(ProbeFileResult::Absent);
                }
                Err(e) => return Err(format!("cannot stat {label} {}: {e}", path.display())),
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refused symlinked or non-regular {label} {}",
                    path.display()
                ));
            }
            if meta.uid() != expected_uid {
                return Err(format!(
                    "{label} {} is owned by uid {}, expected {expected_uid}",
                    path.display(),
                    meta.uid()
                ));
            }
            Ok(ProbeFileResult::Present(signature_from_unix_metadata(
                &meta,
            )))
        }
        #[cfg(windows)]
        {
            use patmat_core::windows_file_identity::{
                WindowsIdentityError, open_regular_file_no_reparse,
            };

            let _ = expected_uid;
            let (file, inspected) = match open_regular_file_no_reparse(path) {
                Ok(pair) => pair,
                Err(WindowsIdentityError::NotFound) => return Ok(ProbeFileResult::Absent),
                Err(
                    WindowsIdentityError::ReparsePoint
                    | WindowsIdentityError::WrongObjectKind { .. },
                ) => {
                    return Err(format!(
                        "refused symlinked or non-regular {label} {}",
                        path.display()
                    ));
                }
                Err(WindowsIdentityError::UnstableIdentity) => {
                    return Err(format!(
                        "cannot establish stable file identity for {label} {}",
                        path.display()
                    ));
                }
                Err(e) => return Err(format!("cannot inspect {label} {}: {e}", path.display())),
            };
            let meta = file
                .metadata()
                .map_err(|e| format!("fstat {label} {} failed: {e}", path.display()))?;
            if meta.len() != inspected.file_size {
                return Ok(ProbeFileResult::ChangedDuringProbe(format!(
                    "{label} {} changed size during metadata inspection",
                    path.display()
                )));
            }
            Ok(ProbeFileResult::Present(FileStatSignature {
                object_id: SnapshotObjectId::Windows(inspected.identity),
                len: inspected.file_size,
                mtime: meta.modified().ok(),
                ctime: None,
            }))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, label, expected_uid);
            Err("unsupported platform for verified no-reparse file identity".into())
        }
    }

    fn read_regular_file(
        &self,
        path: &Path,
        label: &str,
        expected_uid: u32,
        max_bytes: u64,
    ) -> Result<ReadFileAttempt, String> {
        #[cfg(unix)]
        {
            let meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(ReadFileAttempt::Absent);
                }
                Err(e) => return Err(format!("cannot stat {label} {}: {e}", path.display())),
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refused symlinked or non-regular {label} {}",
                    path.display()
                ));
            }
            if meta.uid() != expected_uid {
                return Err(format!(
                    "{label} {} is owned by uid {}, expected {expected_uid}",
                    path.display(),
                    meta.uid()
                ));
            }
            if meta.len() > max_bytes {
                return Err(format!(
                    "{label} {} exceeds in-memory snapshot limit ({max_bytes} bytes)",
                    path.display()
                ));
            }

            let mut opts = fs::OpenOptions::new();
            opts.read(true);
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = match opts.open(path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(ReadFileAttempt::Absent);
                }
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(format!(
                        "refused symlinked or non-regular {label} {}",
                        path.display()
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "open {label} {} read-only failed: {e}",
                        path.display()
                    ));
                }
            };

            let fmeta_before = file
                .metadata()
                .map_err(|e| format!("fstat {label} {} failed: {e}", path.display()))?;
            if !fmeta_before.file_type().is_file() {
                return Err(format!(
                    "refused symlinked or non-regular {label} {}",
                    path.display()
                ));
            }
            if fmeta_before.uid() != expected_uid {
                return Err(format!(
                    "{label} {} is owned by uid {}, expected {expected_uid}",
                    path.display(),
                    fmeta_before.uid()
                ));
            }
            if fmeta_before.len() > max_bytes {
                return Err(format!(
                    "{label} {} exceeds in-memory snapshot limit ({max_bytes} bytes)",
                    path.display()
                ));
            }
            let sig_before = signature_from_unix_metadata(&fmeta_before);

            let mut buf = Vec::with_capacity(fmeta_before.len().min(max_bytes) as usize);
            (&file)
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| format!("read {label} {} failed: {e}", path.display()))?;
            if (buf.len() as u64) > max_bytes {
                return Err(format!(
                    "{label} {} grew beyond in-memory snapshot limit ({max_bytes} bytes)",
                    path.display()
                ));
            }

            let fmeta_after = file
                .metadata()
                .map_err(|e| format!("post-read fstat {label} {} failed: {e}", path.display()))?;
            let sig_after = signature_from_unix_metadata(&fmeta_after);
            if sig_after != sig_before || (buf.len() as u64) != sig_after.len {
                return Ok(ReadFileAttempt::ChangedMidRead(format!(
                    "{label} {} changed concurrently during read",
                    path.display()
                )));
            }
            Ok(ReadFileAttempt::Read {
                bytes: buf,
                sig: sig_after,
            })
        }
        #[cfg(windows)]
        {
            use patmat_core::windows_file_identity::{
                WindowsIdentityError, inspect_file_handle_identity, open_regular_file_no_reparse,
            };

            let _ = expected_uid;
            let (file, inspected_before) = match open_regular_file_no_reparse(path) {
                Ok(pair) => pair,
                Err(WindowsIdentityError::NotFound) => return Ok(ReadFileAttempt::Absent),
                Err(
                    WindowsIdentityError::ReparsePoint
                    | WindowsIdentityError::WrongObjectKind { .. },
                ) => {
                    return Err(format!(
                        "refused symlinked or non-regular {label} {}",
                        path.display()
                    ));
                }
                Err(WindowsIdentityError::UnstableIdentity) => {
                    return Err(format!(
                        "cannot establish stable file identity for {label} {}",
                        path.display()
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "open {label} {} read-only failed: {e}",
                        path.display()
                    ));
                }
            };
            if inspected_before.file_size > max_bytes {
                return Err(format!(
                    "{label} {} exceeds in-memory snapshot limit ({max_bytes} bytes)",
                    path.display()
                ));
            }
            let fmeta_before = file
                .metadata()
                .map_err(|e| format!("fstat {label} {} failed: {e}", path.display()))?;
            if fmeta_before.len() != inspected_before.file_size {
                return Ok(ReadFileAttempt::ChangedMidRead(format!(
                    "{label} {} changed concurrently before read",
                    path.display()
                )));
            }
            let sig_before = FileStatSignature {
                object_id: SnapshotObjectId::Windows(inspected_before.identity),
                len: inspected_before.file_size,
                mtime: fmeta_before.modified().ok(),
                ctime: None,
            };

            let mut buf = Vec::with_capacity(inspected_before.file_size.min(max_bytes) as usize);
            (&file)
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| format!("read {label} {} failed: {e}", path.display()))?;
            if (buf.len() as u64) > max_bytes {
                return Err(format!(
                    "{label} {} grew beyond in-memory snapshot limit ({max_bytes} bytes)",
                    path.display()
                ));
            }

            let inspected_after = inspect_file_handle_identity(&file).map_err(|e| {
                format!(
                    "post-read handle identity check for {label} {} failed: {e}",
                    path.display()
                )
            })?;
            let fmeta_after = file
                .metadata()
                .map_err(|e| format!("post-read fstat {label} {} failed: {e}", path.display()))?;
            let sig_after = FileStatSignature {
                object_id: SnapshotObjectId::Windows(inspected_after.identity),
                len: inspected_after.file_size,
                mtime: fmeta_after.modified().ok(),
                ctime: None,
            };
            if fmeta_after.len() != inspected_after.file_size
                || sig_after != sig_before
                || (buf.len() as u64) != sig_after.len
            {
                return Ok(ReadFileAttempt::ChangedMidRead(format!(
                    "{label} {} changed concurrently during read",
                    path.display()
                )));
            }
            Ok(ReadFileAttempt::Read {
                bytes: buf,
                sig: sig_after,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, label, expected_uid, max_bytes);
            Err("unsupported platform for verified no-reparse file snapshot".into())
        }
    }
}

enum SnapshotReadError {
    DbAbsent,
    DbFailed(String),
    WalFailed(String),
}

/// Read `state.sqlite3` and `state.sqlite3-wal` strictly in memory via no-reparse opening,
/// verifying file identity, size, and timestamps before, during, and after reading (bounded
/// retries against concurrent writers or same-size/same-mtime swaps).
fn read_db_and_wal_consistent_with_fs<F: SnapshotFs>(
    fs_impl: &F,
    db_path: &Path,
    wal_path: &Path,
    expected_uid: u32,
    max_bytes: u64,
) -> Result<(Vec<u8>, Vec<u8>), SnapshotReadError> {
    for attempt in 0..3 {
        let pre_db_sig = match fs_impl
            .probe_regular_file(db_path, "database", expected_uid)
            .map_err(SnapshotReadError::DbFailed)?
        {
            ProbeFileResult::Absent => return Err(SnapshotReadError::DbAbsent),
            ProbeFileResult::Present(sig) => sig,
            ProbeFileResult::ChangedDuringProbe(msg) => {
                if attempt == 2 {
                    return Err(SnapshotReadError::DbFailed(msg));
                }
                continue;
            }
        };
        let pre_wal_sig = match fs_impl
            .probe_regular_file(wal_path, "WAL sidecar", expected_uid)
            .map_err(SnapshotReadError::WalFailed)?
        {
            ProbeFileResult::Absent => None,
            ProbeFileResult::Present(sig) => Some(sig),
            ProbeFileResult::ChangedDuringProbe(msg) => {
                if attempt == 2 {
                    return Err(SnapshotReadError::WalFailed(msg));
                }
                continue;
            }
        };

        let (db_bytes, db_sig_during) = match fs_impl
            .read_regular_file(db_path, "database", expected_uid, max_bytes)
            .map_err(SnapshotReadError::DbFailed)?
        {
            ReadFileAttempt::Absent => return Err(SnapshotReadError::DbAbsent),
            ReadFileAttempt::Read { bytes, sig } => (bytes, sig),
            ReadFileAttempt::ChangedMidRead(msg) => {
                if attempt == 2 {
                    return Err(SnapshotReadError::DbFailed(msg));
                }
                continue;
            }
        };

        let (wal_bytes, wal_sig_during) = match fs_impl
            .read_regular_file(wal_path, "WAL sidecar", expected_uid, max_bytes)
            .map_err(SnapshotReadError::WalFailed)?
        {
            ReadFileAttempt::Absent => (Vec::new(), None),
            ReadFileAttempt::Read { bytes, sig } => (bytes, Some(sig)),
            ReadFileAttempt::ChangedMidRead(msg) => {
                if attempt == 2 {
                    return Err(SnapshotReadError::WalFailed(msg));
                }
                continue;
            }
        };

        let post_db_sig = match fs_impl
            .probe_regular_file(db_path, "database", expected_uid)
            .map_err(SnapshotReadError::DbFailed)?
        {
            ProbeFileResult::Absent => return Err(SnapshotReadError::DbAbsent),
            ProbeFileResult::Present(sig) => sig,
            ProbeFileResult::ChangedDuringProbe(msg) => {
                if attempt == 2 {
                    return Err(SnapshotReadError::DbFailed(msg));
                }
                continue;
            }
        };

        let post_wal_sig = match fs_impl
            .probe_regular_file(wal_path, "WAL sidecar", expected_uid)
            .map_err(SnapshotReadError::WalFailed)?
        {
            ProbeFileResult::Absent => None,
            ProbeFileResult::Present(sig) => Some(sig),
            ProbeFileResult::ChangedDuringProbe(msg) => {
                if attempt == 2 {
                    return Err(SnapshotReadError::WalFailed(msg));
                }
                continue;
            }
        };

        let db_consistent = pre_db_sig == db_sig_during && post_db_sig == db_sig_during;
        let wal_consistent = pre_wal_sig == wal_sig_during && post_wal_sig == wal_sig_during;
        if db_consistent && wal_consistent {
            return Ok((db_bytes, wal_bytes));
        }
        if attempt == 2 {
            if !db_consistent {
                return Err(SnapshotReadError::DbFailed(
                    "database changed or swapped concurrently during in-memory snapshot".into(),
                ));
            }
            return Err(SnapshotReadError::WalFailed(
                "WAL sidecar changed or swapped concurrently during in-memory snapshot".into(),
            ));
        }
    }
    Err(SnapshotReadError::DbFailed(
        "in-memory WAL snapshot retries exhausted".into(),
    ))
}

/// Safely read `state.sqlite3` alone into memory (no-reparse open + pre/during/post identity
/// verification) for degraded display-only fallback when `-wal` could not be verified or replayed.
/// NEVER reopens the database path via SQLite URI.
fn read_single_db_consistent_with_fs<F: SnapshotFs>(
    fs_impl: &F,
    db_path: &Path,
    expected_uid: u32,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    for attempt in 0..3 {
        let pre_db_sig = match fs_impl.probe_regular_file(db_path, "database", expected_uid)? {
            ProbeFileResult::Absent => {
                return Err(format!(
                    "database {} disappeared during read",
                    db_path.display()
                ));
            }
            ProbeFileResult::Present(sig) => sig,
            ProbeFileResult::ChangedDuringProbe(msg) => {
                if attempt == 2 {
                    return Err(msg);
                }
                continue;
            }
        };
        let (db_bytes, db_sig_during) =
            match fs_impl.read_regular_file(db_path, "database", expected_uid, max_bytes)? {
                ReadFileAttempt::Absent => {
                    return Err(format!(
                        "database {} disappeared during read",
                        db_path.display()
                    ));
                }
                ReadFileAttempt::Read { bytes, sig } => (bytes, sig),
                ReadFileAttempt::ChangedMidRead(msg) => {
                    if attempt == 2 {
                        return Err(msg);
                    }
                    continue;
                }
            };
        let post_db_sig = match fs_impl.probe_regular_file(db_path, "database", expected_uid)? {
            ProbeFileResult::Absent => {
                return Err(format!(
                    "database {} disappeared during read",
                    db_path.display()
                ));
            }
            ProbeFileResult::Present(sig) => sig,
            ProbeFileResult::ChangedDuringProbe(msg) => {
                if attempt == 2 {
                    return Err(msg);
                }
                continue;
            }
        };
        if pre_db_sig == db_sig_during && post_db_sig == db_sig_during {
            return Ok(db_bytes);
        }
        if attempt == 2 {
            return Err(
                "database changed or swapped concurrently during in-memory snapshot".into(),
            );
        }
    }
    Err("in-memory database snapshot retries exhausted".into())
}

enum LoadedReadonlySnapshot {
    Absent,
    Complete { db_bytes: Vec<u8>, had_wal: bool },
    DegradedMainOnly { db_bytes: Vec<u8>, warning: String },
    Unavailable { warning: String },
}

fn load_verified_db_snapshot_in_memory<F: SnapshotFs>(
    fs_impl: &F,
    db_path: &Path,
    wal_path: &Path,
    expected_uid: u32,
    max_bytes: u64,
    allow_degraded_main_only: bool,
) -> LoadedReadonlySnapshot {
    match fs_impl.probe_regular_file(db_path, "database", expected_uid) {
        Ok(ProbeFileResult::Absent) => return LoadedReadonlySnapshot::Absent,
        Ok(ProbeFileResult::Present(_)) | Ok(ProbeFileResult::ChangedDuringProbe(_)) => {}
        Err(warning) => return LoadedReadonlySnapshot::Unavailable { warning },
    }

    let wal_warning = match read_db_and_wal_consistent_with_fs(
        fs_impl,
        db_path,
        wal_path,
        expected_uid,
        max_bytes,
    ) {
        Ok((mut db_bytes, wal_bytes)) => {
            let had_wal = !wal_bytes.is_empty();
            match apply_wal_overlay_in_memory(&mut db_bytes, &wal_bytes, max_bytes) {
                Ok(()) => {
                    return LoadedReadonlySnapshot::Complete { db_bytes, had_wal };
                }
                Err(err) => {
                    if !had_wal {
                        return LoadedReadonlySnapshot::Unavailable { warning: err };
                    }
                    let warning = format!(
                        "uncheckpointed state.sqlite3-wal could not be replayed in memory ({err}); main DB fallback is degraded display only and cannot provide a safe queue cutoff"
                    );
                    if !allow_degraded_main_only {
                        return LoadedReadonlySnapshot::Unavailable { warning };
                    }
                    return match apply_wal_overlay_in_memory(&mut db_bytes, &[], max_bytes) {
                        Ok(()) => LoadedReadonlySnapshot::DegradedMainOnly { db_bytes, warning },
                        Err(db_err) => LoadedReadonlySnapshot::Unavailable {
                            warning: format!("{warning}; {db_err}"),
                        },
                    };
                }
            }
        }
        Err(SnapshotReadError::DbAbsent) => {
            return LoadedReadonlySnapshot::Unavailable {
                warning: format!("database {} disappeared during read", db_path.display()),
            };
        }
        Err(SnapshotReadError::DbFailed(warning)) => {
            return LoadedReadonlySnapshot::Unavailable { warning };
        }
        Err(SnapshotReadError::WalFailed(err)) => {
            if err.contains("symlinked or non-regular WAL") {
                err
            } else {
                format!(
                    "uncheckpointed state.sqlite3-wal could not be replayed in memory ({err}); main DB fallback is degraded display only and cannot provide a safe queue cutoff"
                )
            }
        }
    };

    if !allow_degraded_main_only {
        return LoadedReadonlySnapshot::Unavailable {
            warning: wal_warning,
        };
    }

    match read_single_db_consistent_with_fs(fs_impl, db_path, expected_uid, max_bytes).and_then(
        |mut db_bytes| {
            apply_wal_overlay_in_memory(&mut db_bytes, &[], max_bytes)?;
            Ok(db_bytes)
        },
    ) {
        Ok(db_bytes) => LoadedReadonlySnapshot::DegradedMainOnly {
            db_bytes,
            warning: wal_warning,
        },
        Err(db_err) => LoadedReadonlySnapshot::Unavailable {
            warning: format!("{wal_warning}; {db_err}"),
        },
    }
}

/// Official SQLite WAL cumulative checksum algorithm (SQLite File Format §4.3).
fn sqlite_wal_checksum(data: &[u8], s0: u32, s1: u32, big_endian: bool) -> (u32, u32) {
    let mut c0 = s0;
    let mut c1 = s1;
    for chunk in data.chunks_exact(8) {
        let x0 = if big_endian {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        let x1 = if big_endian {
            u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        } else {
            u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        };
        c0 = c0.wrapping_add(x0).wrapping_add(c1);
        c1 = c1.wrapping_add(x1).wrapping_add(c0);
    }
    (c0, c1)
}

/// Apply all valid, checksum-verified, committed transactions from `wal_bytes` onto the in-memory
/// `db_bytes` buffer (ignoring trailing uncommitted or stale-salt frames, matching SQLite WAL
/// recovery semantics), and normalize the in-memory page-1 header from WAL mode (`2`) to standard
/// journal mode (`1`) so `sqlite3_deserialize` can query the image purely in RAM with zero disk I/O.
fn apply_wal_overlay_in_memory(
    db_bytes: &mut Vec<u8>,
    wal_bytes: &[u8],
    max_db_bytes: u64,
) -> Result<(), String> {
    if db_bytes.len() < 100 || &db_bytes[0..16] != SQLITE_HEADER_MAGIC {
        return Err("invalid SQLite database header".into());
    }
    let raw_ps = u16::from_be_bytes([db_bytes[16], db_bytes[17]]);
    let page_size: usize = if raw_ps == 1 {
        65_536
    } else {
        usize::from(raw_ps)
    };
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(format!("invalid SQLite page size {page_size}"));
    }
    if db_bytes.len() < page_size {
        return Err(format!(
            "truncated SQLite database ({} bytes; expected at least one {page_size}-byte page)",
            db_bytes.len()
        ));
    }

    if !wal_bytes.is_empty() && wal_bytes.len() < SQLITE_WAL_HEADER_BYTES {
        return Err(format!(
            "truncated SQLite WAL header ({} bytes; expected at least {SQLITE_WAL_HEADER_BYTES})",
            wal_bytes.len()
        ));
    }

    if wal_bytes.len() >= SQLITE_WAL_HEADER_BYTES {
        let magic = u32::from_be_bytes([wal_bytes[0], wal_bytes[1], wal_bytes[2], wal_bytes[3]]);
        let big_endian = match magic {
            SQLITE_WAL_MAGIC_LE => false,
            SQLITE_WAL_MAGIC_BE => true,
            _ => return Err(format!("unrecognized SQLite WAL magic 0x{magic:08x}")),
        };
        let format_ver =
            u32::from_be_bytes([wal_bytes[4], wal_bytes[5], wal_bytes[6], wal_bytes[7]]);
        if format_ver != SQLITE_WAL_FORMAT_VERSION {
            return Err(format!(
                "unsupported SQLite WAL format version {format_ver}"
            ));
        }
        let wal_page_size =
            u32::from_be_bytes([wal_bytes[8], wal_bytes[9], wal_bytes[10], wal_bytes[11]]) as usize;
        if wal_page_size != page_size {
            return Err(format!(
                "WAL page size {wal_page_size} does not match DB page size {page_size}"
            ));
        }
        let salt1 =
            u32::from_be_bytes([wal_bytes[16], wal_bytes[17], wal_bytes[18], wal_bytes[19]]);
        let salt2 =
            u32::from_be_bytes([wal_bytes[20], wal_bytes[21], wal_bytes[22], wal_bytes[23]]);
        let hdr_cksum1 =
            u32::from_be_bytes([wal_bytes[24], wal_bytes[25], wal_bytes[26], wal_bytes[27]]);
        let hdr_cksum2 =
            u32::from_be_bytes([wal_bytes[28], wal_bytes[29], wal_bytes[30], wal_bytes[31]]);
        let (calc0, calc1) = sqlite_wal_checksum(&wal_bytes[0..24], 0, 0, big_endian);
        if (calc0, calc1) != (hdr_cksum1, hdr_cksum2) {
            return Err("SQLite WAL header checksum mismatch".into());
        }

        let frame_stride = SQLITE_WAL_FRAME_HEADER_BYTES + page_size;
        let mut s0 = hdr_cksum1;
        let mut s1 = hdr_cksum2;
        let mut committed_pages: HashMap<u32, &[u8]> = HashMap::new();
        let mut pending_tx: Vec<(u32, &[u8])> = Vec::new();
        let mut committed_db_size: Option<u32> = None;

        let mut offset = SQLITE_WAL_HEADER_BYTES;
        while offset + frame_stride <= wal_bytes.len() {
            let fh = &wal_bytes[offset..offset + SQLITE_WAL_FRAME_HEADER_BYTES];
            let page_data =
                &wal_bytes[offset + SQLITE_WAL_FRAME_HEADER_BYTES..offset + frame_stride];
            offset += frame_stride;

            let page_no = u32::from_be_bytes([fh[0], fh[1], fh[2], fh[3]]);
            let db_size_after_commit = u32::from_be_bytes([fh[4], fh[5], fh[6], fh[7]]);
            let f_salt1 = u32::from_be_bytes([fh[8], fh[9], fh[10], fh[11]]);
            let f_salt2 = u32::from_be_bytes([fh[12], fh[13], fh[14], fh[15]]);
            let f_cksum1 = u32::from_be_bytes([fh[16], fh[17], fh[18], fh[19]]);
            let f_cksum2 = u32::from_be_bytes([fh[20], fh[21], fh[22], fh[23]]);

            if f_salt1 != salt1 || f_salt2 != salt2 || page_no == 0 {
                break;
            }
            let (n0, n1) = sqlite_wal_checksum(&fh[0..8], s0, s1, big_endian);
            let (n0, n1) = sqlite_wal_checksum(page_data, n0, n1, big_endian);
            if (n0, n1) != (f_cksum1, f_cksum2) {
                break;
            }
            s0 = n0;
            s1 = n1;

            pending_tx.push((page_no, page_data));
            if db_size_after_commit > 0 {
                for (pg, slice) in pending_tx.drain(..) {
                    committed_pages.insert(pg, slice);
                }
                committed_db_size = Some(db_size_after_commit);
            }
        }

        if let Some(new_pages) = committed_db_size {
            let new_len = u64::from(new_pages)
                .checked_mul(page_size as u64)
                .ok_or_else(|| "WAL committed DB size overflow".to_string())?;
            if new_len > max_db_bytes {
                return Err(format!(
                    "WAL committed DB size ({new_len} bytes) exceeds in-memory limit ({max_db_bytes} bytes)"
                ));
            }
            db_bytes.resize(new_len as usize, 0);
            for (&pgno, &page_slice) in &committed_pages {
                if pgno >= 1 && pgno <= new_pages {
                    let start = (pgno as usize - 1) * page_size;
                    db_bytes[start..start + page_size].copy_from_slice(page_slice);
                }
            }
            if db_bytes.len() >= 32 {
                db_bytes[28..32].copy_from_slice(&new_pages.to_be_bytes());
            }
        }
    }

    // Normalize WAL-mode header version bytes (`2` -> `1`) on our purely in-memory copy so
    // `sqlite3_deserialize` opens it without requiring external `-wal`/`-shm` sidecars.
    if db_bytes.len() >= 100 {
        if db_bytes[18] == 2 {
            db_bytes[18] = 1;
        }
        if db_bytes[19] == 2 {
            db_bytes[19] = 1;
        }
    }
    Ok(())
}

/// Query a serialized SQLite database image strictly in memory via `sqlite3_deserialize` with
/// `SQLITE_DESERIALIZE_READONLY`, `PRAGMA query_only = ON`, and `PRAGMA temp_store = MEMORY`
/// (guarantees ZERO filesystem writes anywhere, including `TMPDIR` and `PATMAT_HOME`).
fn query_deserialized_readonly_with<R, E>(
    db_bytes: &[u8],
    map_open_err: impl Fn(String) -> E,
    f: impl FnOnce(&Connection) -> Result<R, E>,
) -> Result<R, E> {
    if db_bytes.is_empty() {
        return Err(map_open_err("empty SQLite database image".into()));
    }
    let sz: rusqlite::ffi::sqlite3_int64 = db_bytes
        .len()
        .try_into()
        .map_err(|_| map_open_err("database image exceeds sqlite3_int64".into()))?;
    let conn = Connection::open_in_memory()
        .map_err(|e| map_open_err(format!("open in-memory SQLite connection: {e}")))?;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_deserialize(
            conn.handle(),
            c"main".as_ptr(),
            db_bytes.as_ptr().cast_mut(),
            sz,
            sz,
            rusqlite::ffi::SQLITE_DESERIALIZE_READONLY,
        )
    };
    if rc != rusqlite::ffi::SQLITE_OK {
        return Err(map_open_err(format!(
            "sqlite3_deserialize failed with code {rc}"
        )));
    }
    let _ = conn.pragma_update(None, "query_only", "ON");
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");
    let res = f(&conn);
    // Explicitly close `conn` strictly BEFORE `db_bytes` borrow ends.
    drop(conn);
    res
}

fn query_deserialized_readonly<R>(
    db_bytes: &[u8],
    f: impl FnOnce(&Connection) -> Result<R, rusqlite::Error>,
) -> Result<R, String> {
    query_deserialized_readonly_with(
        db_bytes,
        |err| err,
        |conn| f(conn).map_err(|e| format!("in-memory SQLite inspection failed: {e}")),
    )
}

struct ActiveWorkConnSnapshot {
    summary: UninstallWorkSummary,
    max_queue_seq: i64,
    max_notification_seq: i64,
    pending_notification_count: usize,
}

fn inspect_active_work_in_conn(
    conn: &Connection,
    source: &str,
) -> Result<ActiveWorkConnSnapshot, rusqlite::Error> {
    let user_ver: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let has_dq = table_exists_ro(conn, "delivery_queue")?;
    let has_dr = table_exists_ro(conn, "delivery_resolutions")?;
    let has_mt = table_exists_ro(conn, "managed_turns")?;
    let has_sr = table_exists_ro(conn, "spawn_relations")?;
    let has_tm = table_exists_ro(conn, "task_results_meta")?;
    let has_asks = table_exists_ro(conn, "asks")?;
    let has_deliveries = table_exists_ro(conn, "deliveries")?;
    let has_instances = table_exists_ro(conn, "instances")?;
    let has_replies = table_exists_ro(conn, "replies")?;

    let max_queue_seq: i64 = if has_dq {
        conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM delivery_queue",
            [],
            |row| row.get(0),
        )?
    } else {
        // Confirmed older schema without `delivery_queue`; migration 0003 creates an empty table
        // without seeding pending rows, so cutoff 0 confirms zero pre-existing queued rows.
        0
    };
    let max_notification_seq = max_notification_job_seq_in_conn(conn)?;
    let pending_notification_count = count_pending_notification_jobs_in_conn(conn)?;

    let mut items: Vec<UninstallWorkItem> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut running_count = 0usize;
    let mut queued_count = 0usize;
    let mut delivery_unknown_count = 0usize;

    // 1. Unresolved `delivery_unknown` tasks (`delivery_queue` v3+ and legacy v1/v2 fallback).
    if has_dq {
        let sql = if has_dr {
            "SELECT dq.message_id, dq.message_kind, dq.target_address, dq.last_error_code
             FROM delivery_queue dq
             LEFT JOIN delivery_resolutions dr ON dr.message_id = dq.message_id
             WHERE dq.state = 'delivery_unknown'
               AND (dr.message_id IS NULL OR dr.resolution_state = 'pending')
             ORDER BY dq.seq ASC"
        } else {
            "SELECT dq.message_id, dq.message_kind, dq.target_address, dq.last_error_code
             FROM delivery_queue dq
             WHERE dq.state = 'delivery_unknown'
             ORDER BY dq.seq ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in rows {
            let (msg_id, kind, target_addr, err_code) = row?;
            if seen_ids.insert(msg_id.clone()) {
                delivery_unknown_count += 1;
                let code_desc = err_code.as_deref().unwrap_or("delivery_unknown");
                items.push(UninstallWorkItem {
                    task_id: msg_id,
                    category: UninstallWorkCategory::DeliveryUnknown,
                    target: Some(target_addr),
                    summary: format!(
                        "[delivery_unknown] {kind} ({code_desc}) awaiting resolve_delivery"
                    ),
                });
            }
        }
    }

    if has_asks && has_deliveries && has_instances && has_replies {
        let legacy_unknown_sql = if has_dq {
            "SELECT a.id, a.to_address, d.host_code
             FROM asks a
             JOIN deliveries d ON d.message_id = a.id
             JOIN instances i ON i.instance_id = a.to_instance_id
             LEFT JOIN replies r ON r.ask_id = a.id
             WHERE d.state = 'unknown'
               AND i.ended_at IS NULL
               AND r.ask_id IS NULL
               AND NOT EXISTS (SELECT 1 FROM delivery_queue dq WHERE dq.message_id = a.id)
             ORDER BY a.created_at ASC"
        } else {
            "SELECT a.id, a.to_address, d.host_code
             FROM asks a
             JOIN deliveries d ON d.message_id = a.id
             JOIN instances i ON i.instance_id = a.to_instance_id
             LEFT JOIN replies r ON r.ask_id = a.id
             WHERE d.state = 'unknown'
               AND i.ended_at IS NULL
               AND r.ask_id IS NULL
             ORDER BY a.created_at ASC"
        };
        let mut stmt = conn.prepare(legacy_unknown_sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        for row in rows {
            let (ask_id, target_addr, host_code) = row?;
            if seen_ids.insert(ask_id.clone()) {
                delivery_unknown_count += 1;
                let code_desc = host_code.as_deref().unwrap_or("delivery_unknown");
                items.push(UninstallWorkItem {
                    task_id: ask_id,
                    category: UninstallWorkCategory::DeliveryUnknown,
                    target: Some(target_addr),
                    summary: format!(
                        "[delivery_unknown] ask ({code_desc}) awaiting manual verification"
                    ),
                });
            }
        }
    }

    // 2. Confirmed-unsent `queued` tasks targeting live instances in exact FIFO order.
    if has_dq && has_instances {
        let order_by = if user_ver >= 5 {
            "COALESCE(dq.priority_seq, dq.seq) ASC, dq.seq ASC"
        } else {
            "dq.seq ASC"
        };
        let sql = if has_sr {
            format!(
                "SELECT dq.message_id, dq.message_kind, dq.origin_class, dq.target_address, dq.defer_reason
                 FROM delivery_queue dq
                 JOIN instances i ON i.instance_id = dq.target_instance_id
                 LEFT JOIN spawn_relations sr ON sr.child_instance_id = dq.target_instance_id
                 WHERE dq.state = 'queued'
                   AND i.ended_at IS NULL
                   AND (sr.child_instance_id IS NULL OR sr.ended_at IS NULL)
                 ORDER BY {order_by}"
            )
        } else {
            format!(
                "SELECT dq.message_id, dq.message_kind, dq.origin_class, dq.target_address, dq.defer_reason
                 FROM delivery_queue dq
                 JOIN instances i ON i.instance_id = dq.target_instance_id
                 WHERE dq.state = 'queued'
                   AND i.ended_at IS NULL
                 ORDER BY {order_by}"
            )
        };
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;
        for row in rows {
            let (msg_id, kind, origin, target_addr, defer_reason) = row?;
            if seen_ids.insert(msg_id.clone()) {
                queued_count += 1;
                let defer_desc = defer_reason.as_deref().unwrap_or("queued");
                items.push(UninstallWorkItem {
                    task_id: msg_id,
                    category: UninstallWorkCategory::Queued,
                    target: Some(target_addr),
                    summary: format!("[queued] {origin} {kind} ({defer_desc})"),
                });
            }
        }
    }

    // 3. Running tasks: (a) currently sending queue items, (b) open managed turns on live
    //    sub-agents, and (c) delivered unanswered in-flight asks/send_messages on live instances.
    if has_dq {
        let mut stmt = conn.prepare(
            "SELECT dq.message_id, dq.message_kind, dq.target_address
             FROM delivery_queue dq
             WHERE dq.state = 'sending'
             ORDER BY dq.seq ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (msg_id, kind, target_addr) = row?;
            if seen_ids.insert(msg_id.clone()) {
                running_count += 1;
                items.push(UninstallWorkItem {
                    task_id: msg_id,
                    category: UninstallWorkCategory::Running,
                    target: Some(target_addr),
                    summary: format!("[running] sending {kind}"),
                });
            }
        }
    }

    if has_mt && has_asks && has_instances {
        let sql = if has_sr {
            "SELECT mt.ask_id, mt.turn, mt.state, a.to_address
             FROM managed_turns mt
             JOIN asks a ON a.id = mt.ask_id
             JOIN instances i ON i.instance_id = mt.child_instance_id
             LEFT JOIN spawn_relations sr ON sr.child_instance_id = mt.child_instance_id
             WHERE mt.state != 'closed'
               AND i.ended_at IS NULL
               AND (sr.child_instance_id IS NULL OR sr.ended_at IS NULL)
             ORDER BY mt.started_at ASC"
        } else {
            "SELECT mt.ask_id, mt.turn, mt.state, a.to_address
             FROM managed_turns mt
             JOIN asks a ON a.id = mt.ask_id
             JOIN instances i ON i.instance_id = mt.child_instance_id
             WHERE mt.state != 'closed'
               AND i.ended_at IS NULL
             ORDER BY mt.started_at ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (ask_id, turn_no, turn_state, target_addr) = row?;
            if seen_ids.insert(ask_id.clone()) {
                running_count += 1;
                items.push(UninstallWorkItem {
                    task_id: ask_id,
                    category: UninstallWorkCategory::Running,
                    target: Some(target_addr),
                    summary: format!("[running] managed turn {turn_no} ({turn_state})"),
                });
            }
        }
    }

    if has_asks && has_deliveries && has_instances && has_replies {
        let sql = match (has_tm, has_dq) {
            (true, true) => {
                "SELECT a.id, a.to_address, COALESCE(tm.task_kind, 'ask')
                 FROM asks a
                 JOIN deliveries d ON d.message_id = a.id
                 JOIN instances i ON i.instance_id = a.to_instance_id
                 LEFT JOIN replies r ON r.ask_id = a.id
                 LEFT JOIN task_results_meta tm ON tm.ask_id = a.id
                 LEFT JOIN delivery_queue dq ON dq.message_id = a.id
                 WHERE d.state = 'delivered'
                   AND i.ended_at IS NULL
                   AND r.ask_id IS NULL
                   AND (tm.ask_id IS NULL OR tm.completed_at IS NULL)
                   AND (dq.message_id IS NULL OR dq.state = 'delivered')
                 ORDER BY a.created_at ASC"
            }
            (false, true) => {
                "SELECT a.id, a.to_address, 'ask'
                 FROM asks a
                 JOIN deliveries d ON d.message_id = a.id
                 JOIN instances i ON i.instance_id = a.to_instance_id
                 LEFT JOIN replies r ON r.ask_id = a.id
                 LEFT JOIN delivery_queue dq ON dq.message_id = a.id
                 WHERE d.state = 'delivered'
                   AND i.ended_at IS NULL
                   AND r.ask_id IS NULL
                   AND (dq.message_id IS NULL OR dq.state = 'delivered')
                 ORDER BY a.created_at ASC"
            }
            (true, false) => {
                "SELECT a.id, a.to_address, COALESCE(tm.task_kind, 'ask')
                 FROM asks a
                 JOIN deliveries d ON d.message_id = a.id
                 JOIN instances i ON i.instance_id = a.to_instance_id
                 LEFT JOIN replies r ON r.ask_id = a.id
                 LEFT JOIN task_results_meta tm ON tm.ask_id = a.id
                 WHERE d.state = 'delivered'
                   AND i.ended_at IS NULL
                   AND r.ask_id IS NULL
                   AND (tm.ask_id IS NULL OR tm.completed_at IS NULL)
                 ORDER BY a.created_at ASC"
            }
            (false, false) => {
                "SELECT a.id, a.to_address, 'ask'
                 FROM asks a
                 JOIN deliveries d ON d.message_id = a.id
                 JOIN instances i ON i.instance_id = a.to_instance_id
                 LEFT JOIN replies r ON r.ask_id = a.id
                 WHERE d.state = 'delivered'
                   AND i.ended_at IS NULL
                   AND r.ask_id IS NULL
                 ORDER BY a.created_at ASC"
            }
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (ask_id, target_addr, kind_label) = row?;
            if seen_ids.insert(ask_id.clone()) {
                running_count += 1;
                items.push(UninstallWorkItem {
                    task_id: ask_id,
                    category: UninstallWorkCategory::Running,
                    target: Some(target_addr),
                    summary: format!("[running] in-flight {kind_label}"),
                });
            }
        }
    }

    Ok(ActiveWorkConnSnapshot {
        summary: UninstallWorkSummary {
            running_count,
            queued_count,
            delivery_unknown_count,
            items,
            source: source.to_string(),
        },
        max_queue_seq,
        max_notification_seq,
        pending_notification_count,
    })
}

/// Strictly zero-mutation read-only inspection of running, queued, and `delivery_unknown` tasks
/// inside `state_dir/state.sqlite3` (without waking the daemon, reopening file paths via SQLite
/// URIs, or modifying `state_dir` files/mtimes or creating `-shm`, even when uncheckpointed `-wal`
/// sidecars exist!).
pub fn inspect_active_work_readonly(state_dir: &Path) -> ActiveWorkSnapshot {
    inspect_active_work_readonly_with_limit(state_dir, MAX_WAL_SNAP_MEMORY_BYTES)
}

fn inspect_active_work_readonly_with_limit(
    state_dir: &Path,
    max_wal_snap_bytes: u64,
) -> ActiveWorkSnapshot {
    inspect_active_work_readonly_with_fs(&OsSnapshotFs, state_dir, max_wal_snap_bytes)
}

fn inspect_active_work_readonly_with_fs<F: SnapshotFs>(
    fs_impl: &F,
    state_dir: &Path,
    max_wal_snap_bytes: u64,
) -> ActiveWorkSnapshot {
    let db_path = state_dir.join("state.sqlite3");
    let wal_path = wal_sidecar_path(&db_path);
    let uid = effective_uid();

    match load_verified_db_snapshot_in_memory(
        fs_impl,
        &db_path,
        &wal_path,
        uid,
        max_wal_snap_bytes,
        true,
    ) {
        LoadedReadonlySnapshot::Absent => ActiveWorkSnapshot {
            summary: UninstallWorkSummary {
                source: "readonly_store_absent".to_string(),
                ..UninstallWorkSummary::default()
            },
            max_queue_seq: None,
            max_notification_seq: None,
            pending_notification_count: 0,
            db_exists: false,
            db_readable: false,
            warning: None,
        },
        LoadedReadonlySnapshot::Complete { db_bytes, had_wal } => {
            let source = if had_wal {
                "readonly_store_wal_memory"
            } else {
                "readonly_store"
            };
            match query_deserialized_readonly(&db_bytes, |conn| {
                inspect_active_work_in_conn(conn, source)
            }) {
                Ok(snap) => ActiveWorkSnapshot {
                    summary: snap.summary,
                    max_queue_seq: Some(snap.max_queue_seq),
                    max_notification_seq: Some(snap.max_notification_seq),
                    pending_notification_count: snap.pending_notification_count,
                    db_exists: true,
                    db_readable: true,
                    warning: None,
                },
                Err(e) => ActiveWorkSnapshot {
                    summary: UninstallWorkSummary {
                        source: "readonly_store_unavailable".to_string(),
                        ..UninstallWorkSummary::default()
                    },
                    max_queue_seq: None,
                    max_notification_seq: None,
                    pending_notification_count: 0,
                    db_exists: true,
                    db_readable: false,
                    warning: Some(format!("could not inspect active work: {e}")),
                },
            }
        }
        LoadedReadonlySnapshot::DegradedMainOnly { db_bytes, warning } => {
            match query_deserialized_readonly(&db_bytes, |conn| {
                inspect_active_work_in_conn(conn, "readonly_store_degraded_stale_wal")
            }) {
                Ok(snap) => {
                    // Degraded display only: main DB pages may be stale relative to uncheckpointed
                    // WAL frames, so BOTH `max_queue_seq` and `max_notification_seq` MUST stay
                    // `None` (fail-closed, never allow cutoff or fabricate 0).
                    ActiveWorkSnapshot {
                        summary: snap.summary,
                        max_queue_seq: None,
                        max_notification_seq: None,
                        pending_notification_count: snap.pending_notification_count,
                        db_exists: true,
                        db_readable: true,
                        warning: Some(warning),
                    }
                }
                Err(e) => ActiveWorkSnapshot {
                    summary: UninstallWorkSummary {
                        source: "readonly_store_unavailable".to_string(),
                        ..UninstallWorkSummary::default()
                    },
                    max_queue_seq: None,
                    max_notification_seq: None,
                    pending_notification_count: 0,
                    db_exists: true,
                    db_readable: false,
                    warning: Some(format!("{warning}; could not inspect active work: {e}")),
                },
            }
        }
        LoadedReadonlySnapshot::Unavailable { warning } => ActiveWorkSnapshot {
            summary: UninstallWorkSummary {
                source: "readonly_store_unavailable".to_string(),
                ..UninstallWorkSummary::default()
            },
            max_queue_seq: None,
            max_notification_seq: None,
            pending_notification_count: 0,
            db_exists: true,
            db_readable: false,
            warning: Some(warning),
        },
    }
}

/// Strictly read-only cutoff-scoped queue resume eligibility query on an open SQLite connection.
///
/// Shared by online [`Store::preview_queue_resume_eligibility_for_cutoff`] and offline
/// [`preview_resume_eligibility_readonly`] so both paths enforce identical rules:
/// - Lists ONLY gated queued items (`max_paused_queue_seq` is `None` or `dq.seq <= cutoff`).
/// - Classifies ended targets (`instances.ended_at` or `spawn_relations.ended_at`) into
///   `excluded_ended_ids`, revoked/superseded management items into `excluded_revoked_ids`,
///   and live unpaused items (`target_queue_states.paused_reason IS NULL`) into
///   `eligible_queued_ids` / `eligible_target_ids` (paused-target queued items stay excluded).
/// - Always reports unresolved `delivery_unknown` items in `isolated_delivery_unknown_ids`.
/// - Propagates SQLite errors as `ErrorCode::StoreFailure` (never masquerading DB failures as
///   revocation or empty eligibility).
pub fn preview_queue_resume_eligibility_in_conn(
    conn: &Connection,
    schema_version: i64,
    max_paused_queue_seq: Option<i64>,
) -> Result<QueueResumeEligibility, PatmatError> {
    if schema_version < 3 {
        return Ok(QueueResumeEligibility::default());
    }
    let mut out = QueueResumeEligibility::default();
    let dq_order_by = if schema_version >= 5 {
        "COALESCE(dq.priority_seq, dq.seq) ASC, dq.seq ASC"
    } else {
        "dq.seq ASC"
    };

    // Ended targets with gated queued items.
    {
        let mut stmt = conn
            .prepare(
                "SELECT dq.message_id
                 FROM delivery_queue dq
                 JOIN instances i ON i.instance_id = dq.target_instance_id
                 LEFT JOIN spawn_relations sr ON sr.child_instance_id = dq.target_instance_id
                 WHERE dq.state = 'queued'
                   AND (?1 IS NULL OR dq.seq <= ?1)
                   AND (i.ended_at IS NOT NULL OR sr.ended_at IS NOT NULL)
                 ORDER BY dq.seq ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("preview ended queued items: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![max_paused_queue_seq], |r| r.get::<_, String>(0))
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("query ended: {e}")))?;
        for r in rows {
            out.excluded_ended_ids.push(
                r.map_err(|e| store_err(ErrorCode::StoreFailure, format!("read ended: {e}")))?,
            );
        }
    }

    // Active live gated queued items (checking paused target & revoked management auth read-only).
    let live_queued: Vec<(String, String, String, String, Option<String>)> = {
        let sql = format!(
            "SELECT dq.message_id, dq.origin_class, dq.auth_scope, dq.target_instance_id, tqs.paused_reason
             FROM delivery_queue dq
             JOIN instances i ON i.instance_id = dq.target_instance_id
             LEFT JOIN spawn_relations sr ON sr.child_instance_id = dq.target_instance_id
             LEFT JOIN target_queue_states tqs ON tqs.target_instance_id = dq.target_instance_id
             WHERE dq.state = 'queued'
               AND (?1 IS NULL OR dq.seq <= ?1)
               AND i.ended_at IS NULL
               AND (sr.child_instance_id IS NULL OR sr.ended_at IS NULL)
             ORDER BY {dq_order_by}"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("preview live queued items: {e}"),
            )
        })?;
        let rows = stmt
            .query_map(params![max_paused_queue_seq], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("query live queued: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("read live queued: {e}")))?
    };

    let mut seen_targets = HashSet::new();
    for (message_id, origin_class, auth_scope, target_instance_id, paused_reason) in live_queued {
        if origin_class == "management" {
            if let Some((client_id, exp_paired)) = parse_management_client_auth_scope(&auth_scope) {
                let row: Option<(i64, Option<i64>)> = conn
                    .query_row(
                        "SELECT paired_at, revoked_at FROM management_clients WHERE client_id = ?1",
                        params![client_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("preview management auth check for {client_id}: {e}"),
                        )
                    })?;
                let active = matches!(
                    row,
                    Some((paired_at, None)) if exp_paired.is_none_or(|e| e == paired_at)
                );
                if !active {
                    out.excluded_revoked_ids.push(message_id);
                    continue;
                }
            }
        }
        if paused_reason.is_none() {
            out.eligible_queued_ids.push(message_id);
            if seen_targets.insert(target_instance_id.clone()) {
                out.eligible_target_ids.push(target_instance_id);
            }
        }
    }

    // Isolated delivery_unknown items.
    {
        let sql = if schema_version >= 5 {
            "SELECT dq.message_id
             FROM delivery_queue dq
             LEFT JOIN delivery_resolutions dr ON dr.message_id = dq.message_id
             WHERE dq.state = 'delivery_unknown'
               AND (dr.message_id IS NULL OR dr.resolution_state = 'pending')
             ORDER BY dq.seq ASC"
        } else {
            "SELECT dq.message_id
             FROM delivery_queue dq
             WHERE dq.state = 'delivery_unknown'
             ORDER BY dq.seq ASC"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("preview unknown: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("query unknown: {e}")))?;
        for r in rows {
            out.isolated_delivery_unknown_ids.push(
                r.map_err(|e| store_err(ErrorCode::StoreFailure, format!("read unknown: {e}")))?,
            );
        }
    }

    Ok(out)
}

/// Strictly read-only cutoff-scoped notification resume eligibility query on an open SQLite
/// connection.
///
/// Shared by online [`Store::preview_notification_resume_eligibility`] and offline
/// [`preview_resume_eligibility_readonly`] so both paths enforce identical rules:
/// - `None` -> no gate active -> empty.
/// - `Some(Some(0))` (or `<= 0`) -> confirmed empty -> empty.
/// - `Some(Some(N))` -> inspects `pending` jobs with `seq <= N`.
/// - `Some(None)` -> legacy/incomplete fail-closed gate -> inspects all `pending` jobs.
pub fn preview_notification_resume_eligibility_in_conn(
    conn: &Connection,
    schema_version: i64,
    paused_notification_cutoff: Option<Option<i64>>,
) -> Result<NotificationResumeEligibility, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(NotificationResumeEligibility::default());
    }
    let max_seq_bound: Option<i64> = match paused_notification_cutoff {
        None => return Ok(NotificationResumeEligibility::default()),
        Some(Some(max_seq)) if max_seq <= 0 => {
            return Ok(NotificationResumeEligibility::default());
        }
        Some(bound) => bound,
    };

    let mut stmt = conn
        .prepare(
            "SELECT nj.seq, nj.target_instance_id, i.ended_at, tqs.paused_reason
             FROM notification_jobs nj
             JOIN instances i ON i.instance_id = nj.target_instance_id
             LEFT JOIN target_queue_states tqs ON tqs.target_instance_id = nj.target_instance_id
             WHERE nj.state = 'pending'
               AND (?1 IS NULL OR nj.seq <= ?1)
             ORDER BY nj.seq ASC",
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare notification resume preview: {e}"),
            )
        })?;
    let rows = stmt
        .query_map(params![max_seq_bound], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("query notification resume preview: {e}"),
            )
        })?;

    let mut out = NotificationResumeEligibility::default();
    let mut seen_targets: HashSet<String> = HashSet::new();
    for row in rows {
        let (seq, target_id, ended_at, paused_reason) = row.map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read notification resume preview: {e}"),
            )
        })?;
        if ended_at.is_some() {
            out.excluded_ended_job_seqs.push(seq);
        } else if paused_reason.is_some() {
            out.paused_target_job_seqs.push(seq);
        } else {
            out.eligible_job_seqs.push(seq);
            if seen_targets.insert(target_id.clone()) {
                out.eligible_target_ids.push(target_id);
            }
        }
    }
    Ok(out)
}

fn preview_resume_eligibility_in_conn(
    conn: &Connection,
    schema_version: i64,
    max_paused_queue_seq: Option<i64>,
    paused_notification_cutoff: Option<Option<i64>>,
    source: &str,
) -> Result<ResumeEligibilitySnapshot, PatmatError> {
    let queue =
        preview_queue_resume_eligibility_in_conn(conn, schema_version, max_paused_queue_seq)?;
    let notifications = preview_notification_resume_eligibility_in_conn(
        conn,
        schema_version,
        paused_notification_cutoff,
    )?;
    let max_queue_seq = if table_exists_ro(conn, "delivery_queue").map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("check delivery_queue table existence: {e}"),
        )
    })? {
        conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM delivery_queue",
            [],
            |row| row.get(0),
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("query max delivery_queue seq: {e}"),
            )
        })?
    } else {
        0
    };
    let max_notification_seq = max_notification_job_seq_in_conn(conn).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("query max notification_jobs seq: {e}"),
        )
    })?;
    Ok(ResumeEligibilitySnapshot {
        queue,
        notifications,
        max_queue_seq: Some(max_queue_seq),
        max_notification_seq: Some(max_notification_seq),
        db_exists: true,
        db_readable: true,
        source: source.to_string(),
    })
}

/// Strictly zero-write, zero-`-shm`, no-reparse read-only recovery eligibility query against
/// `state_dir/state.sqlite3` (and any uncheckpointed `-wal` overlaid purely in memory).
///
/// Shares the exact same queue and notification classification rules as the online daemon
/// (`Store::preview_queue_resume_eligibility_for_cutoff` /
/// `Store::preview_notification_resume_eligibility`), computing `delivery_queue` eligibility under
/// `max_paused_queue_seq` and `notification_jobs` eligibility under `paused_notification_cutoff`
/// independently.
///
/// - When `state.sqlite3` does not exist, returns `Ok` with `db_exists: false` and empty
///   eligibility.
/// - When `state.sqlite3` or its `-wal` sidecar cannot be safely verified and deserialized in
///   memory (symlink/reparse point, concurrent swap/mutation, corrupted/truncated/oversized/
///   unreadable WAL or DB, or SQL error), fails closed with `Err(PatmatError)` instead of
///   reopening paths via SQLite URIs, returning stale main-DB eligibility, or fabricating `0`.
pub fn preview_resume_eligibility_readonly(
    state_dir: &Path,
    max_paused_queue_seq: Option<i64>,
    paused_notification_cutoff: Option<Option<i64>>,
) -> Result<ResumeEligibilitySnapshot, PatmatError> {
    preview_resume_eligibility_readonly_with_fs(
        &OsSnapshotFs,
        state_dir,
        max_paused_queue_seq,
        paused_notification_cutoff,
        MAX_WAL_SNAP_MEMORY_BYTES,
    )
}

fn preview_resume_eligibility_readonly_with_fs<F: SnapshotFs>(
    fs_impl: &F,
    state_dir: &Path,
    max_paused_queue_seq: Option<i64>,
    paused_notification_cutoff: Option<Option<i64>>,
    max_wal_snap_bytes: u64,
) -> Result<ResumeEligibilitySnapshot, PatmatError> {
    let db_path = state_dir.join("state.sqlite3");
    let wal_path = wal_sidecar_path(&db_path);
    let uid = effective_uid();

    match load_verified_db_snapshot_in_memory(
        fs_impl,
        &db_path,
        &wal_path,
        uid,
        max_wal_snap_bytes,
        false,
    ) {
        LoadedReadonlySnapshot::Absent => Ok(ResumeEligibilitySnapshot {
            queue: QueueResumeEligibility::default(),
            notifications: NotificationResumeEligibility::default(),
            max_queue_seq: None,
            max_notification_seq: None,
            db_exists: false,
            db_readable: false,
            source: "readonly_store_absent".to_string(),
        }),
        LoadedReadonlySnapshot::Complete { db_bytes, had_wal } => {
            let source = if had_wal {
                "readonly_store_wal_memory"
            } else {
                "readonly_store"
            };
            query_deserialized_readonly_with(
                &db_bytes,
                |err| store_err(ErrorCode::StoreFailure, err),
                |conn| {
                    let schema_version: i64 = conn
                        .pragma_query_value(None, "user_version", |row| row.get(0))
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("read user_version in readonly snapshot: {e}"),
                            )
                        })?;
                    preview_resume_eligibility_in_conn(
                        conn,
                        schema_version,
                        max_paused_queue_seq,
                        paused_notification_cutoff,
                        source,
                    )
                },
            )
        }
        LoadedReadonlySnapshot::DegradedMainOnly { warning, .. }
        | LoadedReadonlySnapshot::Unavailable { warning } => {
            Err(store_err(ErrorCode::StoreFailure, warning))
        }
    }
}

impl Store {
    /// Inspect live running, queued, and unresolved `delivery_unknown` tasks directly from the
    /// daemon's open SQLite connection (sees 100% of committed WAL state, zero disk writes).
    pub fn inspect_active_work(&self) -> Result<ActiveWorkSnapshot, PatmatError> {
        let snap = inspect_active_work_in_conn(&self.conn, "live_daemon_store").map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("inspect active work in live store: {e}"),
            )
        })?;
        Ok(ActiveWorkSnapshot {
            summary: snap.summary,
            max_queue_seq: Some(snap.max_queue_seq),
            max_notification_seq: Some(snap.max_notification_seq),
            pending_notification_count: snap.pending_notification_count,
            db_exists: true,
            db_readable: true,
            warning: None,
        })
    }

    /// Atomically filter queued items upon explicit user confirmation to resume an old queue after
    /// uninstall/reinstall (`patmat daemon resume-queue --confirm`, #46 AC3; ADR 0009, Q31).
    /// Equivalent to [`Self::prepare_queue_resume_eligibility_for_cutoff`] with `None` (unbounded).
    pub fn prepare_queue_resume_eligibility(
        &mut self,
        now_ms: i64,
    ) -> Result<QueueResumeEligibility, PatmatError> {
        self.prepare_queue_resume_eligibility_for_cutoff(now_ms, None)
    }

    /// Cutoff-scoped atomic eligibility filter matching
    /// [`Self::preview_queue_resume_eligibility_for_cutoff`]:
    /// - When `max_paused_queue_seq` is `Some(cutoff)`, ONLY old gated items (`dq.seq <= cutoff`,
    ///   using real monotonic `seq`, never `priority_seq`) are classified/approved for resume.
    /// - When `max_paused_queue_seq` is `None` (legacy/conservative fail-closed gate), ALL queued
    ///   items fall within the gate scope.
    /// - Terminates queued items targeting already-ended instances (`ended_target_gone`).
    /// - Cancels gated queued management items whose client pairing was revoked (`credential_revoked`).
    /// - Returns ONLY confirmed-unsent eligible gated items on live UNPAUSED targets (`paused_reason IS NULL`).
    /// - NEVER clears `target_queue_states.paused_reason = 'delivery_unknown'` and NEVER resolves
    ///   or auto-resends `delivery_unknown` items (they stay isolated for manual `resolve_delivery`).
    pub fn prepare_queue_resume_eligibility_for_cutoff(
        &mut self,
        now_ms: i64,
        max_paused_queue_seq: Option<i64>,
    ) -> Result<QueueResumeEligibility, PatmatError> {
        if self.schema_version < 3 {
            return Ok(QueueResumeEligibility::default());
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare_queue_resume_eligibility tx: {e}"),
                )
            })?;

        let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
        let mut out = QueueResumeEligibility::default();

        // 1. Terminate queued items for targets ALREADY confirmed ended in SQLite (scoped to
        //    the gate cutoff for reporting, while cleanly ending any queued rows on ended targets).
        let (gated_ended_ids, ended_targets): (Vec<String>, Vec<String>) = {
            let mut stmt = tx
                .prepare(
                    "SELECT dq.message_id, dq.target_instance_id
                     FROM delivery_queue dq
                     JOIN instances i ON i.instance_id = dq.target_instance_id
                     LEFT JOIN spawn_relations sr ON sr.child_instance_id = dq.target_instance_id
                     WHERE dq.state = 'queued'
                       AND (?1 IS NULL OR dq.seq <= ?1)
                       AND (i.ended_at IS NOT NULL OR sr.ended_at IS NOT NULL)
                     ORDER BY dq.seq ASC",
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare ended-target check on queue resume: {e}"),
                    )
                })?;
            let rows = stmt
                .query_map(params![max_paused_queue_seq], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query ended-target check on queue resume: {e}"),
                    )
                })?;
            let mut ids = Vec::new();
            let mut targets = Vec::new();
            let mut seen_targets = HashSet::new();
            for row in rows {
                let (msg_id, target_id) = row.map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read ended-target check on queue resume: {e}"),
                    )
                })?;
                ids.push(msg_id);
                if seen_targets.insert(target_id.clone()) {
                    targets.push(target_id);
                }
            }
            (ids, targets)
        };
        let mut terminated_set = HashSet::new();
        for target_id in ended_targets {
            let ended_ids = terminate_queued_items_for_ended_target_in_tx(
                &tx,
                self.schema_version,
                &target_id,
                "target_gone",
                answered_ms,
                now_ms,
            )?;
            terminated_set.extend(ended_ids);
        }
        for msg_id in gated_ended_ids {
            if terminated_set.contains(&msg_id) {
                out.excluded_ended_ids.push(msg_id);
            }
        }

        // 2. Cancel gated queued management items whose client pairing is revoked/superseded.
        let cols = queue_item_select_cols(self.schema_version);
        let order_by = queue_fifo_order_by(self.schema_version);
        let queued_mgmt: Vec<DeliveryQueueItem> = {
            let sql = format!(
                "SELECT {cols}
                 FROM delivery_queue
                 WHERE state = 'queued'
                   AND origin_class = 'management'
                   AND (?1 IS NULL OR seq <= ?1)
                 ORDER BY {order_by}"
            );
            let mut stmt = tx.prepare(&sql).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare revoked check on queue resume: {e}"),
                )
            })?;
            let rows = stmt
                .query_map(params![max_paused_queue_seq], decode_queue_item_row)
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query revoked check on queue resume: {e}"),
                    )
                })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("read revoked check on queue resume: {e}"),
                )
            })?
        };
        for item in queued_mgmt {
            if let Some(revoked_client_id) =
                check_management_auth_active_in_tx(&tx, &item.auth_scope)?
            {
                transition_queued_item_terminal_in_tx(
                    &tx,
                    self.schema_version,
                    &item,
                    QueueCancelMode::CancelledByRevocation {
                        client_id: &revoked_client_id,
                    },
                    answered_ms,
                    now_ms,
                )?;
                out.excluded_revoked_ids.push(item.message_id);
            }
        }

        // 3. Collect strictly eligible gated queued items (live target, NOT paused by delivery_unknown).
        let dq_order_by = if self.schema_version >= 5 {
            "COALESCE(dq.priority_seq, dq.seq) ASC, dq.seq ASC"
        } else {
            "dq.seq ASC"
        };
        {
            let sql = format!(
                "SELECT dq.message_id, dq.target_instance_id
                 FROM delivery_queue dq
                 JOIN instances i ON i.instance_id = dq.target_instance_id
                 LEFT JOIN spawn_relations sr ON sr.child_instance_id = dq.target_instance_id
                 LEFT JOIN target_queue_states tqs ON tqs.target_instance_id = dq.target_instance_id
                 WHERE dq.state = 'queued'
                   AND (?1 IS NULL OR dq.seq <= ?1)
                   AND i.ended_at IS NULL
                   AND (sr.child_instance_id IS NULL OR sr.ended_at IS NULL)
                   AND tqs.paused_reason IS NULL
                 ORDER BY {dq_order_by}"
            );
            let mut stmt = tx.prepare(&sql).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare eligible queued items on resume: {e}"),
                )
            })?;
            let rows = stmt
                .query_map(params![max_paused_queue_seq], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query eligible queued items on resume: {e}"),
                    )
                })?;
            let mut seen_targets = HashSet::new();
            for row in rows {
                let (msg_id, target_id) = row.map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read eligible queued items on resume: {e}"),
                    )
                })?;
                out.eligible_queued_ids.push(msg_id);
                if seen_targets.insert(target_id.clone()) {
                    out.eligible_target_ids.push(target_id);
                }
            }
        }

        // 4. Collect isolated unresolved `delivery_unknown` items (MUST stay paused for human
        //    `resolve_delivery`!).
        {
            let sql = if self.schema_version >= 5 {
                "SELECT dq.message_id
                 FROM delivery_queue dq
                 LEFT JOIN delivery_resolutions dr ON dr.message_id = dq.message_id
                 WHERE dq.state = 'delivery_unknown'
                   AND (dr.message_id IS NULL OR dr.resolution_state = 'pending')
                 ORDER BY dq.seq ASC"
            } else {
                "SELECT dq.message_id
                 FROM delivery_queue dq
                 WHERE dq.state = 'delivery_unknown'
                 ORDER BY dq.seq ASC"
            };
            let mut stmt = tx.prepare(sql).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare isolated unknown items on resume: {e}"),
                )
            })?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query isolated unknown items on resume: {e}"),
                    )
                })?;
            for row in rows {
                out.isolated_delivery_unknown_ids.push(row.map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read isolated unknown items on resume: {e}"),
                    )
                })?);
            }
        }

        // Clear any stale `queue_resume_gate_paused` defer_reason on gated items so progress views
        // accurately reflect resumed recovery.
        tx.execute(
            "UPDATE delivery_queue
             SET defer_reason = 'recovered_unsent', updated_at = ?1
             WHERE state = 'queued'
               AND defer_reason = 'queue_resume_gate_paused'
               AND (?2 IS NULL OR seq <= ?2)",
            params![now_ms, max_paused_queue_seq],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("clear queue_resume_gate_paused defer reason: {e}"),
            )
        })?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit prepare_queue_resume_eligibility: {e}"),
            )
        })?;
        Ok(out)
    }

    /// Read-only preview of what `prepare_queue_resume_eligibility` would resume vs exclude vs keep
    /// isolated (unbounded legacy cutoff `None`).
    pub fn preview_queue_resume_eligibility(&self) -> Result<QueueResumeEligibility, PatmatError> {
        self.preview_queue_resume_eligibility_for_cutoff(None)
    }

    /// Cutoff-scoped read-only preview matching [`Self::prepare_queue_resume_eligibility_for_cutoff`]:
    /// lists ONLY old gated items (`max_paused_queue_seq` is `None` or `dq.seq <= cutoff`) for
    /// user approval, propagates SQLite errors (never masquerading DB failures as revocation), and
    /// always reports isolated `delivery_unknown` items.
    pub fn preview_queue_resume_eligibility_for_cutoff(
        &self,
        max_paused_queue_seq: Option<i64>,
    ) -> Result<QueueResumeEligibility, PatmatError> {
        preview_queue_resume_eligibility_in_conn(
            &self.conn,
            self.schema_version,
            max_paused_queue_seq,
        )
    }

    /// Strictly read-only preview of gated `pending` v6 `notification_jobs` held back by
    /// `paused_notification_cutoff` (independent of `delivery_queue.seq`; FIX-05 × FIX-10):
    /// - `None` -> no gate active -> empty.
    /// - `Some(Some(0))` -> confirmed empty at uninstall -> empty.
    /// - `Some(Some(N))` -> inspects `pending` jobs with `seq <= N`.
    /// - `Some(None)` -> legacy/incomplete fail-closed gate -> inspects all `pending` jobs.
    pub fn preview_notification_resume_eligibility(
        &self,
        paused_notification_cutoff: Option<Option<i64>>,
    ) -> Result<NotificationResumeEligibility, PatmatError> {
        preview_notification_resume_eligibility_in_conn(
            &self.conn,
            self.schema_version,
            paused_notification_cutoff,
        )
    }

    /// Combined strictly read-only preview of both queue and notification resume eligibility on the
    /// live daemon store using independent cutoffs (exact online counterpart of
    /// [`preview_resume_eligibility_readonly`]).
    pub fn preview_resume_eligibility(
        &self,
        max_paused_queue_seq: Option<i64>,
        paused_notification_cutoff: Option<Option<i64>>,
    ) -> Result<ResumeEligibilitySnapshot, PatmatError> {
        preview_resume_eligibility_in_conn(
            &self.conn,
            self.schema_version,
            max_paused_queue_seq,
            paused_notification_cutoff,
            "live_daemon_store",
        )
    }

    /// Atomically filter gated `pending` v6 `notification_jobs` when the user confirms resuming
    /// paused pre-reinstall work (`paused_notification_cutoff`, independent of
    /// `delivery_queue.seq`; FIX-05 × FIX-10):
    /// - Skips gated pending jobs targeting already-ended instances (`stale_instance`) and syncs
    ///   legacy `notifications` projections.
    /// - Keeps gated pending jobs on `target_queue_states`-paused instances untouched in `pending`
    ///   (NEVER bypasses `delivery_unknown` target pauses).
    /// - Returns distinct live unpaused `eligible_target_ids` to nudge once the gate is cleared.
    pub fn prepare_notification_resume_eligibility(
        &mut self,
        now_ms: i64,
        paused_notification_cutoff: Option<Option<i64>>,
    ) -> Result<NotificationResumeEligibility, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(NotificationResumeEligibility::default());
        }
        let max_seq_bound: Option<i64> = match paused_notification_cutoff {
            None => return Ok(NotificationResumeEligibility::default()),
            Some(Some(max_seq)) if max_seq <= 0 => {
                return Ok(NotificationResumeEligibility::default());
            }
            Some(bound) => bound,
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare_notification_resume_eligibility tx: {e}"),
                )
            })?;

        type PendingNotifRow = (
            i64,
            String,
            String,
            i64,
            String,
            Option<i64>,
            Option<String>,
        );
        let candidates: Vec<PendingNotifRow> = {
            let mut stmt = tx
                .prepare(
                    "SELECT nj.seq, nj.task_id, nj.notification_kind, nj.revision_seq,
                            nj.target_instance_id, i.ended_at, tqs.paused_reason
                     FROM notification_jobs nj
                     JOIN instances i ON i.instance_id = nj.target_instance_id
                     LEFT JOIN target_queue_states tqs ON tqs.target_instance_id = nj.target_instance_id
                     WHERE nj.state = 'pending'
                       AND (?1 IS NULL OR nj.seq <= ?1)
                     ORDER BY nj.seq ASC",
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare notification resume candidates: {e}"),
                    )
                })?;
            let rows = stmt
                .query_map(params![max_seq_bound], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                })
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query notification resume candidates: {e}"),
                    )
                })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("read notification resume candidates: {e}"),
                )
            })?
        };

        let mut out = NotificationResumeEligibility::default();
        let mut seen_targets: HashSet<String> = HashSet::new();
        for (seq, task_id, kind_raw, revision_seq, target_id, ended_at, paused_reason) in candidates
        {
            if ended_at.is_some() {
                if let Some(kind) = NotificationKind::parse(&kind_raw) {
                    let key = NotificationJobCasKey::new(task_id, kind, revision_seq);
                    if skip_pending_notification_job_in_tx(
                        &tx,
                        self.schema_version,
                        &key,
                        "stale_instance",
                        now_ms,
                    )? {
                        out.excluded_ended_job_seqs.push(seq);
                    }
                }
            } else if paused_reason.is_some() {
                out.paused_target_job_seqs.push(seq);
            } else {
                out.eligible_job_seqs.push(seq);
                if seen_targets.insert(target_id.clone()) {
                    out.eligible_target_ids.push(target_id);
                }
            }
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit prepare_notification_resume_eligibility: {e}"),
            )
        })?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::envelope::SubjectSource;
    use patmat_core::evidence::{DeliveryState, ExecutionState, ReplyKind};
    use patmat_core::identity::{HostKind, Incarnation};
    use patmat_core::queue::{QueueMessageKind, QueueOriginClass};
    use patmat_core::results::{ResultMode, TaskKind};
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::fs;
    use tempfile::TempDir;

    use crate::{
        AskAdmission, CommitReplyParams, NewAskParams, NewTaskMetaParams, QueueBatchClaimResult,
        QueueEnqueueMeta,
    };

    fn shm_sidecar_path(db_path: &Path) -> std::path::PathBuf {
        let mut os = db_path.as_os_str().to_os_string();
        os.push("-shm");
        std::path::PathBuf::from(os)
    }

    #[test]
    fn active_work_inventory_and_wal_snapshot_preserve_zero_mutation_and_classify_all_three_categories()
     {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open(dir.path(), t0).unwrap();
        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "dev", "/tmp/dev.sock", "g1", t0, || {
                [0x11; 16]
            })
            .unwrap();
        let from_inst = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sender-1".into(),
                    source: "herdr".into(),
                },
                Some("lead"),
                t0,
                || [0x12; 16],
            )
            .unwrap();
        let target_a = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "target-a".into(),
                    source: "herdr".into(),
                },
                Some("worker-a"),
                t0,
                || [0x13; 16],
            )
            .unwrap();
        let target_b = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "target-b".into(),
                    source: "herdr".into(),
                },
                Some("worker-b"),
                t0,
                || [0x14; 16],
            )
            .unwrap();
        store
            .upsert_management_client(
                "claude-desktop",
                "claude-desktop",
                "Claude Desktop",
                "local",
                &[0xaa; 32],
                t0,
            )
            .unwrap();

        let admit_mgmt = |store: &mut Store,
                          op: &str,
                          target: &crate::InstanceRecord,
                          rand_byte: u8,
                          secret_body: &str,
                          now: i64|
         -> String {
            let ask = NewAskParams {
                operation_id: op,
                principal_id: "mgmt:claude-desktop",
                canonical_args: op.as_bytes(),
                from_type: "management",
                from_id: "mgmt:claude-desktop",
                from_connection_id: Some("conn-1"),
                from_conversation_id: Some("conv-1"),
                from_address: "Claude Desktop",
                from_session_id: None,
                from_pane_id: None,
                to_instance_id: &target.instance_id,
                to_session_id: &sess.session_id,
                to_pane_id: &target.pane_id,
                to_address: target.current_name.as_deref().unwrap_or(&target.pane_id),
                subject: "task",
                subject_source: SubjectSource::Explicit,
                body: secret_body,
                id_prefix: "mgmt",
                now_ms: now,
            };
            let auth_scope =
                patmat_core::queue::format_management_client_auth_scope("claude-desktop", t0);
            let target_label = target.current_name.as_deref().unwrap_or(&target.pane_id);
            let qmeta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::SendMessage,
                origin_class: QueueOriginClass::Management,
                from_type: "management",
                from_id: "mgmt:claude-desktop",
                auth_scope: &auth_scope,
                auth_connection_id: Some("conn-1"),
                auth_conversation_id: Some("conv-1"),
                target_host: HostKind::Herdr,
                target_session_id: &sess.session_id,
                target_instance_id: &target.instance_id,
                target_pane_id: &target.pane_id,
                target_address: target_label,
                target_display: target_label,
                subject: Some("task"),
            };
            let tmeta = NewTaskMetaParams {
                task_kind: TaskKind::ManagementSend,
                result_mode: ResultMode::AutoResult,
                parent_instance_id: None,
                target_cwd: Some("/repo"),
                target_kind: Some(&target.kind),
                target_name: target.current_name.as_deref(),
                codex_session_id: None,
                input_marker: None,
                transcript_path: None,
                transcript_baseline_offset: None,
            };
            match store
                .admit_ask_with_meta_and_queue(
                    &ask,
                    Some(&qmeta),
                    Some(&tmeta),
                    || Ok([rand_byte; 16]),
                    |id| Ok((format!("mk-{id}"), format!("env-{id}-{secret_body}"))),
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                other => panic!("expected admitted ask, got {other:?}"),
            }
        };

        // Disable auto-checkpoint so uncommitted WAL pages test our WAL snapshot path too!
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
            .unwrap();

        // 1. Running task (delivered & unanswered) on target_a.
        let running_id = admit_mgmt(
            &mut store,
            "op_46000000000000000000000000000001",
            &target_a,
            0x21,
            "SECRET_BODY_RUNNING_NEVER_LEAK",
            t0 + 10,
        );
        let claimed_run = match store
            .claim_next_delivery_batch(&target_a.instance_id, Some(&running_id), t0 + 11)
            .unwrap()
        {
            QueueBatchClaimResult::Claimed { items, .. } => items,
            other => panic!("expected claimed running item, got {other:?}"),
        };
        store
            .finish_queue_batch_delivered(
                &claimed_run,
                ExecutionState::Started,
                None,
                &[r#"{"receipt":true}"#.to_string()],
                &[None],
                false,
                t0 + 12,
            )
            .unwrap();

        // 2. Queued item on target_a behind the running task.
        let queued_id = admit_mgmt(
            &mut store,
            "op_46000000000000000000000000000002",
            &target_a,
            0x22,
            "SECRET_BODY_QUEUED_NEVER_LEAK",
            t0 + 20,
        );

        // 3. delivery_unknown item on target_b (pauses target_b).
        let unknown_id = admit_mgmt(
            &mut store,
            "op_46000000000000000000000000000003",
            &target_b,
            0x23,
            "SECRET_BODY_UNKNOWN_NEVER_LEAK",
            t0 + 30,
        );
        let claimed_unk = match store
            .claim_next_delivery_batch(&target_b.instance_id, Some(&unknown_id), t0 + 31)
            .unwrap()
        {
            QueueBatchClaimResult::Claimed { items, .. } => items,
            other => panic!("expected claimed unknown item, got {other:?}"),
        };
        store
            .finish_queue_batch_unknown_and_pause_target(
                &claimed_unk,
                ExecutionState::Unknown,
                Some("ack_lost"),
                "ack lost",
                &[r#"{"receipt":false,"delivery":"unknown"}"#.to_string()],
                &[None],
                false,
                t0 + 32,
            )
            .unwrap();

        // 4. Answered historical ask (MUST NOT count as running/queued/unknown!).
        let done_id = admit_mgmt(
            &mut store,
            "op_46000000000000000000000000000004",
            &from_inst,
            0x24,
            "SECRET_BODY_DONE",
            t0 + 40,
        );
        let claimed_done = match store
            .claim_next_delivery_batch(&from_inst.instance_id, Some(&done_id), t0 + 41)
            .unwrap()
        {
            QueueBatchClaimResult::Claimed { items, .. } => items,
            other => panic!("expected claimed done item, got {other:?}"),
        };
        store
            .finish_queue_batch_delivered(
                &claimed_done,
                ExecutionState::TurnEnded,
                None,
                &[r#"{"receipt":true}"#.to_string()],
                &[None],
                false,
                t0 + 42,
            )
            .unwrap();
        store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_46000000000000000000000000000005",
                ask_id: &done_id,
                canonical_args: b"r-done",
                caller_inst: &from_inst,
                caller_by_address: "lead@w1:p1",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "done",
                now_ms: t0 + 43,
            })
            .unwrap();

        // Live store inspection sees exact 1 running, 1 queued, 1 delivery_unknown (NEVER secret bodies).
        let live = store.inspect_active_work().unwrap();
        assert_eq!(live.summary.running_count, 1);
        assert_eq!(live.summary.queued_count, 1);
        assert_eq!(live.summary.delivery_unknown_count, 1);
        assert!(live.max_queue_seq.unwrap() >= 4);
        let live_json = serde_json::to_string(&live.summary).unwrap();
        assert!(
            !live_json.contains("SECRET_BODY_"),
            "must never leak body: {live_json}"
        );
        assert!(
            live.summary
                .items
                .iter()
                .any(|i| i.task_id == running_id && i.category == UninstallWorkCategory::Running)
        );
        assert!(
            live.summary
                .items
                .iter()
                .any(|i| i.task_id == queued_id && i.category == UninstallWorkCategory::Queued)
        );
        assert!(live.summary.items.iter().any(
            |i| i.task_id == unknown_id && i.category == UninstallWorkCategory::DeliveryUnknown
        ));

        // Zero-mutation WAL-snapshot read-only inspection sees the EXACT SAME counts WITHOUT
        // touching state.sqlite3 / -wal / -shm bytes or mtime!
        let db_path = dir.path().join("state.sqlite3");
        let wal_path = wal_sidecar_path(&db_path);
        let shm_path = shm_sidecar_path(&db_path);
        assert!(fs::metadata(&wal_path).unwrap().len() > 0);
        let snap_stat = |p: &Path| {
            let m = fs::metadata(p).unwrap();
            (m.len(), m.modified().unwrap())
        };
        let before = (
            snap_stat(&db_path),
            snap_stat(&wal_path),
            snap_stat(&shm_path),
        );
        let ro = inspect_active_work_readonly(dir.path());
        let after = (
            snap_stat(&db_path),
            snap_stat(&wal_path),
            snap_stat(&shm_path),
        );
        assert_eq!(
            before, after,
            "readonly inspection MUST NOT mutate state_dir files/mtimes"
        );
        assert!(ro.db_readable);
        assert_eq!(ro.summary.source, "readonly_store_wal_memory");
        assert!(ro.warning.is_none());
        assert_eq!(ro.summary.running_count, 1);
        assert_eq!(ro.summary.queued_count, 1);
        assert_eq!(ro.summary.delivery_unknown_count, 1);
        assert_eq!(ro.max_queue_seq, live.max_queue_seq);

        // Verify queue_resume_gate cutoff blocks claiming `queued_id` until gate is released,
        // AND prepare_queue_resume_eligibility keeps `unknown_id` isolated!
        let gated_claim = store
            .claim_next_delivery_batch_with_gate(
                &target_a.instance_id,
                None,
                Some(live.max_queue_seq),
                t0 + 50,
            )
            .unwrap();
        assert_eq!(gated_claim, QueueBatchClaimResult::QueueResumeGatePaused);

        let elig = store.prepare_queue_resume_eligibility(t0 + 60).unwrap();
        assert_eq!(elig.eligible_queued_ids, vec![queued_id.clone()]);
        assert_eq!(elig.eligible_target_ids, vec![target_a.instance_id.clone()]);
        assert_eq!(elig.isolated_delivery_unknown_ids, vec![unknown_id.clone()]);
        // Confirm target_b is STILL paused (`delivery_unknown`)!
        let tqs_b = store
            .get_target_queue_state(&target_b.instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(tqs_b.paused_reason.as_deref(), Some("delivery_unknown"));
        assert_eq!(DeliveryState::Unknown.as_str(), "unknown");
    }

    #[test]
    fn wal_memory_overlay_handles_multipage_growth_and_ignores_uncommitted_tail_frames() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite3");
        let wal_path = wal_sidecar_path(&db_path);

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE items (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
             INSERT INTO items VALUES (1, 'checkpointed');
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();

        let base_db_len = fs::metadata(&db_path).unwrap().len();
        // Grow the DB across multiple new WAL pages without checkpointing.
        let big = "x".repeat(3000);
        for i in 2..=25i64 {
            conn.execute("INSERT INTO items VALUES (?1, ?2)", params![i, &big])
                .unwrap();
        }
        assert!(
            fs::metadata(&wal_path).unwrap().len() > base_db_len,
            "WAL must grow beyond checkpointed main DB size"
        );

        let mut db_bytes = fs::read(&db_path).unwrap();
        let mut wal_bytes = fs::read(&wal_path).unwrap();
        // Append a torn/uncommitted tail frame (invalid checksum / garbage) to simulate crash tail.
        wal_bytes.extend_from_slice(&vec![0xABu8; 4096 + 24]);

        apply_wal_overlay_in_memory(&mut db_bytes, &wal_bytes, MAX_WAL_SNAP_MEMORY_BYTES).unwrap();
        let count: i64 = query_deserialized_readonly(&db_bytes, |mem_conn| {
            mem_conn.query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        })
        .unwrap();
        assert_eq!(
            count, 25,
            "all 25 committed rows across new WAL pages must be visible"
        );
    }

    #[test]
    fn empty_queue_large_autoincrement_and_legacy_schema_return_confirmed_zero_cutoff() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open(dir.path(), t0).unwrap();

        // 1. Brand-new empty DB -> confirmed cutoff `Some(0)` in both live and readonly views.
        let live_empty = store.inspect_active_work().unwrap();
        assert_eq!(live_empty.max_queue_seq, Some(0));
        assert!(live_empty.warning.is_none());
        let ro_empty = inspect_active_work_readonly(dir.path());
        assert_eq!(ro_empty.max_queue_seq, Some(0));
        assert!(ro_empty.db_readable);
        assert!(ro_empty.warning.is_none());

        // 2. Emptied `delivery_queue` after large AUTOINCREMENT history (`sqlite_sequence.seq = 5000`):
        //    cutoff is still `Some(0)`, and the next admitted row receives `seq = 5001 > 0`.
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "dev",
                "/tmp/dev-empty.sock",
                "g1",
                t0,
                || [0x31; 16],
            )
            .unwrap();
        let target = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "target-auto".into(),
                    source: "herdr".into(),
                },
                Some("worker-auto"),
                t0,
                || [0x32; 16],
            )
            .unwrap();
        store
            .upsert_management_client(
                "claude-desktop",
                "claude-desktop",
                "Claude Desktop",
                "local",
                &[0xbb; 32],
                t0,
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT OR REPLACE INTO sqlite_sequence(name, seq) VALUES ('delivery_queue', 5000)",
                [],
            )
            .unwrap();
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();

        let live_emptied = store.inspect_active_work().unwrap();
        assert_eq!(live_emptied.max_queue_seq, Some(0));
        let ro_emptied = inspect_active_work_readonly(dir.path());
        assert_eq!(ro_emptied.max_queue_seq, Some(0));
        assert!(ro_emptied.warning.is_none());

        // Next admitted row gets seq = 5001 and claims freely under cutoff `Some(Some(0))`.
        let op = "op_46000000000000000000000000005001";
        let ask = NewAskParams {
            operation_id: op,
            principal_id: "mgmt:claude-desktop",
            canonical_args: op.as_bytes(),
            from_type: "management",
            from_id: "mgmt:claude-desktop",
            from_connection_id: Some("conn-1"),
            from_conversation_id: Some("conv-1"),
            from_address: "Claude Desktop",
            from_session_id: None,
            from_pane_id: None,
            to_instance_id: &target.instance_id,
            to_session_id: &sess.session_id,
            to_pane_id: &target.pane_id,
            to_address: "worker-auto",
            subject: "new",
            subject_source: SubjectSource::Explicit,
            body: "hello",
            id_prefix: "mgmt",
            now_ms: t0 + 10,
        };
        let auth_scope =
            patmat_core::queue::format_management_client_auth_scope("claude-desktop", t0);
        let qmeta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::SendMessage,
            origin_class: QueueOriginClass::Management,
            from_type: "management",
            from_id: "mgmt:claude-desktop",
            auth_scope: &auth_scope,
            auth_connection_id: Some("conn-1"),
            auth_conversation_id: Some("conv-1"),
            target_host: HostKind::Herdr,
            target_session_id: &sess.session_id,
            target_instance_id: &target.instance_id,
            target_pane_id: &target.pane_id,
            target_address: "worker-auto",
            target_display: "worker-auto",
            subject: Some("new"),
        };
        let admitted_id = match store
            .admit_ask_with_meta_and_queue(
                &ask,
                Some(&qmeta),
                None,
                || Ok([0x33; 16]),
                |id| Ok((format!("mk-{id}"), format!("env-{id}"))),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            other => panic!("expected admitted ask, got {other:?}"),
        };
        let qitem = store.get_queue_item(&admitted_id).unwrap().unwrap();
        assert_eq!(qitem.seq, 5001);
        let claim = store
            .claim_next_delivery_batch_with_gate(
                &target.instance_id,
                Some(&admitted_id),
                Some(Some(0)),
                t0 + 11,
            )
            .unwrap();
        assert!(matches!(claim, QueueBatchClaimResult::Claimed { .. }));

        // 3. Confirmed older schema without `delivery_queue` table -> cutoff `Some(0)`, no warning.
        let legacy_dir = TempDir::new().unwrap();
        let legacy_db = legacy_dir.path().join("state.sqlite3");
        {
            let conn = Connection::open(&legacy_db).unwrap();
            conn.execute_batch(
                "PRAGMA user_version = 2;
                 CREATE TABLE instances (instance_id TEXT PRIMARY KEY, ended_at INTEGER NULL);",
            )
            .unwrap();
        }
        let ro_legacy = inspect_active_work_readonly(legacy_dir.path());
        assert!(ro_legacy.db_exists);
        assert!(ro_legacy.db_readable);
        assert!(ro_legacy.warning.is_none());
        assert_eq!(ro_legacy.max_queue_seq, Some(0));
    }

    #[test]
    fn truncated_wal_and_snapshot_overflow_fail_closed_never_returning_stale_main_db_cutoff() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let db_path = dir.path().join("state.sqlite3");
        let wal_path = wal_sidecar_path(&db_path);

        // Seed main DB with seq=1 checkpointed, then add WAL-only seq=2 without checkpointing.
        {
            let mut store = Store::open(dir.path(), t0).unwrap();
            let sess = store
                .upsert_workspace_session(
                    HostKind::Herdr,
                    "dev",
                    "/tmp/dev-wal.sock",
                    "g1",
                    t0,
                    || [0x41; 16],
                )
                .unwrap();
            let target = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p2",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "wal-target".into(),
                        source: "herdr".into(),
                    },
                    Some("worker-wal"),
                    t0,
                    || [0x42; 16],
                )
                .unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "claude-desktop",
                    "Claude Desktop",
                    "local",
                    &[0xcc; 32],
                    t0,
                )
                .unwrap();
            let admit = |store: &mut Store, op: &str, rb: u8, now: i64| {
                let ask = NewAskParams {
                    operation_id: op,
                    principal_id: "mgmt:claude-desktop",
                    canonical_args: op.as_bytes(),
                    from_type: "management",
                    from_id: "mgmt:claude-desktop",
                    from_connection_id: Some("conn-1"),
                    from_conversation_id: Some("conv-1"),
                    from_address: "Claude Desktop",
                    from_session_id: None,
                    from_pane_id: None,
                    to_instance_id: &target.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: &target.pane_id,
                    to_address: "worker-wal",
                    subject: "wal",
                    subject_source: SubjectSource::Explicit,
                    body: "body",
                    id_prefix: "mgmt",
                    now_ms: now,
                };
                let scope =
                    patmat_core::queue::format_management_client_auth_scope("claude-desktop", t0);
                let qmeta = QueueEnqueueMeta {
                    message_kind: QueueMessageKind::SendMessage,
                    origin_class: QueueOriginClass::Management,
                    from_type: "management",
                    from_id: "mgmt:claude-desktop",
                    auth_scope: &scope,
                    auth_connection_id: Some("conn-1"),
                    auth_conversation_id: Some("conv-1"),
                    target_host: HostKind::Herdr,
                    target_session_id: &sess.session_id,
                    target_instance_id: &target.instance_id,
                    target_pane_id: &target.pane_id,
                    target_address: "worker-wal",
                    target_display: "worker-wal",
                    subject: Some("wal"),
                };
                store
                    .admit_ask_with_meta_and_queue(
                        &ask,
                        Some(&qmeta),
                        None,
                        || Ok([rb; 16]),
                        |id| Ok((format!("mk-{id}"), format!("env-{id}"))),
                    )
                    .unwrap()
            };

            let _seq1 = admit(
                &mut store,
                "op_46000000000000000000000000000101",
                0x43,
                t0 + 1,
            );
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
                .unwrap();
            let _seq2_wal_only = admit(
                &mut store,
                "op_46000000000000000000000000000102",
                0x44,
                t0 + 2,
            );

            let db_snap = fs::read(&db_path).unwrap();
            let wal_snap = fs::read(&wal_path).unwrap();
            assert!(wal_snap.len() >= SQLITE_WAL_HEADER_BYTES);
            drop(store);
            fs::write(&db_path, &db_snap).unwrap();
            fs::write(&wal_path, &wal_snap).unwrap();
            let _ = fs::remove_file(shm_sidecar_path(&db_path));
        }

        // Control: complete WAL replay sees seq=2 with zero warning.
        let complete = inspect_active_work_readonly(dir.path());
        assert_eq!(complete.max_queue_seq, Some(2));
        assert_eq!(complete.summary.queued_count, 2);
        assert!(complete.warning.is_none());

        // 1. Snapshot memory limit overflow -> MUST fail closed (`max_queue_seq == None`,
        //    `max_notification_seq == None`, warning set), NEVER reopening the path via SQLite
        //    URI and NEVER returning stale main DB seq=1 as cutoff!
        let overflow = inspect_active_work_readonly_with_limit(dir.path(), 4096);
        assert!(overflow.db_exists);
        assert!(
            !overflow.db_readable,
            "when DB itself exceeds in-memory limit, must fail closed without unsafe SQLite URI reopen"
        );
        assert_eq!(overflow.summary.source, "readonly_store_unavailable");
        assert_eq!(
            overflow.max_queue_seq, None,
            "overflowed snapshot MUST NEVER return stale main DB max_seq"
        );
        assert_eq!(overflow.max_notification_seq, None);
        assert!(
            overflow
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("exceeds in-memory snapshot limit")),
            "expected snapshot limit warning, got {:?}",
            overflow.warning
        );

        // 1b. WAL-only overflow (DB fits within limit, WAL exceeds limit): safe in-memory main DB
        //     degraded display works WITHOUT SQLite URI reopen, while BOTH cutoffs stay `None`!
        let db_len = fs::metadata(&db_path).unwrap().len();
        let wal_orig = fs::read(&wal_path).unwrap();
        let big_wal_len = db_len + 8192;
        {
            let mut padded = wal_orig.clone();
            padded.resize(big_wal_len as usize, 0);
            fs::write(&wal_path, &padded).unwrap();
        }
        let wal_only_overflow = inspect_active_work_readonly_with_limit(dir.path(), db_len + 4096);
        assert!(wal_only_overflow.db_exists);
        assert!(wal_only_overflow.db_readable);
        assert_eq!(
            wal_only_overflow.summary.source,
            "readonly_store_degraded_stale_wal"
        );
        assert_eq!(wal_only_overflow.max_queue_seq, None);
        assert_eq!(wal_only_overflow.max_notification_seq, None);
        assert!(
            wal_only_overflow
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("exceeds in-memory snapshot limit")),
            "expected WAL snapshot limit warning, got {:?}",
            wal_only_overflow.warning
        );
        fs::write(&wal_path, &wal_orig).unwrap();

        // 2. Truncated 1..31 byte WAL headers -> `apply_wal_overlay_in_memory` rejects AND
        //    `inspect_active_work_readonly` returns `max_queue_seq == None` + warning.
        let valid_db = fs::read(&db_path).unwrap();
        for trunc_len in [1usize, 16, 31] {
            let mut db_copy = valid_db.clone();
            let short_wal = vec![0x37u8; trunc_len];
            let err =
                apply_wal_overlay_in_memory(&mut db_copy, &short_wal, MAX_WAL_SNAP_MEMORY_BYTES)
                    .unwrap_err();
            assert!(
                err.contains("truncated SQLite WAL header"),
                "len={trunc_len} expected truncated header error, got {err}"
            );

            fs::write(&wal_path, &short_wal).unwrap();
            let snap = inspect_active_work_readonly(dir.path());
            assert_eq!(
                snap.max_queue_seq, None,
                "truncated {trunc_len}B WAL MUST NOT leak stale main DB cutoff"
            );
            assert!(
                snap.warning
                    .as_deref()
                    .is_some_and(|w| w.contains("truncated SQLite WAL header")),
                "expected truncated WAL warning, got {:?}",
                snap.warning
            );
        }

        // 3. Symlinked WAL sidecar -> fail closed (`max_queue_seq == None`, warning set).
        #[cfg(unix)]
        {
            fs::remove_file(&wal_path).unwrap();
            let target_file = dir.path().join("other-wal");
            fs::write(&target_file, b"hello").unwrap();
            std::os::unix::fs::symlink(&target_file, &wal_path).unwrap();
            let snap = inspect_active_work_readonly(dir.path());
            assert_eq!(snap.max_queue_seq, None);
            assert!(
                snap.warning
                    .as_deref()
                    .is_some_and(|w| w.contains("symlinked or non-regular WAL")),
                "expected symlink WAL warning, got {:?}",
                snap.warning
            );
        }
    }

    #[test]
    fn cutoff_scoped_preview_and_confirm_respect_fifo_real_seq_and_propagate_sql_errors() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open(dir.path(), t0).unwrap();

        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "dev",
                "/tmp/dev-scope.sock",
                "g1",
                t0,
                || [0x51; 16],
            )
            .unwrap();
        let target_a = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "scope-a".into(),
                    source: "herdr".into(),
                },
                Some("worker-a"),
                t0,
                || [0x52; 16],
            )
            .unwrap();
        let target_b = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "scope-b".into(),
                    source: "herdr".into(),
                },
                Some("worker-b"),
                t0,
                || [0x53; 16],
            )
            .unwrap();
        store
            .upsert_management_client(
                "claude-desktop",
                "claude-desktop",
                "Claude Desktop",
                "local",
                &[0xdd; 32],
                t0,
            )
            .unwrap();

        let admit = |store: &mut Store,
                     op: &str,
                     target: &crate::InstanceRecord,
                     rb: u8,
                     now: i64|
         -> String {
            let ask = NewAskParams {
                operation_id: op,
                principal_id: "mgmt:claude-desktop",
                canonical_args: op.as_bytes(),
                from_type: "management",
                from_id: "mgmt:claude-desktop",
                from_connection_id: Some("conn-1"),
                from_conversation_id: Some("conv-1"),
                from_address: "Claude Desktop",
                from_session_id: None,
                from_pane_id: None,
                to_instance_id: &target.instance_id,
                to_session_id: &sess.session_id,
                to_pane_id: &target.pane_id,
                to_address: target.current_name.as_deref().unwrap_or(&target.pane_id),
                subject: "scope",
                subject_source: SubjectSource::Explicit,
                body: "body",
                id_prefix: "mgmt",
                now_ms: now,
            };
            let scope =
                patmat_core::queue::format_management_client_auth_scope("claude-desktop", t0);
            let label = target.current_name.as_deref().unwrap_or(&target.pane_id);
            let qmeta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::SendMessage,
                origin_class: QueueOriginClass::Management,
                from_type: "management",
                from_id: "mgmt:claude-desktop",
                auth_scope: &scope,
                auth_connection_id: Some("conn-1"),
                auth_conversation_id: Some("conv-1"),
                target_host: HostKind::Herdr,
                target_session_id: &sess.session_id,
                target_instance_id: &target.instance_id,
                target_pane_id: &target.pane_id,
                target_address: label,
                target_display: label,
                subject: Some("scope"),
            };
            match store
                .admit_ask_with_meta_and_queue(
                    &ask,
                    Some(&qmeta),
                    None,
                    || Ok([rb; 16]),
                    |id| Ok((format!("mk-{id}"), format!("env-{id}"))),
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                other => panic!("expected admitted ask, got {other:?}"),
            }
        };

        // Old A (seq=1), then gate cutoff = Some(1), then New A (seq=2), New B (seq=3).
        let old_a = admit(
            &mut store,
            "op_46000000000000000000000000000201",
            &target_a,
            0x54,
            t0 + 1,
        );
        let cutoff = store.inspect_active_work().unwrap().max_queue_seq.unwrap();
        assert_eq!(cutoff, 1);

        let new_a = admit(
            &mut store,
            "op_46000000000000000000000000000202",
            &target_a,
            0x55,
            t0 + 2,
        );
        let new_b = admit(
            &mut store,
            "op_46000000000000000000000000000203",
            &target_b,
            0x56,
            t0 + 3,
        );

        // Give `new_b` an artificial low `priority_seq = 0` to verify gate checks real `seq`, NEVER `priority_seq`.
        store
            .connection()
            .execute(
                "UPDATE delivery_queue SET priority_seq = 0 WHERE message_id = ?1",
                params![&new_b],
            )
            .unwrap();

        // Target A head (`old_a`, seq=1) is paused -> `new_a` CANNOT jump ahead of `old_a`.
        assert_eq!(
            store
                .claim_next_delivery_batch_with_gate(
                    &target_a.instance_id,
                    None,
                    Some(Some(cutoff)),
                    t0 + 10,
                )
                .unwrap(),
            QueueBatchClaimResult::QueueResumeGatePaused
        );
        // Target B (`new_b`, seq=3 > 1, even with priority_seq=0) claims normally!
        let b_claim = store
            .claim_next_delivery_batch_with_gate(
                &target_b.instance_id,
                Some(&new_b),
                Some(Some(cutoff)),
                t0 + 10,
            )
            .unwrap();
        assert!(matches!(b_claim, QueueBatchClaimResult::Claimed { .. }));

        // Preview & prepare scoped to `Some(cutoff)` include ONLY `old_a`, NEVER `new_a`!
        let prev = store
            .preview_queue_resume_eligibility_for_cutoff(Some(cutoff))
            .unwrap();
        assert_eq!(prev.eligible_queued_ids, vec![old_a.clone()]);
        assert!(!prev.eligible_queued_ids.contains(&new_a));
        assert_eq!(prev.eligible_target_ids, vec![target_a.instance_id.clone()]);
        assert!(prev.excluded_revoked_ids.is_empty());

        let prep = store
            .prepare_queue_resume_eligibility_for_cutoff(t0 + 15, Some(cutoff))
            .unwrap();
        assert_eq!(prep, prev);
        let new_a_item = store.get_queue_item(&new_a).unwrap().unwrap();
        assert_eq!(new_a_item.state, patmat_core::queue::QueueItemState::Queued);

        // SQLite failure in management auth lookup MUST propagate `StoreFailure`, NEVER masquerade
        // as `excluded_revoked_ids`!
        store
            .connection()
            .execute_batch("DROP TABLE management_clients;")
            .unwrap();
        let err = store
            .preview_queue_resume_eligibility_for_cutoff(Some(cutoff))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::StoreFailure);
        assert!(
            err.message.contains("preview management auth check"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn fix05_fix10_notification_cutoff_snapshot_wal_degraded_and_resume_eligibility() {
        use crate::{
            EnqueueNotificationJobParams, NotificationJobState, NotificationKind,
            NotificationTaskKind,
        };

        let t0 = 1_700_000_000_000i64;

        // 1. Absent DB -> `max_notification_seq: None`, `pending_notification_count: 0`.
        let absent_dir = TempDir::new().unwrap();
        let absent_snap = inspect_active_work_readonly(absent_dir.path());
        assert!(!absent_snap.db_exists);
        assert_eq!(absent_snap.max_notification_seq, None);
        assert_eq!(absent_snap.pending_notification_count, 0);

        // 2. Pre-v6 (v5) DB without `notification_jobs` -> complete snapshot reports `Some(0)`!
        let v5_dir = TempDir::new().unwrap();
        let v5_migrations: &[(i64, &str)] = &[
            (1, include_str!("migrations/0001_initial.sql")),
            (2, include_str!("migrations/0002_phase2.sql")),
            (3, include_str!("migrations/0003_delivery_queue.sql")),
            (4, include_str!("migrations/0004_phase3_turns_results.sql")),
            (5, include_str!("migrations/0005_delivery_recovery.sql")),
        ];
        {
            let v5 = Store::open_with_migrations(v5_dir.path(), t0, 5, v5_migrations).unwrap();
            let live_v5 = v5.inspect_active_work().unwrap();
            assert_eq!(live_v5.max_notification_seq, Some(0));
            assert_eq!(live_v5.pending_notification_count, 0);
        }
        let ro_v5 = inspect_active_work_readonly(v5_dir.path());
        assert!(ro_v5.db_readable);
        assert!(ro_v5.warning.is_none());
        assert_eq!(ro_v5.max_notification_seq, Some(0));
        assert_eq!(ro_v5.pending_notification_count, 0);

        // 3. Empty v6 DB -> complete snapshot reports `Some(0)`.
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), t0).unwrap();
        let empty_live = store.inspect_active_work().unwrap();
        assert_eq!(empty_live.max_notification_seq, Some(0));
        assert_eq!(empty_live.pending_notification_count, 0);

        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "s1", "/tmp/s1.sock", "g1", t0, || {
                [0xc1; 16]
            })
            .unwrap();
        let live_t = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "v1:live".into(),
                    source: "herdr".into(),
                },
                Some("live"),
                t0,
                || [0xc2; 16],
            )
            .unwrap();
        let ended_t = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "v1:ended".into(),
                    source: "herdr".into(),
                },
                Some("ended"),
                t0,
                || [0xc3; 16],
            )
            .unwrap();
        let paused_t = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "v1:paused".into(),
                    source: "herdr".into(),
                },
                Some("paused"),
                t0,
                || [0xc4; 16],
            )
            .unwrap();

        // Checkpoint baseline so subsequent notification jobs live strictly in uncheckpointed WAL!
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        store
            .connection()
            .execute_batch("PRAGMA wal_autocheckpoint = 0;")
            .unwrap();

        let j_live = store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: "t-live-1",
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &live_t.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: t0 + 10,
            })
            .unwrap()
            .into_record();
        let j_ended = store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: "t-ended-2",
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &ended_t.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: t0 + 11,
            })
            .unwrap()
            .into_record();
        let j_paused = store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: "t-paused-3",
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &paused_t.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: t0 + 12,
            })
            .unwrap()
            .into_record();

        let cutoff_n = j_paused.seq;
        assert_eq!(cutoff_n, 3);

        // Live & WAL-memory read-only snapshot BOTH observe exact `Some(3)` and 3 pending jobs!
        let live_snap = store.inspect_active_work().unwrap();
        assert_eq!(live_snap.max_notification_seq, Some(cutoff_n));
        assert_eq!(live_snap.pending_notification_count, 3);

        let wal_path = wal_sidecar_path(store.db_path());
        assert!(fs::metadata(&wal_path).unwrap().len() > 0);
        let ro_wal = inspect_active_work_readonly(dir.path());
        assert!(ro_wal.db_readable);
        assert!(ro_wal.warning.is_none());
        assert_eq!(ro_wal.summary.source, "readonly_store_wal_memory");
        assert_eq!(ro_wal.max_notification_seq, Some(cutoff_n));
        assert_eq!(ro_wal.pending_notification_count, 3);

        // Degraded stale-WAL fallback (memory limit too small) MUST return `max_notification_seq: None`
        // (fail-closed, NEVER leaking stale main DB `0` as an allow cutoff!).
        let degraded = inspect_active_work_readonly_with_limit(dir.path(), 64);
        assert!(degraded.warning.is_some());
        assert_eq!(degraded.max_queue_seq, None);
        assert_eq!(degraded.max_notification_seq, None);

        // Enqueue a post-cutoff job (`seq = 4 > cutoff_n`), end `ended_t`, and pause `paused_t`.
        let j_new = store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: "t-new-4",
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &live_t.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: t0 + 20,
            })
            .unwrap()
            .into_record();
        assert!(j_new.seq > cutoff_n);

        store.end_instance(&ended_t.instance_id, t0 + 25).unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO target_queue_states (
                     target_instance_id, target_host, target_session_id,
                     paused_reason, paused_item_id, paused_at, updated_at
                 ) VALUES (?1, 'herdr', ?2, 'delivery_unknown', NULL, ?3, ?3)",
                params![&paused_t.instance_id, &sess.session_id, t0 + 26],
            )
            .unwrap();

        // 4. Cutoff gating across all 4 cutoff shapes:
        //    - `None` (no gate) -> empty gated eligibility.
        assert_eq!(
            store.preview_notification_resume_eligibility(None).unwrap(),
            NotificationResumeEligibility::default()
        );
        //    - `Some(Some(0))` (confirmed empty) -> empty gated eligibility.
        assert_eq!(
            store
                .preview_notification_resume_eligibility(Some(Some(0)))
                .unwrap(),
            NotificationResumeEligibility::default()
        );
        //    - `Some(None)` (legacy/incomplete fail-closed) -> includes ALL 4 pending jobs!
        let prev_all = store
            .preview_notification_resume_eligibility(Some(None))
            .unwrap();
        assert_eq!(prev_all.eligible_job_seqs, vec![j_live.seq, j_new.seq]);
        assert_eq!(
            prev_all.eligible_target_ids,
            vec![live_t.instance_id.clone()]
        );
        assert_eq!(prev_all.excluded_ended_job_seqs, vec![j_ended.seq]);
        assert_eq!(prev_all.paused_target_job_seqs, vec![j_paused.seq]);

        //    - `Some(Some(cutoff_n))` -> includes ONLY `seq <= cutoff_n` (`j_live`, `j_ended`, `j_paused`),
        //      NEVER `j_new`!
        let prev_cut = store
            .preview_notification_resume_eligibility(Some(Some(cutoff_n)))
            .unwrap();
        assert_eq!(prev_cut.eligible_job_seqs, vec![j_live.seq]);
        assert_eq!(
            prev_cut.eligible_target_ids,
            vec![live_t.instance_id.clone()]
        );
        assert_eq!(prev_cut.excluded_ended_job_seqs, vec![j_ended.seq]);
        assert_eq!(prev_cut.paused_target_job_seqs, vec![j_paused.seq]);

        // Prepare under `Some(Some(cutoff_n))`: atomically skips `j_ended` (`stale_instance`),
        // leaves `j_paused` untouched in `pending`, and leaves `j_new` untouched in `pending`!
        let prep_cut = store
            .prepare_notification_resume_eligibility(t0 + 30, Some(Some(cutoff_n)))
            .unwrap();
        assert_eq!(prep_cut, prev_cut);
        let ended_after = store
            .get_notification_job(&j_ended.cas_key())
            .unwrap()
            .unwrap();
        assert_eq!(ended_after.state, NotificationJobState::Skipped);
        assert_eq!(ended_after.error_code.as_deref(), Some("stale_instance"));
        assert_eq!(
            store
                .get_notification_job(&j_paused.cas_key())
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Pending
        );
        assert_eq!(
            store
                .get_notification_job(&j_new.cas_key())
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Pending
        );
    }

    fn snapshot_dir_entries(dir: &Path) -> BTreeMap<String, (u64, Option<SystemTime>)> {
        let mut out = BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(entry.path()).unwrap();
            out.insert(name, (meta.len(), meta.modified().ok()));
        }
        out
    }

    fn admit_test_mgmt_ask(
        store: &mut Store,
        target: &crate::InstanceRecord,
        client_id: &str,
        paired_at: i64,
        op: &str,
        rb: u8,
        now_ms: i64,
    ) -> String {
        let sess_id = target.session_id.as_str();
        let principal = format!("mgmt:{client_id}");
        let ask = NewAskParams {
            operation_id: op,
            principal_id: &principal,
            canonical_args: op.as_bytes(),
            from_type: "management",
            from_id: &principal,
            from_connection_id: Some("conn-1"),
            from_conversation_id: Some("conv-1"),
            from_address: client_id,
            from_session_id: None,
            from_pane_id: None,
            to_instance_id: &target.instance_id,
            to_session_id: sess_id,
            to_pane_id: &target.pane_id,
            to_address: target.current_name.as_deref().unwrap_or(&target.pane_id),
            subject: "fix22",
            subject_source: SubjectSource::Explicit,
            body: "body",
            id_prefix: "mgmt",
            now_ms,
        };
        let scope = patmat_core::queue::format_management_client_auth_scope(client_id, paired_at);
        let label = target.current_name.as_deref().unwrap_or(&target.pane_id);
        let qmeta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::SendMessage,
            origin_class: QueueOriginClass::Management,
            from_type: "management",
            from_id: &principal,
            auth_scope: &scope,
            auth_connection_id: Some("conn-1"),
            auth_conversation_id: Some("conv-1"),
            target_host: HostKind::Herdr,
            target_session_id: sess_id,
            target_instance_id: &target.instance_id,
            target_pane_id: &target.pane_id,
            target_address: label,
            target_display: label,
            subject: Some("fix22"),
        };
        match store
            .admit_ask_with_meta_and_queue(
                &ask,
                Some(&qmeta),
                None,
                || Ok([rb; 16]),
                |id| Ok((format!("mk-{id}"), format!("env-{id}"))),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            other => panic!("expected admitted ask, got {other:?}"),
        }
    }

    #[test]
    fn fix22_no_wal_empty_wal_and_valid_wal_zero_temp_files_and_zero_shm_creation() {
        use crate::{EnqueueNotificationJobParams, NotificationKind, NotificationTaskKind};

        let t0 = 1_700_000_000_000i64;

        // 0. Absent DB -> db_exists == false, zero files created.
        let absent_dir = TempDir::new().unwrap();
        let absent_before = snapshot_dir_entries(absent_dir.path());
        let absent_work = inspect_active_work_readonly(absent_dir.path());
        assert!(!absent_work.db_exists);
        assert!(!absent_work.db_readable);
        assert_eq!(absent_work.summary.source, "readonly_store_absent");
        assert_eq!(absent_work.max_queue_seq, None);
        assert_eq!(absent_work.max_notification_seq, None);
        let absent_elig = preview_resume_eligibility_readonly(absent_dir.path(), None, Some(None))
            .expect("absent DB should succeed cleanly");
        assert!(!absent_elig.db_exists);
        assert!(!absent_elig.db_readable);
        assert_eq!(absent_elig.source, "readonly_store_absent");
        assert_eq!(absent_elig.queue, QueueResumeEligibility::default());
        assert_eq!(
            absent_elig.notifications,
            NotificationResumeEligibility::default()
        );
        assert_eq!(absent_before, snapshot_dir_entries(absent_dir.path()));

        // Seed a DB with checkpointed queue item seq=1 + notification seq=1, then WAL-only seq=2.
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite3");
        let wal_path = wal_sidecar_path(&db_path);
        let shm_path = shm_sidecar_path(&db_path);

        let (
            q1,
            q2,
            n1,
            n2,
            live_id,
            expected_ckpt,
            expected_wal,
            db_ckpt_bytes,
            db_wal_bytes,
            wal_bytes,
        ) = {
            let mut store = Store::open(dir.path(), t0).unwrap();
            let sess = store
                .upsert_workspace_session(
                    HostKind::Herdr,
                    "dev",
                    "/tmp/fix22-wal.sock",
                    "g1",
                    t0,
                    || [0x61; 16],
                )
                .unwrap();
            let target = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "fix22-live".into(),
                        source: "herdr".into(),
                    },
                    Some("worker"),
                    t0,
                    || [0x62; 16],
                )
                .unwrap();
            store
                .upsert_management_client("desktop", "desktop", "Desktop", "local", &[0xaa; 32], t0)
                .unwrap();
            let q1 = admit_test_mgmt_ask(
                &mut store,
                &target,
                "desktop",
                t0,
                "op_22000000000000000000000000000001",
                0x63,
                t0 + 1,
            );
            let n1 = store
                .enqueue_notification_job(&EnqueueNotificationJobParams {
                    task_id: "fix22-n1",
                    task_kind: NotificationTaskKind::Tell,
                    notification_kind: NotificationKind::TargetClosed,
                    revision_seq: 0,
                    target_instance_id: &target.instance_id,
                    close_reason: Some("close_agent"),
                    payload_json: None,
                    now_ms: t0 + 2,
                })
                .unwrap()
                .into_record()
                .seq;
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
                .unwrap();
            let expected_ckpt = store.preview_resume_eligibility(None, Some(None)).unwrap();
            let db_ckpt_bytes = fs::read(&db_path).unwrap();

            // Add WAL-only rows (never checkpointed!).
            let q2 = admit_test_mgmt_ask(
                &mut store,
                &target,
                "desktop",
                t0,
                "op_22000000000000000000000000000002",
                0x64,
                t0 + 3,
            );
            let n2 = store
                .enqueue_notification_job(&EnqueueNotificationJobParams {
                    task_id: "fix22-n2",
                    task_kind: NotificationTaskKind::Tell,
                    notification_kind: NotificationKind::TargetClosed,
                    revision_seq: 0,
                    target_instance_id: &target.instance_id,
                    close_reason: Some("close_agent"),
                    payload_json: None,
                    now_ms: t0 + 4,
                })
                .unwrap()
                .into_record()
                .seq;
            let expected_wal = store.preview_resume_eligibility(None, Some(None)).unwrap();
            let db_wal_bytes = fs::read(&db_path).unwrap();
            let wal_bytes = fs::read(&wal_path).unwrap();
            assert!(!wal_bytes.is_empty());
            drop(store);
            (
                q1,
                q2,
                n1,
                n2,
                target.instance_id,
                expected_ckpt,
                expected_wal,
                db_ckpt_bytes,
                db_wal_bytes,
                wal_bytes,
            )
        };

        // 1. No WAL sidecar at all -> uses in-memory deserialization, zero `-shm`, zero temp files.
        fs::write(&db_path, &db_ckpt_bytes).unwrap();
        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_file(&shm_path);
        assert!(!wal_path.exists());
        assert!(!shm_path.exists());
        let before_no_wal = snapshot_dir_entries(dir.path());

        let work_no_wal = inspect_active_work_readonly(dir.path());
        assert!(work_no_wal.db_readable);
        assert!(work_no_wal.warning.is_none());
        assert_eq!(work_no_wal.summary.source, "readonly_store");
        assert_eq!(work_no_wal.max_queue_seq, Some(1));
        assert_eq!(work_no_wal.max_notification_seq, Some(1));

        let elig_no_wal =
            preview_resume_eligibility_readonly(dir.path(), None, Some(None)).unwrap();
        assert_eq!(elig_no_wal.source, "readonly_store");
        assert_eq!(elig_no_wal.queue, expected_ckpt.queue);
        assert_eq!(elig_no_wal.notifications, expected_ckpt.notifications);
        assert_eq!(elig_no_wal.max_queue_seq, Some(1));
        assert_eq!(elig_no_wal.max_notification_seq, Some(1));
        assert_eq!(elig_no_wal.queue.eligible_queued_ids, vec![q1.clone()]);
        assert_eq!(elig_no_wal.notifications.eligible_job_seqs, vec![n1]);
        assert!(
            !shm_path.exists(),
            "no-WAL inspection must never create -shm"
        );
        assert_eq!(
            before_no_wal,
            snapshot_dir_entries(dir.path()),
            "no-WAL inspection must create zero files and preserve mtimes"
        );

        // 2. Empty 0-byte WAL sidecar -> uses in-memory deserialization, zero `-shm`, zero temp files.
        fs::write(&wal_path, []).unwrap();
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
        let before_empty_wal = snapshot_dir_entries(dir.path());

        let work_empty_wal = inspect_active_work_readonly(dir.path());
        assert!(work_empty_wal.db_readable);
        assert!(work_empty_wal.warning.is_none());
        assert_eq!(work_empty_wal.summary.source, "readonly_store");
        assert_eq!(work_empty_wal.max_queue_seq, Some(1));
        assert_eq!(work_empty_wal.max_notification_seq, Some(1));

        let elig_empty_wal =
            preview_resume_eligibility_readonly(dir.path(), None, Some(None)).unwrap();
        assert_eq!(elig_empty_wal.source, "readonly_store");
        assert_eq!(elig_empty_wal.queue, expected_ckpt.queue);
        assert_eq!(elig_empty_wal.notifications, expected_ckpt.notifications);
        assert!(
            !shm_path.exists(),
            "empty-WAL inspection must never create -shm"
        );
        assert_eq!(
            before_empty_wal,
            snapshot_dir_entries(dir.path()),
            "empty-WAL inspection must create zero files and preserve mtimes"
        );

        // 3. Valid uncheckpointed WAL sidecar -> overlays WAL purely in RAM, zero `-shm`, zero temp files.
        fs::write(&db_path, &db_wal_bytes).unwrap();
        fs::write(&wal_path, &wal_bytes).unwrap();
        let _ = fs::remove_file(&shm_path);
        let before_valid_wal = snapshot_dir_entries(dir.path());

        let work_valid_wal = inspect_active_work_readonly(dir.path());
        assert!(work_valid_wal.db_readable);
        assert!(work_valid_wal.warning.is_none());
        assert_eq!(work_valid_wal.summary.source, "readonly_store_wal_memory");
        assert_eq!(work_valid_wal.max_queue_seq, Some(2));
        assert_eq!(work_valid_wal.max_notification_seq, Some(2));

        let elig_valid_wal =
            preview_resume_eligibility_readonly(dir.path(), None, Some(None)).unwrap();
        assert_eq!(elig_valid_wal.source, "readonly_store_wal_memory");
        assert_eq!(elig_valid_wal.queue, expected_wal.queue);
        assert_eq!(elig_valid_wal.notifications, expected_wal.notifications);
        assert_eq!(elig_valid_wal.max_queue_seq, Some(2));
        assert_eq!(elig_valid_wal.max_notification_seq, Some(2));
        assert_eq!(elig_valid_wal.queue.eligible_queued_ids, vec![q1, q2]);
        assert_eq!(elig_valid_wal.notifications.eligible_job_seqs, vec![n1, n2]);
        assert_eq!(elig_valid_wal.merged_eligible_target_ids(), vec![live_id]);
        assert!(
            !shm_path.exists(),
            "valid-WAL inspection must never create -shm"
        );
        assert_eq!(
            before_valid_wal,
            snapshot_dir_entries(dir.path()),
            "valid-WAL inspection must create zero files and preserve mtimes"
        );
    }

    #[test]
    fn fix22_corrupted_oversized_and_unreadable_wal_fail_closed_never_fabricating_zero() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let db_path = dir.path().join("state.sqlite3");
        let wal_path = wal_sidecar_path(&db_path);
        let shm_path = shm_sidecar_path(&db_path);

        let (db_bytes, wal_bytes) = {
            let mut store = Store::open(dir.path(), t0).unwrap();
            let sess = store
                .upsert_workspace_session(
                    HostKind::Herdr,
                    "dev",
                    "/tmp/fix22-err.sock",
                    "g1",
                    t0,
                    || [0x71; 16],
                )
                .unwrap();
            let target = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "fix22-err".into(),
                        source: "herdr".into(),
                    },
                    Some("worker"),
                    t0,
                    || [0x72; 16],
                )
                .unwrap();
            store
                .upsert_management_client("desktop", "desktop", "Desktop", "local", &[0xbb; 32], t0)
                .unwrap();
            let _q1 = admit_test_mgmt_ask(
                &mut store,
                &target,
                "desktop",
                t0,
                "op_22000000000000000000000000000101",
                0x73,
                t0 + 1,
            );
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
                .unwrap();
            let _q2 = admit_test_mgmt_ask(
                &mut store,
                &target,
                "desktop",
                t0,
                "op_22000000000000000000000000000102",
                0x74,
                t0 + 2,
            );
            let db_bytes = fs::read(&db_path).unwrap();
            let wal_bytes = fs::read(&wal_path).unwrap();
            drop(store);
            (db_bytes, wal_bytes)
        };

        let reset_files = |wal_override: &[u8]| {
            fs::write(&db_path, &db_bytes).unwrap();
            fs::write(&wal_path, wal_override).unwrap();
            let _ = fs::remove_file(&shm_path);
        };

        // 1. Corrupted WAL magic (32 bytes with invalid magic).
        let mut bad_magic = wal_bytes.clone();
        bad_magic[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        reset_files(&bad_magic);
        let work_magic = inspect_active_work_readonly(dir.path());
        assert_eq!(work_magic.max_queue_seq, None);
        assert_eq!(work_magic.max_notification_seq, None);
        assert!(
            work_magic
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("unrecognized SQLite WAL magic")),
            "unexpected warning: {:?}",
            work_magic.warning
        );
        let elig_magic =
            preview_resume_eligibility_readonly(dir.path(), None, Some(None)).unwrap_err();
        assert_eq!(elig_magic.code, ErrorCode::StoreFailure);
        assert!(elig_magic.message.contains("unrecognized SQLite WAL magic"));
        assert!(!shm_path.exists());

        // 2. Corrupted WAL header checksum (valid magic/version/page_size, flipped checksum bit).
        let mut bad_cksum = wal_bytes.clone();
        bad_cksum[31] ^= 0xFF;
        reset_files(&bad_cksum);
        let work_cksum = inspect_active_work_readonly(dir.path());
        assert_eq!(work_cksum.max_queue_seq, None);
        assert_eq!(work_cksum.max_notification_seq, None);
        assert!(
            work_cksum
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("WAL header checksum mismatch")),
            "unexpected warning: {:?}",
            work_cksum.warning
        );
        let elig_cksum =
            preview_resume_eligibility_readonly(dir.path(), None, Some(None)).unwrap_err();
        assert_eq!(elig_cksum.code, ErrorCode::StoreFailure);
        assert!(elig_cksum.message.contains("WAL header checksum mismatch"));
        assert!(!shm_path.exists());

        // 3. Oversized WAL (DB <= limit < WAL) -> fail closed on BOTH APIs without URI reopen.
        let mut big_wal = wal_bytes.clone();
        let db_len = db_bytes.len() as u64;
        big_wal.resize((db_len + 8192) as usize, 0);
        reset_files(&big_wal);
        let limit = db_len + 4096;
        let work_over = inspect_active_work_readonly_with_limit(dir.path(), limit);
        assert_eq!(work_over.max_queue_seq, None);
        assert_eq!(work_over.max_notification_seq, None);
        assert!(work_over.db_readable);
        assert_eq!(
            work_over.summary.source,
            "readonly_store_degraded_stale_wal"
        );
        assert!(
            work_over
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("exceeds in-memory snapshot limit"))
        );
        let elig_over = preview_resume_eligibility_readonly_with_fs(
            &OsSnapshotFs,
            dir.path(),
            None,
            Some(None),
            limit,
        )
        .unwrap_err();
        assert_eq!(elig_over.code, ErrorCode::StoreFailure);
        assert!(
            elig_over
                .message
                .contains("exceeds in-memory snapshot limit")
        );
        assert!(!shm_path.exists());

        // 4. Unreadable WAL via seam (deterministic on every OS/user, including root/Windows).
        struct UnreadableWalFs;
        impl SnapshotFs for UnreadableWalFs {
            fn probe_regular_file(
                &self,
                path: &Path,
                label: &str,
                expected_uid: u32,
            ) -> Result<ProbeFileResult, String> {
                OsSnapshotFs.probe_regular_file(path, label, expected_uid)
            }

            fn read_regular_file(
                &self,
                path: &Path,
                label: &str,
                expected_uid: u32,
                max_bytes: u64,
            ) -> Result<ReadFileAttempt, String> {
                if label == "WAL sidecar" {
                    return Err(format!(
                        "open {label} {} read-only failed: permission denied",
                        path.display()
                    ));
                }
                OsSnapshotFs.read_regular_file(path, label, expected_uid, max_bytes)
            }
        }
        reset_files(&wal_bytes);
        let work_unreadable = inspect_active_work_readonly_with_fs(
            &UnreadableWalFs,
            dir.path(),
            MAX_WAL_SNAP_MEMORY_BYTES,
        );
        assert_eq!(work_unreadable.max_queue_seq, None);
        assert_eq!(work_unreadable.max_notification_seq, None);
        assert!(
            work_unreadable
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("permission denied"))
        );
        let elig_unreadable = preview_resume_eligibility_readonly_with_fs(
            &UnreadableWalFs,
            dir.path(),
            None,
            Some(None),
            MAX_WAL_SNAP_MEMORY_BYTES,
        )
        .unwrap_err();
        assert_eq!(elig_unreadable.code, ErrorCode::StoreFailure);
        assert!(elig_unreadable.message.contains("permission denied"));
        assert!(!shm_path.exists());

        // 4b. Real unreadable WAL on non-root Unix (`chmod 000`).
        #[cfg(unix)]
        if effective_uid() != 0 {
            use std::os::unix::fs::PermissionsExt;
            reset_files(&wal_bytes);
            fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o000)).unwrap();
            let work_perm = inspect_active_work_readonly(dir.path());
            let elig_perm = preview_resume_eligibility_readonly(dir.path(), None, Some(None));
            fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(work_perm.max_queue_seq, None);
            assert_eq!(work_perm.max_notification_seq, None);
            assert!(work_perm.warning.is_some());
            assert_eq!(elig_perm.unwrap_err().code, ErrorCode::StoreFailure);
            assert!(!shm_path.exists());
        }

        // 5. Reparse point / symlink on DB via seam -> fail closed, never reopening URI or fabricating 0.
        struct ReparseDbFs;
        impl SnapshotFs for ReparseDbFs {
            fn probe_regular_file(
                &self,
                path: &Path,
                label: &str,
                _expected_uid: u32,
            ) -> Result<ProbeFileResult, String> {
                Err(format!(
                    "refused symlinked or non-regular {label} {}",
                    path.display()
                ))
            }

            fn read_regular_file(
                &self,
                path: &Path,
                label: &str,
                _expected_uid: u32,
                _max_bytes: u64,
            ) -> Result<ReadFileAttempt, String> {
                Err(format!(
                    "refused symlinked or non-regular {label} {}",
                    path.display()
                ))
            }
        }
        let work_reparse = inspect_active_work_readonly_with_fs(
            &ReparseDbFs,
            dir.path(),
            MAX_WAL_SNAP_MEMORY_BYTES,
        );
        assert!(work_reparse.db_exists);
        assert!(!work_reparse.db_readable);
        assert_eq!(work_reparse.summary.source, "readonly_store_unavailable");
        assert_eq!(work_reparse.max_queue_seq, None);
        assert_eq!(work_reparse.max_notification_seq, None);
        assert!(
            work_reparse
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("symlinked or non-regular database"))
        );
        let elig_reparse = preview_resume_eligibility_readonly_with_fs(
            &ReparseDbFs,
            dir.path(),
            None,
            Some(None),
            MAX_WAL_SNAP_MEMORY_BYTES,
        )
        .unwrap_err();
        assert_eq!(elig_reparse.code, ErrorCode::StoreFailure);
        assert!(
            elig_reparse
                .message
                .contains("symlinked or non-regular database")
        );

        // 6. Empty 0-byte / corrupt DB file -> fail closed (`None`), NEVER fabricating `Some(0)`!
        let corrupt_dir = TempDir::new().unwrap();
        fs::write(corrupt_dir.path().join("state.sqlite3"), []).unwrap();
        let work_empty_db = inspect_active_work_readonly(corrupt_dir.path());
        assert!(work_empty_db.db_exists);
        assert!(!work_empty_db.db_readable);
        assert_eq!(work_empty_db.max_queue_seq, None);
        assert_eq!(work_empty_db.max_notification_seq, None);
        assert!(work_empty_db.warning.is_some());
        let elig_empty_db =
            preview_resume_eligibility_readonly(corrupt_dir.path(), None, Some(None)).unwrap_err();
        assert_eq!(elig_empty_db.code, ErrorCode::StoreFailure);
    }

    #[test]
    fn fix22_same_size_same_mtime_file_swap_and_concurrent_mutation_detection() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let db_path = dir.path().join("state.sqlite3");
        let wal_path = wal_sidecar_path(&db_path);
        let shm_path = shm_sidecar_path(&db_path);

        let (db_bytes, wal_bytes) = {
            let mut store = Store::open(dir.path(), t0).unwrap();
            let sess = store
                .upsert_workspace_session(
                    HostKind::Herdr,
                    "dev",
                    "/tmp/fix22-swap.sock",
                    "g1",
                    t0,
                    || [0x81; 16],
                )
                .unwrap();
            let target = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "fix22-swap".into(),
                        source: "herdr".into(),
                    },
                    Some("worker"),
                    t0,
                    || [0x82; 16],
                )
                .unwrap();
            store
                .upsert_management_client("desktop", "desktop", "Desktop", "local", &[0xcc; 32], t0)
                .unwrap();
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
                .unwrap();
            let _q1 = admit_test_mgmt_ask(
                &mut store,
                &target,
                "desktop",
                t0,
                "op_22000000000000000000000000000201",
                0x83,
                t0 + 1,
            );
            let db_bytes = fs::read(&db_path).unwrap();
            let wal_bytes = fs::read(&wal_path).unwrap();
            drop(store);
            fs::write(&db_path, &db_bytes).unwrap();
            fs::write(&wal_path, &wal_bytes).unwrap();
            let _ = fs::remove_file(&shm_path);
            (db_bytes, wal_bytes)
        };

        let fixed_mtime =
            Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000));
        let win_id_a = WindowsFileIdentity::from_file_id_128(
            0x0102_0304_0506_0708,
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        )
        .unwrap();
        let win_id_b = WindowsFileIdentity::from_file_id_128(
            0x0102_0304_0506_0708,
            [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        )
        .unwrap();
        let wal_id_a = WindowsFileIdentity::from_file_index_64(0x1122_3344, 0, 10).unwrap();
        let wal_id_b = WindowsFileIdentity::from_file_index_64(0x1122_3344, 0, 11).unwrap();

        #[derive(Clone, Copy)]
        enum SwapScenario {
            DbSwapPreToRead,
            DbSwapReadToPost,
            WalSwapReadToPost,
            TransientProbeChangeThenStable,
            TransientMidReadThenStable,
            PersistentMidRead,
        }

        struct FakeWindowsSwapFs {
            scenario: SwapScenario,
            db_bytes: Vec<u8>,
            wal_bytes: Vec<u8>,
            mtime: Option<SystemTime>,
            win_id_a: WindowsFileIdentity,
            win_id_b: WindowsFileIdentity,
            wal_id_a: WindowsFileIdentity,
            wal_id_b: WindowsFileIdentity,
            db_probes: Cell<usize>,
            db_reads: Cell<usize>,
            wal_probes: Cell<usize>,
        }

        impl SnapshotFs for FakeWindowsSwapFs {
            fn probe_regular_file(
                &self,
                _path: &Path,
                label: &str,
                _expected_uid: u32,
            ) -> Result<ProbeFileResult, String> {
                if label == "database" {
                    let n = self.db_probes.get();
                    self.db_probes.set(n + 1);
                    if matches!(self.scenario, SwapScenario::TransientProbeChangeThenStable)
                        && n == 1
                    {
                        return Ok(ProbeFileResult::ChangedDuringProbe(
                            "database changed size during metadata inspection".into(),
                        ));
                    }
                    let id = match self.scenario {
                        // `load_verified_db_snapshot_in_memory` does 1 initial probe (n=0), then
                        // each attempt does pre_db (odd n) and post_db (even n >= 2).
                        SwapScenario::DbSwapReadToPost if n >= 2 && n % 2 == 0 => self.win_id_b,
                        _ => self.win_id_a,
                    };
                    Ok(ProbeFileResult::Present(FileStatSignature {
                        object_id: SnapshotObjectId::Windows(id),
                        len: self.db_bytes.len() as u64,
                        mtime: self.mtime,
                        ctime: None,
                    }))
                } else {
                    let n = self.wal_probes.get();
                    self.wal_probes.set(n + 1);
                    let id = match self.scenario {
                        // Each attempt does pre_wal (even n) and post_wal (odd n).
                        SwapScenario::WalSwapReadToPost if n % 2 == 1 => self.wal_id_b,
                        _ => self.wal_id_a,
                    };
                    Ok(ProbeFileResult::Present(FileStatSignature {
                        object_id: SnapshotObjectId::Windows(id),
                        len: self.wal_bytes.len() as u64,
                        mtime: self.mtime,
                        ctime: None,
                    }))
                }
            }

            fn read_regular_file(
                &self,
                _path: &Path,
                label: &str,
                _expected_uid: u32,
                _max_bytes: u64,
            ) -> Result<ReadFileAttempt, String> {
                if label == "database" {
                    let n = self.db_reads.get();
                    self.db_reads.set(n + 1);
                    match self.scenario {
                        SwapScenario::TransientMidReadThenStable if n == 0 => {
                            return Ok(ReadFileAttempt::ChangedMidRead(
                                "database changed concurrently during read".into(),
                            ));
                        }
                        SwapScenario::PersistentMidRead => {
                            return Ok(ReadFileAttempt::ChangedMidRead(
                                "database changed concurrently during read".into(),
                            ));
                        }
                        _ => {}
                    }
                    let id = match self.scenario {
                        SwapScenario::DbSwapPreToRead => self.win_id_b,
                        _ => self.win_id_a,
                    };
                    Ok(ReadFileAttempt::Read {
                        bytes: self.db_bytes.clone(),
                        sig: FileStatSignature {
                            object_id: SnapshotObjectId::Windows(id),
                            len: self.db_bytes.len() as u64,
                            mtime: self.mtime,
                            ctime: None,
                        },
                    })
                } else {
                    Ok(ReadFileAttempt::Read {
                        bytes: self.wal_bytes.clone(),
                        sig: FileStatSignature {
                            object_id: SnapshotObjectId::Windows(self.wal_id_a),
                            len: self.wal_bytes.len() as u64,
                            mtime: self.mtime,
                            ctime: None,
                        },
                    })
                }
            }
        }

        let make_fs = |scenario: SwapScenario| FakeWindowsSwapFs {
            scenario,
            db_bytes: db_bytes.clone(),
            wal_bytes: wal_bytes.clone(),
            mtime: fixed_mtime,
            win_id_a,
            win_id_b,
            wal_id_a,
            wal_id_b,
            db_probes: Cell::new(0),
            db_reads: Cell::new(0),
            wal_probes: Cell::new(0),
        };

        // 1. Same-size same-mtime DB swap (pre -> read) -> detected via WindowsFileIdentity!
        let fs1 = make_fs(SwapScenario::DbSwapPreToRead);
        let work1 =
            inspect_active_work_readonly_with_fs(&fs1, dir.path(), MAX_WAL_SNAP_MEMORY_BYTES);
        assert!(!work1.db_readable);
        assert_eq!(work1.max_queue_seq, None);
        assert_eq!(work1.max_notification_seq, None);
        assert!(
            work1
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("changed or swapped concurrently"))
        );
        let fs1b = make_fs(SwapScenario::DbSwapPreToRead);
        let elig1 = preview_resume_eligibility_readonly_with_fs(
            &fs1b,
            dir.path(),
            None,
            Some(None),
            MAX_WAL_SNAP_MEMORY_BYTES,
        )
        .unwrap_err();
        assert_eq!(elig1.code, ErrorCode::StoreFailure);
        assert!(elig1.message.contains("changed or swapped concurrently"));

        // 2. Same-size same-mtime DB swap (read -> post) -> detected via WindowsFileIdentity!
        let fs2 = make_fs(SwapScenario::DbSwapReadToPost);
        let work2 =
            inspect_active_work_readonly_with_fs(&fs2, dir.path(), MAX_WAL_SNAP_MEMORY_BYTES);
        assert!(!work2.db_readable);
        assert_eq!(work2.max_queue_seq, None);
        assert_eq!(work2.max_notification_seq, None);
        assert!(
            work2
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("changed or swapped concurrently"))
        );

        // 3. Same-size same-mtime WAL swap (read -> post) -> detected via WindowsFileIdentity!
        let fs3 = make_fs(SwapScenario::WalSwapReadToPost);
        let work3 =
            inspect_active_work_readonly_with_fs(&fs3, dir.path(), MAX_WAL_SNAP_MEMORY_BYTES);
        assert_eq!(work3.max_queue_seq, None);
        assert_eq!(work3.max_notification_seq, None);
        assert!(
            work3
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("WAL sidecar changed or swapped concurrently"))
        );
        let fs3b = make_fs(SwapScenario::WalSwapReadToPost);
        let elig3 = preview_resume_eligibility_readonly_with_fs(
            &fs3b,
            dir.path(),
            None,
            Some(None),
            MAX_WAL_SNAP_MEMORY_BYTES,
        )
        .unwrap_err();
        assert_eq!(elig3.code, ErrorCode::StoreFailure);
        assert!(
            elig3
                .message
                .contains("WAL sidecar changed or swapped concurrently")
        );

        // 4. Transient probe-time or mid-read mutation succeeds cleanly on bounded retry.
        let fs4a = make_fs(SwapScenario::TransientProbeChangeThenStable);
        let work4a =
            inspect_active_work_readonly_with_fs(&fs4a, dir.path(), MAX_WAL_SNAP_MEMORY_BYTES);
        assert!(work4a.db_readable);
        assert!(work4a.warning.is_none());
        assert_eq!(work4a.max_queue_seq, Some(1));
        assert_eq!(fs4a.db_reads.get(), 1);

        let fs4 = make_fs(SwapScenario::TransientMidReadThenStable);
        let work4 =
            inspect_active_work_readonly_with_fs(&fs4, dir.path(), MAX_WAL_SNAP_MEMORY_BYTES);
        assert!(work4.db_readable);
        assert!(work4.warning.is_none());
        assert_eq!(work4.max_queue_seq, Some(1));
        assert_eq!(fs4.db_reads.get(), 2);

        // 5. Persistent mid-read mutation fails closed after retries exhaust.
        let fs5 = make_fs(SwapScenario::PersistentMidRead);
        let work5 =
            inspect_active_work_readonly_with_fs(&fs5, dir.path(), MAX_WAL_SNAP_MEMORY_BYTES);
        assert!(!work5.db_readable);
        assert_eq!(work5.max_queue_seq, None);
        assert_eq!(work5.max_notification_seq, None);
        assert_eq!(fs5.db_reads.get(), 3);

        // 6. Real Unix filesystem same-size, same-mtime atomic rename swap detected by `OsSnapshotFs`
        //    via `(dev, ino)` identity check!
        #[cfg(unix)]
        {
            let swap_dir = TempDir::new().unwrap();
            let swap_db = swap_dir.path().join("state.sqlite3");
            let alt_db_1 = swap_dir.path().join("alt1.sqlite3");
            let alt_db_2 = swap_dir.path().join("alt2.sqlite3");
            let alt_db_3 = swap_dir.path().join("alt3.sqlite3");
            let mtime = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_123);
            for p in [&swap_db, &alt_db_1, &alt_db_2, &alt_db_3] {
                fs::write(p, &db_bytes).unwrap();
                fs::OpenOptions::new()
                    .write(true)
                    .open(p)
                    .unwrap()
                    .set_modified(mtime)
                    .unwrap();
            }
            // Confirm identical size and identical mtime, different inodes!
            let m_orig = fs::symlink_metadata(&swap_db).unwrap();
            let m_alt = fs::symlink_metadata(&alt_db_1).unwrap();
            assert_eq!(m_orig.len(), m_alt.len());
            assert_eq!(m_orig.modified().unwrap(), m_alt.modified().unwrap());
            assert_ne!(m_orig.ino(), m_alt.ino());

            struct RealUnixSwapHookFs {
                swap_db: std::path::PathBuf,
                replacements: [std::path::PathBuf; 3],
                reads: Cell<usize>,
            }
            impl SnapshotFs for RealUnixSwapHookFs {
                fn probe_regular_file(
                    &self,
                    path: &Path,
                    label: &str,
                    expected_uid: u32,
                ) -> Result<ProbeFileResult, String> {
                    OsSnapshotFs.probe_regular_file(path, label, expected_uid)
                }

                fn read_regular_file(
                    &self,
                    path: &Path,
                    label: &str,
                    expected_uid: u32,
                    max_bytes: u64,
                ) -> Result<ReadFileAttempt, String> {
                    if label == "database" {
                        let idx = self.reads.get();
                        self.reads.set(idx + 1);
                        if let Some(src) = self.replacements.get(idx) {
                            fs::rename(src, &self.swap_db).unwrap();
                        }
                    }
                    OsSnapshotFs.read_regular_file(path, label, expected_uid, max_bytes)
                }
            }

            let hook_fs = RealUnixSwapHookFs {
                swap_db: swap_db.clone(),
                replacements: [alt_db_1, alt_db_2, alt_db_3],
                reads: Cell::new(0),
            };
            let work_unix_swap = inspect_active_work_readonly_with_fs(
                &hook_fs,
                swap_dir.path(),
                MAX_WAL_SNAP_MEMORY_BYTES,
            );
            assert!(
                !work_unix_swap.db_readable,
                "same-size same-mtime inode swap on Unix must fail closed"
            );
            assert_eq!(work_unix_swap.max_queue_seq, None);
            assert_eq!(work_unix_swap.max_notification_seq, None);
            assert!(
                work_unix_swap
                    .warning
                    .as_deref()
                    .is_some_and(|w| w.contains("changed or swapped concurrently")),
                "unexpected warning: {:?}",
                work_unix_swap.warning
            );
        }
    }

    #[test]
    fn fix22_dual_cutoffs_independent_and_full_classification_online_offline_parity() {
        use crate::{EnqueueNotificationJobParams, NotificationKind, NotificationTaskKind};

        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let db_path = dir.path().join("state.sqlite3");
        let wal_path = wal_sidecar_path(&db_path);

        let mut store = Store::open(dir.path(), t0).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "dev",
                "/tmp/fix22-class.sock",
                "g1",
                t0,
                || [0x91; 16],
            )
            .unwrap();
        let live_t = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "cls-live".into(),
                    source: "herdr".into(),
                },
                Some("live"),
                t0,
                || [0x92; 16],
            )
            .unwrap();
        let ended_t = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "cls-ended".into(),
                    source: "herdr".into(),
                },
                Some("ended"),
                t0,
                || [0x93; 16],
            )
            .unwrap();
        let child_ended_t = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "cls-child-ended".into(),
                    source: "herdr".into(),
                },
                Some("child-ended"),
                t0,
                || [0x94; 16],
            )
            .unwrap();
        let paused_t = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p4",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "cls-paused".into(),
                    source: "herdr".into(),
                },
                Some("paused"),
                t0,
                || [0x95; 16],
            )
            .unwrap();

        // Active client, revoked client, and rotated/superseded client.
        store
            .upsert_management_client("active-cli", "desktop", "Active", "local", &[0x11; 32], t0)
            .unwrap();
        store
            .upsert_management_client(
                "revoked-cli",
                "desktop",
                "Revoked",
                "local",
                &[0x22; 32],
                t0,
            )
            .unwrap();
        store
            .upsert_management_client(
                "rotated-cli",
                "desktop",
                "Rotated",
                "local",
                &[0x33; 32],
                t0,
            )
            .unwrap();

        // Keep new rows in uncheckpointed WAL to verify WAL overlay + classification together!
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
            .unwrap();

        // Queue items (seq 1..=7):
        // seq 1: eligible on live_t
        let q_eligible = admit_test_mgmt_ask(
            &mut store,
            &live_t,
            "active-cli",
            t0,
            "op_22000000000000000000000000000301",
            0xa1,
            t0 + 1,
        );
        // seq 2: ended via instances.ended_at
        let q_ended = admit_test_mgmt_ask(
            &mut store,
            &ended_t,
            "active-cli",
            t0,
            "op_22000000000000000000000000000302",
            0xa2,
            t0 + 2,
        );
        // seq 3: ended via spawn_relations.ended_at
        let q_child_ended = admit_test_mgmt_ask(
            &mut store,
            &child_ended_t,
            "active-cli",
            t0,
            "op_22000000000000000000000000000303",
            0xa3,
            t0 + 3,
        );
        // seq 4: revoked client on live_t
        let q_revoked = admit_test_mgmt_ask(
            &mut store,
            &live_t,
            "revoked-cli",
            t0,
            "op_22000000000000000000000000000304",
            0xa4,
            t0 + 4,
        );
        // seq 5: rotated client (paired_at mismatch) on live_t
        let q_rotated = admit_test_mgmt_ask(
            &mut store,
            &live_t,
            "rotated-cli",
            t0,
            "op_22000000000000000000000000000305",
            0xa5,
            t0 + 5,
        );
        // seq 6: delivery_unknown on paused_t (pauses paused_t!)
        let q_unknown = admit_test_mgmt_ask(
            &mut store,
            &paused_t,
            "active-cli",
            t0,
            "op_22000000000000000000000000000306",
            0xa6,
            t0 + 6,
        );
        let claimed_unk = match store
            .claim_next_delivery_batch(&paused_t.instance_id, Some(&q_unknown), t0 + 7)
            .unwrap()
        {
            QueueBatchClaimResult::Claimed { items, .. } => items,
            other => panic!("expected claimed unknown, got {other:?}"),
        };
        store
            .finish_queue_batch_unknown_and_pause_target(
                &claimed_unk,
                ExecutionState::Unknown,
                Some("ack_lost"),
                "ack lost",
                &[r#"{"receipt":false,"delivery":"unknown"}"#.to_string()],
                &[None],
                false,
                t0 + 8,
            )
            .unwrap();
        // seq 7: queued behind delivery_unknown on paused_t (MUST stay paused, NOT eligible!)
        let q_paused_behind = admit_test_mgmt_ask(
            &mut store,
            &paused_t,
            "active-cli",
            t0,
            "op_22000000000000000000000000000307",
            0xa7,
            t0 + 9,
        );
        // seq 8: revoked management item queued on paused_t (MUST still classify as revoked!)
        let q_paused_revoked = admit_test_mgmt_ask(
            &mut store,
            &paused_t,
            "revoked-cli",
            t0,
            "op_22000000000000000000000000000308",
            0xa8,
            t0 + 10,
        );
        let q_cutoff = store
            .get_queue_item(&q_paused_revoked)
            .unwrap()
            .unwrap()
            .seq;
        assert_eq!(q_cutoff, 8);

        // seq 9: post-cutoff eligible queued item on live_t (MUST NOT appear when cutoff == Some(8))
        let q_post_cutoff = admit_test_mgmt_ask(
            &mut store,
            &live_t,
            "active-cli",
            t0,
            "op_22000000000000000000000000000309",
            0xa9,
            t0 + 11,
        );
        assert_eq!(
            store.get_queue_item(&q_post_cutoff).unwrap().unwrap().seq,
            9
        );

        // Notification jobs (independent seqs 1..=4, DIFFERENT from queue seqs 1..=9!):
        let n_live = store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: "cls-n1",
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &live_t.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: t0 + 12,
            })
            .unwrap()
            .into_record()
            .seq;
        let n_ended = store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: "cls-n2",
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &ended_t.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: t0 + 13,
            })
            .unwrap()
            .into_record()
            .seq;
        let n_paused = store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: "cls-n3",
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &paused_t.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: t0 + 14,
            })
            .unwrap()
            .into_record()
            .seq;
        let n_cutoff = n_paused;
        assert_eq!(n_cutoff, 3);
        let n_post_cutoff = store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: "cls-n4",
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &live_t.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: t0 + 15,
            })
            .unwrap()
            .into_record()
            .seq;
        assert_eq!(n_post_cutoff, 4);

        // Apply state transitions: mark `ended_t` ended directly in SQLite (leaving `q_ended`
        // still in `state = 'queued'` as occurs across restarts/reinstalls), end `child_ended_t`
        // via `spawn_relations.ended_at`, revoke `revoked-cli`, and rotate `rotated-cli`.
        store
            .connection()
            .execute(
                "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                params![t0 + 20, &ended_t.instance_id],
            )
            .unwrap();
        store
            .reserve_operation(
                "op_22000000000000000000000000000399",
                &live_t.instance_id,
                "spawn",
                b"spawn-child",
                t0,
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO spawn_relations (
                     child_instance_id, parent_instance_id, session_id, operation_id,
                     created_tab_id, created_at, ended_at
                 ) VALUES (?1, ?2, ?3, 'op_22000000000000000000000000000399', NULL, ?4, ?5)",
                params![
                    &child_ended_t.instance_id,
                    &live_t.instance_id,
                    &sess.session_id,
                    t0,
                    t0 + 21
                ],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE management_clients SET revoked_at = ?1 WHERE client_id = 'revoked-cli'",
                params![t0 + 22],
            )
            .unwrap();
        store
            .upsert_management_client(
                "rotated-cli",
                "desktop",
                "Rotated",
                "local",
                &[0x44; 32],
                t0 + 23,
            )
            .unwrap();

        // Snapshot DB + uncheckpointed WAL into a clean offline dir WITHOUT `-shm`!
        let offline_dir = TempDir::new().unwrap();
        let off_db = offline_dir.path().join("state.sqlite3");
        let off_wal = wal_sidecar_path(&off_db);
        let off_shm = shm_sidecar_path(&off_db);
        fs::write(&off_db, fs::read(&db_path).unwrap()).unwrap();
        fs::write(&off_wal, fs::read(&wal_path).unwrap()).unwrap();
        assert!(!off_shm.exists());
        let before_offline = snapshot_dir_entries(offline_dir.path());

        // Verify independent dual cutoffs reported by `inspect_active_work_readonly`.
        let ro_work = inspect_active_work_readonly(offline_dir.path());
        assert!(ro_work.db_readable);
        assert!(ro_work.warning.is_none());
        assert_eq!(ro_work.max_queue_seq, Some(9));
        assert_eq!(ro_work.max_notification_seq, Some(4));

        // Verify online vs offline parity across independent dual-cutoff combinations!
        let cutoff_pairs: &[(Option<i64>, Option<Option<i64>>)] = &[
            (Some(q_cutoff), Some(Some(n_cutoff))),
            (Some(0), Some(Some(n_cutoff))),
            (Some(q_cutoff), Some(Some(0))),
            (Some(q_cutoff), None),
            (Some(q_cutoff), Some(None)),
            (None, Some(Some(n_cutoff))),
            (None, Some(None)),
        ];
        for &(q_cut, n_cut) in cutoff_pairs {
            let online = store.preview_resume_eligibility(q_cut, n_cut).unwrap();
            let offline =
                preview_resume_eligibility_readonly(offline_dir.path(), q_cut, n_cut).unwrap();
            assert_eq!(
                offline.queue, online.queue,
                "queue eligibility mismatch for cutoffs ({q_cut:?}, {n_cut:?})"
            );
            assert_eq!(
                offline.notifications, online.notifications,
                "notification eligibility mismatch for cutoffs ({q_cut:?}, {n_cut:?})"
            );
            assert_eq!(offline.max_queue_seq, Some(9));
            assert_eq!(offline.max_notification_seq, Some(4));
            assert_eq!(offline.max_queue_seq, online.max_queue_seq);
            assert_eq!(offline.max_notification_seq, online.max_notification_seq);
            assert_eq!(
                offline.merged_eligible_target_ids(),
                online.merged_eligible_target_ids()
            );
        }

        // Verify exact classification under the dual cutoff `(Some(8), Some(Some(3)))`:
        let dual = preview_resume_eligibility_readonly(
            offline_dir.path(),
            Some(q_cutoff),
            Some(Some(n_cutoff)),
        )
        .unwrap();
        assert_eq!(dual.queue.eligible_queued_ids, vec![q_eligible.clone()]);
        assert!(!dual.queue.eligible_queued_ids.contains(&q_paused_behind));
        assert!(!dual.queue.eligible_queued_ids.contains(&q_post_cutoff));
        assert_eq!(
            dual.queue.eligible_target_ids,
            vec![live_t.instance_id.clone()]
        );
        assert_eq!(
            dual.queue.excluded_ended_ids,
            vec![q_ended.clone(), q_child_ended.clone()]
        );
        assert_eq!(
            dual.queue.excluded_revoked_ids,
            vec![
                q_revoked.clone(),
                q_rotated.clone(),
                q_paused_revoked.clone()
            ]
        );
        assert_eq!(
            dual.queue.isolated_delivery_unknown_ids,
            vec![q_unknown.clone()]
        );
        assert_eq!(dual.notifications.eligible_job_seqs, vec![n_live]);
        assert!(
            !dual
                .notifications
                .eligible_job_seqs
                .contains(&n_post_cutoff)
        );
        assert_eq!(
            dual.notifications.eligible_target_ids,
            vec![live_t.instance_id.clone()]
        );
        assert_eq!(dual.notifications.excluded_ended_job_seqs, vec![n_ended]);
        assert_eq!(dual.notifications.paused_target_job_seqs, vec![n_paused]);

        // Verify queue=Some(0), notif=Some(Some(3)) independence:
        // queue has 0 eligible/ended/revoked items (while STILL reporting delivery_unknown!),
        // whereas notifications STILL report all 3 gated jobs (n_live, n_ended, n_paused)!
        let q0_n3 =
            preview_resume_eligibility_readonly(offline_dir.path(), Some(0), Some(Some(n_cutoff)))
                .unwrap();
        assert!(q0_n3.queue.eligible_queued_ids.is_empty());
        assert!(q0_n3.queue.excluded_ended_ids.is_empty());
        assert!(q0_n3.queue.excluded_revoked_ids.is_empty());
        assert_eq!(q0_n3.queue.isolated_delivery_unknown_ids, vec![q_unknown]);
        assert_eq!(q0_n3.notifications.eligible_job_seqs, vec![n_live]);
        assert_eq!(q0_n3.notifications.excluded_ended_job_seqs, vec![n_ended]);
        assert_eq!(q0_n3.notifications.paused_target_job_seqs, vec![n_paused]);

        // Verify ZERO `-shm` creation and ZERO file writes in `offline_dir`.
        assert!(!off_shm.exists());
        assert_eq!(before_offline, snapshot_dir_entries(offline_dir.path()));

        // Verify SQL error propagation parity (dropped `management_clients` -> StoreFailure on both!).
        store
            .connection()
            .execute_batch("DROP TABLE management_clients;")
            .unwrap();
        let err_dir = TempDir::new().unwrap();
        fs::write(
            err_dir.path().join("state.sqlite3"),
            fs::read(&db_path).unwrap(),
        )
        .unwrap();
        fs::write(
            wal_sidecar_path(&err_dir.path().join("state.sqlite3")),
            fs::read(&wal_path).unwrap(),
        )
        .unwrap();
        let online_err = store
            .preview_resume_eligibility(Some(q_cutoff), Some(Some(n_cutoff)))
            .unwrap_err();
        let offline_err = preview_resume_eligibility_readonly(
            err_dir.path(),
            Some(q_cutoff),
            Some(Some(n_cutoff)),
        )
        .unwrap_err();
        assert_eq!(online_err.code, ErrorCode::StoreFailure);
        assert_eq!(offline_err.code, ErrorCode::StoreFailure);
        assert!(
            offline_err
                .message
                .contains("preview management auth check")
        );
        assert!(!shm_sidecar_path(&err_dir.path().join("state.sqlite3")).exists());
    }
}
