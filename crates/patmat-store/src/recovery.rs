//! Live & strictly read-only active-work inventory for uninstall protection, plus atomic
//! post-reinstall queue-resume eligibility filtering (Phase 3 Issue #46; ADR 0008, ADR 0009).
//!
//! Guarantees:
//! - Strictly redacted: NEVER reads prompt bodies, reply bodies, rendered envelopes, or screen
//!   text; surfaces ONLY IDs, categories, target addresses, and redacted status summaries.
//! - Strictly zero-write read-only inspection (`docs/privacy-and-retention.md` §5; ADR 0009):
//!   when the daemon is stopped and `state.sqlite3-wal` is clean, opens via `?mode=ro&immutable=1`
//!   with `PRAGMA temp_store = MEMORY`. When uncheckpointed WAL data exists, reads `state.sqlite3`
//!   and `state.sqlite3-wal` strictly read-only into memory, overlays valid committed WAL frames
//!   purely in RAM, and queries via `sqlite3_deserialize(..., SQLITE_DESERIALIZE_READONLY)` —
//!   performing ZERO filesystem writes in `state_dir`, `PATMAT_HOME`, or `TMPDIR`/`/tmp`!
//! - Queue-resume eligibility confirmation NEVER unpauses or bypasses `delivery_unknown` items:
//!   only confirmed-unsent eligible queued items on live unpaused targets are eligible to resume.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::SystemTime;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::queue::parse_management_client_auth_scope;
use patmat_core::service::{UninstallWorkCategory, UninstallWorkItem, UninstallWorkSummary};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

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
use crate::{
    Store, retention_days_to_ms, sqlite_immutable_ro_uri, store_err, table_exists_ro,
    wal_sidecar_path,
};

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

struct ReadOwnedFileSnapshot {
    bytes: Vec<u8>,
    len: u64,
    mtime: Option<SystemTime>,
}

/// Strictly read-only, `O_NOFOLLOW`-protected, ownership-checked, size-bounded file reader
/// returning bytes + stat signature without creating or modifying ANY filesystem entry.
fn read_regular_owned_file_bytes(
    src: &Path,
    expected_uid: u32,
    max_bytes: u64,
) -> Result<Option<ReadOwnedFileSnapshot>, String> {
    let meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat {}: {e}", src.display())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file {}",
            src.display()
        ));
    }
    #[cfg(unix)]
    if meta.uid() != expected_uid {
        return Err(format!(
            "{} is owned by uid {}, expected {expected_uid}",
            src.display(),
            meta.uid()
        ));
    }
    #[cfg(not(unix))]
    let _ = expected_uid;
    if meta.len() > max_bytes {
        return Err(format!(
            "{} exceeds in-memory snapshot limit ({max_bytes} bytes)",
            src.display()
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts
        .open(src)
        .map_err(|e| format!("open {} read-only failed: {e}", src.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat {} failed: {e}", src.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("refusing non-regular file {}", src.display()));
    }
    #[cfg(unix)]
    if fmeta.uid() != expected_uid {
        return Err(format!(
            "{} is owned by uid {}, expected {expected_uid}",
            src.display(),
            fmeta.uid()
        ));
    }

    let mut buf = Vec::with_capacity(fmeta.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {} failed: {e}", src.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "{} grew beyond in-memory snapshot limit ({max_bytes} bytes)",
            src.display()
        ));
    }
    Ok(Some(ReadOwnedFileSnapshot {
        bytes: buf,
        len: fmeta.len(),
        mtime: fmeta.modified().ok(),
    }))
}

/// Read `state.sqlite3` and `state.sqlite3-wal` strictly in memory, verifying neither file
/// changed size/mtime mid-read (bounded retries against concurrent writers to prevent torn reads).
fn read_db_and_wal_consistent(
    db_path: &Path,
    wal_path: &Path,
    expected_uid: u32,
    max_bytes: u64,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let stat_sig = |p: &Path| -> Option<(u64, Option<SystemTime>)> {
        fs::symlink_metadata(p)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .map(|m| (m.len(), m.modified().ok()))
    };
    for attempt in 0..3 {
        let pre_wal_sig = stat_sig(wal_path);
        let Some(db_snap) = read_regular_owned_file_bytes(db_path, expected_uid, max_bytes)? else {
            return Err(format!(
                "database {} disappeared during read",
                db_path.display()
            ));
        };
        let (wal_bytes, wal_sig_during) =
            match read_regular_owned_file_bytes(wal_path, expected_uid, max_bytes)? {
                Some(snap) => (snap.bytes, Some((snap.len, snap.mtime))),
                None => (Vec::new(), None),
            };
        let post_db_sig = stat_sig(db_path);
        let post_wal_sig = stat_sig(wal_path);
        if post_db_sig == Some((db_snap.len, db_snap.mtime))
            && pre_wal_sig == wal_sig_during
            && post_wal_sig == wal_sig_during
        {
            return Ok((db_snap.bytes, wal_bytes));
        }
        if attempt == 2 {
            return Err("database or WAL changed concurrently during in-memory snapshot".into());
        }
    }
    Err("in-memory WAL snapshot retries exhausted".into())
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
fn query_deserialized_readonly<R>(
    db_bytes: &[u8],
    f: impl FnOnce(&Connection) -> Result<R, rusqlite::Error>,
) -> Result<R, String> {
    if db_bytes.is_empty() {
        return Err("empty SQLite database image".into());
    }
    let sz: rusqlite::ffi::sqlite3_int64 = db_bytes
        .len()
        .try_into()
        .map_err(|_| "database image exceeds sqlite3_int64".to_string())?;
    let conn = Connection::open_in_memory()
        .map_err(|e| format!("open in-memory SQLite connection: {e}"))?;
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
        return Err(format!("sqlite3_deserialize failed with code {rc}"));
    }
    let _ = conn.pragma_update(None, "query_only", "ON");
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");
    let res = f(&conn).map_err(|e| format!("in-memory SQLite inspection failed: {e}"));
    // Explicitly close `conn` strictly BEFORE `db_bytes` borrow ends.
    drop(conn);
    res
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
/// inside `state_dir/state.sqlite3` (without waking the daemon or modifying `state_dir` files or
/// mtimes, even when uncheckpointed `-wal` sidecars exist!).
pub fn inspect_active_work_readonly(state_dir: &Path) -> ActiveWorkSnapshot {
    inspect_active_work_readonly_with_limit(state_dir, MAX_WAL_SNAP_MEMORY_BYTES)
}

fn inspect_active_work_readonly_with_limit(
    state_dir: &Path,
    max_wal_snap_bytes: u64,
) -> ActiveWorkSnapshot {
    let db_path = state_dir.join("state.sqlite3");
    let meta = match fs::symlink_metadata(&db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ActiveWorkSnapshot {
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
            };
        }
        Err(e) => {
            return ActiveWorkSnapshot {
                summary: UninstallWorkSummary {
                    source: "readonly_store_unavailable".to_string(),
                    ..UninstallWorkSummary::default()
                },
                max_queue_seq: None,
                max_notification_seq: None,
                pending_notification_count: 0,
                db_exists: true,
                db_readable: false,
                warning: Some(format!("cannot stat {}: {e}", db_path.display())),
            };
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return ActiveWorkSnapshot {
            summary: UninstallWorkSummary {
                source: "readonly_store_unavailable".to_string(),
                ..UninstallWorkSummary::default()
            },
            max_queue_seq: None,
            max_notification_seq: None,
            pending_notification_count: 0,
            db_exists: true,
            db_readable: false,
            warning: Some(format!(
                "refused symlinked or non-regular database {}",
                db_path.display()
            )),
        };
    }

    let wal_path = wal_sidecar_path(&db_path);
    let wal_failure_reason: Option<String> = match fs::symlink_metadata(&wal_path) {
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => Some(format!(
            "refused symlinked or non-regular WAL sidecar {}",
            wal_path.display()
        )),
        Ok(m) if m.len() > 0 => {
            // When uncheckpointed WAL exists, read `state.sqlite3` + `-wal` strictly into memory,
            // overlay valid committed WAL frames in RAM, and query via
            // `sqlite3_deserialize(..., READONLY)` with ZERO filesystem writes in `state_dir`,
            // `PATMAT_HOME`, or `TMPDIR`/`/tmp` (Standards #9).
            let uid = effective_uid();
            let wal_res = read_db_and_wal_consistent(&db_path, &wal_path, uid, max_wal_snap_bytes)
                .and_then(|(mut db_bytes, wal_bytes)| {
                    apply_wal_overlay_in_memory(&mut db_bytes, &wal_bytes, max_wal_snap_bytes)?;
                    query_deserialized_readonly(&db_bytes, |conn| {
                        inspect_active_work_in_conn(conn, "readonly_store_wal_memory")
                    })
                });
            match wal_res {
                Ok(snap) => {
                    return ActiveWorkSnapshot {
                        summary: snap.summary,
                        max_queue_seq: Some(snap.max_queue_seq),
                        max_notification_seq: Some(snap.max_notification_seq),
                        pending_notification_count: snap.pending_notification_count,
                        db_exists: true,
                        db_readable: true,
                        warning: None,
                    };
                }
                Err(err) => Some(format!(
                    "uncheckpointed state.sqlite3-wal could not be replayed in memory ({err}); main DB fallback is degraded display only and cannot provide a safe queue cutoff"
                )),
            }
        }
        Ok(_) => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => Some(format!(
            "cannot stat WAL sidecar {}: {e}",
            wal_path.display()
        )),
    };

    // Standard zero-write immutable read-only open when WAL is clean (or degraded display-only
    // fallback when WAL replay failed — NEVER leaks stale main DB cutoffs as an allow cutoff!).
    let uri = sqlite_immutable_ro_uri(&db_path);
    let conn = match Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(e) => {
            return ActiveWorkSnapshot {
                summary: UninstallWorkSummary {
                    source: "readonly_store_unavailable".to_string(),
                    ..UninstallWorkSummary::default()
                },
                max_queue_seq: None,
                max_notification_seq: None,
                pending_notification_count: 0,
                db_exists: true,
                db_readable: false,
                warning: Some(match wal_failure_reason {
                    Some(w) => format!("{w}; could not open {}: {e}", db_path.display()),
                    None => format!("could not open {}: {e}", db_path.display()),
                }),
            };
        }
    };
    let _ = conn.pragma_update(None, "query_only", "ON");
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");

    let source = if wal_failure_reason.is_some() {
        "readonly_store_degraded_stale_wal"
    } else {
        "readonly_store"
    };
    match inspect_active_work_in_conn(&conn, source) {
        Ok(snap) => {
            if let Some(warning) = wal_failure_reason {
                // Degraded display only: main DB pages may be stale relative to uncheckpointed
                // WAL frames, so BOTH `max_queue_seq` and `max_notification_seq` MUST stay `None`
                // (fail-closed, never allow cutoff).
                ActiveWorkSnapshot {
                    summary: snap.summary,
                    max_queue_seq: None,
                    max_notification_seq: None,
                    pending_notification_count: snap.pending_notification_count,
                    db_exists: true,
                    db_readable: true,
                    warning: Some(warning),
                }
            } else {
                ActiveWorkSnapshot {
                    summary: snap.summary,
                    max_queue_seq: Some(snap.max_queue_seq),
                    max_notification_seq: Some(snap.max_notification_seq),
                    pending_notification_count: snap.pending_notification_count,
                    db_exists: true,
                    db_readable: true,
                    warning: None,
                }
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
            warning: Some(match wal_failure_reason {
                Some(w) => format!("{w}; could not inspect active work: {e}"),
                None => format!("could not inspect active work: {e}"),
            }),
        },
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
        if self.schema_version < 3 {
            return Ok(QueueResumeEligibility::default());
        }
        let mut out = QueueResumeEligibility::default();
        let dq_order_by = if self.schema_version >= 5 {
            "COALESCE(dq.priority_seq, dq.seq) ASC, dq.seq ASC"
        } else {
            "dq.seq ASC"
        };

        // Ended targets with gated queued items.
        {
            let mut stmt = self
                .conn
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
            let mut stmt = self.conn.prepare(&sql).map_err(|e| {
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
                .map_err(|e| {
                    store_err(ErrorCode::StoreFailure, format!("query live queued: {e}"))
                })?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("read live queued: {e}")))?
        };

        let mut seen_targets = HashSet::new();
        for (message_id, origin_class, auth_scope, target_instance_id, paused_reason) in live_queued
        {
            if origin_class == "management" {
                if let Some((client_id, exp_paired)) =
                    parse_management_client_auth_scope(&auth_scope)
                {
                    let row: Option<(i64, Option<i64>)> = self
                        .conn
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
            let mut stmt = self
                .conn
                .prepare(sql)
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("preview unknown: {e}")))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("query unknown: {e}")))?;
            for r in rows {
                out.isolated_delivery_unknown_ids.push(r.map_err(|e| {
                    store_err(ErrorCode::StoreFailure, format!("read unknown: {e}"))
                })?);
            }
        }

        Ok(out)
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

        let mut stmt = self
            .conn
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

        // 1. Snapshot memory limit overflow -> MUST fail closed (`max_queue_seq == None`, warning set),
        //    NEVER returning stale main DB seq=1 as cutoff!
        let overflow = inspect_active_work_readonly_with_limit(dir.path(), 4096);
        assert!(overflow.db_exists);
        assert!(overflow.db_readable);
        assert_eq!(
            overflow.max_queue_seq, None,
            "overflowed WAL snapshot MUST NEVER return stale main DB max_seq"
        );
        assert!(
            overflow
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("exceeds in-memory snapshot limit")),
            "expected snapshot limit warning, got {:?}",
            overflow.warning
        );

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
}
