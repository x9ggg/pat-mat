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
use patmat_core::service::{UninstallWorkCategory, UninstallWorkItem, UninstallWorkSummary};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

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
/// checks and pre-reinstall queue gate arming.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveWorkSnapshot {
    pub summary: UninstallWorkSummary,
    pub max_queue_seq: Option<i64>,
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
        return Err(format!("refusing symlink or non-regular file {}", src.display()));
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
            return Err(format!("unsupported SQLite WAL format version {format_ver}"));
        }
        let wal_page_size =
            u32::from_be_bytes([wal_bytes[8], wal_bytes[9], wal_bytes[10], wal_bytes[11]]) as usize;
        if wal_page_size != page_size {
            return Err(format!(
                "WAL page size {wal_page_size} does not match DB page size {page_size}"
            ));
        }
        let salt1 = u32::from_be_bytes([wal_bytes[16], wal_bytes[17], wal_bytes[18], wal_bytes[19]]);
        let salt2 = u32::from_be_bytes([wal_bytes[20], wal_bytes[21], wal_bytes[22], wal_bytes[23]]);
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

fn inspect_active_work_in_conn(
    conn: &Connection,
    source: &str,
) -> Result<(UninstallWorkSummary, Option<i64>), rusqlite::Error> {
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

    let max_queue_seq: Option<i64> = if has_dq {
        conn.query_row("SELECT MAX(seq) FROM delivery_queue", [], |row| row.get(0))?
    } else {
        None
    };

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

    Ok((
        UninstallWorkSummary {
            running_count,
            queued_count,
            delivery_unknown_count,
            items,
            source: source.to_string(),
        },
        max_queue_seq,
    ))
}

/// Strictly zero-mutation read-only inspection of running, queued, and `delivery_unknown` tasks
/// inside `state_dir/state.sqlite3` (without waking the daemon or modifying `state_dir` files or
/// mtimes, even when uncheckpointed `-wal` sidecars exist!).
pub fn inspect_active_work_readonly(state_dir: &Path) -> ActiveWorkSnapshot {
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
            db_exists: true,
            db_readable: false,
            warning: Some(format!(
                "refused symlinked or non-regular database {}",
                db_path.display()
            )),
        };
    }

    let wal_path = wal_sidecar_path(&db_path);
    let has_nonempty_wal = fs::symlink_metadata(&wal_path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file() && m.len() > 0)
        .unwrap_or(false);

    // When uncheckpointed WAL exists, read `state.sqlite3` + `-wal` strictly into memory, overlay
    // valid committed WAL frames in RAM, and query via `sqlite3_deserialize(..., READONLY)` with
    // ZERO filesystem writes in `state_dir`, `PATMAT_HOME`, or `TMPDIR`/`/tmp` (Standards #9)!
    if has_nonempty_wal {
        let uid = effective_uid();
        if let Ok((mut db_bytes, wal_bytes)) =
            read_db_and_wal_consistent(&db_path, &wal_path, uid, MAX_WAL_SNAP_MEMORY_BYTES)
        {
            if apply_wal_overlay_in_memory(&mut db_bytes, &wal_bytes, MAX_WAL_SNAP_MEMORY_BYTES)
                .is_ok()
            {
                if let Ok((summary, max_seq)) = query_deserialized_readonly(&db_bytes, |conn| {
                    inspect_active_work_in_conn(conn, "readonly_store_wal_memory")
                }) {
                    return ActiveWorkSnapshot {
                        summary,
                        max_queue_seq: max_seq,
                        db_exists: true,
                        db_readable: true,
                        warning: None,
                    };
                }
            }
        }
    }

    // Standard zero-write immutable read-only open when WAL is clean (or in-memory overlay fell back).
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
                db_exists: true,
                db_readable: false,
                warning: Some(format!("could not open {}: {e}", db_path.display())),
            };
        }
    };
    let _ = conn.pragma_update(None, "query_only", "ON");
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");

    match inspect_active_work_in_conn(&conn, "readonly_store") {
        Ok((summary, max_seq)) => ActiveWorkSnapshot {
            summary,
            max_queue_seq: max_seq,
            db_exists: true,
            db_readable: true,
            warning: has_nonempty_wal.then(|| {
                "uncheckpointed state.sqlite3-wal detected; fell back to main DB pages".to_string()
            }),
        },
        Err(e) => ActiveWorkSnapshot {
            summary: UninstallWorkSummary {
                source: "readonly_store_unavailable".to_string(),
                ..UninstallWorkSummary::default()
            },
            max_queue_seq: None,
            db_exists: true,
            db_readable: false,
            warning: Some(format!("could not inspect active work: {e}")),
        },
    }
}

impl Store {
    /// Inspect live running, queued, and unresolved `delivery_unknown` tasks directly from the
    /// daemon's open SQLite connection (sees 100% of committed WAL state, zero disk writes).
    pub fn inspect_active_work(&self) -> Result<ActiveWorkSnapshot, PatmatError> {
        let (summary, max_queue_seq) = inspect_active_work_in_conn(&self.conn, "live_daemon_store")
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("inspect active work in live store: {e}"),
                )
            })?;
        Ok(ActiveWorkSnapshot {
            summary,
            max_queue_seq,
            db_exists: true,
            db_readable: true,
            warning: None,
        })
    }

    /// Atomically filter queued items upon explicit user confirmation to resume an old queue after
    /// uninstall/reinstall (`patmat daemon resume-queue --confirm`, #46 AC3; ADR 0009, Q31):
    /// - Terminates queued items targeting already-ended instances (`ended_target_gone`).
    /// - Cancels queued management items whose client pairing was revoked (`credential_revoked`).
    /// - Returns ONLY confirmed-unsent eligible items on live UNPAUSED targets (`paused_reason IS NULL`).
    /// - NEVER clears `target_queue_states.paused_reason = 'delivery_unknown'` and NEVER resolves
    ///   or auto-resends `delivery_unknown` items (they stay isolated for manual `resolve_delivery`).
    pub fn prepare_queue_resume_eligibility(
        &mut self,
        now_ms: i64,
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

        // 1. Terminate queued items for targets ALREADY confirmed ended in SQLite.
        let ended_targets: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT DISTINCT dq.target_instance_id
                     FROM delivery_queue dq
                     JOIN instances i ON i.instance_id = dq.target_instance_id
                     LEFT JOIN spawn_relations sr ON sr.child_instance_id = dq.target_instance_id
                     WHERE dq.state = 'queued'
                       AND (i.ended_at IS NOT NULL OR sr.ended_at IS NOT NULL)",
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare ended-target check on queue resume: {e}"),
                    )
                })?;
            let rows = stmt.query_map([], |row| row.get(0)).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query ended-target check on queue resume: {e}"),
                )
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("read ended-target check on queue resume: {e}"),
                )
            })?
        };
        for target_id in ended_targets {
            let ended_ids = terminate_queued_items_for_ended_target_in_tx(
                &tx,
                self.schema_version,
                &target_id,
                "target_gone",
                answered_ms,
                now_ms,
            )?;
            out.excluded_ended_ids.extend(ended_ids);
        }

        // 2. Cancel queued management items whose client pairing is revoked/superseded.
        let cols = queue_item_select_cols(self.schema_version);
        let order_by = queue_fifo_order_by(self.schema_version);
        let queued_mgmt: Vec<DeliveryQueueItem> = {
            let sql = format!(
                "SELECT {cols}
                 FROM delivery_queue
                 WHERE state = 'queued' AND origin_class = 'management'
                 ORDER BY {order_by}"
            );
            let mut stmt = tx.prepare(&sql).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare revoked check on queue resume: {e}"),
                )
            })?;
            let rows = stmt
                .query_map([], decode_queue_item_row)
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

        // 3. Collect strictly eligible queued items (live target, NOT paused by delivery_unknown).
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
                .query_map([], |row| {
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
            let rows = stmt.query_map([], |row| row.get::<_, String>(0)).map_err(|e| {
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

        // Clear any stale `queue_resume_gate_paused` defer_reason on newly eligible items so
        // progress views accurately reflect resumed recovery.
        tx.execute(
            "UPDATE delivery_queue
             SET defer_reason = 'recovered_unsent', updated_at = ?1
             WHERE state = 'queued' AND defer_reason = 'queue_resume_gate_paused'",
            params![now_ms],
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
    /// isolated (used by `patmat daemon resume-queue --dry-run` or without `--confirm`).
    pub fn preview_queue_resume_eligibility(&self) -> Result<QueueResumeEligibility, PatmatError> {
        if self.schema_version < 3 {
            return Ok(QueueResumeEligibility::default());
        }
        let mut out = QueueResumeEligibility::default();
        let dq_order_by = if self.schema_version >= 5 {
            "COALESCE(dq.priority_seq, dq.seq) ASC, dq.seq ASC"
        } else {
            "dq.seq ASC"
        };

        // Ended targets with queued items.
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT dq.message_id
                     FROM delivery_queue dq
                     JOIN instances i ON i.instance_id = dq.target_instance_id
                     LEFT JOIN spawn_relations sr ON sr.child_instance_id = dq.target_instance_id
                     WHERE dq.state = 'queued'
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
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("query ended: {e}")))?;
            for r in rows {
                out.excluded_ended_ids.push(
                    r.map_err(|e| store_err(ErrorCode::StoreFailure, format!("read ended: {e}")))?,
                );
            }
        }

        // Active live queued items (checking paused target & revoked management auth read-only).
        let live_queued: Vec<(String, String, String, String, Option<String>)> = {
            let sql = format!(
                "SELECT dq.message_id, dq.origin_class, dq.auth_scope, dq.target_instance_id, tqs.paused_reason
                 FROM delivery_queue dq
                 JOIN instances i ON i.instance_id = dq.target_instance_id
                 LEFT JOIN spawn_relations sr ON sr.child_instance_id = dq.target_instance_id
                 LEFT JOIN target_queue_states tqs ON tqs.target_instance_id = dq.target_instance_id
                 WHERE dq.state = 'queued'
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
                .query_map([], |row| {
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
        for (message_id, origin_class, auth_scope, target_instance_id, paused_reason) in live_queued
        {
            if origin_class == "management" {
                if let Some((client_id, exp_paired)) = parse_mgmt_scope_ro(&auth_scope) {
                    let row: Option<(i64, Option<i64>)> = self
                        .conn
                        .query_row(
                            "SELECT paired_at, revoked_at FROM management_clients WHERE client_id = ?1",
                            params![client_id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()
                        .unwrap_or(None);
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
                out.isolated_delivery_unknown_ids.push(
                    r.map_err(|e| store_err(ErrorCode::StoreFailure, format!("read unknown: {e}")))?,
                );
            }
        }

        Ok(out)
    }
}

fn parse_mgmt_scope_ro(auth_scope: &str) -> Option<(&str, Option<i64>)> {
    let rest = auth_scope.strip_prefix("management:client:")?;
    if rest.is_empty() {
        return None;
    }
    if let Some((client_id, paired_str)) = rest.rsplit_once('@') {
        if let Ok(paired_at) = paired_str.parse::<i64>() {
            if !client_id.is_empty() {
                return Some((client_id, Some(paired_at)));
            }
        }
    }
    Some((rest, None))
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
            .upsert_workspace_session(
                HostKind::Herdr,
                "dev",
                "/tmp/dev.sock",
                "g1",
                t0,
                || [0x11; 16],
            )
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
            let auth_scope = format!("management:client:claude-desktop@{t0}");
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
        assert!(!live_json.contains("SECRET_BODY_"), "must never leak body: {live_json}");
        assert!(live.summary.items.iter().any(|i| i.task_id == running_id && i.category == UninstallWorkCategory::Running));
        assert!(live.summary.items.iter().any(|i| i.task_id == queued_id && i.category == UninstallWorkCategory::Queued));
        assert!(live.summary.items.iter().any(|i| i.task_id == unknown_id && i.category == UninstallWorkCategory::DeliveryUnknown));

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
        let before = (snap_stat(&db_path), snap_stat(&wal_path), snap_stat(&shm_path));
        let ro = inspect_active_work_readonly(dir.path());
        let after = (snap_stat(&db_path), snap_stat(&wal_path), snap_stat(&shm_path));
        assert_eq!(before, after, "readonly inspection MUST NOT mutate state_dir files/mtimes");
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
        assert_eq!(count, 25, "all 25 committed rows across new WAL pages must be visible");
    }
}
