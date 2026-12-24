//! Atomic sub-agent spawn concurrency reservations, lifecycle state transitions, capacity
//! accounting, orphan visibility, and manual cleanup (`spawn_reservations` table, Phase 2 #31).
//!
//! Hard invariants:
//! - Concurrency limits (`max_per_parent`, default 4; `max_global`, default 10) govern ONLY
//!   sub-agents created via pat&mat — never user-started Main Agents and never native CLI subtasks.
//! - Reservation admission runs in a single `BEGIN IMMEDIATE` SQLite transaction alongside
//!   `operations` replay/conflict detection and ADR 0006 single-layer sub-agent isolation,
//!   completely eliminating concurrent over-spawning races across threads or parents.
//! - Unreleased reservations (`released_at IS NULL`) cover every in-flight, active, unverified,
//!   persist-failed, initial-prompt-failed, and orphan state; slots are released ONLY when a spawn
//!   is provably not created, confirmed exited/closed, or explicitly released by manual cleanup.
//! - Daemon startup recovery marks interrupted `reserving`/`creating` rows as `orphan` (never
//!   auto-killing unknown terminals).

use patmat_core::config::ConcurrencyConfig;
use patmat_core::error::{ErrorCode, ErrorRecovery, PatmatError, validate_persisted_outcome_json};
use patmat_core::ids::{IdKind, format_id};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::{Store, sha256_hex, store_err, turns};

/// Lifecycle state of a row in `spawn_reservations` (`0002_phase2.sql`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpawnReservationState {
    Reserving,
    Creating,
    UnverifiedIdentity,
    PersistFailed,
    Active,
    Orphan,
    Released,
}

impl SpawnReservationState {
    pub fn as_str(self) -> &'static str {
        match self {
            SpawnReservationState::Reserving => "reserving",
            SpawnReservationState::Creating => "creating",
            SpawnReservationState::UnverifiedIdentity => "unverified_identity",
            SpawnReservationState::PersistFailed => "persist_failed",
            SpawnReservationState::Active => "active",
            SpawnReservationState::Orphan => "orphan",
            SpawnReservationState::Released => "released",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "reserving" => Some(SpawnReservationState::Reserving),
            "creating" => Some(SpawnReservationState::Creating),
            "unverified_identity" => Some(SpawnReservationState::UnverifiedIdentity),
            "persist_failed" => Some(SpawnReservationState::PersistFailed),
            "active" => Some(SpawnReservationState::Active),
            "orphan" => Some(SpawnReservationState::Orphan),
            "released" => Some(SpawnReservationState::Released),
            _ => None,
        }
    }

    /// True for states that require user/parent visibility and manual cleanup.
    pub fn is_orphan_or_attention(self) -> bool {
        matches!(
            self,
            SpawnReservationState::Orphan
                | SpawnReservationState::UnverifiedIdentity
                | SpawnReservationState::PersistFailed
        )
    }

    /// True while a host spawn subprocess is still actively running.
    pub fn is_in_flight(self) -> bool {
        matches!(
            self,
            SpawnReservationState::Reserving | SpawnReservationState::Creating
        )
    }
}

/// One persisted row from `spawn_reservations`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnReservationRecord {
    pub reservation_id: String,
    pub operation_id: String,
    pub parent_instance_id: String,
    pub session_id: String,
    pub child_instance_id: Option<String>,
    pub pane_id: Option<String>,
    pub kind: String,
    pub worktree_root: Option<String>,
    pub is_write_task: bool,
    pub state: SpawnReservationState,
    pub created_at: i64,
    pub updated_at: i64,
    pub released_at: Option<i64>,
}

/// Snapshot of pat&mat sub-agent concurrency usage and remaining capacity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnCapacitySnapshot {
    pub parent_used: usize,
    pub parent_limit: usize,
    pub parent_remaining: usize,
    pub global_used: usize,
    pub global_limit: usize,
    pub global_remaining: usize,
    pub orphan_count: usize,
}

/// Input parameters for atomic spawn operation + capacity reservation admission.
pub struct NewSpawnReservationParams<'a> {
    pub operation_id: &'a str,
    pub parent_instance_id: &'a str,
    pub session_id: &'a str,
    pub canonical_args: &'a [u8],
    pub kind: &'a str,
    pub worktree_root: Option<&'a str>,
    pub is_write_task: bool,
    pub now_ms: i64,
}

/// Result of [`Store::reserve_spawn_operation_and_slot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpawnAdmission {
    /// Atomically admitted a fresh `operations` row AND `spawn_reservations(state='reserving')`.
    Reserved {
        reservation: Box<SpawnReservationRecord>,
        /// Post-reservation capacity snapshot (including this newly reserved slot).
        capacity: SpawnCapacitySnapshot,
        /// Other unreleased write-task reservations observed atomically inside the same transaction.
        other_write_reservations: Vec<SpawnReservationRecord>,
    },
    /// Idempotent replay of an identical `operation_id` (consumes zero additional slots).
    Replay {
        state: String,
        request_id: Option<String>,
        outcome_json: Option<String>,
    },
}

/// Rich inspection tuple returned by [`Store::get_spawn_reservation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnReservationDetail {
    pub record: SpawnReservationRecord,
    pub parent_ended: bool,
    pub child_ended: bool,
}

fn decode_reservation_row(row: &Row<'_>) -> rusqlite::Result<SpawnReservationRecord> {
    let raw_state: String = row.get(9)?;
    let state = SpawnReservationState::parse(&raw_state).unwrap_or(SpawnReservationState::Orphan);
    let is_write: i64 = row.get(8)?;
    Ok(SpawnReservationRecord {
        reservation_id: row.get(0)?,
        operation_id: row.get(1)?,
        parent_instance_id: row.get(2)?,
        session_id: row.get(3)?,
        child_instance_id: row.get(4)?,
        pane_id: row.get(5)?,
        kind: row.get(6)?,
        worktree_root: row.get(7)?,
        is_write_task: is_write != 0,
        state,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
        released_at: row.get(12)?,
    })
}

fn compute_capacity_in_conn(
    conn: &Connection,
    schema_version: i64,
    parent_instance_id: Option<&str>,
    limits: &ConcurrencyConfig,
) -> Result<SpawnCapacitySnapshot, PatmatError> {
    if schema_version < 2 {
        return Ok(SpawnCapacitySnapshot {
            parent_used: 0,
            parent_limit: limits.max_per_parent,
            parent_remaining: limits.max_per_parent,
            global_used: 0,
            global_limit: limits.max_global,
            global_remaining: limits.max_global,
            orphan_count: 0,
        });
    }

    let global_res: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM spawn_reservations WHERE released_at IS NULL",
            [],
            |r| r.get(0),
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("count global spawn_reservations: {e}"),
            )
        })?;
    let global_legacy: i64 = conn
        .query_row(
            "SELECT COUNT(*)
             FROM spawn_relations sr
             JOIN instances i ON i.instance_id = sr.child_instance_id
             WHERE sr.ended_at IS NULL
               AND i.ended_at IS NULL
               AND sr.child_instance_id NOT IN (
                   SELECT child_instance_id FROM spawn_reservations
                   WHERE child_instance_id IS NOT NULL
               )",
            [],
            |r| r.get(0),
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("count legacy global spawn_relations: {e}"),
            )
        })?;
    let orphan_count: i64 = conn
        .query_row(
            "SELECT COUNT(*)
             FROM spawn_reservations
             WHERE released_at IS NULL
               AND state IN ('orphan', 'unverified_identity', 'persist_failed')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("count orphan spawn_reservations: {e}"),
            )
        })?;

    let parent_used = if let Some(pid) = parent_instance_id {
        let p_res: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM spawn_reservations
                 WHERE parent_instance_id = ?1 AND released_at IS NULL",
                params![pid],
                |r| r.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("count parent spawn_reservations: {e}"),
                )
            })?;
        let p_legacy: i64 = conn
            .query_row(
                "SELECT COUNT(*)
                 FROM spawn_relations sr
                 JOIN instances i ON i.instance_id = sr.child_instance_id
                 WHERE sr.parent_instance_id = ?1
                   AND sr.ended_at IS NULL
                   AND i.ended_at IS NULL
                   AND sr.child_instance_id NOT IN (
                       SELECT child_instance_id FROM spawn_reservations
                       WHERE child_instance_id IS NOT NULL
                   )",
                params![pid],
                |r| r.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("count legacy parent spawn_relations: {e}"),
                )
            })?;
        usize::try_from(p_res.saturating_add(p_legacy).max(0)).unwrap_or(usize::MAX)
    } else {
        0
    };

    let global_used =
        usize::try_from(global_res.saturating_add(global_legacy).max(0)).unwrap_or(usize::MAX);
    let orphan_u = usize::try_from(orphan_count.max(0)).unwrap_or(usize::MAX);
    let global_remaining = limits.max_global.saturating_sub(global_used);
    let parent_remaining = limits
        .max_per_parent
        .saturating_sub(parent_used)
        .min(global_remaining);

    Ok(SpawnCapacitySnapshot {
        parent_used,
        parent_limit: limits.max_per_parent,
        parent_remaining,
        global_used,
        global_limit: limits.max_global,
        global_remaining,
        orphan_count: orphan_u,
    })
}

/// Atomically activate a reservation row inside `commit_spawn_child_with_after_start_and_op_state`.
pub(crate) fn activate_reservation_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    operation_id: &str,
    child_instance_id: &str,
    pane_id: &str,
    now_ms: i64,
) -> Result<(), PatmatError> {
    if schema_version < 2 {
        return Ok(());
    }
    tx.execute(
        "UPDATE spawn_reservations
         SET state = 'active', child_instance_id = ?1, pane_id = ?2, updated_at = ?3
         WHERE operation_id = ?4 AND released_at IS NULL",
        params![child_instance_id, pane_id, now_ms, operation_id],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("activate spawn_reservation: {e}"),
        )
    })?;
    Ok(())
}

/// Release any unreleased reservation bound to `child_instance_id` inside an existing transaction.
pub(crate) fn release_reservation_for_child_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    child_instance_id: &str,
    now_ms: i64,
) -> Result<usize, PatmatError> {
    if schema_version < 2 {
        return Ok(0);
    }
    tx.execute(
        "UPDATE spawn_reservations
         SET state = 'released', released_at = ?1, updated_at = ?1
         WHERE child_instance_id = ?2 AND released_at IS NULL",
        params![now_ms, child_instance_id],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("release spawn_reservation for child: {e}"),
        )
    })
}

impl Store {
    /// Atomically verify `operation_id` replay/conflict, ADR 0006 single-layer sub-agent isolation,
    /// per-parent and global concurrency limits, query other active write-task reservations, and
    /// insert `operations(state='pending')` + `spawn_reservations(state='reserving')` in ONE
    /// `BEGIN IMMEDIATE` transaction.
    pub fn reserve_spawn_operation_and_slot(
        &mut self,
        p: &NewSpawnReservationParams<'_>,
        limits: &ConcurrencyConfig,
        new_random: impl FnOnce() -> [u8; 16],
    ) -> Result<SpawnAdmission, PatmatError> {
        let digest = sha256_hex(p.canonical_args);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("reserve_spawn_operation_and_slot tx: {e}"),
                )
            })?;

        // 1. Idempotent `operation_id` replay / conflict check FIRST (so replaying a completed or
        //    in-flight operation never consumes an extra quota slot or trips a full quota!).
        struct OpRow {
            principal_id: String,
            method: String,
            args_sha256: String,
            state: String,
            request_id: Option<String>,
            outcome_json: Option<String>,
        }
        let existing_op: Option<OpRow> = tx
            .query_row(
                "SELECT principal_id, method, args_sha256, state, request_id, outcome_json
                 FROM operations WHERE operation_id = ?1",
                params![p.operation_id],
                |row| {
                    Ok(OpRow {
                        principal_id: row.get(0)?,
                        method: row.get(1)?,
                        args_sha256: row.get(2)?,
                        state: row.get(3)?,
                        request_id: row.get(4)?,
                        outcome_json: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select spawn op: {e}")))?;

        if let Some(row) = existing_op {
            if row.principal_id == p.parent_instance_id
                && row.method == "spawn"
                && row.args_sha256 == digest
            {
                return Ok(SpawnAdmission::Replay {
                    state: row.state,
                    request_id: row.request_id,
                    outcome_json: row.outcome_json,
                });
            }
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "operation_id {} was already used for a different request",
                    p.operation_id
                ),
            )
            .with_stage("admission"));
        }

        // 2. TOCTOU-safe ADR 0006 single-layer sub-agent isolation inside the SAME transaction:
        //    a sub-agent (in `spawn_relations` or an unreleased `spawn_reservations` row) can NEVER
        //    spawn further sub-agents.
        let caller_is_sub_rel: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM spawn_relations WHERE child_instance_id = ?1 LIMIT 1",
                params![p.parent_instance_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check caller spawn_relations isolation: {e}"),
                )
            })?;
        let caller_is_sub_res = has_unreleased_subagent_reservation_in_conn(
            &tx,
            self.schema_version,
            p.parent_instance_id,
        )?;
        if caller_is_sub_rel.is_some() || caller_is_sub_res {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                "sub-agents cannot spawn further sub-agents (single-layer isolation); ask your parent agent instead.",
            )
            .with_stage("auth"));
        }

        // 3. Enforce per-parent and global concurrency quotas atomically before inserting any row.
        let before =
            compute_capacity_in_conn(&tx, self.schema_version, Some(p.parent_instance_id), limits)?;
        if before.parent_used >= limits.max_per_parent {
            let orphan_hint = if before.orphan_count > 0 {
                format!(
                    " ({} unreleased orphan reservation(s) currently hold quota; inspect with `patmat who --orphans` and clean up with `patmat dismiss --reservation <id>`).",
                    before.orphan_count
                )
            } else {
                String::new()
            };
            let recovery = if before.orphan_count > 0 {
                ErrorRecovery::NeedsUser
            } else {
                ErrorRecovery::Waitable
            };
            return Err(PatmatError::new(
                ErrorCode::Busy,
                format!(
                    "Per-parent pat&mat sub-agent concurrency limit reached ({}/{} used; global {}/{}). Limits apply only to pat&mat sub-agents, not native CLI subtasks.{orphan_hint}",
                    before.parent_used, limits.max_per_parent, before.global_used, limits.max_global
                ),
            )
            .with_stage("capacity")
            .with_recovery(recovery)
            .with_retry_safe(true)
            .with_next_step(
                "Dismiss a finished sub-agent (`patmat dismiss <name>`), inspect unreleased reservations (`patmat who --orphans`), or raise `[concurrency].max_per_parent` in ~/.config/patmat/config.toml.",
            ));
        }
        if before.global_used >= limits.max_global {
            let orphan_hint = if before.orphan_count > 0 {
                format!(
                    " ({} unreleased orphan reservation(s) currently hold quota; inspect with `patmat who --orphans` and clean up with `patmat dismiss --reservation <id>`).",
                    before.orphan_count
                )
            } else {
                String::new()
            };
            let recovery = if before.orphan_count > 0 {
                ErrorRecovery::NeedsUser
            } else {
                ErrorRecovery::Waitable
            };
            return Err(PatmatError::new(
                ErrorCode::Busy,
                format!(
                    "Global pat&mat sub-agent concurrency limit reached ({}/{} used; your parent {}/{}). Limits apply only to pat&mat sub-agents, not native CLI subtasks.{orphan_hint}",
                    before.global_used, limits.max_global, before.parent_used, limits.max_per_parent
                ),
            )
            .with_stage("capacity")
            .with_recovery(recovery)
            .with_retry_safe(true)
            .with_next_step(
                "Wait for or dismiss a finished sub-agent (`patmat dismiss <name>`), inspect unreleased reservations (`patmat who --orphans`), or raise `[concurrency].max_global` in ~/.config/patmat/config.toml.",
            ));
        }

        // 4. Snapshot other unreleased write-task reservations BEFORE inserting our new row.
        let other_write_reservations = if self.schema_version >= 2 && p.is_write_task {
            let mut stmt = tx
                .prepare(
                    "SELECT reservation_id, operation_id, parent_instance_id, session_id,
                            child_instance_id, pane_id, kind, worktree_root, is_write_task,
                            state, created_at, updated_at, released_at
                     FROM spawn_reservations
                     WHERE released_at IS NULL
                       AND is_write_task = 1
                       AND worktree_root IS NOT NULL
                     ORDER BY created_at ASC, reservation_id ASC",
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare write spawn_reservations query: {e}"),
                    )
                })?;
            let rows = stmt.query_map([], decode_reservation_row).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query write spawn_reservations: {e}"),
                )
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode write spawn_reservations: {e}"),
                )
            })?
        } else {
            Vec::new()
        };

        // 5. Insert `operations` row AND `spawn_reservations(state='reserving')` atomically.
        tx.execute(
            "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES (?1, ?2, 'spawn', ?3, 'pending', NULL, NULL, ?4, ?4)",
            params![p.operation_id, p.parent_instance_id, digest, p.now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert spawn operation: {e}")))?;

        let reservation_id = format_id(IdKind::Reservation, new_random());
        let is_write_int: i64 = if p.is_write_task { 1 } else { 0 };
        if self.schema_version >= 2 {
            tx.execute(
                "INSERT INTO spawn_reservations (
                    reservation_id, operation_id, parent_instance_id, session_id,
                    child_instance_id, pane_id, kind, worktree_root, is_write_task,
                    state, created_at, updated_at, released_at
                 )
                 VALUES (?1, ?2, ?3, ?4, NULL, NULL, ?5, ?6, ?7, 'reserving', ?8, ?8, NULL)",
                params![
                    reservation_id,
                    p.operation_id,
                    p.parent_instance_id,
                    p.session_id,
                    p.kind,
                    p.worktree_root,
                    is_write_int,
                    p.now_ms
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("insert spawn_reservation: {e}"),
                )
            })?;
        }

        let after =
            compute_capacity_in_conn(&tx, self.schema_version, Some(p.parent_instance_id), limits)?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit spawn reservation: {e}"),
            )
        })?;

        let reservation = SpawnReservationRecord {
            reservation_id,
            operation_id: p.operation_id.to_string(),
            parent_instance_id: p.parent_instance_id.to_string(),
            session_id: p.session_id.to_string(),
            child_instance_id: None,
            pane_id: None,
            kind: p.kind.to_string(),
            worktree_root: p.worktree_root.map(str::to_string),
            is_write_task: p.is_write_task,
            state: SpawnReservationState::Reserving,
            created_at: p.now_ms,
            updated_at: p.now_ms,
            released_at: None,
        };

        Ok(SpawnAdmission::Reserved {
            reservation: Box::new(reservation),
            capacity: after,
            other_write_reservations,
        })
    }

    /// Advance a reserved slot from `reserving` -> `creating` immediately before launching on host.
    pub fn mark_spawn_reservation_creating(
        &mut self,
        reservation_id: &str,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if self.schema_version < 2 {
            return Ok(false);
        }
        let changed = self
            .conn
            .execute(
                "UPDATE spawn_reservations
                 SET state = 'creating', updated_at = ?1
                 WHERE reservation_id = ?2 AND state = 'reserving' AND released_at IS NULL",
                params![now_ms, reservation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("mark spawn_reservation creating: {e}"),
                )
            })?;
        Ok(changed > 0)
    }

    /// Transition an unreleased reservation into a non-released attention state
    /// (`unverified_identity`, `persist_failed`, or `orphan`) while keeping `released_at IS NULL`
    /// so quota stays occupied until manually verified & released.
    pub fn mark_spawn_reservation_state(
        &mut self,
        reservation_id: &str,
        new_state: SpawnReservationState,
        pane_id: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if self.schema_version < 2 {
            return Ok(false);
        }
        debug_assert_ne!(new_state, SpawnReservationState::Released);
        let changed = self
            .conn
            .execute(
                "UPDATE spawn_reservations
                 SET state = ?1,
                     pane_id = COALESCE(?2, pane_id),
                     updated_at = ?3
                 WHERE reservation_id = ?4 AND released_at IS NULL",
                params![new_state.as_str(), pane_id, now_ms, reservation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update spawn_reservation state: {e}"),
                )
            })?;
        Ok(changed > 0)
    }

    /// Release a reservation by ID (ONLY when spawn was provably not created, confirmed exited,
    /// or explicitly released by manual cleanup).
    pub fn release_spawn_reservation_by_id(
        &mut self,
        reservation_id: &str,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if self.schema_version < 2 {
            return Ok(false);
        }
        let changed = self
            .conn
            .execute(
                "UPDATE spawn_reservations
                 SET state = 'released', released_at = ?1, updated_at = ?1
                 WHERE reservation_id = ?2 AND released_at IS NULL",
                params![now_ms, reservation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("release spawn_reservation by id: {e}"),
                )
            })?;
        Ok(changed > 0)
    }

    /// Release any unreleased reservation bound to `child_instance_id` after confirmed dismissal or
    /// confirmed pane incarnation replacement.
    pub fn release_spawn_reservation_for_child(
        &mut self,
        child_instance_id: &str,
        now_ms: i64,
    ) -> Result<usize, PatmatError> {
        if self.schema_version < 2 {
            return Ok(0);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("release_spawn_reservation_for_child tx: {e}"),
                )
            })?;
        let changed = release_reservation_for_child_in_tx(
            &tx,
            self.schema_version,
            child_instance_id,
            now_ms,
        )?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("release_spawn_reservation_for_child commit: {e}"),
            )
        })?;
        Ok(changed)
    }

    /// Transition `active` reservations whose child pane is absent from `live_panes` into `orphan`
    /// while keeping `released_at IS NULL` (without requiring `instances.ended_at IS NOT NULL`,
    /// because SPEC-W3 preserves live managed sub-agent rows across a single batch roster miss).
    ///
    /// Never auto-kills terminals and never prematurely releases quota on a single roster omission;
    /// surfaces the missing child cleanly in `who --orphans` for manual inspection and release.
    pub fn mark_missing_active_reservations_orphan(
        &mut self,
        session_id: &str,
        live_panes: &[&str],
        now_ms: i64,
    ) -> Result<usize, PatmatError> {
        if self.schema_version < 2 {
            return Ok(0);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("mark_missing_active_reservations_orphan tx: {e}"),
                )
            })?;

        let candidates: Vec<(String, Option<String>)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT sr.reservation_id, COALESCE(sr.pane_id, i.pane_id)
                     FROM spawn_reservations sr
                     JOIN instances i ON i.instance_id = sr.child_instance_id
                     WHERE sr.session_id = ?1
                       AND sr.released_at IS NULL
                       AND sr.state = 'active'",
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare missing active reservations query: {e}"),
                    )
                })?;
            let rows = stmt
                .query_map(params![session_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query missing active reservations: {e}"),
                    )
                })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode missing active reservations: {e}"),
                )
            })?
        };

        let mut marked = 0usize;
        for (res_id, pane_opt) in candidates {
            let still_live = pane_opt.as_deref().is_some_and(|p| live_panes.contains(&p));
            if !still_live {
                marked += tx
                    .execute(
                        "UPDATE spawn_reservations
                         SET state = 'orphan', updated_at = ?1
                         WHERE reservation_id = ?2 AND state = 'active' AND released_at IS NULL",
                        params![now_ms, res_id],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("mark active reservation orphan: {e}"),
                        )
                    })?;
            }
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit mark_missing_active_reservations_orphan: {e}"),
            )
        })?;
        Ok(marked)
    }

    /// Restore `orphan` reservations bound to a verified live `child_instance_id` (`ended_at IS NULL`)
    /// back to `active` when a transiently missing child reappears on the live roster or is
    /// re-confirmed live via `inspect`.
    ///
    /// Unbound orphans (`child_instance_id IS NULL`) and ended instances (`ended_at IS NOT NULL`)
    /// are never modified.
    pub fn restore_live_orphan_reservations_active(
        &mut self,
        session_id: &str,
        live_child_instance_ids: &[&str],
        now_ms: i64,
    ) -> Result<usize, PatmatError> {
        if self.schema_version < 2 || live_child_instance_ids.is_empty() {
            return Ok(0);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("restore_live_orphan_reservations_active tx: {e}"),
                )
            })?;

        let mut restored = 0usize;
        for &child_id in live_child_instance_ids {
            restored += tx
                .execute(
                    "UPDATE spawn_reservations
                     SET state = 'active', updated_at = ?1
                     WHERE session_id = ?2
                       AND child_instance_id = ?3
                       AND state = 'orphan'
                       AND released_at IS NULL
                       AND EXISTS (
                           SELECT 1 FROM instances i
                           WHERE i.instance_id = ?3
                             AND i.ended_at IS NULL
                       )",
                    params![now_ms, session_id, child_id],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("restore orphan reservation active: {e}"),
                    )
                })?;
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit restore_live_orphan_reservations_active: {e}"),
            )
        })?;
        Ok(restored)
    }

    /// Strictly read-only (`SELECT`-only) snapshot of current concurrency capacity (safe for `me`).
    pub fn get_spawn_capacity(
        &self,
        parent_instance_id: Option<&str>,
        limits: &ConcurrencyConfig,
    ) -> Result<SpawnCapacitySnapshot, PatmatError> {
        compute_capacity_in_conn(&self.conn, self.schema_version, parent_instance_id, limits)
    }

    /// Strictly read-only (`SELECT`-only) listing of unreleased reservations paired with whether
    /// their owning `parent_instance_id` has already ended (`parent_ended`).
    ///
    /// When `orphans_only` is true, returns only attention/orphan rows (`orphan`,
    /// `unverified_identity`, `persist_failed`, or `active` rows whose child instance ended).
    pub fn list_unreleased_reservations(
        &self,
        session_id: Option<&str>,
        orphans_only: bool,
    ) -> Result<Vec<(SpawnReservationRecord, bool)>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(Vec::new());
        }
        let sql = if orphans_only {
            "SELECT sr.reservation_id, sr.operation_id, sr.parent_instance_id, sr.session_id,
                    sr.child_instance_id, sr.pane_id, sr.kind, sr.worktree_root, sr.is_write_task,
                    sr.state, sr.created_at, sr.updated_at, sr.released_at,
                    CASE WHEN p.ended_at IS NOT NULL THEN 1 ELSE 0 END AS parent_ended
             FROM spawn_reservations sr
             LEFT JOIN instances p ON p.instance_id = sr.parent_instance_id
             LEFT JOIN instances c ON c.instance_id = sr.child_instance_id
             WHERE sr.released_at IS NULL
               AND (?1 IS NULL OR sr.session_id = ?1)
               AND (
                   sr.state IN ('orphan', 'unverified_identity', 'persist_failed')
                   OR (sr.state = 'active' AND c.ended_at IS NOT NULL)
               )
             ORDER BY sr.created_at ASC, sr.reservation_id ASC"
        } else {
            "SELECT sr.reservation_id, sr.operation_id, sr.parent_instance_id, sr.session_id,
                    sr.child_instance_id, sr.pane_id, sr.kind, sr.worktree_root, sr.is_write_task,
                    sr.state, sr.created_at, sr.updated_at, sr.released_at,
                    CASE WHEN p.ended_at IS NOT NULL THEN 1 ELSE 0 END AS parent_ended
             FROM spawn_reservations sr
             LEFT JOIN instances p ON p.instance_id = sr.parent_instance_id
             WHERE sr.released_at IS NULL
               AND (?1 IS NULL OR sr.session_id = ?1)
             ORDER BY sr.created_at ASC, sr.reservation_id ASC"
        };
        let mut stmt = self.conn.prepare(sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare list_unreleased_reservations: {e}"),
            )
        })?;
        let rows = stmt
            .query_map(params![session_id], |row| {
                let rec = decode_reservation_row(row)?;
                let parent_ended: i64 = row.get(13)?;
                Ok((rec, parent_ended != 0))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query list_unreleased_reservations: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("decode list_unreleased_reservations: {e}"),
            )
        })
    }

    /// Strictly read-only lookup of one reservation by `reservation_id` with parent/child liveness.
    pub fn get_spawn_reservation(
        &self,
        reservation_id: &str,
    ) -> Result<Option<SpawnReservationDetail>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT sr.reservation_id, sr.operation_id, sr.parent_instance_id, sr.session_id,
                        sr.child_instance_id, sr.pane_id, sr.kind, sr.worktree_root, sr.is_write_task,
                        sr.state, sr.created_at, sr.updated_at, sr.released_at,
                        CASE WHEN p.ended_at IS NOT NULL THEN 1 ELSE 0 END AS parent_ended,
                        CASE WHEN c.ended_at IS NOT NULL THEN 1 ELSE 0 END AS child_ended
                 FROM spawn_reservations sr
                 LEFT JOIN instances p ON p.instance_id = sr.parent_instance_id
                 LEFT JOIN instances c ON c.instance_id = sr.child_instance_id
                 WHERE sr.reservation_id = ?1",
                params![reservation_id],
                |row| {
                    let record = decode_reservation_row(row)?;
                    let parent_ended: i64 = row.get(13)?;
                    let child_ended: i64 = row.get(14)?;
                    Ok(SpawnReservationDetail {
                        record,
                        parent_ended: parent_ended != 0,
                        child_ended: child_ended != 0,
                    })
                },
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get_spawn_reservation: {e}"),
                )
            })
    }

    /// Atomically commit manual release of an unreleased reservation (NEVER killing any host
    /// terminal). If `mark_child_ended` is true and the reservation references a confirmed-absent
    /// `child_instance_id`, also marks that instance ended and archives any open managed turns as
    /// `closed(exited)`, returning archived `ask_id`s so callers can wake blocked waiters.
    pub fn commit_manual_reservation_release(
        &mut self,
        reservation_id: &str,
        operation_id: &str,
        outcome_json: &str,
        mark_child_ended: bool,
        now_ms: i64,
    ) -> Result<(bool, Vec<String>), PatmatError> {
        validate_persisted_outcome_json(outcome_json)?;
        if self.schema_version < 2 {
            return Ok((false, Vec::new()));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("commit_manual_reservation_release tx: {e}"),
                )
            })?;

        let child_id_opt: Option<String> = tx
            .query_row(
                "SELECT child_instance_id FROM spawn_reservations
                 WHERE reservation_id = ?1 AND released_at IS NULL",
                params![reservation_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select reservation child_instance_id: {e}"),
                )
            })?
            .flatten();

        let changed = tx
            .execute(
                "UPDATE spawn_reservations
                 SET state = 'released', released_at = ?1, updated_at = ?1
                 WHERE reservation_id = ?2 AND released_at IS NULL",
                params![now_ms, reservation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("commit release spawn_reservation: {e}"),
                )
            })?;

        let mut archived_asks = Vec::new();
        if changed > 0 {
            if mark_child_ended {
                if let Some(cid) = child_id_opt {
                    tx.execute(
                        "UPDATE spawn_relations
                         SET ended_at = COALESCE(ended_at, ?1)
                         WHERE child_instance_id = ?2 AND ended_at IS NULL",
                        params![now_ms, cid],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!(
                                "end absent child spawn_relation during reservation release: {e}"
                            ),
                        )
                    })?;
                    tx.execute(
                        "UPDATE instances SET ended_at = COALESCE(ended_at, ?1) WHERE instance_id = ?2",
                        params![now_ms, cid],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("end absent child instance during reservation release: {e}"),
                        )
                    })?;
                    archived_asks = turns::close_open_turns_for_child_in_tx(
                        &tx,
                        self.schema_version,
                        &cid,
                        now_ms,
                    )?;
                }
            }
            tx.execute(
                "UPDATE operations
                 SET state = 'completed', outcome_json = ?1, updated_at = ?2
                 WHERE operation_id = ?3",
                params![outcome_json, now_ms, operation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("complete release_reservation operation: {e}"),
                )
            })?;
        } else {
            let err_json = PatmatError::new(
                ErrorCode::TargetGone,
                format!("Spawn reservation {reservation_id} is already released."),
            )
            .with_stage("state")
            .with_target(reservation_id)
            .to_persisted_json()
            .to_string();
            tx.execute(
                "UPDATE operations
                 SET state = 'failed', outcome_json = ?1, updated_at = ?2
                 WHERE operation_id = ?3",
                params![err_json, now_ms, operation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("fail already-released release_reservation operation: {e}"),
                )
            })?;
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit_manual_reservation_release commit: {e}"),
            )
        })?;

        Ok((changed > 0, archived_asks))
    }

    /// Check whether `instance_id` is governed by an unreleased `spawn_reservations` row —
    /// either bound via `child_instance_id = instance_id` OR unbound (`child_instance_id IS NULL`)
    /// occupying the same `(session_id, pane_id)` as an unverified/`persist_failed`/orphan child
    /// terminal (excluding rows where `parent_instance_id = instance_id`).
    ///
    /// Enforces ADR 0006 single-layer isolation by default even when `persist_failed` or
    /// `unverified_identity` left a live sub-agent terminal unbound until manual release.
    pub fn has_unreleased_subagent_reservation_for_instance(
        &self,
        instance_id: &str,
    ) -> Result<bool, PatmatError> {
        has_unreleased_subagent_reservation_in_conn(&self.conn, self.schema_version, instance_id)
    }

    /// Strictly read-only lookup of an unreleased sub-agent `spawn_reservations` row governing
    /// `instance_id` (bound via `child_instance_id`) or `(session_id, pane_id)` (unbound
    /// `child_instance_id IS NULL`), excluding rows where the caller is itself the parent.
    ///
    /// Performs ZERO SQLite writes (safe for strictly read-only `me`).
    pub fn find_unreleased_subagent_reservation_for_caller(
        &self,
        instance_id: Option<&str>,
        session_id: Option<&str>,
        pane_id: &str,
    ) -> Result<Option<SpawnReservationRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT r.reservation_id, r.operation_id, r.parent_instance_id, r.session_id,
                        r.child_instance_id, r.pane_id, r.kind, r.worktree_root, r.is_write_task,
                        r.state, r.created_at, r.updated_at, r.released_at
                 FROM spawn_reservations r
                 WHERE r.released_at IS NULL
                   AND (?1 IS NULL OR r.parent_instance_id != ?1)
                   AND (
                       (?1 IS NOT NULL AND r.child_instance_id = ?1)
                       OR (
                           r.child_instance_id IS NULL
                           AND ?2 IS NOT NULL
                           AND r.session_id = ?2
                           AND r.pane_id = ?3
                           AND NOT EXISTS (
                               SELECT 1 FROM instances p
                               WHERE p.instance_id = r.parent_instance_id
                                 AND p.session_id = r.session_id
                                 AND p.pane_id = ?3
                                 AND p.ended_at IS NULL
                           )
                       )
                   )
                 ORDER BY r.created_at DESC, r.reservation_id DESC
                 LIMIT 1",
                params![instance_id, session_id, pane_id],
                decode_reservation_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("find unreleased sub-agent reservation for caller: {e}"),
                )
            })
    }

    /// Atomically end an instance, archive any open `managed_turns` as `closed(exited)`, and
    /// release any unreleased `spawn_reservations` row bound to `instance_id` in one
    /// `BEGIN IMMEDIATE` transaction (used when `dismiss` confirms same-pane replacement).
    ///
    /// Thin wrapper over [`Store::end_instance_archive_turns_and_release_reservation_detailed`].
    pub fn end_instance_archive_turns_and_release_reservation(
        &mut self,
        instance_id: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, PatmatError> {
        Ok(self
            .end_instance_archive_turns_and_release_reservation_detailed(instance_id, now_ms)?
            .ended_ask_ids)
    }

    /// Detailed variant returning [`crate::TerminatedQueueOutcome`] (including deduplicated
    /// `notification_target_ids` to nudge post-commit).
    pub fn end_instance_archive_turns_and_release_reservation_detailed(
        &mut self,
        instance_id: &str,
        now_ms: i64,
    ) -> Result<crate::TerminatedQueueOutcome, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("end_instance_archive_turns_and_release_reservation tx: {e}"),
                )
            })?;
        tx.execute(
            "UPDATE instances SET ended_at = COALESCE(ended_at, ?1) WHERE instance_id = ?2",
            params![now_ms, instance_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end_instance: {e}")))?;
        let mut outcome = crate::TerminatedQueueOutcome::default();
        let archived =
            turns::close_open_turns_for_child_in_tx(&tx, self.schema_version, instance_id, now_ms)?;
        outcome.push_ended_ask_ids(archived);
        let answered_ms = crate::retention_days_to_ms(self.retention.answered_ask_days);
        let ended_queued = crate::queue::terminate_queued_items_for_ended_target_detailed_in_tx(
            &tx,
            self.schema_version,
            instance_id,
            "target_gone",
            answered_ms,
            now_ms,
        )?;
        outcome.merge(ended_queued);
        let _ = release_reservation_for_child_in_tx(&tx, self.schema_version, instance_id, now_ms)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("end_instance_archive_turns_and_release_reservation commit: {e}"),
            )
        })?;
        Ok(outcome)
    }

    /// Atomically end a spawn relation + child instance + dismiss operation, archive all open
    /// `managed_turns` as `closed(exited)`, AND release the child's `spawn_reservations` row in
    /// one `BEGIN IMMEDIATE` transaction (never splitting across transactions or swallowing errors).
    ///
    /// Thin wrapper over
    /// [`Store::end_spawn_relation_archive_turns_and_release_reservation_detailed`].
    pub fn end_spawn_relation_archive_turns_and_release_reservation(
        &mut self,
        child_instance_id: &str,
        dismiss_operation_id: &str,
        outcome_json: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, PatmatError> {
        Ok(self
            .end_spawn_relation_archive_turns_and_release_reservation_detailed(
                child_instance_id,
                dismiss_operation_id,
                outcome_json,
                now_ms,
            )?
            .ended_ask_ids)
    }

    /// Detailed variant returning [`crate::TerminatedQueueOutcome`] (including deduplicated
    /// `notification_target_ids` to nudge post-commit).
    pub fn end_spawn_relation_archive_turns_and_release_reservation_detailed(
        &mut self,
        child_instance_id: &str,
        dismiss_operation_id: &str,
        outcome_json: &str,
        now_ms: i64,
    ) -> Result<crate::TerminatedQueueOutcome, PatmatError> {
        validate_persisted_outcome_json(outcome_json)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("end_spawn_relation_archive_turns_and_release_reservation tx: {e}"),
                )
            })?;

        tx.execute(
            "UPDATE spawn_relations SET ended_at = ?1 WHERE child_instance_id = ?2 AND ended_at IS NULL",
            params![now_ms, child_instance_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end spawn_relation: {e}")))?;

        tx.execute(
            "UPDATE instances SET ended_at = COALESCE(ended_at, ?1) WHERE instance_id = ?2",
            params![now_ms, child_instance_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end child instance: {e}")))?;

        let mut outcome = crate::TerminatedQueueOutcome::default();
        let archived = turns::close_open_turns_for_child_in_tx(
            &tx,
            self.schema_version,
            child_instance_id,
            now_ms,
        )?;
        outcome.push_ended_ask_ids(archived);
        let answered_ms = crate::retention_days_to_ms(self.retention.answered_ask_days);
        let ended_queued = crate::queue::terminate_queued_items_for_ended_target_detailed_in_tx(
            &tx,
            self.schema_version,
            child_instance_id,
            "target_gone",
            answered_ms,
            now_ms,
        )?;
        outcome.merge(ended_queued);
        let _ = release_reservation_for_child_in_tx(
            &tx,
            self.schema_version,
            child_instance_id,
            now_ms,
        )?;

        tx.execute(
            "UPDATE operations SET state = 'completed', outcome_json = ?1, updated_at = ?2 WHERE operation_id = ?3",
            params![outcome_json, now_ms, dismiss_operation_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("complete dismiss operation: {e}"),
            )
        })?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("end_spawn_relation_archive_turns_and_release_reservation commit: {e}"),
            )
        })?;
        Ok(outcome)
    }
}

/// Shared connection-level check for ADR 0006 single-layer isolation covering both bound
/// `child_instance_id` reservations and unbound `(session_id, pane_id)` child terminals
/// (`persist_failed` / `unverified_identity` / `orphan`) until manually released.
pub(crate) fn has_unreleased_subagent_reservation_in_conn(
    conn: &Connection,
    schema_version: i64,
    instance_id: &str,
) -> Result<bool, PatmatError> {
    if schema_version < 2 {
        return Ok(false);
    }
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1
             FROM spawn_reservations r
             WHERE r.released_at IS NULL
               AND r.parent_instance_id != ?1
               AND (
                   r.child_instance_id = ?1
                   OR (
                       r.child_instance_id IS NULL
                       AND r.pane_id IS NOT NULL
                       AND EXISTS (
                           SELECT 1 FROM instances i
                           WHERE i.instance_id = ?1
                             AND i.session_id = r.session_id
                             AND i.pane_id = r.pane_id
                       )
                   )
               )
             LIMIT 1",
            params![instance_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check caller spawn_reservations isolation: {e}"),
            )
        })?;
    Ok(found.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;

    use crate::{InstanceReconcileStatus, OperationReservation};
    use patmat_core::identity::{HostKind, Incarnation};
    use tempfile::TempDir;

    fn mk_inc(val: &str) -> Incarnation {
        Incarnation {
            kind: "host_session".into(),
            value: val.into(),
            source: "herdr:claude".into(),
        }
    }

    fn seed_parents(dir: &std::path::Path, t0: i64) -> (Store, String, String, String) {
        let mut store = Store::open(dir, t0).unwrap();
        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "dev", "/tmp/h.sock", "g1", t0, || {
                [1u8; 16]
            })
            .unwrap();
        let p1 = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &mk_inc("p1"),
                Some("alice"),
                t0,
                || [2u8; 16],
            )
            .unwrap();
        let p2 = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &mk_inc("p2"),
                Some("bob"),
                t0,
                || [3u8; 16],
            )
            .unwrap();
        (store, sess.session_id, p1.instance_id, p2.instance_id)
    }

    #[test]
    fn enforces_default_per_parent_4_and_global_10_and_replay_idempotency() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let (mut store, sess_id, p1, p2) = seed_parents(dir.path(), t0);
        let p3 = store
            .reconcile_instance(
                &sess_id,
                "w1:p3",
                "claude",
                &mk_inc("p3"),
                Some("carol"),
                t0,
                || [4u8; 16],
            )
            .unwrap()
            .instance_id;

        let defaults = ConcurrencyConfig::default();
        assert_eq!(defaults.max_per_parent, 4);
        assert_eq!(defaults.max_global, 10);

        // Parent 1 fills its 4 slots (default per-parent limit = 4); Main Agents p1/p2/p3 NEVER count!
        let mut p1_res_ids = Vec::new();
        for idx in 1..=4u8 {
            let op_id = format_id(IdKind::Operation, [10 + idx; 16]);
            let adm = store
                .reserve_spawn_operation_and_slot(
                    &NewSpawnReservationParams {
                        operation_id: &op_id,
                        parent_instance_id: &p1,
                        session_id: &sess_id,
                        canonical_args: format!(r#"{{"n":{idx}}}"#).as_bytes(),
                        kind: "codex",
                        worktree_root: Some("/tmp/repo"),
                        is_write_task: true,
                        now_ms: t0 + i64::from(idx),
                    },
                    &defaults,
                    || [50 + idx; 16],
                )
                .unwrap();
            match adm {
                SpawnAdmission::Reserved {
                    reservation,
                    capacity,
                    other_write_reservations,
                } => {
                    assert_eq!(reservation.state, SpawnReservationState::Reserving);
                    assert_eq!(capacity.parent_used, usize::from(idx));
                    assert_eq!(capacity.parent_remaining, 4 - usize::from(idx));
                    assert_eq!(capacity.global_used, usize::from(idx));
                    assert_eq!(capacity.global_remaining, 10 - usize::from(idx));
                    assert_eq!(other_write_reservations.len(), usize::from(idx - 1));
                    p1_res_ids.push(reservation.reservation_id);
                }
                SpawnAdmission::Replay { .. } => panic!("unexpected replay"),
            }
        }

        // Replaying operation #4 with identical args succeeds as Replay even at 4/4!
        let op4 = format_id(IdKind::Operation, [14u8; 16]);
        let replay = store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op4,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    canonical_args: br#"{"n":4}"#,
                    kind: "codex",
                    worktree_root: Some("/tmp/repo"),
                    is_write_task: true,
                    now_ms: t0 + 10,
                },
                &defaults,
                || [99u8; 16],
            )
            .unwrap();
        assert!(matches!(replay, SpawnAdmission::Replay { .. }));

        // Parent 1's 5th spawn is rejected with Busy (per-parent 4/4).
        let op5 = format_id(IdKind::Operation, [15u8; 16]);
        let err = store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op5,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    canonical_args: br#"{"n":5}"#,
                    kind: "codex",
                    worktree_root: None,
                    is_write_task: false,
                    now_ms: t0 + 11,
                },
                &defaults,
                || [60u8; 16],
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Busy);
        assert!(err.retry_safe);
        assert!(err.message.contains("4/4"));
        assert!(err.message.contains("native CLI subtasks"));

        // Parent 2 takes 4 slots (global 8/10), Parent 3 takes 2 slots (global 10/10).
        for idx in 1..=4u8 {
            let op_id = format_id(IdKind::Operation, [20 + idx; 16]);
            store
                .reserve_spawn_operation_and_slot(
                    &NewSpawnReservationParams {
                        operation_id: &op_id,
                        parent_instance_id: &p2,
                        session_id: &sess_id,
                        canonical_args: format!(r#"{{"p2":{idx}}}"#).as_bytes(),
                        kind: "claude",
                        worktree_root: None,
                        is_write_task: false,
                        now_ms: t0 + 20 + i64::from(idx),
                    },
                    &defaults,
                    || [70 + idx; 16],
                )
                .unwrap();
        }
        for idx in 1..=2u8 {
            let op_id = format_id(IdKind::Operation, [30 + idx; 16]);
            store
                .reserve_spawn_operation_and_slot(
                    &NewSpawnReservationParams {
                        operation_id: &op_id,
                        parent_instance_id: &p3,
                        session_id: &sess_id,
                        canonical_args: format!(r#"{{"p3":{idx}}}"#).as_bytes(),
                        kind: "claude",
                        worktree_root: None,
                        is_write_task: false,
                        now_ms: t0 + 30 + i64::from(idx),
                    },
                    &defaults,
                    || [80 + idx; 16],
                )
                .unwrap();
        }

        // Parent 3's 3rd spawn hits GLOBAL 10/10 even though Parent 3 is only at 2/4!
        let op_g = format_id(IdKind::Operation, [39u8; 16]);
        let gerr = store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op_g,
                    parent_instance_id: &p3,
                    session_id: &sess_id,
                    canonical_args: br#"{"p3":3}"#,
                    kind: "claude",
                    worktree_root: None,
                    is_write_task: false,
                    now_ms: t0 + 40,
                },
                &defaults,
                || [89u8; 16],
            )
            .unwrap_err();
        assert_eq!(gerr.code, ErrorCode::Busy);
        assert!(gerr.message.contains("10/10"));

        // Releasing one slot frees capacity immediately.
        assert!(
            store
                .release_spawn_reservation_by_id(&p1_res_ids[0], t0 + 50)
                .unwrap()
        );
        let cap = store.get_spawn_capacity(Some(&p1), &defaults).unwrap();
        assert_eq!(cap.parent_used, 3);
        assert_eq!(cap.parent_remaining, 1);
        assert_eq!(cap.global_used, 9);
        assert_eq!(cap.global_remaining, 1);
    }

    #[test]
    fn two_parents_racing_for_last_global_slot_across_sqlite_connections_admit_at_most_one() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let (_store, sess_id, p1, p2) = seed_parents(dir.path(), t0);
        drop(_store);

        // Configure global limit = 1 so two parents race directly for the sole global slot!
        let limits = ConcurrencyConfig {
            max_per_parent: 4,
            max_global: 1,
            extra: Default::default(),
        };
        let barrier = Arc::new(Barrier::new(2));
        let dir_path = dir.path().to_path_buf();

        let run_parent = |parent_id: String, op_byte: u8, res_byte: u8| {
            let b = Arc::clone(&barrier);
            let p = dir_path.clone();
            let s = sess_id.clone();
            let lim = limits.clone();
            thread::spawn(move || {
                let mut st = Store::open(&p, t0 + 1).unwrap();
                b.wait();
                let op_id = format_id(IdKind::Operation, [op_byte; 16]);
                st.reserve_spawn_operation_and_slot(
                    &NewSpawnReservationParams {
                        operation_id: &op_id,
                        parent_instance_id: &parent_id,
                        session_id: &s,
                        canonical_args: format!(r#"{{"p":"{parent_id}"}}"#).as_bytes(),
                        kind: "codex",
                        worktree_root: Some("/tmp/race"),
                        is_write_task: true,
                        now_ms: t0 + 2,
                    },
                    &lim,
                    || [res_byte; 16],
                )
            })
        };

        let h1 = run_parent(p1.clone(), 0xa1, 0xb1);
        let h2 = run_parent(p2.clone(), 0xa2, 0xb2);
        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();

        let successes = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        let busy_rejections = usize::from(matches!(&r1, Err(e) if e.code == ErrorCode::Busy))
            + usize::from(matches!(&r2, Err(e) if e.code == ErrorCode::Busy));
        assert_eq!(
            successes, 1,
            "at most one parent must win the last global slot"
        );
        assert_eq!(busy_rejections, 1, "the losing parent must get Busy");

        let verify_store = Store::open(dir.path(), t0 + 10).unwrap();
        let cap = verify_store.get_spawn_capacity(None, &limits).unwrap();
        assert_eq!(cap.global_used, 1);
        assert_eq!(cap.global_remaining, 0);
    }

    #[test]
    fn orphan_recovery_missing_child_transition_and_manual_release_work_end_to_end() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let (mut store, sess_id, p1, _) = seed_parents(dir.path(), t0);
        let limits = ConcurrencyConfig::default();

        // 1. Reserve slot 1, move to `creating`, simulate daemon crash -> restart marks `orphan`.
        let op1 = format_id(IdKind::Operation, [0x11; 16]);
        let res1_id = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op1,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    canonical_args: br#"{"c":1}"#,
                    kind: "claude",
                    worktree_root: Some("/tmp/wt1"),
                    is_write_task: true,
                    now_ms: t0 + 1,
                },
                &limits,
                || [0x21; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            _ => unreachable!(),
        };
        assert!(
            store
                .mark_spawn_reservation_creating(&res1_id, t0 + 2)
                .unwrap()
        );
        drop(store);

        // Reopen simulates daemon restart -> `recover_interrupted_on_startup` marks `orphan`.
        let mut store = Store::open(dir.path(), t0 + 100).unwrap();
        let det1 = store.get_spawn_reservation(&res1_id).unwrap().unwrap();
        assert_eq!(det1.record.state, SpawnReservationState::Orphan);
        assert!(det1.record.released_at.is_none());

        let orphans = store.list_unreleased_reservations(None, true).unwrap();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].0.reservation_id, res1_id);

        // 2. Reserve slot 2, commit child -> becomes `active` atomically in commit_spawn_child.
        let op2 = format_id(IdKind::Operation, [0x12; 16]);
        let res2_id = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op2,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    canonical_args: br#"{"c":2}"#,
                    kind: "codex",
                    worktree_root: Some("/tmp/wt2"),
                    is_write_task: true,
                    now_ms: t0 + 110,
                },
                &limits,
                || [0x22; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            _ => unreachable!(),
        };
        let (child2, _) = store
            .commit_spawn_child(
                &p1,
                &sess_id,
                "w1:p9",
                "codex",
                &mk_inc("c2"),
                Some("child2"),
                &op2,
                Some("tab9"),
                t0 + 120,
                || [0x32; 16],
                |_| r#"{"ok":true}"#.into(),
            )
            .unwrap();
        let det2 = store.get_spawn_reservation(&res2_id).unwrap().unwrap();
        assert_eq!(det2.record.state, SpawnReservationState::Active);
        assert_eq!(
            det2.record.child_instance_id.as_deref(),
            Some(child2.instance_id.as_str())
        );

        // Single roster miss ends instance -> `mark_missing_active_reservations_orphan` transitions
        // `active` -> `orphan` (keeps quota occupied until manually verified & released!).
        store
            .mark_missing_instances_ended(&sess_id, &["w1:p1", "w1:p2"], t0 + 130)
            .unwrap();
        assert_eq!(
            store
                .mark_missing_active_reservations_orphan(&sess_id, &["w1:p1", "w1:p2"], t0 + 131)
                .unwrap(),
            1
        );
        let det2_after = store.get_spawn_reservation(&res2_id).unwrap().unwrap();
        assert_eq!(det2_after.record.state, SpawnReservationState::Orphan);
        assert!(det2_after.record.released_at.is_none());

        // Manual release commits release + operation atomically and frees quota.
        let rel_op = format_id(IdKind::Operation, [0x41; 16]);
        store
            .reserve_operation(&rel_op, &p1, "release_reservation", b"{}", t0 + 140)
            .unwrap();
        let (released, archived) = store
            .commit_manual_reservation_release(&res1_id, &rel_op, r#"{"ok":true}"#, false, t0 + 141)
            .unwrap();
        assert!(released);
        assert!(archived.is_empty());
        let cap = store.get_spawn_capacity(Some(&p1), &limits).unwrap();
        assert_eq!(cap.parent_used, 1);
        assert_eq!(cap.orphan_count, 1);
    }

    #[test]
    fn verifier_r1_replacement_cleanup_changed_zero_and_unbound_isolation() {
        let dir = TempDir::new().unwrap();
        let t0 = 5_000_000_000i64;
        let (mut store, sess_id, p1, _p2) = seed_parents(dir.path(), t0);
        let limits = ConcurrencyConfig::default();

        // 1. Finding 1: `reconcile_instance_full` `Replaced` branch atomically releases the
        //    replaced child's reservation inside the same transaction (even when triggered before `who`).
        let op1 = format_id(IdKind::Operation, [0x61; 16]);
        let res1_id = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op1,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    kind: "claude",
                    worktree_root: Some("/repo"),
                    is_write_task: true,
                    canonical_args: b"r1-f1",
                    now_ms: t0,
                },
                &limits,
                || [0x71; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            _ => unreachable!(),
        };
        let (child1, _) = store
            .commit_spawn_child(
                &p1,
                &sess_id,
                "w1:p20",
                "claude",
                &mk_inc("c1-old"),
                Some("c1"),
                &op1,
                Some("tab20"),
                t0 + 5,
                || [0x81; 16],
                |_| r#"{"ok":true}"#.into(),
            )
            .unwrap();
        assert_eq!(
            store
                .get_spawn_capacity(Some(&p1), &limits)
                .unwrap()
                .parent_used,
            1
        );
        let (_new_inst, status, _) = store
            .reconcile_instance_full(
                &sess_id,
                "w1:p20",
                "claude",
                &mk_inc("c1-replacement"),
                Some("fresh"),
                t0 + 10,
                || [0x82; 16],
            )
            .unwrap();
        assert!(matches!(
            status,
            InstanceReconcileStatus::Replaced {
                previous_instance_id
            } if previous_instance_id == child1.instance_id
        ));
        let det1 = store.get_spawn_reservation(&res1_id).unwrap().unwrap();
        assert_eq!(det1.record.state, SpawnReservationState::Released);
        assert!(det1.record.released_at.is_some());
        assert_eq!(
            store
                .get_spawn_capacity(Some(&p1), &limits)
                .unwrap()
                .parent_used,
            0
        );

        // 2. Finding 4: `commit_manual_reservation_release(..., mark_child_ended=true)` closes
        //    BOTH `instances.ended_at` AND `spawn_relations.ended_at` so `run_cleanup` deletes
        //    the closed relation after 30 days; and a second concurrent commit (`changed == 0`)
        //    records `operations.state = 'failed'` (NEVER `'completed'`).
        let op2 = format_id(IdKind::Operation, [0x62; 16]);
        let res2_id = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op2,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    kind: "codex",
                    worktree_root: Some("/repo"),
                    is_write_task: true,
                    canonical_args: b"r1-f4",
                    now_ms: t0 + 20,
                },
                &limits,
                || [0x72; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            _ => unreachable!(),
        };
        let (child2, _) = store
            .commit_spawn_child(
                &p1,
                &sess_id,
                "w1:p21",
                "codex",
                &mk_inc("c2-live"),
                Some("c2"),
                &op2,
                Some("tab21"),
                t0 + 25,
                || [0x83; 16],
                |_| r#"{"ok":true}"#.into(),
            )
            .unwrap();
        store
            .mark_missing_active_reservations_orphan(&sess_id, &["w1:p1", "w1:p2"], t0 + 30)
            .unwrap();

        let rel_op1 = format_id(IdKind::Operation, [0x63; 16]);
        store
            .reserve_operation(&rel_op1, &p1, "release_reservation", b"{}", t0 + 35)
            .unwrap();
        let (released1, _) = store
            .commit_manual_reservation_release(&res2_id, &rel_op1, r#"{"ok":true}"#, true, t0 + 36)
            .unwrap();
        assert!(released1);
        let rel_row = store
            .get_spawn_relation_any(&child2.instance_id)
            .unwrap()
            .unwrap();
        assert!(
            rel_row.ended_at.is_some(),
            "manual orphan release with mark_child_ended=true must close spawn_relations.ended_at"
        );
        // After 31 days, `run_cleanup` deletes the closed spawn_relation cleanly.
        let cleanup_report = store.run_cleanup(t0 + 36 + 31 * 86_400_000).unwrap();
        assert!(
            cleanup_report.expired_spawn_relations >= 1,
            "run_cleanup must delete closed spawn_relations row after retention window"
        );

        // Second concurrent commit on already-released reservation (`changed == 0`):
        let rel_op2 = format_id(IdKind::Operation, [0x64; 16]);
        store
            .reserve_operation(&rel_op2, &p1, "release_reservation", b"{}", t0 + 40)
            .unwrap();
        let (released2, _) = store
            .commit_manual_reservation_release(&res2_id, &rel_op2, r#"{"ok":true}"#, false, t0 + 41)
            .unwrap();
        assert!(!released2);
        let replay = store
            .check_operation_replay(&rel_op2, &p1, "release_reservation", b"{}")
            .unwrap()
            .expect("operation row must exist");
        match replay {
            OperationReservation::Replay {
                state,
                outcome_json,
                ..
            } => {
                assert_eq!(
                    state, "failed",
                    "changed==0 release MUST record operations.state='failed', never 'completed'"
                );
                let json_s = outcome_json.expect("failed op must persist TargetGone error JSON");
                assert!(json_s.contains("target_gone"), "got {json_s}");
            }
            OperationReservation::Admitted => panic!("expected Replay"),
        }

        // 3. Finding 5: unbound `persist_failed` child terminal `(session_id, pane_id)` enforces
        //    ADR 0006 single-layer isolation until manually released.
        let op3 = format_id(IdKind::Operation, [0x65; 16]);
        let res3_id = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op3,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    kind: "claude",
                    worktree_root: Some("/repo"),
                    is_write_task: true,
                    canonical_args: b"r1-f5",
                    now_ms: t0 + 50,
                },
                &limits,
                || [0x73; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            _ => unreachable!(),
        };
        store
            .mark_spawn_reservation_state(
                &res3_id,
                SpawnReservationState::PersistFailed,
                Some("w1:p22"),
                t0 + 51,
            )
            .unwrap();
        // Unbound terminal `w1:p22` reconciles as an instance and tries to spawn a grandchild:
        let (unbound_child, _, _) = store
            .reconcile_instance_full(
                &sess_id,
                "w1:p22",
                "claude",
                &mk_inc("c3-unbound"),
                Some("unbound"),
                t0 + 52,
                || [0x84; 16],
            )
            .unwrap();
        assert!(
            store
                .has_unreleased_subagent_reservation_for_instance(&unbound_child.instance_id)
                .unwrap(),
            "unbound persist_failed pane must be isolated as sub-agent"
        );
        assert!(
            !store
                .has_unreleased_subagent_reservation_for_instance(&p1)
                .unwrap(),
            "parent itself must NOT be isolated"
        );
        let grandchild_op = format_id(IdKind::Operation, [0x66; 16]);
        let grandchild_err = store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &grandchild_op,
                    parent_instance_id: &unbound_child.instance_id,
                    session_id: &sess_id,
                    kind: "claude",
                    worktree_root: Some("/repo"),
                    is_write_task: true,
                    canonical_args: b"grandchild",
                    now_ms: t0 + 53,
                },
                &limits,
                || [0x74; 16],
            )
            .unwrap_err();
        assert_eq!(grandchild_err.code, ErrorCode::NotAuthorized);

        // Once manually released, the pane is no longer blocked.
        assert!(
            store
                .release_spawn_reservation_by_id(&res3_id, t0 + 54)
                .unwrap()
        );
        assert!(
            !store
                .has_unreleased_subagent_reservation_for_instance(&unbound_child.instance_id)
                .unwrap()
        );
    }

    #[test]
    fn mf4_admit_notice_and_admit_ask_enforce_unbound_reservation_isolation_in_tx() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let (mut store, sess_id, p1, p2) = seed_parents(dir.path(), t0);
        let limits = ConcurrencyConfig::default();

        // Create an unbound `persist_failed` reservation on `w1:p25` (no `spawn_relations` row!).
        let op_res = format_id(IdKind::Operation, [0xa1; 16]);
        let res_id = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op_res,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    kind: "claude",
                    worktree_root: Some("/repo"),
                    is_write_task: true,
                    canonical_args: b"unbound-tx",
                    now_ms: t0 + 10,
                },
                &limits,
                || [0xa2; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            other => panic!("expected Reserved, got {other:?}"),
        };
        store
            .mark_spawn_reservation_state(
                &res_id,
                SpawnReservationState::PersistFailed,
                Some("w1:p25"),
                t0 + 11,
            )
            .unwrap();
        let (unbound_child, _, _) = store
            .reconcile_instance_full(
                &sess_id,
                "w1:p25",
                "claude",
                &mk_inc("unbound-c25"),
                Some("unbound-sub"),
                t0 + 12,
                || [0xa3; 16],
            )
            .unwrap();

        // 1. `admit_notice` (`BEGIN IMMEDIATE`): unbound child as sender OR target MUST fail with NotAuthorized.
        for (idx, (from_id, to_id)) in [
            (unbound_child.instance_id.as_str(), p2.as_str()),
            (p2.as_str(), unbound_child.instance_id.as_str()),
            (p1.as_str(), unbound_child.instance_id.as_str()),
        ]
        .into_iter()
        .enumerate()
        {
            let op_id = format_id(IdKind::Operation, [0xb0 + idx as u8; 16]);
            let err = store
                .admit_notice(
                    &op_id,
                    from_id,
                    b"notice",
                    from_id,
                    to_id,
                    "p",
                    t0 + 20 + idx as i64,
                    || Ok([0xc0 + idx as u8; 16]),
                )
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::NotAuthorized,
                "admit_notice ({from_id} -> {to_id}) must reject unbound reservation in tx: {err:?}"
            );
        }

        // Ordinary peer `admit_notice` (p1 -> p2) remains allowed.
        let ok_notice_op = format_id(IdKind::Operation, [0xbe; 16]);
        assert!(
            store
                .admit_notice(
                    &ok_notice_op,
                    &p1,
                    b"peer-notice",
                    &p1,
                    &p2,
                    "p1",
                    t0 + 25,
                    || Ok([0xce; 16]),
                )
                .is_ok()
        );

        // 2. `admit_ask` (`BEGIN IMMEDIATE`): unbound child as sender OR target (agent & management) MUST fail!
        let ask_cases = [
            (
                "agent",
                unbound_child.instance_id.as_str(),
                p2.as_str(),
                "w1:p2",
            ),
            (
                "agent",
                p2.as_str(),
                unbound_child.instance_id.as_str(),
                "w1:p25",
            ),
            (
                "agent",
                p1.as_str(),
                unbound_child.instance_id.as_str(),
                "w1:p25",
            ),
            (
                "management",
                "mgmt-cli",
                unbound_child.instance_id.as_str(),
                "w1:p25",
            ),
        ];
        for (idx, (from_type, from_id, to_id, to_pane)) in ask_cases.into_iter().enumerate() {
            let op_id = format_id(IdKind::Operation, [0xd0 + idx as u8; 16]);
            let err = store
                .admit_ask(
                    &crate::NewAskParams {
                        operation_id: &op_id,
                        principal_id: from_id,
                        canonical_args: b"ask-unbound",
                        from_type,
                        from_id,
                        from_connection_id: None,
                        from_conversation_id: None,
                        from_address: "caller",
                        from_session_id: Some(&sess_id),
                        from_pane_id: Some("w1:p1"),
                        to_instance_id: to_id,
                        to_session_id: &sess_id,
                        to_pane_id: to_pane,
                        to_address: "target",
                        subject: "probe",
                        subject_source: patmat_core::envelope::SubjectSource::Explicit,
                        body: "probe body",
                        id_prefix: "probe",
                        now_ms: t0 + 30 + idx as i64,
                    },
                    || Ok([0xe0 + idx as u8; 16]),
                )
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::NotAuthorized,
                "admit_ask ({from_type}:{from_id} -> {to_id}) must reject unbound reservation in tx: {err:?}"
            );
        }

        // Ordinary peer `admit_ask` (p1 -> p2) remains allowed.
        let ok_ask_op = format_id(IdKind::Operation, [0xde; 16]);
        assert!(
            store
                .admit_ask(
                    &crate::NewAskParams {
                        operation_id: &ok_ask_op,
                        principal_id: &p1,
                        canonical_args: b"peer-ask",
                        from_type: "agent",
                        from_id: &p1,
                        from_connection_id: None,
                        from_conversation_id: None,
                        from_address: "p1",
                        from_session_id: Some(&sess_id),
                        from_pane_id: Some("w1:p1"),
                        to_instance_id: &p2,
                        to_session_id: &sess_id,
                        to_pane_id: "w1:p2",
                        to_address: "p2",
                        subject: "hello",
                        subject_source: patmat_core::envelope::SubjectSource::Explicit,
                        body: "peer work",
                        id_prefix: "p1",
                        now_ms: t0 + 40,
                    },
                    || Ok([0xee; 16]),
                )
                .is_ok()
        );
    }

    #[test]
    fn restore_live_orphan_reservations_only_restores_bound_live_children() {
        let dir = TempDir::new().unwrap();
        let t0 = 6_000_000_000i64;
        let (mut store, sess_id, p1, _p2) = seed_parents(dir.path(), t0);
        let limits = ConcurrencyConfig::default();

        // 1. Unbound orphan (creating crash -> orphan): MUST NOT be restored to active.
        let op1 = format_id(IdKind::Operation, [0xa1; 16]);
        let unbound_res_id = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op1,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    canonical_args: b"unbound-orphan",
                    kind: "claude",
                    worktree_root: Some("/repo"),
                    is_write_task: true,
                    now_ms: t0,
                },
                &limits,
                || [0xa2; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            _ => unreachable!(),
        };
        store
            .mark_spawn_reservation_state(
                &unbound_res_id,
                SpawnReservationState::Orphan,
                Some("w1:p30"),
                t0 + 1,
            )
            .unwrap();

        // 2. Bound live child -> single roster miss marks orphan while keeping ended_at IS NULL.
        let op2 = format_id(IdKind::Operation, [0xa3; 16]);
        let bound_res_id = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &op2,
                    parent_instance_id: &p1,
                    session_id: &sess_id,
                    canonical_args: b"bound-orphan",
                    kind: "claude",
                    worktree_root: Some("/repo"),
                    is_write_task: true,
                    now_ms: t0 + 2,
                },
                &limits,
                || [0xa4; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            _ => unreachable!(),
        };
        let (child, _) = store
            .commit_spawn_child(
                &p1,
                &sess_id,
                "w1:p31",
                "claude",
                &mk_inc("child-live-31"),
                Some("child31"),
                &op2,
                Some("tab31"),
                t0 + 3,
                || [0xa5; 16],
                |_| r#"{"ok":true}"#.into(),
            )
            .unwrap();
        assert_eq!(
            store
                .mark_missing_active_reservations_orphan(&sess_id, &["w1:p1", "w1:p2"], t0 + 4)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .get_spawn_reservation(&bound_res_id)
                .unwrap()
                .unwrap()
                .record
                .state,
            SpawnReservationState::Orphan
        );

        // Restore live child -> bound reservation returns to Active, unbound stays Orphan.
        assert_eq!(
            store
                .restore_live_orphan_reservations_active(
                    &sess_id,
                    &[child.instance_id.as_str()],
                    t0 + 5,
                )
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .get_spawn_reservation(&bound_res_id)
                .unwrap()
                .unwrap()
                .record
                .state,
            SpawnReservationState::Active
        );
        assert_eq!(
            store
                .get_spawn_reservation(&unbound_res_id)
                .unwrap()
                .unwrap()
                .record
                .state,
            SpawnReservationState::Orphan
        );

        // 3. If a child instance IS ended (`ended_at IS NOT NULL`) and orphan, restore MUST NOT reactivate it.
        store
            .end_instance_and_archive_turns(&child.instance_id, t0 + 6)
            .unwrap();
        assert_eq!(
            store
                .mark_missing_active_reservations_orphan(&sess_id, &["w1:p1", "w1:p2"], t0 + 7)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .restore_live_orphan_reservations_active(
                    &sess_id,
                    &[child.instance_id.as_str()],
                    t0 + 8,
                )
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .get_spawn_reservation(&bound_res_id)
                .unwrap()
                .unwrap()
                .record
                .state,
            SpawnReservationState::Orphan
        );
    }
}
