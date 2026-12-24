//! Managed turn lifecycle & ADR 0006 single-layer parent-child isolation in SQLite
//! (Phase 2 Issue #27, table `managed_turns` from `0002_phase2.sql`).
//!
//! Enforces:
//! - Centralized single-layer sub-agent isolation inside `BEGIN IMMEDIATE` admission transactions:
//!   - Sub-agents cannot initiate `ask` or `tell`.
//!   - Only the original active parent instance (`spawn_relations.ended_at IS NULL`) can dispatch
//!     `ask` or `tell` to a sub-agent; ordinary peers and management clients are rejected with
//!     `ErrorCode::NotAuthorized` (exit 9).
//! - At most one open (`state != 'closed'`) managed turn per child instance (`one_open_managed_turn`
//!   partial unique index + explicit `ErrorCode::ChildWorking` exit 11 guard).
//! - Strictly monotonic per-child turn numbering (`turn = 1, 2, ...`).
//! - Strict separation of turn states (`active`, `awaiting_reply`, `stopping`, `closed`) and
//!   terminal outcomes (`answered`, `refused`, `interrupted`, `exited`, `abandoned`).

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{ManagedTurnOutcome, ManagedTurnState, ReplyKind};
use patmat_core::ids::{IdKind, is_id};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::{NewAskParams, SpawnRelationRecord, Store, store_err};

/// One persisted row from `managed_turns`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedTurnRecord {
    pub ask_id: String,
    pub child_instance_id: String,
    pub parent_instance_id: String,
    pub turn: i64,
    pub state: ManagedTurnState,
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    pub started_at: i64,
    pub updated_at: i64,
    pub closed_at: Option<i64>,
}

/// Candidate child instance matched by `result --child <selector>` for disambiguation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildTurnCandidate {
    pub child_instance_id: String,
    pub parent_instance_id: String,
    pub session_id: String,
    pub pane_id: String,
    pub kind: String,
    pub current_name: Option<String>,
    pub is_live: bool,
    pub created_at: i64,
    pub ended_at: Option<i64>,
    pub turn_count: i64,
}

/// Result of Stage 1 atomic `stop` preparation inside `BEGIN IMMEDIATE` (#29; ADR 0006).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopPrepareOutcome {
    /// Turn transitioned to (or was already in) `stopping`, immediately blocking new turns.
    Stopping {
        turn: ManagedTurnRecord,
        was_already_stopping: bool,
    },
    /// Turn is in `awaiting_reply` (idle without reply); caller checks live status and either
    /// transitions to `stopping` if actively working again or guides to `steer` / `--abandon`.
    AwaitingReply(ManagedTurnRecord),
    /// The targeted (or latest) turn is ALREADY closed with a terminal outcome (never overwritten).
    AlreadyClosed {
        turn: ManagedTurnRecord,
        current_open: Option<ManagedTurnRecord>,
    },
}

/// Result of an atomic terminal transition on a managed turn (#29; ADR 0006).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagedTurnFinalizeResult {
    /// This transaction atomically transitioned the turn to `closed(outcome)`.
    ClosedNow(ManagedTurnRecord),
    /// A concurrent `reply`, `dismiss`, or `stop` ALREADY closed this turn earlier; preserved untouched.
    AlreadyClosed(ManagedTurnRecord),
    /// The turn is still open in a state that did not match the expected precondition.
    StillOpen(ManagedTurnRecord),
}

fn decode_managed_turn_row(row: &Row<'_>) -> rusqlite::Result<ManagedTurnRecord> {
    let state_raw: String = row.get(4)?;
    let state = ManagedTurnState::parse(&state_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            format!("invalid managed_turns.state: {state_raw}").into(),
        )
    })?;
    let outcome_raw: Option<String> = row.get(5)?;
    let terminal_outcome = match outcome_raw {
        Some(raw) => Some(ManagedTurnOutcome::parse(&raw).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                format!("invalid managed_turns.terminal_outcome: {raw}").into(),
            )
        })?),
        None => None,
    };
    Ok(ManagedTurnRecord {
        ask_id: row.get(0)?,
        child_instance_id: row.get(1)?,
        parent_instance_id: row.get(2)?,
        turn: row.get(3)?,
        state,
        terminal_outcome,
        started_at: row.get(6)?,
        updated_at: row.get(7)?,
        closed_at: row.get(8)?,
    })
}

/// Optional managed-turn summary `(turn, turn_state, terminal_outcome)` attached to `PersistedAskRecord`.
pub(crate) type ManagedTurnSummary = (
    Option<i64>,
    Option<ManagedTurnState>,
    Option<ManagedTurnOutcome>,
);

pub(crate) fn load_managed_turn_record_in_conn(
    conn: &Connection,
    ask_id: &str,
) -> Result<Option<ManagedTurnRecord>, PatmatError> {
    conn.query_row(
        "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
         FROM managed_turns WHERE ask_id = ?1",
        params![ask_id],
        decode_managed_turn_row,
    )
    .optional()
    .map_err(|e| store_err(ErrorCode::StoreFailure, format!("load managed_turn {ask_id}: {e}")))
}

pub(crate) fn load_managed_turn_summary_in_conn(
    conn: &Connection,
    schema_version: i64,
    ask_id: &str,
) -> Result<ManagedTurnSummary, PatmatError> {
    if schema_version < 2 {
        return Ok((None, None, None));
    }
    let rec = conn
        .query_row(
            "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
             FROM managed_turns WHERE ask_id = ?1",
            params![ask_id],
            decode_managed_turn_row,
        )
        .optional()
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("load managed_turn {ask_id}: {e}")))?;
    match rec {
        Some(r) => Ok((Some(r.turn), Some(r.state), r.terminal_outcome)),
        None => Ok((None, None, None)),
    }
}

/// Atomically enforce ADR 0006 single-layer sub-agent isolation inside a `tell` admission
/// transaction (`BEGIN IMMEDIATE`), covering both `spawn_relations` and unreleased
/// `spawn_reservations` (MF-4 TOCTOU closure).
pub(crate) fn enforce_notice_isolation_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    from_instance_id: &str,
    to_instance_id: &str,
) -> Result<(), PatmatError> {
    let caller_is_child: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM spawn_relations WHERE child_instance_id = ?1)",
            params![from_instance_id],
            |row| row.get(0),
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check caller spawn relation in admit_notice: {e}"),
            )
        })?;
    let caller_has_res = crate::reservations::has_unreleased_subagent_reservation_in_conn(
        tx,
        schema_version,
        from_instance_id,
    )?;
    if caller_is_child || caller_has_res {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            "sub-agents cannot send tell notices to peers; report back to your parent using `patmat reply <ask_id>`.",
        )
        .with_stage("auth"));
    }

    let target_rel: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT parent_instance_id, ended_at FROM spawn_relations WHERE child_instance_id = ?1",
            params![to_instance_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check target spawn relation in admit_notice: {e}"),
            )
        })?;
    if let Some((parent_id, ended_at)) = target_rel {
        if parent_id != from_instance_id {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                "only the original parent agent can contact a sub-agent.",
            )
            .with_stage("auth"));
        }
        if ended_at.is_some() {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                "sub-agent ownership has ended; notice was not admitted.",
            )
            .with_stage("admission"));
        }
    } else if crate::reservations::has_unreleased_subagent_reservation_in_conn(
        tx,
        schema_version,
        to_instance_id,
    )? {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            "target is an unbound sub-agent reservation (single-layer isolation); inspect with `patmat who --orphans` and resolve before sending tell notices.",
        )
        .with_stage("auth"));
    }
    Ok(())
}

/// Verified managed-turn admission metadata prepared BEFORE inserting into `asks`/`deliveries`.
pub(crate) struct PendingManagedTurn {
    pub child_instance_id: String,
    pub parent_instance_id: String,
    pub turn: i64,
}

/// Atomically enforce ADR 0006 single-layer sub-agent isolation inside an `ask` admission
/// transaction (`BEGIN IMMEDIATE`) BEFORE pending-slot inspection or turn allocation.
///
/// Returns `Ok(Some(parent_instance_id))` iff `req.to_instance_id` is an active sub-agent owned
/// by `req.from_id`; returns `Ok(None)` iff `req.to_instance_id` is an ordinary main agent.
pub(crate) fn enforce_ask_isolation_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    req: &NewAskParams<'_>,
) -> Result<Option<String>, PatmatError> {
    // 1. Sub-agents (including unbound `spawn_reservations`) are strictly forbidden from initiating any `ask`.
    if req.from_type == "agent" {
        let caller_is_child: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM spawn_relations WHERE child_instance_id = ?1)",
                params![req.from_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check caller spawn relation in admit_ask: {e}"),
                )
            })?;
        let caller_has_res = crate::reservations::has_unreleased_subagent_reservation_in_conn(
            tx,
            schema_version,
            req.from_id,
        )?;
        if caller_is_child || caller_has_res {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                "sub-agents cannot initiate ask requests; report back to your parent using `patmat reply <ask_id>`.",
            )
            .with_stage("auth"));
        }
    }

    // 2. Check whether recipient is a sub-agent (has a `spawn_relations` row or unreleased `spawn_reservations`).
    let target_rel: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT parent_instance_id, ended_at FROM spawn_relations WHERE child_instance_id = ?1",
            params![req.to_instance_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check target spawn relation in admit_ask: {e}"),
            )
        })?;

    let Some((parent_id, ended_at)) = target_rel else {
        if crate::reservations::has_unreleased_subagent_reservation_in_conn(
            tx,
            schema_version,
            req.to_instance_id,
        )? {
            let msg = if req.from_type != "agent" {
                "management clients cannot dispatch requests directly to sub-agents; ask the parent agent instead."
            } else {
                "target is an unbound sub-agent reservation (single-layer isolation); inspect with `patmat who --orphans` and resolve before dispatching ask requests."
            };
            return Err(PatmatError::new(ErrorCode::NotAuthorized, msg)
                .with_stage("auth")
                .with_target(req.to_address));
        }
        // Recipient is an ordinary main agent (not a sub-agent).
        return Ok(None);
    };

    if req.from_type != "agent" {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            "management clients cannot dispatch requests directly to sub-agents; ask the parent agent instead.",
        )
        .with_stage("auth")
        .with_target(req.to_address));
    }

    if parent_id != req.from_id {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            "only the original parent agent can dispatch requests to this sub-agent.",
        )
        .with_stage("auth")
        .with_target(req.to_address));
    }

    if ended_at.is_some() {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            "sub-agent ownership has ended; ask was not admitted.",
        )
        .with_stage("admission")
        .with_target(req.to_address));
    }

    Ok(Some(parent_id))
}

/// Enforce single-open-turn / pending-management / paused-queue constraints and allocate the next
/// strictly monotonic managed turn number for a verified parent -> own-child ask.
pub(crate) fn allocate_managed_turn_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    req: &NewAskParams<'_>,
    parent_id: &str,
) -> Result<Option<PendingManagedTurn>, PatmatError> {
    if schema_version < 2 {
        return Ok(None);
    }

    // 3. Enforce single open managed turn AND pending management queue / paused target guard
    //    per child instance (`ChildWorking`, exit 11; Issue #39 AC3 / #43).
    if let Some(busy) =
        crate::queue::check_subagent_busy_in_conn(tx, schema_version, req.to_instance_id)?
    {
        return Err(busy.into_error(req.to_address, None));
    }

    // 4. Allocate strictly monotonic per-child turn number (1, 2, ...).
    let next_turn: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(turn), 0) + 1 FROM managed_turns WHERE child_instance_id = ?1",
            params![req.to_instance_id],
            |row| row.get(0),
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("allocate next managed turn: {e}"),
            )
        })?;

    Ok(Some(PendingManagedTurn {
        child_instance_id: req.to_instance_id.to_string(),
        parent_instance_id: parent_id.to_string(),
        turn: next_turn,
    }))
}

/// Atomically enforce ADR 0006 single-layer sub-agent isolation and single-open-turn constraints
/// inside `admit_ask_inner`'s `BEGIN IMMEDIATE` transaction BEFORE creating `operations`/`asks`.
///
/// Returns `Ok(Some(PendingManagedTurn))` iff this ask is a parent -> own-child managed turn
/// on `schema_version >= 2`; returns `Ok(None)` for ordinary peer/management asks or v1 stores.
#[allow(dead_code)]
pub(crate) fn prepare_managed_turn_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    req: &NewAskParams<'_>,
) -> Result<Option<PendingManagedTurn>, PatmatError> {
    let Some(parent_id) = enforce_ask_isolation_in_tx(tx, schema_version, req)? else {
        return Ok(None);
    };
    allocate_managed_turn_in_tx(tx, schema_version, req, &parent_id)
}

/// Insert the prepared `managed_turns` row inside `admit_ask_inner` right after `asks` is inserted.
pub(crate) fn insert_managed_turn_in_tx(
    tx: &Transaction<'_>,
    ask_id: &str,
    pending: &PendingManagedTurn,
    now_ms: i64,
) -> Result<(), PatmatError> {
    tx.execute(
        "INSERT INTO managed_turns (
            ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome,
            started_at, updated_at, closed_at
         ) VALUES (?1, ?2, ?3, ?4, 'active', NULL, ?5, ?5, NULL)",
        params![
            ask_id,
            pending.child_instance_id,
            pending.parent_instance_id,
            pending.turn,
            now_ms
        ],
    )
    .map_err(|e| {
        if let rusqlite::Error::SqliteFailure(ref sf, _) = e {
            if sf.code == rusqlite::ErrorCode::ConstraintViolation {
                return PatmatError::new(
                    ErrorCode::ChildWorking,
                    "sub-agent already has an open managed turn; concurrent turn rejected.",
                )
                .with_stage("admission");
            }
        }
        store_err(
            ErrorCode::StoreFailure,
            format!("insert managed_turn for {ask_id}: {e}"),
        )
    })?;
    Ok(())
}

/// Release an open, unanswered `managed_turns` row when delivery definitely failed before reaching
/// the child (`DeliveryState::Failed`, `retry_safe = true`), so explicit retry via `ask` is not
/// blocked by `one_open_managed_turn` and turn numbering does not skip on unsent failures.
pub(crate) fn release_failed_undelivered_turn_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
) -> Result<bool, PatmatError> {
    if schema_version < 2 {
        return Ok(false);
    }
    let deleted = tx
        .execute(
            "DELETE FROM managed_turns
             WHERE ask_id = ?1
               AND state != 'closed'
               AND NOT EXISTS (SELECT 1 FROM replies WHERE ask_id = ?1)",
            params![ask_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("release failed undelivered managed_turn {ask_id}: {e}"),
            )
        })?;
    Ok(deleted > 0)
}

/// Strictly release an `active` `managed_turns` row created for a send attempt that was explicitly
/// proven NOT delivered (`confirmed_not_sent`) during `defer_queue_batch_detailed` (P4 / FIX-04).
///
/// Refuses to delete any turn that is not `active`, already has a `closed_at`/`terminal_outcome`,
/// has an explicit `replies` row, has a `deliveries` row in `delivered`/`unknown`, or has any
/// saved auto-result.
pub(crate) fn release_deferred_undelivered_turn_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
) -> Result<bool, PatmatError> {
    if schema_version < 2 {
        return Ok(false);
    }
    let sql = if schema_version >= 4 {
        "DELETE FROM managed_turns
         WHERE ask_id = ?1
           AND state = 'active'
           AND closed_at IS NULL
           AND terminal_outcome IS NULL
           AND NOT EXISTS (SELECT 1 FROM replies WHERE ask_id = ?1)
           AND NOT EXISTS (
               SELECT 1 FROM deliveries
               WHERE message_id = ?1 AND state IN ('delivered', 'unknown')
           )
           AND NOT EXISTS (
               SELECT 1 FROM task_results_meta
               WHERE ask_id = ?1 AND auto_result_saved_at IS NOT NULL
           )"
    } else {
        "DELETE FROM managed_turns
         WHERE ask_id = ?1
           AND state = 'active'
           AND closed_at IS NULL
           AND terminal_outcome IS NULL
           AND NOT EXISTS (SELECT 1 FROM replies WHERE ask_id = ?1)
           AND NOT EXISTS (
               SELECT 1 FROM deliveries
               WHERE message_id = ?1 AND state IN ('delivered', 'unknown')
           )"
    };
    let deleted = tx.execute(sql, params![ask_id]).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("release deferred undelivered managed_turn {ask_id}: {e}"),
        )
    })?;
    Ok(deleted > 0)
}

/// Transition an `active` managed turn to `awaiting_reply` inside `record_ask_delivery_outcome`
/// when delivery succeeded and the host already observed `ExecutionState::TurnEnded`.
pub(crate) fn mark_turn_awaiting_reply_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    now_ms: i64,
) -> Result<bool, PatmatError> {
    if schema_version < 2 {
        return Ok(false);
    }
    let changed = tx
        .execute(
            "UPDATE managed_turns
             SET state = 'awaiting_reply', updated_at = ?1
             WHERE ask_id = ?2 AND state = 'active'",
            params![now_ms, ask_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("mark managed_turn awaiting_reply {ask_id}: {e}"),
            )
        })?;
    Ok(changed > 0)
}

/// Verify and atomically close an open `managed_turns` row during `commit_reply`.
///
/// - If `ask_id` has no `managed_turns` row (ordinary peer/management/v1 ask), returns `Ok(None)`.
/// - If the managed turn is already `closed` with `interrupted`, `exited`, or `abandoned`,
///   rejects the late reply with `ErrorCode::OperationConflict` (exit 11).
/// - If the managed turn is already `closed` with `answered`/`refused`, returns `Ok(None)` so
///   `INSERT INTO replies ... ON CONFLICT DO NOTHING` produces the standard `AlreadyAnswered`.
/// - If open (`active` | `awaiting_reply` | `stopping`), transitions atomically to
///   `closed(answered | refused)` and returns the updated `ManagedTurnRecord`.
pub(crate) fn close_managed_turn_on_reply_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    reply_kind: ReplyKind,
    allow_auto_override: bool,
    now_ms: i64,
) -> Result<Option<ManagedTurnRecord>, PatmatError> {
    if schema_version < 2 {
        return Ok(None);
    }
    let existing = tx
        .query_row(
            "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
             FROM managed_turns WHERE ask_id = ?1",
            params![ask_id],
            decode_managed_turn_row,
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("select managed_turn in commit_reply {ask_id}: {e}"),
            )
        })?;
    let Some(mut rec) = existing else {
        return Ok(None);
    };

    if rec.state == ManagedTurnState::Closed {
        match rec.terminal_outcome {
            Some(
                outcome @ (ManagedTurnOutcome::Interrupted
                | ManagedTurnOutcome::Exited
                | ManagedTurnOutcome::Abandoned),
            ) => {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "managed turn {} for ask {} is already closed ({}); late reply rejected.",
                        rec.turn,
                        ask_id,
                        outcome.as_str()
                    ),
                )
                .with_stage("state")
                .with_request_id(ask_id));
            }
            Some(
                ManagedTurnOutcome::Answered
                | ManagedTurnOutcome::Refused
                | ManagedTurnOutcome::Clarification
                | ManagedTurnOutcome::AutoFailed,
            ) if allow_auto_override => {
                // Turn was closed earlier by auto-result; valid explicit reply supersedes it
                // without reopening, advancing turn numbering, or affecting any later turn (#43 AC3, P6).
                let target_outcome = match reply_kind {
                    ReplyKind::Answer => ManagedTurnOutcome::Answered,
                    ReplyKind::Refusal => ManagedTurnOutcome::Refused,
                };
                if rec.terminal_outcome != Some(target_outcome) {
                    tx.execute(
                        "UPDATE managed_turns SET terminal_outcome = ?1, updated_at = ?2 WHERE ask_id = ?3",
                        params![target_outcome.as_str(), now_ms, ask_id],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("update auto-closed managed_turn to {} {ask_id}: {e}", target_outcome.as_str()),
                        )
                    })?;
                    rec.terminal_outcome = Some(target_outcome);
                    rec.updated_at = now_ms;
                }
                return Ok(Some(rec));
            }
            _ => {
                // Already closed via answered/refused: let the caller's replies insert produce
                // `AlreadyAnswered`.
                return Ok(None);
            }
        }
    }

    let outcome = match reply_kind {
        ReplyKind::Answer => ManagedTurnOutcome::Answered,
        ReplyKind::Refusal => ManagedTurnOutcome::Refused,
    };
    let updated = tx
        .execute(
            "UPDATE managed_turns
             SET state = 'closed', terminal_outcome = ?1, updated_at = ?2, closed_at = ?2
             WHERE ask_id = ?3 AND state != 'closed'",
            params![outcome.as_str(), now_ms, ask_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("close managed_turn on reply {ask_id}: {e}"),
            )
        })?;
    if updated != 1 {
        return Err(PatmatError::new(
            ErrorCode::OperationConflict,
            format!(
                "managed turn {} for ask {} closed concurrently; late reply rejected.",
                rec.turn, ask_id
            ),
        )
        .with_stage("state")
        .with_request_id(ask_id));
    }
    rec.state = ManagedTurnState::Closed;
    rec.terminal_outcome = Some(outcome);
    rec.updated_at = now_ms;
    rec.closed_at = Some(now_ms);
    crate::queue::cancel_queued_delivery_for_closed_turn_in_tx(
        tx,
        schema_version,
        ask_id,
        outcome.as_str(),
        now_ms,
    )?;
    Ok(Some(rec))
}

/// Sync `task_results_meta` when a managed turn closes with a non-reply terminal outcome
/// (`interrupted`, `exited`, `abandoned`) so `list_tasks` and `get_result` stay aligned (#37, #43).
fn sync_task_meta_on_turn_close_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    outcome: ManagedTurnOutcome,
    now_ms: i64,
) -> Result<(), PatmatError> {
    if schema_version < 4 {
        return Ok(());
    }
    let avail = match outcome {
        ManagedTurnOutcome::Interrupted => "interrupted",
        ManagedTurnOutcome::Exited => "exited",
        ManagedTurnOutcome::Abandoned => "abandoned",
        ManagedTurnOutcome::Answered
        | ManagedTurnOutcome::Refused
        | ManagedTurnOutcome::Clarification
        | ManagedTurnOutcome::AutoFailed => return Ok(()),
    };
    let auto_kind = if outcome == ManagedTurnOutcome::Interrupted {
        Some("interrupted")
    } else {
        None
    };
    tx.execute(
        "UPDATE task_results_meta
         SET result_availability = ?1,
             auto_result_kind = COALESCE(auto_result_kind, ?2),
             completed_at = COALESCE(completed_at, ?3),
             updated_at = ?3
         WHERE ask_id = ?4 AND result_source = 'none' AND completed_at IS NULL",
        params![avail, auto_kind, now_ms, ask_id],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("sync task_results_meta on turn close {ask_id}: {e}"),
        )
    })?;
    Ok(())
}

/// Atomically archive all open `managed_turns` for `child_instance_id` as `closed(exited)` inside
/// an existing write transaction, returning their `ask_id`s so callers can wake blocked waiters.
pub(crate) fn close_open_turns_for_child_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    child_instance_id: &str,
    now_ms: i64,
) -> Result<Vec<String>, PatmatError> {
    if schema_version < 2 {
        return Ok(Vec::new());
    }
    let ask_ids: Vec<String> = {
        let mut stmt = tx
            .prepare(
                "SELECT ask_id FROM managed_turns
                 WHERE child_instance_id = ?1 AND state != 'closed'",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare open managed_turns lookup for {child_instance_id}: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![child_instance_id], |row| row.get(0))
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query open managed_turns for {child_instance_id}: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<String>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read open managed_turns for {child_instance_id}: {e}"),
            )
        })?
    };

    if ask_ids.is_empty() {
        return Ok(ask_ids);
    }

    tx.execute(
        "UPDATE managed_turns
         SET state = 'closed', terminal_outcome = 'exited', updated_at = ?1, closed_at = ?1
         WHERE child_instance_id = ?2 AND state != 'closed'",
        params![now_ms, child_instance_id],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("close open managed_turns for {child_instance_id}: {e}"),
        )
    })?;
    for ask_id in &ask_ids {
        sync_task_meta_on_turn_close_in_tx(
            tx,
            schema_version,
            ask_id,
            ManagedTurnOutcome::Exited,
            now_ms,
        )?;
    }

    Ok(ask_ids)
}

/// Collect legacy `queued + active` `managed_turns` candidates BEFORE `recover_queue_on_startup_in_tx`
/// normalizes `delivery_queue.claim_state` to `'confirmed_not_sent'` (P-A3.1).
///
/// Only selects rows provably never sent (either `claim_state = 'unclaimed'` with
/// `claimed_at IS NULL`, or `claim_state = 'confirmed_not_sent'` including legacy v6 deferred rows
/// whose `claimed_at` remained non-null; `deliveries.state = 'queued'`,
/// `deliveries.started_at IS NULL`, `deliveries.finished_at IS NULL`,
/// `deliveries.evidence_json IS NULL`, `asks.execution = 'unknown'`,
/// `asks.execution_evidence_json IS NULL`, live child & spawn relation, zero replies, zero saved
/// auto-results, and zero external control operations referencing the ask).
pub(crate) fn collect_legacy_unsent_turn_candidates_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
) -> Result<Vec<String>, PatmatError> {
    if schema_version < 3 {
        return Ok(Vec::new());
    }
    let auto_result_clause = if schema_version >= 4 {
        "AND NOT EXISTS (
             SELECT 1 FROM task_results_meta trm
             WHERE trm.ask_id = mt.ask_id AND trm.auto_result_saved_at IS NOT NULL
         )"
    } else {
        ""
    };
    let sql = format!(
        "SELECT mt.ask_id
         FROM managed_turns mt
         JOIN delivery_queue dq
           ON dq.message_id = mt.ask_id
          AND dq.target_instance_id = mt.child_instance_id
         JOIN deliveries d
           ON d.message_id = mt.ask_id
          AND d.target_instance_id = mt.child_instance_id
         JOIN asks a
           ON a.id = mt.ask_id
         JOIN instances i
           ON i.instance_id = mt.child_instance_id
         JOIN spawn_relations sr
           ON sr.child_instance_id = mt.child_instance_id
          AND sr.parent_instance_id = mt.parent_instance_id
         WHERE mt.state = 'active'
           AND mt.closed_at IS NULL
           AND mt.terminal_outcome IS NULL
           AND dq.state = 'queued'
           AND ((dq.claim_state = 'unclaimed' AND dq.claimed_at IS NULL) OR dq.claim_state = 'confirmed_not_sent')
           AND dq.message_kind IN ('ask', 'send_message')
           AND dq.origin_class IN ('parent', 'management')
           AND d.state = 'queued'
           AND d.started_at IS NULL
           AND d.finished_at IS NULL
           AND d.evidence_json IS NULL
           AND a.execution = 'unknown'
           AND a.execution_evidence_json IS NULL
           AND i.ended_at IS NULL
           AND sr.ended_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM replies r WHERE r.ask_id = mt.ask_id)
           AND NOT EXISTS (
               SELECT 1 FROM operations o
               WHERE o.request_id = mt.ask_id
                 AND o.method IN ('steer', 'stop', 'interrupt_agent', 'answer', 'answer_dialog')
           )
           {auto_result_clause}"
    );
    let mut stmt = tx.prepare(&sql).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("prepare legacy unsent managed_turns recovery query: {e}"),
        )
    })?;
    let rows = stmt.query_map([], |row| row.get(0)).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("query legacy unsent managed_turns recovery candidates: {e}"),
        )
    })?;
    rows.collect::<Result<Vec<String>, _>>().map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("read legacy unsent managed_turns recovery candidates: {e}"),
        )
    })
}

/// Startup recovery for `managed_turns` (called inside `recover_interrupted_on_startup` after
/// `deliveries` and `delivery_queue` recovery on `schema_version >= 2`):
/// - Deletes open unanswered turns whose delivery recovered to `failed` (never sent).
/// - Archives open turns as `closed(exited)` when the child instance or spawn relation already ended.
/// - Releases provably unsent legacy `queued + active` turns captured before queue normalization
///   so upgraded v6 queues can claim cleanly without deadlock (P-A3.1).
/// - Preserves open turns whose delivery is `unknown`/`delivered`, `stopping`/`awaiting_reply`
///   turns, turns with reply/auto-result/control evidence, and historical `abandoned` rows.
pub(crate) fn recover_managed_turns_on_startup_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    pre_normalized_unsent_candidates: &[String],
    now_ms: i64,
) -> Result<(), PatmatError> {
    tx.execute(
        "DELETE FROM managed_turns
         WHERE state != 'closed'
           AND ask_id IN (SELECT message_id FROM deliveries WHERE state = 'failed')
           AND NOT EXISTS (SELECT 1 FROM replies WHERE replies.ask_id = managed_turns.ask_id)",
        [],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("recover failed managed_turns: {e}"),
        )
    })?;

    tx.execute(
        "UPDATE managed_turns
         SET state = 'closed', terminal_outcome = 'exited', updated_at = ?1, closed_at = ?1
         WHERE state != 'closed'
           AND (
               child_instance_id IN (SELECT instance_id FROM instances WHERE ended_at IS NOT NULL)
               OR child_instance_id IN (SELECT child_instance_id FROM spawn_relations WHERE ended_at IS NOT NULL)
           )",
        params![now_ms],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("recover ended-child managed_turns: {e}"),
        )
    })?;

    if schema_version >= 3 && !pre_normalized_unsent_candidates.is_empty() {
        for ask_id in pre_normalized_unsent_candidates {
            // Re-verify post-queue-recovery that the item is STILL `queued` + `confirmed_not_sent`
            // with `deliveries.state = 'queued'` and `started_at IS NULL` before releasing.
            let still_provably_unsent: bool = tx
                .query_row(
                    "SELECT EXISTS(
                         SELECT 1
                         FROM managed_turns mt
                         JOIN delivery_queue dq
                           ON dq.message_id = mt.ask_id
                          AND dq.target_instance_id = mt.child_instance_id
                         JOIN deliveries d
                           ON d.message_id = mt.ask_id
                          AND d.target_instance_id = mt.child_instance_id
                         JOIN instances i
                           ON i.instance_id = mt.child_instance_id
                         JOIN spawn_relations sr
                           ON sr.child_instance_id = mt.child_instance_id
                          AND sr.parent_instance_id = mt.parent_instance_id
                         WHERE mt.ask_id = ?1
                           AND mt.state = 'active'
                           AND mt.closed_at IS NULL
                           AND mt.terminal_outcome IS NULL
                           AND dq.state = 'queued'
                           AND dq.claim_state = 'confirmed_not_sent'
                           AND dq.message_kind IN ('ask', 'send_message')
                           AND dq.origin_class IN ('parent', 'management')
                           AND d.state = 'queued'
                           AND d.started_at IS NULL
                           AND i.ended_at IS NULL
                           AND sr.ended_at IS NULL
                     )",
                    params![ask_id],
                    |row| row.get(0),
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("verify legacy unsent managed_turn {ask_id}: {e}"),
                    )
                })?;
            if still_provably_unsent {
                let _ = release_deferred_undelivered_turn_in_tx(tx, schema_version, ask_id)?;
            }
        }
    }

    Ok(())
}

impl Store {
    /// Look up ANY `spawn_relations` row (active or ended) for `child_instance_id`.
    pub fn get_spawn_relation_any(
        &self,
        child_instance_id: &str,
    ) -> Result<Option<SpawnRelationRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT child_instance_id, parent_instance_id, session_id, operation_id, created_tab_id, created_at, ended_at
                 FROM spawn_relations
                 WHERE child_instance_id = ?1",
                params![child_instance_id],
                |row| {
                    Ok(SpawnRelationRecord {
                        child_instance_id: row.get(0)?,
                        parent_instance_id: row.get(1)?,
                        session_id: row.get(2)?,
                        operation_id: row.get(3)?,
                        created_tab_id: row.get(4)?,
                        created_at: row.get(5)?,
                        ended_at: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select any spawn_relation for {child_instance_id}: {e}"),
                )
            })
    }

    /// Link a `spawn` operation's `operations.request_id` to its Turn-1 `ask_id` so
    /// `result --operation <spawn_op_id>` can recover Turn 1 directly without colliding with
    /// `asks.operation_id`'s UNIQUE constraint.
    pub fn link_spawn_operation_request_id(
        &mut self,
        spawn_operation_id: &str,
        ask_id: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        self.conn
            .execute(
                "UPDATE operations
                 SET request_id = ?1, updated_at = ?2
                 WHERE operation_id = ?3 AND method = 'spawn'",
                params![ask_id, now_ms, spawn_operation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("link spawn operation request_id: {e}"),
                )
            })?;
        Ok(())
    }

    /// Look up one `managed_turns` row by `ask_id`.
    pub fn get_managed_turn_by_ask_id(
        &self,
        ask_id: &str,
    ) -> Result<Option<ManagedTurnRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns WHERE ask_id = ?1",
                params![ask_id],
                decode_managed_turn_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get_managed_turn_by_ask_id {ask_id}: {e}"),
                )
            })
    }

    /// Look up the currently open (`state != 'closed'`) managed turn for `child_instance_id`.
    pub fn get_open_managed_turn(
        &self,
        child_instance_id: &str,
    ) -> Result<Option<ManagedTurnRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns
                 WHERE child_instance_id = ?1 AND state != 'closed'
                 LIMIT 1",
                params![child_instance_id],
                decode_managed_turn_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get_open_managed_turn {child_instance_id}: {e}"),
                )
            })
    }

    /// Look up a specific `(child_instance_id, turn)` managed turn row.
    pub fn get_managed_turn_by_child_and_turn(
        &self,
        child_instance_id: &str,
        turn: i64,
    ) -> Result<Option<ManagedTurnRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns
                 WHERE child_instance_id = ?1 AND turn = ?2",
                params![child_instance_id, turn],
                decode_managed_turn_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get_managed_turn_by_child_and_turn ({child_instance_id}, {turn}): {e}"),
                )
            })
    }

    /// Look up the latest managed turn (`ORDER BY turn DESC LIMIT 1`) for `child_instance_id`.
    pub fn get_latest_managed_turn_for_child(
        &self,
        child_instance_id: &str,
    ) -> Result<Option<ManagedTurnRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns
                 WHERE child_instance_id = ?1
                 ORDER BY turn DESC
                 LIMIT 1",
                params![child_instance_id],
                decode_managed_turn_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get_latest_managed_turn_for_child {child_instance_id}: {e}"),
                )
            })
    }

    /// List all managed turns for `child_instance_id` in ascending turn order (`1, 2, ...`).
    pub fn list_managed_turns_for_child(
        &self,
        child_instance_id: &str,
    ) -> Result<Vec<ManagedTurnRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns
                 WHERE child_instance_id = ?1
                 ORDER BY turn ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare list_managed_turns_for_child: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![child_instance_id], decode_managed_turn_row)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query list_managed_turns_for_child: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("decode list_managed_turns_for_child: {e}"),
            )
        })
    }

    /// Transition an `active` managed turn to `awaiting_reply`. Returns `Ok(true)` iff updated.
    pub fn mark_turn_awaiting_reply(
        &mut self,
        ask_id: &str,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if self.schema_version < 2 {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("mark_turn_awaiting_reply tx: {e}"),
                )
            })?;
        let changed = mark_turn_awaiting_reply_in_tx(&tx, self.schema_version, ask_id, now_ms)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("mark_turn_awaiting_reply commit: {e}"),
            )
        })?;
        Ok(changed)
    }

    /// Transition an `awaiting_reply` managed turn back to `active` when live observation sees the
    /// child actively working again (e.g. after transient idle or follow-up steer). Returns
    /// `Ok(true)` iff updated.
    pub fn mark_turn_active(&mut self, ask_id: &str, now_ms: i64) -> Result<bool, PatmatError> {
        if self.schema_version < 2 {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("mark_turn_active tx: {e}")))?;
        let changed = tx
            .execute(
                "UPDATE managed_turns
                 SET state = 'active', updated_at = ?1
                 WHERE ask_id = ?2 AND state = 'awaiting_reply'",
                params![now_ms, ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("mark_turn_active update {ask_id}: {e}"),
                )
            })?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("mark_turn_active commit: {e}"),
            )
        })?;
        Ok(changed == 1)
    }

    /// Transition an `active` or `awaiting_reply` managed turn to `stopping` (used by `#29`).
    pub fn begin_turn_stopping(&mut self, ask_id: &str, now_ms: i64) -> Result<bool, PatmatError> {
        if self.schema_version < 2 {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("begin_turn_stopping tx: {e}"),
                )
            })?;
        let changed = tx
            .execute(
                "UPDATE managed_turns
                 SET state = 'stopping', updated_at = ?1
                 WHERE ask_id = ?2 AND state IN ('active', 'awaiting_reply')",
                params![now_ms, ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("begin_turn_stopping update {ask_id}: {e}"),
                )
            })?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("begin_turn_stopping commit: {e}"),
            )
        })?;
        Ok(changed == 1)
    }

    /// Close an open (`state != 'closed'`) managed turn with an explicit terminal outcome
    /// (`interrupted`, `exited`, `abandoned`, etc.). Returns `Ok(true)` iff closed.
    pub fn close_managed_turn(
        &mut self,
        ask_id: &str,
        outcome: ManagedTurnOutcome,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if self.schema_version < 2 {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("close_managed_turn tx: {e}"),
                )
            })?;
        let changed = tx
            .execute(
                "UPDATE managed_turns
                 SET state = 'closed', terminal_outcome = ?1, updated_at = ?2, closed_at = ?2
                 WHERE ask_id = ?3 AND state != 'closed'",
                params![outcome.as_str(), now_ms, ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("close_managed_turn update {ask_id}: {e}"),
                )
            })?;
        if changed == 1 {
            crate::queue::cancel_queued_delivery_for_closed_turn_in_tx(
                &tx,
                self.schema_version,
                ask_id,
                outcome.as_str(),
                now_ms,
            )?;
            sync_task_meta_on_turn_close_in_tx(&tx, self.schema_version, ask_id, outcome, now_ms)?;
        }
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("close_managed_turn commit: {e}"),
            )
        })?;
        Ok(changed == 1)
    }

    /// Verify parent-child ownership and validate that `child_instance_id` currently has an open
    /// steerable managed turn (`active` or `awaiting_reply`, matching `expected_turn` when given).
    ///
    /// Rejects non-parent callers (`NotParent`, exit 9), ended ownership (`TargetGone`, exit 6),
    /// and non-steerable turns (`stopping`, `closed`, or absent -> `OperationConflict`, exit 11
    /// with guidance to start a new turn via `patmat ask`).
    pub fn verify_steer_target_turn(
        &self,
        child_instance_id: &str,
        parent_instance_id: &str,
        child_label: &str,
        expected_turn: Option<i64>,
    ) -> Result<ManagedTurnRecord, PatmatError> {
        let rel = self.get_spawn_relation_any(child_instance_id)?;
        let Some(rel) = rel else {
            return Err(PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{child_label} is not a sub-agent you started; only the parent agent that started it can steer it."
                ),
            )
            .with_stage("authorization")
            .with_target(child_label)
            .with_next_step("Only the parent agent that spawned this sub-agent can steer it."));
        };
        if rel.parent_instance_id != parent_instance_id {
            return Err(PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{child_label} is not a sub-agent you started; only the parent agent that started it can steer it."
                ),
            )
            .with_stage("authorization")
            .with_target(child_label)
            .with_next_step("Only the parent agent that spawned this sub-agent can steer it."));
        }
        if rel.ended_at.is_some() {
            return Err(PatmatError::new(
                ErrorCode::TargetGone,
                format!("sub-agent {child_label} ownership has ended; cannot steer."),
            )
            .with_stage("state")
            .with_target(child_label));
        }

        let open = self.get_open_managed_turn(child_instance_id)?;
        let Some(open) = open else {
            if let Some(t) = expected_turn {
                if let Some(hist) = self.get_managed_turn_by_child_and_turn(child_instance_id, t)? {
                    let outcome = hist
                        .terminal_outcome
                        .map(ManagedTurnOutcome::as_str)
                        .unwrap_or("closed");
                    return Err(PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!(
                            "sub-agent {child_label} turn {t} (ask {}) is already closed ({outcome}); cannot steer a closed turn.",
                            hist.ask_id
                        ),
                    )
                    .with_stage("state")
                    .with_target(child_label)
                    .with_request_id(&hist.ask_id)
                    .with_next_step(format!(
                        "Start a new turn with `patmat ask {child_label}`."
                    )));
                }
            }
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "sub-agent {child_label} has no active or awaiting_reply managed turn to steer."
                ),
            )
            .with_stage("state")
            .with_target(child_label)
            .with_next_step(format!("Start a new turn with `patmat ask {child_label}`.")));
        };

        if let Some(t) = expected_turn {
            if open.turn != t {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "sub-agent {child_label} is currently on turn {} (ask {}), not turn {t}; refusing stale steer.",
                        open.turn, open.ask_id
                    ),
                )
                .with_stage("state")
                .with_target(child_label)
                .with_request_id(&open.ask_id)
                .with_next_step(format!(
                    "Inspect the current turn with `patmat result --child {child_label}` or pass `--turn {}`.",
                    open.turn
                )));
            }
        }

        if open.state == ManagedTurnState::Stopping {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "sub-agent {child_label} turn {} (ask {}) is currently stopping; cannot steer a stopping turn.",
                    open.turn, open.ask_id
                ),
            )
            .with_stage("state")
            .with_target(child_label)
            .with_request_id(&open.ask_id)
            .with_next_step(format!(
                "Wait for stop to complete (or explicitly abandon with `patmat stop {child_label} --turn {} --abandon`), then start a new turn with `patmat ask {child_label}`.",
                open.turn
            )));
        }

        // #43 AC1: parent can inspect progress/results of a management-initiated turn on its
        // sub-agent, but MUST NOT steer or interfere with that turn.
        if self.is_ask_management_initiated(&open.ask_id)? {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "sub-agent {child_label} turn {} (ask {}) was initiated by management; parent cannot steer a management-owned turn.",
                    open.turn, open.ask_id
                ),
            )
            .with_stage("auth")
            .with_target(child_label)
            .with_request_id(&open.ask_id)
            .with_next_step(format!(
                "You can inspect progress or results with `patmat peek {child_label}` or `patmat result --child {child_label}`, and wait for this management turn to finish."
            )));
        }

        Ok(open)
    }

    /// Stage 1 atomic `stop` preparation inside ONE `BEGIN IMMEDIATE` transaction (#29; ADR 0006):
    /// - Verifies parent-child ownership (`spawn_relations`) and live child instance (`instances`).
    /// - Validates `expected_turn` when provided (never touches a newer turn on stale `--turn N`).
    /// - Authorizes turn ownership (`asks.from_type`) BEFORE any state mutation.
    /// - Atomically transitions `active -> stopping` (immediately blocking any new `ask` turn).
    /// - Preserves `closed` turns untouched (returns `StopPrepareOutcome::AlreadyClosed`).
    /// - Leaves `awaiting_reply` untouched so the caller can inspect live status before deciding
    ///   whether to transition to `stopping` (if resumed working) or guide to `steer`/`--abandon`.
    pub fn prepare_turn_stop_for_child(
        &mut self,
        child_instance_id: &str,
        parent_instance_id: &str,
        child_label: &str,
        expected_turn: Option<i64>,
        now_ms: i64,
    ) -> Result<StopPrepareOutcome, PatmatError> {
        self.prepare_turn_stop_for_child_with_observation(
            child_instance_id,
            parent_instance_id,
            child_label,
            expected_turn,
            false,
            now_ms,
        )
    }

    /// Stage 1 atomic `stop` preparation incorporating a live `child_already_idle` observation
    /// inside ONE `BEGIN IMMEDIATE` transaction (FIX-07.1 / SPEC-3; #29; #43):
    /// 1. Verify parent-child ownership (`spawn_relations`).
    /// 2. Verify live child instance (`instances`) and `expected_turn` / `turn_no`.
    /// 3. Verify `asks.from_type` BEFORE any `managed_turns` mutation.
    /// 4. If management-initiated -> return `NotAuthorized` without mutating `state` or `updated_at`.
    /// 5. If valid parent-owned `active` turn and `child_already_idle` -> atomically transition
    ///    `active -> awaiting_reply` and commit (caller emits zero `ctrl+c`).
    /// 6. If valid parent-owned `active` turn and still working -> CAS `active -> stopping`.
    /// 7. Preserve existing semantics for already `stopping`, `awaiting_reply`, `closed`, or stale
    ///    `expected_turn`.
    pub fn prepare_turn_stop_for_child_with_observation(
        &mut self,
        child_instance_id: &str,
        parent_instance_id: &str,
        child_label: &str,
        expected_turn: Option<i64>,
        child_already_idle: bool,
        now_ms: i64,
    ) -> Result<StopPrepareOutcome, PatmatError> {
        if self.schema_version < 2 {
            return Err(PatmatError::new(
                ErrorCode::CapabilityUnverified,
                "managed turns require SQLite schema v2",
            )
            .with_stage("store"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare_turn_stop_for_child tx: {e}"),
                )
            })?;

        // 1. Verify parent-child ownership (`spawn_relations`).
        let rel: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT parent_instance_id, ended_at FROM spawn_relations WHERE child_instance_id = ?1",
                params![child_instance_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check spawn_relation in prepare_turn_stop: {e}"),
                )
            })?;
        let Some((owner_parent_id, rel_ended_at)) = rel else {
            return Err(PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{child_label} is not a sub-agent you started; only the parent agent that started it can stop it."
                ),
            )
            .with_stage("authorization")
            .with_target(child_label)
            .with_next_step("Only the parent agent that spawned this sub-agent can stop it."));
        };
        if owner_parent_id != parent_instance_id {
            return Err(PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{child_label} is not a sub-agent you started; only the parent agent that started it can stop it."
                ),
            )
            .with_stage("authorization")
            .with_target(child_label)
            .with_next_step("Only the parent agent that spawned this sub-agent can stop it."));
        }
        if rel_ended_at.is_some() {
            return Err(PatmatError::new(
                ErrorCode::TargetGone,
                format!("sub-agent {child_label} is already closed."),
            )
            .with_stage("state")
            .with_target(child_label));
        }

        // 2. Verify live child instance & resolve/validate turn number.
        let inst_ended_at: Option<Option<i64>> = tx
            .query_row(
                "SELECT ended_at FROM instances WHERE instance_id = ?1",
                params![child_instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check child instance in prepare_turn_stop: {e}"),
                )
            })?;
        match inst_ended_at {
            None | Some(Some(_)) => {
                return Err(PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("sub-agent {child_label} is no longer live."),
                )
                .with_stage("state")
                .with_target(child_label));
            }
            Some(None) => {}
        }

        let open_turn: Option<ManagedTurnRecord> = tx
            .query_row(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns
                 WHERE child_instance_id = ?1 AND state != 'closed'
                 LIMIT 1",
                params![child_instance_id],
                decode_managed_turn_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select open managed_turn in prepare_turn_stop: {e}"),
                )
            })?;

        let target_turn: ManagedTurnRecord = if let Some(req_turn) = expected_turn {
            let by_turn: Option<ManagedTurnRecord> = tx
                .query_row(
                    "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                     FROM managed_turns
                     WHERE child_instance_id = ?1 AND turn = ?2",
                    params![child_instance_id, req_turn],
                    decode_managed_turn_row,
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("select managed_turn by turn in prepare_turn_stop: {e}"),
                    )
                })?;
            match by_turn {
                Some(rec) => rec,
                None => {
                    if let Some(open) = open_turn {
                        return Err(PatmatError::new(
                            ErrorCode::OperationConflict,
                            format!(
                                "sub-agent {child_label} is currently on turn {} (ask {}), not turn {req_turn}; refusing mismatched stop.",
                                open.turn, open.ask_id
                            ),
                        )
                        .with_stage("state")
                        .with_target(child_label)
                        .with_request_id(&open.ask_id)
                        .with_next_step(format!(
                            "Verify the current turn with `patmat result --child {child_label}` before stopping."
                        )));
                    }
                    return Err(PatmatError::new(
                        ErrorCode::UnknownId,
                        format!("sub-agent {child_label} has no managed turn {req_turn}."),
                    )
                    .with_stage("request")
                    .with_target(child_label));
                }
            }
        } else {
            match open_turn.clone() {
                Some(rec) => rec,
                None => {
                    let latest: Option<ManagedTurnRecord> = tx
                        .query_row(
                            "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                             FROM managed_turns
                             WHERE child_instance_id = ?1
                             ORDER BY turn DESC
                             LIMIT 1",
                            params![child_instance_id],
                            decode_managed_turn_row,
                        )
                        .optional()
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("select latest managed_turn in prepare_turn_stop: {e}"),
                            )
                        })?;
                    if let Some(last) = latest {
                        return Ok(StopPrepareOutcome::AlreadyClosed {
                            turn: last,
                            current_open: None,
                        });
                    }
                    return Err(PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!("sub-agent {child_label} has no open managed turn to stop."),
                    )
                    .with_stage("state")
                    .with_target(child_label));
                }
            }
        };

        if target_turn.state == ManagedTurnState::Closed {
            return Ok(StopPrepareOutcome::AlreadyClosed {
                turn: target_turn,
                current_open: open_turn,
            });
        }

        // 3 & 4. Verify `asks.from_type` BEFORE any mutation (#43 AC1 / FIX-07.1 / SPEC-3):
        //        parent MUST NOT stop or mutate state/updated_at of a management-initiated turn.
        let target_from_type: Option<String> = tx
            .query_row(
                "SELECT from_type FROM asks WHERE id = ?1",
                params![target_turn.ask_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check target turn origin in prepare_turn_stop: {e}"),
                )
            })?;
        if target_from_type.as_deref() == Some("management") {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "sub-agent {child_label} turn {} (ask {}) was initiated by management; parent cannot stop a management-owned turn.",
                    target_turn.turn, target_turn.ask_id
                ),
            )
            .with_stage("auth")
            .with_target(child_label)
            .with_request_id(&target_turn.ask_id)
            .with_next_step(format!(
                "Inspect status or result with `patmat result --child {child_label}`, or interrupt from a full management entry."
            )));
        }
        if target_from_type.as_deref() != Some("agent") {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "sub-agent {child_label} turn {} (ask {}) is not a parent-initiated turn; parent cannot stop it.",
                    target_turn.turn, target_turn.ask_id
                ),
            )
            .with_stage("auth")
            .with_target(child_label)
            .with_request_id(&target_turn.ask_id));
        }

        if target_turn.state == ManagedTurnState::AwaitingReply {
            return Ok(StopPrepareOutcome::AwaitingReply(target_turn));
        }
        if target_turn.state == ManagedTurnState::Stopping {
            return Ok(StopPrepareOutcome::Stopping {
                turn: target_turn,
                was_already_stopping: true,
            });
        }

        // 5. Valid parent-owned `active` turn whose child is already idle on host:
        //    atomically transition `active -> awaiting_reply` and commit (caller sends zero ctrl+c).
        if child_already_idle {
            let changed = mark_turn_awaiting_reply_in_tx(
                &tx,
                self.schema_version,
                &target_turn.ask_id,
                now_ms,
            )?;
            if !changed {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "managed turn {} for ask {} changed state concurrently while entering awaiting_reply.",
                        target_turn.turn, target_turn.ask_id
                    ),
                )
                .with_stage("state")
                .with_target(child_label)
                .with_request_id(&target_turn.ask_id));
            }
            tx.commit().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare_turn_stop_for_child awaiting_reply commit: {e}"),
                )
            })?;
            let mut awaiting_turn = target_turn;
            awaiting_turn.state = ManagedTurnState::AwaitingReply;
            awaiting_turn.updated_at = now_ms;
            return Ok(StopPrepareOutcome::AwaitingReply(awaiting_turn));
        }

        // 6. Valid parent-owned `active` turn still working: transition `active -> stopping` atomically.
        let updated = tx
            .execute(
                "UPDATE managed_turns
                 SET state = 'stopping', updated_at = ?1
                 WHERE ask_id = ?2 AND state = 'active'",
                params![now_ms, target_turn.ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!(
                        "transition active -> stopping for {}: {e}",
                        target_turn.ask_id
                    ),
                )
            })?;
        if updated != 1 {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "managed turn {} for ask {} changed state concurrently while entering stopping.",
                    target_turn.turn, target_turn.ask_id
                ),
            )
            .with_stage("state")
            .with_target(child_label)
            .with_request_id(&target_turn.ask_id));
        }
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare_turn_stop_for_child commit: {e}"),
            )
        })?;

        let mut stopping_turn = target_turn;
        stopping_turn.state = ManagedTurnState::Stopping;
        stopping_turn.updated_at = now_ms;
        Ok(StopPrepareOutcome::Stopping {
            turn: stopping_turn,
            was_already_stopping: false,
        })
    }

    /// Stage 3 atomic finalization of a `stopping` managed turn to `closed(outcome)` inside ONE
    /// `BEGIN IMMEDIATE` transaction (#29; ADR 0006).
    ///
    /// Guarantees single terminal outcome: if a concurrent `reply` (`answered`/`refused`),
    /// `dismiss` (`exited`), or `stop --abandon` (`abandoned`) already closed the turn, this
    /// returns `ManagedTurnFinalizeResult::AlreadyClosed` WITHOUT overwriting the terminal state.
    pub fn finalize_stopping_turn(
        &mut self,
        ask_id: &str,
        outcome: ManagedTurnOutcome,
        now_ms: i64,
    ) -> Result<ManagedTurnFinalizeResult, PatmatError> {
        if self.schema_version < 2 {
            return Err(PatmatError::new(
                ErrorCode::CapabilityUnverified,
                "managed turns require SQLite schema v2",
            )
            .with_stage("store"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finalize_stopping_turn tx: {e}"),
                )
            })?;
        let existing: Option<ManagedTurnRecord> = tx
            .query_row(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns WHERE ask_id = ?1",
                params![ask_id],
                decode_managed_turn_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select managed_turn in finalize_stopping_turn {ask_id}: {e}"),
                )
            })?;
        let Some(mut rec) = existing else {
            return Err(PatmatError::new(
                ErrorCode::UnknownId,
                format!("managed turn for ask {ask_id} was not found."),
            )
            .with_stage("request")
            .with_request_id(ask_id));
        };

        if rec.state == ManagedTurnState::Closed {
            return Ok(ManagedTurnFinalizeResult::AlreadyClosed(rec));
        }
        if rec.state != ManagedTurnState::Stopping {
            return Ok(ManagedTurnFinalizeResult::StillOpen(rec));
        }

        let has_reply: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replies WHERE ask_id = ?1)",
                params![ask_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check reply existence in finalize_stopping_turn {ask_id}: {e}"),
                )
            })?;
        if has_reply {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "ask {ask_id} already has a persisted reply; refusing to overwrite with {}.",
                    outcome.as_str()
                ),
            )
            .with_stage("state")
            .with_request_id(ask_id));
        }

        let changed = tx
            .execute(
                "UPDATE managed_turns
                 SET state = 'closed', terminal_outcome = ?1, updated_at = ?2, closed_at = ?2
                 WHERE ask_id = ?3 AND state = 'stopping'",
                params![outcome.as_str(), now_ms, ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finalize_stopping_turn update {ask_id}: {e}"),
                )
            })?;
        if changed != 1 {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!("managed turn for ask {ask_id} changed state concurrently."),
            )
            .with_stage("state")
            .with_request_id(ask_id));
        }
        crate::queue::cancel_queued_delivery_for_closed_turn_in_tx(
            &tx,
            self.schema_version,
            ask_id,
            outcome.as_str(),
            now_ms,
        )?;
        sync_task_meta_on_turn_close_in_tx(&tx, self.schema_version, ask_id, outcome, now_ms)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("finalize_stopping_turn commit: {e}"),
            )
        })?;

        rec.state = ManagedTurnState::Closed;
        rec.terminal_outcome = Some(outcome);
        rec.updated_at = now_ms;
        rec.closed_at = Some(now_ms);
        Ok(ManagedTurnFinalizeResult::ClosedNow(rec))
    }

    /// Explicitly abandon `(child_instance_id, expected_turn)` as `closed(abandoned)` inside ONE
    /// `BEGIN IMMEDIATE` transaction (`patmat stop <child> --turn N --abandon`; ADR 0006).
    ///
    /// Never claims `interrupted`, and NEVER overwrites a turn that is already closed with any
    /// terminal outcome (`answered`, `refused`, `interrupted`, `exited`, `abandoned`).
    pub fn abandon_managed_turn(
        &mut self,
        child_instance_id: &str,
        parent_instance_id: &str,
        child_label: &str,
        expected_turn: i64,
        now_ms: i64,
    ) -> Result<ManagedTurnFinalizeResult, PatmatError> {
        if self.schema_version < 2 {
            return Err(PatmatError::new(
                ErrorCode::CapabilityUnverified,
                "managed turns require SQLite schema v2",
            )
            .with_stage("store"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("abandon_managed_turn tx: {e}"),
                )
            })?;

        let owner_parent_id: Option<String> = tx
            .query_row(
                "SELECT parent_instance_id FROM spawn_relations WHERE child_instance_id = ?1",
                params![child_instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check spawn_relation in abandon_managed_turn: {e}"),
                )
            })?;
        match owner_parent_id {
            Some(ref p) if p == parent_instance_id => {}
            _ => {
                return Err(PatmatError::new(
                    ErrorCode::NotParent,
                    format!(
                        "{child_label} is not a sub-agent you started; only the parent agent that started it can abandon its turn."
                    ),
                )
                .with_stage("authorization")
                .with_target(child_label)
                .with_next_step("Only the parent agent that spawned this sub-agent can stop or abandon its turns."));
            }
        }

        let existing: Option<ManagedTurnRecord> = tx
            .query_row(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns
                 WHERE child_instance_id = ?1 AND turn = ?2",
                params![child_instance_id, expected_turn],
                decode_managed_turn_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select managed_turn in abandon_managed_turn: {e}"),
                )
            })?;
        let Some(mut rec) = existing else {
            return Err(PatmatError::new(
                ErrorCode::UnknownId,
                format!("sub-agent {child_label} has no managed turn {expected_turn}."),
            )
            .with_stage("request")
            .with_target(child_label));
        };

        if rec.state == ManagedTurnState::Closed {
            return Ok(ManagedTurnFinalizeResult::AlreadyClosed(rec));
        }

        // #43 AC1: parent MUST NOT abandon an open management-initiated turn.
        let ask_from_type: Option<String> = tx
            .query_row(
                "SELECT from_type FROM asks WHERE id = ?1",
                params![rec.ask_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check turn origin in abandon_managed_turn: {e}"),
                )
            })?;
        if ask_from_type.as_deref() == Some("management") {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "sub-agent {child_label} turn {} (ask {}) was initiated by management; parent cannot abandon a management-owned turn.",
                    rec.turn, rec.ask_id
                ),
            )
            .with_stage("auth")
            .with_target(child_label)
            .with_request_id(&rec.ask_id));
        }

        let has_reply: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replies WHERE ask_id = ?1)",
                params![rec.ask_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check reply in abandon_managed_turn: {e}"),
                )
            })?;
        if has_reply {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "ask {} already has a persisted reply; refusing to abandon.",
                    rec.ask_id
                ),
            )
            .with_stage("state")
            .with_request_id(&rec.ask_id));
        }

        let changed = tx
            .execute(
                "UPDATE managed_turns
                 SET state = 'closed', terminal_outcome = 'abandoned', updated_at = ?1, closed_at = ?1
                 WHERE ask_id = ?2 AND state != 'closed'",
                params![now_ms, rec.ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("abandon_managed_turn update {}: {e}", rec.ask_id),
                )
            })?;
        if changed != 1 {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "managed turn {} for ask {} closed concurrently.",
                    rec.turn, rec.ask_id
                ),
            )
            .with_stage("state")
            .with_request_id(&rec.ask_id));
        }
        crate::queue::cancel_queued_delivery_for_closed_turn_in_tx(
            &tx,
            self.schema_version,
            &rec.ask_id,
            "abandoned",
            now_ms,
        )?;
        sync_task_meta_on_turn_close_in_tx(
            &tx,
            self.schema_version,
            &rec.ask_id,
            ManagedTurnOutcome::Abandoned,
            now_ms,
        )?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("abandon_managed_turn commit: {e}"),
            )
        })?;

        rec.state = ManagedTurnState::Closed;
        rec.terminal_outcome = Some(ManagedTurnOutcome::Abandoned);
        rec.updated_at = now_ms;
        rec.closed_at = Some(now_ms);
        Ok(ManagedTurnFinalizeResult::ClosedNow(rec))
    }

    /// Stage 1 atomic `interrupt_agent` preparation for a live bound sub-agent inside ONE
    /// `BEGIN IMMEDIATE` transaction (Phase 3 #37; ADR 0005 / ADR 0007).
    ///
    /// Unlike `prepare_turn_stop_for_child`, full management may interrupt both management-initiated
    /// and parent-initiated turns on the sub-agent, while enforcing strict `(instance, turn, ask_id)`
    /// binding so late/stale interrupts NEVER harm a newer turn.
    pub fn prepare_turn_stop_for_management(
        &mut self,
        child_instance_id: &str,
        target_label: &str,
        expected_turn: Option<i64>,
        expected_ask_id: Option<&str>,
        now_ms: i64,
    ) -> Result<StopPrepareOutcome, PatmatError> {
        if self.schema_version < 2 {
            return Err(PatmatError::new(
                ErrorCode::CapabilityUnverified,
                "managed turns require SQLite schema v2",
            )
            .with_stage("store"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare_turn_stop_for_management tx: {e}"),
                )
            })?;

        let rel: Option<Option<i64>> = tx
            .query_row(
                "SELECT ended_at FROM spawn_relations WHERE child_instance_id = ?1",
                params![child_instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check spawn_relation in prepare_turn_stop_for_management: {e}"),
                )
            })?;
        let Some(rel_ended_at) = rel else {
            return Err(PatmatError::new(
                ErrorCode::TargetNotFound,
                format!("sub-agent {target_label} has no spawn relation."),
            )
            .with_stage("state")
            .with_target(target_label));
        };
        if rel_ended_at.is_some() {
            return Err(PatmatError::new(
                ErrorCode::TargetGone,
                format!("sub-agent {target_label} is already closed."),
            )
            .with_stage("state")
            .with_target(target_label));
        }

        let open_turn: Option<ManagedTurnRecord> = tx
            .query_row(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns
                 WHERE child_instance_id = ?1 AND state != 'closed'
                 LIMIT 1",
                params![child_instance_id],
                decode_managed_turn_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select open managed_turn in prepare_turn_stop_for_management: {e}"),
                )
            })?;

        let target_turn: ManagedTurnRecord = if let Some(req_ask_id) = expected_ask_id {
            let by_ask = load_managed_turn_record_in_conn(&tx, req_ask_id)?;
            match by_ask {
                Some(rec) => {
                    if rec.child_instance_id != child_instance_id {
                        return Err(PatmatError::new(
                            ErrorCode::TargetMismatch,
                            format!(
                                "ask {req_ask_id} does not belong to sub-agent {target_label}; no interrupt sent."
                            ),
                        )
                        .with_stage("validation")
                        .with_target(target_label)
                        .with_request_id(req_ask_id));
                    }
                    if let Some(t) = expected_turn {
                        if rec.turn != t {
                            return Err(PatmatError::new(
                                ErrorCode::OperationConflict,
                                format!(
                                    "ask {req_ask_id} belongs to turn {}, not turn {t}; no interrupt sent.",
                                    rec.turn
                                ),
                            )
                            .with_stage("state")
                            .with_target(target_label)
                            .with_request_id(req_ask_id));
                        }
                    }
                    rec
                }
                None => {
                    let ask_target: Option<String> = tx
                        .query_row(
                            "SELECT to_instance_id FROM asks WHERE id = ?1",
                            params![req_ask_id],
                            |row| row.get(0),
                        )
                        .optional()
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("lookup ask {req_ask_id} in prepare_turn_stop_for_management: {e}"),
                            )
                        })?;
                    if let Some(to_inst) = ask_target {
                        if to_inst != child_instance_id {
                            return Err(PatmatError::new(
                                ErrorCode::TargetMismatch,
                                format!(
                                    "ask {req_ask_id} targets a different instance than {target_label}; no interrupt sent."
                                ),
                            )
                            .with_stage("validation")
                            .with_target(target_label)
                            .with_request_id(req_ask_id));
                        }
                        if self.schema_version >= 3 {
                            let q_state: Option<String> = tx
                                .query_row(
                                    "SELECT state FROM delivery_queue WHERE message_id = ?1",
                                    params![req_ask_id],
                                    |row| row.get(0),
                                )
                                .optional()
                                .map_err(|e| {
                                    store_err(
                                        ErrorCode::StoreFailure,
                                        format!("lookup queue state for {req_ask_id}: {e}"),
                                    )
                                })?;
                            if q_state.as_deref() == Some("queued") {
                                return Err(PatmatError::new(
                                    ErrorCode::OperationConflict,
                                    format!(
                                        "task {req_ask_id} is still queued and has not started executing; refusing to interrupt active work."
                                    ),
                                )
                                .with_stage("state")
                                .with_target(target_label)
                                .with_request_id(req_ask_id));
                            }
                        }
                    }
                    return Err(PatmatError::new(
                        ErrorCode::UnknownId,
                        format!(
                            "sub-agent {target_label} has no managed turn for ask {req_ask_id}."
                        ),
                    )
                    .with_stage("request")
                    .with_target(target_label)
                    .with_request_id(req_ask_id));
                }
            }
        } else if let Some(req_turn) = expected_turn {
            let by_turn: Option<ManagedTurnRecord> = tx
                .query_row(
                    "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                     FROM managed_turns
                     WHERE child_instance_id = ?1 AND turn = ?2",
                    params![child_instance_id, req_turn],
                    decode_managed_turn_row,
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("select managed_turn by turn in prepare_turn_stop_for_management: {e}"),
                    )
                })?;
            match by_turn {
                Some(rec) => rec,
                None => {
                    if let Some(open) = open_turn {
                        return Err(PatmatError::new(
                            ErrorCode::OperationConflict,
                            format!(
                                "sub-agent {target_label} is currently on turn {} (ask {}), not turn {req_turn}; refusing mismatched interrupt.",
                                open.turn, open.ask_id
                            ),
                        )
                        .with_stage("state")
                        .with_target(target_label)
                        .with_request_id(&open.ask_id));
                    }
                    return Err(PatmatError::new(
                        ErrorCode::UnknownId,
                        format!("sub-agent {target_label} has no managed turn {req_turn}."),
                    )
                    .with_stage("request")
                    .with_target(target_label));
                }
            }
        } else {
            match open_turn.clone() {
                Some(rec) => rec,
                None => {
                    let latest: Option<ManagedTurnRecord> = tx
                        .query_row(
                            "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                             FROM managed_turns
                             WHERE child_instance_id = ?1
                             ORDER BY turn DESC
                             LIMIT 1",
                            params![child_instance_id],
                            decode_managed_turn_row,
                        )
                        .optional()
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("select latest managed_turn in prepare_turn_stop_for_management: {e}"),
                            )
                        })?;
                    if let Some(last) = latest {
                        return Ok(StopPrepareOutcome::AlreadyClosed {
                            turn: last,
                            current_open: None,
                        });
                    }
                    return Err(PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!("sub-agent {target_label} has no open managed turn to interrupt."),
                    )
                    .with_stage("state")
                    .with_target(target_label));
                }
            }
        };

        if target_turn.state == ManagedTurnState::Closed {
            return Ok(StopPrepareOutcome::AlreadyClosed {
                turn: target_turn,
                current_open: open_turn,
            });
        }
        if target_turn.state == ManagedTurnState::AwaitingReply {
            return Ok(StopPrepareOutcome::AwaitingReply(target_turn));
        }
        if target_turn.state == ManagedTurnState::Stopping {
            return Ok(StopPrepareOutcome::Stopping {
                turn: target_turn,
                was_already_stopping: true,
            });
        }

        let updated = tx
            .execute(
                "UPDATE managed_turns
                 SET state = 'stopping', updated_at = ?1
                 WHERE ask_id = ?2 AND state = 'active'",
                params![now_ms, target_turn.ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!(
                        "transition active -> stopping for {}: {e}",
                        target_turn.ask_id
                    ),
                )
            })?;
        if updated != 1 {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "managed turn {} for ask {} changed state concurrently while entering stopping.",
                    target_turn.turn, target_turn.ask_id
                ),
            )
            .with_stage("state")
            .with_target(target_label)
            .with_request_id(&target_turn.ask_id));
        }
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare_turn_stop_for_management commit: {e}"),
            )
        })?;

        let mut stopping_turn = target_turn;
        stopping_turn.state = ManagedTurnState::Stopping;
        stopping_turn.updated_at = now_ms;
        Ok(StopPrepareOutcome::Stopping {
            turn: stopping_turn,
            was_already_stopping: false,
        })
    }

    /// Explicitly abandon a targeted sub-agent turn from full management inside ONE
    /// `BEGIN IMMEDIATE` transaction (Phase 3 #37). Never fakes `interrupted` or overwrites
    /// an already-closed terminal outcome.
    pub fn abandon_managed_turn_for_management(
        &mut self,
        child_instance_id: &str,
        target_label: &str,
        expected_turn: Option<i64>,
        expected_ask_id: Option<&str>,
        now_ms: i64,
    ) -> Result<ManagedTurnFinalizeResult, PatmatError> {
        if self.schema_version < 2 {
            return Err(PatmatError::new(
                ErrorCode::CapabilityUnverified,
                "managed turns require SQLite schema v2",
            )
            .with_stage("store"));
        }
        if expected_turn.is_none() && expected_ask_id.is_none() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "abandon requires explicit turn or ask_id",
            )
            .with_stage("validation")
            .with_target(target_label));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("abandon_managed_turn_for_management tx: {e}"),
                )
            })?;

        let existing: Option<ManagedTurnRecord> = if let Some(req_ask_id) = expected_ask_id {
            let rec = load_managed_turn_record_in_conn(&tx, req_ask_id)?;
            if let Some(ref r) = rec {
                if r.child_instance_id != child_instance_id {
                    return Err(PatmatError::new(
                        ErrorCode::TargetMismatch,
                        format!("ask {req_ask_id} does not belong to sub-agent {target_label}."),
                    )
                    .with_stage("validation")
                    .with_target(target_label)
                    .with_request_id(req_ask_id));
                }
                if let Some(t) = expected_turn {
                    if r.turn != t {
                        return Err(PatmatError::new(
                            ErrorCode::OperationConflict,
                            format!("ask {req_ask_id} belongs to turn {}, not turn {t}.", r.turn),
                        )
                        .with_stage("state")
                        .with_target(target_label)
                        .with_request_id(req_ask_id));
                    }
                }
            }
            rec
        } else {
            let req_turn = expected_turn.expect("validated above");
            tx.query_row(
                "SELECT ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at
                 FROM managed_turns
                 WHERE child_instance_id = ?1 AND turn = ?2",
                params![child_instance_id, req_turn],
                decode_managed_turn_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select managed_turn in abandon_managed_turn_for_management: {e}"),
                )
            })?
        };

        let Some(mut rec) = existing else {
            return Err(PatmatError::new(
                ErrorCode::UnknownId,
                format!("sub-agent {target_label} has no matching managed turn to abandon."),
            )
            .with_stage("request")
            .with_target(target_label));
        };

        if rec.state == ManagedTurnState::Closed {
            return Ok(ManagedTurnFinalizeResult::AlreadyClosed(rec));
        }

        let has_reply: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replies WHERE ask_id = ?1)",
                params![rec.ask_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check reply in abandon_managed_turn_for_management: {e}"),
                )
            })?;
        if has_reply {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "ask {} already has a persisted reply; refusing to abandon.",
                    rec.ask_id
                ),
            )
            .with_stage("state")
            .with_request_id(&rec.ask_id));
        }

        let changed = tx
            .execute(
                "UPDATE managed_turns
                 SET state = 'closed', terminal_outcome = 'abandoned', updated_at = ?1, closed_at = ?1
                 WHERE ask_id = ?2 AND state != 'closed'",
                params![now_ms, rec.ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("abandon_managed_turn_for_management update {}: {e}", rec.ask_id),
                )
            })?;
        if changed != 1 {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "managed turn {} for ask {} closed concurrently.",
                    rec.turn, rec.ask_id
                ),
            )
            .with_stage("state")
            .with_request_id(&rec.ask_id));
        }
        crate::queue::cancel_queued_delivery_for_closed_turn_in_tx(
            &tx,
            self.schema_version,
            &rec.ask_id,
            "abandoned",
            now_ms,
        )?;
        sync_task_meta_on_turn_close_in_tx(
            &tx,
            self.schema_version,
            &rec.ask_id,
            ManagedTurnOutcome::Abandoned,
            now_ms,
        )?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("abandon_managed_turn_for_management commit: {e}"),
            )
        })?;

        rec.state = ManagedTurnState::Closed;
        rec.terminal_outcome = Some(ManagedTurnOutcome::Abandoned);
        rec.updated_at = now_ms;
        rec.closed_at = Some(now_ms);
        Ok(ManagedTurnFinalizeResult::ClosedNow(rec))
    }

    /// Find all child instances (both live and ended historical) owned by `parent_instance_id`
    /// matching `selector`:
    /// - Direct `instance_id` (`inst_...`)
    /// - Qualified `name@pane`
    /// - Unqualified logical name (`current_name`) or `pane_id`
    ///
    /// Ordered with live children first, then most-recently created first.
    pub fn find_child_instances_for_parent_selector(
        &self,
        parent_instance_id: &str,
        selector: &str,
    ) -> Result<Vec<ChildTurnCandidate>, PatmatError> {
        let turn_count_expr = if self.schema_version >= 2 {
            "(SELECT COUNT(*) FROM managed_turns mt WHERE mt.child_instance_id = i.instance_id)"
        } else {
            "0"
        };

        let decode = |row: &Row<'_>| -> rusqlite::Result<ChildTurnCandidate> {
            let ended_at: Option<i64> = row.get(7)?;
            let sr_ended_at: Option<i64> = row.get(9)?;
            Ok(ChildTurnCandidate {
                child_instance_id: row.get(0)?,
                parent_instance_id: row.get(1)?,
                session_id: row.get(2)?,
                pane_id: row.get(3)?,
                kind: row.get(4)?,
                current_name: row.get(5)?,
                created_at: row.get(6)?,
                ended_at: ended_at.or(sr_ended_at),
                is_live: ended_at.is_none() && sr_ended_at.is_none(),
                turn_count: row.get(8)?,
            })
        };

        if is_id(IdKind::Instance, selector) {
            let sql = format!(
                "SELECT i.instance_id, sr.parent_instance_id, sr.session_id, i.pane_id, i.kind,
                        i.current_name, sr.created_at, i.ended_at, {turn_count_expr}, sr.ended_at
                 FROM spawn_relations sr
                 JOIN instances i ON i.instance_id = sr.child_instance_id
                 WHERE sr.parent_instance_id = ?1
                   AND i.instance_id = ?2
                 ORDER BY (i.ended_at IS NULL AND sr.ended_at IS NULL) DESC, sr.created_at DESC, i.instance_id DESC"
            );
            let mut stmt = self.conn.prepare(&sql).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare child lookup by instance_id: {e}"),
                )
            })?;
            let rows = stmt
                .query_map(params![parent_instance_id, selector], decode)
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query child lookup by instance_id: {e}"),
                    )
                })?;
            return rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode child lookup by instance_id: {e}"),
                )
            });
        }

        if let Some((name_part, pane_part)) = selector.split_once('@') {
            let sql = format!(
                "SELECT i.instance_id, sr.parent_instance_id, sr.session_id, i.pane_id, i.kind,
                        i.current_name, sr.created_at, i.ended_at, {turn_count_expr}, sr.ended_at
                 FROM spawn_relations sr
                 JOIN instances i ON i.instance_id = sr.child_instance_id
                 WHERE sr.parent_instance_id = ?1
                   AND i.pane_id = ?2
                   AND i.current_name = ?3
                 ORDER BY (i.ended_at IS NULL AND sr.ended_at IS NULL) DESC, sr.created_at DESC, i.instance_id DESC"
            );
            let mut stmt = self.conn.prepare(&sql).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare child lookup by qualified address: {e}"),
                )
            })?;
            let rows = stmt
                .query_map(params![parent_instance_id, pane_part, name_part], decode)
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query child lookup by qualified address: {e}"),
                    )
                })?;
            return rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode child lookup by qualified address: {e}"),
                )
            });
        }

        let sql = format!(
            "SELECT i.instance_id, sr.parent_instance_id, sr.session_id, i.pane_id, i.kind,
                    i.current_name, sr.created_at, i.ended_at, {turn_count_expr}, sr.ended_at
             FROM spawn_relations sr
             JOIN instances i ON i.instance_id = sr.child_instance_id
             WHERE sr.parent_instance_id = ?1
               AND (i.current_name = ?2 OR i.pane_id = ?2)
             ORDER BY (i.ended_at IS NULL AND sr.ended_at IS NULL) DESC, sr.created_at DESC, i.instance_id DESC"
        );
        let mut stmt = self.conn.prepare(&sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare child lookup by selector: {e}"),
            )
        })?;
        let rows = stmt
            .query_map(params![parent_instance_id, selector], decode)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query child lookup by selector: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("decode child lookup by selector: {e}"),
            )
        })
    }

    /// Returns `true` if a DIFFERENT parent instance owns a child matching `selector`
    /// (used to return `NotAuthorized` instead of `TargetNotFound` with zero data leaks when
    /// another peer or a replaced parent probes `--child`).
    pub fn other_parent_owns_child_selector(
        &self,
        caller_instance_id: &str,
        caller_session_id: &str,
        selector: &str,
    ) -> Result<bool, PatmatError> {
        if is_id(IdKind::Instance, selector) {
            return self
                .conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM spawn_relations sr
                        WHERE sr.child_instance_id = ?1
                          AND sr.parent_instance_id != ?2
                    )",
                    params![selector, caller_instance_id],
                    |row| row.get(0),
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("check other parent child instance_id: {e}"),
                    )
                });
        }

        if let Some((name_part, pane_part)) = selector.split_once('@') {
            return self
                .conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM spawn_relations sr
                        JOIN instances i ON i.instance_id = sr.child_instance_id
                        WHERE sr.session_id = ?1
                          AND sr.parent_instance_id != ?2
                          AND i.pane_id = ?3
                          AND i.current_name = ?4
                    )",
                    params![caller_session_id, caller_instance_id, pane_part, name_part],
                    |row| row.get(0),
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("check other parent child qualified: {e}"),
                    )
                });
        }

        self.conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM spawn_relations sr
                    JOIN instances i ON i.instance_id = sr.child_instance_id
                    WHERE sr.session_id = ?1
                      AND sr.parent_instance_id != ?2
                      AND (i.current_name = ?3 OR i.pane_id = ?3)
                )",
                params![caller_session_id, caller_instance_id, selector],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check other parent child selector: {e}"),
                )
            })
    }

    /// Atomically end an instance and archive any open `managed_turns` as `closed(exited)`.
    /// Returns the `ask_id`s of archived turns so callers can wake blocked waiters.
    ///
    /// Thin wrapper over [`Store::end_instance_and_archive_turns_detailed`].
    pub fn end_instance_and_archive_turns(
        &mut self,
        instance_id: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, PatmatError> {
        Ok(self
            .end_instance_and_archive_turns_detailed(instance_id, now_ms)?
            .ended_ask_ids)
    }

    /// Detailed variant returning [`crate::TerminatedQueueOutcome`] (including deduplicated
    /// `notification_target_ids` to nudge post-commit).
    pub fn end_instance_and_archive_turns_detailed(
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
                    format!("end_instance_and_archive_turns tx: {e}"),
                )
            })?;
        tx.execute(
            "UPDATE instances SET ended_at = COALESCE(ended_at, ?1) WHERE instance_id = ?2",
            params![now_ms, instance_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end_instance: {e}")))?;
        let mut outcome = crate::TerminatedQueueOutcome::default();
        let archived =
            close_open_turns_for_child_in_tx(&tx, self.schema_version, instance_id, now_ms)?;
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
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("end_instance_and_archive_turns commit: {e}"),
            )
        })?;
        Ok(outcome)
    }

    /// Atomically end a spawn relation + child instance + dismiss operation AND archive all open
    /// `managed_turns` for `child_instance_id` as `closed(exited)`, returning archived `ask_id`s.
    ///
    /// Thin wrapper over [`Store::end_spawn_relation_and_archive_turns_detailed`].
    pub fn end_spawn_relation_and_archive_turns(
        &mut self,
        child_instance_id: &str,
        dismiss_operation_id: &str,
        outcome_json: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, PatmatError> {
        Ok(self
            .end_spawn_relation_and_archive_turns_detailed(
                child_instance_id,
                dismiss_operation_id,
                outcome_json,
                now_ms,
            )?
            .ended_ask_ids)
    }

    /// Detailed variant returning [`crate::TerminatedQueueOutcome`] (including deduplicated
    /// `notification_target_ids` to nudge post-commit).
    pub fn end_spawn_relation_and_archive_turns_detailed(
        &mut self,
        child_instance_id: &str,
        dismiss_operation_id: &str,
        outcome_json: &str,
        now_ms: i64,
    ) -> Result<crate::TerminatedQueueOutcome, PatmatError> {
        patmat_core::error::validate_persisted_outcome_json(outcome_json)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("end_spawn_relation_and_archive_turns tx: {e}"),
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
        let archived =
            close_open_turns_for_child_in_tx(&tx, self.schema_version, child_instance_id, now_ms)?;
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
                format!("end_spawn_relation_and_archive_turns commit: {e}"),
            )
        })?;
        Ok(outcome)
    }

    /// Mark any live instances in `session_id` whose `pane_id` is not in `live_panes` as ended,
    /// atomically archiving any open `managed_turns` on disappeared non-reserved children as
    /// `closed(exited)`.
    ///
    /// Phase 2 SPEC-W3 protection: managed sub-agents holding an unreleased `spawn_reservations`
    /// row (`child_instance_id = i.instance_id AND released_at IS NULL`) are NOT prematurely ended
    /// or archived as `closed(exited)` on a single batch roster omission; their reservation
    /// transitions to `orphan` via `mark_missing_active_reservations_orphan` while exit/replacement
    /// confirmation happens via direct host `inspect`, `reconcile_instance_full`, `dismiss`, or
    /// manual reservation cleanup. Ordinary Main Agents preserve immediate Phase 1 behavior.
    ///
    /// Returns `(ended_instance_count, archived_ask_ids)`. Thin wrapper over
    /// [`Store::mark_missing_instances_ended_and_archive_turns_detailed`].
    pub fn mark_missing_instances_ended_and_archive_turns(
        &mut self,
        session_id: &str,
        live_panes: &[&str],
        now_ms: i64,
    ) -> Result<(usize, Vec<String>), PatmatError> {
        let (ended, outcome) = self.mark_missing_instances_ended_and_archive_turns_detailed(
            session_id, live_panes, now_ms,
        )?;
        Ok((ended, outcome.ended_ask_ids))
    }

    /// Detailed variant returning `(ended_instance_count, TerminatedQueueOutcome)`.
    pub fn mark_missing_instances_ended_and_archive_turns_detailed(
        &mut self,
        session_id: &str,
        live_panes: &[&str],
        now_ms: i64,
    ) -> Result<(usize, crate::TerminatedQueueOutcome), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end missing tx: {e}")))?;

        let sql = if self.schema_version >= 2 {
            "SELECT i.instance_id, i.pane_id
             FROM instances i
             WHERE i.session_id = ?1
               AND i.ended_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM spawn_reservations sr
                   WHERE sr.child_instance_id = i.instance_id
                     AND sr.released_at IS NULL
               )"
        } else {
            "SELECT instance_id, pane_id FROM instances WHERE session_id = ?1 AND ended_at IS NULL"
        };

        let current_live: Vec<(String, String)> = {
            let mut stmt = tx.prepare(sql).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select live instances: {e}"),
                )
            })?;
            let rows = stmt
                .query_map(params![session_id], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query live instances: {e}"),
                    )
                })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(ErrorCode::StoreFailure, format!("read live instances: {e}"))
            })?
        };

        let mut ended = 0usize;
        let mut outcome = crate::TerminatedQueueOutcome::default();
        for (instance_id, pane_id) in current_live {
            if !live_panes.iter().any(|&p| p == pane_id) {
                tx.execute(
                    "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                    params![now_ms, instance_id],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("mark ended: {e}")))?;
                let archived = close_open_turns_for_child_in_tx(
                    &tx,
                    self.schema_version,
                    &instance_id,
                    now_ms,
                )?;
                outcome.push_ended_ask_ids(archived);
                let answered_ms = crate::retention_days_to_ms(self.retention.answered_ask_days);
                let ended_queued =
                    crate::queue::terminate_queued_items_for_ended_target_detailed_in_tx(
                        &tx,
                        self.schema_version,
                        &instance_id,
                        "target_gone",
                        answered_ms,
                        now_ms,
                    )?;
                outcome.merge(ended_queued);
                ended += 1;
            }
        }

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit end missing: {e}")))?;
        Ok((ended, outcome))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AskAdmission, CommitReplyParams, InstanceRecord, SessionRecord};
    use patmat_core::envelope::SubjectSource;
    use patmat_core::evidence::{DeliveryState, ExecutionState};
    use patmat_core::identity::{HostKind, Incarnation};

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Store,
        sess: SessionRecord,
        parent: InstanceRecord,
        peer: InstanceRecord,
        child: InstanceRecord,
        t0: i64,
    }

    fn setup_fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open(dir.path(), t0).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/tmp/t.sock",
                "gen1",
                t0,
                || [1u8; 16],
            )
            .unwrap();
        let parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sess-parent".into(),
                    source: "herdr:claude".into(),
                },
                Some("lead"),
                t0,
                || [2u8; 16],
            )
            .unwrap();
        let peer = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sess-peer".into(),
                    source: "herdr:codex".into(),
                },
                Some("peer"),
                t0,
                || [3u8; 16],
            )
            .unwrap();
        let spawn_op = "op_00000000000000000000000000000001";
        store
            .reserve_operation(spawn_op, &parent.instance_id, "spawn", b"{}", t0)
            .unwrap();
        let (child, _rel) = store
            .commit_spawn_child(
                &parent.instance_id,
                &sess.session_id,
                "w1:p3",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sess-child-1".into(),
                    source: "herdr:claude".into(),
                },
                Some("reviewer"),
                spawn_op,
                Some("tab-3"),
                t0 + 1,
                || [4u8; 16],
                |_| r#"{"ok":true}"#.into(),
            )
            .unwrap();
        Fixture {
            _dir: dir,
            store,
            sess,
            parent,
            peer,
            child,
            t0,
        }
    }

    fn admit_parent_ask(
        fx: &mut Fixture,
        op_id: &str,
        rand_byte: u8,
        body: &str,
        ts: i64,
    ) -> Result<String, PatmatError> {
        let adm = fx.store.admit_ask(
            &NewAskParams {
                operation_id: op_id,
                principal_id: &fx.parent.instance_id,
                canonical_args: body.as_bytes(),
                from_type: "agent",
                from_id: &fx.parent.instance_id,
                from_connection_id: None,
                from_conversation_id: None,
                from_address: "lead@w1:p1",
                from_session_id: Some(&fx.sess.session_id),
                from_pane_id: Some("w1:p1"),
                to_instance_id: &fx.child.instance_id,
                to_session_id: &fx.sess.session_id,
                to_pane_id: "w1:p3",
                to_address: "reviewer@w1:p3",
                subject: "task",
                subject_source: SubjectSource::Explicit,
                body,
                id_prefix: "lead",
                now_ms: ts,
            },
            || Ok([rand_byte; 16]),
        )?;
        match adm {
            AskAdmission::Admitted { ask_id } => Ok(ask_id),
            AskAdmission::Replay { .. } => panic!("unexpected replay"),
        }
    }

    #[test]
    fn isolation_blocks_peer_management_and_child_outbound_asks_and_tells() {
        let mut fx = setup_fixture();

        // 1. Ordinary peer cannot ask sub-agent.
        let err = fx
            .store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_10000000000000000000000000000001",
                    principal_id: &fx.peer.instance_id,
                    canonical_args: b"peer->child",
                    from_type: "agent",
                    from_id: &fx.peer.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "peer@w1:p2",
                    from_session_id: Some(&fx.sess.session_id),
                    from_pane_id: Some("w1:p2"),
                    to_instance_id: &fx.child.instance_id,
                    to_session_id: &fx.sess.session_id,
                    to_pane_id: "w1:p3",
                    to_address: "reviewer@w1:p3",
                    subject: "hi",
                    subject_source: SubjectSource::Explicit,
                    body: "hi",
                    id_prefix: "peer",
                    now_ms: fx.t0 + 10,
                },
                || Ok([10u8; 16]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotAuthorized);

        // 2. Management client cannot ask sub-agent.
        let err = fx
            .store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_10000000000000000000000000000002",
                    principal_id: "client_desktop",
                    canonical_args: b"mgmt->child",
                    from_type: "management",
                    from_id: "client_desktop",
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "desktop",
                    from_session_id: None,
                    from_pane_id: None,
                    to_instance_id: &fx.child.instance_id,
                    to_session_id: &fx.sess.session_id,
                    to_pane_id: "w1:p3",
                    to_address: "reviewer@w1:p3",
                    subject: "hi",
                    subject_source: SubjectSource::Explicit,
                    body: "hi",
                    id_prefix: "desk",
                    now_ms: fx.t0 + 11,
                },
                || Ok([11u8; 16]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotAuthorized);

        // 3. Sub-agent cannot initiate ask to peer or parent.
        let err = fx
            .store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_10000000000000000000000000000003",
                    principal_id: &fx.child.instance_id,
                    canonical_args: b"child->peer",
                    from_type: "agent",
                    from_id: &fx.child.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "reviewer@w1:p3",
                    from_session_id: Some(&fx.sess.session_id),
                    from_pane_id: Some("w1:p3"),
                    to_instance_id: &fx.peer.instance_id,
                    to_session_id: &fx.sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "peer@w1:p2",
                    subject: "hi",
                    subject_source: SubjectSource::Explicit,
                    body: "hi",
                    id_prefix: "rev",
                    now_ms: fx.t0 + 12,
                },
                || Ok([12u8; 16]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotAuthorized);

        // 4. Peer cannot tell sub-agent, and sub-agent cannot tell peer.
        let err = fx
            .store
            .admit_notice(
                "op_10000000000000000000000000000004",
                &fx.peer.instance_id,
                b"n1",
                &fx.peer.instance_id,
                &fx.child.instance_id,
                "peer",
                fx.t0 + 13,
                || Ok([13u8; 16]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotAuthorized);

        let err = fx
            .store
            .admit_notice(
                "op_10000000000000000000000000000005",
                &fx.child.instance_id,
                b"n2",
                &fx.child.instance_id,
                &fx.peer.instance_id,
                "rev",
                fx.t0 + 14,
                || Ok([14u8; 16]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotAuthorized);
    }

    #[test]
    fn managed_turns_enforce_single_open_turn_monotonic_numbering_and_reply_close() {
        let mut fx = setup_fixture();

        let t0 = fx.t0;

        // Turn 1 admitted by parent.
        let ask1 = admit_parent_ask(
            &mut fx,
            "op_20000000000000000000000000000001",
            21,
            "turn 1",
            t0 + 20,
        )
        .unwrap();
        let rec1 = fx.store.get_ask_record(&ask1).unwrap().unwrap();
        assert_eq!(rec1.turn, Some(1));
        assert_eq!(rec1.turn_state, Some(ManagedTurnState::Active));
        assert_eq!(rec1.terminal_outcome, None);

        // Second concurrent ask while Turn 1 is open MUST fail with ChildWorking (exit 11).
        let err = admit_parent_ask(
            &mut fx,
            "op_20000000000000000000000000000002",
            22,
            "turn 2 early",
            t0 + 21,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ChildWorking);
        assert_eq!(err.request_id(), Some(ask1.as_str()));

        // Transition Turn 1 to awaiting_reply.
        assert!(fx.store.mark_turn_awaiting_reply(&ask1, t0 + 22).unwrap());
        let open = fx
            .store
            .get_open_managed_turn(&fx.child.instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(open.state, ManagedTurnState::AwaitingReply);

        // Child replies with Answer -> atomically closes Turn 1 as closed(answered).
        let commit = fx
            .store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_20000000000000000000000000000003",
                ask_id: &ask1,
                canonical_args: b"ans1",
                caller_inst: &fx.child,
                caller_by_address: "reviewer@w1:p3",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "done 1",
                now_ms: t0 + 25,
            })
            .unwrap();
        match commit {
            crate::ReplyCommitOutcome::Committed(rec) => {
                assert_eq!(rec.turn, Some(1));
                assert_eq!(rec.turn_state, Some(ManagedTurnState::Closed));
                assert_eq!(rec.terminal_outcome, Some(ManagedTurnOutcome::Answered));
            }
            _ => panic!("expected committed reply"),
        }
        assert!(
            fx.store
                .get_open_managed_turn(&fx.child.instance_id)
                .unwrap()
                .is_none()
        );

        // Turn 2 is now admitted with strictly monotonic turn = 2!
        let ask2 = admit_parent_ask(
            &mut fx,
            "op_20000000000000000000000000000004",
            24,
            "turn 2",
            t0 + 30,
        )
        .unwrap();
        let mt2 = fx.store.get_managed_turn_by_ask_id(&ask2).unwrap().unwrap();
        assert_eq!(mt2.turn, 2);
        assert_eq!(mt2.state, ManagedTurnState::Active);

        // Child refuses Turn 2 -> closed(refused).
        let commit2 = fx
            .store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_20000000000000000000000000000005",
                ask_id: &ask2,
                canonical_args: b"ref2",
                caller_inst: &fx.child,
                caller_by_address: "reviewer@w1:p3",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Refusal,
                body: "cannot do",
                now_ms: fx.t0 + 35,
            })
            .unwrap();
        match commit2 {
            crate::ReplyCommitOutcome::Committed(rec) => {
                assert_eq!(rec.turn, Some(2));
                assert_eq!(rec.turn_state, Some(ManagedTurnState::Closed));
                assert_eq!(rec.terminal_outcome, Some(ManagedTurnOutcome::Refused));
            }
            _ => panic!("expected committed refusal"),
        }

        let turns = fx
            .store
            .list_managed_turns_for_child(&fx.child.instance_id)
            .unwrap();
        assert_eq!(turns.len(), 2);
        assert_eq!(turns[0].turn, 1);
        assert_eq!(turns[1].turn, 2);
    }

    #[test]
    fn failed_undelivered_turn_is_released_while_unknown_remains_open() {
        let mut fx = setup_fixture();
        let t0 = fx.t0;

        // Admit Turn 1 and record definite DeliveryState::Failed -> turn released so retry gets turn 1!
        let ask_fail = admit_parent_ask(
            &mut fx,
            "op_30000000000000000000000000000001",
            31,
            "retry me",
            t0 + 40,
        )
        .unwrap();
        fx.store
            .record_ask_delivery_outcome(
                &ask_fail,
                "op_30000000000000000000000000000001",
                DeliveryState::Failed,
                ExecutionState::Unknown,
                Some("input_busy"),
                r#"{"host":"herdr"}"#,
                "failed",
                None,
                t0 + 41,
            )
            .unwrap();
        assert!(
            fx.store
                .get_managed_turn_by_ask_id(&ask_fail)
                .unwrap()
                .is_none()
        );
        assert!(
            fx.store
                .get_open_managed_turn(&fx.child.instance_id)
                .unwrap()
                .is_none()
        );

        // Explicit retry gets turn 1; if its delivery becomes Unknown, the turn stays OPEN!
        let ask_unk = admit_parent_ask(
            &mut fx,
            "op_30000000000000000000000000000002",
            32,
            "retry me",
            t0 + 42,
        )
        .unwrap();
        fx.store
            .record_ask_delivery_outcome(
                &ask_unk,
                "op_30000000000000000000000000000002",
                DeliveryState::Unknown,
                ExecutionState::Unknown,
                Some("agent_prompt_stalled"),
                r#"{"host":"herdr"}"#,
                "unknown",
                None,
                t0 + 43,
            )
            .unwrap();
        let mt = fx
            .store
            .get_open_managed_turn(&fx.child.instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(mt.ask_id, ask_unk);
        assert_eq!(mt.turn, 1);
        assert_eq!(mt.state, ManagedTurnState::Active);

        // Concurrent ask MUST be rejected while unknown turn is open.
        let err = admit_parent_ask(
            &mut fx,
            "op_30000000000000000000000000000003",
            33,
            "dup",
            t0 + 44,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ChildWorking);
    }

    #[test]
    fn late_reply_rejected_after_interrupted_and_dismiss_archives_open_turn_as_exited() {
        let mut fx = setup_fixture();
        let t0 = fx.t0;

        // Turn 1 interrupted -> late reply rejected with OperationConflict.
        let ask1 = admit_parent_ask(
            &mut fx,
            "op_40000000000000000000000000000001",
            41,
            "t1",
            t0 + 50,
        )
        .unwrap();
        assert!(fx.store.begin_turn_stopping(&ask1, t0 + 51).unwrap());
        assert!(
            fx.store
                .close_managed_turn(&ask1, ManagedTurnOutcome::Interrupted, t0 + 52)
                .unwrap()
        );
        let err = fx
            .store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_40000000000000000000000000000002",
                ask_id: &ask1,
                canonical_args: b"late",
                caller_inst: &fx.child,
                caller_by_address: "reviewer@w1:p3",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "late answer",
                now_ms: t0 + 53,
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::OperationConflict);

        // Turn 2 active, then child dismissed -> archived as closed(exited) and returned for waiter wakeup.
        let ask2 = admit_parent_ask(
            &mut fx,
            "op_40000000000000000000000000000003",
            42,
            "t2",
            t0 + 54,
        )
        .unwrap();
        let dismiss_op = "op_40000000000000000000000000000004";
        fx.store
            .reserve_operation(
                dismiss_op,
                &fx.parent.instance_id,
                "dismiss",
                b"{}",
                t0 + 55,
            )
            .unwrap();
        let archived = fx
            .store
            .end_spawn_relation_and_archive_turns(
                &fx.child.instance_id,
                dismiss_op,
                r#"{"ok":true}"#,
                t0 + 56,
            )
            .unwrap();
        assert_eq!(archived, vec![ask2.clone()]);
        let mt2 = fx.store.get_managed_turn_by_ask_id(&ask2).unwrap().unwrap();
        assert_eq!(mt2.state, ManagedTurnState::Closed);
        assert_eq!(mt2.terminal_outcome, Some(ManagedTurnOutcome::Exited));
    }

    #[test]
    fn child_selector_lists_same_name_historical_instances_and_checks_parent_ownership() {
        let mut fx = setup_fixture();
        let t0 = fx.t0;
        let _ask1 = admit_parent_ask(
            &mut fx,
            "op_50000000000000000000000000000001",
            51,
            "t1",
            t0 + 60,
        )
        .unwrap();

        // Dismiss first `reviewer`.
        let dismiss_op = "op_50000000000000000000000000000002";
        fx.store
            .reserve_operation(
                dismiss_op,
                &fx.parent.instance_id,
                "dismiss",
                b"{}",
                fx.t0 + 61,
            )
            .unwrap();
        fx.store
            .end_spawn_relation_and_archive_turns(
                &fx.child.instance_id,
                dismiss_op,
                r#"{"ok":true}"#,
                fx.t0 + 62,
            )
            .unwrap();

        // Spawn a second `reviewer` under the same parent.
        let spawn_op2 = "op_50000000000000000000000000000003";
        fx.store
            .reserve_operation(
                spawn_op2,
                &fx.parent.instance_id,
                "spawn",
                b"{}",
                fx.t0 + 63,
            )
            .unwrap();
        let (child2, _) = fx
            .store
            .commit_spawn_child(
                &fx.parent.instance_id,
                &fx.sess.session_id,
                "w1:p4",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sess-child-2".into(),
                    source: "herdr:claude".into(),
                },
                Some("reviewer"),
                spawn_op2,
                Some("tab-4"),
                fx.t0 + 64,
                || [55u8; 16],
                |_| r#"{"ok":true}"#.into(),
            )
            .unwrap();

        let matches = fx
            .store
            .find_child_instances_for_parent_selector(&fx.parent.instance_id, "reviewer")
            .unwrap();
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].child_instance_id, child2.instance_id);
        assert!(matches[0].is_live);
        assert_eq!(matches[1].child_instance_id, fx.child.instance_id);
        assert!(!matches[1].is_live);
        assert_eq!(matches[1].turn_count, 1);

        // Exact instance_id disambiguates cleanly.
        let exact = fx
            .store
            .find_child_instances_for_parent_selector(&fx.parent.instance_id, &fx.child.instance_id)
            .unwrap();
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].child_instance_id, fx.child.instance_id);

        // Peer does NOT own `reviewer`, and `other_parent_owns_child_selector` returns true.
        assert!(
            fx.store
                .find_child_instances_for_parent_selector(&fx.peer.instance_id, "reviewer")
                .unwrap()
                .is_empty()
        );
        assert!(
            fx.store
                .other_parent_owns_child_selector(
                    &fx.peer.instance_id,
                    &fx.sess.session_id,
                    "reviewer"
                )
                .unwrap()
        );
        assert!(
            fx.store
                .other_parent_owns_child_selector(
                    &fx.peer.instance_id,
                    &fx.sess.session_id,
                    &fx.child.instance_id
                )
                .unwrap()
        );
    }

    #[test]
    fn verifier_r1_prefix_reset_turn_reactivation_and_pending_spawn_recovery() {
        let mut fx = setup_fixture();
        let t0 = fx.t0;

        // 1. `mark_turn_active` transitions `awaiting_reply -> active`, never reopening `closed`/`stopping`.
        let ask1 = admit_parent_ask(
            &mut fx,
            "op_60000000000000000000000000000001",
            61,
            "t1",
            t0 + 10,
        )
        .unwrap();
        assert!(fx.store.mark_turn_awaiting_reply(&ask1, t0 + 11).unwrap());
        assert_eq!(
            fx.store
                .get_managed_turn_by_ask_id(&ask1)
                .unwrap()
                .unwrap()
                .state,
            ManagedTurnState::AwaitingReply
        );
        assert!(fx.store.mark_turn_active(&ask1, t0 + 12).unwrap());
        assert_eq!(
            fx.store
                .get_managed_turn_by_ask_id(&ask1)
                .unwrap()
                .unwrap()
                .state,
            ManagedTurnState::Active
        );
        assert!(fx.store.begin_turn_stopping(&ask1, t0 + 13).unwrap());
        assert!(!fx.store.mark_turn_active(&ask1, t0 + 14).unwrap());
        assert!(
            fx.store
                .close_managed_turn(&ask1, ManagedTurnOutcome::Interrupted, t0 + 15)
                .unwrap()
        );
        assert!(!fx.store.mark_turn_active(&ask1, t0 + 16).unwrap());

        // 2. `reset_first_prompt_prefix_to_pending` resets `sending -> pending` with `error_code`
        //    while `Unknown` stays terminal and cannot be reset or re-claimed.
        let spawn_op_pending = "op_60000000000000000000000000000002";
        fx.store
            .reserve_operation(
                spawn_op_pending,
                &fx.parent.instance_id,
                "spawn",
                b"{}",
                t0 + 20,
            )
            .unwrap();
        let (child_p, _) = fx
            .store
            .commit_spawn_child_with_after_start_and_op_state(
                &fx.parent.instance_id,
                &fx.sess.session_id,
                "w1:p5",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sess-child-pending".into(),
                    source: "herdr:claude".into(),
                },
                Some("pending-child"),
                spawn_op_pending,
                Some("tab-5"),
                &[crate::NewAfterStartSeed {
                    mode: patmat_core::config::AfterStartMode::FirstPromptPrefix,
                    payload: "[PREFIX-STAY]".into(),
                }],
                "pending",
                t0 + 21,
                || [62u8; 16],
                |cid| format!(r#"{{"child_instance_id":"{cid}","stage":"created"}}"#),
            )
            .unwrap();

        // Claim sending -> reset back to pending after definite failure -> re-claimable!
        assert!(
            fx.store
                .claim_after_start_sending(
                    &child_p.instance_id,
                    patmat_core::config::AfterStartMode::FirstPromptPrefix,
                    t0 + 22,
                )
                .unwrap()
        );
        assert!(
            fx.store
                .reset_first_prompt_prefix_to_pending(
                    &child_p.instance_id,
                    Some("agent_blocked"),
                    t0 + 23,
                )
                .unwrap()
        );
        let pref = fx
            .store
            .get_pending_first_prompt_prefix(&child_p.instance_id)
            .unwrap()
            .expect("prefix must remain pending after definite delivery failure");
        assert_eq!(pref.state, crate::AfterStartState::Pending);
        assert_eq!(pref.error_code.as_deref(), Some("agent_blocked"));

        // Verify Stage 2 spawn op stayed `pending` before crash, then recovers to `unknown`
        // preserving Stage 2 `outcome_json` on daemon restart!
        let op_before = fx.store.get_operation(spawn_op_pending).unwrap().unwrap();
        assert_eq!(op_before.state, "pending");
        assert!(
            op_before
                .outcome_json
                .as_deref()
                .unwrap()
                .contains(&child_p.instance_id)
        );

        let reopened = Store::open(fx._dir.path(), t0 + 30).unwrap();
        let op_after = reopened.get_operation(spawn_op_pending).unwrap().unwrap();
        assert_eq!(op_after.state, "unknown");
        assert!(
            op_after
                .outcome_json
                .as_deref()
                .unwrap()
                .contains(&child_p.instance_id),
            "crash recovery must preserve Stage 2 child address in outcome_json"
        );
    }

    #[test]
    fn issue29_stop_stopping_reply_abandon_and_steer_state_machine_invariants() {
        let mut fx = setup_fixture();
        let t0 = fx.t0;

        // 0. No open turn -> steer rejected with OperationConflict + ask hint.
        let no_turn_err = fx
            .store
            .verify_steer_target_turn(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                None,
            )
            .unwrap_err();
        assert_eq!(no_turn_err.code, ErrorCode::OperationConflict);
        assert!(
            no_turn_err
                .next_step
                .as_deref()
                .unwrap()
                .contains("patmat ask reviewer")
        );

        // 1. Admit Turn 1 (`active`): non-parent steer/stop rejected (`NotParent`).
        let ask1 = admit_parent_ask(
            &mut fx,
            "op_70000000000000000000000000000001",
            71,
            "turn 1 work",
            t0 + 100,
        )
        .unwrap();
        let np_steer = fx
            .store
            .verify_steer_target_turn(
                &fx.child.instance_id,
                &fx.peer.instance_id,
                "reviewer",
                None,
            )
            .unwrap_err();
        assert_eq!(np_steer.code, ErrorCode::NotParent);
        let np_stop = fx
            .store
            .prepare_turn_stop_for_child(
                &fx.child.instance_id,
                &fx.peer.instance_id,
                "reviewer",
                Some(1),
                t0 + 101,
            )
            .unwrap_err();
        assert_eq!(np_stop.code, ErrorCode::NotParent);

        // Parent can steer Turn 1 (`active`), wrong `--turn 2` rejected.
        let steerable = fx
            .store
            .verify_steer_target_turn(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(1),
            )
            .unwrap();
        assert_eq!(steerable.ask_id, ask1);
        let wrong_turn = fx
            .store
            .verify_steer_target_turn(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(2),
            )
            .unwrap_err();
        assert_eq!(wrong_turn.code, ErrorCode::OperationConflict);

        // 2. Stage 1 `prepare_turn_stop_for_child` transitions `active -> stopping`,
        //    blocking BOTH new turns (`ChildWorking`) and `steer` (`OperationConflict`).
        let prep1 = fx
            .store
            .prepare_turn_stop_for_child(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(1),
                t0 + 102,
            )
            .unwrap();
        match prep1 {
            StopPrepareOutcome::Stopping {
                turn,
                was_already_stopping,
            } => {
                assert_eq!(turn.ask_id, ask1);
                assert_eq!(turn.turn, 1);
                assert_eq!(turn.state, ManagedTurnState::Stopping);
                assert!(!was_already_stopping);
            }
            other => panic!("expected Stopping, got {other:?}"),
        }
        assert_eq!(
            admit_parent_ask(
                &mut fx,
                "op_70000000000000000000000000000002",
                72,
                "blocked while stopping",
                t0 + 103,
            )
            .unwrap_err()
            .code,
            ErrorCode::ChildWorking
        );
        assert_eq!(
            fx.store
                .verify_steer_target_turn(
                    &fx.child.instance_id,
                    &fx.parent.instance_id,
                    "reviewer",
                    Some(1),
                )
                .unwrap_err()
                .code,
            ErrorCode::OperationConflict
        );

        // 3. Concurrent `reply` wins DURING `stopping` -> closes Turn 1 as `closed(answered)`.
        //    Then `finalize_stopping_turn(..., Interrupted)` MUST return `AlreadyClosed(Answered)`
        //    and NEVER overwrite `answered`!
        let rep1 = fx
            .store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_70000000000000000000000000000003",
                ask_id: &ask1,
                canonical_args: b"r1",
                caller_inst: &fx.child,
                caller_by_address: "reviewer@w1:p3",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "finished just in time",
                now_ms: t0 + 104,
            })
            .unwrap();
        assert!(matches!(rep1, crate::ReplyCommitOutcome::Committed(_)));

        let fin1 = fx
            .store
            .finalize_stopping_turn(&ask1, ManagedTurnOutcome::Interrupted, t0 + 105)
            .unwrap();
        match fin1 {
            ManagedTurnFinalizeResult::AlreadyClosed(rec) => {
                assert_eq!(rec.state, ManagedTurnState::Closed);
                assert_eq!(rec.terminal_outcome, Some(ManagedTurnOutcome::Answered));
            }
            other => panic!("expected AlreadyClosed(Answered), got {other:?}"),
        }
        let mt1 = fx.store.get_managed_turn_by_ask_id(&ask1).unwrap().unwrap();
        assert_eq!(mt1.terminal_outcome, Some(ManagedTurnOutcome::Answered));

        // 4. Turn 2 opens; stale `stop --turn 1` sees `AlreadyClosed` with `current_open = Turn 2`
        //    and NEVER mutates Turn 2!
        let ask2 = admit_parent_ask(
            &mut fx,
            "op_70000000000000000000000000000004",
            74,
            "turn 2 work",
            t0 + 110,
        )
        .unwrap();
        let stale_stop = fx
            .store
            .prepare_turn_stop_for_child(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(1),
                t0 + 111,
            )
            .unwrap();
        match stale_stop {
            StopPrepareOutcome::AlreadyClosed { turn, current_open } => {
                assert_eq!(turn.turn, 1);
                assert_eq!(turn.terminal_outcome, Some(ManagedTurnOutcome::Answered));
                assert_eq!(current_open.unwrap().turn, 2);
            }
            other => panic!("expected AlreadyClosed on stale turn 1, got {other:?}"),
        }
        // Turn 2 is completely untouched (`active`).
        assert_eq!(
            fx.store
                .get_managed_turn_by_ask_id(&ask2)
                .unwrap()
                .unwrap()
                .state,
            ManagedTurnState::Active
        );

        // 5. Turn 2 enters `awaiting_reply` -> `prepare_turn_stop_for_child` returns `AwaitingReply`
        //    (does not fake `interrupted`), `verify_steer_target_turn` ALLOWS steering,
        //    and `abandon_managed_turn(..., 2)` atomically closes as `closed(abandoned)`!
        assert!(fx.store.mark_turn_awaiting_reply(&ask2, t0 + 112).unwrap());
        assert_eq!(
            fx.store
                .verify_steer_target_turn(
                    &fx.child.instance_id,
                    &fx.parent.instance_id,
                    "reviewer",
                    Some(2),
                )
                .unwrap()
                .state,
            ManagedTurnState::AwaitingReply
        );
        assert!(matches!(
            fx.store
                .prepare_turn_stop_for_child(
                    &fx.child.instance_id,
                    &fx.parent.instance_id,
                    "reviewer",
                    Some(2),
                    t0 + 113,
                )
                .unwrap(),
            StopPrepareOutcome::AwaitingReply(_)
        ));
        let ab2 = fx
            .store
            .abandon_managed_turn(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                2,
                t0 + 114,
            )
            .unwrap();
        match ab2 {
            ManagedTurnFinalizeResult::ClosedNow(rec) => {
                assert_eq!(rec.state, ManagedTurnState::Closed);
                assert_eq!(rec.terminal_outcome, Some(ManagedTurnOutcome::Abandoned));
            }
            other => panic!("expected ClosedNow(Abandoned), got {other:?}"),
        }

        // Late reply to abandoned Turn 2 MUST be rejected with OperationConflict!
        let late_rep2 = fx
            .store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_70000000000000000000000000000005",
                ask_id: &ask2,
                canonical_args: b"late2",
                caller_inst: &fx.child,
                caller_by_address: "reviewer@w1:p3",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "late after abandon",
                now_ms: t0 + 115,
            })
            .unwrap_err();
        assert_eq!(late_rep2.code, ErrorCode::OperationConflict);
        assert!(
            fx.store
                .get_ask_record(&ask2)
                .unwrap()
                .unwrap()
                .reply
                .is_none()
        );

        // 6. Turn 3 starts (`stopping`) -> dismiss archives `stopping -> closed(exited)` ->
        //    `finalize_stopping_turn` sees `AlreadyClosed(Exited)` and never overwrites `exited`!
        let ask3 = admit_parent_ask(
            &mut fx,
            "op_70000000000000000000000000000006",
            76,
            "turn 3 work",
            t0 + 120,
        )
        .unwrap();
        let _ = fx
            .store
            .prepare_turn_stop_for_child(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(3),
                t0 + 121,
            )
            .unwrap();
        let dis_op = "op_70000000000000000000000000000007";
        fx.store
            .reserve_operation(dis_op, &fx.parent.instance_id, "dismiss", b"{}", t0 + 122)
            .unwrap();
        let archived = fx
            .store
            .end_spawn_relation_and_archive_turns(
                &fx.child.instance_id,
                dis_op,
                r#"{"ok":true}"#,
                t0 + 123,
            )
            .unwrap();
        assert_eq!(archived, vec![ask3.clone()]);
        let fin3 = fx
            .store
            .finalize_stopping_turn(&ask3, ManagedTurnOutcome::Interrupted, t0 + 124)
            .unwrap();
        match fin3 {
            ManagedTurnFinalizeResult::AlreadyClosed(rec) => {
                assert_eq!(rec.terminal_outcome, Some(ManagedTurnOutcome::Exited));
            }
            other => panic!("expected AlreadyClosed(Exited), got {other:?}"),
        }
    }

    #[test]
    fn batch_roster_miss_preserves_reserved_subagent_and_turns_while_ending_main_agent() {
        use crate::{NewSpawnReservationParams, SpawnAdmission, SpawnReservationState};
        use patmat_core::config::ConcurrencyConfig;
        use patmat_core::ids::format_id;

        let mut fx = setup_fixture();
        let t0 = fx.t0 + 1_000;
        let limits = ConcurrencyConfig::default();

        // Spawn a managed child with an active spawn_reservation (normal Phase 2 flow).
        let spawn_op = format_id(IdKind::Operation, [0x91; 16]);
        let res_id = match fx
            .store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &spawn_op,
                    parent_instance_id: &fx.parent.instance_id,
                    session_id: &fx.sess.session_id,
                    canonical_args: br#"{"child":"reserved"}"#,
                    kind: "claude",
                    worktree_root: Some("/tmp/wt-reserved"),
                    is_write_task: true,
                    now_ms: t0,
                },
                &limits,
                || [0x92; 16],
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation.reservation_id,
            _ => unreachable!(),
        };
        let (reserved_child, _) = fx
            .store
            .commit_spawn_child(
                &fx.parent.instance_id,
                &fx.sess.session_id,
                "w1:p9",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sess-reserved-child".into(),
                    source: "herdr:claude".into(),
                },
                Some("reserved-child"),
                &spawn_op,
                Some("tab-9"),
                t0 + 1,
                || [0x93; 16],
                |_| r#"{"ok":true}"#.into(),
            )
            .unwrap();

        // Open Turn 1 on the reserved child.
        let ask_op = format_id(IdKind::Operation, [0x94; 16]);
        let ask_id = match fx
            .store
            .admit_ask(
                &NewAskParams {
                    operation_id: &ask_op,
                    principal_id: &fx.parent.instance_id,
                    canonical_args: b"turn1",
                    from_type: "agent",
                    from_id: &fx.parent.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&fx.sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &reserved_child.instance_id,
                    to_session_id: &fx.sess.session_id,
                    to_pane_id: "w1:p9",
                    to_address: "reserved-child@w1:p9",
                    subject: "Task",
                    subject_source: SubjectSource::Explicit,
                    body: "Work on task",
                    id_prefix: "lead",
                    now_ms: t0 + 2,
                },
                || Ok([0x95; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id, .. } => ask_id,
            _ => unreachable!(),
        };

        // Also check STD-2 `--wait 60` hint when a second ask conflicts with the open turn.
        let conflict_err = fx
            .store
            .admit_ask(
                &NewAskParams {
                    operation_id: &format_id(IdKind::Operation, [0x96; 16]),
                    principal_id: &fx.parent.instance_id,
                    canonical_args: b"turn2-conflict",
                    from_type: "agent",
                    from_id: &fx.parent.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&fx.sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &reserved_child.instance_id,
                    to_session_id: &fx.sess.session_id,
                    to_pane_id: "w1:p9",
                    to_address: "reserved-child@w1:p9",
                    subject: "Conflict",
                    subject_source: SubjectSource::Explicit,
                    body: "Too early",
                    id_prefix: "lead",
                    now_ms: t0 + 3,
                },
                || Ok([0x97; 16]),
            )
            .unwrap_err();
        assert_eq!(conflict_err.code, ErrorCode::ChildWorking);
        assert!(
            conflict_err
                .next_step
                .as_deref()
                .is_some_and(|s| s.contains("--wait 60")),
            "expected --wait 60 hint, got {:?}",
            conflict_err.next_step
        );

        // Single batch roster miss omitting BOTH Main Agent `peer` (`w1:p2`) AND reserved child (`w1:p9`).
        let (ended_count, archived_asks) = fx
            .store
            .mark_missing_instances_ended_and_archive_turns(
                &fx.sess.session_id,
                &["w1:p1", "w1:p3"],
                t0 + 10,
            )
            .unwrap();
        assert_eq!(
            ended_count, 1,
            "only ordinary Main Agent `peer` should end on batch roster miss"
        );
        assert!(
            archived_asks.is_empty(),
            "reserved sub-agent turn MUST NOT be archived on single batch roster miss"
        );

        // Ordinary Main Agent `peer` IS ended (Phase 1 behavior unchanged).
        assert!(
            fx.store
                .get_instance(&fx.peer.instance_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some()
        );
        // Reserved sub-agent stays alive with open Turn 1 intact!
        assert!(
            fx.store
                .get_instance(&reserved_child.instance_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_none()
        );
        let mt = fx
            .store
            .get_managed_turn_by_ask_id(&ask_id)
            .unwrap()
            .unwrap();
        assert_eq!(mt.state, ManagedTurnState::Active);
        assert!(mt.terminal_outcome.is_none());

        // `mark_missing_active_reservations_orphan` marks the missing active reservation `orphan`
        // even while `instances.ended_at IS NULL`, keeping quota occupied.
        assert_eq!(
            fx.store
                .mark_missing_active_reservations_orphan(
                    &fx.sess.session_id,
                    &["w1:p1", "w1:p3"],
                    t0 + 11,
                )
                .unwrap(),
            1
        );
        let det = fx.store.get_spawn_reservation(&res_id).unwrap().unwrap();
        assert_eq!(det.record.state, SpawnReservationState::Orphan);
        assert!(det.record.released_at.is_none());
        assert!(!det.child_ended);

        // When the same child reappears live, `restore_live_orphan_reservations_active` restores
        // `orphan -> active` without losing instance identity or open Turn 1!
        assert_eq!(
            fx.store
                .restore_live_orphan_reservations_active(
                    &fx.sess.session_id,
                    &[reserved_child.instance_id.as_str()],
                    t0 + 12,
                )
                .unwrap(),
            1
        );
        let det_restored = fx.store.get_spawn_reservation(&res_id).unwrap().unwrap();
        assert_eq!(det_restored.record.state, SpawnReservationState::Active);
        assert!(det_restored.record.released_at.is_none());
    }

    #[test]
    fn fix07_prepare_turn_stop_with_observation_atomic_auth_and_idle_transition() {
        use crate::QueueEnqueueMeta;
        use patmat_core::queue::{QueueMessageKind, QueueOriginClass};

        let mut fx = setup_fixture();
        let t0 = fx.t0;

        // 1. Admit & claim a management-initiated Turn 1 on `fx.child` (`asks.from_type = 'management'`,
        //    `managed_turns.state = 'active'`).
        let meta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::Ask,
            origin_class: QueueOriginClass::Management,
            from_type: "management",
            from_id: "mgr:cli:test",
            auth_scope: "management_cli:mgr:cli:test",
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: &fx.sess.session_id,
            target_instance_id: &fx.child.instance_id,
            target_pane_id: "w1:p3",
            target_address: "reviewer@w1:p3",
            target_display: "reviewer",
            subject: Some("mgmt task"),
        };
        let mgmt_ask_id = match fx
            .store
            .admit_management_subagent_queue_item(
                &NewAskParams {
                    operation_id: "op_81000000000000000000000000000001",
                    principal_id: "mgr:cli:test",
                    canonical_args: b"mgmt turn 1",
                    from_type: "management",
                    from_id: "mgr:cli:test",
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "management/cli",
                    from_session_id: None,
                    from_pane_id: None,
                    to_instance_id: &fx.child.instance_id,
                    to_session_id: &fx.sess.session_id,
                    to_pane_id: "w1:p3",
                    to_address: "reviewer@w1:p3",
                    subject: "mgmt task",
                    subject_source: SubjectSource::Explicit,
                    body: "management work",
                    id_prefix: "mgmt",
                    now_ms: t0 + 95,
                },
                &meta,
                || Ok([0x81; 16]),
                |id| {
                    Ok((
                        format!("[pat&mat ask {id}]"),
                        format!("[pat&mat ask {id}]\nmanagement work"),
                    ))
                },
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id, .. } => ask_id,
            other => panic!("expected Admitted, got {other:?}"),
        };
        let claimed_items = match fx
            .store
            .claim_next_delivery_batch(&fx.child.instance_id, Some(&mgmt_ask_id), t0 + 98)
            .unwrap()
        {
            crate::QueueBatchClaimResult::Claimed { items, .. } => items,
            other => panic!("expected Claimed, got {other:?}"),
        };
        fx.store
            .finish_queue_batch_delivered(
                &claimed_items,
                ExecutionState::Started,
                None,
                &["{}".to_string()],
                &[None],
                false,
                t0 + 100,
            )
            .unwrap();
        let mgmt_before = fx
            .store
            .get_managed_turn_by_ask_id(&mgmt_ask_id)
            .unwrap()
            .unwrap();
        assert_eq!(mgmt_before.turn, 1);
        assert_eq!(mgmt_before.state, ManagedTurnState::Active);
        assert_eq!(mgmt_before.updated_at, t0 + 98);

        // Parent stop on an IDLE management-owned turn (both `expected_turn = None` and `Some(1)`)
        // AND while working (`child_already_idle = false`) MUST return `NotAuthorized` with
        // `managed_turns.state` AND `updated_at` completely unchanged!
        for (exp_turn, idle_flag, ts) in [
            (None, true, t0 + 150),
            (Some(1), true, t0 + 160),
            (None, false, t0 + 170),
            (Some(1), false, t0 + 180),
        ] {
            let err = fx
                .store
                .prepare_turn_stop_for_child_with_observation(
                    &fx.child.instance_id,
                    &fx.parent.instance_id,
                    "reviewer",
                    exp_turn,
                    idle_flag,
                    ts,
                )
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::NotAuthorized);
            let after = fx
                .store
                .get_managed_turn_by_ask_id(&mgmt_ask_id)
                .unwrap()
                .unwrap();
            assert_eq!(
                after.state,
                ManagedTurnState::Active,
                "unauthorized stop must not mutate managed_turns.state (exp_turn={exp_turn:?}, idle={idle_flag})"
            );
            assert_eq!(
                after.updated_at, mgmt_before.updated_at,
                "unauthorized stop must not mutate managed_turns.updated_at (exp_turn={exp_turn:?}, idle={idle_flag})"
            );
        }

        // Complete Turn 1 via child reply so Turn 2 can open.
        let rep1 = fx
            .store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_81000000000000000000000000000002",
                ask_id: &mgmt_ask_id,
                canonical_args: b"mgmt reply 1",
                caller_inst: &fx.child,
                caller_by_address: "reviewer@w1:p3",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "mgmt done",
                now_ms: t0 + 200,
            })
            .unwrap();
        assert!(matches!(rep1, crate::ReplyCommitOutcome::Committed(_)));

        // 2. Open valid parent-initiated Turn 2 (`active`).
        let parent_ask2 = admit_parent_ask(
            &mut fx,
            "op_81000000000000000000000000000003",
            0x82,
            "parent turn 2",
            t0 + 210,
        )
        .unwrap();
        let t2_before = fx
            .store
            .get_managed_turn_by_ask_id(&parent_ask2)
            .unwrap()
            .unwrap();
        assert_eq!(t2_before.turn, 2);
        assert_eq!(t2_before.state, ManagedTurnState::Active);
        assert_eq!(t2_before.updated_at, t0 + 210);

        // Non-parent caller with `child_already_idle = true` MUST fail `NotParent` without mutating Turn 2!
        let np_err = fx
            .store
            .prepare_turn_stop_for_child_with_observation(
                &fx.child.instance_id,
                &fx.peer.instance_id,
                "reviewer",
                Some(2),
                true,
                t0 + 220,
            )
            .unwrap_err();
        assert_eq!(np_err.code, ErrorCode::NotParent);
        let t2_after_np = fx
            .store
            .get_managed_turn_by_ask_id(&parent_ask2)
            .unwrap()
            .unwrap();
        assert_eq!(t2_after_np.state, ManagedTurnState::Active);
        assert_eq!(t2_after_np.updated_at, t2_before.updated_at);

        // Stale closed `--turn 1` with `child_already_idle = true` MUST return `AlreadyClosed`
        // without mutating open Turn 2!
        let stale = fx
            .store
            .prepare_turn_stop_for_child_with_observation(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(1),
                true,
                t0 + 225,
            )
            .unwrap();
        assert!(matches!(
            stale,
            StopPrepareOutcome::AlreadyClosed {
                ref turn,
                current_open: Some(ref open)
            } if turn.turn == 1 && open.turn == 2
        ));
        let t2_after_stale = fx
            .store
            .get_managed_turn_by_ask_id(&parent_ask2)
            .unwrap()
            .unwrap();
        assert_eq!(t2_after_stale.state, ManagedTurnState::Active);
        assert_eq!(t2_after_stale.updated_at, t2_before.updated_at);

        // Mismatched `--turn 99` with `child_already_idle = true` MUST fail `OperationConflict`
        // without mutating Turn 2!
        let mismatch = fx
            .store
            .prepare_turn_stop_for_child_with_observation(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(99),
                true,
                t0 + 228,
            )
            .unwrap_err();
        assert_eq!(mismatch.code, ErrorCode::OperationConflict);
        let t2_after_mismatch = fx
            .store
            .get_managed_turn_by_ask_id(&parent_ask2)
            .unwrap()
            .unwrap();
        assert_eq!(t2_after_mismatch.state, ManagedTurnState::Active);
        assert_eq!(t2_after_mismatch.updated_at, t2_before.updated_at);

        // Authorized parent stop on IDLE Turn 2 -> atomically transitions `active -> awaiting_reply`!
        let idle_prep = fx
            .store
            .prepare_turn_stop_for_child_with_observation(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(2),
                true,
                t0 + 230,
            )
            .unwrap();
        match idle_prep {
            StopPrepareOutcome::AwaitingReply(mt) => {
                assert_eq!(mt.ask_id, parent_ask2);
                assert_eq!(mt.turn, 2);
                assert_eq!(mt.state, ManagedTurnState::AwaitingReply);
                assert_eq!(mt.updated_at, t0 + 230);
            }
            other => panic!("expected AwaitingReply on idle parent turn, got {other:?}"),
        }
        let t2_db = fx
            .store
            .get_managed_turn_by_ask_id(&parent_ask2)
            .unwrap()
            .unwrap();
        assert_eq!(t2_db.state, ManagedTurnState::AwaitingReply);
        assert_eq!(t2_db.updated_at, t0 + 230);

        // Second call when already `awaiting_reply` preserves `updated_at` without extra mutation.
        let idle_again = fx
            .store
            .prepare_turn_stop_for_child_with_observation(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(2),
                true,
                t0 + 240,
            )
            .unwrap();
        assert!(matches!(idle_again, StopPrepareOutcome::AwaitingReply(_)));
        assert_eq!(
            fx.store
                .get_managed_turn_by_ask_id(&parent_ask2)
                .unwrap()
                .unwrap()
                .updated_at,
            t0 + 230
        );

        // Close Turn 2 via abandon, open Turn 3 (working) -> `child_already_idle = false` CAS to `stopping`,
        // then repeated call with `child_already_idle = true` preserves `was_already_stopping = true`!
        let _ = fx
            .store
            .abandon_managed_turn(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                2,
                t0 + 250,
            )
            .unwrap();
        let parent_ask3 = admit_parent_ask(
            &mut fx,
            "op_81000000000000000000000000000004",
            0x83,
            "parent turn 3",
            t0 + 260,
        )
        .unwrap();
        let stop3 = fx
            .store
            .prepare_turn_stop_for_child_with_observation(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(3),
                false,
                t0 + 270,
            )
            .unwrap();
        match stop3 {
            StopPrepareOutcome::Stopping {
                turn,
                was_already_stopping,
            } => {
                assert_eq!(turn.ask_id, parent_ask3);
                assert_eq!(turn.state, ManagedTurnState::Stopping);
                assert!(!was_already_stopping);
            }
            other => panic!("expected Stopping, got {other:?}"),
        }
        let stop3_reap = fx
            .store
            .prepare_turn_stop_for_child_with_observation(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(3),
                true,
                t0 + 280,
            )
            .unwrap();
        match stop3_reap {
            StopPrepareOutcome::Stopping {
                turn,
                was_already_stopping,
            } => {
                assert_eq!(turn.ask_id, parent_ask3);
                assert_eq!(turn.state, ManagedTurnState::Stopping);
                assert_eq!(turn.updated_at, t0 + 270);
                assert!(was_already_stopping);
            }
            other => panic!("expected already-Stopping, got {other:?}"),
        }

        // 3. Ended child instance (`instances.ended_at IS NOT NULL`) MUST return `TargetGone`.
        fx.store
            .connection()
            .execute(
                "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                params![t0 + 290, fx.child.instance_id],
            )
            .unwrap();
        let gone_err = fx
            .store
            .prepare_turn_stop_for_child_with_observation(
                &fx.child.instance_id,
                &fx.parent.instance_id,
                "reviewer",
                Some(3),
                true,
                t0 + 300,
            )
            .unwrap_err();
        assert_eq!(gone_err.code, ErrorCode::TargetGone);
    }
}
