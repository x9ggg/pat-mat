//! Per-target durable delivery queue persistence, crash-safe send claim, per-target pause state,
//! target-exit termination, and sub-agent busy-reason queries (Phase 3 Issue #39; schema v3).

use patmat_core::config::AfterStartMode;
use patmat_core::envelope::{SubjectSource, extract_tell_body_from_envelope};
use patmat_core::error::{
    DeliveryCertainty, ErrorCode, PatmatError, sanitize_persisted_error_message,
    validate_persisted_evidence_json, validate_persisted_outcome_json,
};
use patmat_core::evidence::{ExecutionState, ManagedTurnState};
use patmat_core::identity::HostKind;
use patmat_core::ids::{format_message_id, is_legacy_ask_id};
use patmat_core::queue::{
    BatchSelectionCandidate, CancelRejectionContext, DeliveryDeferReason, QueueItemState,
    QueueMessageKind, QueueOriginClass, SendClaimState, SubagentBusyReason,
    auth_scope_belongs_to_management_client, classify_non_cancellable_state,
    is_ordinary_shared_slot_item, parse_management_client_auth_scope,
    plan_compatible_delivery_batch,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::{
    AfterStartState, AskAdmission, DesktopAdmissionCheck, NewAskParams, Store,
    retention_days_to_ms, sha256_hex, store_err, turns, verify_desktop_admission_in_tx,
};

/// Durable queue metadata supplied alongside Transaction A admission (`ask` / `tell` / management).
#[derive(Clone, Debug)]
pub struct QueueEnqueueMeta<'a> {
    pub message_kind: QueueMessageKind,
    pub origin_class: QueueOriginClass,
    pub from_type: &'a str,
    pub from_id: &'a str,
    pub auth_scope: &'a str,
    pub auth_connection_id: Option<&'a str>,
    pub auth_conversation_id: Option<&'a str>,
    pub target_host: HostKind,
    pub target_session_id: &'a str,
    pub target_instance_id: &'a str,
    pub target_pane_id: &'a str,
    pub target_address: &'a str,
    pub target_display: &'a str,
    pub subject: Option<&'a str>,
}

/// One persisted row from `delivery_queue`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryQueueItem {
    pub seq: i64,
    pub message_id: String,
    pub operation_id: String,
    pub message_kind: QueueMessageKind,
    pub origin_class: QueueOriginClass,
    pub from_type: String,
    pub from_id: String,
    pub auth_scope: String,
    pub auth_connection_id: Option<String>,
    pub auth_conversation_id: Option<String>,
    pub target_host: HostKind,
    pub target_session_id: String,
    pub target_instance_id: String,
    pub target_pane_id: String,
    pub target_address: String,
    pub target_display: String,
    pub input_marker: String,
    pub rendered_envelope: String,
    pub subject: Option<String>,
    pub state: QueueItemState,
    pub claim_state: SendClaimState,
    pub attempt_count: i64,
    pub defer_reason: Option<DeliveryDeferReason>,
    pub last_error_code: Option<String>,
    pub last_error_message: Option<String>,
    pub last_attempt_at: Option<i64>,
    pub claimed_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub finished_at: Option<i64>,
}

/// One persisted row from `target_queue_states`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetQueueState {
    pub target_instance_id: String,
    pub target_host: HostKind,
    pub target_session_id: String,
    pub paused_reason: Option<String>,
    pub paused_item_id: Option<String>,
    pub paused_at: Option<i64>,
    pub unreachable_reason: Option<String>,
    pub last_attempt_at: Option<i64>,
    pub last_error_code: Option<String>,
    pub updated_at: i64,
}

/// Result of attempting to atomically claim send right for a queued item (`BEGIN IMMEDIATE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueClaimResult {
    /// Send right claimed (`state = 'sending'`, `claim_state = 'claimed'`); caller may invoke host ONCE.
    Claimed {
        item: Box<DeliveryQueueItem>,
        opened_turn: Option<turns::ManagedTurnRecord>,
        claimed_first_prompt_prefix: Option<String>,
    },
    /// Target's queue is paused (e.g. `delivery_unknown`); must NOT dispatch until resolved (#42).
    TargetPaused(TargetQueueState),
    /// Earlier pending item(s) exist ahead of `message_id` for this target.
    NotHead,
    /// Target is a sub-agent currently busy with an active managed turn for another ask.
    TurnBusy(SubagentBusyReason),
    /// Target instance was already ended (`ended_at IS NOT NULL`); queued items terminated.
    TargetEnded { ended_ask_ids: Vec<String> },
    /// Queued management item's authorization was revoked or superseded before send claim;
    /// atomically cancelled (`state = 'cancelled'`, `claim_state = 'confirmed_not_sent'`) and
    /// NEVER dispatched to the host (Issue #40 AC3/AC4).
    AuthRevoked {
        message_id: String,
        client_id: String,
    },
    /// Item is not in `queued` state (already claimed, delivered, failed, or unknown).
    NotQueued,
}

/// Policy controlling ordinary sender -> target single-pending-slot deduplication & replacement
/// (Issue #40 AC1/AC2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PendingSlotPolicy<'a> {
    /// Enforce one unstarted `queued` item per ordinary `(from_id, target_instance_id)` across
    /// `ask` and `tell`. Management and system items never participate.
    pub enforce_ordinary_slot: bool,
    /// Explicitly opt in to atomically replacing the sender's unstarted pending item.
    pub replace: bool,
    /// Optional specific pending item id that MUST match the replaced item.
    pub replace_id: Option<&'a str>,
}

/// Snapshot of the existing unstarted pending item occupying an ordinary sender's slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingPendingSlot {
    pub message_id: String,
    pub operation_id: String,
    pub message_kind: QueueMessageKind,
    pub target_instance_id: String,
    pub target_address: String,
    pub subject: Option<String>,
    pub body: String,
    pub created_at: i64,
    pub waited_ms: i64,
    pub defer_reason: Option<DeliveryDeferReason>,
}

/// Result of Transaction A for a queued `ask` with ordinary pending-slot enforcement (#40).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueuedAskAdmission {
    /// Newly admitted (and optionally atomically replaced `replaced_id`).
    Admitted {
        ask_id: String,
        replaced_id: Option<String>,
    },
    /// Exact replay of an already admitted `operation_id`.
    Replay {
        state: String,
        request_id: Option<String>,
        outcome_json: Option<String>,
    },
    /// Sender already has an unstarted pending `ask` or `tell` to this target; left untouched.
    PendingSlotOccupied(Box<ExistingPendingSlot>),
}

/// Result of Transaction A for a queued `tell` notice with ordinary pending-slot enforcement (#40).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueuedNoticeAdmission {
    /// Newly admitted (and optionally atomically replaced `replaced_id`).
    Admitted {
        message_id: String,
        replaced_id: Option<String>,
    },
    /// Exact replay of an already admitted `operation_id`.
    Replay {
        state: String,
        request_id: Option<String>,
        outcome_json: Option<String>,
    },
    /// Sender already has an unstarted pending `ask` or `tell` to this target; left untouched.
    PendingSlotOccupied(Box<ExistingPendingSlot>),
}

/// Selector identifying which queued task to cancel (#40 AC2/AC3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelSelector<'a> {
    MessageId(&'a str),
    OperationId(&'a str),
}

/// Caller authority verified atomically inside [`Store::cancel_queue_item`] (`BEGIN IMMEDIATE`).
#[derive(Clone, Copy, Debug)]
pub enum CancelAuthority<'a> {
    /// Ordinary agent instance: may ONLY cancel its own unstarted ordinary `ask`/`tell`.
    OrdinaryAgent { from_instance_id: &'a str },
    /// Full management caller (desktop Full scope or local management CLI): may cancel ANY
    /// unstarted queued item. When `desktop_check` is `Some`, re-verifies desktop pairing
    /// generation & active connection atomically inside the same `BEGIN IMMEDIATE` transaction.
    ManagementFull {
        actor_id: &'a str,
        desktop_check: Option<&'a DesktopAdmissionCheck<'a>>,
    },
}

/// Result of an atomic [`Store::cancel_queue_item`] transition (`queued -> cancelled`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelledTaskRecord {
    pub message_id: String,
    pub operation_id: String,
    pub message_kind: QueueMessageKind,
    pub origin_class: QueueOriginClass,
    pub from_type: String,
    pub from_id: String,
    pub target_host: HostKind,
    pub target_session_id: String,
    pub target_instance_id: String,
    pub target_address: String,
    pub subject: Option<String>,
    pub cancelled_at: i64,
    pub cancelled_by: String,
    pub reason: String,
}

/// Outcome of coordinated management client revocation including atomic cancellation of that
/// authorization's unstarted queued items (Issue #40 AC3/AC4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeClientOutcome {
    pub revoked_at: i64,
    pub disconnected_connections: usize,
    pub credential_removed: bool,
    pub cancelled_task_ids: Vec<String>,
    pub affected_target_instance_ids: Vec<String>,
}

/// Internal result of checking an ordinary sender's shared pending slot inside Transaction A.
pub(crate) enum OrdinarySlotCheck {
    Proceed,
    Occupied(ExistingPendingSlot),
    Replace(Box<DeliveryQueueItem>),
}

/// Result of atomically claiming the next compatible FIFO delivery batch (`BEGIN IMMEDIATE`)
/// for a target instance at send-claim time (Phase 3 Issue #41; ADR 0008).
///
/// Guarantees exact 1:1 equivalence between SQLite send-claim ownership (`state = 'sending'`,
/// `claim_state = 'claimed'`) and the actual active members merged into `rendered_payload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueBatchClaimResult {
    /// Send right atomically claimed for every member in `items` (`len >= 1`).
    Claimed {
        items: Vec<DeliveryQueueItem>,
        batch_marker: String,
        rendered_payload: String,
        merged: bool,
        opened_turn: Option<turns::ManagedTurnRecord>,
        claimed_first_prompt_prefix: Option<String>,
    },
    /// Target's queue is paused (e.g. `delivery_unknown`); must NOT dispatch until resolved (#42).
    TargetPaused(TargetQueueState),
    /// Earlier pending item(s) exist ahead of the requested head message for this target.
    NotHead,
    /// Target is a sub-agent currently busy with an active managed turn for another ask.
    TurnBusy(SubagentBusyReason),
    /// Target instance was already ended (`ended_at IS NOT NULL`); queued items terminated.
    TargetEnded { ended_ask_ids: Vec<String> },
    /// Head queued management item's authorization was revoked or superseded before send claim;
    /// atomically cancelled (`state = 'cancelled'`, `claim_state = 'confirmed_not_sent'`) and
    /// NEVER dispatched to the host (Issue #40 AC3/AC4).
    AuthRevoked {
        message_id: String,
        client_id: String,
    },
    /// No active `queued` head item is currently claimable for this target.
    NotQueued,
}

/// Summary returned by startup crash recovery of v3 queue rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueCrashRecoveryReport {
    pub recovered_unsent: usize,
    pub paused_unknown: usize,
    pub paused_targets: Vec<String>,
}

/// Tuple `(state, host_code, evidence_json)` loaded from `deliveries`.
pub type DeliveryEvidenceRow = (String, Option<String>, Option<String>);

/// Optional queue observability tuple attached to `PersistedAskRecord`:
/// `(queue_state, defer_reason, last_attempt_at, target_paused_reason)`.
pub(crate) type AskQueueSummary = (
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
);

fn parse_host_kind(raw: &str) -> rusqlite::Result<HostKind> {
    match raw {
        "herdr" => Ok(HostKind::Herdr),
        "hc" => Ok(HostKind::Hc),
        _ => Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("invalid target_host: {raw}").into(),
        )),
    }
}

fn decode_queue_item_row(row: &Row<'_>) -> rusqlite::Result<DeliveryQueueItem> {
    let kind_raw: String = row.get(3)?;
    let message_kind = QueueMessageKind::parse(&kind_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("invalid delivery_queue.message_kind: {kind_raw}").into(),
        )
    })?;
    let origin_raw: String = row.get(4)?;
    let origin_class = QueueOriginClass::parse(&origin_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            format!("invalid delivery_queue.origin_class: {origin_raw}").into(),
        )
    })?;
    let host_raw: String = row.get(10)?;
    let target_host = parse_host_kind(&host_raw)?;
    let state_raw: String = row.get(19)?;
    let state = QueueItemState::parse(&state_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            19,
            rusqlite::types::Type::Text,
            format!("invalid delivery_queue.state: {state_raw}").into(),
        )
    })?;
    let claim_raw: String = row.get(20)?;
    let claim_state = SendClaimState::parse(&claim_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            20,
            rusqlite::types::Type::Text,
            format!("invalid delivery_queue.claim_state: {claim_raw}").into(),
        )
    })?;
    let defer_raw: Option<String> = row.get(22)?;
    let defer_reason = defer_raw.as_deref().and_then(DeliveryDeferReason::parse);

    Ok(DeliveryQueueItem {
        seq: row.get(0)?,
        message_id: row.get(1)?,
        operation_id: row.get(2)?,
        message_kind,
        origin_class,
        from_type: row.get(5)?,
        from_id: row.get(6)?,
        auth_scope: row.get(7)?,
        auth_connection_id: row.get(8)?,
        auth_conversation_id: row.get(9)?,
        target_host,
        target_session_id: row.get(11)?,
        target_instance_id: row.get(12)?,
        target_pane_id: row.get(13)?,
        target_address: row.get(14)?,
        target_display: row.get(15)?,
        input_marker: row.get(16)?,
        rendered_envelope: row.get(17)?,
        subject: row.get(18)?,
        state,
        claim_state,
        attempt_count: row.get(21)?,
        defer_reason,
        last_error_code: row.get(23)?,
        last_error_message: row.get(24)?,
        last_attempt_at: row.get(25)?,
        claimed_at: row.get(26)?,
        created_at: row.get(27)?,
        updated_at: row.get(28)?,
        finished_at: row.get(29)?,
    })
}

const SELECT_QUEUE_ITEM_COLS: &str = "seq, message_id, operation_id, message_kind, origin_class,
    from_type, from_id, auth_scope, auth_connection_id, auth_conversation_id,
    target_host, target_session_id, target_instance_id, target_pane_id, target_address,
    target_display, input_marker, rendered_envelope, subject, state, claim_state,
    attempt_count, defer_reason, last_error_code, last_error_message, last_attempt_at,
    claimed_at, created_at, updated_at, finished_at";

fn decode_target_state_row(row: &Row<'_>) -> rusqlite::Result<TargetQueueState> {
    let host_raw: String = row.get(1)?;
    let target_host = parse_host_kind(&host_raw)?;
    Ok(TargetQueueState {
        target_instance_id: row.get(0)?,
        target_host,
        target_session_id: row.get(2)?,
        paused_reason: row.get(3)?,
        paused_item_id: row.get(4)?,
        paused_at: row.get(5)?,
        unreachable_reason: row.get(6)?,
        last_attempt_at: row.get(7)?,
        last_error_code: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn load_target_queue_state_in_conn(
    conn: &Connection,
    schema_version: i64,
    target_instance_id: &str,
) -> Result<Option<TargetQueueState>, PatmatError> {
    if schema_version < 3 {
        return Ok(None);
    }
    conn.query_row(
        "SELECT target_instance_id, target_host, target_session_id, paused_reason, paused_item_id,
                paused_at, unreachable_reason, last_attempt_at, last_error_code, updated_at
         FROM target_queue_states WHERE target_instance_id = ?1",
        params![target_instance_id],
        decode_target_state_row,
    )
    .optional()
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("load target_queue_state {target_instance_id}: {e}"),
        )
    })
}

/// Insert a new `delivery_queue` row atomically inside Transaction A (`BEGIN IMMEDIATE`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn insert_queue_item_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    message_id: &str,
    operation_id: &str,
    meta: &QueueEnqueueMeta<'_>,
    input_marker: &str,
    rendered_envelope: &str,
    now_ms: i64,
) -> Result<(), PatmatError> {
    if schema_version < 3 {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO delivery_queue (
            message_id, operation_id, message_kind, origin_class, from_type, from_id,
            auth_scope, auth_connection_id, auth_conversation_id,
            target_host, target_session_id, target_instance_id, target_pane_id,
            target_address, target_display, input_marker, rendered_envelope, subject,
            state, claim_state, attempt_count, defer_reason, last_error_code,
            last_error_message, last_attempt_at, claimed_at, created_at, updated_at, finished_at
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9,
            ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17, ?18,
            'queued', 'unclaimed', 0, NULL, NULL,
            NULL, NULL, NULL, ?19, ?19, NULL
         )",
        params![
            message_id,
            operation_id,
            meta.message_kind.as_str(),
            meta.origin_class.as_str(),
            meta.from_type,
            meta.from_id,
            meta.auth_scope,
            meta.auth_connection_id,
            meta.auth_conversation_id,
            meta.target_host.as_str(),
            meta.target_session_id,
            meta.target_instance_id,
            meta.target_pane_id,
            meta.target_address,
            meta.target_display,
            input_marker,
            rendered_envelope,
            meta.subject,
            now_ms,
        ],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("insert delivery_queue for {message_id}: {e}"),
        )
    })?;
    Ok(())
}

/// Check whether a sub-agent is currently busy for parent turn admission (Issue #39 AC3 / #43):
/// 1. Open managed turn (`managed_turns.state != 'closed'`)
/// 2. Pending management item(s) in `delivery_queue` (`origin_class = 'management' AND state IN ('queued', 'sending')`)
/// 3. Paused target queue (`target_queue_states.paused_reason IS NOT NULL`)
pub(crate) fn check_subagent_busy_in_conn(
    conn: &Connection,
    schema_version: i64,
    child_instance_id: &str,
) -> Result<Option<SubagentBusyReason>, PatmatError> {
    if schema_version >= 2 {
        let open_turn: Option<(String, i64, String, String, String)> = conn
            .query_row(
                "SELECT mt.ask_id, mt.turn, mt.state, a.from_type, a.from_id
                 FROM managed_turns mt
                 JOIN asks a ON a.id = mt.ask_id
                 WHERE mt.child_instance_id = ?1 AND mt.state != 'closed'
                 LIMIT 1",
                params![child_instance_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check open managed_turn for {child_instance_id}: {e}"),
                )
            })?;
        if let Some((ask_id, turn, state_raw, initiator_type, initiator_id)) = open_turn {
            let turn_state = ManagedTurnState::parse(&state_raw).unwrap_or(ManagedTurnState::Active);
            return Ok(Some(SubagentBusyReason::OpenTurn {
                ask_id,
                turn,
                turn_state,
                initiator_type,
                initiator_id,
            }));
        }
    }

    if schema_version >= 3 {
        let pending_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM delivery_queue
                 WHERE target_instance_id = ?1
                   AND origin_class = 'management'
                   AND state IN ('queued', 'sending')",
                params![child_instance_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("count pending management queue for {child_instance_id}: {e}"),
                )
            })?;
        if pending_count > 0 {
            let head: Option<(String, String, String, String, Option<String>)> = conn
                .query_row(
                    "SELECT message_id, operation_id, from_id, state, defer_reason
                     FROM delivery_queue
                     WHERE target_instance_id = ?1
                       AND origin_class = 'management'
                       AND state IN ('queued', 'sending')
                     ORDER BY seq ASC
                     LIMIT 1",
                    params![child_instance_id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("load head pending management queue for {child_instance_id}: {e}"),
                    )
                })?;
            if let Some((msg_id, op_id, from_id, st_raw, defer_raw)) = head {
                return Ok(Some(SubagentBusyReason::PendingManagementQueue {
                    pending_count: pending_count as usize,
                    head_message_id: msg_id,
                    head_operation_id: op_id,
                    initiator_id: from_id,
                    queue_state: QueueItemState::parse(&st_raw).unwrap_or(QueueItemState::Queued),
                    defer_reason: defer_raw.as_deref().and_then(DeliveryDeferReason::parse),
                }));
            }
        }

        if let Some(tqs) =
            load_target_queue_state_in_conn(conn, schema_version, child_instance_id)?
        {
            if let Some(paused_reason) = tqs.paused_reason {
                return Ok(Some(SubagentBusyReason::TargetQueuePaused {
                    paused_reason,
                    paused_item_id: tqs.paused_item_id,
                }));
            }
        }
    }

    Ok(None)
}

/// Load compact queue observability fields for `PersistedAskRecord` (zero screen text).
pub(crate) fn load_ask_queue_summary_in_conn(
    conn: &Connection,
    schema_version: i64,
    ask_id: &str,
    target_instance_id: &str,
) -> Result<AskQueueSummary, PatmatError> {
    if schema_version < 3 {
        return Ok((None, None, None, None));
    }
    let item_row: Option<(String, Option<String>, Option<i64>)> = conn
        .query_row(
            "SELECT state, defer_reason, last_attempt_at FROM delivery_queue WHERE message_id = ?1",
            params![ask_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("load delivery_queue summary {ask_id}: {e}"),
            )
        })?;
    let paused_reason: Option<String> = conn
        .query_row(
            "SELECT paused_reason FROM target_queue_states WHERE target_instance_id = ?1",
            params![target_instance_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("load target_queue_states pause {target_instance_id}: {e}"),
            )
        })?
        .flatten();
    match item_row {
        Some((st, defer_reason, last_attempt_at)) => {
            Ok((Some(st), defer_reason, last_attempt_at, paused_reason))
        }
        None => Ok((None, None, None, paused_reason)),
    }
}

/// Terminate all remaining `queued` (confirmed-not-sent) items for a confirmed-ended or replaced
/// target instance inside an existing `BEGIN IMMEDIATE` transaction (Issue #39 AC4).
///
/// NEVER touches `sending` or `delivery_unknown` rows (those may already have been delivered).
/// Returns all affected `ask_id`s so callers wake any blocked waiters.
pub(crate) fn terminate_queued_items_for_ended_target_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    target_instance_id: &str,
    reason_code: &str,
    answered_ask_ms: i64,
    now_ms: i64,
) -> Result<Vec<String>, PatmatError> {
    if schema_version < 3 {
        return Ok(Vec::new());
    }
    let queued_rows: Vec<(String, String, String, String, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT message_id, operation_id, message_kind, target_host, target_address
                 FROM delivery_queue
                 WHERE target_instance_id = ?1 AND state = 'queued'
                 ORDER BY seq ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select queued items for ended target {target_instance_id}: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![target_instance_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query queued items for ended target {target_instance_id}: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read queued items for ended target {target_instance_id}: {e}"),
            )
        })?
    };

    if queued_rows.is_empty() {
        return Ok(Vec::new());
    }

    let safe_reason = sanitize_persisted_error_message(reason_code);
    let evidence_json = serde_json::json!({
        "receipt": false,
        "target_gone_reason": safe_reason,
    })
    .to_string();
    validate_persisted_evidence_json(&evidence_json)?;
    let failed_expires_at = now_ms.saturating_add(answered_ask_ms);

    let mut affected_asks = Vec::new();
    for (msg_id, op_id, kind, host, target_addr) in queued_rows {
        let clear_body = kind == "tell";
        tx.execute(
            "UPDATE delivery_queue
             SET state = 'ended_target_gone',
                 claim_state = 'confirmed_not_sent',
                 defer_reason = NULL,
                 last_error_code = ?1,
                 last_error_message = 'target instance exited or was replaced before delivery',
                 rendered_envelope = CASE WHEN ?2 THEN '' ELSE rendered_envelope END,
                 updated_at = ?3,
                 finished_at = ?3
             WHERE message_id = ?4 AND state = 'queued'",
            params![safe_reason, clear_body, now_ms, msg_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("terminate queued item {msg_id}: {e}"),
            )
        })?;

        tx.execute(
            "UPDATE deliveries
             SET state = 'failed', host_code = ?1, evidence_json = ?2, finished_at = ?3
             WHERE message_id = ?4 AND state = 'queued'",
            params![safe_reason, evidence_json, now_ms, msg_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("fail delivery for ended target item {msg_id}: {e}"),
            )
        })?;

        let err = PatmatError::new(
            ErrorCode::TargetGone,
            format!(
                "Target {target_addr} exited or was replaced before delivery of {msg_id}; confirmed not delivered."
            ),
        )
        .with_stage("delivery")
        .with_host(host)
        .with_target(&target_addr)
        .with_request_id(&msg_id)
        .with_operation_id(&op_id)
        .with_delivery(DeliveryCertainty::Failed)
        .normalized();
        let err_json = err.to_persisted_json().to_string();
        validate_persisted_outcome_json(&err_json)?;

        tx.execute(
            "UPDATE operations
             SET state = 'failed', request_id = ?1, outcome_json = ?2, updated_at = ?3
             WHERE operation_id = ?4 AND state = 'pending'",
            params![msg_id, err_json, now_ms, op_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("fail operation for ended target item {msg_id}: {e}"),
            )
        })?;

        if kind == "ask" || kind == "send_message" {
            tx.execute(
                "UPDATE asks
                 SET expires_at = ?1
                 WHERE id = ?2 AND NOT EXISTS (SELECT 1 FROM replies WHERE ask_id = ?2)",
                params![failed_expires_at, msg_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("expire undelivered ask for ended target {msg_id}: {e}"),
                )
            })?;
            turns::release_failed_undelivered_turn_in_tx(tx, schema_version, &msg_id)?;
            affected_asks.push(msg_id);
        }
    }

    Ok(affected_asks)
}

/// When a managed turn is explicitly closed (`abandoned`, `interrupted`, `answered`, `refused`,
/// `exited`) while its `delivery_queue` row is STILL `queued` (confirmed never sent to the host),
/// mark that `delivery_queue` row `failed` + `confirmed_not_sent` and fail its `queued` delivery
/// row so a closed/abandoned turn can NEVER later be delivered or block subsequent turns.
pub(crate) fn cancel_queued_delivery_for_closed_turn_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    outcome_code: &str,
    now_ms: i64,
) -> Result<(), PatmatError> {
    if schema_version < 3 {
        return Ok(());
    }
    let safe_reason = sanitize_persisted_error_message(&format!("turn_closed_{outcome_code}"));
    let updated = tx
        .execute(
            "UPDATE delivery_queue
             SET state = 'failed',
                 claim_state = 'confirmed_not_sent',
                 defer_reason = NULL,
                 last_error_code = ?1,
                 last_error_message = 'managed turn closed before queued delivery was sent',
                 updated_at = ?2,
                 finished_at = ?2
             WHERE message_id = ?3 AND state = 'queued'",
            params![safe_reason, now_ms, ask_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("cancel queued delivery for closed turn {ask_id}: {e}"),
            )
        })?;
    if updated > 0 {
        let evidence_json = serde_json::json!({
            "receipt": false,
            "error_code": safe_reason,
        })
        .to_string();
        validate_persisted_evidence_json(&evidence_json)?;
        tx.execute(
            "UPDATE deliveries
             SET state = 'failed', host_code = ?1, evidence_json = ?2, finished_at = ?3
             WHERE message_id = ?4 AND state = 'queued'",
            params![safe_reason, evidence_json, now_ms, ask_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("fail queued delivery row for closed turn {ask_id}: {e}"),
            )
        })?;
    }
    Ok(())
}

/// Extract an allowlisted scalar string field (e.g. `replaced_by` or `cancel_reason`) from
/// `deliveries.evidence_json` without failing on legacy or missing payloads.
pub(crate) fn extract_evidence_str(evidence_json: Option<&str>, key: &str) -> Option<String> {
    let raw = evidence_json?;
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    val.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn load_queue_item_by_message_id_in_conn(
    conn: &Connection,
    message_id: &str,
) -> Result<Option<DeliveryQueueItem>, PatmatError> {
    let sql = format!("SELECT {SELECT_QUEUE_ITEM_COLS} FROM delivery_queue WHERE message_id = ?1");
    conn.query_row(&sql, params![message_id], decode_queue_item_row)
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("load delivery_queue item {message_id}: {e}"),
            )
        })
}

fn load_queue_item_by_operation_id_in_conn(
    conn: &Connection,
    operation_id: &str,
) -> Result<Option<DeliveryQueueItem>, PatmatError> {
    let sql = format!("SELECT {SELECT_QUEUE_ITEM_COLS} FROM delivery_queue WHERE operation_id = ?1");
    conn.query_row(&sql, params![operation_id], decode_queue_item_row)
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("load delivery_queue item for op {operation_id}: {e}"),
            )
        })
}

fn load_item_subject_and_body_in_tx(
    tx: &Connection,
    item: &DeliveryQueueItem,
) -> Result<(Option<String>, String), PatmatError> {
    if matches!(
        item.message_kind,
        QueueMessageKind::Ask | QueueMessageKind::SendMessage
    ) {
        let ask_row: Option<(String, String)> = tx
            .query_row(
                "SELECT subject, body FROM asks WHERE id = ?1",
                params![item.message_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("load ask body for pending slot {}: {e}", item.message_id),
                )
            })?;
        if let Some((subject, body)) = ask_row {
            return Ok((Some(subject), body));
        }
    }
    let body = extract_tell_body_from_envelope(&item.rendered_envelope);
    Ok((item.subject.clone(), body))
}

/// Check whether a desktop management pairing referenced by `auth_scope` is STILL active in
/// `management_clients` (`revoked_at IS NULL` and matching `paired_at` generation when encoded).
///
/// Intentionally does NOT inspect `management_connections.disconnected_at`: disconnecting a client
/// never cancels its already-admitted queued items (Issue #40 AC3; Q14).
///
/// Returns `Ok(None)` when authorized (or non-desktop `auth_scope`), or `Ok(Some(client_id))`
/// when the pairing is missing, revoked, or superseded by a newer pairing generation.
fn check_management_auth_active_in_tx(
    tx: &Transaction<'_>,
    auth_scope: &str,
) -> Result<Option<String>, PatmatError> {
    let Some((client_id, expected_paired_at)) = parse_management_client_auth_scope(auth_scope)
    else {
        return Ok(None);
    };
    let row: Option<(i64, Option<i64>)> = tx
        .query_row(
            "SELECT paired_at, revoked_at FROM management_clients WHERE client_id = ?1",
            params![client_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check management auth for {client_id}: {e}"),
            )
        })?;
    match row {
        Some((paired_at, None)) if expected_paired_at.is_none_or(|exp| exp == paired_at) => {
            Ok(None)
        }
        _ => Ok(Some(client_id.to_string())),
    }
}

enum QueueCancelMode<'a> {
    Replaced {
        new_message_id: &'a str,
    },
    CancelledByUser {
        reason: &'a str,
        actor_id: &'a str,
    },
    CancelledByRevocation {
        client_id: &'a str,
    },
}

/// Atomically transition ONE `state = 'queued'` row to `replaced` or `cancelled`, updating
/// `delivery_queue`, `deliveries`, `operations`, `asks.expires_at`, and undelivered
/// `managed_turns` inside the caller's `BEGIN IMMEDIATE` transaction.
fn transition_queued_item_terminal_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    item: &DeliveryQueueItem,
    mode: QueueCancelMode<'_>,
    answered_ask_ms: i64,
    now_ms: i64,
) -> Result<bool, PatmatError> {
    if schema_version < 3 {
        return Ok(false);
    }

    let (
        new_state,
        host_code,
        last_error_message,
        evidence_json,
        op_err_code,
        op_err_msg,
    ) = match mode {
        QueueCancelMode::Replaced { new_message_id } => {
            let safe_new = sanitize_persisted_error_message(new_message_id);
            let ev = serde_json::json!({
                "receipt": false,
                "queue_state": "replaced",
                "error_code": "replaced",
                "replaced_by": safe_new,
            })
            .to_string();
            (
                QueueItemState::Replaced.as_str(),
                "replaced",
                format!("replaced before delivery by {new_message_id}"),
                ev,
                ErrorCode::Replaced,
                format!(
                    "Queued {} {} to {} was replaced before delivery by {}; confirmed not delivered.",
                    item.message_kind.as_str(),
                    item.message_id,
                    item.target_address,
                    new_message_id,
                ),
            )
        }
        QueueCancelMode::CancelledByUser { reason, actor_id } => {
            let safe_reason = sanitize_persisted_error_message(reason);
            let safe_actor = sanitize_persisted_error_message(actor_id);
            let ev = serde_json::json!({
                "receipt": false,
                "queue_state": "cancelled",
                "error_code": "cancelled",
                "cancel_reason": safe_reason,
                "cancelled_by": safe_actor,
            })
            .to_string();
            (
                QueueItemState::Cancelled.as_str(),
                "cancelled",
                format!("cancelled before delivery ({reason})"),
                ev,
                ErrorCode::Cancelled,
                format!(
                    "Queued {} {} to {} was cancelled before delivery ({reason}); confirmed not delivered.",
                    item.message_kind.as_str(),
                    item.message_id,
                    item.target_address,
                ),
            )
        }
        QueueCancelMode::CancelledByRevocation { client_id } => {
            let safe_cid = sanitize_persisted_error_message(client_id);
            let ev = serde_json::json!({
                "receipt": false,
                "queue_state": "cancelled",
                "error_code": "credential_revoked",
                "cancel_reason": "credential_revoked",
                "revoked_client_id": safe_cid,
            })
            .to_string();
            (
                QueueItemState::Cancelled.as_str(),
                "credential_revoked",
                format!("cancelled before delivery: management authorization for {client_id} was revoked"),
                ev,
                ErrorCode::Cancelled,
                format!(
                    "Queued {} {} to {} was cancelled before delivery because management authorization for {client_id} was revoked; confirmed not delivered.",
                    item.message_kind.as_str(),
                    item.message_id,
                    item.target_address,
                ),
            )
        }
    };

    validate_persisted_evidence_json(&evidence_json)?;
    let clean_msg = sanitize_persisted_error_message(&last_error_message);
    let clear_body = item.message_kind == QueueMessageKind::Tell;

    let changed = tx
        .execute(
            "UPDATE delivery_queue
             SET state = ?1,
                 claim_state = 'confirmed_not_sent',
                 defer_reason = NULL,
                 last_error_code = ?2,
                 last_error_message = ?3,
                 rendered_envelope = CASE WHEN ?4 THEN '' ELSE rendered_envelope END,
                 updated_at = ?5,
                 finished_at = ?5
             WHERE message_id = ?6 AND state = 'queued'",
            params![
                new_state,
                host_code,
                clean_msg,
                clear_body,
                now_ms,
                item.message_id,
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("transition queued item {} to {new_state}: {e}", item.message_id),
            )
        })?;
    if changed != 1 {
        return Ok(false);
    }

    tx.execute(
        "UPDATE deliveries
         SET state = 'failed', host_code = ?1, evidence_json = ?2, finished_at = ?3
         WHERE message_id = ?4 AND state = 'queued'",
        params![host_code, evidence_json, now_ms, item.message_id],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("update delivery for {new_state} item {}: {e}", item.message_id),
        )
    })?;

    let op_err = PatmatError::new(op_err_code, op_err_msg)
        .with_stage("delivery")
        .with_host(item.target_host.as_str())
        .with_target(&item.target_address)
        .with_request_id(&item.message_id)
        .with_operation_id(&item.operation_id)
        .with_delivery(DeliveryCertainty::Failed)
        .normalized();
    let op_err_json = op_err.to_persisted_json().to_string();
    validate_persisted_outcome_json(&op_err_json)?;

    tx.execute(
        "UPDATE operations
         SET state = 'failed', request_id = ?1, outcome_json = ?2, updated_at = ?3
         WHERE operation_id = ?4 AND state = 'pending'",
        params![item.message_id, op_err_json, now_ms, item.operation_id],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("update operation for {new_state} item {}: {e}", item.message_id),
        )
    })?;

    if matches!(
        item.message_kind,
        QueueMessageKind::Ask | QueueMessageKind::SendMessage
    ) {
        let failed_expires_at = now_ms.saturating_add(answered_ask_ms);
        tx.execute(
            "UPDATE asks
             SET expires_at = ?1
             WHERE id = ?2 AND NOT EXISTS (SELECT 1 FROM replies WHERE ask_id = ?2)",
            params![failed_expires_at, item.message_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("expire {new_state} ask {}: {e}", item.message_id),
            )
        })?;
        turns::release_failed_undelivered_turn_in_tx(tx, schema_version, &item.message_id)?;
    }

    Ok(true)
}

fn load_and_classify_non_cancellable_in_tx(
    tx: &Connection,
    schema_version: i64,
    item: &DeliveryQueueItem,
    is_management_caller: bool,
    is_parent_target: bool,
    is_replace_attempt: bool,
) -> Result<PatmatError, PatmatError> {
    let has_reply: bool = if matches!(
        item.message_kind,
        QueueMessageKind::Ask | QueueMessageKind::SendMessage
    ) {
        tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM replies WHERE ask_id = ?1)",
            params![item.message_id],
            |r| r.get(0),
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check reply for {}: {e}", item.message_id),
            )
        })?
    } else {
        false
    };

    let (_, turn_state, _) =
        turns::load_managed_turn_summary_in_conn(tx, schema_version, &item.message_id)?;

    let evidence_json: Option<String> = tx
        .query_row(
            "SELECT evidence_json FROM deliveries WHERE message_id = ?1",
            params![item.message_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("load delivery evidence for {}: {e}", item.message_id),
            )
        })?
        .flatten();
    let replaced_by = extract_evidence_str(evidence_json.as_deref(), "replaced_by");
    let cancel_reason = extract_evidence_str(evidence_json.as_deref(), "cancel_reason")
        .or_else(|| item.last_error_code.clone());

    Ok(classify_non_cancellable_state(&CancelRejectionContext {
        message_id: &item.message_id,
        operation_id: &item.operation_id,
        target_host: item.target_host,
        target_address: &item.target_address,
        state: item.state,
        claim_state: item.claim_state,
        has_reply,
        turn_state,
        is_management_caller,
        is_parent_target,
        is_replace_attempt,
        replaced_by: replaced_by.as_deref(),
        cancel_reason: cancel_reason.as_deref(),
    }))
}

/// Inspect and enforce the ordinary sender -> target shared pending slot inside Transaction A
/// (`BEGIN IMMEDIATE`) across `ask` and `tell` (Issue #40 AC1/AC2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_and_prepare_ordinary_slot_in_tx(
    tx: &Connection,
    schema_version: i64,
    from_instance_id: &str,
    target_instance_id: &str,
    target_address: &str,
    target_host: HostKind,
    policy: PendingSlotPolicy<'_>,
    is_parent_target: bool,
    now_ms: i64,
) -> Result<OrdinarySlotCheck, PatmatError> {
    if schema_version < 3 || !policy.enforce_ordinary_slot {
        return Ok(OrdinarySlotCheck::Proceed);
    }

    let replace_requested = policy.replace || policy.replace_id.is_some();

    if let Some(explicit_id) = policy.replace_id {
        if let Some(item) = load_queue_item_by_message_id_in_conn(tx, explicit_id)? {
            if !is_ordinary_shared_slot_item(&item.from_type, item.origin_class, item.message_kind)
                || item.from_id != from_instance_id
            {
                return Err(PatmatError::new(
                    ErrorCode::NotAuthorized,
                    format!(
                        "ordinary agent cannot replace {explicit_id}; you can only replace your own pending message."
                    ),
                )
                .with_stage("auth")
                .with_host(target_host.as_str())
                .with_request_id(explicit_id));
            }
            if item.target_instance_id != target_instance_id {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "pending item {explicit_id} targets {} rather than {target_address}; pass the matching target or cancel it first.",
                        item.target_address
                    ),
                )
                .with_stage("admission")
                .with_host(target_host.as_str())
                .with_target(target_address)
                .with_request_id(explicit_id));
            }
            if item.state != QueueItemState::Queued {
                return Err(load_and_classify_non_cancellable_in_tx(
                    tx,
                    schema_version,
                    &item,
                    false,
                    is_parent_target,
                    true,
                )?);
            }
            return Ok(OrdinarySlotCheck::Replace(Box::new(item)));
        }
        return Err(classify_missing_or_legacy_for_cancel_in_tx(
            tx,
            schema_version,
            explicit_id,
            CancelAuthority::OrdinaryAgent { from_instance_id },
            true,
        )?);
    }

    // Look for an existing unstarted `queued` ordinary item from this sender to this target.
    let queued_sql = format!(
        "SELECT {SELECT_QUEUE_ITEM_COLS}
         FROM delivery_queue
         WHERE from_type = 'agent'
           AND from_id = ?1
           AND target_instance_id = ?2
           AND origin_class IN ('peer', 'parent')
           AND message_kind IN ('ask', 'tell')
           AND state = 'queued'
         ORDER BY seq ASC
         LIMIT 1"
    );
    let existing_queued: Option<DeliveryQueueItem> = tx
        .query_row(
            &queued_sql,
            params![from_instance_id, target_instance_id],
            decode_queue_item_row,
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("query ordinary pending slot for {from_instance_id} -> {target_instance_id}: {e}"),
            )
        })?;

    if let Some(item) = existing_queued {
        if replace_requested {
            return Ok(OrdinarySlotCheck::Replace(Box::new(item)));
        }
        let (subject, body) = load_item_subject_and_body_in_tx(tx, &item)?;
        let waited_ms = now_ms.saturating_sub(item.created_at).max(0);
        return Ok(OrdinarySlotCheck::Occupied(ExistingPendingSlot {
            message_id: item.message_id,
            operation_id: item.operation_id,
            message_kind: item.message_kind,
            target_instance_id: item.target_instance_id,
            target_address: item.target_address,
            subject,
            body,
            created_at: item.created_at,
            waited_ms,
            defer_reason: item.defer_reason,
        }));
    }

    if replace_requested {
        // Explicit `--replace` when nothing is `queued`: check the most recent ordinary item from
        // this sender to this target so races against `start-sending` or `cancel` produce the
        // exact truthful state (`CannotCancel` + interrupt guidance when running) and NEVER admit
        // a duplicate second message.
        let recent_sql = format!(
            "SELECT {SELECT_QUEUE_ITEM_COLS}
             FROM delivery_queue
             WHERE from_type = 'agent'
               AND from_id = ?1
               AND target_instance_id = ?2
               AND origin_class IN ('peer', 'parent')
               AND message_kind IN ('ask', 'tell')
             ORDER BY seq DESC
             LIMIT 1"
        );
        let recent: Option<DeliveryQueueItem> = tx
            .query_row(
                &recent_sql,
                params![from_instance_id, target_instance_id],
                decode_queue_item_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query recent ordinary item for replace: {e}"),
                )
            })?;
        if let Some(item) = recent {
            return Err(load_and_classify_non_cancellable_in_tx(
                tx,
                schema_version,
                &item,
                false,
                is_parent_target,
                true,
            )?);
        }
        return Err(PatmatError::new(
            ErrorCode::CannotCancel,
            format!(
                "No pending queued message to {target_address} to replace; resend without --replace to submit a new message."
            ),
        )
        .with_stage("state")
        .with_host(target_host.as_str())
        .with_target(target_address)
        .with_delivery(DeliveryCertainty::Failed)
        .with_retry_safe(false)
        .with_next_step("Resend without --replace to send a new message.")
        .normalized());
    }

    Ok(OrdinarySlotCheck::Proceed)
}

/// Atomically mark an unstarted ordinary pending item as `replaced` by `new_message_id` inside
/// Transaction A (`BEGIN IMMEDIATE`).
pub(crate) fn mark_queue_item_replaced_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    old_item: &DeliveryQueueItem,
    new_message_id: &str,
    answered_ask_ms: i64,
    now_ms: i64,
) -> Result<(), PatmatError> {
    let changed = transition_queued_item_terminal_in_tx(
        tx,
        schema_version,
        old_item,
        QueueCancelMode::Replaced { new_message_id },
        answered_ask_ms,
        now_ms,
    )?;
    if !changed {
        return Err(PatmatError::new(
            ErrorCode::CannotCancel,
            format!(
                "Pending item {} is no longer queued and could not be replaced.",
                old_item.message_id
            ),
        )
        .with_stage("state")
        .with_host(old_item.target_host.as_str())
        .with_target(&old_item.target_address)
        .with_request_id(&old_item.message_id)
        .with_operation_id(&old_item.operation_id)
        .with_retry_safe(false)
        .normalized());
    }
    Ok(())
}

/// Atomically cancel ONLY the unstarted `queued` management items belonging to `client_id` inside
/// `revoke_management_client_coordinated_inner`'s `BEGIN IMMEDIATE` transaction (Issue #40 AC3/AC4).
///
/// NEVER touches `sending`, `delivered`, `delivery_unknown`, or other senders'/clients' items.
/// Returns `(cancelled_message_ids, deduplicated_affected_target_instance_ids)`.
pub(crate) fn cancel_queued_items_for_revoked_client_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    client_id: &str,
    answered_ask_ms: i64,
    now_ms: i64,
) -> Result<(Vec<String>, Vec<String>), PatmatError> {
    if schema_version < 3 {
        return Ok((Vec::new(), Vec::new()));
    }
    let queued_mgmt_items: Vec<DeliveryQueueItem> = {
        let sql = format!(
            "SELECT {SELECT_QUEUE_ITEM_COLS}
             FROM delivery_queue
             WHERE state = 'queued' AND origin_class = 'management'
             ORDER BY seq ASC"
        );
        let mut stmt = tx.prepare(&sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare queued management items for revoke {client_id}: {e}"),
            )
        })?;
        let rows = stmt
            .query_map([], decode_queue_item_row)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query queued management items for revoke {client_id}: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read queued management items for revoke {client_id}: {e}"),
            )
        })?
    };

    let mut cancelled_ids = Vec::new();
    let mut affected_targets = Vec::new();
    for item in queued_mgmt_items {
        if !auth_scope_belongs_to_management_client(&item.auth_scope, client_id) {
            continue;
        }
        if transition_queued_item_terminal_in_tx(
            tx,
            schema_version,
            &item,
            QueueCancelMode::CancelledByRevocation { client_id },
            answered_ask_ms,
            now_ms,
        )? {
            cancelled_ids.push(item.message_id);
            if !affected_targets.contains(&item.target_instance_id) {
                affected_targets.push(item.target_instance_id);
            }
        }
    }
    Ok((cancelled_ids, affected_targets))
}

fn classify_missing_or_legacy_for_cancel_in_tx(
    tx: &Connection,
    schema_version: i64,
    id: &str,
    authority: CancelAuthority<'_>,
    is_replace_attempt: bool,
) -> Result<PatmatError, PatmatError> {
    let is_mgmt = matches!(authority, CancelAuthority::ManagementFull { .. });
    // Check `asks` (pre-v3 or already persisted without queue row).
    type LegacyAskRow = (
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
    );
    let ask_row: Option<LegacyAskRow> = tx
        .query_row(
            "SELECT a.operation_id, a.from_type, a.from_id, a.to_instance_id, a.to_address,
                    ws.host, d.state
             FROM asks a
             JOIN workspace_sessions ws ON ws.session_id = a.to_session_id
             LEFT JOIN deliveries d ON d.message_id = a.id
             WHERE a.id = ?1",
            params![id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("lookup ask for cancel classification {id}: {e}"),
            )
        })?;
    if let Some((op_id, from_type, from_id, to_inst, to_addr, host_raw, del_state)) = ask_row {
        if let CancelAuthority::OrdinaryAgent { from_instance_id } = authority {
            if from_type != "agent" || from_id != from_instance_id {
                return Err(PatmatError::new(
                    ErrorCode::NotAuthorized,
                    format!(
                        "ordinary agent cannot {} {id}; you can only {} your own pending messages.",
                        if is_replace_attempt { "replace" } else { "cancel" },
                        if is_replace_attempt { "replace" } else { "cancel" },
                    ),
                )
                .with_stage("auth")
                .with_request_id(id));
            }
        }
        let target_host = if host_raw == "hc" {
            HostKind::Hc
        } else {
            HostKind::Herdr
        };
        let has_reply: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replies WHERE ask_id = ?1)",
                params![id],
                |r| r.get(0),
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("check ask reply {id}: {e}")))?;
        let (_, turn_state, _) = turns::load_managed_turn_summary_in_conn(tx, schema_version, id)?;
        let is_parent_target = match authority {
            CancelAuthority::OrdinaryAgent { from_instance_id } => tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM spawn_relations WHERE child_instance_id = ?1 AND parent_instance_id = ?2 AND ended_at IS NULL)",
                    params![to_inst, from_instance_id],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap_or(false),
            CancelAuthority::ManagementFull { .. } => false,
        };
        let (q_state, c_state) = match del_state.as_deref() {
            Some("sending") => (QueueItemState::Sending, SendClaimState::Claimed),
            Some("delivered") => (QueueItemState::Delivered, SendClaimState::Sent),
            Some("failed") => (QueueItemState::Failed, SendClaimState::ConfirmedNotSent),
            _ => (QueueItemState::DeliveryUnknown, SendClaimState::UncertainSent),
        };
        return Ok(classify_non_cancellable_state(&CancelRejectionContext {
            message_id: id,
            operation_id: &op_id,
            target_host,
            target_address: &to_addr,
            state: q_state,
            claim_state: c_state,
            has_reply,
            turn_state,
            is_management_caller: is_mgmt,
            is_parent_target,
            is_replace_attempt,
            replaced_by: None,
            cancel_reason: None,
        }));
    }

    // Check `notices`.
    let notice_row: Option<(String, String, Option<String>)> = tx
        .query_row(
            "SELECT n.operation_id, n.from_instance_id, d.state
             FROM notices n
             LEFT JOIN deliveries d ON d.message_id = n.id
             WHERE n.id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("lookup notice for cancel classification {id}: {e}"),
            )
        })?;
    if let Some((op_id, from_inst, del_state)) = notice_row {
        if let CancelAuthority::OrdinaryAgent { from_instance_id } = authority {
            if from_inst != from_instance_id {
                return Err(PatmatError::new(
                    ErrorCode::NotAuthorized,
                    format!(
                        "ordinary agent cannot {} {id}; you can only {} your own pending messages.",
                        if is_replace_attempt { "replace" } else { "cancel" },
                        if is_replace_attempt { "replace" } else { "cancel" },
                    ),
                )
                .with_stage("auth")
                .with_request_id(id));
            }
        }
        let (q_state, c_state) = match del_state.as_deref() {
            Some("sending") => (QueueItemState::Sending, SendClaimState::Claimed),
            Some("delivered") => (QueueItemState::Delivered, SendClaimState::Sent),
            Some("failed") => (QueueItemState::Failed, SendClaimState::ConfirmedNotSent),
            _ => (QueueItemState::DeliveryUnknown, SendClaimState::UncertainSent),
        };
        return Ok(classify_non_cancellable_state(&CancelRejectionContext {
            message_id: id,
            operation_id: &op_id,
            target_host: HostKind::Herdr,
            target_address: "target",
            state: q_state,
            claim_state: c_state,
            has_reply: false,
            turn_state: None,
            is_management_caller: is_mgmt,
            is_parent_target: false,
            is_replace_attempt,
            replaced_by: None,
            cancel_reason: None,
        }));
    }

    let has_tombstone: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM expired_tombstones WHERE id = ?1)",
            params![id],
            |r| r.get(0),
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("check tombstone {id}: {e}")))?;
    if has_tombstone {
        return Ok(PatmatError::new(
            ErrorCode::RequestExpired,
            format!("task {id} has expired."),
        )
        .with_stage("request")
        .with_request_id(id));
    }
    if is_legacy_ask_id(id) {
        return Ok(PatmatError::new(
            ErrorCode::LegacyUnlinked,
            format!("task {id} has no durable queue record (legacy id)."),
        )
        .with_stage("request")
        .with_request_id(id));
    }
    Ok(PatmatError::new(
        ErrorCode::UnknownId,
        format!("task {id} has no durable queue or request record."),
    )
    .with_stage("request")
    .with_request_id(id))
}

/// Crash-safe startup recovery for schema v3 `delivery_queue` rows inside `recover_interrupted_on_startup`:
/// - `state = 'sending'` (crash AFTER send claim, BEFORE Tx C):
///   transitions to `delivery_unknown` (`claim_state = 'uncertain_sent'`), updates `deliveries` &
///   `operations` to `'unknown'`, AND pauses ONLY that target in `target_queue_states`.
/// - `state = 'queued'` whose management authorization was revoked/superseded:
///   cancelled atomically (`credential_revoked`) so revoked items NEVER survive restart.
/// - remaining `state = 'queued'` (crash BEFORE send claim):
///   preserved as `queued` (`claim_state = 'confirmed_not_sent'`,
///   `defer_reason = COALESCE(defer_reason, 'recovered_unsent')`), keeping `deliveries = 'queued'`
///   and `operations = 'pending'` so definite-not-sent items remain distinguishable from uncertain
///   sends and can resume cleanly on unpaused targets.
pub(crate) fn recover_queue_on_startup_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    answered_ask_ms: i64,
    now_ms: i64,
) -> Result<QueueCrashRecoveryReport, PatmatError> {
    if schema_version < 3 {
        return Ok(QueueCrashRecoveryReport::default());
    }

    let sending_rows: Vec<(String, String, String, String, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT message_id, operation_id, target_instance_id, target_host, target_session_id
                 FROM delivery_queue
                 WHERE state = 'sending'
                 ORDER BY seq ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select sending queue rows on startup: {e}"),
                )
            })?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query sending queue rows on startup: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read sending queue rows on startup: {e}"),
            )
        })?
    };

    let mut report = QueueCrashRecoveryReport::default();
    for (msg_id, op_id, target_inst, target_host, target_sess) in sending_rows {
        tx.execute(
            "UPDATE delivery_queue
             SET state = 'delivery_unknown',
                 claim_state = 'uncertain_sent',
                 defer_reason = NULL,
                 last_error_code = 'interrupted_during_send',
                 last_error_message = 'daemon restarted after send claim before delivery outcome was persisted',
                 updated_at = ?1,
                 finished_at = ?1
             WHERE message_id = ?2 AND state = 'sending'",
            params![now_ms, msg_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("recover sending queue item {msg_id}: {e}"),
            )
        })?;

        tx.execute(
            "UPDATE deliveries
             SET state = 'unknown', host_code = 'interrupted_during_send', finished_at = ?1
             WHERE message_id = ?2 AND state = 'sending'",
            params![now_ms, msg_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("recover sending delivery {msg_id}: {e}"),
            )
        })?;

        tx.execute(
            "UPDATE operations SET state = 'unknown', updated_at = ?1
             WHERE operation_id = ?2 AND state = 'pending'",
            params![now_ms, op_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("recover sending op {op_id}: {e}"),
            )
        })?;

        if !report.paused_targets.contains(&target_inst) {
            upsert_target_paused_in_tx(
                tx,
                &target_inst,
                &target_host,
                &target_sess,
                "delivery_unknown",
                &msg_id,
                Some("interrupted_during_send"),
                now_ms,
            )?;
            report.paused_targets.push(target_inst);
        }
        report.paused_unknown += 1;
    }

    // Defense-in-depth (#40 AC3/AC4): cancel any remaining `queued` management item whose
    // desktop pairing was revoked or superseded before restart (never touching terminal rows).
    let queued_mgmt_items: Vec<DeliveryQueueItem> = {
        let sql = format!(
            "SELECT {SELECT_QUEUE_ITEM_COLS}
             FROM delivery_queue
             WHERE state = 'queued' AND origin_class = 'management'
             ORDER BY seq ASC"
        );
        let mut stmt = tx.prepare(&sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare queued management check on startup: {e}"),
            )
        })?;
        let rows = stmt
            .query_map([], decode_queue_item_row)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query queued management check on startup: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read queued management check on startup: {e}"),
            )
        })?
    };
    for item in queued_mgmt_items {
        if let Some(revoked_client_id) = check_management_auth_active_in_tx(tx, &item.auth_scope)? {
            transition_queued_item_terminal_in_tx(
                tx,
                schema_version,
                &item,
                QueueCancelMode::CancelledByRevocation {
                    client_id: &revoked_client_id,
                },
                answered_ask_ms,
                now_ms,
            )?;
        }
    }

    report.recovered_unsent = tx
        .execute(
            "UPDATE delivery_queue
             SET claim_state = 'confirmed_not_sent',
                 defer_reason = COALESCE(defer_reason, 'recovered_unsent'),
                 updated_at = ?1
             WHERE state = 'queued'",
            params![now_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("mark queued items confirmed_not_sent on startup: {e}"),
            )
        })?;

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn upsert_target_paused_in_tx(
    tx: &Transaction<'_>,
    target_instance_id: &str,
    target_host: &str,
    target_session_id: &str,
    paused_reason: &str,
    paused_item_id: &str,
    error_code: Option<&str>,
    now_ms: i64,
) -> Result<(), PatmatError> {
    tx.execute(
        "INSERT INTO target_queue_states (
            target_instance_id, target_host, target_session_id,
            paused_reason, paused_item_id, paused_at,
            unreachable_reason, last_attempt_at, last_error_code, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?6, ?7, ?6)
         ON CONFLICT(target_instance_id) DO UPDATE SET
            paused_reason = excluded.paused_reason,
            paused_item_id = excluded.paused_item_id,
            paused_at = excluded.paused_at,
            last_attempt_at = excluded.last_attempt_at,
            last_error_code = excluded.last_error_code,
            updated_at = excluded.updated_at",
        params![
            target_instance_id,
            target_host,
            target_session_id,
            paused_reason,
            paused_item_id,
            now_ms,
            error_code,
        ],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("upsert paused target_queue_state {target_instance_id}: {e}"),
        )
    })?;
    Ok(())
}

impl Store {
    /// Fast read-only preflight before acquiring the per-target delivery mutex for explicit
    /// `--replace` / `--replace-id`: if the targeted item is already `sending`, `delivery_unknown`,
    /// `delivered`, or otherwise non-queued, fail immediately with the truthful `CannotCancel`
    /// error instead of blocking behind an in-flight host delivery call (#40 AC2).
    #[allow(clippy::too_many_arguments)]
    pub fn preflight_ordinary_replace(
        &self,
        from_instance_id: &str,
        target_instance_id: &str,
        target_address: &str,
        target_host: HostKind,
        policy: PendingSlotPolicy<'_>,
        is_parent_target: bool,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        if !(policy.replace || policy.replace_id.is_some()) {
            return Ok(());
        }
        check_and_prepare_ordinary_slot_in_tx(
            &self.conn,
            self.schema_version,
            from_instance_id,
            target_instance_id,
            target_address,
            target_host,
            policy,
            is_parent_target,
            now_ms,
        )?;
        Ok(())
    }

    /// Load one durable queue item by `message_id`.
    pub fn get_queue_item(
        &self,
        message_id: &str,
    ) -> Result<Option<DeliveryQueueItem>, PatmatError> {
        if self.schema_version < 3 {
            return Ok(None);
        }
        let sql = format!("SELECT {SELECT_QUEUE_ITEM_COLS} FROM delivery_queue WHERE message_id = ?1");
        self.conn
            .query_row(&sql, params![message_id], decode_queue_item_row)
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("load delivery_queue item {message_id}: {e}"),
                )
            })
    }

    /// List all pending (`queued` or `sending`) items for a target instance in strict FIFO order.
    pub fn list_pending_queue_items_for_target(
        &self,
        target_instance_id: &str,
    ) -> Result<Vec<DeliveryQueueItem>, PatmatError> {
        if self.schema_version < 3 {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT {SELECT_QUEUE_ITEM_COLS}
             FROM delivery_queue
             WHERE target_instance_id = ?1 AND state IN ('queued', 'sending')
             ORDER BY seq ASC"
        );
        let mut stmt = self.conn.prepare(&sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare pending queue items for {target_instance_id}: {e}"),
            )
        })?;
        let rows = stmt
            .query_map(params![target_instance_id], decode_queue_item_row)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query pending queue items for {target_instance_id}: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read pending queue items for {target_instance_id}: {e}"),
            )
        })
    }

    /// Return the earliest `queued` item for `target_instance_id` (if any).
    pub fn peek_head_queued_item(
        &self,
        target_instance_id: &str,
    ) -> Result<Option<DeliveryQueueItem>, PatmatError> {
        if self.schema_version < 3 {
            return Ok(None);
        }
        let sql = format!(
            "SELECT {SELECT_QUEUE_ITEM_COLS}
             FROM delivery_queue
             WHERE target_instance_id = ?1 AND state = 'queued'
             ORDER BY seq ASC
             LIMIT 1"
        );
        self.conn
            .query_row(&sql, params![target_instance_id], decode_queue_item_row)
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("peek head queued item for {target_instance_id}: {e}"),
                )
            })
    }

    /// List distinct live, unpaused `target_instance_id`s that currently have `queued` items.
    pub fn list_resumable_queued_targets(&self) -> Result<Vec<String>, PatmatError> {
        if self.schema_version < 3 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT DISTINCT dq.target_instance_id
                 FROM delivery_queue dq
                 JOIN instances i ON i.instance_id = dq.target_instance_id
                 LEFT JOIN target_queue_states tqs ON tqs.target_instance_id = dq.target_instance_id
                 WHERE dq.state = 'queued'
                   AND i.ended_at IS NULL
                   AND (tqs.paused_reason IS NULL)",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare resumable queued targets: {e}"),
                )
            })?;
        let rows = stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query resumable queued targets: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read resumable queued targets: {e}"),
            )
        })
    }

    /// Load per-target queue pause/reachability state.
    pub fn get_target_queue_state(
        &self,
        target_instance_id: &str,
    ) -> Result<Option<TargetQueueState>, PatmatError> {
        load_target_queue_state_in_conn(&self.conn, self.schema_version, target_instance_id)
    }

    /// Check whether a sub-agent is busy (open turn, pending management queue, or paused target).
    pub fn check_subagent_busy(
        &self,
        child_instance_id: &str,
    ) -> Result<Option<SubagentBusyReason>, PatmatError> {
        check_subagent_busy_in_conn(&self.conn, self.schema_version, child_instance_id)
    }

    /// Atomically claim send right in SQLite (`state: queued -> sending`, `claim_state = claimed`)
    /// BEFORE invoking the host (Issue #39 AC1; ADR 0008).
    ///
    /// Guarantees:
    /// - Target instance is still live (`ended_at IS NULL`); otherwise terminates queued items.
    /// - Target queue is NOT paused (`target_queue_states.paused_reason IS NULL`).
    /// - `message_id` is strictly the head (`MIN(seq)`) pending item for this target.
    /// - For sub-agents, enforces single open managed turn and opens the turn atomically for
    ///   queued management items (`ask` / `send_message`) when no turn is currently open.
    /// - Claims any pending `first_prompt_prefix` atomically alongside the delivery claim.
    pub fn claim_queue_item_sending(
        &mut self,
        message_id: &str,
        now_ms: i64,
    ) -> Result<QueueClaimResult, PatmatError> {
        if self.schema_version < 3 {
            return Ok(QueueClaimResult::NotQueued);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("claim_queue_item_sending tx: {e}"),
                )
            })?;

        let sql = format!("SELECT {SELECT_QUEUE_ITEM_COLS} FROM delivery_queue WHERE message_id = ?1");
        let Some(mut item) = tx
            .query_row(&sql, params![message_id], decode_queue_item_row)
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("load queue item for claim {message_id}: {e}"),
                )
            })?
        else {
            return Ok(QueueClaimResult::NotQueued);
        };

        if item.state != QueueItemState::Queued {
            return Ok(QueueClaimResult::NotQueued);
        }

        // 1. Verify target instance is still live (`ended_at IS NULL`).
        let ended_at: Option<Option<i64>> = tx
            .query_row(
                "SELECT ended_at FROM instances WHERE instance_id = ?1",
                params![item.target_instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check target live in claim {message_id}: {e}"),
                )
            })?;
        if !matches!(ended_at, Some(None)) {
            let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
            let ended_ask_ids = terminate_queued_items_for_ended_target_in_tx(
                &tx,
                self.schema_version,
                &item.target_instance_id,
                "target_gone",
                answered_ms,
                now_ms,
            )?;
            tx.commit().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("commit ended target cleanup in claim: {e}"),
                )
            })?;
            return Ok(QueueClaimResult::TargetEnded { ended_ask_ids });
        }

        // 1b. (#40 AC3/AC4) For desktop management items, re-verify inside `BEGIN IMMEDIATE` that
        //     the exact pairing authorization (`revoked_at IS NULL` + matching `paired_at`) is
        //     still active BEFORE acquiring send claim. Disconnecting does NOT cancel; only
        //     revocation or re-pair generation superseding cancels and blocks send claim.
        if item.origin_class == QueueOriginClass::Management {
            if let Some(revoked_client_id) =
                check_management_auth_active_in_tx(&tx, &item.auth_scope)?
            {
                let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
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
                tx.commit().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("commit revoked management cancel in claim: {e}"),
                    )
                })?;
                return Ok(QueueClaimResult::AuthRevoked {
                    message_id: item.message_id,
                    client_id: revoked_client_id,
                });
            }
        }

        // 2. Check per-target pause state (e.g. `delivery_unknown`).
        if let Some(tqs) =
            load_target_queue_state_in_conn(&tx, self.schema_version, &item.target_instance_id)?
        {
            if tqs.paused_reason.is_some() {
                return Ok(QueueClaimResult::TargetPaused(tqs));
            }
        }

        // 3. Enforce strict FIFO per target: `message_id` must be the head pending row (`MIN(seq)`).
        let head_id: Option<String> = tx
            .query_row(
                "SELECT message_id FROM delivery_queue
                 WHERE target_instance_id = ?1 AND state IN ('queued', 'sending')
                 ORDER BY seq ASC
                 LIMIT 1",
                params![item.target_instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check queue head for {}: {e}", item.target_instance_id),
                )
            })?;
        if head_id.as_deref() != Some(message_id) {
            return Ok(QueueClaimResult::NotHead);
        }

        // 4. For sub-agents, enforce single active managed turn & lazily open turn for queued
        //    management tasks (`ask` / `send_message`) when no open turn exists.
        let mut opened_turn: Option<turns::ManagedTurnRecord> = None;
        let target_parent: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT parent_instance_id, ended_at FROM spawn_relations WHERE child_instance_id = ?1",
                params![item.target_instance_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check subagent spawn_relation in claim: {e}"),
                )
            })?;
        if let Some((parent_id, rel_ended)) = target_parent {
            if rel_ended.is_some() {
                let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
                let ended_ask_ids = terminate_queued_items_for_ended_target_in_tx(
                    &tx,
                    self.schema_version,
                    &item.target_instance_id,
                    "stale_instance",
                    answered_ms,
                    now_ms,
                )?;
                tx.commit().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("commit ended subagent cleanup in claim: {e}"),
                    )
                })?;
                return Ok(QueueClaimResult::TargetEnded { ended_ask_ids });
            }
            let open_turn: Option<(String, i64, String, String, String)> = tx
                .query_row(
                    "SELECT mt.ask_id, mt.turn, mt.state, a.from_type, a.from_id
                     FROM managed_turns mt
                     JOIN asks a ON a.id = mt.ask_id
                     WHERE mt.child_instance_id = ?1 AND mt.state != 'closed'
                     LIMIT 1",
                    params![item.target_instance_id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("check subagent open turn in claim: {e}"),
                    )
                })?;
            match open_turn {
                Some((open_ask_id, turn_no, st_raw, from_type, from_id))
                    if open_ask_id != item.message_id =>
                {
                    return Ok(QueueClaimResult::TurnBusy(SubagentBusyReason::OpenTurn {
                        ask_id: open_ask_id,
                        turn: turn_no,
                        turn_state: ManagedTurnState::parse(&st_raw)
                            .unwrap_or(ManagedTurnState::Active),
                        initiator_type: from_type,
                        initiator_id: from_id,
                    }));
                }
                Some((open_ask_id, turn_no, st_raw, _, _)) => {
                    opened_turn = Some(turns::ManagedTurnRecord {
                        ask_id: open_ask_id,
                        child_instance_id: item.target_instance_id.clone(),
                        parent_instance_id: parent_id,
                        turn: turn_no,
                        state: ManagedTurnState::parse(&st_raw)
                            .unwrap_or(ManagedTurnState::Active),
                        terminal_outcome: None,
                        started_at: now_ms,
                        updated_at: now_ms,
                        closed_at: None,
                    });
                }
                None if matches!(
                    item.message_kind,
                    QueueMessageKind::Ask | QueueMessageKind::SendMessage
                ) =>
                {
                    let next_turn: i64 = tx
                        .query_row(
                            "SELECT COALESCE(MAX(turn), 0) + 1 FROM managed_turns WHERE child_instance_id = ?1",
                            params![item.target_instance_id],
                            |row| row.get(0),
                        )
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("allocate turn on claim: {e}"),
                            )
                        })?;
                    let pending = turns::PendingManagedTurn {
                        child_instance_id: item.target_instance_id.clone(),
                        parent_instance_id: parent_id.clone(),
                        turn: next_turn,
                    };
                    turns::insert_managed_turn_in_tx(&tx, &item.message_id, &pending, now_ms)?;
                    opened_turn = Some(turns::ManagedTurnRecord {
                        ask_id: item.message_id.clone(),
                        child_instance_id: item.target_instance_id.clone(),
                        parent_instance_id: parent_id,
                        turn: next_turn,
                        state: ManagedTurnState::Active,
                        terminal_outcome: None,
                        started_at: now_ms,
                        updated_at: now_ms,
                        closed_at: None,
                    });
                }
                None => {}
            }
        }

        // 5. Claim send right atomically in `delivery_queue` and `deliveries`.
        let changed = tx
            .execute(
                "UPDATE delivery_queue
                 SET state = 'sending',
                     claim_state = 'claimed',
                     attempt_count = attempt_count + 1,
                     defer_reason = NULL,
                     claimed_at = ?1,
                     last_attempt_at = ?1,
                     updated_at = ?1
                 WHERE message_id = ?2 AND state = 'queued'",
                params![now_ms, message_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("claim delivery_queue {message_id}: {e}"),
                )
            })?;
        if changed != 1 {
            return Ok(QueueClaimResult::NotQueued);
        }

        tx.execute(
            "UPDATE deliveries SET state = 'sending', started_at = ?1
             WHERE message_id = ?2 AND state = 'queued'",
            params![now_ms, message_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("claim deliveries row {message_id}: {e}"),
            )
        })?;

        // 6. Claim any pending `first_prompt_prefix` for `ask` / `send_message` items atomically.
        let claimed_first_prompt_prefix = if matches!(
            item.message_kind,
            QueueMessageKind::Ask | QueueMessageKind::SendMessage
        ) {
            let prefix_payload: Option<String> = tx
                .query_row(
                    "SELECT payload FROM after_start_states
                     WHERE child_instance_id = ?1
                       AND mode = ?2
                       AND state = 'pending'",
                    params![
                        item.target_instance_id,
                        AfterStartMode::FirstPromptPrefix.as_str()
                    ],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("load pending first_prompt_prefix in claim: {e}"),
                    )
                })?;
            if let Some(payload) = prefix_payload {
                let p_changed = tx
                    .execute(
                        "UPDATE after_start_states
                         SET state = 'sending', updated_at = ?1
                         WHERE child_instance_id = ?2
                           AND mode = ?3
                           AND state = 'pending'",
                        params![
                            now_ms,
                            item.target_instance_id,
                            AfterStartMode::FirstPromptPrefix.as_str()
                        ],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("claim first_prompt_prefix in claim: {e}"),
                        )
                    })?;
                if p_changed == 1 { Some(payload) } else { None }
            } else {
                None
            }
        } else {
            None
        };

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit claim_queue_item_sending: {e}"),
            )
        })?;

        item.state = QueueItemState::Sending;
        item.claim_state = SendClaimState::Claimed;
        item.attempt_count += 1;
        item.defer_reason = None;
        item.claimed_at = Some(now_ms);
        item.last_attempt_at = Some(now_ms);
        item.updated_at = now_ms;

        Ok(QueueClaimResult::Claimed {
            item: Box::new(item),
            opened_turn,
            claimed_first_prompt_prefix,
        })
    }

    /// Atomically claim the next compatible FIFO delivery batch in ONE SQLite `BEGIN IMMEDIATE`
    /// transaction strictly BEFORE invoking the host (Phase 3 Issue #41; ADR 0008).
    ///
    /// Guarantees:
    /// - Evaluates ONLY actual currently active pending items (`state IN ('queued', 'sending')`)
    ///   at exact send-claim time, so cancelled/replaced/terminated items are never included.
    /// - Merges adjacent compatible ordinary peer messages (`origin_class == 'peer'`, `ask`/`tell`)
    ///   up to `MAX_RENDERED_MESSAGE_BYTES` while strictly NEVER crossing management, parent, or
    ///   system instructions (and never merging for sub-agents or pending `first_prompt_prefix`).
    /// - Atomically sets `state = 'sending'` and `claim_state = 'claimed'` for EVERY member of the
    ///   returned batch so SQLite send-claim ownership matches exact batch membership 1:1.
    pub fn claim_next_delivery_batch(
        &mut self,
        target_instance_id: &str,
        required_head_message_id: Option<&str>,
        now_ms: i64,
    ) -> Result<QueueBatchClaimResult, PatmatError> {
        if self.schema_version < 3 {
            return Ok(QueueBatchClaimResult::NotQueued);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("claim_next_delivery_batch tx: {e}"),
                )
            })?;

        // 1. Verify target instance is still live (`ended_at IS NULL`).
        let ended_at: Option<Option<i64>> = tx
            .query_row(
                "SELECT ended_at FROM instances WHERE instance_id = ?1",
                params![target_instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check target live in batch claim {target_instance_id}: {e}"),
                )
            })?;
        if !matches!(ended_at, Some(None)) {
            let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
            let ended_ask_ids = terminate_queued_items_for_ended_target_in_tx(
                &tx,
                self.schema_version,
                target_instance_id,
                "target_gone",
                answered_ms,
                now_ms,
            )?;
            tx.commit().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("commit ended target cleanup in batch claim: {e}"),
                )
            })?;
            return Ok(QueueBatchClaimResult::TargetEnded { ended_ask_ids });
        }

        // 2. Check per-target pause state (e.g. `delivery_unknown`).
        if let Some(tqs) =
            load_target_queue_state_in_conn(&tx, self.schema_version, target_instance_id)?
        {
            if tqs.paused_reason.is_some() {
                return Ok(QueueBatchClaimResult::TargetPaused(tqs));
            }
        }

        // 3. Load ALL actual active pending items (`queued` or `sending`) in strict FIFO order.
        let mut pending: Vec<DeliveryQueueItem> = {
            let sql = format!(
                "SELECT {SELECT_QUEUE_ITEM_COLS}
                 FROM delivery_queue
                 WHERE target_instance_id = ?1 AND state IN ('queued', 'sending')
                 ORDER BY seq ASC"
            );
            let mut stmt = tx.prepare(&sql).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare active pending items in batch claim: {e}"),
                )
            })?;
            let rows = stmt
                .query_map(params![target_instance_id], decode_queue_item_row)
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query active pending items in batch claim: {e}"),
                    )
                })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("read active pending items in batch claim: {e}"),
                )
            })?
        };

        if pending.is_empty() {
            return Ok(QueueBatchClaimResult::NotQueued);
        }

        if pending[0].state != QueueItemState::Queued {
            if let Some(req_id) = required_head_message_id {
                if pending
                    .iter()
                    .any(|it| it.message_id == req_id && it.state == QueueItemState::Queued)
                {
                    return Ok(QueueBatchClaimResult::NotHead);
                }
            }
            return Ok(QueueBatchClaimResult::NotQueued);
        }

        // 3b. Atomic authorization verification for queued management items (Issue #40 AC3/AC4):
        // revoked or stale-generation desktop management items NEVER acquire a send claim.
        // Note: disconnect alone never revokes `management_clients`, so disconnected clients'
        // already-queued items continue delivering normally.
        if pending[0].origin_class == QueueOriginClass::Management {
            if let Some(revoked_client_id) =
                check_management_auth_active_in_tx(&tx, &pending[0].auth_scope)?
            {
                let head = &pending[0];
                let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
                transition_queued_item_terminal_in_tx(
                    &tx,
                    self.schema_version,
                    head,
                    QueueCancelMode::CancelledByRevocation {
                        client_id: &revoked_client_id,
                    },
                    answered_ms,
                    now_ms,
                )?;
                let head_id = head.message_id.clone();
                tx.commit().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("commit revoked management cancel in batch claim: {e}"),
                    )
                })?;
                return Ok(QueueBatchClaimResult::AuthRevoked {
                    message_id: head_id,
                    client_id: revoked_client_id,
                });
            }
        }

        if let Some(req_id) = required_head_message_id {
            if pending[0].message_id != req_id {
                if pending
                    .iter()
                    .any(|it| it.message_id == req_id && it.state == QueueItemState::Queued)
                {
                    return Ok(QueueBatchClaimResult::NotHead);
                }
                return Ok(QueueBatchClaimResult::NotQueued);
            }
        }

        // 4. For sub-agents, enforce single active managed turn & lazily open turn for head
        //    (sub-agents never batch-merge).
        let mut opened_turn: Option<turns::ManagedTurnRecord> = None;
        let target_parent: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT parent_instance_id, ended_at FROM spawn_relations WHERE child_instance_id = ?1",
                params![target_instance_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check subagent spawn_relation in batch claim: {e}"),
                )
            })?;
        let target_is_subagent = target_parent.is_some();
        if let Some((parent_id, rel_ended)) = target_parent {
            if rel_ended.is_some() {
                let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
                let ended_ask_ids = terminate_queued_items_for_ended_target_in_tx(
                    &tx,
                    self.schema_version,
                    target_instance_id,
                    "stale_instance",
                    answered_ms,
                    now_ms,
                )?;
                tx.commit().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("commit ended subagent cleanup in batch claim: {e}"),
                    )
                })?;
                return Ok(QueueBatchClaimResult::TargetEnded { ended_ask_ids });
            }
            let head_id = pending[0].message_id.clone();
            let head_kind = pending[0].message_kind;
            let open_turn: Option<(String, i64, String, String, String)> = tx
                .query_row(
                    "SELECT mt.ask_id, mt.turn, mt.state, a.from_type, a.from_id
                     FROM managed_turns mt
                     JOIN asks a ON a.id = mt.ask_id
                     WHERE mt.child_instance_id = ?1 AND mt.state != 'closed'
                     LIMIT 1",
                    params![target_instance_id],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("check subagent open turn in batch claim: {e}"),
                    )
                })?;
            match open_turn {
                Some((open_ask_id, turn_no, st_raw, from_type, from_id))
                    if open_ask_id != head_id =>
                {
                    return Ok(QueueBatchClaimResult::TurnBusy(
                        SubagentBusyReason::OpenTurn {
                            ask_id: open_ask_id,
                            turn: turn_no,
                            turn_state: ManagedTurnState::parse(&st_raw)
                                .unwrap_or(ManagedTurnState::Active),
                            initiator_type: from_type,
                            initiator_id: from_id,
                        },
                    ));
                }
                Some((open_ask_id, turn_no, st_raw, _, _)) => {
                    opened_turn = Some(turns::ManagedTurnRecord {
                        ask_id: open_ask_id,
                        child_instance_id: target_instance_id.to_string(),
                        parent_instance_id: parent_id,
                        turn: turn_no,
                        state: ManagedTurnState::parse(&st_raw)
                            .unwrap_or(ManagedTurnState::Active),
                        terminal_outcome: None,
                        started_at: now_ms,
                        updated_at: now_ms,
                        closed_at: None,
                    });
                }
                None if matches!(head_kind, QueueMessageKind::Ask | QueueMessageKind::SendMessage) => {
                    let next_turn: i64 = tx
                        .query_row(
                            "SELECT COALESCE(MAX(turn), 0) + 1 FROM managed_turns WHERE child_instance_id = ?1",
                            params![target_instance_id],
                            |row| row.get(0),
                        )
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("allocate turn on batch claim: {e}"),
                            )
                        })?;
                    let pending_turn = turns::PendingManagedTurn {
                        child_instance_id: target_instance_id.to_string(),
                        parent_instance_id: parent_id.clone(),
                        turn: next_turn,
                    };
                    turns::insert_managed_turn_in_tx(&tx, &head_id, &pending_turn, now_ms)?;
                    opened_turn = Some(turns::ManagedTurnRecord {
                        ask_id: head_id,
                        child_instance_id: target_instance_id.to_string(),
                        parent_instance_id: parent_id,
                        turn: next_turn,
                        state: ManagedTurnState::Active,
                        terminal_outcome: None,
                        started_at: now_ms,
                        updated_at: now_ms,
                        closed_at: None,
                    });
                }
                None => {}
            }
        }

        // 5. Inspect pending `first_prompt_prefix` before batch planning (items carrying a
        //    pending prefix never batch-merge).
        let pending_prefix_payload: Option<String> = if matches!(
            pending[0].message_kind,
            QueueMessageKind::Ask | QueueMessageKind::SendMessage
        ) {
            tx.query_row(
                "SELECT payload FROM after_start_states
                 WHERE child_instance_id = ?1
                   AND mode = ?2
                   AND state = 'pending'",
                params![
                    target_instance_id,
                    AfterStartMode::FirstPromptPrefix.as_str()
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("load pending first_prompt_prefix in batch claim: {e}"),
                )
            })?
        } else {
            None
        };

        // 6. Plan exact compatible active FIFO prefix inside the IMMEDIATE write transaction.
        let plan = {
            let candidates: Vec<BatchSelectionCandidate<'_>> = pending
                .iter()
                .map(|it| BatchSelectionCandidate {
                    message_id: &it.message_id,
                    origin_class: it.origin_class,
                    message_kind: it.message_kind,
                    state: it.state,
                    created_at: it.created_at,
                    input_marker: &it.input_marker,
                    rendered_envelope: &it.rendered_envelope,
                })
                .collect();
            match plan_compatible_delivery_batch(
                &candidates,
                target_is_subagent,
                pending_prefix_payload.is_some(),
                now_ms,
            )? {
                Some(p) => p,
                None => return Ok(QueueBatchClaimResult::NotQueued),
            }
        };
        pending.truncate(plan.member_count);

        // 7. Atomically claim send right for EVERY exact member of the planned batch.
        for item in &mut pending {
            let changed = tx
                .execute(
                    "UPDATE delivery_queue
                     SET state = 'sending',
                         claim_state = 'claimed',
                         attempt_count = attempt_count + 1,
                         defer_reason = NULL,
                         claimed_at = ?1,
                         last_attempt_at = ?1,
                         updated_at = ?1
                     WHERE message_id = ?2 AND state = 'queued'",
                    params![now_ms, item.message_id],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("claim batch delivery_queue {}: {e}", item.message_id),
                    )
                })?;
            if changed != 1 {
                return Err(store_err(
                    ErrorCode::StoreFailure,
                    format!(
                        "batch claim invariant violation: expected 1 updated row for {}, got {changed}",
                        item.message_id
                    ),
                ));
            }
            tx.execute(
                "UPDATE deliveries SET state = 'sending', started_at = ?1
                 WHERE message_id = ?2 AND state = 'queued'",
                params![now_ms, item.message_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("claim batch deliveries row {}: {e}", item.message_id),
                )
            })?;

            item.state = QueueItemState::Sending;
            item.claim_state = SendClaimState::Claimed;
            item.attempt_count += 1;
            item.defer_reason = None;
            item.claimed_at = Some(now_ms);
            item.last_attempt_at = Some(now_ms);
            item.updated_at = now_ms;
        }

        // 8. Claim pending `first_prompt_prefix` atomically when single-item ask claimed.
        let claimed_first_prompt_prefix = if pending.len() == 1 {
            if let Some(payload) = pending_prefix_payload {
                let p_changed = tx
                    .execute(
                        "UPDATE after_start_states
                         SET state = 'sending', updated_at = ?1
                         WHERE child_instance_id = ?2
                           AND mode = ?3
                           AND state = 'pending'",
                        params![
                            now_ms,
                            target_instance_id,
                            AfterStartMode::FirstPromptPrefix.as_str()
                        ],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("claim first_prompt_prefix in batch claim: {e}"),
                        )
                    })?;
                if p_changed == 1 { Some(payload) } else { None }
            } else {
                None
            }
        } else {
            None
        };

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit claim_next_delivery_batch: {e}"),
            )
        })?;

        Ok(QueueBatchClaimResult::Claimed {
            items: pending,
            batch_marker: plan.marker,
            rendered_payload: plan.rendered_text,
            merged: plan.merged,
            opened_turn,
            claimed_first_prompt_prefix,
        })
    }

    /// Record a deferral on a single queued item (delegates to [`Store::defer_queue_batch`]).
    #[allow(clippy::too_many_arguments)]
    pub fn defer_queue_item(
        &mut self,
        message_id: &str,
        from_sending: bool,
        reason: DeliveryDeferReason,
        error_code: Option<&str>,
        error_message: Option<&str>,
        reset_first_prompt_prefix: bool,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        let updated = self.defer_queue_batch(
            &[message_id],
            from_sending,
            reason,
            error_code,
            error_message,
            reset_first_prompt_prefix,
            now_ms,
        )?;
        Ok(updated > 0)
    }

    /// Record a deferral atomically across one or more batch items (either pre-claim from
    /// `queued`, OR post-claim from `sending` ONLY when host explicitly proved `receipt = false`).
    #[allow(clippy::too_many_arguments)]
    pub fn defer_queue_batch(
        &mut self,
        message_ids: &[&str],
        from_sending: bool,
        reason: DeliveryDeferReason,
        error_code: Option<&str>,
        error_message: Option<&str>,
        reset_first_prompt_prefix: bool,
        now_ms: i64,
    ) -> Result<usize, PatmatError> {
        if self.schema_version < 3 || message_ids.is_empty() {
            return Ok(0);
        }
        let clean_msg = error_message.map(sanitize_persisted_error_message);
        let clean_code = error_code.map(sanitize_persisted_error_message);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(ErrorCode::StoreFailure, format!("defer_queue_batch tx: {e}"))
            })?;

        let expected_state = if from_sending { "sending" } else { "queued" };
        let new_claim_state = SendClaimState::ConfirmedNotSent.as_str();
        let mut updated_count = 0usize;
        let mut target_meta: Option<(String, String, String)> = None;

        for &message_id in message_ids {
            let target_info: Option<(String, String, String, String)> = tx
                .query_row(
                    "SELECT target_instance_id, target_host, target_session_id, state
                     FROM delivery_queue WHERE message_id = ?1",
                    params![message_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("load queue item for batch defer {message_id}: {e}"),
                    )
                })?;
            let Some((target_inst, target_host, target_sess, cur_state)) = target_info else {
                continue;
            };
            if cur_state != expected_state {
                continue;
            }
            if target_meta.is_none() {
                target_meta = Some((target_inst, target_host, target_sess));
            }

            let changed = tx
                .execute(
                    "UPDATE delivery_queue
                     SET state = 'queued',
                         claim_state = CASE WHEN ?1 THEN ?2 ELSE claim_state END,
                         defer_reason = ?3,
                         last_error_code = ?4,
                         last_error_message = ?5,
                         last_attempt_at = ?6,
                         updated_at = ?6
                     WHERE message_id = ?7 AND state = ?8",
                    params![
                        from_sending,
                        new_claim_state,
                        reason.as_str(),
                        clean_code,
                        clean_msg,
                        now_ms,
                        message_id,
                        expected_state,
                    ],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("update deferred queue item {message_id}: {e}"),
                    )
                })?;
            if changed == 1 {
                updated_count += 1;
                if from_sending {
                    tx.execute(
                        "UPDATE deliveries
                         SET state = 'queued', host_code = ?1, started_at = NULL
                         WHERE message_id = ?2 AND state = 'sending'",
                        params![clean_code, message_id],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("reset deferred delivery {message_id}: {e}"),
                        )
                    })?;
                }
            }
        }

        if updated_count == 0 {
            return Ok(0);
        }

        if let Some((target_inst, target_host, target_sess)) = target_meta {
            if from_sending && reset_first_prompt_prefix {
                tx.execute(
                    "UPDATE after_start_states
                     SET state = 'pending', error_code = ?1, updated_at = ?2
                     WHERE child_instance_id = ?3
                       AND mode = ?4
                       AND state = 'sending'",
                    params![
                        clean_code,
                        now_ms,
                        target_inst,
                        AfterStartMode::FirstPromptPrefix.as_str()
                    ],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("reset deferred first_prompt_prefix: {e}"),
                    )
                })?;
            }

            if reason == DeliveryDeferReason::TargetUnreachable {
                let unreach = clean_code.as_deref().unwrap_or("target_unreachable");
                tx.execute(
                    "INSERT INTO target_queue_states (
                        target_instance_id, target_host, target_session_id,
                        paused_reason, paused_item_id, paused_at,
                        unreachable_reason, last_attempt_at, last_error_code, updated_at
                     ) VALUES (?1, ?2, ?3, NULL, NULL, NULL, ?4, ?5, ?6, ?5)
                     ON CONFLICT(target_instance_id) DO UPDATE SET
                        unreachable_reason = excluded.unreachable_reason,
                        last_attempt_at = excluded.last_attempt_at,
                        last_error_code = excluded.last_error_code,
                        updated_at = excluded.updated_at",
                    params![
                        target_inst,
                        target_host,
                        target_sess,
                        unreach,
                        now_ms,
                        clean_code,
                    ],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("upsert unreachable target_queue_state {target_inst}: {e}"),
                    )
                })?;
            }
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit defer_queue_batch: {e}"),
            )
        })?;
        Ok(updated_count)
    }

    /// Transaction C (Delivered) for a single item (delegates to [`Store::finish_queue_batch_delivered`]).
    #[allow(clippy::too_many_arguments)]
    pub fn finish_queue_item_delivered(
        &mut self,
        item: &DeliveryQueueItem,
        execution_state: ExecutionState,
        host_code: Option<&str>,
        evidence_json: &str,
        outcome_json: Option<&str>,
        claimed_first_prompt_prefix: bool,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        self.finish_queue_batch_delivered(
            std::slice::from_ref(item),
            execution_state,
            host_code,
            &[evidence_json.to_string()],
            &[outcome_json.map(str::to_string)],
            claimed_first_prompt_prefix,
            now_ms,
        )
    }

    /// Transaction C (Delivered) for a claimed batch: atomically finalize EVERY batch member's
    /// `delivery_queue`, `deliveries`, `asks`, `operations`, optional `first_prompt_prefix`, and
    /// clear `unreachable_reason` in ONE `BEGIN IMMEDIATE` transaction (Phase 3 #41).
    #[allow(clippy::too_many_arguments)]
    pub fn finish_queue_batch_delivered(
        &mut self,
        items: &[DeliveryQueueItem],
        execution_state: ExecutionState,
        host_code: Option<&str>,
        evidence_jsons: &[String],
        outcome_jsons: &[Option<String>],
        claimed_first_prompt_prefix: bool,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        if items.is_empty()
            || evidence_jsons.len() != items.len()
            || outcome_jsons.len() != items.len()
        {
            return Err(store_err(
                ErrorCode::InvalidArgument,
                "finish_queue_batch_delivered requires non-empty aligned batch slices",
            ));
        }
        let target_inst = &items[0].target_instance_id;
        for (idx, item) in items.iter().enumerate() {
            if &item.target_instance_id != target_inst {
                return Err(store_err(
                    ErrorCode::InvalidArgument,
                    "finish_queue_batch_delivered items must belong to one target instance",
                ));
            }
            validate_persisted_evidence_json(&evidence_jsons[idx])?;
            if let Some(raw) = outcome_jsons[idx].as_deref() {
                validate_persisted_outcome_json(raw)?;
            }
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish_queue_batch_delivered tx: {e}"),
                )
            })?;

        for (idx, item) in items.iter().enumerate() {
            let evidence_json = &evidence_jsons[idx];
            let outcome_json = outcome_jsons[idx].as_deref();
            let clear_body = item.message_kind == QueueMessageKind::Tell;
            tx.execute(
                "UPDATE delivery_queue
                 SET state = 'delivered',
                     claim_state = 'sent',
                     defer_reason = NULL,
                     last_error_code = NULL,
                     last_error_message = NULL,
                     rendered_envelope = CASE WHEN ?1 THEN '' ELSE rendered_envelope END,
                     updated_at = ?2,
                     finished_at = ?2
                 WHERE message_id = ?3",
                params![clear_body, now_ms, item.message_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish queue delivered {}: {e}", item.message_id),
                )
            })?;

            tx.execute(
                "UPDATE deliveries
                 SET state = 'delivered', host_code = ?1, evidence_json = ?2, finished_at = ?3
                 WHERE message_id = ?4",
                params![host_code, evidence_json, now_ms, item.message_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update delivery delivered {}: {e}", item.message_id),
                )
            })?;

            if matches!(
                item.message_kind,
                QueueMessageKind::Ask | QueueMessageKind::SendMessage
            ) {
                tx.execute(
                    "UPDATE asks SET execution = ?1, execution_evidence_json = ?2 WHERE id = ?3",
                    params![execution_state.as_str(), evidence_json, item.message_id],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("update ask execution delivered {}: {e}", item.message_id),
                    )
                })?;
                if execution_state == ExecutionState::TurnEnded {
                    turns::mark_turn_awaiting_reply_in_tx(
                        &tx,
                        self.schema_version,
                        &item.message_id,
                        now_ms,
                    )?;
                }
            }

            tx.execute(
                "UPDATE operations
                 SET state = 'completed', request_id = ?1, outcome_json = ?2, updated_at = ?3
                 WHERE operation_id = ?4",
                params![item.message_id, outcome_json, now_ms, item.operation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("complete op {}: {e}", item.operation_id),
                )
            })?;
        }

        if claimed_first_prompt_prefix {
            tx.execute(
                "UPDATE after_start_states
                 SET state = ?1, error_code = NULL, updated_at = ?2
                 WHERE child_instance_id = ?3 AND mode = ?4 AND state = 'sending'",
                params![
                    AfterStartState::Confirmed.as_str(),
                    now_ms,
                    target_inst,
                    AfterStartMode::FirstPromptPrefix.as_str()
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("confirm first_prompt_prefix: {e}"),
                )
            })?;
        }

        tx.execute(
            "UPDATE target_queue_states
             SET unreachable_reason = NULL, last_attempt_at = ?1, last_error_code = NULL, updated_at = ?1
             WHERE target_instance_id = ?2",
            params![now_ms, target_inst],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("clear unreachable target state: {e}"),
            )
        })?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit finish_queue_batch_delivered: {e}"),
            )
        })?;
        Ok(())
    }

    /// Transaction C (Permanent explicit failure with `receipt = false`) for a single item
    /// (delegates to [`Store::finish_queue_batch_failed`]).
    #[allow(clippy::too_many_arguments)]
    pub fn finish_queue_item_failed(
        &mut self,
        item: &DeliveryQueueItem,
        terminal_queue_state: QueueItemState,
        execution_state: ExecutionState,
        host_code: Option<&str>,
        error_message: &str,
        evidence_json: &str,
        outcome_json: Option<&str>,
        claimed_first_prompt_prefix: bool,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        self.finish_queue_batch_failed(
            std::slice::from_ref(item),
            terminal_queue_state,
            execution_state,
            host_code,
            error_message,
            &[evidence_json.to_string()],
            &[outcome_json.map(str::to_string)],
            claimed_first_prompt_prefix,
            now_ms,
        )
    }

    /// Transaction C (Permanent explicit failure with `receipt = false`) for a claimed batch:
    /// atomically finalize EVERY batch member as `failed` (or `ended_target_gone`), release
    /// undelivered managed turns, and reset any claimed prefix.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_queue_batch_failed(
        &mut self,
        items: &[DeliveryQueueItem],
        terminal_queue_state: QueueItemState,
        execution_state: ExecutionState,
        host_code: Option<&str>,
        error_message: &str,
        evidence_jsons: &[String],
        outcome_jsons: &[Option<String>],
        claimed_first_prompt_prefix: bool,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        if items.is_empty()
            || evidence_jsons.len() != items.len()
            || outcome_jsons.len() != items.len()
        {
            return Err(store_err(
                ErrorCode::InvalidArgument,
                "finish_queue_batch_failed requires non-empty aligned batch slices",
            ));
        }
        let target_inst = &items[0].target_instance_id;
        for (idx, item) in items.iter().enumerate() {
            if &item.target_instance_id != target_inst {
                return Err(store_err(
                    ErrorCode::InvalidArgument,
                    "finish_queue_batch_failed items must belong to one target instance",
                ));
            }
            validate_persisted_evidence_json(&evidence_jsons[idx])?;
            if let Some(raw) = outcome_jsons[idx].as_deref() {
                validate_persisted_outcome_json(raw)?;
            }
        }
        let clean_msg = sanitize_persisted_error_message(error_message);
        let clean_code = host_code.map(sanitize_persisted_error_message);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish_queue_batch_failed tx: {e}"),
                )
            })?;

        let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
        let failed_expires_at = now_ms.saturating_add(answered_ms);

        for (idx, item) in items.iter().enumerate() {
            let evidence_json = &evidence_jsons[idx];
            let outcome_json = outcome_jsons[idx].as_deref();
            let clear_body = item.message_kind == QueueMessageKind::Tell;
            tx.execute(
                "UPDATE delivery_queue
                 SET state = ?1,
                     claim_state = 'confirmed_not_sent',
                     defer_reason = NULL,
                     last_error_code = ?2,
                     last_error_message = ?3,
                     rendered_envelope = CASE WHEN ?4 THEN '' ELSE rendered_envelope END,
                     updated_at = ?5,
                     finished_at = ?5
                 WHERE message_id = ?6",
                params![
                    terminal_queue_state.as_str(),
                    clean_code,
                    clean_msg,
                    clear_body,
                    now_ms,
                    item.message_id,
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish queue failed {}: {e}", item.message_id),
                )
            })?;

            tx.execute(
                "UPDATE deliveries
                 SET state = 'failed', host_code = ?1, evidence_json = ?2, finished_at = ?3
                 WHERE message_id = ?4",
                params![clean_code, evidence_json, now_ms, item.message_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update delivery failed {}: {e}", item.message_id),
                )
            })?;

            if matches!(
                item.message_kind,
                QueueMessageKind::Ask | QueueMessageKind::SendMessage
            ) {
                tx.execute(
                    "UPDATE asks SET execution = ?1, execution_evidence_json = ?2 WHERE id = ?3",
                    params![execution_state.as_str(), evidence_json, item.message_id],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("update ask execution failed {}: {e}", item.message_id),
                    )
                })?;
                tx.execute(
                    "UPDATE asks SET expires_at = ?1
                     WHERE id = ?2 AND NOT EXISTS (SELECT 1 FROM replies WHERE ask_id = ?2)",
                    params![failed_expires_at, item.message_id],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("update failed ask expiry {}: {e}", item.message_id),
                    )
                })?;
                turns::release_failed_undelivered_turn_in_tx(
                    &tx,
                    self.schema_version,
                    &item.message_id,
                )?;
            }

            tx.execute(
                "UPDATE operations
                 SET state = 'failed', request_id = ?1, outcome_json = ?2, updated_at = ?3
                 WHERE operation_id = ?4",
                params![item.message_id, outcome_json, now_ms, item.operation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("fail op {}: {e}", item.operation_id),
                )
            })?;
        }

        if claimed_first_prompt_prefix {
            tx.execute(
                "UPDATE after_start_states
                 SET state = 'pending', error_code = ?1, updated_at = ?2
                 WHERE child_instance_id = ?3 AND mode = ?4 AND state = 'sending'",
                params![
                    clean_code,
                    now_ms,
                    target_inst,
                    AfterStartMode::FirstPromptPrefix.as_str()
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("reset failed first_prompt_prefix: {e}"),
                )
            })?;
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit finish_queue_batch_failed: {e}"),
            )
        })?;
        Ok(())
    }

    /// Transaction C (`delivery_unknown`) for a single item
    /// (delegates to [`Store::finish_queue_batch_unknown_and_pause_target`]).
    #[allow(clippy::too_many_arguments)]
    pub fn finish_queue_item_unknown_and_pause_target(
        &mut self,
        item: &DeliveryQueueItem,
        execution_state: ExecutionState,
        host_code: Option<&str>,
        error_message: &str,
        evidence_json: &str,
        outcome_json: Option<&str>,
        claimed_first_prompt_prefix: bool,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        self.finish_queue_batch_unknown_and_pause_target(
            std::slice::from_ref(item),
            execution_state,
            host_code,
            error_message,
            &[evidence_json.to_string()],
            &[outcome_json.map(str::to_string)],
            claimed_first_prompt_prefix,
            now_ms,
        )
    }

    /// Transaction C (`delivery_unknown`) for a claimed batch: mark EVERY batch member uncertain
    /// (`claim_state = 'uncertain_sent'`), preserve evidence for #42, AND pause ONLY this target's
    /// queue referencing the batch head (`items[0].message_id`).
    #[allow(clippy::too_many_arguments)]
    pub fn finish_queue_batch_unknown_and_pause_target(
        &mut self,
        items: &[DeliveryQueueItem],
        execution_state: ExecutionState,
        host_code: Option<&str>,
        error_message: &str,
        evidence_jsons: &[String],
        outcome_jsons: &[Option<String>],
        claimed_first_prompt_prefix: bool,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        if items.is_empty()
            || evidence_jsons.len() != items.len()
            || outcome_jsons.len() != items.len()
        {
            return Err(store_err(
                ErrorCode::InvalidArgument,
                "finish_queue_batch_unknown_and_pause_target requires non-empty aligned batch slices",
            ));
        }
        let head = &items[0];
        for (idx, item) in items.iter().enumerate() {
            if item.target_instance_id != head.target_instance_id {
                return Err(store_err(
                    ErrorCode::InvalidArgument,
                    "finish_queue_batch_unknown_and_pause_target items must belong to one target instance",
                ));
            }
            validate_persisted_evidence_json(&evidence_jsons[idx])?;
            if let Some(raw) = outcome_jsons[idx].as_deref() {
                validate_persisted_outcome_json(raw)?;
            }
        }
        let clean_msg = sanitize_persisted_error_message(error_message);
        let clean_code = host_code.map(sanitize_persisted_error_message);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish_queue_batch_unknown tx: {e}"),
                )
            })?;

        for (idx, item) in items.iter().enumerate() {
            let evidence_json = &evidence_jsons[idx];
            let outcome_json = outcome_jsons[idx].as_deref();
            tx.execute(
                "UPDATE delivery_queue
                 SET state = 'delivery_unknown',
                     claim_state = 'uncertain_sent',
                     defer_reason = NULL,
                     last_error_code = ?1,
                     last_error_message = ?2,
                     updated_at = ?3,
                     finished_at = ?3
                 WHERE message_id = ?4",
                params![clean_code, clean_msg, now_ms, item.message_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish queue unknown {}: {e}", item.message_id),
                )
            })?;

            tx.execute(
                "UPDATE deliveries
                 SET state = 'unknown', host_code = ?1, evidence_json = ?2, finished_at = ?3
                 WHERE message_id = ?4",
                params![clean_code, evidence_json, now_ms, item.message_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update delivery unknown {}: {e}", item.message_id),
                )
            })?;

            if matches!(
                item.message_kind,
                QueueMessageKind::Ask | QueueMessageKind::SendMessage
            ) {
                tx.execute(
                    "UPDATE asks SET execution = ?1, execution_evidence_json = ?2 WHERE id = ?3",
                    params![execution_state.as_str(), evidence_json, item.message_id],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("update ask execution unknown {}: {e}", item.message_id),
                    )
                })?;
            }

            tx.execute(
                "UPDATE operations
                 SET state = 'unknown', request_id = ?1, outcome_json = ?2, updated_at = ?3
                 WHERE operation_id = ?4",
                params![item.message_id, outcome_json, now_ms, item.operation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("mark unknown op {}: {e}", item.operation_id),
                )
            })?;
        }

        if claimed_first_prompt_prefix {
            tx.execute(
                "UPDATE after_start_states
                 SET state = ?1, error_code = ?2, updated_at = ?3
                 WHERE child_instance_id = ?4 AND mode = ?5 AND state = 'sending'",
                params![
                    AfterStartState::Unknown.as_str(),
                    clean_code,
                    now_ms,
                    head.target_instance_id,
                    AfterStartMode::FirstPromptPrefix.as_str()
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("mark unknown first_prompt_prefix: {e}"),
                )
            })?;
        }

        upsert_target_paused_in_tx(
            &tx,
            &head.target_instance_id,
            head.target_host.as_str(),
            &head.target_session_id,
            "delivery_unknown",
            &head.message_id,
            clean_code.as_deref(),
            now_ms,
        )?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit finish_queue_batch_unknown: {e}"),
            )
        })?;
        Ok(())
    }

    /// Atomically end a confirmed-gone/replaced target instance, archive open managed turns,
    /// release any spawn reservation, and terminate all remaining `queued` items for that target
    /// as `ended_target_gone` (NEVER redirecting to any same-name replacement).
    /// Returns all affected `ask_id`s so callers wake waiters.
    pub fn end_target_and_terminate_queue(
        &mut self,
        target_instance_id: &str,
        reason_code: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("end_target_and_terminate_queue tx: {e}"),
                )
            })?;

        tx.execute(
            "UPDATE instances SET ended_at = COALESCE(ended_at, ?1) WHERE instance_id = ?2",
            params![now_ms, target_instance_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end target instance: {e}")))?;

        let mut affected = turns::close_open_turns_for_child_in_tx(
            &tx,
            self.schema_version,
            target_instance_id,
            now_ms,
        )?;
        let _ = crate::reservations::release_reservation_for_child_in_tx(
            &tx,
            self.schema_version,
            target_instance_id,
            now_ms,
        )?;

        let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
        let mut ended_queued = terminate_queued_items_for_ended_target_in_tx(
            &tx,
            self.schema_version,
            target_instance_id,
            reason_code,
            answered_ms,
            now_ms,
        )?;
        for id in ended_queued.drain(..) {
            if !affected.contains(&id) {
                affected.push(id);
            }
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit end_target_and_terminate_queue: {e}"),
            )
        })?;
        Ok(affected)
    }

    /// Durable Transaction A for Phase 3 full-management messages targeting a live sub-agent
    /// (Issue #39 AC3 / foundation for #43):
    /// - Queues management messages one-by-one in `delivery_queue` (`origin_class = 'management'`,
    ///   never merged, single active managed turn opened only at claim time when previous turn closes).
    /// - Keeps legacy 3-tool `admit_management_ask` strictly rejecting sub-agents (#43 AC1).
    /// - Immediately blocks parent `ask` from opening a new turn while any management task is queued
    ///   or active on this sub-agent (returning verifiable `ChildWorking` exit 11).
    pub fn admit_management_subagent_queue_item(
        &mut self,
        req: &NewAskParams<'_>,
        meta: &QueueEnqueueMeta<'_>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<AskAdmission, PatmatError> {
        self.admit_management_subagent_queue_item_full(
            req,
            "ask",
            None,
            meta,
            None,
            next_random,
            render_envelope,
        )
    }

    /// Full Phase 3 Transaction A for management `ask_agent` / `send_message` targeting a live
    /// bound sub-agent (#43 AC1 + F7 desktop re-verification + v4 `task_results_meta`).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_management_subagent_queue_item_full(
        &mut self,
        req: &NewAskParams<'_>,
        op_method: &str,
        desktop_check: Option<&crate::DesktopAdmissionCheck<'_>>,
        meta: &QueueEnqueueMeta<'_>,
        task_meta: Option<&crate::NewTaskMetaParams<'_>>,
        mut next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<AskAdmission, PatmatError> {
        if req.from_type != "management" || meta.origin_class != QueueOriginClass::Management {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                "admit_management_subagent_queue_item requires management origin",
            )
            .with_stage("auth"));
        }
        let digest = sha256_hex(req.canonical_args);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("admit_management_subagent_queue_item tx: {e}"),
                )
            })?;

        type ExistingOperationRow = (
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
        );
        let existing: Option<ExistingOperationRow> = tx
            .query_row(
                "SELECT principal_id, method, args_sha256, state, request_id, outcome_json
                 FROM operations WHERE operation_id = ?1",
                params![req.operation_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select mgmt subagent op: {e}"),
                )
            })?;
        if let Some((pid, method, sha, st, rid, out)) = existing {
            if pid == req.principal_id && method == op_method && sha == digest {
                return Ok(AskAdmission::Replay {
                    state: st,
                    request_id: rid,
                    outcome_json: out,
                });
            }
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "operation_id {} was already used for a different request",
                    req.operation_id
                ),
            )
            .with_stage("admission")
            .with_operation_id(req.operation_id));
        }

        // F7: Re-verify desktop pairing generation & active connection inside BEGIN IMMEDIATE.
        if let Some(chk) = desktop_check {
            let client_row: Option<(Vec<u8>, i64, Option<i64>)> = tx
                .query_row(
                    "SELECT credential_hash, paired_at, revoked_at
                     FROM management_clients WHERE client_id = ?1",
                    params![chk.client_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("verify desktop client in admit_management_subagent: {e}"),
                    )
                })?;
            let Some((cred_hash, paired_at, revoked_at)) = client_row else {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "desktop client {} is no longer paired; task was not admitted.",
                        chk.client_id
                    ),
                )
                .with_stage("auth"));
            };
            if revoked_at.is_some()
                || paired_at != chk.expected_paired_at
                || !crate::constant_time_eq(&cred_hash, chk.expected_credential_hash)
            {
                return Err(PatmatError::new(
                    ErrorCode::CredentialRevoked,
                    format!(
                        "desktop client {} was revoked or re-paired before admission; task was not admitted.",
                        chk.client_id
                    ),
                )
                .with_stage("auth"));
            }
            let conn_row: Option<(String, Option<i64>)> = tx
                .query_row(
                    "SELECT client_id, disconnected_at
                     FROM management_connections WHERE connection_id = ?1",
                    params![chk.connection_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("verify management connection in admit_management_subagent: {e}"),
                    )
                })?;
            let Some((conn_client_id, disconnected_at)) = conn_row else {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "management connection is no longer valid; task was not admitted.",
                )
                .with_stage("auth"));
            };
            if conn_client_id != chk.client_id || disconnected_at.is_some() {
                return Err(PatmatError::new(
                    ErrorCode::CredentialRevoked,
                    "management connection was disconnected or revoked before admission; task was not admitted.",
                )
                .with_stage("auth"));
            }
        }

        // Verify recipient instance is live and has an active spawn_relation (real sub-agent).
        let to_live: Option<Option<i64>> = tx
            .query_row(
                "SELECT ended_at FROM instances WHERE instance_id = ?1",
                params![req.to_instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("verify live subagent recipient: {e}"),
                )
            })?;
        if !matches!(to_live, Some(None)) {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "recipient sub-agent {} is no longer live; message was not queued.",
                    req.to_instance_id
                ),
            )
            .with_stage("admission")
            .with_target(req.to_address));
        }
        let rel_row: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT parent_instance_id, ended_at FROM spawn_relations WHERE child_instance_id = ?1",
                params![req.to_instance_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("verify subagent spawn_relation: {e}"),
                )
            })?;
        let Some((parent_instance_id, None)) = rel_row else {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "recipient {} is not an active sub-agent; management queue admission refused.",
                    req.to_address
                ),
            )
            .with_stage("admission")
            .with_target(req.to_address));
        };

        let mut allocated: Option<String> = None;
        for _ in 0..3 {
            let bytes = next_random().map_err(|e| {
                PatmatError::new(ErrorCode::IdGenerationFailed, e.message).with_stage("admission")
            })?;
            let cand = format_message_id(req.id_prefix, bytes);
            let taken: bool = tx
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM deliveries WHERE message_id = ?1
                        UNION ALL SELECT 1 FROM asks WHERE id = ?1
                        UNION ALL SELECT 1 FROM notices WHERE id = ?1
                        UNION ALL SELECT 1 FROM expired_tombstones WHERE id = ?1
                    )",
                    params![cand],
                    |row| row.get(0),
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("check mgmt subagent id uniqueness: {e}"),
                    )
                })?;
            if !taken {
                allocated = Some(cand);
                break;
            }
        }
        let Some(ask_id) = allocated else {
            return Err(PatmatError::new(
                ErrorCode::IdGenerationFailed,
                "failed to allocate a unique message id after 3 attempts",
            )
            .with_stage("admission"));
        };

        let (input_marker, rendered_envelope) = render_envelope(&ask_id)?;

        tx.execute(
            "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, NULL, ?6, ?6)",
            params![req.operation_id, req.principal_id, op_method, digest, ask_id, req.now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert mgmt subagent op: {e}")))?;

        let subject_source_str = match req.subject_source {
            SubjectSource::Explicit => "explicit",
            SubjectSource::Summary => "summary",
        };
        let open_ms = retention_days_to_ms(self.retention.open_ask_days);
        let expires_at = req.now_ms.saturating_add(open_ms);
        tx.execute(
            "INSERT INTO asks (
                id, operation_id, from_type, from_id, from_connection_id, from_conversation_id,
                from_address, from_session_id, from_pane_id, to_instance_id, to_session_id,
                to_pane_id, to_address, subject, subject_source, body, created_at, expires_at,
                execution, execution_evidence_json, acceptance
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, 'unknown', NULL, 'unverified')",
            params![
                ask_id,
                req.operation_id,
                req.from_type,
                req.from_id,
                req.from_connection_id,
                req.from_conversation_id,
                req.from_address,
                req.from_session_id,
                req.from_pane_id,
                req.to_instance_id,
                req.to_session_id,
                req.to_pane_id,
                req.to_address,
                req.subject,
                subject_source_str,
                req.body,
                req.now_ms,
                expires_at,
            ],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert mgmt subagent ask: {e}")))?;

        tx.execute(
            "INSERT INTO deliveries (message_id, operation_id, message_kind, target_instance_id, state, host_code, evidence_json, started_at, finished_at)
             VALUES (?1, ?2, 'ask', ?3, 'queued', NULL, NULL, NULL, NULL)",
            params![ask_id, req.operation_id, req.to_instance_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("insert mgmt subagent delivery: {e}"),
            )
        })?;

        insert_queue_item_in_tx(
            &tx,
            self.schema_version,
            &ask_id,
            req.operation_id,
            meta,
            &input_marker,
            &rendered_envelope,
            req.now_ms,
        )?;

        if let Some(tmeta) = task_meta {
            let mut eff_meta = tmeta.clone();
            if eff_meta.parent_instance_id.is_none() {
                eff_meta.parent_instance_id = Some(parent_instance_id.as_str());
            }
            if eff_meta.input_marker.is_none() {
                eff_meta.input_marker = Some(input_marker.as_str());
            }
            crate::results::insert_task_results_meta_in_tx(
                &tx,
                self.schema_version,
                &ask_id,
                &eff_meta,
                req.now_ms,
            )?;
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit admit_management_subagent_queue_item: {e}"),
            )
        })?;

        Ok(AskAdmission::Admitted { ask_id })
    }

    /// Load one durable queue item by its `operation_id`.
    pub fn get_queue_item_by_operation_id(
        &self,
        operation_id: &str,
    ) -> Result<Option<DeliveryQueueItem>, PatmatError> {
        if self.schema_version < 3 {
            return Ok(None);
        }
        load_queue_item_by_operation_id_in_conn(&self.conn, operation_id)
    }

    /// Load `(state, host_code, evidence_json)` from `deliveries` for `message_id`.
    pub fn get_delivery_evidence(
        &self,
        message_id: &str,
    ) -> Result<Option<DeliveryEvidenceRow>, PatmatError> {
        self.conn
            .query_row(
                "SELECT state, host_code, evidence_json FROM deliveries WHERE message_id = ?1",
                params![message_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("load delivery evidence for {message_id}: {e}"),
                )
            })
    }

    /// Atomically cancel an unstarted (`state = 'queued'`) item inside `BEGIN IMMEDIATE`
    /// (Issue #40 AC2/AC3):
    /// - Re-verifies desktop management pairing & active connection when `desktop_check` is set.
    /// - Ordinary callers may ONLY cancel their own ordinary `ask`/`tell` items (checked BEFORE
    ///   revealing item state).
    /// - Full management callers may cancel any unstarted queued item.
    /// - If the item has already entered `sending`, `delivery_unknown`, `delivered`, or any
    ///   terminal state, NEVER reports cancelled and returns canonical `ErrorCode::CannotCancel`
    ///   (guiding to interrupt when running).
    pub fn cancel_queue_item(
        &mut self,
        selector: CancelSelector<'_>,
        authority: CancelAuthority<'_>,
        now_ms: i64,
    ) -> Result<CancelledTaskRecord, PatmatError> {
        self.cancel_queue_item_inner(
            selector,
            authority,
            now_ms,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )
    }

    /// Test-only fault-injection entry point triggering a real SQLite deferred-FK `COMMIT` failure
    /// during `cancel_queue_item` so AC4 rollback guarantees are verified against genuine rollback.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn cancel_queue_item_with_commit_fault(
        &mut self,
        selector: CancelSelector<'_>,
        authority: CancelAuthority<'_>,
        now_ms: i64,
    ) -> Result<CancelledTaskRecord, PatmatError> {
        self.cancel_queue_item_inner(selector, authority, now_ms, true)
    }

    fn cancel_queue_item_inner(
        &mut self,
        selector: CancelSelector<'_>,
        authority: CancelAuthority<'_>,
        now_ms: i64,
        #[cfg(any(test, feature = "test-support"))] inject_commit_fault: bool,
    ) -> Result<CancelledTaskRecord, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cancel_queue_item tx: {e}")))?;

        // 1. Re-verify desktop management pairing & connection atomically inside `BEGIN IMMEDIATE`.
        if let CancelAuthority::ManagementFull {
            desktop_check: Some(chk),
            ..
        } = authority
        {
            verify_desktop_admission_in_tx(&tx, chk, "cancel_task")?;
        }

        // 2. Locate the target item in `delivery_queue` (or classify legacy/missing rows cleanly).
        let item_opt = if self.schema_version >= 3 {
            match selector {
                CancelSelector::MessageId(id) => load_queue_item_by_message_id_in_conn(&tx, id)?,
                CancelSelector::OperationId(op_id) => {
                    load_queue_item_by_operation_id_in_conn(&tx, op_id)?
                }
            }
        } else {
            None
        };

        let Some(item) = item_opt else {
            return Err(match selector {
                CancelSelector::MessageId(id) => classify_missing_or_legacy_for_cancel_in_tx(
                    &tx,
                    self.schema_version,
                    id,
                    authority,
                    false,
                )?,
                CancelSelector::OperationId(op_id) => {
                    let op_row: Option<(String, String, String, Option<String>)> = tx
                        .query_row(
                            "SELECT principal_id, method, state, request_id
                             FROM operations WHERE operation_id = ?1",
                            params![op_id],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .optional()
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("lookup operation for cancel {op_id}: {e}"),
                            )
                        })?;
                    match op_row {
                        Some((principal_id, method, op_state, req_id)) => {
                            if let CancelAuthority::OrdinaryAgent { from_instance_id } = authority {
                                if principal_id != from_instance_id {
                                    return Err(PatmatError::new(
                                        ErrorCode::NotAuthorized,
                                        format!(
                                            "ordinary agent cannot cancel operation {op_id}; you can only cancel your own pending messages."
                                        ),
                                    )
                                    .with_stage("auth")
                                    .with_operation_id(op_id));
                                }
                            }
                            if let Some(rid) = req_id {
                                classify_missing_or_legacy_for_cancel_in_tx(
                                    &tx,
                                    self.schema_version,
                                    &rid,
                                    authority,
                                    false,
                                )?
                            } else {
                                PatmatError::new(
                                    ErrorCode::CannotCancel,
                                    format!(
                                        "Operation {op_id} ({method}, state={op_state}) has no cancellable queued task."
                                    ),
                                )
                                .with_stage("state")
                                .with_operation_id(op_id)
                                .with_retry_safe(false)
                                .normalized()
                            }
                        }
                        None => PatmatError::new(
                            ErrorCode::UnknownId,
                            format!("operation {op_id} has no durable queue or operation record."),
                        )
                        .with_stage("request")
                        .with_operation_id(op_id),
                    }
                }
            });
        };

        // 3. Enforce caller authorization BEFORE revealing item state.
        let (is_management_caller, is_parent_target, cancel_reason, actor_id) = match authority {
            CancelAuthority::OrdinaryAgent { from_instance_id } => {
                if !is_ordinary_shared_slot_item(
                    &item.from_type,
                    item.origin_class,
                    item.message_kind,
                ) || item.from_id != from_instance_id
                {
                    return Err(PatmatError::new(
                        ErrorCode::NotAuthorized,
                        format!(
                            "ordinary agent cannot cancel {}; you can only cancel your own pending messages.",
                            item.message_id
                        ),
                    )
                    .with_stage("auth")
                    .with_host(item.target_host.as_str())
                    .with_request_id(&item.message_id));
                }
                let parent_target: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM spawn_relations WHERE child_instance_id = ?1 AND parent_instance_id = ?2 AND ended_at IS NULL)",
                        params![item.target_instance_id, from_instance_id],
                        |r| r.get(0),
                    )
                    .unwrap_or(false);
                (false, parent_target, "cancelled_by_sender", from_instance_id)
            }
            CancelAuthority::ManagementFull { actor_id, .. } => {
                (true, false, "cancelled_by_management", actor_id)
            }
        };

        // 4. Refuse non-queued items truthfully (NEVER report cancelled once sending/unknown/running).
        if item.state != QueueItemState::Queued {
            return Err(load_and_classify_non_cancellable_in_tx(
                &tx,
                self.schema_version,
                &item,
                is_management_caller,
                is_parent_target,
                false,
            )?);
        }

        // 5. Atomically transition `queued -> cancelled`.
        let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
        let changed = transition_queued_item_terminal_in_tx(
            &tx,
            self.schema_version,
            &item,
            QueueCancelMode::CancelledByUser {
                reason: cancel_reason,
                actor_id,
            },
            answered_ms,
            now_ms,
        )?;
        if !changed {
            return Err(load_and_classify_non_cancellable_in_tx(
                &tx,
                self.schema_version,
                &item,
                is_management_caller,
                is_parent_target,
                false,
            )?);
        }

        #[cfg(any(test, feature = "test-support"))]
        if inject_commit_fault {
            tx.execute_batch(
                "PRAGMA defer_foreign_keys = ON;
                 INSERT INTO management_connections (
                     connection_id, client_id, conversation_id, connected_at, disconnected_at
                 ) VALUES (
                     'c_fault_inject_cancel_commit', '__patmat_nonexistent_fault_client__', NULL, 0, NULL
                 );",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("inject cancel commit fault: {e}"),
                )
            })?;
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit cancel_queue_item: {e}"),
            )
        })?;

        Ok(CancelledTaskRecord {
            message_id: item.message_id,
            operation_id: item.operation_id,
            message_kind: item.message_kind,
            origin_class: item.origin_class,
            from_type: item.from_type,
            from_id: item.from_id,
            target_host: item.target_host,
            target_session_id: item.target_session_id,
            target_instance_id: item.target_instance_id,
            target_address: item.target_address,
            subject: item.subject,
            cancelled_at: now_ms,
            cancelled_by: actor_id.to_string(),
            reason: cancel_reason.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InstanceRecord, NoticeAdmission, SCHEMA_VERSION, SessionRecord};
    use patmat_core::config::RetentionConfig;
    use patmat_core::evidence::ManagedTurnOutcome;
    use patmat_core::identity::Incarnation;

    struct QueueFixture {
        dir: tempfile::TempDir,
        store: Store,
        sess: SessionRecord,
        sender: InstanceRecord,
        target_a: InstanceRecord,
        target_b: InstanceRecord,
        child: InstanceRecord,
        t0: i64,
    }

    fn setup_queue_fixture() -> QueueFixture {
        let dir = tempfile::tempdir().unwrap();
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open(dir.path(), t0).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/tmp/herdr.sock",
                "gen1",
                t0,
                || [1u8; 16],
            )
            .unwrap();
        let sender = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "s-sender".into(),
                    source: "herdr:claude".into(),
                },
                Some("lead"),
                t0,
                || [2u8; 16],
            )
            .unwrap();
        let target_a = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "s-a".into(),
                    source: "herdr:codex".into(),
                },
                Some("db"),
                t0,
                || [3u8; 16],
            )
            .unwrap();
        let target_b = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "s-b".into(),
                    source: "herdr:claude".into(),
                },
                Some("api"),
                t0,
                || [4u8; 16],
            )
            .unwrap();
        let sp_op = "op_0123456789abcdef0123456789abcd01";
        store
            .reserve_operation(sp_op, &sender.instance_id, "spawn", b"{}", t0)
            .unwrap();
        let (child, _rel) = store
            .commit_spawn_child(
                &sender.instance_id,
                &sess.session_id,
                "w1:p4",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "s-child".into(),
                    source: "herdr:codex".into(),
                },
                Some("worker"),
                sp_op,
                Some("tab-4"),
                t0 + 1,
                || [5u8; 16],
                |_| r#"{"ok":true}"#.into(),
            )
            .unwrap();
        QueueFixture {
            dir,
            store,
            sess,
            sender,
            target_a,
            target_b,
            child,
            t0,
        }
    }

    fn enqueue_peer_ask(
        fx: &mut QueueFixture,
        op_id: &str,
        target: &InstanceRecord,
        body: &str,
        rand_byte: u8,
        now_ms: i64,
    ) -> String {
        let target_addr = format!(
            "{}@{}",
            target.current_name.as_deref().unwrap_or(&target.pane_id),
            target.pane_id
        );
        let meta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::Ask,
            origin_class: QueueOriginClass::Peer,
            from_type: "agent",
            from_id: &fx.sender.instance_id,
            auth_scope: &format!("agent_instance:{}", fx.sender.instance_id),
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: &fx.sess.session_id,
            target_instance_id: &target.instance_id,
            target_pane_id: &target.pane_id,
            target_address: &target_addr,
            target_display: target.current_name.as_deref().unwrap_or(&target.pane_id),
            subject: Some("task"),
        };
        let adm = fx
            .store
            .admit_ask_with_queue(
                &NewAskParams {
                    operation_id: op_id,
                    principal_id: &fx.sender.instance_id,
                    canonical_args: body.as_bytes(),
                    from_type: "agent",
                    from_id: &fx.sender.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&fx.sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &target.instance_id,
                    to_session_id: &fx.sess.session_id,
                    to_pane_id: &target.pane_id,
                    to_address: &target_addr,
                    subject: "task",
                    subject_source: SubjectSource::Explicit,
                    body,
                    id_prefix: "lead",
                    now_ms,
                },
                &meta,
                || Ok([rand_byte; 16]),
                |id| Ok((format!("[pat&mat ask {id}]"), format!("[pat&mat ask {id}]\n{body}"))),
            )
            .unwrap();
        match adm {
            AskAdmission::Admitted { ask_id } => ask_id,
            AskAdmission::Replay { .. } => panic!("unexpected replay"),
        }
    }

    #[test]
    fn crash_recovery_distinguishes_unclaimed_queued_vs_sending_and_pauses_only_affected_target() {
        let mut fx = setup_queue_fixture();
        let target_a = fx.target_a.clone();
        let target_b = fx.target_b.clone();
        let t0 = fx.t0;
        let id_a_sending = enqueue_peer_ask(
            &mut fx,
            "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01",
            &target_a,
            "first to A",
            0x11,
            t0 + 10,
        );
        let id_a_queued = enqueue_peer_ask(
            &mut fx,
            "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa02",
            &target_a,
            "second to A",
            0x12,
            t0 + 20,
        );
        let id_b_queued = enqueue_peer_ask(
            &mut fx,
            "op_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb01",
            &target_b,
            "first to B",
            0x21,
            t0 + 30,
        );

        // Claim send right ONLY for `id_a_sending` (simulating crash mid-host-send on target A).
        assert!(matches!(
            fx.store
                .claim_queue_item_sending(&id_a_sending, fx.t0 + 40)
                .unwrap(),
            QueueClaimResult::Claimed { .. }
        ));
        // Second item on target A cannot overtake head while head is `sending`.
        assert_eq!(
            fx.store
                .claim_queue_item_sending(&id_a_queued, fx.t0 + 45)
                .unwrap(),
            QueueClaimResult::NotHead
        );

        // Drop store and re-open to trigger startup crash recovery!
        let dir_path = fx.dir.path().to_path_buf();
        drop(fx.store);
        let mut recovered = Store::open(&dir_path, fx.t0 + 100).unwrap();

        let item_a1 = recovered.get_queue_item(&id_a_sending).unwrap().unwrap();
        assert_eq!(item_a1.state, QueueItemState::DeliveryUnknown);
        assert_eq!(item_a1.claim_state, SendClaimState::UncertainSent);
        assert_eq!(
            item_a1.last_error_code.as_deref(),
            Some("interrupted_during_send")
        );

        // Target A MUST be paused; second queued item stays confirmed_not_sent and cannot claim!
        let state_a = recovered
            .get_target_queue_state(&target_a.instance_id)
            .unwrap()
            .expect("target A must have paused state");
        assert_eq!(state_a.paused_reason.as_deref(), Some("delivery_unknown"));
        assert_eq!(
            state_a.paused_item_id.as_deref(),
            Some(id_a_sending.as_str())
        );
        let item_a2 = recovered.get_queue_item(&id_a_queued).unwrap().unwrap();
        assert_eq!(item_a2.state, QueueItemState::Queued);
        assert_eq!(item_a2.claim_state, SendClaimState::ConfirmedNotSent);
        assert!(matches!(
            recovered
                .claim_queue_item_sending(&id_a_queued, fx.t0 + 110)
                .unwrap(),
            QueueClaimResult::TargetPaused(_)
        ));

        // Target B was NEVER claimed -> confirmed_not_sent, NOT paused, and immediately claimable!
        assert!(
            recovered
                .get_target_queue_state(&target_b.instance_id)
                .unwrap()
                .is_none()
        );
        let item_b = recovered.get_queue_item(&id_b_queued).unwrap().unwrap();
        assert_eq!(item_b.state, QueueItemState::Queued);
        assert_eq!(item_b.claim_state, SendClaimState::ConfirmedNotSent);
        assert_eq!(
            recovered.list_resumable_queued_targets().unwrap(),
            vec![target_b.instance_id.clone()]
        );
        assert!(matches!(
            recovered
                .claim_queue_item_sending(&id_b_queued, fx.t0 + 120)
                .unwrap(),
            QueueClaimResult::Claimed { .. }
        ));
    }

    #[test]
    fn write_failure_rolls_back_enqueue_atomically_with_zero_rows() {
        let mut fx = setup_queue_fixture();
        let target_a = fx.target_a.clone();
        // Inject a SQLite write failure specifically on `delivery_queue`.
        fx.store
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_queue_insert BEFORE INSERT ON delivery_queue
                 BEGIN SELECT RAISE(ABORT, 'injected_disk_full'); END;",
            )
            .unwrap();

        let meta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::Ask,
            origin_class: QueueOriginClass::Peer,
            from_type: "agent",
            from_id: &fx.sender.instance_id,
            auth_scope: "agent_instance:test",
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: &fx.sess.session_id,
            target_instance_id: &target_a.instance_id,
            target_pane_id: &target_a.pane_id,
            target_address: "db@w1:p2",
            target_display: "db",
            subject: Some("fail"),
        };
        let err = fx
            .store
            .admit_ask_with_queue(
                &NewAskParams {
                    operation_id: "op_ffffffffffffffffffffffffffffff01",
                    principal_id: &fx.sender.instance_id,
                    canonical_args: b"fail-write",
                    from_type: "agent",
                    from_id: &fx.sender.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&fx.sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &target_a.instance_id,
                    to_session_id: &fx.sess.session_id,
                    to_pane_id: &target_a.pane_id,
                    to_address: "db@w1:p2",
                    subject: "fail",
                    subject_source: SubjectSource::Explicit,
                    body: "fail-write",
                    id_prefix: "lead",
                    now_ms: fx.t0 + 10,
                },
                &meta,
                || Ok([0x55; 16]),
                |id| Ok((format!("[pat&mat ask {id}]"), format!("[pat&mat ask {id}]\nfail"))),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::StoreFailure);
        assert_eq!(err.exit_code, 10);

        // Entire Transaction A rolled back: 0 ops, 0 asks, 0 deliveries, 0 delivery_queue rows.
        for table in ["asks", "deliveries", "delivery_queue"] {
            let cnt: i64 = fx
                .store
                .connection()
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(cnt, 0, "{table} must have 0 rows after rollback");
        }
        assert!(
            fx.store
                .get_operation("op_ffffffffffffffffffffffffffffff01")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn target_exit_and_same_name_reopen_never_redirects_queued_items() {
        let mut fx = setup_queue_fixture();
        let target_a = fx.target_a.clone();
        let t0 = fx.t0;
        let id1 = enqueue_peer_ask(
            &mut fx,
            "op_eeeeeeeeeeeeeeeeeeeeeeeeeeeeee01",
            &target_a,
            "pending before exit",
            0x31,
            t0 + 10,
        );
        // Also enqueue a notice to target_a.
        let notice_meta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::Tell,
            origin_class: QueueOriginClass::Peer,
            from_type: "agent",
            from_id: &fx.sender.instance_id,
            auth_scope: "agent_instance:test",
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: &fx.sess.session_id,
            target_instance_id: &target_a.instance_id,
            target_pane_id: &target_a.pane_id,
            target_address: "db@w1:p2",
            target_display: "db",
            subject: None,
        };
        let notice_id = match fx
            .store
            .admit_notice_with_queue(
                "op_eeeeeeeeeeeeeeeeeeeeeeeeeeeeee02",
                &fx.sender.instance_id,
                b"notice before exit",
                &fx.sender.instance_id,
                &target_a.instance_id,
                "lead",
                fx.t0 + 20,
                &notice_meta,
                || Ok([0x32; 16]),
                |id| Ok((format!("[pat&mat tell {id}]"), format!("[pat&mat tell {id}]\nhi"))),
            )
            .unwrap()
        {
            NoticeAdmission::Admitted { message_id } => message_id,
            NoticeAdmission::Replay { .. } => panic!("unexpected replay"),
        };

        // Reconcile a brand-new same-name instance `db` on the same pane `w1:p2`!
        let (reopened, _status, archived) = fx
            .store
            .reconcile_instance_full(
                &fx.sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "s-a-reopened".into(),
                    source: "herdr:codex".into(),
                },
                Some("db"),
                fx.t0 + 50,
                || [0x99; 16],
            )
            .unwrap();
        assert_ne!(reopened.instance_id, target_a.instance_id);
        assert!(archived.contains(&id1));

        // Old queued ask & notice MUST be terminated (`ended_target_gone`) with `deliveries.state='failed'`.
        let q_ask = fx.store.get_queue_item(&id1).unwrap().unwrap();
        assert_eq!(q_ask.state, QueueItemState::EndedTargetGone);
        assert_eq!(q_ask.claim_state, SendClaimState::ConfirmedNotSent);
        assert_eq!(
            fx.store.get_ask_record(&id1).unwrap().unwrap().delivery,
            "failed"
        );
        let q_tell = fx.store.get_queue_item(&notice_id).unwrap().unwrap();
        assert_eq!(q_tell.state, QueueItemState::EndedTargetGone);
        assert!(q_tell.rendered_envelope.is_empty(), "tell body cleared on termination");

        // Reopened same-name instance has ZERO pending queued items!
        assert!(
            fx.store
                .list_pending_queue_items_for_target(&reopened.instance_id)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn subagent_management_queue_serializes_turns_and_blocks_parent_with_verifiable_busy_reason() {
        let mut fx = setup_queue_fixture();
        let child = fx.child.clone();
        fx.store
            .upsert_management_client(
                "desktop",
                "claude_desktop",
                "Desktop",
                "strong",
                &[0x11u8; 32],
                fx.t0,
            )
            .unwrap();

        // Enqueue TWO management messages to the sub-agent (queued one-by-one, never merged).
        let enqueue_mgmt = |store: &mut Store, op: &str, body: &str, byte: u8, ts: i64| -> String {
            let meta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::Ask,
                origin_class: QueueOriginClass::Management,
                from_type: "management",
                from_id: "mgr:desktop",
                auth_scope: "management_client:desktop",
                auth_connection_id: Some("conn_1"),
                auth_conversation_id: Some("v_1"),
                target_host: HostKind::Herdr,
                target_session_id: &fx.sess.session_id,
                target_instance_id: &child.instance_id,
                target_pane_id: &child.pane_id,
                target_address: "worker@w1:p4",
                target_display: "worker",
                subject: Some("mgmt-task"),
            };
            match store
                .admit_management_subagent_queue_item(
                    &NewAskParams {
                        operation_id: op,
                        principal_id: "mgr:desktop",
                        canonical_args: body.as_bytes(),
                        from_type: "management",
                        from_id: "mgr:desktop",
                        from_connection_id: Some("conn_1"),
                        from_conversation_id: Some("v_1"),
                        from_address: "desktop",
                        from_session_id: None,
                        from_pane_id: None,
                        to_instance_id: &child.instance_id,
                        to_session_id: &fx.sess.session_id,
                        to_pane_id: &child.pane_id,
                        to_address: "worker@w1:p4",
                        subject: "mgmt-task",
                        subject_source: SubjectSource::Explicit,
                        body,
                        id_prefix: "mgr",
                        now_ms: ts,
                    },
                    &meta,
                    || Ok([byte; 16]),
                    |id| Ok((format!("[pat&mat ask {id}]"), format!("[pat&mat ask {id}]\n{body}"))),
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                AskAdmission::Replay { .. } => panic!("unexpected replay"),
            }
        };

        let m1 = enqueue_mgmt(
            &mut fx.store,
            "op_11111111111111111111111111111101",
            "first mgmt task",
            0x41,
            fx.t0 + 10,
        );
        let m2 = enqueue_mgmt(
            &mut fx.store,
            "op_11111111111111111111111111111102",
            "second mgmt task",
            0x42,
            fx.t0 + 20,
        );
        let pending = fx
            .store
            .list_pending_queue_items_for_target(&child.instance_id)
            .unwrap();
        assert_eq!(pending.len(), 2, "management messages must stay separate, never merged");
        assert_eq!(pending[0].message_id, m1);
        assert_eq!(pending[1].message_id, m2);

        // Even BEFORE m1 is claimed (no open managed turn yet!), parent CANNOT start a new turn!
        let parent_err = fx
            .store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_22222222222222222222222222222201",
                    principal_id: &fx.sender.instance_id,
                    canonical_args: b"parent attempt",
                    from_type: "agent",
                    from_id: &fx.sender.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&fx.sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &child.instance_id,
                    to_session_id: &fx.sess.session_id,
                    to_pane_id: &child.pane_id,
                    to_address: "worker@w1:p4",
                    subject: "parent",
                    subject_source: SubjectSource::Explicit,
                    body: "parent attempt",
                    id_prefix: "lead",
                    now_ms: fx.t0 + 25,
                },
                || Ok([0x43; 16]),
            )
            .unwrap_err();
        assert_eq!(parent_err.code, ErrorCode::ChildWorking);
        assert_eq!(parent_err.exit_code, 11);
        assert!(parent_err.message.contains("2 pending management task(s)"));
        assert!(parent_err.message.contains(&m1));
        assert!(parent_err.message.contains("mgr:desktop"));

        // Claiming m1 atomically opens Turn 1 and delivers it.
        let claim1 = fx
            .store
            .claim_queue_item_sending(&m1, fx.t0 + 30)
            .unwrap();
        let (item1, turn1) = match claim1 {
            QueueClaimResult::Claimed {
                item, opened_turn, ..
            } => (item, opened_turn.expect("must open turn 1")),
            other => panic!("expected Claimed, got {other:?}"),
        };
        assert_eq!(turn1.turn, 1);
        fx.store
            .finish_queue_item_delivered(
                &item1,
                ExecutionState::Started,
                None,
                r#"{"receipt":true}"#,
                None,
                false,
                fx.t0 + 35,
            )
            .unwrap();

        // While Turn 1 is open, claiming m2 MUST return TurnBusy(OpenTurn) — single active turn!
        assert!(matches!(
            fx.store.claim_queue_item_sending(&m2, fx.t0 + 40).unwrap(),
            QueueClaimResult::TurnBusy(SubagentBusyReason::OpenTurn { turn: 1, .. })
        ));
        // Parent is STILL blocked with verifiable OpenTurn reason showing initiator `management:mgr:desktop`.
        let busy = fx
            .store
            .check_subagent_busy(&child.instance_id)
            .unwrap()
            .expect("must report busy");
        assert!(matches!(
            busy,
            SubagentBusyReason::OpenTurn {
                turn: 1,
                ref initiator_type,
                ref initiator_id,
                ..
            } if initiator_type == "management" && initiator_id == "mgr:desktop"
        ));

        // Closing Turn 1 lets m2 claim and open Turn 2!
        fx.store
            .close_managed_turn(&m1, ManagedTurnOutcome::Answered, fx.t0 + 50)
            .unwrap();
        let claim2 = fx
            .store
            .claim_queue_item_sending(&m2, fx.t0 + 55)
            .unwrap();
        match claim2 {
            QueueClaimResult::Claimed { opened_turn, .. } => {
                assert_eq!(opened_turn.expect("must open turn 2").turn, 2);
            }
            other => panic!("expected Turn 2 claim, got {other:?}"),
        }
    }

    #[test]
    fn v2_to_v3_upgrade_and_cleanup_keep_foreign_keys_clean() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = 1_700_000_000_000i64;
        // Open v2 store directly using v1+v2 migrations.
        let v2_migrations: &[(i64, &str)] = &[
            (1, include_str!("migrations/0001_initial.sql")),
            (2, include_str!("migrations/0002_phase2.sql")),
        ];
        {
            let mut v2 = Store::open_with_migrations(dir.path(), t0, 2, v2_migrations).unwrap();
            assert_eq!(v2.schema_version(), 2);
            let _ = v2
                .upsert_workspace_session(HostKind::Hc, "app", "default", "g1", t0, || [7u8; 16])
                .unwrap();
        }
        // Upgrade cleanly to v3 (`SCHEMA_VERSION = 3`) with backup.
        let mut store = Store::open(dir.path(), t0 + 100).unwrap();
        assert_eq!(store.schema_version(), SCHEMA_VERSION);
        assert!(
            dir.path()
                .join("backups")
                .join(format!("state-v2-{}.sqlite3", t0 + 100))
                .exists()
        );
        // Run cleanup far in the future and confirm `PRAGMA foreign_key_check` == 0.
        let _ = store
            .run_cleanup_with_policy(t0 + 100 * 86_400_000, &RetentionConfig::default())
            .unwrap();
        let fk_violations: usize = store
            .connection()
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query_map([], |_| Ok(()))
            .unwrap()
            .count();
        assert_eq!(fk_violations, 0);
    }

    #[test]
    fn issue40_shared_ordinary_slot_dedup_replace_and_isolation_across_ask_tell_and_mgmt() {
        let mut fx = setup_queue_fixture();
        let sender_id = fx.sender.instance_id.clone();
        let other_sender = fx.target_b.clone();
        let target_a = fx.target_a.clone();
        let sess_id = fx.sess.session_id.clone();

        let mk_ask_meta = |from_id: &str, origin: QueueOriginClass, scope: &str| QueueEnqueueMeta {
            message_kind: QueueMessageKind::Ask,
            origin_class: origin,
            from_type: if origin == QueueOriginClass::Management {
                "management"
            } else {
                "agent"
            },
            from_id: Box::leak(from_id.to_string().into_boxed_str()),
            auth_scope: Box::leak(scope.to_string().into_boxed_str()),
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: Box::leak(sess_id.clone().into_boxed_str()),
            target_instance_id: Box::leak(target_a.instance_id.clone().into_boxed_str()),
            target_pane_id: Box::leak(target_a.pane_id.clone().into_boxed_str()),
            target_address: "db@w1:p2",
            target_display: "db",
            subject: Some("slot-test"),
        };

        let slot_default = PendingSlotPolicy {
            enforce_ordinary_slot: true,
            replace: false,
            replace_id: None,
        };

        // 1. Admit initial ordinary ask `a1` at t0+10.
        let m1_meta = mk_ask_meta(
            &sender_id,
            QueueOriginClass::Peer,
            &format!("agent_instance:{sender_id}"),
        );
        let a1 = match fx
            .store
            .admit_ask_with_slot(
                &NewAskParams {
                    operation_id: "op_40000000000000000000000000000001",
                    principal_id: &sender_id,
                    canonical_args: b"v1",
                    from_type: "agent",
                    from_id: &sender_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &target_a.instance_id,
                    to_session_id: &sess_id,
                    to_pane_id: &target_a.pane_id,
                    to_address: "db@w1:p2",
                    subject: "first",
                    subject_source: SubjectSource::Explicit,
                    body: "original ask body",
                    id_prefix: "lead",
                    now_ms: fx.t0 + 10,
                },
                &m1_meta,
                slot_default,
                || Ok([0x41; 16]),
                |id| Ok((format!("[pat&mat ask {id}]"), format!("[pat&mat ask {id}]\noriginal ask body"))),
            )
            .unwrap()
        {
            QueuedAskAdmission::Admitted { ask_id, replaced_id } => {
                assert!(replaced_id.is_none());
                ask_id
            }
            other => panic!("expected Admitted, got {other:?}"),
        };

        // 2. Duplicate ask from same sender at t0+3500 returns PendingSlotOccupied with existing id, body & waited_ms without mutating `a1`.
        match fx
            .store
            .admit_ask_with_slot(
                &NewAskParams {
                    operation_id: "op_40000000000000000000000000000002",
                    principal_id: &sender_id,
                    canonical_args: b"v2-dup",
                    from_type: "agent",
                    from_id: &sender_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &target_a.instance_id,
                    to_session_id: &sess_id,
                    to_pane_id: &target_a.pane_id,
                    to_address: "db@w1:p2",
                    subject: "dup",
                    subject_source: SubjectSource::Explicit,
                    body: "should not overwrite",
                    id_prefix: "lead",
                    now_ms: fx.t0 + 3510,
                },
                &m1_meta,
                slot_default,
                || Ok([0x42; 16]),
                |id| Ok((id.to_string(), "should not overwrite".to_string())),
            )
            .unwrap()
        {
            QueuedAskAdmission::PendingSlotOccupied(existing) => {
                assert_eq!(existing.message_id, a1);
                assert_eq!(existing.message_kind, QueueMessageKind::Ask);
                assert_eq!(existing.body, "original ask body");
                assert_eq!(existing.waited_ms, 3500);
            }
            other => panic!("expected PendingSlotOccupied, got {other:?}"),
        }

        // 3. Duplicate `tell` from the SAME sender to the SAME target shares the same pending slot!
        let tell_meta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::Tell,
            origin_class: QueueOriginClass::Peer,
            from_type: "agent",
            from_id: &sender_id,
            auth_scope: &format!("agent_instance:{sender_id}"),
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: &sess_id,
            target_instance_id: &target_a.instance_id,
            target_pane_id: &target_a.pane_id,
            target_address: "db@w1:p2",
            target_display: "db",
            subject: None,
        };
        match fx
            .store
            .admit_notice_with_slot(
                "op_40000000000000000000000000000003",
                &sender_id,
                b"tell-dup",
                &sender_id,
                &target_a.instance_id,
                "lead",
                fx.t0 + 4010,
                &tell_meta,
                slot_default,
                || Ok([0x43; 16]),
                |id| Ok((id.to_string(), "tell dup".to_string())),
            )
            .unwrap()
        {
            QueuedNoticeAdmission::PendingSlotOccupied(existing) => {
                assert_eq!(existing.message_id, a1);
                assert_eq!(existing.body, "original ask body");
                assert_eq!(existing.waited_ms, 4000);
            }
            other => panic!("expected PendingSlotOccupied on tell, got {other:?}"),
        }

        // 4. Explicit replace (`ask -> tell`) atomically replaces `a1` with `t2`, recording `replaced_by`.
        let t2 = match fx
            .store
            .admit_notice_with_slot(
                "op_40000000000000000000000000000004",
                &sender_id,
                b"tell-replace",
                &sender_id,
                &target_a.instance_id,
                "lead",
                fx.t0 + 5010,
                &tell_meta,
                PendingSlotPolicy {
                    enforce_ordinary_slot: true,
                    replace: true,
                    replace_id: Some(&a1),
                },
                || Ok([0x44; 16]),
                |id| {
                    let env = patmat_core::envelope::render_tell_envelope(
                        id,
                        "lead@w1:p1",
                        "db@w1:p2",
                        "replaced with tell body",
                    )
                    .unwrap();
                    Ok((env.marker, env.text))
                },
            )
            .unwrap()
        {
            QueuedNoticeAdmission::Admitted {
                message_id,
                replaced_id,
            } => {
                assert_eq!(replaced_id.as_deref(), Some(a1.as_str()));
                message_id
            }
            other => panic!("expected Admitted replace ask->tell, got {other:?}"),
        };
        let a1_rec = fx.store.get_ask_record(&a1).unwrap().unwrap();
        assert_eq!(a1_rec.queue_state.as_deref(), Some("replaced"));
        assert_eq!(a1_rec.replaced_by.as_deref(), Some(t2.as_str()));
        assert_eq!(a1_rec.delivery, "failed");

        // 5. Duplicate `ask` now sees the pending `tell` body (`t2`) extracted cleanly!
        match fx
            .store
            .admit_ask_with_slot(
                &NewAskParams {
                    operation_id: "op_40000000000000000000000000000005",
                    principal_id: &sender_id,
                    canonical_args: b"ask-dup-over-tell",
                    from_type: "agent",
                    from_id: &sender_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &target_a.instance_id,
                    to_session_id: &sess_id,
                    to_pane_id: &target_a.pane_id,
                    to_address: "db@w1:p2",
                    subject: "dup",
                    subject_source: SubjectSource::Explicit,
                    body: "blocked by tell",
                    id_prefix: "lead",
                    now_ms: fx.t0 + 6010,
                },
                &m1_meta,
                slot_default,
                || Ok([0x45; 16]),
                |id| Ok((id.to_string(), "blocked".to_string())),
            )
            .unwrap()
        {
            QueuedAskAdmission::PendingSlotOccupied(existing) => {
                assert_eq!(existing.message_id, t2);
                assert_eq!(existing.message_kind, QueueMessageKind::Tell);
                assert_eq!(existing.body, "replaced with tell body");
                assert_eq!(existing.waited_ms, 1000);
            }
            other => panic!("expected PendingSlotOccupied showing tell body, got {other:?}"),
        }

        // 6. Different sender AND multiple management commands do NOT collide or overwrite.
        let other_meta = mk_ask_meta(
            &other_sender.instance_id,
            QueueOriginClass::Peer,
            &format!("agent_instance:{}", other_sender.instance_id),
        );
        let a_other = fx
            .store
            .admit_ask_with_slot(
                &NewAskParams {
                    operation_id: "op_40000000000000000000000000000006",
                    principal_id: &other_sender.instance_id,
                    canonical_args: b"other-sender",
                    from_type: "agent",
                    from_id: &other_sender.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "api@w1:p3",
                    from_session_id: Some(&sess_id),
                    from_pane_id: Some("w1:p3"),
                    to_instance_id: &target_a.instance_id,
                    to_session_id: &sess_id,
                    to_pane_id: &target_a.pane_id,
                    to_address: "db@w1:p2",
                    subject: "other",
                    subject_source: SubjectSource::Explicit,
                    body: "from other sender",
                    id_prefix: "api",
                    now_ms: fx.t0 + 6100,
                },
                &other_meta,
                slot_default,
                || Ok([0x46; 16]),
                |id| Ok((id.to_string(), "other".to_string())),
            )
            .unwrap();
        assert!(matches!(a_other, QueuedAskAdmission::Admitted { replaced_id: None, .. }));

        let mgmt_meta = mk_ask_meta(
            "claude-desktop",
            QueueOriginClass::Management,
            "management_client:claude-desktop:1000",
        );
        for idx in 1u8..=2 {
            let mgmt_adm = fx
                .store
                .admit_ask_with_slot(
                    &NewAskParams {
                        operation_id: &format!("op_4000000000000000000000000000001{idx}"),
                        principal_id: "claude-desktop",
                        canonical_args: &[idx],
                        from_type: "management",
                        from_id: "claude-desktop",
                        from_connection_id: None,
                        from_conversation_id: None,
                        from_address: "desktop",
                        from_session_id: None,
                        from_pane_id: None,
                        to_instance_id: &target_a.instance_id,
                        to_session_id: &sess_id,
                        to_pane_id: &target_a.pane_id,
                        to_address: "db@w1:p2",
                        subject: "mgmt",
                        subject_source: SubjectSource::Explicit,
                        body: "mgmt command",
                        id_prefix: "mgr",
                        now_ms: fx.t0 + 6200 + i64::from(idx),
                    },
                    &mgmt_meta,
                    slot_default,
                    || Ok([0x50 + idx; 16]),
                    |id| Ok((id.to_string(), "mgmt".to_string())),
                )
                .unwrap();
            assert!(matches!(
                mgmt_adm,
                QueuedAskAdmission::Admitted { replaced_id: None, .. }
            ));
        }

        // Pending list for target_a must now hold [t2, a_other, mgmt1, mgmt2] = 4 items!
        let pending = fx
            .store
            .list_pending_queue_items_for_target(&target_a.instance_id)
            .unwrap();
        assert_eq!(pending.len(), 4);
        assert_eq!(pending[0].message_id, t2);
    }

    #[test]
    fn issue40_cancel_auth_non_cancellable_states_and_commit_fault_rollback() {
        let mut fx = setup_queue_fixture();
        let sender_id = fx.sender.instance_id.clone();
        let other_id = fx.target_b.instance_id.clone();
        let target_a = fx.target_a.clone();
        let t0 = fx.t0;

        let a1 = enqueue_peer_ask(
            &mut fx,
            "op_40000000000000000000000000000101",
            &target_a,
            "task 1",
            0x61,
            t0 + 10,
        );

        // 1. Another ordinary sender cannot cancel `a1` (`NotAuthorized`).
        let unauth = fx
            .store
            .cancel_queue_item(
                CancelSelector::MessageId(&a1),
                CancelAuthority::OrdinaryAgent {
                    from_instance_id: &other_id,
                },
                fx.t0 + 20,
            )
            .unwrap_err();
        assert_eq!(unauth.code, ErrorCode::NotAuthorized);

        // 2. Commit fault on cancel rolls back completely — `a1` stays `queued`!
        let fault = fx
            .store
            .cancel_queue_item_with_commit_fault(
                CancelSelector::MessageId(&a1),
                CancelAuthority::OrdinaryAgent {
                    from_instance_id: &sender_id,
                },
                fx.t0 + 25,
            )
            .unwrap_err();
        assert_eq!(fault.code, ErrorCode::StoreFailure);
        assert_eq!(
            fx.store.get_queue_item(&a1).unwrap().unwrap().state,
            QueueItemState::Queued
        );

        // 3. Real cancel by sender succeeds; second cancel fails with `CannotCancel`.
        let cancelled = fx
            .store
            .cancel_queue_item(
                CancelSelector::MessageId(&a1),
                CancelAuthority::OrdinaryAgent {
                    from_instance_id: &sender_id,
                },
                fx.t0 + 30,
            )
            .unwrap();
        assert_eq!(cancelled.message_id, a1);
        assert_eq!(cancelled.reason, "cancelled_by_sender");
        let a1_rec = fx.store.get_ask_record(&a1).unwrap().unwrap();
        assert_eq!(a1_rec.queue_state.as_deref(), Some("cancelled"));
        assert_eq!(a1_rec.cancel_reason.as_deref(), Some("cancelled_by_sender"));

        let second = fx
            .store
            .cancel_queue_item(
                CancelSelector::MessageId(&a1),
                CancelAuthority::ManagementFull {
                    actor_id: "manage_cli",
                    desktop_check: None,
                },
                fx.t0 + 35,
            )
            .unwrap_err();
        assert_eq!(second.code, ErrorCode::CannotCancel);

        // 4. Once claimed (`sending`) or `delivered` (running), NEVER report cancelled; guide to interrupt!
        let a2 = enqueue_peer_ask(
            &mut fx,
            "op_40000000000000000000000000000102",
            &target_a,
            "task 2",
            0x62,
            t0 + 40,
        );
        let claimed = match fx.store.claim_queue_item_sending(&a2, fx.t0 + 45).unwrap() {
            QueueClaimResult::Claimed { item, .. } => *item,
            other => panic!("expected Claimed, got {other:?}"),
        };
        let err_sending = fx
            .store
            .cancel_queue_item(
                CancelSelector::MessageId(&a2),
                CancelAuthority::ManagementFull {
                    actor_id: "manage_cli",
                    desktop_check: None,
                },
                fx.t0 + 50,
            )
            .unwrap_err();
        assert_eq!(err_sending.code, ErrorCode::CannotCancel);
        assert!(err_sending.message.contains("already started"));
        assert_eq!(err_sending.delivery, Some(DeliveryCertainty::Sending));

        fx.store
            .finish_queue_item_delivered(
                &claimed,
                ExecutionState::Started,
                None,
                r#"{"receipt":true}"#,
                None,
                false,
                fx.t0 + 55,
            )
            .unwrap();
        let err_running = fx
            .store
            .cancel_queue_item(
                CancelSelector::MessageId(&a2),
                CancelAuthority::ManagementFull {
                    actor_id: "manage_cli",
                    desktop_check: None,
                },
                fx.t0 + 60,
            )
            .unwrap_err();
        assert_eq!(err_running.code, ErrorCode::CannotCancel);
        assert!(
            err_running
                .next_step
                .as_deref()
                .unwrap_or("")
                .contains("interrupt_agent")
        );
    }

    #[test]
    fn issue40_revoke_cancels_only_auth_queued_items_disconnect_keeps_and_repair_never_resurrects() {
        let mut fx = setup_queue_fixture();
        let target_a = fx.target_a.clone();
        let sess_id = fx.sess.session_id.clone();

        // Pair client A (paired_at = t0 + 100) and client B (paired_at = t0 + 100).
        let cred_a = [0xAAu8; 32];
        let cred_b = [0xBBu8; 32];
        fx.store
            .upsert_management_client(
                "client-a",
                "claude_desktop",
                "Claude Desktop A",
                "strong",
                &cred_a,
                fx.t0 + 100,
            )
            .unwrap();
        fx.store
            .upsert_management_client(
                "client-b",
                "codex_desktop",
                "Codex Desktop B",
                "strong",
                &cred_b,
                fx.t0 + 100,
            )
            .unwrap();
        let conn_a = "conn_40000000000000000000000000000001";
        fx.store
            .open_management_connection(conn_a, "client-a", None, &cred_a, fx.t0 + 100, fx.t0 + 105)
            .unwrap();

        let enqueue_mgmt = |store: &mut Store,
                            op_id: &str,
                            cid: &str,
                            scope: &str,
                            rand: u8,
                            now_ms: i64|
         -> String {
            let meta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::Ask,
                origin_class: QueueOriginClass::Management,
                from_type: "management",
                from_id: cid,
                auth_scope: scope,
                auth_connection_id: None,
                auth_conversation_id: None,
                target_host: HostKind::Herdr,
                target_session_id: &sess_id,
                target_instance_id: &target_a.instance_id,
                target_pane_id: &target_a.pane_id,
                target_address: "db@w1:p2",
                target_display: "db",
                subject: Some("mgmt"),
            };
            match store
                .admit_ask_with_queue(
                    &NewAskParams {
                        operation_id: op_id,
                        principal_id: cid,
                        canonical_args: op_id.as_bytes(),
                        from_type: "management",
                        from_id: cid,
                        from_connection_id: None,
                        from_conversation_id: None,
                        from_address: cid,
                        from_session_id: None,
                        from_pane_id: None,
                        to_instance_id: &target_a.instance_id,
                        to_session_id: &sess_id,
                        to_pane_id: &target_a.pane_id,
                        to_address: "db@w1:p2",
                        subject: "mgmt",
                        subject_source: SubjectSource::Explicit,
                        body: "do work",
                        id_prefix: "mgr",
                        now_ms,
                    },
                    &meta,
                    || Ok([rand; 16]),
                    |id| Ok((id.to_string(), "do work".to_string())),
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                other => panic!("unexpected {other:?}"),
            }
        };

        let scope_a = patmat_core::queue::format_management_client_auth_scope("client-a", fx.t0 + 100);
        let scope_b = patmat_core::queue::format_management_client_auth_scope("client-b", fx.t0 + 100);

        let a_inflight = enqueue_mgmt(
            &mut fx.store,
            "op_40000000000000000000000000000201",
            "client-a",
            &scope_a,
            0x71,
            fx.t0 + 110,
        );
        let a_queued = enqueue_mgmt(
            &mut fx.store,
            "op_40000000000000000000000000000202",
            "client-a",
            &scope_a,
            0x72,
            fx.t0 + 111,
        );
        let b_queued = enqueue_mgmt(
            &mut fx.store,
            "op_40000000000000000000000000000203",
            "client-b",
            &scope_b,
            0x73,
            fx.t0 + 112,
        );
        let cli_queued = enqueue_mgmt(
            &mut fx.store,
            "op_40000000000000000000000000000204",
            "manage_cli",
            "management_cli",
            0x74,
            fx.t0 + 113,
        );

        // 1. Disconnect `client-a` -> MUST NOT cancel its queued items; `a_inflight` still claims!
        fx.store
            .close_management_connection(conn_a, fx.t0 + 115)
            .unwrap();
        let claimed = match fx
            .store
            .claim_queue_item_sending(&a_inflight, fx.t0 + 120)
            .unwrap()
        {
            QueueClaimResult::Claimed { item, .. } => *item,
            other => panic!("disconnect must not block claim, got {other:?}"),
        };

        // 2. Commit fault during revoke rolls back BOTH revocation AND queued item cancellation!
        let rev_fault = fx
            .store
            .revoke_management_client_with_queue_coordinated_with_commit_fault(
                "client-a",
                fx.t0 + 125,
                || Ok(true),
                || {},
            )
            .unwrap_err();
        assert_eq!(rev_fault.code, ErrorCode::StoreFailure);
        assert!(
            fx.store
                .get_management_client("client-a")
                .unwrap()
                .unwrap()
                .revoked_at
                .is_none()
        );
        assert_eq!(
            fx.store.get_queue_item(&a_queued).unwrap().unwrap().state,
            QueueItemState::Queued
        );

        // 3. Real revoke of `client-a`: cancels ONLY `a_queued`; `a_inflight` stays `sending`;
        //    `b_queued` and `cli_queued` stay `queued`.
        let out = fx
            .store
            .revoke_management_client_with_queue_coordinated(
                "client-a",
                fx.t0 + 130,
                || Ok(true),
                || {},
            )
            .unwrap();
        assert_eq!(out.cancelled_task_ids, vec![a_queued.clone()]);
        assert_eq!(
            fx.store.get_queue_item(&a_inflight).unwrap().unwrap().state,
            QueueItemState::Sending
        );
        assert_eq!(
            fx.store.get_queue_item(&a_queued).unwrap().unwrap().state,
            QueueItemState::Cancelled
        );
        assert_eq!(
            fx.store.get_queue_item(&b_queued).unwrap().unwrap().state,
            QueueItemState::Queued
        );
        assert_eq!(
            fx.store.get_queue_item(&cli_queued).unwrap().unwrap().state,
            QueueItemState::Queued
        );

        // In-flight `a_inflight` finishes delivered cleanly.
        fx.store
            .finish_queue_item_delivered(
                &claimed,
                ExecutionState::Started,
                None,
                r#"{"receipt":true}"#,
                None,
                false,
                fx.t0 + 135,
            )
            .unwrap();

        // 4. Re-pair `client-a` with a new `paired_at` -> NEVER resurrects `a_queued`!
        let cred_a2 = [0xA2u8; 32];
        fx.store
            .upsert_management_client(
                "client-a",
                "claude_desktop",
                "Claude Desktop A",
                "strong",
                &cred_a2,
                fx.t0 + 200,
            )
            .unwrap();
        assert_eq!(
            fx.store.get_queue_item(&a_queued).unwrap().unwrap().state,
            QueueItemState::Cancelled
        );

        // 5. Any leftover `queued` row carrying the OLD `paired_at` generation is rejected at claim
        //    time (`AuthRevoked`) and NEVER acquires send claim!
        let stale_gen = enqueue_mgmt(
            &mut fx.store,
            "op_40000000000000000000000000000205",
            "client-a",
            &scope_a, // old paired_at = t0 + 100 != t0 + 200
            0x75,
            fx.t0 + 205,
        );
        let claim_stale = fx
            .store
            .claim_queue_item_sending(&stale_gen, fx.t0 + 210)
            .unwrap();
        assert_eq!(
            claim_stale,
            QueueClaimResult::AuthRevoked {
                message_id: stale_gen.clone(),
                client_id: "client-a".into(),
            }
        );
        assert_eq!(
            fx.store.get_queue_item(&stale_gen).unwrap().unwrap().state,
            QueueItemState::Cancelled
        );

        // 6. Batch claim path (`claim_next_delivery_batch`) ALSO rejects and atomically cancels
        //    stale-generation / revoked management head items without acquiring send claim!
        let stale_gen_batch = enqueue_mgmt(
            &mut fx.store,
            "op_40000000000000000000000000000206",
            "client-a",
            &scope_a, // old paired_at = t0 + 100 != t0 + 200
            0x76,
            fx.t0 + 215,
        );
        // Cancel `b_queued` and `cli_queued` ahead so `stale_gen_batch` is the queue head.
        let _ = fx.store.cancel_queue_item(
            CancelSelector::MessageId(&b_queued),
            CancelAuthority::ManagementFull {
                actor_id: "mgr:cli:test",
                desktop_check: None,
            },
            fx.t0 + 216,
        );
        let _ = fx.store.cancel_queue_item(
            CancelSelector::MessageId(&cli_queued),
            CancelAuthority::ManagementFull {
                actor_id: "mgr:cli:test",
                desktop_check: None,
            },
            fx.t0 + 217,
        );
        let batch_claim_stale = fx
            .store
            .claim_next_delivery_batch(&target_a.instance_id, None, fx.t0 + 220)
            .unwrap();
        assert_eq!(
            batch_claim_stale,
            QueueBatchClaimResult::AuthRevoked {
                message_id: stale_gen_batch.clone(),
                client_id: "client-a".into(),
            }
        );
        assert_eq!(
            fx.store
                .get_queue_item(&stale_gen_batch)
                .unwrap()
                .unwrap()
                .state,
            QueueItemState::Cancelled
        );
    }

    #[test]
    fn batch_claim_merges_active_peers_respects_management_boundary_and_excludes_inactive_items() {
        use patmat_core::envelope::{
            render_ask_envelope, render_management_ask_envelope, render_tell_envelope,
        };

        let mut fx = setup_queue_fixture();
        let target_a = fx.target_a.clone();
        let t0 = fx.t0;

        let enqueue_peer_ask_real = |fx: &mut QueueFixture, op: &str, body: &str, b: u8, ts: i64| {
            let meta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::Ask,
                origin_class: QueueOriginClass::Peer,
                from_type: "agent",
                from_id: &fx.sender.instance_id,
                auth_scope: "agent_instance:peer",
                auth_connection_id: None,
                auth_conversation_id: None,
                target_host: HostKind::Herdr,
                target_session_id: &fx.sess.session_id,
                target_instance_id: &target_a.instance_id,
                target_pane_id: &target_a.pane_id,
                target_address: "db@w1:p2",
                target_display: "db",
                subject: Some("sub"),
            };
            match fx
                .store
                .admit_ask_with_queue(
                    &NewAskParams {
                        operation_id: op,
                        principal_id: &fx.sender.instance_id,
                        canonical_args: body.as_bytes(),
                        from_type: "agent",
                        from_id: &fx.sender.instance_id,
                        from_connection_id: None,
                        from_conversation_id: None,
                        from_address: "lead@w1:p1",
                        from_session_id: Some(&fx.sess.session_id),
                        from_pane_id: Some("w1:p1"),
                        to_instance_id: &target_a.instance_id,
                        to_session_id: &fx.sess.session_id,
                        to_pane_id: &target_a.pane_id,
                        to_address: "db@w1:p2",
                        subject: "sub",
                        subject_source: SubjectSource::Explicit,
                        body,
                        id_prefix: "lead",
                        now_ms: ts,
                    },
                    &meta,
                    || Ok([b; 16]),
                    |id| {
                        let r = render_ask_envelope(
                            id,
                            "lead",
                            "claude · ~/lead · w1:p1",
                            "lead@w1:p1",
                            "sub",
                            SubjectSource::Explicit,
                            body,
                        )?;
                        Ok((r.marker, r.text))
                    },
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                _ => panic!("unexpected replay"),
            }
        };

        let enqueue_peer_tell_real = |fx: &mut QueueFixture, op: &str, body: &str, b: u8, ts: i64| {
            let meta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::Tell,
                origin_class: QueueOriginClass::Peer,
                from_type: "agent",
                from_id: &fx.sender.instance_id,
                auth_scope: "agent_instance:peer",
                auth_connection_id: None,
                auth_conversation_id: None,
                target_host: HostKind::Herdr,
                target_session_id: &fx.sess.session_id,
                target_instance_id: &target_a.instance_id,
                target_pane_id: &target_a.pane_id,
                target_address: "db@w1:p2",
                target_display: "db",
                subject: None,
            };
            match fx
                .store
                .admit_notice_with_queue(
                    op,
                    &fx.sender.instance_id,
                    body.as_bytes(),
                    &fx.sender.instance_id,
                    &target_a.instance_id,
                    "lead",
                    ts,
                    &meta,
                    || Ok([b; 16]),
                    |id| {
                        let r = render_tell_envelope(id, "lead", "claude · ~/lead · w1:p1", body)?;
                        Ok((r.marker, r.text))
                    },
                )
                .unwrap()
            {
                NoticeAdmission::Admitted { message_id } => message_id,
                _ => panic!("unexpected replay"),
            }
        };

        let enqueue_mgmt_real = |fx: &mut QueueFixture, op: &str, body: &str, b: u8, ts: i64| {
            let meta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::Ask,
                origin_class: QueueOriginClass::Management,
                from_type: "management",
                from_id: "mgr:cli:501",
                auth_scope: "management_cli:mgr:cli:501",
                auth_connection_id: Some("c_1"),
                auth_conversation_id: Some("v_1"),
                target_host: HostKind::Herdr,
                target_session_id: &fx.sess.session_id,
                target_instance_id: &target_a.instance_id,
                target_pane_id: &target_a.pane_id,
                target_address: "db@w1:p2",
                target_display: "db",
                subject: Some("admin"),
            };
            match fx
                .store
                .admit_management_ask_with_queue(
                    &NewAskParams {
                        operation_id: op,
                        principal_id: "mgr:cli:501",
                        canonical_args: body.as_bytes(),
                        from_type: "management",
                        from_id: "mgr:cli:501",
                        from_connection_id: Some("c_1"),
                        from_conversation_id: Some("v_1"),
                        from_address: "mgr:cli:501#c_1",
                        from_session_id: None,
                        from_pane_id: None,
                        to_instance_id: &target_a.instance_id,
                        to_session_id: &fx.sess.session_id,
                        to_pane_id: &target_a.pane_id,
                        to_address: "db@w1:p2",
                        subject: "admin",
                        subject_source: SubjectSource::Explicit,
                        body,
                        id_prefix: "mgr",
                        now_ms: ts,
                    },
                    None,
                    &meta,
                    || Ok([b; 16]),
                    |id| {
                        let r = render_management_ask_envelope(
                            id,
                            "mgr:cli:501#c_1",
                            "admin",
                            SubjectSource::Explicit,
                            body,
                        )?;
                        Ok((r.marker, r.text))
                    },
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                _ => panic!("unexpected replay"),
            }
        };

        let p1 = enqueue_peer_ask_real(
            &mut fx,
            "op_41000000000000000000000000000001",
            "PEER_ASK_1",
            0x01,
            t0 + 1_000,
        );
        let p_cancelled = enqueue_peer_tell_real(
            &mut fx,
            "op_41000000000000000000000000000002",
            "PEER_CANCELLED",
            0x02,
            t0 + 2_000,
        );
        let p2 = enqueue_peer_tell_real(
            &mut fx,
            "op_41000000000000000000000000000003",
            "PEER_TELL_2",
            0x03,
            t0 + 3_000,
        );
        let m1 = enqueue_mgmt_real(
            &mut fx,
            "op_41000000000000000000000000000004",
            "MGMT_BOUNDARY",
            0x04,
            t0 + 4_000,
        );
        let p3 = enqueue_peer_ask_real(
            &mut fx,
            "op_41000000000000000000000000000005",
            "PEER_ASK_3",
            0x05,
            t0 + 5_000,
        );
        let p4 = enqueue_peer_tell_real(
            &mut fx,
            "op_41000000000000000000000000000006",
            "PEER_TELL_4",
            0x06,
            t0 + 6_000,
        );

        // Simulate `p_cancelled` transitioning to `cancelled` BEFORE send-claim time.
        fx.store
            .connection()
            .execute(
                "UPDATE delivery_queue SET state = 'cancelled', claim_state = 'confirmed_not_sent' WHERE message_id = ?1",
                params![p_cancelled],
            )
            .unwrap();

        // Batch 1: claims ONLY active `[p1, p2]` (excludes cancelled, stops before m1).
        let claim1 = fx
            .store
            .claim_next_delivery_batch(&target_a.instance_id, None, t0 + 10_000)
            .unwrap();
        let (items1, payload1, merged1) = match claim1 {
            QueueBatchClaimResult::Claimed {
                items,
                rendered_payload,
                merged,
                ..
            } => (items, rendered_payload, merged),
            other => panic!("expected Claimed batch 1, got {other:?}"),
        };
        assert!(merged1);
        assert_eq!(items1.len(), 2);
        assert_eq!(items1[0].message_id, p1);
        assert_eq!(items1[1].message_id, p2);
        assert!(payload1.contains("PEER_ASK_1"));
        assert!(payload1.contains("PEER_TELL_2"));
        assert!(!payload1.contains("PEER_CANCELLED"));
        assert!(!payload1.contains("MGMT_BOUNDARY"));
        assert!(payload1.contains("waited=9s"));
        assert!(payload1.contains("waited=7s"));

        // Send-claim ownership matches exact batch membership 1:1 in SQLite!
        assert_eq!(fx.store.get_queue_item(&p1).unwrap().unwrap().state, QueueItemState::Sending);
        assert_eq!(fx.store.get_queue_item(&p2).unwrap().unwrap().state, QueueItemState::Sending);
        assert_eq!(fx.store.get_queue_item(&p_cancelled).unwrap().unwrap().state, QueueItemState::Cancelled);
        assert_eq!(fx.store.get_queue_item(&m1).unwrap().unwrap().state, QueueItemState::Queued);
        assert_eq!(fx.store.get_queue_item(&p3).unwrap().unwrap().state, QueueItemState::Queued);
        assert_eq!(fx.store.get_queue_item(&p4).unwrap().unwrap().state, QueueItemState::Queued);

        // Finalize Batch 1 delivered -> tell envelope cleared, both ops completed.
        fx.store
            .finish_queue_batch_delivered(
                &items1,
                ExecutionState::Started,
                None,
                &[
                    r#"{"receipt":true,"batch_size":2,"batch_index":1}"#.into(),
                    r#"{"receipt":true,"batch_size":2,"batch_index":2}"#.into(),
                ],
                &[None, None],
                false,
                t0 + 10_100,
            )
            .unwrap();
        assert_eq!(fx.store.get_queue_item(&p1).unwrap().unwrap().state, QueueItemState::Delivered);
        let q_p2 = fx.store.get_queue_item(&p2).unwrap().unwrap();
        assert_eq!(q_p2.state, QueueItemState::Delivered);
        assert!(q_p2.rendered_envelope.is_empty(), "tell body scrubbed after batch delivery");

        // Batch 2: management `m1` MUST be claimed strictly individually (never merged with p3/p4).
        let claim2 = fx
            .store
            .claim_next_delivery_batch(&target_a.instance_id, None, t0 + 11_000)
            .unwrap();
        let (items2, payload2, merged2) = match claim2 {
            QueueBatchClaimResult::Claimed {
                items,
                rendered_payload,
                merged,
                ..
            } => (items, rendered_payload, merged),
            other => panic!("expected Claimed batch 2, got {other:?}"),
        };
        assert!(!merged2);
        assert_eq!(items2.len(), 1);
        assert_eq!(items2[0].message_id, m1);
        assert!(payload2.contains("MGMT_BOUNDARY"));
        assert!(!payload2.contains("[pat&mat batch"));
        assert_eq!(fx.store.get_queue_item(&p3).unwrap().unwrap().state, QueueItemState::Queued);

        fx.store
            .finish_queue_batch_delivered(
                &items2,
                ExecutionState::Started,
                None,
                &[r#"{"receipt":true}"#.into()],
                &[None],
                false,
                t0 + 11_100,
            )
            .unwrap();

        // Batch 3: `[p3, p4]` after management instruction merge cleanly.
        let claim3 = fx
            .store
            .claim_next_delivery_batch(&target_a.instance_id, None, t0 + 12_000)
            .unwrap();
        let (items3, merged3) = match claim3 {
            QueueBatchClaimResult::Claimed { items, merged, .. } => (items, merged),
            other => panic!("expected Claimed batch 3, got {other:?}"),
        };
        assert!(merged3);
        assert_eq!(items3.len(), 2);
        assert_eq!(items3[0].message_id, p3);
        assert_eq!(items3[1].message_id, p4);

        // Defer Batch 3 back from `sending` -> BOTH revert cleanly to `queued` + `confirmed_not_sent`.
        let deferred = fx
            .store
            .defer_queue_batch(
                &[p3.as_str(), p4.as_str()],
                true,
                DeliveryDeferReason::InputNotEmpty,
                Some("input_not_empty"),
                Some("draft present"),
                false,
                t0 + 12_200,
            )
            .unwrap();
        assert_eq!(deferred, 2);
        for id in [&p3, &p4] {
            let q = fx.store.get_queue_item(id).unwrap().unwrap();
            assert_eq!(q.state, QueueItemState::Queued);
            assert_eq!(q.claim_state, SendClaimState::ConfirmedNotSent);
            assert_eq!(q.defer_reason, Some(DeliveryDeferReason::InputNotEmpty));
        }

        // Re-claim Batch 3 and crash before Transaction C -> BOTH recover as `delivery_unknown`
        // + `uncertain_sent`, and target is paused referencing batch head `p3`!
        let _ = fx
            .store
            .claim_next_delivery_batch(&target_a.instance_id, None, t0 + 13_000)
            .unwrap();
        let dir_path = fx.dir.path().to_path_buf();
        drop(fx.store);
        let recovered = Store::open(&dir_path, t0 + 14_000).unwrap();
        for id in [&p3, &p4] {
            let q = recovered.get_queue_item(id).unwrap().unwrap();
            assert_eq!(q.state, QueueItemState::DeliveryUnknown);
            assert_eq!(q.claim_state, SendClaimState::UncertainSent);
        }
        let tqs = recovered
            .get_target_queue_state(&target_a.instance_id)
            .unwrap()
            .expect("target must be paused after mid-batch crash");
        assert_eq!(tqs.paused_reason.as_deref(), Some("delivery_unknown"));
        assert_eq!(tqs.paused_item_id.as_deref(), Some(p3.as_str()));
    }
}

