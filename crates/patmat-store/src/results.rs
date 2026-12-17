//! SQLite persistence for Phase 3 Issue #43 (`0004_phase3_turns_results.sql`):
//! - Task metadata (`task_results_meta`: task_kind, result_mode, Codex session/offset binding,
//!   auto-result body/evidence, discrepancy & suppression state).
//! - Result reconciliation revision trail (`result_revisions`) for BOTH arrival orders.
//! - Atomic auto-result commit, explicit-after-auto / auto-after-explicit reconciliation.
//! - Atomic original-initiator success-notification suppression (`pending -> skipped`).
//! - Cross-entry summary-by-default task history (`list_task_history`).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use patmat_core::agy_transcript::{AgyConversationMeta, parse_agy_workspace_uris};
use patmat_core::error::{ErrorCode, PatmatError, validate_persisted_evidence_json};
use patmat_core::evidence::{ManagedTurnOutcome, ManagedTurnState, ReplyKind};
use patmat_core::identity::HostKind;
use patmat_core::results::{
    AutoAfterExplicitDecision, AutoResultKind, ExplicitAfterAutoDecision, ResultAvailability,
    ResultMode, ResultSource, SUPPRESSED_BY_INITIATOR_PULL, TaskKind, derive_task_summary_status,
    extract_transcript_session_id_from_stored, is_in_flight_task_status, normalize_cwd_for_match,
    reconcile_auto_after_explicit, reconcile_explicit_after_auto,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{
    PersistedAskRecord, Store, load_ask_in_conn, retention_days_to_ms, store_err,
    turns::{self, ManagedTurnRecord},
};

/// Parameters recorded into `task_results_meta` when admitting an ask/send task (schema v4+).
#[derive(Clone, Debug)]
pub struct NewTaskMetaParams<'a> {
    pub task_kind: TaskKind,
    pub result_mode: ResultMode,
    pub parent_instance_id: Option<&'a str>,
    pub target_cwd: Option<&'a str>,
    pub target_kind: Option<&'a str>,
    pub target_name: Option<&'a str>,
    pub codex_session_id: Option<&'a str>,
    pub input_marker: Option<&'a str>,
    pub transcript_path: Option<&'a str>,
    pub transcript_baseline_offset: Option<i64>,
}

/// Persisted row from `task_results_meta`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskResultMetaRecord {
    pub ask_id: String,
    pub task_kind: TaskKind,
    pub result_mode: ResultMode,
    pub parent_instance_id: Option<String>,
    pub target_cwd: Option<String>,
    pub target_kind: Option<String>,
    pub target_name: Option<String>,
    pub codex_session_id: Option<String>,
    pub input_marker: Option<String>,
    pub transcript_path: Option<String>,
    pub transcript_baseline_offset: Option<i64>,
    pub result_source: ResultSource,
    pub result_availability: ResultAvailability,
    pub auto_result_kind: Option<AutoResultKind>,
    pub auto_result_body: Option<String>,
    pub auto_result_evidence_json: Option<String>,
    pub auto_result_saved_at: Option<i64>,
    pub discrepancy_detected: bool,
    pub discrepancy_notified_at: Option<i64>,
    pub completed_at: Option<i64>,
    pub initiator_pulled_at: Option<i64>,
    pub notification_suppressed_at: Option<i64>,
    pub updated_at: i64,
}

/// Persisted row from `result_revisions`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultRevisionRecord {
    pub ask_id: String,
    pub revision_seq: i64,
    pub source: String,
    pub kind: String,
    pub body: Option<String>,
    pub evidence_json: Option<String>,
    pub discrepancy_against_prev: bool,
    pub created_at: i64,
}

/// Outcome of atomically committing a matched Codex automatic result.
#[derive(Clone, Debug)]
pub enum AutoResultCommitOutcome {
    /// Committed as the primary auto-result on a previously unanswered work item.
    CommittedNew {
        record: Box<PersistedAskRecord>,
        closed_turn: Option<ManagedTurnRecord>,
        notify_agent: bool,
    },
    /// Explicit `reply` was ALREADY committed earlier; recorded auto-result in the revision trail
    /// (preserving discrepancy trace if content differed) without reopening or overwriting reply.
    RecordedAfterExplicit {
        discrepancy: bool,
        record: Box<PersistedAskRecord>,
    },
    /// Auto-result was already persisted earlier (idempotent no-op).
    AlreadyRecorded,
    /// Work item is ineligible (wrong `result_mode`, delivery failed, or closed non-auto turn).
    SkippedIneligible,
}

/// Reconciliation mode produced inside `commit_reply` when an explicit reply commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyReconcileMode {
    /// Standard explicit reply (no prior auto-result existed).
    Standard,
    /// Explicit reply superseded an earlier auto-result with identical normalized content
    /// (deduplicated; do NOT double-notify original initiator).
    DeduplicatedAgainstAuto,
    /// Explicit reply superseded an earlier auto-result with differing content or refusal
    /// (discrepancy trace preserved; MUST notify original initiator!).
    CorrectedAuto,
}

/// Candidate work item returned for background/on-demand Codex auto-result observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAutoResultCandidate {
    pub ask_id: String,
    pub to_instance_id: String,
    pub to_session_id: String,
    pub to_pane_id: String,
    pub to_address: String,
    pub to_host: HostKind,
    pub from_type: String,
    pub from_id: String,
    pub delivery: String,
    pub created_at: i64,
    pub has_explicit_reply: bool,
    pub target_cwd: Option<String>,
    pub target_kind: Option<String>,
    pub codex_session_id: Option<String>,
    pub input_marker: Option<String>,
    pub transcript_path: Option<String>,
    pub transcript_baseline_offset: Option<i64>,
    pub instance_incarnation_kind: String,
    pub instance_incarnation_value: String,
    pub instance_ended_at: Option<i64>,
}

/// Currently active, actually-delivered (not queued/failed/answered/completed) ask targeting
/// an instance (used for Main Agent `peek_agent`, `answer_dialog`, and `interrupt_agent`, #37).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveInstanceAsk {
    pub ask_id: String,
    pub from_type: String,
    pub subject: String,
    pub created_at: i64,
    pub result_mode: ResultMode,
}

/// Summary of other live peer instances of the same CLI kind for strict transcript attribution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveTranscriptPeerInfo {
    pub verified_session_ids: Vec<String>,
    pub unverified_ambiguous_count: usize,
    pub duplicate_session_id_conflict: bool,
}

/// Read-only inspection of AGY's optional `conversation_summaries.db` (strictly `OPEN_READ_ONLY`,
/// never creating or mutating AGY's database). Returns an empty map if absent or unreadable.
pub fn read_agy_conversation_summaries_ro(db_path: &Path) -> BTreeMap<String, AgyConversationMeta> {
    let mut out = BTreeMap::new();
    if !db_path.is_file() {
        return out;
    }
    let Ok(conn) = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return out;
    };
    let _ = conn.busy_timeout(Duration::from_millis(50));
    let Ok(mut stmt) = conn.prepare(
        "SELECT conversation_id, workspace_uris, status, parent_conversation_id, nesting_depth, not_fully_idle
         FROM conversation_summaries",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        let cid: String = row.get(0)?;
        let uris_raw: String = row.get::<_, Option<String>>(1)?.unwrap_or_default();
        let status: String = row.get::<_, Option<String>>(2)?.unwrap_or_default();
        let parent_cid: String = row.get::<_, Option<String>>(3)?.unwrap_or_default();
        let nesting_depth: i64 = row.get::<_, Option<i64>>(4)?.unwrap_or(0);
        let not_fully_idle_i: i64 = row.get::<_, Option<i64>>(5)?.unwrap_or(0);
        Ok(AgyConversationMeta {
            conversation_id: cid,
            workspaces: parse_agy_workspace_uris(&uris_raw),
            is_nested_subagent: nesting_depth > 0 || !parent_cid.trim().is_empty(),
            run_status: (!status.trim().is_empty()).then_some(status),
            not_fully_idle: Some(not_fully_idle_i != 0),
        })
    }) else {
        return out;
    };
    for meta in rows.flatten() {
        out.insert(meta.conversation_id.clone(), meta);
    }
    out
}

/// Filter criteria for `Store::list_task_history` (`list_tasks`, #43 AC5).
#[derive(Clone, Debug, Default)]
pub struct TaskHistoryFilter<'a> {
    pub project: Option<&'a str>,
    pub agent: Option<&'a str>,
    pub status: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    pub limit: usize,
}

/// Summary-only task history row (NEVER loads full prompt or reply bodies).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskHistoryRow {
    pub id: String,
    pub operation_id: String,
    pub task_kind: String,
    pub result_mode: String,
    pub origin_type: String,
    pub origin_id: String,
    pub origin_address: String,
    pub parent_instance_id: Option<String>,
    pub target_instance_id: String,
    pub target_host: HostKind,
    pub target_session_id: String,
    pub target_session_name: String,
    pub target_pane_id: String,
    pub target_address: String,
    pub target_kind: Option<String>,
    pub target_name: Option<String>,
    pub project: Option<String>,
    pub subject: String,
    pub status: String,
    pub delivery: String,
    pub execution: String,
    pub answer: String,
    pub acceptance: String,
    pub turn: Option<i64>,
    pub turn_state: Option<ManagedTurnState>,
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    pub result_source: Option<String>,
    pub result_availability: Option<String>,
    pub discrepancy_detected: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub completed_at: Option<i64>,
    pub elapsed_ms: i64,
}

pub(crate) fn insert_task_results_meta_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    meta: &NewTaskMetaParams<'_>,
    now_ms: i64,
) -> Result<(), PatmatError> {
    if schema_version < 4 {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO task_results_meta (
            ask_id, task_kind, result_mode, parent_instance_id, target_cwd,
            target_kind, target_name, codex_session_id, input_marker,
            transcript_path, transcript_baseline_offset,
            result_source, result_availability, discrepancy_detected, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'none', 'pending', 0, ?12)
         ON CONFLICT(ask_id) DO UPDATE SET
            task_kind = excluded.task_kind,
            result_mode = excluded.result_mode,
            parent_instance_id = COALESCE(excluded.parent_instance_id, task_results_meta.parent_instance_id),
            target_cwd = COALESCE(excluded.target_cwd, task_results_meta.target_cwd),
            target_kind = COALESCE(excluded.target_kind, task_results_meta.target_kind),
            target_name = COALESCE(excluded.target_name, task_results_meta.target_name),
            codex_session_id = COALESCE(excluded.codex_session_id, task_results_meta.codex_session_id),
            input_marker = COALESCE(excluded.input_marker, task_results_meta.input_marker),
            transcript_path = COALESCE(excluded.transcript_path, task_results_meta.transcript_path),
            transcript_baseline_offset = COALESCE(excluded.transcript_baseline_offset, task_results_meta.transcript_baseline_offset),
            updated_at = excluded.updated_at",
        params![
            ask_id,
            meta.task_kind.as_str(),
            meta.result_mode.as_str(),
            meta.parent_instance_id,
            meta.target_cwd,
            meta.target_kind,
            meta.target_name,
            meta.codex_session_id,
            meta.input_marker,
            meta.transcript_path,
            meta.transcript_baseline_offset,
            now_ms,
        ],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("insert task_results_meta for {ask_id}: {e}"),
        )
    })?;
    Ok(())
}

pub(crate) fn load_task_meta_in_conn(
    conn: &Connection,
    schema_version: i64,
    ask_id: &str,
) -> Result<Option<TaskResultMetaRecord>, PatmatError> {
    if schema_version < 4 {
        return Ok(None);
    }
    conn.query_row(
        "SELECT
            ask_id, task_kind, result_mode, parent_instance_id, target_cwd,
            target_kind, target_name, codex_session_id, input_marker,
            transcript_path, transcript_baseline_offset,
            result_source, result_availability, auto_result_kind, auto_result_body,
            auto_result_evidence_json, auto_result_saved_at,
            discrepancy_detected, discrepancy_notified_at, completed_at,
            initiator_pulled_at, notification_suppressed_at, updated_at
         FROM task_results_meta
         WHERE ask_id = ?1",
        params![ask_id],
        |row| {
            let tk_s: String = row.get(1)?;
            let rm_s: String = row.get(2)?;
            let rs_s: String = row.get(11)?;
            let ra_s: String = row.get(12)?;
            let ak_s: Option<String> = row.get(13)?;
            let disc_i: i64 = row.get(17)?;
            Ok(TaskResultMetaRecord {
                ask_id: row.get(0)?,
                task_kind: TaskKind::parse(&tk_s).unwrap_or(TaskKind::PeerAsk),
                result_mode: ResultMode::parse(&rm_s).unwrap_or(ResultMode::ExplicitReply),
                parent_instance_id: row.get(3)?,
                target_cwd: row.get(4)?,
                target_kind: row.get(5)?,
                target_name: row.get(6)?,
                codex_session_id: row.get(7)?,
                input_marker: row.get(8)?,
                transcript_path: row.get(9)?,
                transcript_baseline_offset: row.get(10)?,
                result_source: ResultSource::parse(&rs_s).unwrap_or(ResultSource::None),
                result_availability: ResultAvailability::parse(&ra_s)
                    .unwrap_or(ResultAvailability::Pending),
                auto_result_kind: ak_s.as_deref().and_then(AutoResultKind::parse),
                auto_result_body: row.get(14)?,
                auto_result_evidence_json: row.get(15)?,
                auto_result_saved_at: row.get(16)?,
                discrepancy_detected: disc_i != 0,
                discrepancy_notified_at: row.get(18)?,
                completed_at: row.get(19)?,
                initiator_pulled_at: row.get(20)?,
                notification_suppressed_at: row.get(21)?,
                updated_at: row.get(22)?,
            })
        },
    )
    .optional()
    .map_err(|e| store_err(ErrorCode::StoreFailure, format!("load task_meta {ask_id}: {e}")))
}

pub(crate) fn load_result_revisions_in_conn(
    conn: &Connection,
    schema_version: i64,
    ask_id: &str,
) -> Result<Vec<ResultRevisionRecord>, PatmatError> {
    if schema_version < 4 {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT ask_id, revision_seq, source, kind, body, evidence_json, discrepancy_against_prev, created_at
             FROM result_revisions
             WHERE ask_id = ?1
             ORDER BY revision_seq ASC",
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare result_revisions {ask_id}: {e}"),
            )
        })?;
    let rows = stmt
        .query_map(params![ask_id], |row| {
            let disc_i: i64 = row.get(6)?;
            Ok(ResultRevisionRecord {
                ask_id: row.get(0)?,
                revision_seq: row.get(1)?,
                source: row.get(2)?,
                kind: row.get(3)?,
                body: row.get(4)?,
                evidence_json: row.get(5)?,
                discrepancy_against_prev: disc_i != 0,
                created_at: row.get(7)?,
            })
        })
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("query result_revisions {ask_id}: {e}"),
            )
        })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("decode result_revisions {ask_id}: {e}"),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn append_revision_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    source: &str,
    kind: &str,
    body: Option<&str>,
    evidence_json: Option<&str>,
    discrepancy_against_prev: bool,
    now_ms: i64,
) -> Result<(), PatmatError> {
    if schema_version < 4 {
        return Ok(());
    }
    if let Some(ev) = evidence_json {
        validate_persisted_evidence_json(ev)?;
    }
    let next_seq: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(revision_seq), 0) + 1 FROM result_revisions WHERE ask_id = ?1",
            params![ask_id],
            |row| row.get(0),
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("next revision_seq {ask_id}: {e}"),
            )
        })?;
    tx.execute(
        "INSERT INTO result_revisions (
            ask_id, revision_seq, source, kind, body, evidence_json, discrepancy_against_prev, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            ask_id,
            next_seq,
            source,
            kind,
            body,
            evidence_json,
            i64::from(discrepancy_against_prev),
            now_ms,
        ],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("insert result_revision {ask_id}: {e}"),
        )
    })?;
    Ok(())
}

/// Reconcile an explicit `reply` commit with any earlier `task_results_meta` / `auto_result`
/// inside `Store::commit_reply`'s `BEGIN IMMEDIATE` transaction (#43 AC3).
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_explicit_reply_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    existing_turn_state: Option<ManagedTurnState>,
    existing_turn_outcome: Option<ManagedTurnOutcome>,
    reply_kind: ReplyKind,
    reply_body: &str,
    now_ms: i64,
) -> Result<ReplyReconcileMode, PatmatError> {
    if schema_version < 4 {
        return Ok(ReplyReconcileMode::Standard);
    }
    let meta = load_task_meta_in_conn(tx, schema_version, ask_id)?;
    let Some(meta) = meta else {
        return Ok(ReplyReconcileMode::Standard);
    };

    if meta.auto_result_saved_at.is_none() {
        let avail = match reply_kind {
            ReplyKind::Answer => ResultAvailability::Available,
            ReplyKind::Refusal => ResultAvailability::Refused,
        };
        tx.execute(
            "UPDATE task_results_meta
             SET result_source = 'explicit_reply',
                 result_availability = ?1,
                 completed_at = COALESCE(completed_at, ?2),
                 updated_at = ?2
             WHERE ask_id = ?3",
            params![avail.as_str(), now_ms, ask_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("update task_results_meta on explicit reply {ask_id}: {e}"),
            )
        })?;
        append_revision_in_tx(
            tx,
            schema_version,
            ask_id,
            "explicit_reply",
            reply_kind.as_str(),
            Some(reply_body),
            None,
            false,
            now_ms,
        )?;
        return Ok(ReplyReconcileMode::Standard);
    }

    // Auto-result arrived BEFORE this explicit reply -> explicit reply ALWAYS wins unless
    // the managed turn was closed with an explicit non-auto terminal outcome!
    let decision = reconcile_explicit_after_auto(
        existing_turn_state,
        existing_turn_outcome,
        meta.auto_result_kind,
        meta.auto_result_body.as_deref(),
        reply_kind,
        reply_body,
    );
    match decision {
        ExplicitAfterAutoDecision::RejectTerminalClosed(outcome) => Err(PatmatError::new(
            ErrorCode::OperationConflict,
            format!(
                "managed turn for ask {ask_id} is already closed ({}); late reply rejected.",
                outcome.as_str()
            ),
        )
        .with_stage("state")
        .with_request_id(ask_id)),
        ExplicitAfterAutoDecision::AcceptDeduplicated {
            result_source,
            availability,
        } => {
            tx.execute(
                "UPDATE task_results_meta
                 SET result_source = ?1,
                     result_availability = ?2,
                     discrepancy_detected = 0,
                     completed_at = COALESCE(completed_at, ?3),
                     updated_at = ?3
                 WHERE ask_id = ?4",
                params![
                    result_source.as_str(),
                    availability.as_str(),
                    now_ms,
                    ask_id
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update dedup task_results_meta {ask_id}: {e}"),
                )
            })?;
            append_revision_in_tx(
                tx,
                schema_version,
                ask_id,
                "explicit_reply",
                reply_kind.as_str(),
                Some(reply_body),
                None,
                false,
                now_ms,
            )?;
            Ok(ReplyReconcileMode::DeduplicatedAgainstAuto)
        }
        ExplicitAfterAutoDecision::AcceptCorrected {
            result_source,
            availability,
        } => {
            tx.execute(
                "UPDATE task_results_meta
                 SET result_source = ?1,
                     result_availability = ?2,
                     discrepancy_detected = 1,
                     completed_at = COALESCE(completed_at, ?3),
                     updated_at = ?3
                 WHERE ask_id = ?4",
                params![
                    result_source.as_str(),
                    availability.as_str(),
                    now_ms,
                    ask_id
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update corrected task_results_meta {ask_id}: {e}"),
                )
            })?;
            append_revision_in_tx(
                tx,
                schema_version,
                ask_id,
                "explicit_reply",
                reply_kind.as_str(),
                Some(reply_body),
                None,
                true,
                now_ms,
            )?;
            Ok(ReplyReconcileMode::CorrectedAuto)
        }
    }
}

impl Store {
    /// Persist or update `task_results_meta` for `ask_id` (e.g. after admitting a turn/ask).
    pub fn upsert_task_results_meta(
        &mut self,
        ask_id: &str,
        meta: &NewTaskMetaParams<'_>,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        if self.schema_version < 4 {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("upsert_task_results_meta tx: {e}"),
                )
            })?;
        insert_task_results_meta_in_tx(&tx, self.schema_version, ask_id, meta, now_ms)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("upsert_task_results_meta commit: {e}"),
            )
        })?;
        Ok(())
    }

    /// Update the Codex transcript binding (`codex_session_id`, `input_marker`, `transcript_path`,
    /// `transcript_baseline_offset`) right before host dispatch or after Q14 Stage 3b upgrade.
    #[allow(clippy::too_many_arguments)]
    pub fn update_task_transcript_binding(
        &mut self,
        ask_id: &str,
        codex_session_id: Option<&str>,
        input_marker: Option<&str>,
        transcript_path: Option<&str>,
        baseline_offset: Option<i64>,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        if self.schema_version < 4 {
            return Ok(());
        }
        self.conn
            .execute(
                "UPDATE task_results_meta
                 SET codex_session_id = COALESCE(?1, codex_session_id),
                     input_marker = COALESCE(?2, input_marker),
                     transcript_path = COALESCE(?3, transcript_path),
                     transcript_baseline_offset = COALESCE(?4, transcript_baseline_offset),
                     updated_at = ?5
                 WHERE ask_id = ?6",
                params![
                    codex_session_id,
                    input_marker,
                    transcript_path,
                    baseline_offset,
                    now_ms,
                    ask_id,
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update_task_transcript_binding {ask_id}: {e}"),
                )
            })?;
        Ok(())
    }

    /// Update `result_availability` (e.g. `pending -> unmatched` when transcript cannot be matched
    /// after turn ends, while preserving the explicit reply path).
    pub fn mark_task_result_unmatched(
        &mut self,
        ask_id: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        if self.schema_version < 4 {
            return Ok(());
        }
        self.conn
            .execute(
                "UPDATE task_results_meta
                 SET result_availability = 'unmatched', updated_at = ?1
                 WHERE ask_id = ?2
                   AND result_source = 'none'
                   AND result_availability = 'pending'",
                params![now_ms, ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("mark_task_result_unmatched {ask_id}: {e}"),
                )
            })?;
        Ok(())
    }

    /// Atomically commit a reliably matched Codex automatic result (`final_answer`,
    /// `clarification`, `no_output`, `failed`, or `interrupted`), reconciling cleanly in BOTH
    /// arrival orders (ADR 0007 / #43 AC2 & AC3).
    pub fn commit_auto_result(
        &mut self,
        ask_id: &str,
        kind: AutoResultKind,
        body: Option<&str>,
        evidence_json: &str,
        now_ms: i64,
    ) -> Result<AutoResultCommitOutcome, PatmatError> {
        if self.schema_version < 4 {
            return Ok(AutoResultCommitOutcome::SkippedIneligible);
        }
        validate_persisted_evidence_json(evidence_json)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("commit_auto_result tx: {e}"),
                )
            })?;

        let Some(ask) = load_ask_in_conn(&tx, self.schema_version, ask_id)? else {
            return Ok(AutoResultCommitOutcome::SkippedIneligible);
        };
        let Some(meta) = load_task_meta_in_conn(&tx, self.schema_version, ask_id)? else {
            return Ok(AutoResultCommitOutcome::SkippedIneligible);
        };
        if meta.result_mode != ResultMode::AutoResult {
            return Ok(AutoResultCommitOutcome::SkippedIneligible);
        }
        if meta.auto_result_saved_at.is_some() {
            return Ok(AutoResultCommitOutcome::AlreadyRecorded);
        }
        if ask.delivery == "failed" {
            return Ok(AutoResultCommitOutcome::SkippedIneligible);
        }

        // Case 1: Explicit `reply` ALREADY committed earlier (Explicit-first -> Auto arrives later).
        // Explicit reply remains authoritative; never reopen turn or advance twice!
        if let Some(ref reply) = ask.reply {
            let decision = reconcile_auto_after_explicit(reply.kind, &reply.body, kind, body);
            let discrepancy = matches!(decision, AutoAfterExplicitDecision::RecordDiscrepancy);
            tx.execute(
                "UPDATE task_results_meta
                 SET auto_result_kind = ?1,
                     auto_result_body = ?2,
                     auto_result_evidence_json = ?3,
                     auto_result_saved_at = ?4,
                     discrepancy_detected = CASE WHEN ?5 != 0 THEN 1 ELSE discrepancy_detected END,
                     updated_at = ?4
                 WHERE ask_id = ?6",
                params![
                    kind.as_str(),
                    body,
                    evidence_json,
                    now_ms,
                    i64::from(discrepancy),
                    ask_id,
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("save late auto_result after explicit reply {ask_id}: {e}"),
                )
            })?;
            append_revision_in_tx(
                &tx,
                self.schema_version,
                ask_id,
                "auto_transcript",
                kind.as_str(),
                body,
                Some(evidence_json),
                discrepancy,
                now_ms,
            )?;
            let updated = load_ask_in_conn(&tx, self.schema_version, ask_id)?
                .unwrap_or_else(|| ask.clone());
            tx.commit().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("commit auto_result after explicit {ask_id}: {e}"),
                )
            })?;
            return Ok(AutoResultCommitOutcome::RecordedAfterExplicit {
                discrepancy,
                record: Box::new(updated),
            });
        }

        // Case 2: No explicit reply yet. Check managed turn is not already closed terminally!
        if ask.turn_state == Some(ManagedTurnState::Closed) {
            return Ok(AutoResultCommitOutcome::SkippedIneligible);
        }

        let avail = kind.availability();
        let completed_at = match kind {
            AutoResultKind::NoOutput => Some(now_ms),
            AutoResultKind::FinalAnswer
            | AutoResultKind::Clarification
            | AutoResultKind::Failed
            | AutoResultKind::Interrupted => Some(now_ms),
        };
        tx.execute(
            "UPDATE task_results_meta
             SET result_source = 'auto_transcript',
                 result_availability = ?1,
                 auto_result_kind = ?2,
                 auto_result_body = ?3,
                 auto_result_evidence_json = ?4,
                 auto_result_saved_at = ?5,
                 completed_at = COALESCE(completed_at, ?6),
                 updated_at = ?5
             WHERE ask_id = ?7",
            params![
                avail.as_str(),
                kind.as_str(),
                body,
                evidence_json,
                now_ms,
                completed_at,
                ask_id,
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("update task_results_meta on auto_result {ask_id}: {e}"),
            )
        })?;

        append_revision_in_tx(
            &tx,
            self.schema_version,
            ask_id,
            "auto_transcript",
            kind.as_str(),
            body,
            Some(evidence_json),
            false,
            now_ms,
        )?;

        // Update execution state (`turn_ended`) while keeping `acceptance = 'unverified'`!
        let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
        let new_expires_at = now_ms.saturating_add(answered_ms);
        tx.execute(
            "UPDATE asks
             SET execution = 'turn_ended',
                 expires_at = CASE WHEN ?1 != 'no_output' THEN ?2 ELSE expires_at END
             WHERE id = ?3",
            params![kind.as_str(), new_expires_at, ask_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("update ask on auto_result {ask_id}: {e}"),
            )
        })?;

        // (#42 AC4) Reconcile late Codex automatic result against any pending `delivery_resolutions`
        // row (or linked unstarted redispatch) atomically inside this same transaction!
        let auto_outcome_label = match kind {
            AutoResultKind::FinalAnswer => "auto_answered",
            AutoResultKind::Clarification => "clarification",
            AutoResultKind::NoOutput => "no_output",
            AutoResultKind::Interrupted => "interrupted",
            AutoResultKind::Failed => "failed",
        };
        let _ = crate::queue::reconcile_late_evidence_in_tx(
            &tx,
            self.schema_version,
            ask_id,
            &ask.to_instance_id,
            auto_outcome_label,
            answered_ms,
            now_ms,
        )?;

        // Close or transition managed turn (if this work item targets a sub-agent).
        let mut closed_turn: Option<ManagedTurnRecord> = None;
        if ask.turn.is_some() {
            match kind {
                AutoResultKind::FinalAnswer | AutoResultKind::Clarification => {
                    let changed = tx
                        .execute(
                            "UPDATE managed_turns
                             SET state = 'closed', terminal_outcome = 'answered', updated_at = ?1, closed_at = ?1
                             WHERE ask_id = ?2 AND state != 'closed'",
                            params![now_ms, ask_id],
                        )
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("close managed_turn on auto_result {ask_id}: {e}"),
                            )
                        })?;
                    if changed == 1 {
                        closed_turn = turns::load_managed_turn_record_in_conn(&tx, ask_id)?;
                    }
                }
                AutoResultKind::Interrupted => {
                    let changed = tx
                        .execute(
                            "UPDATE managed_turns
                             SET state = 'closed', terminal_outcome = 'interrupted', updated_at = ?1, closed_at = ?1
                             WHERE ask_id = ?2 AND state != 'closed'",
                            params![now_ms, ask_id],
                        )
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("close managed_turn interrupted on auto_result {ask_id}: {e}"),
                            )
                        })?;
                    if changed == 1 {
                        closed_turn = turns::load_managed_turn_record_in_conn(&tx, ask_id)?;
                    }
                }
                AutoResultKind::Failed => {
                    let changed = tx
                        .execute(
                            "UPDATE managed_turns
                             SET state = 'closed', terminal_outcome = 'abandoned', updated_at = ?1, closed_at = ?1
                             WHERE ask_id = ?2 AND state != 'closed'",
                            params![now_ms, ask_id],
                        )
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("close managed_turn failed on auto_result {ask_id}: {e}"),
                            )
                        })?;
                    if changed == 1 {
                        closed_turn = turns::load_managed_turn_record_in_conn(&tx, ask_id)?;
                    }
                }
                AutoResultKind::NoOutput => {
                    // Keep explicit reply path open! Do NOT fabricate an answer.
                    let _ = turns::mark_turn_awaiting_reply_in_tx(
                        &tx,
                        self.schema_version,
                        ask_id,
                        now_ms,
                    )?;
                }
            }
        }

        // Insert notification row (at-most-once) for original agent initiator (NEVER parent for management!).
        let notify_agent = if ask.from_type == "agent" && kind != AutoResultKind::NoOutput {
            let inserted = tx
                .execute(
                    "INSERT OR IGNORE INTO notifications (ask_id, target_instance_id, state, claimed_at, finished_at, error_code)
                     VALUES (?1, ?2, 'pending', NULL, NULL, NULL)",
                    params![ask_id, ask.from_id],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("insert auto_result notification {ask_id}: {e}"),
                    )
                })?;
            inserted == 1
        } else {
            let err_code = if ask.from_type != "agent" {
                "no_pane"
            } else {
                "no_output"
            };
            let _ = tx.execute(
                "INSERT OR IGNORE INTO notifications (ask_id, target_instance_id, state, claimed_at, finished_at, error_code)
                 VALUES (?1, NULL, 'skipped', NULL, ?2, ?3)",
                params![ask_id, now_ms, err_code],
            );
            false
        };

        let updated = load_ask_in_conn(&tx, self.schema_version, ask_id)?
            .unwrap_or_else(|| ask.clone());
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit auto_result {ask_id}: {e}"),
            )
        })?;

        Ok(AutoResultCommitOutcome::CommittedNew {
            record: Box::new(updated),
            closed_turn,
            notify_agent,
        })
    }

    /// Atomically suppress an UNSTARTED (`state = 'pending'`) success notification when the
    /// ORIGINAL initiator actively pulls or waits and receives the success result (#43 AC4).
    ///
    /// - NEVER alters `claimed`, `delivered`, `failed`, `unknown`, or already-`skipped` rows.
    /// - Persists `initiator_pulled_at` and `notification_suppressed_at` so daemon restart never
    ///   regenerates a suppressed notification.
    /// - Returns `Ok(true)` iff a `pending` notification row was suppressed by this call.
    pub fn suppress_pending_success_notification(
        &mut self,
        ask_id: &str,
        is_agent_initiator: bool,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("suppress_pending_success_notification tx: {e}"),
                )
            })?;

        let suppressed = if is_agent_initiator {
            let changed = tx
                .execute(
                    "UPDATE notifications
                     SET state = 'skipped', finished_at = ?1, error_code = ?2
                     WHERE ask_id = ?3 AND state = 'pending'",
                    params![now_ms, SUPPRESSED_BY_INITIATOR_PULL, ask_id],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("suppress pending notification {ask_id}: {e}"),
                    )
                })?;
            changed == 1
        } else {
            false
        };

        if self.schema_version >= 4 {
            tx.execute(
                "UPDATE task_results_meta
                 SET initiator_pulled_at = COALESCE(initiator_pulled_at, ?1),
                     notification_suppressed_at = CASE
                         WHEN ?2 != 0 THEN COALESCE(notification_suppressed_at, ?1)
                         ELSE notification_suppressed_at
                     END,
                     updated_at = ?1
                 WHERE ask_id = ?3",
                params![now_ms, i64::from(suppressed), ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("record initiator pull metadata {ask_id}: {e}"),
                )
            })?;
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("suppress_pending_success_notification commit: {e}"),
            )
        })?;
        Ok(suppressed)
    }

    /// Record that a discrepancy correction notification was dispatched to the original initiator.
    pub fn mark_discrepancy_notified(
        &mut self,
        ask_id: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        if self.schema_version < 4 {
            return Ok(());
        }
        self.conn
            .execute(
                "UPDATE task_results_meta
                 SET discrepancy_notified_at = COALESCE(discrepancy_notified_at, ?1),
                     updated_at = ?1
                 WHERE ask_id = ?2",
                params![now_ms, ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("mark_discrepancy_notified {ask_id}: {e}"),
                )
            })?;
        Ok(())
    }

    /// Return the origin `from_type` (`"management"` or `"agent"`) for `ask_id`, if found.
    pub fn get_ask_origin_type(&self, ask_id: &str) -> Result<Option<String>, PatmatError> {
        self.conn
            .query_row(
                "SELECT from_type FROM asks WHERE id = ?1",
                params![ask_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get ask origin {ask_id}: {e}"),
                )
            })
    }

    /// Return true iff `ask_id` was initiated by a management caller (`asks.from_type == 'management'`).
    pub fn is_ask_management_initiated(&self, ask_id: &str) -> Result<bool, PatmatError> {
        Ok(self.get_ask_origin_type(ask_id)?.as_deref() == Some("management"))
    }

    /// Return the most recent open, actually-delivered (NOT queued, NOT failed, NOT answered,
    /// NOT auto-completed) ask targeting `instance_id` (used for Main Agent `peek_agent`,
    /// `answer_dialog`, and `interrupt_agent` turn binding in #37).
    pub fn get_active_delivered_ask_for_instance(
        &self,
        instance_id: &str,
    ) -> Result<Option<ActiveInstanceAsk>, PatmatError> {
        let sql = if self.schema_version >= 4 {
            "SELECT a.id, a.from_type, a.subject, a.created_at, COALESCE(m.result_mode, 'explicit_reply')
             FROM asks a
             LEFT JOIN deliveries d ON d.message_id = a.id
             LEFT JOIN replies r ON r.ask_id = a.id
             LEFT JOIN delivery_queue dq ON dq.message_id = a.id
             LEFT JOIN task_results_meta m ON m.ask_id = a.id
             WHERE a.to_instance_id = ?1
               AND r.ask_id IS NULL
               AND COALESCE(d.state, '') IN ('delivered', 'unknown')
               AND COALESCE(dq.state, 'delivered') NOT IN ('queued', 'cancelled', 'replaced', 'revoked', 'failed', 'exited')
               AND m.completed_at IS NULL
             ORDER BY a.created_at DESC, a.id DESC
             LIMIT 1"
        } else if self.schema_version >= 3 {
            "SELECT a.id, a.from_type, a.subject, a.created_at, 'explicit_reply'
             FROM asks a
             LEFT JOIN deliveries d ON d.message_id = a.id
             LEFT JOIN replies r ON r.ask_id = a.id
             LEFT JOIN delivery_queue dq ON dq.message_id = a.id
             WHERE a.to_instance_id = ?1
               AND r.ask_id IS NULL
               AND COALESCE(d.state, '') IN ('delivered', 'unknown')
               AND COALESCE(dq.state, 'delivered') NOT IN ('queued', 'cancelled', 'replaced', 'revoked', 'failed', 'exited')
             ORDER BY a.created_at DESC, a.id DESC
             LIMIT 1"
        } else {
            "SELECT a.id, a.from_type, a.subject, a.created_at, 'explicit_reply'
             FROM asks a
             LEFT JOIN deliveries d ON d.message_id = a.id
             LEFT JOIN replies r ON r.ask_id = a.id
             WHERE a.to_instance_id = ?1
               AND r.ask_id IS NULL
               AND COALESCE(d.state, '') IN ('delivered', 'unknown')
             ORDER BY a.created_at DESC, a.id DESC
             LIMIT 1"
        };
        self.conn
            .query_row(sql, params![instance_id], |row| {
                let mode_s: String = row.get(4)?;
                Ok(ActiveInstanceAsk {
                    ask_id: row.get(0)?,
                    from_type: row.get(1)?,
                    subject: row.get(2)?,
                    created_at: row.get(3)?,
                    result_mode: ResultMode::parse(&mode_s).unwrap_or(ResultMode::ExplicitReply),
                })
            })
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get_active_delivered_ask_for_instance {instance_id}: {e}"),
                )
            })
    }

    /// Return true iff `ask_id` is currently waiting in `delivery_queue` (`state = 'queued'`,
    /// not yet started delivering).
    pub fn is_ask_queued_unstarted(&self, ask_id: &str) -> Result<bool, PatmatError> {
        if self.schema_version < 3 {
            return Ok(false);
        }
        let queued: bool = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM delivery_queue WHERE message_id = ?1 AND state = 'queued')",
                params![ask_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("is_ask_queued_unstarted {ask_id}: {e}"),
                )
            })?;
        Ok(queued)
    }

    /// Atomically mark an active Main Agent task (`task_results_meta`) as `interrupted` (or
    /// `abandoned`) once `interrupt_agent` confirms stop, without ever overwriting an existing
    /// reply or prior completion (#37).
    pub fn mark_main_task_stopped(
        &mut self,
        ask_id: &str,
        interrupted: bool,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if self.schema_version < 4 {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("mark_main_task_stopped tx: {e}"),
                )
            })?;
        let has_reply: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replies WHERE ask_id = ?1)",
                params![ask_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check reply in mark_main_task_stopped {ask_id}: {e}"),
                )
            })?;
        if has_reply {
            return Ok(false);
        }
        let avail = if interrupted {
            "interrupted"
        } else {
            "abandoned"
        };
        let auto_kind = interrupted.then_some("interrupted");
        let changed = tx
            .execute(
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
                    format!("mark_main_task_stopped update {ask_id}: {e}"),
                )
            })?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("mark_main_task_stopped commit: {e}"),
            )
        })?;
        Ok(changed == 1)
    }

    /// Return the spawning parent `instance_id` for `ask_id` if it targets a sub-agent (either via
    /// `managed_turns`, `task_results_meta.parent_instance_id`, or `spawn_relations`).
    pub fn get_subagent_parent_for_ask(&self, ask_id: &str) -> Result<Option<String>, PatmatError> {
        if self.schema_version >= 2 {
            let mt_parent: Option<String> = self
                .conn
                .query_row(
                    "SELECT parent_instance_id FROM managed_turns WHERE ask_id = ?1",
                    params![ask_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("get managed_turn parent {ask_id}: {e}"),
                    )
                })?;
            if mt_parent.is_some() {
                return Ok(mt_parent);
            }
        }
        if self.schema_version >= 4 {
            let meta_parent: Option<String> = self
                .conn
                .query_row(
                    "SELECT parent_instance_id FROM task_results_meta WHERE ask_id = ?1 AND parent_instance_id IS NOT NULL",
                    params![ask_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("get task_meta parent {ask_id}: {e}"),
                    )
                })?;
            if meta_parent.is_some() {
                return Ok(meta_parent);
            }
        }
        self.conn
            .query_row(
                "SELECT sr.parent_instance_id
                 FROM asks a
                 JOIN spawn_relations sr ON sr.child_instance_id = a.to_instance_id
                 WHERE a.id = ?1",
                params![ask_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get spawn_relation parent for ask {ask_id}: {e}"),
                )
            })
    }

    /// Return the oldest pending management queue item ID targeting `child_instance_id`, if any.
    pub fn find_pending_management_queue_item_for_child(
        &self,
        child_instance_id: &str,
    ) -> Result<Option<String>, PatmatError> {
        if self.schema_version < 3 {
            return Ok(None);
        }
        let order_by = if self.schema_version >= 5 {
            "COALESCE(priority_seq, seq) ASC, seq ASC"
        } else {
            "seq ASC"
        };
        let sql = format!(
            "SELECT message_id
             FROM delivery_queue
             WHERE target_instance_id = ?1
               AND origin_class = 'management'
               AND state IN ('queued', 'sending')
             ORDER BY {order_by}
             LIMIT 1"
        );
        self.conn
            .query_row(
                &sql,
                params![child_instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("find pending management queue item for {child_instance_id}: {e}"),
                )
            })
    }

    /// List open or recently-explicitly-replied Codex `auto_result` tasks needing transcript check.
    pub fn list_open_auto_result_candidates(
        &self,
        explicit_discrepancy_cutoff_ms: i64,
    ) -> Result<Vec<OpenAutoResultCandidate>, PatmatError> {
        if self.schema_version < 4 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT
                    a.id, a.to_instance_id, a.to_session_id, a.to_pane_id, a.to_address,
                    ws.host, a.from_type, a.from_id, COALESCE(d.state, 'unknown'), a.created_at,
                    (r.ask_id IS NOT NULL) AS has_reply,
                    m.target_cwd, m.target_kind, m.codex_session_id, m.input_marker,
                    m.transcript_path, m.transcript_baseline_offset,
                    i.incarnation_kind, i.incarnation_value, i.ended_at
                 FROM task_results_meta m
                 JOIN asks a ON a.id = m.ask_id
                 JOIN workspace_sessions ws ON ws.session_id = a.to_session_id
                 JOIN instances i ON i.instance_id = a.to_instance_id
                 LEFT JOIN deliveries d ON d.message_id = a.id
                 LEFT JOIN replies r ON r.ask_id = a.id
                 LEFT JOIN managed_turns mt ON mt.ask_id = a.id
                 WHERE m.result_mode = 'auto_result'
                   AND m.auto_result_saved_at IS NULL
                   AND COALESCE(m.target_kind, i.kind) IN ('codex', 'agy', 'claude')
                   AND COALESCE(d.state, 'unknown') IN ('delivered', 'unknown')
                   AND (
                       (r.ask_id IS NULL AND (mt.state IS NULL OR mt.state != 'closed'))
                       OR (r.ask_id IS NOT NULL AND r.saved_at >= ?1)
                   )
                 ORDER BY a.created_at ASC
                 LIMIT 100",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare list_open_auto_result_candidates: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![explicit_discrepancy_cutoff_ms], |row| {
                let host_s: String = row.get(5)?;
                let to_host = if host_s == "hc" {
                    HostKind::Hc
                } else {
                    HostKind::Herdr
                };
                let has_reply_i: i64 = row.get(10)?;
                Ok(OpenAutoResultCandidate {
                    ask_id: row.get(0)?,
                    to_instance_id: row.get(1)?,
                    to_session_id: row.get(2)?,
                    to_pane_id: row.get(3)?,
                    to_address: row.get(4)?,
                    to_host,
                    from_type: row.get(6)?,
                    from_id: row.get(7)?,
                    delivery: row.get(8)?,
                    created_at: row.get(9)?,
                    has_explicit_reply: has_reply_i != 0,
                    target_cwd: row.get(11)?,
                    target_kind: row.get(12)?,
                    codex_session_id: row.get(13)?,
                    input_marker: row.get(14)?,
                    transcript_path: row.get(15)?,
                    transcript_baseline_offset: row.get(16)?,
                    instance_incarnation_kind: row.get(17)?,
                    instance_incarnation_value: row.get(18)?,
                    instance_ended_at: row.get(19)?,
                })
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query list_open_auto_result_candidates: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("decode list_open_auto_result_candidates: {e}"),
            )
        })
    }

    /// List all verified Codex session IDs currently owned by OTHER live instances (used to exclude
    /// adjacent sessions when resolving a pre-turn-1 Codex child's rollout file).
    pub fn list_other_live_codex_session_ids(
        &self,
        exclude_instance_id: &str,
    ) -> Result<Vec<String>, PatmatError> {
        let info = self.inspect_other_live_transcript_peers(
            "codex",
            exclude_instance_id,
            None,
            None,
        )?;
        Ok(info.verified_session_ids)
    }

    /// Inspect all OTHER live instances of `target_kind` (`codex`, `agy`, `claude`) to:
    /// 1. Collect their verified transcript session/conversation IDs (so adjacent sessions are
    ///    always excluded).
    /// 2. Detect duplicate verified session IDs claimed by multiple live instances.
    /// 3. Detect unverified sibling instances sharing the same (or unknown) working directory,
    ///    preventing ambiguous same-directory guessing when the target lacks a verified session ID.
    pub fn inspect_other_live_transcript_peers(
        &self,
        target_kind: &str,
        exclude_instance_id: &str,
        expected_sid: Option<&str>,
        target_cwd: Option<&str>,
    ) -> Result<LiveTranscriptPeerInfo, PatmatError> {
        let want_cwd = target_cwd
            .map(normalize_cwd_for_match)
            .filter(|s| !s.is_empty());
        let sql = if self.schema_version >= 4 {
            "SELECT
                i.instance_id,
                i.incarnation_kind,
                i.incarnation_value,
                (SELECT m.codex_session_id FROM task_results_meta m
                   JOIN asks a ON a.id = m.ask_id
                  WHERE a.to_instance_id = i.instance_id
                    AND m.codex_session_id IS NOT NULL
                  ORDER BY m.updated_at DESC LIMIT 1) AS bound_sid,
                COALESCE(
                    (SELECT m.target_cwd FROM task_results_meta m
                       JOIN asks a ON a.id = m.ask_id
                      WHERE a.to_instance_id = i.instance_id
                        AND m.target_cwd IS NOT NULL
                      ORDER BY m.updated_at DESC LIMIT 1),
                    (SELECT sr.cwd FROM spawn_reservations sr
                      WHERE sr.child_instance_id = i.instance_id
                        AND sr.cwd IS NOT NULL
                      ORDER BY sr.updated_at DESC LIMIT 1)
                ) AS known_cwd
             FROM instances i
             WHERE i.kind = ?1 AND i.ended_at IS NULL AND i.instance_id != ?2"
        } else {
            "SELECT i.instance_id, i.incarnation_kind, i.incarnation_value, NULL, NULL
             FROM instances i
             WHERE i.kind = ?1 AND i.ended_at IS NULL AND i.instance_id != ?2"
        };
        let mut stmt = self.conn.prepare(sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare inspect_other_live_transcript_peers: {e}"),
            )
        })?;
        let rows = stmt
            .query_map(params![target_kind, exclude_instance_id], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query inspect_other_live_transcript_peers: {e}"),
                )
            })?;

        let mut info = LiveTranscriptPeerInfo::default();
        for r in rows {
            let (ik, iv, bound_sid, known_cwd) = r.map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode inspect_other_live_transcript_peers: {e}"),
                )
            })?;
            let sid = extract_transcript_session_id_from_stored(target_kind, &ik, &iv)
                .or_else(|| bound_sid.filter(|s| !s.trim().is_empty()));
            if let Some(sid) = sid {
                if expected_sid == Some(sid.as_str()) {
                    info.duplicate_session_id_conflict = true;
                }
                if !info.verified_session_ids.contains(&sid) {
                    info.verified_session_ids.push(sid);
                }
            } else {
                let peer_cwd = known_cwd
                    .as_deref()
                    .map(normalize_cwd_for_match)
                    .filter(|s| !s.is_empty());
                let same_or_unknown_cwd = match (want_cwd.as_deref(), peer_cwd.as_deref()) {
                    (Some(w), Some(p)) => w == p,
                    _ => true,
                };
                if same_or_unknown_cwd {
                    info.unverified_ambiguous_count += 1;
                }
            }
        }
        Ok(info)
    }

    /// Query summary-by-default task history across management delegations, parent-child turns,
    /// and peer asks (`list_tasks`, #43 AC5). NEVER loads full prompt/reply bodies.
    pub fn list_task_history(
        &self,
        filter: &TaskHistoryFilter<'_>,
        now_ms: i64,
    ) -> Result<(Vec<TaskHistoryRow>, usize), PatmatError> {
        let sql = if self.schema_version >= 4 {
            "SELECT
                a.id, a.operation_id, a.from_type, a.from_id, a.from_address,
                a.to_instance_id, ws.host, a.to_session_id, ws.session_name,
                a.to_pane_id, a.to_address, a.subject, a.created_at,
                COALESCE(d.state, 'unknown'), a.execution, a.acceptance,
                (r.ask_id IS NOT NULL) AS has_reply, r.kind, r.saved_at,
                mt.turn, mt.state, mt.terminal_outcome, mt.parent_instance_id, mt.updated_at, mt.closed_at,
                dq.state, dq.updated_at,
                m.task_kind, m.result_mode, m.parent_instance_id, m.target_cwd,
                m.target_kind, m.target_name, m.result_source, m.result_availability,
                m.auto_result_kind, m.discrepancy_detected, m.completed_at, m.updated_at,
                i.kind, i.current_name
             FROM asks a
             JOIN workspace_sessions ws ON ws.session_id = a.to_session_id
             LEFT JOIN instances i ON i.instance_id = a.to_instance_id
             LEFT JOIN deliveries d ON d.message_id = a.id
             LEFT JOIN replies r ON r.ask_id = a.id
             LEFT JOIN managed_turns mt ON mt.ask_id = a.id
             LEFT JOIN delivery_queue dq ON dq.message_id = a.id
             LEFT JOIN task_results_meta m ON m.ask_id = a.id
             ORDER BY a.created_at DESC, a.id DESC"
        } else {
            "SELECT
                a.id, a.operation_id, a.from_type, a.from_id, a.from_address,
                a.to_instance_id, ws.host, a.to_session_id, ws.session_name,
                a.to_pane_id, a.to_address, a.subject, a.created_at,
                COALESCE(d.state, 'unknown'), a.execution, a.acceptance,
                (r.ask_id IS NOT NULL) AS has_reply, r.kind, r.saved_at,
                NULL, NULL, NULL, NULL, NULL, NULL,
                NULL, NULL,
                NULL, NULL, NULL, NULL,
                NULL, NULL, NULL, NULL,
                NULL, 0, NULL, NULL,
                i.kind, i.current_name
             FROM asks a
             JOIN workspace_sessions ws ON ws.session_id = a.to_session_id
             LEFT JOIN instances i ON i.instance_id = a.to_instance_id
             LEFT JOIN deliveries d ON d.message_id = a.id
             LEFT JOIN replies r ON r.ask_id = a.id
             ORDER BY a.created_at DESC, a.id DESC"
        };

        let mut stmt = self.conn.prepare(sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare list_task_history: {e}"),
            )
        })?;
        let raw_rows = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let operation_id: String = row.get(1)?;
                let from_type: String = row.get(2)?;
                let from_id: String = row.get(3)?;
                let from_address: String = row.get(4)?;
                let to_instance_id: String = row.get(5)?;
                let host_s: String = row.get(6)?;
                let to_host = if host_s == "hc" {
                    HostKind::Hc
                } else {
                    HostKind::Herdr
                };
                let to_session_id: String = row.get(7)?;
                let to_session_name: String = row.get(8)?;
                let to_pane_id: String = row.get(9)?;
                let to_address: String = row.get(10)?;
                let subject: String = row.get(11)?;
                let created_at: i64 = row.get(12)?;
                let delivery: String = row.get(13)?;
                let execution: String = row.get(14)?;
                let acceptance: String = row.get(15)?;
                let has_reply = row.get::<_, i64>(16)? != 0;
                let reply_kind_s: Option<String> = row.get(17)?;
                let reply_saved_at: Option<i64> = row.get(18)?;
                let turn: Option<i64> = row.get(19)?;
                let turn_state_s: Option<String> = row.get(20)?;
                let turn_outcome_s: Option<String> = row.get(21)?;
                let mt_parent: Option<String> = row.get(22)?;
                let mt_updated: Option<i64> = row.get(23)?;
                let mt_closed: Option<i64> = row.get(24)?;
                let queue_state: Option<String> = row.get(25)?;
                let dq_updated: Option<i64> = row.get(26)?;
                let meta_kind_s: Option<String> = row.get(27)?;
                let meta_mode_s: Option<String> = row.get(28)?;
                let meta_parent: Option<String> = row.get(29)?;
                let meta_cwd: Option<String> = row.get(30)?;
                let meta_tkind: Option<String> = row.get(31)?;
                let meta_tname: Option<String> = row.get(32)?;
                let meta_rsrc: Option<String> = row.get(33)?;
                let meta_ravail: Option<String> = row.get(34)?;
                let meta_akind_s: Option<String> = row.get(35)?;
                let disc_i: i64 = row.get::<_, Option<i64>>(36)?.unwrap_or(0);
                let meta_completed: Option<i64> = row.get(37)?;
                let meta_updated: Option<i64> = row.get(38)?;
                let inst_kind: Option<String> = row.get(39)?;
                let inst_name: Option<String> = row.get(40)?;

                let reply_kind = reply_kind_s.as_deref().map(|k| {
                    if k == "refusal" {
                        ReplyKind::Refusal
                    } else {
                        ReplyKind::Answer
                    }
                });
                let turn_state = turn_state_s.as_deref().and_then(ManagedTurnState::parse);
                let terminal_outcome = turn_outcome_s
                    .as_deref()
                    .and_then(ManagedTurnOutcome::parse);
                let result_availability = meta_ravail
                    .as_deref()
                    .and_then(ResultAvailability::parse);
                let auto_result_kind = meta_akind_s.as_deref().and_then(AutoResultKind::parse);

                let task_kind = meta_kind_s.unwrap_or_else(|| {
                    if from_type == "management" {
                        TaskKind::ManagementAsk.as_str().to_string()
                    } else if turn.is_some() || mt_parent.is_some() {
                        TaskKind::ParentChildAsk.as_str().to_string()
                    } else {
                        TaskKind::PeerAsk.as_str().to_string()
                    }
                });
                let result_mode = meta_mode_s.unwrap_or_else(|| {
                    TaskKind::parse(&task_kind)
                        .map(|k| k.default_result_mode().as_str())
                        .unwrap_or("explicit_reply")
                        .to_string()
                });
                let parent_instance_id = meta_parent.or(mt_parent);
                let status = derive_task_summary_status(
                    &delivery,
                    queue_state.as_deref(),
                    &execution,
                    has_reply,
                    reply_kind,
                    turn_state,
                    terminal_outcome,
                    result_availability,
                    auto_result_kind,
                )
                .to_string();
                let answer = if has_reply
                    || matches!(
                        auto_result_kind,
                        Some(AutoResultKind::FinalAnswer | AutoResultKind::Clarification)
                    )
                {
                    "answered".to_string()
                } else {
                    "pending".to_string()
                };
                let completed_at = meta_completed.or(reply_saved_at).or(mt_closed);
                let updated_at = [
                    Some(created_at),
                    reply_saved_at,
                    mt_updated,
                    dq_updated,
                    meta_updated,
                    completed_at,
                ]
                .into_iter()
                .flatten()
                .max()
                .unwrap_or(created_at);
                let elapsed_end = completed_at.unwrap_or(now_ms);
                let elapsed_ms = elapsed_end.saturating_sub(created_at).max(0);

                Ok(TaskHistoryRow {
                    id,
                    operation_id,
                    task_kind,
                    result_mode,
                    origin_type: from_type,
                    origin_id: from_id,
                    origin_address: from_address,
                    parent_instance_id,
                    target_instance_id: to_instance_id,
                    target_host: to_host,
                    target_session_id: to_session_id,
                    target_session_name: to_session_name,
                    target_pane_id: to_pane_id,
                    target_address: to_address,
                    target_kind: meta_tkind.or(inst_kind),
                    target_name: meta_tname.or(inst_name),
                    project: meta_cwd,
                    subject,
                    status,
                    delivery,
                    execution,
                    answer,
                    acceptance,
                    turn,
                    turn_state,
                    terminal_outcome,
                    result_source: meta_rsrc,
                    result_availability: meta_ravail,
                    discrepancy_detected: disc_i != 0,
                    created_at,
                    updated_at,
                    completed_at,
                    elapsed_ms,
                })
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query list_task_history: {e}"),
                )
            })?;

        let mut matched = Vec::new();
        for row_res in raw_rows {
            let row = row_res.map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode list_task_history: {e}"),
                )
            })?;
            if !task_row_matches_filter(&row, filter) {
                continue;
            }
            matched.push(row);
        }
        let total = matched.len();
        let limit = filter.limit.clamp(1, 500);
        matched.truncate(limit);
        Ok((matched, total))
    }
}

fn task_row_matches_filter(row: &TaskHistoryRow, f: &TaskHistoryFilter<'_>) -> bool {
    if let Some(since) = f.since_ms {
        if row.created_at < since {
            return false;
        }
    }
    if let Some(until) = f.until_ms {
        if row.created_at > until {
            return false;
        }
    }
    if let Some(kind_q) = f.kind.map(str::trim).filter(|s| !s.is_empty()) {
        let q_lc = kind_q.to_ascii_lowercase();
        let cat = TaskKind::parse(&row.task_kind)
            .map(TaskKind::category)
            .unwrap_or("peer");
        if row.task_kind != q_lc && cat != q_lc {
            return false;
        }
    }
    if let Some(status_q) = f.status.map(str::trim).filter(|s| !s.is_empty()) {
        let q_lc = status_q.to_ascii_lowercase();
        match q_lc.as_str() {
            "in_flight" | "active" | "open" => {
                if !is_in_flight_task_status(&row.status) {
                    return false;
                }
            }
            "historical" | "closed" | "done" => {
                if is_in_flight_task_status(&row.status) {
                    return false;
                }
            }
            exact => {
                if row.status != exact {
                    return false;
                }
            }
        }
    }
    if let Some(proj_q) = f.project.map(str::trim).filter(|s| !s.is_empty()) {
        let needle = proj_q.to_ascii_lowercase();
        let hit_cwd = row
            .project
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().contains(&needle));
        let hit_sess = row.target_session_name.to_ascii_lowercase().contains(&needle);
        let hit_addr = row.target_address.to_ascii_lowercase().contains(&needle);
        if !hit_cwd && !hit_sess && !hit_addr {
            return false;
        }
    }
    if let Some(agent_q) = f.agent.map(str::trim).filter(|s| !s.is_empty()) {
        let needle = agent_q.to_ascii_lowercase();
        let fields = [
            Some(row.target_instance_id.as_str()),
            Some(row.target_address.as_str()),
            Some(row.target_pane_id.as_str()),
            row.target_name.as_deref(),
            Some(row.origin_id.as_str()),
            Some(row.origin_address.as_str()),
            row.parent_instance_id.as_deref(),
        ];
        if !fields
            .into_iter()
            .flatten()
            .any(|v| v.to_ascii_lowercase().contains(&needle))
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_agy_conversation_summaries_ro_and_detects_nested_subagents_and_running_state() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("conversation_summaries.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                workspace_uris TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT '',
                parent_conversation_id TEXT NOT NULL DEFAULT '',
                nesting_depth INTEGER NOT NULL DEFAULT 0,
                not_fully_idle INTEGER NOT NULL DEFAULT 0
             );
             INSERT INTO conversation_summaries VALUES
               ('conv-main-1', '[\"file:///Users/dev/my%20repo\"]', 'CASCADE_RUN_STATUS_IDLE', '', 0, 0),
               ('conv-sub-1', '[\"file:///Users/dev/my%20repo\"]', 'CASCADE_RUN_STATUS_RUNNING', 'conv-main-1', 1, 1);",
        )
        .unwrap();
        drop(conn);

        let map = read_agy_conversation_summaries_ro(&db_path);
        assert_eq!(map.len(), 2);
        let main = map.get("conv-main-1").unwrap();
        assert_eq!(main.workspaces, vec!["/Users/dev/my repo".to_string()]);
        assert!(!main.is_nested_subagent);
        assert_eq!(main.run_status.as_deref(), Some("CASCADE_RUN_STATUS_IDLE"));
        assert_eq!(main.not_fully_idle, Some(false));

        let sub = map.get("conv-sub-1").unwrap();
        assert!(sub.is_nested_subagent);
        assert_eq!(sub.run_status.as_deref(), Some("CASCADE_RUN_STATUS_RUNNING"));
        assert_eq!(sub.not_fully_idle, Some(true));

        // Missing DB returns empty map cleanly without creating a file.
        let missing = dir.path().join("does_not_exist.db");
        assert!(read_agy_conversation_summaries_ro(&missing).is_empty());
        assert!(!missing.exists());
    }
}
