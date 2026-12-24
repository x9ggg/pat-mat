//! Durable generation-scoped initiator notification jobs (Phase 3 FIX-10 / SPEC-7; schema v6).
//!
//! Keeps the legacy `notifications` table (`PRIMARY KEY ask_id`) as a compatibility projection for
//! `ask`-backed notification kinds while moving exact-generation CAS, input-protection deferral,
//! crash recovery, and independent FIX-05 × FIX-10 pre-reinstall cutoffs onto `notification_jobs`:
//!
//! - Exact generation identity: `UNIQUE(task_id, notification_kind, revision_seq)` + strictly
//!   monotonic `seq INTEGER PRIMARY KEY AUTOINCREMENT`.
//! - Supports both `ask` and `tell` (`target_closed` without any FK to `asks(id)`).
//! - Exact-generation CAS on `claim_notification_job` (`state = 'pending' -> 'claimed'`) and
//!   `finish_notification_job` (`state = 'claimed' -> delivered | failed | skipped | unknown`) so
//!   a stale receipt from generation A can NEVER overwrite generation B or its legacy projection.
//! - Generation- and kind-scoped suppression (`suppress_pending_success_notification_job`) affects
//!   ONLY `notification_kind = 'success' AND state = 'pending'` — never `correction`, `failure`,
//!   `refusal`, or `target_closed`.
//! - Startup crash recovery marks v6 `claimed -> unknown` (never re-sends), preserves v6 `pending`
//!   jobs for re-verification, and leaves legacy v4/v5 `notifications` rows (without a v6 pending
//!   job) on the conservative path (`pending -> failed`, `claimed -> unknown`).
//! - Zero-persistence privacy boundary: `payload_json` enforces an explicit scalar allowlist and
//!   rejects screen text, drafts, dialog inputs, message bodies, credentials, and control bytes.

use std::fmt;

use patmat_core::config::RetentionConfig;
use patmat_core::error::{ErrorCode, PatmatError, validate_persisted_outcome_json};
use patmat_core::evidence::NotificationState;
use patmat_core::results::SUPPRESSED_BY_INITIATOR_PULL;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Store, retention_days_to_ms, store_err, table_exists_ro};

/// Schema version introducing `notification_jobs` (`0006_notification_jobs.sql`).
pub const NOTIFICATION_JOBS_SCHEMA_VERSION: i64 = 6;

const MAX_CLOSE_REASON_BYTES: usize = 128;
const MAX_NOTIFICATION_PAYLOAD_JSON_BYTES: usize = 4096;
const MAX_NOTIFICATION_PAYLOAD_STR_BYTES: usize = 512;

/// Strict flat-object key allowlist for `notification_jobs.payload_json`.
///
/// Permits ONLY non-sensitive structured metadata required to reconstruct deferred notifications
/// (notably `target_closed` for `ask` and `tell`). Raw/redacted screen text, drafts, dialog
/// inputs, full reply bodies, and credentials are strictly forbidden.
pub const NOTIFICATION_JOB_PAYLOAD_ALLOWED_KEYS: &[&str] = &[
    "affected_kind",
    "actual_outcome",
    "previous_state",
    "close_reason",
    "closed_target_instance_id",
    "target_address",
    "target_kind",
    "target_pane_id",
    "target_name",
    "subject",
    "turn",
    "message_kind",
    "outcome_label",
    "auto_result_kind",
    "origin_address",
    "error_code",
];

const NOTIFICATION_JOB_SELECT_COLS: &str = "seq, task_id, task_kind, notification_kind, \
    revision_seq, target_instance_id, state, created_at, claimed_at, finished_at, error_code, \
    close_reason, payload_json";

/// Underlying task table kind referenced by `notification_jobs.task_id`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationTaskKind {
    #[default]
    Ask,
    Tell,
}

impl NotificationTaskKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            NotificationTaskKind::Ask => "ask",
            NotificationTaskKind::Tell => "tell",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ask" => Some(NotificationTaskKind::Ask),
            "tell" => Some(NotificationTaskKind::Tell),
            _ => None,
        }
    }
}

impl fmt::Display for NotificationTaskKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Logical category of an initiator notification job (`notification_jobs.notification_kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKind {
    Success,
    Refusal,
    Failure,
    Correction,
    TargetClosed,
}

impl NotificationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            NotificationKind::Success => "success",
            NotificationKind::Refusal => "refusal",
            NotificationKind::Failure => "failure",
            NotificationKind::Correction => "correction",
            NotificationKind::TargetClosed => "target_closed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "success" => Some(NotificationKind::Success),
            "refusal" => Some(NotificationKind::Refusal),
            "failure" => Some(NotificationKind::Failure),
            "correction" => Some(NotificationKind::Correction),
            "target_closed" => Some(NotificationKind::TargetClosed),
            _ => None,
        }
    }

    /// True ONLY for positive success notifications eligible for original-initiator pull
    /// suppression. Refusals, failures, corrections, and target-closed feedback are NEVER
    /// suppressible by a success pull.
    pub const fn is_suppressible_by_initiator_pull(self) -> bool {
        matches!(self, NotificationKind::Success)
    }
}

impl fmt::Display for NotificationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Durable delivery lifecycle state stored in `notification_jobs.state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationJobState {
    Pending,
    Claimed,
    Delivered,
    Failed,
    Skipped,
    Unknown,
}

impl NotificationJobState {
    pub const fn as_str(self) -> &'static str {
        match self {
            NotificationJobState::Pending => "pending",
            NotificationJobState::Claimed => "claimed",
            NotificationJobState::Delivered => "delivered",
            NotificationJobState::Failed => "failed",
            NotificationJobState::Skipped => "skipped",
            NotificationJobState::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(NotificationJobState::Pending),
            "claimed" => Some(NotificationJobState::Claimed),
            "delivered" => Some(NotificationJobState::Delivered),
            "failed" => Some(NotificationJobState::Failed),
            "skipped" => Some(NotificationJobState::Skipped),
            "unknown" => Some(NotificationJobState::Unknown),
            _ => None,
        }
    }

    /// True if this state represents a finished outcome (`delivered`, `failed`, `skipped`, `unknown`).
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            NotificationJobState::Delivered
                | NotificationJobState::Failed
                | NotificationJobState::Skipped
                | NotificationJobState::Unknown
        )
    }

    /// Convert to [`NotificationState`] used by existing protocol/evidence types.
    pub const fn to_notification_state(self) -> NotificationState {
        match self {
            NotificationJobState::Pending => NotificationState::Pending,
            NotificationJobState::Claimed => NotificationState::Claimed,
            NotificationJobState::Delivered => NotificationState::Delivered,
            NotificationJobState::Failed => NotificationState::Failed,
            NotificationJobState::Skipped => NotificationState::Skipped,
            NotificationJobState::Unknown => NotificationState::Unknown,
        }
    }
}

impl From<NotificationJobState> for NotificationState {
    fn from(value: NotificationJobState) -> Self {
        value.to_notification_state()
    }
}

impl From<NotificationState> for NotificationJobState {
    fn from(value: NotificationState) -> Self {
        match value {
            NotificationState::Pending => NotificationJobState::Pending,
            NotificationState::Claimed => NotificationJobState::Claimed,
            NotificationState::Delivered => NotificationJobState::Delivered,
            NotificationState::Failed => NotificationJobState::Failed,
            NotificationState::Skipped => NotificationJobState::Skipped,
            NotificationState::Unknown => NotificationJobState::Unknown,
        }
    }
}

impl fmt::Display for NotificationJobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exact-generation compare-and-swap identity for a single `notification_jobs` row.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NotificationJobCasKey {
    pub task_id: String,
    pub notification_kind: NotificationKind,
    pub revision_seq: i64,
}

impl NotificationJobCasKey {
    pub fn new(
        task_id: impl Into<String>,
        notification_kind: NotificationKind,
        revision_seq: i64,
    ) -> Self {
        Self {
            task_id: task_id.into(),
            notification_kind,
            revision_seq,
        }
    }
}

/// One persisted row from `notification_jobs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationJobRecord {
    pub seq: i64,
    pub task_id: String,
    pub task_kind: NotificationTaskKind,
    pub notification_kind: NotificationKind,
    pub revision_seq: i64,
    pub target_instance_id: String,
    pub state: NotificationJobState,
    pub created_at: i64,
    pub claimed_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub error_code: Option<String>,
    pub close_reason: Option<String>,
    pub payload_json: Option<String>,
}

impl NotificationJobRecord {
    /// Return the exact-generation CAS key for this notification job.
    pub fn cas_key(&self) -> NotificationJobCasKey {
        NotificationJobCasKey {
            task_id: self.task_id.clone(),
            notification_kind: self.notification_kind,
            revision_seq: self.revision_seq,
        }
    }
}

/// Parameters for idempotently enqueuing a `pending` notification job.
#[derive(Clone, Debug)]
pub struct EnqueueNotificationJobParams<'a> {
    pub task_id: &'a str,
    pub task_kind: NotificationTaskKind,
    pub notification_kind: NotificationKind,
    pub revision_seq: i64,
    pub target_instance_id: &'a str,
    pub close_reason: Option<&'a str>,
    pub payload_json: Option<&'a str>,
    pub now_ms: i64,
}

/// Typed, strictly non-sensitive structured metadata for `target_closed` notification
/// reconstruction (compatible with both `ask` and `tell`, never storing screen text, drafts,
/// dialog inputs, reply bodies, or credentials).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetClosedNotificationPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_target_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_pane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_kind: Option<String>,
}

impl TargetClosedNotificationPayload {
    /// Serialize and validate against [`validate_notification_job_payload_json`].
    pub fn to_validated_json(&self) -> Result<String, PatmatError> {
        let raw = serde_json::to_string(self).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("serialize target_closed notification payload: {e}"),
            )
        })?;
        validate_notification_job_payload_json(&raw)?;
        Ok(raw)
    }

    /// Validate and deserialize a persisted `payload_json` object.
    pub fn from_json(raw: &str) -> Result<Self, PatmatError> {
        validate_notification_job_payload_json(raw)?;
        serde_json::from_str(raw).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("deserialize target_closed notification payload: {e}"),
            )
        })
    }
}

/// Outcome of idempotently enqueuing a notification job on
/// `UNIQUE(task_id, notification_kind, revision_seq)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotificationJobEnqueueOutcome {
    /// Newly inserted in `pending` state with a fresh monotonic `seq`.
    Enqueued(NotificationJobRecord),
    /// Exact `(task_id, notification_kind, revision_seq)` already existed; existing row and state
    /// were preserved unmodified.
    AlreadyExists(NotificationJobRecord),
}

impl NotificationJobEnqueueOutcome {
    pub fn record(&self) -> &NotificationJobRecord {
        match self {
            NotificationJobEnqueueOutcome::Enqueued(rec)
            | NotificationJobEnqueueOutcome::AlreadyExists(rec) => rec,
        }
    }

    pub fn into_record(self) -> NotificationJobRecord {
        match self {
            NotificationJobEnqueueOutcome::Enqueued(rec)
            | NotificationJobEnqueueOutcome::AlreadyExists(rec) => rec,
        }
    }

    pub fn was_inserted(&self) -> bool {
        matches!(self, NotificationJobEnqueueOutcome::Enqueued(_))
    }
}

/// Outcome of exact-generation [`Store::claim_notification_job`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotificationJobClaimResult {
    /// Atomically claimed (`pending -> claimed`) for single-shot host/ACP dispatch.
    Claimed(NotificationJobRecord),
    /// No `notification_jobs` row exists for the exact `(task_id, notification_kind, revision_seq)`.
    NotFound,
    /// Exact row exists but is no longer `pending` (already claimed, delivered, suppressed/skipped,
    /// failed, or unknown).
    NotPending {
        current_state: NotificationJobState,
        error_code: Option<String>,
    },
    /// Target-pinned claim failed because the job belongs to a different `target_instance_id`.
    TargetMismatch { actual_target_instance_id: String },
    /// Original target instance has ended (`instances.ended_at IS NOT NULL`); this pending job
    /// was atomically marked `skipped` (`stale_instance`) and MUST NEVER be redirected.
    TargetEnded,
    /// Target instance is currently paused in `target_queue_states` (e.g. unresolved
    /// `delivery_unknown`); job stays `pending` so notifications never bypass the target pause.
    TargetPaused { paused_reason: String },
    /// Held back by the FIX-05 × FIX-10 pre-reinstall `paused_notification_cutoff`; job stays
    /// `pending` until explicit user resume confirmation.
    GatePaused { seq: i64 },
}

/// Summary of notification startup crash recovery.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationCrashRecoveryReport {
    /// v6 `notification_jobs` transitioned `claimed -> unknown` (`interrupted_during_notify`).
    pub recovered_claimed_to_unknown: usize,
    /// v6 `notification_jobs` preserved in `pending` for post-restart re-verification.
    pub preserved_pending: usize,
    /// Legacy v4/v5 `notifications` rows (without a v6 pending job) transitioned `pending -> failed`.
    pub recovered_legacy_pending_to_failed: usize,
    /// Legacy v4/v5 `notifications` rows transitioned `claimed -> unknown`.
    pub recovered_legacy_claimed_to_unknown: usize,
    /// Distinct `target_instance_id`s with preserved `pending` v6 notification jobs.
    pub pending_target_instance_ids: Vec<String>,
}

/// Evaluate the FIX-05 × FIX-10 three-state notification pause gate cutoff for a given `seq`:
/// - `None`: no pause gate active -> allowed (`false`).
/// - `Some(None)`: legacy / incomplete fail-closed gate -> gated (`true`).
/// - `Some(Some(max_seq))`: fail-closed (`true`) if `max_seq < 0`; otherwise gated iff
///   `seq <= max_seq` (`Some(0)` means confirmed empty so every newly inserted `AUTOINCREMENT`
///   row `seq >= 1` is allowed).
pub const fn is_notification_seq_gated(
    seq: i64,
    paused_notification_cutoff: Option<Option<i64>>,
) -> bool {
    match paused_notification_cutoff {
        None => false,
        Some(None) => true,
        Some(Some(max_seq)) => max_seq < 0 || seq <= max_seq,
    }
}

fn validate_close_reason(raw: &str) -> Result<(), PatmatError> {
    if raw.is_empty() || raw.len() > MAX_CLOSE_REASON_BYTES || raw.chars().any(char::is_control) {
        return Err(store_err(
            ErrorCode::InvalidArgument,
            "notification job close_reason must be 1..=128 bytes without control characters",
        ));
    }
    Ok(())
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Sanitize a caller-supplied close reason into a bounded 1..=128 byte control-free scalar
/// (`"target_closed"` fallback if empty after sanitization).
pub(crate) fn sanitize_notification_close_reason(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "target_closed".to_string();
    }
    truncate_utf8_bytes(trimmed, MAX_CLOSE_REASON_BYTES)
        .trim_end()
        .to_string()
}

/// Sanitize a non-sensitive structured scalar metadata string (e.g. `subject`, `target_address`)
/// into a control-free UTF-8 string bounded to `MAX_NOTIFICATION_PAYLOAD_STR_BYTES`.
pub(crate) fn sanitize_notification_payload_scalar(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bounded = truncate_utf8_bytes(trimmed, MAX_NOTIFICATION_PAYLOAD_STR_BYTES).trim_end();
    if bounded.is_empty() {
        None
    } else {
        Some(bounded.to_string())
    }
}

/// Validate that a JSON string bound for `notification_jobs.payload_json` is a bounded flat object
/// containing ONLY [`NOTIFICATION_JOB_PAYLOAD_ALLOWED_KEYS`] scalar values with zero screen text,
/// drafts, dialog inputs, message bodies, credentials, or control characters.
pub fn validate_notification_job_payload_json(raw: &str) -> Result<(), PatmatError> {
    if raw.len() > MAX_NOTIFICATION_PAYLOAD_JSON_BYTES {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!(
                "notification job payload_json exceeds {MAX_NOTIFICATION_PAYLOAD_JSON_BYTES} bytes"
            ),
        ));
    }
    // Defense in depth against `FORBIDDEN_PERSISTED_KEYS` from `patmat-core`.
    validate_persisted_outcome_json(raw)?;

    let val: Value = serde_json::from_str(raw).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("invalid notification job payload_json: {e}"),
        )
    })?;
    let Some(obj) = val.as_object() else {
        return Err(store_err(
            ErrorCode::StoreFailure,
            "notification job payload_json must be a JSON object",
        ));
    };
    for (k, v) in obj {
        if !NOTIFICATION_JOB_PAYLOAD_ALLOWED_KEYS.contains(&k.as_str()) {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("refusing non-allowlisted notification job payload key: {k}"),
            ));
        }
        match v {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(s) => {
                if s.len() > MAX_NOTIFICATION_PAYLOAD_STR_BYTES || s.chars().any(char::is_control) {
                    return Err(store_err(
                        ErrorCode::StoreFailure,
                        format!("refusing unsafe notification job payload value for key: {k}"),
                    ));
                }
            }
            Value::Array(_) | Value::Object(_) => {
                return Err(store_err(
                    ErrorCode::StoreFailure,
                    format!("refusing non-scalar notification job payload value for key: {k}"),
                ));
            }
        }
    }
    Ok(())
}

fn decode_notification_job_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NotificationJobRecord> {
    let task_kind_str: String = row.get(2)?;
    let notif_kind_str: String = row.get(3)?;
    let state_str: String = row.get(6)?;

    let task_kind = NotificationTaskKind::parse(&task_kind_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            format!("invalid notification_jobs.task_kind: {task_kind_str}").into(),
        )
    })?;
    let notification_kind = NotificationKind::parse(&notif_kind_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("invalid notification_jobs.notification_kind: {notif_kind_str}").into(),
        )
    })?;
    let state = NotificationJobState::parse(&state_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Text,
            format!("invalid notification_jobs.state: {state_str}").into(),
        )
    })?;

    Ok(NotificationJobRecord {
        seq: row.get(0)?,
        task_id: row.get(1)?,
        task_kind,
        notification_kind,
        revision_seq: row.get(4)?,
        target_instance_id: row.get(5)?,
        state,
        created_at: row.get(7)?,
        claimed_at: row.get(8)?,
        finished_at: row.get(9)?,
        error_code: row.get(10)?,
        close_reason: row.get(11)?,
        payload_json: row.get(12)?,
    })
}

fn load_notification_job_in_conn(
    conn: &Connection,
    key: &NotificationJobCasKey,
) -> Result<Option<NotificationJobRecord>, PatmatError> {
    let sql = format!(
        "SELECT {NOTIFICATION_JOB_SELECT_COLS}
         FROM notification_jobs
         WHERE task_id = ?1
           AND notification_kind = ?2
           AND revision_seq = ?3"
    );
    conn.query_row(
        &sql,
        params![
            key.task_id,
            key.notification_kind.as_str(),
            key.revision_seq
        ],
        decode_notification_job_row,
    )
    .optional()
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("select notification_job {}: {e}", key.task_id),
        )
    })
}

/// Synchronize the legacy `notifications` compatibility projection (`PRIMARY KEY ask_id`) from
/// the authoritative latest `notification_jobs` generation (`ORDER BY seq DESC LIMIT 1`) for an
/// `ask`-backed `task_id`.
///
/// - Never writes for `task_kind = 'tell'` or when `task_id` does not exist in `asks(id)`.
/// - Always projects the highest `seq` row so a stale finish/suppression from generation A can
///   NEVER clobber a newer generation B (`correction`, etc.) in `notifications`.
pub(crate) fn sync_legacy_ask_notification_projection_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    task_id: &str,
) -> Result<(), PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(());
    }
    let latest_sql = format!(
        "SELECT {NOTIFICATION_JOB_SELECT_COLS}
         FROM notification_jobs
         WHERE task_id = ?1 AND task_kind = 'ask'
         ORDER BY seq DESC
         LIMIT 1"
    );
    let latest: Option<NotificationJobRecord> = tx
        .query_row(&latest_sql, params![task_id], decode_notification_job_row)
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("load latest notification_job for projection {task_id}: {e}"),
            )
        })?;
    let Some(latest) = latest else {
        return Ok(());
    };
    let ask_exists: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM asks WHERE id = ?1)",
            params![task_id],
            |row| row.get::<_, i64>(0),
        )
        .map(|v| v != 0)
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check ask existence for notification projection {task_id}: {e}"),
            )
        })?;
    if !ask_exists {
        return Ok(());
    }

    tx.execute(
        "INSERT INTO notifications (ask_id, target_instance_id, state, claimed_at, finished_at, error_code)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(ask_id) DO UPDATE SET
             target_instance_id = excluded.target_instance_id,
             state = excluded.state,
             claimed_at = excluded.claimed_at,
             finished_at = excluded.finished_at,
             error_code = excluded.error_code",
        params![
            latest.task_id,
            latest.target_instance_id,
            latest.state.as_str(),
            latest.claimed_at,
            latest.finished_at,
            latest.error_code,
        ],
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("sync legacy notifications projection {task_id}: {e}"),
        )
    })?;
    Ok(())
}

/// Idempotently enqueue a generation-scoped `pending` notification job inside an existing
/// `BEGIN IMMEDIATE` transaction (e.g. `commit_reply`, `commit_auto_result`,
/// `finalize_closed_instance_atomic`).
///
/// Uses `ON CONFLICT(task_id, notification_kind, revision_seq) DO NOTHING` so duplicate
/// generations preserve the existing row untouched while FK or CHECK violations still fail loudly.
pub(crate) fn enqueue_notification_job_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    req: &EnqueueNotificationJobParams<'_>,
) -> Result<NotificationJobEnqueueOutcome, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!(
                "notification_jobs requires schema v{NOTIFICATION_JOBS_SCHEMA_VERSION} (current v{schema_version})"
            ),
        ));
    }
    if req.task_id.trim().is_empty() {
        return Err(store_err(
            ErrorCode::InvalidArgument,
            "notification job task_id must be non-empty",
        ));
    }
    if req.target_instance_id.trim().is_empty() {
        return Err(store_err(
            ErrorCode::InvalidArgument,
            "notification job target_instance_id must be non-empty",
        ));
    }
    if req.revision_seq < 0 {
        return Err(store_err(
            ErrorCode::InvalidArgument,
            "notification job revision_seq must be non-negative",
        ));
    }
    if let Some(reason) = req.close_reason {
        validate_close_reason(reason)?;
    }
    if let Some(payload) = req.payload_json {
        validate_notification_job_payload_json(payload)?;
    }

    let inserted = tx
        .execute(
            "INSERT INTO notification_jobs (
                 task_id, task_kind, notification_kind, revision_seq, target_instance_id,
                 state, created_at, claimed_at, finished_at, error_code, close_reason, payload_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, NULL, NULL, NULL, ?7, ?8)
             ON CONFLICT(task_id, notification_kind, revision_seq) DO NOTHING",
            params![
                req.task_id,
                req.task_kind.as_str(),
                req.notification_kind.as_str(),
                req.revision_seq,
                req.target_instance_id,
                req.now_ms,
                req.close_reason,
                req.payload_json,
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("enqueue notification_job {}: {e}", req.task_id),
            )
        })?;

    let key = NotificationJobCasKey::new(req.task_id, req.notification_kind, req.revision_seq);
    let rec = load_notification_job_in_conn(tx, &key)?.ok_or_else(|| {
        store_err(
            ErrorCode::StoreFailure,
            format!("notification_job {} missing after upsert", req.task_id),
        )
    })?;

    if inserted == 1 {
        sync_legacy_ask_notification_projection_in_tx(tx, schema_version, req.task_id)?;
        Ok(NotificationJobEnqueueOutcome::Enqueued(rec))
    } else {
        Ok(NotificationJobEnqueueOutcome::AlreadyExists(rec))
    }
}

/// Exact-generation CAS claim (`pending -> claimed`) inside an existing `BEGIN IMMEDIATE`
/// transaction, enforcing target-instance liveness, `target_queue_states` pause isolation,
/// optional `expected_target_instance_id` pinning, and the FIX-05 × FIX-10 notification cutoff.
pub(crate) fn claim_notification_job_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    key: &NotificationJobCasKey,
    expected_target_instance_id: Option<&str>,
    now_ms: i64,
    paused_notification_cutoff: Option<Option<i64>>,
) -> Result<NotificationJobClaimResult, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(NotificationJobClaimResult::NotFound);
    }

    let Some(mut job) = load_notification_job_in_conn(tx, key)? else {
        return Ok(NotificationJobClaimResult::NotFound);
    };

    if expected_target_instance_id.is_some_and(|expected| job.target_instance_id != expected) {
        return Ok(NotificationJobClaimResult::TargetMismatch {
            actual_target_instance_id: job.target_instance_id,
        });
    }

    if job.state != NotificationJobState::Pending {
        return Ok(NotificationJobClaimResult::NotPending {
            current_state: job.state,
            error_code: job.error_code,
        });
    }

    // 1. Verify original target instance is still live (`ended_at IS NULL`). Ended targets NEVER
    //    claim notifications and NEVER redirect to a replacement instance.
    let ended_at: Option<Option<i64>> = tx
        .query_row(
            "SELECT ended_at FROM instances WHERE instance_id = ?1",
            params![job.target_instance_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!(
                    "check target instance live for notification {}: {e}",
                    job.target_instance_id
                ),
            )
        })?;
    if !matches!(ended_at, Some(None)) {
        let changed = tx
            .execute(
                "UPDATE notification_jobs
                 SET state = 'skipped',
                     finished_at = ?1,
                     error_code = 'stale_instance'
                 WHERE task_id = ?2
                   AND notification_kind = ?3
                   AND revision_seq = ?4
                   AND state = 'pending'",
                params![
                    now_ms,
                    key.task_id,
                    key.notification_kind.as_str(),
                    key.revision_seq,
                ],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!(
                        "skip notification_job for ended target {}: {e}",
                        key.task_id
                    ),
                )
            })?;
        if changed == 1 {
            sync_legacy_ask_notification_projection_in_tx(tx, schema_version, &key.task_id)?;
        }
        return Ok(NotificationJobClaimResult::TargetEnded);
    }

    // 2. Enforce target pause isolation (e.g. unresolved `delivery_unknown` in
    //    `target_queue_states`): notifications MUST NOT bypass a paused target.
    let paused_reason: Option<String> = tx
        .query_row(
            "SELECT paused_reason FROM target_queue_states WHERE target_instance_id = ?1",
            params![job.target_instance_id],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!(
                    "check target_queue_states pause for notification target {}: {e}",
                    job.target_instance_id
                ),
            )
        })?
        .flatten();
    if let Some(paused_reason) = paused_reason {
        return Ok(NotificationJobClaimResult::TargetPaused { paused_reason });
    }

    // 3. Enforce FIX-05 × FIX-10 pre-reinstall notification cutoff (`None` = allow,
    //    `Some(None)` = fail-closed gate all, `Some(Some(max_seq))` = gate `seq <= max_seq`).
    if is_notification_seq_gated(job.seq, paused_notification_cutoff) {
        return Ok(NotificationJobClaimResult::GatePaused { seq: job.seq });
    }

    // 4. Exact-generation CAS (`pending -> claimed`).
    let changed = tx
        .execute(
            "UPDATE notification_jobs
             SET state = 'claimed',
                 claimed_at = ?1
             WHERE task_id = ?2
               AND notification_kind = ?3
               AND revision_seq = ?4
               AND state = 'pending'",
            params![
                now_ms,
                key.task_id,
                key.notification_kind.as_str(),
                key.revision_seq,
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("claim notification_job {}: {e}", key.task_id),
            )
        })?;
    if changed != 1 {
        return match load_notification_job_in_conn(tx, key)? {
            Some(latest) => Ok(NotificationJobClaimResult::NotPending {
                current_state: latest.state,
                error_code: latest.error_code,
            }),
            None => Ok(NotificationJobClaimResult::NotFound),
        };
    }

    sync_legacy_ask_notification_projection_in_tx(tx, schema_version, &key.task_id)?;
    job.state = NotificationJobState::Claimed;
    job.claimed_at = Some(now_ms);
    Ok(NotificationJobClaimResult::Claimed(job))
}

/// Exact-generation finish (`claimed -> delivered | failed | skipped | unknown`) inside an
/// existing transaction. Requires BOTH `state = 'claimed'` AND exact
/// `(task_id, notification_kind, revision_seq)` so a stale receipt from generation A can NEVER
/// overwrite generation B.
pub(crate) fn finish_notification_job_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    key: &NotificationJobCasKey,
    final_state: NotificationJobState,
    error_code: Option<&str>,
    now_ms: i64,
) -> Result<bool, PatmatError> {
    if !final_state.is_terminal() {
        return Err(store_err(
            ErrorCode::InvalidArgument,
            format!(
                "notification job final_state must be terminal (delivered, failed, skipped, or unknown), got {}",
                final_state.as_str()
            ),
        ));
    }
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(false);
    }
    let changed = tx
        .execute(
            "UPDATE notification_jobs
             SET state = ?1,
                 finished_at = ?2,
                 error_code = ?3
             WHERE task_id = ?4
               AND notification_kind = ?5
               AND revision_seq = ?6
               AND state = 'claimed'",
            params![
                final_state.as_str(),
                now_ms,
                error_code,
                key.task_id,
                key.notification_kind.as_str(),
                key.revision_seq,
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("finish notification_job {}: {e}", key.task_id),
            )
        })?;
    if changed == 1 {
        sync_legacy_ask_notification_projection_in_tx(tx, schema_version, &key.task_id)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Exact-generation `pending -> skipped` transition without invoking the host (e.g. requester
/// gone, stale incarnation, originator closed). Never alters `claimed` or terminal rows.
pub(crate) fn skip_pending_notification_job_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    key: &NotificationJobCasKey,
    error_code: &str,
    now_ms: i64,
) -> Result<bool, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(false);
    }
    let changed = tx
        .execute(
            "UPDATE notification_jobs
             SET state = 'skipped',
                 finished_at = ?1,
                 error_code = ?2
             WHERE task_id = ?3
               AND notification_kind = ?4
               AND revision_seq = ?5
               AND state = 'pending'",
            params![
                now_ms,
                error_code,
                key.task_id,
                key.notification_kind.as_str(),
                key.revision_seq,
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("skip pending notification_job {}: {e}", key.task_id),
            )
        })?;
    if changed == 1 {
        sync_legacy_ask_notification_projection_in_tx(tx, schema_version, &key.task_id)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Exact-generation `pending -> failed` transition without invoking the host (e.g. bounded ACP
/// notification queue full or TTL expired prior to claim). Never alters `claimed` or terminal rows.
pub(crate) fn fail_pending_notification_job_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    key: &NotificationJobCasKey,
    error_code: &str,
    now_ms: i64,
) -> Result<bool, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(false);
    }
    let changed = tx
        .execute(
            "UPDATE notification_jobs
             SET state = 'failed',
                 finished_at = ?1,
                 error_code = ?2
             WHERE task_id = ?3
               AND notification_kind = ?4
               AND revision_seq = ?5
               AND state = 'pending'",
            params![
                now_ms,
                error_code,
                key.task_id,
                key.notification_kind.as_str(),
                key.revision_seq,
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("fail pending notification_job {}: {e}", key.task_id),
            )
        })?;
    if changed == 1 {
        sync_legacy_ask_notification_projection_in_tx(tx, schema_version, &key.task_id)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Exact-generation suppression for original-initiator pull: affects ONLY
/// `notification_kind = 'success' AND revision_seq = ? AND state = 'pending'`.
///
/// NEVER suppresses `correction`, `failure`, `refusal`, or `target_closed` notifications, and
/// NEVER alters already-`claimed` or terminal rows.
pub(crate) fn suppress_pending_success_notification_job_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    task_id: &str,
    revision_seq: i64,
    now_ms: i64,
) -> Result<bool, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(false);
    }
    let changed = tx
        .execute(
            "UPDATE notification_jobs
             SET state = 'skipped',
                 finished_at = ?1,
                 error_code = ?2
             WHERE task_id = ?3
               AND notification_kind = 'success'
               AND revision_seq = ?4
               AND state = 'pending'",
            params![now_ms, SUPPRESSED_BY_INITIATOR_PULL, task_id, revision_seq],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("suppress pending success notification_job {task_id}: {e}"),
            )
        })?;
    if changed == 1 {
        sync_legacy_ask_notification_projection_in_tx(tx, schema_version, task_id)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Range-bounded suppression for original-initiator pull up to `max_revision_seq`: affects ONLY
/// `notification_kind = 'success' AND revision_seq <= ? AND state = 'pending'`.
///
/// NEVER suppresses `correction`, `failure`, `refusal`, `target_closed`, newer revisions
/// (`revision_seq > max_revision_seq`), or already-claimed rows.
pub(crate) fn suppress_pending_success_notification_jobs_up_to_revision_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    task_id: &str,
    max_revision_seq: i64,
    now_ms: i64,
) -> Result<usize, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(0);
    }
    let changed = tx
        .execute(
            "UPDATE notification_jobs
             SET state = 'skipped',
                 finished_at = ?1,
                 error_code = ?2
             WHERE task_id = ?3
               AND notification_kind = 'success'
               AND revision_seq <= ?4
               AND state = 'pending'",
            params![
                now_ms,
                SUPPRESSED_BY_INITIATOR_PULL,
                task_id,
                max_revision_seq
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("suppress pending success notification_jobs {task_id}: {e}"),
            )
        })?;
    if changed > 0 {
        sync_legacy_ask_notification_projection_in_tx(tx, schema_version, task_id)?;
    }
    Ok(changed)
}

/// Startup crash recovery for v6 `notification_jobs` and legacy `notifications` inside
/// `Store::recover_interrupted_on_startup`:
///
/// - v6 `notification_jobs` with `state = 'claimed'` -> `unknown` (`interrupted_during_notify`),
///   syncing legacy `notifications` projections only when no newer generation supersedes them.
/// - v6 `notification_jobs` with `state = 'pending'` -> preserved as `pending` for post-restart
///   re-verification (and their legacy `notifications` projections stay `pending`).
/// - Legacy v4/v5 `notifications` rows with no active `pending` v6 job -> conservative recovery
///   (`pending -> failed` / `interrupted_before_notify`, `claimed -> unknown` /
///   `interrupted_during_notify`) so untraceable legacy rows never produce duplicate notifications.
pub(crate) fn recover_notification_jobs_on_startup_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    now_ms: i64,
) -> Result<NotificationCrashRecoveryReport, PatmatError> {
    let mut report = NotificationCrashRecoveryReport::default();

    if schema_version >= NOTIFICATION_JOBS_SCHEMA_VERSION {
        let claimed_task_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT DISTINCT task_id
                     FROM notification_jobs
                     WHERE state = 'claimed'
                     ORDER BY task_id ASC",
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare claimed notification_jobs recovery: {e}"),
                    )
                })?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query claimed notification_jobs recovery: {e}"),
                    )
                })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("read claimed notification_jobs recovery: {e}"),
                )
            })?
        };

        report.recovered_claimed_to_unknown = tx
            .execute(
                "UPDATE notification_jobs
                 SET state = 'unknown',
                     finished_at = ?1,
                     error_code = COALESCE(error_code, 'interrupted_during_notify')
                 WHERE state = 'claimed'",
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("recover claimed notification_jobs: {e}"),
                )
            })?;

        for task_id in &claimed_task_ids {
            sync_legacy_ask_notification_projection_in_tx(tx, schema_version, task_id)?;
        }

        let preserved_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM notification_jobs WHERE state = 'pending'",
                [],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("count preserved pending notification_jobs: {e}"),
                )
            })?;
        report.preserved_pending = preserved_count.max(0) as usize;

        report.pending_target_instance_ids = {
            let mut stmt = tx
                .prepare(
                    "SELECT target_instance_id
                     FROM notification_jobs
                     WHERE state = 'pending'
                     GROUP BY target_instance_id
                     ORDER BY MIN(seq) ASC, target_instance_id ASC",
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare pending notification_jobs targets: {e}"),
                    )
                })?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query pending notification_jobs targets: {e}"),
                    )
                })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("read pending notification_jobs targets: {e}"),
                )
            })?
        };

        // Leave legacy v4/v5 `notifications` rows (those without a live `pending` v6 ask job)
        // strictly on the conservative crash-recovery path.
        report.recovered_legacy_pending_to_failed = tx
            .execute(
                "UPDATE notifications
                 SET state = 'failed',
                     finished_at = ?1,
                     error_code = 'interrupted_before_notify'
                 WHERE state = 'pending'
                   AND ask_id NOT IN (
                       SELECT task_id
                       FROM notification_jobs
                       WHERE task_kind = 'ask' AND state = 'pending'
                   )",
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("recover legacy pending notifications: {e}"),
                )
            })?;

        report.recovered_legacy_claimed_to_unknown = tx
            .execute(
                "UPDATE notifications
                 SET state = 'unknown',
                     finished_at = ?1,
                     error_code = 'interrupted_during_notify'
                 WHERE state = 'claimed'",
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("recover legacy claimed notifications: {e}"),
                )
            })?;
    } else {
        report.recovered_legacy_pending_to_failed = tx
            .execute(
                "UPDATE notifications
                 SET state = 'failed',
                     finished_at = ?1,
                     error_code = 'interrupted_before_notify'
                 WHERE state = 'pending'",
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("recover pending notifications: {e}"),
                )
            })?;

        report.recovered_legacy_claimed_to_unknown = tx
            .execute(
                "UPDATE notifications
                 SET state = 'unknown',
                     finished_at = ?1,
                     error_code = 'interrupted_during_notify'
                 WHERE state = 'claimed'",
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("recover claimed notifications: {e}"),
                )
            })?;
    }

    Ok(report)
}

/// Retention pruning for `notification_jobs` inside an existing `BEGIN IMMEDIATE` transaction
/// (invoked by `Store::run_cleanup_with_policy` BEFORE `instances` cleanup so terminal/dead-target
/// jobs do not pin ended `instances` rows indefinitely).
///
/// - Terminal `ask` jobs (`delivered`/`failed`/`skipped`/`unknown`) expire after `answered_ask_days`.
/// - Terminal `tell` jobs (`delivered`/`failed`/`skipped`/`unknown`) expire after `notice_days`.
/// - Undeliverable `pending` jobs whose `target_instance_id` ended past `ended_instance_days`, or
///   ancient `pending` jobs older than `open_ask_days`, are pruned cleanly.
/// - Active `claimed` jobs and in-window live-target `pending` jobs are NEVER pruned.
pub(crate) fn prune_expired_notification_jobs_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    now_ms: i64,
    policy: &RetentionConfig,
) -> Result<usize, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(0);
    }

    let answered_cutoff = now_ms.saturating_sub(retention_days_to_ms(policy.answered_ask_days));
    let notice_cutoff = now_ms.saturating_sub(retention_days_to_ms(policy.notice_days));
    let ended_inst_cutoff = now_ms.saturating_sub(retention_days_to_ms(policy.ended_instance_days));
    let open_ask_cutoff = now_ms.saturating_sub(retention_days_to_ms(policy.open_ask_days));

    let del_ask = tx
        .execute(
            "DELETE FROM notification_jobs
             WHERE task_kind = 'ask'
               AND state IN ('delivered', 'failed', 'skipped', 'unknown')
               AND finished_at IS NOT NULL
               AND finished_at <= ?1",
            params![answered_cutoff],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("cleanup terminal ask notification_jobs: {e}"),
            )
        })?;

    let del_tell = tx
        .execute(
            "DELETE FROM notification_jobs
             WHERE task_kind = 'tell'
               AND state IN ('delivered', 'failed', 'skipped', 'unknown')
               AND finished_at IS NOT NULL
               AND finished_at <= ?1",
            params![notice_cutoff],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("cleanup terminal tell notification_jobs: {e}"),
            )
        })?;

    let del_stale_pending = tx
        .execute(
            "DELETE FROM notification_jobs
             WHERE state = 'pending'
               AND (
                   created_at <= ?1
                   OR target_instance_id IN (
                       SELECT instance_id
                       FROM instances
                       WHERE ended_at IS NOT NULL AND ended_at <= ?2
                   )
                   OR (
                       task_kind = 'ask'
                       AND task_id NOT IN (SELECT id FROM asks)
                   )
               )",
            params![open_ask_cutoff, ended_inst_cutoff],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("cleanup stale pending notification_jobs: {e}"),
            )
        })?;

    Ok(del_ask + del_tell + del_stale_pending)
}

/// Return true iff `notification_jobs` already holds at least one `task_kind = 'ask'` row for
/// `ask_id` (used to route legacy `ask_id`-only callers through v6 exact-generation storage while
/// preserving backward compatibility with pre-v6 upgraded rows that only exist in `notifications`).
pub(crate) fn has_ask_notification_jobs_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
) -> Result<bool, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(false);
    }
    let exists: i64 = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM notification_jobs WHERE task_id = ?1 AND task_kind = 'ask')",
            params![ask_id],
            |row| row.get(0),
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("check notification_jobs existence for ask {ask_id}: {e}"),
            )
        })?;
    Ok(exists != 0)
}

fn load_latest_ask_notification_job_in_tx(
    tx: &Transaction<'_>,
    ask_id: &str,
) -> Result<Option<NotificationJobRecord>, PatmatError> {
    let sql = format!(
        "SELECT {NOTIFICATION_JOB_SELECT_COLS}
         FROM notification_jobs
         WHERE task_id = ?1 AND task_kind = 'ask'
         ORDER BY seq DESC
         LIMIT 1"
    );
    tx.query_row(&sql, params![ask_id], decode_notification_job_row)
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("load latest ask notification_job {ask_id}: {e}"),
            )
        })
}

/// Atomically supersede any still-`pending` older generations (`revision_seq < new_revision_seq`)
/// for an `ask` when a newer `Correction` generation is committed (e.g. `CorrectedAuto`).
///
/// - NEVER alters `claimed` or terminal rows (a stale receipt from an already-claimed older
///   generation will finish only its own row and will not overwrite the newer `Correction` row).
/// - Ensures stale workers holding the older generation key can neither send the obsolete
///   auto-result nor accidentally claim the newer `Correction` generation.
pub(crate) fn supersede_older_pending_ask_notification_jobs_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    new_revision_seq: i64,
    error_code: &str,
    now_ms: i64,
) -> Result<usize, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(0);
    }
    let changed = tx
        .execute(
            "UPDATE notification_jobs
             SET state = 'skipped',
                 finished_at = ?1,
                 error_code = ?2
             WHERE task_id = ?3
               AND task_kind = 'ask'
               AND revision_seq < ?4
               AND state = 'pending'",
            params![now_ms, error_code, ask_id, new_revision_seq],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("supersede older pending notification_jobs {ask_id}: {e}"),
            )
        })?;
    Ok(changed)
}

/// Compatibility shim for legacy `Store::claim_notification(ask_id, now_ms)` callers before W3-D
/// migrates daemon delivery onto exact-generation `NotificationJobCasKey`.
///
/// Returns `Ok(None)` when pre-v6 or when no v6 `notification_jobs` row exists for `ask_id`
/// (signaling the caller to run the legacy `notifications` SQL). When v6 rows exist, claims ONLY
/// the latest generation if it is `pending` and syncs the legacy `notifications` projection.
pub(crate) fn claim_latest_ask_notification_job_legacy_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    now_ms: i64,
) -> Result<Option<bool>, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(None);
    }
    let Some(latest) = load_latest_ask_notification_job_in_tx(tx, ask_id)? else {
        return Ok(None);
    };
    if latest.state != NotificationJobState::Pending {
        return Ok(Some(false));
    }
    let changed = tx
        .execute(
            "UPDATE notification_jobs
             SET state = 'claimed',
                 claimed_at = ?1
             WHERE task_id = ?2
               AND notification_kind = ?3
               AND revision_seq = ?4
               AND state = 'pending'",
            params![
                now_ms,
                latest.task_id,
                latest.notification_kind.as_str(),
                latest.revision_seq,
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("legacy claim notification_job {ask_id}: {e}"),
            )
        })?;
    if changed == 1 {
        sync_legacy_ask_notification_projection_in_tx(tx, schema_version, ask_id)?;
        Ok(Some(true))
    } else {
        Ok(Some(false))
    }
}

/// Compatibility shim for legacy `Store::skip_notification(ask_id, error_code, now_ms)`.
pub(crate) fn skip_latest_ask_notification_job_legacy_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    error_code: &str,
    now_ms: i64,
) -> Result<Option<bool>, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(None);
    }
    let Some(latest) = load_latest_ask_notification_job_in_tx(tx, ask_id)? else {
        return Ok(None);
    };
    let updated = skip_pending_notification_job_in_tx(
        tx,
        schema_version,
        &latest.cas_key(),
        error_code,
        now_ms,
    )?;
    Ok(Some(updated))
}

/// Compatibility shim for legacy `Store::fail_pending_notification(ask_id, error_code, now_ms)`.
pub(crate) fn fail_latest_pending_ask_notification_job_legacy_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    error_code: &str,
    now_ms: i64,
) -> Result<Option<bool>, PatmatError> {
    if schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
        return Ok(None);
    }
    let Some(latest) = load_latest_ask_notification_job_in_tx(tx, ask_id)? else {
        return Ok(None);
    };
    let updated = fail_pending_notification_job_in_tx(
        tx,
        schema_version,
        &latest.cas_key(),
        error_code,
        now_ms,
    )?;
    Ok(Some(updated))
}

/// Compatibility shim for legacy `Store::finish_notification(ask_id, state, error_code, now_ms)`.
///
/// Returns `Ok(false)` when pre-v6 or when no v6 `notification_jobs` row exists for `ask_id`
/// (caller falls back to legacy `notifications` SQL). When v6 rows exist, transitions ONLY an
/// active `claimed` v6 row (never clobbering a newer `pending` generation) and refreshes the
/// legacy `notifications` projection from the authoritative latest generation.
pub(crate) fn finish_claimed_ask_notification_job_legacy_in_tx(
    tx: &Transaction<'_>,
    schema_version: i64,
    ask_id: &str,
    state: NotificationState,
    error_code: Option<&str>,
    now_ms: i64,
) -> Result<bool, PatmatError> {
    if !has_ask_notification_jobs_in_tx(tx, schema_version, ask_id)? {
        return Ok(false);
    }
    let final_state = NotificationJobState::from(state);
    if !final_state.is_terminal() {
        return Ok(true);
    }
    let sql = format!(
        "SELECT {NOTIFICATION_JOB_SELECT_COLS}
         FROM notification_jobs
         WHERE task_id = ?1 AND task_kind = 'ask' AND state = 'claimed'
         ORDER BY seq DESC
         LIMIT 1"
    );
    let claimed: Option<NotificationJobRecord> = tx
        .query_row(&sql, params![ask_id], decode_notification_job_row)
        .optional()
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("load claimed notification_job for legacy finish {ask_id}: {e}"),
            )
        })?;
    if let Some(job) = claimed {
        let _ = finish_notification_job_in_tx(
            tx,
            schema_version,
            &job.cas_key(),
            final_state,
            error_code,
            now_ms,
        )?;
    }
    Ok(true)
}

/// Read-only `COALESCE(MAX(seq), 0)` query over `notification_jobs` for FIX-05 × FIX-10 cutoff
/// capture (safe on both live connections and deserialized read-only offline snapshots in
/// `recovery.rs`). Returns `0` when the table is empty or does not exist yet (pre-v6 DB).
pub(crate) fn max_notification_job_seq_in_conn(conn: &Connection) -> Result<i64, rusqlite::Error> {
    if !table_exists_ro(conn, "notification_jobs")? {
        return Ok(0);
    }
    conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM notification_jobs",
        [],
        |row| row.get(0),
    )
}

/// Read-only count of `state = 'pending'` `notification_jobs` (safe on pre-v6 connections).
pub(crate) fn count_pending_notification_jobs_in_conn(
    conn: &Connection,
) -> Result<usize, rusqlite::Error> {
    if !table_exists_ro(conn, "notification_jobs")? {
        return Ok(0);
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM notification_jobs WHERE state = 'pending'",
        [],
        |row| row.get(0),
    )?;
    Ok(count.max(0) as usize)
}

/// Read-only listing of `state = 'pending'` `notification_jobs` currently held back by
/// `paused_notification_cutoff` (used for `resume-queue` / uninstall preview).
///
/// - `None` -> empty (no pause gate active).
/// - `Some(None)` -> all `pending` jobs (legacy/incomplete fail-closed gate).
/// - `Some(Some(max_seq))` -> `pending` jobs with `seq <= max_seq` (`Some(0)` -> empty).
pub(crate) fn list_gated_pending_notification_jobs_in_conn(
    conn: &Connection,
    paused_notification_cutoff: Option<Option<i64>>,
    limit: usize,
) -> Result<Vec<NotificationJobRecord>, rusqlite::Error> {
    if limit == 0 || !table_exists_ro(conn, "notification_jobs")? {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    match paused_notification_cutoff {
        None => Ok(Vec::new()),
        Some(None) => {
            let sql = format!(
                "SELECT {NOTIFICATION_JOB_SELECT_COLS}
                 FROM notification_jobs
                 WHERE state = 'pending'
                 ORDER BY seq ASC
                 LIMIT ?1"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![limit_i64], decode_notification_job_row)?;
            rows.collect::<Result<Vec<_>, _>>()
        }
        Some(Some(max_seq)) => {
            let sql = format!(
                "SELECT {NOTIFICATION_JOB_SELECT_COLS}
                 FROM notification_jobs
                 WHERE state = 'pending' AND seq <= ?1
                 ORDER BY seq ASC
                 LIMIT ?2"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![max_seq, limit_i64], decode_notification_job_row)?;
            rows.collect::<Result<Vec<_>, _>>()
        }
    }
}

impl Store {
    /// Idempotently enqueue a generation-scoped `pending` notification job in an `IMMEDIATE`
    /// transaction.
    pub fn enqueue_notification_job(
        &mut self,
        req: &EnqueueNotificationJobParams<'_>,
    ) -> Result<NotificationJobEnqueueOutcome, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("enqueue_notification_job tx: {e}"),
                )
            })?;
        let out = enqueue_notification_job_in_tx(&tx, self.schema_version, req)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("enqueue_notification_job commit: {e}"),
            )
        })?;
        Ok(out)
    }

    /// Atomically claim a `pending` notification job for exact `(task_id, notification_kind,
    /// revision_seq)`, honoring target liveness, `target_queue_states` pause isolation, and
    /// optional `paused_notification_cutoff` (`None` = allow, `Some(None)` = fail-closed gate,
    /// `Some(Some(max_seq))` = gate `seq <= max_seq`).
    pub fn claim_notification_job(
        &mut self,
        key: &NotificationJobCasKey,
        now_ms: i64,
        paused_notification_cutoff: Option<Option<i64>>,
    ) -> Result<NotificationJobClaimResult, PatmatError> {
        self.claim_notification_job_inner(key, None, now_ms, paused_notification_cutoff)
    }

    /// Target-pinned variant of [`Store::claim_notification_job`] that additionally verifies
    /// `notification_jobs.target_instance_id == expected_target_instance_id` inside the same
    /// `BEGIN IMMEDIATE` transaction.
    pub fn claim_notification_job_for_target(
        &mut self,
        key: &NotificationJobCasKey,
        expected_target_instance_id: &str,
        now_ms: i64,
        paused_notification_cutoff: Option<Option<i64>>,
    ) -> Result<NotificationJobClaimResult, PatmatError> {
        self.claim_notification_job_inner(
            key,
            Some(expected_target_instance_id),
            now_ms,
            paused_notification_cutoff,
        )
    }

    fn claim_notification_job_inner(
        &mut self,
        key: &NotificationJobCasKey,
        expected_target_instance_id: Option<&str>,
        now_ms: i64,
        paused_notification_cutoff: Option<Option<i64>>,
    ) -> Result<NotificationJobClaimResult, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(NotificationJobClaimResult::NotFound);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("claim_notification_job tx: {e}"),
                )
            })?;
        let res = claim_notification_job_in_tx(
            &tx,
            self.schema_version,
            key,
            expected_target_instance_id,
            now_ms,
            paused_notification_cutoff,
        )?;
        if matches!(
            res,
            NotificationJobClaimResult::Claimed(_) | NotificationJobClaimResult::TargetEnded
        ) {
            tx.commit().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("claim_notification_job commit: {e}"),
                )
            })?;
        }
        Ok(res)
    }

    /// Exact-generation terminal completion (`claimed -> delivered | failed | skipped | unknown`).
    /// Returns `Ok(true)` iff the exact generation was in `state = 'claimed'` and transitioned.
    pub fn finish_notification_job(
        &mut self,
        key: &NotificationJobCasKey,
        final_state: NotificationJobState,
        error_code: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if !final_state.is_terminal() {
            return Err(store_err(
                ErrorCode::InvalidArgument,
                format!(
                    "notification job final_state must be terminal (delivered, failed, skipped, or unknown), got {}",
                    final_state.as_str()
                ),
            ));
        }
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish_notification_job tx: {e}"),
                )
            })?;
        let updated = finish_notification_job_in_tx(
            &tx,
            self.schema_version,
            key,
            final_state,
            error_code,
            now_ms,
        )?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("finish_notification_job commit: {e}"),
            )
        })?;
        Ok(updated)
    }

    /// Exact-generation `pending -> skipped` transition without invoking the host.
    pub fn skip_pending_notification_job(
        &mut self,
        key: &NotificationJobCasKey,
        error_code: &str,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("skip_pending_notification_job tx: {e}"),
                )
            })?;
        let updated =
            skip_pending_notification_job_in_tx(&tx, self.schema_version, key, error_code, now_ms)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("skip_pending_notification_job commit: {e}"),
            )
        })?;
        Ok(updated)
    }

    /// Exact-generation `pending -> failed` transition without invoking the host.
    pub fn fail_pending_notification_job(
        &mut self,
        key: &NotificationJobCasKey,
        error_code: &str,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("fail_pending_notification_job tx: {e}"),
                )
            })?;
        let updated =
            fail_pending_notification_job_in_tx(&tx, self.schema_version, key, error_code, now_ms)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("fail_pending_notification_job commit: {e}"),
            )
        })?;
        Ok(updated)
    }

    /// Generation-aware suppression for original-initiator pull: suppresses ONLY
    /// `notification_kind = 'success' AND revision_seq = ? AND state = 'pending'`.
    /// NEVER suppresses `correction`, `failure`, `refusal`, or `target_closed`.
    pub fn suppress_pending_success_notification_job(
        &mut self,
        task_id: &str,
        revision_seq: i64,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("suppress_pending_success_notification_job tx: {e}"),
                )
            })?;
        let suppressed = suppress_pending_success_notification_job_in_tx(
            &tx,
            self.schema_version,
            task_id,
            revision_seq,
            now_ms,
        )?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("suppress_pending_success_notification_job commit: {e}"),
            )
        })?;
        Ok(suppressed)
    }

    /// Suppress all unstarted `notification_kind = 'success'` jobs for `task_id` with
    /// `revision_seq <= max_revision_seq`. NEVER suppresses `correction`, `failure`, `refusal`,
    /// `target_closed`, newer revisions, or already-claimed rows.
    pub fn suppress_pending_success_notification_jobs_up_to_revision(
        &mut self,
        task_id: &str,
        max_revision_seq: i64,
        now_ms: i64,
    ) -> Result<usize, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(0);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("suppress_pending_success_notification_jobs_up_to_revision tx: {e}"),
                )
            })?;
        let count = suppress_pending_success_notification_jobs_up_to_revision_in_tx(
            &tx,
            self.schema_version,
            task_id,
            max_revision_seq,
            now_ms,
        )?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("suppress_pending_success_notification_jobs_up_to_revision commit: {e}"),
            )
        })?;
        Ok(count)
    }

    /// Look up one notification job by its exact-generation CAS key.
    pub fn get_notification_job(
        &self,
        key: &NotificationJobCasKey,
    ) -> Result<Option<NotificationJobRecord>, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(None);
        }
        load_notification_job_in_conn(&self.conn, key)
    }

    /// Look up one notification job by its monotonic `seq`.
    pub fn get_notification_job_by_seq(
        &self,
        seq: i64,
    ) -> Result<Option<NotificationJobRecord>, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(None);
        }
        let sql = format!(
            "SELECT {NOTIFICATION_JOB_SELECT_COLS}
             FROM notification_jobs
             WHERE seq = ?1"
        );
        self.conn
            .query_row(&sql, params![seq], decode_notification_job_row)
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select notification_job seq={seq}: {e}"),
                )
            })
    }

    /// List all notification jobs for `task_id` in chronological (`seq ASC`) order.
    pub fn list_notification_jobs_for_task(
        &self,
        task_id: &str,
    ) -> Result<Vec<NotificationJobRecord>, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT {NOTIFICATION_JOB_SELECT_COLS}
             FROM notification_jobs
             WHERE task_id = ?1
             ORDER BY seq ASC"
        );
        let mut stmt = self.conn.prepare(&sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare notification_jobs for task {task_id}: {e}"),
            )
        })?;
        let rows = stmt
            .query_map(params![task_id], decode_notification_job_row)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query notification_jobs for task {task_id}: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read notification_jobs for task {task_id}: {e}"),
            )
        })
    }

    /// Fetch the most recent (`ORDER BY seq DESC LIMIT 1`) notification job for `task_id`.
    pub fn latest_notification_job_for_task(
        &self,
        task_id: &str,
    ) -> Result<Option<NotificationJobRecord>, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(None);
        }
        let sql = format!(
            "SELECT {NOTIFICATION_JOB_SELECT_COLS}
             FROM notification_jobs
             WHERE task_id = ?1
             ORDER BY seq DESC
             LIMIT 1"
        );
        self.conn
            .query_row(&sql, params![task_id], decode_notification_job_row)
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select latest notification_job for task {task_id}: {e}"),
                )
            })
    }

    /// List ungated `pending` notification jobs for a single `target_instance_id` in `seq ASC`
    /// order, respecting `paused_notification_cutoff`.
    pub fn list_pending_notification_jobs_for_target(
        &self,
        target_instance_id: &str,
        paused_notification_cutoff: Option<Option<i64>>,
        limit: usize,
    ) -> Result<Vec<NotificationJobRecord>, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION || limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        match paused_notification_cutoff {
            None => {
                let sql = format!(
                    "SELECT {NOTIFICATION_JOB_SELECT_COLS}
                     FROM notification_jobs
                     WHERE state = 'pending' AND target_instance_id = ?1
                     ORDER BY seq ASC
                     LIMIT ?2"
                );
                let mut stmt = self.conn.prepare(&sql).map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare pending notification_jobs for target: {e}"),
                    )
                })?;
                let rows = stmt
                    .query_map(
                        params![target_instance_id, limit_i64],
                        decode_notification_job_row,
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query pending notification_jobs for target: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read pending notification_jobs for target: {e}"),
                    )
                })
            }
            Some(None) => Ok(Vec::new()),
            Some(Some(max_seq)) => {
                let sql = format!(
                    "SELECT {NOTIFICATION_JOB_SELECT_COLS}
                     FROM notification_jobs
                     WHERE state = 'pending'
                       AND target_instance_id = ?1
                       AND seq > ?2
                     ORDER BY seq ASC
                     LIMIT ?3"
                );
                let mut stmt = self.conn.prepare(&sql).map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare cutoff pending notification_jobs for target: {e}"),
                    )
                })?;
                let rows = stmt
                    .query_map(
                        params![target_instance_id, max_seq, limit_i64],
                        decode_notification_job_row,
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query cutoff pending notification_jobs for target: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read cutoff pending notification_jobs for target: {e}"),
                    )
                })
            }
        }
    }

    /// List ungated `pending` notification jobs across all targets in `seq ASC` order, respecting
    /// `paused_notification_cutoff`.
    pub fn list_pending_notification_jobs(
        &self,
        paused_notification_cutoff: Option<Option<i64>>,
        limit: usize,
    ) -> Result<Vec<NotificationJobRecord>, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION || limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        match paused_notification_cutoff {
            None => {
                let sql = format!(
                    "SELECT {NOTIFICATION_JOB_SELECT_COLS}
                     FROM notification_jobs
                     WHERE state = 'pending'
                     ORDER BY seq ASC
                     LIMIT ?1"
                );
                let mut stmt = self.conn.prepare(&sql).map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare pending notification_jobs: {e}"),
                    )
                })?;
                let rows = stmt
                    .query_map(params![limit_i64], decode_notification_job_row)
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query pending notification_jobs: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read pending notification_jobs: {e}"),
                    )
                })
            }
            Some(None) => Ok(Vec::new()),
            Some(Some(max_seq)) => {
                let sql = format!(
                    "SELECT {NOTIFICATION_JOB_SELECT_COLS}
                     FROM notification_jobs
                     WHERE state = 'pending' AND seq > ?1
                     ORDER BY seq ASC
                     LIMIT ?2"
                );
                let mut stmt = self.conn.prepare(&sql).map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare cutoff pending notification_jobs: {e}"),
                    )
                })?;
                let rows = stmt
                    .query_map(params![max_seq, limit_i64], decode_notification_job_row)
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query cutoff pending notification_jobs: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read cutoff pending notification_jobs: {e}"),
                    )
                })
            }
        }
    }

    /// List `pending` notification jobs currently held back by `paused_notification_cutoff`
    /// (`resume-queue` / uninstall preview).
    pub fn list_gated_pending_notification_jobs(
        &self,
        paused_notification_cutoff: Option<Option<i64>>,
        limit: usize,
    ) -> Result<Vec<NotificationJobRecord>, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        list_gated_pending_notification_jobs_in_conn(&self.conn, paused_notification_cutoff, limit)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("list gated pending notification_jobs: {e}"),
                )
            })
    }

    /// List distinct `target_instance_id`s that have at least one ungated `pending` notification
    /// job, ordered by oldest pending `seq ASC`.
    pub fn list_pending_notification_target_ids(
        &self,
        paused_notification_cutoff: Option<Option<i64>>,
    ) -> Result<Vec<String>, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        match paused_notification_cutoff {
            None => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT target_instance_id
                         FROM notification_jobs
                         WHERE state = 'pending'
                         GROUP BY target_instance_id
                         ORDER BY MIN(seq) ASC, target_instance_id ASC",
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("prepare pending notification targets: {e}"),
                        )
                    })?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query pending notification targets: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read pending notification targets: {e}"),
                    )
                })
            }
            Some(None) => Ok(Vec::new()),
            Some(Some(max_seq)) => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT target_instance_id
                         FROM notification_jobs
                         WHERE state = 'pending' AND seq > ?1
                         GROUP BY target_instance_id
                         ORDER BY MIN(seq) ASC, target_instance_id ASC",
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("prepare cutoff pending notification targets: {e}"),
                        )
                    })?;
                let rows = stmt
                    .query_map(params![max_seq], |row| row.get::<_, String>(0))
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query cutoff pending notification targets: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read cutoff pending notification targets: {e}"),
                    )
                })
            }
        }
    }

    /// Count all currently `pending` v6 notification jobs.
    pub fn count_pending_notification_jobs(&self) -> Result<usize, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(0);
        }
        count_pending_notification_jobs_in_conn(&self.conn).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("count pending notification_jobs: {e}"),
            )
        })
    }

    /// Return `COALESCE(MAX(seq), 0)` from `notification_jobs` for FIX-05 × FIX-10 pre-reinstall
    /// cutoff handoff (`0` -> confirmed empty -> `Some(0)` in `QueueResumeGateRecord`; `N` ->
    /// `Some(N)`; never conflated with legacy/unknown `None`).
    pub fn max_notification_job_seq(&self) -> Result<i64, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(0);
        }
        max_notification_job_seq_in_conn(&self.conn).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("max notification_jobs seq: {e}"),
            )
        })
    }

    /// Run startup crash recovery for `notification_jobs` and legacy `notifications` in an
    /// `IMMEDIATE` transaction.
    pub fn recover_notification_jobs_on_startup(
        &mut self,
        now_ms: i64,
    ) -> Result<NotificationCrashRecoveryReport, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("recover_notification_jobs_on_startup tx: {e}"),
                )
            })?;
        let report = recover_notification_jobs_on_startup_in_tx(&tx, self.schema_version, now_ms)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("recover_notification_jobs_on_startup commit: {e}"),
            )
        })?;
        Ok(report)
    }

    /// Prune expired terminal and dead-target `notification_jobs` rows under `policy`.
    pub fn prune_expired_notification_jobs(
        &mut self,
        now_ms: i64,
        policy: &RetentionConfig,
    ) -> Result<usize, PatmatError> {
        if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION {
            return Ok(0);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prune_expired_notification_jobs tx: {e}"),
                )
            })?;
        let deleted =
            prune_expired_notification_jobs_in_tx(&tx, self.schema_version, now_ms, policy)?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prune_expired_notification_jobs commit: {e}"),
            )
        })?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AskAdmission, InstanceRecord, NewAskParams, NoticeAdmission, SessionRecord};
    use patmat_core::envelope::SubjectSource;
    use patmat_core::identity::{HostKind, Incarnation};
    use tempfile::TempDir;

    const V5_MIGRATIONS: &[(i64, &str)] = &[
        (1, include_str!("migrations/0001_initial.sql")),
        (2, include_str!("migrations/0002_phase2.sql")),
        (3, include_str!("migrations/0003_delivery_queue.sql")),
        (4, include_str!("migrations/0004_phase3_turns_results.sql")),
        (5, include_str!("migrations/0005_delivery_recovery.sql")),
    ];

    const V6_MIGRATIONS: &[(i64, &str)] = &[
        (1, include_str!("migrations/0001_initial.sql")),
        (2, include_str!("migrations/0002_phase2.sql")),
        (3, include_str!("migrations/0003_delivery_queue.sql")),
        (4, include_str!("migrations/0004_phase3_turns_results.sql")),
        (5, include_str!("migrations/0005_delivery_recovery.sql")),
        (6, include_str!("migrations/0006_notification_jobs.sql")),
    ];

    struct Fixture {
        _dir: TempDir,
        store: Store,
        sess: SessionRecord,
        asker: InstanceRecord,
        worker: InstanceRecord,
        t0: i64,
    }

    fn open_v6_fixture() -> Fixture {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open_with_migrations(dir.path(), t0, 6, V6_MIGRATIONS).unwrap();
        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "s1", "/tmp/s1.sock", "g1", t0, || {
                [0x11; 16]
            })
            .unwrap();
        let asker = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "inc-asker".into(),
                    source: "test".into(),
                },
                Some("lead"),
                t0,
                || [0x22; 16],
            )
            .unwrap();
        let worker = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "inc-worker".into(),
                    source: "test".into(),
                },
                Some("worker"),
                t0,
                || [0x33; 16],
            )
            .unwrap();
        Fixture {
            _dir: dir,
            store,
            sess,
            asker,
            worker,
            t0,
        }
    }

    fn admit_sample_ask(fx: &mut Fixture, op_id: &str, seed: u8) -> String {
        let req = NewAskParams {
            operation_id: op_id,
            principal_id: &fx.asker.instance_id,
            canonical_args: op_id.as_bytes(),
            from_type: "agent",
            from_id: &fx.asker.instance_id,
            from_connection_id: None,
            from_conversation_id: None,
            from_address: "lead",
            from_session_id: Some(&fx.sess.session_id),
            from_pane_id: Some(&fx.asker.pane_id),
            to_instance_id: &fx.worker.instance_id,
            to_session_id: &fx.sess.session_id,
            to_pane_id: &fx.worker.pane_id,
            to_address: "worker",
            subject: "sample task",
            subject_source: SubjectSource::Explicit,
            body: "please inspect",
            id_prefix: "a",
            now_ms: fx.t0 + 10,
        };
        match fx.store.admit_ask(&req, || Ok([seed; 16])).unwrap() {
            AskAdmission::Admitted { ask_id } => ask_id,
            AskAdmission::Replay { .. } => panic!("unexpected replay"),
        }
    }

    fn admit_sample_notice(fx: &mut Fixture, op_id: &str, seed: u8) -> String {
        match fx
            .store
            .admit_notice(
                op_id,
                &fx.asker.instance_id,
                op_id.as_bytes(),
                &fx.asker.instance_id,
                &fx.worker.instance_id,
                "t",
                fx.t0 + 10,
                || Ok([seed; 16]),
            )
            .unwrap()
        {
            NoticeAdmission::Admitted { message_id } => message_id,
            NoticeAdmission::Replay { .. } => panic!("unexpected replay"),
        }
    }

    fn legacy_notif_row(store: &Store, ask_id: &str) -> Option<(String, Option<String>)> {
        store
            .connection()
            .query_row(
                "SELECT state, error_code FROM notifications WHERE ask_id = ?1",
                params![ask_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .unwrap()
    }

    #[test]
    fn v5_to_v6_upgrade_preserves_legacy_notifications_and_starts_empty_seq_zero() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let ask_id = {
            let mut v5 = Store::open_with_migrations(dir.path(), t0, 5, V5_MIGRATIONS).unwrap();
            let sess = v5
                .upsert_workspace_session(HostKind::Herdr, "s1", "/tmp/s1.sock", "g1", t0, || {
                    [0x01; 16]
                })
                .unwrap();
            let asker = v5
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "claude",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "inc-a".into(),
                        source: "test".into(),
                    },
                    Some("lead"),
                    t0,
                    || [0x02; 16],
                )
                .unwrap();
            let worker = v5
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p2",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "inc-w".into(),
                        source: "test".into(),
                    },
                    Some("worker"),
                    t0,
                    || [0x03; 16],
                )
                .unwrap();
            let req = NewAskParams {
                operation_id: "op-v5-ask",
                principal_id: &asker.instance_id,
                canonical_args: b"op-v5-ask",
                from_type: "agent",
                from_id: &asker.instance_id,
                from_connection_id: None,
                from_conversation_id: None,
                from_address: "lead",
                from_session_id: Some(&sess.session_id),
                from_pane_id: Some(&asker.pane_id),
                to_instance_id: &worker.instance_id,
                to_session_id: &sess.session_id,
                to_pane_id: &worker.pane_id,
                to_address: "worker",
                subject: "v5 legacy",
                subject_source: SubjectSource::Explicit,
                body: "hello",
                id_prefix: "a",
                now_ms: t0 + 10,
            };
            let ask_id = match v5.admit_ask(&req, || Ok([0x04; 16])).unwrap() {
                AskAdmission::Admitted { ask_id } => ask_id,
                _ => panic!("expected admitted"),
            };
            v5.connection()
                .execute(
                    "INSERT INTO notifications (ask_id, target_instance_id, state)
                     VALUES (?1, ?2, 'pending')",
                    params![ask_id, asker.instance_id],
                )
                .unwrap();
            ask_id
        };

        let v6 = Store::open_with_migrations(dir.path(), t0 + 100, 6, V6_MIGRATIONS).unwrap();
        assert_eq!(v6.schema_version(), 6);
        assert_eq!(v6.max_notification_job_seq().unwrap(), 0);
        assert_eq!(v6.count_pending_notification_jobs().unwrap(), 0);
        // Legacy v5 pending row stays conservatively recovered (never re-sent as v6 job).
        assert_eq!(
            legacy_notif_row(&v6, &ask_id),
            Some((
                "failed".to_string(),
                Some("interrupted_before_notify".to_string())
            ))
        );
    }

    #[test]
    fn enqueue_idempotency_tell_target_closed_and_payload_privacy_validation() {
        let mut fx = open_v6_fixture();
        let tell_id = admit_sample_notice(&mut fx, "op-tell-1", 0x41);

        let payload = TargetClosedNotificationPayload {
            affected_kind: Some("queued_tell".into()),
            actual_outcome: Some("queue_ended_target_gone".into()),
            previous_state: Some("queued".into()),
            close_reason: Some("close_agent".into()),
            closed_target_instance_id: Some(fx.worker.instance_id.clone()),
            target_address: Some("worker".into()),
            target_kind: Some("codex".into()),
            target_pane_id: Some("w1:p2".into()),
            subject: Some("heads up".into()),
            turn: None,
            message_kind: Some("tell".into()),
        };
        let payload_json = payload.to_validated_json().unwrap();
        assert_eq!(
            TargetClosedNotificationPayload::from_json(&payload_json).unwrap(),
            payload
        );

        let params = EnqueueNotificationJobParams {
            task_id: &tell_id,
            task_kind: NotificationTaskKind::Tell,
            notification_kind: NotificationKind::TargetClosed,
            revision_seq: 0,
            target_instance_id: &fx.asker.instance_id,
            close_reason: Some("close_agent"),
            payload_json: Some(&payload_json),
            now_ms: fx.t0 + 20,
        };
        let first = fx.store.enqueue_notification_job(&params).unwrap();
        assert!(first.was_inserted());
        assert_eq!(first.record().seq, 1);
        assert_eq!(first.record().task_kind, NotificationTaskKind::Tell);
        // `tell` jobs must never touch legacy `notifications` (no `asks` FK row).
        assert_eq!(legacy_notif_row(&fx.store, &tell_id), None);

        // Duplicate enqueue is idempotent and preserves existing seq & state.
        let dup = fx.store.enqueue_notification_job(&params).unwrap();
        assert!(!dup.was_inserted());
        assert_eq!(dup.record().seq, first.record().seq);

        // Privacy validation rejects screen text, drafts, dialog inputs, bodies, credentials, and controls.
        for bad in [
            r#"{"screen":"SECRET"}"#,
            r#"{"raw_screen":"SECRET"}"#,
            r#"{"draft":"unsent typing"}"#,
            r#"{"dialog_input":"y"}"#,
            r#"{"answer_input":"choice-1"}"#,
            r#"{"token":"tok-secret"}"#,
            r#"{"credential":"cred-secret"}"#,
            r#"{"body":"raw message body"}"#,
            r#"{"subject":"line1\nline2"}"#,
            r#"{"subject":"\u001b[31mred\u001b[0m"}"#,
            r#"{"target_address":["nested"]}"#,
            r#"["not_an_object"]"#,
        ] {
            assert!(
                validate_notification_job_payload_json(bad).is_err(),
                "must reject unsafe payload_json: {bad}"
            );
        }
    }

    #[test]
    fn exact_generation_cas_prevents_stale_receipt_from_overwriting_correction() {
        let mut fx = open_v6_fixture();
        let ask_id = admit_sample_ask(&mut fx, "op-ask-gen", 0x51);

        // Generation A: auto-result success (revision 1).
        let gen_a = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask_id,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Success,
                revision_seq: 1,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: fx.t0 + 20,
            })
            .unwrap()
            .into_record();
        let key_a = gen_a.cas_key();
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_id),
            Some(("pending".to_string(), None))
        );

        // Worker claims generation A.
        let claimed_a = fx
            .store
            .claim_notification_job(&key_a, fx.t0 + 30, None)
            .unwrap();
        assert!(matches!(claimed_a, NotificationJobClaimResult::Claimed(_)));
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_id),
            Some(("claimed".to_string(), None))
        );

        // Generation B: explicit reply correction (revision 2) arrives while A is still in-flight!
        let gen_b = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask_id,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Correction,
                revision_seq: 2,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: fx.t0 + 40,
            })
            .unwrap()
            .into_record();
        let key_b = gen_b.cas_key();
        assert!(gen_b.seq > gen_a.seq);
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_id),
            Some(("pending".to_string(), None))
        );

        // Attempting to finish B while B is still `pending` MUST fail (returns false).
        assert!(
            !fx.store
                .finish_notification_job(&key_b, NotificationJobState::Delivered, None, fx.t0 + 45)
                .unwrap()
        );

        // Stale receipt for generation A arrives -> updates ONLY A, NEVER B or B's projection!
        assert!(
            fx.store
                .finish_notification_job(&key_a, NotificationJobState::Delivered, None, fx.t0 + 50)
                .unwrap()
        );
        let reloaded_a = fx.store.get_notification_job(&key_a).unwrap().unwrap();
        let reloaded_b = fx.store.get_notification_job(&key_b).unwrap().unwrap();
        assert_eq!(reloaded_a.state, NotificationJobState::Delivered);
        assert_eq!(reloaded_b.state, NotificationJobState::Pending);
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_id),
            Some(("pending".to_string(), None))
        );

        // Now claim and finish generation B -> B and legacy projection become `delivered`.
        assert!(matches!(
            fx.store
                .claim_notification_job(&key_b, fx.t0 + 60, None)
                .unwrap(),
            NotificationJobClaimResult::Claimed(_)
        ));
        assert!(
            fx.store
                .finish_notification_job(&key_b, NotificationJobState::Delivered, None, fx.t0 + 70)
                .unwrap()
        );
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_id),
            Some(("delivered".to_string(), None))
        );
    }

    #[test]
    fn suppression_only_affects_pending_success_and_never_other_kinds() {
        let mut fx = open_v6_fixture();
        let ask_id = admit_sample_ask(&mut fx, "op-ask-sup", 0x61);

        let asker_id = fx.asker.instance_id.clone();
        let enqueue = |store: &mut Store, kind: NotificationKind, rev: i64, ts: i64| {
            store
                .enqueue_notification_job(&EnqueueNotificationJobParams {
                    task_id: &ask_id,
                    task_kind: NotificationTaskKind::Ask,
                    notification_kind: kind,
                    revision_seq: rev,
                    target_instance_id: &asker_id,
                    close_reason: None,
                    payload_json: None,
                    now_ms: ts,
                })
                .unwrap()
                .into_record()
        };

        let s1 = enqueue(&mut fx.store, NotificationKind::Success, 1, fx.t0 + 20);
        let c2 = enqueue(&mut fx.store, NotificationKind::Correction, 2, fx.t0 + 21);
        let r3 = enqueue(&mut fx.store, NotificationKind::Refusal, 3, fx.t0 + 22);
        let f4 = enqueue(&mut fx.store, NotificationKind::Failure, 4, fx.t0 + 23);
        let tc0 = enqueue(&mut fx.store, NotificationKind::TargetClosed, 0, fx.t0 + 24);

        // Suppressing revision 2 (correction) / 3 (refusal) / 4 (failure) / 0 (target_closed)
        // MUST return false and leave all of them pending!
        for rev in [0, 2, 3, 4] {
            assert!(
                !fx.store
                    .suppress_pending_success_notification_job(&ask_id, rev, fx.t0 + 30)
                    .unwrap()
            );
        }
        // Range suppression up to rev 10 suppresses ONLY `success` rev 1!
        let suppressed_count = fx
            .store
            .suppress_pending_success_notification_jobs_up_to_revision(&ask_id, 10, fx.t0 + 35)
            .unwrap();
        assert_eq!(suppressed_count, 1);

        let s1_after = fx
            .store
            .get_notification_job(&s1.cas_key())
            .unwrap()
            .unwrap();
        assert_eq!(s1_after.state, NotificationJobState::Skipped);
        assert_eq!(
            s1_after.error_code.as_deref(),
            Some(SUPPRESSED_BY_INITIATOR_PULL)
        );
        for untouched in [&c2, &r3, &f4, &tc0] {
            let rec = fx
                .store
                .get_notification_job(&untouched.cas_key())
                .unwrap()
                .unwrap();
            assert_eq!(rec.state, NotificationJobState::Pending);
        }
        // Latest job is still pending, so legacy projection remains pending!
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_id),
            Some(("pending".to_string(), None))
        );
    }

    #[test]
    fn is_notification_seq_gated_three_state_and_negative_cutoff_semantics() {
        // Compile-time check that `is_notification_seq_gated` remains `const fn`.
        const _: () = {
            assert!(!is_notification_seq_gated(1, None));
            assert!(is_notification_seq_gated(1, Some(None)));
            assert!(!is_notification_seq_gated(1, Some(Some(0))));
            assert!(is_notification_seq_gated(5, Some(Some(5))));
            assert!(!is_notification_seq_gated(6, Some(Some(5))));
            assert!(is_notification_seq_gated(1, Some(Some(-1))));
            assert!(is_notification_seq_gated(i64::MAX, Some(Some(i64::MIN))));
        };

        // `None`: no pause gate active -> allowed.
        assert!(!is_notification_seq_gated(1, None));
        assert!(!is_notification_seq_gated(5, None));

        // `Some(None)`: legacy / incomplete fail-closed gate -> always gated.
        assert!(is_notification_seq_gated(1, Some(None)));
        assert!(is_notification_seq_gated(6, Some(None)));

        // `Some(Some(0))`: confirmed-empty cutoff -> positive `seq` allowed.
        assert!(!is_notification_seq_gated(1, Some(Some(0))));
        assert!(!is_notification_seq_gated(5, Some(Some(0))));

        // `Some(Some(5))`: `seq <= 5` gated, `seq > 5` allowed.
        assert!(is_notification_seq_gated(1, Some(Some(5))));
        assert!(is_notification_seq_gated(5, Some(Some(5))));
        assert!(!is_notification_seq_gated(6, Some(Some(5))));

        // Negative cutoffs (`Some(Some(-1))`, `Some(Some(i64::MIN))`): fail-closed without overflow.
        assert!(is_notification_seq_gated(1, Some(Some(-1))));
        assert!(is_notification_seq_gated(6, Some(Some(-1))));
        assert!(is_notification_seq_gated(i64::MAX, Some(Some(-1))));
        assert!(is_notification_seq_gated(1, Some(Some(i64::MIN))));
        assert!(is_notification_seq_gated(6, Some(Some(i64::MIN))));
        assert!(is_notification_seq_gated(i64::MAX, Some(Some(i64::MIN))));
    }

    #[test]
    fn cutoff_target_pause_target_mismatch_and_ended_target_safety() {
        let mut fx = open_v6_fixture();
        let ask1 = admit_sample_ask(&mut fx, "op-ask-c1", 0x71);
        let ask2 = admit_sample_ask(&mut fx, "op-ask-c2", 0x72);

        let j1 = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask1,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Success,
                revision_seq: 1,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: fx.t0 + 20,
            })
            .unwrap()
            .into_record();
        let cutoff = fx.store.max_notification_job_seq().unwrap();
        assert_eq!(cutoff, j1.seq);

        let j2 = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask2,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Success,
                revision_seq: 1,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: fx.t0 + 25,
            })
            .unwrap()
            .into_record();
        assert!(j2.seq > cutoff);

        // 1. Legacy fail-closed cutoff `Some(None)` blocks both jobs.
        assert_eq!(
            fx.store
                .claim_notification_job(&j1.cas_key(), fx.t0 + 30, Some(None))
                .unwrap(),
            NotificationJobClaimResult::GatePaused { seq: j1.seq }
        );
        assert!(
            fx.store
                .list_pending_notification_jobs(Some(None), 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fx.store
                .list_gated_pending_notification_jobs(Some(None), 10)
                .unwrap()
                .len(),
            2
        );

        // 2. Confirmed-empty cutoff `Some(Some(0))` allows every job (`seq >= 1`).
        assert_eq!(
            fx.store
                .list_pending_notification_jobs(Some(Some(0)), 10)
                .unwrap()
                .len(),
            2
        );
        assert!(
            fx.store
                .list_gated_pending_notification_jobs(Some(Some(0)), 10)
                .unwrap()
                .is_empty()
        );

        // 2b. Invalid negative cutoffs (`Some(Some(-1))`, `Some(Some(i64::MIN))`) MUST fail closed
        //     at claim time and never release pending jobs.
        for neg_cutoff in [-1_i64, i64::MIN] {
            assert_eq!(
                fx.store
                    .claim_notification_job(&j1.cas_key(), fx.t0 + 30, Some(Some(neg_cutoff)))
                    .unwrap(),
                NotificationJobClaimResult::GatePaused { seq: j1.seq }
            );
            assert_eq!(
                fx.store
                    .claim_notification_job(&j2.cas_key(), fx.t0 + 30, Some(Some(neg_cutoff)))
                    .unwrap(),
                NotificationJobClaimResult::GatePaused { seq: j2.seq }
            );
            assert_eq!(
                fx.store
                    .get_notification_job(&j1.cas_key())
                    .unwrap()
                    .unwrap()
                    .state,
                NotificationJobState::Pending
            );
            assert_eq!(
                fx.store
                    .get_notification_job(&j2.cas_key())
                    .unwrap()
                    .unwrap()
                    .state,
                NotificationJobState::Pending
            );
        }

        // 3. Exact cutoff `Some(Some(cutoff))` gates j1 and allows j2!
        assert_eq!(
            fx.store
                .claim_notification_job(&j1.cas_key(), fx.t0 + 31, Some(Some(cutoff)))
                .unwrap(),
            NotificationJobClaimResult::GatePaused { seq: j1.seq }
        );
        let ungated = fx
            .store
            .list_pending_notification_jobs_for_target(
                &fx.asker.instance_id,
                Some(Some(cutoff)),
                10,
            )
            .unwrap();
        assert_eq!(ungated.len(), 1);
        assert_eq!(ungated[0].seq, j2.seq);

        // 4. Target mismatch refuses redirect.
        assert_eq!(
            fx.store
                .claim_notification_job_for_target(
                    &j2.cas_key(),
                    &fx.worker.instance_id,
                    fx.t0 + 32,
                    Some(Some(cutoff)),
                )
                .unwrap(),
            NotificationJobClaimResult::TargetMismatch {
                actual_target_instance_id: fx.asker.instance_id.clone()
            }
        );

        // 5. `target_queue_states.paused_reason` (`delivery_unknown`) blocks notification bypass!
        fx.store
            .connection()
            .execute(
                "INSERT INTO target_queue_states (
                     target_instance_id, target_host, target_session_id,
                     paused_reason, paused_item_id, paused_at, updated_at
                 ) VALUES (?1, 'herdr', ?2, 'delivery_unknown', NULL, ?3, ?3)",
                params![fx.asker.instance_id, fx.sess.session_id, fx.t0 + 33],
            )
            .unwrap();
        assert_eq!(
            fx.store
                .claim_notification_job(&j2.cas_key(), fx.t0 + 34, Some(Some(cutoff)))
                .unwrap(),
            NotificationJobClaimResult::TargetPaused {
                paused_reason: "delivery_unknown".to_string()
            }
        );
        // Clearing target pause allows claiming j2 (`seq > cutoff`).
        fx.store
            .connection()
            .execute(
                "UPDATE target_queue_states SET paused_reason = NULL WHERE target_instance_id = ?1",
                params![fx.asker.instance_id],
            )
            .unwrap();
        assert!(matches!(
            fx.store
                .claim_notification_job(&j2.cas_key(), fx.t0 + 35, Some(Some(cutoff)))
                .unwrap(),
            NotificationJobClaimResult::Claimed(_)
        ));

        // 6. Ended target instance transitions pending j1 atomically to `skipped / stale_instance`.
        fx.store
            .end_instance(&fx.asker.instance_id, fx.t0 + 40)
            .unwrap();
        assert_eq!(
            fx.store
                .claim_notification_job(&j1.cas_key(), fx.t0 + 41, None)
                .unwrap(),
            NotificationJobClaimResult::TargetEnded
        );
        let j1_after = fx
            .store
            .get_notification_job(&j1.cas_key())
            .unwrap()
            .unwrap();
        assert_eq!(j1_after.state, NotificationJobState::Skipped);
        assert_eq!(j1_after.error_code.as_deref(), Some("stale_instance"));
    }

    #[test]
    fn startup_recovery_and_retention_pruning_behave_conservatively_and_preserve_seq_monotonicity()
    {
        let mut fx = open_v6_fixture();
        let ask_pending = admit_sample_ask(&mut fx, "op-rec-1", 0x81);
        let ask_claimed = admit_sample_ask(&mut fx, "op-rec-2", 0x82);
        let ask_mixed = admit_sample_ask(&mut fx, "op-rec-3", 0x83);
        let ask_legacy = admit_sample_ask(&mut fx, "op-rec-4", 0x84);
        let tell_id = admit_sample_notice(&mut fx, "op-rec-5", 0x85);

        // 1. v6 pending job (must survive restart).
        let j_pending = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask_pending,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Success,
                revision_seq: 1,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: fx.t0 + 20,
            })
            .unwrap()
            .into_record();

        // 2. v6 claimed job (must become `unknown / interrupted_during_notify`).
        let j_claimed = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask_claimed,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Success,
                revision_seq: 1,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: fx.t0 + 21,
            })
            .unwrap()
            .into_record();
        assert!(matches!(
            fx.store
                .claim_notification_job(&j_claimed.cas_key(), fx.t0 + 22, None)
                .unwrap(),
            NotificationJobClaimResult::Claimed(_)
        ));

        // 3. Mixed task: rev 1 claimed + rev 2 correction pending!
        let j_mix_1 = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask_mixed,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Success,
                revision_seq: 1,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: fx.t0 + 23,
            })
            .unwrap()
            .into_record();
        assert!(matches!(
            fx.store
                .claim_notification_job(&j_mix_1.cas_key(), fx.t0 + 24, None)
                .unwrap(),
            NotificationJobClaimResult::Claimed(_)
        ));
        let j_mix_2 = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask_mixed,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Correction,
                revision_seq: 2,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: fx.t0 + 25,
            })
            .unwrap()
            .into_record();

        // 4. Legacy v4/v5 untracked pending notification row (must recover to `failed`).
        fx.store
            .connection()
            .execute(
                "INSERT INTO notifications (ask_id, target_instance_id, state)
                 VALUES (?1, ?2, 'pending')",
                params![ask_legacy, fx.asker.instance_id],
            )
            .unwrap();

        // 5. Tell target_closed terminal job for notice-window retention test.
        let j_tell = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &tell_id,
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &fx.asker.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: fx.t0 + 26,
            })
            .unwrap()
            .into_record();
        assert!(matches!(
            fx.store
                .claim_notification_job(&j_tell.cas_key(), fx.t0 + 27, None)
                .unwrap(),
            NotificationJobClaimResult::Claimed(_)
        ));
        assert!(
            fx.store
                .finish_notification_job(
                    &j_tell.cas_key(),
                    NotificationJobState::Delivered,
                    None,
                    fx.t0 + 28
                )
                .unwrap()
        );

        let report = fx
            .store
            .recover_notification_jobs_on_startup(fx.t0 + 100)
            .unwrap();
        assert_eq!(report.recovered_claimed_to_unknown, 2);
        assert_eq!(report.preserved_pending, 2);
        assert_eq!(report.recovered_legacy_pending_to_failed, 1);
        assert_eq!(
            report.pending_target_instance_ids,
            vec![fx.asker.instance_id.clone()]
        );

        // Verify post-recovery states.
        assert_eq!(
            fx.store
                .get_notification_job(&j_pending.cas_key())
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Pending
        );
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_pending),
            Some(("pending".to_string(), None))
        );
        assert_eq!(
            fx.store
                .get_notification_job(&j_claimed.cas_key())
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Unknown
        );
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_claimed),
            Some((
                "unknown".to_string(),
                Some("interrupted_during_notify".to_string())
            ))
        );
        assert_eq!(
            fx.store
                .get_notification_job(&j_mix_1.cas_key())
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Unknown
        );
        assert_eq!(
            fx.store
                .get_notification_job(&j_mix_2.cas_key())
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Pending
        );
        // Mixed task keeps legacy projection `pending` because rev 2 correction is still pending!
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_mixed),
            Some(("pending".to_string(), None))
        );
        // Legacy untracked row stays conservatively failed.
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_legacy),
            Some((
                "failed".to_string(),
                Some("interrupted_before_notify".to_string())
            ))
        );

        // Retention pruning:
        // After 8 days: terminal `tell` job (7d notice window) pruned; 30d ask jobs kept.
        let policy = RetentionConfig::default();
        let day_ms = 86_400_000i64;
        let pruned_8d = fx
            .store
            .prune_expired_notification_jobs(fx.t0 + 8 * day_ms, &policy)
            .unwrap();
        assert_eq!(pruned_8d, 1);
        assert!(
            fx.store
                .get_notification_job(&j_tell.cas_key())
                .unwrap()
                .is_none()
        );
        assert!(
            fx.store
                .get_notification_job(&j_claimed.cas_key())
                .unwrap()
                .is_some()
        );

        // After 31 days: terminal `ask` jobs pruned; live-target pending jobs still kept (<90d).
        let pruned_31d = fx
            .store
            .prune_expired_notification_jobs(fx.t0 + 31 * day_ms, &policy)
            .unwrap();
        assert_eq!(pruned_31d, 2);
        assert_eq!(fx.store.count_pending_notification_jobs().unwrap(), 2);

        // After 91 days: ancient pending jobs pruned -> table empty -> `max_notification_job_seq` = 0,
        // while AUTOINCREMENT preserves monotonicity (`next_seq > old_max`).
        let old_max = j_tell.seq;
        let pruned_91d = fx
            .store
            .prune_expired_notification_jobs(fx.t0 + 91 * day_ms, &policy)
            .unwrap();
        assert_eq!(pruned_91d, 2);
        assert_eq!(fx.store.max_notification_job_seq().unwrap(), 0);

        let ask_after = admit_sample_ask(&mut fx, "op-rec-after", 0x86);
        let j_after = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask_after,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Success,
                revision_seq: 1,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: fx.t0 + 91 * day_ms + 10,
            })
            .unwrap()
            .into_record();
        assert!(j_after.seq > old_max);
        assert!(!is_notification_seq_gated(j_after.seq, Some(Some(0))));

        // Exercise remaining lookup, skip/fail pending, non-terminal finish rejection, and dead-target pruning.
        assert_eq!(
            fx.store
                .get_notification_job_by_seq(j_after.seq)
                .unwrap()
                .as_ref()
                .map(|r| r.task_id.as_str()),
            Some(ask_after.as_str())
        );
        assert_eq!(
            fx.store
                .list_notification_jobs_for_task(&ask_after)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            fx.store
                .latest_notification_job_for_task(&ask_after)
                .unwrap()
                .map(|r| r.seq),
            Some(j_after.seq)
        );
        assert_eq!(
            fx.store.list_pending_notification_target_ids(None).unwrap(),
            vec![fx.asker.instance_id.clone()]
        );
        assert!(
            fx.store
                .finish_notification_job(
                    &j_after.cas_key(),
                    NotificationJobState::Pending,
                    None,
                    fx.t0 + 91 * day_ms + 15
                )
                .is_err()
        );
        assert!(
            fx.store
                .fail_pending_notification_job(
                    &j_after.cas_key(),
                    "notification_queue_full",
                    fx.t0 + 91 * day_ms + 20
                )
                .unwrap()
        );
        assert!(
            !fx.store
                .skip_pending_notification_job(
                    &j_after.cas_key(),
                    "stale_instance",
                    fx.t0 + 91 * day_ms + 25
                )
                .unwrap()
        );

        let ask_dead = admit_sample_ask(&mut fx, "op-rec-dead", 0x87);
        let dead_ts = fx.t0 + 92 * day_ms;
        let j_dead = fx
            .store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: &ask_dead,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: NotificationKind::Success,
                revision_seq: 1,
                target_instance_id: &fx.asker.instance_id,
                close_reason: None,
                payload_json: None,
                now_ms: dead_ts,
            })
            .unwrap()
            .into_record();
        fx.store
            .end_instance(&fx.asker.instance_id, dead_ts + 10)
            .unwrap();
        let pruned_dead = fx
            .store
            .prune_expired_notification_jobs(dead_ts + 31 * day_ms, &policy)
            .unwrap();
        assert!(pruned_dead >= 1);
        assert!(
            fx.store
                .get_notification_job(&j_dead.cas_key())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn wired_commit_auto_result_and_commit_reply_generation_cas_and_suppression() {
        use crate::{
            AutoResultCommitOutcome, CommitReplyParams, NewTaskMetaParams, ReplyCommitOutcome,
            ReplyReconcileMode,
        };
        use patmat_core::evidence::ReplyKind;
        use patmat_core::results::{AutoResultKind, ResultMode, TaskKind};

        let mut fx = open_v6_fixture();
        let attach_auto_meta = |store: &mut Store, ask_id: &str, worker_id: &str, ts: i64| {
            let _ = worker_id;
            store
                .upsert_task_results_meta(
                    ask_id,
                    &NewTaskMetaParams {
                        task_kind: TaskKind::PeerAsk,
                        result_mode: ResultMode::AutoResult,
                        parent_instance_id: None,
                        target_cwd: None,
                        target_kind: Some("codex"),
                        target_name: Some("worker"),
                        codex_session_id: Some("sess-1"),
                        input_marker: Some("m-1"),
                        transcript_path: None,
                        transcript_baseline_offset: Some(0),
                    },
                    ts,
                )
                .unwrap();
        };

        // --- Scenario A: A pending -> B correction arrives -> A is superseded & CANNOT claim B! ---
        let ask_a = admit_sample_ask(&mut fx, "op-wired-a", 0x91);
        attach_auto_meta(&mut fx.store, &ask_a, &fx.worker.instance_id, fx.t0 + 11);
        let auto_a = fx
            .store
            .commit_auto_result(
                &ask_a,
                AutoResultKind::FinalAnswer,
                Some("auto draft answer"),
                r#"{"source":"codex"}"#,
                fx.t0 + 20,
            )
            .unwrap();
        assert!(matches!(
            auto_a,
            AutoResultCommitOutcome::CommittedNew {
                notify_agent: true,
                ..
            }
        ));
        let key_a1 = NotificationJobCasKey::new(&ask_a, NotificationKind::Success, 1);
        let job_a1 = fx.store.get_notification_job(&key_a1).unwrap().unwrap();
        assert_eq!(job_a1.state, NotificationJobState::Pending);

        // Explicit reply with different body arrives -> `CorrectedAuto` -> supersedes pending rev 1
        // and enqueues `Correction` rev 2!
        let corr_a = fx
            .store
            .commit_reply(&CommitReplyParams {
                operation_id: "op-wired-a-reply",
                ask_id: &ask_a,
                canonical_args: b"op-wired-a-reply",
                caller_inst: &fx.worker,
                caller_by_address: "worker@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "corrected explicit answer",
                now_ms: fx.t0 + 30,
            })
            .unwrap();
        match corr_a {
            ReplyCommitOutcome::Committed(rec) => {
                assert_eq!(
                    rec.last_reply_reconcile,
                    Some(ReplyReconcileMode::CorrectedAuto)
                );
                assert_eq!(rec.notification_state.as_deref(), Some("pending"));
            }
            other => panic!("expected Committed, got {other:?}"),
        }
        // Stale worker holding A's key CANNOT claim A (superseded) and CANNOT claim B!
        assert_eq!(
            fx.store
                .claim_notification_job(&key_a1, fx.t0 + 35, None)
                .unwrap(),
            NotificationJobClaimResult::NotPending {
                current_state: NotificationJobState::Skipped,
                error_code: Some("superseded_by_correction".to_string()),
            }
        );
        // Initiator pull MUST NEVER suppress Correction rev 2!
        assert!(
            !fx.store
                .suppress_pending_success_notification(&ask_a, true, fx.t0 + 36)
                .unwrap()
        );
        let key_a2 = NotificationJobCasKey::new(&ask_a, NotificationKind::Correction, 2);
        let job_a2 = fx.store.get_notification_job(&key_a2).unwrap().unwrap();
        assert_eq!(job_a2.state, NotificationJobState::Pending);
        assert!(matches!(
            fx.store
                .claim_notification_job(&key_a2, fx.t0 + 40, None)
                .unwrap(),
            NotificationJobClaimResult::Claimed(_)
        ));
        assert!(
            fx.store
                .finish_notification_job(&key_a2, NotificationJobState::Delivered, None, fx.t0 + 45)
                .unwrap()
        );
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_a),
            Some(("delivered".to_string(), None))
        );

        // --- Scenario B: A claimed -> B correction arrives -> stale A finish CANNOT overwrite B! ---
        let ask_b = admit_sample_ask(&mut fx, "op-wired-b", 0x92);
        attach_auto_meta(&mut fx.store, &ask_b, &fx.worker.instance_id, fx.t0 + 11);
        fx.store
            .commit_auto_result(
                &ask_b,
                AutoResultKind::FinalAnswer,
                Some("auto answer b"),
                r#"{"source":"codex"}"#,
                fx.t0 + 50,
            )
            .unwrap();
        let key_b1 = NotificationJobCasKey::new(&ask_b, NotificationKind::Success, 1);
        assert!(matches!(
            fx.store
                .claim_notification_job(&key_b1, fx.t0 + 55, None)
                .unwrap(),
            NotificationJobClaimResult::Claimed(_)
        ));
        // Correction B arrives while A is in-flight (`claimed`).
        fx.store
            .commit_reply(&CommitReplyParams {
                operation_id: "op-wired-b-reply",
                ask_id: &ask_b,
                canonical_args: b"op-wired-b-reply",
                caller_inst: &fx.worker,
                caller_by_address: "worker@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "corrected answer b",
                now_ms: fx.t0 + 60,
            })
            .unwrap();
        let key_b2 = NotificationJobCasKey::new(&ask_b, NotificationKind::Correction, 2);
        assert_eq!(
            fx.store
                .get_notification_job(&key_b1)
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Claimed
        );
        assert_eq!(
            fx.store
                .get_notification_job(&key_b2)
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Pending
        );
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_b),
            Some(("pending".to_string(), None))
        );
        // Stale A finishes (even via legacy `finish_notification`!) -> finishes ONLY A, NEVER B!
        fx.store
            .finish_notification(&ask_b, NotificationState::Delivered, None, fx.t0 + 65)
            .unwrap();
        assert_eq!(
            fx.store
                .get_notification_job(&key_b1)
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Delivered
        );
        assert_eq!(
            fx.store
                .get_notification_job(&key_b2)
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Pending
        );
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_b),
            Some(("pending".to_string(), None))
        );

        // --- Scenario C: DeduplicatedAgainstAuto does not enqueue a duplicate job ---
        let ask_c = admit_sample_ask(&mut fx, "op-wired-c", 0x93);
        attach_auto_meta(&mut fx.store, &ask_c, &fx.worker.instance_id, fx.t0 + 11);
        fx.store
            .commit_auto_result(
                &ask_c,
                AutoResultKind::FinalAnswer,
                Some("exact same text"),
                r#"{"source":"codex"}"#,
                fx.t0 + 70,
            )
            .unwrap();
        let dedup_res = fx
            .store
            .commit_reply(&CommitReplyParams {
                operation_id: "op-wired-c-reply",
                ask_id: &ask_c,
                canonical_args: b"op-wired-c-reply",
                caller_inst: &fx.worker,
                caller_by_address: "worker@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "exact same text",
                now_ms: fx.t0 + 75,
            })
            .unwrap();
        match dedup_res {
            ReplyCommitOutcome::Committed(rec) => {
                assert_eq!(
                    rec.last_reply_reconcile,
                    Some(ReplyReconcileMode::DeduplicatedAgainstAuto)
                );
            }
            other => panic!("expected Committed, got {other:?}"),
        }
        assert_eq!(
            fx.store
                .list_notification_jobs_for_task(&ask_c)
                .unwrap()
                .len(),
            1
        );

        // --- Scenario D: Revision-bounded pull suppression vs non-suppressible kinds ---
        // Older max_revision_seq = 0 MUST NOT suppress rev 1 Success!
        assert!(
            !fx.store
                .suppress_pending_success_notification_for_revision(&ask_c, true, 0, fx.t0 + 80)
                .unwrap()
        );
        // Management pull (`is_agent_initiator = false`) MUST NOT suppress agent Success!
        assert!(
            !fx.store
                .suppress_pending_success_notification_for_revision(&ask_c, false, 1, fx.t0 + 81)
                .unwrap()
        );
        // Original agent pull at matching rev 1 suppresses Success cleanly!
        assert!(
            fx.store
                .suppress_pending_success_notification_for_revision(&ask_c, true, 1, fx.t0 + 82)
                .unwrap()
        );
        assert_eq!(
            legacy_notif_row(&fx.store, &ask_c),
            Some((
                "skipped".to_string(),
                Some(SUPPRESSED_BY_INITIATOR_PULL.to_string())
            ))
        );

        // Refusal, Clarification, Failed, Interrupted MUST NEVER be suppressed by initiator pull!
        let ask_ref = admit_sample_ask(&mut fx, "op-wired-ref", 0x94);
        fx.store
            .commit_reply(&CommitReplyParams {
                operation_id: "op-wired-ref-reply",
                ask_id: &ask_ref,
                canonical_args: b"op-wired-ref-reply",
                caller_inst: &fx.worker,
                caller_by_address: "worker@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Refusal,
                body: "cannot do this",
                now_ms: fx.t0 + 90,
            })
            .unwrap();
        assert_eq!(
            fx.store
                .latest_notification_job_for_task(&ask_ref)
                .unwrap()
                .unwrap()
                .notification_kind,
            NotificationKind::Refusal
        );
        assert!(
            !fx.store
                .suppress_pending_success_notification(&ask_ref, true, fx.t0 + 91)
                .unwrap()
        );

        for (idx, (op_id, seed, auto_kind)) in [
            ("op-wired-clar", 0x95u8, AutoResultKind::Clarification),
            ("op-wired-fail", 0x96u8, AutoResultKind::Failed),
            ("op-wired-intr", 0x97u8, AutoResultKind::Interrupted),
        ]
        .into_iter()
        .enumerate()
        {
            let ask_id = admit_sample_ask(&mut fx, op_id, seed);
            attach_auto_meta(&mut fx.store, &ask_id, &fx.worker.instance_id, fx.t0 + 11);
            fx.store
                .commit_auto_result(
                    &ask_id,
                    auto_kind,
                    Some("non-success outcome"),
                    r#"{"source":"codex"}"#,
                    fx.t0 + 100 + idx as i64,
                )
                .unwrap();
            let job = fx
                .store
                .latest_notification_job_for_task(&ask_id)
                .unwrap()
                .unwrap();
            assert_eq!(job.notification_kind, NotificationKind::Failure);
            assert!(
                !fx.store
                    .suppress_pending_success_notification(&ask_id, true, fx.t0 + 110 + idx as i64)
                    .unwrap(),
                "{auto_kind:?} notification must never be suppressed by initiator pull"
            );
            assert_eq!(
                fx.store
                    .get_notification_job(&job.cas_key())
                    .unwrap()
                    .unwrap()
                    .state,
                NotificationJobState::Pending
            );
        }
    }

    #[test]
    fn v5_to_v6_production_open_fk_check_and_run_cleanup_with_policy_protect_and_prune_instances() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let day_ms = 86_400_000i64;

        // 1. Create populated v5 DB with legacy pending + claimed notification rows.
        let (asker_id, worker_id, ask_v5_pending, ask_v5_claimed) = {
            let mut v5 = Store::open_with_migrations(dir.path(), t0, 5, V5_MIGRATIONS).unwrap();
            let sess = v5
                .upsert_workspace_session(HostKind::Herdr, "s1", "/tmp/s1.sock", "g1", t0, || {
                    [0xa1; 16]
                })
                .unwrap();
            let asker = v5
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "claude",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "inc-v5-a".into(),
                        source: "test".into(),
                    },
                    Some("lead"),
                    t0,
                    || [0xa2; 16],
                )
                .unwrap();
            let worker = v5
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p2",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "inc-v5-w".into(),
                        source: "test".into(),
                    },
                    Some("worker"),
                    t0,
                    || [0xa3; 16],
                )
                .unwrap();
            let mk_ask = |store: &mut Store, op: &str, seed: u8| match store
                .admit_ask(
                    &NewAskParams {
                        operation_id: op,
                        principal_id: &asker.instance_id,
                        canonical_args: op.as_bytes(),
                        from_type: "agent",
                        from_id: &asker.instance_id,
                        from_connection_id: None,
                        from_conversation_id: None,
                        from_address: "lead",
                        from_session_id: Some(&sess.session_id),
                        from_pane_id: Some("w1:p1"),
                        to_instance_id: &worker.instance_id,
                        to_session_id: &sess.session_id,
                        to_pane_id: "w1:p2",
                        to_address: "worker",
                        subject: "v5 ask",
                        subject_source: SubjectSource::Explicit,
                        body: "hello",
                        id_prefix: "a",
                        now_ms: t0 + 10,
                    },
                    || Ok([seed; 16]),
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                _ => panic!("expected admitted"),
            };
            let a1 = mk_ask(&mut v5, "op-v5-p", 0xa4);
            let a2 = mk_ask(&mut v5, "op-v5-c", 0xa5);
            v5.connection()
                .execute(
                    "INSERT INTO notifications (ask_id, target_instance_id, state) VALUES (?1, ?2, 'pending')",
                    params![a1, asker.instance_id],
                )
                .unwrap();
            v5.connection()
                .execute(
                    "INSERT INTO notifications (ask_id, target_instance_id, state, claimed_at) VALUES (?1, ?2, 'claimed', ?3)",
                    params![a2, asker.instance_id, t0 + 15],
                )
                .unwrap();
            (asker.instance_id, worker.instance_id, a1, a2)
        };

        // 2. Upgrade via production `Store::open` -> current SCHEMA_VERSION (>= 6), clean FK & integrity check.
        let mut store = Store::open(dir.path(), t0 + 100).unwrap();
        assert_eq!(store.schema_version(), crate::SCHEMA_VERSION);
        const { assert!(crate::SCHEMA_VERSION >= NOTIFICATION_JOBS_SCHEMA_VERSION) };
        assert_eq!(store.max_notification_job_seq().unwrap(), 0);
        let snap_empty = store.inspect_active_work().unwrap();
        assert_eq!(snap_empty.max_notification_seq, Some(0));
        assert_eq!(snap_empty.pending_notification_count, 0);
        assert_eq!(
            legacy_notif_row(&store, &ask_v5_pending),
            Some((
                "failed".to_string(),
                Some("interrupted_before_notify".to_string())
            ))
        );
        assert_eq!(
            legacy_notif_row(&store, &ask_v5_claimed),
            Some((
                "unknown".to_string(),
                Some("interrupted_during_notify".to_string())
            ))
        );

        let fk_count = |st: &Store| -> usize {
            st.connection()
                .prepare("PRAGMA foreign_key_check")
                .unwrap()
                .query_map([], |_| Ok(()))
                .unwrap()
                .count()
        };
        assert_eq!(fk_count(&store), 0);

        // 3. Create an ended standalone instance referenced ONLY by an in-window terminal
        //    `notification_jobs` row (`tell` target_closed) -> `run_cleanup_with_policy` MUST
        //    protect the instance while the job is within retention, then prune BOTH cleanly once
        //    expired, maintaining `PRAGMA foreign_key_check == 0` throughout!
        let sess_id = store.get_instance(&asker_id).unwrap().unwrap().session_id;
        let ephemeral = store
            .reconcile_instance(
                &sess_id,
                "w1:p9",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "inc-ephem".into(),
                    source: "test".into(),
                },
                Some("ephem"),
                t0 + 200,
                || [0xa9; 16],
            )
            .unwrap();
        let ephem_job = store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id: "t-ephem-closed",
                task_kind: NotificationTaskKind::Tell,
                notification_kind: NotificationKind::TargetClosed,
                revision_seq: 0,
                target_instance_id: &ephemeral.instance_id,
                close_reason: Some("close_agent"),
                payload_json: None,
                now_ms: t0 + 210,
            })
            .unwrap()
            .into_record();
        assert!(matches!(
            store
                .claim_notification_job(&ephem_job.cas_key(), t0 + 220, None)
                .unwrap(),
            NotificationJobClaimResult::Claimed(_)
        ));
        assert!(
            store
                .finish_notification_job(
                    &ephem_job.cas_key(),
                    NotificationJobState::Delivered,
                    None,
                    t0 + 230
                )
                .unwrap()
        );
        // End `ephemeral` at t0 + 240, and run cleanup with a short `ended_instance_days = 2`
        // while `notice_days = 7` -> at +3d, `ephemeral` is past ended_instance_days (2d) YET
        // STILL referenced by `ephem_job` (<7d), so `instances` cleanup MUST protect it!
        store
            .end_instance(&ephemeral.instance_id, t0 + 240)
            .unwrap();
        let policy = RetentionConfig {
            notice_days: 7,
            tombstone_days: 7,
            ended_instance_days: 2,
            answered_ask_days: 30,
            open_ask_days: 90,
            max_migration_backups: 2,
            extra: Default::default(),
        };
        let r_3d = store
            .run_cleanup_with_policy(t0 + 3 * day_ms, &policy)
            .unwrap();
        assert_eq!(r_3d.expired_notification_jobs, 0);
        assert!(
            store
                .get_instance(&ephemeral.instance_id)
                .unwrap()
                .is_some()
        );
        assert_eq!(fk_count(&store), 0);

        // At +8d (> 7d notice_days): `prune_expired_notification_jobs_in_tx` deletes `ephem_job`
        // BEFORE `instances` cleanup, so `ephemeral` is deleted in the SAME cleanup pass!
        let r_8d = store
            .run_cleanup_with_policy(t0 + 8 * day_ms, &policy)
            .unwrap();
        assert_eq!(r_8d.expired_notification_jobs, 1);
        assert_eq!(r_8d.expired_instances, 1);
        assert!(
            store
                .get_instance(&ephemeral.instance_id)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_notification_job(&ephem_job.cas_key())
                .unwrap()
                .is_none()
        );
        assert_eq!(fk_count(&store), 0);
        let _ = worker_id;
    }
}
