//! SQLite WAL persistence, forward-only migrations, online backups, session/instance
//! reconciliation, durable operation admission and retention cleanup (rulings Q8–Q11).

pub mod after_start;
pub mod cards;
pub mod close;
pub mod notifications;
pub mod projections;
pub mod queue;
pub mod recovery;
pub mod reservations;
pub mod results;
pub mod turns;

pub use after_start::{AfterStartRecord, AfterStartState, NewAfterStartSeed};
pub use cards::{
    InstanceReconcileStatus, LongTermCardKey, LongTermCardMutation, LongTermCardRecord,
    canonicalize_card_kind,
};
pub use close::{
    ClosedAskTermination, ClosedInstanceTerminationSummary, ClosedQueueTermination,
    ClosedTurnTermination, ClosedUnknownDeliveryItem, OpenTargetAskSummary,
};
pub use notifications::{
    EnqueueNotificationJobParams, NOTIFICATION_JOB_PAYLOAD_ALLOWED_KEYS,
    NOTIFICATION_JOBS_SCHEMA_VERSION, NotificationCrashRecoveryReport, NotificationJobCasKey,
    NotificationJobClaimResult, NotificationJobEnqueueOutcome, NotificationJobRecord,
    NotificationJobState, NotificationKind, NotificationTaskKind, TargetClosedNotificationPayload,
    is_notification_seq_gated, validate_notification_job_payload_json,
};
pub use patmat_core::evidence::{ManagedTurnOutcome, ManagedTurnState};
pub use projections::{CardProjectionRecord, ProjectionUpdateOutcome};
pub use queue::{
    AutoVerifyCommitOutcome, CancelAuthority, CancelSelector, CancelledTaskRecord,
    DeliveryBatchRecord, DeliveryQueueItem, DeliveryResolutionRecord, ExistingPendingSlot,
    HumanResolveOutcome, LateEvidenceReconcile, PendingSlotPolicy, QueueBatchClaimResult,
    QueueClaimResult, QueueCrashRecoveryReport, QueueDeferOutcome, QueueEnqueueMeta,
    QueuedAskAdmission, QueuedNoticeAdmission, RedispatchAuthority, ResolveDeliveryParams,
    RevokeClientOutcome, TargetQueueState, TerminatedQueueOutcome,
};
pub use recovery::{
    ActiveWorkSnapshot, NotificationResumeEligibility, QueueResumeEligibility,
    inspect_active_work_readonly,
};
pub use reservations::{
    NewSpawnReservationParams, SpawnAdmission, SpawnCapacitySnapshot, SpawnReservationDetail,
    SpawnReservationRecord, SpawnReservationState,
};
pub use results::{
    ActiveInstanceAsk, AutoResultCommitOutcome, LiveTranscriptPeerInfo, NewTaskMetaParams,
    OpenAutoResultCandidate, ReplyReconcileMode, ResultRevisionRecord, TaskHistoryFilter,
    TaskHistoryRow, TaskResultMetaRecord, read_agy_conversation_summaries_ro,
};
pub use turns::{
    ChildTurnCandidate, ManagedTurnFinalizeResult, ManagedTurnRecord, StopPrepareOutcome,
};

use std::collections::BTreeSet;
#[cfg(unix)]
use std::ffi::{CStr, CString};
use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use patmat_core::address::{RosterCandidate, validate_legacy_reply_target};
use patmat_core::config::RetentionConfig;
use patmat_core::envelope::SubjectSource;
use patmat_core::error::{
    ErrorCode, PatmatError, validate_persisted_evidence_json, validate_persisted_outcome_json,
};
use patmat_core::evidence::{DeliveryState, ExecutionState, NotificationState, ReplyKind};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::ids::{IdKind, format_id, format_message_id, is_legacy_ask_id};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, backup::Backup,
    params,
};
use sha2::{Digest, Sha256};

/// Current schema `PRAGMA user_version` supported by this build.
pub const SCHEMA_VERSION: i64 = 7;

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("migrations/0001_initial.sql")),
    (2, include_str!("migrations/0002_phase2.sql")),
    (3, include_str!("migrations/0003_delivery_queue.sql")),
    (4, include_str!("migrations/0004_phase3_turns_results.sql")),
    (5, include_str!("migrations/0005_delivery_recovery.sql")),
    (6, include_str!("migrations/0006_notification_jobs.sql")),
    (7, include_str!("migrations/0007_phase3_review_fixes.sql")),
];

const DAY_MS: i64 = 86_400_000;
/// Safe upper bound in days (~1000 years) so `timestamp + days_to_ms(days)` never overflows `i64`.
const MAX_RETENTION_DAYS: u64 = 365_000;
/// Retention windows (rulings Q10; defaults match `RetentionConfig::default()`).
pub const RETENTION_NOTICE_MS: i64 = 7 * DAY_MS;
pub const RETENTION_TOMBSTONE_MS: i64 = 7 * DAY_MS;
pub const RETENTION_ENDED_INSTANCE_MS: i64 = 30 * DAY_MS;
pub const RETENTION_ANSWERED_MS: i64 = 30 * DAY_MS;
pub const RETENTION_OPEN_MS: i64 = 90 * DAY_MS;
pub const MAX_MIGRATION_BACKUPS: usize = 2;

fn retention_days_to_ms(days: u64) -> i64 {
    let clamped = days.min(MAX_RETENTION_DAYS) as i64;
    clamped.saturating_mul(DAY_MS)
}

/// A persisted workspace session record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub session_id: String,
    pub host: HostKind,
    pub session_name: String,
    pub endpoint: String,
    pub host_generation: String,
    pub last_seen_at: i64,
}

/// A persisted agent instance record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceRecord {
    pub instance_id: String,
    pub session_id: String,
    pub pane_id: String,
    pub kind: String,
    pub incarnation_kind: String,
    pub incarnation_value: String,
    pub current_name: Option<String>,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub ended_at: Option<i64>,
}

/// Result of reserving an `operation_id` (rulings Q5, Q8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperationReservation {
    /// Newly reserved in `pending` state.
    Admitted,
    /// Exact replay (same `operation_id`, `principal_id`, `method`, and canonical `args_sha256`).
    Replay {
        state: String,
        request_id: Option<String>,
        outcome_json: Option<String>,
    },
}

/// Result of Transaction A for a one-way `tell` notice (rulings Q8, Q14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoticeAdmission {
    /// Newly admitted in `deliveries.state = 'queued'` with a unique Q14 message ID.
    Admitted { message_id: String },
    /// Exact replay of an already admitted `operation_id`.
    Replay {
        state: String,
        request_id: Option<String>,
        outcome_json: Option<String>,
    },
}

/// Parameters for Transaction A of a persistent `ask` (rulings Q8, Q10, Q14, Q19 & board #61).
#[derive(Clone, Debug)]
pub struct NewAskParams<'a> {
    pub operation_id: &'a str,
    pub principal_id: &'a str,
    pub canonical_args: &'a [u8],
    pub from_type: &'a str,
    pub from_id: &'a str,
    pub from_connection_id: Option<&'a str>,
    pub from_conversation_id: Option<&'a str>,
    pub from_address: &'a str,
    pub from_session_id: Option<&'a str>,
    pub from_pane_id: Option<&'a str>,
    pub to_instance_id: &'a str,
    pub to_session_id: &'a str,
    pub to_pane_id: &'a str,
    pub to_address: &'a str,
    /// Unescaped single-line subject or 80-scalar summary (board #61).
    pub subject: &'a str,
    pub subject_source: SubjectSource,
    /// Normalized, unescaped body (rulings Q19).
    pub body: &'a str,
    pub id_prefix: &'a str,
    pub now_ms: i64,
}

/// Expected active desktop pairing & connection state re-verified atomically inside the
/// management `ask` admission transaction (`TransactionBehavior::Immediate`) so any concurrent
/// `manage revoke`, re-pair credential rotation, or connection disconnect rejects unadmitted asks
/// cleanly (F7).
#[derive(Clone, Debug)]
pub struct DesktopAdmissionCheck<'a> {
    pub client_id: &'a str,
    pub expected_credential_hash: &'a [u8],
    pub expected_paired_at: i64,
    pub connection_id: &'a str,
}

/// Counts of preserved relationships verified atomically during Main-Agent-only `rename_agent` (#36).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RenamePreservedCounts {
    pub preserved_child_count: usize,
    pub preserved_pending_queue_count: usize,
    pub preserved_open_ask_count: usize,
}

/// Result of Transaction A for a persistent `ask`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskAdmission {
    /// Newly admitted in `asks` + `deliveries(state='queued')` with a unique Q14 ask ID.
    Admitted { ask_id: String },
    /// Exact replay of an already admitted `operation_id`.
    Replay {
        state: String,
        request_id: Option<String>,
        outcome_json: Option<String>,
    },
}

/// Outcome of atomically admitting AND claiming a protected Branch B pre-turn-1 Codex first prompt
/// (`herdr` `codex` `CreatedIdentityPending`, FIX-09) inside a single `BEGIN IMMEDIATE` transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreTurn1FirstPromptClaim {
    /// Newly admitted AND atomically claimed (`state = 'sending'`, `claim_state = 'claimed'`,
    /// `deliveries.state = 'sending'`, optional `first_prompt_prefix` atomically marked `'sending'`)
    /// so normal queue workers cannot steal it before turn-1 bootstrap completes.
    Claimed {
        item: Box<DeliveryQueueItem>,
        claimed_first_prompt_prefix: Option<String>,
    },
    /// Exact replay of an already admitted `operation_id`.
    Replay {
        state: String,
        request_id: Option<String>,
        outcome_json: Option<String>,
    },
}

/// Read-only snapshot of a persisted ask alongside its delivery, optional final reply, and
/// optional notification status (foundation for both #8 and #9 `get_result`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedAskRecord {
    pub id: String,
    pub operation_id: String,
    pub from_type: String,
    pub from_id: String,
    pub from_connection_id: Option<String>,
    pub from_conversation_id: Option<String>,
    pub from_address: String,
    pub from_session_id: Option<String>,
    pub from_pane_id: Option<String>,
    pub to_instance_id: String,
    pub to_host: HostKind,
    pub to_session_id: String,
    pub to_pane_id: String,
    pub to_address: String,
    pub subject: String,
    pub subject_source: SubjectSource,
    pub body: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub delivery: String,
    pub delivery_host_code: Option<String>,
    pub execution: String,
    pub acceptance: String,
    pub reply: Option<PersistedReplyRecord>,
    pub notification_state: Option<String>,
    pub notification_error: Option<String>,
    pub turn: Option<i64>,
    pub turn_state: Option<ManagedTurnState>,
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    pub queue_state: Option<String>,
    pub defer_reason: Option<String>,
    pub last_attempt_at: Option<i64>,
    pub target_paused_reason: Option<String>,
    pub replaced_by: Option<String>,
    pub cancel_reason: Option<String>,
    pub task_meta: Option<TaskResultMetaRecord>,
    pub result_revisions: Vec<ResultRevisionRecord>,
    pub last_reply_reconcile: Option<ReplyReconcileMode>,
    pub delivery_resolution: Option<DeliveryResolutionRecord>,
    pub batch: Option<DeliveryBatchRecord>,
    pub retry_of_id: Option<String>,
}

/// Persisted operation record from `operations` (used by `result --operation`, rulings Q5, Q16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationRecord {
    pub operation_id: String,
    pub principal_id: String,
    pub method: String,
    pub state: String,
    pub request_id: Option<String>,
    pub outcome_json: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Persisted final reply row from `replies`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedReplyRecord {
    pub ask_id: String,
    pub operation_id: String,
    pub by_instance_id: String,
    pub by_address: String,
    pub kind: ReplyKind,
    pub body: String,
    pub saved_at: i64,
}

/// Parameters for the atomic `reply` validation & commit transaction (rulings Q15, Q18, Q29 & board #61).
#[derive(Clone, Debug)]
pub struct CommitReplyParams<'a> {
    pub operation_id: &'a str,
    pub ask_id: &'a str,
    pub canonical_args: &'a [u8],
    pub caller_inst: &'a InstanceRecord,
    pub caller_by_address: &'a str,
    pub explicit_target: Option<&'a str>,
    pub live_roster: &'a [RosterCandidate],
    pub kind: ReplyKind,
    pub body: &'a str,
    pub now_ms: i64,
}

/// Outcome of [`Store::commit_reply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplyCommitOutcome {
    /// Reply and notification row committed atomically; caller may now attempt post-commit notification.
    Committed(Box<PersistedAskRecord>),
    /// Exact replay of an already committed `reply` operation_id.
    Replay {
        state: String,
        request_id: Option<String>,
        outcome_json: Option<String>,
    },
}

/// A persisted authoritative parent-child ownership record (rulings Q8, Q24).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnRelationRecord {
    pub child_instance_id: String,
    pub parent_instance_id: String,
    pub session_id: String,
    pub operation_id: String,
    pub created_tab_id: Option<String>,
    pub created_at: i64,
    pub ended_at: Option<i64>,
}

/// A persisted paired desktop management client (rulings Q8, Q22).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagementClientRecord {
    pub client_id: String,
    pub client_type: String,
    pub display_name: String,
    pub origin_requirement: String,
    pub credential_hash: Vec<u8>,
    pub paired_at: i64,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
}

/// A persisted management connection session (rulings Q8, Q22, Q23).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagementConnectionRecord {
    pub connection_id: String,
    pub client_id: String,
    pub conversation_id: Option<String>,
    pub connected_at: i64,
    pub disconnected_at: Option<i64>,
}

/// Summary returned by [`Store::run_cleanup`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanupReport {
    pub expired_asks: usize,
    pub expired_managed_turns: usize,
    pub expired_notices: usize,
    pub expired_tombstones: usize,
    pub expired_spawn_relations: usize,
    pub expired_after_start_states: usize,
    pub expired_card_projections: usize,
    pub expired_spawn_reservations: usize,
    pub expired_notification_jobs: usize,
    pub expired_instances: usize,
    pub expired_operations: usize,
    pub expired_management_connections: usize,
    pub expired_management_clients: usize,
    pub pruned_backups: usize,
}

/// Sanitized diagnostic record emitted when startup credential recovery observes an unsafe
/// permission anomaly on a client credential file (F7 / S1). Contains no raw credential bytes,
/// hashes, or user home directory paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRecoveryAnomaly {
    pub client_id: String,
    pub observed_mode: u32,
    pub restored_from_backup: bool,
    pub credential_rotated: bool,
    pub message: String,
}

/// Compact, non-sensitive summary of one saved Main Agent long-term card.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LongTermCardSummary {
    pub full_name: String,
    pub short: Option<String>,
    pub kind: String,
    pub project_root: String,
    pub worktree_root: String,
}

/// Compact, non-sensitive summary of one active (non-revoked) management client pairing.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ActiveManagementPairingSummary {
    pub client_id: String,
    pub display_name: String,
    pub client_type: String,
    pub paired_at: i64,
}

/// Completeness of a strictly zero-write [`PersonalDataSnapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotCompleteness {
    /// Main SQLite database was read cleanly and no uncheckpointed `-wal` data exists.
    Complete,
    /// Main SQLite database pages were read via `immutable=1`, but a non-empty `-wal` exists
    /// whose uncheckpointed transactions are excluded from zero-write inspection.
    MainDatabaseOnly,
    /// `state.sqlite3` is missing, unreadable, corrupt, symlinked, or could not be queried
    /// completely.
    #[default]
    Unavailable,
}

/// Strictly read-only, zero-write snapshot of personal data stored in `state.sqlite3`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersonalDataSnapshot {
    pub db_exists: bool,
    pub db_readable: bool,
    pub completeness: SnapshotCompleteness,
    pub schema_version: Option<i64>,
    pub long_term_cards: Vec<LongTermCardSummary>,
    pub active_management_pairings: Vec<ActiveManagementPairingSummary>,
    pub ask_count: usize,
    pub reply_count: usize,
    pub notice_count: usize,
    pub warning: Option<String>,
}

/// Dedicated SQLite database handle owned by the daemon's serialized writer.
pub struct Store {
    conn: Connection,
    db_path: PathBuf,
    backup_dir: PathBuf,
    schema_version: i64,
    retention: RetentionConfig,
    credential_recovery_anomalies: Vec<CredentialRecoveryAnomaly>,
}

impl Store {
    /// Open or initialize `state.sqlite3`, verify schema version, create an online backup when
    /// upgrading an existing database, apply pending migrations transactionally, and run
    /// `foreign_key_check` + `quick_check` (rulings Q8, Q9).
    pub fn open(state_dir: &Path, now_ms: i64) -> Result<Self, PatmatError> {
        Self::open_with_migrations(state_dir, now_ms, SCHEMA_VERSION, MIGRATIONS)
    }

    fn open_with_migrations(
        state_dir: &Path,
        now_ms: i64,
        target_version: i64,
        migrations: &[(i64, &str)],
    ) -> Result<Self, PatmatError> {
        let db_path = state_dir.join("state.sqlite3");
        let backup_dir = state_dir.join("backups");

        // Reject symlinked database path before SQLite touches it (rulings Q6).
        let existed = match fs::symlink_metadata(&db_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PatmatError::new(
                        ErrorCode::StoreCorrupt,
                        format!("refusing symlinked database path {}", db_path.display()),
                    )
                    .with_stage("store"));
                }
                true
            }
            Err(_) => false,
        };

        // MF-12 (rulings Q9): inspect existing `PRAGMA user_version` read-only BEFORE opening RW
        // or running `PRAGMA journal_mode = WAL`, so refusing a newer schema never mutates the
        // database header or creates `-wal`/`-shm` sidecars.
        if existed {
            let ro = Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!("failed to inspect {}: {e}", db_path.display()),
                )
                .with_stage("store")
            })?;
            let probe_version: i64 = ro
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreCorrupt,
                        format!("cannot read user_version: {e}"),
                    )
                })?;
            drop(ro);
            if probe_version > target_version {
                return Err(PatmatError::new(
                    ErrorCode::SchemaTooNew,
                    format!(
                        "database schema version {probe_version} is newer than supported version {target_version}"
                    ),
                )
                .with_stage("store")
                .with_next_step("Upgrade patmat to a version supporting this database schema."));
            }
        }

        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!("failed to open {}: {e}", db_path.display()),
            )
            .with_stage("store")
        })?;

        // Enforce 0600 on database and sidecars where present (rulings Q6).
        set_private_mode(&db_path);

        let current_version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreCorrupt,
                    format!("cannot read user_version: {e}"),
                )
            })?;

        if current_version > target_version {
            return Err(PatmatError::new(
                ErrorCode::SchemaTooNew,
                format!(
                    "database schema version {current_version} is newer than supported version {target_version}"
                ),
            )
            .with_stage("store")
            .with_next_step("Upgrade patmat to a version supporting this database schema."));
        }

        apply_pragmas(&conn)?;

        // If upgrading an existing database (version > 0 and < target_version), back up online first.
        let mut created_backup: Option<PathBuf> = None;
        if current_version > 0 && current_version < target_version {
            fs::create_dir_all(&backup_dir).map_err(|e| {
                store_err(
                    ErrorCode::SchemaBackupFailed,
                    format!("failed to create backup dir {}: {e}", backup_dir.display()),
                )
            })?;
            #[cfg(unix)]
            let _ = fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o700));
            let backup_path = backup_dir.join(format!("state-v{current_version}-{now_ms}.sqlite3"));
            create_online_backup(&conn, &backup_path)?;
            created_backup = Some(backup_path);
        }

        let attach_backup = |mut err: PatmatError, version: Option<i64>| -> PatmatError {
            if let Some(ref bp) = created_backup {
                let ver_note = version
                    .map(|v| format!(" (migration v{current_version} -> v{v})"))
                    .unwrap_or_default();
                err.message = format!(
                    "{}{ver_note}; backup preserved at {}",
                    err.message,
                    bp.display()
                );
                err = err.with_next_step(format!(
                    "Original database was preserved; backup is at {}.",
                    bp.display()
                ));
            }
            err
        };

        for &(version, sql) in migrations {
            if version <= current_version || version > target_version {
                continue;
            }
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| {
                    attach_backup(
                        store_err(
                            ErrorCode::SchemaMigrationFailed,
                            format!("cannot start migration v{version}: {e}"),
                        ),
                        Some(version),
                    )
                })?;
            tx.execute_batch(sql).map_err(|e| {
                attach_backup(
                    store_err(
                        ErrorCode::SchemaMigrationFailed,
                        format!("migration v{version} failed: {e}"),
                    ),
                    Some(version),
                )
            })?;
            tx.pragma_update(None, "user_version", version)
                .map_err(|e| {
                    attach_backup(
                        store_err(
                            ErrorCode::SchemaMigrationFailed,
                            format!("failed to set user_version={version}: {e}"),
                        ),
                        Some(version),
                    )
                })?;
            tx.commit().map_err(|e| {
                attach_backup(
                    store_err(
                        ErrorCode::SchemaMigrationFailed,
                        format!("migration v{version} commit failed: {e}"),
                    ),
                    Some(version),
                )
            })?;
        }

        // Integrity checks before opening the listener (rulings Q9 step 7).
        run_integrity_checks(&conn).map_err(|e| attach_backup(e, None))?;
        tighten_sidecars(&db_path);

        let mut store = Store {
            conn,
            db_path,
            backup_dir,
            schema_version: target_version,
            retention: RetentionConfig::default(),
            credential_recovery_anomalies: Vec::new(),
        };
        store.recover_interrupted_on_startup(now_ms)?;
        let credentials_dir = state_dir.join("credentials");
        store.reconcile_management_credentials(&credentials_dir)?;
        Ok(store)
    }

    /// Open an existing `state.sqlite3` strictly read-only (`SQLITE_OPEN_READ_ONLY` +
    /// `PRAGMA query_only = ON`) without running migrations or startup recovery — safe to inspect
    /// alongside a live daemon.
    pub fn open_readonly(state_dir: &Path) -> Result<Self, PatmatError> {
        let db_path = state_dir.join("state.sqlite3");
        let backup_dir = state_dir.join("backups");
        if let Ok(meta) = fs::symlink_metadata(&db_path) {
            if meta.file_type().is_symlink() {
                return Err(PatmatError::new(
                    ErrorCode::StoreCorrupt,
                    format!("refusing symlinked database path {}", db_path.display()),
                )
                .with_stage("store"));
            }
        }
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("open_readonly db: {e}")))?;
        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("busy_timeout: {e}")))?;
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("query_only pragma: {e}")))?;
        let schema_version: i64 = conn
            .query_row("PRAGMA user_version;", [], |row| row.get(0))
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("read user_version: {e}")))?;
        Ok(Store {
            conn,
            db_path,
            backup_dir,
            schema_version,
            retention: RetentionConfig::default(),
            credential_recovery_anomalies: Vec::new(),
        })
    }

    pub fn schema_version(&self) -> i64 {
        self.schema_version
    }

    pub fn retention_policy(&self) -> &RetentionConfig {
        &self.retention
    }

    pub fn set_retention_policy(&mut self, policy: RetentionConfig) {
        self.retention = policy;
    }

    pub fn credential_recovery_anomalies(&self) -> &[CredentialRecoveryAnomaly] {
        &self.credential_recovery_anomalies
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Borrow the underlying SQLite connection for crate-internal or downstream-ticket queries.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Mutably borrow the underlying connection for transactional operations in #7–#11.
    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// Mark incomplete Phase 1/2/3 deliveries and notifications interrupted by a prior daemon crash
    /// without resending automatically (rulings Q8, Q18; Issue #39 AC1 & AC4).
    fn recover_interrupted_on_startup(&mut self, now_ms: i64) -> Result<(), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("startup recovery tx: {e}")))?;

        // Capture provably-unsent legacy `queued + active` managed_turns BEFORE queue startup
        // recovery normalizes `delivery_queue.claim_state` to `'confirmed_not_sent'` (P-A3.1).
        let legacy_unsent_turn_candidates =
            turns::collect_legacy_unsent_turn_candidates_in_tx(&tx, self.schema_version)?;

        // Phase 3 #39/#40: recover durable `delivery_queue` FIRST so:
        // - `sending` items become `delivery_unknown` (`uncertain_sent`) AND pause their target;
        // - `queued` management items for revoked/superseded clients are cancelled (`credential_revoked`);
        // - remaining `queued` items stay `queued` (`confirmed_not_sent`) and are NOT flipped to `failed`.
        let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
        let _ =
            queue::recover_queue_on_startup_in_tx(&tx, self.schema_version, answered_ms, now_ms)?;

        let queued_op_sql = if self.schema_version >= 3 {
            "UPDATE operations SET state = 'failed', updated_at = ?1
             WHERE state = 'pending'
               AND operation_id IN (
                   SELECT d.operation_id FROM deliveries d
                   WHERE d.state = 'queued'
                     AND d.message_id NOT IN (
                         SELECT dq.message_id FROM delivery_queue dq WHERE dq.state = 'queued'
                     )
               )"
        } else {
            "UPDATE operations SET state = 'failed', updated_at = ?1
             WHERE state = 'pending'
               AND operation_id IN (SELECT operation_id FROM deliveries WHERE state = 'queued')"
        };
        tx.execute(queued_op_sql, params![now_ms]).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("recover queued operations: {e}"),
            )
        })?;
        tx.execute(
            "UPDATE operations SET state = 'unknown', updated_at = ?1
             WHERE state = 'pending'
               AND operation_id IN (SELECT operation_id FROM deliveries WHERE state = 'sending')",
            params![now_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("recover sending operations: {e}"),
            )
        })?;
        // Phase 2 #27 + Phase 3 FIX-09: any `spawn` or `start_agent` operation left in `'pending'`
        // across a daemon crash (e.g. between Stage 2 commit and Stage 3 initial prompt completion)
        // must recover to `'unknown'` while retaining its Stage 2 `outcome_json` and any linked
        // `request_id` so callers never see a misleading `'completed'` or eternal `'pending'`.
        tx.execute(
            "UPDATE operations SET state = 'unknown', updated_at = ?1
             WHERE method IN ('spawn', 'start_agent') AND state = 'pending'",
            params![now_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("recover pending spawn/start_agent operations: {e}"),
            )
        })?;
        let queued_deliv_sql = if self.schema_version >= 3 {
            "UPDATE deliveries SET state = 'failed', host_code = 'interrupted_before_send', finished_at = ?1
             WHERE state = 'queued'
               AND message_id NOT IN (SELECT message_id FROM delivery_queue WHERE state = 'queued')"
        } else {
            "UPDATE deliveries SET state = 'failed', host_code = 'interrupted_before_send', finished_at = ?1 WHERE state = 'queued'"
        };
        tx.execute(queued_deliv_sql, params![now_ms]).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("recover queued deliveries: {e}"),
            )
        })?;
        tx.execute(
            "UPDATE deliveries SET state = 'unknown', host_code = 'interrupted_during_send', finished_at = ?1 WHERE state = 'sending'",
            params![now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("recover sending deliveries: {e}")))?;
        let _ = notifications::recover_notification_jobs_on_startup_in_tx(
            &tx,
            self.schema_version,
            now_ms,
        )?;
        tx.execute(
            "UPDATE management_connections SET disconnected_at = ?1 WHERE disconnected_at IS NULL",
            params![now_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("recover management connections: {e}"),
            )
        })?;
        if self.schema_version >= 2 {
            // Phase 2 #24: recover interrupted after_start actions without ever resending.
            // - `sending -> unknown` for ALL modes (crash mid-dispatch must never re-send).
            // - `pending -> failed` ONLY for `post_start_once` (which runs during `spawn`) or
            //   already-ended child instances. Live children legitimately keep `first_prompt_prefix`
            //   in `pending` across normal daemon restart/upgrade until their first `ask` atomically
            //   consumes it once.
            tx.execute(
                "UPDATE after_start_states
                 SET state = 'unknown', error_code = COALESCE(error_code, 'interrupted_during_after_start'), updated_at = ?1
                 WHERE state = 'sending'",
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("recover sending after_start_states: {e}"),
                )
            })?;
            tx.execute(
                "UPDATE after_start_states
                 SET state = 'failed', error_code = COALESCE(error_code, 'interrupted_before_after_start'), updated_at = ?1
                 WHERE state = 'pending'
                   AND (
                       mode = 'post_start_once'
                       OR child_instance_id IN (SELECT instance_id FROM instances WHERE ended_at IS NOT NULL)
                   )",
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("recover pending after_start_states: {e}"),
                )
            })?;
            // Phase 2 #27 + P-A3.1: recover interrupted managed turns without ever re-sending
            // unknown ones, and release provably-unsent legacy `queued + active` pre-allocations.
            turns::recover_managed_turns_on_startup_in_tx(
                &tx,
                self.schema_version,
                &legacy_unsent_turn_candidates,
                now_ms,
            )?;
            // Phase 2 #31: mark in-flight spawn reservations as orphan for visibility & manual cleanup.
            tx.execute(
                "UPDATE spawn_reservations
                 SET state = 'orphan', updated_at = ?1
                 WHERE state IN ('reserving', 'creating') AND released_at IS NULL",
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("recover in-flight spawn_reservations: {e}"),
                )
            })?;
        }
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("startup recovery commit: {e}"),
            )
        })?;
        Ok(())
    }

    /// Upsert a verified workspace session. Reuses the persisted `session_id` only when
    /// `(host, endpoint, host_generation)` still matches (rulings Q11).
    pub fn upsert_workspace_session(
        &mut self,
        host: HostKind,
        session_name: &str,
        endpoint: &str,
        host_generation: &str,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
    ) -> Result<SessionRecord, PatmatError> {
        let host_str = host.as_str();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("session tx: {e}")))?;

        let existing: Option<String> = tx
            .query_row(
                "SELECT session_id FROM workspace_sessions WHERE host = ?1 AND endpoint = ?2 AND host_generation = ?3",
                params![host_str, endpoint, host_generation],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select session: {e}")))?;

        let session_id = if let Some(id) = existing {
            tx.execute(
                "UPDATE workspace_sessions SET session_name = ?1, last_seen_at = ?2 WHERE session_id = ?3",
                params![session_name, now_ms, id],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("update session: {e}")))?;
            id
        } else {
            let id = format_id(IdKind::Session, new_random());
            tx.execute(
                "INSERT INTO workspace_sessions (session_id, host, session_name, endpoint, host_generation, last_seen_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, host_str, session_name, endpoint, host_generation, now_ms],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert session: {e}")))?;
            id
        };

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit session: {e}")))?;

        Ok(SessionRecord {
            session_id,
            host,
            session_name: session_name.to_string(),
            endpoint: endpoint.to_string(),
            host_generation: host_generation.to_string(),
            last_seen_at: now_ms,
        })
    }

    /// Read-only lookup of an already-recorded matching live `(workspace_session, instance)` row
    /// without opening a write transaction or triggering `F_FULLFSYNC` (used by read-only
    /// `get_result` queries to avoid redundant write fsyncs when identity has not changed).
    #[allow(clippy::too_many_arguments)]
    pub fn find_matching_live_instance(
        &self,
        host: HostKind,
        session_name: &str,
        endpoint: &str,
        host_generation: &str,
        pane_id: &str,
        kind: &str,
        incarnation: &Incarnation,
        current_name: Option<&str>,
    ) -> Result<Option<InstanceRecord>, PatmatError> {
        let host_str = host.as_str();
        let row = self
            .conn
            .query_row(
                "SELECT
                    i.instance_id, i.session_id, i.pane_id, i.kind,
                    i.incarnation_kind, i.incarnation_value, i.current_name,
                    i.first_seen_at, i.last_seen_at, i.ended_at, ws.session_name
                 FROM workspace_sessions ws
                 JOIN instances i ON i.session_id = ws.session_id
                 WHERE ws.host = ?1
                   AND ws.endpoint = ?2
                   AND ws.host_generation = ?3
                   AND i.pane_id = ?4
                   AND i.ended_at IS NULL",
                params![host_str, endpoint, host_generation, pane_id],
                |row| {
                    let stored_sess_name: String = row.get(10)?;
                    let rec = InstanceRecord {
                        instance_id: row.get(0)?,
                        session_id: row.get(1)?,
                        pane_id: row.get(2)?,
                        kind: row.get(3)?,
                        incarnation_kind: row.get(4)?,
                        incarnation_value: row.get(5)?,
                        current_name: row.get(6)?,
                        first_seen_at: row.get(7)?,
                        last_seen_at: row.get(8)?,
                        ended_at: row.get(9)?,
                    };
                    Ok((stored_sess_name, rec))
                },
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("find matching live instance: {e}"),
                )
            })?;
        match row {
            Some((stored_sess_name, rec))
                if stored_sess_name == session_name
                    && rec.kind == kind
                    && rec.incarnation_kind == incarnation.kind
                    && rec.incarnation_value == incarnation.value
                    && rec.current_name.as_deref() == current_name =>
            {
                Ok(Some(rec))
            }
            _ => Ok(None),
        }
    }

    /// Strictly read-only lookup of a `workspace_sessions.session_id` matching
    /// `(host, endpoint, host_generation)` with ZERO SQLite writes (used by read-only `me`).
    pub fn find_workspace_session_id_readonly(
        &self,
        host: HostKind,
        endpoint: &str,
        host_generation: &str,
    ) -> Result<Option<String>, PatmatError> {
        self.conn
            .query_row(
                "SELECT session_id FROM workspace_sessions
                 WHERE host = ?1 AND endpoint = ?2 AND host_generation = ?3",
                params![host.as_str(), endpoint, host_generation],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("find workspace session readonly: {e}"),
                )
            })
    }

    /// Strictly read-only lookup of a live instance matching `(host, endpoint, host_generation,
    /// pane_id, kind, incarnation)` without requiring `current_name` parity and with ZERO SQLite
    /// writes (used by read-only `me` self-inspection, Issue #21).
    pub fn find_live_instance_readonly(
        &self,
        host: HostKind,
        endpoint: &str,
        host_generation: &str,
        pane_id: &str,
        kind: &str,
        incarnation: &Incarnation,
    ) -> Result<Option<InstanceRecord>, PatmatError> {
        let host_str = host.as_str();
        self.conn
            .query_row(
                "SELECT
                    i.instance_id, i.session_id, i.pane_id, i.kind,
                    i.incarnation_kind, i.incarnation_value, i.current_name,
                    i.first_seen_at, i.last_seen_at, i.ended_at
                 FROM workspace_sessions ws
                 JOIN instances i ON i.session_id = ws.session_id
                 WHERE ws.host = ?1
                   AND ws.endpoint = ?2
                   AND ws.host_generation = ?3
                   AND i.pane_id = ?4
                   AND i.kind = ?5
                   AND i.incarnation_kind = ?6
                   AND i.incarnation_value = ?7
                   AND i.ended_at IS NULL",
                params![
                    host_str,
                    endpoint,
                    host_generation,
                    pane_id,
                    kind,
                    incarnation.kind,
                    incarnation.value,
                ],
                |row| {
                    Ok(InstanceRecord {
                        instance_id: row.get(0)?,
                        session_id: row.get(1)?,
                        pane_id: row.get(2)?,
                        kind: row.get(3)?,
                        incarnation_kind: row.get(4)?,
                        incarnation_value: row.get(5)?,
                        current_name: row.get(6)?,
                        first_seen_at: row.get(7)?,
                        last_seen_at: row.get(8)?,
                        ended_at: row.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("find live instance readonly: {e}"),
                )
            })
    }

    /// Read-only check for an existing `operation_id` before performing target resolution or host
    /// inspection (MF-15 / rulings Q5):
    /// - `Ok(None)` if `operation_id` is new.
    /// - `Ok(Some(OperationReservation::Replay { .. }))` on exact match of `(principal_id, method, canonical_args)`.
    /// - `Err(OperationConflict)` if `operation_id` was already used with a different principal, method, or args.
    pub fn check_operation_replay(
        &self,
        operation_id: &str,
        principal_id: &str,
        method: &str,
        canonical_args: &[u8],
    ) -> Result<Option<OperationReservation>, PatmatError> {
        let digest = sha256_hex(canonical_args);
        struct OpRow {
            principal_id: String,
            method: String,
            args_sha256: String,
            state: String,
            request_id: Option<String>,
            outcome_json: Option<String>,
        }
        let existing: Option<OpRow> = self
            .conn
            .query_row(
                "SELECT principal_id, method, args_sha256, state, request_id, outcome_json
                 FROM operations WHERE operation_id = ?1",
                params![operation_id],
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
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check_operation_replay: {e}"),
                )
            })?;
        let Some(row) = existing else {
            return Ok(None);
        };
        if row.principal_id == principal_id && row.method == method && row.args_sha256 == digest {
            return Ok(Some(OperationReservation::Replay {
                state: row.state,
                request_id: row.request_id,
                outcome_json: row.outcome_json,
            }));
        }
        Err(PatmatError::new(
            ErrorCode::OperationConflict,
            format!("operation_id {operation_id} was already used for a different request"),
        )
        .with_stage("admission")
        .with_operation_id(operation_id))
    }

    /// Reconcile a live agent instance in `session_id` at `pane_id` (rulings Q11).
    ///
    /// - Same `(kind, incarnation_kind, incarnation_value)` preserves `instance_id` even if
    ///   `current_name` changed (rename continuity).
    /// - For a pre-turn-1 spawned `herdr` `codex` row (`kind == "codex"`,
    ///   `incarnation_kind == "host_terminal"`, `incarnation_value == term_X`), when its first
    ///   verified `herdr:codex` session arrives (`incarnation_kind == "host_session"`,
    ///   `incarnation.source == "herdr:codex"`, `incarnation_value == "v1:<term_X>:<uuid>"`),
    ///   upgrades the row IN PLACE preserving the exact `instance_id` (and thus `spawn_relations`
    ///   and F6 single-lock-key continuity). Once upgraded to `host_session`, a subsequent `/new`
    ///   (`v1:<term_X>:<uuid2>`) will NOT match this upgrade path and creates a fresh `instance_id`.
    /// - Different kind or incarnation ends the old live instance and creates a fresh `instance_id`
    ///   (fail closed on replacement).
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_instance(
        &mut self,
        session_id: &str,
        pane_id: &str,
        kind: &str,
        incarnation: &Incarnation,
        current_name: Option<&str>,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
    ) -> Result<InstanceRecord, PatmatError> {
        let (rec, _archived) = self.reconcile_instance_with_archived_turns(
            session_id,
            pane_id,
            kind,
            incarnation,
            current_name,
            now_ms,
            new_random,
        )?;
        Ok(rec)
    }

    /// Reconcile a live agent instance and return any `ask_id`s whose open `managed_turns` were
    /// archived as `closed(exited)` when a replaced child instance ended on `pane_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_instance_with_archived_turns(
        &mut self,
        session_id: &str,
        pane_id: &str,
        kind: &str,
        incarnation: &Incarnation,
        current_name: Option<&str>,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
    ) -> Result<(InstanceRecord, Vec<String>), PatmatError> {
        let (rec, _status, archived) = self.reconcile_instance_full(
            session_id,
            pane_id,
            kind,
            incarnation,
            current_name,
            now_ms,
            new_random,
        )?;
        Ok((rec, archived))
    }

    /// Reconcile a live agent instance and return the full [`TerminatedQueueOutcome`] (including
    /// deduplicated `notification_target_ids` to nudge post-commit) when a replaced instance ends.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_instance_with_archived_turns_detailed(
        &mut self,
        session_id: &str,
        pane_id: &str,
        kind: &str,
        incarnation: &Incarnation,
        current_name: Option<&str>,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
    ) -> Result<(InstanceRecord, TerminatedQueueOutcome), PatmatError> {
        let (rec, _status, outcome) = self.reconcile_instance_full_detailed(
            session_id,
            pane_id,
            kind,
            incarnation,
            current_name,
            now_ms,
            new_random,
        )?;
        Ok((rec, outcome))
    }

    /// Reconcile a live agent instance returning the `InstanceRecord`, its
    /// [`InstanceReconcileStatus`] (`Existing`/`Created`/`Replaced`), and any `ask_id`s whose open
    /// `managed_turns` were archived as `closed(exited)` upon replacement.
    ///
    /// Thin wrapper over [`Store::reconcile_instance_full_detailed`].
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_instance_full(
        &mut self,
        session_id: &str,
        pane_id: &str,
        kind: &str,
        incarnation: &Incarnation,
        current_name: Option<&str>,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
    ) -> Result<(InstanceRecord, InstanceReconcileStatus, Vec<String>), PatmatError> {
        let (record, status, outcome) = self.reconcile_instance_full_detailed(
            session_id,
            pane_id,
            kind,
            incarnation,
            current_name,
            now_ms,
            new_random,
        )?;
        Ok((record, status, outcome.ended_ask_ids))
    }

    /// Reconcile a live agent instance returning the `InstanceRecord`, its
    /// [`InstanceReconcileStatus`], and the full [`TerminatedQueueOutcome`] (archived turns +
    /// terminated queued items + agent initiator `notification_target_ids` to nudge post-commit).
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_instance_full_detailed(
        &mut self,
        session_id: &str,
        pane_id: &str,
        kind: &str,
        incarnation: &Incarnation,
        current_name: Option<&str>,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
    ) -> Result<
        (
            InstanceRecord,
            InstanceReconcileStatus,
            TerminatedQueueOutcome,
        ),
        PatmatError,
    > {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("instance tx: {e}")))?;

        let existing: Option<(String, String, String, String, i64)> = tx
            .query_row(
                "SELECT instance_id, kind, incarnation_kind, incarnation_value, first_seen_at
                 FROM instances
                 WHERE session_id = ?1 AND pane_id = ?2 AND ended_at IS NULL",
                params![session_id, pane_id],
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
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select instance: {e}")))?;

        let mut terminated_outcome = TerminatedQueueOutcome::default();
        let (record, status) = match existing {
            Some((id, old_kind, old_inc_kind, old_inc_val, first_seen_at))
                if old_kind == kind
                    && old_inc_kind == incarnation.kind
                    && old_inc_val == incarnation.value =>
            {
                tx.execute(
                    "UPDATE instances SET current_name = ?1, last_seen_at = ?2 WHERE instance_id = ?3",
                    params![current_name, now_ms, id],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("update instance: {e}")))?;
                (
                    InstanceRecord {
                        instance_id: id,
                        session_id: session_id.to_string(),
                        pane_id: pane_id.to_string(),
                        kind: kind.to_string(),
                        incarnation_kind: incarnation.kind.clone(),
                        incarnation_value: incarnation.value.clone(),
                        current_name: current_name.map(str::to_string),
                        first_seen_at,
                        last_seen_at: now_ms,
                        ended_at: None,
                    },
                    InstanceReconcileStatus::Existing,
                )
            }
            Some((id, old_kind, old_inc_kind, old_inc_val, first_seen_at))
                if is_herdr_codex_spawn_upgrade(
                    &tx,
                    session_id,
                    &old_kind,
                    &old_inc_kind,
                    &old_inc_val,
                    kind,
                    incarnation,
                )? =>
            {
                tx.execute(
                    "UPDATE instances
                     SET incarnation_kind = ?1, incarnation_value = ?2, current_name = ?3, last_seen_at = ?4
                     WHERE instance_id = ?5",
                    params![
                        incarnation.kind,
                        incarnation.value,
                        current_name,
                        now_ms,
                        id
                    ],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("upgrade spawn instance: {e}"),
                    )
                })?;
                (
                    InstanceRecord {
                        instance_id: id,
                        session_id: session_id.to_string(),
                        pane_id: pane_id.to_string(),
                        kind: kind.to_string(),
                        incarnation_kind: incarnation.kind.clone(),
                        incarnation_value: incarnation.value.clone(),
                        current_name: current_name.map(str::to_string),
                        first_seen_at,
                        last_seen_at: now_ms,
                        ended_at: None,
                    },
                    InstanceReconcileStatus::Existing,
                )
            }
            Some((old_id, _, _, _, _)) => {
                tx.execute(
                    "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                    params![now_ms, old_id],
                )
                .map_err(|e| {
                    store_err(ErrorCode::StoreFailure, format!("end old instance: {e}"))
                })?;
                let archived = turns::close_open_turns_for_child_in_tx(
                    &tx,
                    self.schema_version,
                    &old_id,
                    now_ms,
                )?;
                terminated_outcome.push_ended_ask_ids(archived);
                let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
                let ended_queued = queue::terminate_queued_items_for_ended_target_detailed_in_tx(
                    &tx,
                    self.schema_version,
                    &old_id,
                    "stale_instance",
                    answered_ms,
                    now_ms,
                )?;
                terminated_outcome.merge(ended_queued);
                let _ = reservations::release_reservation_for_child_in_tx(
                    &tx,
                    self.schema_version,
                    &old_id,
                    now_ms,
                )?;
                let id = format_id(IdKind::Instance, new_random());
                tx.execute(
                    "INSERT INTO instances (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
                    params![id, session_id, pane_id, kind, incarnation.kind, incarnation.value, current_name, now_ms, now_ms],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert replacement instance: {e}")))?;
                (
                    InstanceRecord {
                        instance_id: id,
                        session_id: session_id.to_string(),
                        pane_id: pane_id.to_string(),
                        kind: kind.to_string(),
                        incarnation_kind: incarnation.kind.clone(),
                        incarnation_value: incarnation.value.clone(),
                        current_name: current_name.map(str::to_string),
                        first_seen_at: now_ms,
                        last_seen_at: now_ms,
                        ended_at: None,
                    },
                    InstanceReconcileStatus::Replaced {
                        previous_instance_id: old_id,
                    },
                )
            }
            None => {
                let id = format_id(IdKind::Instance, new_random());
                tx.execute(
                    "INSERT INTO instances (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
                    params![id, session_id, pane_id, kind, incarnation.kind, incarnation.value, current_name, now_ms, now_ms],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert instance: {e}")))?;
                (
                    InstanceRecord {
                        instance_id: id,
                        session_id: session_id.to_string(),
                        pane_id: pane_id.to_string(),
                        kind: kind.to_string(),
                        incarnation_kind: incarnation.kind.clone(),
                        incarnation_value: incarnation.value.clone(),
                        current_name: current_name.map(str::to_string),
                        first_seen_at: now_ms,
                        last_seen_at: now_ms,
                        ended_at: None,
                    },
                    InstanceReconcileStatus::Created,
                )
            }
        };

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit instance: {e}")))?;
        Ok((record, status, terminated_outcome))
    }

    /// Mark any live instances in `session_id` whose `pane_id` is not in `live_panes` as ended
    /// (rulings Q11: disappearance invalidates the old instance so reappearance gets a new ID).
    pub fn mark_missing_instances_ended(
        &mut self,
        session_id: &str,
        live_panes: &[&str],
        now_ms: i64,
    ) -> Result<usize, PatmatError> {
        let (ended, _archived) =
            self.mark_missing_instances_ended_and_archive_turns(session_id, live_panes, now_ms)?;
        Ok(ended)
    }

    /// Reserve a client-generated `operation_id` before any external side effect (rulings Q5, Q8).
    ///
    /// - Replaying with identical `(principal_id, method, canonical_args)` returns `Replay`.
    /// - Reusing with different principal/method/args returns `operation_conflict` (exit 11).
    pub fn reserve_operation(
        &mut self,
        operation_id: &str,
        principal_id: &str,
        method: &str,
        canonical_args: &[u8],
        now_ms: i64,
    ) -> Result<OperationReservation, PatmatError> {
        let digest = sha256_hex(canonical_args);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("reserve_operation tx: {e}"),
                )
            })?;

        struct OpRow {
            principal_id: String,
            method: String,
            args_sha256: String,
            state: String,
            request_id: Option<String>,
            outcome_json: Option<String>,
        }
        let existing: Option<OpRow> = tx
            .query_row(
                "SELECT principal_id, method, args_sha256, state, request_id, outcome_json
                 FROM operations WHERE operation_id = ?1",
                params![operation_id],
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
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select operation: {e}")))?;

        if let Some(row) = existing {
            if row.principal_id == principal_id && row.method == method && row.args_sha256 == digest
            {
                return Ok(OperationReservation::Replay {
                    state: row.state,
                    request_id: row.request_id,
                    outcome_json: row.outcome_json,
                });
            }
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!("operation_id {operation_id} was already used for a different request"),
            )
            .with_stage("admission"));
        }

        tx.execute(
            "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', NULL, NULL, ?5, ?5)",
            params![operation_id, principal_id, method, digest, now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert operation: {e}")))?;

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit operation: {e}")))?;
        Ok(OperationReservation::Admitted)
    }

    /// Record the final outcome of an admitted operation.
    pub fn finish_operation(
        &mut self,
        operation_id: &str,
        state: &str,
        request_id: Option<&str>,
        outcome_json: Option<&str>,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        if let Some(raw) = outcome_json {
            validate_persisted_outcome_json(raw)?;
        }
        self.conn
            .execute(
                "UPDATE operations SET state = ?1, request_id = COALESCE(?2, request_id), outcome_json = ?3, updated_at = ?4 WHERE operation_id = ?5",
                params![state, request_id, outcome_json, now_ms, operation_id],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("finish operation: {e}")))?;
        Ok(())
    }

    /// Atomically bind a newly spawned child instance, its authoritative parent-child ownership
    /// row (`spawn_relations`), and the completed `spawn` operation in one transaction (rulings Q8,
    /// Q24).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_spawn_child(
        &mut self,
        parent_instance_id: &str,
        session_id: &str,
        child_pane_id: &str,
        child_kind: &str,
        child_incarnation: &Incarnation,
        child_name: Option<&str>,
        operation_id: &str,
        created_tab_id: Option<&str>,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
        build_outcome_json: impl FnOnce(&str) -> String,
    ) -> Result<(InstanceRecord, SpawnRelationRecord), PatmatError> {
        self.commit_spawn_child_with_after_start(
            parent_instance_id,
            session_id,
            child_pane_id,
            child_kind,
            child_incarnation,
            child_name,
            operation_id,
            created_tab_id,
            &[],
            now_ms,
            new_random,
            build_outcome_json,
        )
    }

    /// Atomically bind a newly spawned child instance, `spawn_relations`, optional Phase 2
    /// `after_start_states` seeds (`post_start_once` and/or `first_prompt_prefix`), and the
    /// completed `spawn` operation in one transaction (Phase 2 Issue #24).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_spawn_child_with_after_start(
        &mut self,
        parent_instance_id: &str,
        session_id: &str,
        child_pane_id: &str,
        child_kind: &str,
        child_incarnation: &Incarnation,
        child_name: Option<&str>,
        operation_id: &str,
        created_tab_id: Option<&str>,
        after_start_seeds: &[NewAfterStartSeed],
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
        build_outcome_json: impl FnOnce(&str) -> String,
    ) -> Result<(InstanceRecord, SpawnRelationRecord), PatmatError> {
        self.commit_spawn_child_with_after_start_and_op_state(
            parent_instance_id,
            session_id,
            child_pane_id,
            child_kind,
            child_incarnation,
            child_name,
            operation_id,
            created_tab_id,
            after_start_seeds,
            "completed",
            now_ms,
            new_random,
            build_outcome_json,
        )
    }

    /// Atomically commit a spawned child instance, authoritative `spawn_relations` row, persisted
    /// `after_start_states` seeds, and `operations` Stage 2 `outcome_json` with explicit
    /// `op_state` (`"pending"` when Step 8 `post_start_once` or Stage 3 initial prompt still needs
    /// to run, or `"completed"` for start-only spawns).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_spawn_child_with_after_start_and_op_state(
        &mut self,
        parent_instance_id: &str,
        session_id: &str,
        child_pane_id: &str,
        child_kind: &str,
        child_incarnation: &Incarnation,
        child_name: Option<&str>,
        operation_id: &str,
        created_tab_id: Option<&str>,
        after_start_seeds: &[NewAfterStartSeed],
        op_state: &str,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
        build_outcome_json: impl FnOnce(&str) -> String,
    ) -> Result<(InstanceRecord, SpawnRelationRecord), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("commit_spawn_child tx: {e}"),
                )
            })?;

        // End any stale live instance previously recorded at `(session_id, child_pane_id)` and
        // archive any open managed turns on it as `closed(exited)`.
        let stale_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT instance_id FROM instances WHERE session_id = ?1 AND pane_id = ?2 AND ended_at IS NULL",
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("select stale child pane instance: {e}"),
                    )
                })?;
            let rows = stmt
                .query_map(params![session_id, child_pane_id], |row| row.get(0))
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query stale child pane instance: {e}"),
                    )
                })?;
            rows.collect::<Result<Vec<String>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("read stale child pane instance: {e}"),
                )
            })?
        };
        tx.execute(
            "UPDATE instances SET ended_at = ?1 WHERE session_id = ?2 AND pane_id = ?3 AND ended_at IS NULL",
            params![now_ms, session_id, child_pane_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end stale child pane instance: {e}")))?;
        for stale_id in stale_ids {
            turns::close_open_turns_for_child_in_tx(&tx, self.schema_version, &stale_id, now_ms)?;
            reservations::release_reservation_for_child_in_tx(
                &tx,
                self.schema_version,
                &stale_id,
                now_ms,
            )?;
        }

        let child_instance_id = format_id(IdKind::Instance, new_random());
        tx.execute(
            "INSERT INTO instances (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
            params![
                child_instance_id,
                session_id,
                child_pane_id,
                child_kind,
                child_incarnation.kind,
                child_incarnation.value,
                child_name,
                now_ms,
                now_ms
            ],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert child instance: {e}")))?;

        tx.execute(
            "INSERT INTO spawn_relations (child_instance_id, parent_instance_id, session_id, operation_id, created_tab_id, created_at, ended_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            params![
                child_instance_id,
                parent_instance_id,
                session_id,
                operation_id,
                created_tab_id,
                now_ms
            ],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert spawn_relation: {e}")))?;

        for seed in after_start_seeds {
            after_start::insert_after_start_in_tx(
                &tx,
                &child_instance_id,
                operation_id,
                seed.mode,
                &seed.payload,
                now_ms,
            )?;
        }

        reservations::activate_reservation_in_tx(
            &tx,
            self.schema_version,
            operation_id,
            &child_instance_id,
            child_pane_id,
            now_ms,
        )?;

        let outcome_json = build_outcome_json(&child_instance_id);
        validate_persisted_outcome_json(&outcome_json)?;
        tx.execute(
            "UPDATE operations SET state = ?1, outcome_json = ?2, updated_at = ?3 WHERE operation_id = ?4",
            params![op_state, outcome_json, now_ms, operation_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("update spawn operation stage 2: {e}")))?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit_spawn_child commit: {e}"),
            )
        })?;

        let child_rec = InstanceRecord {
            instance_id: child_instance_id.clone(),
            session_id: session_id.to_string(),
            pane_id: child_pane_id.to_string(),
            kind: child_kind.to_string(),
            incarnation_kind: child_incarnation.kind.clone(),
            incarnation_value: child_incarnation.value.clone(),
            current_name: child_name.map(str::to_string),
            first_seen_at: now_ms,
            last_seen_at: now_ms,
            ended_at: None,
        };
        let rel_rec = SpawnRelationRecord {
            child_instance_id,
            parent_instance_id: parent_instance_id.to_string(),
            session_id: session_id.to_string(),
            operation_id: operation_id.to_string(),
            created_tab_id: created_tab_id.map(str::to_string),
            created_at: now_ms,
            ended_at: None,
        };
        Ok((child_rec, rel_rec))
    }

    /// Atomically commit a newly launched independent Main Agent (`start_agent`, Phase 3 #36):
    /// - Ends any stale live instance previously recorded at `(session_id, pane_id)`.
    /// - Inserts the new live Main Agent `instances` row.
    /// - Strictly DOES NOT insert into `spawn_relations` or `spawn_reservations` (NOT a sub-agent,
    ///   NEVER consumes sub-agent concurrency quota).
    /// - Seeds optional `after_start_states` rows (`post_start_once` / `first_prompt_prefix`).
    /// - Updates the `operations` row (`state = op_state`, `outcome_json`).
    #[allow(clippy::too_many_arguments)]
    pub fn commit_started_main_agent(
        &mut self,
        session_id: &str,
        pane_id: &str,
        kind: &str,
        incarnation: &Incarnation,
        current_name: Option<&str>,
        operation_id: &str,
        after_start_seeds: &[NewAfterStartSeed],
        op_state: &str,
        now_ms: i64,
        new_random: impl FnOnce() -> [u8; 16],
        build_outcome_json: impl FnOnce(&str) -> String,
    ) -> Result<InstanceRecord, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("commit_started_main_agent tx: {e}"),
                )
            })?;

        let stale_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT instance_id FROM instances WHERE session_id = ?1 AND pane_id = ?2 AND ended_at IS NULL",
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("select stale main-agent pane instance: {e}"),
                    )
                })?;
            let rows = stmt
                .query_map(params![session_id, pane_id], |row| row.get(0))
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("query stale main-agent pane instance: {e}"),
                    )
                })?;
            rows.collect::<Result<Vec<String>, _>>().map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("read stale main-agent pane instance: {e}"),
                )
            })?
        };
        tx.execute(
            "UPDATE instances SET ended_at = ?1 WHERE session_id = ?2 AND pane_id = ?3 AND ended_at IS NULL",
            params![now_ms, session_id, pane_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("end stale main-agent pane instance: {e}"),
            )
        })?;
        for stale_id in stale_ids {
            turns::close_open_turns_for_child_in_tx(&tx, self.schema_version, &stale_id, now_ms)?;
            reservations::release_reservation_for_child_in_tx(
                &tx,
                self.schema_version,
                &stale_id,
                now_ms,
            )?;
        }

        let instance_id = format_id(IdKind::Instance, new_random());
        tx.execute(
            "INSERT INTO instances (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
            params![
                instance_id,
                session_id,
                pane_id,
                kind,
                incarnation.kind,
                incarnation.value,
                current_name,
                now_ms,
                now_ms
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("insert started main agent instance: {e}"),
            )
        })?;

        for seed in after_start_seeds {
            after_start::insert_after_start_in_tx(
                &tx,
                &instance_id,
                operation_id,
                seed.mode,
                &seed.payload,
                now_ms,
            )?;
        }

        let outcome_json = build_outcome_json(&instance_id);
        validate_persisted_outcome_json(&outcome_json)?;
        tx.execute(
            "UPDATE operations SET state = ?1, outcome_json = ?2, updated_at = ?3 WHERE operation_id = ?4",
            params![op_state, outcome_json, now_ms, operation_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("update start_agent operation stage 2: {e}"),
            )
        })?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit_started_main_agent commit: {e}"),
            )
        })?;

        Ok(InstanceRecord {
            instance_id,
            session_id: session_id.to_string(),
            pane_id: pane_id.to_string(),
            kind: kind.to_string(),
            incarnation_kind: incarnation.kind.clone(),
            incarnation_value: incarnation.value.clone(),
            current_name: current_name.map(str::to_string),
            first_seen_at: now_ms,
            last_seen_at: now_ms,
            ended_at: None,
        })
    }

    /// Look up the active authoritative parent-child ownership record for `child_instance_id`
    /// (rulings Q24). Returns `None` if this instance was not spawned through the daemon or its
    /// relation has already ended.
    pub fn get_active_spawn_relation(
        &self,
        child_instance_id: &str,
    ) -> Result<Option<SpawnRelationRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT child_instance_id, parent_instance_id, session_id, operation_id, created_tab_id, created_at, ended_at
                 FROM spawn_relations
                 WHERE child_instance_id = ?1 AND ended_at IS NULL",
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
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select spawn_relation: {e}")))
    }

    /// Strictly read-only query returning all currently live sub-agents spawned by
    /// `parent_instance_id` (`spawn_relations.ended_at IS NULL AND instances.ended_at IS NULL`).
    pub fn list_active_child_relations_for_parent(
        &self,
        parent_instance_id: &str,
    ) -> Result<Vec<(SpawnRelationRecord, InstanceRecord)>, PatmatError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT
                    sr.child_instance_id, sr.parent_instance_id, sr.session_id,
                    sr.operation_id, sr.created_tab_id, sr.created_at, sr.ended_at,
                    i.instance_id, i.session_id, i.pane_id, i.kind,
                    i.incarnation_kind, i.incarnation_value, i.current_name,
                    i.first_seen_at, i.last_seen_at, i.ended_at
                 FROM spawn_relations sr
                 JOIN instances i ON i.instance_id = sr.child_instance_id
                 WHERE sr.parent_instance_id = ?1
                   AND sr.ended_at IS NULL
                   AND i.ended_at IS NULL
                 ORDER BY sr.created_at ASC, sr.child_instance_id ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare active child relations query: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![parent_instance_id], |row| {
                let rel = SpawnRelationRecord {
                    child_instance_id: row.get(0)?,
                    parent_instance_id: row.get(1)?,
                    session_id: row.get(2)?,
                    operation_id: row.get(3)?,
                    created_tab_id: row.get(4)?,
                    created_at: row.get(5)?,
                    ended_at: row.get(6)?,
                };
                let inst = InstanceRecord {
                    instance_id: row.get(7)?,
                    session_id: row.get(8)?,
                    pane_id: row.get(9)?,
                    kind: row.get(10)?,
                    incarnation_kind: row.get(11)?,
                    incarnation_value: row.get(12)?,
                    current_name: row.get(13)?,
                    first_seen_at: row.get(14)?,
                    last_seen_at: row.get(15)?,
                    ended_at: row.get(16)?,
                };
                Ok((rel, inst))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query active child relations: {e}"),
                )
            })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode active child relation: {e}"),
                )
            })?);
        }
        Ok(out)
    }

    /// Strictly read-only query returning all active authoritative parent-child relations in
    /// `session_id` (`spawn_relations.ended_at IS NULL AND child.ended_at IS NULL`).
    pub fn list_active_spawn_relations_in_session(
        &self,
        session_id: &str,
    ) -> Result<Vec<(SpawnRelationRecord, InstanceRecord)>, PatmatError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT
                    sr.child_instance_id, sr.parent_instance_id, sr.session_id,
                    sr.operation_id, sr.created_tab_id, sr.created_at, sr.ended_at,
                    i.instance_id, i.session_id, i.pane_id, i.kind,
                    i.incarnation_kind, i.incarnation_value, i.current_name,
                    i.first_seen_at, i.last_seen_at, i.ended_at
                 FROM spawn_relations sr
                 JOIN instances i ON i.instance_id = sr.child_instance_id
                 WHERE sr.session_id = ?1
                   AND sr.ended_at IS NULL
                   AND i.ended_at IS NULL
                 ORDER BY sr.created_at ASC, sr.child_instance_id ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare session spawn relations query: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![session_id], |row| {
                let rel = SpawnRelationRecord {
                    child_instance_id: row.get(0)?,
                    parent_instance_id: row.get(1)?,
                    session_id: row.get(2)?,
                    operation_id: row.get(3)?,
                    created_tab_id: row.get(4)?,
                    created_at: row.get(5)?,
                    ended_at: row.get(6)?,
                };
                let inst = InstanceRecord {
                    instance_id: row.get(7)?,
                    session_id: row.get(8)?,
                    pane_id: row.get(9)?,
                    kind: row.get(10)?,
                    incarnation_kind: row.get(11)?,
                    incarnation_value: row.get(12)?,
                    current_name: row.get(13)?,
                    first_seen_at: row.get(14)?,
                    last_seen_at: row.get(15)?,
                    ended_at: row.get(16)?,
                };
                Ok((rel, inst))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query session spawn relations: {e}"),
                )
            })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode session spawn relation: {e}"),
                )
            })?);
        }
        Ok(out)
    }

    /// Returns true if `parent_instance_id` previously owned a different (now-ended) child
    /// instance on `(session_id, pane_id)`, indicating the pane now holds a replacement
    /// incarnation (`stale_instance`, rulings Q11 & Q24).
    pub fn has_replaced_child_on_pane(
        &self,
        session_id: &str,
        pane_id: &str,
        parent_instance_id: &str,
        current_child_instance_id: &str,
    ) -> Result<bool, PatmatError> {
        let found: Option<String> = self
            .conn
            .query_row(
                "SELECT sr.child_instance_id
                 FROM spawn_relations sr
                 JOIN instances i ON i.instance_id = sr.child_instance_id
                 WHERE sr.session_id = ?1
                   AND i.pane_id = ?2
                   AND sr.parent_instance_id = ?3
                   AND sr.child_instance_id != ?4
                 LIMIT 1",
                params![
                    session_id,
                    pane_id,
                    parent_instance_id,
                    current_child_instance_id
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check replaced child on pane: {e}"),
                )
            })?;
        Ok(found.is_some())
    }

    /// Returns true if an ended (`ended_at IS NOT NULL`) authoritative parent-child ownership
    /// record exists for `(child_instance_id, parent_instance_id, session_id)`.
    ///
    /// Strictly distinguishes "not found" (`Ok(false)`) from database errors (`Err(StoreFailure)`).
    pub fn has_ended_spawn_relation(
        &self,
        child_instance_id: &str,
        parent_instance_id: &str,
        session_id: &str,
    ) -> Result<bool, PatmatError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM spawn_relations
                 WHERE child_instance_id = ?1
                   AND parent_instance_id = ?2
                   AND session_id = ?3
                   AND ended_at IS NOT NULL
                 LIMIT 1",
                params![child_instance_id, parent_instance_id, session_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check ended spawn relation: {e}"),
                )
            })?;
        Ok(found.is_some())
    }

    /// Mark an authoritative parent-child relation and its child instance ended after confirmed
    /// host termination, and complete the `dismiss` operation atomically (rulings Q24 step 8).
    pub fn end_spawn_relation(
        &mut self,
        child_instance_id: &str,
        dismiss_operation_id: &str,
        outcome_json: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        let _archived = self.end_spawn_relation_and_archive_turns(
            child_instance_id,
            dismiss_operation_id,
            outcome_json,
            now_ms,
        )?;
        Ok(())
    }

    /// Atomically persist `instances.current_name` and mark the card operation `completed`
    /// (board #43 Q4; keeps SCHEMA_VERSION=1 without a separate cards table).
    pub fn complete_card_update(
        &mut self,
        operation_id: &str,
        instance_id: &str,
        current_name: &str,
        outcome_json: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        validate_persisted_outcome_json(outcome_json)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("complete_card tx: {e}")))?;
        let inst_rows = tx
            .execute(
                "UPDATE instances SET current_name = ?1, last_seen_at = ?2 WHERE instance_id = ?3",
                params![current_name, now_ms, instance_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update instance name: {e}"),
                )
            })?;
        if inst_rows != 1 {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("expected 1 instance row for {instance_id}, updated {inst_rows}"),
            ));
        }
        let op_rows = tx
            .execute(
                "UPDATE operations SET state = 'completed', outcome_json = ?1, updated_at = ?2 WHERE operation_id = ?3",
                params![outcome_json, now_ms, operation_id],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("complete card op: {e}")))?;
        if op_rows != 1 {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("expected 1 operation row for {operation_id}, updated {op_rows}"),
            ));
        }
        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit card update: {e}")))?;
        Ok(())
    }

    /// Atomically commit a Main-Agent-only safe rename (`rename_agent`, Phase 3 #36) inside one
    /// `BEGIN IMMEDIATE` transaction:
    /// - Re-verifies desktop client/connection validity (if desktop caller).
    /// - Re-verifies target instance is still live (`ended_at IS NULL`) with exact 5-field identity.
    /// - Re-verifies target is NOT a sub-agent (active `spawn_relations` or `spawn_reservations`).
    /// - Updates ONLY `instances.current_name` and pending `delivery_queue` display metadata,
    ///   strictly preserving `instance_id`, `spawn_relations`, `delivery_queue` IDs/order, `asks`,
    ///   and `replies`, and NEVER mutating `long_term_cards`.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_manage_rename_agent(
        &mut self,
        operation_id: &str,
        instance_id: &str,
        expected_session_id: &str,
        expected_pane_id: &str,
        expected_kind: &str,
        expected_incarnation_kind: &str,
        expected_incarnation_value: &str,
        new_full_name: &str,
        new_address: &str,
        desktop_check: Option<&DesktopAdmissionCheck<'_>>,
        now_ms: i64,
        build_outcome_json: impl FnOnce(RenamePreservedCounts) -> String,
    ) -> Result<RenamePreservedCounts, PatmatError> {
        self.complete_manage_rename_agent_inner(
            operation_id,
            instance_id,
            expected_session_id,
            expected_pane_id,
            expected_kind,
            expected_incarnation_kind,
            expected_incarnation_value,
            new_full_name,
            new_address,
            desktop_check,
            now_ms,
            build_outcome_json,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )
    }

    /// Test-only commit-fault entry point simulating SQLite commit failure AFTER host card rename
    /// succeeded (FIX-07.2).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn complete_manage_rename_agent_commit_fault(
        &mut self,
        operation_id: &str,
        instance_id: &str,
        expected_session_id: &str,
        expected_pane_id: &str,
        expected_kind: &str,
        expected_incarnation_kind: &str,
        expected_incarnation_value: &str,
        new_full_name: &str,
        new_address: &str,
        desktop_check: Option<&DesktopAdmissionCheck<'_>>,
        now_ms: i64,
        build_outcome_json: impl FnOnce(RenamePreservedCounts) -> String,
    ) -> Result<RenamePreservedCounts, PatmatError> {
        self.complete_manage_rename_agent_inner(
            operation_id,
            instance_id,
            expected_session_id,
            expected_pane_id,
            expected_kind,
            expected_incarnation_kind,
            expected_incarnation_value,
            new_full_name,
            new_address,
            desktop_check,
            now_ms,
            build_outcome_json,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_manage_rename_agent_inner(
        &mut self,
        operation_id: &str,
        instance_id: &str,
        expected_session_id: &str,
        expected_pane_id: &str,
        expected_kind: &str,
        expected_incarnation_kind: &str,
        expected_incarnation_value: &str,
        new_full_name: &str,
        new_address: &str,
        desktop_check: Option<&DesktopAdmissionCheck<'_>>,
        now_ms: i64,
        build_outcome_json: impl FnOnce(RenamePreservedCounts) -> String,
        #[cfg(any(test, feature = "test-support"))] inject_commit_fault: bool,
    ) -> Result<RenamePreservedCounts, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("complete_manage_rename_agent tx: {e}"),
                )
            })?;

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
                        format!("verify desktop client in rename_agent: {e}"),
                    )
                })?;
            let Some((cred_hash, paired_at, revoked_at)) = client_row else {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("desktop client {} is no longer paired.", chk.client_id),
                )
                .with_stage("auth"));
            };
            if revoked_at.is_some()
                || paired_at != chk.expected_paired_at
                || !constant_time_eq(&cred_hash, chk.expected_credential_hash)
            {
                return Err(PatmatError::new(
                    ErrorCode::CredentialRevoked,
                    format!(
                        "desktop client {} was revoked before rename_agent completed.",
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
                        format!("verify desktop connection in rename_agent: {e}"),
                    )
                })?;
            if !matches!(conn_row, Some((cid, None)) if cid == chk.client_id) {
                return Err(PatmatError::new(
                    ErrorCode::CredentialRevoked,
                    "management connection was disconnected or revoked before rename_agent completed.",
                )
                .with_stage("auth"));
            }
        }

        type StoredInstRow = (String, String, String, String, String, Option<i64>);
        let stored: Option<StoredInstRow> = tx
            .query_row(
                "SELECT session_id, pane_id, kind, incarnation_kind, incarnation_value, ended_at
                 FROM instances WHERE instance_id = ?1",
                params![instance_id],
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
                    format!("load target instance in rename_agent: {e}"),
                )
            })?;
        match stored {
            Some((sess_id, pane_id, kind, inc_kind, inc_val, None))
                if sess_id == expected_session_id
                    && pane_id == expected_pane_id
                    && kind == expected_kind
                    && inc_kind == expected_incarnation_kind
                    && inc_val == expected_incarnation_value => {}
            _ => {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "target instance {instance_id} is no longer live or its identity changed; rename_agent refused."
                    ),
                )
                .with_stage("identity"));
            }
        }

        if cards::is_sub_agent_in_tx(
            &tx,
            self.schema_version,
            instance_id,
            expected_session_id,
            expected_pane_id,
        )? {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                "rename_agent is only permitted for Main Agents; sub-agent renaming is forbidden.",
            )
            .with_stage("auth")
            .with_target(instance_id));
        }

        let inst_rows = tx
            .execute(
                "UPDATE instances SET current_name = ?1, last_seen_at = ?2 WHERE instance_id = ?3",
                params![new_full_name, now_ms, instance_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update renamed instance current_name: {e}"),
                )
            })?;
        if inst_rows != 1 {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("expected 1 instance row for {instance_id}, updated {inst_rows}"),
            ));
        }

        if self.schema_version >= 3 {
            tx.execute(
                "UPDATE delivery_queue
                 SET target_address = ?1, target_display = ?2, updated_at = ?3
                 WHERE target_instance_id = ?4 AND state IN ('queued', 'sending')",
                params![new_address, new_full_name, now_ms, instance_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("refresh pending queue display after rename: {e}"),
                )
            })?;
        }

        let preserved_child_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM spawn_relations WHERE parent_instance_id = ?1 AND ended_at IS NULL",
                params![instance_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("count active child relations on rename: {e}"),
                )
            })?;

        let preserved_pending_queue_count: i64 = if self.schema_version >= 3 {
            tx.query_row(
                "SELECT COUNT(*) FROM delivery_queue WHERE target_instance_id = ?1 AND state IN ('queued', 'sending')",
                params![instance_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("count pending queue items on rename: {e}"),
                )
            })?
        } else {
            0
        };

        let preserved_open_ask_count: i64 = tx
            .query_row(
                "SELECT COUNT(*)
                 FROM asks a
                 LEFT JOIN replies r ON r.ask_id = a.id
                 WHERE (a.to_instance_id = ?1 OR (a.from_type = 'agent' AND a.from_id = ?1))
                   AND r.ask_id IS NULL
                   AND a.expires_at > ?2",
                params![instance_id, now_ms],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("count open asks on rename: {e}"),
                )
            })?;

        let counts = RenamePreservedCounts {
            preserved_child_count: preserved_child_count.max(0) as usize,
            preserved_pending_queue_count: preserved_pending_queue_count.max(0) as usize,
            preserved_open_ask_count: preserved_open_ask_count.max(0) as usize,
        };
        let outcome_json = build_outcome_json(counts);
        validate_persisted_outcome_json(&outcome_json)?;
        let op_rows = tx
            .execute(
                "UPDATE operations SET state = 'completed', outcome_json = ?1, updated_at = ?2 WHERE operation_id = ?3",
                params![outcome_json, now_ms, operation_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("complete rename_agent op: {e}"),
                )
            })?;
        if op_rows != 1 {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("expected 1 operation row for {operation_id}, updated {op_rows}"),
            ));
        }

        #[cfg(any(test, feature = "test-support"))]
        if inject_commit_fault {
            tx.execute_batch(
                "PRAGMA defer_foreign_keys = ON;
                 INSERT INTO management_connections (
                     connection_id, client_id, conversation_id, connected_at, disconnected_at
                 ) VALUES (
                     'c_fault_inject_rename_commit', '__patmat_nonexistent_fault_client__', NULL, 0, NULL
                 );",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("inject rename commit fault: {e}"),
                )
            })?;
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit complete_manage_rename_agent: {e}"),
            )
        })?;
        Ok(counts)
    }

    /// Transaction A for one-way `tell` notices (rulings Q8, Q10, Q14):
    /// - Reserves `operation_id` (handling replay / `operation_conflict`).
    /// - Allocates a unique Q14 message ID (retrying up to 3 times on collision; `id_generation_failed` on exhaustion).
    /// - Inserts into `notices` (7-day retention, body discarded per Q10) and `deliveries` (`state='queued'`).
    /// - NEVER inserts into `asks`.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_notice(
        &mut self,
        operation_id: &str,
        principal_id: &str,
        canonical_args: &[u8],
        from_instance_id: &str,
        to_instance_id: &str,
        id_prefix: &str,
        now_ms: i64,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
    ) -> Result<NoticeAdmission, PatmatError> {
        match self.admit_notice_inner(
            operation_id,
            principal_id,
            canonical_args,
            from_instance_id,
            to_instance_id,
            id_prefix,
            now_ms,
            None,
            PendingSlotPolicy::default(),
            None,
            next_random,
            |_| Ok((String::new(), String::new())),
            #[cfg(any(test, feature = "test-support"))]
            false,
        )? {
            QueuedNoticeAdmission::Admitted { message_id, .. } => {
                Ok(NoticeAdmission::Admitted { message_id })
            }
            QueuedNoticeAdmission::Replay {
                state,
                request_id,
                outcome_json,
            } => Ok(NoticeAdmission::Replay {
                state,
                request_id,
                outcome_json,
            }),
            QueuedNoticeAdmission::PendingSlotOccupied(_) => {
                unreachable!("PendingSlotPolicy::default() never returns PendingSlotOccupied")
            }
        }
    }

    /// Transaction A for one-way `tell` notices with atomic v3 `delivery_queue` persistence
    /// (Issue #39 AC1): persists `operations`, `notices`, `deliveries(queued)`, AND
    /// `delivery_queue(queued)` in one `BEGIN IMMEDIATE` transaction before reporting acceptance.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_notice_with_queue(
        &mut self,
        operation_id: &str,
        principal_id: &str,
        canonical_args: &[u8],
        from_instance_id: &str,
        to_instance_id: &str,
        id_prefix: &str,
        now_ms: i64,
        queue_meta: &QueueEnqueueMeta<'_>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<NoticeAdmission, PatmatError> {
        match self.admit_notice_inner(
            operation_id,
            principal_id,
            canonical_args,
            from_instance_id,
            to_instance_id,
            id_prefix,
            now_ms,
            Some(queue_meta),
            PendingSlotPolicy::default(),
            None,
            next_random,
            render_envelope,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )? {
            QueuedNoticeAdmission::Admitted { message_id, .. } => {
                Ok(NoticeAdmission::Admitted { message_id })
            }
            QueuedNoticeAdmission::Replay {
                state,
                request_id,
                outcome_json,
            } => Ok(NoticeAdmission::Replay {
                state,
                request_id,
                outcome_json,
            }),
            QueuedNoticeAdmission::PendingSlotOccupied(_) => {
                unreachable!("PendingSlotPolicy::default() never returns PendingSlotOccupied")
            }
        }
    }

    /// Transaction A for one-way `tell` notices with atomic v3 `delivery_queue` persistence AND
    /// ordinary single-pending-slot deduplication / atomic replacement (Issue #40 AC1/AC2).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_notice_with_slot(
        &mut self,
        operation_id: &str,
        principal_id: &str,
        canonical_args: &[u8],
        from_instance_id: &str,
        to_instance_id: &str,
        id_prefix: &str,
        now_ms: i64,
        queue_meta: &QueueEnqueueMeta<'_>,
        slot_policy: PendingSlotPolicy<'_>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<QueuedNoticeAdmission, PatmatError> {
        self.admit_notice_inner(
            operation_id,
            principal_id,
            canonical_args,
            from_instance_id,
            to_instance_id,
            id_prefix,
            now_ms,
            Some(queue_meta),
            slot_policy,
            None,
            next_random,
            render_envelope,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )
    }

    /// Test-only fault-injection entry point triggering a real SQLite deferred-FK `COMMIT` failure
    /// during queued `tell` admission / slot replacement (#40 AC4).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn admit_notice_with_slot_commit_fault(
        &mut self,
        operation_id: &str,
        principal_id: &str,
        canonical_args: &[u8],
        from_instance_id: &str,
        to_instance_id: &str,
        id_prefix: &str,
        now_ms: i64,
        queue_meta: &QueueEnqueueMeta<'_>,
        slot_policy: PendingSlotPolicy<'_>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<QueuedNoticeAdmission, PatmatError> {
        self.admit_notice_inner(
            operation_id,
            principal_id,
            canonical_args,
            from_instance_id,
            to_instance_id,
            id_prefix,
            now_ms,
            Some(queue_meta),
            slot_policy,
            None,
            next_random,
            render_envelope,
            true,
        )
    }

    /// Durable Transaction A for a queued `tell` notice, also persisting `pending_raw_body`
    /// on schema v7+ so pending-slot replacement previews restore exact original text without
    /// lossy envelope unescaping (P10 / FIX-15; cleared to NULL on terminal state).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_notice_with_slot_and_raw_body(
        &mut self,
        operation_id: &str,
        principal_id: &str,
        canonical_args: &[u8],
        from_instance_id: &str,
        to_instance_id: &str,
        id_prefix: &str,
        now_ms: i64,
        queue_meta: &QueueEnqueueMeta<'_>,
        slot_policy: PendingSlotPolicy<'_>,
        pending_raw_body: Option<&str>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<QueuedNoticeAdmission, PatmatError> {
        self.admit_notice_inner(
            operation_id,
            principal_id,
            canonical_args,
            from_instance_id,
            to_instance_id,
            id_prefix,
            now_ms,
            Some(queue_meta),
            slot_policy,
            pending_raw_body,
            next_random,
            render_envelope,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_notice_inner(
        &mut self,
        operation_id: &str,
        principal_id: &str,
        canonical_args: &[u8],
        from_instance_id: &str,
        to_instance_id: &str,
        id_prefix: &str,
        now_ms: i64,
        queue_meta: Option<&QueueEnqueueMeta<'_>>,
        slot_policy: PendingSlotPolicy<'_>,
        pending_raw_body: Option<&str>,
        mut next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
        #[cfg(any(test, feature = "test-support"))] inject_commit_fault: bool,
    ) -> Result<QueuedNoticeAdmission, PatmatError> {
        let digest = sha256_hex(canonical_args);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("admit_notice tx: {e}")))?;

        struct OpRow {
            principal_id: String,
            method: String,
            args_sha256: String,
            state: String,
            request_id: Option<String>,
            outcome_json: Option<String>,
        }
        let existing: Option<OpRow> = tx
            .query_row(
                "SELECT principal_id, method, args_sha256, state, request_id, outcome_json
                 FROM operations WHERE operation_id = ?1",
                params![operation_id],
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
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select notice op: {e}")))?;

        if let Some(row) = existing {
            if row.principal_id == principal_id && row.method == "tell" && row.args_sha256 == digest
            {
                return Ok(QueuedNoticeAdmission::Replay {
                    state: row.state,
                    request_id: row.request_id,
                    outcome_json: row.outcome_json,
                });
            }
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!("operation_id {operation_id} was already used for a different request"),
            )
            .with_stage("admission"));
        }

        // ADR 0006: enforce single-layer sub-agent isolation atomically before admitting a notice.
        turns::enforce_notice_isolation_in_tx(
            &tx,
            self.schema_version,
            from_instance_id,
            to_instance_id,
        )?;

        // Issue #40 AC1/AC2: check ordinary shared pending slot across `ask` and `tell`.
        let mut replace_old: Option<DeliveryQueueItem> = None;
        if let Some(meta) = queue_meta {
            if slot_policy.enforce_ordinary_slot
                && patmat_core::queue::is_ordinary_shared_slot_item(
                    meta.from_type,
                    meta.origin_class,
                    meta.message_kind,
                )
            {
                let is_parent_target: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM spawn_relations WHERE child_instance_id = ?1 AND parent_instance_id = ?2 AND ended_at IS NULL)",
                        params![to_instance_id, from_instance_id],
                        |r| r.get(0),
                    )
                    .unwrap_or(false);
                match queue::check_and_prepare_ordinary_slot_in_tx(
                    &tx,
                    self.schema_version,
                    meta.from_id,
                    meta.target_instance_id,
                    meta.target_address,
                    meta.target_host,
                    slot_policy,
                    is_parent_target,
                    now_ms,
                )? {
                    queue::OrdinarySlotCheck::Proceed => {}
                    queue::OrdinarySlotCheck::Occupied(slot) => {
                        return Ok(QueuedNoticeAdmission::PendingSlotOccupied(Box::new(slot)));
                    }
                    queue::OrdinarySlotCheck::Replace(old) => {
                        replace_old = Some(*old);
                    }
                }
            }
        }

        // Q14: allocate unique message ID in the shared deliveries namespace (up to 3 retries).
        let mut allocated: Option<String> = None;
        for _ in 0..3 {
            let bytes = next_random().map_err(|e| {
                PatmatError::new(ErrorCode::IdGenerationFailed, e.message).with_stage("admission")
            })?;
            let cand = format_message_id(id_prefix, bytes);
            let taken: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM deliveries WHERE message_id = ?1 UNION ALL SELECT 1 FROM notices WHERE id = ?1)",
                    params![cand],
                    |row| row.get(0),
                )
                .map_err(|e| {
                    store_err(ErrorCode::StoreFailure, format!("check message_id uniqueness: {e}"))
                })?;
            if !taken {
                allocated = Some(cand);
                break;
            }
        }
        let Some(message_id) = allocated else {
            return Err(PatmatError::new(
                ErrorCode::IdGenerationFailed,
                "failed to allocate a unique notice id after 3 attempts",
            )
            .with_stage("admission"));
        };

        let mut replaced_id: Option<String> = None;
        if let Some(old_item) = replace_old {
            let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
            queue::mark_queue_item_replaced_in_tx(
                &tx,
                self.schema_version,
                &old_item,
                &message_id,
                answered_ms,
                now_ms,
            )?;
            replaced_id = Some(old_item.message_id);
        }

        tx.execute(
            "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES (?1, ?2, 'tell', ?3, 'pending', ?4, NULL, ?5, ?5)",
            params![operation_id, principal_id, digest, message_id, now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert notice op: {e}")))?;

        let notice_ms = retention_days_to_ms(self.retention.notice_days);
        let expires_at = now_ms.saturating_add(notice_ms);
        tx.execute(
            "INSERT INTO notices (id, operation_id, from_instance_id, to_instance_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                message_id,
                operation_id,
                from_instance_id,
                to_instance_id,
                now_ms,
                expires_at
            ],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert notice: {e}")))?;

        tx.execute(
            "INSERT INTO deliveries (message_id, operation_id, message_kind, target_instance_id, state, host_code, evidence_json, started_at, finished_at)
             VALUES (?1, ?2, 'tell', ?3, 'queued', NULL, NULL, NULL, NULL)",
            params![message_id, operation_id, to_instance_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert delivery: {e}")))?;

        if let Some(meta) = queue_meta {
            let (input_marker, rendered_envelope) = render_envelope(&message_id)?;
            queue::insert_queue_item_with_raw_body_in_tx(
                &tx,
                self.schema_version,
                &message_id,
                operation_id,
                meta,
                &input_marker,
                &rendered_envelope,
                pending_raw_body,
                now_ms,
            )?;
        }

        #[cfg(any(test, feature = "test-support"))]
        if inject_commit_fault {
            tx.execute_batch(
                "PRAGMA defer_foreign_keys = ON;
                 INSERT INTO management_connections (
                     connection_id, client_id, conversation_id, connected_at, disconnected_at
                 ) VALUES (
                     'c_fault_inject_tell_slot_commit', '__patmat_nonexistent_fault_client__', NULL, 0, NULL
                 );",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("inject notice commit fault: {e}"),
                )
            })?;
        }

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit admit_notice: {e}")))?;

        Ok(QueuedNoticeAdmission::Admitted {
            message_id,
            replaced_id,
        })
    }

    /// Transaction B: conditionally claim `deliveries.state = 'sending'` before invoking the host
    /// (rulings Q8). Returns `false` if another worker or restart already claimed/finished it.
    pub fn claim_delivery_sending(
        &mut self,
        message_id: &str,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("claim_delivery tx: {e}")))?;
        let changed = tx
            .execute(
                "UPDATE deliveries SET state = 'sending', started_at = ?1 WHERE message_id = ?2 AND state = 'queued'",
                params![now_ms, message_id],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("claim_delivery update: {e}")))?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("claim_delivery commit: {e}"),
            )
        })?;
        Ok(changed == 1)
    }

    /// Transaction C: persist the observed delivery evidence and finish the operation record
    /// (rulings Q8, Q17).
    #[allow(clippy::too_many_arguments)]
    pub fn record_delivery_outcome(
        &mut self,
        message_id: &str,
        operation_id: &str,
        delivery_state: DeliveryState,
        host_code: Option<&str>,
        evidence_json: &str,
        op_state: &str,
        outcome_json: Option<&str>,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        validate_persisted_evidence_json(evidence_json)?;
        if let Some(raw) = outcome_json {
            validate_persisted_outcome_json(raw)?;
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("record_delivery tx: {e}")))?;
        tx.execute(
            "UPDATE deliveries SET state = ?1, host_code = ?2, evidence_json = ?3, finished_at = ?4 WHERE message_id = ?5",
            params![delivery_state.as_str(), host_code, evidence_json, now_ms, message_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("update delivery: {e}")))?;
        tx.execute(
            "UPDATE operations SET state = ?1, request_id = ?2, outcome_json = ?3, updated_at = ?4 WHERE operation_id = ?5",
            params![op_state, message_id, outcome_json, now_ms, operation_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("update delivery op: {e}")))?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit record_delivery: {e}"),
            )
        })?;
        Ok(())
    }

    /// Transaction A for persistent `ask` requests (rulings Q8, Q10, Q14, Q19 & board #61):
    /// - Reserves `operation_id` (handling exact replay and `operation_conflict`).
    /// - Allocates a unique Q14 ask ID across `deliveries`/`asks`/`notices`/`expired_tombstones`
    ///   (retrying up to 3 times on collision; `id_generation_failed` on exhaustion).
    /// - Persists `asks` (unescaped subject, normalized body, 90-day open retention,
    ///   `execution = 'unknown'`, `acceptance = 'unverified'`) and `deliveries(state = 'queued')`.
    pub fn admit_ask(
        &mut self,
        req: &NewAskParams<'_>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
    ) -> Result<AskAdmission, PatmatError> {
        Self::unwrap_non_slot_ask_admission(self.admit_ask_inner(
            req,
            "ask",
            None,
            None,
            PendingSlotPolicy::default(),
            None,
            next_random,
            |_| Ok((String::new(), String::new())),
            #[cfg(any(test, feature = "test-support"))]
            false,
        )?)
    }

    /// Transaction A for persistent `ask` requests with atomic v3 `delivery_queue` persistence
    /// (Issue #39 AC1): atomically writes `operations`, `asks`, `deliveries(queued)`, optional
    /// `managed_turns`, and `delivery_queue(queued)` before acceptance is reported.
    pub fn admit_ask_with_queue(
        &mut self,
        req: &NewAskParams<'_>,
        queue_meta: &QueueEnqueueMeta<'_>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<AskAdmission, PatmatError> {
        Self::unwrap_non_slot_ask_admission(self.admit_ask_inner(
            req,
            "ask",
            None,
            Some(queue_meta),
            PendingSlotPolicy::default(),
            None,
            next_random,
            render_envelope,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )?)
    }

    /// Transaction A for persistent `ask` requests with atomic v3 `delivery_queue` AND v4
    /// `task_results_meta` persistence (Issue #43).
    pub fn admit_ask_with_meta_and_queue(
        &mut self,
        req: &NewAskParams<'_>,
        queue_meta: Option<&QueueEnqueueMeta<'_>>,
        task_meta: Option<&NewTaskMetaParams<'_>>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<AskAdmission, PatmatError> {
        Self::unwrap_non_slot_ask_admission(self.admit_ask_inner(
            req,
            "ask",
            None,
            queue_meta,
            PendingSlotPolicy::default(),
            task_meta,
            next_random,
            render_envelope,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )?)
    }

    /// Transaction A for persistent `ask` requests with atomic v3 `delivery_queue` persistence AND
    /// ordinary single-pending-slot deduplication / atomic replacement (Issue #40 AC1/AC2).
    pub fn admit_ask_with_slot(
        &mut self,
        req: &NewAskParams<'_>,
        queue_meta: &QueueEnqueueMeta<'_>,
        slot_policy: PendingSlotPolicy<'_>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<QueuedAskAdmission, PatmatError> {
        self.admit_ask_inner(
            req,
            "ask",
            None,
            Some(queue_meta),
            slot_policy,
            None,
            next_random,
            render_envelope,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )
    }

    /// Transaction A for persistent `ask` requests combining ordinary single-pending-slot
    /// deduplication/replacement (#40) with v4 `task_results_meta` persistence (#43).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_ask_with_slot_and_meta(
        &mut self,
        req: &NewAskParams<'_>,
        queue_meta: &QueueEnqueueMeta<'_>,
        slot_policy: PendingSlotPolicy<'_>,
        task_meta: Option<&NewTaskMetaParams<'_>>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<QueuedAskAdmission, PatmatError> {
        self.admit_ask_inner(
            req,
            "ask",
            None,
            Some(queue_meta),
            slot_policy,
            task_meta,
            next_random,
            render_envelope,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )
    }

    /// Test-only fault-injection entry point triggering a real SQLite deferred-FK `COMMIT` failure
    /// during queued `ask` admission / slot replacement (#40 AC4).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn admit_ask_with_slot_commit_fault(
        &mut self,
        req: &NewAskParams<'_>,
        queue_meta: &QueueEnqueueMeta<'_>,
        slot_policy: PendingSlotPolicy<'_>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<QueuedAskAdmission, PatmatError> {
        self.admit_ask_inner(
            req,
            "ask",
            None,
            Some(queue_meta),
            slot_policy,
            None,
            next_random,
            render_envelope,
            true,
        )
    }

    /// Test-only fault-injection entry point combining slot replacement + v4 `task_results_meta`
    /// with a real SQLite deferred-FK `COMMIT` failure (#40 AC4 + #43).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn admit_ask_with_slot_and_meta_commit_fault(
        &mut self,
        req: &NewAskParams<'_>,
        queue_meta: &QueueEnqueueMeta<'_>,
        slot_policy: PendingSlotPolicy<'_>,
        task_meta: Option<&NewTaskMetaParams<'_>>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<QueuedAskAdmission, PatmatError> {
        self.admit_ask_inner(
            req,
            "ask",
            None,
            Some(queue_meta),
            slot_policy,
            task_meta,
            next_random,
            render_envelope,
            true,
        )
    }

    fn unwrap_non_slot_ask_admission(adm: QueuedAskAdmission) -> Result<AskAdmission, PatmatError> {
        match adm {
            QueuedAskAdmission::Admitted { ask_id, .. } => Ok(AskAdmission::Admitted { ask_id }),
            QueuedAskAdmission::Replay {
                state,
                request_id,
                outcome_json,
            } => Ok(AskAdmission::Replay {
                state,
                request_id,
                outcome_json,
            }),
            QueuedAskAdmission::PendingSlotOccupied(_) => {
                unreachable!("PendingSlotPolicy::default() never returns PendingSlotOccupied")
            }
        }
    }

    /// Transaction A for management `ask_agent` requests (F7): executes the same atomic admission
    /// transaction as [`Store::admit_ask`], AND when `desktop_check` is `Some`, atomically
    /// re-verifies inside the `IMMEDIATE` transaction that the desktop pairing generation
    /// (`revoked_at IS NULL`, matching `paired_at` and `credential_hash`) AND the active
    /// `management_connections` row (`client_id` match, `disconnected_at IS NULL`) are still valid
    /// before admitting any unpersisted ask.
    pub fn admit_management_ask(
        &mut self,
        req: &NewAskParams<'_>,
        desktop_check: Option<&DesktopAdmissionCheck<'_>>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
    ) -> Result<AskAdmission, PatmatError> {
        Self::unwrap_non_slot_ask_admission(self.admit_ask_inner(
            req,
            "ask",
            desktop_check,
            None,
            PendingSlotPolicy::default(),
            None,
            next_random,
            |_| Ok((String::new(), String::new())),
            #[cfg(any(test, feature = "test-support"))]
            false,
        )?)
    }

    /// Transaction A for management `ask_agent` requests with atomic v3 `delivery_queue`
    /// persistence (Issue #39 AC1 + F7).
    pub fn admit_management_ask_with_queue(
        &mut self,
        req: &NewAskParams<'_>,
        desktop_check: Option<&DesktopAdmissionCheck<'_>>,
        queue_meta: &QueueEnqueueMeta<'_>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<AskAdmission, PatmatError> {
        match self.admit_ask_inner(
            req,
            "ask",
            desktop_check,
            Some(queue_meta),
            PendingSlotPolicy::default(),
            None,
            next_random,
            render_envelope,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )? {
            QueuedAskAdmission::Admitted { ask_id, .. } => Ok(AskAdmission::Admitted { ask_id }),
            QueuedAskAdmission::Replay {
                state,
                request_id,
                outcome_json,
            } => Ok(AskAdmission::Replay {
                state,
                request_id,
                outcome_json,
            }),
            QueuedAskAdmission::PendingSlotOccupied(_) => {
                unreachable!("PendingSlotPolicy::default() never returns PendingSlotOccupied")
            }
        }
    }

    /// Transaction A for management `ask_agent` or `send_message` targeting a Main Agent with
    /// atomic v3 `delivery_queue` + v4 `task_results_meta` persistence and F7 desktop re-check (#43).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_management_task_with_queue(
        &mut self,
        req: &NewAskParams<'_>,
        op_method: &str,
        desktop_check: Option<&DesktopAdmissionCheck<'_>>,
        queue_meta: &QueueEnqueueMeta<'_>,
        task_meta: Option<&NewTaskMetaParams<'_>>,
        next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
    ) -> Result<AskAdmission, PatmatError> {
        Self::unwrap_non_slot_ask_admission(self.admit_ask_inner(
            req,
            op_method,
            desktop_check,
            Some(queue_meta),
            PendingSlotPolicy::default(),
            task_meta,
            next_random,
            render_envelope,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )?)
    }

    /// Narrow protected atomic admission + claim transaction for `start_agent` Branch B
    /// (`herdr` `codex` `CreatedIdentityPending`, FIX-09 / SPEC-6).
    ///
    /// Executes strictly inside ONE `BEGIN IMMEDIATE` transaction:
    /// 1. Checks `operations` replay/conflict for `req.operation_id`.
    /// 2. Verifies target is STILL the exact same live started Main Agent instance
    ///    (`ended_at IS NULL`, exact 5-field identity match, not a sub-agent).
    /// 3. Verifies NO existing `target_queue_states` pause, NO earlier queued/sending item,
    ///    and NO unresolved `delivery_unknown` item on this target.
    /// 4. Verifies pairing generation is NOT revoked (`check_management_auth_active_in_tx`,
    ///    intentionally ignoring mere client disconnect).
    /// 5. Atomically inspects & allocates any pending `first_prompt_prefix` and renders the
    ///    composed envelope (rolling back cleanly on render/prefix failure).
    /// 6. Inserts `operations`, `asks`, `deliveries(state='sending')`,
    ///    `delivery_queue(state='sending', claim_state='claimed')`, `task_results_meta`, links
    ///    `start_operation_id`, and marks `first_prompt_prefix` `'sending'` so normal queue
    ///    workers cannot steal the turn-1 bootstrap item while crash recovery and
    ///    `resolve_delivery` have full durable queue visibility from the moment of claim.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_and_claim_pre_turn1_management_first_prompt(
        &mut self,
        req: &NewAskParams<'_>,
        op_method: &str,
        start_operation_id: Option<&str>,
        expected_target_kind: &str,
        expected_incarnation_kind: &str,
        expected_incarnation_value: &str,
        queue_meta: &QueueEnqueueMeta<'_>,
        task_meta: Option<&NewTaskMetaParams<'_>>,
        mut next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str, Option<&str>) -> Result<(String, String), PatmatError>,
    ) -> Result<PreTurn1FirstPromptClaim, PatmatError> {
        if self.schema_version < 3 {
            return Err(store_err(
                ErrorCode::StoreFailure,
                "pre-turn-1 first prompt claim requires schema v3+",
            ));
        }
        if req.from_type != "management"
            || queue_meta.origin_class != patmat_core::queue::QueueOriginClass::Management
            || queue_meta.target_instance_id != req.to_instance_id
        {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "pre-turn-1 claimed admission is restricted to management tasks targeting the started instance",
            )
            .with_stage("admission"));
        }

        let digest = sha256_hex(req.canonical_args);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("admit_and_claim_pre_turn1 tx: {e}"),
                )
            })?;

        // 1. Replay / conflict check on `req.operation_id`.
        type OpRow = (
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
        );
        let existing: Option<OpRow> = tx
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
                    format!("select pre-turn-1 op: {e}"),
                )
            })?;
        if let Some((pid, method, sha, state, request_id, outcome_json)) = existing {
            if pid == req.principal_id && method == op_method && sha == digest {
                return Ok(PreTurn1FirstPromptClaim::Replay {
                    state,
                    request_id,
                    outcome_json,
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

        // 2. Verify target is STILL the exact same live started Main Agent instance.
        type StoredInstRow = (String, String, String, String, String, Option<i64>);
        let stored: Option<StoredInstRow> = tx
            .query_row(
                "SELECT session_id, pane_id, kind, incarnation_kind, incarnation_value, ended_at
                 FROM instances WHERE instance_id = ?1",
                params![req.to_instance_id],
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
                    format!("verify started instance in pre-turn-1 claim: {e}"),
                )
            })?;
        match stored {
            Some((sess_id, pane_id, kind, inc_kind, inc_val, None))
                if sess_id == req.to_session_id
                    && pane_id == req.to_pane_id
                    && kind == expected_target_kind
                    && inc_kind == expected_incarnation_kind
                    && inc_val == expected_incarnation_value => {}
            _ => {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "started target instance {} is no longer live or its identity changed; pre-turn-1 first prompt refused.",
                        req.to_instance_id
                    ),
                )
                .with_stage("admission")
                .with_target(req.to_address));
            }
        }
        if cards::is_sub_agent_in_tx(
            &tx,
            self.schema_version,
            req.to_instance_id,
            req.to_session_id,
            req.to_pane_id,
        )? {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                "pre-turn-1 Main Agent first prompt path cannot target a sub-agent.",
            )
            .with_stage("admission")
            .with_target(req.to_address));
        }

        // 3. Verify NO existing target pause, NO earlier queued/sending item, and NO unresolved
        //    `delivery_unknown` item on this target.
        if let Some(tqs) =
            queue::load_target_queue_state_in_conn(&tx, self.schema_version, req.to_instance_id)?
        {
            if let Some(reason) = tqs.paused_reason {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "target {} queue is already paused ({reason}); refusing pre-turn-1 first prompt.",
                        req.to_address
                    ),
                )
                .with_stage("admission")
                .with_target(req.to_address));
            }
        }
        let active_queue_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM delivery_queue
                 WHERE target_instance_id = ?1 AND state IN ('queued', 'sending')",
                params![req.to_instance_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check earlier queued items in pre-turn-1 claim: {e}"),
                )
            })?;
        if active_queue_count > 0 {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "target {} already has {active_queue_count} queued/sending item(s); refusing pre-turn-1 direct claim.",
                    req.to_address
                ),
            )
            .with_stage("admission")
            .with_target(req.to_address));
        }
        if self.schema_version >= 5 {
            let unresolved_unknown: i64 = tx
                .query_row(
                    "SELECT COUNT(*)
                     FROM delivery_queue dq
                     LEFT JOIN delivery_resolutions dr ON dr.message_id = dq.message_id
                     WHERE dq.target_instance_id = ?1
                       AND dq.state = 'delivery_unknown'
                       AND (dr.resolution_state IS NULL OR dr.resolution_state = 'pending')",
                    params![req.to_instance_id],
                    |row| row.get(0),
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("check unresolved unknown items in pre-turn-1 claim: {e}"),
                    )
                })?;
            if unresolved_unknown > 0 {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "target {} has an unresolved delivery_unknown item; refusing pre-turn-1 direct claim.",
                        req.to_address
                    ),
                )
                .with_stage("admission")
                .with_target(req.to_address));
            }
        }

        // 4. Verify pairing generation is NOT revoked (disconnect alone does NOT revoke pairing!).
        if let Some(revoked_client_id) =
            queue::check_management_auth_active_in_tx(&tx, queue_meta.auth_scope)?
        {
            return Err(PatmatError::new(
                ErrorCode::CredentialRevoked,
                format!(
                    "management authorization for {revoked_client_id} was revoked or superseded before pre-turn-1 first prompt; not sent."
                ),
            )
            .with_stage("auth")
            .with_target(req.to_address));
        }

        // 5. Atomically inspect any `first_prompt_prefix` row for this started instance.
        let prefix_row: Option<(String, String)> = tx
            .query_row(
                "SELECT state, payload FROM after_start_states
                 WHERE child_instance_id = ?1 AND mode = ?2",
                params![
                    req.to_instance_id,
                    patmat_core::config::AfterStartMode::FirstPromptPrefix.as_str()
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("load first_prompt_prefix in pre-turn-1 claim: {e}"),
                )
            })?;
        let pending_prefix: Option<String> = match prefix_row {
            Some((st, payload)) if st == "pending" => Some(payload),
            Some((st, _)) if st == "sending" || st == "unknown" => {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "first_prompt_prefix for {} is already in state '{st}'; refusing duplicate pre-turn-1 claim.",
                        req.to_address
                    ),
                )
                .with_stage("first_prompt")
                .with_target(req.to_address));
            }
            _ => None,
        };

        // 6. Allocate unique Q14 ask ID in the shared message namespace.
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
                        format!("check pre-turn-1 ask id uniqueness: {e}"),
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
                "failed to allocate a unique ask id after 3 attempts",
            )
            .with_stage("admission"));
        };

        // 7. Render envelope (with optional `first_prompt_prefix` composed). Any render/prefix
        //    failure aborts & rolls back the transaction cleanly with zero partial mutations!
        let (input_marker, rendered_envelope) =
            render_envelope(&ask_id, pending_prefix.as_deref())?;

        // 8. Persist `operations`, `asks`, `deliveries(sending)`, `delivery_queue(sending+claimed)`,
        //    `task_results_meta`, optional `start_operation_id` link, and `first_prompt_prefix(sending)`.
        tx.execute(
            "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, NULL, ?6, ?6)",
            params![req.operation_id, req.principal_id, op_method, digest, ask_id, req.now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert pre-turn-1 ask op: {e}")))?;

        if let Some(start_op) = start_operation_id {
            tx.execute(
                "UPDATE operations SET request_id = ?1, updated_at = ?2
                 WHERE operation_id = ?3 AND request_id IS NULL",
                params![ask_id, req.now_ms, start_op],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("link start_agent op to pre-turn-1 ask: {e}"),
                )
            })?;
        }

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
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert pre-turn-1 ask: {e}")))?;

        tx.execute(
            "INSERT INTO deliveries (message_id, operation_id, message_kind, target_instance_id, state, host_code, evidence_json, started_at, finished_at)
             VALUES (?1, ?2, 'ask', ?3, 'sending', NULL, NULL, ?4, NULL)",
            params![ask_id, req.operation_id, req.to_instance_id, req.now_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("insert pre-turn-1 sending delivery: {e}"),
            )
        })?;

        queue::insert_claimed_queue_item_in_tx(
            &tx,
            self.schema_version,
            &ask_id,
            req.operation_id,
            queue_meta,
            &input_marker,
            &rendered_envelope,
            req.now_ms,
        )?;

        if let Some(tmeta) = task_meta {
            let mut eff_meta = tmeta.clone();
            if eff_meta.input_marker.is_none() {
                eff_meta.input_marker = Some(input_marker.as_str());
            }
            results::insert_task_results_meta_in_tx(
                &tx,
                self.schema_version,
                &ask_id,
                &eff_meta,
                req.now_ms,
            )?;
        }

        if pending_prefix.is_some() {
            let updated = tx
                .execute(
                    "UPDATE after_start_states
                     SET state = 'sending', updated_at = ?1
                     WHERE child_instance_id = ?2 AND mode = ?3 AND state = 'pending'",
                    params![
                        req.now_ms,
                        req.to_instance_id,
                        patmat_core::config::AfterStartMode::FirstPromptPrefix.as_str()
                    ],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("claim first_prompt_prefix in pre-turn-1 tx: {e}"),
                    )
                })?;
            if updated != 1 {
                return Err(store_err(
                    ErrorCode::StoreFailure,
                    format!(
                        "expected 1 pending first_prompt_prefix row for {}, updated {updated}",
                        req.to_instance_id
                    ),
                ));
            }
        }

        let item = queue::load_queue_item_by_message_id_in_conn(&tx, self.schema_version, &ask_id)?
            .ok_or_else(|| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("newly claimed pre-turn-1 queue item {ask_id} missing"),
                )
            })?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit admit_and_claim_pre_turn1: {e}"),
            )
        })?;

        Ok(PreTurn1FirstPromptClaim::Claimed {
            item: Box::new(item),
            claimed_first_prompt_prefix: pending_prefix,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_ask_inner(
        &mut self,
        req: &NewAskParams<'_>,
        op_method: &str,
        desktop_check: Option<&DesktopAdmissionCheck<'_>>,
        queue_meta: Option<&QueueEnqueueMeta<'_>>,
        slot_policy: PendingSlotPolicy<'_>,
        task_meta: Option<&NewTaskMetaParams<'_>>,
        mut next_random: impl FnMut() -> Result<[u8; 16], PatmatError>,
        render_envelope: impl FnOnce(&str) -> Result<(String, String), PatmatError>,
        #[cfg(any(test, feature = "test-support"))] inject_commit_fault: bool,
    ) -> Result<QueuedAskAdmission, PatmatError> {
        let digest = sha256_hex(req.canonical_args);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("admit_ask tx: {e}")))?;

        struct OpRow {
            principal_id: String,
            method: String,
            args_sha256: String,
            state: String,
            request_id: Option<String>,
            outcome_json: Option<String>,
        }
        let existing: Option<OpRow> = tx
            .query_row(
                "SELECT principal_id, method, args_sha256, state, request_id, outcome_json
                 FROM operations WHERE operation_id = ?1",
                params![req.operation_id],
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
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select ask op: {e}")))?;

        if let Some(row) = existing {
            if row.principal_id == req.principal_id
                && row.method == op_method
                && row.args_sha256 == digest
            {
                return Ok(QueuedAskAdmission::Replay {
                    state: row.state,
                    request_id: row.request_id,
                    outcome_json: row.outcome_json,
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

        // F7: For desktop management asks, re-verify pairing generation AND active connection
        // validity inside the IMMEDIATE admission transaction so a concurrent `manage revoke`,
        // re-pair credential rotation, or connection disconnect cannot admit an unpersisted ask.
        if let Some(chk) = desktop_check {
            verify_desktop_admission_in_tx(&tx, chk, "ask admission")?;
        }

        // Ruling #82 §②: verify inside Transaction A that recipient (and agent sender) are still
        // live (`ended_at IS NULL`) before admitting the ask!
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
                    format!("verify live recipient in admit_ask: {e}"),
                )
            })?;
        if !matches!(to_live, Some(None)) {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "recipient instance {} is no longer live; ask was not admitted.",
                    req.to_instance_id
                ),
            )
            .with_stage("admission")
            .with_target(req.to_address));
        }
        if req.from_type == "agent" {
            let from_live: Option<Option<i64>> = tx
                .query_row(
                    "SELECT ended_at FROM instances WHERE instance_id = ?1",
                    params![req.from_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("verify live sender in admit_ask: {e}"),
                    )
                })?;
            if !matches!(from_live, Some(None)) {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "sender instance {} is no longer live; ask was not admitted.",
                        req.from_id
                    ),
                )
                .with_stage("admission"));
            }
        }

        // ADR 0006 + Issue #27: enforce centralized single-layer isolation BEFORE checking the
        // ordinary pending slot or allocating a managed turn.
        let target_parent_id = turns::enforce_ask_isolation_in_tx(&tx, self.schema_version, req)?;

        // Issue #40 AC1/AC2: enforce one unstarted pending item per ordinary (sender, target)
        // across `ask` and `tell`. Runs BEFORE managed-turn busy check so a parent replacing or
        // duplicating its own still-queued child ask observes the pending slot cleanly.
        let mut replace_old: Option<DeliveryQueueItem> = None;
        if let Some(meta) = queue_meta {
            if slot_policy.enforce_ordinary_slot
                && patmat_core::queue::is_ordinary_shared_slot_item(
                    meta.from_type,
                    meta.origin_class,
                    meta.message_kind,
                )
            {
                match queue::check_and_prepare_ordinary_slot_in_tx(
                    &tx,
                    self.schema_version,
                    meta.from_id,
                    meta.target_instance_id,
                    meta.target_address,
                    meta.target_host,
                    slot_policy,
                    target_parent_id.is_some(),
                    req.now_ms,
                )? {
                    queue::OrdinarySlotCheck::Proceed => {}
                    queue::OrdinarySlotCheck::Occupied(slot) => {
                        return Ok(QueuedAskAdmission::PendingSlotOccupied(Box::new(slot)));
                    }
                    queue::OrdinarySlotCheck::Replace(old) => {
                        replace_old = Some(*old);
                    }
                }
            }
        }

        // Q14: allocate unique ask ID in the shared message namespace (up to 3 retries).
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
                        format!("check ask id uniqueness: {e}"),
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
                "failed to allocate a unique ask id after 3 attempts",
            )
            .with_stage("admission"));
        };

        let mut replaced_id: Option<String> = None;
        if let Some(old_item) = replace_old {
            let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
            queue::mark_queue_item_replaced_in_tx(
                &tx,
                self.schema_version,
                &old_item,
                &ask_id,
                answered_ms,
                req.now_ms,
            )?;
            replaced_id = Some(old_item.message_id);
        }

        // Enforce single-open-turn / pending-queue / paused-queue constraints (if targeting own
        // child). For queued paths (`queue_meta.is_some()`), do NOT insert `managed_turns(state='active')`
        // while still queued (P4 / FIX-04): `claim_next_delivery_batch` allocates the active turn
        // atomically at send-claim time so unsent queued asks never falsely appear as active.
        // Direct non-queued paths (`queue_meta.is_none()`, e.g. `spawn.rs` Turn 1 or legacy v2)
        // continue allocating the turn immediately on admission.
        let pending_turn = match target_parent_id.as_deref() {
            Some(_parent_id) if queue_meta.is_some() => {
                if let Some(busy) = queue::check_subagent_busy_in_conn(
                    &tx,
                    self.schema_version,
                    req.to_instance_id,
                )? {
                    return Err(busy.into_error(req.to_address, None));
                }
                None
            }
            Some(parent_id) => {
                turns::allocate_managed_turn_in_tx(&tx, self.schema_version, req, parent_id)?
            }
            None => None,
        };

        tx.execute(
            "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, NULL, ?6, ?6)",
            params![req.operation_id, req.principal_id, op_method, digest, ask_id, req.now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert ask op: {e}")))?;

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
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert ask: {e}")))?;

        tx.execute(
            "INSERT INTO deliveries (message_id, operation_id, message_kind, target_instance_id, state, host_code, evidence_json, started_at, finished_at)
             VALUES (?1, ?2, 'ask', ?3, 'queued', NULL, NULL, NULL, NULL)",
            params![ask_id, req.operation_id, req.to_instance_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert ask delivery: {e}")))?;

        if let Some(ref pending) = pending_turn {
            turns::insert_managed_turn_in_tx(&tx, &ask_id, pending, req.now_ms)?;
        }

        let mut rendered_marker_for_meta: Option<String> = None;
        if let Some(meta) = queue_meta {
            let (input_marker, rendered_envelope) = render_envelope(&ask_id)?;
            rendered_marker_for_meta = Some(input_marker.clone());
            queue::insert_queue_item_in_tx(
                &tx,
                self.schema_version,
                &ask_id,
                req.operation_id,
                meta,
                &input_marker,
                &rendered_envelope,
                req.now_ms,
            )?;
        }

        if let Some(tmeta) = task_meta {
            let mut eff_meta = tmeta.clone();
            if eff_meta.input_marker.is_none() {
                eff_meta.input_marker = rendered_marker_for_meta.as_deref();
            }
            if eff_meta.parent_instance_id.is_none() {
                eff_meta.parent_instance_id = pending_turn
                    .as_ref()
                    .map(|p| p.parent_instance_id.as_str())
                    .or(target_parent_id.as_deref());
            }
            results::insert_task_results_meta_in_tx(
                &tx,
                self.schema_version,
                &ask_id,
                &eff_meta,
                req.now_ms,
            )?;
        }

        #[cfg(any(test, feature = "test-support"))]
        if inject_commit_fault {
            tx.execute_batch(
                "PRAGMA defer_foreign_keys = ON;
                 INSERT INTO management_connections (
                     connection_id, client_id, conversation_id, connected_at, disconnected_at
                 ) VALUES (
                     'c_fault_inject_ask_slot_commit', '__patmat_nonexistent_fault_client__', NULL, 0, NULL
                 );",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("inject ask commit fault: {e}"),
                )
            })?;
        }

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit admit_ask: {e}")))?;

        Ok(QueuedAskAdmission::Admitted {
            ask_id,
            replaced_id,
        })
    }

    /// Transaction C for persistent `ask` requests (rulings Q8, Q10, Q17 & board #61):
    /// updates `deliveries`, `asks.execution`/`execution_evidence_json` (and 30-day expiry on
    /// definite failure if still unanswered), and `operations`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_ask_delivery_outcome(
        &mut self,
        ask_id: &str,
        operation_id: &str,
        delivery_state: DeliveryState,
        execution_state: ExecutionState,
        host_code: Option<&str>,
        evidence_json: &str,
        op_state: &str,
        outcome_json: Option<&str>,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        validate_persisted_evidence_json(evidence_json)?;
        if let Some(raw) = outcome_json {
            validate_persisted_outcome_json(raw)?;
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("record_ask_delivery tx: {e}"),
                )
            })?;

        tx.execute(
            "UPDATE deliveries SET state = ?1, host_code = ?2, evidence_json = ?3, finished_at = ?4 WHERE message_id = ?5",
            params![delivery_state.as_str(), host_code, evidence_json, now_ms, ask_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("update ask delivery: {e}")))?;

        tx.execute(
            "UPDATE asks SET execution = ?1, execution_evidence_json = ?2 WHERE id = ?3",
            params![execution_state.as_str(), evidence_json, ask_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("update ask execution: {e}"),
            )
        })?;

        if delivery_state == DeliveryState::Failed {
            let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
            let failed_expires_at = now_ms.saturating_add(answered_ms);
            tx.execute(
                "UPDATE asks SET expires_at = ?1 WHERE id = ?2 AND NOT EXISTS (SELECT 1 FROM replies WHERE ask_id = ?2)",
                params![failed_expires_at, ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("update failed ask expiry: {e}"),
                )
            })?;
            turns::release_failed_undelivered_turn_in_tx(&tx, self.schema_version, ask_id)?;
        } else if delivery_state == DeliveryState::Delivered
            && execution_state == ExecutionState::TurnEnded
        {
            turns::mark_turn_awaiting_reply_in_tx(&tx, self.schema_version, ask_id, now_ms)?;
        }

        tx.execute(
            "UPDATE operations SET state = ?1, request_id = ?2, outcome_json = ?3, updated_at = ?4 WHERE operation_id = ?5",
            params![op_state, ask_id, outcome_json, now_ms, operation_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("update ask op: {e}")))?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit record_ask_delivery: {e}"),
            )
        })?;
        Ok(())
    }

    /// Atomically verify and commit a final reply inside one `BEGIN IMMEDIATE` SQLite transaction
    /// (rulings Q10, Q15, Q18, Q29 & board #61):
    ///
    /// 1. Check `operation_id` replay / `operation_conflict`.
    /// 2. Load the ask (or return `request_expired`, `legacy_unlinked`, or `unknown_id`).
    /// 3. Re-verify inside the transaction that `caller_inst` is still live (`ended_at IS NULL`)
    ///    with matching incarnation and `caller_inst.instance_id == ask.to_instance_id`.
    ///    - Replacement on the same pane or same-name replacement after end -> `stale_instance`.
    ///    - Any other caller -> `not_recipient` (never leaking ask body or sender details).
    /// 4. Validate optional legacy `explicit_target` against original requester (`target_mismatch`).
    /// 5. Insert into `replies ... ON CONFLICT(ask_id) DO NOTHING`; if 0 rows changed, rollback
    ///    and return `already_answered` (exit 11).
    /// 6. Recalculate `asks.expires_at` (30 days from `saved_at`), insert one `notifications` row
    ///    (`pending` for agent requester, `skipped / no_pane` for management requester), complete
    ///    `operations`, and `COMMIT`.
    pub fn commit_reply(
        &mut self,
        req: &CommitReplyParams<'_>,
    ) -> Result<ReplyCommitOutcome, PatmatError> {
        let digest = sha256_hex(req.canonical_args);
        let principal_id = req.caller_inst.instance_id.as_str();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit_reply tx: {e}")))?;

        // 1. Check operation_id replay / conflict.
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
                params![req.operation_id],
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
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select reply op: {e}")))?;

        if let Some(row) = existing_op {
            if row.principal_id == principal_id
                && row.method == "reply"
                && row.args_sha256 == digest
            {
                return Ok(ReplyCommitOutcome::Replay {
                    state: row.state,
                    request_id: row.request_id,
                    outcome_json: row.outcome_json,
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

        // 2. Load the ask (or classify missing ID as expired / legacy_unlinked / unknown_id).
        let Some(mut ask) = load_ask_in_conn(&tx, self.schema_version, req.ask_id)? else {
            let has_tombstone: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM expired_tombstones WHERE id = ?1)",
                    params![req.ask_id],
                    |row| row.get(0),
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("check tombstone: {e}")))?;
            if has_tombstone {
                return Err(PatmatError::new(
                    ErrorCode::RequestExpired,
                    format!("ask {} has expired and no longer accepts replies.", req.ask_id),
                )
                .with_stage("request")
                .with_request_id(req.ask_id)
                .with_delivery(DeliveryState::Failed)
                .with_next_step(
                    "No reply was delivered. Ask the original sender to verify the request or send a new recorded ask.",
                ));
            }
            if is_legacy_ask_id(req.ask_id) {
                return Err(PatmatError::new(
                    ErrorCode::LegacyUnlinked,
                    format!(
                        "ask {} has no durable request record. It may have been sent by an older patmat installation.",
                        req.ask_id
                    ),
                )
                .with_stage("request")
                .with_request_id(req.ask_id)
                .with_delivery(DeliveryState::Failed)
                .with_next_step(
                    "No reply was delivered. Ask the original sender to verify the request or send a new recorded ask.",
                ));
            }
            return Err(PatmatError::new(
                ErrorCode::UnknownId,
                format!("ask {} has no durable request record.", req.ask_id),
            )
            .with_stage("request")
            .with_request_id(req.ask_id)
            .with_delivery(DeliveryState::Failed)
            .with_next_step(
                "No reply was delivered. Ask the original sender to verify the request or send a new recorded ask.",
            ));
        };

        // 3. Check open-request expiry and cancelled/replaced status before accepting a reply (Q10, #40).
        if matches!(
            ask.queue_state.as_deref(),
            Some("cancelled") | Some("replaced")
        ) {
            let (code, msg) = if ask.queue_state.as_deref() == Some("replaced") {
                (
                    ErrorCode::Replaced,
                    format!(
                        "ask {} was replaced before delivery and no longer accepts replies.",
                        req.ask_id
                    ),
                )
            } else {
                (
                    ErrorCode::Cancelled,
                    format!(
                        "ask {} was cancelled before delivery and no longer accepts replies.",
                        req.ask_id
                    ),
                )
            };
            return Err(PatmatError::new(code, msg)
                .with_stage("state")
                .with_request_id(req.ask_id)
                .with_delivery(DeliveryState::Failed));
        }
        if ask.reply.is_none() && ask.expires_at <= req.now_ms {
            return Err(PatmatError::new(
                ErrorCode::RequestExpired,
                format!("ask {} has expired and no longer accepts replies.", req.ask_id),
            )
            .with_stage("request")
            .with_request_id(req.ask_id)
            .with_delivery(DeliveryState::Failed)
            .with_next_step(
                "No reply was delivered. Ask the original sender to verify the request or send a new recorded ask.",
            ));
        }

        // 4. Recheck ALL 6 caller instance fields inside `BEGIN IMMEDIATE` (MF-11 / board #60):
        //    `ended_at IS NULL`, `session_id`, `pane_id`, `kind`, `incarnation_kind`, `incarnation_value`.
        type StoredCallerRow = (String, String, String, String, String, Option<i64>);
        let stored_caller: Option<StoredCallerRow> = tx
            .query_row(
                "SELECT session_id, pane_id, kind, incarnation_kind, incarnation_value, ended_at
                 FROM instances WHERE instance_id = ?1",
                params![req.caller_inst.instance_id],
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
                    format!("check caller instance: {e}"),
                )
            })?;

        match stored_caller {
            Some((sess_id, pane_id, kind, inc_kind, inc_val, None))
                if sess_id == req.caller_inst.session_id
                    && pane_id == req.caller_inst.pane_id
                    && kind == req.caller_inst.kind
                    && inc_kind == req.caller_inst.incarnation_kind
                    && inc_val == req.caller_inst.incarnation_value => {}
            _ => {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "caller instance is no longer live or identity changed; reply to {} refused.",
                        req.ask_id
                    ),
                )
                .with_stage("identity")
                .with_request_id(req.ask_id));
            }
        }

        // 5. Verify caller IS the recorded original recipient instance (Q15: never leak body/sender).
        if req.caller_inst.instance_id != ask.to_instance_id {
            let orig_recipient: Option<(Option<String>, Option<i64>)> = tx
                .query_row(
                    "SELECT current_name, ended_at FROM instances WHERE instance_id = ?1",
                    params![ask.to_instance_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("check orig recipient: {e}"),
                    )
                })?;

            let same_pane_replacement = req.caller_inst.session_id == ask.to_session_id
                && req.caller_inst.pane_id == ask.to_pane_id;
            let same_name_replacement = req.caller_inst.session_id == ask.to_session_id
                && (matches!(
                    orig_recipient,
                    Some((Some(ref orig_name), Some(_ended)))
                        if req.caller_inst.current_name.as_deref() == Some(orig_name.as_str())
                ) || (matches!(orig_recipient, Some((_, Some(_ended))))
                    && ask
                        .to_address
                        .split_once('@')
                        .map(|(n, _)| n)
                        .filter(|s| !s.is_empty())
                        .is_some_and(|n| req.caller_inst.current_name.as_deref() == Some(n))));

            if same_pane_replacement || same_name_replacement {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "this agent is a replacement instance and cannot inherit ask {}; no reply was saved or delivered.",
                        req.ask_id
                    ),
                )
                .with_stage("identity")
                .with_request_id(req.ask_id));
            }
            return Err(PatmatError::new(
                ErrorCode::NotRecipient,
                format!(
                    "caller is not the original recipient of ask {}; no reply was saved or delivered.",
                    req.ask_id
                ),
            )
            .with_stage("identity")
            .with_request_id(req.ask_id));
        }

        // Also confirm the recipient's persisted session/pane still matches the ask's recorded target.
        if req.caller_inst.session_id != ask.to_session_id
            || req.caller_inst.pane_id != ask.to_pane_id
        {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "caller session/pane no longer matches ask {}; reply refused.",
                    req.ask_id
                ),
            )
            .with_stage("identity")
            .with_request_id(req.ask_id));
        }

        // 6. Validate optional legacy explicit target against original requester (Q15).
        if let Some(target) = req.explicit_target {
            validate_legacy_reply_target(
                target,
                &ask.from_type,
                &ask.from_id,
                &ask.from_address,
                ask.from_pane_id.as_deref(),
                req.live_roster,
            )
            .map_err(|e| e.with_request_id(req.ask_id))?;
        }

        // 7. Reserve operation_id and atomically claim the single final reply slot via
        //    `INSERT INTO replies ... ON CONFLICT(ask_id) DO NOTHING` (board #61).
        tx.execute(
            "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES (?1, ?2, 'reply', ?3, 'pending', ?4, NULL, ?5, ?5)",
            params![req.operation_id, principal_id, digest, req.ask_id, req.now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert reply op: {e}")))?;

        let inserted = tx
            .execute(
                "INSERT INTO replies (ask_id, operation_id, by_instance_id, by_address, kind, body, saved_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(ask_id) DO NOTHING",
                params![
                    req.ask_id,
                    req.operation_id,
                    req.caller_inst.instance_id,
                    req.caller_by_address,
                    req.kind.as_str(),
                    req.body,
                    req.now_ms,
                ],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert reply: {e}")))?;

        if inserted == 0 {
            // Rollback Tx (dropping `tx` rolls back the `operations` insert cleanly).
            return Err(PatmatError::new(
                ErrorCode::AlreadyAnswered,
                format!(
                    "ask {} already has a committed final reply; duplicate reply rejected.",
                    req.ask_id
                ),
            )
            .with_stage("state")
            .with_request_id(req.ask_id)
            .with_operation_id(req.operation_id));
        }

        // 7a. Reconcile against any earlier auto-result (both arrival orders, #43 AC3) BEFORE
        //     closing the managed turn, so an explicit reply superseding an auto-closed turn
        //     succeeds without reopening or double-advancing while still rejecting terminal
        //     `interrupted`/`exited`/`abandoned` turns.
        let (reconcile_mode, reply_revision_seq) = results::reconcile_explicit_reply_in_tx(
            &tx,
            self.schema_version,
            req.ask_id,
            ask.turn_state,
            ask.terminal_outcome,
            req.kind,
            req.body,
            req.now_ms,
        )?;

        // 7b. If this ask belongs to a managed turn, atomically close it as `closed(answered|refused)`
        //     or reject late replies after `closed(interrupted|exited|abandoned)` (rolling back tx).
        let closed_turn = turns::close_managed_turn_on_reply_in_tx(
            &tx,
            self.schema_version,
            req.ask_id,
            req.kind,
            reconcile_mode != ReplyReconcileMode::Standard,
            req.now_ms,
        )?;

        // 7c. (#42 AC4) Reconcile late explicit reply against any pending `delivery_resolutions`
        //     row (or linked unstarted redispatch) atomically inside this same transaction!
        //     Never modifies original `deliveries.state` (`'unknown'`) or `receipt` (`false`).
        let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
        let reply_outcome_label = match req.kind {
            ReplyKind::Refusal => "refused",
            ReplyKind::Answer => "answered",
        };
        let late_reconcile = queue::reconcile_late_evidence_in_tx(
            &tx,
            self.schema_version,
            req.ask_id,
            &ask.to_instance_id,
            reply_outcome_label,
            answered_ms,
            req.now_ms,
        )?;

        // 8. Recalculate answered ask retention (default 30 days from saved_at, Q10 / #33).
        let answered_expires_at = req.now_ms.saturating_add(answered_ms);
        tx.execute(
            "UPDATE asks SET expires_at = ?1 WHERE id = ?2",
            params![answered_expires_at, req.ask_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("update answered expiry: {e}"),
            )
        })?;

        // 9. Insert or update notification row (Q18 + #43 AC3 reconciliation + FIX-10 v6 jobs):
        //    - `Standard`: enqueue generation-scoped `notification_jobs` row (`success`/`refusal`/
        //      `failure` for agent, synced into legacy `notifications`; `skipped/no_pane` for management).
        //    - `DeduplicatedAgainstAuto`: preserve existing notification job & projection (or insert
        //      skipped/dedup), never sending a duplicate notification.
        //    - `CorrectedAuto`: for agent initiator, supersede any still-`pending` older generation
        //      (leaving any already-`claimed` older generation untouched so stale receipts finish
        //      only their own row) and enqueue a new `correction` generation at `reply_revision_seq`.
        let (notif_state, notif_error) = match reconcile_mode {
            ReplyReconcileMode::Standard => {
                if ask.from_type == "agent" {
                    if self.schema_version >= notifications::NOTIFICATION_JOBS_SCHEMA_VERSION {
                        let notif_kind = match req.kind {
                            ReplyKind::Refusal => NotificationKind::Refusal,
                            ReplyKind::Answer if !req.body.trim().is_empty() => {
                                NotificationKind::Success
                            }
                            ReplyKind::Answer => NotificationKind::Failure,
                        };
                        let _ = notifications::enqueue_notification_job_in_tx(
                            &tx,
                            self.schema_version,
                            &EnqueueNotificationJobParams {
                                task_id: req.ask_id,
                                task_kind: NotificationTaskKind::Ask,
                                notification_kind: notif_kind,
                                revision_seq: reply_revision_seq,
                                target_instance_id: &ask.from_id,
                                close_reason: None,
                                payload_json: None,
                                now_ms: req.now_ms,
                            },
                        )?;
                    } else {
                        tx.execute(
                            "INSERT INTO notifications (ask_id, target_instance_id, state, claimed_at, finished_at, error_code)
                             VALUES (?1, ?2, 'pending', NULL, NULL, NULL)",
                            params![req.ask_id, ask.from_id],
                        )
                        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert notification: {e}")))?;
                    }
                    ("pending".to_string(), None)
                } else {
                    tx.execute(
                        "INSERT INTO notifications (ask_id, target_instance_id, state, claimed_at, finished_at, error_code)
                         VALUES (?1, NULL, 'skipped', NULL, ?2, 'no_pane')",
                        params![req.ask_id, req.now_ms],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("insert management notification: {e}"),
                        )
                    })?;
                    ("skipped".to_string(), Some("no_pane".to_string()))
                }
            }
            ReplyReconcileMode::DeduplicatedAgainstAuto => {
                let err_code = if ask.from_type == "agent" {
                    "deduplicated_against_auto"
                } else {
                    "no_pane"
                };
                tx.execute(
                    "INSERT OR IGNORE INTO notifications (ask_id, target_instance_id, state, claimed_at, finished_at, error_code)
                     VALUES (?1, NULL, 'skipped', NULL, ?2, ?3)",
                    params![req.ask_id, req.now_ms, err_code],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("ensure dedup notification: {e}"),
                    )
                })?;
                let existing_n: Option<(String, Option<String>)> = tx
                    .query_row(
                        "SELECT state, error_code FROM notifications WHERE ask_id = ?1",
                        params![req.ask_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("load dedup notification: {e}"),
                        )
                    })?;
                existing_n.unwrap_or_else(|| ("skipped".to_string(), Some(err_code.to_string())))
            }
            ReplyReconcileMode::CorrectedAuto => {
                if ask.from_type == "agent" {
                    if self.schema_version >= notifications::NOTIFICATION_JOBS_SCHEMA_VERSION {
                        let _ = notifications::supersede_older_pending_ask_notification_jobs_in_tx(
                            &tx,
                            self.schema_version,
                            req.ask_id,
                            reply_revision_seq,
                            "superseded_by_correction",
                            req.now_ms,
                        )?;
                        let _ = notifications::enqueue_notification_job_in_tx(
                            &tx,
                            self.schema_version,
                            &EnqueueNotificationJobParams {
                                task_id: req.ask_id,
                                task_kind: NotificationTaskKind::Ask,
                                notification_kind: NotificationKind::Correction,
                                revision_seq: reply_revision_seq,
                                target_instance_id: &ask.from_id,
                                close_reason: None,
                                payload_json: None,
                                now_ms: req.now_ms,
                            },
                        )?;
                    } else {
                        tx.execute(
                            "INSERT INTO notifications (ask_id, target_instance_id, state, claimed_at, finished_at, error_code)
                             VALUES (?1, ?2, 'pending', NULL, NULL, NULL)
                             ON CONFLICT(ask_id) DO UPDATE SET
                                target_instance_id = excluded.target_instance_id,
                                state = 'pending',
                                claimed_at = NULL,
                                finished_at = NULL,
                                error_code = NULL",
                            params![req.ask_id, ask.from_id],
                        )
                        .map_err(|e| {
                            store_err(
                                ErrorCode::StoreFailure,
                                format!("arm correction notification: {e}"),
                            )
                        })?;
                    }
                    ("pending".to_string(), None)
                } else {
                    tx.execute(
                        "INSERT OR IGNORE INTO notifications (ask_id, target_instance_id, state, claimed_at, finished_at, error_code)
                         VALUES (?1, NULL, 'skipped', NULL, ?2, 'no_pane')",
                        params![req.ask_id, req.now_ms],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("ensure management correction notification: {e}"),
                        )
                    })?;
                    ("skipped".to_string(), Some("no_pane".to_string()))
                }
            }
        };

        tx.execute(
            "UPDATE operations SET state = 'completed', updated_at = ?1 WHERE operation_id = ?2",
            params![req.now_ms, req.operation_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("complete reply op: {e}")))?;

        let refreshed_meta = results::load_task_meta_in_conn(&tx, self.schema_version, req.ask_id)?;
        let refreshed_revs =
            results::load_result_revisions_in_conn(&tx, self.schema_version, req.ask_id)?;
        let refreshed_resolution =
            queue::load_delivery_resolution_in_conn(&tx, self.schema_version, req.ask_id)?;

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit reply tx: {e}")))?;

        ask.expires_at = answered_expires_at;
        ask.reply = Some(PersistedReplyRecord {
            ask_id: req.ask_id.to_string(),
            operation_id: req.operation_id.to_string(),
            by_instance_id: req.caller_inst.instance_id.clone(),
            by_address: req.caller_by_address.to_string(),
            kind: req.kind,
            body: req.body.to_string(),
            saved_at: req.now_ms,
        });
        ask.notification_state = Some(notif_state);
        ask.notification_error = notif_error;
        ask.task_meta = refreshed_meta;
        ask.result_revisions = refreshed_revs;
        ask.last_reply_reconcile = Some(reconcile_mode);
        ask.delivery_resolution = refreshed_resolution;
        if late_reconcile.unpaused_target_instance_id.is_some() {
            ask.target_paused_reason = None;
        }
        if let Some(mt) = closed_turn {
            ask.turn = Some(mt.turn);
            ask.turn_state = Some(mt.state);
            ask.terminal_outcome = mt.terminal_outcome;
        }

        Ok(ReplyCommitOutcome::Committed(Box::new(ask)))
    }

    /// Atomically claim a `pending` notification before invoking the host (rulings Q18).
    /// Only the worker for which this returns `Ok(true)` may submit the reply envelope.
    pub fn claim_notification(&mut self, ask_id: &str, now_ms: i64) -> Result<bool, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("claim_notification tx: {e}"),
                )
            })?;
        let claimed = match notifications::claim_latest_ask_notification_job_legacy_in_tx(
            &tx,
            self.schema_version,
            ask_id,
            now_ms,
        )? {
            Some(v) => v,
            None => {
                let changed = tx
                    .execute(
                        "UPDATE notifications SET state = 'claimed', claimed_at = ?1 WHERE ask_id = ?2 AND state = 'pending'",
                        params![now_ms, ask_id],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("claim_notification update: {e}"),
                        )
                    })?;
                changed == 1
            }
        };
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("claim_notification commit: {e}"),
            )
        })?;
        Ok(claimed)
    }

    /// Mark a `pending` notification as `skipped` without invoking the host (e.g. requester gone
    /// or replaced, rulings Q18).
    pub fn skip_notification(
        &mut self,
        ask_id: &str,
        error_code: &str,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("skip_notification tx: {e}"),
                )
            })?;
        let skipped = match notifications::skip_latest_ask_notification_job_legacy_in_tx(
            &tx,
            self.schema_version,
            ask_id,
            error_code,
            now_ms,
        )? {
            Some(v) => v,
            None => {
                let changed = tx
                    .execute(
                        "UPDATE notifications SET state = 'skipped', finished_at = ?1, error_code = ?2 WHERE ask_id = ?3 AND state = 'pending'",
                        params![now_ms, error_code, ask_id],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("skip_notification update: {e}"),
                        )
                    })?;
                changed == 1
            }
        };
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("skip_notification commit: {e}"),
            )
        })?;
        Ok(skipped)
    }

    /// Mark a `pending` notification as `failed` without invoking the host (e.g. bounded async
    /// reply notification queue full or TTL expired before ACP slot claim; #205 B1).
    pub fn fail_pending_notification(
        &mut self,
        ask_id: &str,
        error_code: &str,
        now_ms: i64,
    ) -> Result<bool, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("fail_pending_notification tx: {e}"),
                )
            })?;
        let failed = match notifications::fail_latest_pending_ask_notification_job_legacy_in_tx(
            &tx,
            self.schema_version,
            ask_id,
            error_code,
            now_ms,
        )? {
            Some(v) => v,
            None => {
                let changed = tx
                    .execute(
                        "UPDATE notifications SET state = 'failed', finished_at = ?1, error_code = ?2 WHERE ask_id = ?3 AND state = 'pending'",
                        params![now_ms, error_code, ask_id],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("fail_pending_notification update: {e}"),
                        )
                    })?;
                changed == 1
            }
        };
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("fail_pending_notification commit: {e}"),
            )
        })?;
        Ok(failed)
    }

    /// Record the final outcome of a claimed notification (`delivered`, `failed`, or `unknown`,
    /// rulings Q18).
    pub fn finish_notification(
        &mut self,
        ask_id: &str,
        state: NotificationState,
        error_code: Option<&str>,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish_notification tx: {e}"),
                )
            })?;
        if !notifications::finish_claimed_ask_notification_job_legacy_in_tx(
            &tx,
            self.schema_version,
            ask_id,
            state,
            error_code,
            now_ms,
        )? {
            tx.execute(
                "UPDATE notifications SET state = ?1, finished_at = ?2, error_code = ?3 WHERE ask_id = ?4",
                params![state.as_str(), now_ms, error_code, ask_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finish_notification update: {e}"),
                )
            })?;
        }
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("finish_notification commit: {e}"),
            )
        })?;
        Ok(())
    }

    /// Fetch an instance row by `instance_id`.
    pub fn get_instance(&self, instance_id: &str) -> Result<Option<InstanceRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at
                 FROM instances WHERE instance_id = ?1",
                params![instance_id],
                |row| {
                    Ok(InstanceRecord {
                        instance_id: row.get(0)?,
                        session_id: row.get(1)?,
                        pane_id: row.get(2)?,
                        kind: row.get(3)?,
                        incarnation_kind: row.get(4)?,
                        incarnation_value: row.get(5)?,
                        current_name: row.get(6)?,
                        first_seen_at: row.get(7)?,
                        last_seen_at: row.get(8)?,
                        ended_at: row.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("get_instance: {e}")))
    }

    /// Fetch the currently live (`ended_at IS NULL`) instance row on `(session_id, pane_id)`, if any.
    pub fn get_live_instance_on_pane(
        &self,
        session_id: &str,
        pane_id: &str,
    ) -> Result<Option<InstanceRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at
                 FROM instances
                 WHERE session_id = ?1 AND pane_id = ?2 AND ended_at IS NULL",
                params![session_id, pane_id],
                |row| {
                    Ok(InstanceRecord {
                        instance_id: row.get(0)?,
                        session_id: row.get(1)?,
                        pane_id: row.get(2)?,
                        kind: row.get(3)?,
                        incarnation_kind: row.get(4)?,
                        incarnation_value: row.get(5)?,
                        current_name: row.get(6)?,
                        first_seen_at: row.get(7)?,
                        last_seen_at: row.get(8)?,
                        ended_at: row.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get_live_instance_on_pane: {e}"),
                )
            })
    }

    /// Mark a single instance row as ended if it is still live, archiving any open managed turns.
    pub fn end_instance(&mut self, instance_id: &str, now_ms: i64) -> Result<(), PatmatError> {
        let _archived = self.end_instance_and_archive_turns(instance_id, now_ms)?;
        Ok(())
    }

    /// Fetch a workspace session row by `session_id`.
    pub fn get_session(&self, session_id: &str) -> Result<Option<SessionRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT session_id, host, session_name, endpoint, host_generation, last_seen_at
                 FROM workspace_sessions WHERE session_id = ?1",
                params![session_id],
                |row| {
                    let host_str: String = row.get(1)?;
                    let host = if host_str == "hc" {
                        HostKind::Hc
                    } else {
                        HostKind::Herdr
                    };
                    Ok(SessionRecord {
                        session_id: row.get(0)?,
                        host,
                        session_name: row.get(2)?,
                        endpoint: row.get(3)?,
                        host_generation: row.get(4)?,
                        last_seen_at: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("get_session: {e}")))
    }

    /// List all known workspace sessions ordered by host, session name, and recency (Issue #35).
    pub fn list_workspace_sessions(&self) -> Result<Vec<SessionRecord>, PatmatError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT session_id, host, session_name, endpoint, host_generation, last_seen_at
                 FROM workspace_sessions
                 ORDER BY host ASC, session_name ASC, last_seen_at DESC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare list_workspace_sessions: {e}"),
                )
            })?;
        let rows = stmt
            .query_map([], |row| {
                let host_str: String = row.get(1)?;
                let host = if host_str == "hc" {
                    HostKind::Hc
                } else {
                    HostKind::Herdr
                };
                Ok(SessionRecord {
                    session_id: row.get(0)?,
                    host,
                    session_name: row.get(2)?,
                    endpoint: row.get(3)?,
                    host_generation: row.get(4)?,
                    last_seen_at: row.get(5)?,
                })
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query list_workspace_sessions: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("decode list_workspace_sessions: {e}"),
            )
        })
    }

    /// List all known instances in `session_id` (both live `ended_at IS NULL` and exited),
    /// ordered live-first then most-recently-seen first (Issue #35).
    pub fn list_instances_in_session(
        &self,
        session_id: &str,
    ) -> Result<Vec<InstanceRecord>, PatmatError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT instance_id, session_id, pane_id, kind, incarnation_kind,
                        incarnation_value, current_name, first_seen_at, last_seen_at, ended_at
                 FROM instances
                 WHERE session_id = ?1
                 ORDER BY (ended_at IS NOT NULL) ASC, last_seen_at DESC, instance_id ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare list_instances_in_session: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![session_id], |row| {
                Ok(InstanceRecord {
                    instance_id: row.get(0)?,
                    session_id: row.get(1)?,
                    pane_id: row.get(2)?,
                    kind: row.get(3)?,
                    incarnation_kind: row.get(4)?,
                    incarnation_value: row.get(5)?,
                    current_name: row.get(6)?,
                    first_seen_at: row.get(7)?,
                    last_seen_at: row.get(8)?,
                    ended_at: row.get(9)?,
                })
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query list_instances_in_session: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("decode list_instances_in_session: {e}"),
            )
        })
    }

    /// Map each `to_instance_id` in `session_id` to its most recent unreplied ask
    /// `(ask_id, subject, created_at)` (Issue #35 cross-session task/elapsed visibility).
    pub fn list_active_asks_for_session(
        &self,
        session_id: &str,
    ) -> Result<std::collections::HashMap<String, (String, String, i64)>, PatmatError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT a.to_instance_id, a.id, a.subject, a.created_at
                 FROM asks a
                 LEFT JOIN replies r ON r.ask_id = a.id
                 LEFT JOIN deliveries d ON d.message_id = a.id
                 WHERE a.to_session_id = ?1
                   AND r.ask_id IS NULL
                   AND COALESCE(d.state, 'delivered') != 'failed'
                 ORDER BY a.created_at DESC, a.id DESC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare list_active_asks_for_session: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![session_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query list_active_asks_for_session: {e}"),
                )
            })?;
        let mut out = std::collections::HashMap::new();
        for r in rows {
            let (inst_id, ask_id, subject, created_at) = r.map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode list_active_asks_for_session: {e}"),
                )
            })?;
            out.entry(inst_id).or_insert((ask_id, subject, created_at));
        }
        Ok(out)
    }

    /// Map each unreleased sub-agent reservation's `child_instance_id` in `session_id` to its
    /// `parent_instance_id` (Issue #35 parent-child reporting for unbound reservations too).
    pub fn list_unreleased_subagent_reservations_in_session(
        &self,
        session_id: &str,
    ) -> Result<std::collections::HashMap<String, String>, PatmatError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT child_instance_id, parent_instance_id
                 FROM spawn_reservations
                 WHERE session_id = ?1
                   AND released_at IS NULL
                   AND child_instance_id IS NOT NULL",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare list_unreleased_subagent_reservations_in_session: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![session_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query list_unreleased_subagent_reservations_in_session: {e}"),
                )
            })?;
        let mut out = std::collections::HashMap::new();
        for r in rows {
            let (child_id, parent_id) = r.map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode list_unreleased_subagent_reservations_in_session: {e}"),
                )
            })?;
            out.insert(child_id, parent_id);
        }
        Ok(out)
    }

    /// Read-only lookup of a persisted ask alongside its delivery, reply, and notification state
    /// (shared by #8 and #9 `get_result`).
    pub fn get_ask_record(&self, ask_id: &str) -> Result<Option<PersistedAskRecord>, PatmatError> {
        load_ask_in_conn(&self.conn, self.schema_version, ask_id)
    }

    /// Read-only lookup of an operation row by `operation_id` (rulings Q5, Q16).
    pub fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT operation_id, principal_id, method, state, request_id, outcome_json, created_at, updated_at
                 FROM operations WHERE operation_id = ?1",
                params![operation_id],
                |row| {
                    Ok(OperationRecord {
                        operation_id: row.get(0)?,
                        principal_id: row.get(1)?,
                        method: row.get(2)?,
                        state: row.get(3)?,
                        request_id: row.get(4)?,
                        outcome_json: row.get(5)?,
                        created_at: row.get(6)?,
                        updated_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("get_operation: {e}")))
    }

    /// Read-only lookup of a persisted ask by its admitting `operation_id` (rulings Q5, Q16).
    pub fn get_ask_by_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<PersistedAskRecord>, PatmatError> {
        let ask_id: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM asks WHERE operation_id = ?1",
                params![operation_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("lookup ask by operation: {e}"),
                )
            })?;
        match ask_id {
            Some(id) => load_ask_in_conn(&self.conn, self.schema_version, &id),
            None => Ok(None),
        }
    }

    /// Check whether an expired open ask tombstone exists for `id` (rulings Q10).
    pub fn has_expired_tombstone(&self, id: &str) -> Result<bool, PatmatError> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM expired_tombstones WHERE id = ?1)",
                params![id],
                |row| row.get(0),
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("check tombstone: {e}")))
    }

    /// Pair or re-pair a desktop management client atomically (rulings Q8, Q22).
    /// Re-pairing replaces the credential hash and invalidates any previously active connections.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_management_client(
        &mut self,
        client_id: &str,
        client_type: &str,
        display_name: &str,
        origin_requirement: &str,
        credential_hash: &[u8],
        now_ms: i64,
    ) -> Result<(ManagementClientRecord, usize), PatmatError> {
        self.upsert_management_client_coordinated(
            client_id,
            client_type,
            display_name,
            origin_requirement,
            credential_hash,
            now_ms,
            || Ok(()),
            || {},
        )
    }

    /// Pair or re-pair a desktop management client coordinated with atomic credential-file
    /// publishing (F7):
    /// - Runs SQLite updates inside a short `IMMEDIATE` transaction.
    /// - Invokes `publish_file` right before `tx.commit()`; if `publish_file` fails, SQLite rolls
    ///   back automatically so the previous pairing and active connections remain intact.
    /// - If `tx.commit()` fails AFTER `publish_file` succeeded, rolls back SQLite and invokes
    ///   `restore_file` so the previous credential file is restored atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_management_client_coordinated(
        &mut self,
        client_id: &str,
        client_type: &str,
        display_name: &str,
        origin_requirement: &str,
        credential_hash: &[u8],
        now_ms: i64,
        publish_file: impl FnOnce() -> Result<(), PatmatError>,
        restore_file: impl FnOnce(),
    ) -> Result<(ManagementClientRecord, usize), PatmatError> {
        self.upsert_management_client_coordinated_inner(
            client_id,
            client_type,
            display_name,
            origin_requirement,
            credential_hash,
            now_ms,
            publish_file,
            restore_file,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )
    }

    /// Test-only fault-injection entry point that triggers a real SQLite deferred-FK `COMMIT`
    /// failure AFTER `publish_file` succeeds, exercising real WAL rollback + `restore_file` (F7).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_management_client_coordinated_with_commit_fault(
        &mut self,
        client_id: &str,
        client_type: &str,
        display_name: &str,
        origin_requirement: &str,
        credential_hash: &[u8],
        now_ms: i64,
        publish_file: impl FnOnce() -> Result<(), PatmatError>,
        restore_file: impl FnOnce(),
    ) -> Result<(ManagementClientRecord, usize), PatmatError> {
        self.upsert_management_client_coordinated_inner(
            client_id,
            client_type,
            display_name,
            origin_requirement,
            credential_hash,
            now_ms,
            publish_file,
            restore_file,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_management_client_coordinated_inner(
        &mut self,
        client_id: &str,
        client_type: &str,
        display_name: &str,
        origin_requirement: &str,
        credential_hash: &[u8],
        now_ms: i64,
        publish_file: impl FnOnce() -> Result<(), PatmatError>,
        restore_file: impl FnOnce(),
        #[cfg(any(test, feature = "test-support"))] inject_commit_fault: bool,
    ) -> Result<(ManagementClientRecord, usize), PatmatError> {
        let mut restore_file = Some(restore_file);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("pair client tx: {e}")))?;

        let disconnected = tx
            .execute(
                "UPDATE management_connections SET disconnected_at = ?1
                 WHERE client_id = ?2 AND disconnected_at IS NULL",
                params![now_ms, client_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("disconnect old management connections: {e}"),
                )
            })?;

        tx.execute(
            "INSERT INTO management_clients (
                client_id, client_type, display_name, origin_requirement,
                credential_hash, paired_at, revoked_at, last_used_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL)
             ON CONFLICT(client_id) DO UPDATE SET
                client_type = excluded.client_type,
                display_name = excluded.display_name,
                origin_requirement = excluded.origin_requirement,
                credential_hash = excluded.credential_hash,
                paired_at = excluded.paired_at,
                revoked_at = NULL,
                last_used_at = NULL",
            params![
                client_id,
                client_type,
                display_name,
                origin_requirement,
                credential_hash,
                now_ms
            ],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("upsert management client: {e}"),
            )
        })?;

        // Publish the prepared private credential file BEFORE committing SQLite. If publishing
        // fails, dropping `tx` rolls back the SQLite updates automatically.
        publish_file()?;

        #[cfg(any(test, feature = "test-support"))]
        if inject_commit_fault {
            if let Err(e) = tx.execute_batch(
                "PRAGMA defer_foreign_keys = ON;
                 INSERT INTO management_connections (
                     connection_id, client_id, conversation_id, connected_at, disconnected_at
                 ) VALUES (
                     'c_fault_inject_pair_commit', '__patmat_nonexistent_fault_client__', NULL, 0, NULL
                 );",
            ) {
                drop(tx);
                if let Some(restore) = restore_file.take() {
                    restore();
                }
                return Err(store_err(
                    ErrorCode::StoreFailure,
                    format!("inject pair commit fault: {e}"),
                ));
            }
        }

        if let Err(e) = tx.commit() {
            if let Some(restore) = restore_file.take() {
                restore();
            }
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("commit management client: {e}"),
            ));
        }

        Ok((
            ManagementClientRecord {
                client_id: client_id.to_string(),
                client_type: client_type.to_string(),
                display_name: display_name.to_string(),
                origin_requirement: origin_requirement.to_string(),
                credential_hash: credential_hash.to_vec(),
                paired_at: now_ms,
                revoked_at: None,
                last_used_at: None,
            },
            disconnected,
        ))
    }

    /// Fetch a paired management client by `client_id`.
    pub fn get_management_client(
        &self,
        client_id: &str,
    ) -> Result<Option<ManagementClientRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT client_id, client_type, display_name, origin_requirement,
                        credential_hash, paired_at, revoked_at, last_used_at
                 FROM management_clients WHERE client_id = ?1",
                params![client_id],
                |row| {
                    Ok(ManagementClientRecord {
                        client_id: row.get(0)?,
                        client_type: row.get(1)?,
                        display_name: row.get(2)?,
                        origin_requirement: row.get(3)?,
                        credential_hash: row.get(4)?,
                        paired_at: row.get(5)?,
                        revoked_at: row.get(6)?,
                        last_used_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get management client: {e}"),
                )
            })
    }

    /// List all paired desktop management clients along with their active connection counts (Q22).
    pub fn list_management_clients_with_active_counts(
        &self,
    ) -> Result<Vec<(ManagementClientRecord, usize)>, PatmatError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT c.client_id, c.client_type, c.display_name, c.origin_requirement,
                        c.credential_hash, c.paired_at, c.revoked_at, c.last_used_at,
                        (SELECT COUNT(*) FROM management_connections mc
                         WHERE mc.client_id = c.client_id AND mc.disconnected_at IS NULL)
                 FROM management_clients c
                 ORDER BY c.client_id",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("list management clients: {e}"),
                )
            })?;
        let rows = stmt
            .query_map([], |row| {
                let rec = ManagementClientRecord {
                    client_id: row.get(0)?,
                    client_type: row.get(1)?,
                    display_name: row.get(2)?,
                    origin_requirement: row.get(3)?,
                    credential_hash: row.get(4)?,
                    paired_at: row.get(5)?,
                    revoked_at: row.get(6)?,
                    last_used_at: row.get(7)?,
                };
                let count = row.get::<_, i64>(8).unwrap_or(0).max(0) as usize;
                Ok((rec, count))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query management clients: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read management clients: {e}"),
            )
        })
    }

    /// Update `last_used_at` on a verified management client.
    pub fn touch_management_client_last_used(
        &mut self,
        client_id: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        self.conn
            .execute(
                "UPDATE management_clients SET last_used_at = ?1 WHERE client_id = ?2",
                params![now_ms, client_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("touch management client: {e}"),
                )
            })?;
        Ok(())
    }

    /// Atomically update `origin_requirement` for a single active (non-revoked) management client
    /// during explicit per-client scope upgrade (Issue #35; ADR 0005), disconnecting any prior
    /// active connections so old pre-upgrade connections cannot replay stale scope.
    pub fn upgrade_management_client_origin(
        &mut self,
        client_id: &str,
        expected_paired_at: i64,
        new_origin_requirement: &str,
        now_ms: i64,
    ) -> Result<(ManagementClientRecord, usize), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("upgrade management client tx: {e}"),
                )
            })?;

        let existing: Option<ManagementClientRecord> = tx
            .query_row(
                "SELECT client_id, client_type, display_name, origin_requirement,
                        credential_hash, paired_at, revoked_at, last_used_at
                 FROM management_clients WHERE client_id = ?1",
                params![client_id],
                |row| {
                    Ok(ManagementClientRecord {
                        client_id: row.get(0)?,
                        client_type: row.get(1)?,
                        display_name: row.get(2)?,
                        origin_requirement: row.get(3)?,
                        credential_hash: row.get(4)?,
                        paired_at: row.get(5)?,
                        revoked_at: row.get(6)?,
                        last_used_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select upgrade client: {e}"),
                )
            })?;

        let Some(mut rec) = existing else {
            return Err(PatmatError::new(
                ErrorCode::TargetNotFound,
                format!("management client {client_id} is not paired"),
            )
            .with_stage("auth")
            .with_target(client_id));
        };
        if rec.revoked_at.is_some() {
            return Err(PatmatError::new(
                ErrorCode::CredentialRevoked,
                format!(
                    "management client {client_id} has been revoked; pair again before upgrading"
                ),
            )
            .with_stage("auth")
            .with_target(client_id));
        }
        if rec.paired_at != expected_paired_at {
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "management client {client_id} pairing changed concurrently; retry upgrade"
                ),
            )
            .with_stage("auth")
            .with_target(client_id));
        }

        tx.execute(
            "UPDATE management_clients SET origin_requirement = ?1 WHERE client_id = ?2",
            params![new_origin_requirement, client_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("update management client origin_requirement: {e}"),
            )
        })?;

        let disconnected = tx
            .execute(
                "UPDATE management_connections SET disconnected_at = ?1
                 WHERE client_id = ?2 AND disconnected_at IS NULL",
                params![now_ms, client_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("disconnect pre-upgrade management connections: {e}"),
                )
            })?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit management client upgrade: {e}"),
            )
        })?;

        rec.origin_requirement = new_origin_requirement.to_string();
        Ok((rec, disconnected))
    }

    /// Revoke a paired management client atomically: commit `revoked_at` and mark all active
    /// connections for `client_id` as disconnected (rulings Q22).
    pub fn revoke_management_client(
        &mut self,
        client_id: &str,
        now_ms: i64,
    ) -> Result<(i64, usize), PatmatError> {
        let (revoked_at, disconnected, _) =
            self.revoke_management_client_coordinated(client_id, now_ms, || Ok(false), || {})?;
        Ok((revoked_at, disconnected))
    }

    /// Revoke a paired management client coordinated with reversible credential-file staging (F7):
    /// - Verifies the client exists and updates `revoked_at` + active connections in an `IMMEDIATE`
    ///   transaction.
    /// - Invokes `stage_remove_file` right before `tx.commit()`; if staging fails, SQLite rolls
    ///   back automatically.
    /// - If `tx.commit()` fails after staging succeeded, invokes `restore_file` so the existing
    ///   credential file is restored atomically.
    pub fn revoke_management_client_coordinated(
        &mut self,
        client_id: &str,
        now_ms: i64,
        stage_remove_file: impl FnOnce() -> Result<bool, PatmatError>,
        restore_file: impl FnOnce(),
    ) -> Result<(i64, usize, bool), PatmatError> {
        let out = self.revoke_management_client_with_queue_coordinated(
            client_id,
            now_ms,
            stage_remove_file,
            restore_file,
        )?;
        Ok((
            out.revoked_at,
            out.disconnected_connections,
            out.credential_removed,
        ))
    }

    /// Revoke a paired management client coordinated with reversible credential-file staging AND
    /// atomic cancellation of ONLY that authorization's unstarted `queued` items in the SAME
    /// `BEGIN IMMEDIATE` transaction (Issue #40 AC3/AC4; F7).
    pub fn revoke_management_client_with_queue_coordinated(
        &mut self,
        client_id: &str,
        now_ms: i64,
        stage_remove_file: impl FnOnce() -> Result<bool, PatmatError>,
        restore_file: impl FnOnce(),
    ) -> Result<RevokeClientOutcome, PatmatError> {
        self.revoke_management_client_coordinated_inner(
            client_id,
            now_ms,
            stage_remove_file,
            restore_file,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )
    }

    /// Test-only fault-injection entry point triggering a real SQLite deferred-FK `COMMIT` failure
    /// during revocation after `stage_remove_file` succeeds (F7).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn revoke_management_client_coordinated_with_commit_fault(
        &mut self,
        client_id: &str,
        now_ms: i64,
        stage_remove_file: impl FnOnce() -> Result<bool, PatmatError>,
        restore_file: impl FnOnce(),
    ) -> Result<(i64, usize, bool), PatmatError> {
        let out = self.revoke_management_client_with_queue_coordinated_with_commit_fault(
            client_id,
            now_ms,
            stage_remove_file,
            restore_file,
        )?;
        Ok((
            out.revoked_at,
            out.disconnected_connections,
            out.credential_removed,
        ))
    }

    /// Test-only fault-injection entry point for coordinated revocation + queue cancellation (#40 AC4).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn revoke_management_client_with_queue_coordinated_with_commit_fault(
        &mut self,
        client_id: &str,
        now_ms: i64,
        stage_remove_file: impl FnOnce() -> Result<bool, PatmatError>,
        restore_file: impl FnOnce(),
    ) -> Result<RevokeClientOutcome, PatmatError> {
        self.revoke_management_client_coordinated_inner(
            client_id,
            now_ms,
            stage_remove_file,
            restore_file,
            true,
        )
    }

    fn revoke_management_client_coordinated_inner(
        &mut self,
        client_id: &str,
        now_ms: i64,
        stage_remove_file: impl FnOnce() -> Result<bool, PatmatError>,
        restore_file: impl FnOnce(),
        #[cfg(any(test, feature = "test-support"))] inject_commit_fault: bool,
    ) -> Result<RevokeClientOutcome, PatmatError> {
        let mut restore_file = Some(restore_file);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("revoke client tx: {e}")))?;

        let existing: Option<Option<i64>> = tx
            .query_row(
                "SELECT revoked_at FROM management_clients WHERE client_id = ?1",
                params![client_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select revoke client: {e}"),
                )
            })?;

        let Some(prev_revoked) = existing else {
            return Err(PatmatError::new(
                ErrorCode::TargetNotFound,
                format!("management client {client_id} is not paired"),
            )
            .with_stage("auth")
            .with_target(client_id));
        };

        let effective_revoked = prev_revoked.unwrap_or(now_ms);
        if prev_revoked.is_none() {
            tx.execute(
                "UPDATE management_clients SET revoked_at = ?1 WHERE client_id = ?2",
                params![effective_revoked, client_id],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("update revoked_at: {e}")))?;
        }

        let disconnected = tx
            .execute(
                "UPDATE management_connections SET disconnected_at = ?1
                 WHERE client_id = ?2 AND disconnected_at IS NULL",
                params![now_ms, client_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("disconnect revoked connections: {e}"),
                )
            })?;

        // Issue #40 AC3/AC4: cancel ONLY this client's unstarted `queued` management items inside
        // the SAME `BEGIN IMMEDIATE` transaction BEFORE staging credential removal and committing,
        // so any staging or commit failure rolls back auth + queue state atomically.
        let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
        let (
            cancelled_task_ids,
            affected_target_instance_ids,
            inflight_task_ids,
            inflight_target_instance_ids,
        ) = queue::cancel_queued_items_for_revoked_client_in_tx(
            &tx,
            self.schema_version,
            client_id,
            answered_ms,
            now_ms,
        )?;

        let credential_removed = stage_remove_file()?;

        #[cfg(any(test, feature = "test-support"))]
        if inject_commit_fault {
            if let Err(e) = tx.execute_batch(
                "PRAGMA defer_foreign_keys = ON;
                 INSERT INTO management_connections (
                     connection_id, client_id, conversation_id, connected_at, disconnected_at
                 ) VALUES (
                     'c_fault_inject_revoke_commit', '__patmat_nonexistent_fault_client__', NULL, 0, NULL
                 );",
            ) {
                drop(tx);
                if let Some(restore) = restore_file.take() {
                    restore();
                }
                return Err(store_err(
                    ErrorCode::StoreFailure,
                    format!("inject revoke commit fault: {e}"),
                ));
            }
        }

        if let Err(e) = tx.commit() {
            if let Some(restore) = restore_file.take() {
                restore();
            }
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("commit revoke client: {e}"),
            ));
        }

        Ok(RevokeClientOutcome {
            revoked_at: effective_revoked,
            disconnected_connections: disconnected,
            credential_removed,
            cancelled_task_ids,
            affected_target_instance_ids,
            inflight_task_ids,
            inflight_target_instance_ids,
        })
    }

    /// Reconcile per-desktop credential files in `credentials_dir` against the authoritative
    /// `management_clients` table in SQLite after a crash or startup (F7 / S1).
    ///
    /// Guarantees single-generation consistency and fail-closed security validation:
    /// - If `credentials_dir` does not exist yet, returns `Ok(0)` (preserving cold-start policy).
    /// - Rejects symlinked, non-directory, foreign-owned, or group/world-accessible
    ///   `credentials_dir` with an explicit [`ErrorCode::StoreFailure`].
    /// - Removes safe regular `.*.tmp` leftovers (refusing unsafe symlinks/non-regular/foreign
    ///   entries with an explicit error).
    /// - For an active client (`revoked_at IS NULL`):
    ///   - Keeps a private matching `<cid>.token` and cleans up safe `.<cid>.prev` residue.
    ///   - If `<cid>.token` has unsafe permissions (`(mode & 0o077) != 0`) and a private `.<cid>.prev`
    ///     matches SQLite's active hash, atomically restores `.<cid>.prev` -> `<cid>.token` and
    ///     emits a sanitized permission anomaly record explicitly noting permissions & consistency
    ///     were restored without rotating the credential.
    ///   - If `<cid>.token` has unsafe permissions and no valid private backup matches, retains the
    ///     original `<cid>.token` (does NOT delete it) and emits a sanitized anomaly diagnostic
    ///     while runtime `read_credential_file` refuses to use it.
    ///   - If `<cid>.token` is missing, malformed, or private-mismatched and a private `.<cid>.prev`
    ///     matches SQLite's active hash, atomically restores `.<cid>.prev` -> `<cid>.token`;
    ///     otherwise removes stale/mismatched safe regular leftovers.
    ///   - On any `UnsafeFile` (symlink, non-regular/FIFO, wrong owner) or `IoError`, refuses to
    ///     follow, overwrite, or delete and returns an explicit [`ErrorCode::StoreFailure`].
    /// - For revoked or absent clients, removes safe-owned regular `<cid>.token` and `.<cid>.prev`
    ///   residue (refusing unsafe symlinks/non-regular/foreign-owned files with an explicit error).
    ///
    /// Returns the number of filesystem repair/cleanup actions performed.
    pub fn reconcile_management_credentials(
        &mut self,
        credentials_dir: &Path,
    ) -> Result<usize, PatmatError> {
        let db_meta = fs::symlink_metadata(&self.db_path).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("cannot inspect db metadata during credential recovery: {e}"),
            )
        })?;
        #[cfg(unix)]
        let expected_uid = db_meta.uid();
        #[cfg(not(unix))]
        let expected_uid = {
            let _ = db_meta;
            1u32
        };
        self.reconcile_management_credentials_for_uid(credentials_dir, expected_uid)
    }

    fn reconcile_management_credentials_for_uid(
        &mut self,
        credentials_dir: &Path,
        expected_uid: u32,
    ) -> Result<usize, PatmatError> {
        self.credential_recovery_anomalies.clear();
        let Some(verified_dir) = open_verified_credentials_dir(credentials_dir, expected_uid)?
        else {
            return Ok(0);
        };
        let dir_file = verified_dir.file;
        let dir_identity = verified_dir.identity;

        let mut actions = 0usize;
        let result = (|| -> Result<(), PatmatError> {
            let mut candidates = BTreeSet::new();

            for (rec, _) in self.list_management_clients_with_active_counts()? {
                candidates.insert(rec.client_id);
            }

            let entry_names = read_dir_entry_names_at(&dir_file).map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("cannot read credentials directory during recovery: {e}"),
                )
            })?;
            verify_credentials_dir_fd(&dir_file, expected_uid, dir_identity)?;
            for name in entry_names {
                if name.starts_with('.') && name.ends_with(".tmp") {
                    if remove_safe_regular_file_at(
                        &dir_file,
                        dir_identity,
                        &name,
                        expected_uid,
                        "credential temp file",
                    )? {
                        actions += 1;
                    }
                } else if let Some(cid) = name.strip_suffix(".token") {
                    if is_safe_credential_client_id(cid) {
                        candidates.insert(cid.to_string());
                    }
                } else if let Some(cid) =
                    name.strip_prefix('.').and_then(|s| s.strip_suffix(".prev"))
                {
                    if is_safe_credential_client_id(cid) {
                        candidates.insert(cid.to_string());
                    }
                }
            }

            for cid in candidates {
                if !is_safe_credential_client_id(&cid) {
                    continue;
                }
                let token_name = format!("{cid}.token");
                let prev_name = format!(".{cid}.prev");
                let active_hash = self
                    .get_management_client(&cid)?
                    .filter(|r| r.revoked_at.is_none())
                    .map(|r| r.credential_hash);

                match active_hash {
                    Some(expected_hash) => {
                        verify_credentials_dir_fd(&dir_file, expected_uid, dir_identity)?;
                        let token_obs =
                            read_safe_credential_hash_at(&dir_file, &token_name, expected_uid);
                        match token_obs {
                            CredentialObservation::UnsafeFile => {
                                return Err(store_err(
                                    ErrorCode::StoreFailure,
                                    format!(
                                        "refusing unsafe credential file for client {cid} during recovery (symlink, non-regular file, or wrong owner)"
                                    ),
                                ));
                            }
                            CredentialObservation::IoError(e) => {
                                return Err(store_err(
                                    ErrorCode::StoreFailure,
                                    format!(
                                        "cannot read credential file for client {cid} during recovery: {e}"
                                    ),
                                ));
                            }
                            CredentialObservation::Valid(h)
                                if constant_time_eq(&h, &expected_hash) =>
                            {
                                if remove_safe_regular_file_at(
                                    &dir_file,
                                    dir_identity,
                                    &prev_name,
                                    expected_uid,
                                    &format!("credential backup for client {cid}"),
                                )? {
                                    actions += 1;
                                }
                            }
                            #[cfg(unix)]
                            CredentialObservation::UnsafePermissions(mode) => {
                                verify_credentials_dir_fd(&dir_file, expected_uid, dir_identity)?;
                                let prev_obs = read_safe_credential_hash_at(
                                    &dir_file,
                                    &prev_name,
                                    expected_uid,
                                );
                                match prev_obs {
                                    CredentialObservation::Valid(h)
                                        if constant_time_eq(&h, &expected_hash) =>
                                    {
                                        restore_private_prev_to_token_at(
                                            &dir_file,
                                            dir_identity,
                                            &prev_name,
                                            &token_name,
                                            expected_uid,
                                            &cid,
                                        )?;
                                        actions += 1;
                                        emit_credential_recovery_anomaly(
                                            &mut self.credential_recovery_anomalies,
                                            &cid,
                                            mode,
                                            true,
                                            "restored private file permissions and SQLite consistency from backup; credential was NOT rotated—re-pair or revoke if exposure is suspected",
                                        );
                                    }
                                    CredentialObservation::UnsafeFile => {
                                        return Err(store_err(
                                            ErrorCode::StoreFailure,
                                            format!(
                                                "refusing unsafe credential backup for client {cid} during recovery (symlink, non-regular file, or wrong owner)"
                                            ),
                                        ));
                                    }
                                    CredentialObservation::IoError(e) => {
                                        return Err(store_err(
                                            ErrorCode::StoreFailure,
                                            format!(
                                                "cannot read credential backup for client {cid} during recovery: {e}"
                                            ),
                                        ));
                                    }
                                    CredentialObservation::Missing
                                    | CredentialObservation::UnsafePermissions(_) => {
                                        emit_credential_recovery_anomaly(
                                            &mut self.credential_recovery_anomalies,
                                            &cid,
                                            mode,
                                            false,
                                            "credential file has unsafe permissions and no valid private backup; original file retained and refused by runtime—re-pair or revoke this client",
                                        );
                                    }
                                    CredentialObservation::Valid(_)
                                    | CredentialObservation::Malformed => {
                                        if remove_safe_regular_file_at(
                                            &dir_file,
                                            dir_identity,
                                            &prev_name,
                                            expected_uid,
                                            &format!("stale credential backup for client {cid}"),
                                        )? {
                                            actions += 1;
                                        }
                                        emit_credential_recovery_anomaly(
                                            &mut self.credential_recovery_anomalies,
                                            &cid,
                                            mode,
                                            false,
                                            "credential file has unsafe permissions and no valid private backup; original file retained and refused by runtime—re-pair or revoke this client",
                                        );
                                    }
                                }
                            }
                            CredentialObservation::Missing
                            | CredentialObservation::Valid(_)
                            | CredentialObservation::Malformed => {
                                verify_credentials_dir_fd(&dir_file, expected_uid, dir_identity)?;
                                let prev_obs = read_safe_credential_hash_at(
                                    &dir_file,
                                    &prev_name,
                                    expected_uid,
                                );
                                match prev_obs {
                                    CredentialObservation::Valid(h)
                                        if constant_time_eq(&h, &expected_hash) =>
                                    {
                                        // Crash occurred after file publish / revoke staging before
                                        // SQLite commit: atomically restore the verified private
                                        // backup matching SQLite's active hash.
                                        restore_private_prev_to_token_at(
                                            &dir_file,
                                            dir_identity,
                                            &prev_name,
                                            &token_name,
                                            expected_uid,
                                            &cid,
                                        )?;
                                        actions += 1;
                                    }
                                    CredentialObservation::UnsafeFile => {
                                        return Err(store_err(
                                            ErrorCode::StoreFailure,
                                            format!(
                                                "refusing unsafe credential backup for client {cid} during recovery (symlink, non-regular file, or wrong owner)"
                                            ),
                                        ));
                                    }
                                    CredentialObservation::IoError(e) => {
                                        return Err(store_err(
                                            ErrorCode::StoreFailure,
                                            format!(
                                                "cannot read credential backup for client {cid} during recovery: {e}"
                                            ),
                                        ));
                                    }
                                    #[cfg(unix)]
                                    CredentialObservation::UnsafePermissions(prev_mode) => {
                                        if !matches!(token_obs, CredentialObservation::Missing)
                                            && remove_safe_regular_file_at(
                                                &dir_file,
                                                dir_identity,
                                                &token_name,
                                                expected_uid,
                                                &format!("stale credential file for client {cid}"),
                                            )?
                                        {
                                            actions += 1;
                                        }
                                        emit_credential_recovery_anomaly(
                                            &mut self.credential_recovery_anomalies,
                                            &cid,
                                            prev_mode,
                                            false,
                                            "credential backup has unsafe permissions and cannot be restored; backup retained and refused—re-pair or revoke this client",
                                        );
                                    }
                                    CredentialObservation::Missing
                                    | CredentialObservation::Valid(_)
                                    | CredentialObservation::Malformed => {
                                        // Neither file matches DB's active generation: purge
                                        // stale/mismatched safe regular leftovers so two
                                        // generations can never coexist.
                                        if !matches!(prev_obs, CredentialObservation::Missing)
                                            && remove_safe_regular_file_at(
                                                &dir_file,
                                                dir_identity,
                                                &prev_name,
                                                expected_uid,
                                                &format!(
                                                    "stale credential backup for client {cid}"
                                                ),
                                            )?
                                        {
                                            actions += 1;
                                        }
                                        if !matches!(token_obs, CredentialObservation::Missing)
                                            && remove_safe_regular_file_at(
                                                &dir_file,
                                                dir_identity,
                                                &token_name,
                                                expected_uid,
                                                &format!("stale credential file for client {cid}"),
                                            )?
                                        {
                                            actions += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        if remove_safe_regular_file_at(
                            &dir_file,
                            dir_identity,
                            &token_name,
                            expected_uid,
                            &format!("revoked/orphan credential file for client {cid}"),
                        )? {
                            actions += 1;
                        }
                        if remove_safe_regular_file_at(
                            &dir_file,
                            dir_identity,
                            &prev_name,
                            expected_uid,
                            &format!("revoked/orphan credential backup for client {cid}"),
                        )? {
                            actions += 1;
                        }
                    }
                }
            }
            Ok(())
        })();

        if actions > 0 {
            sync_credentials_dir_best_effort(&dir_file);
        }
        result.map(|()| actions)
    }

    /// Record a new active desktop management connection after atomically re-verifying inside the
    /// `IMMEDIATE` transaction that the paired client is still active (`revoked_at IS NULL`) and
    /// matches the exact `(expected_credential_hash, expected_paired_at)` pairing generation (F7).
    pub fn open_management_connection(
        &mut self,
        connection_id: &str,
        client_id: &str,
        conversation_id: Option<&str>,
        expected_credential_hash: &[u8],
        expected_paired_at: i64,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("open mgmt conn tx: {e}")))?;

        let client_row: Option<(Vec<u8>, i64, Option<i64>)> = tx
            .query_row(
                "SELECT credential_hash, paired_at, revoked_at
                 FROM management_clients WHERE client_id = ?1",
                params![client_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("verify mgmt client in open_management_connection: {e}"),
                )
            })?;
        let Some((cred_hash, paired_at, revoked_at)) = client_row else {
            return Err(PatmatError::new(
                ErrorCode::CredentialRevoked,
                format!("desktop client {client_id} is no longer paired; connection rejected."),
            )
            .with_stage("auth"));
        };
        if revoked_at.is_some()
            || paired_at != expected_paired_at
            || !constant_time_eq(&cred_hash, expected_credential_hash)
        {
            return Err(PatmatError::new(
                ErrorCode::CredentialRevoked,
                format!(
                    "desktop client {client_id} was revoked or re-paired during handshake; connection rejected."
                ),
            )
            .with_stage("auth"));
        }

        tx.execute(
            "INSERT INTO management_connections (connection_id, client_id, conversation_id, connected_at, disconnected_at)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![connection_id, client_id, conversation_id, now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert mgmt conn: {e}")))?;
        tx.execute(
            "UPDATE management_clients SET last_used_at = ?1 WHERE client_id = ?2",
            params![now_ms, client_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("touch mgmt client: {e}")))?;
        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit open mgmt conn: {e}"),
            )
        })?;
        Ok(())
    }

    /// Mark an active management connection disconnected.
    pub fn close_management_connection(
        &mut self,
        connection_id: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        self.conn
            .execute(
                "UPDATE management_connections SET disconnected_at = ?1
                 WHERE connection_id = ?2 AND disconnected_at IS NULL",
                params![now_ms, connection_id],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("close mgmt conn: {e}")))?;
        Ok(())
    }

    /// Look up a management connection record by `connection_id`.
    pub fn get_management_connection(
        &self,
        connection_id: &str,
    ) -> Result<Option<ManagementConnectionRecord>, PatmatError> {
        self.conn
            .query_row(
                "SELECT connection_id, client_id, conversation_id, connected_at, disconnected_at
                 FROM management_connections WHERE connection_id = ?1",
                params![connection_id],
                |row| {
                    Ok(ManagementConnectionRecord {
                        connection_id: row.get(0)?,
                        client_id: row.get(1)?,
                        conversation_id: row.get(2)?,
                        connected_at: row.get(3)?,
                        disconnected_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("get mgmt conn: {e}")))
    }

    /// Run retention cleanup using the default Phase 1 retention windows (7/7/30/30/90 days,
    /// max 2 migration backups). Preserves rows referenced by foreign keys and NEVER expires
    /// `long_term_cards`.
    pub fn run_cleanup(&mut self, now_ms: i64) -> Result<CleanupReport, PatmatError> {
        self.run_cleanup_with_policy(now_ms, &RetentionConfig::default())
    }

    /// Run retention cleanup with an explicit [`RetentionConfig`] (Issue #33; rulings Q10).
    ///
    /// - Recomputes `asks.expires_at` and `notices.expires_at` from canonical creation/reply/failure
    ///   timestamps so both shortening and lengthening configured retention windows take effect.
    /// - Strictly exempts `long_term_cards` and active (non-revoked) `management_clients`.
    /// - Deletes all v1 and v2 child rows in strict FK order (`PRAGMA foreign_key_check` = 0).
    pub fn run_cleanup_with_policy(
        &mut self,
        now_ms: i64,
        policy: &RetentionConfig,
    ) -> Result<CleanupReport, PatmatError> {
        let notice_ms = retention_days_to_ms(policy.notice_days);
        let tombstone_ms = retention_days_to_ms(policy.tombstone_days);
        let ended_inst_ms = retention_days_to_ms(policy.ended_instance_days);
        let answered_ask_ms = retention_days_to_ms(policy.answered_ask_days);
        let open_ask_ms = retention_days_to_ms(policy.open_ask_days);

        let mut report = CleanupReport::default();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup tx: {e}")))?;

        // Reconcile persisted `expires_at` columns against the active retention policy so
        // configured windows take effect immediately on existing asks and notices.
        tx.execute(
            "UPDATE asks
             SET expires_at = (SELECT r.saved_at FROM replies r WHERE r.ask_id = asks.id) + ?1
             WHERE EXISTS (SELECT 1 FROM replies r WHERE r.ask_id = asks.id)",
            params![answered_ask_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("reconcile answered ask retention: {e}"),
            )
        })?;

        // S2 / FIX-09: Completed auto-result tasks (`task_results_meta.completed_at IS NOT NULL`)
        // use `answered_ask_days` from their completion timestamp (never reset back to `open_ask_days`),
        // while keeping explicit `replies.saved_at` authoritative when present.
        if self.schema_version >= 4 {
            tx.execute(
                "UPDATE asks
                 SET expires_at = (
                     SELECT m.completed_at FROM task_results_meta m
                     WHERE m.ask_id = asks.id
                       AND m.result_mode = 'auto_result'
                       AND m.result_source = 'auto_transcript'
                       AND m.completed_at IS NOT NULL
                 ) + ?1
                 WHERE NOT EXISTS (SELECT 1 FROM replies r WHERE r.ask_id = asks.id)
                   AND EXISTS (
                       SELECT 1 FROM task_results_meta m
                       WHERE m.ask_id = asks.id
                         AND m.result_mode = 'auto_result'
                         AND m.result_source = 'auto_transcript'
                         AND m.completed_at IS NOT NULL
                   )",
                params![answered_ask_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("reconcile auto-completed ask retention: {e}"),
                )
            })?;
        }

        let failed_sql = if self.schema_version >= 4 {
            "UPDATE asks
             SET expires_at = COALESCE(
                 (SELECT d.finished_at FROM deliveries d WHERE d.message_kind = 'ask' AND d.message_id = asks.id),
                 created_at
             ) + ?1
             WHERE NOT EXISTS (SELECT 1 FROM replies r WHERE r.ask_id = asks.id)
               AND NOT EXISTS (
                   SELECT 1 FROM task_results_meta m
                   WHERE m.ask_id = asks.id
                     AND m.result_mode = 'auto_result'
                     AND m.result_source = 'auto_transcript'
                     AND m.completed_at IS NOT NULL
               )
               AND EXISTS (
                   SELECT 1 FROM deliveries d
                   WHERE d.message_kind = 'ask' AND d.message_id = asks.id AND d.state = 'failed'
               )"
        } else {
            "UPDATE asks
             SET expires_at = COALESCE(
                 (SELECT d.finished_at FROM deliveries d WHERE d.message_kind = 'ask' AND d.message_id = asks.id),
                 created_at
             ) + ?1
             WHERE NOT EXISTS (SELECT 1 FROM replies r WHERE r.ask_id = asks.id)
               AND EXISTS (
                   SELECT 1 FROM deliveries d
                   WHERE d.message_kind = 'ask' AND d.message_id = asks.id AND d.state = 'failed'
               )"
        };
        tx.execute(failed_sql, params![answered_ask_ms])
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("reconcile failed ask retention: {e}"),
                )
            })?;

        let open_sql = if self.schema_version >= 4 {
            "UPDATE asks
             SET expires_at = created_at + ?1
             WHERE NOT EXISTS (SELECT 1 FROM replies r WHERE r.ask_id = asks.id)
               AND NOT EXISTS (
                   SELECT 1 FROM task_results_meta m
                   WHERE m.ask_id = asks.id
                     AND m.result_mode = 'auto_result'
                     AND m.result_source = 'auto_transcript'
                     AND m.completed_at IS NOT NULL
               )
               AND NOT EXISTS (
                   SELECT 1 FROM deliveries d
                   WHERE d.message_kind = 'ask' AND d.message_id = asks.id AND d.state = 'failed'
               )"
        } else {
            "UPDATE asks
             SET expires_at = created_at + ?1
             WHERE NOT EXISTS (SELECT 1 FROM replies r WHERE r.ask_id = asks.id)
               AND NOT EXISTS (
                   SELECT 1 FROM deliveries d
                   WHERE d.message_kind = 'ask' AND d.message_id = asks.id AND d.state = 'failed'
               )"
        };
        tx.execute(open_sql, params![open_ask_ms]).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("reconcile open ask retention: {e}"),
            )
        })?;

        tx.execute(
            "UPDATE notices SET expires_at = created_at + ?1",
            params![notice_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("reconcile notice retention: {e}"),
            )
        })?;

        let tombstone_cutoff = now_ms.saturating_sub(tombstone_ms);
        report.expired_tombstones = tx
            .execute(
                "DELETE FROM expired_tombstones WHERE expired_at <= ?1",
                params![tombstone_cutoff],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup tombstones: {e}")))?;

        let inst_cutoff = now_ms.saturating_sub(ended_inst_ms);

        // X2: For v2 schemas, protect asks belonging to live sub-agents (`instances.ended_at IS NULL`)
        // that either:
        //   1) have an unclosed managed turn (`state != 'closed'`: active/awaiting_reply/stopping), or
        //   2) hold the highest turn number (`MAX(turn)`) for that live child instance so subsequent
        //      turns (`COALESCE(MAX(turn), 0) + 1`) never reset to 1 or reuse prior turn numbers.
        // Protected rows remain intact (no tombstone, no partial deletion) until superseded by a
        // newer turn or until the child instance ends (`ended_at IS NOT NULL`).
        const LIVE_PROTECTED_MANAGED_ASK_IDS_SQL: &str = "SELECT mt.ask_id
            FROM managed_turns mt
            JOIN instances i ON i.instance_id = mt.child_instance_id
            WHERE i.ended_at IS NULL
              AND (
                mt.state != 'closed'
                OR mt.turn = (
                  SELECT MAX(mt2.turn)
                  FROM managed_turns mt2
                  WHERE mt2.child_instance_id = mt.child_instance_id
                )
              )";

        // Tombstone expired open asks for 7 additional days before deleting expired asks (Q10).
        // For schema v5+, ONLY pin `delivery_unknown` rows whose `delivery_resolutions` row is
        // still `'pending'` (or missing); resolved `delivery_unknown` rows (`auto_confirmed_received`,
        // `human_confirm_received`, `human_abandoned`, `human_redispatched`) MUST expire and prune
        // cleanly once past retention TTL (`docs/privacy-and-retention.md` §3; Standards #8).
        let active_or_paused_queue_ids_sql = if self.schema_version >= 5 {
            "SELECT dq.message_id FROM delivery_queue dq
             LEFT JOIN delivery_resolutions dr ON dr.message_id = dq.message_id
             WHERE dq.state IN ('queued', 'sending')
                OR (dq.state = 'delivery_unknown' AND (dr.message_id IS NULL OR dr.resolution_state = 'pending'))
             UNION
             SELECT paused_item_id FROM target_queue_states WHERE paused_item_id IS NOT NULL"
        } else {
            "SELECT message_id FROM delivery_queue
             WHERE state IN ('queued', 'sending', 'delivery_unknown')
             UNION
             SELECT paused_item_id FROM target_queue_states WHERE paused_item_id IS NOT NULL"
        };

        let tombstone_sql = if self.schema_version >= 3 {
            format!(
                "INSERT OR IGNORE INTO expired_tombstones (id, expired_at)
                 SELECT a.id, ?1
                 FROM asks a
                 LEFT JOIN replies r ON r.ask_id = a.id
                 WHERE a.expires_at <= ?1
                   AND r.ask_id IS NULL
                   AND a.id NOT IN ({LIVE_PROTECTED_MANAGED_ASK_IDS_SQL})
                   AND a.id NOT IN ({active_or_paused_queue_ids_sql})"
            )
        } else if self.schema_version >= 2 {
            format!(
                "INSERT OR IGNORE INTO expired_tombstones (id, expired_at)
                 SELECT a.id, ?1
                 FROM asks a
                 LEFT JOIN replies r ON r.ask_id = a.id
                 WHERE a.expires_at <= ?1
                   AND r.ask_id IS NULL
                   AND a.id NOT IN ({LIVE_PROTECTED_MANAGED_ASK_IDS_SQL})"
            )
        } else {
            "INSERT OR IGNORE INTO expired_tombstones (id, expired_at)
             SELECT a.id, ?1
             FROM asks a
             LEFT JOIN replies r ON r.ask_id = a.id
             WHERE a.expires_at <= ?1 AND r.ask_id IS NULL"
                .to_string()
        };
        tx.execute(&tombstone_sql, params![now_ms]).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("tombstone expired asks: {e}"),
            )
        })?;

        // MF-08 (rulings Q10): bump `operations.updated_at = now_ms` for every operation detaching
        // from an expiring ask/reply/notice or closing spawn_relation/v2 row right now, so detached
        // operations survive for 7 additional days post-expiry (`result --operation` tombstone window).
        let expiring_asks_subquery = if self.schema_version >= 3 {
            format!(
                "SELECT id FROM asks WHERE expires_at <= ?1
                 AND id NOT IN ({LIVE_PROTECTED_MANAGED_ASK_IDS_SQL})
                 AND id NOT IN ({active_or_paused_queue_ids_sql})"
            )
        } else if self.schema_version >= 2 {
            format!(
                "SELECT id FROM asks WHERE expires_at <= ?1 AND id NOT IN ({LIVE_PROTECTED_MANAGED_ASK_IDS_SQL})"
            )
        } else {
            "SELECT id FROM asks WHERE expires_at <= ?1".to_string()
        };
        let expiring_notices_subquery = if self.schema_version >= 3 {
            format!(
                "SELECT id FROM notices WHERE expires_at <= ?1 AND id NOT IN ({active_or_paused_queue_ids_sql})"
            )
        } else {
            "SELECT id FROM notices WHERE expires_at <= ?1".to_string()
        };
        let extend_ops_sql = format!(
            "UPDATE operations
             SET updated_at = ?1
             WHERE operation_id IN (
                 SELECT operation_id FROM asks WHERE id IN ({expiring_asks_subquery})
                 UNION
                 SELECT operation_id FROM replies WHERE ask_id IN ({expiring_asks_subquery})
                 UNION
                 SELECT operation_id FROM notices WHERE id IN ({expiring_notices_subquery})
                 UNION
                 SELECT operation_id FROM spawn_relations WHERE ended_at IS NOT NULL AND ended_at <= ?2
             )"
        );
        tx.execute(&extend_ops_sql, params![now_ms, inst_cutoff])
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("extend detaching operations retention: {e}"),
                )
            })?;

        if self.schema_version >= 2 {
            tx.execute(
                "UPDATE operations
                 SET updated_at = ?1
                 WHERE operation_id IN (
                     SELECT operation_id FROM after_start_states
                     WHERE child_instance_id IN (
                         SELECT instance_id FROM instances WHERE ended_at IS NOT NULL AND ended_at <= ?2
                     )
                     UNION
                     SELECT operation_id FROM spawn_reservations
                     WHERE released_at IS NOT NULL AND released_at <= ?2
                 )",
                params![now_ms, inst_cutoff],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("extend detaching v2 operations retention: {e}"),
                )
            })?;
        }

        tx.execute(
            &format!("DELETE FROM notifications WHERE ask_id IN ({expiring_asks_subquery})"),
            params![now_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("cleanup ask notifications: {e}"),
            )
        })?;

        tx.execute(
            &format!("DELETE FROM replies WHERE ask_id IN ({expiring_asks_subquery})"),
            params![now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup ask replies: {e}")))?;

        if self.schema_version >= 2 {
            // Delete managed_turns referencing expiring asks BEFORE deleting asks to satisfy FK.
            // Never deletes unclosed turns or the highest-turn watermark of a live child instance.
            report.expired_managed_turns = tx
                .execute(
                    &format!(
                        "DELETE FROM managed_turns WHERE ask_id IN ({expiring_asks_subquery})"
                    ),
                    params![now_ms],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("cleanup managed_turns: {e}"),
                    )
                })?;
        }

        if self.schema_version >= 5 {
            // Collect resolved expiring `delivery_resolutions` message_ids FIRST and delete BOTH
            // `delivery_resolutions` and their `delivery_queue` rows in strict FK order BEFORE
            // subsequent `expiring_asks_subquery` / `expiring_notices_subquery` deletes execute
            // (so deleting `delivery_resolutions` never causes `dr.message_id IS NULL` to re-pin
            // resolved `delivery_unknown` rows!).
            let resolved_expiring_ids: Vec<String> = {
                let sql = format!(
                    "SELECT dr.message_id
                     FROM delivery_resolutions dr
                     JOIN delivery_queue dq ON dq.message_id = dr.message_id
                     WHERE dr.resolution_state != 'pending'
                       AND dq.state NOT IN ('queued', 'sending')
                       AND dq.message_id NOT IN (
                           SELECT paused_item_id FROM target_queue_states WHERE paused_item_id IS NOT NULL
                       )
                       AND (
                           dq.message_id IN ({expiring_asks_subquery})
                           OR dq.message_id IN ({expiring_notices_subquery})
                       )"
                );
                let mut stmt = tx.prepare(&sql).map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare resolved delivery_resolutions cleanup: {e}"),
                    )
                })?;
                let rows = stmt
                    .query_map(params![now_ms], |row| row.get::<_, String>(0))
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query resolved delivery_resolutions cleanup: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read resolved delivery_resolutions cleanup: {e}"),
                    )
                })?
            };
            if !resolved_expiring_ids.is_empty() {
                let mut del_res = tx
                    .prepare("DELETE FROM delivery_resolutions WHERE message_id = ?1")
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("prepare delete delivery_resolutions: {e}"),
                        )
                    })?;
                let mut del_dq = tx
                    .prepare("DELETE FROM delivery_queue WHERE message_id = ?1")
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("prepare delete resolved delivery_queue: {e}"),
                        )
                    })?;
                for msg_id in &resolved_expiring_ids {
                    del_res.execute(params![msg_id]).map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("cleanup delivery_resolutions: {e}"),
                        )
                    })?;
                    del_dq.execute(params![msg_id]).map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("cleanup resolved delivery_queue: {e}"),
                        )
                    })?;
                }
            }
        }

        if self.schema_version >= 3 {
            // Delete expired terminal delivery_queue rows referencing expiring asks/notices BEFORE
            // deleting asks, notices, instances, or operations (strict FK order).
            tx.execute(
                &format!(
                    "DELETE FROM delivery_queue
                     WHERE state NOT IN ('queued', 'sending', 'delivery_unknown')
                       AND message_id NOT IN (
                           SELECT paused_item_id FROM target_queue_states WHERE paused_item_id IS NOT NULL
                       )
                       AND (
                           message_id IN ({expiring_asks_subquery})
                           OR message_id IN ({expiring_notices_subquery})
                       )"
                ),
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("cleanup delivery_queue: {e}"),
                )
            })?;
        }

        tx.execute(
            &format!(
                "DELETE FROM deliveries
                 WHERE message_kind = 'ask'
                   AND message_id IN ({expiring_asks_subquery})"
            ),
            params![now_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("cleanup ask deliveries: {e}"),
            )
        })?;

        if self.schema_version >= 4 {
            tx.execute(
                &format!("DELETE FROM result_revisions WHERE ask_id IN ({expiring_asks_subquery})"),
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("cleanup result_revisions: {e}"),
                )
            })?;
            tx.execute(
                &format!(
                    "DELETE FROM task_results_meta WHERE ask_id IN ({expiring_asks_subquery})"
                ),
                params![now_ms],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("cleanup task_results_meta: {e}"),
                )
            })?;
        }

        report.expired_asks = tx
            .execute(
                &format!("DELETE FROM asks WHERE id IN ({expiring_asks_subquery})"),
                params![now_ms],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup asks: {e}")))?;

        // Delete notice delivery metadata alongside expired notices (rulings Q10: 7 days).
        tx.execute(
            &format!(
                "DELETE FROM deliveries
                 WHERE message_kind = 'tell'
                   AND message_id IN ({expiring_notices_subquery})"
            ),
            params![now_ms],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("cleanup notice deliveries: {e}"),
            )
        })?;

        report.expired_notices = tx
            .execute(
                &format!("DELETE FROM notices WHERE id IN ({expiring_notices_subquery})"),
                params![now_ms],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup notices: {e}")))?;

        // MF-08 (rulings Q10): delete closed spawn_relations after 30 days BEFORE cleaning ended
        // instances and detached operations so closed relations do not pin instances/ops forever.
        report.expired_spawn_relations = tx
            .execute(
                "DELETE FROM spawn_relations WHERE ended_at IS NOT NULL AND ended_at <= ?1",
                params![inst_cutoff],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("cleanup spawn relations: {e}"),
                )
            })?;

        if self.schema_version >= 2 {
            // Phase 2 v2 cleanup in strict FK order; `long_term_cards` is strictly EXEMPT!
            report.expired_after_start_states = tx
                .execute(
                    "DELETE FROM after_start_states
                     WHERE child_instance_id IN (
                         SELECT instance_id FROM instances WHERE ended_at IS NOT NULL AND ended_at <= ?1
                     )",
                    params![inst_cutoff],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("cleanup after_start_states: {e}"),
                    )
                })?;

            report.expired_card_projections = tx
                .execute(
                    "DELETE FROM card_projections
                     WHERE instance_id IN (
                         SELECT instance_id FROM instances WHERE ended_at IS NOT NULL AND ended_at <= ?1
                     )",
                    params![inst_cutoff],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("cleanup card_projections: {e}"),
                    )
                })?;

            report.expired_spawn_reservations = tx
                .execute(
                    "DELETE FROM spawn_reservations
                     WHERE released_at IS NOT NULL AND released_at <= ?1",
                    params![inst_cutoff],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("cleanup spawn_reservations: {e}"),
                    )
                })?;
        }

        if self.schema_version >= 3 {
            tx.execute(
                "DELETE FROM target_queue_states
                 WHERE paused_reason IS NULL
                   AND target_instance_id IN (
                       SELECT instance_id FROM instances WHERE ended_at IS NOT NULL AND ended_at <= ?1
                   )",
                params![inst_cutoff],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("cleanup target_queue_states: {e}"),
                )
            })?;
        }

        if self.schema_version >= notifications::NOTIFICATION_JOBS_SCHEMA_VERSION {
            report.expired_notification_jobs =
                notifications::prune_expired_notification_jobs_in_tx(
                    &tx,
                    self.schema_version,
                    now_ms,
                    policy,
                )?;
        }

        let instances_cleanup_sql = if self.schema_version >= 6 {
            "DELETE FROM instances
             WHERE ended_at IS NOT NULL AND ended_at <= ?1
               AND instance_id NOT IN (SELECT from_id FROM asks WHERE from_type = 'agent')
               AND instance_id NOT IN (SELECT to_instance_id FROM asks)
               AND instance_id NOT IN (SELECT target_instance_id FROM deliveries)
               AND instance_id NOT IN (SELECT target_instance_id FROM delivery_queue)
               AND instance_id NOT IN (SELECT target_instance_id FROM delivery_resolutions)
               AND instance_id NOT IN (SELECT target_instance_id FROM target_queue_states)
               AND instance_id NOT IN (SELECT by_instance_id FROM replies)
               AND instance_id NOT IN (SELECT target_instance_id FROM notifications WHERE target_instance_id IS NOT NULL)
               AND instance_id NOT IN (SELECT target_instance_id FROM notification_jobs)
               AND instance_id NOT IN (SELECT from_instance_id FROM notices)
               AND instance_id NOT IN (SELECT to_instance_id FROM notices)
               AND instance_id NOT IN (SELECT child_instance_id FROM spawn_relations)
               AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_relations)
               AND instance_id NOT IN (SELECT child_instance_id FROM after_start_states)
               AND instance_id NOT IN (SELECT child_instance_id FROM managed_turns)
               AND instance_id NOT IN (SELECT parent_instance_id FROM managed_turns)
               AND instance_id NOT IN (SELECT instance_id FROM card_projections)
               AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_reservations)
               AND instance_id NOT IN (SELECT child_instance_id FROM spawn_reservations WHERE child_instance_id IS NOT NULL)"
        } else if self.schema_version >= 5 {
            "DELETE FROM instances
             WHERE ended_at IS NOT NULL AND ended_at <= ?1
               AND instance_id NOT IN (SELECT from_id FROM asks WHERE from_type = 'agent')
               AND instance_id NOT IN (SELECT to_instance_id FROM asks)
               AND instance_id NOT IN (SELECT target_instance_id FROM deliveries)
               AND instance_id NOT IN (SELECT target_instance_id FROM delivery_queue)
               AND instance_id NOT IN (SELECT target_instance_id FROM delivery_resolutions)
               AND instance_id NOT IN (SELECT target_instance_id FROM target_queue_states)
               AND instance_id NOT IN (SELECT by_instance_id FROM replies)
               AND instance_id NOT IN (SELECT target_instance_id FROM notifications WHERE target_instance_id IS NOT NULL)
               AND instance_id NOT IN (SELECT from_instance_id FROM notices)
               AND instance_id NOT IN (SELECT to_instance_id FROM notices)
               AND instance_id NOT IN (SELECT child_instance_id FROM spawn_relations)
               AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_relations)
               AND instance_id NOT IN (SELECT child_instance_id FROM after_start_states)
               AND instance_id NOT IN (SELECT child_instance_id FROM managed_turns)
               AND instance_id NOT IN (SELECT parent_instance_id FROM managed_turns)
               AND instance_id NOT IN (SELECT instance_id FROM card_projections)
               AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_reservations)
               AND instance_id NOT IN (SELECT child_instance_id FROM spawn_reservations WHERE child_instance_id IS NOT NULL)"
        } else if self.schema_version >= 3 {
            "DELETE FROM instances
             WHERE ended_at IS NOT NULL AND ended_at <= ?1
               AND instance_id NOT IN (SELECT from_id FROM asks WHERE from_type = 'agent')
               AND instance_id NOT IN (SELECT to_instance_id FROM asks)
               AND instance_id NOT IN (SELECT target_instance_id FROM deliveries)
               AND instance_id NOT IN (SELECT target_instance_id FROM delivery_queue)
               AND instance_id NOT IN (SELECT target_instance_id FROM target_queue_states)
               AND instance_id NOT IN (SELECT by_instance_id FROM replies)
               AND instance_id NOT IN (SELECT target_instance_id FROM notifications WHERE target_instance_id IS NOT NULL)
               AND instance_id NOT IN (SELECT from_instance_id FROM notices)
               AND instance_id NOT IN (SELECT to_instance_id FROM notices)
               AND instance_id NOT IN (SELECT child_instance_id FROM spawn_relations)
               AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_relations)
               AND instance_id NOT IN (SELECT child_instance_id FROM after_start_states)
               AND instance_id NOT IN (SELECT child_instance_id FROM managed_turns)
               AND instance_id NOT IN (SELECT parent_instance_id FROM managed_turns)
               AND instance_id NOT IN (SELECT instance_id FROM card_projections)
               AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_reservations)
               AND instance_id NOT IN (SELECT child_instance_id FROM spawn_reservations WHERE child_instance_id IS NOT NULL)"
        } else if self.schema_version >= 2 {
            "DELETE FROM instances
             WHERE ended_at IS NOT NULL AND ended_at <= ?1
               AND instance_id NOT IN (SELECT from_id FROM asks WHERE from_type = 'agent')
               AND instance_id NOT IN (SELECT to_instance_id FROM asks)
               AND instance_id NOT IN (SELECT target_instance_id FROM deliveries)
               AND instance_id NOT IN (SELECT by_instance_id FROM replies)
               AND instance_id NOT IN (SELECT target_instance_id FROM notifications WHERE target_instance_id IS NOT NULL)
               AND instance_id NOT IN (SELECT from_instance_id FROM notices)
               AND instance_id NOT IN (SELECT to_instance_id FROM notices)
               AND instance_id NOT IN (SELECT child_instance_id FROM spawn_relations)
               AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_relations)
               AND instance_id NOT IN (SELECT child_instance_id FROM after_start_states)
               AND instance_id NOT IN (SELECT child_instance_id FROM managed_turns)
               AND instance_id NOT IN (SELECT parent_instance_id FROM managed_turns)
               AND instance_id NOT IN (SELECT instance_id FROM card_projections)
               AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_reservations)
               AND instance_id NOT IN (SELECT child_instance_id FROM spawn_reservations WHERE child_instance_id IS NOT NULL)"
        } else {
            "DELETE FROM instances
             WHERE ended_at IS NOT NULL AND ended_at <= ?1
               AND instance_id NOT IN (SELECT from_id FROM asks WHERE from_type = 'agent')
               AND instance_id NOT IN (SELECT to_instance_id FROM asks)
               AND instance_id NOT IN (SELECT target_instance_id FROM deliveries)
               AND instance_id NOT IN (SELECT by_instance_id FROM replies)
               AND instance_id NOT IN (SELECT target_instance_id FROM notifications WHERE target_instance_id IS NOT NULL)
               AND instance_id NOT IN (SELECT from_instance_id FROM notices)
               AND instance_id NOT IN (SELECT to_instance_id FROM notices)
               AND instance_id NOT IN (SELECT child_instance_id FROM spawn_relations)
               AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_relations)"
        };
        report.expired_instances = tx
            .execute(instances_cleanup_sql, params![inst_cutoff])
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup instances: {e}")))?;

        let op_cutoff = now_ms.saturating_sub(tombstone_ms);
        let ops_cleanup_sql = if self.schema_version >= 3 {
            "DELETE FROM operations
             WHERE updated_at <= ?1
               AND operation_id NOT IN (SELECT operation_id FROM asks)
               AND operation_id NOT IN (SELECT operation_id FROM deliveries)
               AND operation_id NOT IN (SELECT operation_id FROM delivery_queue)
               AND operation_id NOT IN (SELECT operation_id FROM replies)
               AND operation_id NOT IN (SELECT operation_id FROM notices)
               AND operation_id NOT IN (SELECT operation_id FROM spawn_relations)
               AND operation_id NOT IN (SELECT operation_id FROM after_start_states)
               AND operation_id NOT IN (SELECT operation_id FROM spawn_reservations)"
        } else if self.schema_version >= 2 {
            "DELETE FROM operations
             WHERE updated_at <= ?1
               AND operation_id NOT IN (SELECT operation_id FROM asks)
               AND operation_id NOT IN (SELECT operation_id FROM deliveries)
               AND operation_id NOT IN (SELECT operation_id FROM replies)
               AND operation_id NOT IN (SELECT operation_id FROM notices)
               AND operation_id NOT IN (SELECT operation_id FROM spawn_relations)
               AND operation_id NOT IN (SELECT operation_id FROM after_start_states)
               AND operation_id NOT IN (SELECT operation_id FROM spawn_reservations)"
        } else {
            "DELETE FROM operations
             WHERE updated_at <= ?1
               AND operation_id NOT IN (SELECT operation_id FROM asks)
               AND operation_id NOT IN (SELECT operation_id FROM deliveries)
               AND operation_id NOT IN (SELECT operation_id FROM replies)
               AND operation_id NOT IN (SELECT operation_id FROM notices)
               AND operation_id NOT IN (SELECT operation_id FROM spawn_relations)"
        };
        report.expired_operations = tx
            .execute(ops_cleanup_sql, params![op_cutoff])
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup operations: {e}")))?;

        // Q10: Disconnected management connections and revoked client metadata expire after 30 days
        // unless still referenced by live asks or connections.
        report.expired_management_connections = tx
            .execute(
                "DELETE FROM management_connections
                 WHERE disconnected_at IS NOT NULL AND disconnected_at <= ?1
                   AND connection_id NOT IN (SELECT from_connection_id FROM asks WHERE from_connection_id IS NOT NULL)",
                params![inst_cutoff],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("cleanup management connections: {e}"),
                )
            })?;

        report.expired_management_clients = tx
            .execute(
                "DELETE FROM management_clients
                 WHERE revoked_at IS NOT NULL AND revoked_at <= ?1
                   AND client_id NOT IN (SELECT client_id FROM management_connections)
                   AND ('mgr:' || client_id) NOT IN (SELECT from_id FROM asks WHERE from_type = 'management')",
                params![inst_cutoff],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("cleanup management clients: {e}"),
                )
            })?;

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup commit: {e}")))?;

        self.retention = policy.clone();
        report.pruned_backups =
            prune_backups_with_policy(&self.backup_dir, policy.max_migration_backups);
        Ok(report)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WalMetadataStatus {
    /// `-wal` is absent (`NotFound`) or a 0-byte regular file (cleanly truncated).
    Clean,
    /// Regular `-wal` file with `len() > 0` (uncheckpointed transactions).
    UncheckpointedData,
    /// `-wal` could not be verified (non-`NotFound` stat error, symlink, or non-regular file).
    Unavailable(String),
}

fn wal_sidecar_path(db_path: &Path) -> PathBuf {
    let mut s = db_path.as_os_str().to_os_string();
    s.push("-wal");
    PathBuf::from(s)
}

fn classify_wal_metadata(
    wal_path: &Path,
    meta: std::io::Result<fs::Metadata>,
) -> WalMetadataStatus {
    match meta {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => WalMetadataStatus::Clean,
        Err(e) => WalMetadataStatus::Unavailable(format!(
            "could not stat {}: {e}; WAL state could not be verified (zero-write inspection)",
            wal_path.display()
        )),
        Ok(m) => {
            let ft = m.file_type();
            if ft.is_symlink() {
                WalMetadataStatus::Unavailable(format!(
                    "refused symlinked WAL file {}; WAL state could not be verified (zero-write inspection)",
                    wal_path.display()
                ))
            } else if !ft.is_file() {
                WalMetadataStatus::Unavailable(format!(
                    "{} is not a regular file; WAL state could not be verified (zero-write inspection)",
                    wal_path.display()
                ))
            } else if m.len() > 0 {
                WalMetadataStatus::UncheckpointedData
            } else {
                WalMetadataStatus::Clean
            }
        }
    }
}

/// Strictly read-only, zero-write inspection of `state.sqlite3` for `patmat uninstall` and
/// `patmat uninstall --dry-run` `Left in place:` reporting (Issue #33 AC2; SPEC-W2).
///
/// Guarantees:
/// - Never creates `state_dir`, `state.sqlite3`, `-wal`, or `-shm`.
/// - Never checkpoints, copies the DB, or wakes the daemon.
/// - Never follows symlinked database files.
/// - Never reads ask/reply message bodies or management credential hashes.
/// - Reports explicit [`SnapshotCompleteness`] (`Complete`, `MainDatabaseOnly`, `Unavailable`)
///   so callers never misinterpret uncheckpointed WAL or unreadable DB snapshots as definitive 0s.
pub fn inspect_personal_data_readonly(state_dir: &Path) -> PersonalDataSnapshot {
    let wal_path = wal_sidecar_path(&state_dir.join("state.sqlite3"));
    let wal_meta = fs::symlink_metadata(&wal_path);
    inspect_personal_data_readonly_with_wal_meta(state_dir, wal_meta)
}

/// Strictly read-only inspection of `management_clients` and active `management_connections`
/// counts for installer and `patmat manage desktop-plan` reporting (Issue #35 AC4).
///
/// Never creates `state.sqlite3`, refuses symlinked DB files, and returns `Ok(Vec::new())` if
/// no database exists yet. Credentials are NOT returned to callers of `desktop-plan` (callers
/// project non-secret metadata only).
pub fn inspect_management_clients_readonly(
    state_dir: &Path,
) -> Result<Vec<(ManagementClientRecord, usize)>, PatmatError> {
    let db_path = state_dir.join("state.sqlite3");
    match fs::symlink_metadata(&db_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(store_err(
                    ErrorCode::StoreFailure,
                    format!("refusing symlinked or non-regular DB {}", db_path.display()),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("cannot stat {}: {e}", db_path.display()),
            ));
        }
    }

    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("open read-only {}: {e}", db_path.display()),
        )
    })?;
    let _ = conn.busy_timeout(Duration::from_millis(500));

    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='management_clients')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    if !has_table {
        return Ok(Vec::new());
    }

    let mut stmt = conn
        .prepare(
            "SELECT c.client_id, c.client_type, c.display_name, c.origin_requirement,
                    c.credential_hash, c.paired_at, c.revoked_at, c.last_used_at,
                    (SELECT COUNT(*) FROM management_connections mc
                     WHERE mc.client_id = c.client_id AND mc.disconnected_at IS NULL)
             FROM management_clients c
             ORDER BY c.client_id",
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare readonly management_clients: {e}"),
            )
        })?;
    let rows = stmt
        .query_map([], |row| {
            let rec = ManagementClientRecord {
                client_id: row.get(0)?,
                client_type: row.get(1)?,
                display_name: row.get(2)?,
                origin_requirement: row.get(3)?,
                credential_hash: row.get(4)?,
                paired_at: row.get(5)?,
                revoked_at: row.get(6)?,
                last_used_at: row.get(7)?,
            };
            let count = row.get::<_, i64>(8).unwrap_or(0).max(0) as usize;
            Ok((rec, count))
        })
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("query readonly management_clients: {e}"),
            )
        })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("decode readonly management_clients: {e}"),
        )
    })
}

fn inspect_personal_data_readonly_with_wal_meta(
    state_dir: &Path,
    wal_meta: std::io::Result<fs::Metadata>,
) -> PersonalDataSnapshot {
    let db_path = state_dir.join("state.sqlite3");
    let wal_path = wal_sidecar_path(&db_path);
    let wal_status = classify_wal_metadata(&wal_path, wal_meta);

    let meta = match fs::symlink_metadata(&db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut snap = PersonalDataSnapshot {
                db_exists: false,
                db_readable: false,
                completeness: SnapshotCompleteness::Unavailable,
                ..PersonalDataSnapshot::default()
            };
            match wal_status {
                WalMetadataStatus::Clean => {}
                WalMetadataStatus::UncheckpointedData => {
                    snap.warning = Some(
                        "state.sqlite3 is missing while state.sqlite3-wal exists; personal data could not be verified (zero-write inspection)"
                            .to_string(),
                    );
                }
                WalMetadataStatus::Unavailable(warn) => {
                    snap.warning = Some(warn);
                }
            }
            return snap;
        }
        Err(e) => {
            return PersonalDataSnapshot {
                db_exists: true,
                db_readable: false,
                completeness: SnapshotCompleteness::Unavailable,
                warning: Some(format!("could not stat {}: {e}", db_path.display())),
                ..PersonalDataSnapshot::default()
            };
        }
    };
    let mut snap = PersonalDataSnapshot {
        db_exists: true,
        completeness: SnapshotCompleteness::Unavailable,
        ..PersonalDataSnapshot::default()
    };
    if meta.file_type().is_symlink() {
        snap.warning = Some(format!(
            "refused to read symlinked database {}",
            db_path.display()
        ));
        return snap;
    }
    if !meta.file_type().is_file() {
        snap.warning = Some(format!("{} is not a regular file", db_path.display()));
        return snap;
    }

    // Strictly zero-write inspection: ALWAYS open via `?mode=ro&immutable=1` so SQLite never
    // creates or mmaps/mutates `-shm` or `-wal` (even when uncheckpointed WAL+SHM already exist).
    let wal_has_uncheckpointed_data = match wal_status {
        WalMetadataStatus::Clean => false,
        WalMetadataStatus::UncheckpointedData => {
            snap.warning = Some(
                "uncheckpointed state.sqlite3-wal detected; counts reflect main database pages only and may be incomplete (zero-write inspection)"
                    .to_string(),
            );
            true
        }
        WalMetadataStatus::Unavailable(warn) => {
            snap.warning = Some(warn);
            return snap;
        }
    };
    let uri = sqlite_immutable_ro_uri(&db_path);
    let conn_res = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    );

    let conn = match conn_res {
        Ok(c) => c,
        Err(e) => {
            snap.warning = Some(format!("could not inspect {}: {e}", db_path.display()));
            return snap;
        }
    };
    let _ = conn.pragma_update(None, "query_only", "ON");
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");

    let user_ver: Result<i64, _> = conn.pragma_query_value(None, "user_version", |row| row.get(0));
    match user_ver {
        Ok(v) => {
            snap.schema_version = Some(v);
            snap.db_readable = true;
        }
        Err(e) => {
            snap.warning = Some(format!("could not read schema version: {e}"));
            return snap;
        }
    }

    let mut query_failed = false;

    match table_exists_ro(&conn, "long_term_cards") {
        Ok(true) => {
            let cards_res: Result<Vec<LongTermCardSummary>, rusqlite::Error> = conn
                .prepare(
                    "SELECT full_name, short, kind, project_root, worktree_root
                     FROM long_term_cards
                     ORDER BY full_name ASC, kind ASC",
                )
                .and_then(|mut stmt| {
                    let rows = stmt.query_map([], |row| {
                        Ok(LongTermCardSummary {
                            full_name: row.get(0)?,
                            short: row.get(1)?,
                            kind: row.get(2)?,
                            project_root: row.get(3)?,
                            worktree_root: row.get(4)?,
                        })
                    })?;
                    rows.collect()
                });
            match cards_res {
                Ok(cards) => snap.long_term_cards = cards,
                Err(e) => {
                    query_failed = true;
                    snap.warning = Some(format!("could not read long_term_cards: {e}"));
                }
            }
        }
        Ok(false) => {}
        Err(e) => {
            query_failed = true;
            snap.warning = Some(format!("could not inspect sqlite_master: {e}"));
        }
    }

    if !query_failed {
        match table_exists_ro(&conn, "management_clients") {
            Ok(true) => {
                let pairings_res: Result<Vec<ActiveManagementPairingSummary>, rusqlite::Error> =
                    conn.prepare(
                        "SELECT client_id, display_name, client_type, paired_at
                         FROM management_clients
                         WHERE revoked_at IS NULL
                         ORDER BY client_id ASC",
                    )
                    .and_then(|mut stmt| {
                        let rows = stmt.query_map([], |row| {
                            Ok(ActiveManagementPairingSummary {
                                client_id: row.get(0)?,
                                display_name: row.get(1)?,
                                client_type: row.get(2)?,
                                paired_at: row.get(3)?,
                            })
                        })?;
                        rows.collect()
                    });
                match pairings_res {
                    Ok(pairings) => snap.active_management_pairings = pairings,
                    Err(e) => {
                        query_failed = true;
                        snap.warning = Some(format!("could not read management_clients: {e}"));
                    }
                }
            }
            Ok(false) => {}
            Err(e) => {
                query_failed = true;
                snap.warning = Some(format!("could not inspect sqlite_master: {e}"));
            }
        }
    }

    if !query_failed {
        for (table, slot) in [
            ("asks", &mut snap.ask_count),
            ("replies", &mut snap.reply_count),
            ("notices", &mut snap.notice_count),
        ] {
            match table_exists_ro(&conn, table) {
                Ok(true) => match count_table_rows_ro(&conn, table) {
                    Ok(cnt) => *slot = cnt,
                    Err(e) => {
                        query_failed = true;
                        snap.warning = Some(format!("could not count {table}: {e}"));
                        break;
                    }
                },
                Ok(false) => {}
                Err(e) => {
                    query_failed = true;
                    snap.warning = Some(format!("could not inspect sqlite_master: {e}"));
                    break;
                }
            }
        }
    }

    snap.completeness = if query_failed {
        snap.db_readable = false;
        SnapshotCompleteness::Unavailable
    } else if wal_has_uncheckpointed_data {
        SnapshotCompleteness::MainDatabaseOnly
    } else {
        SnapshotCompleteness::Complete
    };

    snap
}

pub(crate) fn sqlite_immutable_ro_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut encoded = String::with_capacity(raw.len() + 32);
    encoded.push_str("file:");
    for ch in raw.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3F"),
            '#' => encoded.push_str("%23"),
            other => encoded.push(other),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    encoded
}

pub(crate) fn table_exists_ro(conn: &Connection, table: &str) -> Result<bool, rusqlite::Error> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
            params![table],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .is_some())
}

fn count_table_rows_ro(conn: &Connection, table: &str) -> Result<usize, rusqlite::Error> {
    let sql = match table {
        "asks" => "SELECT COUNT(*) FROM asks",
        "replies" => "SELECT COUNT(*) FROM replies",
        "notices" => "SELECT COUNT(*) FROM notices",
        _ => return Ok(0),
    };
    let n: i64 = conn.query_row(sql, [], |row| row.get(0))?;
    Ok(usize::try_from(n).unwrap_or(0))
}

/// Re-verify desktop pairing generation (`revoked_at IS NULL`, matching `paired_at` and
/// `credential_hash`) AND active `management_connections` row atomically inside `BEGIN IMMEDIATE`
/// (shared by `admit_ask_inner` and `queue::cancel_queue_item_inner`; F7 + Issue #40 AC3/AC4).
pub(crate) fn verify_desktop_admission_in_tx(
    tx: &Transaction<'_>,
    chk: &DesktopAdmissionCheck<'_>,
    action_label: &str,
) -> Result<(), PatmatError> {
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
                format!("verify desktop client in {action_label}: {e}"),
            )
        })?;
    let Some((cred_hash, paired_at, revoked_at)) = client_row else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop client {} is no longer paired; {action_label} refused.",
                chk.client_id
            ),
        )
        .with_stage("auth"));
    };
    if revoked_at.is_some() {
        return Err(PatmatError::new(
            ErrorCode::CredentialRevoked,
            format!(
                "desktop client {} was revoked before {action_label}; operation refused.",
                chk.client_id
            ),
        )
        .with_stage("auth"));
    }
    if paired_at != chk.expected_paired_at
        || !constant_time_eq(&cred_hash, chk.expected_credential_hash)
    {
        return Err(PatmatError::new(
            ErrorCode::CredentialRevoked,
            format!(
                "desktop client {} pairing generation changed before {action_label}; operation refused.",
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
                format!("verify management connection in {action_label}: {e}"),
            )
        })?;
    let Some((conn_client_id, disconnected_at)) = conn_row else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("management connection is no longer valid; {action_label} refused."),
        )
        .with_stage("auth"));
    };
    if conn_client_id != chk.client_id || disconnected_at.is_some() {
        return Err(PatmatError::new(
            ErrorCode::CredentialRevoked,
            format!(
                "management connection was disconnected or revoked before {action_label}; operation refused."
            ),
        )
        .with_stage("auth"));
    }
    Ok(())
}

fn load_ask_in_conn(
    conn: &Connection,
    schema_version: i64,
    ask_id: &str,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    let mut row_opt = conn
        .query_row(
            "SELECT
                a.id, a.operation_id, a.from_type, a.from_id, a.from_connection_id,
                a.from_conversation_id, a.from_address, a.from_session_id, a.from_pane_id,
                a.to_instance_id, ws.host, a.to_session_id, a.to_pane_id, a.to_address,
                a.subject, a.subject_source, a.body, a.created_at, a.expires_at,
                COALESCE(d.state, 'unknown'), d.host_code, a.execution, a.acceptance,
                r.operation_id, r.by_instance_id, r.by_address, r.kind, r.body, r.saved_at,
                n.state, n.error_code, d.evidence_json
             FROM asks a
             JOIN workspace_sessions ws ON ws.session_id = a.to_session_id
             LEFT JOIN deliveries d ON d.message_id = a.id
             LEFT JOIN replies r ON r.ask_id = a.id
             LEFT JOIN notifications n ON n.ask_id = a.id
             WHERE a.id = ?1",
            params![ask_id],
            |row| {
                let host_str: String = row.get(10)?;
                let to_host = if host_str == "hc" {
                    HostKind::Hc
                } else {
                    HostKind::Herdr
                };
                let src_str: String = row.get(15)?;
                let subject_source = if src_str == "explicit" {
                    SubjectSource::Explicit
                } else {
                    SubjectSource::Summary
                };
                let reply_op: Option<String> = row.get(23)?;
                let reply = match reply_op {
                    Some(op) => {
                        let kind_str: String = row.get(26)?;
                        let kind = if kind_str == "refusal" {
                            ReplyKind::Refusal
                        } else {
                            ReplyKind::Answer
                        };
                        Some(PersistedReplyRecord {
                            ask_id: row.get(0)?,
                            operation_id: op,
                            by_instance_id: row.get(24)?,
                            by_address: row.get(25)?,
                            kind,
                            body: row.get(27)?,
                            saved_at: row.get(28)?,
                        })
                    }
                    None => None,
                };
                let evidence_json: Option<String> = row.get(31)?;
                let replaced_by =
                    queue::extract_evidence_str(evidence_json.as_deref(), "replaced_by");
                let cancel_reason =
                    queue::extract_evidence_str(evidence_json.as_deref(), "cancel_reason");
                Ok(PersistedAskRecord {
                    id: row.get(0)?,
                    operation_id: row.get(1)?,
                    from_type: row.get(2)?,
                    from_id: row.get(3)?,
                    from_connection_id: row.get(4)?,
                    from_conversation_id: row.get(5)?,
                    from_address: row.get(6)?,
                    from_session_id: row.get(7)?,
                    from_pane_id: row.get(8)?,
                    to_instance_id: row.get(9)?,
                    to_host,
                    to_session_id: row.get(11)?,
                    to_pane_id: row.get(12)?,
                    to_address: row.get(13)?,
                    subject: row.get(14)?,
                    subject_source,
                    body: row.get(16)?,
                    created_at: row.get(17)?,
                    expires_at: row.get(18)?,
                    delivery: row.get(19)?,
                    delivery_host_code: row.get(20)?,
                    execution: row.get(21)?,
                    acceptance: row.get(22)?,
                    reply,
                    notification_state: row.get(29)?,
                    notification_error: row.get(30)?,
                    turn: None,
                    turn_state: None,
                    terminal_outcome: None,
                    queue_state: None,
                    defer_reason: None,
                    last_attempt_at: None,
                    target_paused_reason: None,
                    replaced_by,
                    cancel_reason,
                    task_meta: None,
                    result_revisions: Vec::new(),
                    last_reply_reconcile: None,
                    delivery_resolution: None,
                    batch: None,
                    retry_of_id: None,
                })
            },
        )
        .optional()
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("load ask {ask_id}: {e}")))?;
    if let Some(ref mut rec) = row_opt {
        let (turn, turn_state, terminal_outcome) =
            turns::load_managed_turn_summary_in_conn(conn, schema_version, ask_id)?;
        rec.turn = turn;
        rec.turn_state = turn_state;
        rec.terminal_outcome = terminal_outcome;
        let (queue_state, defer_reason, last_attempt_at, target_paused_reason) =
            queue::load_ask_queue_summary_in_conn(
                conn,
                schema_version,
                ask_id,
                &rec.to_instance_id,
            )?;
        rec.queue_state = queue_state;
        rec.defer_reason = defer_reason;
        rec.last_attempt_at = last_attempt_at;
        rec.target_paused_reason = target_paused_reason;
        rec.task_meta = results::load_task_meta_in_conn(conn, schema_version, ask_id)?;
        rec.result_revisions =
            results::load_result_revisions_in_conn(conn, schema_version, ask_id)?;
        rec.delivery_resolution =
            queue::load_delivery_resolution_in_conn(conn, schema_version, ask_id)?;
        let (batch, retry_of_id) =
            queue::load_ask_recovery_meta_in_conn(conn, schema_version, ask_id)?;
        rec.batch = batch;
        rec.retry_of_id = retry_of_id;
    }
    Ok(row_opt)
}

/// Create a consistent SQLite online backup (including committed WAL contents) atomically via a
/// sibling temp file + rename, enforcing mode `0600` and cleaning up on failure (MF-12 / Q9, Q10).
pub fn create_online_backup(src: &Connection, dest_path: &Path) -> Result<(), PatmatError> {
    if let Ok(meta) = fs::symlink_metadata(dest_path) {
        if meta.file_type().is_symlink() {
            return Err(store_err(
                ErrorCode::SchemaBackupFailed,
                format!("refusing symlinked backup path {}", dest_path.display()),
            ));
        }
    }
    let parent = dest_path.parent().ok_or_else(|| {
        store_err(
            ErrorCode::SchemaBackupFailed,
            format!("backup path {} has no parent dir", dest_path.display()),
        )
    })?;
    let fname = dest_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("backup.sqlite3");
    static BACKUP_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = BACKUP_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{fname}.{}.{seq}.{nanos}.tmp", std::process::id()));

    let cleanup_tmp = |p: &Path| {
        for suffix in ["", "-wal", "-shm"] {
            let mut s = p.as_os_str().to_os_string();
            s.push(suffix);
            let _ = fs::remove_file(PathBuf::from(s));
        }
    };

    let res = (|| -> Result<(), PatmatError> {
        {
            let mut dst = Connection::open(&tmp_path).map_err(|e| {
                store_err(
                    ErrorCode::SchemaBackupFailed,
                    format!("cannot create backup temp {}: {e}", tmp_path.display()),
                )
            })?;
            set_private_mode(&tmp_path);
            {
                let backup = Backup::new(src, &mut dst).map_err(|e| {
                    store_err(
                        ErrorCode::SchemaBackupFailed,
                        format!("backup init failed: {e}"),
                    )
                })?;
                backup
                    .run_to_completion(128, Duration::from_millis(10), None)
                    .map_err(|e| {
                        store_err(
                            ErrorCode::SchemaBackupFailed,
                            format!("backup copy failed: {e}"),
                        )
                    })?;
            }
            // Drop `dst` cleanly before rename so all pages are flushed and sidecars closed.
        }
        set_private_mode(&tmp_path);
        fs::rename(&tmp_path, dest_path).map_err(|e| {
            store_err(
                ErrorCode::SchemaBackupFailed,
                format!(
                    "cannot atomically commit backup {}: {e}",
                    dest_path.display()
                ),
            )
        })?;
        set_private_mode(dest_path);
        Ok(())
    })();

    if res.is_err() {
        cleanup_tmp(&tmp_path);
    }
    res
}

fn apply_pragmas(conn: &Connection) -> Result<(), PatmatError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA secure_delete = ON;",
    )
    .map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("failed to configure SQLite PRAGMAs: {e}"),
        )
    })
}

fn run_integrity_checks(conn: &Connection) -> Result<(), PatmatError> {
    let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check;").map_err(|e| {
        store_err(
            ErrorCode::StoreCorrupt,
            format!("foreign_key_check prepare: {e}"),
        )
    })?;
    let fk_bad = fk_stmt.exists([]).map_err(|e| {
        store_err(
            ErrorCode::StoreCorrupt,
            format!("foreign_key_check query: {e}"),
        )
    })?;
    if fk_bad {
        return Err(store_err(
            ErrorCode::StoreCorrupt,
            "SQLite foreign_key_check reported constraint violations",
        ));
    }

    let quick: String = conn
        .query_row("PRAGMA quick_check;", [], |row| row.get(0))
        .map_err(|e| store_err(ErrorCode::StoreCorrupt, format!("quick_check failed: {e}")))?;
    if quick != "ok" {
        return Err(store_err(
            ErrorCode::StoreCorrupt,
            format!("SQLite quick_check failed: {quick}"),
        ));
    }
    Ok(())
}

fn set_private_mode(path: &Path) {
    #[cfg(unix)]
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    #[cfg(not(unix))]
    let _ = path;
}

fn tighten_sidecars(db_path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = db_path.as_os_str().to_os_string();
        p.push(suffix);
        let path = PathBuf::from(p);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.file_type().is_symlink() {
                set_private_mode(&path);
            }
        }
    }
}

fn prune_backups_with_policy(backup_dir: &Path, max_migration_backups: usize) -> usize {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return 0;
    };
    let mut files: Vec<(i64, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let path = e.path();
            // Only consider regular files directly under `backups/`; never touch subdirectories
            // (such as `backups/install/`) or symlinks.
            let meta = fs::symlink_metadata(&path).ok()?;
            if !meta.file_type().is_file() {
                return None;
            }
            let name = path.file_name()?.to_str()?;
            let stem = name.strip_prefix("state-v")?.strip_suffix(".sqlite3")?;
            let (ver_str, ts_str) = stem.split_once('-')?;
            if ver_str.is_empty() || !ver_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let ts = ts_str.parse::<i64>().ok()?;
            Some((ts, path))
        })
        .collect();
    // Retain the newest `max_migration_backups` migration snapshots regardless of age, matching
    // `docs/privacy-and-retention.md` (SPEC-W6).
    files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut removed = 0usize;
    for (_, path) in files.into_iter().skip(max_migration_backups) {
        if fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Compute the raw 32-byte SHA-256 digest.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute the lowercase hexadecimal SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    patmat_core::ids::hex(&sha256_bytes(bytes))
}

/// Constant-time byte-slice comparison for credential hash verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn is_safe_credential_client_id(cid: &str) -> bool {
    !cid.is_empty()
        && cid.len() <= 64
        && cid
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn is_valid_credential_hex_token(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const MAX_CREDENTIAL_FILE_BYTES: u64 = 128;

#[derive(Debug)]
enum CredentialObservation {
    Missing,
    Valid([u8; 32]),
    #[cfg(unix)]
    UnsafePermissions(u32),
    UnsafeFile,
    Malformed,
    IoError(std::io::Error),
}

#[cfg(unix)]
fn sync_credentials_dir_best_effort(dir_file: &fs::File) {
    let _ = dir_file.sync_all();
}

#[cfg(not(unix))]
fn sync_credentials_dir_best_effort(_dir_path: &Path) {}

#[cfg(unix)]
struct VerifiedCredentialsDir {
    file: fs::File,
    identity: (u64, u64),
}

#[cfg(windows)]
struct VerifiedCredentialsDir {
    file: PathBuf,
    identity: patmat_core::windows_file_identity::WindowsFileIdentity,
}

#[cfg(not(any(unix, windows)))]
struct VerifiedCredentialsDir {
    file: PathBuf,
    identity: (u64, u64),
}

#[cfg(not(any(unix, windows)))]
fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(not(unix))]
fn is_safe_single_component_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

#[cfg(not(unix))]
fn read_dir_entry_names_at(dir_path: &Path) -> Result<Vec<String>, std::io::Error> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir_path)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            if name != "." && name != ".." {
                names.push(name.to_string());
            }
        }
    }
    Ok(names)
}

#[cfg(windows)]
fn open_verified_credentials_dir(
    credentials_dir: &Path,
    _expected_uid: u32,
) -> Result<Option<VerifiedCredentialsDir>, PatmatError> {
    use patmat_core::windows_file_identity::{WindowsIdentityError, inspect_dir_identity};

    match inspect_dir_identity(credentials_dir) {
        Ok(inspected) => Ok(Some(VerifiedCredentialsDir {
            file: credentials_dir.to_path_buf(),
            identity: inspected.identity,
        })),
        Err(WindowsIdentityError::NotFound) => Ok(None),
        Err(WindowsIdentityError::ReparsePoint) => Err(store_err(
            ErrorCode::StoreFailure,
            "refusing symlinked credentials directory during recovery",
        )),
        Err(WindowsIdentityError::WrongObjectKind { .. }) => Err(store_err(
            ErrorCode::StoreFailure,
            "refusing non-directory credentials path during recovery",
        )),
        Err(e) => Err(store_err(
            ErrorCode::StoreFailure,
            format!("cannot inspect credentials directory during recovery: {e}"),
        )),
    }
}

#[cfg(windows)]
fn verify_credentials_dir_fd(
    dir_path: &Path,
    _expected_uid: u32,
    expected_identity: patmat_core::windows_file_identity::WindowsFileIdentity,
) -> Result<(), PatmatError> {
    use patmat_core::windows_file_identity::{WindowsIdentityError, verify_dir_identity};

    match verify_dir_identity(dir_path, expected_identity) {
        Ok(()) => Ok(()),
        Err(WindowsIdentityError::ReparsePoint) => Err(store_err(
            ErrorCode::StoreFailure,
            "credentials directory became a symlink/reparse point during recovery",
        )),
        Err(WindowsIdentityError::WrongObjectKind { .. }) => Err(store_err(
            ErrorCode::StoreFailure,
            "credentials directory path is no longer a directory during recovery",
        )),
        Err(WindowsIdentityError::IdentityMismatch { .. }) => Err(store_err(
            ErrorCode::StoreFailure,
            "credentials directory identity changed during recovery",
        )),
        Err(e) => Err(store_err(
            ErrorCode::StoreFailure,
            format!("cannot re-verify credentials directory during recovery: {e}"),
        )),
    }
}

#[cfg(windows)]
fn read_safe_credential_hash_at(
    dir_path: &Path,
    name: &str,
    _expected_uid: u32,
) -> CredentialObservation {
    use patmat_core::windows_file_identity::{WindowsIdentityError, open_regular_file_no_reparse};

    if !is_safe_single_component_name(name) {
        return CredentialObservation::UnsafeFile;
    }
    let full = dir_path.join(name);
    let (file, inspected) = match open_regular_file_no_reparse(&full) {
        Ok(pair) => pair,
        Err(WindowsIdentityError::NotFound) => return CredentialObservation::Missing,
        Err(
            WindowsIdentityError::ReparsePoint
            | WindowsIdentityError::WrongObjectKind { .. }
            | WindowsIdentityError::UnstableIdentity
            | WindowsIdentityError::IdentityMismatch { .. },
        ) => return CredentialObservation::UnsafeFile,
        Err(WindowsIdentityError::Io(e)) => return CredentialObservation::IoError(e),
    };
    if inspected.file_size > MAX_CREDENTIAL_FILE_BYTES {
        return CredentialObservation::Malformed;
    }
    let mut buf = Vec::new();
    if let Err(e) = file
        .take(MAX_CREDENTIAL_FILE_BYTES + 1)
        .read_to_end(&mut buf)
    {
        return CredentialObservation::IoError(e);
    }
    if buf.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
        return CredentialObservation::Malformed;
    }
    let Ok(raw) = std::str::from_utf8(&buf) else {
        return CredentialObservation::Malformed;
    };
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if !is_valid_credential_hex_token(trimmed) {
        return CredentialObservation::Malformed;
    }
    CredentialObservation::Valid(sha256_bytes(trimmed.as_bytes()))
}

#[cfg(windows)]
fn remove_safe_regular_file_at(
    dir_path: &Path,
    expected_dir_identity: patmat_core::windows_file_identity::WindowsFileIdentity,
    name: &str,
    expected_uid: u32,
    label: &str,
) -> Result<bool, PatmatError> {
    use patmat_core::windows_file_identity::{
        WindowsIdentityError, inspect_regular_file_identity,
        remove_regular_file_if_identity_matches,
    };

    if !is_safe_single_component_name(name) {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!("refusing unsafe {label} name during credential recovery"),
        ));
    }
    verify_credentials_dir_fd(dir_path, expected_uid, expected_dir_identity)?;
    let full = dir_path.join(name);
    let inspected = match inspect_regular_file_identity(&full) {
        Ok(info) => info,
        Err(WindowsIdentityError::NotFound) => return Ok(false),
        Err(
            WindowsIdentityError::ReparsePoint
            | WindowsIdentityError::WrongObjectKind { .. }
            | WindowsIdentityError::UnstableIdentity,
        ) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("refusing unsafe {label} during credential recovery"),
            ));
        }
        Err(e) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("cannot inspect {label} during credential recovery: {e}"),
            ));
        }
    };
    verify_credentials_dir_fd(dir_path, expected_uid, expected_dir_identity)?;
    match remove_regular_file_if_identity_matches(&full, Some(inspected.identity)) {
        Ok(removed) => Ok(removed),
        Err(WindowsIdentityError::NotFound) => Ok(false),
        Err(
            WindowsIdentityError::ReparsePoint
            | WindowsIdentityError::WrongObjectKind { .. }
            | WindowsIdentityError::IdentityMismatch { .. }
            | WindowsIdentityError::UnstableIdentity,
        ) => Err(store_err(
            ErrorCode::StoreFailure,
            format!("refusing unsafe or replaced {label} during credential recovery"),
        )),
        Err(WindowsIdentityError::Io(e)) => Err(store_err(
            ErrorCode::StoreFailure,
            format!("failed to remove {label} during credential recovery: {e}"),
        )),
    }
}

#[cfg(windows)]
fn restore_private_prev_to_token_at(
    dir_path: &Path,
    expected_dir_identity: patmat_core::windows_file_identity::WindowsFileIdentity,
    prev_name: &str,
    token_name: &str,
    expected_uid: u32,
    client_id: &str,
) -> Result<(), PatmatError> {
    use patmat_core::windows_file_identity::{
        WindowsIdentityError, inspect_regular_file_identity, verify_regular_file_identity,
    };

    if !is_safe_single_component_name(prev_name) || !is_safe_single_component_name(token_name) {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!("refusing unsafe credential name for client {client_id} during recovery"),
        ));
    }
    verify_credentials_dir_fd(dir_path, expected_uid, expected_dir_identity)?;
    let prev_full = dir_path.join(prev_name);
    let token_full = dir_path.join(token_name);
    let prev_inspected = match inspect_regular_file_identity(&prev_full) {
        Ok(info) => info,
        Err(
            WindowsIdentityError::ReparsePoint
            | WindowsIdentityError::WrongObjectKind { .. }
            | WindowsIdentityError::UnstableIdentity,
        ) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("refusing unsafe credential backup for client {client_id}"),
            ));
        }
        Err(e) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("cannot inspect credential backup for client {client_id}: {e}"),
            ));
        }
    };
    match inspect_regular_file_identity(&token_full) {
        Ok(_) | Err(WindowsIdentityError::NotFound) => {}
        Err(
            WindowsIdentityError::ReparsePoint
            | WindowsIdentityError::WrongObjectKind { .. }
            | WindowsIdentityError::UnstableIdentity,
        ) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("refusing to overwrite unsafe credential file for client {client_id}"),
            ));
        }
        Err(e) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!(
                    "cannot inspect credential file for client {client_id} before restore: {e}"
                ),
            ));
        }
    }
    verify_credentials_dir_fd(dir_path, expected_uid, expected_dir_identity)?;
    verify_regular_file_identity(&prev_full, prev_inspected.identity).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("credential backup for client {client_id} changed before restore: {e}"),
        )
    })?;
    fs::rename(&prev_full, &token_full).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("failed to restore credential file for client {client_id}: {e}"),
        )
    })
}

#[cfg(not(any(unix, windows)))]
fn open_verified_credentials_dir(
    credentials_dir: &Path,
    _expected_uid: u32,
) -> Result<Option<VerifiedCredentialsDir>, PatmatError> {
    let dir_meta = match fs::symlink_metadata(credentials_dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("cannot inspect credentials directory during recovery: {e}"),
            ));
        }
    };
    if is_reparse_or_symlink(&dir_meta) {
        return Err(store_err(
            ErrorCode::StoreFailure,
            "refusing symlinked credentials directory during recovery",
        ));
    }
    if !dir_meta.file_type().is_dir() {
        return Err(store_err(
            ErrorCode::StoreFailure,
            "refusing non-directory credentials path during recovery",
        ));
    }
    Ok(Some(VerifiedCredentialsDir {
        file: credentials_dir.to_path_buf(),
        identity: (0, 0),
    }))
}

#[cfg(not(any(unix, windows)))]
fn verify_credentials_dir_fd(
    dir_path: &Path,
    _expected_uid: u32,
    _expected_identity: (u64, u64),
) -> Result<(), PatmatError> {
    let dir_meta = fs::symlink_metadata(dir_path).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("cannot re-verify credentials directory during recovery: {e}"),
        )
    })?;
    if is_reparse_or_symlink(&dir_meta) || !dir_meta.file_type().is_dir() {
        return Err(store_err(
            ErrorCode::StoreFailure,
            "credentials directory is no longer a safe directory during recovery",
        ));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn read_safe_credential_hash_at(
    dir_path: &Path,
    name: &str,
    _expected_uid: u32,
) -> CredentialObservation {
    if !is_safe_single_component_name(name) {
        return CredentialObservation::UnsafeFile;
    }
    let full = dir_path.join(name);
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CredentialObservation::Missing;
        }
        Err(e) => return CredentialObservation::IoError(e),
    };
    if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
        return CredentialObservation::UnsafeFile;
    }
    if meta.len() > MAX_CREDENTIAL_FILE_BYTES {
        return CredentialObservation::Malformed;
    }
    let file = match fs::File::open(&full) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CredentialObservation::Missing;
        }
        Err(e) => return CredentialObservation::IoError(e),
    };
    let mut buf = Vec::new();
    if let Err(e) = file
        .take(MAX_CREDENTIAL_FILE_BYTES + 1)
        .read_to_end(&mut buf)
    {
        return CredentialObservation::IoError(e);
    }
    if buf.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
        return CredentialObservation::Malformed;
    }
    let Ok(raw) = std::str::from_utf8(&buf) else {
        return CredentialObservation::Malformed;
    };
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if !is_valid_credential_hex_token(trimmed) {
        return CredentialObservation::Malformed;
    }
    CredentialObservation::Valid(sha256_bytes(trimmed.as_bytes()))
}

#[cfg(not(any(unix, windows)))]
fn remove_safe_regular_file_at(
    dir_path: &Path,
    expected_dir_identity: (u64, u64),
    name: &str,
    expected_uid: u32,
    label: &str,
) -> Result<bool, PatmatError> {
    if !is_safe_single_component_name(name) {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!("refusing unsafe {label} name during credential recovery"),
        ));
    }
    verify_credentials_dir_fd(dir_path, expected_uid, expected_dir_identity)?;
    let full = dir_path.join(name);
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("cannot inspect {label} during credential recovery: {e}"),
            ));
        }
    };
    if is_reparse_or_symlink(&meta) || !meta.file_type().is_file() {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!("refusing unsafe {label} during credential recovery"),
        ));
    }
    match fs::remove_file(&full) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(store_err(
            ErrorCode::StoreFailure,
            format!("failed to remove {label} during credential recovery: {e}"),
        )),
    }
}

#[cfg(not(any(unix, windows)))]
fn restore_private_prev_to_token_at(
    dir_path: &Path,
    expected_dir_identity: (u64, u64),
    prev_name: &str,
    token_name: &str,
    expected_uid: u32,
    client_id: &str,
) -> Result<(), PatmatError> {
    if !is_safe_single_component_name(prev_name) || !is_safe_single_component_name(token_name) {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!("refusing unsafe credential name for client {client_id} during recovery"),
        ));
    }
    verify_credentials_dir_fd(dir_path, expected_uid, expected_dir_identity)?;
    let prev_full = dir_path.join(prev_name);
    let token_full = dir_path.join(token_name);
    let prev_meta = fs::symlink_metadata(&prev_full).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("cannot inspect credential backup for client {client_id}: {e}"),
        )
    })?;
    if is_reparse_or_symlink(&prev_meta) || !prev_meta.file_type().is_file() {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!("refusing unsafe credential backup for client {client_id}"),
        ));
    }
    if let Ok(tok_meta) = fs::symlink_metadata(&token_full) {
        if is_reparse_or_symlink(&tok_meta) || !tok_meta.file_type().is_file() {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("refusing to overwrite unsafe credential file for client {client_id}"),
            ));
        }
    }
    fs::rename(&prev_full, &token_full).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("failed to restore credential file for client {client_id}: {e}"),
        )
    })
}

#[cfg(unix)]
fn open_verified_credentials_dir(
    credentials_dir: &Path,
    expected_uid: u32,
) -> Result<Option<VerifiedCredentialsDir>, PatmatError> {
    let dir_meta = match fs::symlink_metadata(credentials_dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("cannot inspect credentials directory during recovery: {e}"),
            ));
        }
    };
    if dir_meta.file_type().is_symlink() {
        return Err(store_err(
            ErrorCode::StoreFailure,
            "refusing symlinked credentials directory during recovery",
        ));
    }
    if !dir_meta.file_type().is_dir() {
        return Err(store_err(
            ErrorCode::StoreFailure,
            "refusing non-directory credentials path during recovery",
        ));
    }
    if dir_meta.uid() != expected_uid {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!(
                "refusing foreign-owned credentials directory during recovery (uid={}, expected={expected_uid})",
                dir_meta.uid()
            ),
        ));
    }
    let dir_mode = dir_meta.permissions().mode() & 0o777;
    if (dir_mode & 0o077) != 0 {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!(
                "refusing credentials directory with unsafe permissions {dir_mode:04o}; expected 0700"
            ),
        ));
    }

    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(credentials_dir)
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("cannot safely open credentials directory during recovery: {e}"),
            )
        })?;
    let fd_meta = dir_file.metadata().map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("cannot stat opened credentials directory during recovery: {e}"),
        )
    })?;
    if !fd_meta.file_type().is_dir()
        || fd_meta.uid() != expected_uid
        || fd_meta.dev() != dir_meta.dev()
        || fd_meta.ino() != dir_meta.ino()
    {
        return Err(store_err(
            ErrorCode::StoreFailure,
            "credentials directory identity or ownership changed during recovery",
        ));
    }
    let fd_mode = fd_meta.permissions().mode() & 0o777;
    if (fd_mode & 0o077) != 0 {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!(
                "refusing credentials directory with unsafe permissions {fd_mode:04o}; expected 0700"
            ),
        ));
    }
    Ok(Some(VerifiedCredentialsDir {
        file: dir_file,
        identity: (fd_meta.dev(), fd_meta.ino()),
    }))
}

#[cfg(unix)]
fn verify_credentials_dir_fd(
    dir_file: &fs::File,
    expected_uid: u32,
    expected_identity: (u64, u64),
) -> Result<(), PatmatError> {
    let fd_meta = dir_file.metadata().map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("cannot re-verify credentials directory fd during recovery: {e}"),
        )
    })?;
    if !fd_meta.file_type().is_dir() {
        return Err(store_err(
            ErrorCode::StoreFailure,
            "credentials directory fd is no longer a directory during recovery",
        ));
    }
    if fd_meta.uid() != expected_uid
        || (fd_meta.permissions().mode() & 0o077) != 0
        || (fd_meta.dev(), fd_meta.ino()) != expected_identity
    {
        return Err(store_err(
            ErrorCode::StoreFailure,
            "credentials directory ownership, permissions, or identity changed during recovery",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn single_component_cstring(name: &str) -> Result<CString, std::io::Error> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.as_bytes().contains(&b'/')
        || name.as_bytes().contains(&0)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid single-component credential filename",
        ));
    }
    CString::new(name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "credential filename contains interior NUL",
        )
    })
}

#[cfg(unix)]
fn stat_is_regular(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

#[cfg(unix)]
fn stat_is_symlink(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_perm_mode(st: &libc::stat) -> u32 {
    (st.st_mode as u32) & 0o777
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn clear_errno() {
    // SAFETY: `__error()` returns a valid thread-local pointer to `errno` on BSD/macOS targets.
    unsafe {
        *libc::__error() = 0;
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn clear_errno() {
    // SAFETY: `__errno_location()` returns a valid thread-local pointer to `errno` on Linux/Android.
    unsafe {
        *libc::__errno_location() = 0;
    }
}

#[cfg(unix)]
struct OwnedDirStream(*mut libc::DIR);

#[cfg(unix)]
impl Drop for OwnedDirStream {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned non-null by `fdopendir` and is closed exactly once here.
        unsafe {
            libc::closedir(self.0);
        }
    }
}

#[cfg(unix)]
fn read_dir_entry_names_at(dir_file: &fs::File) -> Result<Vec<String>, std::io::Error> {
    // SAFETY: `dir_file` is an open directory FD borrowed for the call duration.
    let dup_fd = unsafe { libc::fcntl(dir_file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `dup_fd` is a newly duplicated owned FD for an open directory; on success
    // `fdopendir` takes ownership of `dup_fd` (closed by `OwnedDirStream::drop`).
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so ownership of `dup_fd` remains ours and must be closed.
        unsafe {
            libc::close(dup_fd);
        }
        return Err(err);
    }
    let stream = OwnedDirStream(dir_ptr);
    // SAFETY: `stream.0` is a valid, exclusively owned `DIR*` stream.
    unsafe {
        libc::rewinddir(stream.0);
    }
    let mut names = Vec::new();
    loop {
        clear_errno();
        // SAFETY: `stream.0` is a valid, exclusively owned `DIR*` stream; the returned pointer
        // remains valid until the next `readdir`/`closedir` call on `stream.0`.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(0) {
                break;
            }
            return Err(err);
        }
        // SAFETY: `entry` is non-null and `d_name` is a NUL-terminated C string inside the entry.
        // Using `&raw const` avoids forming a Rust reference to the fixed-size `d_name` array on
        // platforms where `dirent` is dynamically sized.
        let name_ptr = unsafe { (&raw const (*entry).d_name).cast::<libc::c_char>() };
        let c_name = unsafe { CStr::from_ptr(name_ptr) };
        let Ok(name) = c_name.to_str() else {
            continue;
        };
        if name == "." || name == ".." {
            continue;
        }
        names.push(name.to_string());
    }
    Ok(names)
}

#[cfg(unix)]
fn fstatat_nofollow(dir_file: &fs::File, name: &str) -> Result<libc::stat, std::io::Error> {
    let c_name = single_component_cstring(name)?;
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir_file` is an open directory FD borrowed for the call duration, `c_name` is a
    // valid NUL-terminated single-component filename, and `st` points to writable `libc::stat`
    // storage.
    let rc = unsafe {
        libc::fstatat(
            dir_file.as_raw_fd(),
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstatat` returned 0 and fully initialized `st`.
    Ok(unsafe { st.assume_init() })
}

#[cfg(unix)]
fn fstat_file(file: &fs::File) -> Result<libc::stat, std::io::Error> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `file` is an open FD borrowed for the call duration and `st` points to writable
    // `libc::stat` storage.
    let rc = unsafe { libc::fstat(file.as_raw_fd(), st.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstat` returned 0 and fully initialized `st`.
    Ok(unsafe { st.assume_init() })
}

#[cfg(unix)]
fn openat_readonly_nofollow_nonblock(
    dir_file: &fs::File,
    name: &str,
) -> Result<fs::File, std::io::Error> {
    let c_name = single_component_cstring(name)?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    loop {
        // SAFETY: `dir_file` is an open directory FD borrowed for the call duration, `c_name` is a
        // valid NUL-terminated single-component filename, and `O_CREAT` is unset so no mode arg is
        // read by `openat`.
        let fd = unsafe { libc::openat(dir_file.as_raw_fd(), c_name.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: `openat` returned a newly allocated, owned file descriptor with `O_CLOEXEC`.
            return Ok(unsafe { fs::File::from_raw_fd(fd) });
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(unix)]
fn unlinkat_file(dir_file: &fs::File, name: &str) -> Result<(), std::io::Error> {
    let c_name = single_component_cstring(name)?;
    // SAFETY: `dir_file` is an open directory FD borrowed for the call duration and `c_name` is a
    // valid NUL-terminated single-component filename; flags=0 unlinks non-directories only.
    let rc = unsafe { libc::unlinkat(dir_file.as_raw_fd(), c_name.as_ptr(), 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn renameat_in_dir(
    dir_file: &fs::File,
    from_name: &str,
    to_name: &str,
) -> Result<(), std::io::Error> {
    let c_from = single_component_cstring(from_name)?;
    let c_to = single_component_cstring(to_name)?;
    let dir_fd = dir_file.as_raw_fd();
    // SAFETY: `dir_file` is an open directory FD borrowed for the call duration and both
    // `c_from` and `c_to` are valid NUL-terminated single-component filenames inside that dir.
    let rc = unsafe { libc::renameat(dir_fd, c_from.as_ptr(), dir_fd, c_to.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn emit_credential_recovery_anomaly(
    anomalies: &mut Vec<CredentialRecoveryAnomaly>,
    client_id: &str,
    observed_mode: u32,
    restored_from_backup: bool,
    detail: &str,
) {
    let action = if restored_from_backup {
        "restored_from_private_backup"
    } else {
        "retained_refused"
    };
    let message = format!(
        "client={client_id} observed_mode={observed_mode:04o} action={action} credential_rotated=false detail=\"{detail}\""
    );
    eprintln!("patmat-store: credential_recovery_anomaly: {message}");
    anomalies.push(CredentialRecoveryAnomaly {
        client_id: client_id.to_string(),
        observed_mode,
        restored_from_backup,
        credential_rotated: false,
        message,
    });
}

#[cfg(unix)]
fn read_safe_credential_hash_at(
    dir_file: &fs::File,
    name: &str,
    expected_uid: u32,
) -> CredentialObservation {
    let pre_st = match fstatat_nofollow(dir_file, name) {
        Ok(st) => st,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CredentialObservation::Missing;
        }
        Err(e) => return CredentialObservation::IoError(e),
    };
    if stat_is_symlink(&pre_st) || !stat_is_regular(&pre_st) || pre_st.st_uid != expected_uid {
        return CredentialObservation::UnsafeFile;
    }
    let pre_mode = stat_perm_mode(&pre_st);
    if (pre_mode & 0o077) != 0 {
        return CredentialObservation::UnsafePermissions(pre_mode);
    }

    let file = match openat_readonly_nofollow_nonblock(dir_file, name) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CredentialObservation::Missing;
        }
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return CredentialObservation::UnsafeFile;
        }
        Err(e) => return CredentialObservation::IoError(e),
    };

    let opened_st = match fstat_file(&file) {
        Ok(st) => st,
        Err(e) => return CredentialObservation::IoError(e),
    };
    if !stat_is_regular(&opened_st)
        || opened_st.st_uid != expected_uid
        || opened_st.st_dev != pre_st.st_dev
        || opened_st.st_ino != pre_st.st_ino
    {
        return CredentialObservation::UnsafeFile;
    }
    let opened_mode = stat_perm_mode(&opened_st);
    if (opened_mode & 0o077) != 0 {
        return CredentialObservation::UnsafePermissions(opened_mode);
    }
    if opened_st.st_size < 0 || (opened_st.st_size as u64) > MAX_CREDENTIAL_FILE_BYTES {
        return CredentialObservation::Malformed;
    }

    let mut buf = Vec::new();
    if let Err(e) = file
        .take(MAX_CREDENTIAL_FILE_BYTES + 1)
        .read_to_end(&mut buf)
    {
        return CredentialObservation::IoError(e);
    }
    if buf.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
        return CredentialObservation::Malformed;
    }
    let Ok(raw) = std::str::from_utf8(&buf) else {
        return CredentialObservation::Malformed;
    };
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if !is_valid_credential_hex_token(trimmed) {
        return CredentialObservation::Malformed;
    }
    CredentialObservation::Valid(sha256_bytes(trimmed.as_bytes()))
}

#[cfg(unix)]
fn remove_safe_regular_file_at(
    dir_file: &fs::File,
    expected_dir_identity: (u64, u64),
    name: &str,
    expected_uid: u32,
    label: &str,
) -> Result<bool, PatmatError> {
    verify_credentials_dir_fd(dir_file, expected_uid, expected_dir_identity)?;
    let st = match fstatat_nofollow(dir_file, name) {
        Ok(st) => st,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(store_err(
                ErrorCode::StoreFailure,
                format!("cannot inspect {label} during credential recovery: {e}"),
            ));
        }
    };
    if stat_is_symlink(&st) || !stat_is_regular(&st) || st.st_uid != expected_uid {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!(
                "refusing unsafe {label} during credential recovery (symlink, non-regular file, or wrong owner)"
            ),
        ));
    }
    verify_credentials_dir_fd(dir_file, expected_uid, expected_dir_identity)?;
    match unlinkat_file(dir_file, name) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(store_err(
            ErrorCode::StoreFailure,
            format!("failed to remove {label} during credential recovery: {e}"),
        )),
    }
}

#[cfg(unix)]
fn ensure_safe_target_for_replace_at(
    dir_file: &fs::File,
    name: &str,
    expected_uid: u32,
    client_id: &str,
) -> Result<(), PatmatError> {
    match fstatat_nofollow(dir_file, name) {
        Ok(st) => {
            if stat_is_symlink(&st) || !stat_is_regular(&st) || st.st_uid != expected_uid {
                return Err(store_err(
                    ErrorCode::StoreFailure,
                    format!(
                        "refusing to overwrite unsafe credential file for client {client_id} during recovery"
                    ),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(store_err(
            ErrorCode::StoreFailure,
            format!("cannot inspect credential target for client {client_id} before restore: {e}"),
        )),
    }
}

#[cfg(unix)]
fn restore_private_prev_to_token_at(
    dir_file: &fs::File,
    expected_dir_identity: (u64, u64),
    prev_name: &str,
    token_name: &str,
    expected_uid: u32,
    client_id: &str,
) -> Result<(), PatmatError> {
    verify_credentials_dir_fd(dir_file, expected_uid, expected_dir_identity)?;
    let prev_st = fstatat_nofollow(dir_file, prev_name).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!(
                "cannot re-verify credential backup for client {client_id} before restore: {e}"
            ),
        )
    })?;
    if stat_is_symlink(&prev_st)
        || !stat_is_regular(&prev_st)
        || prev_st.st_uid != expected_uid
        || (stat_perm_mode(&prev_st) & 0o077) != 0
    {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!(
                "refusing to restore unsafe credential backup for client {client_id} during recovery"
            ),
        ));
    }
    let prev_file = openat_readonly_nofollow_nonblock(dir_file, prev_name).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!(
                "cannot safely open credential backup for client {client_id} before restore: {e}"
            ),
        )
    })?;
    let opened_st = fstat_file(&prev_file).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!("cannot fstat credential backup for client {client_id} before restore: {e}"),
        )
    })?;
    if !stat_is_regular(&opened_st)
        || opened_st.st_uid != expected_uid
        || opened_st.st_dev != prev_st.st_dev
        || opened_st.st_ino != prev_st.st_ino
        || (stat_perm_mode(&opened_st) & 0o077) != 0
    {
        return Err(store_err(
            ErrorCode::StoreFailure,
            format!(
                "refusing to restore changed or unsafe credential backup for client {client_id} during recovery"
            ),
        ));
    }
    drop(prev_file);

    ensure_safe_target_for_replace_at(dir_file, token_name, expected_uid, client_id)?;
    verify_credentials_dir_fd(dir_file, expected_uid, expected_dir_identity)?;
    renameat_in_dir(dir_file, prev_name, token_name).map_err(|e| {
        store_err(
            ErrorCode::StoreFailure,
            format!(
                "failed to restore credential file for client {client_id} during recovery: {e}"
            ),
        )
    })
}

pub(crate) fn is_herdr_codex_spawn_upgrade(
    tx: &rusqlite::Transaction<'_>,
    session_id: &str,
    old_kind: &str,
    old_inc_kind: &str,
    old_inc_val: &str,
    new_kind: &str,
    new_inc: &Incarnation,
) -> Result<bool, PatmatError> {
    if old_kind != "codex"
        || new_kind != "codex"
        || old_inc_kind != "host_terminal"
        || old_inc_val.is_empty()
        || new_inc.kind != "host_session"
        || new_inc.source != "herdr:codex"
    {
        return Ok(false);
    }
    let prefix = format!("v1:{old_inc_val}:");
    let Some(sess_suffix) = new_inc.value.strip_prefix(&prefix) else {
        return Ok(false);
    };
    if sess_suffix.is_empty() {
        return Ok(false);
    }
    let host: Option<String> = tx
        .query_row(
            "SELECT host FROM workspace_sessions WHERE session_id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select session host: {e}")))?;
    Ok(host.as_deref() == Some("herdr"))
}

fn store_err(code: ErrorCode, msg: impl Into<String>) -> PatmatError {
    PatmatError::new(code, msg).with_stage("store")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn initializes_wal_schema_and_rejects_newer_version() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), 1_000).unwrap();
        assert_eq!(store.schema_version(), SCHEMA_VERSION);
        let mode: String = store
            .connection()
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        drop(store);

        // Bump user_version past SCHEMA_VERSION -> must fail with schema_too_new (exit 10).
        let raw = Connection::open(dir.path().join("state.sqlite3")).unwrap();
        raw.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        drop(raw);

        let err = Store::open(dir.path(), 2_000).err().unwrap();
        assert_eq!(err.code, ErrorCode::SchemaTooNew);
        assert_eq!(err.exit_code, 10);
    }

    #[test]
    fn rejects_symlinked_db_path() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("other.sqlite3");
        fs::write(&target, b"").unwrap();
        symlink(&target, dir.path().join("state.sqlite3")).unwrap();
        let err = Store::open(dir.path(), 1_000).err().unwrap();
        assert_eq!(err.code, ErrorCode::StoreCorrupt);
    }

    #[test]
    fn session_and_instance_continuity_and_replacement() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();

        let s1 = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/s/herdr.sock",
                "gen-1",
                1_000,
                || [1u8; 16],
            )
            .unwrap();
        let s1_again = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/s/herdr.sock",
                "gen-1",
                2_000,
                || [2u8; 16],
            )
            .unwrap();
        assert_eq!(s1.session_id, s1_again.session_id);

        // Host restart changes generation -> new session_id even with same name & endpoint.
        let s2 = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/s/herdr.sock",
                "gen-2",
                3_000,
                || [3u8; 16],
            )
            .unwrap();
        assert_ne!(s1.session_id, s2.session_id);

        let inc_a = Incarnation {
            kind: "host_session".into(),
            value: "sess-a".into(),
            source: "herdr:agent_session".into(),
        };
        let i1 = store
            .reconcile_instance(
                &s1.session_id,
                "w1:p1",
                "codex",
                &inc_a,
                Some("web"),
                1_000,
                || [4u8; 16],
            )
            .unwrap();
        // Rename preserves instance_id
        let i1_renamed = store
            .reconcile_instance(
                &s1.session_id,
                "w1:p1",
                "codex",
                &inc_a,
                Some("frontend"),
                2_000,
                || [5u8; 16],
            )
            .unwrap();
        assert_eq!(i1.instance_id, i1_renamed.instance_id);
        assert_eq!(i1_renamed.current_name.as_deref(), Some("frontend"));

        // Different incarnation on same pane -> ends old instance, allocates new instance_id.
        let inc_b = Incarnation {
            kind: "host_session".into(),
            value: "sess-b".into(),
            source: "herdr:agent_session".into(),
        };
        let i2 = store
            .reconcile_instance(
                &s1.session_id,
                "w1:p1",
                "codex",
                &inc_b,
                Some("frontend"),
                3_000,
                || [6u8; 16],
            )
            .unwrap();
        assert_ne!(i1.instance_id, i2.instance_id);

        // Disappearance + reappearance -> ends i2 and creates a new instance even with same incarnation.
        assert_eq!(
            store
                .mark_missing_instances_ended(&s1.session_id, &[], 4_000)
                .unwrap(),
            1
        );
        let i3 = store
            .reconcile_instance(
                &s1.session_id,
                "w1:p1",
                "codex",
                &inc_b,
                Some("frontend"),
                5_000,
                || [7u8; 16],
            )
            .unwrap();
        assert_ne!(i2.instance_id, i3.instance_id);
    }

    #[test]
    fn operation_id_replay_and_conflict() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();
        assert_eq!(
            store
                .reserve_operation("op_1", "i_a", "ask", b"{\"to\":\"db\"}", 1_000)
                .unwrap(),
            OperationReservation::Admitted
        );
        store
            .finish_operation(
                "op_1",
                "completed",
                Some("web-123"),
                Some("{\"ok\":true}"),
                1_500,
            )
            .unwrap();
        assert_eq!(
            store
                .reserve_operation("op_1", "i_a", "ask", b"{\"to\":\"db\"}", 2_000)
                .unwrap(),
            OperationReservation::Replay {
                state: "completed".into(),
                request_id: Some("web-123".into()),
                outcome_json: Some("{\"ok\":true}".into()),
            }
        );
        let err = store
            .reserve_operation("op_1", "i_a", "ask", b"{\"to\":\"other\"}", 2_000)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::OperationConflict);
        assert_eq!(err.exit_code, 11);

        // Zero-persistence guard: forbidden screen/dialog keys MUST be rejected before SQLite write.
        store
            .reserve_operation(
                "op_screen_guard",
                "i_a",
                "spawn",
                b"{\"kind\":\"claude\"}",
                2_500,
            )
            .unwrap();
        let blocked_out = store
            .finish_operation(
                "op_screen_guard",
                "failed",
                None,
                Some(r#"{"code":"target_gone","screen_tail":"SECRET_SCREEN_CANARY"}"#),
                2_600,
            )
            .unwrap_err();
        assert_eq!(blocked_out.code, ErrorCode::StoreFailure);
        let db_bytes = std::fs::read(dir.path().join("state.sqlite3")).unwrap();
        assert!(
            !db_bytes
                .windows(b"SECRET_SCREEN_CANARY".len())
                .any(|w| w == b"SECRET_SCREEN_CANARY"),
            "rejected screen canary must never appear in state.sqlite3"
        );
    }

    #[test]
    fn cleanup_respects_clock_and_foreign_key_references() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();
        let s = store
            .upsert_workspace_session(HostKind::Hc, "app", "/s/hc.sock", "g1", 1_000, || [1u8; 16])
            .unwrap();
        let inc = Incarnation {
            kind: "process".into(),
            value: "100:1".into(),
            source: "hc".into(),
        };
        let i1 = store
            .reconcile_instance(
                &s.session_id,
                "t1",
                "claude",
                &inc,
                Some("app"),
                1_000,
                || [2u8; 16],
            )
            .unwrap();
        store
            .mark_missing_instances_ended(&s.session_id, &[], 1_000)
            .unwrap();

        // Insert a tombstone and a detached operation.
        store
            .connection()
            .execute(
                "INSERT INTO expired_tombstones (id, expired_at) VALUES ('old-1', 1000)",
                [],
            )
            .unwrap();
        store
            .reserve_operation("op_old", &i1.instance_id, "card", b"{}", 1_000)
            .unwrap();

        // Before expiry -> nothing deleted.
        let r0 = store.run_cleanup(1_000 + DAY_MS).unwrap();
        assert_eq!(r0.expired_tombstones, 0);
        assert_eq!(r0.expired_instances, 0);
        assert_eq!(r0.expired_operations, 0);

        // After 31 days -> all three expired.
        let r1 = store.run_cleanup(1_000 + 31 * DAY_MS).unwrap();
        assert_eq!(r1.expired_tombstones, 1);
        assert_eq!(r1.expired_instances, 1);
        assert_eq!(r1.expired_operations, 1);
    }

    #[test]
    fn card_update_and_notice_lifecycle_create_zero_asks_and_respect_q10_and_q14() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();
        let s = store
            .upsert_workspace_session(HostKind::Herdr, "default", "/s/h.sock", "g1", 1_000, || {
                [1u8; 16]
            })
            .unwrap();
        let inc_a = Incarnation {
            kind: "host_session".into(),
            value: "sess-a".into(),
            source: "herdr".into(),
        };
        let inc_b = Incarnation {
            kind: "host_session".into(),
            value: "sess-b".into(),
            source: "herdr".into(),
        };
        let a = store
            .reconcile_instance(
                &s.session_id,
                "w1:p1",
                "claude",
                &inc_a,
                Some("web"),
                1_000,
                || [2u8; 16],
            )
            .unwrap();
        let b = store
            .reconcile_instance(
                &s.session_id,
                "w1:p2",
                "codex",
                &inc_b,
                Some("db"),
                1_000,
                || [3u8; 16],
            )
            .unwrap();

        // Card update atomically updates current_name and completes operation without changing instance_id.
        store
            .reserve_operation(
                "op_card1",
                &a.instance_id,
                "card",
                b"{\"full_name\":\"web2\"}",
                1_100,
            )
            .unwrap();
        store
            .complete_card_update("op_card1", &a.instance_id, "web2", "{\"ok\":true}", 1_200)
            .unwrap();
        let a_after = store
            .reconcile_instance(
                &s.session_id,
                "w1:p1",
                "claude",
                &inc_a,
                Some("web2"),
                1_300,
                || [9u8; 16],
            )
            .unwrap();
        assert_eq!(a_after.instance_id, a.instance_id);
        assert_eq!(a_after.current_name.as_deref(), Some("web2"));

        // Notice admission (Tx A -> Tx B -> Tx C) creates zero ask records.
        let adm = store
            .admit_notice(
                "op_tell1",
                &a.instance_id,
                b"{\"to\":\"db\"}",
                &a.instance_id,
                &b.instance_id,
                "web2",
                2_000,
                || Ok([0xaa; 16]),
            )
            .unwrap();
        let msg_id = match adm {
            NoticeAdmission::Admitted { message_id } => message_id,
            other => panic!("expected Admitted, got {other:?}"),
        };
        assert_eq!(msg_id, "web2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert!(store.claim_delivery_sending(&msg_id, 2_100).unwrap());
        // Second claim must fail (already sending).
        assert!(!store.claim_delivery_sending(&msg_id, 2_150).unwrap());
        store
            .record_delivery_outcome(
                &msg_id,
                "op_tell1",
                DeliveryState::Delivered,
                None,
                "{\"receipt\":true}",
                "completed",
                Some("{\"id\":\"ok\"}"),
                2_200,
            )
            .unwrap();

        let ask_count: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM asks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ask_count, 0, "tell MUST create zero ask records");

        // Q14 collision retry: first attempt collides with [0xaa; 16], second [0xbb; 16] succeeds.
        let mut seq = 0u8;
        let adm2 = store
            .admit_notice(
                "op_tell2",
                &a.instance_id,
                b"{\"to\":\"db\",\"n\":2}",
                &a.instance_id,
                &b.instance_id,
                "web2",
                2_500,
                || {
                    seq += 1;
                    Ok(if seq == 1 { [0xaa; 16] } else { [0xbb; 16] })
                },
            )
            .unwrap();
        assert!(matches!(
            adm2,
            NoticeAdmission::Admitted { ref message_id } if message_id == "web2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        ));

        // 3 consecutive collisions -> id_generation_failed (exit 10).
        let err = store
            .admit_notice(
                "op_tell3",
                &a.instance_id,
                b"{\"to\":\"db\",\"n\":3}",
                &a.instance_id,
                &b.instance_id,
                "web2",
                2_600,
                || Ok([0xaa; 16]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::IdGenerationFailed);
        assert_eq!(err.exit_code, 10);

        // Q10 retention: notices and their tell deliveries expire after 7 days.
        let before = store.run_cleanup(2_000 + 6 * DAY_MS).unwrap();
        assert_eq!(before.expired_notices, 0);
        let after = store.run_cleanup(2_500 + 7 * DAY_MS).unwrap();
        assert_eq!(after.expired_notices, 2);
        let deliv_count: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM deliveries WHERE message_kind = 'tell'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            deliv_count, 0,
            "notice delivery metadata must expire with notices"
        );
    }

    #[test]
    fn spawn_relations_persist_ownership_detect_replacement_and_end_atomically() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();

        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "default", "/s/h.sock", "g1", 1_000, || {
                [1u8; 16]
            })
            .unwrap();
        let parent_inc = Incarnation {
            kind: "host_session".into(),
            value: "p-sess-1".into(),
            source: "herdr:agent_session".into(),
        };
        let parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &parent_inc,
                Some("web"),
                1_000,
                || [2u8; 16],
            )
            .unwrap();

        store
            .reserve_operation("op_spawn_1", &parent.instance_id, "spawn", b"{}", 1_100)
            .unwrap();

        let child_inc = Incarnation {
            kind: "host_session".into(),
            value: "c-sess-1".into(),
            source: "herdr:agent_session".into(),
        };
        let (child, rel) = store
            .commit_spawn_child(
                &parent.instance_id,
                &sess.session_id,
                "w1:p99",
                "codex",
                &child_inc,
                Some("web-codex"),
                "op_spawn_1",
                Some("tab-99"),
                1_200,
                || [3u8; 16],
                |cid| format!("{{\"child\":\"{cid}\"}}"),
            )
            .unwrap();

        assert_eq!(rel.parent_instance_id, parent.instance_id);
        assert_eq!(rel.child_instance_id, child.instance_id);
        assert_eq!(rel.created_tab_id.as_deref(), Some("tab-99"));

        let loaded = store
            .get_active_spawn_relation(&child.instance_id)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, rel);

        // Replacement incarnation on same pane creates a NEW instance_id with NO active relation,
        // and `has_replaced_child_on_pane` flags it as a replaced child (`stale_instance`).
        let child_inc2 = Incarnation {
            kind: "host_session".into(),
            value: "c-sess-2".into(),
            source: "herdr:agent_session".into(),
        };
        let replacement = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p99",
                "codex",
                &child_inc2,
                Some("web-codex"),
                2_000,
                || [4u8; 16],
            )
            .unwrap();
        assert_ne!(replacement.instance_id, child.instance_id);
        assert!(
            store
                .get_active_spawn_relation(&replacement.instance_id)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .has_replaced_child_on_pane(
                    &sess.session_id,
                    "w1:p99",
                    &parent.instance_id,
                    &replacement.instance_id,
                )
                .unwrap()
        );

        // Ending the original relation marks it inactive and records the dismiss operation.
        store
            .reserve_operation("op_dismiss_1", &parent.instance_id, "dismiss", b"{}", 3_000)
            .unwrap();
        store
            .end_spawn_relation(&child.instance_id, "op_dismiss_1", "{\"ok\":true}", 3_100)
            .unwrap();
        assert!(
            store
                .get_active_spawn_relation(&child.instance_id)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn ask_reply_lifecycle_validation_refusal_replacement_and_expiry_tombstones() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();

        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "default", "/s/h.sock", "g1", 1_000, || {
                [1u8; 16]
            })
            .unwrap();
        let inc_a = Incarnation {
            kind: "host_session".into(),
            value: "sess-a".into(),
            source: "herdr:agent_session".into(),
        };
        let inc_b = Incarnation {
            kind: "host_session".into(),
            value: "sess-b".into(),
            source: "herdr:agent_session".into(),
        };
        let inc_c = Incarnation {
            kind: "host_session".into(),
            value: "sess-c".into(),
            source: "herdr:agent_session".into(),
        };
        let a = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &inc_a,
                Some("web"),
                1_000,
                || [2u8; 16],
            )
            .unwrap();
        let b = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &inc_b,
                Some("db"),
                1_000,
                || [3u8; 16],
            )
            .unwrap();
        let c = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "grok",
                &inc_c,
                Some("other"),
                1_000,
                || [4u8; 16],
            )
            .unwrap();

        // 1. Tx A -> Tx B -> Tx C for persistent ask (stores UNESCAPED subject per board #61).
        let ask_adm = store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_ask_1",
                    principal_id: &a.instance_id,
                    canonical_args: b"{\"to\":\"db\",\"body\":\"secret-ask-body\"}",
                    from_type: "agent",
                    from_id: &a.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "web@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &b.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "db@w1:p2",
                    subject: "[pat&mat raw] \\subj",
                    subject_source: SubjectSource::Explicit,
                    body: "secret-ask-body",
                    id_prefix: "web",
                    now_ms: 2_000,
                },
                || Ok([0x11; 16]),
            )
            .unwrap();
        let ask_id = match ask_adm {
            AskAdmission::Admitted { ask_id } => ask_id,
            other => panic!("expected Admitted, got {other:?}"),
        };
        assert_eq!(ask_id, "web-11111111111111111111111111111111");
        assert!(store.claim_delivery_sending(&ask_id, 2_100).unwrap());
        store
            .record_ask_delivery_outcome(
                &ask_id,
                "op_ask_1",
                DeliveryState::Delivered,
                ExecutionState::Started,
                None,
                "{\"receipt\":true}",
                "completed",
                Some("{\"ok\":true}"),
                2_200,
            )
            .unwrap();

        let snap = store.get_ask_record(&ask_id).unwrap().unwrap();
        assert_eq!(snap.subject, "[pat&mat raw] \\subj");
        assert_eq!(snap.delivery, "delivered");
        assert_eq!(snap.execution, "started");
        assert_eq!(snap.acceptance, "unverified");
        assert!(snap.reply.is_none());

        // 2. Unlinked legacy ID & unknown ID rejected with exit 5.
        let roster = vec![
            RosterCandidate {
                pane_id: "w1:p1".into(),
                full_name: Some("web".into()),
                short_label: None,
                kind: "claude".into(),
                status: "working".into(),
                cwd: None,
                delivery_eligible: true,
                identity_verified: true,
                instance_id: Some(a.instance_id.clone()),
            },
            RosterCandidate {
                pane_id: "w1:p2".into(),
                full_name: Some("db".into()),
                short_label: None,
                kind: "codex".into(),
                status: "idle".into(),
                cwd: None,
                delivery_eligible: true,
                identity_verified: true,
                instance_id: Some(b.instance_id.clone()),
            },
        ];
        let legacy_err = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_rep_legacy",
                ask_id: "web-00a1b2",
                canonical_args: b"1",
                caller_inst: &b,
                caller_by_address: "db@w1:p2",
                explicit_target: None,
                live_roster: &roster,
                kind: ReplyKind::Answer,
                body: "nope",
                now_ms: 2_300,
            })
            .unwrap_err();
        assert_eq!(legacy_err.code, ErrorCode::LegacyUnlinked);
        assert_eq!(legacy_err.exit_code, 5);

        let unknown_err = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_rep_unknown",
                ask_id: "web-ffffffffffffffffffffffffffffffff",
                canonical_args: b"2",
                caller_inst: &b,
                caller_by_address: "db@w1:p2",
                explicit_target: None,
                live_roster: &roster,
                kind: ReplyKind::Answer,
                body: "nope",
                now_ms: 2_300,
            })
            .unwrap_err();
        assert_eq!(unknown_err.code, ErrorCode::UnknownId);
        assert_eq!(unknown_err.exit_code, 5);

        // 3. Impersonator `c` -> not_recipient (exit 9), leaking ZERO ask body/subject/sender.
        let imp_err = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_rep_imp",
                ask_id: &ask_id,
                canonical_args: b"3",
                caller_inst: &c,
                caller_by_address: "other@w1:p3",
                explicit_target: None,
                live_roster: &roster,
                kind: ReplyKind::Answer,
                body: "stolen",
                now_ms: 2_400,
            })
            .unwrap_err();
        assert_eq!(imp_err.code, ErrorCode::NotRecipient);
        assert_eq!(imp_err.exit_code, 9);
        assert!(!imp_err.message.contains("secret-ask-body"));
        assert!(!imp_err.message.contains("web@w1:p1"));

        // 4. Wrong explicit target -> target_mismatch (exit 9).
        let mismatch_err = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_rep_mis",
                ask_id: &ask_id,
                canonical_args: b"4",
                caller_inst: &b,
                caller_by_address: "db@w1:p2",
                explicit_target: Some("other"),
                live_roster: &roster,
                kind: ReplyKind::Answer,
                body: "wrong target",
                now_ms: 2_500,
            })
            .unwrap_err();
        assert_eq!(mismatch_err.code, ErrorCode::TargetMismatch);
        assert_eq!(mismatch_err.exit_code, 9);

        // 5. Recipient renames (same incarnation -> same instance_id) and commits a refusal!
        let b_renamed = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &inc_b,
                Some("db-v2"),
                2_600,
                || [9u8; 16],
            )
            .unwrap();
        assert_eq!(b_renamed.instance_id, b.instance_id);
        let committed = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_rep_win",
                ask_id: &ask_id,
                canonical_args: b"5",
                caller_inst: &b_renamed,
                caller_by_address: "db-v2@w1:p2",
                explicit_target: Some("web@w1:p1"),
                live_roster: &roster,
                kind: ReplyKind::Refusal,
                body: "refused: out of scope",
                now_ms: 2_700,
            })
            .unwrap();
        match committed {
            ReplyCommitOutcome::Committed(rec) => {
                assert_eq!(rec.reply.as_ref().unwrap().kind, ReplyKind::Refusal);
                assert_eq!(rec.notification_state.as_deref(), Some("pending"));
                assert_eq!(rec.acceptance, "unverified");
            }
            other => panic!("expected Committed, got {other:?}"),
        }

        // 6. Second reply -> already_answered (exit 11), leaves winner intact.
        let dup_err = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_rep_dup",
                ask_id: &ask_id,
                canonical_args: b"6",
                caller_inst: &b_renamed,
                caller_by_address: "db-v2@w1:p2",
                explicit_target: None,
                live_roster: &roster,
                kind: ReplyKind::Answer,
                body: "second answer",
                now_ms: 2_800,
            })
            .unwrap_err();
        assert_eq!(dup_err.code, ErrorCode::AlreadyAnswered);
        assert_eq!(dup_err.exit_code, 11);

        // Notification claim succeeds strictly once.
        assert!(store.claim_notification(&ask_id, 2_850).unwrap());
        assert!(!store.claim_notification(&ask_id, 2_860).unwrap());
        store
            .finish_notification(&ask_id, NotificationState::Failed, Some("blocked"), 2_900)
            .unwrap();
        let after_fail = store.get_ask_record(&ask_id).unwrap().unwrap();
        assert_eq!(after_fail.notification_state.as_deref(), Some("failed"));
        assert_eq!(after_fail.reply.unwrap().body, "refused: out of scope");

        // 7. Second ask: replace recipient incarnation -> stale_instance (exit 9); expire -> tombstone -> request_expired (exit 5).
        let ask2 = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_ask_2",
                    principal_id: &a.instance_id,
                    canonical_args: b"{\"to\":\"db-v2\",\"n\":2}",
                    from_type: "agent",
                    from_id: &a.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "web@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &b_renamed.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "db-v2@w1:p2",
                    subject: "second ask",
                    subject_source: SubjectSource::Summary,
                    body: "second ask",
                    id_prefix: "web",
                    now_ms: 3_000,
                },
                || Ok([0x22; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            other => panic!("expected Admitted, got {other:?}"),
        };

        let inc_b2 = Incarnation {
            kind: "host_session".into(),
            value: "sess-b-NEW".into(),
            source: "herdr:agent_session".into(),
        };
        let b_replaced = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &inc_b2,
                Some("db-v2"),
                3_100,
                || [0x77; 16],
            )
            .unwrap();
        assert_ne!(b_replaced.instance_id, b_renamed.instance_id);
        let stale_err = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_rep_stale",
                ask_id: &ask2,
                canonical_args: b"7",
                caller_inst: &b_replaced,
                caller_by_address: "db-v2@w1:p2",
                explicit_target: None,
                live_roster: &roster,
                kind: ReplyKind::Answer,
                body: "impostor replacement",
                now_ms: 3_200,
            })
            .unwrap_err();
        assert_eq!(stale_err.code, ErrorCode::StaleInstance);
        assert_eq!(stale_err.exit_code, 9);

        // Expire ask2 via cleanup (> 90 days) -> tombstone created -> commit_reply returns request_expired (exit 5).
        let report = store.run_cleanup(3_000 + 91 * DAY_MS).unwrap();
        assert!(report.expired_asks >= 1);
        let exp_err = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_rep_exp",
                ask_id: &ask2,
                canonical_args: b"8",
                caller_inst: &b_replaced,
                caller_by_address: "db-v2@w1:p2",
                explicit_target: None,
                live_roster: &roster,
                kind: ReplyKind::Answer,
                body: "too late",
                now_ms: 3_000 + 92 * DAY_MS,
            })
            .unwrap_err();
        assert_eq!(exp_err.code, ErrorCode::RequestExpired);
        assert_eq!(exp_err.exit_code, 5);
    }

    #[test]
    fn operation_lookup_and_startup_recovery_transition_interrupted_rows() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/tmp/h.sock",
                "gen-1",
                1_000,
                || [0x11; 16],
            )
            .unwrap();
        let inc_a = Incarnation {
            kind: "host_session".into(),
            value: "s-a".into(),
            source: "herdr".into(),
        };
        let inc_b = Incarnation {
            kind: "host_session".into(),
            value: "s-b".into(),
            source: "herdr".into(),
        };
        let a = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &inc_a,
                Some("web"),
                1_000,
                || [0x22; 16],
            )
            .unwrap();
        let b = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &inc_b,
                Some("db"),
                1_000,
                || [0x33; 16],
            )
            .unwrap();

        let AskAdmission::Admitted { ask_id: q_id } = store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_11111111111111111111111111111111",
                    principal_id: &a.instance_id,
                    canonical_args: b"q",
                    from_type: "agent",
                    from_id: &a.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "web@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &b.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "db@w1:p2",
                    subject: "Queued",
                    subject_source: SubjectSource::Explicit,
                    body: "queued",
                    id_prefix: "web",
                    now_ms: 1_000,
                },
                || Ok([0x44; 16]),
            )
            .unwrap()
        else {
            panic!("expected admitted");
        };

        let AskAdmission::Admitted { ask_id: s_id } = store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_22222222222222222222222222222222",
                    principal_id: &a.instance_id,
                    canonical_args: b"s",
                    from_type: "agent",
                    from_id: &a.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "web@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &b.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "db@w1:p2",
                    subject: "Sending",
                    subject_source: SubjectSource::Explicit,
                    body: "sending",
                    id_prefix: "web",
                    now_ms: 1_000,
                },
                || Ok([0x55; 16]),
            )
            .unwrap()
        else {
            panic!("expected admitted");
        };
        assert!(store.claim_delivery_sending(&s_id, 1_100).unwrap());

        let by_op = store
            .get_ask_by_operation("op_22222222222222222222222222222222")
            .unwrap()
            .unwrap();
        assert_eq!(by_op.id, s_id);
        assert_eq!(by_op.delivery, "sending");
        drop(store);

        // Reopen store (simulating daemon restart) -> queued->failed, sending->unknown, operations updated.
        let reopened = Store::open(dir.path(), 2_000).unwrap();
        let q_rec = reopened.get_ask_record(&q_id).unwrap().unwrap();
        assert_eq!(q_rec.delivery, "failed");
        assert_eq!(
            q_rec.delivery_host_code.as_deref(),
            Some("interrupted_before_send")
        );
        assert_eq!(
            reopened
                .get_operation("op_11111111111111111111111111111111")
                .unwrap()
                .unwrap()
                .state,
            "failed"
        );

        let s_rec = reopened.get_ask_record(&s_id).unwrap().unwrap();
        assert_eq!(s_rec.delivery, "unknown");
        assert_eq!(
            s_rec.delivery_host_code.as_deref(),
            Some("interrupted_during_send")
        );
        assert_eq!(
            reopened
                .get_operation("op_22222222222222222222222222222222")
                .unwrap()
                .unwrap()
                .state,
            "unknown"
        );
    }

    #[test]
    fn management_client_pairing_revocation_and_retention_cleanup() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();

        let hash1 = sha256_bytes(b"token-gen-1");
        let (c1, disc0) = store
            .upsert_management_client(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":1,"app_path":"/Applications/Claude.app"}"#,
                &hash1,
                1_000,
            )
            .unwrap();
        assert_eq!(disc0, 0);
        assert_eq!(c1.revoked_at, None);

        store
            .open_management_connection(
                "c_11111111111111111111111111111111",
                "claude-desktop",
                Some("v_11111111111111111111111111111111"),
                &hash1,
                1_000,
                2_000,
            )
            .unwrap();
        let listed = store.list_management_clients_with_active_counts().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].1, 1);

        // Re-pairing invalidates active connections and rotates credential hash.
        let hash2 = sha256_bytes(b"token-gen-2");
        let (c2, disc1) = store
            .upsert_management_client(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":1,"app_path":"/Applications/Claude.app"}"#,
                &hash2,
                3_000,
            )
            .unwrap();
        assert_eq!(disc1, 1);
        assert_eq!(c2.credential_hash, hash2);

        store
            .open_management_connection(
                "c_22222222222222222222222222222222",
                "claude-desktop",
                Some("v_22222222222222222222222222222222"),
                &hash2,
                3_000,
                4_000,
            )
            .unwrap();
        let (rev_at, rev_disc) = store
            .revoke_management_client("claude-desktop", 5_000)
            .unwrap();
        assert_eq!(rev_at, 5_000);
        assert_eq!(rev_disc, 1);

        // Before conn 1's 30-day retention cutoff (disconnected at 3_000) -> 0 rows expire.
        let r_early = store
            .run_cleanup(3_000 + RETENTION_ENDED_INSTANCE_MS - 1)
            .unwrap();
        assert_eq!(r_early.expired_management_connections, 0);
        assert_eq!(r_early.expired_management_clients, 0);

        // Between conn 1 (3_000) and conn 2/client (5_000) -> only conn 1 expires; client stays.
        let r_mid = store
            .run_cleanup(5_000 + RETENTION_ENDED_INSTANCE_MS - 1)
            .unwrap();
        assert_eq!(r_mid.expired_management_connections, 1);
        assert_eq!(r_mid.expired_management_clients, 0);

        // After conn 2 & client 30-day cutoff -> remaining connection and revoked client expire.
        let r_late = store
            .run_cleanup(5_000 + RETENTION_ENDED_INSTANCE_MS + 1)
            .unwrap();
        assert_eq!(r_late.expired_management_connections, 1);
        assert_eq!(r_late.expired_management_clients, 1);
        assert!(
            store
                .get_management_client("claude-desktop")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn f7_coordinated_pair_and_revoke_rollback_on_file_or_commit_failure() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();

        let tok1 = "1111111111111111111111111111111111111111111111111111111111111111";
        let tok2 = "2222222222222222222222222222222222222222222222222222222222222222";
        let hash1 = sha256_bytes(tok1.as_bytes());
        let hash2 = sha256_bytes(tok2.as_bytes());

        store
            .upsert_management_client(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":2}"#,
                &hash1,
                1_000,
            )
            .unwrap();
        store
            .open_management_connection(
                "c_11111111111111111111111111111111",
                "claude-desktop",
                Some("v_11111111111111111111111111111111"),
                &hash1,
                1_000,
                1_500,
            )
            .unwrap();

        // 1. If file publish fails, DB transaction MUST roll back (old hash + active conn intact).
        let restored_on_publish_err = AtomicBool::new(false);
        let err = store
            .upsert_management_client_coordinated(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":2}"#,
                &hash2,
                2_000,
                || {
                    Err(PatmatError::new(
                        ErrorCode::StoreFailure,
                        "injected rename failure",
                    ))
                },
                || restored_on_publish_err.store(true, Ordering::SeqCst),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::StoreFailure);
        assert!(!restored_on_publish_err.load(Ordering::SeqCst));
        let rec_after_pub_err = store
            .get_management_client("claude-desktop")
            .unwrap()
            .unwrap();
        assert_eq!(rec_after_pub_err.credential_hash, hash1);
        assert_eq!(rec_after_pub_err.paired_at, 1_000);
        let conn_after_pub_err = store
            .get_management_connection("c_11111111111111111111111111111111")
            .unwrap()
            .unwrap();
        assert_eq!(conn_after_pub_err.disconnected_at, None);

        // 2. If file publish succeeds and SQLite commit fails, DB rolls back AND restore callback runs!
        let published = AtomicBool::new(false);
        let restored = AtomicBool::new(false);
        let commit_err = store
            .upsert_management_client_coordinated_with_commit_fault(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":2}"#,
                &hash2,
                3_000,
                || {
                    published.store(true, Ordering::SeqCst);
                    Ok(())
                },
                || restored.store(true, Ordering::SeqCst),
            )
            .unwrap_err();
        assert_eq!(commit_err.code, ErrorCode::StoreFailure);
        assert!(published.load(Ordering::SeqCst));
        assert!(restored.load(Ordering::SeqCst));
        assert!(
            store.connection().is_autocommit(),
            "failed commit must leave SQLite cleanly rolled back in autocommit mode"
        );
        let rec_after_commit_err = store
            .get_management_client("claude-desktop")
            .unwrap()
            .unwrap();
        assert_eq!(rec_after_commit_err.credential_hash, hash1);
        assert_eq!(rec_after_commit_err.paired_at, 1_000);
        let conn_after_commit_err = store
            .get_management_connection("c_11111111111111111111111111111111")
            .unwrap()
            .unwrap();
        assert_eq!(conn_after_commit_err.disconnected_at, None);

        // 3. Coordinated revoke commit failure MUST also roll back DB and invoke restore callback.
        let revoke_restored = AtomicBool::new(false);
        let rev_err = store
            .revoke_management_client_coordinated_with_commit_fault(
                "claude-desktop",
                4_000,
                || Ok(true),
                || revoke_restored.store(true, Ordering::SeqCst),
            )
            .unwrap_err();
        assert_eq!(rev_err.code, ErrorCode::StoreFailure);
        assert!(revoke_restored.load(Ordering::SeqCst));
        let rec_still_active = store
            .get_management_client("claude-desktop")
            .unwrap()
            .unwrap();
        assert_eq!(rec_still_active.revoked_at, None);
        assert_eq!(rec_still_active.credential_hash, hash1);
    }

    #[test]
    fn f7_crash_recovery_reconciles_credentials_to_single_active_db_generation() {
        let dir = TempDir::new().unwrap();
        let cred_dir = dir.path().join("credentials");
        fs::create_dir_all(&cred_dir).unwrap();
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let tok_old = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let tok_new = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let hash_old = sha256_bytes(tok_old.as_bytes());
        let hash_new = sha256_bytes(tok_new.as_bytes());

        // Case 1: Crash after file replace BEFORE DB commit (DB still has `hash_old`, `.token` has
        // `tok_new`, `.prev` has `tok_old`, plus a stray `.tmp` file).
        {
            let mut store = Store::open(dir.path(), 1_000).unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "desktop",
                    "Claude Desktop",
                    r#"{"version":2}"#,
                    &hash_old,
                    1_000,
                )
                .unwrap();
        }
        let token_path = cred_dir.join("claude-desktop.token");
        let prev_path = cred_dir.join(".claude-desktop.prev");
        let tmp_path = cred_dir.join(".claude-desktop.deadbeef.tmp");
        fs::write(&token_path, format!("{tok_new}\n")).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&prev_path, format!("{tok_old}\n")).unwrap();
        fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&tmp_path, format!("{tok_new}\n")).unwrap();
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).unwrap();

        {
            let _store = Store::open(dir.path(), 2_000).unwrap();
        }
        assert_eq!(fs::read_to_string(&token_path).unwrap().trim(), tok_old);
        assert!(!prev_path.exists(), ".prev backup must be removed");
        assert!(!tmp_path.exists(), "stray .tmp file must be removed");
        assert_eq!(
            fs::metadata(&token_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Case 2: Crash after DB commit BEFORE `.prev` cleanup (DB has `hash_new`, `.token` has
        // `tok_new`, `.prev` still has `tok_old`).
        {
            let mut store = Store::open(dir.path(), 3_000).unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "desktop",
                    "Claude Desktop",
                    r#"{"version":2}"#,
                    &hash_new,
                    3_000,
                )
                .unwrap();
        }
        fs::write(&token_path, format!("{tok_new}\n")).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&prev_path, format!("{tok_old}\n")).unwrap();
        fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o600)).unwrap();

        {
            let _store = Store::open(dir.path(), 4_000).unwrap();
        }
        assert_eq!(fs::read_to_string(&token_path).unwrap().trim(), tok_new);
        assert!(!prev_path.exists(), "stale .prev must be cleaned up");

        // Case 3: Crash during revoke after DB commit before file delete (DB revoked, `.token` &
        // `.prev` still on disk) -> both files deleted.
        {
            let mut store = Store::open(dir.path(), 5_000).unwrap();
            store
                .revoke_management_client("claude-desktop", 5_000)
                .unwrap();
        }
        fs::write(&token_path, format!("{tok_new}\n")).unwrap();
        fs::write(&prev_path, format!("{tok_old}\n")).unwrap();
        {
            let _store = Store::open(dir.path(), 6_000).unwrap();
        }
        assert!(!token_path.exists(), "revoked .token must be removed");
        assert!(!prev_path.exists(), "revoked .prev must be removed");

        // Case 4: Unpaired client's uncommitted `.token` file left by crash -> deleted.
        let orphan_path = cred_dir.join("codex-desktop.token");
        fs::write(&orphan_path, format!("{tok_new}\n")).unwrap();
        {
            let _store = Store::open(dir.path(), 7_000).unwrap();
        }
        assert!(!orphan_path.exists(), "unpaired .token must be removed");
    }

    #[test]
    fn f7_admit_management_ask_rechecks_pairing_generation_and_connection_atomically() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();

        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "alpha", "/tmp/a.sock", "g1", 1_000, || {
                [1u8; 16]
            })
            .unwrap();
        let target = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "s-target".into(),
                    source: "herdr:codex".into(),
                },
                Some("db"),
                1_000,
                || [2u8; 16],
            )
            .unwrap();

        let hash1 = sha256_bytes(b"gen1");
        let hash2 = sha256_bytes(b"gen2");
        store
            .upsert_management_client(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":2}"#,
                &hash1,
                1_000,
            )
            .unwrap();
        let conn1 = "c_11111111111111111111111111111111";
        let conv1 = "v_11111111111111111111111111111111";
        store
            .open_management_connection(conn1, "claude-desktop", Some(conv1), &hash1, 1_000, 1_100)
            .unwrap();

        let mk_ask = |op_id: &'static str| NewAskParams {
            operation_id: op_id,
            principal_id: "mgr:claude-desktop",
            canonical_args: b"{}",
            from_type: "management",
            from_id: "mgr:claude-desktop",
            from_connection_id: Some(conn1),
            from_conversation_id: Some(conv1),
            from_address: "mgr:claude-desktop#c_11111111111111111111111111111111",
            from_session_id: None,
            from_pane_id: None,
            to_instance_id: &target.instance_id,
            to_session_id: &sess.session_id,
            to_pane_id: "w1:p2",
            to_address: "herdr/alpha/db@w1:p2",
            subject: "check",
            subject_source: SubjectSource::Explicit,
            body: "hello",
            id_prefix: "mgr",
            now_ms: 1_200,
        };

        // 1. Active pairing + active connection admits cleanly.
        let check_gen1 = DesktopAdmissionCheck {
            client_id: "claude-desktop",
            expected_credential_hash: &hash1,
            expected_paired_at: 1_000,
            connection_id: conn1,
        };
        let admitted = store
            .admit_management_ask(
                &mk_ask("op_00000000000000000000000000000001"),
                Some(&check_gen1),
                || Ok([9u8; 16]),
            )
            .unwrap();
        let AskAdmission::Admitted {
            ask_id: hist_ask_id,
        } = admitted
        else {
            panic!("expected admitted ask");
        };

        // 2. After re-pair (credential rotation), old generation check MUST fail without persisting.
        store
            .upsert_management_client(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":2}"#,
                &hash2,
                2_000,
            )
            .unwrap();
        let err_rot = store
            .admit_management_ask(
                &mk_ask("op_00000000000000000000000000000002"),
                Some(&check_gen1),
                || Ok([10u8; 16]),
            )
            .unwrap_err();
        assert_eq!(err_rot.code, ErrorCode::CredentialRevoked);
        assert!(
            store
                .get_operation("op_00000000000000000000000000000002")
                .unwrap()
                .is_none()
        );

        // 3. New connection disconnected before admission -> rejected without persisting.
        let conn2 = "c_22222222222222222222222222222222";
        store
            .open_management_connection(conn2, "claude-desktop", Some(conv1), &hash2, 2_000, 2_100)
            .unwrap();
        store.close_management_connection(conn2, 2_200).unwrap();
        let check_disc = DesktopAdmissionCheck {
            client_id: "claude-desktop",
            expected_credential_hash: &hash2,
            expected_paired_at: 2_000,
            connection_id: conn2,
        };
        let err_disc = store
            .admit_management_ask(
                &mk_ask("op_00000000000000000000000000000003"),
                Some(&check_disc),
                || Ok([11u8; 16]),
            )
            .unwrap_err();
        assert_eq!(err_disc.code, ErrorCode::CredentialRevoked);
        assert!(
            store
                .get_operation("op_00000000000000000000000000000003")
                .unwrap()
                .is_none()
        );

        // 4. After revoke, active connection is rejected without persisting, while historical ask stays!
        let conn3 = "c_33333333333333333333333333333333";
        store
            .open_management_connection(conn3, "claude-desktop", Some(conv1), &hash2, 2_000, 2_300)
            .unwrap();
        store
            .revoke_management_client("claude-desktop", 2_400)
            .unwrap();
        let check_rev = DesktopAdmissionCheck {
            client_id: "claude-desktop",
            expected_credential_hash: &hash2,
            expected_paired_at: 2_000,
            connection_id: conn3,
        };
        let err_rev = store
            .admit_management_ask(
                &mk_ask("op_00000000000000000000000000000004"),
                Some(&check_rev),
                || Ok([12u8; 16]),
            )
            .unwrap_err();
        assert_eq!(err_rev.code, ErrorCode::CredentialRevoked);
        assert!(
            store
                .get_operation("op_00000000000000000000000000000004")
                .unwrap()
                .is_none()
        );
        assert!(
            store.get_ask_record(&hist_ask_id).unwrap().is_some(),
            "historical ask record must be preserved across rotation and revocation"
        );
    }

    #[test]
    fn mf08_cleanup_retains_detached_ops_for_7_days_and_deletes_closed_spawn_relations() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open(dir.path(), t0).unwrap();

        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/tmp/s.sock",
                "gen1",
                t0,
                || [1u8; 16],
            )
            .unwrap();
        let inc_a = Incarnation {
            kind: "host_session".into(),
            value: "sa".into(),
            source: "herdr:claude".into(),
        };
        let inc_b = Incarnation {
            kind: "host_session".into(),
            value: "sb".into(),
            source: "herdr:claude".into(),
        };
        let inc_child = Incarnation {
            kind: "host_session".into(),
            value: "sc".into(),
            source: "herdr:claude".into(),
        };
        let inst_a = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &inc_a,
                Some("a"),
                t0,
                || [2u8; 16],
            )
            .unwrap();
        let inst_b = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "claude",
                &inc_b,
                Some("b"),
                t0,
                || [3u8; 16],
            )
            .unwrap();

        // 1. Admit an open ask at T0 (expires at T0 + 90d).
        let ask_op = "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let ask_id = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: ask_op,
                    principal_id: &inst_a.instance_id,
                    canonical_args: b"{\"to\":\"b\"}",
                    from_type: "agent",
                    from_id: &inst_a.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "a@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &inst_b.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "b@w1:p2",
                    subject: "subj",
                    subject_source: SubjectSource::Explicit,
                    body: "hello",
                    id_prefix: "a",
                    now_ms: t0,
                },
                || Ok([4u8; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted"),
        };

        // 2. Spawn and dismiss a child at T0 so spawn_relation + child instance end at T0.
        let spawn_op = "op_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let dismiss_op = "op_cccccccccccccccccccccccccccccccc";
        store
            .reserve_operation(spawn_op, &inst_a.instance_id, "spawn", b"{}", t0)
            .unwrap();
        let (child_inst, _) = store
            .commit_spawn_child(
                &inst_a.instance_id,
                &sess.session_id,
                "w1:p99",
                "claude",
                &inc_child,
                Some("child"),
                spawn_op,
                Some("tab-99"),
                t0,
                || [5u8; 16],
                |_| "{}".into(),
            )
            .unwrap();
        store
            .reserve_operation(dismiss_op, &inst_a.instance_id, "dismiss", b"{}", t0)
            .unwrap();
        store
            .end_spawn_relation(&child_inst.instance_id, dismiss_op, "{}", t0)
            .unwrap();

        // At T0 + 30d: closed spawn_relation AND ended child instance are deleted, while spawn_op
        // survives 7 additional days post-detachment!
        let r30 = store.run_cleanup(t0 + RETENTION_ENDED_INSTANCE_MS).unwrap();
        assert_eq!(r30.expired_spawn_relations, 1);
        assert_eq!(r30.expired_instances, 1);
        assert!(
            store
                .get_instance(&child_inst.instance_id)
                .unwrap()
                .is_none()
        );
        assert!(store.get_operation(spawn_op).unwrap().is_some());

        // At T0 + 30d + 7d: detached spawn_op is deleted.
        let r37 = store
            .run_cleanup(t0 + RETENTION_ENDED_INSTANCE_MS + RETENTION_NOTICE_MS)
            .unwrap();
        assert!(r37.expired_operations >= 1);
        assert!(store.get_operation(spawn_op).unwrap().is_none());

        // At T0 + 90d: open ask expires and gets tombstoned, AND ask_op survives 7 more days!
        let r90 = store.run_cleanup(t0 + RETENTION_OPEN_MS).unwrap();
        assert_eq!(r90.expired_asks, 1);
        assert!(store.has_expired_tombstone(&ask_id).unwrap());
        let op_after_90 = store.get_operation(ask_op).unwrap();
        assert!(
            op_after_90.is_some(),
            "detached ask operation must survive for 7 days after ask expiry"
        );
        assert_eq!(
            op_after_90.unwrap().request_id.as_deref(),
            Some(ask_id.as_str())
        );

        // At T0 + 90d + 6d: both tombstone and ask_op still exist.
        let _ = store
            .run_cleanup(t0 + RETENTION_OPEN_MS + 6 * DAY_MS)
            .unwrap();
        assert!(store.has_expired_tombstone(&ask_id).unwrap());
        assert!(store.get_operation(ask_op).unwrap().is_some());

        // At T0 + 90d + 7d: both tombstone and detached ask_op expire.
        let r97 = store
            .run_cleanup(t0 + RETENTION_OPEN_MS + RETENTION_TOMBSTONE_MS)
            .unwrap();
        assert_eq!(r97.expired_tombstones, 1);
        assert!(r97.expired_operations >= 1);
        assert!(!store.has_expired_tombstone(&ask_id).unwrap());
        assert!(store.get_operation(ask_op).unwrap().is_none());
    }

    #[test]
    fn mf11_commit_reply_verifies_session_pane_and_kind_inside_tx() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open(dir.path(), t0).unwrap();

        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/tmp/s.sock",
                "gen1",
                t0,
                || [1u8; 16],
            )
            .unwrap();
        let inc_a = Incarnation {
            kind: "host_session".into(),
            value: "sa".into(),
            source: "herdr:claude".into(),
        };
        let inc_b = Incarnation {
            kind: "host_session".into(),
            value: "sb".into(),
            source: "herdr:codex".into(),
        };
        let inst_a = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &inc_a,
                Some("web"),
                t0,
                || [2u8; 16],
            )
            .unwrap();
        let inst_b = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &inc_b,
                Some("db"),
                t0,
                || [3u8; 16],
            )
            .unwrap();

        let ask_id = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_11111111111111111111111111111111",
                    principal_id: &inst_a.instance_id,
                    canonical_args: b"{}",
                    from_type: "agent",
                    from_id: &inst_a.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "web@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &inst_b.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "db@w1:p2",
                    subject: "s",
                    subject_source: SubjectSource::Explicit,
                    body: "q",
                    id_prefix: "web",
                    now_ms: t0,
                },
                || Ok([4u8; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted"),
        };

        // Mutated session_id / pane_id / kind on caller_inst must all fail with StaleInstance!
        for mut spoofed in [
            {
                let mut c = inst_b.clone();
                c.session_id = "s_wrong".into();
                c
            },
            {
                let mut c = inst_b.clone();
                c.pane_id = "w1:p99".into();
                c
            },
            {
                let mut c = inst_b.clone();
                c.kind = "claude".into();
                c
            },
        ] {
            spoofed.ended_at = None;
            let err = store
                .commit_reply(&CommitReplyParams {
                    operation_id: "op_22222222222222222222222222222222",
                    ask_id: &ask_id,
                    canonical_args: b"{}",
                    caller_inst: &spoofed,
                    caller_by_address: "db@w1:p2",
                    explicit_target: None,
                    live_roster: &[],
                    kind: ReplyKind::Answer,
                    body: "ans",
                    now_ms: t0 + 1,
                })
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::StaleInstance);
        }
    }

    #[test]
    fn mf12_schema_too_new_does_not_mutate_db_and_wal_backup_survives_upgrade_and_failure() {
        // 1. SchemaTooNew must NOT flip journal_mode to WAL or create -wal/-shm sidecars.
        let dir_new = tempfile::tempdir().unwrap();
        let db_new = dir_new.path().join("state.sqlite3");
        {
            let conn = Connection::open(&db_new).unwrap();
            conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA user_version = 99;")
                .unwrap();
        }
        let bytes_before = fs::read(&db_new).unwrap();
        let err = Store::open(dir_new.path(), 1_700_000_000_000)
            .err()
            .expect("must refuse SchemaTooNew");
        assert_eq!(err.code, ErrorCode::SchemaTooNew);
        assert_eq!(
            fs::read(&db_new).unwrap(),
            bytes_before,
            "SchemaTooNew must not mutate DB bytes"
        );
        assert!(!dir_new.path().join("state.sqlite3-wal").exists());
        assert!(!dir_new.path().join("state.sqlite3-shm").exists());

        // 2. WAL contents survive online backup during v1 -> v2 upgrade, and migration failure
        //    reports backup_path and preserves the original v1 DB.
        let dir_up = tempfile::tempdir().unwrap();
        let t0 = 1_700_000_000_000i64;
        let v1_only: &[(i64, &str)] = &[(1, include_str!("migrations/0001_initial.sql"))];
        {
            let mut st = Store::open_with_migrations(dir_up.path(), t0, 1, v1_only).unwrap();
            // Keep WAL uncheckpointed while writing a row.
            st.connection()
                .execute_batch("PRAGMA wal_autocheckpoint = 0;")
                .unwrap();
            st.upsert_workspace_session(
                HostKind::Herdr,
                "wal-sess",
                "/tmp/wal.sock",
                "gen-wal",
                t0,
                || [9u8; 16],
            )
            .unwrap();
            // Drop cleanly; WAL file holds the session row.
        }

        // Failing v2 migration must report backup_path and leave v1 DB intact.
        let bad_migrations: &[(i64, &str)] = &[
            (1, include_str!("migrations/0001_initial.sql")),
            (2, "THIS IS INVALID SQL;"),
        ];
        let mig_err = Store::open_with_migrations(dir_up.path(), t0 + 10, 2, bad_migrations)
            .err()
            .expect("bad migration must fail");
        assert_eq!(mig_err.code, ErrorCode::SchemaMigrationFailed);
        assert!(
            mig_err.message.contains("state-v1-"),
            "error must report backup path: {}",
            mig_err.message
        );
        assert!(mig_err.message.contains("v2"));

        // Verify the backup file has mode 0600 and contains the WAL-committed session row!
        let backup_file = dir_up
            .path()
            .join("backups")
            .join(format!("state-v1-{}.sqlite3", t0 + 10));
        assert!(backup_file.exists());
        assert_eq!(
            fs::metadata(&backup_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let bconn = Connection::open(&backup_file).unwrap();
        let count: i64 = bconn
            .query_row(
                "SELECT COUNT(*) FROM workspace_sessions WHERE session_name = 'wal-sess'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "WAL contents must survive online backup");

        // Verify a valid v1 -> current SCHEMA_VERSION upgrade succeeds and leaves no stray `.tmp` backup files.
        let upgraded = Store::open(dir_up.path(), t0 + 20).unwrap();
        assert_eq!(upgraded.schema_version(), SCHEMA_VERSION);
        let entries: Vec<_> = fs::read_dir(dir_up.path().join("backups"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries.iter().all(|n| !n.ends_with(".tmp")),
            "no temp backup files should remain: {entries:?}"
        );
    }

    #[test]
    fn startup_recovery_fails_pending_and_marks_claimed_notifications_unknown_without_resend() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        {
            let mut store = Store::open(dir.path(), t0).unwrap();
            let sess = store
                .upsert_workspace_session(HostKind::Herdr, "s", "/tmp/h.sock", "gen1", t0, || {
                    [1u8; 16]
                })
                .unwrap();
            let inc_a = Incarnation {
                kind: "dsh_acp".into(),
                value: "a1".into(),
                source: "dsh".into(),
            };
            let inc_r = Incarnation {
                kind: "dsh_acp".into(),
                value: "r1".into(),
                source: "dsh".into(),
            };
            let inst_a = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "dsh",
                    &inc_a,
                    Some("a"),
                    t0,
                    || [2u8; 16],
                )
                .unwrap();
            let inst_r = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p3",
                    "dsh",
                    &inc_r,
                    Some("r"),
                    t0,
                    || [3u8; 16],
                )
                .unwrap();
            let mut ask_ids = Vec::new();
            for (idx, claim_it) in [(1u8, false), (2u8, true)] {
                let op_ask = format!("op_{:032x}", (idx as usize) * 10 + 1);
                let op_rep = format!("op_{:032x}", (idx as usize) * 10 + 2);
                let adm = store
                    .admit_ask(
                        &NewAskParams {
                            operation_id: &op_ask,
                            principal_id: &inst_a.instance_id,
                            canonical_args: b"{}",
                            from_type: "agent",
                            from_id: &inst_a.instance_id,
                            from_connection_id: None,
                            from_conversation_id: None,
                            from_address: "a@w1:p1",
                            from_session_id: Some(&sess.session_id),
                            from_pane_id: Some("w1:p1"),
                            to_instance_id: &inst_r.instance_id,
                            to_session_id: &sess.session_id,
                            to_pane_id: "w1:p3",
                            to_address: "r@w1:p3",
                            subject: "sub",
                            subject_source: SubjectSource::Explicit,
                            body: "body",
                            id_prefix: "a",
                            now_ms: t0 + 10,
                        },
                        || Ok([idx; 16]),
                    )
                    .unwrap();
                let ask_id = match adm {
                    AskAdmission::Admitted { ask_id } => ask_id,
                    other => panic!("expected Admitted, got {other:?}"),
                };
                store
                    .commit_reply(&CommitReplyParams {
                        operation_id: &op_rep,
                        ask_id: &ask_id,
                        canonical_args: b"{}",
                        caller_inst: &inst_r,
                        caller_by_address: "r@w1:p3",
                        explicit_target: None,
                        live_roster: &[],
                        kind: ReplyKind::Answer,
                        body: "answer",
                        now_ms: t0 + 20,
                    })
                    .unwrap();
                if claim_it {
                    assert!(store.claim_notification(&ask_id, t0 + 25).unwrap());
                }
                ask_ids.push(ask_id);
            }
            assert_eq!(ask_ids.len(), 2);
        }

        // Reopen store (simulating daemon restart, FIX-10.8):
        // - v6 `notification_jobs`: `pending` is preserved for post-restart re-verification;
        //   `claimed` recovers to `unknown` (`interrupted_during_notify`) and cannot be claimed again!
        // - Legacy v4/v5 untracked `notifications` rows remain conservative (`pending -> failed` /
        //   `interrupted_before_notify`, `claimed -> unknown` / `interrupted_during_notify`).
        let mut reopened = Store::open(dir.path(), t0 + 100).unwrap();
        let rec_pending = reopened
            .get_ask_record("a-01010101010101010101010101010101")
            .unwrap()
            .unwrap();
        assert_eq!(rec_pending.notification_state.as_deref(), Some("pending"));
        assert_eq!(rec_pending.notification_error.as_deref(), None);
        assert_eq!(reopened.count_pending_notification_jobs().unwrap(), 1);

        let rec_claimed = reopened
            .get_ask_record("a-02020202020202020202020202020202")
            .unwrap()
            .unwrap();
        assert_eq!(rec_claimed.notification_state.as_deref(), Some("unknown"));
        assert_eq!(
            rec_claimed.notification_error.as_deref(),
            Some("interrupted_during_notify")
        );
        assert!(
            !reopened
                .claim_notification("a-02020202020202020202020202020202", t0 + 110)
                .unwrap()
        );
        drop(reopened);

        // Also verify pre-v6 (v5) legacy DB upgrade preserves conservative recovery on legacy rows.
        let legacy_dir = TempDir::new().unwrap();
        let v5_migrations: &[(i64, &str)] = &MIGRATIONS[..5];
        let (legacy_pending_id, legacy_claimed_id) = {
            let mut v5 =
                Store::open_with_migrations(legacy_dir.path(), t0, 5, v5_migrations).unwrap();
            let sess = v5
                .upsert_workspace_session(HostKind::Herdr, "s", "/tmp/h.sock", "gen1", t0, || {
                    [11u8; 16]
                })
                .unwrap();
            let inst_a = v5
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "dsh",
                    &Incarnation {
                        kind: "dsh_acp".into(),
                        value: "la1".into(),
                        source: "dsh".into(),
                    },
                    Some("a"),
                    t0,
                    || [12u8; 16],
                )
                .unwrap();
            let inst_r = v5
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p3",
                    "dsh",
                    &Incarnation {
                        kind: "dsh_acp".into(),
                        value: "lr1".into(),
                        source: "dsh".into(),
                    },
                    Some("r"),
                    t0,
                    || [13u8; 16],
                )
                .unwrap();
            let mut ids = Vec::new();
            for (idx, claim_it) in [(3u8, false), (4u8, true)] {
                let op_ask = format!("op_{:032x}", (idx as usize) * 10 + 1);
                let op_rep = format!("op_{:032x}", (idx as usize) * 10 + 2);
                let ask_id = match v5
                    .admit_ask(
                        &NewAskParams {
                            operation_id: &op_ask,
                            principal_id: &inst_a.instance_id,
                            canonical_args: b"{}",
                            from_type: "agent",
                            from_id: &inst_a.instance_id,
                            from_connection_id: None,
                            from_conversation_id: None,
                            from_address: "a@w1:p1",
                            from_session_id: Some(&sess.session_id),
                            from_pane_id: Some("w1:p1"),
                            to_instance_id: &inst_r.instance_id,
                            to_session_id: &sess.session_id,
                            to_pane_id: "w1:p3",
                            to_address: "r@w1:p3",
                            subject: "sub",
                            subject_source: SubjectSource::Explicit,
                            body: "body",
                            id_prefix: "a",
                            now_ms: t0 + 10,
                        },
                        || Ok([idx; 16]),
                    )
                    .unwrap()
                {
                    AskAdmission::Admitted { ask_id } => ask_id,
                    other => panic!("expected Admitted, got {other:?}"),
                };
                v5.commit_reply(&CommitReplyParams {
                    operation_id: &op_rep,
                    ask_id: &ask_id,
                    canonical_args: b"{}",
                    caller_inst: &inst_r,
                    caller_by_address: "r@w1:p3",
                    explicit_target: None,
                    live_roster: &[],
                    kind: ReplyKind::Answer,
                    body: "answer",
                    now_ms: t0 + 20,
                })
                .unwrap();
                if claim_it {
                    assert!(v5.claim_notification(&ask_id, t0 + 25).unwrap());
                }
                ids.push(ask_id);
            }
            (ids[0].clone(), ids[1].clone())
        };

        let mut upgraded = Store::open(legacy_dir.path(), t0 + 100).unwrap();
        assert_eq!(upgraded.schema_version(), SCHEMA_VERSION);
        let lp = upgraded
            .get_ask_record(&legacy_pending_id)
            .unwrap()
            .unwrap();
        assert_eq!(lp.notification_state.as_deref(), Some("failed"));
        assert_eq!(
            lp.notification_error.as_deref(),
            Some("interrupted_before_notify")
        );
        assert!(
            !upgraded
                .claim_notification(&legacy_pending_id, t0 + 110)
                .unwrap()
        );
        let lc = upgraded
            .get_ask_record(&legacy_claimed_id)
            .unwrap()
            .unwrap();
        assert_eq!(lc.notification_state.as_deref(), Some("unknown"));
        assert_eq!(
            lc.notification_error.as_deref(),
            Some("interrupted_during_notify")
        );
        assert!(
            !upgraded
                .claim_notification(&legacy_claimed_id, t0 + 110)
                .unwrap()
        );
    }

    #[test]
    fn f7_open_management_connection_rejects_revoked_or_repaired_client_atomically() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();

        let hash1 = sha256_bytes(b"tok-gen-1");
        let hash2 = sha256_bytes(b"tok-gen-2");

        // Unpaired client rejects with CredentialRevoked and inserts 0 rows.
        let err_missing = store
            .open_management_connection(
                "c_00000000000000000000000000000000",
                "claude-desktop",
                Some("v_00000000000000000000000000000000"),
                &hash1,
                1_000,
                1_100,
            )
            .unwrap_err();
        assert_eq!(err_missing.code, ErrorCode::CredentialRevoked);
        assert!(
            store
                .get_management_connection("c_00000000000000000000000000000000")
                .unwrap()
                .is_none()
        );

        // Pair gen 1 and open a valid connection.
        store
            .upsert_management_client(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":2}"#,
                &hash1,
                1_000,
            )
            .unwrap();
        store
            .open_management_connection(
                "c_11111111111111111111111111111111",
                "claude-desktop",
                Some("v_11111111111111111111111111111111"),
                &hash1,
                1_000,
                1_200,
            )
            .unwrap();
        assert_eq!(
            store.list_management_clients_with_active_counts().unwrap()[0].1,
            1
        );

        // Re-pair to gen 2: disconnects gen 1 conn and rotates hash + paired_at.
        let (_, disc) = store
            .upsert_management_client(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                r#"{"version":2}"#,
                &hash2,
                2_000,
            )
            .unwrap();
        assert_eq!(disc, 1);

        // Racing handshake from gen 1 (old hash/paired_at), or mismatched paired_at/hash, MUST fail
        // with CredentialRevoked and leak 0 active rows.
        for (conn_id, exp_hash, exp_paired) in [
            ("c_aaaa0000000000000000000000000001", &hash1[..], 1_000),
            ("c_aaaa0000000000000000000000000002", &hash2[..], 1_000),
            ("c_aaaa0000000000000000000000000003", &hash1[..], 2_000),
        ] {
            let err = store
                .open_management_connection(
                    conn_id,
                    "claude-desktop",
                    Some("v_aaaa0000000000000000000000000001"),
                    exp_hash,
                    exp_paired,
                    2_100,
                )
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::CredentialRevoked);
            assert!(store.get_management_connection(conn_id).unwrap().is_none());
        }
        assert_eq!(
            store.list_management_clients_with_active_counts().unwrap()[0].1,
            0
        );

        // Revoke client: racing handshake with gen 2's snapshot MUST fail and leak 0 active rows.
        store
            .revoke_management_client("claude-desktop", 3_000)
            .unwrap();
        let err_rev = store
            .open_management_connection(
                "c_bbbb0000000000000000000000000001",
                "claude-desktop",
                Some("v_bbbb0000000000000000000000000001"),
                &hash2,
                2_000,
                3_100,
            )
            .unwrap_err();
        assert_eq!(err_rev.code, ErrorCode::CredentialRevoked);
        assert!(
            store
                .get_management_connection("c_bbbb0000000000000000000000000001")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store.list_management_clients_with_active_counts().unwrap()[0].1,
            0
        );
    }

    #[test]
    fn herdr_codex_spawn_terminal_upgrades_in_place_once_and_preserves_new_isolation() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();

        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "default", "/s/h.sock", "g1", 1_000, || {
                [1u8; 16]
            })
            .unwrap();
        let parent_inc = Incarnation {
            kind: "host_session".into(),
            value: "v1:term_p:uuid-parent".into(),
            source: "herdr:codex".into(),
        };
        let parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "codex",
                &parent_inc,
                Some("parent"),
                1_000,
                || [2u8; 16],
            )
            .unwrap();

        // 1. Commit pre-turn-1 spawned child with `herdr:spawn_terminal` placeholder (`term_X`).
        store
            .reserve_operation("op_sp_codex", &parent.instance_id, "spawn", b"{}", 1_100)
            .unwrap();
        let spawn_inc = Incarnation {
            kind: "host_terminal".into(),
            value: "term_X".into(),
            source: "herdr:spawn_terminal".into(),
        };
        let (child, rel) = store
            .commit_spawn_child(
                &parent.instance_id,
                &sess.session_id,
                "w1:p2",
                "codex",
                &spawn_inc,
                Some("b4child"),
                "op_sp_codex",
                Some("w1:t2"),
                1_200,
                || [3u8; 16],
                |cid| format!("{{\"child_instance_id\":\"{cid}\"}}"),
            )
            .unwrap();
        assert_eq!(child.incarnation_kind, "host_terminal");
        assert_eq!(child.incarnation_value, "term_X");
        assert_eq!(
            store
                .get_live_instance_on_pane(&sess.session_id, "w1:p2")
                .unwrap(),
            Some(child.clone())
        );

        // 2. Turn 1 arrives with matching `herdr:codex` `v1:term_X:uuid-1` -> upgrades IN PLACE!
        let turn1_inc = Incarnation {
            kind: "host_session".into(),
            value: "v1:term_X:uuid-1".into(),
            source: "herdr:codex".into(),
        };
        let upgraded = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &turn1_inc,
                Some("b4child"),
                2_000,
                || [4u8; 16],
            )
            .unwrap();
        assert_eq!(
            upgraded.instance_id, child.instance_id,
            "turn-1 herdr:codex session MUST upgrade spawn_terminal row in place"
        );
        assert_eq!(upgraded.first_seen_at, child.first_seen_at);
        assert_eq!(upgraded.incarnation_kind, "host_session");
        assert_eq!(upgraded.incarnation_value, "v1:term_X:uuid-1");
        assert!(upgraded.ended_at.is_none());
        assert_eq!(
            store
                .get_active_spawn_relation(&upgraded.instance_id)
                .unwrap(),
            Some(rel)
        );

        // 3. Subsequent `/new` (`v1:term_X:uuid-2`) MUST NOT upgrade again -> creates new instance_id!
        let new_conv_inc = Incarnation {
            kind: "host_session".into(),
            value: "v1:term_X:uuid-2".into(),
            source: "herdr:codex".into(),
        };
        let after_new = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &new_conv_inc,
                Some("b4child"),
                3_000,
                || [5u8; 16],
            )
            .unwrap();
        assert_ne!(
            after_new.instance_id, child.instance_id,
            "post-upgrade /new MUST allocate a separate instance_id (Ruling #82 §②)"
        );
        assert!(
            store
                .get_instance(&child.instance_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_some()
        );
        assert!(
            store
                .get_active_spawn_relation(&after_new.instance_id)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .has_replaced_child_on_pane(
                    &sess.session_id,
                    "w1:p2",
                    &parent.instance_id,
                    &after_new.instance_id,
                )
                .unwrap()
        );

        // 4. Negative upgrade checks: mismatched terminal, prefix trick (`term_1` vs `term_10`),
        //    empty uuid (`v1:term_1:`), wrong source (`herdr:agent_session`), kind change, or `hc`
        //    session MUST NEVER upgrade in place!
        let neg_cases = [
            (
                "w1:p10",
                "codex",
                "term_1",
                "codex",
                "host_session",
                "v1:term_2:uuid-a",
                "herdr:codex",
            ),
            (
                "w1:p11",
                "codex",
                "term_1",
                "codex",
                "host_session",
                "v1:term_10:uuid-a",
                "herdr:codex",
            ),
            (
                "w1:p12",
                "codex",
                "term_1",
                "codex",
                "host_session",
                "v1:term_1:",
                "herdr:codex",
            ),
            (
                "w1:p13",
                "codex",
                "term_1",
                "codex",
                "host_session",
                "v1:term_1:uuid-a",
                "herdr:agent_session",
            ),
            (
                "w1:p14",
                "codex",
                "term_1",
                "claude",
                "host_session",
                "v1:term_1:uuid-a",
                "herdr:codex",
            ),
            (
                "w1:p15",
                "claude",
                "term_1",
                "claude",
                "host_session",
                "v1:term_1:uuid-a",
                "herdr:claude",
            ),
        ];
        for (idx, (pane, old_k, tid, new_k, new_ik, new_iv, new_src)) in
            neg_cases.into_iter().enumerate()
        {
            let b1 = (20 + idx * 2) as u8;
            let b2 = (21 + idx * 2) as u8;
            let orig = store
                .reconcile_instance(
                    &sess.session_id,
                    pane,
                    old_k,
                    &Incarnation {
                        kind: "host_terminal".into(),
                        value: tid.into(),
                        source: "herdr:spawn_terminal".into(),
                    },
                    Some("n"),
                    4_000,
                    || [b1; 16],
                )
                .unwrap();
            let next = store
                .reconcile_instance(
                    &sess.session_id,
                    pane,
                    new_k,
                    &Incarnation {
                        kind: new_ik.into(),
                        value: new_iv.into(),
                        source: new_src.into(),
                    },
                    Some("n"),
                    5_000,
                    || [b2; 16],
                )
                .unwrap();
            assert_ne!(
                orig.instance_id, next.instance_id,
                "negative upgrade case {pane} ({old_k}/{tid} -> {new_k}/{new_iv}/{new_src}) must NOT upgrade in place"
            );
        }

        // `hc` session MUST NEVER use the `herdr` spawn upgrade path.
        let hc_sess = store
            .upsert_workspace_session(HostKind::Hc, "app", "/s/hc.sock", "g1", 1_000, || {
                [90u8; 16]
            })
            .unwrap();
        let hc_orig = store
            .reconcile_instance(
                &hc_sess.session_id,
                "t1",
                "codex",
                &Incarnation {
                    kind: "host_terminal".into(),
                    value: "term_hc".into(),
                    source: "herdr:spawn_terminal".into(),
                },
                Some("cx"),
                4_000,
                || [91u8; 16],
            )
            .unwrap();
        let hc_next = store
            .reconcile_instance(
                &hc_sess.session_id,
                "t1",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "v1:term_hc:uuid-hc".into(),
                    source: "herdr:codex".into(),
                },
                Some("cx"),
                5_000,
                || [92u8; 16],
            )
            .unwrap();
        assert_ne!(hc_orig.instance_id, hc_next.instance_id);
    }

    #[test]
    fn s1_read_safe_credential_hash_classifies_all_six_observations_without_blocking() {
        use std::time::Instant;

        let dir = TempDir::new().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(dir.path()).unwrap().uid();
        let verified = open_verified_credentials_dir(dir.path(), uid)
            .unwrap()
            .expect("verified credentials dir");
        let dir_fd = &verified.file;
        let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let expected_hash = sha256_bytes(tok.as_bytes());

        // 1. Missing
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "missing.token", uid),
            CredentialObservation::Missing
        ));

        // 2. Valid (0600 and 0400 both satisfy `(mode & 0o077) == 0`)
        let valid_path = dir.path().join("valid.token");
        fs::write(&valid_path, format!("{tok}\n")).unwrap();
        fs::set_permissions(&valid_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "valid.token", uid),
            CredentialObservation::Valid(h) if h == expected_hash
        ));
        fs::set_permissions(&valid_path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "valid.token", uid),
            CredentialObservation::Valid(h) if h == expected_hash
        ));

        // 3. UnsafePermissions (0644, 0640, 0044)
        for bad_mode in [0o644, 0o640, 0o044] {
            fs::set_permissions(&valid_path, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                matches!(
                    read_safe_credential_hash_at(dir_fd, "valid.token", uid),
                    CredentialObservation::UnsafePermissions(m) if m == bad_mode
                ),
                "expected UnsafePermissions({bad_mode:04o})"
            );
        }
        fs::set_permissions(&valid_path, fs::Permissions::from_mode(0o600)).unwrap();

        // 4. UnsafeFile: wrong owner, symlink, directory, and FIFO (must never block!)
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "valid.token", uid.wrapping_add(1)),
            CredentialObservation::UnsafeFile
        ));

        let sym_path = dir.path().join("sym.token");
        symlink(&valid_path, &sym_path).unwrap();
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "sym.token", uid),
            CredentialObservation::UnsafeFile
        ));

        let subdir = dir.path().join("dir.token");
        fs::create_dir(&subdir).unwrap();
        fs::set_permissions(&subdir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "dir.token", uid),
            CredentialObservation::UnsafeFile
        ));

        let fifo_path = dir.path().join("fifo.token");
        let fifo_c = CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        let mkfifo_rc = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
        assert_eq!(mkfifo_rc, 0, "mkfifo failed");
        let started = Instant::now();
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "fifo.token", uid),
            CredentialObservation::UnsafeFile
        ));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "FIFO observation must never block"
        );

        // 5. Malformed: bad hex, non-UTF-8 bytes, and oversized file (> MAX_CREDENTIAL_FILE_BYTES)
        let bad_hex = dir.path().join("bad_hex.token");
        fs::write(&bad_hex, "not-a-valid-hex-token\n").unwrap();
        fs::set_permissions(&bad_hex, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "bad_hex.token", uid),
            CredentialObservation::Malformed
        ));

        let bad_utf8 = dir.path().join("bad_utf8.token");
        fs::write(&bad_utf8, [0xffu8, 0xfe, 0xfd, 0xfc]).unwrap();
        fs::set_permissions(&bad_utf8, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "bad_utf8.token", uid),
            CredentialObservation::Malformed
        ));

        let oversized = dir.path().join("oversized.token");
        fs::write(&oversized, format!("{tok}{}", "\n".repeat(100))).unwrap();
        fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "oversized.token", uid),
            CredentialObservation::Malformed
        ));

        // 6. IoError: owner-unreadable 0000 file passes group/world mode check and fails openat(EACCES)
        let unreadable = dir.path().join("unreadable.token");
        fs::write(&unreadable, format!("{tok}\n")).unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(matches!(
            read_safe_credential_hash_at(dir_fd, "unreadable.token", uid),
            CredentialObservation::IoError(e) if e.kind() == std::io::ErrorKind::PermissionDenied
        ));
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).unwrap();

        // 7. Invalid single-component filenames (slash, NUL, empty, `.`, `..`) fail closed.
        for bad_name in [
            "",
            ".",
            "..",
            "../valid.token",
            "sub/valid.token",
            "/etc/passwd",
            "bad\0name.token",
        ] {
            assert!(
                matches!(
                    read_safe_credential_hash_at(dir_fd, bad_name, uid),
                    CredentialObservation::IoError(e) if e.kind() == std::io::ErrorKind::InvalidInput
                ),
                "expected InvalidInput for bad filename {bad_name:?}"
            );
        }
    }

    #[test]
    fn s1_dir_fd_at_operations_are_immune_to_parent_dir_swap_and_reject_bad_names() {
        let root = TempDir::new().unwrap();
        let cred_dir = root.path().join("credentials");
        let victim_dir = root.path().join("victim");
        fs::create_dir(&cred_dir).unwrap();
        fs::create_dir(&victim_dir).unwrap();
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&victim_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let uid = fs::metadata(&cred_dir).unwrap().uid();
        let tok_active = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let expected_hash = sha256_bytes(tok_active.as_bytes());

        // Populate original credentials_dir with 0644 .token, 0600 .prev, and .stale.tmp.
        let orig_token = cred_dir.join("claude-desktop.token");
        let orig_prev = cred_dir.join(".claude-desktop.prev");
        let orig_tmp = cred_dir.join(".stale.tmp");
        fs::write(&orig_token, format!("{tok_active}\n")).unwrap();
        fs::set_permissions(&orig_token, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&orig_prev, format!("{tok_active}\n")).unwrap();
        fs::set_permissions(&orig_prev, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&orig_tmp, "stale").unwrap();
        fs::set_permissions(&orig_tmp, fs::Permissions::from_mode(0o600)).unwrap();

        // Populate victim_dir with identically named files that MUST NEVER be read, deleted, or overwritten.
        let victim_token = victim_dir.join("claude-desktop.token");
        let victim_prev = victim_dir.join(".claude-desktop.prev");
        let victim_tmp = victim_dir.join(".stale.tmp");
        fs::write(&victim_token, "VICTIM_TOKEN").unwrap();
        fs::set_permissions(&victim_token, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&victim_prev, "VICTIM_PREV").unwrap();
        fs::set_permissions(&victim_prev, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&victim_tmp, "VICTIM_TMP").unwrap();
        fs::set_permissions(&victim_tmp, fs::Permissions::from_mode(0o600)).unwrap();

        let verified = open_verified_credentials_dir(&cred_dir, uid)
            .unwrap()
            .expect("verified credentials dir");

        // Swap the parent directory path AFTER opening the verified directory FD!
        let moved_real_dir = root.path().join("moved-real-credentials");
        fs::rename(&cred_dir, &moved_real_dir).unwrap();
        symlink(&victim_dir, &cred_dir).unwrap();

        // All *at helpers operate strictly on the pinned directory FD, never touching victim_dir.
        let mut names = read_dir_entry_names_at(&verified.file).unwrap();
        names.sort();
        assert_eq!(
            names,
            vec![
                ".claude-desktop.prev".to_string(),
                ".stale.tmp".to_string(),
                "claude-desktop.token".to_string(),
            ]
        );
        assert!(matches!(
            read_safe_credential_hash_at(&verified.file, ".claude-desktop.prev", uid),
            CredentialObservation::Valid(h) if h == expected_hash
        ));
        assert!(
            remove_safe_regular_file_at(
                &verified.file,
                verified.identity,
                ".stale.tmp",
                uid,
                "credential temp file",
            )
            .unwrap()
        );
        restore_private_prev_to_token_at(
            &verified.file,
            verified.identity,
            ".claude-desktop.prev",
            "claude-desktop.token",
            uid,
            "claude-desktop",
        )
        .unwrap();

        // Original (moved) directory was repaired cleanly; victim_dir was completely untouched.
        assert!(!moved_real_dir.join(".stale.tmp").exists());
        assert!(!moved_real_dir.join(".claude-desktop.prev").exists());
        let restored_token = moved_real_dir.join("claude-desktop.token");
        assert_eq!(
            fs::read_to_string(&restored_token).unwrap().trim(),
            tok_active
        );
        assert_eq!(
            fs::symlink_metadata(&restored_token)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(&victim_token).unwrap(), "VICTIM_TOKEN");
        assert_eq!(fs::read_to_string(&victim_prev).unwrap(), "VICTIM_PREV");
        assert_eq!(fs::read_to_string(&victim_tmp).unwrap(), "VICTIM_TMP");

        // Reject multi-component / NUL names on remove and restore helpers.
        for bad_name in ["../victim/claude-desktop.token", "a/b", "a\0b", ".", ".."] {
            assert_eq!(
                remove_safe_regular_file_at(
                    &verified.file,
                    verified.identity,
                    bad_name,
                    uid,
                    "bad",
                )
                .unwrap_err()
                .code,
                ErrorCode::StoreFailure
            );
            assert_eq!(
                restore_private_prev_to_token_at(
                    &verified.file,
                    verified.identity,
                    bad_name,
                    "claude-desktop.token",
                    uid,
                    "claude-desktop",
                )
                .unwrap_err()
                .code,
                ErrorCode::StoreFailure
            );
        }

        // Loosening permissions on the pinned directory FD itself fails closed.
        fs::write(moved_real_dir.join(".extra.tmp"), "extra").unwrap();
        fs::set_permissions(&moved_real_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            remove_safe_regular_file_at(
                &verified.file,
                verified.identity,
                ".extra.tmp",
                uid,
                "credential temp file",
            )
            .unwrap_err()
            .code,
            ErrorCode::StoreFailure
        );
        assert!(moved_real_dir.join(".extra.tmp").exists());
        fs::set_permissions(&moved_real_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn s1_reconcile_rejects_unsafe_credentials_dir_and_preserves_missing_cold_start() {
        let dir = TempDir::new().unwrap();
        let tok = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let hash = sha256_bytes(tok.as_bytes());
        {
            // Cold start with missing credentials dir succeeds with zero actions.
            let mut store = Store::open(dir.path(), 1_000).unwrap();
            assert!(store.credential_recovery_anomalies().is_empty());
            store
                .upsert_management_client(
                    "claude-desktop",
                    "desktop",
                    "Claude Desktop",
                    r#"{"version":2}"#,
                    &hash,
                    1_000,
                )
                .unwrap();
        }

        let cred_dir = dir.path().join("credentials");

        // 1. Symlinked credentials_dir -> explicit StoreFailure, target untouched.
        let victim_dir = dir.path().join("victim-creds");
        fs::create_dir(&victim_dir).unwrap();
        fs::set_permissions(&victim_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let victim_file = victim_dir.join("claude-desktop.token");
        fs::write(&victim_file, "VICTIM_DO_NOT_TOUCH").unwrap();
        symlink(&victim_dir, &cred_dir).unwrap();

        let err = Store::open(dir.path(), 2_000)
            .err()
            .expect("symlinked credentials_dir must fail recovery");
        assert_eq!(err.code, ErrorCode::StoreFailure);
        assert_eq!(
            fs::read_to_string(&victim_file).unwrap(),
            "VICTIM_DO_NOT_TOUCH"
        );
        fs::remove_file(&cred_dir).unwrap();

        // 2. Non-directory credentials path -> explicit StoreFailure.
        fs::write(&cred_dir, "not a dir").unwrap();
        let err = Store::open(dir.path(), 3_000)
            .err()
            .expect("non-directory credentials path must fail recovery");
        assert_eq!(err.code, ErrorCode::StoreFailure);
        fs::remove_file(&cred_dir).unwrap();

        // 3. Unsafe permissions (0755) -> explicit StoreFailure.
        fs::create_dir(&cred_dir).unwrap();
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let err = Store::open(dir.path(), 4_000)
            .err()
            .expect("0755 credentials_dir must fail recovery");
        assert_eq!(err.code, ErrorCode::StoreFailure);

        // 4. Wrong owner (simulated via expected_uid mismatch on private 0700 dir) -> explicit StoreFailure.
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut store = Store::open(dir.path(), 5_000).unwrap();
        let uid = fs::metadata(&cred_dir).unwrap().uid();
        let err = store
            .reconcile_management_credentials_for_uid(&cred_dir, uid.wrapping_add(1))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::StoreFailure);
    }

    #[test]
    fn s1_reconcile_handles_0644_with_and_without_private_prev_and_is_idempotent() {
        let dir = TempDir::new().unwrap();
        let cred_dir = dir.path().join("credentials");
        fs::create_dir_all(&cred_dir).unwrap();
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let tok_active = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let tok_wrong = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        let hash_active = sha256_bytes(tok_active.as_bytes());
        {
            let mut store = Store::open(dir.path(), 1_000).unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "desktop",
                    "Claude Desktop",
                    r#"{"version":2}"#,
                    &hash_active,
                    1_000,
                )
                .unwrap();
        }

        let token_path = cred_dir.join("claude-desktop.token");
        let prev_path = cred_dir.join(".claude-desktop.prev");

        // Case A: 0644 .token WITH valid matching 0600 .prev -> atomic restore + sanitized anomaly
        // explicitly noting permissions & consistency restored without rotation.
        fs::write(&token_path, format!("{tok_active}\n")).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&prev_path, format!("{tok_active}\n")).unwrap();
        fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut store = Store::open(dir.path(), 2_000).unwrap();
        assert_eq!(fs::read_to_string(&token_path).unwrap().trim(), tok_active);
        assert_eq!(
            fs::symlink_metadata(&token_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            !prev_path.exists(),
            "restored .prev must be moved atomically"
        );
        assert_eq!(store.credential_recovery_anomalies().len(), 1);
        let restored_anomaly = &store.credential_recovery_anomalies()[0];
        assert_eq!(restored_anomaly.client_id, "claude-desktop");
        assert_eq!(restored_anomaly.observed_mode, 0o644);
        assert!(restored_anomaly.restored_from_backup);
        assert!(!restored_anomaly.credential_rotated);
        assert!(restored_anomaly.message.contains("NOT rotated"));
        assert!(!restored_anomaly.message.contains(tok_active));
        assert!(
            !restored_anomaly
                .message
                .contains(&dir.path().display().to_string()),
            "anomaly diagnostic must not leak filesystem path"
        );

        // Restart / second recovery idempotence after restore: zero actions, zero anomalies.
        let actions_second = store.reconcile_management_credentials(&cred_dir).unwrap();
        assert_eq!(actions_second, 0);
        assert!(store.credential_recovery_anomalies().is_empty());
        drop(store);

        // Case B: 0644 .token WITHOUT valid matching .prev -> keep original .token (do NOT delete),
        // emit sanitized anomaly diagnostic (without false doctor claim).
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644)).unwrap();
        let store_b = Store::open(dir.path(), 3_000).unwrap();
        assert!(
            token_path.exists(),
            "0644 .token without matching .prev MUST be retained, not deleted"
        );
        assert_eq!(fs::read_to_string(&token_path).unwrap().trim(), tok_active);
        assert_eq!(
            fs::symlink_metadata(&token_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(store_b.credential_recovery_anomalies().len(), 1);
        let retained_anomaly = &store_b.credential_recovery_anomalies()[0];
        assert_eq!(retained_anomaly.client_id, "claude-desktop");
        assert_eq!(retained_anomaly.observed_mode, 0o644);
        assert!(!retained_anomaly.restored_from_backup);
        assert!(!retained_anomaly.credential_rotated);
        assert!(!retained_anomaly.message.contains(tok_active));
        assert!(!retained_anomaly.message.contains("doctor"));
        drop(store_b);

        // Second recovery on retained 0644 .token is also idempotent (still retained, zero actions).
        let mut store_b2 = Store::open(dir.path(), 4_000).unwrap();
        assert!(token_path.exists());
        assert_eq!(store_b2.credential_recovery_anomalies().len(), 1);
        assert_eq!(
            store_b2
                .reconcile_management_credentials(&cred_dir)
                .unwrap(),
            0
        );
        assert!(token_path.exists());
        drop(store_b2);

        // Case C: 0644 .token with 0644 matching .prev -> MUST NOT restore non-private .prev;
        // retain original .token.
        fs::write(&prev_path, format!("{tok_active}\n")).unwrap();
        fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o644)).unwrap();
        let store_c = Store::open(dir.path(), 5_000).unwrap();
        assert_eq!(
            fs::symlink_metadata(&token_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(store_c.credential_recovery_anomalies().len(), 1);
        assert!(!store_c.credential_recovery_anomalies()[0].restored_from_backup);
        fs::remove_file(&prev_path).unwrap();
        drop(store_c);

        // Case D: 0644 .token with 0600 mismatched .prev -> clean stale .prev, retain .token.
        fs::write(&prev_path, format!("{tok_wrong}\n")).unwrap();
        fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o600)).unwrap();
        let store_d = Store::open(dir.path(), 6_000).unwrap();
        assert!(token_path.exists());
        assert!(
            !prev_path.exists(),
            "stale mismatched .prev should be cleaned"
        );
        assert_eq!(store_d.credential_recovery_anomalies().len(), 1);
        assert!(!store_d.credential_recovery_anomalies()[0].restored_from_backup);
    }

    #[test]
    fn s1_reconcile_transient_io_error_and_unsafe_files_never_delete_follow_or_block() {
        use std::time::Instant;

        let dir = TempDir::new().unwrap();
        let cred_dir = dir.path().join("credentials");
        fs::create_dir_all(&cred_dir).unwrap();
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let tok_active = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let hash_active = sha256_bytes(tok_active.as_bytes());
        {
            let mut store = Store::open(dir.path(), 1_000).unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "desktop",
                    "Claude Desktop",
                    r#"{"version":2}"#,
                    &hash_active,
                    1_000,
                )
                .unwrap();
        }

        let token_path = cred_dir.join("claude-desktop.token");
        let prev_path = cred_dir.join(".claude-desktop.prev");

        // 1. Transient IoError (mode 0000 -> EACCES on open): MUST fail explicitly and NEVER delete
        //    the valid credential file.
        fs::write(&token_path, format!("{tok_active}\n")).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o000)).unwrap();
        let io_err = Store::open(dir.path(), 2_000)
            .err()
            .expect("unreadable 0000 .token must return explicit IoError/StoreFailure");
        assert_eq!(io_err.code, ErrorCode::StoreFailure);
        assert!(
            token_path.exists(),
            "transient IoError must NEVER delete valid credential file"
        );
        // Once readable again (0600), recovery succeeds cleanly.
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        {
            let store = Store::open(dir.path(), 3_000).unwrap();
            assert!(store.credential_recovery_anomalies().is_empty());
        }
        assert_eq!(fs::read_to_string(&token_path).unwrap().trim(), tok_active);

        // 2. Transient IoError on .prev when .token is missing: MUST fail explicitly and keep .prev.
        fs::rename(&token_path, &prev_path).unwrap();
        fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o000)).unwrap();
        let prev_io_err = Store::open(dir.path(), 4_000)
            .err()
            .expect("unreadable 0000 .prev must fail explicitly");
        assert_eq!(prev_io_err.code, ErrorCode::StoreFailure);
        assert!(
            prev_path.exists(),
            "transient IoError on .prev must NEVER delete backup credential"
        );
        fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o600)).unwrap();
        {
            let _store = Store::open(dir.path(), 5_000).unwrap();
        }
        assert_eq!(fs::read_to_string(&token_path).unwrap().trim(), tok_active);
        assert!(!prev_path.exists());

        // 3. Symlink .token (even with a valid 0600 .prev present!): MUST refuse to follow or
        //    overwrite and return explicit StoreFailure.
        let outside_secret = dir.path().join("outside-secret.txt");
        fs::write(&outside_secret, "DO_NOT_FOLLOW_OR_OVERWRITE").unwrap();
        fs::rename(&token_path, &prev_path).unwrap();
        symlink(&outside_secret, &token_path).unwrap();
        let sym_err = Store::open(dir.path(), 6_000)
            .err()
            .expect("symlinked .token must return explicit StoreFailure");
        assert_eq!(sym_err.code, ErrorCode::StoreFailure);
        assert!(
            fs::symlink_metadata(&token_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlinked .token must not be overwritten"
        );
        assert_eq!(
            fs::read_to_string(&outside_secret).unwrap(),
            "DO_NOT_FOLLOW_OR_OVERWRITE"
        );
        assert!(
            prev_path.exists(),
            "valid .prev must remain untouched on error"
        );
        fs::remove_file(&token_path).unwrap();

        // 4. FIFO .token: MUST never block and MUST return explicit StoreFailure.
        let fifo_c = CString::new(token_path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let started = Instant::now();
        let fifo_err = Store::open(dir.path(), 7_000)
            .err()
            .expect("FIFO .token must fail explicitly");
        assert_eq!(fifo_err.code, ErrorCode::StoreFailure);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "FIFO .token recovery must never block"
        );
        fs::remove_file(&token_path).unwrap();

        // 5. Restore valid .token, then test symlinked orphan/revoked file and symlinked .tmp:
        //    neither may be followed or unlinked, both must fail explicitly.
        {
            let _store = Store::open(dir.path(), 8_000).unwrap();
        }
        assert_eq!(fs::read_to_string(&token_path).unwrap().trim(), tok_active);

        let orphan_link = cred_dir.join("codex-desktop.token");
        symlink(&outside_secret, &orphan_link).unwrap();
        let orphan_err = Store::open(dir.path(), 9_000)
            .err()
            .expect("symlinked orphan .token must return explicit error");
        assert_eq!(orphan_err.code, ErrorCode::StoreFailure);
        assert!(fs::symlink_metadata(&orphan_link).is_ok());
        assert_eq!(
            fs::read_to_string(&outside_secret).unwrap(),
            "DO_NOT_FOLLOW_OR_OVERWRITE"
        );
        fs::remove_file(&orphan_link).unwrap();

        let tmp_link = cred_dir.join(".claude-desktop.bad.tmp");
        symlink(&outside_secret, &tmp_link).unwrap();
        let tmp_err = Store::open(dir.path(), 10_000)
            .err()
            .expect("symlinked .tmp must return explicit error");
        assert_eq!(tmp_err.code, ErrorCode::StoreFailure);
        assert!(fs::symlink_metadata(&tmp_link).is_ok());
        assert_eq!(
            fs::read_to_string(&outside_secret).unwrap(),
            "DO_NOT_FOLLOW_OR_OVERWRITE"
        );
        fs::remove_file(&tmp_link).unwrap();
    }

    #[test]
    fn s3_has_ended_spawn_relation_distinguishes_found_not_found_and_db_error() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();

        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "main",
                "/tmp/herdr.sock",
                "gen1",
                1_000,
                || [0x11; 16],
            )
            .unwrap();
        let other_sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "other",
                "/tmp/herdr2.sock",
                "gen2",
                1_000,
                || [0x12; 16],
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
                    source: "herdr".into(),
                },
                Some("parent"),
                1_000,
                || [0x21; 16],
            )
            .unwrap();
        let other_parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sess-other".into(),
                    source: "herdr".into(),
                },
                Some("other"),
                1_000,
                || [0x22; 16],
            )
            .unwrap();

        let spawn_op = "op_11111111111111111111111111111111";
        store
            .reserve_operation(spawn_op, &parent.instance_id, "spawn", b"{}", 1_100)
            .unwrap();
        let (child, _rel) = store
            .commit_spawn_child(
                &parent.instance_id,
                &sess.session_id,
                "w1:p91",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sess-child".into(),
                    source: "herdr".into(),
                },
                Some("child"),
                spawn_op,
                Some("tab-1"),
                1_200,
                || [0x31; 16],
                |_| "{}".into(),
            )
            .unwrap();

        // 1. Not-found paths: active relation (`ended_at IS NULL`), nonexistent child, wrong parent, wrong session.
        assert!(
            !store
                .has_ended_spawn_relation(&child.instance_id, &parent.instance_id, &sess.session_id)
                .unwrap()
        );
        assert!(
            !store
                .has_ended_spawn_relation("i_nonexistent", &parent.instance_id, &sess.session_id)
                .unwrap()
        );

        // 2. End the spawn relation -> found (`Ok(true)`) ONLY for exact `(child, parent, session)`.
        let dismiss_op = "op_22222222222222222222222222222222";
        store
            .reserve_operation(dismiss_op, &parent.instance_id, "dismiss", b"{}", 1_300)
            .unwrap();
        store
            .end_spawn_relation(&child.instance_id, dismiss_op, "{}", 1_400)
            .unwrap();

        assert!(
            store
                .has_ended_spawn_relation(&child.instance_id, &parent.instance_id, &sess.session_id)
                .unwrap()
        );
        assert!(
            !store
                .has_ended_spawn_relation(
                    &child.instance_id,
                    &other_parent.instance_id,
                    &sess.session_id,
                )
                .unwrap()
        );
        assert!(
            !store
                .has_ended_spawn_relation(
                    &child.instance_id,
                    &parent.instance_id,
                    &other_sess.session_id,
                )
                .unwrap()
        );

        // 3. DB error path -> MUST return `Err(StoreFailure)`, NOT `Ok(false)`.
        store
            .connection()
            .execute_batch("DROP TABLE spawn_relations;")
            .unwrap();
        let err = store
            .has_ended_spawn_relation(&child.instance_id, &parent.instance_id, &sess.session_id)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::StoreFailure);
    }

    #[test]
    fn phase2_v1_populated_upgrade_creates_backup_zero_data_loss_and_v1_probe_refuses_v2() {
        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let v1_only: &[(i64, &str)] = &[(1, include_str!("migrations/0001_initial.sql"))];

        // 1. Seed a real populated v1 database with sessions, instances, operations, asks,
        //    deliveries, replies, notifications, notices, and spawn_relations.
        let (sess_id, parent_id, child_id, ask_id, op_spawn) = {
            let mut st = Store::open_with_migrations(dir.path(), t0, 1, v1_only).unwrap();
            assert_eq!(st.schema_version(), 1);
            let sess = st
                .upsert_workspace_session(
                    HostKind::Herdr,
                    "prod",
                    "/tmp/prod.sock",
                    "gen-p1",
                    t0,
                    || [11u8; 16],
                )
                .unwrap();
            let parent = st
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "v1:term_p:uuid-p".into(),
                        source: "herdr:codex".into(),
                    },
                    Some("lead"),
                    t0,
                    || [12u8; 16],
                )
                .unwrap();
            let op_sp = "op_11111111111111111111111111111111";
            st.reserve_operation(op_sp, &parent.instance_id, "spawn", b"{}", t0 + 1)
                .unwrap();
            let (child, _rel) = st
                .commit_spawn_child(
                    &parent.instance_id,
                    &sess.session_id,
                    "w1:p2",
                    "claude",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "sess-c".into(),
                        source: "herdr:claude".into(),
                    },
                    Some("sub"),
                    op_sp,
                    Some("tab-2"),
                    t0 + 2,
                    || [13u8; 16],
                    |_| r#"{"ok":true}"#.into(),
                )
                .unwrap();
            let adm = st
                .admit_ask(
                    &NewAskParams {
                        operation_id: "op_22222222222222222222222222222222",
                        principal_id: &parent.instance_id,
                        canonical_args: b"{}",
                        from_type: "agent",
                        from_id: &parent.instance_id,
                        from_connection_id: None,
                        from_conversation_id: None,
                        from_address: "lead@w1:p1",
                        from_session_id: Some(&sess.session_id),
                        from_pane_id: Some("w1:p1"),
                        to_instance_id: &child.instance_id,
                        to_session_id: &sess.session_id,
                        to_pane_id: "w1:p2",
                        to_address: "sub@w1:p2",
                        subject: "v1 question",
                        subject_source: SubjectSource::Explicit,
                        body: "preserve me across v1 -> v2",
                        id_prefix: "lead",
                        now_ms: t0 + 3,
                    },
                    || Ok([14u8; 16]),
                )
                .unwrap();
            let ask_id = match adm {
                AskAdmission::Admitted { ask_id } => ask_id,
                _ => panic!("expected admitted"),
            };
            (
                sess.session_id,
                parent.instance_id,
                child.instance_id,
                ask_id,
                op_sp.to_string(),
            )
        };

        // 2. Open with production `Store::open` (current SCHEMA_VERSION): MUST auto-backup v1,
        //    upgrade forward, pass `PRAGMA foreign_key_check`, and preserve 100% of v1 rows.
        let store = Store::open(dir.path(), t0 + 100).unwrap();
        assert_eq!(store.schema_version(), SCHEMA_VERSION);
        let user_ver: i64 = store
            .connection()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(user_ver, SCHEMA_VERSION);

        let backup_path = dir
            .path()
            .join("backups")
            .join(format!("state-v1-{}.sqlite3", t0 + 100));
        assert!(backup_path.exists(), "online v1 backup must be created");
        assert_eq!(
            fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let fk_violations: usize = store
            .connection()
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query_map([], |_| Ok(()))
            .unwrap()
            .count();
        assert_eq!(fk_violations, 0, "PRAGMA foreign_key_check must be clean");

        // All v1 rows survive untouched.
        assert_eq!(
            store
                .get_instance(&parent_id)
                .unwrap()
                .unwrap()
                .current_name
                .as_deref(),
            Some("lead")
        );
        assert!(
            store
                .get_active_spawn_relation(&child_id)
                .unwrap()
                .is_some()
        );
        let ask = store.get_ask_record(&ask_id).unwrap().unwrap();
        assert_eq!(ask.body, "preserve me across v1 -> v2");

        // Verify all 5 Phase 2 shared tables exist and enforce key constraints.
        let conn = store.connection();
        conn.execute(
            "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, short, role, created_at, updated_at)
             VALUES ('/repo', '/repo', 'codex', 'repo-codex', '主手', 'reviewer', ?1, ?1)",
            params![t0 + 100],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, short, role, created_at, updated_at)
                 VALUES ('/repo', '/repo', 'codex', 'dup', NULL, NULL, ?1, ?1)",
                params![t0 + 101],
            )
            .is_err(),
            "long_term_cards must enforce unique (project_root, worktree_root, kind)"
        );

        conn.execute(
            "INSERT INTO managed_turns (ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at)
             VALUES (?1, ?2, ?3, 1, 'active', NULL, ?4, ?4, NULL)",
            params![ask_id, child_id, parent_id, t0 + 100],
        )
        .unwrap();
        // Partial unique index `one_open_managed_turn` must block a second open turn for same child.
        let op_ask2 = "op_33333333333333333333333333333333";
        conn.execute(
            "INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, created_at, updated_at)
             VALUES (?1, ?2, 'ask', 'abc', 'completed', ?3, ?3)",
            params![op_ask2, parent_id, t0 + 101],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO asks (id, operation_id, from_type, from_id, from_address, from_session_id, from_pane_id, to_instance_id, to_session_id, to_pane_id, to_address, subject, subject_source, body, created_at, expires_at, execution, acceptance)
             VALUES ('lead-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?1, 'agent', ?2, 'lead@w1:p1', ?3, 'w1:p1', ?4, ?3, 'w1:p2', 'sub@w1:p2', 's2', 'explicit', 'b2', ?5, ?6, 'unknown', 'unverified')",
            params![op_ask2, parent_id, sess_id, child_id, t0 + 101, t0 + RETENTION_OPEN_MS],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO managed_turns (ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at)
                 VALUES ('lead-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?1, ?2, 2, 'active', NULL, ?3, ?3, NULL)",
                params![child_id, parent_id, t0 + 102],
            )
            .is_err(),
            "one_open_managed_turn partial unique index must forbid two open turns"
        );

        conn.execute(
            "INSERT INTO card_projections (instance_id, turn, revision, label, updated_at)
             VALUES (?1, 1, 1, 'turn 1 active', ?2)",
            params![child_id, t0 + 100],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO spawn_reservations (reservation_id, operation_id, parent_instance_id, session_id, child_instance_id, pane_id, kind, worktree_root, is_write_task, state, created_at, updated_at, released_at)
             VALUES ('res_1', ?1, ?2, ?3, ?4, 'w1:p2', 'claude', '/repo', 1, 'active', ?5, ?5, NULL)",
            params![op_spawn, parent_id, sess_id, child_id, t0 + 100],
        )
        .unwrap();

        // Checkpoint & switch to DELETE mode cleanly so we can test v1 read-only probe creates ZERO -wal/-shm.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")
            .unwrap();
        drop(store);
        let _ = fs::remove_file(dir.path().join("state.sqlite3-wal"));
        let _ = fs::remove_file(dir.path().join("state.sqlite3-shm"));
        let v2_bytes = fs::read(dir.path().join("state.sqlite3")).unwrap();

        // 3. A v1 probe encountering this v2 DB MUST return SchemaTooNew (exit 10) with ZERO
        //    -wal/-shm sidecars created and ZERO byte mutation!
        let v1_err = Store::open_with_migrations(dir.path(), t0 + 200, 1, v1_only)
            .err()
            .expect("v1 probe must reject v2 DB");
        assert_eq!(v1_err.code, ErrorCode::SchemaTooNew);
        assert_eq!(v1_err.exit_code, 10);
        assert!(!dir.path().join("state.sqlite3-wal").exists());
        assert!(!dir.path().join("state.sqlite3-shm").exists());
        assert_eq!(
            fs::read(dir.path().join("state.sqlite3")).unwrap(),
            v2_bytes,
            "v1 probe must not mutate v2 DB bytes"
        );
    }

    #[test]
    fn after_start_states_lifecycle_startup_recovery_and_v2_cleanup_exempt_long_term_cards() {
        use patmat_core::config::AfterStartMode;

        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let (sess_id, parent_id, child1_id, child2_id, child3_id, child4_id, res_op_id) = {
            let mut store = Store::open(dir.path(), t0).unwrap();
            let sess = store
                .upsert_workspace_session(HostKind::Herdr, "s", "/tmp/s.sock", "g1", t0, || {
                    [21u8; 16]
                })
                .unwrap();
            let parent = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "v1:tp:up".into(),
                        source: "herdr:codex".into(),
                    },
                    Some("parent"),
                    t0,
                    || [22u8; 16],
                )
                .unwrap();

            // Child 1: has BOTH post_start_once (will be claimed -> sending) and first_prompt_prefix (stays pending).
            let op1 = "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            store
                .reserve_operation(op1, &parent.instance_id, "spawn", b"c1", t0)
                .unwrap();
            let (c1, _) = store
                .commit_spawn_child_with_after_start(
                    &parent.instance_id,
                    &sess.session_id,
                    "w1:p2",
                    "claude",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "sc1".into(),
                        source: "herdr:claude".into(),
                    },
                    Some("c1"),
                    op1,
                    None,
                    &[
                        NewAfterStartSeed {
                            mode: AfterStartMode::PostStartOnce,
                            payload: "/compact".into(),
                        },
                        NewAfterStartSeed {
                            mode: AfterStartMode::FirstPromptPrefix,
                            payload: "Focus on bugs.".into(),
                        },
                    ],
                    t0,
                    || [23u8; 16],
                    |_| r#"{"ok":true}"#.into(),
                )
                .unwrap();
            assert!(
                store
                    .get_pending_first_prompt_prefix(&c1.instance_id)
                    .unwrap()
                    .is_some()
            );
            // Claim post_start_once -> sending; second claim must fail!
            assert!(
                store
                    .claim_after_start_sending(
                        &c1.instance_id,
                        AfterStartMode::PostStartOnce,
                        t0 + 1
                    )
                    .unwrap()
            );
            assert!(
                !store
                    .claim_after_start_sending(
                        &c1.instance_id,
                        AfterStartMode::PostStartOnce,
                        t0 + 2
                    )
                    .unwrap()
            );

            // Child 2: confirmed post_start_once + sending first_prompt_prefix (interrupted mid-ask!).
            let op2 = "op_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
            store
                .reserve_operation(op2, &parent.instance_id, "spawn", b"c2", t0)
                .unwrap();
            let (c2, _) = store
                .commit_spawn_child_with_after_start(
                    &parent.instance_id,
                    &sess.session_id,
                    "w1:p3",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "v1:tc2:uc2".into(),
                        source: "herdr:codex".into(),
                    },
                    Some("c2"),
                    op2,
                    None,
                    &[
                        NewAfterStartSeed {
                            mode: AfterStartMode::PostStartOnce,
                            payload: "init".into(),
                        },
                        NewAfterStartSeed {
                            mode: AfterStartMode::FirstPromptPrefix,
                            payload: "mid-ask-prefix".into(),
                        },
                    ],
                    t0,
                    || [24u8; 16],
                    |_| r#"{"ok":true}"#.into(),
                )
                .unwrap();
            assert!(
                store
                    .claim_after_start_sending(
                        &c2.instance_id,
                        AfterStartMode::PostStartOnce,
                        t0 + 1
                    )
                    .unwrap()
            );
            assert!(
                store
                    .finish_after_start_state(
                        &c2.instance_id,
                        AfterStartMode::PostStartOnce,
                        AfterStartState::Confirmed,
                        None,
                        t0 + 2,
                    )
                    .unwrap()
            );
            assert!(
                store
                    .claim_after_start_sending(
                        &c2.instance_id,
                        AfterStartMode::FirstPromptPrefix,
                        t0 + 3
                    )
                    .unwrap()
            );

            // Child 3 (live): pending post_start_once -> MUST recover to failed!
            let op3 = "op_33333333333333333333333333333333";
            store
                .reserve_operation(op3, &parent.instance_id, "spawn", b"c3", t0)
                .unwrap();
            let (c3, _) = store
                .commit_spawn_child_with_after_start(
                    &parent.instance_id,
                    &sess.session_id,
                    "w1:p4",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "v1:tc3:uc3".into(),
                        source: "herdr:codex".into(),
                    },
                    Some("c3"),
                    op3,
                    None,
                    &[NewAfterStartSeed {
                        mode: AfterStartMode::PostStartOnce,
                        payload: "never-dispatched".into(),
                    }],
                    t0,
                    || [26u8; 16],
                    |_| r#"{"ok":true}"#.into(),
                )
                .unwrap();

            // Child 4 (ended): pending first_prompt_prefix -> MUST recover to failed!
            let op4 = "op_44444444444444444444444444444444";
            store
                .reserve_operation(op4, &parent.instance_id, "spawn", b"c4", t0)
                .unwrap();
            let (c4, _) = store
                .commit_spawn_child_with_after_start(
                    &parent.instance_id,
                    &sess.session_id,
                    "w1:p5",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "v1:tc4:uc4".into(),
                        source: "herdr:codex".into(),
                    },
                    Some("c4"),
                    op4,
                    None,
                    &[NewAfterStartSeed {
                        mode: AfterStartMode::FirstPromptPrefix,
                        payload: "ended-child-prefix".into(),
                    }],
                    t0,
                    || [27u8; 16],
                    |_| r#"{"ok":true}"#.into(),
                )
                .unwrap();
            store
                .connection()
                .execute(
                    "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                    params![t0 + 5, c4.instance_id],
                )
                .unwrap();

            let op_res = "op_cccccccccccccccccccccccccccccccc";
            store
                .reserve_operation(op_res, &parent.instance_id, "spawn", b"res", t0)
                .unwrap();
            store
                .connection()
                .execute(
                    "INSERT INTO spawn_reservations (reservation_id, operation_id, parent_instance_id, session_id, child_instance_id, pane_id, kind, worktree_root, is_write_task, state, created_at, updated_at, released_at)
                     VALUES ('res_crash', ?1, ?2, ?3, NULL, NULL, 'codex', '/repo', 1, 'creating', ?4, ?4, NULL)",
                    params![op_res, parent.instance_id, sess.session_id, t0],
                )
                .unwrap();
            store
                .connection()
                .execute(
                    "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, short, role, created_at, updated_at)
                     VALUES ('/repo', '/repo', 'codex', 'forever-card', '长期卡', 'architect', ?1, ?1)",
                    params![t0],
                )
                .unwrap();
            store
                .connection()
                .execute(
                    "INSERT INTO card_projections (instance_id, turn, revision, label, updated_at)
                     VALUES (?1, 1, 2, 'idle', ?2)",
                    params![c1.instance_id, t0],
                )
                .unwrap();

            (
                sess.session_id,
                parent.instance_id,
                c1.instance_id,
                c2.instance_id,
                c3.instance_id,
                c4.instance_id,
                op_res.to_string(),
            )
        };

        // Reopen -> startup recovery MUST:
        // - turn sending->unknown for BOTH post_start_once & first_prompt_prefix;
        // - turn pending->failed for post_start_once (live c3) and ended-child first_prompt_prefix (c4);
        // - PRESERVE live child's unused pending first_prompt_prefix (c1) so normal daemon restarts
        //   never drop role context / first-prompt prefixes before the first ask;
        // - keep confirmed (c2 post_start_once) untouched and mark creating reservation orphan!
        let mut store = Store::open(dir.path(), t0 + 1_000).unwrap();
        let c1_post = store
            .get_after_start_state(&child1_id, AfterStartMode::PostStartOnce)
            .unwrap()
            .unwrap();
        assert_eq!(c1_post.state, AfterStartState::Unknown);
        assert_eq!(
            c1_post.error_code.as_deref(),
            Some("interrupted_during_after_start")
        );

        let c1_pref = store
            .get_after_start_state(&child1_id, AfterStartMode::FirstPromptPrefix)
            .unwrap()
            .unwrap();
        assert_eq!(
            c1_pref.state,
            AfterStartState::Pending,
            "live child's unused first_prompt_prefix must survive normal daemon restart"
        );
        assert!(
            store
                .get_pending_first_prompt_prefix(&child1_id)
                .unwrap()
                .is_some(),
            "live child's pending first_prompt_prefix must remain available for first ask"
        );
        // Once consumed by first ask, it MUST NEVER re-fire!
        assert!(
            store
                .claim_after_start_sending(
                    &child1_id,
                    AfterStartMode::FirstPromptPrefix,
                    t0 + 1_010
                )
                .unwrap()
        );
        assert!(
            store
                .finish_after_start_state(
                    &child1_id,
                    AfterStartMode::FirstPromptPrefix,
                    AfterStartState::Confirmed,
                    None,
                    t0 + 1_020,
                )
                .unwrap()
        );
        assert!(
            store
                .get_pending_first_prompt_prefix(&child1_id)
                .unwrap()
                .is_none()
        );

        let c2_post = store
            .get_after_start_state(&child2_id, AfterStartMode::PostStartOnce)
            .unwrap()
            .unwrap();
        assert_eq!(c2_post.state, AfterStartState::Confirmed);
        let c2_pref = store
            .get_after_start_state(&child2_id, AfterStartMode::FirstPromptPrefix)
            .unwrap()
            .unwrap();
        assert_eq!(
            c2_pref.state,
            AfterStartState::Unknown,
            "in-flight first_prompt_prefix (sending) must become unknown and never re-send"
        );
        assert!(
            store
                .get_pending_first_prompt_prefix(&child2_id)
                .unwrap()
                .is_none()
        );

        let c3_post = store
            .get_after_start_state(&child3_id, AfterStartMode::PostStartOnce)
            .unwrap()
            .unwrap();
        assert_eq!(c3_post.state, AfterStartState::Failed);
        assert_eq!(
            c3_post.error_code.as_deref(),
            Some("interrupted_before_after_start")
        );

        let c4_pref = store
            .get_after_start_state(&child4_id, AfterStartMode::FirstPromptPrefix)
            .unwrap()
            .unwrap();
        assert_eq!(c4_pref.state, AfterStartState::Failed);
        assert_eq!(
            c4_pref.error_code.as_deref(),
            Some("interrupted_before_after_start")
        );
        assert!(
            store
                .get_pending_first_prompt_prefix(&child4_id)
                .unwrap()
                .is_none()
        );

        let res_state: String = store
            .connection()
            .query_row(
                "SELECT state FROM spawn_reservations WHERE reservation_id = 'res_crash'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(res_state, "orphan");

        // End child1, release reservation, add an expiring ask + managed_turn, then run cleanup
        // 120 days later -> v2 ephemeral tables cleaned in FK order, FK check clean, and
        // `long_term_cards` MUST survive untouched!
        let op_ask = "op_dddddddddddddddddddddddddddddddd";
        let adm = store
            .admit_ask(
                &NewAskParams {
                    operation_id: op_ask,
                    principal_id: &parent_id,
                    canonical_args: b"ask1",
                    from_type: "agent",
                    from_id: &parent_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "parent@w1:p1",
                    from_session_id: Some(&sess_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &child1_id,
                    to_session_id: &sess_id,
                    to_pane_id: "w1:p2",
                    to_address: "c1@w1:p2",
                    subject: "turn 1",
                    subject_source: SubjectSource::Explicit,
                    body: "work",
                    id_prefix: "parent",
                    now_ms: t0 + 1_100,
                },
                || Ok([25u8; 16]),
            )
            .unwrap();
        let ask_id = match adm {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted"),
        };
        let mt = store.get_managed_turn_by_ask_id(&ask_id).unwrap().unwrap();
        assert_eq!(mt.turn, 1);
        assert_eq!(mt.state, ManagedTurnState::Active);
        assert!(
            store
                .close_managed_turn(&ask_id, ManagedTurnOutcome::Answered, t0 + 1_200)
                .unwrap()
        );
        store
            .connection()
            .execute(
                "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                params![t0 + 1_300, child1_id],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE spawn_relations SET ended_at = ?1 WHERE child_instance_id IN (?2, ?3)",
                params![t0 + 1_300, child1_id, child4_id],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE spawn_reservations SET state = 'released', released_at = ?1 WHERE operation_id = ?2",
                params![t0 + 1_300, res_op_id],
            )
            .unwrap();

        let far_future = t0 + 120 * DAY_MS;
        let report = store.run_cleanup(far_future).unwrap();
        assert_eq!(report.expired_managed_turns, 1);
        assert_eq!(report.expired_asks, 1);
        assert_eq!(report.expired_after_start_states, 3);
        assert_eq!(report.expired_card_projections, 1);
        assert_eq!(report.expired_spawn_reservations, 1);
        assert_eq!(report.expired_instances, 2);

        let fk_violations: usize = store
            .connection()
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query_map([], |_| Ok(()))
            .unwrap()
            .count();
        assert_eq!(fk_violations, 0);

        // `long_term_cards` MUST remain exempt from auto-expiration!
        let card_name: String = store
            .connection()
            .query_row(
                "SELECT full_name FROM long_term_cards WHERE project_root = '/repo' AND worktree_root = '/repo' AND kind = 'codex'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(card_name, "forever-card");
    }

    #[test]
    fn readonly_instance_and_spawn_relation_queries_succeed_under_query_only_pragma() {
        let dir = TempDir::new().unwrap();
        let mut store = Store::open(dir.path(), 1_000).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "dev",
                "/tmp/dev.sock",
                "gen-1",
                1_000,
                || [0x51; 16],
            )
            .unwrap();
        let parent_inc = Incarnation {
            kind: "host_session".into(),
            value: "sess-parent".into(),
            source: "herdr".into(),
        };
        let parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &parent_inc,
                Some("web"),
                1_000,
                || [0x52; 16],
            )
            .unwrap();
        let child_inc = Incarnation {
            kind: "host_session".into(),
            value: "sess-child".into(),
            source: "herdr".into(),
        };
        let spawn_op = "op_55555555555555555555555555555555";
        store
            .reserve_operation(spawn_op, &parent.instance_id, "spawn", b"{}", 1_100)
            .unwrap();
        let (child, _rel) = store
            .commit_spawn_child(
                &parent.instance_id,
                &sess.session_id,
                "w1:p2",
                "codex",
                &child_inc,
                Some("web-codex"),
                spawn_op,
                Some("tab-1"),
                1_200,
                || [0x53; 16],
                |_| "{}".into(),
            )
            .unwrap();

        // Enforce SQLite read-only mode and verify zero changes across all readonly queries.
        store
            .connection()
            .execute_batch("PRAGMA query_only = ON;")
            .unwrap();
        let before = store.connection().total_changes();

        let found = store
            .find_live_instance_readonly(
                HostKind::Herdr,
                "/tmp/dev.sock",
                "gen-1",
                "w1:p1",
                "claude",
                &parent_inc,
            )
            .unwrap()
            .unwrap();
        assert_eq!(found.instance_id, parent.instance_id);

        let by_parent = store
            .list_active_child_relations_for_parent(&parent.instance_id)
            .unwrap();
        assert_eq!(by_parent.len(), 1);
        assert_eq!(by_parent[0].1.instance_id, child.instance_id);

        let by_sess = store
            .list_active_spawn_relations_in_session(&sess.session_id)
            .unwrap();
        assert_eq!(by_sess.len(), 1);
        assert_eq!(by_sess[0].0.child_instance_id, child.instance_id);

        assert_eq!(store.connection().total_changes(), before);
    }

    #[test]
    fn run_cleanup_with_policy_honors_custom_windows_backups_and_preserves_long_term_cards_and_active_pairings()
     {
        let dir = TempDir::new().unwrap();
        let t0: i64 = 1_700_000_000_000;
        let mut store = Store::open(dir.path(), t0).unwrap();

        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "dev",
                "/tmp/dev.sock",
                "gen-ret",
                t0,
                || [0x61; 16],
            )
            .unwrap();
        let parent_inc = Incarnation {
            kind: "host_session".into(),
            value: "parent-ret".into(),
            source: "herdr".into(),
        };
        let parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &parent_inc,
                Some("lead"),
                t0,
                || [0x62; 16],
            )
            .unwrap();
        let child_inc = Incarnation {
            kind: "host_session".into(),
            value: "child-ret".into(),
            source: "herdr".into(),
        };
        let child = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &child_inc,
                Some("worker"),
                t0,
                || [0x63; 16],
            )
            .unwrap();

        // Seed 1 long-term card (MUST never expire).
        store
            .connection()
            .execute(
                "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
                 VALUES ('/repo/a', '/repo/a', 'codex', 'keeper', 'reviewer', ?1, ?1)",
                params![t0],
            )
            .unwrap();

        // Seed 1 active management client (MUST never expire) + 1 revoked client (MUST expire).
        let (active_client, _) = store
            .upsert_management_client(
                "claude-desktop",
                "claude-desktop",
                "Claude Desktop",
                "claude-policy",
                &[0xaa; 32],
                t0,
            )
            .unwrap();
        assert_eq!(active_client.client_id, "claude-desktop");
        store
            .upsert_management_client(
                "codex-desktop",
                "codex-desktop",
                "Codex Desktop",
                "codex-policy",
                &[0xbb; 32],
                t0,
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE management_clients SET revoked_at = ?1 WHERE client_id = 'codex-desktop'",
                params![t0 + 100],
            )
            .unwrap();

        // Seed 1 notice.
        let op_notice = "op_71000000000000000000000000000001";
        let notice = store
            .admit_notice(
                op_notice,
                &parent.instance_id,
                b"notice",
                &parent.instance_id,
                &child.instance_id,
                "lead",
                t0,
                || Ok([0x71; 16]),
            )
            .unwrap();
        assert!(matches!(notice, NoticeAdmission::Admitted { .. }));

        // Seed 1 open ask, 1 answered ask, and 1 failed ask.
        let open_ask_id = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_72000000000000000000000000000002",
                    principal_id: &parent.instance_id,
                    canonical_args: b"open",
                    from_type: "agent",
                    from_id: &parent.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &child.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "worker@w1:p2",
                    subject: "open q",
                    subject_source: SubjectSource::Explicit,
                    body: "waiting",
                    id_prefix: "lead",
                    now_ms: t0,
                },
                || Ok([0x72; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted open ask"),
        };

        let answered_ask_id = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_73000000000000000000000000000003",
                    principal_id: &parent.instance_id,
                    canonical_args: b"ans",
                    from_type: "agent",
                    from_id: &parent.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &child.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "worker@w1:p2",
                    subject: "ans q",
                    subject_source: SubjectSource::Explicit,
                    body: "please reply",
                    id_prefix: "lead",
                    now_ms: t0,
                },
                || Ok([0x73; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted answered ask"),
        };
        store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_74000000000000000000000000000004",
                ask_id: &answered_ask_id,
                canonical_args: b"rep",
                caller_inst: &child,
                caller_by_address: "worker@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "done",
                now_ms: t0 + 1_000,
            })
            .unwrap();

        let failed_op_id = "op_75000000000000000000000000000005";
        let failed_ask_id = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: failed_op_id,
                    principal_id: &parent.instance_id,
                    canonical_args: b"fail",
                    from_type: "agent",
                    from_id: &parent.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &child.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "worker@w1:p2",
                    subject: "fail q",
                    subject_source: SubjectSource::Explicit,
                    body: "blocked",
                    id_prefix: "lead",
                    now_ms: t0,
                },
                || Ok([0x75; 16]),
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted failed ask"),
        };
        store
            .record_ask_delivery_outcome(
                &failed_ask_id,
                failed_op_id,
                DeliveryState::Failed,
                ExecutionState::Blocked,
                Some("blocked"),
                "{}",
                "failed",
                None,
                t0 + 1_000,
            )
            .unwrap();

        // Seed ended instance + v2 metadata rows + tombstone + detached operation.
        let ended_inc = Incarnation {
            kind: "host_session".into(),
            value: "ended-ret".into(),
            source: "herdr".into(),
        };
        let ended = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p9",
                "codex",
                &ended_inc,
                Some("old-worker"),
                t0,
                || [0x64; 16],
            )
            .unwrap();
        let ended_op_id = "op_75500000000000000000000000000055";
        store
            .reserve_operation(ended_op_id, &parent.instance_id, "spawn", b"ended", t0)
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO card_projections (instance_id, turn, revision, label, updated_at)
                 VALUES (?1, 1, 1, 'old-worker', ?2)",
                params![ended.instance_id, t0],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO after_start_states (child_instance_id, operation_id, mode, payload, state, error_code, created_at, updated_at)
                 VALUES (?1, ?2, 'post_start_once', 'init', 'confirmed', NULL, ?3, ?3)",
                params![ended.instance_id, ended_op_id, t0],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO spawn_reservations (reservation_id, operation_id, parent_instance_id, session_id, child_instance_id, pane_id, kind, worktree_root, is_write_task, state, created_at, updated_at, released_at)
                 VALUES ('res_ret_1', ?1, ?2, ?3, ?4, 'w1:p9', 'codex', '/repo/a', 0, 'released', ?5, ?5, ?5)",
                params![ended_op_id, parent.instance_id, sess.session_id, ended.instance_id, t0 + 500],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO managed_turns (ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at)
                 VALUES (?1, ?2, ?3, 1, 'closed', 'answered', ?4, ?4, ?4)",
                params![answered_ask_id, ended.instance_id, parent.instance_id, t0 + 1_000],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                params![t0 + 500, ended.instance_id],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO expired_tombstones (id, expired_at) VALUES ('ask_old', ?1)",
                params![t0],
            )
            .unwrap();
        store
            .reserve_operation(
                "op_76000000000000000000000000000006",
                &parent.instance_id,
                "who",
                b"{}",
                t0,
            )
            .unwrap();

        // Seed 4 recent migration backup files (relative to t0 so they are within backup retention
        // and pruned strictly by max_migration_backups = 1).
        let backup_dir = dir.path().join("backups");
        fs::create_dir_all(&backup_dir).unwrap();
        for offset in [1000i64, 2000, 3000, 4000] {
            let ts = t0 + offset;
            fs::write(
                backup_dir.join(format!("state-v1-{ts}.sqlite3")),
                format!("backup-{ts}"),
            )
            .unwrap();
        }

        // Custom short policy at t0 + 6 days: notice(2d), tombstone(3d), answered/failed(4d),
        // ended_instance(5d), open_ask(10d), max_migration_backups(1).
        let short_policy = RetentionConfig {
            notice_days: 2,
            tombstone_days: 3,
            ended_instance_days: 5,
            answered_ask_days: 4,
            open_ask_days: 10,
            max_migration_backups: 1,
            extra: Default::default(),
        };
        let r1 = store
            .run_cleanup_with_policy(t0 + 6 * DAY_MS, &short_policy)
            .unwrap();
        assert_eq!(r1.expired_notices, 1);
        assert_eq!(r1.expired_asks, 2, "answered + failed asks expire at 4d");
        assert_eq!(r1.expired_tombstones, 1);
        assert!(r1.expired_operations >= 1);
        assert_eq!(r1.expired_instances, 1);
        assert_eq!(r1.expired_card_projections, 1);
        assert_eq!(r1.expired_after_start_states, 1);
        assert_eq!(r1.expired_spawn_reservations, 1);
        assert_eq!(r1.expired_managed_turns, 1);
        assert_eq!(r1.expired_management_clients, 1);
        assert_eq!(r1.pruned_backups, 3);

        // Open ask must still exist (< 10d).
        assert!(store.get_ask_record(&open_ask_id).unwrap().is_some());
        assert!(store.get_ask_record(&answered_ask_id).unwrap().is_none());
        assert!(store.get_ask_record(&failed_ask_id).unwrap().is_none());

        // Only the newest migration backup remains.
        let remaining_backups: Vec<String> = fs::read_dir(&backup_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let expected_newest = format!("state-v1-{}.sqlite3", t0 + 4000);
        assert_eq!(remaining_backups, vec![expected_newest]);

        // Extending open_ask_days upward (120d) reconciles expires_at so open ask survives at 100d.
        let long_policy = RetentionConfig {
            open_ask_days: 120,
            ..short_policy.clone()
        };
        let r2 = store
            .run_cleanup_with_policy(t0 + 100 * DAY_MS, &long_policy)
            .unwrap();
        assert_eq!(r2.expired_asks, 0);
        assert!(store.get_ask_record(&open_ask_id).unwrap().is_some());

        // Past 120d -> open ask expires and leaves tombstone, while long_term_cards & active pairing
        // STILL survive with 0 FK violations.
        let r3 = store
            .run_cleanup_with_policy(t0 + 125 * DAY_MS, &long_policy)
            .unwrap();
        assert_eq!(r3.expired_asks, 1);
        assert!(store.get_ask_record(&open_ask_id).unwrap().is_none());
        assert!(store.has_expired_tombstone(&open_ask_id).unwrap());

        let ltc_count: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM long_term_cards", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ltc_count, 1, "long_term_cards must NEVER auto-expire");

        let active_mgmt_count: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM management_clients WHERE client_id = 'claude-desktop' AND revoked_at IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            active_mgmt_count, 1,
            "active management pairings must NEVER auto-expire"
        );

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
    fn inspect_personal_data_readonly_is_strictly_zero_write_and_counts_accurately() {
        let dir = TempDir::new().unwrap();
        // Missing DB -> clean empty snapshot and zero files created.
        let empty = inspect_personal_data_readonly(dir.path());
        assert!(!empty.db_exists);
        assert!(!empty.db_readable);
        assert!(empty.warning.is_none());
        assert!(empty.long_term_cards.is_empty());
        assert!(empty.active_management_pairings.is_empty());
        assert!(!dir.path().join("state.sqlite3").exists());

        // Populate DB, checkpoint, close, and verify no -wal/-shm sidecars exist.
        let t0: i64 = 1_700_000_000_000;
        {
            let mut store = Store::open(dir.path(), t0).unwrap();
            store
                .connection()
                .execute(
                    "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
                     VALUES ('/p1', '/p1', 'codex', 'alpha', 'dev', ?1, ?1),
                            ('/p2', '/p2', 'claude', 'beta', 'review', ?1, ?1)",
                    params![t0],
                )
                .unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "claude-desktop",
                    "Claude Desktop",
                    "claude-policy",
                    &[0x11; 32],
                    t0,
                )
                .unwrap();
            store
                .upsert_management_client(
                    "codex-desktop",
                    "codex-desktop",
                    "Codex Desktop",
                    "codex-policy",
                    &[0x22; 32],
                    t0,
                )
                .unwrap();
            store
                .connection()
                .execute(
                    "UPDATE management_clients SET revoked_at = ?1 WHERE client_id = 'codex-desktop'",
                    params![t0 + 1],
                )
                .unwrap();
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let wal = dir.path().join("state.sqlite3-wal");
        let shm = dir.path().join("state.sqlite3-shm");
        let _ = fs::remove_file(&wal);
        let _ = fs::remove_file(&shm);
        assert!(!wal.exists());
        assert!(!shm.exists());

        let snap = inspect_personal_data_readonly(dir.path());
        assert!(snap.db_exists);
        assert!(snap.db_readable);
        assert!(snap.warning.is_none());
        assert_eq!(snap.long_term_cards.len(), 2);
        assert_eq!(snap.active_management_pairings.len(), 1);
        assert_eq!(
            snap.active_management_pairings[0].client_id,
            "claude-desktop"
        );
        assert!(
            !wal.exists() && !shm.exists(),
            "readonly inspection must NEVER create -wal or -shm files"
        );

        // Corrupt DB file reports warning gracefully without mutating disk.
        let corrupt_dir = TempDir::new().unwrap();
        let corrupt_db = corrupt_dir.path().join("state.sqlite3");
        fs::write(&corrupt_db, b"not-a-sqlite-file").unwrap();
        let corrupt_snap = inspect_personal_data_readonly(corrupt_dir.path());
        assert!(corrupt_snap.db_exists);
        assert!(!corrupt_snap.db_readable);
        assert!(corrupt_snap.warning.is_some());
        assert_eq!(fs::read(&corrupt_db).unwrap(), b"not-a-sqlite-file");
    }

    #[test]
    fn inspect_personal_data_readonly_leaves_uncheckpointed_wal_and_shm_bytes_and_mtime_untouched()
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = TempDir::new().unwrap();
        let t0: i64 = 1_700_000_000_000;
        let store = Store::open(dir.path(), t0).unwrap();
        // Checkpoint one long-term card into main DB pages first.
        store
            .connection()
            .execute(
                "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
                 VALUES ('/p1', '/p1', 'codex', 'alpha', 'dev', ?1, ?1)",
                params![t0],
            )
            .unwrap();
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        // Write another row so -wal is non-empty and -shm exists while open.
        store
            .connection()
            .execute(
                "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
                 VALUES ('/p2', '/p2', 'claude', 'beta', 'review', ?1, ?1)",
                params![t0 + 1],
            )
            .unwrap();

        let db_path = dir.path().join("state.sqlite3");
        let wal_path = dir.path().join("state.sqlite3-wal");
        let shm_path = dir.path().join("state.sqlite3-shm");
        assert!(db_path.is_file());
        assert!(fs::metadata(&wal_path).unwrap().len() > 0);
        assert!(shm_path.is_file());

        // Helper capturing (bytes, mtime_sec, mtime_nsec).
        let stat_file = |p: &Path| {
            let meta = fs::symlink_metadata(p).unwrap();
            (fs::read(p).unwrap(), meta.mtime(), meta.mtime_nsec())
        };

        // 1. Live uncheckpointed WAL+SHM while daemon/store handle is open.
        let before_live = (
            stat_file(&db_path),
            stat_file(&wal_path),
            stat_file(&shm_path),
        );
        let snap_live = inspect_personal_data_readonly(dir.path());
        let after_live = (
            stat_file(&db_path),
            stat_file(&wal_path),
            stat_file(&shm_path),
        );
        assert!(snap_live.db_exists);
        assert!(snap_live.db_readable);
        assert_eq!(snap_live.long_term_cards.len(), 1);
        assert!(
            snap_live
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("uncheckpointed state.sqlite3-wal")),
            "expected honest uncheckpointed WAL warning, got: {:?}",
            snap_live.warning
        );
        assert_eq!(before_live.0, after_live.0, "state.sqlite3 must not change");
        assert_eq!(
            before_live.1, after_live.1,
            "state.sqlite3-wal must not change"
        );
        assert_eq!(
            before_live.2, after_live.2,
            "state.sqlite3-shm must not change (bytes or mtime)"
        );

        // 2. Crash-leftover uncheckpointed WAL+SHM with read-only `-shm` (0444).
        let crash_dir = TempDir::new().unwrap();
        let crash_db = crash_dir.path().join("state.sqlite3");
        let crash_wal = crash_dir.path().join("state.sqlite3-wal");
        let crash_shm = crash_dir.path().join("state.sqlite3-shm");
        fs::copy(&db_path, &crash_db).unwrap();
        fs::copy(&wal_path, &crash_wal).unwrap();
        fs::copy(&shm_path, &crash_shm).unwrap();
        fs::set_permissions(&crash_shm, fs::Permissions::from_mode(0o444)).unwrap();
        drop(store);

        let before_crash = (
            stat_file(&crash_db),
            stat_file(&crash_wal),
            stat_file(&crash_shm),
        );
        let snap_crash = inspect_personal_data_readonly(crash_dir.path());
        let after_crash = (
            stat_file(&crash_db),
            stat_file(&crash_wal),
            stat_file(&crash_shm),
        );
        assert!(snap_crash.db_exists);
        assert!(snap_crash.db_readable);
        assert!(
            snap_crash
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("uncheckpointed state.sqlite3-wal"))
        );
        assert_eq!(before_crash.0, after_crash.0);
        assert_eq!(before_crash.1, after_crash.1);
        assert_eq!(before_crash.2, after_crash.2);
    }

    #[test]
    fn spec_w6_migration_backups_retain_latest_n_regardless_of_age_and_protect_install_dir() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let state_dir = dir.path();
        let backups_dir = state_dir.join("backups");
        let install_backups = backups_dir.join("install/20250101T000000Z");
        fs::create_dir_all(&install_backups).unwrap();

        let install_bak_file = install_backups.join("claude.md.bak");
        fs::write(&install_bak_file, b"install-backup-preserve").unwrap();
        let manual_note = backups_dir.join("manual-note.txt");
        fs::write(&manual_note, b"manual-preserve").unwrap();
        let invalid_name = backups_dir.join("state-v1-notdigits.sqlite3");
        fs::write(&invalid_name, b"invalid-preserve").unwrap();

        let outside_target = dir.path().join("outside-target.txt");
        fs::write(&outside_target, b"symlink-target-preserve").unwrap();
        let symlink_bak = backups_dir.join("state-v1-0000000000001.sqlite3");
        symlink(&outside_target, &symlink_bak).unwrap();

        // All 4 migration backups are FAR older than 7 days (> 400 days old!).
        let now_ms: i64 = 1_750_000_000_000;
        let old_ts = [
            now_ms - 500 * DAY_MS,
            now_ms - 450 * DAY_MS,
            now_ms - 420 * DAY_MS,
            now_ms - 405 * DAY_MS,
        ];
        for ts in old_ts {
            fs::write(
                backups_dir.join(format!("state-v1-{ts}.sqlite3")),
                format!("backup-{ts}"),
            )
            .unwrap();
        }

        // max_migration_backups = 2 -> keep newest 2 (>400d old!) and prune oldest 2.
        let pruned = prune_backups_with_policy(&backups_dir, 2);
        assert_eq!(pruned, 2);
        assert!(
            !backups_dir
                .join(format!("state-v1-{}.sqlite3", old_ts[0]))
                .exists()
        );
        assert!(
            !backups_dir
                .join(format!("state-v1-{}.sqlite3", old_ts[1]))
                .exists()
        );
        assert!(
            backups_dir
                .join(format!("state-v1-{}.sqlite3", old_ts[2]))
                .is_file()
        );
        assert!(
            backups_dir
                .join(format!("state-v1-{}.sqlite3", old_ts[3]))
                .is_file()
        );

        // Fewer than max_migration_backups -> prune 0 even though backups are >400d old.
        assert_eq!(prune_backups_with_policy(&backups_dir, 5), 0);
        assert!(
            backups_dir
                .join(format!("state-v1-{}.sqlite3", old_ts[2]))
                .is_file()
        );
        assert!(
            backups_dir
                .join(format!("state-v1-{}.sqlite3", old_ts[3]))
                .is_file()
        );

        // Non-migration artifacts MUST remain untouched (including backups/install/ and symlinks).
        assert_eq!(
            fs::read(&install_bak_file).unwrap(),
            b"install-backup-preserve"
        );
        assert_eq!(fs::read(&manual_note).unwrap(), b"manual-preserve");
        assert_eq!(fs::read(&invalid_name).unwrap(), b"invalid-preserve");
        assert!(
            fs::symlink_metadata(&symlink_bak)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read(&outside_target).unwrap(),
            b"symlink-target-preserve"
        );

        // max_migration_backups = 0 prunes regular migration backups while still keeping backups/install/.
        assert_eq!(prune_backups_with_policy(&backups_dir, 0), 2);
        assert!(
            !backups_dir
                .join(format!("state-v1-{}.sqlite3", old_ts[2]))
                .exists()
        );
        assert!(
            !backups_dir
                .join(format!("state-v1-{}.sqlite3", old_ts[3]))
                .exists()
        );
        assert_eq!(
            fs::read(&install_bak_file).unwrap(),
            b"install-backup-preserve"
        );
    }

    #[test]
    fn x2_retention_preserves_live_unclosed_turns_and_monotonic_turn_watermark() {
        let dir = TempDir::new().unwrap();
        let t0: i64 = 1_700_000_000_000;
        let mut store = Store::open(dir.path(), t0).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/tmp/x2.sock",
                "gen1",
                t0,
                || [0x11; 16],
            )
            .unwrap();
        let parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "lead-x2".into(),
                    source: "herdr".into(),
                },
                Some("lead"),
                t0,
                || [0x12; 16],
            )
            .unwrap();

        let spawn_child = |store: &mut Store, op_id: &str, pane: &str, name: &str, rand_b: u8| {
            store
                .reserve_operation(op_id, &parent.instance_id, "spawn", b"{}", t0)
                .unwrap();
            let (child, _rel) = store
                .commit_spawn_child(
                    &parent.instance_id,
                    &sess.session_id,
                    pane,
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: format!("inc-{name}"),
                        source: "herdr".into(),
                    },
                    Some(name),
                    op_id,
                    Some(pane),
                    t0 + 1,
                    || [rand_b; 16],
                    |_| r#"{"ok":true}"#.into(),
                )
                .unwrap();
            child
        };

        // 1. Live subagents with unclosed turns in active / awaiting_reply / stopping states.
        let child_active = spawn_child(
            &mut store,
            "op_x2_spawn_active_00000000000001",
            "w1:p2",
            "c-active",
            0x21,
        );
        let child_await = spawn_child(
            &mut store,
            "op_x2_spawn_await_000000000000002",
            "w1:p3",
            "c-await",
            0x22,
        );
        let child_stop = spawn_child(
            &mut store,
            "op_x2_spawn_stop_0000000000000003",
            "w1:p4",
            "c-stop",
            0x23,
        );
        let child_mono = spawn_child(
            &mut store,
            "op_x2_spawn_mono_0000000000000004",
            "w1:p5",
            "c-mono",
            0x24,
        );

        let admit_to =
            |store: &mut Store, child: &InstanceRecord, op_id: &str, rand_b: u8, ts: i64| {
                let pane = child.pane_id.clone();
                let to_addr = format!("child@{pane}");
                store.admit_ask(
                    &NewAskParams {
                        operation_id: op_id,
                        principal_id: &parent.instance_id,
                        canonical_args: op_id.as_bytes(),
                        from_type: "agent",
                        from_id: &parent.instance_id,
                        from_connection_id: None,
                        from_conversation_id: None,
                        from_address: "lead@w1:p1",
                        from_session_id: Some(&sess.session_id),
                        from_pane_id: Some("w1:p1"),
                        to_instance_id: &child.instance_id,
                        to_session_id: &sess.session_id,
                        to_pane_id: &pane,
                        to_address: &to_addr,
                        subject: "managed work",
                        subject_source: SubjectSource::Explicit,
                        body: "do work",
                        id_prefix: "lead",
                        now_ms: ts,
                    },
                    || Ok([rand_b; 16]),
                )
            };

        let ask_active = match admit_to(
            &mut store,
            &child_active,
            "op_x2_ask_active_0000000000000001",
            0x31,
            t0 + 10,
        )
        .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted ask_active"),
        };
        let ask_await = match admit_to(
            &mut store,
            &child_await,
            "op_x2_ask_await_00000000000000002",
            0x32,
            t0 + 10,
        )
        .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted ask_await"),
        };
        let ask_stop = match admit_to(
            &mut store,
            &child_stop,
            "op_x2_ask_stop_000000000000000003",
            0x33,
            t0 + 10,
        )
        .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted ask_stop"),
        };
        store
            .connection()
            .execute(
                "UPDATE managed_turns SET state = 'awaiting_reply' WHERE ask_id = ?1",
                params![ask_await],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE managed_turns SET state = 'stopping' WHERE ask_id = ?1",
                params![ask_stop],
            )
            .unwrap();

        // 2. Live subagent `child_mono` completes 3 closed turns at t0.
        let mut mono_asks = Vec::new();
        for (i, rb) in [0x41u8, 0x42, 0x43].into_iter().enumerate() {
            let ask_id = match admit_to(
                &mut store,
                &child_mono,
                &format!("op_x2_mono_ask_{i:018}"),
                rb,
                t0 + 100 + (i as i64) * 10,
            )
            .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                _ => panic!("expected admitted mono ask {i}"),
            };
            store
                .commit_reply(&CommitReplyParams {
                    operation_id: &format!("op_x2_mono_rep_{i:018}"),
                    ask_id: &ask_id,
                    canonical_args: b"rep",
                    caller_inst: &child_mono,
                    caller_by_address: "c-mono@w1:p5",
                    explicit_target: None,
                    live_roster: &[],
                    kind: ReplyKind::Answer,
                    body: "finished",
                    now_ms: t0 + 105 + (i as i64) * 10,
                })
                .unwrap();
            mono_asks.push(ask_id);
        }

        // Run retention cleanup FAR past open_ask_days=1 and answered_ask_days=1.
        let policy = RetentionConfig {
            notice_days: 1,
            tombstone_days: 1,
            answered_ask_days: 1,
            open_ask_days: 1,
            ended_instance_days: 1,
            max_migration_backups: 3,
            extra: Default::default(),
        };
        let t_cleanup1 = t0 + 10 * DAY_MS;
        store.run_cleanup_with_policy(t_cleanup1, &policy).unwrap();

        // All 3 live unclosed turns MUST survive (not deleted, not tombstoned)!
        for ask_id in [&ask_active, &ask_await, &ask_stop] {
            let exists_ask: i64 = store
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM asks WHERE id = ?1",
                    params![ask_id],
                    |r| r.get(0),
                )
                .unwrap();
            let exists_turn: i64 = store
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM managed_turns WHERE ask_id = ?1",
                    params![ask_id],
                    |r| r.get(0),
                )
                .unwrap();
            let tombstoned: i64 = store
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM expired_tombstones WHERE id = ?1",
                    params![ask_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                exists_ask, 1,
                "unclosed managed ask {ask_id} must not expire"
            );
            assert_eq!(
                exists_turn, 1,
                "unclosed managed_turn {ask_id} must not expire"
            );
            assert_eq!(
                tombstoned, 0,
                "unclosed managed ask {ask_id} must not be tombstoned"
            );
        }

        // Concurrency invariant: admitting a second turn on `child_active` MUST still return ChildWorking!
        let busy_err = admit_to(
            &mut store,
            &child_active,
            "op_x2_ask_active_dup_000000000001",
            0x39,
            t_cleanup1 + 100,
        )
        .expect_err("live child with unclosed turn must still reject concurrent turn");
        assert_eq!(busy_err.code, ErrorCode::ChildWorking);

        // Monotonic watermark: turns 1 & 2 expired, turn 3 watermark retained!
        let remaining_mono_turns: Vec<(i64, String)> = {
            let mut st = store
                .connection()
                .prepare("SELECT turn, ask_id FROM managed_turns WHERE child_instance_id = ?1 ORDER BY turn")
                .unwrap();
            st.query_map(params![child_mono.instance_id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
        };
        assert_eq!(
            remaining_mono_turns,
            vec![(3, mono_asks[2].clone())],
            "older closed turns 1..2 should prune while live MAX(turn)=3 watermark stays"
        );

        // Admitting the next managed turn on `child_mono` MUST allocate turn = 4 (NEVER reset to 1)!
        let ask_turn4 = match admit_to(
            &mut store,
            &child_mono,
            "op_x2_mono_ask_turn4_000000000001",
            0x44,
            t_cleanup1 + 1_000,
        )
        .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            _ => panic!("expected admitted turn 4"),
        };
        let turn4_no: i64 = store
            .connection()
            .query_row(
                "SELECT turn FROM managed_turns WHERE ask_id = ?1",
                params![ask_turn4],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            turn4_no, 4,
            "next turn after history cleanup must remain monotonic (4)"
        );

        store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_x2_mono_rep_turn4_000000000001",
                ask_id: &ask_turn4,
                canonical_args: b"rep4",
                caller_inst: &child_mono,
                caller_by_address: "c-mono@w1:p5",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "done 4",
                now_ms: t_cleanup1 + 2_000,
            })
            .unwrap();

        // Once turn 4 exists, turn 3 is no longer MAX(turn) and prunes immediately; turn 4 stays.
        store
            .run_cleanup_with_policy(t_cleanup1 + 3_000, &policy)
            .unwrap();
        let turns_after_t4: Vec<i64> = {
            let mut st = store
                .connection()
                .prepare(
                    "SELECT turn FROM managed_turns WHERE child_instance_id = ?1 ORDER BY turn",
                )
                .unwrap();
            st.query_map(params![child_mono.instance_id], |r| r.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(turns_after_t4, vec![4]);

        // Once `child_mono` and its spawn_relation end, turn 4 AND the ended instance prune cleanly with 0 FK violations.
        store
            .connection()
            .execute(
                "UPDATE spawn_relations SET ended_at = ?1 WHERE child_instance_id = ?2",
                params![t_cleanup1 + 4_000, child_mono.instance_id],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                params![t_cleanup1 + 4_000, child_mono.instance_id],
            )
            .unwrap();
        store
            .run_cleanup_with_policy(t_cleanup1 + 10 * DAY_MS, &policy)
            .unwrap();
        let ended_turns_left: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM managed_turns WHERE child_instance_id = ?1",
                params![child_mono.instance_id],
                |r| r.get(0),
            )
            .unwrap();
        let ended_inst_left: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM instances WHERE instance_id = ?1",
                params![child_mono.instance_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ended_turns_left, 0);
        assert_eq!(ended_inst_left, 0);

        let fk_violations: Vec<String> = {
            let mut st = store
                .connection()
                .prepare("PRAGMA foreign_key_check")
                .unwrap();
            st.query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert!(fk_violations.is_empty(), "FK violations: {fk_violations:?}");
    }

    #[test]
    fn spec_w2_snapshot_completeness_distinguishes_complete_main_db_only_and_unavailable() {
        use std::os::unix::fs::symlink;

        // 1. Missing DB -> Unavailable
        let missing_dir = TempDir::new().unwrap();
        let snap_missing = inspect_personal_data_readonly(missing_dir.path());
        assert_eq!(snap_missing.completeness, SnapshotCompleteness::Unavailable);
        assert!(!snap_missing.db_exists);
        assert!(!snap_missing.db_readable);
        assert!(snap_missing.warning.is_none());

        // 2. Orphan -wal without main DB -> Unavailable + warning
        let orphan_dir = TempDir::new().unwrap();
        fs::write(
            orphan_dir.path().join("state.sqlite3-wal"),
            b"orphan-wal-bytes",
        )
        .unwrap();
        let snap_orphan = inspect_personal_data_readonly(orphan_dir.path());
        assert_eq!(snap_orphan.completeness, SnapshotCompleteness::Unavailable);
        assert!(!snap_orphan.db_exists);
        assert!(
            snap_orphan
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("state.sqlite3-wal"))
        );

        // 3. Corrupt DB -> Unavailable + warning
        let corrupt_dir = TempDir::new().unwrap();
        fs::write(corrupt_dir.path().join("state.sqlite3"), b"not-sqlite").unwrap();
        let snap_corrupt = inspect_personal_data_readonly(corrupt_dir.path());
        assert_eq!(snap_corrupt.completeness, SnapshotCompleteness::Unavailable);
        assert!(snap_corrupt.db_exists);
        assert!(!snap_corrupt.db_readable);
        assert!(snap_corrupt.warning.is_some());

        // 4. Symlinked DB -> Unavailable + warning
        let sym_dir = TempDir::new().unwrap();
        let real_file = sym_dir.path().join("real.sqlite3");
        fs::write(&real_file, b"dummy").unwrap();
        symlink(&real_file, sym_dir.path().join("state.sqlite3")).unwrap();
        let snap_sym = inspect_personal_data_readonly(sym_dir.path());
        assert_eq!(snap_sym.completeness, SnapshotCompleteness::Unavailable);
        assert!(snap_sym.db_exists);
        assert!(!snap_sym.db_readable);
        assert!(
            snap_sym
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("symlink"))
        );

        // 5. Clean checkpointed DB -> Complete; then uncheckpointed WAL -> MainDatabaseOnly
        let live_dir = TempDir::new().unwrap();
        let t0: i64 = 1_700_000_000_000;
        let store = Store::open(live_dir.path(), t0).unwrap();
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        let snap_complete = inspect_personal_data_readonly(live_dir.path());
        assert_eq!(snap_complete.completeness, SnapshotCompleteness::Complete);
        assert!(snap_complete.db_readable);
        assert!(snap_complete.warning.is_none());

        store
            .connection()
            .execute(
                "INSERT INTO long_term_cards (project_root, worktree_root, kind, full_name, role, created_at, updated_at)
                 VALUES ('/p1', '/p1', 'codex', 'wal-only', 'dev', ?1, ?1)",
                params![t0],
            )
            .unwrap();
        let snap_partial = inspect_personal_data_readonly(live_dir.path());
        assert_eq!(
            snap_partial.completeness,
            SnapshotCompleteness::MainDatabaseOnly
        );
        assert!(snap_partial.db_readable);
        assert!(
            snap_partial
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("uncheckpointed"))
        );
        drop(store);

        // 6. Deterministic WAL metadata classification: ONLY `NotFound` (or a 0-byte regular
        //    file) is clean; `PermissionDenied`, I/O errors, symlinks, and non-regular files MUST
        //    conservatively degrade to `Unavailable` with an explicit warning and NEVER claim
        //    uncheckpointed transactions were detected.
        let clean_dir = TempDir::new().unwrap();
        {
            let clean_store = Store::open(clean_dir.path(), t0).unwrap();
            clean_store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let clean_wal = clean_dir.path().join("state.sqlite3-wal");
        let clean_shm = clean_dir.path().join("state.sqlite3-shm");
        let _ = fs::remove_file(&clean_wal);
        let _ = fs::remove_file(&clean_shm);
        assert!(!clean_wal.exists() && !clean_shm.exists());

        assert_eq!(
            classify_wal_metadata(
                &clean_wal,
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no wal",)),
            ),
            WalMetadataStatus::Clean
        );
        let snap_injected_not_found = inspect_personal_data_readonly_with_wal_meta(
            clean_dir.path(),
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no wal")),
        );
        assert_eq!(
            snap_injected_not_found.completeness,
            SnapshotCompleteness::Complete
        );
        assert!(snap_injected_not_found.db_readable);
        assert!(snap_injected_not_found.warning.is_none());
        assert!(!clean_wal.exists() && !clean_shm.exists());

        for (label, err_fn) in [
            (
                "PermissionDenied",
                (|| {
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected permission denied",
                    )
                }) as fn() -> std::io::Error,
            ),
            (
                "I/O error",
                (|| std::io::Error::other("injected i/o error")) as fn() -> std::io::Error,
            ),
        ] {
            match classify_wal_metadata(&clean_wal, Err(err_fn())) {
                WalMetadataStatus::Unavailable(warn) => {
                    assert!(
                        warn.contains("state.sqlite3-wal") && !warn.contains("uncheckpointed"),
                        "{label}: unexpected WAL warning: {warn}"
                    );
                }
                other => panic!("{label}: expected Unavailable, got {other:?}"),
            }

            // Against a clean checkpointed DB: MUST degrade to Unavailable (NEVER Complete or
            // MainDatabaseOnly) and MUST NOT create -wal/-shm.
            let snap_err =
                inspect_personal_data_readonly_with_wal_meta(clean_dir.path(), Err(err_fn()));
            assert_eq!(
                snap_err.completeness,
                SnapshotCompleteness::Unavailable,
                "{label}: must degrade to Unavailable"
            );
            assert!(snap_err.db_exists);
            assert!(!snap_err.db_readable);
            let warn = snap_err
                .warning
                .as_deref()
                .expect("WAL stat error must emit explicit warning");
            assert!(
                warn.contains("state.sqlite3-wal") && !warn.contains("uncheckpointed"),
                "{label}: must not falsely claim uncheckpointed WAL: {warn}"
            );
            assert!(!clean_wal.exists() && !clean_shm.exists());

            // Against a missing DB: MUST remain Unavailable WITH an explicit warning so callers
            // do not mistake the directory for a clean empty environment.
            let snap_missing_err =
                inspect_personal_data_readonly_with_wal_meta(missing_dir.path(), Err(err_fn()));
            assert_eq!(
                snap_missing_err.completeness,
                SnapshotCompleteness::Unavailable
            );
            assert!(!snap_missing_err.db_exists);
            assert!(
                snap_missing_err.warning.as_deref().is_some_and(|w| w
                    .contains("state.sqlite3-wal")
                    && !w.contains("uncheckpointed")),
                "{label}: missing DB + WAL stat error must emit explicit warning"
            );
        }

        // 7. Symlinked `-wal` sidecar -> Unavailable + explicit warning (NEVER Complete or
        //    uncheckpointed claim).
        let wal_target = clean_dir.path().join("external-wal");
        fs::write(&wal_target, b"not-a-real-wal").unwrap();
        symlink(&wal_target, &clean_wal).unwrap();
        match classify_wal_metadata(&clean_wal, fs::symlink_metadata(&clean_wal)) {
            WalMetadataStatus::Unavailable(warn) => {
                assert!(
                    warn.contains("symlink") && !warn.contains("uncheckpointed"),
                    "symlink WAL warning mismatch: {warn}"
                );
            }
            other => panic!("symlink WAL: expected Unavailable, got {other:?}"),
        }
        let snap_wal_sym = inspect_personal_data_readonly(clean_dir.path());
        assert_eq!(snap_wal_sym.completeness, SnapshotCompleteness::Unavailable);
        assert!(snap_wal_sym.db_exists);
        assert!(!snap_wal_sym.db_readable);
        assert!(
            snap_wal_sym
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("symlink") && !w.contains("uncheckpointed")),
            "expected symlink WAL warning without uncheckpointed claim, got: {:?}",
            snap_wal_sym.warning
        );
        assert!(!clean_shm.exists());
        fs::remove_file(&clean_wal).unwrap();

        // 8. Non-regular `-wal` sidecar (directory) -> Unavailable + explicit warning.
        fs::create_dir(&clean_wal).unwrap();
        match classify_wal_metadata(&clean_wal, fs::symlink_metadata(&clean_wal)) {
            WalMetadataStatus::Unavailable(warn) => {
                assert!(
                    warn.contains("not a regular file") && !warn.contains("uncheckpointed"),
                    "non-regular WAL warning mismatch: {warn}"
                );
            }
            other => panic!("non-regular WAL: expected Unavailable, got {other:?}"),
        }
        let snap_wal_dir = inspect_personal_data_readonly(clean_dir.path());
        assert_eq!(snap_wal_dir.completeness, SnapshotCompleteness::Unavailable);
        assert!(snap_wal_dir.db_exists);
        assert!(!snap_wal_dir.db_readable);
        assert!(
            snap_wal_dir
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("not a regular file") && !w.contains("uncheckpointed")),
            "expected non-regular WAL warning without uncheckpointed claim, got: {:?}",
            snap_wal_dir.warning
        );
        assert!(!clean_shm.exists());
        fs::remove_dir(&clean_wal).unwrap();
    }

    /// Regression test for Standards #8 (D6):
    /// Resolved `delivery_unknown` rows (`delivery_resolutions.resolution_state != 'pending'`)
    /// MUST be pruned past retention TTL alongside their `delivery_resolutions`, `delivery_queue`,
    /// `asks`, `notices`, `deliveries`, `operations`, and ended `instances` rows (with
    /// `PRAGMA foreign_key_check == 0`), while `pending` `delivery_unknown` rows stay pinned!
    #[test]
    fn cleanup_prunes_resolved_delivery_unknown_while_pinning_pending_delivery_unknown() {
        use patmat_core::queue::{QueueMessageKind, QueueOriginClass, ResolveDeliveryAction};

        let dir = TempDir::new().unwrap();
        let t0 = 1_700_000_000_000i64;
        let day = 24 * 60 * 60 * 1000i64;
        let mut store = Store::open(dir.path(), t0).unwrap();

        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "ret-d6",
                "/tmp/ret-d6.sock",
                "g1",
                t0,
                || [0x61; 16],
            )
            .unwrap();
        let sender = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "sender-d6".into(),
                    source: "herdr".into(),
                },
                Some("sender"),
                t0,
                || [0x62; 16],
            )
            .unwrap();
        let target_resolved = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "resolved-target-d6".into(),
                    source: "herdr".into(),
                },
                Some("resolved-target"),
                t0,
                || [0x63; 16],
            )
            .unwrap();
        let target_pending = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "pending-target-d6".into(),
                    source: "herdr".into(),
                },
                Some("pending-target"),
                t0,
                || [0x64; 16],
            )
            .unwrap();

        let admit_unknown_ask = |store: &mut Store,
                                 op_id: &str,
                                 target: &InstanceRecord,
                                 rand_byte: u8,
                                 now: i64|
         -> String {
            let ask = NewAskParams {
                operation_id: op_id,
                principal_id: &sender.instance_id,
                canonical_args: op_id.as_bytes(),
                from_type: "agent",
                from_id: &sender.instance_id,
                from_connection_id: None,
                from_conversation_id: None,
                from_address: "sender@w1:p1",
                from_session_id: Some(&sess.session_id),
                from_pane_id: Some("w1:p1"),
                to_instance_id: &target.instance_id,
                to_session_id: &sess.session_id,
                to_pane_id: &target.pane_id,
                to_address: target.current_name.as_deref().unwrap_or(&target.pane_id),
                subject: "d6",
                subject_source: SubjectSource::Explicit,
                body: "check unknown retention",
                id_prefix: "ask",
                now_ms: now,
            };
            let qmeta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::Ask,
                origin_class: QueueOriginClass::Peer,
                from_type: "agent",
                from_id: &sender.instance_id,
                auth_scope: &format!("peer:{}", sender.instance_id),
                auth_connection_id: None,
                auth_conversation_id: None,
                target_host: HostKind::Herdr,
                target_session_id: &sess.session_id,
                target_instance_id: &target.instance_id,
                target_pane_id: &target.pane_id,
                target_address: target.current_name.as_deref().unwrap_or(&target.pane_id),
                target_display: target.current_name.as_deref().unwrap_or(&target.pane_id),
                subject: Some("d6"),
            };
            let ask_id = match store
                .admit_ask_with_meta_and_queue(
                    &ask,
                    Some(&qmeta),
                    None,
                    || Ok([rand_byte; 16]),
                    |id| Ok((format!("mk-{id}"), format!("env-{id}"))),
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                other => panic!("expected admitted ask, got {other:?}"),
            };
            let claimed = match store
                .claim_next_delivery_batch(&target.instance_id, Some(&ask_id), now + 1)
                .unwrap()
            {
                QueueBatchClaimResult::Claimed { items, .. } => items,
                other => panic!("expected claimed batch, got {other:?}"),
            };
            store
                .finish_queue_batch_unknown_and_pause_target(
                    &claimed,
                    ExecutionState::Unknown,
                    Some("ack_lost"),
                    "ack lost",
                    &[r#"{"receipt":false}"#.to_string()],
                    &[None],
                    false,
                    now + 2,
                )
                .unwrap();
            ask_id
        };

        // 1. Create a resolved `delivery_unknown` ask AND a resolved `delivery_unknown` notice on
        //    `target_resolved`, plus a PENDING `delivery_unknown` ask on `target_pending`.
        let resolved_ask_op = "op_d6000000000000000000000000000001";
        let resolved_ask_id =
            admit_unknown_ask(&mut store, resolved_ask_op, &target_resolved, 0x71, t0 + 10);

        let resolved_notice_op = "op_d6000000000000000000000000000002";
        let resolved_notice_id = match store
            .admit_notice_with_queue(
                resolved_notice_op,
                &sender.instance_id,
                resolved_notice_op.as_bytes(),
                &sender.instance_id,
                &target_resolved.instance_id,
                "ntc",
                t0 + 20,
                &QueueEnqueueMeta {
                    message_kind: QueueMessageKind::Tell,
                    origin_class: QueueOriginClass::Peer,
                    from_type: "agent",
                    from_id: &sender.instance_id,
                    auth_scope: &format!("peer:{}", sender.instance_id),
                    auth_connection_id: None,
                    auth_conversation_id: None,
                    target_host: HostKind::Herdr,
                    target_session_id: &sess.session_id,
                    target_instance_id: &target_resolved.instance_id,
                    target_pane_id: &target_resolved.pane_id,
                    target_address: "resolved-target",
                    target_display: "resolved-target",
                    subject: None,
                },
                || Ok([0x72; 16]),
                |id| Ok((format!("mk-{id}"), format!("env-{id}"))),
            )
            .unwrap()
        {
            NoticeAdmission::Admitted { message_id } => message_id,
            other => panic!("expected admitted notice, got {other:?}"),
        };

        let inconcl_report = patmat_core::queue::evaluate_auto_verification(
            &patmat_core::queue::AutoVerificationInput {
                original_instance_verified: true,
                ..Default::default()
            },
        );

        // Resolve the first unknown ask via human abandon so the notice can be claimed and
        // pushed into `delivery_unknown` too, then resolve the notice as well!
        store
            .resolve_delivery_human(
                &ResolveDeliveryParams {
                    operation_id: "op_d6_res_ask",
                    principal_id: "mgr:cli:501",
                    canonical_args: b"res-ask",
                    selector: CancelSelector::MessageId(&resolved_ask_id),
                    action: ResolveDeliveryAction::Abandon,
                    confirm_not_received: false,
                    user_confirmed: true,
                    note: Some("abandoned after verification"),
                    auto_report: &inconcl_report,
                    desktop_check: None,
                    redispatch_authority: RedispatchAuthority {
                        auth_scope: "management_cli:mgr:cli:501",
                        connection_id: None,
                        conversation_id: None,
                    },
                    now_ms: t0 + 30,
                },
                || Ok([0x74; 16]),
            )
            .unwrap();
        let claimed_notice = match store
            .claim_next_delivery_batch(
                &target_resolved.instance_id,
                Some(&resolved_notice_id),
                t0 + 31,
            )
            .unwrap()
        {
            QueueBatchClaimResult::Claimed { items, .. } => items,
            other => panic!("expected claimed notice batch, got {other:?}"),
        };
        store
            .finish_queue_batch_unknown_and_pause_target(
                &claimed_notice,
                ExecutionState::Unknown,
                Some("ack_lost"),
                "ack lost notice",
                &[r#"{"receipt":false}"#.to_string()],
                &[None],
                false,
                t0 + 32,
            )
            .unwrap();
        store
            .resolve_delivery_human(
                &ResolveDeliveryParams {
                    operation_id: "op_d6_res_notice",
                    principal_id: "mgr:cli:501",
                    canonical_args: b"res-notice",
                    selector: CancelSelector::MessageId(&resolved_notice_id),
                    action: ResolveDeliveryAction::ConfirmReceived,
                    confirm_not_received: false,
                    user_confirmed: true,
                    note: Some("confirmed received"),
                    auto_report: &inconcl_report,
                    desktop_check: None,
                    redispatch_authority: RedispatchAuthority {
                        auth_scope: "management_cli:mgr:cli:501",
                        connection_id: None,
                        conversation_id: None,
                    },
                    now_ms: t0 + 35,
                },
                || Ok([0x75; 16]),
            )
            .unwrap();

        let pending_ask_op = "op_d6000000000000000000000000000003";
        let pending_ask_id =
            admit_unknown_ask(&mut store, pending_ask_op, &target_pending, 0x73, t0 + 40);

        // Confirm `delivery_queue.state` is STILL `'delivery_unknown'` on the resolved rows
        // (matching #42's intentional audit invariant).
        assert_eq!(
            store
                .get_queue_item(&resolved_ask_id)
                .unwrap()
                .unwrap()
                .state,
            patmat_core::queue::QueueItemState::DeliveryUnknown
        );
        assert_eq!(
            store
                .get_queue_item(&resolved_notice_id)
                .unwrap()
                .unwrap()
                .state,
            patmat_core::queue::QueueItemState::DeliveryUnknown
        );

        // End `target_resolved` and `target_pending` at `t0 + 100`.
        store
            .conn
            .execute(
                "UPDATE instances SET ended_at = ?1 WHERE instance_id IN (?2, ?3)",
                params![
                    t0 + 100,
                    &target_resolved.instance_id,
                    &target_pending.instance_id
                ],
            )
            .unwrap();

        // Advance well past all retention windows (open ask 90d, notice 7d, ended instance 30d) ->
        // first pass deletes resolved asks/notices/delivery_queue/delivery_resolutions/target_resolved
        // and bumps detaching operations for the 7d tombstone window; second pass 8 days later
        // deletes the detached operations as well!
        let t_past_ttl = t0 + 95 * day;
        store.run_cleanup(t_past_ttl).unwrap();
        let t_past_tombstone = t_past_ttl + 8 * day;
        store.run_cleanup(t_past_tombstone).unwrap();

        // PRAGMA foreign_key_check MUST return 0 violations!
        let fk_violations: usize = store
            .conn
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query_map([], |_r| Ok(()))
            .unwrap()
            .count();
        assert_eq!(fk_violations, 0, "PRAGMA foreign_key_check must be clean");

        // Resolved `delivery_unknown` ask, notice, resolutions, queue rows, ended instance, and
        // operations MUST all be pruned!
        assert!(
            store
                .get_delivery_resolution(&resolved_ask_id)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_delivery_resolution(&resolved_notice_id)
                .unwrap()
                .is_none()
        );
        assert!(store.get_queue_item(&resolved_ask_id).unwrap().is_none());
        assert!(store.get_queue_item(&resolved_notice_id).unwrap().is_none());
        assert!(store.get_ask_record(&resolved_ask_id).unwrap().is_none());
        let notice_count: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM notices WHERE id = ?1",
                params![&resolved_notice_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            notice_count, 0,
            "resolved delivery_unknown notice must be pruned"
        );
        assert!(
            store
                .get_instance(&target_resolved.instance_id)
                .unwrap()
                .is_none(),
            "ended instance whose delivery_unknown rows were all resolved must be pruned"
        );
        let resolved_ops_left: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE operation_id IN (?1, ?2)",
                params![resolved_ask_op, resolved_notice_op],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            resolved_ops_left, 0,
            "operations for pruned resolved delivery_unknown rows must expire after tombstone window"
        );

        // Meanwhile, PENDING `delivery_unknown` ask + resolution + queue row + target_pending +
        // operation MUST ALL stay pinned!
        assert!(
            store
                .get_delivery_resolution(&pending_ask_id)
                .unwrap()
                .is_some()
        );
        assert!(store.get_queue_item(&pending_ask_id).unwrap().is_some());
        assert!(store.get_ask_record(&pending_ask_id).unwrap().is_some());
        assert!(
            store
                .get_instance(&target_pending.instance_id)
                .unwrap()
                .is_some()
        );
        let pending_op_left: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM operations WHERE operation_id = ?1",
                params![pending_ask_op],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            pending_op_left, 1,
            "pending delivery_unknown operation must stay pinned"
        );
    }
}

#[cfg(all(test, windows))]
mod windows_credential_recovery_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn windows_reconcile_restores_prev_cleans_stale_and_verifies_dir_identity() {
        let dir = TempDir::new().unwrap();
        let cred_dir = dir.path().join("credentials");
        fs::create_dir_all(&cred_dir).unwrap();

        let tok_old = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let tok_new = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let hash_old = sha256_bytes(tok_old.as_bytes());
        let hash_new = sha256_bytes(tok_new.as_bytes());

        // Case 1: DB holds `hash_old`, `.token` has `tok_new`, `.prev` has `tok_old`, plus `.tmp`.
        {
            let mut store = Store::open(dir.path(), 1_000).unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "desktop",
                    "Claude Desktop",
                    r#"{"version":2}"#,
                    &hash_old,
                    1_000,
                )
                .unwrap();
        }
        let token_path = cred_dir.join("claude-desktop.token");
        let prev_path = cred_dir.join(".claude-desktop.prev");
        let tmp_path = cred_dir.join(".claude-desktop.deadbeef.tmp");
        fs::write(&token_path, format!("{tok_new}\n")).unwrap();
        fs::write(&prev_path, format!("{tok_old}\n")).unwrap();
        fs::write(&tmp_path, format!("{tok_new}\n")).unwrap();

        {
            let _store = Store::open(dir.path(), 2_000).unwrap();
        }
        assert_eq!(fs::read_to_string(&token_path).unwrap().trim(), tok_old);
        assert!(!prev_path.exists());
        assert!(!tmp_path.exists());

        // Case 2: DB holds `hash_new`, `.token` has `tok_new`, `.prev` still exists -> `.prev` cleaned.
        {
            let mut store = Store::open(dir.path(), 3_000).unwrap();
            store
                .upsert_management_client(
                    "claude-desktop",
                    "desktop",
                    "Claude Desktop",
                    r#"{"version":2}"#,
                    &hash_new,
                    3_000,
                )
                .unwrap();
        }
        fs::write(&token_path, format!("{tok_new}\n")).unwrap();
        fs::write(&prev_path, format!("{tok_old}\n")).unwrap();

        {
            let _store = Store::open(dir.path(), 4_000).unwrap();
        }
        assert_eq!(fs::read_to_string(&token_path).unwrap().trim(), tok_new);
        assert!(!prev_path.exists());

        // Case 3: Dir verification rejects replaced directory identity.
        let verified = open_verified_credentials_dir(&cred_dir, 1)
            .unwrap()
            .expect("existing credentials dir");
        let moved = dir.path().join("credentials-moved");
        fs::rename(&cred_dir, &moved).unwrap();
        fs::create_dir(&cred_dir).unwrap();
        let err = verify_credentials_dir_fd(&cred_dir, 1, verified.identity)
            .expect_err("replaced directory identity must fail closed");
        assert_eq!(err.code, ErrorCode::StoreFailure);
    }
}

#[cfg(test)]
mod phase3_review_store_tests {
    use super::*;
    use patmat_core::evidence::ExecutionState;
    use patmat_core::queue::{
        DeliveryDeferReason, QueueItemState, QueueMessageKind, QueueOriginClass,
    };
    use patmat_core::results::AutoResultKind;
    use tempfile::TempDir;

    #[test]
    fn phase3_review_v6_to_v7_migration_and_s2_p4_p6_p10_m1_m2_store_invariants() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite3");
        let t0: i64 = 1_700_000_000_000;

        // 1. Build a genuine schema v6 database with live rows before reopening on v7.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
            for &(ver, sql) in MIGRATIONS.iter().filter(|(v, _)| *v <= 6) {
                conn.execute_batch(sql).unwrap();
                conn.execute_batch(&format!("PRAGMA user_version = {ver};"))
                    .unwrap();
            }
            conn.execute(
                "INSERT INTO workspace_sessions(session_id, host, session_name, endpoint, host_generation, last_seen_at)
                 VALUES('s1', 'herdr', 'default', 'default', 'gen1', ?1)",
                params![t0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO instances(instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at)
                 VALUES('i_p', 's1', 'w1:p1', 'claude', 'agent_session', 'inc-p', 'parent', ?1, ?1),
                       ('i_c', 's1', 'w1:p2', 'codex', 'agent_session', 'inc-c', 'child', ?1, ?1)",
                params![t0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, created_at, updated_at)
                 VALUES('op_11111111111111111111111111111111', 'i_p', 'ask', '00', 'completed', 'ask-v6-legacy', ?1, ?1),
                       ('op_spawn_child_000000000000000001', 'i_p', 'spawn', '00', 'completed', 'i_c', ?1, ?1)",
                params![t0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO spawn_relations(child_instance_id, parent_instance_id, session_id, operation_id, created_tab_id, created_at, ended_at)
                 VALUES('i_c', 'i_p', 's1', 'op_spawn_child_000000000000000001', NULL, ?1, NULL)",
                params![t0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO asks(id, operation_id, from_type, from_id, from_address, from_session_id, from_pane_id, to_instance_id, to_session_id, to_pane_id, to_address, subject, subject_source, body, created_at, expires_at, execution, acceptance)
                 VALUES('ask-v6-legacy', 'op_11111111111111111111111111111111', 'agent', 'i_p', 'parent@w1:p1', 's1', 'w1:p1', 'i_c', 's1', 'w1:p2', 'child@w1:p2', 'v6 row', 'explicit', 'hello', ?1, ?2, 'started', 'unverified')",
                params![t0, t0 + 90 * DAY_MS],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO deliveries(message_id, operation_id, message_kind, target_instance_id, state, started_at, finished_at)
                 VALUES('ask-v6-legacy', 'op_11111111111111111111111111111111', 'ask', 'i_c', 'delivered', ?1, ?1)",
                params![t0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO task_results_meta(ask_id, task_kind, result_mode, result_source, result_availability, parent_instance_id, updated_at)
                 VALUES('ask-v6-legacy', 'parent_child_ask', 'auto_result', 'none', 'pending', 'i_p', ?1)",
                params![t0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO managed_turns(ask_id, child_instance_id, parent_instance_id, turn, state, started_at, updated_at)
                 VALUES('ask-v6-legacy', 'i_c', 'i_p', 1, 'active', ?1, ?1)",
                params![t0],
            )
            .unwrap();
        }

        // Reopen with v7 -> migrates cleanly, preserves existing rows & foreign keys!
        let mut store = Store::open(dir.path(), t0 + 1_000).unwrap();
        let ver: i64 = store
            .connection()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 7);
        let fk_issues: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fk_issues, 0);
        assert!(store.get_ask_record("ask-v6-legacy").unwrap().is_some());

        // 2. P6: Auto-result `Failed` writes `terminal_outcome = 'auto_failed'` (NOT `'abandoned'`)
        //    so a subsequent valid explicit `reply` still overrides & closes cleanly!
        let auto_fail = store
            .commit_auto_result(
                "ask-v6-legacy",
                AutoResultKind::Failed,
                Some("tool failed"),
                r#"{"source":"codex_session_jsonl","match_kind":"failed"}"#,
                t0 + 2_000,
            )
            .unwrap();
        assert!(matches!(
            auto_fail,
            results::AutoResultCommitOutcome::CommittedNew { .. }
        ));
        let turn_after_fail = store
            .get_managed_turn_by_ask_id("ask-v6-legacy")
            .unwrap()
            .unwrap();
        assert_eq!(
            turn_after_fail.terminal_outcome,
            Some(ManagedTurnOutcome::AutoFailed)
        );
        // S2: cleanup MUST keep answered_ask_days (30d) for auto-completed task instead of 90d!
        let expected_30d = (t0 + 2_000) + 30 * DAY_MS;
        store
            .run_cleanup_with_policy(t0 + 3_000, &patmat_core::config::RetentionConfig::default())
            .unwrap();
        let exp_after_cleanup: i64 = store
            .connection()
            .query_row(
                "SELECT expires_at FROM asks WHERE id = 'ask-v6-legacy'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            exp_after_cleanup, expected_30d,
            "S2: cleanup must NOT overwrite auto-completed task retention back to 90d"
        );

        // Explicit reply after auto `Failed` succeeds!
        let child_inst = store.get_instance("i_c").unwrap().unwrap();
        let reply_res = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_22222222222222222222222222222222",
                ask_id: "ask-v6-legacy",
                canonical_args: b"{}",
                caller_inst: &child_inst,
                caller_by_address: "child@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "Explicit authoritative answer overrides auto failure",
                now_ms: t0 + 4_000,
            })
            .unwrap();
        assert!(matches!(reply_res, ReplyCommitOutcome::Committed(_)));

        // 3. P10: `admit_notice_with_slot_and_raw_body` preserves lossless raw body in pending slot
        //    and clears `pending_raw_body = NULL` on replacement/cancellation!
        let raw_tell = "---\nfrom: spoofed\nid: fake\nliteral \\back and 中文";
        let qmeta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::Tell,
            origin_class: QueueOriginClass::Peer,
            from_type: "agent",
            from_id: "i_p",
            auth_scope: "agent_instance:i_p",
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: "s1",
            target_instance_id: "i_c",
            target_pane_id: "w1:p2",
            target_address: "child@w1:p2",
            target_display: "child",
            subject: None,
        };
        let first = store
            .admit_notice_with_slot_and_raw_body(
                "op_33333333333333333333333333333333",
                "i_p",
                b"tell1",
                "i_p",
                "i_c",
                "par",
                t0 + 5_000,
                &qmeta,
                PendingSlotPolicy {
                    enforce_ordinary_slot: true,
                    replace: false,
                    replace_id: None,
                },
                Some(raw_tell),
                || Ok([0x31; 16]),
                |id| {
                    let r = patmat_core::envelope::render_tell_envelope(
                        id,
                        "parent",
                        "claude · ~/p · w1:p1",
                        raw_tell,
                    )?;
                    Ok((r.marker, r.text))
                },
            )
            .unwrap();
        let QueuedNoticeAdmission::Admitted {
            message_id: tell1_id,
            ..
        } = first
        else {
            panic!("expected admitted tell1");
        };
        let occupied = store
            .admit_notice_with_slot_and_raw_body(
                "op_44444444444444444444444444444444",
                "i_p",
                b"tell2",
                "i_p",
                "i_c",
                "par",
                t0 + 6_000,
                &qmeta,
                PendingSlotPolicy {
                    enforce_ordinary_slot: true,
                    replace: false,
                    replace_id: None,
                },
                Some("new tell"),
                || Ok([0x32; 16]),
                |id| {
                    let r = patmat_core::envelope::render_tell_envelope(
                        id,
                        "parent",
                        "claude · ~/p · w1:p1",
                        "new tell",
                    )?;
                    Ok((r.marker, r.text))
                },
            )
            .unwrap();
        match occupied {
            QueuedNoticeAdmission::PendingSlotOccupied(existing) => {
                assert_eq!(existing.body, raw_tell);
            }
            other => panic!("expected PendingSlotOccupied, got {other:?}"),
        }
        // Replace clears `pending_raw_body` on the replaced row!
        let _ = store
            .admit_notice_with_slot_and_raw_body(
                "op_55555555555555555555555555555555",
                "i_p",
                b"tell2rep",
                "i_p",
                "i_c",
                "par",
                t0 + 7_000,
                &qmeta,
                PendingSlotPolicy {
                    enforce_ordinary_slot: true,
                    replace: true,
                    replace_id: Some(&tell1_id),
                },
                Some("replacement"),
                || Ok([0x33; 16]),
                |id| {
                    let r = patmat_core::envelope::render_tell_envelope(
                        id,
                        "parent",
                        "claude · ~/p · w1:p1",
                        "replacement",
                    )?;
                    Ok((r.marker, r.text))
                },
            )
            .unwrap();
        let cleared_raw: Option<String> = store
            .connection()
            .query_row(
                "SELECT pending_raw_body FROM delivery_queue WHERE message_id = ?1",
                params![tell1_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            cleared_raw.is_none(),
            "replaced tell MUST clear pending_raw_body to NULL"
        );
        // Cancel the replacement tell so our management ask sits at queue head.
        store
            .connection()
            .execute(
                "UPDATE delivery_queue SET state = 'cancelled', pending_raw_body = NULL, updated_at = ?1 WHERE state = 'queued'",
                params![t0 + 7_500],
            )
            .unwrap();

        // 4a. M1 + P4 (revoked management item on defer): Management ask targeting Main Agent `i_p`
        //     is claimed (`sending`), client is revoked -> reported in `inflight_task_ids`, then
        //     host rejects before delivery -> `defer_queue_batch_detailed` cancels it cleanly
        //     instead of re-queueing!
        store
            .upsert_management_client(
                "claude-desktop",
                "desktop",
                "Claude Desktop",
                "{}",
                &sha256_bytes(b"tok"),
                t0 + 8_000,
            )
            .unwrap();
        let auth_scope =
            patmat_core::queue::format_management_client_auth_scope("claude-desktop", t0 + 8_000);
        let mgmt_meta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::Ask,
            origin_class: QueueOriginClass::Management,
            from_type: "management",
            from_id: "claude-desktop",
            auth_scope: &auth_scope,
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: "s1",
            target_instance_id: "i_p",
            target_pane_id: "w1:p1",
            target_address: "parent@w1:p1",
            target_display: "parent",
            subject: Some("admin task"),
        };
        let ask_p = NewAskParams {
            operation_id: "op_66666666666666666666666666666666",
            principal_id: "claude-desktop",
            canonical_args: b"m1",
            from_type: "management",
            from_id: "claude-desktop",
            from_connection_id: None,
            from_conversation_id: None,
            from_address: "claude-desktop",
            from_session_id: None,
            from_pane_id: None,
            to_instance_id: "i_p",
            to_session_id: "s1",
            to_pane_id: "w1:p1",
            to_address: "parent@w1:p1",
            subject: "admin task",
            subject_source: SubjectSource::Explicit,
            body: "do work",
            id_prefix: "mgr",
            now_ms: t0 + 9_000,
        };
        let mgmt_adm = store
            .admit_ask_with_queue(
                &ask_p,
                &mgmt_meta,
                || Ok([0x66; 16]),
                |id| {
                    Ok((
                        format!("[pat&mat ask {id}]"),
                        format!("[pat&mat ask {id}]\ndo work"),
                    ))
                },
            )
            .unwrap();
        let AskAdmission::Admitted { ask_id: mgmt_id } = mgmt_adm else {
            panic!("expected admitted mgmt ask");
        };
        let claimed = store
            .claim_next_delivery_batch("i_p", Some(&mgmt_id), t0 + 9_100)
            .unwrap();
        assert!(matches!(claimed, QueueBatchClaimResult::Claimed { .. }));
        // M1: Revoking claude-desktop while mgmt_id is `sending` reports it in `inflight_task_ids`!
        let rev = store
            .revoke_management_client_with_queue_coordinated(
                "claude-desktop",
                t0 + 9_200,
                || Ok(true),
                || {},
            )
            .unwrap();
        assert!(rev.inflight_task_ids.contains(&mgmt_id));
        // P4: Host rejects before delivery -> `defer_queue_batch_detailed` cancels revoked item
        //     cleanly instead of re-queueing!
        let defer_out = store
            .defer_queue_batch_detailed(
                &[mgmt_id.as_str()],
                true,
                DeliveryDeferReason::TargetBlocked,
                Some("agent_blocked"),
                Some("blocked"),
                false,
                t0 + 9_300,
            )
            .unwrap();
        assert_eq!(defer_out.cancelled_ids, vec![mgmt_id.clone()]);
        assert!(defer_out.requeued_ids.is_empty());
        let q_state: String = store
            .connection()
            .query_row(
                "SELECT state FROM delivery_queue WHERE message_id = ?1",
                params![mgmt_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(q_state, "cancelled");

        // 4b. P4 (deferred sub-agent turn release) + M2 (failure notification job):
        //     Queued parent ask has NO open managed_turn until claim; deferring an undelivered
        //     claim deletes that active turn and re-queues cleanly; subsequent send failure
        //     enqueues a durable `failure` notification job to parent `i_p`!
        let agent_meta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::Ask,
            origin_class: QueueOriginClass::Parent,
            from_type: "agent",
            from_id: "i_p",
            auth_scope: "agent_instance:i_p",
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: "s1",
            target_instance_id: "i_c",
            target_pane_id: "w1:p2",
            target_address: "child@w1:p2",
            target_display: "child",
            subject: Some("m2 failure"),
        };
        let ask_m2 = NewAskParams {
            operation_id: "op_77777777777777777777777777777777",
            principal_id: "i_p",
            canonical_args: b"m2",
            from_type: "agent",
            from_id: "i_p",
            from_connection_id: None,
            from_conversation_id: None,
            from_address: "parent@w1:p1",
            from_session_id: Some("s1"),
            from_pane_id: Some("w1:p1"),
            to_instance_id: "i_c",
            to_session_id: "s1",
            to_pane_id: "w1:p2",
            to_address: "child@w1:p2",
            subject: "m2 failure",
            subject_source: SubjectSource::Explicit,
            body: "do m2",
            id_prefix: "par",
            now_ms: t0 + 10_000,
        };
        let AskAdmission::Admitted { ask_id: m2_id } = store
            .admit_ask_with_queue(
                &ask_m2,
                &agent_meta,
                || Ok([0x77; 16]),
                |id| {
                    Ok((
                        format!("[pat&mat ask {id}]"),
                        format!("[pat&mat ask {id}]\ndo m2"),
                    ))
                },
            )
            .unwrap()
        else {
            panic!("expected admitted m2 ask");
        };
        // P4: queued parent ask has NO open managed_turn before claim!
        assert!(store.get_managed_turn_by_ask_id(&m2_id).unwrap().is_none());
        let first_claim_m2 = store
            .claim_next_delivery_batch("i_c", Some(&m2_id), t0 + 10_100)
            .unwrap();
        assert!(matches!(
            first_claim_m2,
            QueueBatchClaimResult::Claimed {
                opened_turn: Some(_),
                ..
            }
        ));
        // Host rejects before delivery -> active turn MUST be released & item re-queued!
        let defer_m2 = store
            .defer_queue_batch_detailed(
                &[m2_id.as_str()],
                true,
                DeliveryDeferReason::InputNotEmpty,
                Some("input_not_empty"),
                Some("draft present"),
                false,
                t0 + 10_150,
            )
            .unwrap();
        assert_eq!(defer_m2.requeued_ids, vec![m2_id.clone()]);
        assert!(defer_m2.cancelled_ids.is_empty());
        assert!(
            store.get_managed_turn_by_ask_id(&m2_id).unwrap().is_none(),
            "P4: undelivered deferred sub-agent turn must be deleted cleanly"
        );
        // Re-claim opens turn again, then delivery failure enqueues durable `failure` notification!
        let QueueBatchClaimResult::Claimed {
            items: m2_items,
            opened_turn: Some(_),
            ..
        } = store
            .claim_next_delivery_batch("i_c", Some(&m2_id), t0 + 10_180)
            .unwrap()
        else {
            panic!("expected re-claimed m2 ask with opened turn");
        };
        store
            .finish_queue_batch_failed(
                &m2_items,
                QueueItemState::Failed,
                ExecutionState::Unknown,
                Some("host_unavailable"),
                "simulated failure",
                &[r#"{"host_code":"host_unavailable"}"#.to_string()],
                &[None],
                false,
                t0 + 10_200,
            )
            .unwrap();
        let failure_jobs: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'failure' AND target_instance_id = 'i_p'",
                params![m2_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            failure_jobs, 1,
            "M2: failed agent delivery must enqueue a durable failure notification job"
        );
    }

    fn build_v6_base_db(db_path: &Path, t0: i64) -> Connection {
        let conn = Connection::open(db_path).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        for &(ver, sql) in MIGRATIONS.iter().filter(|(v, _)| *v <= 6) {
            conn.execute_batch(sql).unwrap();
            conn.execute_batch(&format!("PRAGMA user_version = {ver};"))
                .unwrap();
        }
        conn.execute(
            "INSERT INTO workspace_sessions(session_id, host, session_name, endpoint, host_generation, last_seen_at)
             VALUES('s1', 'herdr', 'default', 'default', 'gen1', ?1)",
            params![t0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO instances(instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at)
             VALUES('i_p', 's1', 'w1:p1', 'claude', 'agent_session', 'inc-p', 'parent', ?1, ?1),
                   ('i_c', 's1', 'w1:p2', 'codex', 'agent_session', 'inc-c', 'child', ?1, ?1),
                   ('i_c2', 's1', 'w1:p3', 'codex', 'agent_session', 'inc-c2', 'child2', ?1, ?1),
                   ('i_c3', 's1', 'w1:p4', 'codex', 'agent_session', 'inc-c3', 'child3', ?1, ?1),
                   ('i_c4', 's1', 'w1:p5', 'codex', 'agent_session', 'inc-c4', 'child4', ?1, ?1)",
            params![t0],
        )
        .unwrap();
        for (idx, cid) in ["i_c", "i_c2", "i_c3", "i_c4"].iter().enumerate() {
            let op_id = format!("op_spawn_v6_00000000000000000000000{idx}");
            conn.execute(
                "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, created_at, updated_at)
                 VALUES(?1, 'i_p', 'spawn', '00', 'completed', ?2, ?3, ?3)",
                params![op_id, cid, t0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO spawn_relations(child_instance_id, parent_instance_id, session_id, operation_id, created_tab_id, created_at, ended_at)
                 VALUES(?1, 'i_p', 's1', ?2, NULL, ?3, NULL)",
                params![cid, op_id, t0],
            )
            .unwrap();
        }
        conn
    }

    #[allow(clippy::too_many_arguments)]
    fn seed_v6_queued_turn_row(
        conn: &Connection,
        ask_id: &str,
        op_id: &str,
        child_id: &str,
        child_pane: &str,
        turn: i64,
        turn_state: &str,
        deliv_state: &str,
        dq_state: &str,
        dq_claim_state: &str,
        started_at: Option<i64>,
        origin_class: &str,
        t0: i64,
    ) {
        conn.execute(
            "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, created_at, updated_at)
             VALUES(?1, 'i_p', 'ask', '00', 'pending', ?2, ?3, ?3)",
            params![op_id, ask_id, t0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO asks(id, operation_id, from_type, from_id, from_address, from_session_id, from_pane_id, to_instance_id, to_session_id, to_pane_id, to_address, subject, subject_source, body, created_at, expires_at, execution, acceptance)
             VALUES(?1, ?2, 'agent', 'i_p', 'parent@w1:p1', 's1', 'w1:p1', ?3, 's1', ?4, 'child@pane', 'v6', 'explicit', 'hello', ?5, ?6, 'unknown', 'unverified')",
            params![ask_id, op_id, child_id, child_pane, t0, t0 + 90 * DAY_MS],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO deliveries(message_id, operation_id, message_kind, target_instance_id, state, started_at, finished_at)
             VALUES(?1, ?2, 'ask', ?3, ?4, ?5, NULL)",
            params![ask_id, op_id, child_id, deliv_state, started_at],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO delivery_queue(message_id, operation_id, message_kind, origin_class, from_type, from_id, auth_scope, target_host, target_session_id, target_instance_id, target_pane_id, target_address, target_display, input_marker, rendered_envelope, subject, state, claim_state, created_at, updated_at)
             VALUES(?1, ?2, 'ask', ?3, 'agent', 'i_p', 'agent_instance:i_p', 'herdr', 's1', ?4, ?5, 'child@pane', 'child', ?6, ?7, 'v6', ?8, ?9, ?10, ?10)",
            params![
                ask_id,
                op_id,
                origin_class,
                child_id,
                child_pane,
                format!("[pat&mat ask {ask_id}]"),
                format!("[pat&mat ask {ask_id}]\nhello"),
                dq_state,
                dq_claim_state,
                t0
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO managed_turns(ask_id, child_instance_id, parent_instance_id, turn, state, started_at, updated_at)
             VALUES(?1, ?2, 'i_p', ?3, ?4, ?5, ?5)",
            params![ask_id, child_id, turn, turn_state, t0],
        )
        .unwrap();
    }

    #[test]
    fn p4_upgrade_releases_proven_unsent_legacy_active_turn() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite3");
        let t0: i64 = 1_700_000_000_000;
        {
            let conn = build_v6_base_db(&db_path, t0);
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-unsent",
                "op_v6_unsent_00000000000000000001",
                "i_c",
                "w1:p2",
                1,
                "active",
                "queued",
                "queued",
                "unclaimed",
                None,
                "parent",
                t0,
            );
        }

        let mut store = Store::open(dir.path(), t0 + 1_000).unwrap();
        // Proven unsent legacy `queued + active` turn MUST be released so the queued ask can claim!
        assert!(
            store
                .get_managed_turn_by_ask_id("ask-v6-unsent")
                .unwrap()
                .is_none(),
            "P-A3.1: provably unsent legacy queued+active turn must be released on v6->v7 startup"
        );
        let q = store.get_queue_item("ask-v6-unsent").unwrap().unwrap();
        assert_eq!(q.state, QueueItemState::Queued);

        // Next claim opens exactly ONE valid managed turn!
        let claim = store
            .claim_next_delivery_batch("i_c", Some("ask-v6-unsent"), t0 + 2_000)
            .unwrap();
        assert!(matches!(
            claim,
            QueueBatchClaimResult::Claimed {
                opened_turn: Some(ref t),
                ..
            } if t.ask_id == "ask-v6-unsent" && t.turn == 1
        ));
        let fk_issues: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fk_issues, 0);
    }

    #[test]
    fn p4_upgrade_preserves_unknown_delivered_and_stopping_turns() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite3");
        let t0: i64 = 1_700_000_000_000;
        {
            let conn = build_v6_base_db(&db_path, t0);
            // i_c: `sending` -> recovers to `delivery_unknown`, turn MUST stay preserved!
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-sending",
                "op_v6_sending_0000000000000000001",
                "i_c",
                "w1:p2",
                1,
                "active",
                "sending",
                "sending",
                "claimed",
                Some(t0),
                "parent",
                t0,
            );
            // i_c2: `delivered` + `active`, turn MUST stay preserved!
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-deliv",
                "op_v6_deliv_000000000000000000001",
                "i_c2",
                "w1:p3",
                1,
                "active",
                "delivered",
                "delivered",
                "sent",
                Some(t0),
                "parent",
                t0,
            );
            // i_c3: `stopping`, turn MUST stay preserved!
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-stop",
                "op_v6_stop_0000000000000000000001",
                "i_c3",
                "w1:p4",
                1,
                "stopping",
                "queued",
                "queued",
                "unclaimed",
                None,
                "parent",
                t0,
            );
            // i_c4: `queued` + `active` BUT had `claim_state = 'uncertain_sent'` BEFORE recovery ->
            // MUST NOT be deleted even though queue recovery normalizes claim_state!
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-uncertain-claim",
                "op_v6_uncc_0000000000000000000001",
                "i_c4",
                "w1:p5",
                1,
                "active",
                "queued",
                "queued",
                "uncertain_sent",
                None,
                "parent",
                t0,
            );
        }

        let store = Store::open(dir.path(), t0 + 1_000).unwrap();
        assert!(
            store
                .get_managed_turn_by_ask_id("ask-v6-sending")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_managed_turn_by_ask_id("ask-v6-deliv")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_managed_turn_by_ask_id("ask-v6-stop")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_managed_turn_by_ask_id("ask-v6-uncertain-claim")
                .unwrap()
                .is_some(),
            "P-A3.1: pre-normalization uncertain_sent claim_state must NOT be deleted"
        );
    }

    #[test]
    fn p4_upgrade_preserves_reply_and_auto_result_evidence() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite3");
        let t0: i64 = 1_700_000_000_000;
        {
            let conn = build_v6_base_db(&db_path, t0);
            // i_c has a reply row!
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-replied",
                "op_v6_rep_00000000000000000000001",
                "i_c",
                "w1:p2",
                1,
                "active",
                "queued",
                "queued",
                "unclaimed",
                None,
                "parent",
                t0,
            );
            conn.execute(
                "INSERT INTO replies(ask_id, operation_id, by_instance_id, by_address, kind, body, saved_at)
                 VALUES('ask-v6-replied', 'op_v6_rep_00000000000000000000001', 'i_c', 'child@w1:p2', 'answer', 'done', ?1)",
                params![t0 + 5],
            )
            .unwrap();

            // i_c2 has a saved auto_result!
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-auto",
                "op_v6_auto_0000000000000000000001",
                "i_c2",
                "w1:p3",
                1,
                "active",
                "queued",
                "queued",
                "unclaimed",
                None,
                "parent",
                t0,
            );
            conn.execute(
                "INSERT INTO task_results_meta(ask_id, task_kind, result_mode, result_source, result_availability, parent_instance_id, auto_result_kind, auto_result_body, auto_result_saved_at, updated_at)
                 VALUES('ask-v6-auto', 'parent_child_ask', 'auto_result', 'auto_transcript', 'available', 'i_p', 'final_answer', 'auto-out', ?1, ?1)",
                params![t0 + 5],
            )
            .unwrap();

            // i_c3 has an external control operation (`steer`) referencing the ask!
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-steered",
                "op_v6_steer_ask_00000000000000001",
                "i_c3",
                "w1:p4",
                1,
                "active",
                "queued",
                "queued",
                "unclaimed",
                None,
                "parent",
                t0,
            );
            conn.execute(
                "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, created_at, updated_at)
                 VALUES('op_v6_steer_ctrl_0000000000000001', 'i_p', 'steer', '00', 'completed', 'ask-v6-steered', ?1, ?1)",
                params![t0 + 5],
            )
            .unwrap();
        }

        let store = Store::open(dir.path(), t0 + 1_000).unwrap();
        assert!(
            store
                .get_managed_turn_by_ask_id("ask-v6-replied")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_managed_turn_by_ask_id("ask-v6-auto")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_managed_turn_by_ask_id("ask-v6-steered")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn p4_upgrade_recovery_is_idempotent_and_preserves_fifo() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite3");
        let t0: i64 = 1_700_000_000_000;
        {
            let conn = build_v6_base_db(&db_path, t0);
            // Queue item 1: management ask ahead of parent ask 2 (with pre-allocated legacy active turn on ask 2).
            conn.execute(
                "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, created_at, updated_at)
                 VALUES('op_v6_mgmt_1_00000000000000000001', 'mgr:cli:1', 'send_message', '00', 'pending', 'mgr-v6-1', ?1, ?1)",
                params![t0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO asks(id, operation_id, from_type, from_id, from_address, from_session_id, from_pane_id, to_instance_id, to_session_id, to_pane_id, to_address, subject, subject_source, body, created_at, expires_at, execution, acceptance)
                 VALUES('mgr-v6-1', 'op_v6_mgmt_1_00000000000000000001', 'management', 'mgr:cli:1', 'mgr:cli:1', NULL, NULL, 'i_c', 's1', 'w1:p2', 'child@w1:p2', 'm1', 'explicit', 'mgmt first', ?1, ?2, 'unknown', 'unverified')",
                params![t0, t0 + 90 * DAY_MS],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO deliveries(message_id, operation_id, message_kind, target_instance_id, state, started_at, finished_at)
                 VALUES('mgr-v6-1', 'op_v6_mgmt_1_00000000000000000001', 'ask', 'i_c', 'queued', NULL, NULL)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO delivery_queue(message_id, operation_id, message_kind, origin_class, from_type, from_id, auth_scope, target_host, target_session_id, target_instance_id, target_pane_id, target_address, target_display, input_marker, rendered_envelope, subject, state, claim_state, created_at, updated_at)
                 VALUES('mgr-v6-1', 'op_v6_mgmt_1_00000000000000000001', 'send_message', 'management', 'management', 'mgr:cli:1', 'cli_session', 'herdr', 's1', 'i_c', 'w1:p2', 'child@w1:p2', 'child', '[pat&mat ask mgr-v6-1]', '[pat&mat ask mgr-v6-1]\nmgmt first', 'm1', 'queued', 'unclaimed', ?1, ?1)",
                params![t0],
            )
            .unwrap();
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-parent-2",
                "op_v6_par_2_000000000000000000001",
                "i_c",
                "w1:p2",
                1,
                "active",
                "queued",
                "queued",
                "unclaimed",
                None,
                "parent",
                t0 + 10,
            );
        }

        // Restart TWICE to verify recovery is idempotent!
        {
            let store1 = Store::open(dir.path(), t0 + 1_000).unwrap();
            assert!(
                store1
                    .get_managed_turn_by_ask_id("ask-v6-parent-2")
                    .unwrap()
                    .is_none()
            );
        }
        let mut store2 = Store::open(dir.path(), t0 + 2_000).unwrap();
        assert!(
            store2
                .get_managed_turn_by_ask_id("ask-v6-parent-2")
                .unwrap()
                .is_none()
        );

        // FIFO preserved: parent ask 2 MUST NOT jump ahead of management item 1!
        let parent_jump = store2
            .claim_next_delivery_batch("i_c", Some("ask-v6-parent-2"), t0 + 3_000)
            .unwrap();
        assert!(matches!(parent_jump, QueueBatchClaimResult::NotHead));

        // Management item 1 claims head and opens turn 1 cleanly.
        let head_claim = store2
            .claim_next_delivery_batch("i_c", None, t0 + 3_100)
            .unwrap();
        assert!(matches!(
            head_claim,
            QueueBatchClaimResult::Claimed {
                ref items,
                opened_turn: Some(ref t),
                ..
            } if items.len() == 1 && items[0].message_id == "mgr-v6-1" && t.turn == 1
        ));
    }

    #[test]
    fn p6_upgrade_preserves_historical_manual_abandonment() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite3");
        let t0: i64 = 1_700_000_000_000;
        {
            let conn = build_v6_base_db(&db_path, t0);
            conn.execute(
                "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, created_at, updated_at)
                 VALUES('op_v6_ab_000000000000000000000001', 'i_p', 'ask', '00', 'completed', 'ask-v6-abandoned', ?1, ?1)",
                params![t0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO asks(id, operation_id, from_type, from_id, from_address, from_session_id, from_pane_id, to_instance_id, to_session_id, to_pane_id, to_address, subject, subject_source, body, created_at, expires_at, execution, acceptance)
                 VALUES('ask-v6-abandoned', 'op_v6_ab_000000000000000000000001', 'agent', 'i_p', 'parent@w1:p1', 's1', 'w1:p1', 'i_c', 's1', 'w1:p2', 'child@w1:p2', 'abandoned', 'explicit', 'old', ?1, ?2, 'started', 'unverified')",
                params![t0, t0 + 90 * DAY_MS],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO managed_turns(ask_id, child_instance_id, parent_instance_id, turn, state, terminal_outcome, started_at, updated_at, closed_at)
                 VALUES('ask-v6-abandoned', 'i_c', 'i_p', 1, 'closed', 'abandoned', ?1, ?1, ?1)",
                params![t0],
            )
            .unwrap();
        }

        let mut store = Store::open(dir.path(), t0 + 1_000).unwrap();
        let turn = store
            .get_managed_turn_by_ask_id("ask-v6-abandoned")
            .unwrap()
            .unwrap();
        assert_eq!(turn.terminal_outcome, Some(ManagedTurnOutcome::Abandoned));
        // Late reply to historically manually abandoned turn MUST still be rejected!
        let child_inst = store.get_instance("i_c").unwrap().unwrap();
        let err = store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_v6_ab_rep_00000000000000000001",
                ask_id: "ask-v6-abandoned",
                canonical_args: b"{}",
                caller_inst: &child_inst,
                caller_by_address: "child@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "late reply must not reopen manual abandon",
                now_ms: t0 + 2_000,
            })
            .expect_err("historical manual abandoned turn must keep rejecting late reply");
        assert_eq!(err.code, ErrorCode::OperationConflict);
    }

    #[test]
    fn batch1_s1_p_m2_close_reason_self_guard_send_message_and_close_precedence() {
        let dir = TempDir::new().unwrap();
        let t0: i64 = 1_700_000_000_000;
        let mut store = Store::open(dir.path(), t0).unwrap();
        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "default", "default", "gen1", t0, || {
                [0xA1; 16]
            })
            .unwrap();
        let sender = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &Incarnation {
                    kind: "agent_session".into(),
                    value: "s-sender".into(),
                    source: "herdr".into(),
                },
                Some("sender"),
                t0,
                || [0xA2; 16],
            )
            .unwrap();
        let target_empty = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "agent_session".into(),
                    value: "s-empty".into(),
                    source: "herdr".into(),
                },
                Some("t-empty"),
                t0,
                || [0xA3; 16],
            )
            .unwrap();
        let target_long = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "codex",
                &Incarnation {
                    kind: "agent_session".into(),
                    value: "s-long".into(),
                    source: "herdr".into(),
                },
                Some("t-long"),
                t0,
                || [0xA4; 16],
            )
            .unwrap();
        let target_fail = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p4",
                "codex",
                &Incarnation {
                    kind: "agent_session".into(),
                    value: "s-fail".into(),
                    source: "herdr".into(),
                },
                Some("t-fail"),
                t0,
                || [0xA5; 16],
            )
            .unwrap();
        let target_close = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p5",
                "codex",
                &Incarnation {
                    kind: "agent_session".into(),
                    value: "s-close".into(),
                    source: "herdr".into(),
                },
                Some("t-close"),
                t0,
                || [0xA6; 16],
            )
            .unwrap();

        let seed_ask_queue = |store: &mut Store,
                              msg_id: &str,
                              op_id: &str,
                              kind: &str,
                              from_id: &str,
                              to_inst: &InstanceRecord| {
            store
                .connection()
                .execute(
                    "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, created_at, updated_at)
                     VALUES(?1, ?2, 'ask', '00', 'pending', ?3, ?4, ?4)",
                    params![op_id, from_id, msg_id, t0],
                )
                .unwrap();
            store
                .connection()
                .execute(
                    "INSERT INTO asks(id, operation_id, from_type, from_id, from_address, from_session_id, from_pane_id, to_instance_id, to_session_id, to_pane_id, to_address, subject, subject_source, body, created_at, expires_at, execution, acceptance)
                     VALUES(?1, ?2, 'agent', ?3, 'sender@w1:p1', ?4, 'w1:p1', ?5, ?4, ?6, 'target@pane', 'subj', 'explicit', 'body', ?7, ?8, 'unknown', 'unverified')",
                    params![msg_id, op_id, from_id, sess.session_id, to_inst.instance_id, to_inst.pane_id, t0, t0 + 90 * DAY_MS],
                )
                .unwrap();
            store
                .connection()
                .execute(
                    "INSERT INTO deliveries(message_id, operation_id, message_kind, target_instance_id, state, started_at, finished_at)
                     VALUES(?1, ?2, 'ask', ?3, 'queued', NULL, NULL)",
                    params![msg_id, op_id, to_inst.instance_id],
                )
                .unwrap();
            store
                .connection()
                .execute(
                    "INSERT INTO delivery_queue(message_id, operation_id, message_kind, origin_class, from_type, from_id, auth_scope, target_host, target_session_id, target_instance_id, target_pane_id, target_address, target_display, input_marker, rendered_envelope, subject, state, claim_state, created_at, updated_at)
                     VALUES(?1, ?2, ?3, 'peer', 'agent', ?4, 'agent_instance:a', 'herdr', ?5, ?6, ?7, 'target@pane', 'target', '[m]', 'env', 'subj', 'queued', 'unclaimed', ?8, ?8)",
                    params![msg_id, op_id, kind, from_id, sess.session_id, to_inst.instance_id, to_inst.pane_id, t0],
                )
                .unwrap();
        };

        // 1. Empty reason_code + send_message + self-sent item on target_empty.
        seed_ask_queue(
            &mut store,
            "b1-sendmsg-empty",
            "op_b1_00000000000000000000000001",
            "send_message",
            &sender.instance_id,
            &target_empty,
        );
        seed_ask_queue(
            &mut store,
            "b1-self-empty",
            "op_b1_00000000000000000000000002",
            "ask",
            &target_empty.instance_id,
            &target_empty,
        );
        let out_empty = store
            .end_target_and_terminate_queue_detailed(&target_empty.instance_id, "", t0 + 10)
            .unwrap();
        assert_eq!(
            out_empty.notification_target_ids,
            vec![sender.instance_id.clone()]
        );
        let job_empty = store
            .get_notification_job(&NotificationJobCasKey::new(
                "b1-sendmsg-empty",
                NotificationKind::TargetClosed,
                0,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(job_empty.close_reason.as_deref(), Some("target_closed"));
        let p_empty: serde_json::Value =
            serde_json::from_str(job_empty.payload_json.as_deref().unwrap()).unwrap();
        assert_eq!(p_empty["affected_kind"], "queued_send_message");
        assert!(
            store
                .get_notification_job(&NotificationJobCasKey::new(
                    "b1-self-empty",
                    NotificationKind::TargetClosed,
                    0,
                ))
                .unwrap()
                .is_none(),
            "self-sent queued item must not enqueue target_closed notification"
        );

        // 2. 300B reason_code on end_target_and_terminate_queue_detailed.
        seed_ask_queue(
            &mut store,
            "b1-long-reason",
            "op_b1_00000000000000000000000003",
            "ask",
            &sender.instance_id,
            &target_long,
        );
        let long_reason = "r".repeat(300);
        store
            .end_target_and_terminate_queue_detailed(
                &target_long.instance_id,
                &long_reason,
                t0 + 20,
            )
            .unwrap();
        let job_long = store
            .get_notification_job(&NotificationJobCasKey::new(
                "b1-long-reason",
                NotificationKind::TargetClosed,
                0,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(job_long.close_reason.as_deref().unwrap().len(), 128);

        // 3. Empty/300B host_code, send_message affected_kind, and self-sent filter on finish_queue_batch_failed.
        seed_ask_queue(
            &mut store,
            "b1-fail-sendmsg",
            "op_b1_00000000000000000000000004",
            "send_message",
            &sender.instance_id,
            &target_fail,
        );
        seed_ask_queue(
            &mut store,
            "b1-fail-self",
            "op_b1_00000000000000000000000005",
            "ask",
            &target_fail.instance_id,
            &target_fail,
        );
        let fail_item = store.get_queue_item("b1-fail-sendmsg").unwrap().unwrap();
        let self_fail_item = store.get_queue_item("b1-fail-self").unwrap().unwrap();
        store
            .finish_queue_batch_failed(
                &[fail_item, self_fail_item],
                QueueItemState::EndedTargetGone,
                ExecutionState::Unknown,
                Some(&long_reason),
                "target gone",
                &[
                    r#"{"receipt":false}"#.to_string(),
                    r#"{"receipt":false}"#.to_string(),
                ],
                &[None, None],
                false,
                t0 + 30,
            )
            .unwrap();
        let job_fail = store
            .get_notification_job(&NotificationJobCasKey::new(
                "b1-fail-sendmsg",
                NotificationKind::TargetClosed,
                0,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(job_fail.close_reason.as_deref().unwrap().len(), 128);
        let p_fail: serde_json::Value =
            serde_json::from_str(job_fail.payload_json.as_deref().unwrap()).unwrap();
        assert_eq!(p_fail["affected_kind"], "queued_send_message");
        assert!(
            store
                .get_notification_job(&NotificationJobCasKey::new(
                    "b1-fail-self",
                    NotificationKind::TargetClosed,
                    0,
                ))
                .unwrap()
                .is_none(),
            "self-sent item in finish_queue_batch_failed must not enqueue notification"
        );

        // 4. finalize_closed_instance_atomic strict Step 8 precedence:
        //    `delivery_unknown` > `managed_turn` > `open_ask` > `queued_*`.
        //    In particular, a `managed_turn` that also has a `queued` row MUST NOT be masked by
        //    Step 6 `queued_*` before Step 8 runs.
        seed_ask_queue(
            &mut store,
            "b1-close-unk",
            "op_b1_00000000000000000000000009",
            "ask",
            &sender.instance_id,
            &target_close,
        );
        seed_ask_queue(
            &mut store,
            "b1-close-turn",
            "op_b1_00000000000000000000000006",
            "ask",
            &sender.instance_id,
            &target_close,
        );
        seed_ask_queue(
            &mut store,
            "b1-close-open",
            "op_b1_00000000000000000000000007",
            "ask",
            &sender.instance_id,
            &target_close,
        );
        seed_ask_queue(
            &mut store,
            "b1-close-qonly",
            "op_b1_00000000000000000000000008",
            "send_message",
            &sender.instance_id,
            &target_close,
        );
        store
            .connection()
            .execute(
                "UPDATE delivery_queue SET state = 'delivery_unknown', claim_state = 'uncertain_sent' WHERE message_id = 'b1-close-unk'",
                [],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO managed_turns(ask_id, child_instance_id, parent_instance_id, turn, state, started_at, updated_at)
                 VALUES('b1-close-turn', ?1, ?2, 1, 'active', ?3, ?3)",
                params![target_close.instance_id, sender.instance_id, t0],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE deliveries SET state = 'delivered', started_at = ?1, finished_at = ?1 WHERE message_id = 'b1-close-open'",
                params![t0],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE delivery_queue SET state = 'delivered', claim_state = 'sent' WHERE message_id = 'b1-close-open'",
                [],
            )
            .unwrap();
        let term = store
            .finalize_closed_instance_atomic(&target_close.instance_id, "", t0 + 40)
            .unwrap();
        assert_eq!(term.notification_jobs.len(), 4);
        let j_unk = store
            .get_notification_job(&NotificationJobCasKey::new(
                "b1-close-unk",
                NotificationKind::TargetClosed,
                0,
            ))
            .unwrap()
            .unwrap();
        let p_unk: serde_json::Value =
            serde_json::from_str(j_unk.payload_json.as_deref().unwrap()).unwrap();
        assert_eq!(p_unk["affected_kind"], "delivery_unknown");

        let j_turn = store
            .get_notification_job(&NotificationJobCasKey::new(
                "b1-close-turn",
                NotificationKind::TargetClosed,
                0,
            ))
            .unwrap()
            .unwrap();
        let p_turn: serde_json::Value =
            serde_json::from_str(j_turn.payload_json.as_deref().unwrap()).unwrap();
        assert_eq!(p_turn["affected_kind"], "managed_turn");

        let j_open = store
            .get_notification_job(&NotificationJobCasKey::new(
                "b1-close-open",
                NotificationKind::TargetClosed,
                0,
            ))
            .unwrap()
            .unwrap();
        let p_open: serde_json::Value =
            serde_json::from_str(j_open.payload_json.as_deref().unwrap()).unwrap();
        assert_eq!(p_open["affected_kind"], "open_ask");

        let j_qonly = store
            .get_notification_job(&NotificationJobCasKey::new(
                "b1-close-qonly",
                NotificationKind::TargetClosed,
                0,
            ))
            .unwrap()
            .unwrap();
        let p_qonly: serde_json::Value =
            serde_json::from_str(j_qonly.payload_json.as_deref().unwrap()).unwrap();
        assert_eq!(p_qonly["affected_kind"], "queued_send_message");
    }

    #[test]
    fn batch1_p_w4_v6_confirmed_not_sent_with_claimed_at_releases_and_v7_defer_clears_claimed_at() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite3");
        let t0: i64 = 1_700_000_000_000;
        {
            let conn = build_v6_base_db(&db_path, t0);
            seed_v6_queued_turn_row(
                &conn,
                "ask-v6-deferred",
                "op_v6_def_0000000000000000000001",
                "i_c",
                "w1:p2",
                1,
                "active",
                "queued",
                "queued",
                "confirmed_not_sent",
                None,
                "parent",
                t0,
            );
            // Legacy v6 `defer_queue_batch_detailed` left `claimed_at` non-null!
            conn.execute(
                "UPDATE delivery_queue SET claimed_at = ?1 WHERE message_id = 'ask-v6-deferred'",
                params![t0 + 5],
            )
            .unwrap();
        }

        let mut store = Store::open(dir.path(), t0 + 1_000).unwrap();
        assert!(
            store
                .get_managed_turn_by_ask_id("ask-v6-deferred")
                .unwrap()
                .is_none(),
            "P-W4: v6 confirmed_not_sent row with non-null claimed_at must release legacy active turn on v7 startup"
        );
        let claim = store
            .claim_next_delivery_batch("i_c", Some("ask-v6-deferred"), t0 + 2_000)
            .unwrap();
        assert!(matches!(
            claim,
            QueueBatchClaimResult::Claimed {
                opened_turn: Some(ref t),
                ..
            } if t.ask_id == "ask-v6-deferred" && t.turn == 1
        ));
        // Deferring from `sending` on v7 MUST clear `claimed_at` back to NULL!
        let def = store
            .defer_queue_batch_detailed(
                &["ask-v6-deferred"],
                true,
                DeliveryDeferReason::TargetWorking,
                Some("target_working"),
                Some("busy"),
                false,
                t0 + 2_500,
            )
            .unwrap();
        assert_eq!(def.requeued_ids, vec!["ask-v6-deferred".to_string()]);
        let q = store.get_queue_item("ask-v6-deferred").unwrap().unwrap();
        assert_eq!(q.state, QueueItemState::Queued);
        assert_eq!(
            q.claim_state,
            patmat_core::queue::SendClaimState::ConfirmedNotSent
        );
        assert_eq!(
            q.claimed_at, None,
            "P-W4: defer_queue_batch_detailed(from_sending=true) must clear claimed_at to NULL"
        );
    }
}
