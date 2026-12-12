//! SQLite WAL persistence, forward-only migrations, online backups, session/instance
//! reconciliation, durable operation admission and retention cleanup (rulings Q8–Q11).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::ids::{IdKind, format_id};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior, backup::Backup, params,
};
use sha2::{Digest, Sha256};

/// Current schema `PRAGMA user_version` supported by this build.
pub const SCHEMA_VERSION: i64 = 1;

const MIGRATIONS: &[(i64, &str)] = &[(1, include_str!("migrations/0001_initial.sql"))];

const DAY_MS: i64 = 86_400_000;
/// Retention windows (rulings Q10).
pub const RETENTION_NOTICE_MS: i64 = 7 * DAY_MS;
pub const RETENTION_TOMBSTONE_MS: i64 = 7 * DAY_MS;
pub const RETENTION_ENDED_INSTANCE_MS: i64 = 30 * DAY_MS;
pub const RETENTION_ANSWERED_MS: i64 = 30 * DAY_MS;
pub const RETENTION_OPEN_MS: i64 = 90 * DAY_MS;
pub const MAX_MIGRATION_BACKUPS: usize = 2;
pub const RETENTION_BACKUP_MS: i64 = 7 * DAY_MS;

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

/// Summary returned by [`Store::run_cleanup`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanupReport {
    pub expired_notices: usize,
    pub expired_tombstones: usize,
    pub expired_instances: usize,
    pub expired_operations: usize,
    pub pruned_backups: usize,
}

/// Dedicated SQLite database handle owned by the daemon's serialized writer.
pub struct Store {
    conn: Connection,
    db_path: PathBuf,
    backup_dir: PathBuf,
    schema_version: i64,
}

impl Store {
    /// Open or initialize `state.sqlite3`, verify schema version, create an online backup when
    /// upgrading an existing database, apply pending migrations transactionally, and run
    /// `foreign_key_check` + `quick_check` (rulings Q8, Q9).
    pub fn open(state_dir: &Path, now_ms: i64) -> Result<Self, PatmatError> {
        let db_path = state_dir.join("state.sqlite3");
        let backup_dir = state_dir.join("backups");

        // Reject symlinked database path before SQLite touches it (rulings Q6).
        if let Ok(meta) = fs::symlink_metadata(&db_path) {
            if meta.file_type().is_symlink() {
                return Err(PatmatError::new(
                    ErrorCode::StoreCorrupt,
                    format!("refusing symlinked database path {}", db_path.display()),
                )
                .with_stage("store"));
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

        apply_pragmas(&conn)?;

        let current_version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreCorrupt,
                    format!("cannot read user_version: {e}"),
                )
            })?;

        if current_version > SCHEMA_VERSION {
            return Err(PatmatError::new(
                ErrorCode::SchemaTooNew,
                format!(
                    "database schema version {current_version} is newer than supported version {SCHEMA_VERSION}"
                ),
            )
            .with_stage("store")
            .with_next_step("Upgrade patmat to a version supporting this database schema."));
        }

        // If upgrading an existing database (version > 0 and < SCHEMA_VERSION), back up online first.
        if current_version > 0 && current_version < SCHEMA_VERSION {
            fs::create_dir_all(&backup_dir).map_err(|e| {
                store_err(
                    ErrorCode::SchemaBackupFailed,
                    format!("failed to create backup dir {}: {e}", backup_dir.display()),
                )
            })?;
            let _ = fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o700));
            let backup_path = backup_dir.join(format!("state-v{current_version}-{now_ms}.sqlite3"));
            create_online_backup(&conn, &backup_path)?;
        }

        for &(version, sql) in MIGRATIONS {
            if version <= current_version {
                continue;
            }
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| {
                    store_err(
                        ErrorCode::SchemaMigrationFailed,
                        format!("cannot start migration v{version}: {e}"),
                    )
                })?;
            tx.execute_batch(sql).map_err(|e| {
                store_err(
                    ErrorCode::SchemaMigrationFailed,
                    format!("migration v{version} failed: {e}"),
                )
            })?;
            tx.pragma_update(None, "user_version", version)
                .map_err(|e| {
                    store_err(
                        ErrorCode::SchemaMigrationFailed,
                        format!("failed to set user_version={version}: {e}"),
                    )
                })?;
            tx.commit().map_err(|e| {
                store_err(
                    ErrorCode::SchemaMigrationFailed,
                    format!("migration v{version} commit failed: {e}"),
                )
            })?;
        }

        // Integrity checks before opening the listener (rulings Q9 step 7).
        run_integrity_checks(&conn)?;
        tighten_sidecars(&db_path);

        let mut store = Store {
            conn,
            db_path,
            backup_dir,
            schema_version: SCHEMA_VERSION,
        };
        store.recover_interrupted_on_startup(now_ms)?;
        Ok(store)
    }

    pub fn schema_version(&self) -> i64 {
        self.schema_version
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

    /// Mark incomplete Phase 1 deliveries/notifications interrupted by a prior daemon crash
    /// without resending automatically (rulings Q8, Q18).
    fn recover_interrupted_on_startup(&mut self, now_ms: i64) -> Result<(), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("startup recovery tx: {e}")))?;
        tx.execute(
            "UPDATE deliveries SET state = 'failed', host_code = 'interrupted_before_send', finished_at = ?1 WHERE state = 'queued'",
            params![now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("recover queued deliveries: {e}")))?;
        tx.execute(
            "UPDATE deliveries SET state = 'unknown', host_code = 'interrupted_during_send', finished_at = ?1 WHERE state = 'sending'",
            params![now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("recover sending deliveries: {e}")))?;
        tx.execute(
            "UPDATE notifications SET state = 'unknown', finished_at = ?1, error_code = 'interrupted_during_notify' WHERE state = 'claimed'",
            params![now_ms],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("recover claimed notifications: {e}")))?;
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

    /// Reconcile a live agent instance in `session_id` at `pane_id` (rulings Q11).
    ///
    /// - Same `(kind, incarnation_kind, incarnation_value)` preserves `instance_id` even if
    ///   `current_name` changed (rename continuity).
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

        let record = match existing {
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
                }
            }
            Some((old_id, _, _, _, _)) => {
                tx.execute(
                    "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                    params![now_ms, old_id],
                )
                .map_err(|e| {
                    store_err(ErrorCode::StoreFailure, format!("end old instance: {e}"))
                })?;
                let id = format_id(IdKind::Instance, new_random());
                tx.execute(
                    "INSERT INTO instances (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
                    params![id, session_id, pane_id, kind, incarnation.kind, incarnation.value, current_name, now_ms, now_ms],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert replacement instance: {e}")))?;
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
                }
            }
            None => {
                let id = format_id(IdKind::Instance, new_random());
                tx.execute(
                    "INSERT INTO instances (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
                    params![id, session_id, pane_id, kind, incarnation.kind, incarnation.value, current_name, now_ms, now_ms],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("insert instance: {e}")))?;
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
                }
            }
        };

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit instance: {e}")))?;
        Ok(record)
    }

    /// Mark any live instances in `session_id` whose `pane_id` is not in `live_panes` as ended
    /// (rulings Q11: disappearance invalidates the old instance so reappearance gets a new ID).
    pub fn mark_missing_instances_ended(
        &mut self,
        session_id: &str,
        live_panes: &[&str],
        now_ms: i64,
    ) -> Result<usize, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end missing tx: {e}")))?;

        let current_live: Vec<(String, String)> = {
            let mut stmt = tx
                .prepare("SELECT instance_id, pane_id FROM instances WHERE session_id = ?1 AND ended_at IS NULL")
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("select live instances: {e}")))?;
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
        for (instance_id, pane_id) in current_live {
            if !live_panes.iter().any(|&p| p == pane_id) {
                tx.execute(
                    "UPDATE instances SET ended_at = ?1 WHERE instance_id = ?2",
                    params![now_ms, instance_id],
                )
                .map_err(|e| store_err(ErrorCode::StoreFailure, format!("mark ended: {e}")))?;
                ended += 1;
            }
        }

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("commit end missing: {e}")))?;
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
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("commit_spawn_child tx: {e}"),
                )
            })?;

        // End any stale live instance previously recorded at `(session_id, child_pane_id)`.
        tx.execute(
            "UPDATE instances SET ended_at = ?1 WHERE session_id = ?2 AND pane_id = ?3 AND ended_at IS NULL",
            params![now_ms, session_id, child_pane_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end stale child pane instance: {e}")))?;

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

        let outcome_json = build_outcome_json(&child_instance_id);
        tx.execute(
            "UPDATE operations SET state = 'completed', outcome_json = ?1, updated_at = ?2 WHERE operation_id = ?3",
            params![outcome_json, now_ms, operation_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("complete spawn operation: {e}")))?;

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

    /// Mark an authoritative parent-child relation and its child instance ended after confirmed
    /// host termination, and complete the `dismiss` operation atomically (rulings Q24 step 8).
    pub fn end_spawn_relation(
        &mut self,
        child_instance_id: &str,
        dismiss_operation_id: &str,
        outcome_json: &str,
        now_ms: i64,
    ) -> Result<(), PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("end_spawn_relation tx: {e}"),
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

        tx.execute(
            "UPDATE operations SET state = 'completed', outcome_json = ?1, updated_at = ?2 WHERE operation_id = ?3",
            params![outcome_json, now_ms, dismiss_operation_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("complete dismiss operation: {e}")))?;

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("end_spawn_relation commit: {e}"),
            )
        })?;
        Ok(())
    }

    /// Run retention cleanup per rulings Q10. Preserves rows referenced by foreign keys.
    pub fn run_cleanup(&mut self, now_ms: i64) -> Result<CleanupReport, PatmatError> {
        let mut report = CleanupReport::default();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup tx: {e}")))?;

        let tombstone_cutoff = now_ms - RETENTION_TOMBSTONE_MS;
        report.expired_tombstones = tx
            .execute(
                "DELETE FROM expired_tombstones WHERE expired_at <= ?1",
                params![tombstone_cutoff],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup tombstones: {e}")))?;

        report.expired_notices = tx
            .execute(
                "DELETE FROM notices WHERE expires_at <= ?1",
                params![now_ms],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup notices: {e}")))?;

        let inst_cutoff = now_ms - RETENTION_ENDED_INSTANCE_MS;
        report.expired_instances = tx
            .execute(
                "DELETE FROM instances
                 WHERE ended_at IS NOT NULL AND ended_at <= ?1
                   AND instance_id NOT IN (SELECT to_instance_id FROM asks)
                   AND instance_id NOT IN (SELECT target_instance_id FROM deliveries)
                   AND instance_id NOT IN (SELECT by_instance_id FROM replies)
                   AND instance_id NOT IN (SELECT target_instance_id FROM notifications WHERE target_instance_id IS NOT NULL)
                   AND instance_id NOT IN (SELECT from_instance_id FROM notices)
                   AND instance_id NOT IN (SELECT to_instance_id FROM notices)
                   AND instance_id NOT IN (SELECT child_instance_id FROM spawn_relations)
                   AND instance_id NOT IN (SELECT parent_instance_id FROM spawn_relations)",
                params![inst_cutoff],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup instances: {e}")))?;

        let op_cutoff = now_ms - RETENTION_NOTICE_MS;
        report.expired_operations = tx
            .execute(
                "DELETE FROM operations
                 WHERE updated_at <= ?1
                   AND operation_id NOT IN (SELECT operation_id FROM asks)
                   AND operation_id NOT IN (SELECT operation_id FROM deliveries)
                   AND operation_id NOT IN (SELECT operation_id FROM replies)
                   AND operation_id NOT IN (SELECT operation_id FROM notices)
                   AND operation_id NOT IN (SELECT operation_id FROM spawn_relations)",
                params![op_cutoff],
            )
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup operations: {e}")))?;

        tx.commit()
            .map_err(|e| store_err(ErrorCode::StoreFailure, format!("cleanup commit: {e}")))?;

        report.pruned_backups = prune_backups(&self.backup_dir, now_ms);
        Ok(report)
    }
}

/// Create a consistent SQLite online backup (including committed WAL contents) with mode `0600`.
pub fn create_online_backup(src: &Connection, dest_path: &Path) -> Result<(), PatmatError> {
    if let Ok(meta) = fs::symlink_metadata(dest_path) {
        if meta.file_type().is_symlink() {
            return Err(store_err(
                ErrorCode::SchemaBackupFailed,
                format!("refusing symlinked backup path {}", dest_path.display()),
            ));
        }
    }
    let mut dst = Connection::open(dest_path).map_err(|e| {
        store_err(
            ErrorCode::SchemaBackupFailed,
            format!("cannot create backup {}: {e}", dest_path.display()),
        )
    })?;
    set_private_mode(dest_path);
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
    set_private_mode(dest_path);
    Ok(())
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
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

fn tighten_sidecars(db_path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = db_path.as_os_str().to_os_string();
        p.push(suffix);
        let path = PathBuf::from(p);
        if path.exists() {
            set_private_mode(&path);
        }
    }
}

fn prune_backups(backup_dir: &Path, now_ms: i64) -> usize {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return 0;
    };
    let mut files: Vec<(i64, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let path = e.path();
            let name = path.file_name()?.to_str()?;
            if !name.starts_with("state-v") || !name.ends_with(".sqlite3") {
                return None;
            }
            let ts = name
                .trim_end_matches(".sqlite3")
                .rsplit('-')
                .next()?
                .parse::<i64>()
                .ok()?;
            Some((ts, path))
        })
        .collect();
    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut removed = 0usize;
    for (idx, (ts, path)) in files.into_iter().enumerate() {
        let too_many = idx >= MAX_MIGRATION_BACKUPS;
        let too_old = now_ms - ts > RETENTION_BACKUP_MS;
        if (too_many || too_old) && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    patmat_core::ids::hex(&digest)
}

fn store_err(code: ErrorCode, msg: impl Into<String>) -> PatmatError {
    PatmatError::new(code, msg).with_stage("store")
}

#[cfg(test)]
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
}
