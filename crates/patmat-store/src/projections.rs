//! Monotonic compact card projection persistence in SQLite (`card_projections`, Phase 2 Issue #28).
//!
//! Hard invariants:
//! - Reuses the `card_projections` table from `0002_phase2.sql` without modifying migrations.
//! - Stores strictly compact metadata `(instance_id, turn, revision, label, updated_at)`.
//! - Every `label` is validated through `patmat_core::projection::validate_projection_label` BEFORE
//!   SQL execution so raw or redacted screen excerpts can NEVER enter SQLite, WAL, or backups.
//! - Enforces monotonic `(turn, revision, updated_at)` per `instance_id` inside `BEGIN IMMEDIATE`
//!   transactions to prevent delayed out-of-order overwrites and terminal-reuse residue.

use std::collections::HashMap;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::projection::validate_projection_label;
use rusqlite::{OptionalExtension, Row, TransactionBehavior, params};

use crate::{Store, store_err};

/// One persisted row from `card_projections`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardProjectionRecord {
    pub instance_id: String,
    pub turn: i64,
    pub revision: i64,
    pub label: Option<String>,
    pub updated_at: i64,
}

/// Outcome of a monotonic `card_projections` update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectionUpdateOutcome {
    /// Stored row was created or advanced to a strictly newer `(turn, revision)`.
    Updated(CardProjectionRecord),
    /// Stored row already carried the exact same `(turn, label)`; revision unchanged.
    Unchanged(CardProjectionRecord),
    /// Incoming update was stale / out-of-order relative to the stored `(turn, revision, updated_at)`.
    StaleIgnored { current: CardProjectionRecord },
}

impl ProjectionUpdateOutcome {
    pub fn record(&self) -> &CardProjectionRecord {
        match self {
            ProjectionUpdateOutcome::Updated(r)
            | ProjectionUpdateOutcome::Unchanged(r)
            | ProjectionUpdateOutcome::StaleIgnored { current: r } => r,
        }
    }
}

fn decode_projection_row(row: &Row<'_>) -> rusqlite::Result<CardProjectionRecord> {
    Ok(CardProjectionRecord {
        instance_id: row.get(0)?,
        turn: row.get(1)?,
        revision: row.get(2)?,
        label: row.get(3)?,
        updated_at: row.get(4)?,
    })
}

impl Store {
    /// Read-only lookup of one instance's persisted compact progress projection.
    pub fn get_card_projection(
        &self,
        instance_id: &str,
    ) -> Result<Option<CardProjectionRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT instance_id, turn, revision, label, updated_at
                 FROM card_projections
                 WHERE instance_id = ?1",
                params![instance_id],
                decode_projection_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("get_card_projection {instance_id}: {e}"),
                )
            })
    }

    /// Read-only batch lookup of compact progress projections for all live instances in `session_id`.
    pub fn list_live_card_projections_in_session(
        &self,
        session_id: &str,
    ) -> Result<HashMap<String, CardProjectionRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(HashMap::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT cp.instance_id, cp.turn, cp.revision, cp.label, cp.updated_at
                 FROM card_projections cp
                 INNER JOIN instances i ON i.instance_id = cp.instance_id
                 WHERE i.session_id = ?1 AND i.ended_at IS NULL",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare list_live_card_projections_in_session: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![session_id], decode_projection_row)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query list_live_card_projections_in_session: {e}"),
                )
            })?;
        let mut out = HashMap::new();
        for row_res in rows {
            let rec = row_res.map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("decode list_live_card_projections_in_session: {e}"),
                )
            })?;
            out.insert(rec.instance_id.clone(), rec);
        }
        Ok(out)
    }

    /// Atomically advance `card_projections` for a live `instance_id` using daemon-assigned
    /// monotonic revisions:
    /// - Rejects any non-allowlisted `label` BEFORE starting SQL (zero screen persistence).
    /// - Rejects ended/missing instances (`StaleInstance` / `UnknownId`) to prevent residue writes.
    /// - Rejects backwards `turn < existing.turn` as `StaleIgnored`.
    /// - Returns `Unchanged` when `(turn, label)` already match the persisted row.
    /// - Otherwise bumps `revision = existing.revision + 1` and `updated_at = now_ms.max(existing.updated_at)`.
    pub fn advance_card_projection(
        &mut self,
        instance_id: &str,
        turn: i64,
        label: Option<&str>,
        now_ms: i64,
    ) -> Result<ProjectionUpdateOutcome, PatmatError> {
        self.advance_card_projection_with_refresh(instance_id, turn, label, now_ms, None)
    }

    /// Like [`Store::advance_card_projection`], with an optional `refresh_after_ms` heartbeat
    /// threshold for live open/blocked turns: when `(turn, label)` match the persisted row AND
    /// `now_ms - existing.updated_at >= refresh_after_ms`, bumps `revision` and renews
    /// `updated_at = now_ms` so long-running sub-agent progress never silently expires past
    /// `DOING_TTL_MS` on `hc` / `mods/patmat/main.js`.
    pub fn advance_card_projection_with_refresh(
        &mut self,
        instance_id: &str,
        turn: i64,
        label: Option<&str>,
        now_ms: i64,
        refresh_after_ms: Option<i64>,
    ) -> Result<ProjectionUpdateOutcome, PatmatError> {
        if self.schema_version < 2 {
            return Err(PatmatError::new(
                ErrorCode::SchemaTooNew,
                "card_projections requires schema v2",
            )
            .with_stage("store"));
        }
        if turn < 0 {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("card_projections.turn must be >= 0 (got {turn})"),
            )
            .with_stage("store"));
        }
        let normalized_label = label.filter(|s| !s.is_empty());
        if let Some(lbl) = normalized_label {
            validate_projection_label(lbl)?;
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("begin advance_card_projection: {e}"),
                )
            })?;

        let inst_ended: Option<Option<i64>> = tx
            .query_row(
                "SELECT ended_at FROM instances WHERE instance_id = ?1",
                params![instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check instance in advance_card_projection: {e}"),
                )
            })?;
        match inst_ended {
            None => {
                return Err(PatmatError::new(
                    ErrorCode::UnknownId,
                    format!("cannot project progress for unknown instance {instance_id}"),
                )
                .with_stage("store"));
            }
            Some(Some(_)) => {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!("cannot project progress for ended instance {instance_id}"),
                )
                .with_stage("store"));
            }
            Some(None) => {}
        }

        let existing = tx
            .query_row(
                "SELECT instance_id, turn, revision, label, updated_at
                 FROM card_projections
                 WHERE instance_id = ?1",
                params![instance_id],
                decode_projection_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select card_projection {instance_id}: {e}"),
                )
            })?;

        let outcome = match existing {
            None => {
                let rec = CardProjectionRecord {
                    instance_id: instance_id.to_string(),
                    turn,
                    revision: 1,
                    label: normalized_label.map(str::to_string),
                    updated_at: now_ms,
                };
                tx.execute(
                    "INSERT INTO card_projections (instance_id, turn, revision, label, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        rec.instance_id,
                        rec.turn,
                        rec.revision,
                        rec.label,
                        rec.updated_at
                    ],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("insert card_projection {instance_id}: {e}"),
                    )
                })?;
                ProjectionUpdateOutcome::Updated(rec)
            }
            Some(cur) => {
                let needs_refresh = refresh_after_ms.is_some_and(|threshold| {
                    threshold > 0 && now_ms.saturating_sub(cur.updated_at) >= threshold
                });
                if turn < cur.turn {
                    ProjectionUpdateOutcome::StaleIgnored { current: cur }
                } else if turn == cur.turn
                    && normalized_label == cur.label.as_deref()
                    && !needs_refresh
                {
                    ProjectionUpdateOutcome::Unchanged(cur)
                } else {
                    let next = CardProjectionRecord {
                        instance_id: cur.instance_id,
                        turn,
                        revision: cur.revision.saturating_add(1),
                        label: normalized_label.map(str::to_string),
                        updated_at: now_ms.max(cur.updated_at),
                    };
                    tx.execute(
                        "UPDATE card_projections
                         SET turn = ?1, revision = ?2, label = ?3, updated_at = ?4
                         WHERE instance_id = ?5",
                        params![
                            next.turn,
                            next.revision,
                            next.label,
                            next.updated_at,
                            next.instance_id
                        ],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("update card_projection {instance_id}: {e}"),
                        )
                    })?;
                    ProjectionUpdateOutcome::Updated(next)
                }
            }
        };

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit advance_card_projection: {e}"),
            )
        })?;
        Ok(outcome)
    }

    /// Explicit monotonic CAS upsert for `(instance_id, turn, revision, label, updated_at)`:
    /// accepts the write ONLY when `turn >= cur.turn`, `revision > cur.revision`, and
    /// `updated_at >= cur.updated_at` (rejecting delayed or out-of-order updates as `StaleIgnored`).
    pub fn upsert_card_projection_monotonic(
        &mut self,
        instance_id: &str,
        turn: i64,
        revision: i64,
        label: Option<&str>,
        updated_at: i64,
    ) -> Result<ProjectionUpdateOutcome, PatmatError> {
        if self.schema_version < 2 {
            return Err(PatmatError::new(
                ErrorCode::SchemaTooNew,
                "card_projections requires schema v2",
            )
            .with_stage("store"));
        }
        if turn < 0 || revision <= 0 {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("card_projections requires turn >= 0 and revision >= 1 (got turn={turn}, revision={revision})"),
            )
            .with_stage("store"));
        }
        let normalized_label = label.filter(|s| !s.is_empty());
        if let Some(lbl) = normalized_label {
            validate_projection_label(lbl)?;
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("begin upsert_card_projection_monotonic: {e}"),
                )
            })?;

        let inst_ended: Option<Option<i64>> = tx
            .query_row(
                "SELECT ended_at FROM instances WHERE instance_id = ?1",
                params![instance_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("check instance in upsert_card_projection_monotonic: {e}"),
                )
            })?;
        match inst_ended {
            None => {
                return Err(PatmatError::new(
                    ErrorCode::UnknownId,
                    format!("cannot project progress for unknown instance {instance_id}"),
                )
                .with_stage("store"));
            }
            Some(Some(_)) => {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!("cannot project progress for ended instance {instance_id}"),
                )
                .with_stage("store"));
            }
            Some(None) => {}
        }

        let existing = tx
            .query_row(
                "SELECT instance_id, turn, revision, label, updated_at
                 FROM card_projections
                 WHERE instance_id = ?1",
                params![instance_id],
                decode_projection_row,
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("select card_projection {instance_id}: {e}"),
                )
            })?;

        let outcome = match existing {
            None => {
                let rec = CardProjectionRecord {
                    instance_id: instance_id.to_string(),
                    turn,
                    revision,
                    label: normalized_label.map(str::to_string),
                    updated_at,
                };
                tx.execute(
                    "INSERT INTO card_projections (instance_id, turn, revision, label, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        rec.instance_id,
                        rec.turn,
                        rec.revision,
                        rec.label,
                        rec.updated_at
                    ],
                )
                .map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("insert card_projection {instance_id}: {e}"),
                    )
                })?;
                ProjectionUpdateOutcome::Updated(rec)
            }
            Some(cur) => {
                if turn < cur.turn || revision <= cur.revision || updated_at < cur.updated_at {
                    ProjectionUpdateOutcome::StaleIgnored { current: cur }
                } else {
                    let next = CardProjectionRecord {
                        instance_id: cur.instance_id,
                        turn,
                        revision,
                        label: normalized_label.map(str::to_string),
                        updated_at,
                    };
                    tx.execute(
                        "UPDATE card_projections
                         SET turn = ?1, revision = ?2, label = ?3, updated_at = ?4
                         WHERE instance_id = ?5",
                        params![
                            next.turn,
                            next.revision,
                            next.label,
                            next.updated_at,
                            next.instance_id
                        ],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("update card_projection {instance_id}: {e}"),
                        )
                    })?;
                    ProjectionUpdateOutcome::Updated(next)
                }
            }
        };

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit upsert_card_projection_monotonic: {e}"),
            )
        })?;
        Ok(outcome)
    }

    /// Delete one `card_projections` row if present.
    pub fn delete_card_projection(&mut self, instance_id: &str) -> Result<bool, PatmatError> {
        if self.schema_version < 2 {
            return Ok(false);
        }
        let deleted = self
            .conn
            .execute(
                "DELETE FROM card_projections WHERE instance_id = ?1",
                params![instance_id],
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("delete_card_projection {instance_id}: {e}"),
                )
            })?;
        Ok(deleted > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::identity::{HostKind, Incarnation};
    use tempfile::TempDir;

    fn open_temp_store() -> (TempDir, Store) {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), 1_700_000_000_000).unwrap();
        (dir, store)
    }

    fn seed_live_instance(store: &mut Store, pane: &str, sess_val: &str, now_ms: i64) -> String {
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "default",
                "/tmp/h.sock",
                "gen-1",
                now_ms,
                || [1u8; 16],
            )
            .unwrap();
        let inc = Incarnation {
            kind: "host_session".into(),
            value: sess_val.into(),
            source: "herdr:claude".into(),
        };
        let mut seed = [0u8; 16];
        for (i, b) in sess_val.bytes().take(16).enumerate() {
            seed[i] = b;
        }
        let inst = store
            .reconcile_instance(
                &sess.session_id,
                pane,
                "claude",
                &inc,
                Some("worker"),
                now_ms,
                || seed,
            )
            .unwrap();
        inst.instance_id
    }

    #[test]
    fn monotonic_advance_guards_out_of_order_and_terminal_reuse() {
        let (_dir, mut store) = open_temp_store();
        let t0 = 1_700_000_000_000;
        let inst1 = seed_live_instance(&mut store, "w1:p9", "sess-child-1", t0);

        // 1. Initial projection creates revision 1.
        let r1 = store
            .advance_card_projection(&inst1, 1, Some("T1 · working"), t0 + 10)
            .unwrap();
        assert_eq!(
            r1,
            ProjectionUpdateOutcome::Updated(CardProjectionRecord {
                instance_id: inst1.clone(),
                turn: 1,
                revision: 1,
                label: Some("T1 · working".into()),
                updated_at: t0 + 10,
            })
        );

        // 2. Identical (turn, label) is idempotent and does NOT bump revision.
        let r_same = store
            .advance_card_projection(&inst1, 1, Some("T1 · working"), t0 + 20)
            .unwrap();
        assert!(matches!(r_same, ProjectionUpdateOutcome::Unchanged(_)));
        assert_eq!(r_same.record().revision, 1);

        // 3. State transition advances to revision 2, then Turn 2 advances to revision 3.
        let r2 = store
            .advance_card_projection(&inst1, 1, Some("T1 · blocked (approval)"), t0 + 30)
            .unwrap();
        assert_eq!(r2.record().revision, 2);
        let r3 = store
            .advance_card_projection(&inst1, 2, Some("T2 · working"), t0 + 40)
            .unwrap();
        assert_eq!(r3.record().turn, 2);
        assert_eq!(r3.record().revision, 3);

        // 4. Delayed Turn 1 update is strictly ignored (out-of-order guard).
        let stale_turn = store
            .advance_card_projection(&inst1, 1, Some("T1 · answered"), t0 + 50)
            .unwrap();
        assert!(matches!(
            stale_turn,
            ProjectionUpdateOutcome::StaleIgnored { .. }
        ));
        assert_eq!(stale_turn.record().turn, 2);
        assert_eq!(stale_turn.record().revision, 3);

        // 5. Explicit monotonic CAS rejects duplicate/older revision, older turn, and older timestamp.
        let stale_rev = store
            .upsert_card_projection_monotonic(&inst1, 2, 3, Some("T2 · answered"), t0 + 60)
            .unwrap();
        assert!(matches!(
            stale_rev,
            ProjectionUpdateOutcome::StaleIgnored { .. }
        ));
        let stale_ts = store
            .upsert_card_projection_monotonic(&inst1, 2, 4, Some("T2 · answered"), t0 + 35)
            .unwrap();
        assert!(matches!(
            stale_ts,
            ProjectionUpdateOutcome::StaleIgnored { .. }
        ));
        let newer = store
            .upsert_card_projection_monotonic(&inst1, 2, 4, Some("T2 · answered"), t0 + 60)
            .unwrap();
        assert!(matches!(newer, ProjectionUpdateOutcome::Updated(_)));
        assert_eq!(newer.record().revision, 4);

        // 6. Terminal reuse on the exact same pane w1:p9 starts a new instance_id cleanly at rev 1,
        //    and late writes to the ended instance fail closed with StaleInstance.
        let inst2 = seed_live_instance(&mut store, "w1:p9", "sess-child-2", t0 + 100);
        assert_ne!(inst1, inst2);
        let ended_err = store
            .advance_card_projection(&inst1, 2, Some("T2 · exited"), t0 + 110)
            .unwrap_err();
        assert_eq!(ended_err.code, ErrorCode::StaleInstance);

        let fresh = store
            .advance_card_projection(&inst2, 1, Some("T1 · working"), t0 + 120)
            .unwrap();
        assert_eq!(fresh.record().instance_id, inst2);
        assert_eq!(fresh.record().revision, 1);
        assert_eq!(fresh.record().turn, 1);
    }

    #[test]
    fn card_projections_rejects_screen_excerpts_with_zero_sqlite_or_wal_leak() {
        let (dir, mut store) = open_temp_store();
        let t0 = 1_700_000_000_000;
        let inst = seed_live_instance(&mut store, "w1:p9", "sess-canary", t0);

        let canary = "PM_CANARY_PROJECTION_SCREEN_LEAK_999";
        let err = store
            .advance_card_projection(&inst, 1, Some(&format!("T1 · {canary}")), t0 + 10)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::StoreFailure);
        assert!(store.get_card_projection(&inst).unwrap().is_none());

        // Scan every file in the SQLite state dir (db, -wal, -shm) to prove zero canary bytes touched disk.
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                let raw = std::fs::read(&path).unwrap();
                assert!(
                    !raw.windows(canary.len()).any(|w| w == canary.as_bytes()),
                    "canary leaked into {}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn heartbeat_refresh_renews_stale_open_projection_and_stays_idempotent_within_window() {
        let (_dir, mut store) = open_temp_store();
        let t0 = 1_700_000_000_000_i64;
        let half_ttl = patmat_core::DOING_TTL_MS / 2;
        let inst = seed_live_instance(&mut store, "w1:p9", "sess-refresh", t0);

        let r1 = store
            .advance_card_projection_with_refresh(
                &inst,
                1,
                Some("T1 · working"),
                t0,
                Some(half_ttl),
            )
            .unwrap();
        assert_eq!(r1.record().revision, 1);
        assert_eq!(r1.record().updated_at, t0);

        // Within half-TTL window: strictly Unchanged (no revision churn).
        let r_mid = store
            .advance_card_projection_with_refresh(
                &inst,
                1,
                Some("T1 · working"),
                t0 + half_ttl - 1,
                Some(half_ttl),
            )
            .unwrap();
        assert!(matches!(r_mid, ProjectionUpdateOutcome::Unchanged(_)));
        assert_eq!(r_mid.record().revision, 1);
        assert_eq!(r_mid.record().updated_at, t0);

        // At/past half-TTL threshold: renews timestamp and increments revision monotonically.
        let t_renew = t0 + patmat_core::DOING_TTL_MS + 3_600_000;
        let r2 = store
            .advance_card_projection_with_refresh(
                &inst,
                1,
                Some("T1 · working"),
                t_renew,
                Some(half_ttl),
            )
            .unwrap();
        assert!(matches!(r2, ProjectionUpdateOutcome::Updated(_)));
        assert_eq!(r2.record().revision, 2);
        assert_eq!(r2.record().updated_at, t_renew);

        // Immediately after renewal: back to Unchanged (zero write loop).
        let r_after = store
            .advance_card_projection_with_refresh(
                &inst,
                1,
                Some("T1 · working"),
                t_renew + 1_000,
                Some(half_ttl),
            )
            .unwrap();
        assert!(matches!(r_after, ProjectionUpdateOutcome::Unchanged(_)));
        assert_eq!(r_after.record().revision, 2);
        assert_eq!(r_after.record().updated_at, t_renew);

        // Without refresh threshold (closed turns): remains Unchanged even far past DOING_TTL_MS.
        let r_closed = store
            .advance_card_projection_with_refresh(
                &inst,
                1,
                Some("T1 · working"),
                t_renew + patmat_core::DOING_TTL_MS + 10_000,
                None,
            )
            .unwrap();
        assert!(matches!(r_closed, ProjectionUpdateOutcome::Unchanged(_)));
        assert_eq!(r_closed.record().revision, 2);
    }
}
