//! SQLite queries and atomic finalization helpers for global `close_agent` and confirmed
//! parent-exit sub-agent cleanup (Phase 3 Issue #38; ADR 0005 / ADR 0006 / ADR 0007 / ADR 0008).
//!
//! Zero-persistence boundary: NEVER reads, accepts, or persists raw/redacted screen text or
//! user input drafts. Persists only allowlisted non-sensitive structured `target_closed`
//! notification metadata on schema v6+.

use std::collections::HashSet;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::HostKind;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::notifications::{
    EnqueueNotificationJobParams, NOTIFICATION_JOBS_SCHEMA_VERSION, NotificationJobRecord,
    NotificationKind, NotificationTaskKind, TargetClosedNotificationPayload,
    enqueue_notification_job_in_tx, sanitize_notification_close_reason,
    sanitize_notification_payload_scalar,
};
use crate::{
    DeliveryQueueItem, InstanceRecord, SessionRecord, SpawnRelationRecord, SpawnReservationRecord,
    SpawnReservationState, Store, retention_days_to_ms, store_err,
};

/// Open delivered ask/send targeting an instance (excluding sub-agent `managed_turns`, which
/// are tracked in `managed_turns`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenTargetAskSummary {
    pub ask_id: String,
    pub from_type: String,
    pub from_id: String,
    pub from_address: String,
    pub to_address: String,
    pub subject: String,
    pub delivery_state: String,
    pub task_kind: Option<String>,
    pub created_at: i64,
}

/// One open managed turn archived as `closed(exited)` when its child instance closed/exited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedTurnTermination {
    pub ask_id: String,
    pub turn: i64,
    pub previous_state: String,
    pub from_type: String,
    pub from_id: String,
    pub from_address: String,
    pub to_address: String,
    pub subject: String,
}

/// One open delivered ask on a Main Agent marked `exited` when its target instance closed/exited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedAskTermination {
    pub ask_id: String,
    pub from_type: String,
    pub from_id: String,
    pub from_address: String,
    pub to_address: String,
    pub subject: String,
}

/// One unstarted queued item terminated as `ended_target_gone` (`confirmed_not_sent`) when its
/// target instance closed/exited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedQueueTermination {
    pub message_id: String,
    pub operation_id: String,
    pub message_kind: String,
    pub origin_class: String,
    pub from_type: String,
    pub from_id: String,
    pub target_address: String,
    pub subject: Option<String>,
}

/// One unresolved `delivery_unknown` item observed when its target instance closed/exited.
/// Original `delivery_unknown` state and evidence are strictly preserved (never overwritten!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedUnknownDeliveryItem {
    pub message_id: String,
    pub message_kind: String,
    pub origin_class: String,
    pub from_type: String,
    pub from_id: String,
    pub target_address: String,
    pub subject: Option<String>,
}

/// Atomic summary returned by [`Store::finalize_closed_instance_atomic`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClosedInstanceTerminationSummary {
    pub archived_turns: Vec<ClosedTurnTermination>,
    pub exited_open_asks: Vec<ClosedAskTermination>,
    pub terminated_queue_items: Vec<ClosedQueueTermination>,
    pub unresolved_unknown_items: Vec<ClosedUnknownDeliveryItem>,
    pub wake_ask_ids: Vec<String>,
    /// Durable v6 `target_closed` `notification_jobs` enqueued (or already existing) for affected
    /// agent-originated `ask`/`send_message` AND `tell` tasks, in priority order (`delivery_unknown`
    /// first so uncertain delivery is never masked behind `turn_exited`/`ask_exited`).
    pub notification_jobs: Vec<NotificationJobRecord>,
}

fn parse_host_kind_row(raw: &str) -> rusqlite::Result<HostKind> {
    match raw {
        "herdr" => Ok(HostKind::Herdr),
        "hc" => Ok(HostKind::Hc),
        _ => Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("invalid host kind: {raw}").into(),
        )),
    }
}

impl Store {
    /// Return all active authoritative `spawn_relations` (`sr.ended_at IS NULL`) owned by
    /// `parent_instance_id`, paired with each child's `InstanceRecord`, sorted deterministically
    /// by `child_instance_id`.
    pub fn list_active_owned_children_for_parent(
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
                 ORDER BY sr.child_instance_id ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare active owned children query: {e}"),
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
                    format!("query active owned children: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read active owned children: {e}"),
            )
        })
    }

    /// Return distinct `(SessionRecord, InstanceRecord)` for every parent instance that currently
    /// owns at least one active (`ended_at IS NULL`) `spawn_relations` row.
    pub fn list_active_parent_instances_with_children(
        &self,
    ) -> Result<Vec<(SessionRecord, InstanceRecord)>, PatmatError> {
        self.list_parent_instances_with_active_children_filtered(false)
    }

    /// Return distinct `(SessionRecord, InstanceRecord)` for parent instances already marked
    /// `ended_at IS NOT NULL` that still own at least one active (`ended_at IS NULL`)
    /// `spawn_relations` row.
    pub fn list_ended_parent_instances_with_active_children(
        &self,
    ) -> Result<Vec<(SessionRecord, InstanceRecord)>, PatmatError> {
        self.list_parent_instances_with_active_children_filtered(true)
    }

    fn list_parent_instances_with_active_children_filtered(
        &self,
        only_ended_parents: bool,
    ) -> Result<Vec<(SessionRecord, InstanceRecord)>, PatmatError> {
        let ended_clause = if only_ended_parents {
            "AND p.ended_at IS NOT NULL"
        } else {
            ""
        };
        let sql = format!(
            "SELECT DISTINCT
                ws.session_id, ws.host, ws.session_name, ws.endpoint, ws.host_generation, ws.last_seen_at,
                p.instance_id, p.session_id, p.pane_id, p.kind,
                p.incarnation_kind, p.incarnation_value, p.current_name,
                p.first_seen_at, p.last_seen_at, p.ended_at
             FROM spawn_relations sr
             JOIN instances p ON p.instance_id = sr.parent_instance_id
             JOIN workspace_sessions ws ON ws.session_id = p.session_id
             WHERE sr.ended_at IS NULL
               {ended_clause}
             ORDER BY p.instance_id ASC"
        );
        let mut stmt = self.conn.prepare(&sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare parent instances with active children query: {e}"),
            )
        })?;
        let rows = stmt
            .query_map([], |row| {
                let host_raw: String = row.get(1)?;
                let sess = SessionRecord {
                    session_id: row.get(0)?,
                    host: parse_host_kind_row(&host_raw)?,
                    session_name: row.get(2)?,
                    endpoint: row.get(3)?,
                    host_generation: row.get(4)?,
                    last_seen_at: row.get(5)?,
                };
                let inst = InstanceRecord {
                    instance_id: row.get(6)?,
                    session_id: row.get(7)?,
                    pane_id: row.get(8)?,
                    kind: row.get(9)?,
                    incarnation_kind: row.get(10)?,
                    incarnation_value: row.get(11)?,
                    current_name: row.get(12)?,
                    first_seen_at: row.get(13)?,
                    last_seen_at: row.get(14)?,
                    ended_at: row.get(15)?,
                };
                Ok((sess, inst))
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query parent instances with active children: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read parent instances with active children: {e}"),
            )
        })
    }

    /// List open, already-delivered asks targeting `target_instance_id` that have no reply, no
    /// completed auto-result/terminal availability, are not expired, and are not tracked in
    /// `managed_turns` (sub-agent turns are queried directly from `managed_turns`).
    pub fn list_open_asks_for_target_instance(
        &self,
        target_instance_id: &str,
        now_ms: i64,
    ) -> Result<Vec<OpenTargetAskSummary>, PatmatError> {
        let sql = if self.schema_version >= 4 {
            "SELECT a.id, a.from_type, a.from_id, a.from_address, a.to_address, a.subject,
                    COALESCE(d.state, 'delivered'), m.task_kind, a.created_at
             FROM asks a
             LEFT JOIN deliveries d ON d.message_id = a.id
             LEFT JOIN replies r ON r.ask_id = a.id
             LEFT JOIN delivery_queue dq ON dq.message_id = a.id
             LEFT JOIN task_results_meta m ON m.ask_id = a.id
             WHERE a.to_instance_id = ?1
               AND r.ask_id IS NULL
               AND a.expires_at > ?2
               AND COALESCE(d.state, '') = 'delivered'
               AND COALESCE(dq.state, 'delivered') NOT IN (
                   'queued', 'sending', 'cancelled', 'replaced', 'failed', 'ended_target_gone', 'delivery_unknown'
               )
               AND NOT EXISTS (SELECT 1 FROM managed_turns mt WHERE mt.ask_id = a.id)
               AND (
                   m.ask_id IS NULL
                   OR (
                       m.completed_at IS NULL
                       AND m.result_availability NOT IN (
                           'available', 'clarification', 'failed', 'refused', 'interrupted', 'exited', 'abandoned'
                       )
                   )
               )
             ORDER BY a.created_at ASC, a.id ASC"
        } else if self.schema_version >= 3 {
            "SELECT a.id, a.from_type, a.from_id, a.from_address, a.to_address, a.subject,
                    COALESCE(d.state, 'delivered'), NULL, a.created_at
             FROM asks a
             LEFT JOIN deliveries d ON d.message_id = a.id
             LEFT JOIN replies r ON r.ask_id = a.id
             LEFT JOIN delivery_queue dq ON dq.message_id = a.id
             WHERE a.to_instance_id = ?1
               AND r.ask_id IS NULL
               AND a.expires_at > ?2
               AND COALESCE(d.state, '') = 'delivered'
               AND COALESCE(dq.state, 'delivered') NOT IN (
                   'queued', 'sending', 'cancelled', 'replaced', 'failed', 'ended_target_gone', 'delivery_unknown'
               )
               AND NOT EXISTS (SELECT 1 FROM managed_turns mt WHERE mt.ask_id = a.id)
             ORDER BY a.created_at ASC, a.id ASC"
        } else {
            "SELECT a.id, a.from_type, a.from_id, a.from_address, a.to_address, a.subject,
                    COALESCE(d.state, 'delivered'), NULL, a.created_at
             FROM asks a
             LEFT JOIN deliveries d ON d.message_id = a.id
             LEFT JOIN replies r ON r.ask_id = a.id
             WHERE a.to_instance_id = ?1
               AND r.ask_id IS NULL
               AND a.expires_at > ?2
               AND COALESCE(d.state, '') = 'delivered'
             ORDER BY a.created_at ASC, a.id ASC"
        };
        let mut stmt = self.conn.prepare(sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare open asks lookup for {target_instance_id}: {e}"),
            )
        })?;
        let rows = stmt
            .query_map(params![target_instance_id, now_ms], |row| {
                Ok(OpenTargetAskSummary {
                    ask_id: row.get(0)?,
                    from_type: row.get(1)?,
                    from_id: row.get(2)?,
                    from_address: row.get(3)?,
                    to_address: row.get(4)?,
                    subject: row.get(5)?,
                    delivery_state: row.get(6)?,
                    task_kind: row.get(7)?,
                    created_at: row.get(8)?,
                })
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query open asks for {target_instance_id}: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read open asks for {target_instance_id}: {e}"),
            )
        })
    }

    /// List unresolved `delivery_unknown` queue items targeting `target_instance_id` (excluding
    /// items already resolved in `delivery_resolutions`).
    pub fn list_unresolved_unknown_queue_items_for_target(
        &self,
        target_instance_id: &str,
    ) -> Result<Vec<DeliveryQueueItem>, PatmatError> {
        if self.schema_version < 3 {
            return Ok(Vec::new());
        }
        let sql = if self.schema_version >= 5 {
            "SELECT dq.seq, dq.message_id, dq.operation_id, dq.message_kind, dq.origin_class,
                    dq.from_type, dq.from_id, dq.auth_scope, dq.auth_connection_id, dq.auth_conversation_id,
                    dq.target_host, dq.target_session_id, dq.target_instance_id, dq.target_pane_id,
                    dq.target_address, dq.target_display, dq.input_marker, dq.rendered_envelope,
                    dq.subject, dq.state, dq.claim_state, dq.attempt_count, dq.defer_reason,
                    dq.last_error_code, dq.last_error_message, dq.last_attempt_at, dq.claimed_at,
                    dq.created_at, dq.updated_at, dq.finished_at,
                    dq.batch_id, dq.batch_marker, dq.batch_size, dq.batch_index, dq.pre_send_seq,
                    dq.pre_send_turn, dq.pre_send_codex_session_id, dq.pre_send_transcript_path,
                    dq.pre_send_transcript_offset, dq.priority_seq, dq.retry_of_message_id
             FROM delivery_queue dq
             LEFT JOIN delivery_resolutions dr ON dr.message_id = dq.message_id
             WHERE dq.target_instance_id = ?1
               AND dq.state = 'delivery_unknown'
               AND (dr.message_id IS NULL OR dr.resolution_state = 'pending')
             ORDER BY COALESCE(dq.priority_seq, dq.seq) ASC, dq.seq ASC"
                .to_string()
        } else {
            let cols = crate::queue::queue_item_select_cols(self.schema_version);
            format!(
                "SELECT {cols}
                 FROM delivery_queue
                 WHERE target_instance_id = ?1
                   AND state = 'delivery_unknown'
                 ORDER BY seq ASC"
            )
        };
        let mut stmt = self.conn.prepare(&sql).map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("prepare unresolved unknown queue lookup: {e}"),
            )
        })?;
        let rows = stmt
            .query_map(
                params![target_instance_id],
                crate::queue::decode_queue_item_row,
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query unresolved unknown queue items: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read unresolved unknown queue items: {e}"),
            )
        })
    }

    /// Return unreleased in-progress (`reserving`, `creating`, `unverified_identity`) spawn
    /// reservations held by `parent_instance_id`.
    pub fn list_in_progress_spawn_reservations_for_parent(
        &self,
        parent_instance_id: &str,
    ) -> Result<Vec<SpawnReservationRecord>, PatmatError> {
        if self.schema_version < 2 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT reservation_id, operation_id, parent_instance_id, session_id,
                        child_instance_id, pane_id, kind, worktree_root, is_write_task,
                        state, created_at, updated_at, released_at
                 FROM spawn_reservations
                 WHERE parent_instance_id = ?1
                   AND released_at IS NULL
                   AND state IN ('reserving', 'creating', 'unverified_identity')
                 ORDER BY reservation_id ASC",
            )
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("prepare in-progress spawn reservations lookup: {e}"),
                )
            })?;
        let rows = stmt
            .query_map(params![parent_instance_id], |row| {
                let state_raw: String = row.get(9)?;
                let write_int: i64 = row.get(8)?;
                Ok(SpawnReservationRecord {
                    reservation_id: row.get(0)?,
                    operation_id: row.get(1)?,
                    parent_instance_id: row.get(2)?,
                    session_id: row.get(3)?,
                    child_instance_id: row.get(4)?,
                    pane_id: row.get(5)?,
                    kind: row.get(6)?,
                    worktree_root: row.get(7)?,
                    is_write_task: write_int != 0,
                    state: SpawnReservationState::parse(&state_raw)
                        .unwrap_or(SpawnReservationState::Creating),
                    created_at: row.get(10)?,
                    updated_at: row.get(11)?,
                    released_at: row.get(12)?,
                })
            })
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("query in-progress spawn reservations: {e}"),
                )
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("read in-progress spawn reservations: {e}"),
            )
        })
    }

    /// Return the oldest unresolved `delivery_unknown` management queue item ID targeting
    /// `child_instance_id`, if any (used by `dismiss.rs` so parent agents cannot force-dismiss
    /// a sub-agent with an unresolved management delivery).
    pub fn find_unresolved_management_unknown_for_child(
        &self,
        child_instance_id: &str,
    ) -> Result<Option<String>, PatmatError> {
        if self.schema_version < 3 {
            return Ok(None);
        }
        let sql = if self.schema_version >= 5 {
            "SELECT dq.message_id
             FROM delivery_queue dq
             LEFT JOIN delivery_resolutions dr ON dr.message_id = dq.message_id
             WHERE dq.target_instance_id = ?1
               AND dq.origin_class = 'management'
               AND dq.state = 'delivery_unknown'
               AND (dr.message_id IS NULL OR dr.resolution_state = 'pending')
             ORDER BY COALESCE(dq.priority_seq, dq.seq) ASC, dq.seq ASC
             LIMIT 1"
        } else {
            "SELECT message_id
             FROM delivery_queue
             WHERE target_instance_id = ?1
               AND origin_class = 'management'
               AND state = 'delivery_unknown'
             ORDER BY seq ASC
             LIMIT 1"
        };
        self.conn
            .query_row(sql, params![child_instance_id], |row| row.get(0))
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("find unresolved management unknown for {child_instance_id}: {e}"),
                )
            })
    }

    /// Atomically finalize a confirmed-closed or confirmed-gone instance in SQLite:
    /// 1. Marks `instances.ended_at = COALESCE(ended_at, now_ms)`.
    /// 2. Marks any active `spawn_relations` row (`child_instance_id = instance_id`) ended.
    /// 3. Releases any unreleased `spawn_reservations` row for `child_instance_id = instance_id`.
    /// 4. Archives all open `managed_turns` for `child_instance_id = instance_id` as `closed(exited)`.
    /// 5. Marks open delivered asks targeting `instance_id` as `result_availability = 'exited'`
    ///    in `task_results_meta` (without touching already-replied/completed asks).
    /// 6. Terminates all remaining unstarted `queued` `delivery_queue` items targeting `instance_id`
    ///    as `ended_target_gone` (`confirmed_not_sent`) — NEVER altering `cancelled`, `replaced`,
    ///    `sending`, or `delivery_unknown` items.
    /// 7. Collects any unresolved `delivery_unknown` items targeting `instance_id` while strictly
    ///    preserving their `delivery_unknown` state & evidence.
    /// 8. Enqueues durable `target_closed` `notification_jobs` (schema v6+, supporting BOTH
    ///    `ask`/`send_message` AND `tell` without any FK to `asks`, with strictly non-sensitive
    ///    structured metadata) and keeps the legacy `notifications` projection synced for
    ///    `ask`-backed rows (or inserts legacy `notifications` on schema v4/v5).
    pub fn finalize_closed_instance_atomic(
        &mut self,
        instance_id: &str,
        reason_code: &str,
        now_ms: i64,
    ) -> Result<ClosedInstanceTerminationSummary, PatmatError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("finalize_closed_instance_atomic tx: {e}"),
                )
            })?;

        let mut summary = ClosedInstanceTerminationSummary::default();
        let mut push_wake = |id: &str| {
            if !summary.wake_ask_ids.iter().any(|x| x == id) {
                summary.wake_ask_ids.push(id.to_string());
            }
        };

        let closed_inst_meta: Option<(String, String)> = tx
            .query_row(
                "SELECT kind, pane_id FROM instances WHERE instance_id = ?1",
                params![instance_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| {
                store_err(
                    ErrorCode::StoreFailure,
                    format!("load closed instance metadata {instance_id}: {e}"),
                )
            })?;
        let closed_inst_kind = closed_inst_meta
            .as_ref()
            .and_then(|(k, _)| sanitize_notification_payload_scalar(k));
        let closed_inst_pane_id = closed_inst_meta
            .as_ref()
            .and_then(|(_, p)| sanitize_notification_payload_scalar(p));
        let safe_reason = sanitize_notification_close_reason(reason_code);

        // 1. Mark instance ended.
        tx.execute(
            "UPDATE instances SET ended_at = COALESCE(ended_at, ?1) WHERE instance_id = ?2",
            params![now_ms, instance_id],
        )
        .map_err(|e| store_err(ErrorCode::StoreFailure, format!("end closed instance: {e}")))?;

        // 2. End active spawn_relation if this instance is a sub-agent.
        tx.execute(
            "UPDATE spawn_relations
             SET ended_at = COALESCE(ended_at, ?1)
             WHERE child_instance_id = ?2 AND ended_at IS NULL",
            params![now_ms, instance_id],
        )
        .map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("end closed child spawn_relation: {e}"),
            )
        })?;

        // 3. Release any spawn_reservation tied to this child instance.
        let _ = crate::reservations::release_reservation_for_child_in_tx(
            &tx,
            self.schema_version,
            instance_id,
            now_ms,
        )?;

        // 4. Snapshot and archive open managed_turns for this child instance.
        if self.schema_version >= 2 {
            let open_turns: Vec<ClosedTurnTermination> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT mt.ask_id, mt.turn, mt.state,
                                a.from_type, a.from_id, a.from_address, a.to_address, a.subject
                         FROM managed_turns mt
                         JOIN asks a ON a.id = mt.ask_id
                         WHERE mt.child_instance_id = ?1 AND mt.state != 'closed'
                         ORDER BY mt.turn ASC",
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("prepare open turns for closed child: {e}"),
                        )
                    })?;
                let rows = stmt
                    .query_map(params![instance_id], |row| {
                        Ok(ClosedTurnTermination {
                            ask_id: row.get(0)?,
                            turn: row.get(1)?,
                            previous_state: row.get(2)?,
                            from_type: row.get(3)?,
                            from_id: row.get(4)?,
                            from_address: row.get(5)?,
                            to_address: row.get(6)?,
                            subject: row.get(7)?,
                        })
                    })
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query open turns for closed child: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read open turns for closed child: {e}"),
                    )
                })?
            };
            let archived_ids = crate::turns::close_open_turns_for_child_in_tx(
                &tx,
                self.schema_version,
                instance_id,
                now_ms,
            )?;
            for id in &archived_ids {
                push_wake(id);
            }
            for turn in open_turns {
                push_wake(&turn.ask_id);
                if self.schema_version >= 4
                    && self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION
                    && turn.from_type == "agent"
                {
                    let _ = tx.execute(
                        "INSERT OR IGNORE INTO notifications (ask_id, target_instance_id, state)
                         VALUES (?1, ?2, 'pending')",
                        params![turn.ask_id, turn.from_id],
                    );
                }
                summary.archived_turns.push(turn);
            }
        }

        // 5. Snapshot and mark open delivered asks targeting this instance as `exited`.
        {
            let sql = if self.schema_version >= 4 {
                "SELECT a.id, a.from_type, a.from_id, a.from_address, a.to_address, a.subject
                 FROM asks a
                 LEFT JOIN deliveries d ON d.message_id = a.id
                 LEFT JOIN replies r ON r.ask_id = a.id
                 LEFT JOIN delivery_queue dq ON dq.message_id = a.id
                 LEFT JOIN task_results_meta m ON m.ask_id = a.id
                 WHERE a.to_instance_id = ?1
                   AND r.ask_id IS NULL
                   AND a.expires_at > ?2
                   AND COALESCE(d.state, '') = 'delivered'
                   AND COALESCE(dq.state, 'delivered') NOT IN (
                       'queued', 'sending', 'cancelled', 'replaced', 'failed', 'ended_target_gone', 'delivery_unknown'
                   )
                   AND NOT EXISTS (SELECT 1 FROM managed_turns mt WHERE mt.ask_id = a.id)
                   AND (
                       m.ask_id IS NULL
                       OR (
                           m.completed_at IS NULL
                           AND m.result_availability NOT IN (
                               'available', 'clarification', 'failed', 'refused', 'interrupted', 'exited', 'abandoned'
                           )
                       )
                   )
                 ORDER BY a.created_at ASC, a.id ASC"
            } else {
                "SELECT a.id, a.from_type, a.from_id, a.from_address, a.to_address, a.subject
                 FROM asks a
                 LEFT JOIN deliveries d ON d.message_id = a.id
                 LEFT JOIN replies r ON r.ask_id = a.id
                 WHERE a.to_instance_id = ?1
                   AND r.ask_id IS NULL
                   AND a.expires_at > ?2
                   AND COALESCE(d.state, '') = 'delivered'
                 ORDER BY a.created_at ASC, a.id ASC"
            };
            let open_asks: Vec<ClosedAskTermination> = {
                let mut stmt = tx.prepare(sql).map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare open asks for closed instance: {e}"),
                    )
                })?;
                let rows = stmt
                    .query_map(params![instance_id, now_ms], |row| {
                        Ok(ClosedAskTermination {
                            ask_id: row.get(0)?,
                            from_type: row.get(1)?,
                            from_id: row.get(2)?,
                            from_address: row.get(3)?,
                            to_address: row.get(4)?,
                            subject: row.get(5)?,
                        })
                    })
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query open asks for closed instance: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read open asks for closed instance: {e}"),
                    )
                })?
            };

            for ask in open_asks {
                if self.schema_version >= 4 {
                    let default_task_kind = if ask.from_type == "management" {
                        "management_ask"
                    } else {
                        "peer_ask"
                    };
                    tx.execute(
                        "INSERT INTO task_results_meta (
                             ask_id, task_kind, result_mode, result_source, result_availability,
                             completed_at, updated_at
                         ) VALUES (?1, ?2, 'explicit_reply', 'none', 'exited', ?3, ?3)
                         ON CONFLICT(ask_id) DO UPDATE SET
                             result_availability = CASE
                                 WHEN task_results_meta.result_source = 'none' THEN 'exited'
                                 ELSE task_results_meta.result_availability
                             END,
                             completed_at = COALESCE(task_results_meta.completed_at, excluded.completed_at),
                             updated_at = excluded.updated_at",
                        params![ask.ask_id, default_task_kind, now_ms],
                    )
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("mark open ask {} exited: {e}", ask.ask_id),
                        )
                    })?;
                    if self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION
                        && ask.from_type == "agent"
                    {
                        let _ = tx.execute(
                            "INSERT OR IGNORE INTO notifications (ask_id, target_instance_id, state)
                             VALUES (?1, ?2, 'pending')",
                            params![ask.ask_id, ask.from_id],
                        );
                    }
                }
                push_wake(&ask.ask_id);
                summary.exited_open_asks.push(ask);
            }
        }

        // 6. Snapshot and terminate remaining unstarted `queued` items as `ended_target_gone`.
        if self.schema_version >= 3 {
            let order_by = if self.schema_version >= 5 {
                "COALESCE(priority_seq, seq) ASC, seq ASC"
            } else {
                "seq ASC"
            };
            let queued_sql = format!(
                "SELECT message_id, operation_id, message_kind, origin_class,
                        from_type, from_id, target_address, subject
                 FROM delivery_queue
                 WHERE target_instance_id = ?1 AND state = 'queued'
                 ORDER BY {order_by}"
            );
            let queued_items: Vec<ClosedQueueTermination> = {
                let mut stmt = tx.prepare(&queued_sql).map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare queued items for closed instance: {e}"),
                    )
                })?;
                let rows = stmt
                    .query_map(params![instance_id], |row| {
                        Ok(ClosedQueueTermination {
                            message_id: row.get(0)?,
                            operation_id: row.get(1)?,
                            message_kind: row.get(2)?,
                            origin_class: row.get(3)?,
                            from_type: row.get(4)?,
                            from_id: row.get(5)?,
                            target_address: row.get(6)?,
                            subject: row.get(7)?,
                        })
                    })
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query queued items for closed instance: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read queued items for closed instance: {e}"),
                    )
                })?
            };

            let answered_ms = retention_days_to_ms(self.retention.answered_ask_days);
            let ended_ids =
                crate::queue::terminate_queued_items_for_ended_target_without_notifications_in_tx(
                    &tx,
                    self.schema_version,
                    instance_id,
                    reason_code,
                    answered_ms,
                    now_ms,
                )?;
            for id in &ended_ids {
                push_wake(id);
            }
            for item in queued_items {
                push_wake(&item.message_id);
                if self.schema_version >= 4
                    && self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION
                    && item.from_type == "agent"
                    && matches!(item.message_kind.as_str(), "ask" | "send_message")
                {
                    let _ = tx.execute(
                        "INSERT OR IGNORE INTO notifications (ask_id, target_instance_id, state)
                         VALUES (?1, ?2, 'pending')",
                        params![item.message_id, item.from_id],
                    );
                }
                summary.terminated_queue_items.push(item);
            }

            // 7. Collect unresolved `delivery_unknown` items WITHOUT modifying their unknown state.
            let unk_sql = if self.schema_version >= 5 {
                "SELECT dq.message_id, dq.message_kind, dq.origin_class,
                        dq.from_type, dq.from_id, dq.target_address, dq.subject
                 FROM delivery_queue dq
                 LEFT JOIN delivery_resolutions dr ON dr.message_id = dq.message_id
                 WHERE dq.target_instance_id = ?1
                   AND dq.state = 'delivery_unknown'
                   AND (dr.message_id IS NULL OR dr.resolution_state = 'pending')
                 ORDER BY COALESCE(dq.priority_seq, dq.seq) ASC, dq.seq ASC"
            } else {
                "SELECT message_id, message_kind, origin_class,
                        from_type, from_id, target_address, subject
                 FROM delivery_queue
                 WHERE target_instance_id = ?1
                   AND state = 'delivery_unknown'
                 ORDER BY seq ASC"
            };
            let unk_items: Vec<ClosedUnknownDeliveryItem> = {
                let mut stmt = tx.prepare(unk_sql).map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("prepare unknown queue items for closed instance: {e}"),
                    )
                })?;
                let rows = stmt
                    .query_map(params![instance_id], |row| {
                        Ok(ClosedUnknownDeliveryItem {
                            message_id: row.get(0)?,
                            message_kind: row.get(1)?,
                            origin_class: row.get(2)?,
                            from_type: row.get(3)?,
                            from_id: row.get(4)?,
                            target_address: row.get(5)?,
                            subject: row.get(6)?,
                        })
                    })
                    .map_err(|e| {
                        store_err(
                            ErrorCode::StoreFailure,
                            format!("query unknown queue items for closed instance: {e}"),
                        )
                    })?;
                rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                    store_err(
                        ErrorCode::StoreFailure,
                        format!("read unknown queue items for closed instance: {e}"),
                    )
                })?
            };
            for unk in unk_items {
                push_wake(&unk.message_id);
                if self.schema_version >= 4
                    && self.schema_version < NOTIFICATION_JOBS_SCHEMA_VERSION
                    && unk.from_type == "agent"
                    && matches!(unk.message_kind.as_str(), "ask" | "send_message")
                {
                    let _ = tx.execute(
                        "INSERT OR IGNORE INTO notifications (ask_id, target_instance_id, state)
                         VALUES (?1, ?2, 'pending')",
                        params![unk.message_id, unk.from_id],
                    );
                }
                summary.unresolved_unknown_items.push(unk);
            }
        }

        // 8. On schema v6+, enqueue durable `target_closed` `notification_jobs` for every affected
        //    agent-originated `ask`/`send_message` AND `tell` task (NO FK to `asks`), in strict
        //    priority order (`delivery_unknown` first so uncertain delivery is never masked behind
        //    `turn_exited`/`ask_exited`). Payload holds ONLY allowlisted non-sensitive structured
        //    metadata (zero screen text, drafts, message bodies, or credentials).
        if self.schema_version >= NOTIFICATION_JOBS_SCHEMA_VERSION {
            let mut seen_task_ids: HashSet<String> = HashSet::new();

            for u in &summary.unresolved_unknown_items {
                if u.from_type != "agent"
                    || u.from_id == instance_id
                    || !matches!(u.message_kind.as_str(), "ask" | "send_message" | "tell")
                    || !seen_task_ids.insert(u.message_id.clone())
                {
                    continue;
                }
                let task_kind = if u.message_kind == "tell" {
                    NotificationTaskKind::Tell
                } else {
                    NotificationTaskKind::Ask
                };
                let payload = TargetClosedNotificationPayload {
                    affected_kind: Some("delivery_unknown".into()),
                    actual_outcome: Some("delivery_unknown_target_closed".into()),
                    previous_state: Some("delivery_unknown".into()),
                    close_reason: Some(safe_reason.clone()),
                    closed_target_instance_id: sanitize_notification_payload_scalar(instance_id),
                    target_address: sanitize_notification_payload_scalar(&u.target_address),
                    target_kind: closed_inst_kind.clone(),
                    target_pane_id: closed_inst_pane_id.clone(),
                    subject: u
                        .subject
                        .as_deref()
                        .and_then(sanitize_notification_payload_scalar),
                    turn: None,
                    message_kind: sanitize_notification_payload_scalar(&u.message_kind),
                };
                let payload_json = payload.to_validated_json()?;
                let enq = enqueue_notification_job_in_tx(
                    &tx,
                    self.schema_version,
                    &EnqueueNotificationJobParams {
                        task_id: &u.message_id,
                        task_kind,
                        notification_kind: NotificationKind::TargetClosed,
                        revision_seq: 0,
                        target_instance_id: &u.from_id,
                        close_reason: Some(&safe_reason),
                        payload_json: Some(&payload_json),
                        now_ms,
                    },
                )?;
                summary.notification_jobs.push(enq.into_record());
            }

            for t in &summary.archived_turns {
                if t.from_type != "agent"
                    || t.from_id == instance_id
                    || !seen_task_ids.insert(t.ask_id.clone())
                {
                    continue;
                }
                let payload = TargetClosedNotificationPayload {
                    affected_kind: Some("managed_turn".into()),
                    actual_outcome: Some("turn_exited".into()),
                    previous_state: sanitize_notification_payload_scalar(&t.previous_state),
                    close_reason: Some(safe_reason.clone()),
                    closed_target_instance_id: sanitize_notification_payload_scalar(instance_id),
                    target_address: sanitize_notification_payload_scalar(&t.to_address),
                    target_kind: closed_inst_kind.clone(),
                    target_pane_id: closed_inst_pane_id.clone(),
                    subject: sanitize_notification_payload_scalar(&t.subject),
                    turn: Some(t.turn),
                    message_kind: Some("ask".into()),
                };
                let payload_json = payload.to_validated_json()?;
                let enq = enqueue_notification_job_in_tx(
                    &tx,
                    self.schema_version,
                    &EnqueueNotificationJobParams {
                        task_id: &t.ask_id,
                        task_kind: NotificationTaskKind::Ask,
                        notification_kind: NotificationKind::TargetClosed,
                        revision_seq: 0,
                        target_instance_id: &t.from_id,
                        close_reason: Some(&safe_reason),
                        payload_json: Some(&payload_json),
                        now_ms,
                    },
                )?;
                summary.notification_jobs.push(enq.into_record());
            }

            for a in &summary.exited_open_asks {
                if a.from_type != "agent"
                    || a.from_id == instance_id
                    || !seen_task_ids.insert(a.ask_id.clone())
                {
                    continue;
                }
                let payload = TargetClosedNotificationPayload {
                    affected_kind: Some("open_ask".into()),
                    actual_outcome: Some("ask_exited".into()),
                    previous_state: Some("open".into()),
                    close_reason: Some(safe_reason.clone()),
                    closed_target_instance_id: sanitize_notification_payload_scalar(instance_id),
                    target_address: sanitize_notification_payload_scalar(&a.to_address),
                    target_kind: closed_inst_kind.clone(),
                    target_pane_id: closed_inst_pane_id.clone(),
                    subject: sanitize_notification_payload_scalar(&a.subject),
                    turn: None,
                    message_kind: Some("ask".into()),
                };
                let payload_json = payload.to_validated_json()?;
                let enq = enqueue_notification_job_in_tx(
                    &tx,
                    self.schema_version,
                    &EnqueueNotificationJobParams {
                        task_id: &a.ask_id,
                        task_kind: NotificationTaskKind::Ask,
                        notification_kind: NotificationKind::TargetClosed,
                        revision_seq: 0,
                        target_instance_id: &a.from_id,
                        close_reason: Some(&safe_reason),
                        payload_json: Some(&payload_json),
                        now_ms,
                    },
                )?;
                summary.notification_jobs.push(enq.into_record());
            }

            for q in &summary.terminated_queue_items {
                if q.from_type != "agent"
                    || q.from_id == instance_id
                    || !matches!(q.message_kind.as_str(), "ask" | "send_message" | "tell")
                    || !seen_task_ids.insert(q.message_id.clone())
                {
                    continue;
                }
                let task_kind = if q.message_kind == "tell" {
                    NotificationTaskKind::Tell
                } else {
                    NotificationTaskKind::Ask
                };
                let affected_kind = format!("queued_{}", q.message_kind);
                let payload = TargetClosedNotificationPayload {
                    affected_kind: sanitize_notification_payload_scalar(&affected_kind),
                    actual_outcome: Some("queue_ended_target_gone".into()),
                    previous_state: Some("queued".into()),
                    close_reason: Some(safe_reason.clone()),
                    closed_target_instance_id: sanitize_notification_payload_scalar(instance_id),
                    target_address: sanitize_notification_payload_scalar(&q.target_address),
                    target_kind: closed_inst_kind.clone(),
                    target_pane_id: closed_inst_pane_id.clone(),
                    subject: q
                        .subject
                        .as_deref()
                        .and_then(sanitize_notification_payload_scalar),
                    turn: None,
                    message_kind: sanitize_notification_payload_scalar(&q.message_kind),
                };
                let payload_json = payload.to_validated_json()?;
                let enq = enqueue_notification_job_in_tx(
                    &tx,
                    self.schema_version,
                    &EnqueueNotificationJobParams {
                        task_id: &q.message_id,
                        task_kind,
                        notification_kind: NotificationKind::TargetClosed,
                        revision_seq: 0,
                        target_instance_id: &q.from_id,
                        close_reason: Some(&safe_reason),
                        payload_json: Some(&payload_json),
                        now_ms,
                    },
                )?;
                summary.notification_jobs.push(enq.into_record());
            }
        }

        tx.commit().map_err(|e| {
            store_err(
                ErrorCode::StoreFailure,
                format!("commit finalize_closed_instance_atomic: {e}"),
            )
        })?;
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewAskParams, NewSpawnReservationParams, QueueEnqueueMeta, SpawnAdmission};
    use patmat_core::config::ConcurrencyConfig;
    use patmat_core::envelope::SubjectSource;
    use patmat_core::evidence::DeliveryState;
    use patmat_core::identity::Incarnation;
    use patmat_core::queue::{QueueItemState, QueueMessageKind, QueueOriginClass, SendClaimState};
    use patmat_core::results::ResultAvailability;

    fn rnd(byte: u8) -> [u8; 16] {
        [byte; 16]
    }

    #[test]
    fn finalize_closed_instance_ends_turns_asks_queue_and_preserves_unknown_and_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path(), 1_700_000_000_000).unwrap();
        let t0 = 1_700_000_000_000i64;
        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "s1", "/tmp/s1.sock", "g1", t0, || rnd(1))
            .unwrap();
        let parent = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "v1:parent".into(),
                    source: "herdr".into(),
                },
                Some("lead"),
                t0,
                || rnd(2),
            )
            .unwrap();
        let peer = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "v1:peer".into(),
                    source: "herdr".into(),
                },
                Some("peer"),
                t0,
                || rnd(3),
            )
            .unwrap();
        let child = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "v1:child".into(),
                    source: "herdr".into(),
                },
                Some("worker"),
                t0,
                || rnd(4),
            )
            .unwrap();

        // Record authoritative spawn relation & reservation for child under parent.
        let op_spawn = "op_01010101010101010101010101010101";
        let res_rec = match store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: op_spawn,
                    parent_instance_id: &parent.instance_id,
                    session_id: &sess.session_id,
                    kind: "codex",
                    worktree_root: None,
                    is_write_task: false,
                    canonical_args: b"{}",
                    now_ms: t0,
                },
                &ConcurrencyConfig::default(),
                || rnd(5),
            )
            .unwrap()
        {
            SpawnAdmission::Reserved { reservation, .. } => reservation,
            other => panic!("unexpected admission: {other:?}"),
        };
        store
            .connection()
            .execute(
                "INSERT INTO spawn_relations (child_instance_id, parent_instance_id, session_id, operation_id, created_tab_id, created_at, ended_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                params![
                    &child.instance_id,
                    &parent.instance_id,
                    &sess.session_id,
                    op_spawn,
                    Some("tab-1"),
                    t0 + 1
                ],
            )
            .unwrap();
        store
            .mark_spawn_reservation_state(
                &res_rec.reservation_id,
                SpawnReservationState::Active,
                Some(&child.instance_id),
                t0 + 1,
            )
            .unwrap();

        assert_eq!(
            store
                .list_active_owned_children_for_parent(&parent.instance_id)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list_active_parent_instances_with_children()
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .list_ended_parent_instances_with_active_children()
                .unwrap()
                .is_empty()
        );

        // Enqueue a queued management ask targeting child AND an open delivered peer ask on parent.
        let mut r_seed = 20u8;
        let mut next_r = || {
            r_seed = r_seed.wrapping_add(1);
            Ok(rnd(r_seed))
        };
        let q_meta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::Ask,
            origin_class: QueueOriginClass::Management,
            from_type: "management",
            from_id: "mgr:claude-desktop",
            auth_scope: "management:claude-desktop",
            auth_connection_id: Some("c_1"),
            auth_conversation_id: Some("v_1"),
            target_host: HostKind::Herdr,
            target_session_id: &sess.session_id,
            target_instance_id: &child.instance_id,
            target_pane_id: "w1:p3",
            target_address: "herdr/s1/worker@w1:p3",
            target_display: "worker",
            subject: Some("task-1"),
        };
        let mgmt_ask_id = match store
            .admit_management_subagent_queue_item(
                &NewAskParams {
                    operation_id: "op_02020202020202020202020202020202",
                    principal_id: "mgr:claude-desktop",
                    canonical_args: b"{\"to\":\"worker\"}",
                    id_prefix: "mgr",
                    from_type: "management",
                    from_id: "mgr:claude-desktop",
                    from_connection_id: Some("c_1"),
                    from_conversation_id: Some("v_1"),
                    from_address: "mgr:claude-desktop#c_1",
                    from_session_id: None,
                    from_pane_id: None,
                    to_instance_id: &child.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p3",
                    to_address: "herdr/s1/worker@w1:p3",
                    subject: "task-1",
                    subject_source: SubjectSource::Explicit,
                    body: "check",
                    now_ms: t0 + 10,
                },
                &q_meta,
                &mut next_r,
                |id| {
                    Ok((
                        format!("[pat&mat ask {id}]"),
                        format!("[pat&mat ask {id}]\ncheck"),
                    ))
                },
            )
            .unwrap()
        {
            crate::AskAdmission::Admitted { ask_id } => ask_id,
            other => panic!("unexpected: {other:?}"),
        };

        // Create an open delivered peer ask targeting parent (`peer -> parent`).
        let peer_ask_id = match store
            .admit_ask(
                &NewAskParams {
                    operation_id: "op_03030303030303030303030303030303",
                    principal_id: &peer.instance_id,
                    canonical_args: b"{\"to\":\"lead\"}",
                    id_prefix: "peer",
                    from_type: "agent",
                    from_id: &peer.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "peer@w1:p2",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p2"),
                    to_instance_id: &parent.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p1",
                    to_address: "lead@w1:p1",
                    subject: "help",
                    subject_source: SubjectSource::Explicit,
                    body: "need review",
                    now_ms: t0 + 12,
                },
                &mut next_r,
            )
            .unwrap()
        {
            crate::AskAdmission::Admitted { ask_id } => ask_id,
            other => panic!("unexpected: {other:?}"),
        };
        store
            .record_delivery_outcome(
                &peer_ask_id,
                "op_03030303030303030303030303030303",
                DeliveryState::Delivered,
                None,
                r#"{"receipt":true}"#,
                "completed",
                Some(r#"{"ok":true}"#),
                t0 + 13,
            )
            .unwrap();
        assert_eq!(
            store
                .list_open_asks_for_target_instance(&parent.instance_id, t0 + 14)
                .unwrap()
                .len(),
            1
        );

        // Finalize child first -> terminates queued management ask, ends spawn relation & releases slot.
        let child_term = store
            .finalize_closed_instance_atomic(&child.instance_id, "parent_closed", t0 + 20)
            .unwrap();
        assert_eq!(child_term.terminated_queue_items.len(), 1);
        assert_eq!(child_term.terminated_queue_items[0].message_id, mgmt_ask_id);
        assert!(child_term.wake_ask_ids.contains(&mgmt_ask_id));
        assert!(
            store
                .get_active_spawn_relation(&child.instance_id)
                .unwrap()
                .is_none()
        );
        let q_after = store.get_queue_item(&mgmt_ask_id).unwrap().unwrap();
        assert_eq!(q_after.state, QueueItemState::EndedTargetGone);
        assert_eq!(q_after.claim_state, SendClaimState::ConfirmedNotSent);

        // Finalize parent -> marks delivered peer ask `exited` and prepares pending notification for peer.
        let parent_term = store
            .finalize_closed_instance_atomic(&parent.instance_id, "closed", t0 + 25)
            .unwrap();
        assert_eq!(parent_term.exited_open_asks.len(), 1);
        assert_eq!(parent_term.exited_open_asks[0].ask_id, peer_ask_id);
        assert!(parent_term.wake_ask_ids.contains(&peer_ask_id));
        let ask_after = store.get_ask_record(&peer_ask_id).unwrap().unwrap();
        assert_eq!(
            ask_after.task_meta.as_ref().map(|m| m.result_availability),
            Some(ResultAvailability::Exited)
        );
        // Pending notification row was created for peer originator!
        assert!(store.claim_notification(&peer_ask_id, t0 + 26).unwrap());
        // Independent peer instance stays live!
        assert!(
            store
                .get_instance(&peer.instance_id)
                .unwrap()
                .unwrap()
                .ended_at
                .is_none()
        );
    }

    #[test]
    fn finalize_closed_instance_enqueues_target_closed_jobs_for_tell_without_asks_row_and_preserves_unknown_precedence()
     {
        use crate::{
            AskAdmission, NoticeAdmission, NotificationJobCasKey, NotificationJobState,
            NotificationKind, NotificationTaskKind, TargetClosedNotificationPayload,
        };

        let dir = tempfile::tempdir().unwrap();
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open(dir.path(), t0).unwrap();
        let sess = store
            .upsert_workspace_session(HostKind::Herdr, "s1", "/tmp/s1.sock", "g1", t0, || rnd(11))
            .unwrap();
        let sender = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p1",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "v1:sender".into(),
                    source: "herdr".into(),
                },
                Some("lead"),
                t0,
                || rnd(12),
            )
            .unwrap();
        let target = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "v1:target".into(),
                    source: "herdr".into(),
                },
                Some("worker"),
                t0,
                || rnd(13),
            )
            .unwrap();

        // 1. Queued `tell` (in `notices` + `delivery_queue`, ZERO row in `asks`!).
        let tell_queued_id = match store
            .admit_notice_with_queue(
                "op_tell_q_0000000000000000000001",
                &sender.instance_id,
                b"tell-q",
                &sender.instance_id,
                &target.instance_id,
                "t",
                t0 + 10,
                &QueueEnqueueMeta {
                    message_kind: QueueMessageKind::Tell,
                    origin_class: QueueOriginClass::Peer,
                    from_type: "agent",
                    from_id: &sender.instance_id,
                    auth_scope: &sender.instance_id,
                    auth_connection_id: None,
                    auth_conversation_id: None,
                    target_host: HostKind::Herdr,
                    target_session_id: &sess.session_id,
                    target_instance_id: &target.instance_id,
                    target_pane_id: "w1:p2",
                    target_address: "herdr/s1/worker@w1:p2",
                    target_display: "worker",
                    subject: Some("heads up\nline2"),
                },
                || Ok(rnd(14)),
                |id| {
                    Ok((
                        format!("[pat&mat tell {id}]"),
                        format!("[pat&mat tell {id}]\nhi"),
                    ))
                },
            )
            .unwrap()
        {
            NoticeAdmission::Admitted { message_id } => message_id,
            other => panic!("expected admitted tell, got {other:?}"),
        };

        // 2. Unresolved `delivery_unknown` `tell` (NO `asks` row!).
        let tell_unk_id = match store
            .admit_notice_with_queue(
                "op_tell_u_0000000000000000000002",
                &sender.instance_id,
                b"tell-u",
                &sender.instance_id,
                &target.instance_id,
                "t",
                t0 + 11,
                &QueueEnqueueMeta {
                    message_kind: QueueMessageKind::Tell,
                    origin_class: QueueOriginClass::Peer,
                    from_type: "agent",
                    from_id: &sender.instance_id,
                    auth_scope: &sender.instance_id,
                    auth_connection_id: None,
                    auth_conversation_id: None,
                    target_host: HostKind::Herdr,
                    target_session_id: &sess.session_id,
                    target_instance_id: &target.instance_id,
                    target_pane_id: "w1:p2",
                    target_address: "herdr/s1/worker@w1:p2",
                    target_display: "worker",
                    subject: Some("uncertain tell"),
                },
                || Ok(rnd(15)),
                |id| {
                    Ok((
                        format!("[pat&mat tell {id}]"),
                        format!("[pat&mat tell {id}]\nuncertain"),
                    ))
                },
            )
            .unwrap()
        {
            NoticeAdmission::Admitted { message_id } => message_id,
            other => panic!("expected admitted tell, got {other:?}"),
        };
        store
            .connection()
            .execute(
                "UPDATE delivery_queue SET state = 'delivery_unknown', claim_state = 'uncertain_sent' WHERE message_id = ?1",
                params![&tell_unk_id],
            )
            .unwrap();

        // 3. Managed turn ask that ALSO has an unresolved `delivery_unknown` queue item ->
        //    `delivery_unknown_target_closed` MUST win precedence over `turn_exited`!
        let dual_ask_id = match store
            .admit_ask_with_queue(
                &NewAskParams {
                    operation_id: "op_ask_dual_00000000000000000003",
                    principal_id: &sender.instance_id,
                    canonical_args: b"dual",
                    from_type: "agent",
                    from_id: &sender.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: "lead@w1:p1",
                    from_session_id: Some(&sess.session_id),
                    from_pane_id: Some("w1:p1"),
                    to_instance_id: &target.instance_id,
                    to_session_id: &sess.session_id,
                    to_pane_id: "w1:p2",
                    to_address: "herdr/s1/worker@w1:p2",
                    subject: "dual ask",
                    subject_source: SubjectSource::Explicit,
                    body: "secret body that must never leak into payload_json",
                    id_prefix: "a",
                    now_ms: t0 + 12,
                },
                &QueueEnqueueMeta {
                    message_kind: QueueMessageKind::Ask,
                    origin_class: QueueOriginClass::Peer,
                    from_type: "agent",
                    from_id: &sender.instance_id,
                    auth_scope: &sender.instance_id,
                    auth_connection_id: None,
                    auth_conversation_id: None,
                    target_host: HostKind::Herdr,
                    target_session_id: &sess.session_id,
                    target_instance_id: &target.instance_id,
                    target_pane_id: "w1:p2",
                    target_address: "herdr/s1/worker@w1:p2",
                    target_display: "worker",
                    subject: Some("dual ask"),
                },
                || Ok(rnd(16)),
                |id| {
                    Ok((
                        format!("[pat&mat ask {id}]"),
                        format!("[pat&mat ask {id}]\ndual"),
                    ))
                },
            )
            .unwrap()
        {
            AskAdmission::Admitted { ask_id } => ask_id,
            other => panic!("expected admitted ask, got {other:?}"),
        };
        store
            .connection()
            .execute(
                "UPDATE delivery_queue SET state = 'delivery_unknown', claim_state = 'uncertain_sent' WHERE message_id = ?1",
                params![&dual_ask_id],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO managed_turns (ask_id, child_instance_id, parent_instance_id, turn, state, started_at, updated_at)
                 VALUES (?1, ?2, ?3, 1, 'active', ?4, ?4)",
                params![&dual_ask_id, &target.instance_id, &sender.instance_id, t0 + 13],
            )
            .unwrap();

        // Finalize target with a control-character reason to verify safe sanitization.
        let term = store
            .finalize_closed_instance_atomic(&target.instance_id, "close_agent\nctrl", t0 + 50)
            .unwrap();
        assert_eq!(term.notification_jobs.len(), 3);

        // Verify `tell` jobs persisted in `notification_jobs` WITHOUT any `asks` or legacy
        // `notifications` rows!
        for (tell_id, expected_outcome, expected_prev) in [
            (&tell_queued_id, "queue_ended_target_gone", "queued"),
            (
                &tell_unk_id,
                "delivery_unknown_target_closed",
                "delivery_unknown",
            ),
        ] {
            let ask_exists: i64 = store
                .connection()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM asks WHERE id = ?1)",
                    params![tell_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(ask_exists, 0, "tell must not have an asks row");
            let legacy_exists: i64 = store
                .connection()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM notifications WHERE ask_id = ?1)",
                    params![tell_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(legacy_exists, 0, "tell must not touch legacy notifications");

            let key = NotificationJobCasKey::new(tell_id, NotificationKind::TargetClosed, 0);
            let job = store.get_notification_job(&key).unwrap().unwrap();
            assert_eq!(job.task_kind, NotificationTaskKind::Tell);
            assert_eq!(job.state, NotificationJobState::Pending);
            assert_eq!(job.target_instance_id, sender.instance_id);
            assert_eq!(job.close_reason.as_deref(), Some("close_agent ctrl"));
            let payload =
                TargetClosedNotificationPayload::from_json(job.payload_json.as_deref().unwrap())
                    .unwrap();
            assert_eq!(payload.actual_outcome.as_deref(), Some(expected_outcome));
            assert_eq!(payload.previous_state.as_deref(), Some(expected_prev));
            assert_eq!(payload.message_kind.as_deref(), Some("tell"));
            assert_eq!(payload.target_kind.as_deref(), Some("codex"));
            assert_eq!(payload.target_pane_id.as_deref(), Some("w1:p2"));
        }

        // Verify `dual_ask_id` preserved `delivery_unknown_target_closed` precedence over `turn_exited`
        // AND NEVER leaked ask body into `payload_json`!
        let dual_key = NotificationJobCasKey::new(&dual_ask_id, NotificationKind::TargetClosed, 0);
        let dual_job = store.get_notification_job(&dual_key).unwrap().unwrap();
        assert_eq!(dual_job.task_kind, NotificationTaskKind::Ask);
        let dual_raw = dual_job.payload_json.as_deref().unwrap();
        assert!(!dual_raw.contains("secret body"));
        let dual_payload = TargetClosedNotificationPayload::from_json(dual_raw).unwrap();
        assert_eq!(
            dual_payload.actual_outcome.as_deref(),
            Some("delivery_unknown_target_closed")
        );
        // Initiator pull suppression MUST NEVER suppress `target_closed`!
        assert!(
            !store
                .suppress_pending_success_notification(&dual_ask_id, true, t0 + 55)
                .unwrap()
        );
        assert_eq!(
            store
                .get_notification_job(&dual_key)
                .unwrap()
                .unwrap()
                .state,
            NotificationJobState::Pending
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
}
