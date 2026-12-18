//! Daemon control handlers: `ping`, `daemon_status`, `daemon_stop`, `daemon_work_inventory`,
//! `daemon_prepare_uninstall`, and `daemon_resume_queue` (rulings Q5, Q7, Q23, Q31; #46, #47).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::service::{
    DaemonStopReason, QueuePauseReason, QueueResumeGateRecord, UninstallWorkCategory,
    UninstallWorkItem, UninstallWorkSummary,
};
use patmat_proto::{
    DaemonPrepareUninstallParams, DaemonPrepareUninstallResult, DaemonResumeQueueParams,
    DaemonResumeQueueResult, DaemonStatusResult, DaemonStopParams, DaemonWorkInventoryResult,
    PROTO_VERSION, RpcError, rpc_code,
};
use patmat_store::NotificationResumeEligibility;
use serde_json::{Value, json};

use crate::daemon::reattach::ExecutionReattachRegistry;
use crate::daemon::state::{DaemonState, QueueResumeGateState};
use crate::service::{QueueResumeGateStore, available_hosts_from_exec_env};
use crate::sys::now_utc_ms;

pub fn handle_ping() -> Result<Value, RpcError> {
    Ok(json!({ "ok": true }))
}

pub fn handle_status(state: &DaemonState) -> Result<Value, RpcError> {
    let schema_version = state.schema_version;
    let uptime_ms = now_utc_ms().saturating_sub(state.started_at_ms).max(0);
    let (relay_enabled, relay_allowed_hosts) = state.relay_status();
    let loopback_listen_addr = state.loopback_listen_addr();
    let res = DaemonStatusResult {
        daemon_id: state.daemon_id.clone(),
        pid: state.pid,
        proto: PROTO_VERSION,
        daemon_version: VERSION.to_string(),
        schema_version,
        started_at_ms: state.started_at_ms,
        socket: state.paths.socket_path.to_string_lossy().into_owned(),
        state_dir: state.paths.state_dir.to_string_lossy().into_owned(),
        test_mode: state.paths.test_mode,
        active_connections: state.active_connections.load(Ordering::SeqCst),
        active_waiters: state.active_waiters.load(Ordering::SeqCst),
        capabilities: patmat_proto::DAEMON_CAPABILITIES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        uptime_ms: Some(uptime_ms),
        generation: Some(state.generation),
        start_mode: Some(state.start_mode),
        paused_by_manual_stop: Some(false),
        available_hosts: available_hosts_from_exec_env(&state.exec_env),
        last_error: state.last_error(),
        queue_paused_pending_confirm: Some(state.is_queue_paused_pending_confirm()),
        preserved_exec_handles: Some(state.preserved_exec_handle_count()),
        reattach_decisions: state.reattach_decisions(),
        relay_enabled: Some(relay_enabled),
        relay_allowed_hosts,
        loopback_listen_addr,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

pub fn handle_stop(state: &DaemonState, params: Value) -> Result<Value, RpcError> {
    let parsed: DaemonStopParams = if params.is_null() {
        DaemonStopParams::default()
    } else {
        serde_json::from_value(params).map_err(|e| {
            RpcError::new(
                rpc_code::INVALID_PARAMS,
                format!("invalid daemon_stop params: {e}"),
            )
        })?
    };
    let reason = parsed.reason.unwrap_or(DaemonStopReason::ManualStop);
    let paused = reason == DaemonStopReason::ManualStop;
    state.request_stop_with_reason(reason);
    Ok(json!({
        "stopping": true,
        "daemon_id": state.daemon_id,
        "pid": state.pid,
        "stop_reason": reason.as_str(),
        "paused_by_manual_stop": paused,
        "preserved_exec_handles": state.preserved_exec_handle_count(),
    }))
}

/// Merge surviving active `exec-handles/*.json` into a store-backed [`UninstallWorkSummary`]
/// without double-counting tasks already listed by SQLite (`active_request_id` or `handle_id`).
pub fn merge_surviving_exec_handles_into_summary(
    paths: &crate::paths::RuntimePaths,
    summary: &mut UninstallWorkSummary,
) {
    let mut seen_ids: HashSet<String> = summary.items.iter().map(|i| i.task_id.clone()).collect();
    for handle in ExecutionReattachRegistry::list_readonly(paths) {
        if !handle.owner_kind.survives_daemon_stop() || handle.active_turn.is_none() {
            continue;
        }
        let key = handle
            .active_request_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| handle.handle_id.clone());
        if seen_ids.contains(&key) || seen_ids.contains(&handle.handle_id) {
            continue;
        }
        seen_ids.insert(key.clone());
        summary.running_count = summary.running_count.saturating_add(1);
        summary.items.push(UninstallWorkItem {
            task_id: key,
            category: UninstallWorkCategory::Running,
            target: Some(handle.pane_id.clone()),
            summary: format!(
                "[running] independent execution handle {} ({}) has an active turn",
                handle.handle_id, handle.agent_kind
            ),
        });
    }
}

struct LiveWorkInventory {
    work: UninstallWorkSummary,
    max_queue_seq: Option<i64>,
    max_notification_seq: Option<i64>,
    pending_notification_count: usize,
}

fn collect_live_work_inventory(state: &DaemonState) -> Result<LiveWorkInventory, PatmatError> {
    let (mut snap, max_notification_seq, pending_notification_count) = {
        let store = state.store();
        let snap = store.inspect_active_work()?;
        let max_notif_seq = store.max_notification_job_seq()?;
        let pending_notifs = store.count_pending_notification_jobs()?;
        (snap, Some(max_notif_seq), pending_notifs)
    };
    merge_surviving_exec_handles_into_summary(&state.paths, &mut snap.summary);
    Ok(LiveWorkInventory {
        work: snap.summary,
        max_queue_seq: snap.max_queue_seq,
        max_notification_seq,
        pending_notification_count,
    })
}

/// Derive the independent `notification_jobs.seq` pause cutoff directly from
/// [`QueueResumeGateState`] (matching `patmat_store::is_notification_seq_gated` and
/// `Store::{preview,prepare}_notification_resume_eligibility`):
/// - `QueueResumeGateState::None` -> `None` (no gate active -> allow all).
/// - `QueueResumeGateState::Loaded(g)` -> `g.paused_notification_cutoff()` (`None` if confirmed,
///   `Some(Some(0))` if confirmed empty, `Some(Some(n))` if bounded, `Some(None)` if legacy/fail-closed).
/// - `QueueResumeGateState::LoadFailed { .. }` -> `Some(None)` (fail-closed -> pause all).
pub(crate) fn notification_cutoff_from_gate_state(
    gate_state: &QueueResumeGateState,
) -> Option<Option<i64>> {
    match gate_state {
        QueueResumeGateState::None => None,
        QueueResumeGateState::Loaded(g) => g.paused_notification_cutoff(),
        QueueResumeGateState::LoadFailed { .. } => Some(None),
    }
}

fn merge_target_ids(queue_targets: &[String], notif_targets: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(queue_targets.len().saturating_add(notif_targets.len()));
    let mut seen: HashSet<String> = HashSet::new();
    for target in queue_targets.iter().chain(notif_targets.iter()) {
        if seen.insert(target.clone()) {
            out.push(target.clone());
        }
    }
    out
}

/// Strictly read-only live work inventory (`running`, `queued`, `delivery_unknown`, plus independent
/// notification cutoff/pending count) for `patmat uninstall --dry-run` / `--wait` and diagnostics
/// (#46 AC3/AC4; FIX-05 × FIX-10; FIX-23).
pub fn handle_work_inventory(state: &DaemonState) -> Result<Value, RpcError> {
    let inv = collect_live_work_inventory(state).map_err(|e| RpcError::application(&e))?;
    let res = DaemonWorkInventoryResult {
        work: inv.work,
        max_queue_seq: inv.max_queue_seq,
        max_notification_seq: inv.max_notification_seq,
        pending_notification_count: inv.pending_notification_count,
        queue_resume_gate: state.queue_resume_gate(),
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

/// Atomic pre-uninstall verification & queue-gate arming under `queue_gate_lock` (#46 AC3/AC4;
/// FIX-05 × FIX-10; FIX-23):
/// - If `!continue_with_active_work` and ANY running, queued, or `delivery_unknown` task exists
///   (including tasks enqueued concurrently right before apply), returns `allowed: false` with the
///   exact up-to-date inventory so uninstall pauses cleanly without losing work.
/// - If allowed and `!purge_data`, atomically arms `queue-resume-gate.json` with BOTH exact
///   `max_paused_queue_seq` and independent `max_paused_notification_seq` (plus
///   `pending_notification_count`) and updates in-memory `state.queue_resume_gate` immediately so
///   old queued items and old pending notifications cannot auto-deliver during or after reinstall.
pub fn handle_prepare_uninstall(state: &DaemonState, params: Value) -> Result<Value, RpcError> {
    let parsed: DaemonPrepareUninstallParams = if params.is_null() {
        DaemonPrepareUninstallParams::default()
    } else {
        serde_json::from_value(params).map_err(|e| {
            RpcError::new(
                rpc_code::INVALID_PARAMS,
                format!("invalid daemon_prepare_uninstall params: {e}"),
            )
        })?
    };

    let _gate_guard = state
        .queue_gate_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let inv = collect_live_work_inventory(state).map_err(|e| RpcError::application(&e))?;

    if !parsed.continue_with_active_work && inv.work.has_blocking_work() {
        let res = DaemonPrepareUninstallResult {
            allowed: false,
            work: inv.work,
            max_queue_seq: inv.max_queue_seq,
            max_notification_seq: inv.max_notification_seq,
            pending_notification_count: inv.pending_notification_count,
            queue_resume_gate: state.queue_resume_gate(),
        };
        return serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    let gate = if !parsed.purge_data {
        let armed = QueueResumeGateStore::arm_with_cutoffs(
            &state.paths.state_dir,
            state.paths.uid,
            QueuePauseReason::UninstallPreservedData,
            now_utc_ms(),
            Some(VERSION.to_string()),
            inv.work.clone(),
            inv.max_queue_seq,
            inv.max_notification_seq,
            Some(inv.pending_notification_count),
        )
        .map_err(|e| RpcError::application(&e))?;
        state.set_queue_resume_gate(Some(armed.clone()));
        Some(armed)
    } else {
        state.queue_resume_gate()
    };

    let res = DaemonPrepareUninstallResult {
        allowed: true,
        work: inv.work,
        max_queue_seq: inv.max_queue_seq,
        max_notification_seq: inv.max_notification_seq,
        pending_notification_count: inv.pending_notification_count,
        queue_resume_gate: gate,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

/// Preview or explicitly confirm resuming eligible confirmed-unsent queued items and gated
/// pending notifications after uninstall/reinstall (`patmat daemon resume-queue [--confirm]`,
/// #46 AC3/AC4; ADR 0009, Q31; FIX-05 × FIX-10).
///
/// Guarantees:
/// - `confirm: false` is strictly read-only and previews eligible queued items, eligible gated
///   pending notifications, and isolated unknown items.
/// - `confirm: true` atomically excludes revoked/ended items and ended-target notifications,
///   persists confirmed `queue-resume-gate.json` (`paused: false`,
///   `unknown_deliveries_remain_isolated: true`) BEFORE updating RAM or waking targets, and nudges
///   ONLY eligible unpaused queue/notification targets — `delivery_unknown` targets ALWAYS remain
///   isolated & paused for manual `resolve_delivery`.
pub fn handle_resume_queue(state: &Arc<DaemonState>, params: Value) -> Result<Value, RpcError> {
    let parsed: DaemonResumeQueueParams = if params.is_null() {
        DaemonResumeQueueParams::default()
    } else {
        serde_json::from_value(params).map_err(|e| {
            RpcError::new(
                rpc_code::INVALID_PARAMS,
                format!("invalid daemon_resume_queue params: {e}"),
            )
        })?
    };

    if !parsed.confirm {
        let _gate_guard = state
            .queue_gate_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ram_state = state.queue_resume_gate_state();
        let ram_notif_cutoff = notification_cutoff_from_gate_state(&ram_state);
        let (gate, is_paused, preview_cutoff, preview_notif_cutoff) = match ram_state {
            QueueResumeGateState::LoadFailed { reason } => {
                match QueueResumeGateStore::load_readonly(&state.paths.state_dir, state.paths.uid) {
                    Ok(Some(rec)) => {
                        let paused = rec.has_pending_old_work_to_confirm();
                        let cutoff = if paused {
                            rec.max_paused_queue_seq
                        } else {
                            Some(0)
                        };
                        let notif_cutoff = if paused {
                            rec.paused_notification_cutoff()
                        } else {
                            None
                        };
                        (Some(rec), paused, cutoff, notif_cutoff)
                    }
                    Ok(None) => (None, true, None, ram_notif_cutoff),
                    Err(disk_err) => {
                        let err = PatmatError::new(
                            ErrorCode::DaemonUnavailable,
                            format!(
                                "queue-resume-gate.json failed to load (fail-closed): {disk_err} (startup error: {reason})"
                            ),
                        )
                        .with_stage("daemon");
                        return Err(RpcError::application(&err));
                    }
                }
            }
            QueueResumeGateState::Loaded(g) => {
                let paused = g.has_pending_old_work_to_confirm();
                let cutoff = if paused {
                    g.max_paused_queue_seq
                } else {
                    Some(0)
                };
                let notif_cutoff = if paused {
                    g.paused_notification_cutoff()
                } else {
                    None
                };
                (Some(g), paused, cutoff, notif_cutoff)
            }
            QueueResumeGateState::None => {
                match QueueResumeGateStore::load_readonly(&state.paths.state_dir, state.paths.uid) {
                    Ok(Some(rec)) => {
                        let paused = rec.has_pending_old_work_to_confirm();
                        let cutoff = if paused {
                            rec.max_paused_queue_seq
                        } else {
                            Some(0)
                        };
                        let notif_cutoff = if paused {
                            rec.paused_notification_cutoff()
                        } else {
                            None
                        };
                        (Some(rec), paused, cutoff, notif_cutoff)
                    }
                    Ok(None) => (None, false, Some(0), None),
                    Err(disk_err) => {
                        let err = PatmatError::new(
                            ErrorCode::DaemonUnavailable,
                            format!(
                                "queue-resume-gate.json failed to load (fail-closed): {disk_err}"
                            ),
                        )
                        .with_stage("daemon");
                        return Err(RpcError::application(&err));
                    }
                }
            }
        };
        let (preview, notif_preview) = {
            let store = state.store();
            let preview = store
                .preview_queue_resume_eligibility_for_cutoff(preview_cutoff)
                .map_err(|e| RpcError::application(&e))?;
            let notif_preview = store
                .preview_notification_resume_eligibility(preview_notif_cutoff)
                .map_err(|e| RpcError::application(&e))?;
            (preview, notif_preview)
        };
        let resumed_targets = merge_target_ids(
            &preview.eligible_target_ids,
            &notif_preview.eligible_target_ids,
        );
        let res = DaemonResumeQueueResult {
            confirmed: false,
            already_resumed: !is_paused,
            confirmed_at_ms: gate.as_ref().and_then(|g| g.confirmed_at_ms),
            confirmed_by: gate.as_ref().and_then(|g| g.confirmed_by.clone()),
            resumed_targets,
            resumed_queued_count: preview.eligible_queued_ids.len(),
            resumed_queued_ids: preview.eligible_queued_ids,
            excluded_revoked_count: preview.excluded_revoked_ids.len(),
            excluded_ended_count: preview.excluded_ended_ids.len(),
            isolated_delivery_unknown_count: preview.isolated_delivery_unknown_ids.len(),
            isolated_delivery_unknown_ids: preview.isolated_delivery_unknown_ids,
            unknown_deliveries_remain_isolated: true,
            resumed_notification_count: notif_preview.eligible_job_seqs.len(),
            resumed_notification_seqs: notif_preview.eligible_job_seqs,
            resumed_notification_targets: notif_preview.eligible_target_ids,
            excluded_ended_notification_count: notif_preview.excluded_ended_job_seqs.len(),
            excluded_ended_notification_seqs: notif_preview.excluded_ended_job_seqs,
            paused_target_notification_count: notif_preview.paused_target_job_seqs.len(),
            paused_target_notification_seqs: notif_preview.paused_target_job_seqs,
            queue_resume_gate: gate,
        };
        return serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let confirmed_by = parsed
        .confirmed_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("explicit_user_confirm")
        .chars()
        .take(128)
        .collect::<String>();

    let (elig, notif_elig, gate_after, already_resumed, wake_ids, targets_to_nudge) = {
        let _gate_guard = state
            .queue_gate_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let disk_gate =
            QueueResumeGateStore::load_readonly(&state.paths.state_dir, state.paths.uid).map_err(
                |disk_err| {
                    let err = PatmatError::new(
                        ErrorCode::DaemonUnavailable,
                        format!(
                            "cannot confirm queue resume while queue-resume-gate.json is unreadable or corrupt: {disk_err}"
                        ),
                    )
                    .with_stage("daemon");
                    RpcError::application(&err)
                },
            )?;
        let ram_state = state.queue_resume_gate_state();
        let ram_notif_cutoff = notification_cutoff_from_gate_state(&ram_state);
        let (effective_gate, is_paused, cutoff, notif_cutoff) = match (ram_state, disk_gate) {
            (QueueResumeGateState::LoadFailed { .. }, Some(rec)) => {
                let paused = rec.has_pending_old_work_to_confirm();
                let cutoff = rec.max_paused_queue_seq;
                let notif_cutoff = rec.paused_notification_cutoff();
                (Some(rec), paused, cutoff, notif_cutoff)
            }
            (QueueResumeGateState::LoadFailed { .. }, None) => {
                // Gate file was removed after a startup load failure: keep conservative `None`
                // cutoff for BOTH delivery queue and notifications and persist a clean confirmed record.
                (None, true, None, ram_notif_cutoff)
            }
            (QueueResumeGateState::Loaded(ram_gate), disk_opt) => {
                let g = disk_opt.unwrap_or(ram_gate);
                let paused = g.has_pending_old_work_to_confirm();
                let cutoff = g.max_paused_queue_seq;
                let notif_cutoff = g.paused_notification_cutoff();
                (Some(g), paused, cutoff, notif_cutoff)
            }
            (QueueResumeGateState::None, Some(rec)) => {
                let paused = rec.has_pending_old_work_to_confirm();
                let cutoff = rec.max_paused_queue_seq;
                let notif_cutoff = rec.paused_notification_cutoff();
                (Some(rec), paused, cutoff, notif_cutoff)
            }
            (QueueResumeGateState::None, None) => (None, false, Some(0), None),
        };

        if !is_paused {
            // If an empty confirmed-zero gate (`paused: true`, queue & notification cutoffs `Some(0)`,
            // 0 active work) is still marked `paused` on disk, confirm it cleanly while reporting
            // `already_resumed`.
            let final_gate = if effective_gate.as_ref().is_some_and(|g| g.paused) {
                let now = now_utc_ms();
                let persisted = QueueResumeGateStore::confirm_resume(
                    &state.paths.state_dir,
                    state.paths.uid,
                    now,
                    &confirmed_by,
                )
                .map_err(|e| RpcError::application(&e))?;
                let next_gate = match persisted {
                    Some(g) => Some(g),
                    None => effective_gate,
                };
                state.set_queue_resume_gate(next_gate.clone());
                next_gate
            } else {
                if matches!(
                    state.queue_resume_gate_state(),
                    QueueResumeGateState::LoadFailed { .. }
                ) {
                    state.set_queue_resume_gate(effective_gate.clone());
                }
                effective_gate
            };
            let preview = {
                let store = state.store();
                store
                    .preview_queue_resume_eligibility_for_cutoff(Some(0))
                    .map_err(|e| RpcError::application(&e))?
            };
            (
                preview,
                NotificationResumeEligibility::default(),
                final_gate,
                true,
                Vec::new(),
                Vec::new(),
            )
        } else {
            let now = now_utc_ms();
            let (elig, notif_elig) = {
                let mut store = state.store();
                let elig = store
                    .prepare_queue_resume_eligibility_for_cutoff(now, cutoff)
                    .map_err(|e| RpcError::application(&e))?;
                let notif_elig = store
                    .prepare_notification_resume_eligibility(now, notif_cutoff)
                    .map_err(|e| RpcError::application(&e))?;
                (elig, notif_elig)
            };
            // Persist confirmed gate strictly BEFORE updating RAM state or waking targets!
            let confirmed_gate = QueueResumeGateStore::confirm_resume(
                &state.paths.state_dir,
                state.paths.uid,
                now,
                &confirmed_by,
            )
            .map_err(|e| RpcError::application(&e))?;
            let final_gate = match confirmed_gate {
                Some(g) => g,
                None => {
                    let mut fallback = effective_gate.unwrap_or_else(|| {
                        QueueResumeGateRecord::armed_with_cutoffs(
                            QueuePauseReason::UninstallPreservedData,
                            now,
                            Some(VERSION.to_string()),
                            UninstallWorkSummary::default(),
                            cutoff,
                            notif_cutoff.flatten(),
                            None,
                        )
                    });
                    fallback.confirm_resume(now, confirmed_by.clone());
                    QueueResumeGateStore::save_confirmed(
                        &state.paths.state_dir,
                        state.paths.uid,
                        &fallback,
                    )
                    .map_err(|e| RpcError::application(&e))?
                }
            };
            state.set_queue_resume_gate(Some(final_gate.clone()));
            let mut wake_ids = elig.excluded_revoked_ids.clone();
            wake_ids.extend(elig.excluded_ended_ids.iter().cloned());
            // Nudge eligible queue targets, eligible notification targets, PLUS any live unpaused
            // target whose newer post-cutoff items were queued behind a gated item that just got
            // cancelled/excluded (`delivery_unknown` targets have `paused_reason IS NOT NULL` and
            // are NEVER included here).
            let mut targets_to_nudge =
                merge_target_ids(&elig.eligible_target_ids, &notif_elig.eligible_target_ids);
            let mut seen_targets: HashSet<String> = targets_to_nudge.iter().cloned().collect();
            let extra_targets = {
                let store = state.store();
                store.list_resumable_queued_targets().unwrap_or_default()
            };
            for target_id in extra_targets {
                if seen_targets.insert(target_id.clone()) {
                    targets_to_nudge.push(target_id);
                }
            }
            (
                elig,
                notif_elig,
                Some(final_gate),
                false,
                wake_ids,
                targets_to_nudge,
            )
        }
    };

    for id in &wake_ids {
        state.waiters.notify_ask(id);
    }
    if !already_resumed {
        state
            .queue
            .resume_eligible_targets_after_confirm(&targets_to_nudge);
    }

    let resumed_targets =
        merge_target_ids(&elig.eligible_target_ids, &notif_elig.eligible_target_ids);
    let res = DaemonResumeQueueResult {
        confirmed: true,
        already_resumed,
        confirmed_at_ms: gate_after.as_ref().and_then(|g| g.confirmed_at_ms),
        confirmed_by: gate_after.as_ref().and_then(|g| g.confirmed_by.clone()),
        resumed_targets,
        resumed_queued_count: elig.eligible_queued_ids.len(),
        resumed_queued_ids: elig.eligible_queued_ids,
        excluded_revoked_count: elig.excluded_revoked_ids.len(),
        excluded_ended_count: elig.excluded_ended_ids.len(),
        isolated_delivery_unknown_count: elig.isolated_delivery_unknown_ids.len(),
        isolated_delivery_unknown_ids: elig.isolated_delivery_unknown_ids,
        unknown_deliveries_remain_isolated: true,
        resumed_notification_count: notif_elig.eligible_job_seqs.len(),
        resumed_notification_seqs: notif_elig.eligible_job_seqs,
        resumed_notification_targets: notif_elig.eligible_target_ids,
        excluded_ended_notification_count: notif_elig.excluded_ended_job_seqs.len(),
        excluded_ended_notification_seqs: notif_elig.excluded_ended_job_seqs,
        paused_target_notification_count: notif_elig.paused_target_job_seqs.len(),
        paused_target_notification_seqs: notif_elig.paused_target_job_seqs,
        queue_resume_gate: gate_after,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;

    use patmat_core::identity::{HostKind, Incarnation};
    use patmat_host::process::HostExecEnv;
    use patmat_store::{
        EnqueueNotificationJobParams, NotificationJobEnqueueOutcome, NotificationJobState,
        NotificationKind, NotificationTaskKind, Store,
    };
    use tempfile::TempDir;

    use crate::paths::{RuntimePaths, effective_uid};

    fn make_control_test_state(tmp: &TempDir) -> Arc<DaemonState> {
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        let config_dir = tmp.path().join("config");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir,
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid: effective_uid(),
        };
        let exec_env = HostExecEnv {
            path: "/usr/bin:/bin".to_string(),
            home: Some(tmp.path().join("home").to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        Arc::new(DaemonState::new(
            "d_control_test".to_string(),
            now,
            paths,
            store,
            exec_env,
        ))
    }

    fn seed_instance(
        store: &mut Store,
        pane_id: &str,
        incarnation_val: &str,
        seed_byte: u8,
        now: i64,
    ) -> (String, String) {
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "ctrl-ws",
                "/tmp/ctrl.sock",
                "g-ctrl",
                now,
                || [0x50; 16],
            )
            .unwrap();
        let inst_id = store
            .reconcile_instance(
                &sess.session_id,
                pane_id,
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: incarnation_val.into(),
                    source: "herdr".into(),
                },
                Some(incarnation_val),
                now,
                || [seed_byte; 16],
            )
            .unwrap()
            .instance_id;
        (sess.session_id, inst_id)
    }

    fn enqueue_notif(
        store: &mut Store,
        task_id: &str,
        kind: NotificationKind,
        rev: i64,
        target_instance_id: &str,
        now_ms: i64,
    ) -> i64 {
        match store
            .enqueue_notification_job(&EnqueueNotificationJobParams {
                task_id,
                task_kind: NotificationTaskKind::Ask,
                notification_kind: kind,
                revision_seq: rev,
                target_instance_id,
                close_reason: None,
                payload_json: None,
                now_ms,
            })
            .unwrap()
        {
            NotificationJobEnqueueOutcome::Enqueued(rec)
            | NotificationJobEnqueueOutcome::AlreadyExists(rec) => rec.seq,
        }
    }

    #[test]
    fn prepare_uninstall_captures_independent_notification_cutoff_and_pending_count() {
        let tmp = TempDir::new().unwrap();
        let state = make_control_test_state(&tmp);

        // 1. Empty store -> `(Some(0), Some(0), Some(0))` requiring zero confirmation.
        let inv_empty = handle_work_inventory(&state).unwrap();
        assert_eq!(inv_empty["max_queue_seq"], 0);
        assert_eq!(inv_empty["max_notification_seq"], 0);
        assert_eq!(inv_empty["pending_notification_count"], 0);
        let parsed_inv: DaemonWorkInventoryResult =
            serde_json::from_value(inv_empty.clone()).unwrap();
        assert_eq!(parsed_inv.max_queue_seq, Some(0));
        assert_eq!(parsed_inv.max_notification_seq, Some(0));
        assert_eq!(parsed_inv.pending_notification_count, 0);
        assert_eq!(serde_json::to_value(&parsed_inv).unwrap(), inv_empty);

        let prep_empty = handle_prepare_uninstall(
            &state,
            json!({ "continue_with_active_work": false, "purge_data": false }),
        )
        .unwrap();
        assert_eq!(prep_empty["allowed"], true);
        assert_eq!(prep_empty["max_queue_seq"], 0);
        assert_eq!(prep_empty["max_notification_seq"], 0);
        assert_eq!(prep_empty["pending_notification_count"], 0);
        let parsed_prep: DaemonPrepareUninstallResult =
            serde_json::from_value(prep_empty.clone()).unwrap();
        assert!(parsed_prep.allowed);
        assert_eq!(parsed_prep.max_queue_seq, Some(0));
        assert_eq!(parsed_prep.max_notification_seq, Some(0));
        assert_eq!(parsed_prep.pending_notification_count, 0);
        assert_eq!(serde_json::to_value(&parsed_prep).unwrap(), prep_empty);
        let gate_empty = parsed_prep.queue_resume_gate.unwrap();
        assert_eq!(gate_empty.max_paused_queue_seq, Some(0));
        assert_eq!(gate_empty.max_paused_notification_seq, Some(0));
        assert_eq!(gate_empty.pending_notification_count, Some(0));
        assert!(gate_empty.is_confirmed_empty_all());
        assert!(!gate_empty.has_pending_old_work_to_confirm());

        // 2. Populated `notification_jobs` (2 pending) with empty `delivery_queue` ->
        //    `max_paused_queue_seq = Some(0)`, `max_paused_notification_seq = Some(2)`,
        //    `pending_notification_count = Some(2)`.
        let now = now_utc_ms();
        let (sess_id, inst_id) = {
            let mut store = state.store();
            let (sess_id, inst_id) = seed_instance(&mut store, "w1:p1", "sess-prep", 0x51, now);
            let s1 = enqueue_notif(
                &mut store,
                "ask_prep_1",
                NotificationKind::Success,
                1,
                &inst_id,
                now + 1,
            );
            let s2 = enqueue_notif(
                &mut store,
                "ask_prep_2",
                NotificationKind::Correction,
                2,
                &inst_id,
                now + 2,
            );
            assert_eq!((s1, s2), (1, 2));
            (sess_id, inst_id)
        };

        let inv_notif = handle_work_inventory(&state).unwrap();
        let parsed_inv2: DaemonWorkInventoryResult =
            serde_json::from_value(inv_notif.clone()).unwrap();
        assert_eq!(parsed_inv2.max_queue_seq, Some(0));
        assert_eq!(parsed_inv2.max_notification_seq, Some(2));
        assert_eq!(parsed_inv2.pending_notification_count, 2);
        assert_eq!(serde_json::to_value(&parsed_inv2).unwrap(), inv_notif);

        let prep_notif = handle_prepare_uninstall(
            &state,
            json!({ "continue_with_active_work": false, "purge_data": false }),
        )
        .unwrap();
        assert_eq!(prep_notif["allowed"], true);
        assert_eq!(prep_notif["max_queue_seq"], 0);
        assert_eq!(prep_notif["max_notification_seq"], 2);
        assert_eq!(prep_notif["pending_notification_count"], 2);
        let parsed_prep2: DaemonPrepareUninstallResult =
            serde_json::from_value(prep_notif.clone()).unwrap();
        assert!(parsed_prep2.allowed);
        assert_eq!(parsed_prep2.max_queue_seq, Some(0));
        assert_eq!(parsed_prep2.max_notification_seq, Some(2));
        assert_eq!(parsed_prep2.pending_notification_count, 2);
        assert_eq!(serde_json::to_value(&parsed_prep2).unwrap(), prep_notif);
        let gate_notif = parsed_prep2.queue_resume_gate.unwrap();
        assert_eq!(gate_notif.max_paused_queue_seq, Some(0));
        assert_eq!(gate_notif.max_paused_notification_seq, Some(2));
        assert_eq!(gate_notif.pending_notification_count, Some(2));
        assert!(gate_notif.has_pending_old_work_to_confirm());
        assert_eq!(
            notification_cutoff_from_gate_state(&state.queue_resume_gate_state()),
            Some(Some(2))
        );

        // 3. Blocking queued work (`allowed: false`) also returns typed notification diagnostics
        //    and round-trips identically through `DaemonPrepareUninstallResult`.
        {
            let store = state.store();
            store
                .connection()
                .execute_batch(&format!(
                    "INSERT INTO operations (
                        operation_id, principal_id, method, args_sha256, state, created_at, updated_at
                     ) VALUES (
                        'op_block_1', 'p_test', 'ask', 'sha256_block_1', 'pending', {now}, {now}
                     );
                     INSERT INTO delivery_queue (
                        message_id, operation_id, message_kind, origin_class, from_type, from_id,
                        auth_scope, target_host, target_session_id, target_instance_id, target_pane_id,
                        target_address, target_display, input_marker, rendered_envelope, subject,
                        state, claim_state, attempt_count, created_at, updated_at
                     ) VALUES (
                        'q_block_1', 'op_block_1', 'ask', 'peer', 'agent', '{inst_id}',
                        'ordinary', 'herdr', '{sess_id}', '{inst_id}', 'w1:p1',
                        'w1:p1', 'worker', 'm1', 'hello', 'subj',
                        'queued', 'unclaimed', 0, {now}, {now}
                     );"
                ))
                .unwrap();
        }
        let prep_blocked = handle_prepare_uninstall(
            &state,
            json!({ "continue_with_active_work": false, "purge_data": false }),
        )
        .unwrap();
        assert_eq!(prep_blocked["allowed"], false);
        assert_eq!(prep_blocked["max_notification_seq"], 2);
        assert_eq!(prep_blocked["pending_notification_count"], 2);
        let parsed_blocked: DaemonPrepareUninstallResult =
            serde_json::from_value(prep_blocked.clone()).unwrap();
        assert!(!parsed_blocked.allowed);
        assert_eq!(parsed_blocked.work.queued_count, 1);
        assert_eq!(parsed_blocked.max_queue_seq, Some(1));
        assert_eq!(parsed_blocked.max_notification_seq, Some(2));
        assert_eq!(parsed_blocked.pending_notification_count, 2);
        assert_eq!(serde_json::to_value(&parsed_blocked).unwrap(), prep_blocked);
    }

    #[test]
    fn resume_queue_preview_and_confirm_respect_independent_notification_cutoff_and_isolate_paused_targets()
     {
        let tmp = TempDir::new().unwrap();
        let state = make_control_test_state(&tmp);
        let now = now_utc_ms();

        let (inst_a_id, inst_b_id, seq_a_old, seq_b_paused, seq_c_ended, seq_a_post) = {
            let mut store = state.store();
            let (_sess_a, inst_a_id) = seed_instance(&mut store, "w1:p1", "sess-a", 0x61, now);
            let (sess_b, inst_b_id) = seed_instance(&mut store, "w1:p2", "sess-b", 0x62, now);
            let (_sess_c, inst_c_id) = seed_instance(&mut store, "w1:p3", "sess-c", 0x63, now);

            // Mark Target B paused by `delivery_unknown` and Target C ended.
            store
                .connection()
                .execute_batch(&format!(
                    "INSERT INTO target_queue_states (target_instance_id, target_host, target_session_id, paused_reason, paused_at, updated_at)
                     VALUES ('{inst_b_id}', 'herdr', '{sess_b}', 'delivery_unknown', {now}, {now});"
                ))
                .unwrap();
            store.end_instance(&inst_c_id, now + 1).unwrap();

            let s_a = enqueue_notif(
                &mut store,
                "ask_old_a",
                NotificationKind::Success,
                1,
                &inst_a_id,
                now + 2,
            );
            let s_b = enqueue_notif(
                &mut store,
                "ask_old_b",
                NotificationKind::Success,
                1,
                &inst_b_id,
                now + 3,
            );
            let s_c = enqueue_notif(
                &mut store,
                "ask_old_c",
                NotificationKind::Failure,
                1,
                &inst_c_id,
                now + 4,
            );
            // Post-cutoff notification arriving after uninstall gate was armed.
            let s_a_post = enqueue_notif(
                &mut store,
                "ask_new_a",
                NotificationKind::Correction,
                2,
                &inst_a_id,
                now + 5,
            );
            (inst_a_id, inst_b_id, s_a, s_b, s_c, s_a_post)
        };

        // Arm gate with `max_paused_queue_seq = Some(0)` (empty delivery_queue) and
        // `max_paused_notification_seq = Some(seq_c_ended)` (excludes `seq_a_post`).
        let armed = QueueResumeGateStore::arm_with_cutoffs(
            &state.paths.state_dir,
            state.paths.uid,
            QueuePauseReason::UninstallPreservedData,
            now + 4,
            Some(VERSION.to_string()),
            UninstallWorkSummary::default(),
            Some(0),
            Some(seq_c_ended),
            Some(3),
        )
        .unwrap();
        state.set_queue_resume_gate(Some(armed));

        // 1. Preview (`confirm: false`): strictly read-only, surfaces ONLY gated seqs <= seq_c_ended.
        let prev = handle_resume_queue(&state, json!({ "confirm": false })).unwrap();
        assert_eq!(prev["confirmed"], false);
        assert_eq!(prev["already_resumed"], false);
        assert_eq!(prev["resumed_queued_count"], 0);
        assert_eq!(prev["resumed_notification_count"], 1);
        assert_eq!(prev["resumed_notification_seqs"], json!([seq_a_old]));
        assert_eq!(prev["resumed_notification_targets"], json!([inst_a_id]));
        assert_eq!(prev["excluded_ended_notification_count"], 1);
        assert_eq!(
            prev["excluded_ended_notification_seqs"],
            json!([seq_c_ended])
        );
        assert_eq!(prev["paused_target_notification_count"], 1);
        assert_eq!(
            prev["paused_target_notification_seqs"],
            json!([seq_b_paused])
        );
        // Typed IPC struct MUST deserialize all 7 notification diagnostic fields and round-trip!
        let prev_typed: DaemonResumeQueueResult = serde_json::from_value(prev.clone()).unwrap();
        assert!(!prev_typed.confirmed);
        assert!(!prev_typed.already_resumed);
        assert_eq!(prev_typed.resumed_targets, vec![inst_a_id.clone()]);
        assert!(prev_typed.unknown_deliveries_remain_isolated);
        assert_eq!(prev_typed.resumed_notification_count, 1);
        assert_eq!(prev_typed.resumed_notification_seqs, vec![seq_a_old]);
        assert_eq!(
            prev_typed.resumed_notification_targets,
            vec![inst_a_id.clone()]
        );
        assert_eq!(prev_typed.excluded_ended_notification_count, 1);
        assert_eq!(
            prev_typed.excluded_ended_notification_seqs,
            vec![seq_c_ended]
        );
        assert_eq!(prev_typed.paused_target_notification_count, 1);
        assert_eq!(
            prev_typed.paused_target_notification_seqs,
            vec![seq_b_paused]
        );
        assert_eq!(serde_json::to_value(&prev_typed).unwrap(), prev);

        // Read-only invariant: ended job `seq_c_ended` is STILL `pending` after preview!
        {
            let store = state.store();
            assert_eq!(
                store
                    .get_notification_job_by_seq(seq_c_ended)
                    .unwrap()
                    .unwrap()
                    .state,
                NotificationJobState::Pending
            );
        }

        // 2. Confirm (`confirm: true`): skips ended job, isolates paused Target B, confirms disk
        //    + RAM gate, wakes only eligible Target A.
        let conf = handle_resume_queue(
            &state,
            json!({ "confirm": true, "confirmed_by": "test:confirm" }),
        )
        .unwrap();
        assert_eq!(conf["confirmed"], true);
        assert_eq!(conf["already_resumed"], false);
        assert_eq!(conf["resumed_notification_count"], 1);
        assert_eq!(conf["resumed_notification_seqs"], json!([seq_a_old]));
        assert_eq!(conf["resumed_notification_targets"], json!([inst_a_id]));
        assert_eq!(conf["excluded_ended_notification_count"], 1);
        assert_eq!(
            conf["excluded_ended_notification_seqs"],
            json!([seq_c_ended])
        );
        assert_eq!(conf["paused_target_notification_count"], 1);
        assert_eq!(
            conf["paused_target_notification_seqs"],
            json!([seq_b_paused])
        );
        let conf_typed: DaemonResumeQueueResult = serde_json::from_value(conf.clone()).unwrap();
        assert!(conf_typed.confirmed);
        assert!(!conf_typed.already_resumed);
        assert_eq!(conf_typed.resumed_targets, vec![inst_a_id.clone()]);
        assert_eq!(conf_typed.resumed_notification_count, 1);
        assert_eq!(conf_typed.resumed_notification_seqs, vec![seq_a_old]);
        assert_eq!(conf_typed.resumed_notification_targets, vec![inst_a_id]);
        assert_eq!(conf_typed.excluded_ended_notification_count, 1);
        assert_eq!(
            conf_typed.excluded_ended_notification_seqs,
            vec![seq_c_ended]
        );
        assert_eq!(conf_typed.paused_target_notification_count, 1);
        assert_eq!(
            conf_typed.paused_target_notification_seqs,
            vec![seq_b_paused]
        );
        assert!(!conf_typed.queue_resume_gate.as_ref().unwrap().paused);
        assert_eq!(serde_json::to_value(&conf_typed).unwrap(), conf);

        // Disk AND RAM gates are now confirmed (`paused: false`).
        let disk_after =
            QueueResumeGateStore::load_readonly(&state.paths.state_dir, state.paths.uid)
                .unwrap()
                .unwrap();
        assert!(!disk_after.paused);
        assert_eq!(
            notification_cutoff_from_gate_state(&state.queue_resume_gate_state()),
            None
        );

        // Verify SQLite state: ended job skipped, paused target B STILL paused & pending,
        // eligible old job & post-cutoff job still pending for Target A worker.
        {
            let store = state.store();
            let job_c = store
                .get_notification_job_by_seq(seq_c_ended)
                .unwrap()
                .unwrap();
            assert_eq!(job_c.state, NotificationJobState::Skipped);
            assert_eq!(job_c.error_code.as_deref(), Some("stale_instance"));

            let job_b = store
                .get_notification_job_by_seq(seq_b_paused)
                .unwrap()
                .unwrap();
            assert_eq!(job_b.state, NotificationJobState::Pending);
            let tqs_b = store.get_target_queue_state(&inst_b_id).unwrap().unwrap();
            assert_eq!(tqs_b.paused_reason.as_deref(), Some("delivery_unknown"));

            assert_eq!(
                store
                    .get_notification_job_by_seq(seq_a_old)
                    .unwrap()
                    .unwrap()
                    .state,
                NotificationJobState::Pending
            );
            assert_eq!(
                store
                    .get_notification_job_by_seq(seq_a_post)
                    .unwrap()
                    .unwrap()
                    .state,
                NotificationJobState::Pending
            );
        }

        // 3. Re-confirming is idempotent (`already_resumed: true`, 0 notifications, empty lists
        //    omitted on wire, typed round-trip exact).
        let conf2 = handle_resume_queue(&state, json!({ "confirm": true })).unwrap();
        assert_eq!(conf2["already_resumed"], true);
        assert_eq!(conf2["resumed_notification_count"], 0);
        assert_eq!(conf2["excluded_ended_notification_count"], 0);
        assert_eq!(conf2["paused_target_notification_count"], 0);
        assert!(conf2.get("resumed_notification_seqs").is_none());
        assert!(conf2.get("resumed_notification_targets").is_none());
        assert!(conf2.get("excluded_ended_notification_seqs").is_none());
        assert!(conf2.get("paused_target_notification_seqs").is_none());
        let conf2_typed: DaemonResumeQueueResult = serde_json::from_value(conf2.clone()).unwrap();
        assert!(conf2_typed.confirmed);
        assert!(conf2_typed.already_resumed);
        assert_eq!(conf2_typed.resumed_notification_count, 0);
        assert!(conf2_typed.resumed_notification_seqs.is_empty());
        assert!(conf2_typed.resumed_notification_targets.is_empty());
        assert_eq!(conf2_typed.excluded_ended_notification_count, 0);
        assert!(conf2_typed.excluded_ended_notification_seqs.is_empty());
        assert_eq!(conf2_typed.paused_target_notification_count, 0);
        assert!(conf2_typed.paused_target_notification_seqs.is_empty());
        assert_eq!(serde_json::to_value(&conf2_typed).unwrap(), conf2);
    }

    #[test]
    fn resume_queue_legacy_gate_without_notification_cutoff_fails_closed_for_notifications() {
        let tmp = TempDir::new().unwrap();
        let state = make_control_test_state(&tmp);
        let now = now_utc_ms();

        let seq1 = {
            let mut store = state.store();
            let (_sess_id, inst_id) = seed_instance(&mut store, "w1:p1", "sess-legacy", 0x71, now);
            enqueue_notif(
                &mut store,
                "ask_legacy_1",
                NotificationKind::Success,
                1,
                &inst_id,
                now + 1,
            )
        };

        // Write a legacy gate file with `max_paused_queue_seq: 0` and NO `max_paused_notification_seq`.
        let gate_path = QueueResumeGateStore::path_in(&state.paths.state_dir);
        let legacy_json = r#"{
            "schema_version": 1,
            "paused": true,
            "reason": "uninstall_preserved_data",
            "paused_at_ms": 1700000000000,
            "requires_user_confirmation": true,
            "unknown_deliveries_remain_isolated": true,
            "pending_snapshot": {
                "running_count": 0,
                "queued_count": 0,
                "delivery_unknown_count": 0,
                "source": "legacy"
            },
            "max_paused_queue_seq": 0
        }"#;
        fs::write(&gate_path, legacy_json).unwrap();
        let loaded = QueueResumeGateStore::load_readonly(&state.paths.state_dir, state.paths.uid)
            .unwrap()
            .unwrap();
        state.set_queue_resume_gate(Some(loaded));

        assert_eq!(
            notification_cutoff_from_gate_state(&state.queue_resume_gate_state()),
            Some(None)
        );
        let prev = handle_resume_queue(&state, json!({ "confirm": false })).unwrap();
        assert_eq!(prev["already_resumed"], false);
        assert_eq!(prev["resumed_queued_count"], 0);
        assert_eq!(prev["resumed_notification_count"], 1);
        assert_eq!(prev["resumed_notification_seqs"], json!([seq1]));
        let prev_typed: DaemonResumeQueueResult = serde_json::from_value(prev.clone()).unwrap();
        assert_eq!(prev_typed.resumed_notification_count, 1);
        assert_eq!(prev_typed.resumed_notification_seqs, vec![seq1]);
        assert_eq!(serde_json::to_value(&prev_typed).unwrap(), prev);

        let conf = handle_resume_queue(&state, json!({ "confirm": true })).unwrap();
        assert_eq!(conf["already_resumed"], false);
        assert_eq!(conf["resumed_notification_count"], 1);
        let conf_typed: DaemonResumeQueueResult = serde_json::from_value(conf.clone()).unwrap();
        assert_eq!(conf_typed.resumed_notification_count, 1);
        assert_eq!(conf_typed.resumed_notification_seqs, vec![seq1]);
        assert_eq!(serde_json::to_value(&conf_typed).unwrap(), conf);
        assert_eq!(
            notification_cutoff_from_gate_state(&state.queue_resume_gate_state()),
            None
        );
    }

    #[test]
    fn resume_queue_confirmed_empty_both_cutoffs_and_load_failed_semantics() {
        let tmp = TempDir::new().unwrap();
        let state = make_control_test_state(&tmp);
        let now = now_utc_ms();

        // 1. Confirmed-empty `(Some(0), Some(0), Some(0))` -> `already_resumed: true` on preview.
        let empty = QueueResumeGateStore::arm_with_cutoffs(
            &state.paths.state_dir,
            state.paths.uid,
            QueuePauseReason::UninstallPreservedData,
            now,
            Some(VERSION.to_string()),
            UninstallWorkSummary::default(),
            Some(0),
            Some(0),
            Some(0),
        )
        .unwrap();
        state.set_queue_resume_gate(Some(empty));
        let prev = handle_resume_queue(&state, json!({ "confirm": false })).unwrap();
        assert_eq!(prev["already_resumed"], true);
        assert_eq!(prev["resumed_notification_count"], 0);
        let prev_typed: DaemonResumeQueueResult = serde_json::from_value(prev.clone()).unwrap();
        assert!(prev_typed.already_resumed);
        assert_eq!(prev_typed.resumed_notification_count, 0);
        assert!(prev_typed.resumed_notification_seqs.is_empty());
        assert_eq!(serde_json::to_value(&prev_typed).unwrap(), prev);

        // 2. `QueueResumeGateState::LoadFailed` derives fail-closed `Some(None)`.
        assert_eq!(
            notification_cutoff_from_gate_state(&QueueResumeGateState::LoadFailed {
                reason: "corrupt".to_string()
            }),
            Some(None)
        );
        assert_eq!(
            notification_cutoff_from_gate_state(&QueueResumeGateState::None),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn resume_queue_confirm_disk_persist_failure_preserves_paused_ram_state() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tmp = TempDir::new().unwrap();
        let state = make_control_test_state(&tmp);
        let now = now_utc_ms();

        let armed = QueueResumeGateStore::arm_with_cutoffs(
            &state.paths.state_dir,
            state.paths.uid,
            QueuePauseReason::UninstallPreservedData,
            now,
            Some(VERSION.to_string()),
            UninstallWorkSummary::default(),
            Some(0),
            Some(5),
            Some(1),
        )
        .unwrap();
        state.set_queue_resume_gate(Some(armed));

        // Make `state_dir` read-only (`0500`) so `load_readonly` succeeds while atomic temp-file
        // creation inside `confirm_resume` fails -> RAM gate MUST remain paused!
        fs::set_permissions(&state.paths.state_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let err = handle_resume_queue(&state, json!({ "confirm": true }));
        fs::set_permissions(&state.paths.state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            err.is_err(),
            "disk persist failure must fail resume confirm"
        );
        assert!(
            state.is_queue_paused_pending_confirm(),
            "RAM gate MUST remain paused when disk confirmation fails"
        );
        assert_eq!(
            notification_cutoff_from_gate_state(&state.queue_resume_gate_state()),
            Some(Some(5))
        );
    }
}
