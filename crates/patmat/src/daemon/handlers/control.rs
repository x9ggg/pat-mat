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
    serde_json::to_value(res)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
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

fn collect_live_work_inventory(
    state: &DaemonState,
) -> Result<(UninstallWorkSummary, Option<i64>), PatmatError> {
    let mut snap = {
        let store = state.store();
        store.inspect_active_work()?
    };
    merge_surviving_exec_handles_into_summary(&state.paths, &mut snap.summary);
    Ok((snap.summary, snap.max_queue_seq))
}

/// Strictly read-only live work inventory (`running`, `queued`, `delivery_unknown`) for
/// `patmat uninstall --dry-run` / `--wait` and diagnostics (#46 AC3/AC4).
pub fn handle_work_inventory(state: &DaemonState) -> Result<Value, RpcError> {
    let (work, max_queue_seq) =
        collect_live_work_inventory(state).map_err(|e| RpcError::application(&e))?;
    let res = DaemonWorkInventoryResult {
        work,
        max_queue_seq,
        queue_resume_gate: state.queue_resume_gate(),
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

/// Atomic pre-uninstall verification & queue-gate arming under `queue_gate_lock` (#46 AC3/AC4):
/// - If `!continue_with_active_work` and ANY running, queued, or `delivery_unknown` task exists
///   (including tasks enqueued concurrently right before apply), returns `allowed: false` with the
///   exact up-to-date inventory so uninstall pauses cleanly without losing work.
/// - If allowed and `!purge_data`, atomically arms `queue-resume-gate.json` with the exact
///   `max_paused_queue_seq` and updates in-memory `state.queue_resume_gate` immediately so old
///   queued items cannot auto-deliver during or after reinstall.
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
    let (work, max_queue_seq) =
        collect_live_work_inventory(state).map_err(|e| RpcError::application(&e))?;

    if !parsed.continue_with_active_work && work.has_blocking_work() {
        let res = DaemonPrepareUninstallResult {
            allowed: false,
            work,
            max_queue_seq,
            queue_resume_gate: state.queue_resume_gate(),
        };
        return serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    let gate = if !parsed.purge_data {
        let armed = QueueResumeGateStore::arm_with_cutoff(
            &state.paths.state_dir,
            state.paths.uid,
            QueuePauseReason::UninstallPreservedData,
            now_utc_ms(),
            Some(VERSION.to_string()),
            work.clone(),
            max_queue_seq,
        )
        .map_err(|e| RpcError::application(&e))?;
        state.set_queue_resume_gate(Some(armed.clone()));
        Some(armed)
    } else {
        state.queue_resume_gate()
    };

    let res = DaemonPrepareUninstallResult {
        allowed: true,
        work,
        max_queue_seq,
        queue_resume_gate: gate,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

/// Preview or explicitly confirm resuming eligible confirmed-unsent queued items after
/// uninstall/reinstall (`patmat daemon resume-queue [--confirm]`, #46 AC3/AC4; ADR 0009, Q31).
///
/// Guarantees:
/// - `confirm: false` is strictly read-only and previews eligible queued vs isolated unknown items.
/// - `confirm: true` atomically excludes revoked/ended items, confirms `queue-resume-gate.json`
///   (`paused: false`, `unknown_deliveries_remain_isolated: true`), and nudges ONLY eligible
///   unpaused targets — `delivery_unknown` items ALWAYS remain isolated & paused for manual
///   `resolve_delivery`.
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
        let (gate, is_paused, preview_cutoff) = match state.queue_resume_gate_state() {
            QueueResumeGateState::LoadFailed { reason } => {
                match QueueResumeGateStore::load_readonly(&state.paths.state_dir, state.paths.uid) {
                    Ok(Some(rec)) => {
                        let paused = rec.has_pending_old_work_to_confirm();
                        let cutoff = if paused {
                            rec.max_paused_queue_seq
                        } else {
                            Some(0)
                        };
                        (Some(rec), paused, cutoff)
                    }
                    Ok(None) => (None, true, None),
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
                (Some(g), paused, cutoff)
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
                        (Some(rec), paused, cutoff)
                    }
                    Ok(None) => (None, false, Some(0)),
                    Err(disk_err) => {
                        let err = PatmatError::new(
                            ErrorCode::DaemonUnavailable,
                            format!("queue-resume-gate.json failed to load (fail-closed): {disk_err}"),
                        )
                        .with_stage("daemon");
                        return Err(RpcError::application(&err));
                    }
                }
            }
        };
        let preview = {
            let store = state.store();
            store
                .preview_queue_resume_eligibility_for_cutoff(preview_cutoff)
                .map_err(|e| RpcError::application(&e))?
        };
        let res = DaemonResumeQueueResult {
            confirmed: false,
            already_resumed: !is_paused,
            confirmed_at_ms: gate.as_ref().and_then(|g| g.confirmed_at_ms),
            confirmed_by: gate.as_ref().and_then(|g| g.confirmed_by.clone()),
            resumed_targets: preview.eligible_target_ids,
            resumed_queued_count: preview.eligible_queued_ids.len(),
            resumed_queued_ids: preview.eligible_queued_ids,
            excluded_revoked_count: preview.excluded_revoked_ids.len(),
            excluded_ended_count: preview.excluded_ended_ids.len(),
            isolated_delivery_unknown_count: preview.isolated_delivery_unknown_ids.len(),
            isolated_delivery_unknown_ids: preview.isolated_delivery_unknown_ids,
            unknown_deliveries_remain_isolated: true,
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

    let (elig, gate_after, already_resumed, wake_ids, targets_to_nudge) = {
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
        let (effective_gate, is_paused, cutoff) = match (ram_state, disk_gate) {
            (QueueResumeGateState::LoadFailed { .. }, Some(rec)) => {
                let paused = rec.has_pending_old_work_to_confirm();
                let cutoff = rec.max_paused_queue_seq;
                (Some(rec), paused, cutoff)
            }
            (QueueResumeGateState::LoadFailed { .. }, None) => {
                // Gate file was removed after a startup load failure: keep conservative `None`
                // cutoff for this confirmation and persist a clean confirmed record.
                (None, true, None)
            }
            (QueueResumeGateState::Loaded(ram_gate), disk_opt) => {
                let g = disk_opt.unwrap_or(ram_gate);
                let paused = g.has_pending_old_work_to_confirm();
                let cutoff = g.max_paused_queue_seq;
                (Some(g), paused, cutoff)
            }
            (QueueResumeGateState::None, Some(rec)) => {
                let paused = rec.has_pending_old_work_to_confirm();
                let cutoff = rec.max_paused_queue_seq;
                (Some(rec), paused, cutoff)
            }
            (QueueResumeGateState::None, None) => (None, false, Some(0)),
        };

        if !is_paused {
            // If an empty confirmed-zero gate (`paused: true, cutoff: Some(0)`, 0 active work)
            // is still marked `paused` on disk, confirm it cleanly while reporting `already_resumed`.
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
                if matches!(state.queue_resume_gate_state(), QueueResumeGateState::LoadFailed { .. }) {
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
            (preview, final_gate, true, Vec::new(), Vec::new())
        } else {
            let now = now_utc_ms();
            let elig = {
                let mut store = state.store();
                store
                    .prepare_queue_resume_eligibility_for_cutoff(now, cutoff)
                    .map_err(|e| RpcError::application(&e))?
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
                        QueueResumeGateRecord::armed_with_cutoff(
                            QueuePauseReason::UninstallPreservedData,
                            now,
                            Some(VERSION.to_string()),
                            UninstallWorkSummary::default(),
                            cutoff,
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
            // Nudge eligible targets PLUS any live unpaused target whose newer post-cutoff items
            // were queued behind a gated item that just got cancelled/excluded (`delivery_unknown`
            // targets have `paused_reason IS NOT NULL` and are NEVER returned here).
            let mut targets_to_nudge = elig.eligible_target_ids.clone();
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
            (elig, Some(final_gate), false, wake_ids, targets_to_nudge)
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

    let res = DaemonResumeQueueResult {
        confirmed: true,
        already_resumed,
        confirmed_at_ms: gate_after.as_ref().and_then(|g| g.confirmed_at_ms),
        confirmed_by: gate_after.as_ref().and_then(|g| g.confirmed_by.clone()),
        resumed_targets: elig.eligible_target_ids,
        resumed_queued_count: elig.eligible_queued_ids.len(),
        resumed_queued_ids: elig.eligible_queued_ids,
        excluded_revoked_count: elig.excluded_revoked_ids.len(),
        excluded_ended_count: elig.excluded_ended_ids.len(),
        isolated_delivery_unknown_count: elig.isolated_delivery_unknown_ids.len(),
        isolated_delivery_unknown_ids: elig.isolated_delivery_unknown_ids,
        unknown_deliveries_remain_isolated: true,
        queue_resume_gate: gate_after,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}
