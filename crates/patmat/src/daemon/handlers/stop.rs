//! `stop` IPC handler (Phase 2 Issue #29; ADR 0006).
//!
//! Safely interrupts a parent's own sub-agent managed turn while keeping its session alive, or
//! explicitly abandons a specified turn (`--turn N --abandon`):
//! - Stage 1 (short `child_instance_id` lock, NEVER holding `store()` across host calls):
//!   verifies parent-child ownership (`spawn_relations`) and `--turn N`, atomically transitions
//!   `managed_turns.state` to `stopping` (immediately blocking new turns and `steer`), and emits
//!   the host interrupt signal (`herdr agent send-keys ctrl+c` / `hc interrupt --timeout 5`).
//! - Stage 2 (ZERO `store()` lock, ZERO `child_instance_id` lock, ZERO `SubprocessLimiter`
//!   starvation): polls `inspect` at 100ms intervals until the child stops, exits, a concurrent
//!   `reply`/`dismiss` closes the turn, daemon shutdown begins, or the timeout expires.
//! - Stage 3 (short re-acquire of `child_instance_id` lock): atomically finalizes
//!   `stopping -> closed(interrupted)` (or `exited` on disappearance) and wakes `waiters.notify_ask`.
//!   NEVER overwrites a concurrent `closed(answered|refused|exited|abandoned)` terminal outcome.
//! - Late/stale `--turn N` is rejected with `OperationConflict` (exit 11) and sends ZERO interrupts.

use std::thread;
use std::time::{Duration, Instant};

use patmat_core::error::{DeliveryCertainty, ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::evidence::{ManagedTurnOutcome, ManagedTurnState, StopStatus};
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, is_id};
use patmat_host::{HostAddress, HostInterruptOutcome, VerifiedInstance};
use patmat_proto::{
    ClientKind, DEFAULT_STOP_TIMEOUT_SECONDS, MAX_STOP_TIMEOUT_SECONDS, OrdinaryParams, RpcError,
    StopArgs, StopResult, rpc_code,
};
use patmat_store::{
    ManagedTurnFinalizeResult, ManagedTurnRecord, OperationReservation, StopPrepareOutcome,
};
use serde_json::{Value, json};

use crate::daemon::handlers::ask::project_codex_caller_identity_with_rule;
use crate::daemon::handlers::card::load_patmat_config_or_warn;
use crate::daemon::handlers::steer::{
    is_confirmed_absent_or_replaced, live_child_incarnation_matches, resolve_live_child_for_parent,
};
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

enum StopPollVerdict {
    Stopped,
    Exited,
    ObservedClosed(ManagedTurnRecord),
    Unknown { last_status: Option<String> },
}

pub fn handle_stop(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                "Management clients cannot stop sub-agents directly; only the parent agent that spawned the sub-agent may stop it.",
            )
            .with_stage("auth")
            .with_next_step("Run `patmat stop` from the parent agent session inside herdr or the Herdr app."),
        ));
    }

    let parsed: OrdinaryParams<StopArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid stop parameters: {e}"),
        )
    })?;

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let Some(host_kind) = parsed.caller.host else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotInHost,
                "Not inside herdr or the Herdr app (neither HERDR_ENV=1 nor HC_TERMINAL_ID is set). Start this agent inside one of them, then try again.",
            )
            .with_stage("identity"),
        ));
    };

    let operation_id = parsed
        .operation_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "stop requires a client-generated operation_id",
                )
                .with_stage("admission"),
            )
        })?
        .to_string();
    if !is_id(IdKind::Operation, &operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {operation_id}"),
            )
            .with_stage("admission"),
        ));
    }

    let target_input = parsed.args.child.trim();
    if target_input.is_empty() || target_input.starts_with('-') || target_input.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid child target: {target_input}"),
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }
    if parsed.args.turn.is_some_and(|t| t <= 0) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "--turn must be >= 1")
                .with_stage("validation")
                .with_host(host_kind.as_str()),
        ));
    }
    if parsed.args.abandon && parsed.args.turn.is_none() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "stop --abandon requires --turn N to prevent abandoning the wrong turn.",
            )
            .with_stage("validation")
            .with_host(host_kind.as_str())
            .with_next_step(format!(
                "Run `patmat result --child {target_input}` to confirm the turn number, then pass `--turn N --abandon`."
            )),
        ));
    }
    let timeout_secs = parsed
        .args
        .timeout_seconds
        .unwrap_or(DEFAULT_STOP_TIMEOUT_SECONDS);
    if timeout_secs == 0 || timeout_secs > MAX_STOP_TIMEOUT_SECONDS {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "stop timeout_seconds must be between 1 and {MAX_STOP_TIMEOUT_SECONDS} (got {timeout_secs})"
                ),
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }

    // 1. Verify caller identity against live host (or daemon-held `dsh`) state (NO SQLite lock held).
    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);
    let caller = match crate::daemon::dsh::identify_caller_if_dsh(
        state,
        &parsed.caller,
        peer.pid,
        client_kind,
    ) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;
    let (Some(caller_pane), Some(mut caller_agent)) =
        (caller.pane_id.clone(), caller.agent.clone())
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "Cannot verify caller agent identity; stop requires a live verified agent caller.",
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let Some(caller_incarnation) = caller_agent
        .identity_verified
        .then(|| caller_agent.incarnation.clone())
        .flatten()
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "Caller agent at {caller_pane} lacks verified incarnation evidence (Q11); cannot authorize stop."
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&caller_pane),
        ));
    };

    // 2. Reconcile caller session/instance and check idempotent operation_id replay.
    let (sess_rec, caller_rec) = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = state.store();
        let sess_rec = store
            .upsert_workspace_session(
                caller.session.host,
                &caller.session.session_name,
                &caller.session.endpoint,
                &caller.session.host_generation,
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        let caller_rec = store
            .reconcile_instance(
                &sess_rec.session_id,
                &caller_pane,
                &caller_agent.kind,
                &caller_incarnation,
                caller_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        (sess_rec, caller_rec)
    };

    let canonical_args = json!({
        "host": host_kind.as_str(),
        "session_id": sess_rec.session_id,
        "caller_instance_id": caller_rec.instance_id,
        "child": target_input,
        "turn": parsed.args.turn,
        "abandon": parsed.args.abandon,
        "timeout_seconds": timeout_secs,
    });
    let canonical_bytes = serde_json::to_vec(&canonical_args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    {
        let store = state.store();
        if let Some(OperationReservation::Replay {
            state: op_state,
            outcome_json,
            ..
        }) = store
            .check_operation_replay(
                &operation_id,
                &caller_rec.instance_id,
                "stop",
                &canonical_bytes,
            )
            .map_err(|e| RpcError::application(&e))?
        {
            return replay_stop_outcome(
                &operation_id,
                &op_state,
                outcome_json.as_deref(),
                host_kind,
            );
        }
    }

    // 3. Project verified Codex thread claim under caller lock, then drop strictly before child lock.
    {
        let caller_lock = state.instance_locks.lock_for(&caller_rec.instance_id);
        let _caller_guard = caller_lock.lock().unwrap_or_else(|e| e.into_inner());
        let prev_name = caller_agent.name.clone();
        let (cfg, _) = load_patmat_config_or_warn(&state.paths);
        caller_agent = project_codex_caller_identity_with_rule(
            adapter,
            host_kind,
            &caller.session,
            &caller_pane,
            caller_agent,
            &caller_incarnation,
            &parsed.caller,
            now,
            cfg.naming.default_full_name,
        )
        .map_err(|e| RpcError::application(&e))?;
        if caller_agent.name != prev_name {
            let mut store = state.store();
            store
                .reconcile_instance(
                    &sess_rec.session_id,
                    &caller_pane,
                    &caller_agent.kind,
                    &caller_incarnation,
                    caller_agent.name.as_deref(),
                    now,
                    random_16,
                )
                .map_err(|e| RpcError::application(&e))?;
        }
    }

    // 4. Resolve target child under short session lock; wake any archived waiters immediately.
    let (resolved_opt, archived_reconcile) = resolve_live_child_for_parent(
        state,
        adapter,
        host_kind,
        &caller.session,
        &sess_rec.session_id,
        &caller_rec.instance_id,
        target_input,
        "stop",
        true,
        now,
    )
    .map_err(|e| RpcError::application(&e))?;
    for ask_id in &archived_reconcile {
        state.waiters.notify_ask(ask_id);
    }

    let Some(resolved) = resolved_opt else {
        // Child already disappeared/exited: if reconciliation just archived an open turn on the
        // parent's child as `closed(exited)`, report that truthful `exited` outcome!
        if let Some(archived_ask_id) = archived_reconcile.first() {
            let mt_opt = {
                let store = state.store();
                store
                    .get_managed_turn_by_ask_id(archived_ask_id)
                    .ok()
                    .flatten()
            };
            if let Some(mt) = mt_opt {
                if parsed.args.turn.is_none() || parsed.args.turn == Some(mt.turn) {
                    let child_pane = {
                        let store = state.store();
                        store
                            .get_instance(&mt.child_instance_id)
                            .ok()
                            .flatten()
                            .map(|i| i.pane_id)
                            .unwrap_or_default()
                    };
                    let res = StopResult {
                        operation_id: operation_id.clone(),
                        ask_id: mt.ask_id.clone(),
                        turn: mt.turn,
                        turn_state: ManagedTurnState::Closed,
                        terminal_outcome: Some(ManagedTurnOutcome::Exited),
                        stop_status: StopStatus::Exited,
                        host: host_kind,
                        session_id: sess_rec.session_id,
                        parent_instance_id: caller_rec.instance_id,
                        child_instance_id: mt.child_instance_id,
                        child_address: target_input.to_string(),
                        pane_id: child_pane,
                        message: format!(
                            "Sub-agent {target_input} exited; turn {} (ask {}) archived as exited.",
                            mt.turn, mt.ask_id
                        ),
                        warnings: Vec::new(),
                        error: None,
                    };
                    return serde_json::to_value(res)
                        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
                }
            }
        }
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::TargetGone,
                format!("sub-agent {target_input} is no longer live."),
            )
            .with_stage("stop")
            .with_host(host_kind.as_str())
            .with_target(target_input),
        ));
    };

    let target_agent = resolved.agent;
    let child_incarnation = resolved.incarnation;
    let child_rec = resolved.record;
    let child_display = target_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|n| format!("{n}@{}", target_agent.pane_id))
        .unwrap_or_else(|| target_agent.pane_id.clone());
    let child_addr = HostAddress {
        session: caller.session.clone(),
        pane_id: target_agent.pane_id.clone(),
    };

    // -------------------------------------------------------------------------
    // Path A: Explicit manual abandon (`stop <child> --turn N --abandon`)
    // -------------------------------------------------------------------------
    if parsed.args.abandon {
        let req_turn = parsed.args.turn.expect("validated abandon requires turn");
        let target_lock = state.instance_locks.lock_for(&child_rec.instance_id);
        let _target_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());

        let reservation = {
            let mut store = state.store();
            store
                .reserve_operation(
                    &operation_id,
                    &caller_rec.instance_id,
                    "stop",
                    &canonical_bytes,
                    now,
                )
                .map_err(|e| RpcError::application(&e))?
        };
        if let OperationReservation::Replay {
            state: op_state,
            outcome_json,
            ..
        } = reservation
        {
            return replay_stop_outcome(
                &operation_id,
                &op_state,
                outcome_json.as_deref(),
                host_kind,
            );
        }

        let fail_op = |err: PatmatError| -> RpcError {
            finish_stop_op_err(state, &operation_id, "failed", err)
        };

        // Best-effort live check (NO SQLite lock held) to warn if still working or detect exit.
        let mut warnings = Vec::new();
        let mut observed_status = target_agent.status.clone();
        match match crate::daemon::dsh::inspect_if_dsh(state, &child_addr) {
            Some(res) => res,
            None => adapter.inspect(&child_addr, now_utc_ms()),
        } {
            Ok(live) => {
                observed_status = live.status.clone();
                let child_inst_live = {
                    let store = state.store();
                    store.get_instance(&child_rec.instance_id)
                }
                .map_err(fail_op)?;
                if let Some(ref inst) = child_inst_live {
                    if !live_child_incarnation_matches(
                        host_kind,
                        &live,
                        &target_agent.kind,
                        &child_incarnation,
                        inst,
                    ) {
                        if host_kind == HostKind::Hc && !live.listed {
                            match check_hc_transient_live(
                                state,
                                adapter,
                                &child_addr,
                                &sess_rec.session_id,
                                &target_agent.kind,
                                &child_incarnation,
                                inst,
                            ) {
                                HcTransientCheck::ConfirmedTransient => {
                                    warnings.push(format!(
                                        "{child_display} still appeared to be running a foreground command; --abandon closed turn {req_turn} as abandoned without confirming the process stopped."
                                    ));
                                }
                                HcTransientCheck::Unknown => {
                                    warnings.push(format!(
                                        "Could not confirm live host status for {child_display} on hc; instance and reservation were preserved while --abandon closed turn {req_turn} as abandoned."
                                    ));
                                }
                                HcTransientCheck::NotTransient => {
                                    let end_now = now_utc_ms();
                                    let archived = {
                                        let mut store = state.store();
                                        store
                                            .end_instance_archive_turns_and_release_reservation(
                                                &child_rec.instance_id,
                                                end_now,
                                            )
                                            .unwrap_or_default()
                                    };
                                    state
                                        .prompts
                                        .observe_unblocked(&child_rec.instance_id, end_now);
                                    for id in archived {
                                        state.waiters.notify_ask(&id);
                                    }
                                }
                            }
                        } else if is_confirmed_absent_or_replaced(
                            host_kind,
                            &live,
                            &target_agent.kind,
                        ) {
                            let end_now = now_utc_ms();
                            let archived = {
                                let mut store = state.store();
                                store
                                    .end_instance_archive_turns_and_release_reservation(
                                        &child_rec.instance_id,
                                        end_now,
                                    )
                                    .unwrap_or_default()
                            };
                            state
                                .prompts
                                .observe_unblocked(&child_rec.instance_id, end_now);
                            for id in archived {
                                state.waiters.notify_ask(&id);
                            }
                        } else {
                            warnings.push(format!(
                                "Could not verify live incarnation for {child_display}; instance and reservation were preserved while --abandon closed turn {req_turn} as abandoned."
                            ));
                        }
                    } else if live.status == "working" {
                        warnings.push(format!(
                            "{child_display} still appeared to be working; --abandon closed turn {req_turn} as abandoned without confirming the process stopped."
                        ));
                    }
                }
                if host_kind == HostKind::Hc {
                    if let Some(native_parent) = live
                        .raw
                        .get("tokens")
                        .and_then(|t| t.get("parent"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        if native_parent != caller_pane {
                            return Err(fail_op(
                                PatmatError::new(
                                    ErrorCode::NotParent,
                                    format!(
                                        "{target_input} is not a sub-agent you started (host parent={native_parent}, caller={caller_pane})."
                                    ),
                                )
                                .with_stage("authorization")
                                .with_host("hc")
                                .with_target(target_input),
                            ));
                        }
                    }
                }
            }
            Err(e) if e.code == ErrorCode::TargetNotFound => {
                let end_now = now_utc_ms();
                let archived = {
                    let mut store = state.store();
                    store
                        .end_instance_archive_turns_and_release_reservation(
                            &child_rec.instance_id,
                            end_now,
                        )
                        .unwrap_or_default()
                };
                state
                    .prompts
                    .observe_unblocked(&child_rec.instance_id, end_now);
                for id in archived {
                    state.waiters.notify_ask(&id);
                }
            }
            Err(_) => {}
        }

        let abandon_res = {
            let mut store = state.store();
            store.abandon_managed_turn(
                &child_rec.instance_id,
                &caller_rec.instance_id,
                target_input,
                req_turn,
                now_utc_ms(),
            )
        };
        let finalized = match abandon_res {
            Ok(r) => r,
            Err(err) => {
                let replaced = if err.code == ErrorCode::NotParent {
                    let store = state.store();
                    store
                        .has_replaced_child_on_pane(
                            &sess_rec.session_id,
                            &target_agent.pane_id,
                            &caller_rec.instance_id,
                            &child_rec.instance_id,
                        )
                        .unwrap_or(false)
                } else {
                    false
                };
                if replaced {
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::StaleInstance,
                            format!(
                                "{target_input} at {} is a replacement instance and not the sub-agent you started.",
                                target_agent.pane_id
                            ),
                        )
                        .with_stage("authorization")
                        .with_host(host_kind.as_str())
                        .with_target(target_input),
                    ));
                }
                return Err(fail_op(err.with_host(host_kind.as_str())));
            }
        };

        let result = match finalized {
            ManagedTurnFinalizeResult::ClosedNow(mt) => {
                let sync_now = now_utc_ms();
                state
                    .prompts
                    .observe_unblocked(&child_rec.instance_id, sync_now);
                let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                    state,
                    adapter,
                    &caller.session,
                    &child_rec.instance_id,
                    &target_agent.pane_id,
                    &observed_status,
                    None,
                    None,
                    None,
                    sync_now,
                );
                drop(_target_guard);
                state.waiters.notify_ask(&mt.ask_id);
                state.queue.nudge_target(&child_rec.instance_id);
                StopResult {
                    operation_id: operation_id.clone(),
                    ask_id: mt.ask_id.clone(),
                    turn: mt.turn,
                    turn_state: ManagedTurnState::Closed,
                    terminal_outcome: Some(ManagedTurnOutcome::Abandoned),
                    stop_status: StopStatus::Abandoned,
                    host: host_kind,
                    session_id: sess_rec.session_id,
                    parent_instance_id: caller_rec.instance_id,
                    child_instance_id: child_rec.instance_id,
                    child_address: child_display.clone(),
                    pane_id: target_agent.pane_id,
                    message: format!(
                        "Abandoned {} turn {} (ask {}, terminal_outcome=abandoned); session preserved.",
                        child_display, mt.turn, mt.ask_id
                    ),
                    warnings,
                    error: None,
                }
            }
            ManagedTurnFinalizeResult::AlreadyClosed(mt) => {
                let sync_now = now_utc_ms();
                state
                    .prompts
                    .observe_unblocked(&child_rec.instance_id, sync_now);
                let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                    state,
                    adapter,
                    &caller.session,
                    &child_rec.instance_id,
                    &target_agent.pane_id,
                    &observed_status,
                    None,
                    None,
                    None,
                    sync_now,
                );
                drop(_target_guard);
                state.waiters.notify_ask(&mt.ask_id);
                state.queue.nudge_target(&child_rec.instance_id);
                build_already_closed_result(
                    &operation_id,
                    &mt,
                    None,
                    host_kind,
                    &sess_rec.session_id,
                    &caller_rec.instance_id,
                    &child_rec.instance_id,
                    &child_display,
                    &target_agent.pane_id,
                    false,
                )
            }
            ManagedTurnFinalizeResult::StillOpen(mt) => {
                return Err(fail_op(
                    PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!(
                            "turn {} (ask {}) could not be abandoned (state={}).",
                            mt.turn,
                            mt.ask_id,
                            mt.state.as_str()
                        ),
                    )
                    .with_stage("state")
                    .with_host(host_kind.as_str())
                    .with_request_id(&mt.ask_id),
                ));
            }
        };

        persist_stop_result(state, &operation_id, "completed", &result);
        return serde_json::to_value(result)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    // -------------------------------------------------------------------------
    // Path B: Normal `stop <child> [--turn N]` — 3-Stage Protocol (ADR 0006)
    // -------------------------------------------------------------------------
    // Stage 1: Hold SINGLE `child_rec.instance_id` lock (NEVER hold `store()` across host calls).
    let target_lock = state.instance_locks.lock_for(&child_rec.instance_id);
    let target_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());

    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                &operation_id,
                &caller_rec.instance_id,
                "stop",
                &canonical_bytes,
                now,
            )
            .map_err(|e| RpcError::application(&e))?
    };
    if let OperationReservation::Replay {
        state: op_state,
        outcome_json,
        ..
    } = reservation
    {
        return replay_stop_outcome(&operation_id, &op_state, outcome_json.as_deref(), host_kind);
    }

    let fail_op =
        |err: PatmatError| -> RpcError { finish_stop_op_err(state, &operation_id, "failed", err) };

    // 1a. Verify authoritative ownership & live instance row in SQLite before inspecting host.
    let child_inst_live = {
        let store = state.store();
        let rel = store.get_spawn_relation_any(&child_rec.instance_id);
        let inst = store.get_instance(&child_rec.instance_id);
        let replaced = store
            .has_replaced_child_on_pane(
                &sess_rec.session_id,
                &target_agent.pane_id,
                &caller_rec.instance_id,
                &child_rec.instance_id,
            )
            .unwrap_or(false);
        drop(store);
        let rel = rel.map_err(fail_op)?;
        let Some(rel) = rel else {
            if replaced {
                return Err(fail_op(
                    PatmatError::new(
                        ErrorCode::StaleInstance,
                        format!(
                            "{target_input} at {} is a replacement instance and not the sub-agent you started.",
                            target_agent.pane_id
                        ),
                    )
                    .with_stage("authorization")
                    .with_host(host_kind.as_str())
                    .with_target(target_input),
                ));
            }
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::NotParent,
                    format!(
                        "{target_input} is not a sub-agent you started; only the parent agent that started it can stop it."
                    ),
                )
                .with_stage("authorization")
                .with_host(host_kind.as_str())
                .with_target(target_input)
                .with_next_step("Only the parent agent that spawned this sub-agent can stop it."),
            ));
        };
        if rel.parent_instance_id != caller_rec.instance_id || rel.session_id != sess_rec.session_id
        {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::NotParent,
                    format!(
                        "{target_input} is not a sub-agent you started; only the parent agent that started it can stop it."
                    ),
                )
                .with_stage("authorization")
                .with_host(host_kind.as_str())
                .with_target(target_input)
                .with_next_step("Only the parent agent that spawned this sub-agent can stop it."),
            ));
        }
        if rel.ended_at.is_some() {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!(
                        "{target_input} ({}) is already closed.",
                        target_agent.pane_id
                    ),
                )
                .with_stage("stop")
                .with_host(host_kind.as_str())
                .with_target(&target_agent.pane_id),
            ));
        }
        inst.map_err(fail_op)?
            .filter(|i| i.ended_at.is_none())
            .ok_or_else(|| {
                fail_op(
                    PatmatError::new(
                        ErrorCode::TargetGone,
                        format!(
                            "{target_input} ({}) is no longer live.",
                            target_agent.pane_id
                        ),
                    )
                    .with_stage("stop")
                    .with_host(host_kind.as_str())
                    .with_target(&target_agent.pane_id),
                )
            })?
    };

    // 1b. Re-inspect live child on host BEFORE mutating `managed_turns` (NO SQLite lock held).
    let live_child = match match crate::daemon::dsh::inspect_if_dsh(state, &child_addr) {
        Some(res) => res,
        None => adapter.inspect(&child_addr, now_utc_ms()),
    } {
        Ok(mut live) => {
            let matches_inc = live_child_incarnation_matches(
                host_kind,
                &live,
                &target_agent.kind,
                &child_incarnation,
                &child_inst_live,
            );
            if !matches_inc {
                let confirmed_gone = if host_kind == HostKind::Hc && !live.listed {
                    match check_hc_transient_live(
                        state,
                        adapter,
                        &child_addr,
                        &sess_rec.session_id,
                        &target_agent.kind,
                        &child_incarnation,
                        &child_inst_live,
                    ) {
                        HcTransientCheck::ConfirmedTransient => {
                            // Foreground command is actively running on `hc`: treat as `"working"` so
                            // Stage 1c never misclassifies it as `child_already_idle`.
                            live.status = "working".to_string();
                            false
                        }
                        HcTransientCheck::Unknown => {
                            return Err(fail_op(
                                PatmatError::new(
                                    ErrorCode::ReadFailed,
                                    format!(
                                        "Failed to confirm live status for {target_input} ({}) on hc; instance, turn, and reservation preserved.",
                                        target_agent.pane_id
                                    ),
                                )
                                .with_stage("stop")
                                .with_host("hc")
                                .with_target(&target_agent.pane_id)
                                .with_retry_safe(true),
                            ));
                        }
                        HcTransientCheck::NotTransient => true,
                    }
                } else if is_confirmed_absent_or_replaced(host_kind, &live, &target_agent.kind) {
                    true
                } else {
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::IdentityUnverified,
                            format!(
                                "{target_input} ({}) lacks verified incarnation evidence before stop; instance, turn, and reservation preserved.",
                                target_agent.pane_id
                            ),
                        )
                        .with_stage("identity")
                        .with_host(host_kind.as_str())
                        .with_target(&target_agent.pane_id),
                    ));
                };
                if confirmed_gone {
                    let end_now = now_utc_ms();
                    let archived = {
                        let mut store = state.store();
                        store
                            .end_instance_archive_turns_and_release_reservation(
                                &child_rec.instance_id,
                                end_now,
                            )
                            .unwrap_or_default()
                    };
                    state
                        .prompts
                        .observe_unblocked(&child_rec.instance_id, end_now);
                    drop(target_guard);
                    for id in &archived {
                        state.waiters.notify_ask(id);
                    }
                    if let Some(res) = build_exited_result_from_archived(
                        state,
                        &operation_id,
                        &archived,
                        parsed.args.turn,
                        host_kind,
                        &sess_rec.session_id,
                        &caller_rec.instance_id,
                        &child_rec.instance_id,
                        &child_display,
                        &target_agent.pane_id,
                    ) {
                        persist_stop_result(state, &operation_id, "completed", &res);
                        return serde_json::to_value(res)
                            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
                    }
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::StaleInstance,
                            format!(
                                "{target_input} ({}) changed incarnation or exited before stop; no interrupt sent.",
                                target_agent.pane_id
                            ),
                        )
                        .with_stage("identity")
                        .with_host(host_kind.as_str())
                        .with_target(&target_agent.pane_id),
                    ));
                }
            }
            if host_kind == HostKind::Hc {
                if let Some(native_parent) = live
                    .raw
                    .get("tokens")
                    .and_then(|t| t.get("parent"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    if native_parent != caller_pane {
                        return Err(fail_op(
                            PatmatError::new(
                                ErrorCode::NotParent,
                                format!(
                                    "{target_input} is not a sub-agent you started (host parent={native_parent}, caller={caller_pane})."
                                ),
                            )
                            .with_stage("authorization")
                            .with_host("hc")
                            .with_target(target_input),
                        ));
                    }
                }
            }
            live
        }
        Err(e) if e.code == ErrorCode::TargetNotFound => {
            let end_now = now_utc_ms();
            let archived = {
                let mut store = state.store();
                store
                    .end_instance_archive_turns_and_release_reservation(
                        &child_rec.instance_id,
                        end_now,
                    )
                    .unwrap_or_default()
            };
            state
                .prompts
                .observe_unblocked(&child_rec.instance_id, end_now);
            drop(target_guard);
            for id in &archived {
                state.waiters.notify_ask(id);
            }
            if let Some(res) = build_exited_result_from_archived(
                state,
                &operation_id,
                &archived,
                parsed.args.turn,
                host_kind,
                &sess_rec.session_id,
                &caller_rec.instance_id,
                &child_rec.instance_id,
                &child_display,
                &target_agent.pane_id,
            ) {
                persist_stop_result(state, &operation_id, "completed", &res);
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("{target_input} ({}) is already gone.", target_agent.pane_id),
                )
                .with_stage("stop")
                .with_host(host_kind.as_str())
                .with_target(&target_agent.pane_id),
            ));
        }
        Err(e) => {
            return Err(fail_op(
                PatmatError::new(
                    e.code,
                    format!(
                        "Host {} inspection failed before stop (code={}); instance, turn, and reservation preserved.",
                        host_kind.as_str(),
                        e.code.as_str()
                    ),
                )
                .with_stage("inspection")
                .with_host(host_kind.as_str())
                .with_target(&target_agent.pane_id)
                .with_recovery(e.recovery)
                .with_retry_safe(e.retry_safe)
                .normalized(),
            ));
        }
    };

    // 1c. Lazily sync an `active` turn whose child already went idle on the host without replying
    //     to `awaiting_reply` BEFORE `prepare_turn_stop_for_child`, so `stop` never sends `ctrl+c`
    //     to an already-idle child or fabricates `interrupted` (ADR 0006 / #29).
    let child_already_idle = live_child.status == "idle" || live_child.status == "done";
    if child_already_idle {
        let mut store = state.store();
        if let Ok(Some(open)) = store.get_open_managed_turn(&child_rec.instance_id) {
            let turn_matches = parsed.args.turn.is_none_or(|t| t == open.turn);
            if turn_matches && open.state == ManagedTurnState::Active {
                let _ = store.mark_turn_awaiting_reply(&open.ask_id, now_utc_ms());
            }
        }
    }

    // 1d. Atomically validate turn & transition `active -> stopping` in SQLite (blocking new turns!).
    let prep = {
        let mut store = state.store();
        store.prepare_turn_stop_for_child(
            &child_rec.instance_id,
            &caller_rec.instance_id,
            target_input,
            parsed.args.turn,
            now_utc_ms(),
        )
    }
    .map_err(|e| fail_op(e.with_host(host_kind.as_str())))?;

    let (stopping_turn, already_stopping) = match prep {
        StopPrepareOutcome::AlreadyClosed { turn, current_open } => {
            let sync_now = now_utc_ms();
            state
                .prompts
                .observe_unblocked(&child_rec.instance_id, sync_now);
            let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                state,
                adapter,
                &caller.session,
                &child_rec.instance_id,
                &target_agent.pane_id,
                &live_child.status,
                None,
                None,
                Some(&live_child.raw),
                sync_now,
            );
            drop(target_guard);
            let res = build_already_closed_result(
                &operation_id,
                &turn,
                current_open.as_ref(),
                host_kind,
                &sess_rec.session_id,
                &caller_rec.instance_id,
                &child_rec.instance_id,
                &child_display,
                &target_agent.pane_id,
                parsed.args.turn.is_some(),
            );
            persist_stop_result(state, &operation_id, "completed", &res);
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }
        StopPrepareOutcome::AwaitingReply(mt) => {
            if matches!(live_child.status.as_str(), "working" | "blocked") {
                let transitioned = {
                    let mut store = state.store();
                    store.begin_turn_stopping(&mt.ask_id, now_utc_ms())
                }
                .map_err(fail_op)?;
                if !transitioned {
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::OperationConflict,
                            format!(
                                "turn {} (ask {}) changed state concurrently before stopping.",
                                mt.turn, mt.ask_id
                            ),
                        )
                        .with_stage("state")
                        .with_host(host_kind.as_str())
                        .with_request_id(&mt.ask_id),
                    ));
                }
                let mut updated = mt;
                updated.state = ManagedTurnState::Stopping;
                (updated, false)
            } else {
                // Child already finished executing idle without replying; NEVER fake `interrupted`!
                // Sync the `awaiting_reply` projection so sidebar/cards stay aligned with SQLite.
                let sync_now = now_utc_ms();
                state
                    .prompts
                    .observe_unblocked(&child_rec.instance_id, sync_now);
                let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                    state,
                    adapter,
                    &caller.session,
                    &child_rec.instance_id,
                    &target_agent.pane_id,
                    &live_child.status,
                    None,
                    None,
                    Some(&live_child.raw),
                    sync_now,
                );
                return Err(fail_op(
                    PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!(
                            "sub-agent {target_input} turn {} (ask {}) is already idle in awaiting_reply (not actively running); refusing to mark as interrupted.",
                            mt.turn, mt.ask_id
                        ),
                    )
                    .with_stage("state")
                    .with_host(host_kind.as_str())
                    .with_target(&child_display)
                    .with_request_id(&mt.ask_id)
                    .with_next_step(format!(
                        "Continue this turn with `patmat steer {target_input}` or explicitly abandon it with `patmat stop {target_input} --turn {} --abandon`.",
                        mt.turn
                    )),
                ));
            }
        }
        StopPrepareOutcome::Stopping {
            turn,
            was_already_stopping,
        } => (turn, was_already_stopping),
    };

    // MF-1 & MF-2: Immediately invalidate any RAM-only `prompt_id` and project `stopping`
    // progress under our already-held `target_guard` (ZERO `store()` held across host I/O)
    // before Stage 2 polling begins.
    let stopping_sync_now = now_utc_ms();
    state
        .prompts
        .observe_unblocked(&child_rec.instance_id, stopping_sync_now);
    let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
        state,
        adapter,
        &caller.session,
        &child_rec.instance_id,
        &target_agent.pane_id,
        &live_child.status,
        None,
        None,
        Some(&live_child.raw),
        stopping_sync_now,
    );

    // 1e. Emit host interrupt signal ONCE while holding `child_rec.instance_id` lock (so no new
    //     turn can open before the signal is sent) and NEVER holding `store()` lock.
    //     If a previous `stop` already put this turn into `stopping` and the child is now idle,
    //     reap directly without emitting a redundant signal.
    let poll_verdict = if already_stopping && child_already_idle {
        drop(target_guard);
        StopPollVerdict::Stopped
    } else {
        let child_verified = VerifiedInstance {
            instance_id: child_rec.instance_id.clone(),
            session: caller.session.clone(),
            pane_id: target_agent.pane_id.clone(),
            kind: target_agent.kind.clone(),
            incarnation: child_incarnation.clone(),
        };
        let intr_res =
            crate::daemon::dsh::interrupt_turn_or_host(state, adapter, &child_verified);

        // Release `child_rec.instance_id` lock strictly BEFORE Stage 2 polling!
        drop(target_guard);

        match intr_res {
            Err(e) if matches!(e.code, ErrorCode::TargetGone | ErrorCode::TargetNotFound) => {
                StopPollVerdict::Exited
            }
            Err(e) => {
                // Host interrupt failed or timed out; route through Stage 3 lock check so a concurrent
                // `reply`/`dismiss` is never masked while keeping an open turn safely in `stopping`.
                StopPollVerdict::Unknown {
                    last_status: Some(format!("interrupt_error: {}", e.code.as_str())),
                }
            }
            Ok(intr_ev) => {
                // -----------------------------------------------------------------
                // Stage 2: Poll confirmation with ZERO `store()` lock, ZERO
                // `child_instance_id` lock, and ZERO `SubprocessLimiter` starvation!
                // -----------------------------------------------------------------
                match intr_ev.outcome {
                    HostInterruptOutcome::Stopped => StopPollVerdict::Stopped,
                    HostInterruptOutcome::Exited => StopPollVerdict::Exited,
                    HostInterruptOutcome::StillWorking | HostInterruptOutcome::Unknown => {
                        // `hc interrupt --timeout 5` already waited up to 5s inside `hc`.
                        let extra_budget = if host_kind == HostKind::Hc {
                            timeout_secs.saturating_sub(5)
                        } else {
                            timeout_secs
                        };
                        poll_until_stopped(
                            state,
                            adapter,
                            host_kind,
                            &child_addr,
                            &sess_rec.session_id,
                            &target_agent.kind,
                            &child_incarnation,
                            &child_inst_live,
                            &stopping_turn.ask_id,
                            Duration::from_secs(extra_budget),
                        )?
                    }
                    HostInterruptOutcome::SignalSent => poll_until_stopped(
                        state,
                        adapter,
                        host_kind,
                        &child_addr,
                        &sess_rec.session_id,
                        &target_agent.kind,
                        &child_incarnation,
                        &child_inst_live,
                        &stopping_turn.ask_id,
                        Duration::from_secs(timeout_secs),
                    )?,
                }
            }
        }
    };

    // -------------------------------------------------------------------------
    // Stage 3: Short re-acquire of `child_rec.instance_id` lock for atomic
    // SQLite finalization — NEVER overwriting a concurrent `closed(...)`!
    // -------------------------------------------------------------------------
    let (result, op_state, notify_asks) = {
        let _final_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());
        match poll_verdict {
            StopPollVerdict::Stopped => {
                let fin = {
                    let mut store = state.store();
                    store.finalize_stopping_turn(
                        &stopping_turn.ask_id,
                        ManagedTurnOutcome::Interrupted,
                        now_utc_ms(),
                    )
                }
                .map_err(|e| finish_stop_op_err(state, &operation_id, "failed", e))?;
                match fin {
                    ManagedTurnFinalizeResult::ClosedNow(mt) => {
                        let sync_now = now_utc_ms();
                        state
                            .prompts
                            .observe_unblocked(&child_rec.instance_id, sync_now);
                        let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                            state,
                            adapter,
                            &caller.session,
                            &child_rec.instance_id,
                            &target_agent.pane_id,
                            "idle",
                            None,
                            None,
                            None,
                            sync_now,
                        );
                        (
                            StopResult {
                                operation_id: operation_id.clone(),
                                ask_id: mt.ask_id.clone(),
                                turn: mt.turn,
                                turn_state: ManagedTurnState::Closed,
                                terminal_outcome: Some(ManagedTurnOutcome::Interrupted),
                                stop_status: StopStatus::Interrupted,
                                host: host_kind,
                                session_id: sess_rec.session_id,
                                parent_instance_id: caller_rec.instance_id,
                                child_instance_id: child_rec.instance_id,
                                child_address: child_display.clone(),
                                pane_id: target_agent.pane_id,
                                message: format!(
                                    "Interrupted {} turn {} (ask {}); session preserved for follow-up turns.",
                                    child_display, mt.turn, mt.ask_id
                                ),
                                warnings: Vec::new(),
                                error: None,
                            },
                            "completed",
                            vec![mt.ask_id],
                        )
                    }
                    ManagedTurnFinalizeResult::AlreadyClosed(mt) => {
                        let sync_now = now_utc_ms();
                        state
                            .prompts
                            .observe_unblocked(&child_rec.instance_id, sync_now);
                        let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                            state,
                            adapter,
                            &caller.session,
                            &child_rec.instance_id,
                            &target_agent.pane_id,
                            "idle",
                            None,
                            None,
                            None,
                            sync_now,
                        );
                        (
                            build_already_closed_result(
                                &operation_id,
                                &mt,
                                None,
                                host_kind,
                                &sess_rec.session_id,
                                &caller_rec.instance_id,
                                &child_rec.instance_id,
                                &child_display,
                                &target_agent.pane_id,
                                false,
                            ),
                            "completed",
                            vec![mt.ask_id],
                        )
                    }
                    ManagedTurnFinalizeResult::StillOpen(mt) => (
                        build_unknown_stop_result(
                            &operation_id,
                            &mt,
                            host_kind,
                            &sess_rec.session_id,
                            &caller_rec.instance_id,
                            &child_rec.instance_id,
                            &child_display,
                            &target_agent.pane_id,
                            target_input,
                            &format!(
                                "Managed turn {} (ask {}) did not remain in stopping state during finalization.",
                                mt.turn, mt.ask_id
                            ),
                        ),
                        "unknown",
                        Vec::new(),
                    ),
                }
            }
            StopPollVerdict::Exited => {
                let end_now = now_utc_ms();
                let (archived, reloaded) = {
                    let mut store = state.store();
                    let archived = store
                        .end_instance_archive_turns_and_release_reservation(
                            &child_rec.instance_id,
                            end_now,
                        )
                        .map_err(|e| finish_stop_op_err(state, &operation_id, "failed", e))?;
                    let reloaded = store
                        .get_managed_turn_by_ask_id(&stopping_turn.ask_id)
                        .map_err(|e| finish_stop_op_err(state, &operation_id, "failed", e))?;
                    (archived, reloaded)
                };
                state
                    .prompts
                    .observe_unblocked(&child_rec.instance_id, end_now);
                let archived_this_turn = archived.iter().any(|id| id == &stopping_turn.ask_id);
                let res = match reloaded {
                    Some(mt)
                        if archived_this_turn
                            && mt.terminal_outcome == Some(ManagedTurnOutcome::Exited) =>
                    {
                        StopResult {
                            operation_id: operation_id.clone(),
                            ask_id: mt.ask_id.clone(),
                            turn: mt.turn,
                            turn_state: ManagedTurnState::Closed,
                            terminal_outcome: Some(ManagedTurnOutcome::Exited),
                            stop_status: StopStatus::Exited,
                            host: host_kind,
                            session_id: sess_rec.session_id,
                            parent_instance_id: caller_rec.instance_id,
                            child_instance_id: child_rec.instance_id,
                            child_address: child_display.clone(),
                            pane_id: target_agent.pane_id,
                            message: format!(
                                "Sub-agent {} exited during stop; turn {} (ask {}) archived as exited.",
                                child_display, mt.turn, mt.ask_id
                            ),
                            warnings: Vec::new(),
                            error: None,
                        }
                    }
                    Some(mt) => build_already_closed_result(
                        &operation_id,
                        &mt,
                        None,
                        host_kind,
                        &sess_rec.session_id,
                        &caller_rec.instance_id,
                        &child_rec.instance_id,
                        &child_display,
                        &target_agent.pane_id,
                        false,
                    ),
                    None => build_unknown_stop_result(
                        &operation_id,
                        &stopping_turn,
                        host_kind,
                        &sess_rec.session_id,
                        &caller_rec.instance_id,
                        &child_rec.instance_id,
                        &child_display,
                        &target_agent.pane_id,
                        target_input,
                        "Managed turn record disappeared during stop finalization.",
                    ),
                };
                let mut to_notify = archived;
                if !to_notify.iter().any(|id| id == &stopping_turn.ask_id) {
                    to_notify.push(stopping_turn.ask_id.clone());
                }
                (res, "completed", to_notify)
            }
            StopPollVerdict::ObservedClosed(observed) => {
                let sync_now = now_utc_ms();
                state
                    .prompts
                    .observe_unblocked(&child_rec.instance_id, sync_now);
                let latest = {
                    let store = state.store();
                    store
                        .get_managed_turn_by_ask_id(&observed.ask_id)
                        .ok()
                        .flatten()
                        .unwrap_or(observed)
                };
                let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                    state,
                    adapter,
                    &caller.session,
                    &child_rec.instance_id,
                    &target_agent.pane_id,
                    "idle",
                    None,
                    None,
                    None,
                    sync_now,
                );
                let res = build_already_closed_result(
                    &operation_id,
                    &latest,
                    None,
                    host_kind,
                    &sess_rec.session_id,
                    &caller_rec.instance_id,
                    &child_rec.instance_id,
                    &child_display,
                    &target_agent.pane_id,
                    false,
                );
                (res, "completed", vec![latest.ask_id])
            }
            StopPollVerdict::Unknown { last_status } => {
                // Re-check SQLite under lock in case `reply`/`dismiss` committed right at timeout!
                let latest = {
                    let store = state.store();
                    store
                        .get_managed_turn_by_ask_id(&stopping_turn.ask_id)
                        .ok()
                        .flatten()
                };
                if let Some(mt) = latest {
                    if mt.state == ManagedTurnState::Closed {
                        let sync_now = now_utc_ms();
                        state
                            .prompts
                            .observe_unblocked(&child_rec.instance_id, sync_now);
                        let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                            state,
                            adapter,
                            &caller.session,
                            &child_rec.instance_id,
                            &target_agent.pane_id,
                            "idle",
                            None,
                            None,
                            None,
                            sync_now,
                        );
                        let res = build_already_closed_result(
                            &operation_id,
                            &mt,
                            None,
                            host_kind,
                            &sess_rec.session_id,
                            &caller_rec.instance_id,
                            &child_rec.instance_id,
                            &child_display,
                            &target_agent.pane_id,
                            false,
                        );
                        (res, "completed", vec![mt.ask_id])
                    } else {
                        let status_note = last_status
                            .as_deref()
                            .map(|s| format!(" (last observed status: {s})"))
                            .unwrap_or_default();
                        let res = build_unknown_stop_result(
                            &operation_id,
                            &mt,
                            host_kind,
                            &sess_rec.session_id,
                            &caller_rec.instance_id,
                            &child_rec.instance_id,
                            &child_display,
                            &target_agent.pane_id,
                            target_input,
                            &format!(
                                "Timed out after {timeout_secs}s waiting for {child_display} turn {} (ask {}) to stop{status_note}; turn remains in stopping and new turns are blocked.",
                                mt.turn, mt.ask_id
                            ),
                        );
                        (res, "unknown", Vec::new())
                    }
                } else {
                    let res = build_unknown_stop_result(
                        &operation_id,
                        &stopping_turn,
                        host_kind,
                        &sess_rec.session_id,
                        &caller_rec.instance_id,
                        &child_rec.instance_id,
                        &child_display,
                        &target_agent.pane_id,
                        target_input,
                        &format!(
                            "Timed out after {timeout_secs}s waiting for {child_display} turn {} to stop.",
                            stopping_turn.turn
                        ),
                    );
                    (res, "unknown", Vec::new())
                }
            }
        }
    };

    for ask_id in notify_asks {
        state.waiters.notify_ask(&ask_id);
    }
    if result.turn_state == ManagedTurnState::Closed {
        state.queue.nudge_target(&result.child_instance_id);
    }

    persist_stop_result(state, &operation_id, op_state, &result);
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn poll_until_stopped(
    state: &DaemonState,
    adapter: &dyn patmat_host::HostAdapter,
    host_kind: HostKind,
    child_addr: &HostAddress,
    sess_id: &str,
    expected_kind: &str,
    child_incarnation: &patmat_core::identity::Incarnation,
    child_inst_live: &patmat_store::InstanceRecord,
    ask_id: &str,
    budget: Duration,
) -> Result<StopPollVerdict, RpcError> {
    let deadline = Instant::now() + budget;

    loop {
        if state.is_stopping() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DaemonStopping,
                    format!(
                        "patmat daemon is shutting down while stopping ask {ask_id}; turn remains in stopping."
                    ),
                )
                .with_stage("daemon")
                .with_host(host_kind.as_str())
                .with_request_id(ask_id),
            ));
        }

        // Brief read-only SQLite check (lock dropped immediately) to exit early if concurrent
        // `reply` or `dismiss` already closed this turn!
        {
            let store = state.store();
            if let Ok(Some(mt)) = store.get_managed_turn_by_ask_id(ask_id) {
                if mt.state == ManagedTurnState::Closed {
                    return Ok(StopPollVerdict::ObservedClosed(mt));
                }
            }
        }

        // Single bounded host inspect (acquires 1 of 16 SubprocessLimiter slots, NO store lock!).
        let last_status = match match crate::daemon::dsh::inspect_if_dsh(state, child_addr) {
            Some(res) => res,
            None => adapter.inspect(child_addr, now_utc_ms()),
        } {
            Ok(live) => {
                if !live_child_incarnation_matches(
                    host_kind,
                    &live,
                    expected_kind,
                    child_incarnation,
                    child_inst_live,
                ) {
                    if host_kind == HostKind::Hc && !live.listed {
                        match check_hc_transient_live(
                            state,
                            adapter,
                            child_addr,
                            sess_id,
                            expected_kind,
                            child_incarnation,
                            child_inst_live,
                        ) {
                            HcTransientCheck::ConfirmedTransient => Some("working".to_string()),
                            HcTransientCheck::Unknown => Some("unknown".to_string()),
                            HcTransientCheck::NotTransient => return Ok(StopPollVerdict::Exited),
                        }
                    } else if is_confirmed_absent_or_replaced(host_kind, &live, expected_kind) {
                        return Ok(StopPollVerdict::Exited);
                    } else {
                        Some("unknown".to_string())
                    }
                } else if live.status == "idle" || live.status == "done" {
                    return Ok(StopPollVerdict::Stopped);
                } else {
                    Some(live.status)
                }
            }
            Err(e) if e.code == ErrorCode::TargetNotFound => {
                return Ok(StopPollVerdict::Exited);
            }
            Err(_) => Some("unknown".to_string()),
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(StopPollVerdict::Unknown { last_status });
        }
        // Sleep with ZERO locks and ZERO SubprocessLimiter slots held!
        thread::sleep(remaining.min(STOP_POLL_INTERVAL));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HcTransientCheck {
    ConfirmedTransient,
    NotTransient,
    Unknown,
}

/// Distinguish confirmed `hc` transient foreground command, confirmed absence, and query failure
/// (SPEC-W3) without ever holding `store()` across `roster_snapshot()` or acquiring
/// `session_reconcile_lock` while a caller may hold `child_instance_lock`.
pub(crate) fn check_hc_transient_live(
    state: &DaemonState,
    adapter: &dyn patmat_host::HostAdapter,
    child_addr: &HostAddress,
    sess_id: &str,
    expected_kind: &str,
    child_incarnation: &patmat_core::identity::Incarnation,
    child_inst_live: &patmat_store::InstanceRecord,
) -> HcTransientCheck {
    let Ok(snap) = adapter.roster_snapshot(&child_addr.session, now_utc_ms()) else {
        return HcTransientCheck::Unknown;
    };
    let snap_agents = crate::daemon::dsh::augment_roster(state, &child_addr.session, snap.agents);
    if snap_agents.iter().any(|a| {
        a.pane_id == child_addr.pane_id
            && live_child_incarnation_matches(
                HostKind::Hc,
                a,
                expected_kind,
                child_incarnation,
                child_inst_live,
            )
    }) {
        return HcTransientCheck::ConfirmedTransient;
    }
    let store = state.store();
    let Ok(preserved) = collect_preserved_live_panes(
        &store,
        HostKind::Hc,
        sess_id,
        &snap_agents,
        &snap.transient_live,
    ) else {
        return HcTransientCheck::Unknown;
    };
    if preserved.iter().any(|p| p == &child_addr.pane_id) {
        HcTransientCheck::ConfirmedTransient
    } else {
        HcTransientCheck::NotTransient
    }
}

#[allow(clippy::too_many_arguments)]
fn build_already_closed_result(
    operation_id: &str,
    closed_turn: &ManagedTurnRecord,
    current_open: Option<&ManagedTurnRecord>,
    host_kind: HostKind,
    session_id: &str,
    parent_instance_id: &str,
    child_instance_id: &str,
    child_display: &str,
    pane_id: &str,
    explicit_turn_requested: bool,
) -> StopResult {
    let outcome_str = closed_turn
        .terminal_outcome
        .map(ManagedTurnOutcome::as_str)
        .unwrap_or("closed");
    let detail = if let Some(open) = current_open {
        format!(
            "Sub-agent {child_display} turn {} (ask {}) is already closed ({outcome_str}); active turn {} (ask {}) was not interrupted.",
            closed_turn.turn, closed_turn.ask_id, open.turn, open.ask_id
        )
    } else if explicit_turn_requested {
        format!(
            "Sub-agent {child_display} turn {} (ask {}) is already closed ({outcome_str}); terminal state preserved.",
            closed_turn.turn, closed_turn.ask_id
        )
    } else {
        format!(
            "Sub-agent {child_display} turn {} (ask {}) already closed concurrently ({outcome_str}); stop preserved the existing terminal outcome.",
            closed_turn.turn, closed_turn.ask_id
        )
    };
    let next_step = match closed_turn.terminal_outcome {
        Some(ManagedTurnOutcome::Answered | ManagedTurnOutcome::Refused) => format!(
            "Retrieve the committed reply with `patmat result {}`.",
            closed_turn.ask_id
        ),
        _ => format!(
            "Inspect turn state with `patmat result {}` before starting a new turn.",
            closed_turn.ask_id
        ),
    };
    let err = PatmatError::new(ErrorCode::OperationConflict, detail.clone())
        .with_stage("state")
        .with_host(host_kind.as_str())
        .with_target(child_display)
        .with_request_id(&closed_turn.ask_id)
        .with_operation_id(operation_id)
        .with_recovery(ErrorRecovery::Terminal)
        .with_retry_safe(false)
        .with_next_step(next_step)
        .normalized();
    StopResult {
        operation_id: operation_id.to_string(),
        ask_id: closed_turn.ask_id.clone(),
        turn: closed_turn.turn,
        turn_state: ManagedTurnState::Closed,
        terminal_outcome: closed_turn.terminal_outcome,
        stop_status: StopStatus::AlreadyClosed,
        host: host_kind,
        session_id: session_id.to_string(),
        parent_instance_id: parent_instance_id.to_string(),
        child_instance_id: child_instance_id.to_string(),
        child_address: child_display.to_string(),
        pane_id: pane_id.to_string(),
        message: detail,
        warnings: Vec::new(),
        error: Some(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_unknown_stop_result(
    operation_id: &str,
    mt: &ManagedTurnRecord,
    host_kind: HostKind,
    session_id: &str,
    parent_instance_id: &str,
    child_instance_id: &str,
    child_display: &str,
    pane_id: &str,
    target_input: &str,
    detail: &str,
) -> StopResult {
    let err = PatmatError::new(ErrorCode::OperationUnknown, detail.to_string())
        .with_stage("stop")
        .with_host(host_kind.as_str())
        .with_target(child_display)
        .with_request_id(&mt.ask_id)
        .with_operation_id(operation_id)
        .with_delivery(DeliveryCertainty::Unknown)
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Inspect {target_input} live, retry `patmat stop {target_input} --turn {}`, close it with `patmat dismiss {target_input} --force`, or explicitly abandon this turn with `patmat stop {target_input} --turn {} --abandon`.",
            mt.turn, mt.turn
        ))
        .normalized();
    StopResult {
        operation_id: operation_id.to_string(),
        ask_id: mt.ask_id.clone(),
        turn: mt.turn,
        turn_state: mt.state,
        terminal_outcome: mt.terminal_outcome,
        stop_status: StopStatus::Unknown,
        host: host_kind,
        session_id: session_id.to_string(),
        parent_instance_id: parent_instance_id.to_string(),
        child_instance_id: child_instance_id.to_string(),
        child_address: child_display.to_string(),
        pane_id: pane_id.to_string(),
        message: detail.to_string(),
        warnings: Vec::new(),
        error: Some(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_exited_result_from_archived(
    state: &DaemonState,
    operation_id: &str,
    archived: &[String],
    expected_turn: Option<i64>,
    host_kind: HostKind,
    session_id: &str,
    parent_instance_id: &str,
    child_instance_id: &str,
    child_display: &str,
    pane_id: &str,
) -> Option<StopResult> {
    let ask_id = archived.first()?;
    let mt = {
        let store = state.store();
        store.get_managed_turn_by_ask_id(ask_id).ok().flatten()
    }?;
    if expected_turn.is_some() && expected_turn != Some(mt.turn) {
        return None;
    }
    Some(StopResult {
        operation_id: operation_id.to_string(),
        ask_id: mt.ask_id.clone(),
        turn: mt.turn,
        turn_state: ManagedTurnState::Closed,
        terminal_outcome: Some(ManagedTurnOutcome::Exited),
        stop_status: StopStatus::Exited,
        host: host_kind,
        session_id: session_id.to_string(),
        parent_instance_id: parent_instance_id.to_string(),
        child_instance_id: child_instance_id.to_string(),
        child_address: child_display.to_string(),
        pane_id: pane_id.to_string(),
        message: format!(
            "Sub-agent {child_display} exited; turn {} (ask {}) archived as exited.",
            mt.turn, mt.ask_id
        ),
        warnings: Vec::new(),
        error: None,
    })
}

fn persist_stop_result(state: &DaemonState, operation_id: &str, op_state: &str, res: &StopResult) {
    if let Ok(res_json) = serde_json::to_string(res) {
        let mut store = state.store();
        let _ = store.finish_operation(
            operation_id,
            op_state,
            Some(&res.ask_id),
            Some(&res_json),
            now_utc_ms(),
        );
    }
}

fn finish_stop_op_err(
    state: &DaemonState,
    operation_id: &str,
    op_state: &str,
    mut err: PatmatError,
) -> RpcError {
    let err_json = Some(err.to_persisted_json().to_string());
    let finish_res = {
        let mut store = state.store();
        store.finish_operation(
            operation_id,
            op_state,
            None,
            err_json.as_deref(),
            now_utc_ms(),
        )
    };
    if let Err(persist_err) = finish_res {
        err = err.with_operation_id(operation_id);
        err.message = format!(
            "{} (additionally, failed to persist stop operation {operation_id} state '{op_state}': {})",
            err.message, persist_err.message
        );
    }
    RpcError::application(&err)
}

fn replay_stop_outcome(
    operation_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
    host_kind: HostKind,
) -> Result<Value, RpcError> {
    if matches!(op_state, "completed" | "unknown") {
        if let Some(raw) = outcome_json {
            if let Ok(res) = serde_json::from_str::<StopResult>(raw) {
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
        }
    }
    if op_state == "failed" {
        if let Some(raw) = outcome_json {
            if let Ok(err) = serde_json::from_str::<PatmatError>(raw) {
                return Err(RpcError::application(&err));
            }
        }
    }
    Err(RpcError::application(
        &PatmatError::new(
            ErrorCode::OperationUnknown,
            format!(
                "stop operation {operation_id} is already in state '{op_state}'; inspect the sub-agent before retrying."
            ),
        )
        .with_stage("admission")
        .with_host(host_kind.as_str())
        .with_operation_id(operation_id),
    ))
}
