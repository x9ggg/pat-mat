//! `dismiss` IPC handler (Issue #10; rulings Q3, Q8, Q11, Q12, Q13, Q20, Q24).
//!
//! Enforces daemon-recorded authoritative parent-child ownership (`spawn_relations`):
//! - Host `parent` labels/tokens alone NEVER authorize dismissal (Q24).
//! - Non-parent ordinary callers are rejected EVEN WITH `--force` (`not_parent`, exit 9).
//! - Working children are protected by default (`child_working`, exit 11); `--force` bypasses ONLY
//!   working-state protection and still verifies real parent-child ownership and live incarnations.
//! - Reinspects the exact target immediately before closing and closes only the child (or its
//!   original created tab when that tab still holds solely that one verified pane), never affecting
//!   peers or unrelated work.

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::ManagedTurnState;
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::ids::{IdKind, is_id};
use patmat_host::herdr::{
    HERDR_SPAWN_TERMINAL_KIND, HERDR_SPAWN_TERMINAL_SOURCE, herdr_codex_spawn_terminal_incarnation,
};
use patmat_host::{
    DismissSpec, HostAdapter, HostAddress, HostAgent, TransientLiveAgent, VerifiedInstance,
    WorkspaceSession,
};
use patmat_proto::{ClientKind, DismissArgs, DismissResult, OrdinaryParams, RpcError, rpc_code};
use patmat_store::{InstanceRecord, OperationReservation, TerminatedQueueOutcome};
use serde_json::{Value, json};

use crate::daemon::handlers::ask::project_codex_caller_identity_with_rule;
use crate::daemon::handlers::card::load_patmat_config_or_warn;
use crate::daemon::handlers::me::live_agent_matches_instance;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

pub fn handle_dismiss(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<DismissArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid dismiss parameters: {e}"),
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
                    "dismiss requires a client-generated operation_id",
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

    let target_input = parsed.args.full_name.trim();
    if target_input.is_empty() || target_input.starts_with('-') || target_input.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid target: {target_input}"),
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
                "Cannot verify caller agent identity; dismiss requires a live verified agent caller.",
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
                    "Caller agent at {caller_pane} lacks verified incarnation evidence (Q11); cannot authorize dismiss."
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&caller_pane),
        ));
    };

    // 1b. Reconcile caller session/instance and check idempotent `operation_id` replay/conflict
    //     BEFORE resolving the live target (MF-15), so replaying a completed or failed dismiss
    //     still returns the recorded outcome even after the child is already closed.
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
        "full_name": target_input,
        "force": parsed.args.force,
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
                "dismiss",
                &canonical_bytes,
            )
            .map_err(|e| RpcError::application(&e))?
        {
            return replay_dismiss_outcome(
                &operation_id,
                &op_state,
                outcome_json.as_deref(),
                host_kind,
            );
        }
    }

    // 1c. Project verified Codex thread claim (`sid` + auto-name) on herdr when not replaying (F8).
    //     Drop caller lock strictly before resolving child or acquiring `child_rec.instance_id` lock.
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

    // 2. Resolve live target within the caller's verified workspace session & reconcile child
    //    under the session reconciliation lock (rulings Q13, Q24 step 1, MF-04, MF-10).
    enum ResolvedDismissTarget {
        Live(Box<(HostAgent, Incarnation, InstanceRecord)>),
        ReplacedPreTurnChild { pane_id: String },
    }

    let (resolved_target, terminated_during_reconcile, unblocked_inst_id) = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

        let snapshot = adapter
            .roster_snapshot(&caller.session, now)
            .map_err(|e| RpcError::application(&e))?;
        let roster = crate::daemon::dsh::augment_roster(state, &caller.session, snapshot.agents);
        let target_agent = match resolve_dismiss_target(&roster, target_input, host_kind) {
            Ok(agent) => agent,
            Err(resolve_err)
                if host_kind == HostKind::Hc
                    && is_roster_absence_dismiss_error(&resolve_err, &roster, target_input) =>
            {
                try_resolve_hc_transient_dismiss_target(
                    state,
                    adapter,
                    &caller.session,
                    &sess_rec.session_id,
                    &caller_rec.instance_id,
                    &caller_pane,
                    target_input,
                    parsed.args.force,
                    &roster,
                    &snapshot.transient_live,
                    now,
                    resolve_err,
                )
                .map_err(|e| RpcError::application(&e))?
            }
            Err(e) => return Err(RpcError::application(&e)),
        };

        if let Some(child_incarnation) = target_agent
            .identity_verified
            .then(|| target_agent.incarnation.clone())
            .flatten()
        {
            let mut store = state.store();
            let (child_rec, terminated) = store
                .reconcile_instance_with_archived_turns_detailed(
                    &sess_rec.session_id,
                    &target_agent.pane_id,
                    &target_agent.kind,
                    &child_incarnation,
                    target_agent.name.as_deref(),
                    now,
                    random_16,
                )
                .map_err(|e| RpcError::application(&e))?;
            (
                ResolvedDismissTarget::Live(Box::new((target_agent, child_incarnation, child_rec))),
                terminated,
                None,
            )
        } else if let Some(placeholder_inc) = (host_kind == HostKind::Herdr)
            .then(|| herdr_codex_spawn_terminal_incarnation(&target_agent))
            .flatten()
        {
            // Clean pre-turn-1 `herdr` `codex` child (`agent_session` null/absent, non-empty
            // `terminal_id`): authorize ONLY when SQLite holds a matching live
            // `herdr:spawn_terminal` child row with an active `spawn_relations` record.
            let mut store = state.store();
            let existing = store
                .get_live_instance_on_pane(&sess_rec.session_id, &target_agent.pane_id)
                .map_err(|e| RpcError::application(&e))?;
            if let Some(inst) = existing {
                if inst.kind == "codex"
                    && inst.incarnation_kind == placeholder_inc.kind
                    && inst.incarnation_value == placeholder_inc.value
                {
                    let has_active_rel = store
                        .get_active_spawn_relation(&inst.instance_id)
                        .map_err(|e| RpcError::application(&e))?
                        .is_some();
                    if has_active_rel {
                        (
                            ResolvedDismissTarget::Live(Box::new((
                                target_agent,
                                placeholder_inc,
                                inst,
                            ))),
                            TerminatedQueueOutcome::default(),
                            None,
                        )
                    } else {
                        return Err(RpcError::application(
                            &PatmatError::new(
                                ErrorCode::IdentityUnverified,
                                format!(
                                    "Target {} ({}) lacks verified incarnation evidence (Q11); cannot authorize dismiss.",
                                    target_input, target_agent.pane_id
                                ),
                            )
                            .with_stage("identity")
                            .with_host(host_kind.as_str())
                            .with_target(&target_agent.pane_id),
                        ));
                    }
                } else {
                    // Terminal was replaced (`term_Y != term_X`) or pane reverted to cold codex:
                    // end the stale live row immediately and fail closed with 0 host closes.
                    // Never auto-escalate to `end_spawn_relation`, never delete historical
                    // parent-child evidence, and never swallow `end_instance` or ownership query
                    // failures.
                    let end_res = store
                        .end_instance_archive_turns_and_release_reservation_detailed(
                            &inst.instance_id,
                            now,
                        );
                    let owned_prior_res = store.has_replaced_child_on_pane(
                        &sess_rec.session_id,
                        &target_agent.pane_id,
                        &caller_rec.instance_id,
                        "",
                    );
                    let terminated = match end_res {
                        Ok(a) => a,
                        Err(end_err) => {
                            let msg = match owned_prior_res {
                                Ok(true) => format!(
                                    "{target_input} at {} is a replacement instance (stale_instance) and was not closed, but failed to mark prior stale instance {} ended: {}",
                                    target_agent.pane_id, inst.instance_id, end_err.message
                                ),
                                Ok(false) => format!(
                                    "{target_input} at {} changed incarnation and was not closed, but failed to mark prior stale instance {} ended: {}",
                                    target_agent.pane_id, inst.instance_id, end_err.message
                                ),
                                Err(query_err) => format!(
                                    "{target_input} at {} changed incarnation and was not closed, but failed to mark prior stale instance {} ended ({}) and failed to verify prior ownership ({})",
                                    target_agent.pane_id,
                                    inst.instance_id,
                                    end_err.message,
                                    query_err.message
                                ),
                            };
                            return Err(RpcError::application(
                                &PatmatError::new(ErrorCode::StoreFailure, msg)
                                    .with_stage("store")
                                    .with_host(host_kind.as_str())
                                    .with_target(&target_agent.pane_id)
                                    .with_operation_id(&operation_id),
                            ));
                        }
                    };
                    drop(store);
                    let owned_prior = match owned_prior_res {
                        Ok(v) => v,
                        Err(e) => {
                            state.prompts.observe_unblocked(&inst.instance_id, now);
                            for ask_id in terminated.ended_ask_ids {
                                state.waiters.notify_ask(&ask_id);
                            }
                            for target_id in terminated.notification_target_ids {
                                state.queue.nudge_target(&target_id);
                            }
                            return Err(RpcError::application(&e));
                        }
                    };
                    if owned_prior {
                        (
                            ResolvedDismissTarget::ReplacedPreTurnChild {
                                pane_id: target_agent.pane_id.clone(),
                            },
                            terminated,
                            Some(inst.instance_id),
                        )
                    } else {
                        state.prompts.observe_unblocked(&inst.instance_id, now);
                        for ask_id in terminated.ended_ask_ids {
                            state.waiters.notify_ask(&ask_id);
                        }
                        for target_id in terminated.notification_target_ids {
                            state.queue.nudge_target(&target_id);
                        }
                        return Err(RpcError::application(
                            &PatmatError::new(
                                ErrorCode::NotParent,
                                format!(
                                    "{target_input} is not a sub-agent you started; only the agent that started it, or the user, can close it."
                                ),
                            )
                            .with_stage("authorization")
                            .with_host(host_kind.as_str())
                            .with_target(target_input),
                        ));
                    }
                }
            } else {
                let owned_prior = store
                    .has_replaced_child_on_pane(
                        &sess_rec.session_id,
                        &target_agent.pane_id,
                        &caller_rec.instance_id,
                        "",
                    )
                    .map_err(|e| RpcError::application(&e))?;
                if owned_prior {
                    (
                        ResolvedDismissTarget::ReplacedPreTurnChild {
                            pane_id: target_agent.pane_id.clone(),
                        },
                        TerminatedQueueOutcome::default(),
                        None,
                    )
                } else {
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::IdentityUnverified,
                            format!(
                                "Target {} ({}) lacks verified incarnation evidence (Q11); cannot authorize dismiss.",
                                target_input, target_agent.pane_id
                            ),
                        )
                        .with_stage("identity")
                        .with_host(host_kind.as_str())
                        .with_target(&target_agent.pane_id),
                    ));
                }
            }
        } else {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    format!(
                        "Target {} ({}) lacks verified incarnation evidence (Q11); cannot authorize dismiss.",
                        target_input, target_agent.pane_id
                    ),
                )
                .with_stage("identity")
                .with_host(host_kind.as_str())
                .with_target(&target_agent.pane_id),
            ));
        }
    };
    if let Some(inst_id) = unblocked_inst_id {
        state.prompts.observe_unblocked(&inst_id, now);
    }
    for ask_id in terminated_during_reconcile.ended_ask_ids {
        state.waiters.notify_ask(&ask_id);
    }
    for target_id in terminated_during_reconcile.notification_target_ids {
        state.queue.nudge_target(&target_id);
    }

    let (target_agent, child_incarnation, child_rec) = match resolved_target {
        ResolvedDismissTarget::Live(boxed) => *boxed,
        ResolvedDismissTarget::ReplacedPreTurnChild { pane_id } => {
            let reservation = {
                let mut store = state.store();
                store
                    .reserve_operation(
                        &operation_id,
                        &caller_rec.instance_id,
                        "dismiss",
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
                return replay_dismiss_outcome(
                    &operation_id,
                    &op_state,
                    outcome_json.as_deref(),
                    host_kind,
                );
            }
            let err = PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{target_input} at {pane_id} is a replacement instance and not the sub-agent you started; only the user can close it."
                ),
            )
            .with_stage("authorization")
            .with_host(host_kind.as_str())
            .with_target(target_input);
            return Err(finish_dismiss_op_err(state, &operation_id, "failed", err));
        }
    };

    // F6: Lock on `child_rec.instance_id` (the EXACT same lock key used by `ask`, `tell`, `reply`,
    //     `card`, and `manage ask`), NEVER the legacy `session_id:pane_id` key. Hold `_target_guard`
    //     until host closure and `end_spawn_relation` complete; NEVER hold SQLite lock across host calls.
    let target_lock = state.instance_locks.lock_for(&child_rec.instance_id);
    let _target_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());

    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                &operation_id,
                &caller_rec.instance_id,
                "dismiss",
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
        return replay_dismiss_outcome(
            &operation_id,
            &op_state,
            outcome_json.as_deref(),
            host_kind,
        );
    }

    let fail_op = |err: PatmatError| -> RpcError {
        finish_dismiss_op_err(state, &operation_id, "failed", err)
    };

    // 4. Verify daemon-recorded authoritative parent-child ownership (rulings Q24 steps 2–3).
    //    Host labels/tokens alone NEVER authorize dismissal, and `--force` NEVER bypasses this!
    //    Always drop the `Store` mutex guard BEFORE invoking `fail_op`, which re-acquires it.
    let relation_res = {
        let store = state.store();
        store.get_active_spawn_relation(&child_rec.instance_id)
    };
    let relation = relation_res.map_err(fail_op)?;

    let Some(rel) = relation else {
        let ownership_res = {
            let store = state.store();
            store
                .has_replaced_child_on_pane(
                    &sess_rec.session_id,
                    &target_agent.pane_id,
                    &caller_rec.instance_id,
                    &child_rec.instance_id,
                )
                .and_then(|replaced| {
                    store
                        .has_ended_spawn_relation(
                            &child_rec.instance_id,
                            &caller_rec.instance_id,
                            &sess_rec.session_id,
                        )
                        .map(|ended_own_child| (replaced, ended_own_child))
                })
        };
        let (replaced, already_closed_by_parent) = ownership_res.map_err(fail_op)?;
        if replaced {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "{target_input} at {} is a replacement instance and not the sub-agent you started; only the user can close it.",
                        target_agent.pane_id
                    ),
                )
                .with_stage("authorization")
                .with_host(host_kind.as_str())
                .with_target(target_input),
            ));
        }
        if already_closed_by_parent {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("{target_input} ({}) is already gone.", target_agent.pane_id),
                )
                .with_stage("dismiss")
                .with_host(host_kind.as_str())
                .with_target(&target_agent.pane_id),
            ));
        }
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{target_input} is not a sub-agent you started; only the agent that started it, or the user, can close it."
                ),
            )
            .with_stage("authorization")
            .with_host(host_kind.as_str())
            .with_target(target_input),
        ));
    };

    if rel.parent_instance_id != caller_rec.instance_id || rel.session_id != sess_rec.session_id {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{target_input} is not a sub-agent you started; only the agent that started it, or the user, can close it."
                ),
            )
            .with_stage("authorization")
            .with_host(host_kind.as_str())
            .with_target(target_input),
        ));
    }

    // Re-verify inside the instance lock that the child instance is still live in SQLite.
    // Drop the `Store` mutex guard BEFORE invoking `fail_op` so a query error cannot self-deadlock.
    let child_inst_res = {
        let store = state.store();
        store.get_instance(&child_rec.instance_id)
    };
    let child_inst_live = child_inst_res
        .map_err(fail_op)?
        .filter(|inst| inst.ended_at.is_none());
    let Some(child_inst_live) = child_inst_live else {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{target_input} ({}) is no longer a live instance; aborting dismiss.",
                    target_agent.pane_id
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_agent.pane_id),
        ));
    };

    // 5. Reinspect the exact terminal inside the unified instance lock immediately before closure
    //    (F6, rulings Q24 steps 4–5) so working-state protection reflects the latest live state
    //    after any concurrent `ask`/`tell`/`reply`/`manage ask` releases the instance lock.
    let dismiss_addr = HostAddress {
        session: caller.session.clone(),
        pane_id: target_agent.pane_id.clone(),
    };
    let live_child = match crate::daemon::dsh::inspect_if_dsh(state, &dismiss_addr) {
        Some(res) => res,
        None => adapter.inspect(&dismiss_addr, now_utc_ms()),
    }
    .map_err(|e| {
        let mapped = if e.code == ErrorCode::TargetNotFound {
            PatmatError::new(
                ErrorCode::TargetGone,
                format!("{target_input} ({}) is already gone.", target_agent.pane_id),
            )
            .with_stage("dismiss")
            .with_host(host_kind.as_str())
            .with_target(&target_agent.pane_id)
        } else {
            e
        };
        fail_op(mapped)
    })?;

    // MF-04: require live child to remain listed AND match its verified incarnation (or matching
    // pre-turn-1 `herdr:spawn_terminal` terminal_id / its exact turn-1 `herdr:codex` upgrade)
    // before closure so a terminal that exited, returned to a plain shell, or was replaced is
    // never killed.
    let live_child_matches = if !live_child.listed || live_child.kind != target_agent.kind {
        false
    } else if host_kind == HostKind::Herdr
        && child_incarnation.source == HERDR_SPAWN_TERMINAL_SOURCE
    {
        if child_inst_live.incarnation_kind == HERDR_SPAWN_TERMINAL_KIND {
            let still_same_spawn_terminal = herdr_codex_spawn_terminal_incarnation(&live_child)
                .is_some_and(|p| {
                    p.kind == child_inst_live.incarnation_kind
                        && p.value == child_inst_live.incarnation_value
                });
            let upgraded_first_session = live_child.identity_verified
                && live_child.incarnation.as_ref().is_some_and(|inc| {
                    inc.kind == "host_session"
                        && inc.source == "herdr:codex"
                        && inc
                            .value
                            .strip_prefix(&format!("v1:{}:", child_inst_live.incarnation_value))
                            .is_some_and(|uuid| !uuid.is_empty())
                });
            still_same_spawn_terminal || upgraded_first_session
        } else {
            // Concurrent refresh already upgraded `i_child` in place to `host_session`: require
            // exact match against the upgraded `herdr:codex` incarnation (reject `/new`).
            live_child.identity_verified
                && live_child.incarnation.as_ref().is_some_and(|inc| {
                    inc.kind == child_inst_live.incarnation_kind
                        && inc.value == child_inst_live.incarnation_value
                        && inc.source == "herdr:codex"
                })
        }
    } else {
        live_child.identity_verified
            && live_child.incarnation.as_ref() == Some(&child_incarnation)
            && child_inst_live.incarnation_kind == child_incarnation.kind
            && child_inst_live.incarnation_value == child_incarnation.value
    };
    if !live_child_matches {
        // SPEC-W5-A: if an `hc` child entered a foreground command right between target discovery
        // and pre-kill `inspect`, return an accurate `child_working` (default) or
        // `identity_unverified` (`--force`) diagnosis and NEVER kill without verified incarnation!
        if host_kind == HostKind::Hc && !live_child.listed {
            if let Ok(snap) = adapter.roster_snapshot(&caller.session, now_utc_ms()) {
                let snap_agents =
                    crate::daemon::dsh::augment_roster(state, &caller.session, snap.agents);
                let is_preserved = {
                    let store = state.store();
                    collect_preserved_live_panes(
                        &store,
                        HostKind::Hc,
                        &sess_rec.session_id,
                        &snap_agents,
                        &snap.transient_live,
                    )
                    .ok()
                    .is_some_and(|panes| panes.iter().any(|p| p == &target_agent.pane_id))
                };
                if is_preserved {
                    return Err(fail_op(hc_transient_dismiss_error(
                        target_input,
                        &target_agent.pane_id,
                        parsed.args.force,
                    )));
                }
            }
        }
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{target_input} ({}) changed incarnation or is no longer a verified live agent before closure; aborting dismiss.",
                    target_agent.pane_id
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_agent.pane_id),
        ));
    }

    // #43 AC1: Parent CANNOT dismiss (even with `--force`!) while a management-owned turn is open
    // or a management-originated task is queued/sending for this sub-agent.
    {
        let mgmt_block_res: Result<Option<(String, bool)>, PatmatError> = (|| {
            let store = state.store();
            if let Some(mt) = store.get_open_managed_turn(&child_rec.instance_id)? {
                if store.is_ask_management_initiated(&mt.ask_id)? {
                    return Ok(Some((mt.ask_id, true)));
                }
            }
            if let Some(qid) =
                store.find_pending_management_queue_item_for_child(&child_rec.instance_id)?
            {
                return Ok(Some((qid, false)));
            }
            if let Some(uid) =
                store.find_unresolved_management_unknown_for_child(&child_rec.instance_id)?
            {
                return Ok(Some((uid, false)));
            }
            Ok(None)
        })();
        if let Some((mgmt_id, is_open_turn)) = mgmt_block_res.map_err(fail_op)? {
            let detail = if is_open_turn {
                format!(
                    "cannot dismiss {target_input} while management-owned turn ({mgmt_id}) is open; parent agents may observe status without interfering."
                )
            } else {
                format!(
                    "cannot dismiss {target_input} while management task ({mgmt_id}) is queued for delivery; wait for it to finish."
                )
            };
            return Err(fail_op(
                PatmatError::new(ErrorCode::NotAuthorized, detail)
                    .with_stage("auth")
                    .with_host(host_kind.as_str())
                    .with_target(target_input)
                    .with_request_id(&mgmt_id),
            ));
        }
    }

    if live_child.status == "working" && !parsed.args.force {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::ChildWorking,
                format!(
                    "{target_input} is still working. Wait for it to stop before dismissing, or add --force if you mean to abort it."
                ),
            )
            .with_stage("protection")
            .with_host(host_kind.as_str())
            .with_target(target_input),
        ));
    }

    // #29 / ADR 0006: protect a managed turn currently in `stopping` from non-`--force` dismiss so
    // an in-flight `stop` confirmation finishes cleanly (or `--force` explicitly closes and
    // archives `stopping -> closed(exited)` with waiter wakeup).
    if !parsed.args.force {
        let open_turn = {
            let store = state.store();
            store.get_open_managed_turn(&child_rec.instance_id)
        }
        .map_err(fail_op)?;
        if let Some(mt) = open_turn {
            if mt.state == ManagedTurnState::Stopping {
                return Err(fail_op(
                    PatmatError::new(
                        ErrorCode::ChildWorking,
                        format!(
                            "{target_input} is currently stopping turn {} (ask {}). Wait for stop to finish before dismissing, or add --force to close it immediately.",
                            mt.turn, mt.ask_id
                        ),
                    )
                    .with_stage("protection")
                    .with_host(host_kind.as_str())
                    .with_target(target_input)
                    .with_request_id(&mt.ask_id),
                ));
            }
        }
    }

    // On hc, corroborate native parent if reported and non-empty so a host contradiction aborts.
    if host_kind == HostKind::Hc {
        if let Some(native_parent) = live_child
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

    // 7. Close ONLY the verified child on the host (NO SQLite lock held).
    let child_verified = VerifiedInstance {
        instance_id: child_rec.instance_id.clone(),
        session: caller.session.clone(),
        pane_id: target_agent.pane_id.clone(),
        kind: target_agent.kind.clone(),
        incarnation: child_incarnation,
    };
    let current_tab_id = live_child
        .raw
        .get("tab_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let close_ev = crate::daemon::dsh::dismiss_or_host(
        state,
        adapter,
        &child_verified,
        &DismissSpec {
            force: parsed.args.force,
            created_tab_id: rel.created_tab_id.clone(),
            current_tab_id,
        },
    )
    .map_err(|err| {
        let op_state = if err.code == ErrorCode::OperationUnknown {
            "unknown"
        } else {
            "failed"
        };
        finish_dismiss_op_err(state, &operation_id, op_state, err)
    })?;

    let resolved_name = target_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(target_input)
        .to_string();
    let message = match host_kind {
        HostKind::Hc => format!(
            "Closed sub-agent {target_input} (terminal {}).",
            target_agent.pane_id
        ),
        HostKind::Herdr => {
            if close_ev.closed_tab {
                let tab = close_ev
                    .closed_tab_id
                    .as_deref()
                    .or(rel.created_tab_id.as_deref())
                    .unwrap_or("unknown");
                format!("Closed sub-agent {target_input} (tab {tab}).")
            } else {
                format!(
                    "Closed sub-agent {target_input} (pane {}).",
                    target_agent.pane_id
                )
            }
        }
    };

    let result = DismissResult {
        operation_id: operation_id.clone(),
        host: host_kind,
        session_id: sess_rec.session_id.clone(),
        parent_instance_id: caller_rec.instance_id.clone(),
        child_instance_id: child_rec.instance_id.clone(),
        full_name: resolved_name,
        pane_id: target_agent.pane_id.clone(),
        tab_id: close_ev.closed_tab_id.or(rel.created_tab_id),
        closed_tab: close_ev.closed_tab,
        message,
    };
    let outcome_json = serde_json::to_string(&result)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    // 8. Mark the relation and child instance ended AND atomically archive any open managed turns
    //    as `closed(exited)` after confirmed termination (Q24 step 8 + #27), then wake blocked
    //    waiters and nudge asynchronous agent initiators strictly after releasing SQLite & target locks.
    let end_now = now_utc_ms();
    let terminated = {
        let mut store = state.store();
        store
            .end_spawn_relation_archive_turns_and_release_reservation_detailed(
                &child_rec.instance_id,
                &operation_id,
                &outcome_json,
                end_now,
            )
            .map_err(|e| {
                RpcError::application(
                    &PatmatError::new(
                        ErrorCode::StoreFailure,
                        format!(
                            "Sub-agent {target_input} ({}) was closed on the host, but persisting dismissal failed: {}",
                            target_agent.pane_id, e.message
                        ),
                    )
                    .with_stage("store")
                    .with_host(host_kind.as_str())
                    .with_target(&target_agent.pane_id)
                    .with_operation_id(&operation_id)
                    .with_next_step(
                        "Inspect the roster before taking further action; do not automatically retry closing.",
                    ),
                )
            })?
    };
    drop(_target_guard);
    state
        .prompts
        .observe_unblocked(&child_rec.instance_id, end_now);
    for ask_id in terminated.ended_ask_ids {
        state.waiters.notify_ask(&ask_id);
    }
    for target_id in terminated.notification_target_ids {
        state.queue.nudge_target(&target_id);
    }

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

/// Persist a failed/unknown dismiss operation outcome without ever holding a nested `Store` lock.
/// Preserves the original error code (including `OperationUnknown`) while making any persistence
/// error explicitly observable in the returned message.
fn finish_dismiss_op_err(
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
            "{} (additionally, failed to persist dismiss operation {operation_id} state '{op_state}': {})",
            err.message, persist_err.message
        );
    }
    RpcError::application(&err)
}

fn replay_dismiss_outcome(
    operation_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
    host_kind: HostKind,
) -> Result<Value, RpcError> {
    if op_state == "completed" {
        if let Some(raw) = outcome_json {
            if let Ok(val) = serde_json::from_str::<Value>(raw) {
                return Ok(val);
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
                "dismiss operation {operation_id} is already in state '{op_state}'; inspect the roster before retrying."
            ),
        )
        .with_stage("admission")
        .with_host(host_kind.as_str())
        .with_operation_id(operation_id),
    ))
}

/// Resolve an ordinary target within one verified workspace session following Q13 order:
/// 1. `fullname@pane` (exact live pane + matching live full name; NO silent fallback on mismatch)
/// 2. Exact pane/terminal address
/// 3. Exact full name
/// 4. Unique short label
fn resolve_dismiss_target(
    roster: &[HostAgent],
    target: &str,
    host: HostKind,
) -> Result<HostAgent, PatmatError> {
    if let Some((first, pane)) = target.split_once('@') {
        if first.is_empty() || pane.is_empty() || pane.starts_with('-') {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid target: {target}"),
            )
            .with_stage("validation")
            .with_host(host.as_str()));
        }
        let Some(found) = roster.iter().find(|a| a.pane_id == pane) else {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("Pane {pane} is no longer on the roster; cannot dismiss {target}."),
            )
            .with_stage("resolution")
            .with_host(host.as_str())
            .with_target(target));
        };
        if found.name.as_deref() != Some(first) {
            let cur = found.name.as_deref().unwrap_or("(unnamed)");
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("Pane {pane} is now {cur}, not {first}; cannot dismiss."),
            )
            .with_stage("resolution")
            .with_host(host.as_str())
            .with_target(target));
        }
        return Ok(found.clone());
    }

    // 2. Exact pane or terminal address.
    if let Some(by_pane) = roster.iter().find(|a| a.pane_id == target) {
        return Ok(by_pane.clone());
    }

    // 3. Exact full name.
    let by_name: Vec<&HostAgent> = roster
        .iter()
        .filter(|a| a.name.as_deref() == Some(target))
        .collect();
    if by_name.len() == 1 {
        return Ok(by_name[0].clone());
    }
    if by_name.len() > 1 {
        let cands = format_candidates(&by_name);
        return Err(PatmatError::new(
            ErrorCode::AmbiguousTarget,
            format!("multiple agents are named {target} ({cands}); use fullname@pane or a pane id from patmat who --json"),
        )
        .with_stage("resolution")
        .with_host(host.as_str())
        .with_target(target));
    }

    // 4. Unique short label.
    let by_short: Vec<&HostAgent> = roster
        .iter()
        .filter(|a| {
            a.raw
                .get("tokens")
                .and_then(|t| t.get("short"))
                .and_then(Value::as_str)
                == Some(target)
        })
        .collect();
    if by_short.len() == 1 {
        return Ok(by_short[0].clone());
    }
    if by_short.len() > 1 {
        let cands = format_candidates(&by_short);
        return Err(PatmatError::new(
            ErrorCode::AmbiguousTarget,
            format!("multiple agents have --name {target} ({cands}); use a full name or pane id from patmat who"),
        )
        .with_stage("resolution")
        .with_host(host.as_str())
        .with_target(target));
    }

    Err(PatmatError::new(
        ErrorCode::TargetNotFound,
        format!("{target} is not on the roster. Run patmat who to see who is online."),
    )
    .with_stage("resolution")
    .with_host(host.as_str())
    .with_target(target))
}

fn hc_transient_dismiss_error(target_input: &str, pane_id: &str, force: bool) -> PatmatError {
    if force {
        PatmatError::new(
            ErrorCode::IdentityUnverified,
            format!(
                "{target_input} ({pane_id}) is currently executing a foreground command on hc and its live agent incarnation cannot be verified; refusing to close even with --force."
            ),
        )
        .with_stage("identity")
        .with_host("hc")
        .with_target(target_input)
        .with_next_step(format!(
            "Wait for the foreground command on {target_input} to finish or interrupt it with `patmat stop {target_input}`, then retry `patmat dismiss {target_input}`."
        ))
    } else {
        PatmatError::new(
            ErrorCode::ChildWorking,
            format!(
                "{target_input} ({pane_id}) is still working (executing a foreground command on hc; live agent identity is temporarily masked). Wait for it to finish before dismissing, or interrupt it with `patmat stop {target_input}`."
            ),
        )
        .with_stage("protection")
        .with_host("hc")
        .with_target(target_input)
        .with_next_step(format!(
            "Wait for the foreground command on {target_input} to finish, or interrupt it with `patmat stop {target_input}` before dismissing."
        ))
    }
}

fn is_roster_absence_dismiss_error(
    err: &PatmatError,
    roster: &[HostAgent],
    target_input: &str,
) -> bool {
    if err.code == ErrorCode::TargetNotFound {
        return true;
    }
    if err.code == ErrorCode::StaleInstance {
        if let Some((_, pane)) = target_input.split_once('@') {
            return !roster.iter().any(|a| a.pane_id == pane);
        }
    }
    false
}

fn matches_transient_dismiss_selector(
    inst: &InstanceRecord,
    live: Option<&HostAgent>,
    selector: &str,
) -> bool {
    if let Some((name_part, pane_part)) = selector.split_once('@') {
        if inst.pane_id != pane_part {
            return false;
        }
        return inst.current_name.as_deref() == Some(name_part)
            || live.and_then(|a| a.name.as_deref()) == Some(name_part);
    }
    if inst.pane_id == selector || inst.current_name.as_deref() == Some(selector) {
        return true;
    }
    if let Some(a) = live {
        if a.name.as_deref() == Some(selector)
            || a.raw.pointer("/tokens/short").and_then(Value::as_str) == Some(selector)
        {
            return true;
        }
    }
    false
}

/// SPEC-W5-A: When `hc` briefly masks a live sub-agent behind a foreground command, recover
/// diagnosis ONLY from daemon-recorded active `spawn_relations` corroborated by
/// `collect_preserved_live_panes` (PID start-time + process-tree ancestry or incarnation).
///
/// - Never holds `store()` across any `adapter.inspect()` call.
/// - Never authorizes dismissal for non-parents (`NotParent`, exit 9, zero kills).
/// - Never allows closing an unlisted/unverified terminal EVEN WITH `--force`.
#[allow(clippy::too_many_arguments)]
fn try_resolve_hc_transient_dismiss_target(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    session: &WorkspaceSession,
    sess_id: &str,
    caller_instance_id: &str,
    caller_pane: &str,
    target_input: &str,
    force: bool,
    roster: &[HostAgent],
    transient_live: &[TransientLiveAgent],
    now: i64,
    fallback_err: PatmatError,
) -> Result<HostAgent, PatmatError> {
    if transient_live.is_empty() {
        return Err(fallback_err);
    }

    let (caller_preserved, other_preserved, other_parent_by_selector) = {
        let store = state.store();
        let preserved_panes =
            collect_preserved_live_panes(&store, HostKind::Hc, sess_id, roster, transient_live)?;
        if preserved_panes.is_empty() {
            return Err(fallback_err);
        }
        let active_rels = store.list_active_spawn_relations_in_session(sess_id)?;
        let mut caller_insts = Vec::new();
        let mut other_insts = Vec::new();
        for (rel, inst) in active_rels {
            if inst.ended_at.is_some() || !preserved_panes.iter().any(|p| p == &inst.pane_id) {
                continue;
            }
            if rel.parent_instance_id == caller_instance_id {
                caller_insts.push(inst);
            } else {
                other_insts.push(inst);
            }
        }
        let other_sel =
            store.other_parent_owns_child_selector(caller_instance_id, sess_id, target_input)?;
        (caller_insts, other_insts, other_sel)
    };

    // 1. Check caller's own verified active preserved children (NO `store()` held across inspect!).
    let mut caller_matches: Vec<(InstanceRecord, Option<HostAgent>)> = Vec::new();
    for inst in caller_preserved {
        if matches_transient_dismiss_selector(&inst, None, target_input) {
            caller_matches.push((inst, None));
            continue;
        }
        let paddr = HostAddress {
            session: session.clone(),
            pane_id: inst.pane_id.clone(),
        };
        if let Ok(live) = match crate::daemon::dsh::inspect_if_dsh(state, &paddr) {
            Some(res) => res,
            None => adapter.inspect(&paddr, now),
        } {
            if matches_transient_dismiss_selector(&inst, Some(&live), target_input) {
                caller_matches.push((inst, Some(live)));
            }
        }
    }

    if caller_matches.len() > 1 {
        return Err(PatmatError::new(
            ErrorCode::AmbiguousTarget,
            format!(
                "multiple agents match {target_input}; use fullname@pane or a pane id from patmat who --json"
            ),
        )
        .with_stage("resolution")
        .with_host("hc")
        .with_target(target_input));
    }

    if let Some((inst, cached_live)) = caller_matches.into_iter().next() {
        let live = match cached_live {
            Some(a) => a,
            None => adapter
                .inspect(
                    &HostAddress {
                        session: session.clone(),
                        pane_id: inst.pane_id.clone(),
                    },
                    now_utc_ms(),
                )
                .map_err(|e| {
                    if e.code == ErrorCode::TargetNotFound {
                        PatmatError::new(
                            ErrorCode::TargetGone,
                            format!("{target_input} ({}) is already gone.", inst.pane_id),
                        )
                        .with_stage("dismiss")
                        .with_host("hc")
                        .with_target(&inst.pane_id)
                    } else {
                        e
                    }
                })?,
        };

        if let Some(native_parent) = live
            .raw
            .get("tokens")
            .and_then(|t| t.get("parent"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if native_parent != caller_pane {
                return Err(PatmatError::new(
                    ErrorCode::NotParent,
                    format!(
                        "{target_input} is not a sub-agent you started (host parent={native_parent}, caller={caller_pane})."
                    ),
                )
                .with_stage("authorization")
                .with_host("hc")
                .with_target(target_input));
            }
        }

        // Only continue to closure if live inspection confirms the exact verified agent returned!
        if live_agent_matches_instance(HostKind::Hc, &live, &inst) {
            return Ok(live);
        }

        // Still transiently masked behind a foreground command -> refuse to kill EVEN with `--force`!
        return Err(hc_transient_dismiss_error(
            target_input,
            &inst.pane_id,
            force,
        ));
    }

    // 2. Non-parent probing another parent's preserved transient child -> fail closed `NotParent`!
    let mut is_other_parent_child = other_parent_by_selector;
    if !is_other_parent_child {
        for inst in other_preserved {
            if matches_transient_dismiss_selector(&inst, None, target_input) {
                is_other_parent_child = true;
                break;
            }
            let paddr = HostAddress {
                session: session.clone(),
                pane_id: inst.pane_id.clone(),
            };
            if let Ok(live) = match crate::daemon::dsh::inspect_if_dsh(state, &paddr) {
                Some(res) => res,
                None => adapter.inspect(&paddr, now),
            } {
                if matches_transient_dismiss_selector(&inst, Some(&live), target_input) {
                    is_other_parent_child = true;
                    break;
                }
            }
        }
    }
    if is_other_parent_child {
        return Err(PatmatError::new(
            ErrorCode::NotParent,
            format!(
                "{target_input} is not a sub-agent you started; only the agent that started it, or the user, can close it."
            ),
        )
        .with_stage("authorization")
        .with_host("hc")
        .with_target(target_input));
    }

    Err(fallback_err)
}

fn format_candidates(agents: &[&HostAgent]) -> String {
    agents
        .iter()
        .map(|a| {
            let name = a.name.as_deref().unwrap_or(&a.pane_id);
            let cwd = a.raw.get("cwd").and_then(Value::as_str).unwrap_or("?");
            format!("{name}@{} ({cwd})", a.pane_id)
        })
        .collect::<Vec<_>>()
        .join(", ")
}
