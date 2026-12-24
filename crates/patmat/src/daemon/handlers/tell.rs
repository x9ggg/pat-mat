//! `tell` IPC handler (Issue #7; rulings Q5, Q8, Q10–Q14, Q17, Q19, Q20, and board #43 Q1/Q3).
//!
//! Enforces same-workspace-session scope, verifies caller & target by `(host, session, instance)`,
//! follows Q8 Transactions A -> B -> host delivery (once, never retried) -> C, persists notices
//! with 7-day retention (discarding bodies after the host attempt, creating ZERO ask records),
//! and distinguishes confirmed delivery, explicit failure (blocked/rejected), and delivery_unknown.

use std::collections::HashMap;

use patmat_core::address::{RosterCandidate, TargetQuery, parse_target, resolve_target};
use patmat_core::envelope::{format_sender_desc, normalize_body, render_tell_envelope};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{DeliveryState, ExecutionState};
use patmat_core::identity::HostKind;
use patmat_core::ids::{
    IdKind, derive_message_prefix, format_message_id, is_id, validate_opaque_id,
};
use patmat_core::queue::{QueueItemState, QueueMessageKind, QueueOriginClass};
use patmat_host::HostAddress;
use patmat_proto::{
    ClientKind, OrdinaryParams, RpcError, SessionSummary, TellArgs, TellResult, rpc_code,
};
use patmat_store::{
    InstanceRecord, OperationReservation, PendingSlotPolicy, QueueEnqueueMeta,
    QueuedNoticeAdmission,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::ask::{
    pending_slot_occupied_rpc_error, project_codex_caller_identity_with_rule,
};
use crate::daemon::handlers::card::evaluate_collab_card_policy;
use crate::daemon::handlers::isolation;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::queue::{
    DispatchOutcome, defer_unreachable_after_enqueue, try_dispatch_item_now,
};
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, daemon_now_ms, now_utc_ms, random_16};

pub fn handle_tell(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<TellArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid tell parameters: {e}"),
        )
    })?;

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let Some(op_id) = parsed.operation_id.as_deref() else {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "tell requires an operation_id")
                .with_stage("admission"),
        ));
    };
    if !is_id(IdKind::Operation, op_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {op_id}"),
            )
            .with_stage("admission"),
        ));
    }

    if let Some(replace_id) = parsed.args.replace_id.as_deref() {
        validate_opaque_id(replace_id).map_err(|e| RpcError::application(&e))?;
    }

    let Some(host_kind) = parsed.caller.host else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotInHost,
                "Not inside herdr or the Herdr app (neither HERDR_ENV=1 nor HC_TERMINAL_ID is set). Start this agent inside one of them, then try again.",
            )
            .with_stage("identity"),
        ));
    };

    // 1. Validate target syntax and normalize body before calling host or store.
    let parsed_query = parse_target(&parsed.args.to).map_err(|e| RpcError::application(&e))?;
    let qualified_expected_name = match parsed_query {
        TargetQuery::Qualified { full_name, .. } => Some(full_name.to_string()),
        TargetQuery::Unqualified(_) => None,
    };
    let normalized_body =
        normalize_body(&parsed.args.body).map_err(|e| RpcError::application(&e))?;

    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);

    // 2. Verify caller identity & require verified incarnation (board #43 Q1).
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;
    let Some(caller_pane) = caller.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified for tell",
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let Some(mut caller_agent) = caller.agent.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("no verified agent is running in {caller_pane}"),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let Some(caller_inc) = caller_agent
        .identity_verified
        .then(|| caller_agent.incarnation.clone())
        .flatten()
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "caller in {caller_pane} lacks verified agent incarnation evidence; tell refused"
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    // 3. Card completeness policy (#21 AC3) & Codex thread initial claim projection on herdr
    //    when needed (F8; rulings Q12 L1165). Skip both on already-recorded operations so
    //    idempotent replays always return their recorded outcome with zero host writes.
    let op_already_recorded = {
        let store = state.store();
        store
            .get_operation(op_id)
            .map_err(|e| RpcError::application(&e))?
            .is_some()
    };
    let mut card_warnings = if !op_already_recorded {
        let (cfg, warnings) = evaluate_collab_card_policy(
            &state.paths,
            &caller_agent.raw,
            "tell",
            host_kind.as_str(),
        )
        .map_err(|e| RpcError::application(&e))?;
        caller_agent = project_codex_caller_identity_with_rule(
            adapter,
            host_kind,
            &caller.session,
            &caller_pane,
            caller_agent,
            &caller_inc,
            &parsed.caller,
            now,
            cfg.naming.default_full_name,
        )
        .map_err(|e| RpcError::application(&e))?;
        warnings
    } else {
        Vec::new()
    };

    // 4. Fetch same-workspace-session roster and reconcile live instances in SQLite under a
    //    per-session reconciliation lock (MF-10 / rulings Q11). Verify the caller against the
    //    fresh roster snapshot and reconcile `caller_pane` ONCE (no double reconciliation).
    let (roster, session_id, caller_inst, inst_by_pane, archived_asks): (
        Vec<patmat_host::HostAgent>,
        String,
        InstanceRecord,
        HashMap<String, InstanceRecord>,
        Vec<String>,
    ) = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

        let snapshot = adapter
            .roster_snapshot(&caller.session, now)
            .map_err(|e| RpcError::application(&e))?;
        let roster = dsh::augment_roster(state, &caller.session, snapshot.agents);
        if let Some(fresh_caller) = roster.iter().find(|a| a.pane_id == caller_pane) {
            if fresh_caller.kind != caller_agent.kind
                || fresh_caller.incarnation.as_ref() != Some(&caller_inc)
            {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::StaleInstance,
                        format!(
                            "caller in {caller_pane} changed incarnation during tell admission; retry with fresh identity"
                        ),
                    )
                    .with_stage("identity")
                    .with_host(host_kind.as_str()),
                ));
            }
        } else if caller_inc.source != "hc:agent_ancestry_pid" {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "caller in {caller_pane} disappeared from the live roster before tell admission"
                    ),
                )
                .with_stage("identity")
                .with_host(host_kind.as_str()),
            ));
        }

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
        let preserved_panes = collect_preserved_live_panes(
            &store,
            caller.session.host,
            &sess_rec.session_id,
            &roster,
            &snapshot.transient_live,
        )
        .map_err(|e| RpcError::application(&e))?;
        let mut live_panes: Vec<&str> = roster
            .iter()
            .filter(|a| a.incarnation.is_some())
            .map(|a| a.pane_id.as_str())
            .collect();
        for p in &preserved_panes {
            if !live_panes.contains(&p.as_str()) {
                live_panes.push(p.as_str());
            }
        }
        if !live_panes.contains(&caller_pane.as_str()) {
            live_panes.push(caller_pane.as_str());
        }
        let mut archived = Vec::new();
        if let Ok((_, mut ended_asks)) = store.mark_missing_instances_ended_and_archive_turns(
            &sess_rec.session_id,
            &live_panes,
            now,
        ) {
            archived.append(&mut ended_asks);
        }
        let _ =
            store.mark_missing_active_reservations_orphan(&sess_rec.session_id, &live_panes, now);

        let (c_inst, mut c_archived) = store
            .reconcile_instance_with_archived_turns(
                &sess_rec.session_id,
                &caller_pane,
                &caller_agent.kind,
                &caller_inc,
                caller_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        archived.append(&mut c_archived);

        let mut map = HashMap::new();
        map.insert(caller_pane.clone(), c_inst.clone());
        for a in &roster {
            if a.pane_id == caller_pane {
                continue;
            }
            if let Some(inc) = &a.incarnation {
                if let Ok((rec, mut rep_archived)) = store.reconcile_instance_with_archived_turns(
                    &sess_rec.session_id,
                    &a.pane_id,
                    &a.kind,
                    inc,
                    a.name.as_deref(),
                    now,
                    random_16,
                ) {
                    archived.append(&mut rep_archived);
                    map.insert(a.pane_id.clone(), rec);
                }
            } else if caller.session.host == HostKind::Herdr {
                if let Some(placeholder) =
                    patmat_host::herdr::herdr_codex_spawn_terminal_incarnation(a)
                {
                    if let Ok(Some(existing)) =
                        store.get_live_instance_on_pane(&sess_rec.session_id, &a.pane_id)
                    {
                        if existing.kind == "codex"
                            && existing.incarnation_kind == placeholder.kind
                            && existing.incarnation_value == placeholder.value
                        {
                            map.insert(a.pane_id.clone(), existing);
                        } else if let Ok(mut rep_archived) = store
                            .end_instance_archive_turns_and_release_reservation(
                                &existing.instance_id,
                                now,
                            )
                        {
                            state.prompts.observe_unblocked(&existing.instance_id, now);
                            archived.append(&mut rep_archived);
                        }
                    }
                }
            }
        }
        let live_inst_ids: Vec<&str> = map.values().map(|r| r.instance_id.as_str()).collect();
        let _ = store.restore_live_orphan_reservations_active(
            &sess_rec.session_id,
            &live_inst_ids,
            now,
        );
        (roster, sess_rec.session_id, c_inst, map, archived)
    };
    for ask_id in archived_asks {
        state.waiters.notify_ask(&ask_id);
    }

    // 4b. Check idempotent `operation_id` replay/conflict BEFORE target resolution/inspection.
    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    {
        let store = state.store();
        if let Some(OperationReservation::Replay {
            state: op_state,
            request_id,
            outcome_json,
        }) = store
            .check_operation_replay(op_id, &caller_inst.instance_id, "tell", &canonical_args)
            .map_err(|e| RpcError::application(&e))?
        {
            drop(store);
            return replay_tell_outcome(
                state,
                op_id,
                &op_state,
                request_id.as_deref(),
                outcome_json.as_deref(),
                host_kind,
                &parsed.args.to,
            );
        }
    }

    // 4c. ADR 0006: reject sub-agent (including unbound reservation) outbound `tell` immediately before target resolution.
    {
        let store = state.store();
        if store
            .get_spawn_relation_any(&caller_inst.instance_id)
            .map_err(|e| RpcError::application(&e))?
            .is_some()
            || store
                .has_unreleased_subagent_reservation_for_instance(&caller_inst.instance_id)
                .map_err(|e| RpcError::application(&e))?
        {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::NotAuthorized,
                    "sub-agents cannot send tell notices to peers; report back to your parent using `patmat reply <ask_id>`.",
                )
                .with_stage("auth")
                .with_host(host_kind.as_str()),
            ));
        }
    }

    // 5. Resolve target within the verified workspace session (rulings Q13).
    let caller_addr = caller_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&caller_pane)
        .to_string();
    let candidates: Vec<RosterCandidate> = roster
        .iter()
        .map(|a| RosterCandidate {
            pane_id: a.pane_id.clone(),
            full_name: a.name.clone(),
            short_label: a
                .raw
                .get("tokens")
                .and_then(|t| t.get("short"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            kind: a.kind.clone(),
            status: a.status.clone(),
            cwd: a.raw.get("cwd").and_then(Value::as_str).map(str::to_string),
            delivery_eligible: a.delivery_eligible,
            identity_verified: a.identity_verified,
            instance_id: inst_by_pane.get(&a.pane_id).map(|r| r.instance_id.clone()),
        })
        .collect();

    let resolved = resolve_target(
        &parsed.args.to,
        &candidates,
        &caller_pane,
        Some(&caller_inst.instance_id),
        &caller_addr,
    )
    .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;

    let target_host_agent = roster
        .iter()
        .find(|a| a.pane_id == resolved.pane_id)
        .expect("resolved candidate came from roster");

    // 6. Enforce R1 delivery eligibility & verified target incarnation BEFORE admitting/sending.
    if !target_host_agent.delivery_eligible {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::CapabilityUnverified,
                format!(
                    "{} is not a verified delivery-eligible agent (terminal {}); the message was not delivered.",
                    parsed.args.to, target_host_agent.pane_id
                ),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&parsed.args.to),
        ));
    }
    let (Some(target_inc), Some(target_inst)) = (
        target_host_agent.incarnation.clone(),
        inst_by_pane.get(&target_host_agent.pane_id).cloned(),
    ) else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "{} ({}) lacks verified agent incarnation evidence; the message was not delivered.",
                    parsed.args.to, target_host_agent.pane_id
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&parsed.args.to),
        ));
    };

    // 6b. ADR 0006: centralized single-layer sub-agent isolation (reject non-parent peer -> child).
    {
        let store = state.store();
        isolation::ensure_can_tell(
            &store,
            &caller_inst.instance_id,
            &target_inst.instance_id,
            &parsed.args.to,
            host_kind,
        )
        .map_err(|e| RpcError::application(&e))?;
    }

    // 6c. Fast preflight for explicit `--replace` / `--replace-id` BEFORE waiting on `target_lock`
    //     so replacing an item whose delivery already started (`sending`) returns `cannot_cancel`
    //     immediately instead of stalling behind the in-flight host call (#40 AC2).
    if parsed.args.replace || parsed.args.replace_id.is_some() {
        let store = state.store();
        let is_parent = store
            .get_spawn_relation_any(&target_inst.instance_id)
            .ok()
            .flatten()
            .is_some_and(|r| {
                r.ended_at.is_none() && r.parent_instance_id == caller_inst.instance_id
            });
        let target_addr_preview = target_inst
            .current_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|n| format!("{n}@{}", target_inst.pane_id))
            .unwrap_or_else(|| target_inst.pane_id.clone());
        store
            .preflight_ordinary_replace(
                &caller_inst.instance_id,
                &target_inst.instance_id,
                &target_addr_preview,
                host_kind,
                PendingSlotPolicy {
                    enforce_ordinary_slot: true,
                    replace: parsed.args.replace || parsed.args.replace_id.is_some(),
                    replace_id: parsed.args.replace_id.as_deref(),
                },
                is_parent,
                daemon_now_ms(&state.paths),
            )
            .map_err(|e| RpcError::application(&e))?;
    }

    // 7. Serialize deliveries to the target instance (no SQLite tx held across host calls).
    let target_lock = state.instance_locks.lock_for(&target_inst.instance_id);
    let target_guard = Some(target_lock.lock().unwrap_or_else(|e| e.into_inner()));

    // F6: Re-verify in SQLite inside the instance lock that a concurrent `dismiss` did not end
    //     this target instance before we waited on `_target_guard`.
    let target_is_subagent = {
        let store = state.store();
        let still_live = store
            .get_instance(&target_inst.instance_id)
            .map_err(|e| RpcError::application(&e))?
            .is_some_and(|rec| rec.ended_at.is_none());
        if !still_live {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "{} (pane {}) is no longer live; the message was not delivered.",
                        parsed.args.to, target_host_agent.pane_id
                    ),
                )
                .with_stage("delivery")
                .with_host(host_kind.as_str())
                .with_target(&parsed.args.to),
            ));
        }
        store
            .get_spawn_relation_any(&target_inst.instance_id)
            .map_err(|e| RpcError::application(&e))?
            .is_some()
    };

    // 8. Live target re-inspection immediately before Transaction A (catch replacement/exit;
    //    temporarily unreachable targets still enqueue durably and defer with reason & timestamp).
    let target_addr = HostAddress {
        session: caller.session.clone(),
        pane_id: target_host_agent.pane_id.clone(),
    };
    let mut unreachable_err: Option<PatmatError> = None;
    let fresh_target = match match dsh::inspect_if_dsh(state, &target_addr) {
        Some(res) => res,
        None => adapter.inspect(&target_addr, now),
    } {
        Ok(t) => t,
        Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "{} (pane {}) is no longer live; the message was not delivered.",
                        parsed.args.to, target_host_agent.pane_id
                    ),
                )
                .with_stage("delivery")
                .with_host(host_kind.as_str())
                .with_target(&parsed.args.to),
            ));
        }
        Err(e) if matches!(e.code, ErrorCode::HostUnavailable | ErrorCode::ReadFailed) => {
            unreachable_err = Some(e);
            target_host_agent.clone()
        }
        Err(e) => return Err(RpcError::application(&e)),
    };

    if unreachable_err.is_none() {
        if !fresh_target.delivery_eligible {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::CapabilityUnverified,
                    format!(
                        "{} is no longer a verified delivery-eligible agent (terminal {}); the message was not delivered.",
                        parsed.args.to, fresh_target.pane_id
                    ),
                )
                .with_stage("delivery")
                .with_host(host_kind.as_str())
                .with_target(&parsed.args.to),
            ));
        }
        if fresh_target.kind != target_host_agent.kind
            || fresh_target.incarnation.as_ref() != Some(&target_inc)
        {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "target in {} was replaced by a new agent instance before delivery; the message was not delivered.",
                        fresh_target.pane_id
                    ),
                )
                .with_stage("delivery")
                .with_host(host_kind.as_str())
                .with_target(&parsed.args.to)
                .with_next_step("Run patmat who to confirm the new agent instance before resending."),
            ));
        }
        if let Some(expected_name) = qualified_expected_name.as_deref() {
            if fresh_target.name.as_deref() != Some(expected_name) {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::StaleInstance,
                        format!(
                            "Pane {} is no longer {}; the message was not delivered.",
                            fresh_target.pane_id, expected_name
                        ),
                    )
                    .with_stage("delivery")
                    .with_host(host_kind.as_str())
                    .with_target(&parsed.args.to),
                ));
            }
        }
    }

    // 9. Prepare sender description & validate rendered message size before Transaction A.
    let home = std::env::var("HOME").ok();
    let caller_cwd = caller_agent
        .raw
        .get("cwd")
        .and_then(Value::as_str)
        .or(parsed.caller.cwd.as_deref());
    let from_desc = format_sender_desc(
        &caller_agent.kind,
        caller_cwd,
        home.as_deref(),
        &caller_pane,
    )
    .map_err(|e| RpcError::application(&e))?;
    let id_prefix = derive_message_prefix(caller_agent.name.as_deref(), Some(&caller_pane), false);
    let probe_id = format_message_id(&id_prefix, [0u8; 16]);
    render_tell_envelope(&probe_id, &caller_addr, &from_desc, &normalized_body)
        .map_err(|e| RpcError::application(&e))?;

    let target_display = fresh_target
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&fresh_target.pane_id)
        .to_string();
    let target_qualified = match fresh_target.name.as_deref().filter(|s| !s.is_empty()) {
        Some(n) => format!("{n}@{}", fresh_target.pane_id),
        None => fresh_target.pane_id.clone(),
    };
    let from_qualified = match caller_agent.name.as_deref().filter(|s| !s.is_empty()) {
        Some(n) => format!("{n}@{caller_pane}"),
        None => caller_pane.clone(),
    };

    // 10. Transaction A: admit notice + deliveries(queued) + delivery_queue(queued) atomically
    //     (ZERO ask rows created; write failure aborts with exit 10 and zero host delivery).
    let admit_now = daemon_now_ms(&state.paths);
    let auth_scope = format!("agent_instance:{}", caller_inst.instance_id);
    let origin_class = if target_is_subagent {
        QueueOriginClass::Parent
    } else {
        QueueOriginClass::Peer
    };
    let queue_meta = QueueEnqueueMeta {
        message_kind: QueueMessageKind::Tell,
        origin_class,
        from_type: "agent",
        from_id: &caller_inst.instance_id,
        auth_scope: &auth_scope,
        auth_connection_id: None,
        auth_conversation_id: None,
        target_host: host_kind,
        target_session_id: &session_id,
        target_instance_id: &target_inst.instance_id,
        target_pane_id: &fresh_target.pane_id,
        target_address: &target_qualified,
        target_display: &target_display,
        subject: None,
    };
    let slot_policy = PendingSlotPolicy {
        enforce_ordinary_slot: true,
        replace: parsed.args.replace || parsed.args.replace_id.is_some(),
        replace_id: parsed.args.replace_id.as_deref(),
    };
    #[cfg(feature = "test-support")]
    let inject_replace_fault = slot_policy.replace
        && crate::daemon::queue::take_test_queue_commit_fault(&state.paths, "replace");
    let render_env = |allocated_id: &str| {
        let r = render_tell_envelope(allocated_id, &caller_addr, &from_desc, &normalized_body)?;
        Ok((r.marker, r.text))
    };
    let admission = {
        let mut store = state.store();
        #[cfg(feature = "test-support")]
        {
            if inject_replace_fault {
                store.admit_notice_with_slot_commit_fault(
                    op_id,
                    &caller_inst.instance_id,
                    &canonical_args,
                    &caller_inst.instance_id,
                    &target_inst.instance_id,
                    &id_prefix,
                    admit_now,
                    &queue_meta,
                    slot_policy,
                    || Ok(random_16()),
                    render_env,
                )
            } else {
                store.admit_notice_with_slot_and_raw_body(
                    op_id,
                    &caller_inst.instance_id,
                    &canonical_args,
                    &caller_inst.instance_id,
                    &target_inst.instance_id,
                    &id_prefix,
                    admit_now,
                    &queue_meta,
                    slot_policy,
                    Some(&normalized_body),
                    || Ok(random_16()),
                    render_env,
                )
            }
        }
        #[cfg(not(feature = "test-support"))]
        {
            store.admit_notice_with_slot_and_raw_body(
                op_id,
                &caller_inst.instance_id,
                &canonical_args,
                &caller_inst.instance_id,
                &target_inst.instance_id,
                &id_prefix,
                admit_now,
                &queue_meta,
                slot_policy,
                Some(&normalized_body),
                || Ok(random_16()),
                render_env,
            )
        }
    }
    .map_err(|e| RpcError::application(&e))?;

    let (message_id, replaced_id) = match admission {
        QueuedNoticeAdmission::Admitted {
            message_id,
            replaced_id,
        } => {
            if let Some(ref old_id) = replaced_id {
                state.waiters.notify_ask(old_id);
            }
            (message_id, replaced_id)
        }
        QueuedNoticeAdmission::PendingSlotOccupied(existing) => {
            return Err(pending_slot_occupied_rpc_error(&existing, host_kind));
        }
        QueuedNoticeAdmission::Replay {
            state: op_state,
            request_id,
            outcome_json,
        } => {
            return replay_tell_outcome(
                state,
                op_id,
                &op_state,
                request_id.as_deref(),
                outcome_json.as_deref(),
                host_kind,
                &parsed.args.to,
            );
        }
    };

    // 11. Immediate single-target dispatch fast-path (input protection, send claim, or defer).
    let dispatch = if let Some(err) = unreachable_err {
        drop(target_guard);
        defer_unreachable_after_enqueue(
            state,
            &target_inst.instance_id,
            &message_id,
            &err,
            &target_display,
            &fresh_target.kind,
        )
    } else {
        try_dispatch_item_now(
            state,
            &target_inst.instance_id,
            &message_id,
            fresh_target.clone(),
            target_guard,
            card_warnings.clone(),
        )
    };

    match dispatch {
        DispatchOutcome::Delivered {
            execution,
            to_brief,
            ..
        } => {
            let res = TellResult {
                id: message_id,
                operation_id: op_id.to_string(),
                from_instance_id: caller_inst.instance_id,
                from_address: from_qualified,
                to_instance_id: target_inst.instance_id,
                to_pane_id: fresh_target.pane_id,
                to_address: target_qualified,
                to_brief,
                delivery: DeliveryState::Delivered.as_str().to_string(),
                execution: execution.as_str().to_string(),
                session: SessionSummary {
                    host: caller.session.host,
                    name: Some(caller.session.session_name),
                    endpoint: Some(caller.session.endpoint),
                },
                warnings: card_warnings,
                queue_state: Some(QueueItemState::Delivered.as_str().to_string()),
                defer_reason: None,
                last_attempt_at: None,
                target_paused_reason: None,
                replaced_id,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        DispatchOutcome::AutoConfirmed {
            to_brief,
            warnings: mut auto_warnings,
            ..
        } => {
            card_warnings.append(&mut auto_warnings);
            let res = TellResult {
                id: message_id,
                operation_id: op_id.to_string(),
                from_instance_id: caller_inst.instance_id,
                from_address: from_qualified,
                to_instance_id: target_inst.instance_id,
                to_pane_id: fresh_target.pane_id,
                to_address: target_qualified,
                to_brief,
                delivery: DeliveryState::Unknown.as_str().to_string(),
                execution: ExecutionState::Unknown.as_str().to_string(),
                session: SessionSummary {
                    host: caller.session.host,
                    name: Some(caller.session.session_name),
                    endpoint: Some(caller.session.endpoint),
                },
                warnings: card_warnings,
                queue_state: Some(QueueItemState::DeliveryUnknown.as_str().to_string()),
                defer_reason: None,
                last_attempt_at: None,
                target_paused_reason: None,
                replaced_id,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        DispatchOutcome::Queued {
            defer_reason,
            last_attempt_at,
            target_paused_reason,
            to_brief,
        } => {
            let res = TellResult {
                id: message_id,
                operation_id: op_id.to_string(),
                from_instance_id: caller_inst.instance_id,
                from_address: from_qualified,
                to_instance_id: target_inst.instance_id,
                to_pane_id: fresh_target.pane_id,
                to_address: target_qualified,
                to_brief,
                delivery: DeliveryState::Queued.as_str().to_string(),
                execution: ExecutionState::Unknown.as_str().to_string(),
                session: SessionSummary {
                    host: caller.session.host,
                    name: Some(caller.session.session_name),
                    endpoint: Some(caller.session.endpoint),
                },
                warnings: card_warnings,
                queue_state: Some(QueueItemState::Queued.as_str().to_string()),
                defer_reason: defer_reason.map(|r| r.as_str().to_string()),
                last_attempt_at,
                target_paused_reason,
                replaced_id,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        DispatchOutcome::Failed(err)
        | DispatchOutcome::Unknown(err)
        | DispatchOutcome::StoreFailure(err) => Err(RpcError::application(&err)),
    }
}

fn replay_tell_outcome(
    state: &DaemonState,
    op_id: &str,
    op_state: &str,
    request_id: Option<&str>,
    outcome_json: Option<&str>,
    host_kind: HostKind,
    target: &str,
) -> Result<Value, RpcError> {
    if op_state == "completed" {
        if let Some(json) = outcome_json {
            if let Ok(res) = serde_json::from_str::<TellResult>(json) {
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
        }
    }
    if op_state == "failed" || op_state == "unknown" {
        if let Some(json) = outcome_json {
            if let Ok(err) = serde_json::from_str::<PatmatError>(json) {
                return Err(RpcError::application(&err));
            }
        }
    }
    if op_state == "pending" {
        if let Some(rid) = request_id {
            let store = state.store();
            if let Ok(Some(item)) = store.get_queue_item(rid) {
                if item.state == QueueItemState::Queued {
                    let from_address = match store.get_instance(&item.from_id).ok().flatten() {
                        Some(inst) => {
                            match inst.current_name.as_deref().filter(|s| !s.is_empty()) {
                                Some(n) => format!("{n}@{}", inst.pane_id),
                                None => inst.pane_id,
                            }
                        }
                        None => item.from_id.clone(),
                    };
                    let sess = store.get_session(&item.target_session_id).ok().flatten();
                    let paused_reason = store
                        .get_target_queue_state(&item.target_instance_id)
                        .ok()
                        .flatten()
                        .and_then(|s| s.paused_reason);
                    let res = TellResult {
                        id: item.message_id,
                        operation_id: item.operation_id,
                        from_instance_id: item.from_id,
                        from_address,
                        to_instance_id: item.target_instance_id,
                        to_pane_id: item.target_pane_id,
                        to_address: item.target_address,
                        to_brief: format!("{} (queued)", item.target_display),
                        delivery: DeliveryState::Queued.as_str().to_string(),
                        execution: ExecutionState::Unknown.as_str().to_string(),
                        session: SessionSummary {
                            host: item.target_host,
                            name: sess.as_ref().map(|s| s.session_name.clone()),
                            endpoint: sess.map(|s| s.endpoint),
                        },
                        warnings: Vec::new(),
                        queue_state: Some(QueueItemState::Queued.as_str().to_string()),
                        defer_reason: item.defer_reason.map(|r| r.as_str().to_string()),
                        last_attempt_at: item.last_attempt_at,
                        target_paused_reason: paused_reason,
                        replaced_id: None,
                    };
                    return serde_json::to_value(res)
                        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
                }
            }
        }
    }
    let mut err = PatmatError::new(
        ErrorCode::OperationUnknown,
        format!("tell operation {op_id} is in {op_state} state; delivery outcome is unknown"),
    )
    .with_stage("delivery")
    .with_host(host_kind.as_str())
    .with_target(target)
    .with_operation_id(op_id)
    .with_delivery(DeliveryState::Unknown)
    .with_next_step("Check the original target and notice ID before deciding whether to resend.");
    if let Some(rid) = request_id {
        err = err.with_request_id(rid);
    }
    Err(RpcError::application(&err))
}
