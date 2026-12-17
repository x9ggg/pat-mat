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
use patmat_core::evidence::DeliveryState;
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, derive_message_prefix, format_message_id, is_id};
use patmat_host::{Envelope, HostAddress, VerifiedInstance};
use patmat_proto::{
    ClientKind, OrdinaryParams, RpcError, SessionSummary, TellArgs, TellResult, rpc_code,
};
use patmat_store::{InstanceRecord, NoticeAdmission, OperationReservation};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::ask::{
    classify_deliver_err_certainty, project_codex_caller_identity_with_rule,
};
use crate::daemon::handlers::card::evaluate_collab_card_policy;
use crate::daemon::handlers::isolation;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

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
    let card_warnings = if !op_already_recorded {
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
    let (roster, caller_inst, inst_by_pane, archived_asks): (
        Vec<patmat_host::HostAgent>,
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
        (roster, c_inst, map, archived)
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
            return replay_tell_outcome(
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

    // 7. Serialize deliveries to the target instance (no SQLite tx held across host calls).
    let target_lock = state.instance_locks.lock_for(&target_inst.instance_id);
    let mut target_guard = Some(target_lock.lock().unwrap_or_else(|e| e.into_inner()));

    // F6: Re-verify in SQLite inside the instance lock that a concurrent `dismiss` did not end
    //     this target instance before we waited on `_target_guard`.
    {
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
    }

    // 8. Live target re-inspection immediately before Transaction A (catch replacement/exit/blocked).
    let target_addr = HostAddress {
        session: caller.session.clone(),
        pane_id: target_host_agent.pane_id.clone(),
    };
    let fresh_target = match dsh::inspect_if_dsh(state, &target_addr) {
        Some(res) => res,
        None => adapter.inspect(&target_addr, now),
    }
    .map_err(|e| {
        let mapped = if e.code == ErrorCode::TargetNotFound {
            PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{} (pane {}) is no longer live; the message was not delivered.",
                    parsed.args.to, target_host_agent.pane_id
                ),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&parsed.args.to)
        } else {
            e
        };
        RpcError::application(&mapped)
    })?;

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
    if fresh_target.status == "blocked" {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::Blocked,
                format!(
                    "{} is stopped at a confirmation or question prompt (blocked); the message was not delivered.",
                    parsed.args.to
                ),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&parsed.args.to)
            .with_delivery(DeliveryState::Failed)
            .with_next_step("Ask the user to handle that pane/terminal, then resend."),
        ));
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

    // 10. Transaction A: admit notice + queued delivery (ZERO ask rows created).
    let admission = {
        let mut store = state.store();
        store
            .admit_notice(
                op_id,
                &caller_inst.instance_id,
                &canonical_args,
                &caller_inst.instance_id,
                &target_inst.instance_id,
                &id_prefix,
                now,
                || Ok(random_16()),
            )
            .map_err(|e| RpcError::application(&e))?
    };

    let message_id = match admission {
        NoticeAdmission::Admitted { message_id } => message_id,
        NoticeAdmission::Replay {
            state: op_state,
            request_id,
            outcome_json,
        } => {
            return replay_tell_outcome(
                op_id,
                &op_state,
                request_id.as_deref(),
                outcome_json.as_deref(),
                host_kind,
                &parsed.args.to,
            );
        }
    };

    // 11. Render final envelope with the admitted unique Q14 message ID.
    let rendered = render_tell_envelope(&message_id, &caller_addr, &from_desc, &normalized_body)
        .map_err(|e| RpcError::application(&e))?;

    // 12. Transaction B: conditionally claim `deliveries.state = 'sending'`.
    let claimed = {
        let mut store = state.store();
        store
            .claim_delivery_sending(&message_id, now_utc_ms())
            .map_err(|e| RpcError::application(&e))?
    };
    if !claimed {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("notice {message_id} was already claimed; not dispatching again"),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&parsed.args.to)
            .with_request_id(&message_id)
            .with_operation_id(op_id),
        ));
    }

    // 13. External host delivery (ONCE, no SQLite lock held, never auto-retried).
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
    let seq_before = fresh_target
        .raw
        .get("state_change_seq")
        .and_then(Value::as_i64);
    let verified_target = VerifiedInstance {
        instance_id: target_inst.instance_id.clone(),
        session: caller.session.clone(),
        pane_id: fresh_target.pane_id.clone(),
        kind: fresh_target.kind.clone(),
        incarnation: target_inc,
    };
    let envelope = Envelope {
        marker: rendered.marker,
        text: rendered.text,
        seq_before,
        target_label: target_display.clone(),
    };

    // Drop `target_guard` before `dsh` ACP delivery so nested MCP `reply`/`card` calls from a
    // `dsh` recipient cannot self-deadlock on the unified `instance_id` lock; non-`dsh` targets
    // retain `target_guard` across delivery (F6).
    if dsh::is_dsh_target(state, &verified_target) {
        drop(target_guard.take());
    }
    let delivery_evidence = match dsh::deliver_or_host(state, adapter, &verified_target, &envelope)
    {
        Ok(ev) => ev,
        Err(err) => {
            let deliv_state = classify_deliver_err_certainty(&err);
            let op_state = if deliv_state == DeliveryState::Failed {
                "failed"
            } else {
                "unknown"
            };
            let err = err
                .with_request_id(&message_id)
                .with_operation_id(op_id)
                .with_delivery(deliv_state);
            let err_json = Some(err.to_persisted_json().to_string());
            let ev_json = serde_json::json!({
                "host": host_kind.as_str(),
                "receipt": false,
                "error_code": err.code.as_str(),
                "delivery": deliv_state.as_str(),
            })
            .to_string();
            let mut store = state.store();
            if let Err(e) = store.record_delivery_outcome(
                &message_id,
                op_id,
                deliv_state,
                Some(err.code.as_str()),
                &ev_json,
                op_state,
                err_json.as_deref(),
                now_utc_ms(),
            ) {
                let store_err = PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!(
                        "failed to persist delivery outcome for notice {message_id}: {}; host delivery may already have occurred",
                        e.message
                    ),
                )
                .with_stage("store")
                .with_host(host_kind.as_str())
                .with_target(&target_qualified)
                .with_request_id(&message_id)
                .with_operation_id(op_id)
                .with_delivery(deliv_state)
                .with_next_step("Check the original target and notice ID before deciding whether to resend.");
                return Err(RpcError::application(&store_err));
            }
            return Err(RpcError::application(&err));
        }
    };

    let class = delivery_evidence.classification;
    let evidence_json = serde_json::to_string(&class.evidence).unwrap_or_else(|_| "{}".into());

    let to_brief = format!(
        "{target_display} ({}, {})",
        fresh_target.kind, fresh_target.status
    );
    let from_qualified = match caller_agent.name.as_deref().filter(|s| !s.is_empty()) {
        Some(n) => format!("{n}@{caller_pane}"),
        None => caller_pane.clone(),
    };

    let (op_state, outcome_json, response_result) = if class.delivery == DeliveryState::Delivered {
        let res = TellResult {
            id: message_id.clone(),
            operation_id: op_id.to_string(),
            from_instance_id: caller_inst.instance_id.clone(),
            from_address: from_qualified,
            to_instance_id: target_inst.instance_id.clone(),
            to_pane_id: fresh_target.pane_id.clone(),
            to_address: target_qualified.clone(),
            to_brief,
            delivery: class.delivery.as_str().to_string(),
            execution: class.execution.as_str().to_string(),
            session: SessionSummary {
                host: caller.session.host,
                name: Some(caller.session.session_name),
                endpoint: Some(caller.session.endpoint),
            },
            warnings: card_warnings,
        };
        let json = serde_json::to_string(&res).ok();
        ("completed", json, Ok(res))
    } else {
        let err = class
            .into_error(host_kind.as_str(), &target_qualified, &message_id, op_id)
            .unwrap_or_else(|| {
                PatmatError::new(ErrorCode::DeliveryUnknown, class.message.clone())
                    .with_stage("delivery")
                    .with_host(host_kind.as_str())
                    .with_target(&target_qualified)
                    .with_request_id(&message_id)
                    .with_operation_id(op_id)
                    .with_delivery(class.delivery)
            });
        let json = Some(err.to_persisted_json().to_string());
        let st = match class.delivery {
            DeliveryState::Failed => "failed",
            _ => "unknown",
        };
        (st, json, Err(err))
    };

    // 14. Transaction C: persist observed delivery & execution evidence.
    {
        let mut store = state.store();
        if let Err(e) = store.record_delivery_outcome(
            &message_id,
            op_id,
            class.delivery,
            class.host_code.as_deref(),
            &evidence_json,
            op_state,
            outcome_json.as_deref(),
            now_utc_ms(),
        ) {
            let store_err = PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "failed to persist delivery outcome for notice {message_id}: {}; host delivery may already have occurred",
                    e.message
                ),
            )
            .with_stage("store")
            .with_host(host_kind.as_str())
            .with_target(&target_qualified)
            .with_request_id(&message_id)
            .with_operation_id(op_id)
            .with_delivery(class.delivery)
            .with_next_step("Check the original target and notice ID before deciding whether to resend.");
            return Err(RpcError::application(&store_err));
        }
    }

    match response_result {
        Ok(res) => serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string())),
        Err(err) => Err(RpcError::application(&err)),
    }
}

fn replay_tell_outcome(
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
