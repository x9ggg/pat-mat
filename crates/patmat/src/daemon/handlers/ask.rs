//! `ask` IPC handler (Issue #8; rulings Q5, Q8, Q10–Q14, Q16, Q17, Q19, Q20 & board #61).
//!
//! Persists every ask durably before host delivery (Transactions A -> B -> host deliver ONCE -> C),
//! stores the unescaped subject (or 80-scalar summary when omitted), keeps `ask` asynchronous by
//! default (`--wait` and `get_result` arrive in #9), and cleanly separates delivery certainty,
//! execution, answer (`pending`), and acceptance (`unverified`).

use std::collections::HashMap;

use patmat_core::address::{
    RosterCandidate, TargetQuery, auto_name_candidates, parse_target, resolve_target,
};
use patmat_core::envelope::{
    derive_stored_subject, format_sender_desc, normalize_body, render_ask_envelope,
};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{AcceptanceState, AnswerState, DeliveryState, ExecutionState};
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, derive_message_prefix, format_message_id, is_id};
use patmat_host::{CardPatch, Envelope, HostAddress, VerifiedInstance};
use patmat_proto::{
    AskArgs, AskFromInfo, AskResult, AskToInfo, ClientKind, OrdinaryParams, RequestRecord,
    RpcError, rpc_code,
};
use patmat_store::{AskAdmission, InstanceRecord, NewAskParams, OperationReservation};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

/// Determine whether an `Err(PatmatError)` returned by `dsh::deliver_or_host` is a definitive
/// pre-dispatch refusal (`DeliveryState::Failed`) vs uncertain (`DeliveryState::Unknown`).
pub(crate) fn classify_deliver_err_certainty(err: &PatmatError) -> DeliveryState {
    if err.delivery == Some(DeliveryState::Unknown)
        || matches!(
            err.code,
            ErrorCode::DeliveryUnknown | ErrorCode::OperationUnknown
        )
    {
        return DeliveryState::Unknown;
    }
    if err.delivery == Some(DeliveryState::Failed)
        || matches!(
            err.code,
            ErrorCode::MessageTooLarge
                | ErrorCode::Busy
                | ErrorCode::Blocked
                | ErrorCode::CapabilityUnverified
                | ErrorCode::StaleInstance
                | ErrorCode::TargetNotFound
                | ErrorCode::TargetGone
                | ErrorCode::DeliveryFailed
        )
    {
        return DeliveryState::Failed;
    }
    DeliveryState::Unknown
}

pub fn handle_ask(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<AskArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid ask parameters: {e}"),
        )
    })?;

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let Some(op_id) = parsed.operation_id.as_deref() else {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "ask requires an operation_id")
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

    // 1. Validate target syntax, normalize body, and derive unescaped stored subject (Q19 & board #61).
    let parsed_query = parse_target(&parsed.args.to).map_err(|e| RpcError::application(&e))?;
    let qualified_expected_name = match parsed_query {
        TargetQuery::Qualified { full_name, .. } => Some(full_name.to_string()),
        TargetQuery::Unqualified(_) => None,
    };
    let normalized_body =
        normalize_body(&parsed.args.body).map_err(|e| RpcError::application(&e))?;
    let (stored_subject, subject_source) =
        derive_stored_subject(parsed.args.subject.as_deref(), &normalized_body)
            .map_err(|e| RpcError::application(&e))?;

    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);

    // 2. Verify caller identity & require verified incarnation (rulings Q11, Q12 & board #43 Q1).
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;
    let Some(caller_pane) = caller.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified for ask",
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
                    "caller in {caller_pane} lacks verified agent incarnation evidence; ask refused"
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    // 3. Codex thread initial claim projection on herdr when needed (rulings Q12 L1165).
    if host_kind == HostKind::Herdr {
        if let Some(tid) = parsed.caller.thread_id.as_deref().filter(|s| !s.is_empty()) {
            let cur_sid = caller_agent
                .raw
                .get("tokens")
                .and_then(|t| t.get("sid"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let cur_tname = caller_agent
                .raw
                .get("tokens")
                .and_then(|t| t.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let cur_name = caller_agent.name.as_deref().unwrap_or("");
            if cur_name.is_empty() || cur_sid != tid || cur_tname != cur_name {
                let home = std::env::var("HOME").ok();
                let cwd = caller_agent
                    .raw
                    .get("cwd")
                    .and_then(Value::as_str)
                    .or(parsed.caller.cwd.as_deref());
                let temp_verified = VerifiedInstance {
                    instance_id: String::new(),
                    session: caller.session.clone(),
                    pane_id: caller_pane.clone(),
                    kind: caller_agent.kind.clone(),
                    incarnation: caller_inc.clone(),
                };
                if cur_name.is_empty() {
                    let patch = CardPatch {
                        current_name: None,
                        auto_name_candidates: auto_name_candidates(
                            cwd,
                            home.as_deref(),
                            &caller_agent.kind,
                        ),
                        codex_thread_id: Some(tid.to_string()),
                        now_ms: now,
                        ..CardPatch::default()
                    };
                    caller_agent = adapter
                        .update_card(&temp_verified, &patch)
                        .map_err(|e| RpcError::application(&e))?;
                } else {
                    adapter
                        .claim_codex_thread(&temp_verified, tid, cur_name)
                        .map_err(|e| RpcError::application(&e))?;
                }
            }
        }
    }

    // 4. Fetch same-workspace-session roster and reconcile live instances in SQLite under a
    //    per-session reconciliation lock (MF-10 / rulings Q11) so stale roster snapshots cannot
    //    mark newly-spawned or restarted instances ended.
    //    Ruling #82 §②: verify caller against the fresh roster snapshot BEFORE reconciling.
    let (roster, session_id, caller_inst, inst_by_pane): (
        Vec<patmat_host::HostAgent>,
        String,
        InstanceRecord,
        HashMap<String, InstanceRecord>,
    ) = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

        let host_roster = adapter
            .roster(&caller.session, now)
            .map_err(|e| RpcError::application(&e))?;
        let roster = dsh::augment_roster(state, &caller.session, host_roster);
        if let Some(fresh_caller) = roster.iter().find(|a| a.pane_id == caller_pane) {
            if fresh_caller.kind != caller_agent.kind
                || fresh_caller.incarnation.as_ref() != Some(&caller_inc)
            {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::StaleInstance,
                        format!(
                            "caller in {caller_pane} changed incarnation during ask admission; retry with fresh identity"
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
                        "caller in {caller_pane} disappeared from the live roster before ask admission"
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
        let mut live_panes: Vec<&str> = roster.iter().map(|a| a.pane_id.as_str()).collect();
        if !live_panes.contains(&caller_pane.as_str()) {
            live_panes.push(caller_pane.as_str());
        }
        let _ = store.mark_missing_instances_ended(&sess_rec.session_id, &live_panes, now);

        let c_inst = store
            .reconcile_instance(
                &sess_rec.session_id,
                &caller_pane,
                &caller_agent.kind,
                &caller_inc,
                caller_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;

        let mut map = HashMap::new();
        map.insert(caller_pane.clone(), c_inst.clone());
        for a in &roster {
            if a.pane_id == caller_pane {
                continue;
            }
            if let Some(inc) = &a.incarnation {
                if let Ok(rec) = store.reconcile_instance(
                    &sess_rec.session_id,
                    &a.pane_id,
                    &a.kind,
                    inc,
                    a.name.as_deref(),
                    now,
                    random_16,
                ) {
                    map.insert(a.pane_id.clone(), rec);
                }
            }
        }
        (roster, sess_rec.session_id, c_inst, map)
    };

    // 4b. MF-15 (rulings Q5): check idempotent `operation_id` replay/conflict BEFORE target
    //     resolution, inspection, or `blocked` checks so replaying an already-admitted operation
    //     always returns its recorded outcome even if the target later disappeared or blocked.
    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    {
        let store = state.store();
        if let Some(OperationReservation::Replay {
            state: op_state,
            request_id,
            outcome_json,
        }) = store
            .check_operation_replay(op_id, &caller_inst.instance_id, "ask", &canonical_args)
            .map_err(|e| RpcError::application(&e))?
        {
            return replay_ask_outcome(
                op_id,
                &op_state,
                request_id.as_deref(),
                outcome_json.as_deref(),
                host_kind,
                &parsed.args.to,
            );
        }
    }

    // 5. Resolve target within the verified workspace session (rulings Q13).
    let caller_addr = caller_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&caller_pane)
        .to_string();
    let from_qualified = match caller_agent.name.as_deref().filter(|s| !s.is_empty()) {
        Some(n) => format!("{n}@{caller_pane}"),
        None => caller_pane.clone(),
    };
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

    // 6. Enforce delivery eligibility & verified target incarnation BEFORE admitting/sending.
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

    // 7. Serialize deliveries targeting the same instance (never hold SQLite tx across host calls).
    let target_lock = state.instance_locks.lock_for(&target_inst.instance_id);
    let _target_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());

    // 8. Re-inspect target live immediately before Transaction A (catch replacement/exit/blocked).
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

    // 9. Prepare sender description & validate rendered message size BEFORE Transaction A.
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
    render_ask_envelope(
        &probe_id,
        &caller_addr,
        &from_desc,
        &from_qualified,
        &stored_subject,
        subject_source,
        &normalized_body,
    )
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

    // 10. Transaction A: durably admit operation + ask + queued delivery before host dispatch.
    let admit_now = now_utc_ms();
    let admission = {
        let mut store = state.store();
        store
            .admit_ask(
                &NewAskParams {
                    operation_id: op_id,
                    principal_id: &caller_inst.instance_id,
                    canonical_args: &canonical_args,
                    from_type: "agent",
                    from_id: &caller_inst.instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: &from_qualified,
                    from_session_id: Some(&session_id),
                    from_pane_id: Some(&caller_pane),
                    to_instance_id: &target_inst.instance_id,
                    to_session_id: &session_id,
                    to_pane_id: &fresh_target.pane_id,
                    to_address: &target_qualified,
                    subject: &stored_subject,
                    subject_source,
                    body: &normalized_body,
                    id_prefix: &id_prefix,
                    now_ms: admit_now,
                },
                || Ok(random_16()),
            )
            .map_err(|e| RpcError::application(&e))?
    };

    let ask_id = match admission {
        AskAdmission::Admitted { ask_id } => ask_id,
        AskAdmission::Replay {
            state: op_state,
            request_id,
            outcome_json,
        } => {
            return replay_ask_outcome(
                op_id,
                &op_state,
                request_id.as_deref(),
                outcome_json.as_deref(),
                host_kind,
                &parsed.args.to,
            );
        }
    };

    // 11. Render final ask envelope with the admitted unique Q14 ask ID.
    let rendered = render_ask_envelope(
        &ask_id,
        &caller_addr,
        &from_desc,
        &from_qualified,
        &stored_subject,
        subject_source,
        &normalized_body,
    )
    .map_err(|e| RpcError::application(&e))?;

    // 12. Transaction B: conditionally claim `deliveries.state = 'sending'`.
    let claimed = {
        let mut store = state.store();
        store
            .claim_delivery_sending(&ask_id, now_utc_ms())
            .map_err(|e| RpcError::application(&e))?
    };
    if !claimed {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("ask {ask_id} was already claimed; not dispatching again"),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_qualified)
            .with_request_id(&ask_id)
            .with_operation_id(op_id),
        ));
    }

    // 13. External host delivery (ONCE, no SQLite tx held, never auto-retried).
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

    let delivery_evidence = match dsh::deliver_or_host(state, adapter, &verified_target, &envelope)
    {
        Ok(ev) => ev,
        Err(err) => {
            // MF-09: preserve `DeliveryState::Unknown` on uncertain errors; never swallow Tx C
            // `store_failure` (exit 10); always notify waiters.
            let deliv_state = classify_deliver_err_certainty(&err);
            let op_state = if deliv_state == DeliveryState::Failed {
                "failed"
            } else {
                "unknown"
            };
            let err = err
                .with_request_id(&ask_id)
                .with_operation_id(op_id)
                .with_delivery(deliv_state);
            let err_json = serde_json::to_string(&err).ok();
            let ev_json = serde_json::json!({
                "host": host_kind.as_str(),
                "receipt": false,
                "error_code": err.code.as_str(),
                "delivery": deliv_state.as_str(),
            })
            .to_string();
            {
                let mut store = state.store();
                if let Err(e) = store.record_ask_delivery_outcome(
                    &ask_id,
                    op_id,
                    deliv_state,
                    ExecutionState::Unknown,
                    Some(err.code.as_str()),
                    &ev_json,
                    op_state,
                    err_json.as_deref(),
                    now_utc_ms(),
                ) {
                    let store_err = PatmatError::new(
                        ErrorCode::StoreFailure,
                        format!(
                            "failed to persist delivery outcome for ask {ask_id}: {}; host delivery may already have occurred",
                            e.message
                        ),
                    )
                    .with_stage("store")
                    .with_host(host_kind.as_str())
                    .with_target(&target_qualified)
                    .with_request_id(&ask_id)
                    .with_operation_id(op_id)
                    .with_delivery(deliv_state)
                    .with_next_step("Check the original target and request ID before deciding whether to resend.");
                    return Err(RpcError::application(&store_err));
                }
            }
            state.waiters.notify_ask(&ask_id);
            return Err(RpcError::application(&err));
        }
    };

    let class = delivery_evidence.classification;
    let evidence_json = serde_json::to_string(&class.evidence).unwrap_or_else(|_| "{}".into());
    let to_brief = format!(
        "{target_display} ({}, {})",
        fresh_target.kind, fresh_target.status
    );

    let record = RequestRecord {
        id: ask_id.clone(),
        operation_id: op_id.to_string(),
        from: AskFromInfo {
            from_type: "agent".to_string(),
            id: caller_inst.instance_id.clone(),
            connection_id: None,
            conversation_id: None,
            address: from_qualified,
            pane_id: Some(caller_pane),
            session_id: Some(session_id.clone()),
        },
        to: AskToInfo {
            instance_id: target_inst.instance_id.clone(),
            host: host_kind,
            session_id,
            pane_id: fresh_target.pane_id.clone(),
            address: target_qualified.clone(),
        },
        subject: stored_subject,
        subject_source,
        created_at: admit_now,
        delivery: class.delivery.as_str().to_string(),
        execution: class.execution.as_str().to_string(),
        answer: AnswerState::Pending.as_str().to_string(),
        acceptance: AcceptanceState::Unverified.as_str().to_string(),
        reply: None,
        notification: None,
        timed_out: false,
    };

    let (op_state, outcome_json, response_result) = if class.delivery == DeliveryState::Delivered {
        let res = AskResult { record, to_brief };
        let json = serde_json::to_string(&res).ok();
        ("completed", json, Ok(res))
    } else {
        let err = class
            .into_error(host_kind.as_str(), &target_qualified, &ask_id, op_id)
            .unwrap_or_else(|| {
                PatmatError::new(ErrorCode::DeliveryUnknown, class.message.clone())
                    .with_stage("delivery")
                    .with_host(host_kind.as_str())
                    .with_target(&target_qualified)
                    .with_request_id(&ask_id)
                    .with_operation_id(op_id)
                    .with_delivery(class.delivery)
            });
        let json = serde_json::to_string(&err).ok();
        let st = match class.delivery {
            DeliveryState::Failed => "failed",
            _ => "unknown",
        };
        (st, json, Err(err))
    };

    // 14. Transaction C: persist observed delivery & execution evidence.
    {
        let mut store = state.store();
        if let Err(e) = store.record_ask_delivery_outcome(
            &ask_id,
            op_id,
            class.delivery,
            class.execution,
            class.host_code.as_deref(),
            &evidence_json,
            op_state,
            outcome_json.as_deref(),
            now_utc_ms(),
        ) {
            let store_err = PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "failed to persist delivery outcome for ask {ask_id}: {}; host delivery may already have occurred",
                    e.message
                ),
            )
            .with_stage("store")
            .with_host(host_kind.as_str())
            .with_target(&target_qualified)
            .with_request_id(&ask_id)
            .with_operation_id(op_id)
            .with_delivery(class.delivery)
            .with_next_step("Check the original target and request ID before deciding whether to resend.");
            return Err(RpcError::application(&store_err));
        }
    }

    // Wake any waiters observing this ask (e.g. queried by operation_id while delivery finished).
    state.waiters.notify_ask(&ask_id);

    match response_result {
        Ok(res) => serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string())),
        Err(err) => Err(RpcError::application(&err)),
    }
}

fn replay_ask_outcome(
    op_id: &str,
    op_state: &str,
    request_id: Option<&str>,
    outcome_json: Option<&str>,
    host_kind: HostKind,
    target: &str,
) -> Result<Value, RpcError> {
    if op_state == "completed" {
        if let Some(json) = outcome_json {
            if let Ok(res) = serde_json::from_str::<AskResult>(json) {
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
        format!("ask operation {op_id} is in {op_state} state; delivery outcome is unknown"),
    )
    .with_stage("delivery")
    .with_host(host_kind.as_str())
    .with_target(target)
    .with_operation_id(op_id)
    .with_delivery(DeliveryState::Unknown)
    .with_next_step("Check the original target and request ID before deciding whether to resend.");
    if let Some(rid) = request_id {
        err = err.with_request_id(rid);
    }
    Err(RpcError::application(&err))
}
