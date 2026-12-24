//! `ask` IPC handler (Issue #8; rulings Q5, Q8, Q10–Q14, Q16, Q17, Q19, Q20 & board #61).
//!
//! Persists every ask durably before host delivery (Transactions A -> B -> host deliver ONCE -> C),
//! stores the unescaped subject (or 80-scalar summary when omitted), keeps `ask` asynchronous by
//! default (`--wait` and `get_result` arrive in #9), and cleanly separates delivery certainty,
//! execution, answer (`pending`), and acceptance (`unverified`).

use std::collections::HashMap;

use patmat_core::address::{
    RosterCandidate, TargetQuery, auto_name_candidates_with_rule, parse_target, resolve_target,
};
use patmat_core::config::DefaultFullNameRule;
use patmat_core::envelope::{
    derive_stored_subject, format_sender_desc, normalize_body, render_ask_envelope,
};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{
    AcceptanceState, AnswerState, DeliveryState, ExecutionState, ManagedTurnState,
};
use patmat_core::identity::{CallerClaims, HostKind, Incarnation};
use patmat_core::ids::{
    IdKind, derive_message_prefix, format_message_id, is_id, validate_opaque_id,
};
use patmat_core::queue::{QueueItemState, QueueMessageKind, QueueOriginClass, SubagentBusyReason};
use patmat_core::readiness::compose_first_prompt_body;
use patmat_core::results::{ResultAvailability, ResultMode, ResultSource, TaskKind};
use patmat_host::herdr::herdr_codex_spawn_terminal_incarnation;
use patmat_host::{
    CardPatch, HostAdapter, HostAddress, HostAgent, VerifiedInstance, WorkspaceSession,
};
use patmat_proto::{
    AskArgs, AskFromInfo, AskResult, AskToInfo, ClientKind, OrdinaryParams, PendingSlotInfo,
    RequestRecord, RpcError, rpc_code,
};
use patmat_store::{
    ExistingPendingSlot, InstanceRecord, NewAskParams, NewTaskMetaParams, OperationReservation,
    PendingSlotPolicy, QueueEnqueueMeta, QueuedAskAdmission,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::card::evaluate_collab_card_policy;
use crate::daemon::handlers::isolation;
use crate::daemon::handlers::reply::persisted_to_request_record;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::queue::{
    DispatchOutcome, defer_unreachable_after_enqueue, try_dispatch_item_now,
};
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, daemon_now_ms, now_utc_ms, random_16};

/// Extract the verified native `herdr:codex` session UUID when present on a raw `herdr` agent JSON.
fn herdr_codex_native_session_id(raw: &Value) -> Option<&str> {
    if raw.get("agent").and_then(Value::as_str) != Some("codex") {
        return None;
    }
    let sess = raw.get("agent_session")?.as_object()?;
    if sess.get("agent").and_then(Value::as_str) != Some("codex") {
        return None;
    }
    if sess.get("source").and_then(Value::as_str) != Some("herdr:codex") {
        return None;
    }
    if sess.get("kind").and_then(Value::as_str) != Some("id") {
        return None;
    }
    sess.get("value")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn check_codex_projection_conflicts<'a>(
    agent: &'a HostAgent,
    caller_pane: &str,
    tid: &str,
) -> Result<(&'a str, &'a str, &'a str), PatmatError> {
    if let Some(native_sess) = herdr_codex_native_session_id(&agent.raw) {
        if native_sess != tid {
            return Err(PatmatError::new(
                ErrorCode::IdentityAmbiguous,
                format!(
                    "pane {caller_pane} reports native herdr:codex session {native_sess}, contradicting Codex thread {tid}"
                ),
            )
            .with_stage("identity")
            .with_host("herdr")
            .with_target(caller_pane));
        }
    }
    let sid = agent
        .raw
        .get("tokens")
        .and_then(|t| t.get("sid"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !sid.is_empty() && sid != tid {
        return Err(PatmatError::new(
            ErrorCode::IdentityAmbiguous,
            format!(
                "pane {caller_pane} is already claimed by Codex thread {sid}; refusing to overwrite with {tid}"
            ),
        )
        .with_stage("identity")
        .with_host("herdr")
        .with_target(caller_pane));
    }
    let tname = agent
        .raw
        .get("tokens")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let name = agent.name.as_deref().unwrap_or("");
    Ok((sid, tname, name))
}

/// Shared Codex identity/sid projection helper reused by `ask`, `tell`, `reply`, `spawn`, and
/// `dismiss` (F8; rulings Q12):
/// - Applies ONLY to `HostKind::Herdr` + `caller_agent.kind == "codex"` + non-empty `thread_id`.
/// - `hc` NEVER writes herdr metadata.
/// - Verifies live native instance before projecting `sid` and `name`.
/// - NEVER overwrites another thread's existing `tokens.sid` or contradicts a native `herdr:codex`
///   `agent_session`.
/// - Callers check/skip on idempotent replays so replayed operations never mutate the host card.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn project_codex_caller_identity(
    adapter: &dyn HostAdapter,
    host_kind: HostKind,
    session: &WorkspaceSession,
    caller_pane: &str,
    caller_agent: HostAgent,
    caller_inc: &Incarnation,
    caller_claims: &CallerClaims,
    now_ms: i64,
) -> Result<HostAgent, PatmatError> {
    project_codex_caller_identity_with_rule(
        adapter,
        host_kind,
        session,
        caller_pane,
        caller_agent,
        caller_inc,
        caller_claims,
        now_ms,
        DefaultFullNameRule::Project,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn project_codex_caller_identity_with_rule(
    adapter: &dyn HostAdapter,
    host_kind: HostKind,
    session: &WorkspaceSession,
    caller_pane: &str,
    caller_agent: HostAgent,
    caller_inc: &Incarnation,
    caller_claims: &CallerClaims,
    now_ms: i64,
    naming_rule: DefaultFullNameRule,
) -> Result<HostAgent, PatmatError> {
    if host_kind != HostKind::Herdr || !caller_agent.kind.eq_ignore_ascii_case("codex") {
        return Ok(caller_agent);
    }
    let Some(tid) = caller_claims.thread_id.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(caller_agent);
    };
    if !caller_agent.identity_verified || caller_agent.incarnation.as_ref() != Some(caller_inc) {
        return Err(PatmatError::new(
            ErrorCode::IdentityUnverified,
            format!("caller Codex agent at {caller_pane} lacks verified incarnation evidence"),
        )
        .with_stage("identity")
        .with_host("herdr")
        .with_target(caller_pane));
    }

    let (cur_sid, cur_tname, cur_name) =
        check_codex_projection_conflicts(&caller_agent, caller_pane, tid)?;
    if !cur_name.is_empty() && cur_sid == tid && cur_tname == cur_name {
        return Ok(caller_agent);
    }

    // Re-verify the live native instance on the host immediately before projecting `sid` & `name`.
    let mut live = adapter
        .inspect(
            &HostAddress {
                session: session.clone(),
                pane_id: caller_pane.to_string(),
            },
            now_ms,
        )
        .map_err(|e| {
            if e.code == ErrorCode::TargetNotFound {
                PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "caller Codex pane {caller_pane} disappeared before identity projection"
                    ),
                )
                .with_stage("identity")
                .with_host("herdr")
                .with_target(caller_pane)
            } else {
                e
            }
        })?;
    if !live.listed
        || !live.identity_verified
        || !live.kind.eq_ignore_ascii_case("codex")
        || live.incarnation.as_ref() != Some(caller_inc)
    {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!("caller Codex pane {caller_pane} changed instance before identity projection"),
        )
        .with_stage("identity")
        .with_host("herdr")
        .with_target(caller_pane));
    }

    let (live_sid, live_tname, live_name) =
        check_codex_projection_conflicts(&live, caller_pane, tid)?;
    if !live_name.is_empty() && live_sid == tid && live_tname == live_name {
        return Ok(live);
    }

    let temp_verified = VerifiedInstance {
        instance_id: String::new(),
        session: session.clone(),
        pane_id: caller_pane.to_string(),
        kind: live.kind.clone(),
        incarnation: caller_inc.clone(),
    };

    if live_name.is_empty() {
        let home = std::env::var("HOME").ok();
        let cwd = live
            .raw
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or(caller_claims.cwd.as_deref());
        let patch = CardPatch {
            current_name: None,
            auto_name_candidates: auto_name_candidates_with_rule(
                cwd,
                home.as_deref(),
                &live.kind,
                naming_rule,
            ),
            codex_thread_id: Some(tid.to_string()),
            now_ms,
            ..CardPatch::default()
        };
        adapter.update_card(&temp_verified, &patch)
    } else {
        let live_name_owned = live_name.to_string();
        adapter.claim_codex_thread(&temp_verified, tid, &live_name_owned)?;
        if let Some(obj) = live.raw.as_object_mut() {
            let tokens = obj
                .entry("tokens")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(tok_map) = tokens.as_object_mut() {
                tok_map.insert("sid".into(), Value::String(tid.to_string()));
                tok_map.insert("name".into(), Value::String(live_name_owned));
            }
        }
        Ok(live)
    }
}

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

/// Build the canonical `PendingSlotOccupied` RPC error carrying the structured `pending_item`
/// snapshot (`id`, `kind`, `subject`, `body`, `created_at`, `waited_ms`, `defer_reason`) so both
/// CLI and MCP callers see the untouched existing pending message without mutating it (#40 AC1).
pub(crate) fn pending_slot_occupied_rpc_error(
    existing: &ExistingPendingSlot,
    host: HostKind,
) -> RpcError {
    let info = PendingSlotInfo {
        id: existing.message_id.clone(),
        operation_id: existing.operation_id.clone(),
        message_kind: existing.message_kind.as_str().to_string(),
        subject: existing.subject.clone(),
        body: existing.body.clone(),
        body_is_escaped: existing.body_is_escaped,
        target_instance_id: existing.target_instance_id.clone(),
        target_address: existing.target_address.clone(),
        queue_state: QueueItemState::Queued.as_str().to_string(),
        defer_reason: existing.defer_reason.map(|r| r.as_str().to_string()),
        created_at: existing.created_at,
        waited_ms: existing.waited_ms,
        waited_display: patmat_core::projection::format_elapsed_compact(existing.waited_ms),
    };
    let waited_secs = existing.waited_ms / 1000;
    let err = PatmatError::new(
        ErrorCode::PendingSlotOccupied,
        format!(
            "You already have a pending queued {} {} to {} (waited {}s); existing message was left unchanged. Pass --replace (or --replace-id {}) to replace it, or cancel it with `patmat cancel {}`.",
            existing.message_kind.as_str(),
            existing.message_id,
            existing.target_address,
            waited_secs,
            existing.message_id,
            existing.message_id,
        ),
    )
    .with_stage("admission")
    .with_host(host.as_str())
    .with_target(&existing.target_address)
    .with_request_id(&existing.message_id)
    .with_operation_id(&existing.operation_id)
    .with_next_step(format!(
        "Pass --replace (or --replace-id {}) to overwrite it, or run `patmat cancel {}` first.",
        existing.message_id, existing.message_id
    ))
    .normalized();
    let extra = serde_json::to_value(&info).unwrap_or(Value::Null);
    RpcError::application_with_extra(&err, "pending_item", extra)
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
        let (cfg, warnings) =
            evaluate_collab_card_policy(&state.paths, &caller_agent.raw, "ask", host_kind.as_str())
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
    //    per-session reconciliation lock (MF-10 / rulings Q11) so stale roster snapshots cannot
    //    mark newly-spawned or restarted instances ended.
    //    Ruling #82 §②: verify caller against the fresh roster snapshot BEFORE reconciling.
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
            drop(store);
            return replay_ask_outcome(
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

    // 4c. ADR 0006: reject sub-agent (including unbound reservation) outbound `ask` immediately before target resolution.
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
                    "sub-agents cannot initiate ask requests; report back to your parent using `patmat reply <ask_id>`.",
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
        let mut err = PatmatError::new(
            ErrorCode::IdentityUnverified,
            format!(
                "{} ({}) lacks verified agent incarnation evidence; the message was not delivered.",
                parsed.args.to, target_host_agent.pane_id
            ),
        )
        .with_stage("identity")
        .with_host(host_kind.as_str())
        .with_target(&parsed.args.to);
        if host_kind == HostKind::Herdr
            && herdr_codex_spawn_terminal_incarnation(target_host_agent).is_some()
        {
            err = err.with_next_step(
                "This Codex child is in created_identity_pending awaiting first-session initialization; ordinary ask requires a verified agent_session.",
            );
        }
        return Err(RpcError::application(&err));
    };

    // 6b. ADR 0006: centralized single-layer sub-agent isolation (reject non-parent peer -> child).
    {
        let store = state.store();
        isolation::ensure_can_ask(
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

    // 7. Serialize deliveries targeting the same instance (never hold SQLite tx across host calls).
    let target_lock = state.instance_locks.lock_for(&target_inst.instance_id);
    let target_guard = Some(target_lock.lock().unwrap_or_else(|e| e.into_inner()));

    // F6 + #27 + #39 AC3: Re-verify inside the target instance lock that the target is still live
    // and, for sub-agents, does not have an open managed turn, pending management queue items,
    // or a paused target queue (`ChildWorking`, exit 11 with verifiable busy reason).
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
        let is_child = store
            .get_spawn_relation_any(&target_inst.instance_id)
            .map_err(|e| RpcError::application(&e))?
            .is_some();
        if is_child {
            if let Some(busy) = store
                .check_subagent_busy(&target_inst.instance_id)
                .map_err(|e| RpcError::application(&e))?
            {
                let is_own_queued_turn = match &busy {
                    SubagentBusyReason::OpenTurn {
                        ask_id,
                        initiator_type,
                        initiator_id,
                        ..
                    } if initiator_type == "agent" && initiator_id == &caller_inst.instance_id => {
                        store
                            .get_queue_item(ask_id)
                            .ok()
                            .flatten()
                            .is_some_and(|it| it.state == QueueItemState::Queued)
                    }
                    SubagentBusyReason::PendingParentQueue {
                        initiator_id,
                        queue_state: QueueItemState::Queued,
                        ..
                    } if initiator_id == &caller_inst.instance_id => true,
                    _ => false,
                };
                let explicit_replace = parsed.args.replace || parsed.args.replace_id.is_some();
                if !is_own_queued_turn && !explicit_replace {
                    return Err(RpcError::application(
                        &busy.into_error(&parsed.args.to, Some(host_kind)),
                    ));
                }
            }
        }
        is_child
    };

    // 8. Re-inspect target live immediately before Transaction A (catch replacement/exit;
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

    // 9. Check any pending persisted `first_prompt_prefix` (from preset `after_start` or degraded
    //    hybrid context injection, #24 AC2) & validate FINAL rendered message size BEFORE Tx A!
    let pending_prefix = {
        let store = state.store();
        store
            .get_pending_first_prompt_prefix(&target_inst.instance_id)
            .map_err(|e| RpcError::application(&e))?
    };
    let prefixed_body = pending_prefix
        .as_ref()
        .map(|rec| compose_first_prompt_body(&rec.payload, &normalized_body));
    let probe_body = prefixed_body.as_deref().unwrap_or(&normalized_body);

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
        probe_body,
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

    // 10. Transaction A: durably admit operation + ask + deliveries(queued) + delivery_queue(queued)
    //     in ONE atomic SQLite transaction before reporting acceptance or starting delivery (#39 AC1).
    let admit_now = daemon_now_ms(&state.paths);
    let auth_scope = format!("agent_instance:{}", caller_inst.instance_id);
    let origin_class = if target_is_subagent {
        QueueOriginClass::Parent
    } else {
        QueueOriginClass::Peer
    };
    let queue_meta = QueueEnqueueMeta {
        message_kind: QueueMessageKind::Ask,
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
        subject: Some(&stored_subject),
    };
    let slot_policy = PendingSlotPolicy {
        enforce_ordinary_slot: true,
        replace: parsed.args.replace || parsed.args.replace_id.is_some(),
        replace_id: parsed.args.replace_id.as_deref(),
    };
    #[cfg(feature = "test-support")]
    let inject_replace_fault = slot_policy.replace
        && crate::daemon::queue::take_test_queue_commit_fault(&state.paths, "replace");
    let task_kind = if target_is_subagent {
        TaskKind::ParentChildAsk
    } else {
        TaskKind::PeerAsk
    };
    let result_mode = if target_is_subagent {
        ResultMode::AutoResult
    } else {
        ResultMode::ExplicitReply
    };
    let target_cwd = fresh_target.raw.get("cwd").and_then(Value::as_str);
    let target_session_sid = crate::daemon::auto_result::extract_transcript_session_id_from_target(
        &fresh_target.kind,
        Some(&target_inc),
        Some(&fresh_target.raw),
    );
    let task_meta = NewTaskMetaParams {
        task_kind,
        result_mode,
        parent_instance_id: target_is_subagent.then_some(caller_inst.instance_id.as_str()),
        target_cwd,
        target_kind: Some(&fresh_target.kind),
        target_name: Some(&target_display),
        codex_session_id: target_session_sid.as_deref(),
        input_marker: None,
        transcript_path: None,
        transcript_baseline_offset: None,
    };
    let ask_params = NewAskParams {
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
    };
    let render_env = |allocated_id: &str| {
        let r = render_ask_envelope(
            allocated_id,
            &caller_addr,
            &from_desc,
            &from_qualified,
            &stored_subject,
            subject_source,
            &normalized_body,
        )?;
        Ok((r.marker, r.text))
    };
    let admission = {
        let mut store = state.store();
        #[cfg(feature = "test-support")]
        {
            if inject_replace_fault {
                store.admit_ask_with_slot_and_meta_commit_fault(
                    &ask_params,
                    &queue_meta,
                    slot_policy,
                    Some(&task_meta),
                    || Ok(random_16()),
                    render_env,
                )
            } else {
                store.admit_ask_with_slot_and_meta(
                    &ask_params,
                    &queue_meta,
                    slot_policy,
                    Some(&task_meta),
                    || Ok(random_16()),
                    render_env,
                )
            }
        }
        #[cfg(not(feature = "test-support"))]
        {
            store.admit_ask_with_slot_and_meta(
                &ask_params,
                &queue_meta,
                slot_policy,
                Some(&task_meta),
                || Ok(random_16()),
                render_env,
            )
        }
    }
    .map_err(|e| RpcError::application(&e))?;

    let (ask_id, replaced_id) = match admission {
        QueuedAskAdmission::Admitted {
            ask_id,
            replaced_id,
        } => {
            if let Some(ref old_id) = replaced_id {
                state.waiters.notify_ask(old_id);
            }
            (ask_id, replaced_id)
        }
        QueuedAskAdmission::PendingSlotOccupied(existing) => {
            return Err(pending_slot_occupied_rpc_error(&existing, host_kind));
        }
        QueuedAskAdmission::Replay {
            state: op_state,
            request_id,
            outcome_json,
        } => {
            return replay_ask_outcome(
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

    let admitted_turn = {
        let store = state.store();
        store
            .get_managed_turn_by_ask_id(&ask_id)
            .map_err(|e| RpcError::application(&e))?
    };

    // 11. Immediate single-target dispatch fast-path (checks input protection, claims send right
    //     before host call, invokes host once, or defers durably to per-target worker).
    let dispatch = if let Some(err) = unreachable_err {
        drop(target_guard);
        defer_unreachable_after_enqueue(
            state,
            &target_inst.instance_id,
            &ask_id,
            &err,
            &target_display,
            &fresh_target.kind,
        )
    } else {
        try_dispatch_item_now(
            state,
            &target_inst.instance_id,
            &ask_id,
            fresh_target.clone(),
            target_guard,
            card_warnings.clone(),
        )
    };

    match dispatch {
        DispatchOutcome::Delivered {
            execution,
            to_brief,
            opened_turn,
        } => {
            let mt_ref = opened_turn.as_ref().or(admitted_turn.as_ref());
            let (turn, turn_state) = match mt_ref {
                Some(mt) => {
                    let st = if execution == ExecutionState::TurnEnded {
                        ManagedTurnState::AwaitingReply
                    } else {
                        mt.state
                    };
                    (Some(mt.turn), Some(st))
                }
                None => (None, None),
            };
            let parent_inst_id = target_is_subagent.then(|| caller_inst.instance_id.clone());
            let record = RequestRecord {
                id: ask_id,
                operation_id: op_id.to_string(),
                from: AskFromInfo {
                    from_type: "agent".to_string(),
                    id: caller_inst.instance_id,
                    connection_id: None,
                    conversation_id: None,
                    address: from_qualified,
                    pane_id: Some(caller_pane),
                    session_id: Some(session_id.clone()),
                },
                to: AskToInfo {
                    instance_id: target_inst.instance_id,
                    host: host_kind,
                    session_id,
                    pane_id: fresh_target.pane_id,
                    address: target_qualified,
                },
                subject: stored_subject,
                subject_source,
                created_at: admit_now,
                delivery: DeliveryState::Delivered.as_str().to_string(),
                execution: execution.as_str().to_string(),
                answer: AnswerState::Pending.as_str().to_string(),
                acceptance: AcceptanceState::Unverified.as_str().to_string(),
                reply: None,
                notification: None,
                timed_out: false,
                turn,
                turn_state,
                terminal_outcome: None,
                result_status: None,
                queue_state: Some(QueueItemState::Delivered.as_str().to_string()),
                defer_reason: None,
                last_attempt_at: None,
                target_paused_reason: None,
                replaced_by: None,
                cancel_reason: None,
                task_kind: Some(task_kind.as_str().to_string()),
                result_mode: Some(result_mode.as_str().to_string()),
                result_source: Some(ResultSource::None.as_str().to_string()),
                result_availability: Some(ResultAvailability::Pending.as_str().to_string()),
                auto_result: None,
                discrepancy: None,
                parent_instance_id: parent_inst_id,
                elapsed_ms: Some(now_utc_ms().saturating_sub(admit_now).max(0)),
                completed_at: None,
                notification_suppressed: None,
                delivery_resolution: None,
                batch: None,
                retry_of_id: None,
            };
            let res = AskResult {
                record,
                to_brief,
                warnings: card_warnings,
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
            let store = state.store();
            let persisted = store.get_ask_record(&ask_id).ok().flatten();
            let record = match persisted {
                Some(p) => persisted_to_request_record(&p),
                None => {
                    return Err(RpcError::new(
                        rpc_code::INTERNAL_ERROR,
                        format!("missing persisted ask record for auto-confirmed {ask_id}"),
                    ));
                }
            };
            card_warnings.append(&mut auto_warnings);
            let res = AskResult {
                record,
                to_brief,
                warnings: card_warnings,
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
            let (turn, turn_state) = match admitted_turn {
                Some(mt) => (Some(mt.turn), Some(mt.state)),
                None => (None, None),
            };
            let parent_inst_id = target_is_subagent.then(|| caller_inst.instance_id.clone());
            let record = RequestRecord {
                id: ask_id,
                operation_id: op_id.to_string(),
                from: AskFromInfo {
                    from_type: "agent".to_string(),
                    id: caller_inst.instance_id,
                    connection_id: None,
                    conversation_id: None,
                    address: from_qualified,
                    pane_id: Some(caller_pane),
                    session_id: Some(session_id.clone()),
                },
                to: AskToInfo {
                    instance_id: target_inst.instance_id,
                    host: host_kind,
                    session_id,
                    pane_id: fresh_target.pane_id,
                    address: target_qualified,
                },
                subject: stored_subject,
                subject_source,
                created_at: admit_now,
                delivery: DeliveryState::Queued.as_str().to_string(),
                execution: ExecutionState::Unknown.as_str().to_string(),
                answer: AnswerState::Pending.as_str().to_string(),
                acceptance: AcceptanceState::Unverified.as_str().to_string(),
                reply: None,
                notification: None,
                timed_out: false,
                turn,
                turn_state,
                terminal_outcome: None,
                result_status: None,
                queue_state: Some(QueueItemState::Queued.as_str().to_string()),
                defer_reason: defer_reason.map(|r| r.as_str().to_string()),
                last_attempt_at,
                target_paused_reason,
                replaced_by: None,
                cancel_reason: None,
                task_kind: Some(task_kind.as_str().to_string()),
                result_mode: Some(result_mode.as_str().to_string()),
                result_source: Some(ResultSource::None.as_str().to_string()),
                result_availability: Some(ResultAvailability::Pending.as_str().to_string()),
                auto_result: None,
                discrepancy: None,
                parent_instance_id: parent_inst_id,
                elapsed_ms: Some(now_utc_ms().saturating_sub(admit_now).max(0)),
                completed_at: None,
                notification_suppressed: None,
                delivery_resolution: None,
                batch: None,
                retry_of_id: None,
            };
            let res = AskResult {
                record,
                to_brief,
                warnings: card_warnings,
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

fn replay_ask_outcome(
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
    if op_state == "pending" {
        if let Some(rid) = request_id {
            let store = state.store();
            if let Ok(Some(persisted)) = store.get_ask_record(rid) {
                if persisted.delivery == "queued" {
                    let record = persisted_to_request_record(&persisted);
                    let to_brief = format!("{} (queued)", persisted.to_address);
                    let res = AskResult {
                        record,
                        to_brief,
                        warnings: Vec::new(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use patmat_host::{CallerEvidence, HostResult};
    use serde_json::json;

    struct SpyAdapter {
        inspect_agent: HostAgent,
        writes: AtomicUsize,
    }

    impl HostAdapter for SpyAdapter {
        fn host_kind(&self) -> HostKind {
            HostKind::Herdr
        }
        fn discover_sessions(&self) -> HostResult<Vec<WorkspaceSession>> {
            Ok(Vec::new())
        }
        fn roster(&self, _session: &WorkspaceSession, _now_ms: i64) -> HostResult<Vec<HostAgent>> {
            Ok(Vec::new())
        }
        fn inspect(&self, _target: &HostAddress, _now_ms: i64) -> HostResult<HostAgent> {
            Ok(self.inspect_agent.clone())
        }
        fn identify_caller(
            &self,
            _claims: &CallerClaims,
            _peer_pid: Option<u32>,
            _now_ms: i64,
        ) -> HostResult<CallerEvidence> {
            unreachable!()
        }
        fn update_card(
            &self,
            _target: &VerifiedInstance,
            _card: &CardPatch,
        ) -> HostResult<HostAgent> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(self.inspect_agent.clone())
        }
        fn claim_codex_thread(
            &self,
            _target: &VerifiedInstance,
            _thread_id: &str,
            _full_name: &str,
        ) -> HostResult<()> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn mk_codex_agent(
        name: Option<&str>,
        inc_val: &str,
        sid: Option<&str>,
        native: &str,
    ) -> HostAgent {
        let mut tokens = serde_json::Map::new();
        if let Some(s) = sid {
            tokens.insert("sid".into(), json!(s));
        }
        if let Some(n) = name {
            tokens.insert("name".into(), json!(n));
        }
        HostAgent {
            pane_id: "w1:p1".into(),
            name: name.map(str::to_string),
            kind: "codex".into(),
            status: "working".into(),
            incarnation: Some(Incarnation {
                kind: "host_session".into(),
                value: inc_val.into(),
                source: "herdr:codex".into(),
            }),
            listed: true,
            identity_verified: true,
            delivery_eligible: true,
            raw: json!({
                "pane_id": "w1:p1",
                "name": name,
                "agent": "codex",
                "agent_status": "working",
                "agent_session": {
                    "agent": "codex",
                    "source": "herdr:codex",
                    "kind": "id",
                    "value": native,
                },
                "tokens": Value::Object(tokens),
            }),
        }
    }

    #[test]
    fn f8_project_codex_never_overwrites_other_thread_sid_and_verifies_live_instance() {
        let ws = WorkspaceSession {
            host: HostKind::Herdr,
            session_name: "default".into(),
            endpoint: "/tmp/h.sock".into(),
            host_generation: "gen1".into(),
        };
        let inc = Incarnation {
            kind: "host_session".into(),
            value: "v1:t1:uuid-owner".into(),
            source: "herdr:codex".into(),
        };
        let intruder_claims = CallerClaims {
            host: Some(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            thread_id: Some("uuid-intruder".into()),
            ..CallerClaims::default()
        };

        // 1. Existing `tokens.sid` belonging to another thread -> rejected with 0 host writes!
        let caller_other_sid = mk_codex_agent(
            Some("cx"),
            "v1:t1:uuid-owner",
            Some("uuid-owner"),
            "uuid-owner",
        );
        let spy = SpyAdapter {
            inspect_agent: caller_other_sid.clone(),
            writes: AtomicUsize::new(0),
        };
        let err = project_codex_caller_identity(
            &spy,
            HostKind::Herdr,
            &ws,
            "w1:p1",
            caller_other_sid,
            &inc,
            &intruder_claims,
            1000,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::IdentityAmbiguous);
        assert_eq!(spy.writes.load(Ordering::SeqCst), 0);

        // 2. TOCTOU race: caller looked unclaimed, but live `inspect` now holds another thread's `sid`
        //    -> rejected with 0 host writes!
        let caller_unclaimed =
            mk_codex_agent(Some("cx"), "v1:t1:uuid-intruder", None, "uuid-intruder");
        let live_claimed_by_other = mk_codex_agent(
            Some("cx"),
            "v1:t1:uuid-intruder",
            Some("uuid-other"),
            "uuid-intruder",
        );
        let inc_intruder = Incarnation {
            kind: "host_session".into(),
            value: "v1:t1:uuid-intruder".into(),
            source: "herdr:codex".into(),
        };
        let spy_race = SpyAdapter {
            inspect_agent: live_claimed_by_other,
            writes: AtomicUsize::new(0),
        };
        let err_race = project_codex_caller_identity(
            &spy_race,
            HostKind::Herdr,
            &ws,
            "w1:p1",
            caller_unclaimed.clone(),
            &inc_intruder,
            &intruder_claims,
            1000,
        )
        .unwrap_err();
        assert_eq!(err_race.code, ErrorCode::IdentityAmbiguous);
        assert_eq!(spy_race.writes.load(Ordering::SeqCst), 0);

        // 3. Live `inspect` detects replaced instance before projection -> StaleInstance, 0 writes!
        let live_replaced =
            mk_codex_agent(Some("cx"), "v1:t1:uuid-replaced", None, "uuid-replaced");
        let spy_stale = SpyAdapter {
            inspect_agent: live_replaced,
            writes: AtomicUsize::new(0),
        };
        let err_stale = project_codex_caller_identity(
            &spy_stale,
            HostKind::Herdr,
            &ws,
            "w1:p1",
            caller_unclaimed.clone(),
            &inc_intruder,
            &intruder_claims,
            1000,
        )
        .unwrap_err();
        assert_eq!(err_stale.code, ErrorCode::StaleInstance);
        assert_eq!(spy_stale.writes.load(Ordering::SeqCst), 0);

        // 4. `HostKind::Hc` is strictly a no-op with 0 host writes!
        let spy_hc = SpyAdapter {
            inspect_agent: caller_unclaimed.clone(),
            writes: AtomicUsize::new(0),
        };
        let _ = project_codex_caller_identity(
            &spy_hc,
            HostKind::Hc,
            &ws,
            "t1",
            caller_unclaimed,
            &inc_intruder,
            &intruder_claims,
            1000,
        )
        .unwrap();
        assert_eq!(spy_hc.writes.load(Ordering::SeqCst), 0);
    }
}
