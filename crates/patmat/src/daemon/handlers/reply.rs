//! `reply` IPC handler (Issue #8; rulings Q5, Q8, Q10–Q15, Q17–Q20, Q29 & board #61).
//!
//! Atomically validates and commits the unique final reply (`answer` or `refusal`) inside one
//! `BEGIN IMMEDIATE` SQLite transaction BEFORE attempting best-effort notification to the original
//! requester. Never guesses recipients for unrecorded/legacy IDs, never fails a committed reply
//! when notification fails, and strictly preserves delivery/execution/answer/acceptance separation.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use patmat_core::address::{RosterCandidate, parse_target};
use patmat_core::envelope::{
    RenderedEnvelope, format_sender_desc, normalize_body, render_reply_correction_envelope,
    render_reply_envelope,
};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{AnswerState, DeliveryState, NotificationState, ReplyKind};
use patmat_core::identity::Incarnation;
use patmat_core::ids::{IdKind, is_id, validate_opaque_id};
use patmat_core::queue::AutoVerificationReport;
use patmat_core::results::{AutoResultKind, SUPPRESSED_BY_INITIATOR_PULL};
use patmat_host::{Envelope, HostAddress, VerifiedInstance, WorkspaceSession};
use patmat_proto::{
    AskFromInfo, AskToInfo, AutoResultInfo, ClientKind, DeliveryBatchInfo, DeliveryResolutionInfo,
    OrdinaryParams, ReplyArgs, ReplyInfo, ReplyResult, RequestRecord, ResultDiscrepancyInfo,
    ResultRevisionInfo, RpcError, rpc_code,
};
use patmat_store::{
    CommitReplyParams, DeliveryBatchRecord, DeliveryResolutionRecord, InstanceRecord,
    PersistedAskRecord, ReplyCommitOutcome, ReplyReconcileMode,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::ask::{
    classify_deliver_err_certainty, project_codex_caller_identity_with_rule,
};
use crate::daemon::handlers::card::load_patmat_config_or_warn;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

pub fn handle_reply(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<ReplyArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid reply parameters: {e}"),
        )
    })?;

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let Some(op_id) = parsed.operation_id.as_deref() else {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "reply requires an operation_id")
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

    // 1. Validate ask ID, optional legacy explicit target syntax, and normalize body before any host/DB work.
    validate_opaque_id(&parsed.args.re).map_err(|e| RpcError::application(&e))?;
    let explicit_target = parsed.args.to.as_deref().filter(|s| !s.is_empty());
    if let Some(t) = explicit_target {
        parse_target(t).map_err(|e| RpcError::application(&e))?;
    }
    let normalized_body =
        normalize_body(&parsed.args.body).map_err(|e| RpcError::application(&e))?;
    let reply_kind = if parsed.args.refuse {
        ReplyKind::Refusal
    } else {
        ReplyKind::Answer
    };

    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);

    // 2. Verify caller identity & require verified incarnation (rulings Q11, Q12, Q15).
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;
    let Some(caller_pane) = caller.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified for reply",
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
                    "caller in {caller_pane} lacks verified agent incarnation evidence; reply refused"
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    // 3. Codex thread initial claim projection on herdr when needed (F8; rulings Q12).
    //    Skip projection on already-recorded operations so idempotent replays never mutate host cards.
    let op_already_recorded = {
        let store = state.store();
        store
            .get_operation(op_id)
            .map_err(|e| RpcError::application(&e))?
            .is_some()
    };
    if !op_already_recorded {
        let (cfg, _) = load_patmat_config_or_warn(&state.paths);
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
    }

    // 4. Fetch fresh same-session roster and reconcile under per-session lock FIRST
    //    (MF-10 / ruling #82 §② / #27 lock hierarchy: `session_reconcile_lock` -> release ->
    //    `instance_lock(caller_inst.instance_id)` -> `store`, never holding both at once).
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
                            "caller in {caller_pane} changed incarnation before reply commit; reply refused"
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
                        "caller in {caller_pane} disappeared from the live roster before reply commit"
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

        let (c_inst, mut caller_archived) = store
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
        archived.append(&mut caller_archived);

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
            } else if caller.session.host == patmat_core::identity::HostKind::Herdr {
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

    // 4b. Serialize reply commit and managed-turn close under the UNIFIED `caller_inst.instance_id`
    //     lock (shared with `dismiss`, `ask`, `tell`, `card`, and `manage ask`), strictly AFTER
    //     releasing `session_reconcile_lock` and released BEFORE notifying the original requester.
    let caller_lock = state.instance_locks.lock_for(&caller_inst.instance_id);
    let _caller_guard = caller_lock.lock().unwrap_or_else(|e| e.into_inner());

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

    let caller_addr = caller_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&caller_pane)
        .to_string();
    let caller_by_address = match caller_agent.name.as_deref().filter(|s| !s.is_empty()) {
        Some(n) => format!("{n}@{caller_pane}"),
        None => caller_pane.clone(),
    };

    // 5. ATOMIC validation + commit inside ONE SQLite `BEGIN IMMEDIATE` transaction (Q15, Q18, board #61).
    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let save_now = now_utc_ms();
    let commit_outcome = {
        let mut store = state.store();
        store
            .commit_reply(&CommitReplyParams {
                operation_id: op_id,
                ask_id: &parsed.args.re,
                canonical_args: &canonical_args,
                caller_inst: &caller_inst,
                caller_by_address: &caller_by_address,
                explicit_target,
                live_roster: &candidates,
                kind: reply_kind,
                body: &normalized_body,
                now_ms: save_now,
            })
            .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?
    };

    let mut persisted = match commit_outcome {
        ReplyCommitOutcome::Committed(rec) => *rec,
        ReplyCommitOutcome::Replay {
            state: op_state,
            request_id,
            outcome_json,
        } => {
            // Replay NEVER re-enqueues or re-sends notifications, and refreshes `record` from
            // SQLite so any async notification completion (`pending` -> `delivered`/`failed`/...)
            // is accurately reflected (#205 B1).
            let latest_rec = request_id.as_deref().and_then(|rid| {
                let store = state.store();
                store.get_ask_record(rid).ok().flatten()
            });
            if let Some(json) = outcome_json.as_deref() {
                if let Ok(mut res) = serde_json::from_str::<ReplyResult>(json) {
                    if let Some(latest) = latest_rec {
                        res.record = persisted_to_request_record(&latest);
                    }
                    return serde_json::to_value(res)
                        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
                }
            }
            if let Some(rec) = latest_rec {
                let res = ReplyResult {
                    record: persisted_to_request_record(&rec),
                    to_brief: None,
                    warnings: Vec::new(),
                };
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!("reply operation {op_id} is in {op_state} state"),
                )
                .with_stage("state")
                .with_operation_id(op_id),
            ));
        }
    };

    // MF-1 & MF-2: Invalidate any RAM-only `prompt_id` and immediately project the closed managed
    // turn outcome (`answered` / `refused`) under our already-held `_caller_guard` (ZERO `store()`
    // lock held across host I/O, released strictly BEFORE notifying the original requester).
    state
        .prompts
        .observe_unblocked(&caller_inst.instance_id, save_now);
    if persisted.turn.is_some() {
        let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
            state,
            adapter,
            &caller.session,
            &caller_inst.instance_id,
            &caller_pane,
            &caller_agent.status,
            None,
            None,
            None,
            save_now,
        );
    }

    // Release caller lock before attempting best-effort notification to the requester.
    drop(_caller_guard);

    // Wake any waiters blocked on this ask immediately now that the final reply is durably committed!
    state.waiters.notify_ask(&persisted.id);
    // If this reply closed a sub-agent's managed turn, wake its delivery queue so any queued
    // management task can immediately claim the next turn (#39 AC3 / #43).
    state.queue.nudge_target(&caller_inst.instance_id);

    // 6. Best-effort post-commit notification (Q18, board #61, #43 AC3 & AC4).
    //    The reply is ALREADY durably saved; notification failure MUST NEVER fail `reply`!
    let mut to_brief: Option<String> = None;
    let mut warnings: Vec<String> = Vec::new();
    let warn_msg = format!(
        "Saved reply {}. Notification failed. The requester can retrieve it with patmat result {}.",
        persisted.id, persisted.id
    );

    let reconcile_mode = persisted
        .last_reply_reconcile
        .unwrap_or(ReplyReconcileMode::Standard);

    if persisted.from_type == "agent" {
        if reconcile_mode == ReplyReconcileMode::DeduplicatedAgainstAuto {
            // Identical explicit reply after auto-result: deduplicated without double notification.
        } else {
            let is_correction = reconcile_mode == ReplyReconcileMode::CorrectedAuto;
            // Only wait briefly for original-initiator suppression on unstarted SUCCESS replies
            // (NEVER suppress refusals or discrepancy corrections, #43 AC4!).
            if !is_correction
                && reply_kind == ReplyKind::Answer
                && !normalized_body.trim().is_empty()
                && state.waiters.has_initiator_waiter(&persisted.id)
            {
                state
                    .waiters
                    .wait_for_initiator_suppression(&persisted.id, Duration::from_millis(250));
            }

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
            );

            let notify_res = attempt_agent_notification(
                state,
                &persisted,
                &caller_addr,
                from_desc,
                reply_kind,
                &normalized_body,
                is_correction,
            );

            match notify_res {
                NotifyOutcome::Delivered { brief } => {
                    persisted.notification_state =
                        Some(NotificationState::Delivered.as_str().into());
                    if is_correction {
                        let mut store = state.store();
                        let _ = store.mark_discrepancy_notified(&persisted.id, now_utc_ms());
                        if let Ok(Some(latest)) = store.get_ask_record(&persisted.id) {
                            persisted = latest;
                        }
                    }
                    to_brief = Some(brief);
                }
                NotifyOutcome::Pending { brief } => {
                    persisted.notification_state = Some(NotificationState::Pending.as_str().into());
                    if is_correction {
                        let mut store = state.store();
                        let _ = store.mark_discrepancy_notified(&persisted.id, now_utc_ms());
                    }
                    to_brief = Some(brief);
                }
                NotifyOutcome::Suppressed => {
                    let store = state.store();
                    if let Ok(Some(latest)) = store.get_ask_record(&persisted.id) {
                        persisted = latest;
                    } else {
                        persisted.notification_state =
                            Some(NotificationState::Skipped.as_str().into());
                    }
                }
                NotifyOutcome::NotDelivered {
                    state: nstate,
                    detail,
                } => {
                    persisted.notification_state = Some(nstate.as_str().into());
                    warnings.push(warn_msg);
                    if let Some(d) = detail {
                        warnings.push(d);
                    }
                }
                NotifyOutcome::AlreadyClaimed => {
                    let store = state.store();
                    if let Ok(Some(latest)) = store.get_ask_record(&persisted.id) {
                        persisted = latest;
                    }
                }
            }
        }
    }

    let result = ReplyResult {
        record: persisted_to_request_record(&persisted),
        to_brief,
        warnings,
    };

    // Best-effort cache of final ReplyResult JSON on the completed operation for exact replay.
    if let Ok(res_json) = serde_json::to_string(&result) {
        let mut store = state.store();
        let _ = store.finish_operation(
            op_id,
            "completed",
            Some(&persisted.id),
            Some(&res_json),
            now_utc_ms(),
        );
    }

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

pub(crate) enum NotifyOutcome {
    Delivered {
        brief: String,
    },
    Pending {
        brief: String,
    },
    Suppressed,
    NotDelivered {
        state: NotificationState,
        detail: Option<String>,
    },
    AlreadyClaimed,
}

fn attempt_agent_notification(
    state: &Arc<DaemonState>,
    ask: &PersistedAskRecord,
    caller_addr: &str,
    from_desc: Result<String, PatmatError>,
    reply_kind: ReplyKind,
    normalized_body: &str,
    is_correction: bool,
) -> NotifyOutcome {
    let from_desc = match from_desc {
        Ok(d) => d,
        Err(e) => {
            let mut store = state.store();
            let _ = store.skip_notification(&ask.id, "invalid_sender_desc", now_utc_ms());
            return NotifyOutcome::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(e.message),
            };
        }
    };

    let rendered = if is_correction {
        render_reply_correction_envelope(
            &ask.id,
            caller_addr,
            &from_desc,
            &ask.subject,
            reply_kind,
            normalized_body,
        )
    } else {
        render_reply_envelope(
            &ask.id,
            caller_addr,
            &from_desc,
            &ask.subject,
            reply_kind,
            normalized_body,
        )
    };
    let rendered = match rendered {
        Ok(r) => r,
        Err(e) => {
            let mut store = state.store();
            let _ = store.skip_notification(&ask.id, e.code.as_str(), now_utc_ms());
            return NotifyOutcome::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(e.message),
            };
        }
    };

    deliver_agent_notification_envelope(state, ask, rendered)
}

/// Shared best-effort, at-most-once notification delivery helper used by both explicit `reply`
/// and automatic Codex result notifications (respects persisted initiator-pull suppression).
pub(crate) fn deliver_agent_notification_envelope(
    state: &Arc<DaemonState>,
    ask: &PersistedAskRecord,
    rendered: RenderedEnvelope,
) -> NotifyOutcome {
    // Fast-path suppression check BEFORE any host inspection or `dsh` enqueue (#43 AC4).
    if is_notification_suppressed_in_store(state, &ask.id) {
        return NotifyOutcome::Suppressed;
    }

    // Load original requester session & instance metadata from SQLite (never trust user-supplied `to`).
    let (orig_session, orig_inst) = {
        let store = state.store();
        let Some(sess_id) = ask.from_session_id.as_deref() else {
            drop(store);
            let mut st = state.store();
            let _ = st.skip_notification(&ask.id, "no_session", now_utc_ms());
            return NotifyOutcome::NotDelivered {
                state: NotificationState::Skipped,
                detail: None,
            };
        };
        let sess = store.get_session(sess_id).ok().flatten();
        let inst = store.get_instance(&ask.from_id).ok().flatten();
        match (sess, inst) {
            (Some(s), Some(i)) => (s, i),
            _ => {
                drop(store);
                let mut st = state.store();
                let _ = st.skip_notification(&ask.id, "requester_record_missing", now_utc_ms());
                return NotifyOutcome::NotDelivered {
                    state: NotificationState::Skipped,
                    detail: None,
                };
            }
        }
    };

    // MF-11 (rulings Q11, Q18): reappearance after confirmed disappearance invalidates the old
    // instance; skip notification immediately whenever `orig_inst.ended_at` is set.
    if orig_inst.ended_at.is_some() {
        let mut store = state.store();
        let _ = store.skip_notification(&ask.id, "stale_instance", now_utc_ms());
        return NotifyOutcome::NotDelivered {
            state: NotificationState::Skipped,
            detail: Some("Original requester instance already ended; notification skipped.".into()),
        };
    }

    let Some(req_pane) = ask.from_pane_id.as_deref() else {
        let mut store = state.store();
        let _ = store.skip_notification(&ask.id, "no_pane", now_utc_ms());
        return NotifyOutcome::NotDelivered {
            state: NotificationState::Skipped,
            detail: None,
        };
    };

    let req_ws = WorkspaceSession {
        host: orig_session.host,
        session_name: orig_session.session_name.clone(),
        endpoint: orig_session.endpoint.clone(),
        host_generation: orig_session.host_generation.clone(),
    };

    // #205 B1: Bound `dsh` ACP sessions use a non-blocking per-session bounded FIFO async reply
    // notification queue — holding ZERO cross-instance delivery locks or SQLite tx across ACP I/O.
    let dsh_envelope = Envelope {
        marker: rendered.marker.clone(),
        text: rendered.text.clone(),
        seq_before: None,
        target_label: orig_inst
            .current_name
            .clone()
            .unwrap_or_else(|| req_pane.to_string()),
    };
    if let Some(dsh_res) = dsh::notify_or_enqueue_reply_if_dsh(
        state,
        &ask.id,
        &orig_session,
        &orig_inst,
        &req_ws,
        req_pane,
        dsh_envelope,
    ) {
        return match dsh_res {
            dsh::DshReplyNotifyResult::Delivered { brief } => NotifyOutcome::Delivered { brief },
            dsh::DshReplyNotifyResult::Pending { brief } => NotifyOutcome::Pending { brief },
            dsh::DshReplyNotifyResult::NotDelivered { state, detail } => {
                NotifyOutcome::NotDelivered { state, detail }
            }
            dsh::DshReplyNotifyResult::AlreadyClaimed => {
                if is_notification_suppressed_in_store(state, &ask.id) {
                    NotifyOutcome::Suppressed
                } else {
                    NotifyOutcome::AlreadyClaimed
                }
            }
        };
    }

    // Serialize delivery to the original non-dsh requester instance (no SQLite tx held across host calls).
    let target_lock = state.instance_locks.lock_for(&orig_inst.instance_id);
    let _target_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());

    // Re-check suppression under the target lock right before host inspection.
    if is_notification_suppressed_in_store(state, &ask.id) {
        return NotifyOutcome::Suppressed;
    }

    // F6: Re-verify in SQLite inside the instance lock that a concurrent `dismiss` did not end
    //     the original requester instance while we waited on `_target_guard`.
    {
        let mut store = state.store();
        let still_live = store
            .get_instance(&orig_inst.instance_id)
            .ok()
            .flatten()
            .is_some_and(|rec| rec.ended_at.is_none());
        if !still_live {
            let _ = store.skip_notification(&ask.id, "stale_instance", now_utc_ms());
            return NotifyOutcome::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(
                    "Original requester instance already ended; notification skipped.".into(),
                ),
            };
        }
    }

    let req_adapter = state.adapter(orig_session.host);

    // Revalidate the recorded original requester instance BEFORE claiming/delivering (Q18).
    let asker_addr = HostAddress {
        session: req_ws.clone(),
        pane_id: req_pane.to_string(),
    };
    let fresh_asker = match match dsh::inspect_if_dsh(state, &asker_addr) {
        Some(res) => res,
        None => req_adapter.inspect(&asker_addr, now_utc_ms()),
    } {
        Ok(a) => a,
        Err(e) => {
            let reason = if e.code == ErrorCode::TargetNotFound {
                "requester_gone"
            } else {
                e.code.as_str()
            };
            let mut store = state.store();
            let _ = store.skip_notification(&ask.id, reason, now_utc_ms());
            return NotifyOutcome::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(e.message),
            };
        }
    };

    let expected_inc = Incarnation {
        kind: orig_inst.incarnation_kind.clone(),
        value: orig_inst.incarnation_value.clone(),
        source: String::new(),
    };
    let same_incarnation = fresh_asker
        .incarnation
        .as_ref()
        .is_some_and(|inc| inc.kind == expected_inc.kind && inc.value == expected_inc.value);

    if !fresh_asker.delivery_eligible || fresh_asker.kind != orig_inst.kind || !same_incarnation {
        let mut store = state.store();
        let _ = store.skip_notification(&ask.id, "stale_instance", now_utc_ms());
        return NotifyOutcome::NotDelivered {
            state: NotificationState::Skipped,
            detail: Some(
                "Original requester is no longer the same live agent instance; notification skipped."
                    .into(),
            ),
        };
    }

    if fresh_asker.status == "blocked" {
        let mut store = state.store();
        let claimed = store
            .claim_notification(&ask.id, now_utc_ms())
            .unwrap_or(false);
        if !claimed && is_notification_suppressed_in_store_conn(&store, &ask.id) {
            return NotifyOutcome::Suppressed;
        }
        if claimed {
            let _ = store.finish_notification(
                &ask.id,
                NotificationState::Failed,
                Some("blocked"),
                now_utc_ms(),
            );
        }
        return NotifyOutcome::NotDelivered {
            state: NotificationState::Failed,
            detail: Some(format!(
                "{} is stopped at a confirmation or question prompt (blocked); notification was not delivered.",
                ask.from_address
            )),
        };
    }

    // Atomically claim the notification row BEFORE invoking the host (at-most-once, Q18).
    let claimed = {
        let mut store = state.store();
        match store.claim_notification(&ask.id, now_utc_ms()) {
            Ok(c) => c,
            Err(e) => {
                return NotifyOutcome::NotDelivered {
                    state: NotificationState::Unknown,
                    detail: Some(e.message),
                };
            }
        }
    };
    if !claimed {
        if is_notification_suppressed_in_store(state, &ask.id) {
            return NotifyOutcome::Suppressed;
        }
        return NotifyOutcome::AlreadyClaimed;
    }

    let asker_display = fresh_asker
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&fresh_asker.pane_id)
        .to_string();
    let seq_before = fresh_asker
        .raw
        .get("state_change_seq")
        .and_then(Value::as_i64);
    let verified_asker = VerifiedInstance {
        instance_id: orig_inst.instance_id.clone(),
        session: req_ws,
        pane_id: fresh_asker.pane_id.clone(),
        kind: fresh_asker.kind.clone(),
        incarnation: fresh_asker.incarnation.clone().unwrap_or(expected_inc),
    };
    let envelope = Envelope {
        marker: rendered.marker,
        text: rendered.text,
        seq_before,
        target_label: asker_display.clone(),
    };

    // External host delivery ONCE (no SQLite lock held, never auto-retried).
    let (notif_state, err_code, detail) =
        match dsh::deliver_or_host(state, req_adapter, &verified_asker, &envelope) {
            Ok(ev) => {
                let class = ev.classification;
                match class.delivery {
                    DeliveryState::Delivered => (NotificationState::Delivered, None, None),
                    DeliveryState::Failed => (
                        NotificationState::Failed,
                        class
                            .error_code
                            .map(|c| c.as_str().to_string())
                            .or(class.host_code),
                        Some(class.message),
                    ),
                    _ => (
                        NotificationState::Unknown,
                        class
                            .error_code
                            .map(|c| c.as_str().to_string())
                            .or(class.host_code),
                        Some(class.message),
                    ),
                }
            }
            Err(e) => {
                // MF-09: preserve `NotificationState::Unknown` unless the error proves pre-dispatch refusal.
                let nstate = if classify_deliver_err_certainty(&e) == DeliveryState::Failed {
                    NotificationState::Failed
                } else {
                    NotificationState::Unknown
                };
                (nstate, Some(e.code.as_str().to_string()), Some(e.message))
            }
        };

    {
        let mut store = state.store();
        let _ = store.finish_notification(&ask.id, notif_state, err_code.as_deref(), now_utc_ms());
    }

    if notif_state == NotificationState::Delivered {
        let brief = format!(
            "{asker_display} ({}, {})",
            fresh_asker.kind, fresh_asker.status
        );
        NotifyOutcome::Delivered { brief }
    } else {
        NotifyOutcome::NotDelivered {
            state: notif_state,
            detail,
        }
    }
}

fn is_notification_suppressed_in_store(state: &DaemonState, ask_id: &str) -> bool {
    let store = state.store();
    is_notification_suppressed_in_store_conn(&store, ask_id)
}

fn is_notification_suppressed_in_store_conn(store: &patmat_store::Store, ask_id: &str) -> bool {
    store
        .connection()
        .query_row(
            "SELECT state, error_code FROM notifications WHERE ask_id = ?1",
            [ask_id],
            |row| {
                let st: String = row.get(0)?;
                let code: Option<String> = row.get(1)?;
                Ok(st == "skipped" && code.as_deref() == Some(SUPPRESSED_BY_INITIATOR_PULL))
            },
        )
        .unwrap_or(false)
}

pub fn resolution_record_to_info(r: &DeliveryResolutionRecord) -> DeliveryResolutionInfo {
    let auto_verification = r
        .auto_check_evidence_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<AutoVerificationReport>(raw).ok());
    DeliveryResolutionInfo {
        resolution_state: r.resolution_state,
        resolution_source: r.resolution_source,
        host_receipt_recorded: false,
        original_host_code: r.original_host_code.clone(),
        auto_verification,
        auto_checked_at: r.auto_checked_at,
        human_decision: r.human_decision,
        decided_by: r.decided_by.clone(),
        decided_at: r.decided_at,
        decision_operation_id: r.decision_operation_id.clone(),
        user_confirmed: r.user_confirmed,
        not_received_verified: r.not_received_verified,
        decision_note: r.decision_note.clone(),
        redispatched_id: r.redispatched_message_id.clone(),
        redispatched_operation_id: r.redispatched_operation_id.clone(),
        actual_outcome: r.actual_outcome.clone(),
    }
}

pub fn batch_record_to_info(b: &DeliveryBatchRecord) -> DeliveryBatchInfo {
    DeliveryBatchInfo {
        batch_id: b.batch_id.clone(),
        batch_marker: b.batch_marker.clone(),
        batch_size: b.batch_size,
        batch_index: b.batch_index,
    }
}

pub fn persisted_to_request_record(p: &PersistedAskRecord) -> RequestRecord {
    let auto_kind = p.task_meta.as_ref().and_then(|m| m.auto_result_kind);
    let answer = if p.reply.is_some()
        || matches!(
            auto_kind,
            Some(AutoResultKind::FinalAnswer | AutoResultKind::Clarification)
        ) {
        AnswerState::Answered.as_str().to_string()
    } else {
        AnswerState::Pending.as_str().to_string()
    };
    let reply = p.reply.as_ref().map(|r| ReplyInfo {
        kind: r.kind.as_str().to_string(),
        by_instance_id: r.by_instance_id.clone(),
        by_address: r.by_address.clone(),
        body: r.body.clone(),
        saved_at: r.saved_at,
    });
    let auto_result = p.task_meta.as_ref().and_then(|m| {
        let kind = m.auto_result_kind?;
        let saved_at = m.auto_result_saved_at?;
        let ev: Option<Value> = m
            .auto_result_evidence_json
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok());
        Some(AutoResultInfo {
            kind: kind.as_str().to_string(),
            source: ev
                .as_ref()
                .and_then(|v| v.get("source"))
                .and_then(Value::as_str)
                .map(str::to_string),
            body: m.auto_result_body.clone(),
            saved_at,
            session_id: ev
                .as_ref()
                .and_then(|v| v.get("session_id"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| m.codex_session_id.clone()),
            turn_id: ev
                .as_ref()
                .and_then(|v| v.get("turn_id"))
                .and_then(Value::as_str)
                .map(str::to_string),
            duration_ms: ev
                .as_ref()
                .and_then(|v| v.get("duration_ms"))
                .and_then(Value::as_i64),
        })
    });
    let discrepancy = p.task_meta.as_ref().and_then(|m| {
        if m.discrepancy_detected || p.result_revisions.len() > 1 {
            Some(ResultDiscrepancyInfo {
                detected: m.discrepancy_detected,
                notified_at: m.discrepancy_notified_at,
                revisions: p
                    .result_revisions
                    .iter()
                    .map(|rev| ResultRevisionInfo {
                        revision_seq: rev.revision_seq,
                        source: rev.source.clone(),
                        kind: rev.kind.clone(),
                        body: rev.body.clone(),
                        discrepancy_against_prev: rev.discrepancy_against_prev,
                        created_at: rev.created_at,
                    })
                    .collect(),
            })
        } else {
            None
        }
    });
    let completed_at = p
        .task_meta
        .as_ref()
        .and_then(|m| m.completed_at)
        .or_else(|| p.reply.as_ref().map(|r| r.saved_at));
    let elapsed_ms = Some(
        completed_at
            .unwrap_or_else(now_utc_ms)
            .saturating_sub(p.created_at)
            .max(0),
    );
    let notification_suppressed = p
        .task_meta
        .as_ref()
        .and_then(|m| m.notification_suppressed_at.map(|_| true));
    RequestRecord {
        id: p.id.clone(),
        operation_id: p.operation_id.clone(),
        from: AskFromInfo {
            from_type: p.from_type.clone(),
            id: p.from_id.clone(),
            connection_id: p.from_connection_id.clone(),
            conversation_id: p.from_conversation_id.clone(),
            address: p.from_address.clone(),
            pane_id: p.from_pane_id.clone(),
            session_id: p.from_session_id.clone(),
        },
        to: AskToInfo {
            instance_id: p.to_instance_id.clone(),
            host: p.to_host,
            session_id: p.to_session_id.clone(),
            pane_id: p.to_pane_id.clone(),
            address: p.to_address.clone(),
        },
        subject: p.subject.clone(),
        subject_source: p.subject_source,
        created_at: p.created_at,
        delivery: p.delivery.clone(),
        execution: p.execution.clone(),
        answer,
        acceptance: p.acceptance.clone(),
        reply,
        notification: p.notification_state.clone(),
        timed_out: false,
        turn: p.turn,
        turn_state: p.turn_state,
        terminal_outcome: p.terminal_outcome,
        result_status: crate::daemon::handlers::isolation::derive_result_status(p),
        queue_state: p.queue_state.clone(),
        defer_reason: p.defer_reason.clone(),
        last_attempt_at: p.last_attempt_at,
        target_paused_reason: p.target_paused_reason.clone(),
        replaced_by: p.replaced_by.clone(),
        cancel_reason: p.cancel_reason.clone(),
        task_kind: p
            .task_meta
            .as_ref()
            .map(|m| m.task_kind.as_str().to_string()),
        result_mode: p
            .task_meta
            .as_ref()
            .map(|m| m.result_mode.as_str().to_string()),
        result_source: p
            .task_meta
            .as_ref()
            .map(|m| m.result_source.as_str().to_string()),
        result_availability: p
            .task_meta
            .as_ref()
            .map(|m| m.result_availability.as_str().to_string()),
        auto_result,
        discrepancy,
        parent_instance_id: p
            .task_meta
            .as_ref()
            .and_then(|m| m.parent_instance_id.clone()),
        elapsed_ms,
        completed_at,
        notification_suppressed,
        delivery_resolution: p.delivery_resolution.as_ref().map(resolution_record_to_info),
        batch: p.batch.as_ref().map(batch_record_to_info),
        retry_of_id: p.retry_of_id.clone(),
    }
}

/// Synthesize a [`RequestRecord`] from a durable `delivery_queue` row (e.g. a queued, replaced,
/// cancelled, or target-gone `tell` notice) so original IDs resolve clearly in `get_result` (#40 AC2).
#[allow(clippy::too_many_arguments)]
pub fn queue_item_to_request_record(
    item: &patmat_store::DeliveryQueueItem,
    from_address: String,
    from_pane_id: Option<String>,
    from_session_id: Option<String>,
    delivery: String,
    target_paused_reason: Option<String>,
    replaced_by: Option<String>,
    cancel_reason: Option<String>,
) -> RequestRecord {
    let result_status = match item.state {
        patmat_core::queue::QueueItemState::Replaced => Some("replaced".to_string()),
        patmat_core::queue::QueueItemState::Cancelled => Some("cancelled".to_string()),
        patmat_core::queue::QueueItemState::EndedTargetGone => Some("target_gone".to_string()),
        _ => None,
    };
    let batch = match (&item.batch_id, item.batch_size, item.batch_index) {
        (Some(bid), Some(bs), Some(bi)) if bs >= 2 => Some(DeliveryBatchInfo {
            batch_id: bid.clone(),
            batch_marker: item.batch_marker.clone(),
            batch_size: bs,
            batch_index: bi,
        }),
        _ => None,
    };
    RequestRecord {
        id: item.message_id.clone(),
        operation_id: item.operation_id.clone(),
        from: AskFromInfo {
            from_type: item.from_type.clone(),
            id: item.from_id.clone(),
            connection_id: item.auth_connection_id.clone(),
            conversation_id: item.auth_conversation_id.clone(),
            address: from_address,
            pane_id: from_pane_id,
            session_id: from_session_id,
        },
        to: AskToInfo {
            instance_id: item.target_instance_id.clone(),
            host: item.target_host,
            session_id: item.target_session_id.clone(),
            pane_id: item.target_pane_id.clone(),
            address: item.target_address.clone(),
        },
        subject: item
            .subject
            .clone()
            .unwrap_or_else(|| format!("({})", item.message_kind.as_str())),
        subject_source: patmat_core::envelope::SubjectSource::Summary,
        created_at: item.created_at,
        delivery,
        execution: patmat_core::evidence::ExecutionState::Unknown
            .as_str()
            .to_string(),
        answer: AnswerState::Pending.as_str().to_string(),
        acceptance: patmat_core::evidence::AcceptanceState::Unverified
            .as_str()
            .to_string(),
        reply: None,
        notification: None,
        timed_out: false,
        turn: None,
        turn_state: None,
        terminal_outcome: None,
        result_status,
        queue_state: Some(item.state.as_str().to_string()),
        defer_reason: item.defer_reason.map(|r| r.as_str().to_string()),
        last_attempt_at: item.last_attempt_at,
        target_paused_reason,
        replaced_by,
        cancel_reason,
        task_kind: None,
        result_mode: None,
        result_source: None,
        result_availability: None,
        auto_result: None,
        discrepancy: None,
        parent_instance_id: None,
        elapsed_ms: None,
        completed_at: None,
        notification_suppressed: None,
        delivery_resolution: None,
        batch,
        retry_of_id: item.retry_of_message_id.clone(),
    }
}
