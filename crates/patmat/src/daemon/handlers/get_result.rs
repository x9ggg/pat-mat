//! `get_result` IPC handler: bounded wait and historical result query
//! (Issue #9 & Phase 2 Issue #27; rulings Q1, Q5, Q7, Q10, Q12, Q16, Q17, Q18, Q20; ADR 0006).
//!
//! Strictly observational: NEVER triggers host deliveries, notifications, or follow-up work.
//! Enforces Q16 & ADR 0006 caller authorization, supports `<ask_id>`, `--operation <op_id>`
//! (for both `ask` and `spawn` operations), and `--child <name|instance_id> [--turn N]` with
//! multi-historical-instance disambiguation, separates `no_reply` / `empty_reply` /
//! `read_failed` / `refused` / `interrupted`, allows `--wait` to keep observing late replies on
//! `delivery_unknown`, and unregisters waiters cleanly on completion, timeout, client disconnect,
//! or daemon shutdown.

use std::sync::Arc;
use std::time::{Duration, Instant};

use patmat_core::error::{DeliveryCertainty, ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::evidence::{
    GUIDANCE_FAILED, GUIDANCE_UNKNOWN, ManagedTurnOutcome, ManagedTurnState, NotificationState,
    ReplyKind,
};
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, is_id, is_legacy_ask_id, validate_opaque_id};
use patmat_core::queue::{QueueItemState, QueueMessageKind};
use patmat_core::results::{
    AutoResultKind, ResultMode, SuppressionCheck, should_suppress_success_notification,
};
use patmat_host::herdr::{HERDR_SPAWN_TERMINAL_KIND, herdr_codex_spawn_terminal_incarnation};
use patmat_host::{HostAdapter, HostAddress, WorkspaceSession};
use patmat_proto::{
    ClientKind, GetResultArgs, GetResultResult, MAX_WAIT_SECONDS, OrdinaryParams, RpcError,
    SpawnResult, rpc_code,
};
use patmat_store::{DeliveryQueueItem, PersistedAskRecord, PersistedReplyRecord};
use serde_json::Value;

use crate::daemon::auto_result;
use crate::daemon::dsh;
use crate::daemon::handlers::reply::{persisted_to_request_record, queue_item_to_request_record};
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, PeerDisconnectProbe, now_utc_ms, random_16};

const WAIT_POLL_SLICE: Duration = Duration::from_millis(50);
const MANAGED_TURN_LIVE_PROBE_INTERVAL: Duration = Duration::from_millis(250);

enum LookupMode<'a> {
    AskId(&'a str),
    OperationId(&'a str),
    Child {
        selector: &'a str,
        turn: Option<i64>,
    },
}

enum ResolvedInitial {
    Ask(Box<PersistedAskRecord>),
    QueueTell(Box<DeliveryQueueItem>),
    PendingSpawnOp(String),
}

pub fn handle_get_result(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    peer: PeerCreds,
    disconnect: &PeerDisconnectProbe,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<GetResultArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid get_result parameters: {e}"),
        )
    })?;

    let args = &parsed.args;
    if args.wait_seconds > MAX_WAIT_SECONDS {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "wait_seconds {} exceeds maximum allowed value of {MAX_WAIT_SECONDS}",
                    args.wait_seconds
                ),
            )
            .with_stage("input"),
        ));
    }

    let lookup_id = args.id.as_deref().filter(|s| !s.is_empty());
    let lookup_op = args.operation_id.as_deref().filter(|s| !s.is_empty());
    let lookup_child = args.child.as_deref().filter(|s| !s.is_empty());
    let selector_count = usize::from(lookup_id.is_some())
        + usize::from(lookup_op.is_some())
        + usize::from(lookup_child.is_some());
    if selector_count == 0 {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "get_result requires one of id, operation_id, or child",
            )
            .with_stage("input"),
        ));
    }
    if selector_count > 1 {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "get_result accepts only one of id, operation_id, or child",
            )
            .with_stage("input"),
        ));
    }
    if args.turn.is_some() && lookup_child.is_none() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "--turn can only be used together with --child",
            )
            .with_stage("input"),
        ));
    }
    if args.turn.is_some_and(|t| t <= 0) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "--turn must be >= 1")
                .with_stage("input"),
        ));
    }

    let lookup_mode = if let Some(id) = lookup_id {
        validate_opaque_id(id).map_err(|e| RpcError::application(&e))?;
        LookupMode::AskId(id)
    } else if let Some(op_id) = lookup_op {
        if !is_id(IdKind::Operation, op_id) {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid operation_id: {op_id}"),
                )
                .with_stage("input"),
            ));
        }
        LookupMode::OperationId(op_id)
    } else {
        let sel = lookup_child.expect("validated selector_count == 1").trim();
        if sel.is_empty() || sel.starts_with('-') || sel.contains('\0') {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid child selector: {sel}"),
                )
                .with_stage("input"),
            ));
        }
        LookupMode::Child {
            selector: sel,
            turn: args.turn,
        }
    };

    let Some(host_kind) = parsed.caller.host else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotInHost,
                "Not inside herdr or the Herdr app (neither HERDR_ENV=1 nor HC_TERMINAL_ID is set). Start this agent inside one of them, then try again.",
            )
            .with_stage("identity"),
        ));
    };

    // 1. Verify ordinary caller identity (read-only: never mutates host metadata or cards).
    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;
    let Some(caller_pane) = caller.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified for get_result",
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let Some(caller_agent) = caller.agent.clone() else {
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
                    "caller in {caller_pane} lacks verified agent incarnation evidence; result query refused"
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    // 2. Look up caller's matching live session & instance read-only first to avoid redundant
    //    `F_FULLFSYNC` write transactions on every `get_result` call; only acquire
    //    `session_reconcile_lock` and upsert/reconcile when not yet recorded or changed.
    let existing_caller = {
        let store = state.store();
        store
            .find_matching_live_instance(
                caller.session.host,
                &caller.session.session_name,
                &caller.session.endpoint,
                &caller.session.host_generation,
                &caller_pane,
                &caller_agent.kind,
                &caller_inc,
                caller_agent.name.as_deref(),
            )
            .map_err(|e| RpcError::application(&e))?
    };
    let caller_inst = match existing_caller {
        Some(existing) => existing,
        None => {
            let (inst, archived) = {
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
                store
                    .reconcile_instance_with_archived_turns(
                        &sess_rec.session_id,
                        &caller_pane,
                        &caller_agent.kind,
                        &caller_inc,
                        caller_agent.name.as_deref(),
                        now,
                        random_16,
                    )
                    .map_err(|e| RpcError::application(&e))?
            };
            for ask_id in archived {
                state.waiters.notify_ask(&ask_id);
            }
            inst
        }
    };

    let (caller_instance_id, resolved_initial) = {
        let store = state.store();
        let resolved = match lookup_mode {
            LookupMode::AskId(id) => match store
                .get_ask_record(id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => ResolvedInitial::Ask(Box::new(rec)),
                None => match store
                    .get_queue_item(id)
                    .map_err(|e| RpcError::application(&e))?
                {
                    // #40 AC2: queued/sending/replaced/cancelled/failed/ended tell IDs resolve
                    // clearly with their exact outcome; delivered one-way tells keep returning
                    // `UnknownId` so Phase 1 contract ("tell creates no queryable ask") holds.
                    Some(item)
                        if item.message_kind == QueueMessageKind::Tell
                            && item.state != QueueItemState::Delivered =>
                    {
                        ResolvedInitial::QueueTell(Box::new(item))
                    }
                    _ => {
                        return Err(RpcError::application(&classify_missing_id(
                            &store,
                            id,
                            host_kind.as_str(),
                        )));
                    }
                },
            },
            LookupMode::OperationId(op_id) => resolve_by_operation(
                &store,
                op_id,
                &caller_inst.instance_id,
                host_kind.as_str(),
                args.wait_seconds,
            )
            .map_err(|e| RpcError::application(&e))?,
            LookupMode::Child { selector, turn } => {
                let ask = resolve_by_child_turn(
                    &store,
                    &caller_inst.instance_id,
                    &caller_inst.session_id,
                    selector,
                    turn,
                    host_kind.as_str(),
                )
                .map_err(|e| RpcError::application(&e))?;
                ResolvedInitial::Ask(Box::new(ask))
            }
        };
        (caller_inst.instance_id, resolved)
    };

    let deadline = Instant::now() + Duration::from_secs(args.wait_seconds);

    // 2b. If querying an in-flight `spawn` operation (`state == 'pending'`) with `--wait > 0`,
    //     wait until the spawn finishes or creates Turn 1 before switching to the ask wait loop.
    //     If querying a queued/replaced/cancelled `tell` notice (#40 AC2), authorize and resolve it.
    let mut initial_ask = match resolved_initial {
        ResolvedInitial::Ask(rec) => *rec,
        ResolvedInitial::QueueTell(item) => {
            let is_requester = item.from_type == "agent" && item.from_id == caller_instance_id;
            let is_recipient = item.target_instance_id == caller_instance_id;
            if !is_requester && !is_recipient {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::NotAuthorized,
                        format!(
                            "caller is not authorized to query notice {}.",
                            item.message_id
                        ),
                    )
                    .with_stage("auth")
                    .with_host(host_kind.as_str())
                    .with_request_id(&item.message_id),
                ));
            }
            return handle_queue_tell_result(
                state,
                *item,
                args.wait_seconds,
                disconnect,
                deadline,
                host_kind.as_str(),
            );
        }
        ResolvedInitial::PendingSpawnOp(spawn_op_id) => wait_for_pending_spawn_op(
            state,
            &spawn_op_id,
            &caller_instance_id,
            host_kind.as_str(),
            disconnect,
            deadline,
        )?,
    };

    // 3. Enforce Q16 + #43 AC1 caller visibility/access control (never leak subject/body/reply on
    //    failure). Parent agents may also inspect results of management-initiated turns targeting
    //    their own sub-agent as a read-only bystander (NEVER suppressing initiator notifications!).
    let is_requester =
        initial_ask.from_type == "agent" && initial_ask.from_id == caller_instance_id;
    let is_recipient = initial_ask.to_instance_id == caller_instance_id;
    let is_parent_observer = if !is_requester && !is_recipient {
        let store = state.store();
        store
            .get_subagent_parent_for_ask(&initial_ask.id)
            .ok()
            .flatten()
            .as_deref()
            == Some(caller_instance_id.as_str())
    } else {
        false
    };
    if !is_requester && !is_recipient && !is_parent_observer {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "caller is not authorized to query request {}.",
                    initial_ask.id
                ),
            )
            .with_stage("auth")
            .with_host(host_kind.as_str())
            .with_request_id(&initial_ask.id),
        ));
    }

    // Only the actual original initiator agent calling `get_result` via `Cli` / `Mcp` counts as
    // actively pulling or waiting for its own result (#43 AC4). Read-only diagnostic harnesses
    // (`ClientKind::Selftest` / `ClientKind::Doctor`) observe without suppressing the real agent's
    // pending reply notification!
    let is_active_initiator =
        is_requester && matches!(client_kind, ClientKind::Cli | ClientKind::Mcp);

    // 3a. On-demand Codex auto-result observation before immediate evaluation (#43 AC2).
    if should_observe_auto_result(&initial_ask) {
        if let Ok(Some(updated)) = auto_result::observe_auto_result_for_ask_for_caller(
            state,
            &initial_ask.id,
            is_active_initiator,
        ) {
            initial_ask = updated;
        }
    }

    // 3b. For open managed turns without a committed reply, probe live child status once so we
    //     promptly detect child exit/replacement (`closed(exited)` -> `no_reply`), `turn_ended`
    //     idle (`awaiting_reply` -> `no_reply`), or host read failure (`read_failed`, exit 6).
    if should_probe_open_managed_turn(&initial_ask) {
        match observe_open_managed_turn_for_caller(
            state,
            adapter,
            &initial_ask,
            is_active_initiator,
        ) {
            Ok(Some(updated)) => initial_ask = updated,
            Ok(None) => {}
            Err(read_err) => {
                let mut record = persisted_to_request_record(&initial_ask);
                record.result_status = Some("read_failed".to_string());
                return serialize_result(GetResultResult {
                    record,
                    error: Some(read_err),
                });
            }
        }
    }

    // 4. Evaluate immediate completion (and suppress unstarted success notification iff caller
    //    is the original initiator receiving a positive success result, #43 AC4).
    if let Some(mut ready) = evaluate_immediate(&initial_ask, args.wait_seconds) {
        maybe_suppress_for_agent_initiator(state, &initial_ask, is_active_initiator, &mut ready);
        return serialize_result(ready);
    }

    // 5. Bounded wait (`wait_seconds > 0` and ask is open — including `delivery == "unknown"` so
    //    late explicit replies after e.g. `agent_prompt_stalled` are observed without resending!).
    //    Release all DB/host locks; acquire a waiter slot leaving RESERVED_CONTROL_SLOTS free (Q1).
    let ask_id = initial_ask.id.clone();
    let sub = if is_active_initiator {
        state.enter_ask_wait_as_initiator(&ask_id)
    } else {
        state.enter_ask_wait(&ask_id)
    }
    .map_err(|e| RpcError::application(&e))?;
    let mut last_live_probe = Instant::now();
    let mut last_auto_probe = Instant::now();
    let auto_probe_interval = Duration::from_millis(if state.paths.test_mode { 50 } else { 200 });

    loop {
        if state.is_stopping() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DaemonStopping,
                    format!(
                        "patmat daemon is shutting down while waiting for {ask_id}; the ask remains preserved."
                    ),
                )
                .with_stage("daemon")
                .with_host(host_kind.as_str())
                .with_request_id(&ask_id)
                .with_next_step(format!(
                    "Restart the daemon and run `patmat result {ask_id}` to retrieve the result."
                )),
            ));
        }

        // Snapshot epoch BEFORE reading SQLite so any commit racing with the read bumps the epoch
        // and prevents missing the wakeup (rulings Q16 race-free subscription).
        let seen_epoch = sub.epoch();
        let mut latest = {
            let store = state.store();
            match store
                .get_ask_record(&ask_id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => rec,
                None => {
                    return Err(RpcError::application(&classify_missing_id(
                        &store,
                        &ask_id,
                        host_kind.as_str(),
                    )));
                }
            }
        };

        if let Some(mut ready) = evaluate_terminal(&latest, true) {
            maybe_suppress_for_agent_initiator(state, &latest, is_active_initiator, &mut ready);
            return serialize_result(ready);
        }

        if should_observe_auto_result(&latest) && last_auto_probe.elapsed() >= auto_probe_interval {
            last_auto_probe = Instant::now();
            if let Ok(Some(updated)) = auto_result::observe_auto_result_for_ask_for_caller(
                state,
                &latest.id,
                is_active_initiator,
            ) {
                latest = updated;
                if let Some(mut ready) = evaluate_terminal(&latest, true) {
                    maybe_suppress_for_agent_initiator(
                        state,
                        &latest,
                        is_active_initiator,
                        &mut ready,
                    );
                    return serialize_result(ready);
                }
            }
        }

        if should_probe_open_managed_turn(&latest)
            && last_live_probe.elapsed() >= MANAGED_TURN_LIVE_PROBE_INTERVAL
        {
            last_live_probe = Instant::now();
            match observe_open_managed_turn_for_caller(state, adapter, &latest, is_active_initiator)
            {
                Ok(Some(updated)) => {
                    latest = updated;
                    if let Some(mut ready) = evaluate_terminal(&latest, true) {
                        maybe_suppress_for_agent_initiator(
                            state,
                            &latest,
                            is_active_initiator,
                            &mut ready,
                        );
                        return serialize_result(ready);
                    }
                }
                Ok(None) => {}
                Err(read_err) => {
                    let mut record = persisted_to_request_record(&latest);
                    record.result_status = Some("read_failed".to_string());
                    return serialize_result(GetResultResult {
                        record,
                        error: Some(read_err),
                    });
                }
            }
        }

        if disconnect.is_disconnected(&state.paths) {
            // Client disconnected/cancelled: release waiter cleanly WITHOUT cancelling the ask.
            return Err(RpcError::application(
                &PatmatError::new(ErrorCode::IpcError, "client disconnected while waiting")
                    .with_stage("wait")
                    .with_request_id(&ask_id),
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let mut record = persisted_to_request_record(&latest);
            record.timed_out = true;
            if latest.turn_state == Some(ManagedTurnState::AwaitingReply) {
                return serialize_result(GetResultResult {
                    record,
                    error: Some(no_reply_error(&latest, false)),
                });
            }
            let deliv_cert = parse_delivery_certainty(&latest.delivery);
            let next_step = if latest.delivery == "unknown" {
                format!(
                    "{GUIDANCE_UNKNOWN} The request remains open; re-check with `patmat result {} --wait 60` before deciding whether to resend.",
                    latest.id
                )
            } else {
                format!(
                    "The request remains open; run `patmat result {}` later to retrieve the reply.",
                    latest.id
                )
            };
            let mut err = PatmatError::new(
                ErrorCode::WaitTimeout,
                format!(
                    "Timed out after {}s waiting for a reply to {}. The ask remains open.",
                    args.wait_seconds, latest.id
                ),
            )
            .with_stage("wait")
            .with_host(latest.to_host.as_str())
            .with_target(&latest.to_address)
            .with_request_id(&latest.id)
            .with_operation_id(&latest.operation_id)
            .with_next_step(next_step);
            if let Some(cert) = deliv_cert {
                err = err.with_delivery(cert);
            }
            if latest.delivery == "unknown" {
                err = err.with_retry_safe(false);
            }
            return serialize_result(GetResultResult {
                record,
                error: Some(err),
            });
        }

        let _ = sub.wait_timeout(seen_epoch, remaining.min(WAIT_POLL_SLICE));
    }
}

fn resolve_by_operation(
    store: &patmat_store::Store,
    op_id: &str,
    caller_instance_id: &str,
    host: &str,
    wait_seconds: u64,
) -> Result<ResolvedInitial, PatmatError> {
    if let Some(rec) = store.get_ask_by_operation(op_id)? {
        return Ok(ResolvedInitial::Ask(Box::new(rec)));
    }
    let Some(op) = store.get_operation(op_id)? else {
        return Err(PatmatError::new(
            ErrorCode::OperationUnknown,
            format!("no durable ask record found for operation {op_id}."),
        )
        .with_stage("request")
        .with_host(host)
        .with_operation_id(op_id)
        .with_delivery(DeliveryCertainty::Unknown)
        .with_next_step("Check the target with `patmat who` before deciding whether to resend."));
    };
    if op.principal_id != caller_instance_id {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            format!("caller is not authorized to query operation {op_id}."),
        )
        .with_stage("auth")
        .with_host(host)
        .with_operation_id(op_id));
    }
    if op.method == "spawn" {
        if let Some(rid) = op.request_id.as_deref() {
            if let Some(rec) = store.get_ask_record(rid)? {
                return Ok(ResolvedInitial::Ask(Box::new(rec)));
            }
            if store.has_expired_tombstone(rid).unwrap_or(false) {
                return Err(PatmatError::new(
                    ErrorCode::RequestExpired,
                    format!("initial ask {rid} (spawn operation {op_id}) has expired."),
                )
                .with_stage("request")
                .with_host(host)
                .with_request_id(rid)
                .with_operation_id(op_id));
            }
        }
        if op.state == "pending" && wait_seconds > 0 {
            return Ok(ResolvedInitial::PendingSpawnOp(op_id.to_string()));
        }
        if op.state == "failed" {
            if let Some(raw) = op.outcome_json.as_deref() {
                if let Ok(err) = serde_json::from_str::<PatmatError>(raw) {
                    return Err(err);
                }
            }
        }
        if op.state == "completed" {
            if let Some(raw) = op.outcome_json.as_deref() {
                if let Ok(sp) = serde_json::from_str::<SpawnResult>(raw) {
                    if let Some(err) = sp.initial_prompt_error {
                        return Err(err);
                    }
                    return Err(PatmatError::new(
                        ErrorCode::UnknownId,
                        format!(
                            "spawn operation {op_id} created sub-agent {} ({}, {}) without an initial prompt.",
                            sp.full_name, sp.pane_id, sp.child_instance_id
                        ),
                    )
                    .with_stage("request")
                    .with_host(host)
                    .with_target(&sp.full_name)
                    .with_operation_id(op_id)
                    .with_next_step(format!(
                        "Send a task to {} with `patmat ask {}`.",
                        sp.full_name, sp.full_name
                    )));
                }
            }
        }
    }
    if op.method == "tell" {
        if let Some(item) = store.get_queue_item_by_operation_id(op_id)? {
            if item.state != QueueItemState::Delivered {
                return Ok(ResolvedInitial::QueueTell(Box::new(item)));
            }
        }
    }
    if op.method == "ask" || op.method == "send_message" {
        if let Some(rid) = op.request_id.as_deref() {
            if store.has_expired_tombstone(rid).unwrap_or(false) {
                return Err(PatmatError::new(
                    ErrorCode::RequestExpired,
                    format!("ask {rid} (operation {op_id}) has expired."),
                )
                .with_stage("request")
                .with_host(host)
                .with_request_id(rid)
                .with_operation_id(op_id));
            }
        }
    }
    Err(PatmatError::new(
        ErrorCode::OperationUnknown,
        format!(
            "operation {op_id} has no durable ask record (method={}, state={}).",
            op.method, op.state
        ),
    )
    .with_stage("request")
    .with_host(host)
    .with_operation_id(op_id)
    .with_delivery(DeliveryCertainty::Unknown)
    .with_next_step("Check the target with `patmat who` before deciding whether to resend."))
}

fn wait_for_pending_spawn_op(
    state: &DaemonState,
    spawn_op_id: &str,
    caller_instance_id: &str,
    host: &str,
    disconnect: &PeerDisconnectProbe,
    deadline: Instant,
) -> Result<PersistedAskRecord, RpcError> {
    let sub = state
        .enter_ask_wait(spawn_op_id)
        .map_err(|e| RpcError::application(&e))?;
    loop {
        if state.is_stopping() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DaemonStopping,
                    format!("patmat daemon is shutting down while waiting for spawn operation {spawn_op_id}."),
                )
                .with_stage("daemon")
                .with_host(host)
                .with_operation_id(spawn_op_id),
            ));
        }
        let seen_epoch = sub.epoch();
        {
            let store = state.store();
            match resolve_by_operation(&store, spawn_op_id, caller_instance_id, host, 1) {
                Ok(ResolvedInitial::Ask(rec)) => return Ok(*rec),
                Ok(ResolvedInitial::PendingSpawnOp(_)) => {}
                Ok(ResolvedInitial::QueueTell(_)) => {}
                Err(e) => return Err(RpcError::application(&e)),
            }
        }
        if disconnect.is_disconnected(&state.paths) {
            return Err(RpcError::application(
                &PatmatError::new(ErrorCode::IpcError, "client disconnected while waiting")
                    .with_stage("wait")
                    .with_operation_id(spawn_op_id),
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::WaitTimeout,
                    format!("Timed out waiting for spawn operation {spawn_op_id} to finish."),
                )
                .with_stage("wait")
                .with_host(host)
                .with_operation_id(spawn_op_id)
                .with_retry_safe(false)
                .with_next_step(format!(
                    "Re-check with `patmat result --operation {spawn_op_id}`."
                )),
            ));
        }
        let _ = sub.wait_timeout(seen_epoch, remaining.min(WAIT_POLL_SLICE));
    }
}

fn resolve_by_child_turn(
    store: &patmat_store::Store,
    caller_instance_id: &str,
    caller_session_id: &str,
    selector: &str,
    turn: Option<i64>,
    host: &str,
) -> Result<PersistedAskRecord, PatmatError> {
    let candidates =
        store.find_child_instances_for_parent_selector(caller_instance_id, selector)?;
    if candidates.is_empty() {
        if store.other_parent_owns_child_selector(
            caller_instance_id,
            caller_session_id,
            selector,
        )? {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                "caller is not the original parent of this sub-agent; result query refused.",
            )
            .with_stage("auth")
            .with_host(host));
        }
        return Err(PatmatError::new(
            ErrorCode::TargetNotFound,
            format!("no sub-agent matching '{selector}' was found under this parent agent."),
        )
        .with_stage("resolution")
        .with_host(host)
        .with_target(selector));
    }

    if candidates.len() > 1 {
        let summary = candidates
            .iter()
            .map(|c| {
                let status = if c.is_live { "live" } else { "ended" };
                let label = c.current_name.as_deref().unwrap_or(&c.pane_id);
                let plural = if c.turn_count == 1 { "turn" } else { "turns" };
                format!(
                    "{} ({label}@{}, {status}, {} {plural})",
                    c.child_instance_id, c.pane_id, c.turn_count
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Err(PatmatError::new(
            ErrorCode::AmbiguousTarget,
            format!(
                "multiple sub-agent instances match '{selector}': {summary}; specify --child <child_instance_id> to disambiguate."
            ),
        )
        .with_stage("resolution")
        .with_host(host)
        .with_target(selector)
        .with_next_step(
            "Re-run with `patmat result --child <child_instance_id>` (optionally adding `--turn N`).",
        ));
    }

    let cand = &candidates[0];
    let mt_opt = match turn {
        Some(t) => store.get_managed_turn_by_child_and_turn(&cand.child_instance_id, t)?,
        None => store.get_latest_managed_turn_for_child(&cand.child_instance_id)?,
    };
    let Some(mt) = mt_opt else {
        let msg = match turn {
            Some(t) => format!(
                "sub-agent '{selector}' ({}) has no managed turn {t}.",
                cand.child_instance_id
            ),
            None => format!(
                "sub-agent '{selector}' ({}) has no recorded managed turns yet.",
                cand.child_instance_id
            ),
        };
        return Err(PatmatError::new(ErrorCode::UnknownId, msg)
            .with_stage("request")
            .with_host(host)
            .with_target(&cand.child_instance_id));
    };

    match store.get_ask_record(&mt.ask_id)? {
        Some(rec) => Ok(rec),
        None => Err(classify_missing_id(store, &mt.ask_id, host)),
    }
}

pub(crate) fn should_observe_auto_result(ask: &PersistedAskRecord) -> bool {
    let Some(ref meta) = ask.task_meta else {
        return false;
    };
    meta.result_mode == ResultMode::AutoResult
        && meta.auto_result_saved_at.is_none()
        && !matches!(ask.delivery.as_str(), "failed" | "queued" | "sending")
        && (ask.reply.is_some() || ask.turn_state != Some(ManagedTurnState::Closed))
}

pub(crate) fn should_probe_open_managed_turn(ask: &PersistedAskRecord) -> bool {
    ask.turn.is_some()
        && ask.reply.is_none()
        && ask.delivery != "failed"
        && ask.turn_state.is_some_and(ManagedTurnState::is_open)
}

/// Probe live host state for an open managed turn (strictly read-only on the host):
/// - If child ended/disappeared/was replaced, archives open turns as `closed(exited)` and wakes
///   waiters, returning `Ok(Some(reloaded_ask))`.
/// - If child finished executing (`execution` in `started|turn_ended`) and host now reports
///   `idle`/`done` without a reply, first tries Codex auto-result matching (when eligible), and
///   otherwise transitions the turn to `awaiting_reply` so idle is NEVER treated as an answer.
/// - If live host inspection fails with a non-`TargetNotFound` error, surfaces `Err(ReadFailed)`
///   WITHOUT mutating or closing the durable turn.
pub(crate) fn observe_open_managed_turn(
    state: &Arc<DaemonState>,
    adapter: &dyn HostAdapter,
    ask: &PersistedAskRecord,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    observe_open_managed_turn_for_caller(state, adapter, ask, false)
}

pub(crate) fn observe_open_managed_turn_for_caller(
    state: &Arc<DaemonState>,
    adapter: &dyn HostAdapter,
    ask: &PersistedAskRecord,
    caller_is_original_initiator: bool,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    let (child_inst, child_sess) = {
        let store = state.store();
        let inst = store.get_instance(&ask.to_instance_id)?;
        let sess = store.get_session(&ask.to_session_id)?;
        (inst, sess)
    };
    let Some(child_inst) = child_inst else {
        return Ok(None);
    };
    if child_inst.ended_at.is_some() {
        let mut store = state.store();
        let _ = store.close_managed_turn(&ask.id, ManagedTurnOutcome::Exited, now_utc_ms());
        let updated = store.get_ask_record(&ask.id)?;
        drop(store);
        state.waiters.notify_ask(&ask.id);
        return Ok(updated);
    }
    let Some(child_sess) = child_sess else {
        return Ok(None);
    };
    let addr = HostAddress {
        session: WorkspaceSession {
            host: child_sess.host,
            session_name: child_sess.session_name,
            endpoint: child_sess.endpoint,
            host_generation: child_sess.host_generation,
        },
        pane_id: ask.to_pane_id.clone(),
    };
    match crate::daemon::dsh::inspect_if_dsh(state, &addr)
        .unwrap_or_else(|| adapter.inspect(&addr, now_utc_ms()))
    {
        Ok(live) => {
            let same_inc = if !live.listed || live.kind != child_inst.kind {
                false
            } else if child_sess.host == HostKind::Herdr
                && child_inst.incarnation_kind == HERDR_SPAWN_TERMINAL_KIND
            {
                let still_placeholder =
                    herdr_codex_spawn_terminal_incarnation(&live).is_some_and(|p| {
                        p.kind == child_inst.incarnation_kind
                            && p.value == child_inst.incarnation_value
                    });
                let upgraded_first = live.identity_verified
                    && live.incarnation.as_ref().is_some_and(|inc| {
                        inc.kind == "host_session"
                            && inc.source == "herdr:codex"
                            && inc
                                .value
                                .strip_prefix(&format!("v1:{}:", child_inst.incarnation_value))
                                .is_some_and(|u| !u.is_empty())
                    });
                still_placeholder || upgraded_first
            } else {
                live.identity_verified
                    && live.incarnation.as_ref().is_some_and(|inc| {
                        inc.kind == child_inst.incarnation_kind
                            && inc.value == child_inst.incarnation_value
                    })
            };

            if !same_inc {
                // On `hc`, an agent temporarily running a foreground shell (`bash`/`sh`/`zsh`)
                // returns `listed = false` from `inspect`; corroborate via `roster_snapshot` +
                // `collect_preserved_live_panes` BEFORE declaring the child exited (#27).
                if child_sess.host == HostKind::Hc && !live.listed {
                    let snap = adapter
                        .roster_snapshot(&addr.session, now_utc_ms())
                        .map_err(|e| {
                            PatmatError::new(
                                ErrorCode::ReadFailed,
                                format!(
                                    "Failed to read live status for sub-agent {} while inspecting ask {}: {}",
                                    ask.to_address, ask.id, e.message
                                ),
                            )
                            .with_stage("result")
                            .with_host(ask.to_host.as_str())
                            .with_target(&ask.to_address)
                            .with_request_id(&ask.id)
                            .with_operation_id(&ask.operation_id)
                            .with_retry_safe(true)
                            .with_next_step(format!(
                                "Durable turn state is preserved. Retry `patmat result {}` once host access recovers.",
                                ask.id
                            ))
                            .normalized()
                        })?;
                    let snap_agents =
                        crate::daemon::dsh::augment_roster(state, &addr.session, snap.agents);
                    let recovered_live = snap_agents.iter().any(|a| {
                        a.pane_id == ask.to_pane_id
                            && a.listed
                            && a.identity_verified
                            && a.kind == child_inst.kind
                            && a.incarnation.as_ref().is_some_and(|inc| {
                                inc.kind == child_inst.incarnation_kind
                                    && inc.value == child_inst.incarnation_value
                            })
                    });
                    if recovered_live {
                        return Ok(None);
                    }
                    let preserved = {
                        let store = state.store();
                        collect_preserved_live_panes(
                            &store,
                            HostKind::Hc,
                            &ask.to_session_id,
                            &snap_agents,
                            &snap.transient_live,
                        )?
                    };
                    if preserved.iter().any(|p| p == &ask.to_pane_id) {
                        return Ok(None);
                    }
                } else if live.listed
                    && live.kind == child_inst.kind
                    && !live.identity_verified
                    && live.incarnation.is_none()
                    && (child_sess.host != HostKind::Herdr
                        || herdr_codex_spawn_terminal_incarnation(&live).is_none())
                {
                    // Identity is temporarily unverified without conflicting incarnation/terminal
                    // evidence: preserve instance, open turn, and reservation until confirmed.
                    return Ok(None);
                }

                let end_now = now_utc_ms();
                let archived = {
                    let mut store = state.store();
                    let archived = store.end_instance_archive_turns_and_release_reservation(
                        &ask.to_instance_id,
                        end_now,
                    )?;
                    let updated = store.get_ask_record(&ask.id)?;
                    (archived, updated)
                };
                state
                    .prompts
                    .observe_unblocked(&ask.to_instance_id, end_now);
                for id in archived.0 {
                    state.waiters.notify_ask(&id);
                }
                return Ok(archived.1);
            }

            if live.status == "working" && ask.turn_state == Some(ManagedTurnState::AwaitingReply) {
                let updated_opt = {
                    let mut store = state.store();
                    if store.mark_turn_active(&ask.id, now_utc_ms())? {
                        store.get_ask_record(&ask.id)?
                    } else {
                        None
                    }
                };
                if let Some(updated) = updated_opt {
                    let sync_now = now_utc_ms();
                    state
                        .prompts
                        .observe_unblocked(&ask.to_instance_id, sync_now);
                    let _ = crate::daemon::handlers::peek::sync_subagent_progress_with_lock(
                        state,
                        adapter,
                        &addr.session,
                        &ask.to_instance_id,
                        &ask.to_pane_id,
                        &live.status,
                        None,
                        None,
                        Some(&live.raw),
                        sync_now,
                    );
                    return Ok(Some(updated));
                }
            } else if (live.status == "idle" || live.status == "done")
                && (ask.execution == "turn_ended" || ask.execution == "started")
                && ask.turn_state == Some(ManagedTurnState::Active)
            {
                // #43 AC2: On an eligible `auto_result` turn, check Codex transcript FIRST when
                // the child becomes idle/done; if unmatchable, mark `unmatched` and transition to
                // `awaiting_reply` (NEVER treat idle as an answer or acceptance!).
                if should_observe_auto_result(ask) {
                    if let Ok(Some(auto_updated)) = auto_result::observe_auto_result_for_ask_opts(
                        state,
                        &ask.id,
                        true,
                        caller_is_original_initiator,
                    ) {
                        if auto_updated.turn_state != Some(ManagedTurnState::Active) {
                            return Ok(Some(auto_updated));
                        }
                    }
                }
                let updated_opt = {
                    let mut store = state.store();
                    if store.mark_turn_awaiting_reply(&ask.id, now_utc_ms())? {
                        store.get_ask_record(&ask.id)?
                    } else {
                        None
                    }
                };
                if let Some(updated) = updated_opt {
                    let sync_now = now_utc_ms();
                    state
                        .prompts
                        .observe_unblocked(&ask.to_instance_id, sync_now);
                    let _ = crate::daemon::handlers::peek::sync_subagent_progress_with_lock(
                        state,
                        adapter,
                        &addr.session,
                        &ask.to_instance_id,
                        &ask.to_pane_id,
                        &live.status,
                        None,
                        None,
                        Some(&live.raw),
                        sync_now,
                    );
                    return Ok(Some(updated));
                }
            }
            Ok(None)
        }
        Err(e) if e.code == ErrorCode::TargetNotFound => {
            let end_now = now_utc_ms();
            let (archived, updated) = {
                let mut store = state.store();
                let archived = store.end_instance_archive_turns_and_release_reservation(
                    &ask.to_instance_id,
                    end_now,
                )?;
                let updated = store.get_ask_record(&ask.id)?;
                (archived, updated)
            };
            state
                .prompts
                .observe_unblocked(&ask.to_instance_id, end_now);
            for id in archived {
                state.waiters.notify_ask(&id);
            }
            Ok(updated)
        }
        Err(e) => Err(PatmatError::new(
            ErrorCode::ReadFailed,
            format!(
                "Failed to read live status for sub-agent {} while inspecting ask {}: {}",
                ask.to_address, ask.id, e.message
            ),
        )
        .with_stage("result")
        .with_host(ask.to_host.as_str())
        .with_target(&ask.to_address)
        .with_request_id(&ask.id)
        .with_operation_id(&ask.operation_id)
        .with_retry_safe(true)
        .with_next_step(format!(
            "Durable turn state is preserved. Retry `patmat result {}` once host access recovers.",
            ask.id
        ))
        .normalized()),
    }
}

fn maybe_suppress_for_agent_initiator(
    state: &DaemonState,
    ask: &PersistedAskRecord,
    is_requester: bool,
    res: &mut GetResultResult,
) {
    if !is_requester {
        return;
    }
    let is_success_result = if res.error.is_some() {
        false
    } else if let Some(ref reply) = ask.reply {
        reply.kind == ReplyKind::Answer && !reply.body.trim().is_empty()
    } else {
        ask.task_meta.as_ref().and_then(|m| m.auto_result_kind) == Some(AutoResultKind::FinalAnswer)
    };
    let has_pending_correction = ask
        .task_meta
        .as_ref()
        .is_some_and(|m| m.discrepancy_detected && m.discrepancy_notified_at.is_none());
    let notif_state = match ask.notification_state.as_deref() {
        Some("pending") => Some(NotificationState::Pending),
        Some("claimed") => Some(NotificationState::Claimed),
        Some("delivered") => Some(NotificationState::Delivered),
        Some("failed") => Some(NotificationState::Failed),
        Some("unknown") => Some(NotificationState::Unknown),
        Some("skipped") => Some(NotificationState::Skipped),
        _ => None,
    };

    let suppress = should_suppress_success_notification(SuppressionCheck {
        is_original_initiator: true,
        is_result_retrieval: true,
        is_success_result,
        has_pending_correction,
        notification_state: notif_state,
    });
    if suppress {
        let max_revision_seq = ask
            .result_revisions
            .last()
            .map(|r| r.revision_seq)
            .unwrap_or(0);
        let suppressed_now = {
            let mut store = state.store();
            store
                .suppress_pending_success_notification_for_revision(
                    &ask.id,
                    true,
                    max_revision_seq,
                    now_utc_ms(),
                )
                .unwrap_or(false)
        };
        state.waiters.notify_suppression_done(&ask.id);
        if suppressed_now {
            let store = state.store();
            if let Ok(Some(updated)) = store.get_ask_record(&ask.id) {
                res.record = persisted_to_request_record(&updated);
            }
        }
    } else if res.error.is_some()
        || ask.reply.is_some()
        || ask
            .task_meta
            .as_ref()
            .and_then(|m| m.auto_result_saved_at)
            .is_some()
    {
        // Let any waiting producer proceed immediately when the outcome is NOT suppressible
        // (e.g. refusal, clarification, failure, or discrepancy correction).
        state.waiters.notify_suppression_done(&ask.id);
    }
}

/// Evaluate states that complete a wait (final answer/refusal/empty_reply, matched Codex
/// auto-result, definite failure, closed managed turn `interrupted`/`exited`/`abandoned`, or
/// `delivery_unknown` when NOT waiting).
/// Final explicit replies ALWAYS take precedence over earlier auto-result or delivery evidence.
fn evaluate_terminal(
    ask: &PersistedAskRecord,
    allow_unknown_wait: bool,
) -> Option<GetResultResult> {
    if let Some(ref reply) = ask.reply {
        if reply.body.trim().is_empty() {
            let mut record = persisted_to_request_record(ask);
            record.result_status = Some("empty_reply".to_string());
            return Some(GetResultResult {
                record,
                error: Some(empty_reply_error(ask, reply)),
            });
        }
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: None,
        });
    }
    if let Some(auto_kind) = ask.task_meta.as_ref().and_then(|m| m.auto_result_kind) {
        return match auto_kind {
            AutoResultKind::FinalAnswer
            | AutoResultKind::Clarification
            | AutoResultKind::Refused => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: None,
            }),
            AutoResultKind::NoOutput => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(auto_no_output_error(ask)),
            }),
            AutoResultKind::Interrupted => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(interrupted_turn_error(ask)),
            }),
            AutoResultKind::Failed => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(auto_failed_error(ask)),
            }),
        };
    }
    if ask.delivery == "failed" {
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: Some(failed_delivery_error(ask)),
        });
    }
    if ask.turn_state == Some(ManagedTurnState::Closed) {
        return match ask.terminal_outcome {
            Some(ManagedTurnOutcome::Interrupted) => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(interrupted_turn_error(ask)),
            }),
            _ => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(no_reply_error(ask, true)),
            }),
        };
    }
    if ask
        .task_meta
        .as_ref()
        .is_some_and(|m| m.result_availability == patmat_core::ResultAvailability::Exited)
    {
        let err = PatmatError::new(
            ErrorCode::NoReply,
            format!(
                "Target {} exited or was closed before replying to {}.",
                ask.to_address, ask.id
            ),
        )
        .with_stage("result")
        .with_host(ask.to_host.as_str())
        .with_target(&ask.to_address)
        .with_request_id(&ask.id)
        .with_operation_id(&ask.operation_id)
        .with_recovery(ErrorRecovery::Terminal)
        .with_retry_safe(false)
        .normalized();
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: Some(err),
        });
    }
    // Phase 1 ruling #221: ordinary peer asks (`turn.is_none()`) return immediately on
    // UNRESOLVED `delivery == "unknown"` without arming a waiter; Phase 2 #27 managed sub-agent
    // turns (`turn.is_some()`) allow `--wait > 0` to keep observing late explicit replies without
    // resending (and wait timeout NEVER unpauses the target, #42 AC2).
    // Once resolved via #42:
    // - `AutoConfirmedReceived` / `HumanConfirmReceived`: continues tracking original ask!
    // - `HumanAbandoned` / `HumanRedispatched`: terminal resolution returned cleanly with linked ID!
    if ask.delivery == "unknown" {
        match ask.delivery_resolution.as_ref().map(|r| r.resolution_state) {
            Some(
                patmat_core::queue::ResolutionState::AutoConfirmedReceived
                | patmat_core::queue::ResolutionState::HumanConfirmReceived,
            ) => {}
            Some(
                patmat_core::queue::ResolutionState::HumanAbandoned
                | patmat_core::queue::ResolutionState::HumanRedispatched,
            ) => {
                return Some(GetResultResult {
                    record: persisted_to_request_record(ask),
                    error: None,
                });
            }
            None | Some(patmat_core::queue::ResolutionState::Pending) => {
                if !(allow_unknown_wait && ask.turn.is_some()) {
                    return Some(GetResultResult {
                        record: persisted_to_request_record(ask),
                        error: Some(unknown_delivery_error(ask)),
                    });
                }
            }
        }
    }
    None
}

fn auto_no_output_error(ask: &PersistedAskRecord) -> PatmatError {
    let turn_str = ask.turn.map(|t| format!(" (turn {t})")).unwrap_or_default();
    let cli_label = match ask
        .task_meta
        .as_ref()
        .and_then(|m| m.target_kind.as_deref())
    {
        Some("codex") => "Codex",
        Some("agy") => "AGY",
        Some("claude") => "Claude",
        Some("grok") => "Grok",
        Some("dsh") => "dsh",
        _ => "Task",
    };
    PatmatError::new(
        ErrorCode::NoReply,
        format!(
            "{cli_label} turn for {}{} on {} finished with no new assistant output (no_output); explicit `patmat reply {}` remains open.",
            ask.id, turn_str, ask.to_address, ask.id
        ),
    )
    .with_stage("result")
    .with_host(ask.to_host.as_str())
    .with_target(&ask.to_address)
    .with_request_id(&ask.id)
    .with_operation_id(&ask.operation_id)
    .with_recovery(ErrorRecovery::Waitable)
    .with_retry_safe(true)
    .with_next_step(format!(
        "Inspect {} or wait for an explicit `patmat reply {}`.",
        ask.to_address, ask.id
    ))
    .normalized()
}

fn auto_failed_error(ask: &PersistedAskRecord) -> PatmatError {
    let turn_str = ask.turn.map(|t| format!(" (turn {t})")).unwrap_or_default();
    let detail = ask
        .task_meta
        .as_ref()
        .and_then(|m| m.auto_result_body.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!(": {s}"))
        .unwrap_or_default();
    PatmatError::new(
        ErrorCode::NoReply,
        format!(
            "Task turn for {}{} on {} ended in failure without a final answer{detail}.",
            ask.id, turn_str, ask.to_address
        ),
    )
    .with_stage("result")
    .with_host(ask.to_host.as_str())
    .with_target(&ask.to_address)
    .with_request_id(&ask.id)
    .with_operation_id(&ask.operation_id)
    .with_recovery(ErrorRecovery::Terminal)
    .with_retry_safe(false)
    .normalized()
}

/// Evaluate immediate return before entering a wait: terminal states OR `wait_seconds == 0`.
fn evaluate_immediate(ask: &PersistedAskRecord, wait_seconds: u64) -> Option<GetResultResult> {
    if let Some(term) = evaluate_terminal(ask, wait_seconds > 0) {
        return Some(term);
    }
    if wait_seconds == 0 {
        if ask.turn_state == Some(ManagedTurnState::AwaitingReply) {
            return Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(no_reply_error(ask, false)),
            });
        }
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: None,
        });
    }
    None
}

fn empty_reply_error(ask: &PersistedAskRecord, reply: &PersistedReplyRecord) -> PatmatError {
    PatmatError::new(
        ErrorCode::EmptyReply,
        format!(
            "Ask {} received an empty reply from {}; empty replies are invalid.",
            ask.id, reply.by_address
        ),
    )
    .with_stage("result")
    .with_host(ask.to_host.as_str())
    .with_target(&ask.to_address)
    .with_request_id(&ask.id)
    .with_operation_id(&ask.operation_id)
    .normalized()
}

fn interrupted_turn_error(ask: &PersistedAskRecord) -> PatmatError {
    let turn_str = ask.turn.map(|t| format!(" (turn {t})")).unwrap_or_default();
    PatmatError::new(
        ErrorCode::Interrupted,
        format!(
            "Managed turn for ask {}{} on {} was interrupted before producing a reply.",
            ask.id, turn_str, ask.to_address
        ),
    )
    .with_stage("result")
    .with_host(ask.to_host.as_str())
    .with_target(&ask.to_address)
    .with_request_id(&ask.id)
    .with_operation_id(&ask.operation_id)
    .with_recovery(ErrorRecovery::Terminal)
    .with_retry_safe(false)
    .normalized()
}

fn no_reply_error(ask: &PersistedAskRecord, closed: bool) -> PatmatError {
    let turn_str = ask.turn.map(|t| format!(" (turn {t})")).unwrap_or_default();
    let (msg, recovery, retry_safe, next_step) = if closed {
        let reason = ask
            .terminal_outcome
            .map(ManagedTurnOutcome::as_str)
            .unwrap_or("closed");
        let next_step = if ask.terminal_outcome == Some(ManagedTurnOutcome::Abandoned) {
            format!(
                "Turn was explicitly abandoned while keeping {} alive. Send a new `patmat ask` to start the next turn if needed.",
                ask.to_address
            )
        } else {
            format!(
                "Sub-agent {} ended without replying to {}. Spawn a new sub-agent if the task is still needed.",
                ask.to_address, ask.id
            )
        };
        (
            format!(
                "Managed turn for ask {}{} on {} ended ({reason}) without a reply.",
                ask.id, turn_str, ask.to_address
            ),
            ErrorRecovery::Terminal,
            false,
            next_step,
        )
    } else {
        (
            format!(
                "Sub-agent {} finished its turn for ask {}{} without calling `patmat reply` (state: awaiting_reply).",
                ask.to_address, ask.id, turn_str
            ),
            ErrorRecovery::Waitable,
            true,
            format!(
                "Inspect {} before sending a follow-up or waiting again with `patmat result {} --wait 60`.",
                ask.to_address, ask.id
            ),
        )
    };
    PatmatError::new(ErrorCode::NoReply, msg)
        .with_stage("result")
        .with_host(ask.to_host.as_str())
        .with_target(&ask.to_address)
        .with_request_id(&ask.id)
        .with_operation_id(&ask.operation_id)
        .with_recovery(recovery)
        .with_retry_safe(retry_safe)
        .with_next_step(next_step)
        .normalized()
}

fn failed_delivery_error(ask: &PersistedAskRecord) -> PatmatError {
    if ask.queue_state.as_deref() == Some("replaced") {
        let by_suffix = ask
            .replaced_by
            .as_deref()
            .map(|new_id| format!(" by {new_id}"))
            .unwrap_or_default();
        let next_step = match ask.replaced_by.as_deref() {
            Some(new_id) => format!("Track the replacement task with `patmat result {new_id}`."),
            None => "Track the replacement message id returned by --replace.".to_string(),
        };
        return PatmatError::new(
            ErrorCode::Replaced,
            format!(
                "Ask {} to {} was replaced before delivery{by_suffix}; confirmed not delivered.",
                ask.id, ask.to_address
            ),
        )
        .with_stage("delivery")
        .with_host(ask.to_host.as_str())
        .with_target(&ask.to_address)
        .with_request_id(&ask.id)
        .with_operation_id(&ask.operation_id)
        .with_delivery(DeliveryCertainty::Failed)
        .with_next_step(next_step)
        .normalized();
    }
    if ask.queue_state.as_deref() == Some("cancelled") {
        let reason_str = ask
            .cancel_reason
            .as_deref()
            .or(ask.delivery_host_code.as_deref())
            .unwrap_or("cancelled");
        let detail = if reason_str == "credential_revoked" {
            format!(
                "Ask {} to {} was cancelled before delivery because management authorization was revoked; confirmed not delivered.",
                ask.id, ask.to_address
            )
        } else {
            format!(
                "Ask {} to {} was cancelled before delivery ({reason_str}); confirmed not delivered.",
                ask.id, ask.to_address
            )
        };
        return PatmatError::new(ErrorCode::Cancelled, detail)
            .with_stage("delivery")
            .with_host(ask.to_host.as_str())
            .with_target(&ask.to_address)
            .with_request_id(&ask.id)
            .with_operation_id(&ask.operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .normalized();
    }
    let ended_queued_target_gone = ask.queue_state.as_deref() == Some("ended_target_gone")
        && matches!(
            ask.delivery_host_code.as_deref(),
            Some("target_gone" | "stale_instance")
        );
    let code = if ended_queued_target_gone {
        ErrorCode::TargetGone
    } else {
        match ask.delivery_host_code.as_deref() {
            Some("agent_blocked" | "blocked") => ErrorCode::Blocked,
            _ => ErrorCode::DeliveryFailed,
        }
    };
    let detail = if ended_queued_target_gone {
        format!(
            "Target {} exited or was replaced before delivery of ask {}; confirmed not delivered.",
            ask.to_address, ask.id
        )
    } else {
        match ask.delivery_host_code.as_deref() {
            Some("interrupted_before_send") => format!(
                "Ask {} was interrupted before host delivery began (confirmed not delivered).",
                ask.id
            ),
            Some(hc) => format!(
                "Delivery of ask {} to {} failed ({hc}); confirmed not delivered.",
                ask.id, ask.to_address
            ),
            None => format!(
                "Delivery of ask {} to {} failed; confirmed not delivered.",
                ask.id, ask.to_address
            ),
        }
    };
    PatmatError::new(code, detail)
        .with_stage("delivery")
        .with_host(ask.to_host.as_str())
        .with_target(&ask.to_address)
        .with_request_id(&ask.id)
        .with_operation_id(&ask.operation_id)
        .with_delivery(DeliveryCertainty::Failed)
        .with_next_step(format!(
            "{GUIDANCE_FAILED} Run `patmat who` to inspect {} before submitting a new ask.",
            ask.to_address
        ))
}

fn extract_json_str(raw: Option<&str>, key: &str) -> Option<String> {
    let val: Value = serde_json::from_str(raw?).ok()?;
    val.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Build a truthful [`GetResultResult`] for a queued, replaced, cancelled, target-gone, or
/// uncertain `tell` notice from `delivery_queue` so original IDs always resolve clearly (#40 AC2).
pub(crate) fn build_queue_tell_result(
    store: &patmat_store::Store,
    item: &DeliveryQueueItem,
) -> GetResultResult {
    let (from_address, from_pane_id, from_session_id) =
        match store.get_instance(&item.from_id).ok().flatten() {
            Some(inst) => {
                let addr = match inst.current_name.as_deref().filter(|s| !s.is_empty()) {
                    Some(n) => format!("{n}@{}", inst.pane_id),
                    None => inst.pane_id.clone(),
                };
                (addr, Some(inst.pane_id), Some(inst.session_id))
            }
            None => (item.from_id.clone(), None, None),
        };
    let (delivery_state, host_code, evidence_json) = store
        .get_delivery_evidence(&item.message_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| {
            (
                item.state.as_str().to_string(),
                item.last_error_code.clone(),
                None,
            )
        });
    let replaced_by = extract_json_str(evidence_json.as_deref(), "replaced_by");
    let cancel_reason =
        extract_json_str(evidence_json.as_deref(), "cancel_reason").or_else(|| host_code.clone());
    let paused_reason = store
        .get_target_queue_state(&item.target_instance_id)
        .ok()
        .flatten()
        .and_then(|s| s.paused_reason);
    let mut record = queue_item_to_request_record(
        item,
        from_address,
        from_pane_id,
        from_session_id,
        delivery_state,
        paused_reason,
        replaced_by.clone(),
        cancel_reason.clone(),
    );
    let resolution = store
        .get_delivery_resolution(&item.message_id)
        .ok()
        .flatten();
    if let Some(ref res) = resolution {
        record.delivery_resolution = Some(
            crate::daemon::handlers::reply::resolution_record_to_info(res),
        );
        match res.resolution_state {
            patmat_core::queue::ResolutionState::HumanAbandoned => {
                record.result_status = Some("abandoned".to_string());
            }
            patmat_core::queue::ResolutionState::HumanRedispatched => {
                record.result_status = Some("redispatched".to_string());
            }
            _ => {}
        }
    }
    let error = match item.state {
        QueueItemState::Replaced => {
            let by_suffix = replaced_by
                .as_deref()
                .map(|id| format!(" by {id}"))
                .unwrap_or_default();
            Some(
                PatmatError::new(
                    ErrorCode::Replaced,
                    format!(
                        "Notice {} to {} was replaced before delivery{by_suffix}; confirmed not delivered.",
                        item.message_id, item.target_address
                    ),
                )
                .with_stage("delivery")
                .with_host(item.target_host.as_str())
                .with_target(&item.target_address)
                .with_request_id(&item.message_id)
                .with_operation_id(&item.operation_id)
                .with_delivery(DeliveryCertainty::Failed)
                .normalized(),
            )
        }
        QueueItemState::Cancelled => {
            let reason = cancel_reason.as_deref().unwrap_or("cancelled");
            Some(
                PatmatError::new(
                    ErrorCode::Cancelled,
                    format!(
                        "Notice {} to {} was cancelled before delivery ({reason}); confirmed not delivered.",
                        item.message_id, item.target_address
                    ),
                )
                .with_stage("delivery")
                .with_host(item.target_host.as_str())
                .with_target(&item.target_address)
                .with_request_id(&item.message_id)
                .with_operation_id(&item.operation_id)
                .with_delivery(DeliveryCertainty::Failed)
                .normalized(),
            )
        }
        QueueItemState::EndedTargetGone => Some(
            PatmatError::new(
                ErrorCode::TargetGone,
                format!(
                    "Target {} exited or was replaced before delivery of notice {}; confirmed not delivered.",
                    item.target_address, item.message_id
                ),
            )
            .with_stage("delivery")
            .with_host(item.target_host.as_str())
            .with_target(&item.target_address)
            .with_request_id(&item.message_id)
            .with_operation_id(&item.operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .normalized(),
        ),
        QueueItemState::DeliveryUnknown => {
            let resolved = resolution
                .as_ref()
                .is_some_and(|r| r.resolution_state.is_resolved());
            if resolved {
                None
            } else {
                Some(
                    PatmatError::new(
                        ErrorCode::DeliveryUnknown,
                        format!(
                            "Delivery of notice {} to {} could not be confirmed; no automatic retry was performed.",
                            item.message_id, item.target_address
                        ),
                    )
                    .with_stage("delivery")
                    .with_host(item.target_host.as_str())
                    .with_target(&item.target_address)
                    .with_request_id(&item.message_id)
                    .with_operation_id(&item.operation_id)
                    .with_delivery(DeliveryCertainty::Unknown)
                    .normalized(),
                )
            }
        }
        QueueItemState::Failed => Some(
            PatmatError::new(
                ErrorCode::DeliveryFailed,
                format!(
                    "Delivery of notice {} to {} failed; confirmed not delivered.",
                    item.message_id, item.target_address
                ),
            )
            .with_stage("delivery")
            .with_host(item.target_host.as_str())
            .with_target(&item.target_address)
            .with_request_id(&item.message_id)
            .with_operation_id(&item.operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .normalized(),
        ),
        QueueItemState::Queued | QueueItemState::Sending | QueueItemState::Delivered => None,
    };
    GetResultResult { record, error }
}

fn handle_queue_tell_result(
    state: &DaemonState,
    initial: DeliveryQueueItem,
    wait_seconds: u64,
    disconnect: &PeerDisconnectProbe,
    deadline: Instant,
    host: &str,
) -> Result<Value, RpcError> {
    if wait_seconds == 0
        || !matches!(
            initial.state,
            QueueItemState::Queued | QueueItemState::Sending
        )
    {
        let store = state.store();
        return serialize_result(build_queue_tell_result(&store, &initial));
    }
    let msg_id = initial.message_id.clone();
    let sub = state
        .enter_ask_wait(&msg_id)
        .map_err(|e| RpcError::application(&e))?;
    loop {
        if state.is_stopping() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DaemonStopping,
                    format!("patmat daemon is shutting down while waiting for notice {msg_id}."),
                )
                .with_stage("daemon")
                .with_host(host)
                .with_request_id(&msg_id),
            ));
        }
        let seen_epoch = sub.epoch();
        {
            let store = state.store();
            let Some(latest) = store
                .get_queue_item(&msg_id)
                .map_err(|e| RpcError::application(&e))?
            else {
                return Err(RpcError::application(&classify_missing_id(
                    &store, &msg_id, host,
                )));
            };
            if !matches!(
                latest.state,
                QueueItemState::Queued | QueueItemState::Sending
            ) {
                return serialize_result(build_queue_tell_result(&store, &latest));
            }
        }
        if disconnect.is_disconnected(&state.paths) {
            return Err(RpcError::application(
                &PatmatError::new(ErrorCode::IpcError, "client disconnected while waiting")
                    .with_stage("wait")
                    .with_request_id(&msg_id),
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let store = state.store();
            let latest = store
                .get_queue_item(&msg_id)
                .map_err(|e| RpcError::application(&e))?
                .unwrap_or(initial);
            let mut out = build_queue_tell_result(&store, &latest);
            out.record.timed_out = true;
            out.error = Some(
                PatmatError::new(
                    ErrorCode::WaitTimeout,
                    format!("Timed out waiting for queued notice {msg_id}."),
                )
                .with_stage("wait")
                .with_host(host)
                .with_request_id(&msg_id)
                .normalized(),
            );
            return serialize_result(out);
        }
        let _ = sub.wait_timeout(seen_epoch, remaining.min(WAIT_POLL_SLICE));
    }
}

fn unknown_delivery_error(ask: &PersistedAskRecord) -> PatmatError {
    let detail = match ask.delivery_host_code.as_deref() {
        Some("interrupted_during_send") => format!(
            "Delivery of ask {} to {} was interrupted during host dispatch; outcome is unknown and was NOT retried.",
            ask.id, ask.to_address
        ),
        Some(hc) => format!(
            "Delivery of ask {} to {} could not be confirmed ({hc}); no automatic retry was performed.",
            ask.id, ask.to_address
        ),
        None => format!(
            "Delivery of ask {} to {} could not be confirmed; no automatic retry was performed.",
            ask.id, ask.to_address
        ),
    };
    PatmatError::new(ErrorCode::DeliveryUnknown, detail)
        .with_stage("delivery")
        .with_host(ask.to_host.as_str())
        .with_target(&ask.to_address)
        .with_request_id(&ask.id)
        .with_operation_id(&ask.operation_id)
        .with_delivery(DeliveryCertainty::Unknown)
        .with_next_step(format!(
            "{GUIDANCE_UNKNOWN} Inspect {} with `patmat who` and re-check with `patmat result {} --wait 60` before deciding whether to resend.",
            ask.to_address, ask.id
        ))
}

fn classify_missing_id(store: &patmat_store::Store, id: &str, host: &str) -> PatmatError {
    if store.has_expired_tombstone(id).unwrap_or(false) {
        return PatmatError::new(ErrorCode::RequestExpired, format!("ask {id} has expired."))
            .with_stage("request")
            .with_host(host)
            .with_request_id(id);
    }
    if is_legacy_ask_id(id) {
        return PatmatError::new(
            ErrorCode::LegacyUnlinked,
            format!(
                "ask {id} has no durable request record. It may have been sent by an older patmat installation."
            ),
        )
        .with_stage("request")
        .with_host(host)
        .with_request_id(id);
    }
    PatmatError::new(
        ErrorCode::UnknownId,
        format!("ask {id} has no durable request record."),
    )
    .with_stage("request")
    .with_host(host)
    .with_request_id(id)
}

fn parse_delivery_certainty(s: &str) -> Option<DeliveryCertainty> {
    match s {
        "queued" => Some(DeliveryCertainty::Queued),
        "sending" => Some(DeliveryCertainty::Sending),
        "delivered" => Some(DeliveryCertainty::Delivered),
        "failed" => Some(DeliveryCertainty::Failed),
        "unknown" => Some(DeliveryCertainty::Unknown),
        _ => None,
    }
}

fn serialize_result(res: GetResultResult) -> Result<Value, RpcError> {
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::envelope::SubjectSource;
    use patmat_core::results::{ResultAvailability, ResultMode, ResultSource, TaskKind};
    use patmat_store::TaskResultMetaRecord;

    fn sample_ask_with_target_kind(target_kind: Option<&str>) -> PersistedAskRecord {
        PersistedAskRecord {
            id: "ask_no_out_1".into(),
            operation_id: "op_no_out_1".into(),
            from_type: "agent".into(),
            from_id: "inst_parent".into(),
            from_connection_id: None,
            from_conversation_id: None,
            from_address: "parent@w1:p1".into(),
            from_session_id: Some("sess_1".into()),
            from_pane_id: Some("w1:p1".into()),
            to_instance_id: "inst_child".into(),
            to_host: HostKind::Herdr,
            to_session_id: "sess_1".into(),
            to_pane_id: "w1:p2".into(),
            to_address: "worker@w1:p2".into(),
            subject: "Silent task".into(),
            subject_source: SubjectSource::Explicit,
            body: "Run silently".into(),
            created_at: 1_700_000_000_000,
            expires_at: 1_700_086_400_000,
            delivery: "delivered".into(),
            delivery_host_code: None,
            execution: "turn_ended".into(),
            acceptance: "unverified".into(),
            reply: None,
            notification_state: None,
            notification_error: None,
            turn: Some(1),
            turn_state: Some(ManagedTurnState::AwaitingReply),
            terminal_outcome: None,
            queue_state: Some("delivered".into()),
            defer_reason: None,
            last_attempt_at: None,
            target_paused_reason: None,
            replaced_by: None,
            cancel_reason: None,
            task_meta: Some(TaskResultMetaRecord {
                ask_id: "ask_no_out_1".into(),
                task_kind: TaskKind::ParentChildAsk,
                result_mode: ResultMode::AutoResult,
                parent_instance_id: Some("inst_parent".into()),
                target_cwd: Some("/work/repo".into()),
                target_kind: target_kind.map(str::to_string),
                target_name: Some("worker".into()),
                codex_session_id: Some("sid-1".into()),
                input_marker: Some("[pat&mat ask ask_no_out_1]".into()),
                transcript_path: None,
                transcript_baseline_offset: Some(0),
                result_source: ResultSource::AutoTranscript,
                result_availability: ResultAvailability::NoOutput,
                auto_result_kind: Some(AutoResultKind::NoOutput),
                auto_result_body: None,
                auto_result_evidence_json: Some(r#"{"source":"test"}"#.into()),
                auto_result_saved_at: Some(1_700_000_001_000),
                discrepancy_detected: false,
                discrepancy_notified_at: None,
                completed_at: None,
                initiator_pulled_at: None,
                notification_suppressed_at: None,
                updated_at: 1_700_000_001_000,
            }),
            result_revisions: Vec::new(),
            last_reply_reconcile: None,
            delivery_resolution: None,
            batch: None,
            retry_of_id: None,
        }
    }

    #[test]
    fn auto_no_output_error_uses_real_cli_names_for_all_five_kinds_and_preserves_no_reply() {
        for (target_kind, expected_prefix) in [
            (Some("codex"), "Codex turn for ask_no_out_1 (turn 1)"),
            (Some("agy"), "AGY turn for ask_no_out_1 (turn 1)"),
            (Some("claude"), "Claude turn for ask_no_out_1 (turn 1)"),
            (Some("grok"), "Grok turn for ask_no_out_1 (turn 1)"),
            (Some("dsh"), "dsh turn for ask_no_out_1 (turn 1)"),
            (Some("other"), "Task turn for ask_no_out_1 (turn 1)"),
            (None, "Task turn for ask_no_out_1 (turn 1)"),
        ] {
            let ask = sample_ask_with_target_kind(target_kind);
            let err = auto_no_output_error(&ask);
            assert_eq!(err.code, ErrorCode::NoReply);
            assert!(
                err.message.starts_with(expected_prefix),
                "target_kind={target_kind:?} message={:?} did not start with {:?}",
                err.message,
                expected_prefix
            );
            assert!(
                err.message
                    .contains("explicit `patmat reply ask_no_out_1` remains open")
            );
        }
    }
}
