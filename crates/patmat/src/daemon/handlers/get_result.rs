//! `get_result` IPC handler: bounded wait and historical result query
//! (Issue #9; rulings Q1, Q5, Q7, Q10, Q12, Q16, Q17, Q18, Q20).
//!
//! Strictly observational: NEVER triggers host deliveries, notifications, or follow-up work.
//! Enforces Q16 caller authorization, separates delivery/execution/answer/acceptance/notification
//! dimensions, releases all SQLite/host resources while waiting, and unregisters waiters cleanly
//! on completion, timeout, client disconnect, or daemon shutdown.

use std::os::unix::io::RawFd;
use std::time::{Duration, Instant};

use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::evidence::{GUIDANCE_FAILED, GUIDANCE_UNKNOWN};
use patmat_core::ids::{IdKind, is_id, is_legacy_ask_id, validate_opaque_id};
use patmat_proto::{
    ClientKind, GetResultArgs, GetResultResult, MAX_WAIT_SECONDS, OrdinaryParams, RpcError,
    rpc_code,
};
use patmat_store::PersistedAskRecord;
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::reply::persisted_to_request_record;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, is_peer_disconnected, now_utc_ms, random_16};

const WAIT_POLL_SLICE: Duration = Duration::from_millis(100);

pub fn handle_get_result(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    peer_fd: RawFd,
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
    match (lookup_id, lookup_op) {
        (Some(id), None) => {
            validate_opaque_id(id).map_err(|e| RpcError::application(&e))?;
        }
        (None, Some(op_id)) => {
            if !is_id(IdKind::Operation, op_id) {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid operation_id: {op_id}"),
                    )
                    .with_stage("input"),
                ));
            }
        }
        (Some(_), Some(_)) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "get_result accepts either id or operation_id, not both",
                )
                .with_stage("input"),
            ));
        }
        (None, None) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "get_result requires either id or operation_id",
                )
                .with_stage("input"),
            ));
        }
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
    //    `F_FULLFSYNC` write transactions on every `get_result` call; only upsert/reconcile when
    //    not yet recorded or changed.
    let (caller_instance_id, initial_ask) = {
        let mut store = state.store();
        let caller_inst = match store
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
        {
            Some(existing) => existing,
            None => {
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
                    .reconcile_instance(
                        &sess_rec.session_id,
                        &caller_pane,
                        &caller_agent.kind,
                        &caller_inc,
                        caller_agent.name.as_deref(),
                        now,
                        random_16,
                    )
                    .map_err(|e| RpcError::application(&e))?
            }
        };

        let ask = match (lookup_id, lookup_op) {
            (Some(id), None) => match store
                .get_ask_record(id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => rec,
                None => {
                    return Err(RpcError::application(&classify_missing_id(
                        &store,
                        id,
                        host_kind.as_str(),
                    )));
                }
            },
            (None, Some(op_id)) => match store
                .get_ask_by_operation(op_id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => rec,
                None => {
                    let op_opt = store
                        .get_operation(op_id)
                        .map_err(|e| RpcError::application(&e))?;
                    let Some(op) = op_opt else {
                        return Err(RpcError::application(
                            &PatmatError::new(
                                ErrorCode::OperationUnknown,
                                format!("no durable ask record found for operation {op_id}."),
                            )
                            .with_stage("request")
                            .with_host(host_kind.as_str())
                            .with_operation_id(op_id)
                            .with_delivery(DeliveryCertainty::Unknown)
                            .with_next_step(
                                "Check the target with `patmat who` before deciding whether to resend.",
                            ),
                        ));
                    };
                    if op.principal_id != caller_inst.instance_id {
                        return Err(RpcError::application(
                            &PatmatError::new(
                                ErrorCode::NotAuthorized,
                                format!("caller is not authorized to query operation {op_id}."),
                            )
                            .with_stage("auth")
                            .with_host(host_kind.as_str())
                            .with_operation_id(op_id),
                        ));
                    }
                    if op.method == "ask" {
                        if let Some(rid) = op.request_id.as_deref() {
                            if store.has_expired_tombstone(rid).unwrap_or(false) {
                                return Err(RpcError::application(
                                    &PatmatError::new(
                                        ErrorCode::RequestExpired,
                                        format!("ask {rid} (operation {op_id}) has expired."),
                                    )
                                    .with_stage("request")
                                    .with_host(host_kind.as_str())
                                    .with_request_id(rid)
                                    .with_operation_id(op_id),
                                ));
                            }
                        }
                    }
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::OperationUnknown,
                            format!(
                                "operation {op_id} has no durable ask record (method={}, state={}).",
                                op.method, op.state
                            ),
                        )
                        .with_stage("request")
                        .with_host(host_kind.as_str())
                        .with_operation_id(op_id)
                        .with_delivery(DeliveryCertainty::Unknown)
                        .with_next_step(
                            "Check the target with `patmat who` before deciding whether to resend.",
                        ),
                    ));
                }
            },
            _ => unreachable!(),
        };
        (caller_inst.instance_id, ask)
    };

    // 3. Enforce Q16 caller visibility/access control (never leak subject/body/reply on failure).
    let is_requester =
        initial_ask.from_type == "agent" && initial_ask.from_id == caller_instance_id;
    let is_recipient = initial_ask.to_instance_id == caller_instance_id;
    if !is_requester && !is_recipient {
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

    // 4. Evaluate immediate completion (answered/refused, definitely failed, uncertain delivery, or no wait).
    if let Some(ready) = evaluate_immediate(&initial_ask, args.wait_seconds) {
        return serialize_result(ready);
    }

    // 5. Bounded wait (wait_seconds > 0 and ask is still pending with non-failed/non-unknown delivery).
    //    Release all DB/host locks; acquire a waiter slot leaving RESERVED_CONTROL_SLOTS free (Q1).
    let _waiter_slot = state
        .try_acquire_waiter_slot()
        .map_err(|e| RpcError::application(&e))?;
    let ask_id = initial_ask.id.clone();
    let sub = state.waiters.subscribe(&ask_id);
    let deadline = Instant::now() + Duration::from_secs(args.wait_seconds);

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
        let latest = {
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

        if let Some(ready) = evaluate_terminal(&latest) {
            return serialize_result(ready);
        }

        if is_peer_disconnected(peer_fd) {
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
            let deliv_cert = parse_delivery_certainty(&latest.delivery);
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
            .with_next_step(format!(
                "The request remains open; run `patmat result {}` later to retrieve the reply.",
                latest.id
            ));
            if let Some(cert) = deliv_cert {
                err = err.with_delivery(cert);
            }
            return serialize_result(GetResultResult {
                record,
                error: Some(err),
            });
        }

        let _ = sub.wait_timeout(seen_epoch, remaining.min(WAIT_POLL_SLICE));
    }
}

/// Evaluate states that complete a wait (final answer/refusal, definite failure, uncertain delivery).
/// Final answers ALWAYS take precedence over earlier failed/unknown delivery evidence (Q16 L1519).
fn evaluate_terminal(ask: &PersistedAskRecord) -> Option<GetResultResult> {
    if ask.reply.is_some() {
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: None,
        });
    }
    if ask.delivery == "failed" {
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: Some(failed_delivery_error(ask)),
        });
    }
    if ask.delivery == "unknown" {
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: Some(unknown_delivery_error(ask)),
        });
    }
    None
}

/// Evaluate immediate return before entering a wait: terminal states OR pending with `wait_seconds == 0`.
fn evaluate_immediate(ask: &PersistedAskRecord, wait_seconds: u64) -> Option<GetResultResult> {
    if let Some(term) = evaluate_terminal(ask) {
        return Some(term);
    }
    if wait_seconds == 0 {
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: None,
        });
    }
    None
}

fn failed_delivery_error(ask: &PersistedAskRecord) -> PatmatError {
    let code = match ask.delivery_host_code.as_deref() {
        Some("agent_blocked" | "blocked") => ErrorCode::Blocked,
        _ => ErrorCode::DeliveryFailed,
    };
    let detail = match ask.delivery_host_code.as_deref() {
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
            "{GUIDANCE_UNKNOWN} Inspect {} with `patmat who` and re-check with `patmat result {}` before deciding whether to resend.",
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
