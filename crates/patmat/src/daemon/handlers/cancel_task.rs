//! Ordinary agent `cancel_task` IPC handler (Phase 3 Issue #40 AC2/AC3; ADR 0008).
//!
//! Ordinary agents (`ClientKind::Cli` / `ClientKind::Mcp`) may ONLY cancel their own unstarted
//! (`queued`) ordinary `ask` or `tell` items. Items belonging to other senders, management tasks,
//! or items that have already entered `sending`, `delivery_unknown`, `delivered` (running), or
//! terminal states fail closed inside the `BEGIN IMMEDIATE` store transaction.

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::DeliveryState;
use patmat_core::ids::{IdKind, is_id, validate_opaque_id};
use patmat_core::queue::{QueueItemState, SendClaimState};
use patmat_proto::{
    CancelTaskArgs, CancelTaskResult, ClientKind, OrdinaryParams, RpcError, rpc_code,
};
use patmat_store::{CancelAuthority, CancelSelector};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

pub fn handle_ordinary_cancel_task(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let parsed: OrdinaryParams<CancelTaskArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid cancel_task parameters: {e}"),
        )
    })?;

    let lookup_id = parsed.args.id.as_deref().filter(|s| !s.is_empty());
    let lookup_op = parsed
        .args
        .operation_id
        .as_deref()
        .filter(|s| !s.is_empty());
    let selector = match (lookup_id, lookup_op) {
        (Some(id), None) => {
            validate_opaque_id(id).map_err(|e| RpcError::application(&e))?;
            CancelSelector::MessageId(id)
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
            CancelSelector::OperationId(op_id)
        }
        (Some(_), Some(_)) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "cancel_task accepts either id or operation_id, not both",
                )
                .with_stage("input"),
            ));
        }
        (None, None) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "cancel_task requires either id or operation_id",
                )
                .with_stage("input"),
            ));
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

    // 1. Verify ordinary caller identity.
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
                "caller pane could not be verified for cancel_task",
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
                    "caller in {caller_pane} lacks verified agent incarnation evidence; cancel_task refused"
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    // 2. Resolve caller's live instance (read-only fast path first).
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

    // 3. Atomically verify ownership & transition `queued -> cancelled` in SQLite.
    let cancel_now = now_utc_ms();
    let authority = CancelAuthority::OrdinaryAgent {
        from_instance_id: &caller_inst.instance_id,
    };
    #[cfg(feature = "test-support")]
    let inject_fault =
        crate::daemon::queue::take_test_queue_commit_fault(&state.paths, "cancel");
    let cancelled = {
        let mut store = state.store();
        #[cfg(feature = "test-support")]
        {
            if inject_fault {
                store.cancel_queue_item_with_commit_fault(selector, authority, cancel_now)
            } else {
                store.cancel_queue_item(selector, authority, cancel_now)
            }
        }
        #[cfg(not(feature = "test-support"))]
        {
            store.cancel_queue_item(selector, authority, cancel_now)
        }
    }
    .map_err(|e| RpcError::application(&e))?;

    // 4. Wake any blocked waiter for this item AND nudge the target worker for subsequent items.
    state.waiters.notify_ask(&cancelled.message_id);
    state.queue.nudge_target(&cancelled.target_instance_id);

    let res = CancelTaskResult {
        id: cancelled.message_id,
        operation_id: cancelled.operation_id,
        message_kind: cancelled.message_kind.as_str().to_string(),
        origin_class: cancelled.origin_class.as_str().to_string(),
        from_type: cancelled.from_type,
        from_id: cancelled.from_id,
        target_host: cancelled.target_host,
        target_session_id: cancelled.target_session_id,
        target_instance_id: cancelled.target_instance_id,
        target_address: cancelled.target_address,
        subject: cancelled.subject,
        delivery: DeliveryState::Failed.as_str().to_string(),
        queue_state: QueueItemState::Cancelled.as_str().to_string(),
        claim_state: SendClaimState::ConfirmedNotSent.as_str().to_string(),
        cancelled_at: cancelled.cancelled_at,
        cancelled_by: cancelled.cancelled_by,
        reason: cancelled.reason,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}
