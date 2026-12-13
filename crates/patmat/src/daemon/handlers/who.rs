//! `who` IPC handler (Issue #6; rulings Q11, Q12, Q13, and board #25).
//!
//! Performs full Q12 caller verification on EVERY `who` request (including `who --json`), scopes
//! the roster strictly to the caller's verified workspace session, reconciles session/instance
//! records in SQLite without holding a DB transaction across host calls, and preserves the exact
//! baseline host-normalized agent objects.

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_proto::{
    ClientKind, OrdinaryParams, RpcError, SessionSummary, WhoArgs, WhoResult, rpc_code,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

pub fn handle_who(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<WhoArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid who parameters: {e}"),
        )
    })?;

    let Some(host_kind) = parsed.caller.host else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotInHost,
                "Not inside herdr or the Herdr app (neither HERDR_ENV=1 nor HC_TERMINAL_ID is set). Start this agent inside one of them, then try again.",
            )
            .with_stage("identity"),
        ));
    };

    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);

    // 1. Verify caller claims against live host evidence (no SQLite lock held).
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;

    // 2. Fetch the roster strictly for the verified workspace session (no SQLite lock held).
    let host_agents = adapter
        .roster(&caller.session, now)
        .map_err(|e| RpcError::application(&e))?;
    let agents = dsh::augment_roster(state, &caller.session, host_agents);

    // 3. Reconcile workspace session and verified live instances in SQLite (short serialized write).
    {
        let mut store = state.store();
        if let Ok(sess_rec) = store.upsert_workspace_session(
            caller.session.host,
            &caller.session.session_name,
            &caller.session.endpoint,
            &caller.session.host_generation,
            now,
            random_16,
        ) {
            let live_panes: Vec<&str> = agents.iter().map(|a| a.pane_id.as_str()).collect();
            let _ = store.mark_missing_instances_ended(&sess_rec.session_id, &live_panes, now);
            for a in &agents {
                if let Some(inc) = &a.incarnation {
                    let _ = store.reconcile_instance(
                        &sess_rec.session_id,
                        &a.pane_id,
                        &a.kind,
                        inc,
                        a.name.as_deref(),
                        now,
                        random_16,
                    );
                }
            }
        }
    }

    let result = WhoResult {
        agents: agents.into_iter().map(|a| a.raw).collect(),
        me: caller.pane_id,
        session: SessionSummary {
            host: caller.session.host,
            name: Some(caller.session.session_name),
            endpoint: Some(caller.session.endpoint),
        },
    };
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}
