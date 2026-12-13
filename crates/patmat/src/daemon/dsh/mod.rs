//! Daemon-held `dsh --profile acp` stdio adapter (Issue #15; Codex rulings #83 Part 3 & #99).
//!
//! Public seam consumed by daemon handlers (`who`, `ask`, `reply`, `tell`, `card`, `get_result`,
//! `manage`, `doctor`, and internal `selftest` RPC):
//! - [`augment_roster`]: re-verifies live daemon-held `dsh` bindings and merges them into the
//!   session roster (evicting any exited/shell-returned/stale instances immediately).
//! - [`identify_caller_if_dsh`]: authenticates ordinary callers claiming a bound `dsh` pane using
//!   live process + host + kernel peer ancestry verification (env claims alone never suffice).
//! - [`inspect_if_dsh`]: live re-verification for `inspect` targets on bound `dsh` panes.
//! - [`deliver_or_host`]: HARD SAFETY GATE permanently forbidding pane-input delivery
//!   (`herdr agent prompt`/`send-keys`, `hc send`/`keys`) for `dsh`, routing exclusively to ACP.
//! - [`update_card_if_dsh`]: updates bound `dsh` card metadata without faking `reported=true`.
//! - [`handle_selftest_dsh_rpc`]: internal `Method::Selftest` handler (`ClientKind::Selftest`
//!   only; NEVER exposed as an MCP tool) for `dsh` launch, prompt, event inspection, list, close.

pub mod acp;
pub mod binding;
pub mod lifecycle;

use std::time::Duration;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::{CallerClaims, HostKind};
use patmat_host::{
    CallerEvidence, CardPatch, DeliveryEvidence, Envelope, HostAdapter, HostAddress, HostAgent,
    HostResult, VerifiedInstance, WorkspaceSession,
};
use patmat_proto::{ClientKind, RpcError, rpc_code};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::daemon::dsh::binding::{normalize_endpoint, verify_caller_provenance};
use crate::daemon::dsh::lifecycle::DshLaunchRequest;
use crate::daemon::state::DaemonState;

pub use lifecycle::{DshManager, run_dsh_bridge_cli};

/// Merge live re-verified daemon-held `dsh` bindings for `session` into `host_agents`.
///
/// Any stale, exited, or shell-returned `dsh` binding is evicted immediately. Any raw host entry
/// on the same `pane_id` (such as an unverified `node` or `report-agent` entry) is replaced by
/// the verified `dsh_acp` projection.
pub fn augment_roster(
    state: &DaemonState,
    session: &WorkspaceSession,
    mut host_agents: Vec<HostAgent>,
) -> Vec<HostAgent> {
    let bound = state.dsh.list_for_session(session);
    for sess in bound {
        match state.dsh.verify_live(state, &sess) {
            Ok(binding) => {
                let status = sess.acp.status().roster_status();
                let seq = sess.acp.state_change_seq();
                let projected = binding.to_host_agent(status, seq);
                host_agents.retain(|a| a.pane_id != projected.pane_id);
                host_agents.push(projected);
            }
            Err(_) => {
                // Already evicted by `verify_live`; ensure no stale raw `dsh` entry leaks through.
                let pane = sess.snapshot_binding().pane_id;
                host_agents.retain(|a| !(a.pane_id == pane && a.kind.eq_ignore_ascii_case("dsh")));
            }
        }
    }
    host_agents
}

/// If `claims` refers to a daemon-held `dsh` pane, verify BOTH the live binding AND kernel caller
/// provenance (`peer_pid` descendant of `dsh_pid` for ordinary CLI/MCP callers).
///
/// Returns `None` when the claimed pane is NOT a daemon-held `dsh` binding so normal host caller
/// identification runs unchanged.
pub fn identify_caller_if_dsh(
    state: &DaemonState,
    claims: &CallerClaims,
    peer_pid: Option<u32>,
    client_kind: ClientKind,
) -> Option<HostResult<CallerEvidence>> {
    let host = claims.host?;
    let pane_id = claims.pane_id.as_deref().filter(|s| !s.is_empty())?;
    let claimed_endpoint = match host {
        HostKind::Herdr => claims.socket_path.as_deref().unwrap_or(""),
        HostKind::Hc => claims.hc_terminal_socket.as_deref().unwrap_or("default"),
    };

    // Match exact `(host, canonical_endpoint, pane_id)`, or if endpoint was omitted on herdr,
    // check any live herdr binding on that pane_id (still verified against host below).
    let sess = state
        .dsh
        .get_session(host, claimed_endpoint, pane_id)
        .or_else(|| {
            if claimed_endpoint.is_empty() {
                state.dsh.list_all().into_iter().find(|s| {
                    let b = s.snapshot_binding();
                    b.host == host && b.pane_id == pane_id
                })
            } else {
                None
            }
        })?;

    let binding = match state.dsh.verify_live(state, &sess) {
        Ok(b) => b,
        Err(e) => return Some(Err(e)),
    };

    if let Err(e) = verify_caller_provenance(&binding, claims, peer_pid, client_kind) {
        return Some(Err(e));
    }

    let status = sess.acp.status().roster_status();
    let seq = sess.acp.state_change_seq();
    let agent = binding.to_host_agent(status, seq);
    let session = WorkspaceSession {
        host: binding.host,
        session_name: binding.session_name,
        endpoint: binding.endpoint,
        host_generation: binding.host_generation,
    };
    Some(Ok(CallerEvidence {
        session,
        pane_id: Some(binding.pane_id),
        agent: Some(agent),
    }))
}

/// If `target` points to a daemon-held `dsh` binding, live re-verify and return its [`HostAgent`].
pub fn inspect_if_dsh(state: &DaemonState, target: &HostAddress) -> Option<HostResult<HostAgent>> {
    let sess = state.dsh.get_session(
        target.session.host,
        &target.session.endpoint,
        &target.pane_id,
    )?;
    match state.dsh.verify_live(state, &sess) {
        Ok(binding) => {
            let status = sess.acp.status().roster_status();
            let seq = sess.acp.state_change_seq();
            Some(Ok(binding.to_host_agent(status, seq)))
        }
        Err(_) => Some(Err(PatmatError::new(
            ErrorCode::TargetNotFound,
            format!(
                "dsh instance on {} ({}) is no longer live",
                target.pane_id,
                target.session.host.as_str()
            ),
        )
        .with_stage("host")
        .with_host(target.session.host.as_str()))),
    }
}

/// HARD SAFETY GATE (Codex ruling #83 §8.6):
/// Permanently forbids pane-input delivery (`herdr agent prompt`/`send-keys`, `hc send`/`keys`)
/// for any `dsh` target. Routes `dsh` targets exclusively through the Daemon-held ACP stdio
/// transport; delegates non-`dsh` targets to `adapter.deliver`.
pub fn deliver_or_host(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    target: &VerifiedInstance,
    envelope: &Envelope,
) -> HostResult<DeliveryEvidence> {
    let is_dsh = target.kind.eq_ignore_ascii_case("dsh")
        || target.incarnation.kind == "dsh_acp"
        || state.dsh.has_binding_for(&target.session, &target.pane_id);
    if is_dsh {
        return state.dsh.deliver_acp(state, target, envelope);
    }
    adapter.deliver(target, envelope)
}

/// If `target` is a bound `dsh` instance, apply the card patch inside `DshManager` without faking
/// host `reported=true` or writing to host labels.
pub fn update_card_if_dsh(
    state: &DaemonState,
    target: &VerifiedInstance,
    patch: &CardPatch,
) -> Option<HostResult<HostAgent>> {
    let is_dsh = target.kind.eq_ignore_ascii_case("dsh")
        || target.incarnation.kind == "dsh_acp"
        || state.dsh.has_binding_for(&target.session, &target.pane_id);
    if !is_dsh {
        return None;
    }
    Some(state.dsh.update_card(
        state,
        target,
        patch.full_name.as_deref(),
        patch.short.clone(),
        patch.role.clone(),
        patch.doing.clone(),
    ))
}

/// Internal `Method::Selftest` RPC actions for Daemon-held `dsh` lifecycle orchestration.
/// Restricted strictly to `ClientKind::Selftest` and NEVER exposed as an MCP tool (rulings Q5).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::enum_variant_names)]
pub enum SelftestDshAction {
    DshLaunch(Box<DshLaunchRequest>),
    DshPrompt {
        host: HostKind,
        endpoint: String,
        pane_id: String,
        prompt: String,
        #[serde(default)]
        wait_complete: bool,
        #[serde(default = "default_prompt_timeout_secs")]
        timeout_secs: u64,
    },
    DshEvents {
        host: HostKind,
        endpoint: String,
        pane_id: String,
    },
    DshClose {
        host: HostKind,
        endpoint: String,
        pane_id: String,
    },
    DshList {},
}

fn default_prompt_timeout_secs() -> u64 {
    60
}

pub fn handle_selftest_dsh_rpc(
    state: &DaemonState,
    client_kind: ClientKind,
    params: Value,
) -> Result<Value, RpcError> {
    if client_kind != ClientKind::Selftest {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::AuthDenied,
                "selftest IPC method is restricted to client_kind=selftest",
            )
            .with_stage("auth"),
        ));
    }

    let action: SelftestDshAction = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid selftest params: {e}"),
        )
    })?;

    match action {
        SelftestDshAction::DshLaunch(req) => {
            state
                .check_accepting_mutations()
                .map_err(|e| RpcError::application(&e))?;
            let summary = state
                .dsh
                .launch_and_bind(state, *req)
                .map_err(|e| RpcError::application(&e))?;
            serde_json::to_value(summary)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshPrompt {
            host,
            endpoint,
            pane_id,
            prompt,
            wait_complete,
            timeout_secs,
        } => {
            let snap = state
                .dsh
                .send_selftest_prompt(
                    state,
                    host,
                    &endpoint,
                    &pane_id,
                    &prompt,
                    wait_complete,
                    Duration::from_secs(timeout_secs.clamp(1, 300)),
                )
                .map_err(|e| RpcError::application(&e))?;
            serde_json::to_value(snap)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshEvents {
            host,
            endpoint,
            pane_id,
        } => {
            let snap = state
                .dsh
                .transcript_snapshot(host, &endpoint, &pane_id)
                .map_err(|e| RpcError::application(&e))?;
            serde_json::to_value(snap)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshClose {
            host,
            endpoint,
            pane_id,
        } => {
            let closed = state
                .dsh
                .close_binding(state, host, &endpoint, &pane_id)
                .map_err(|e| RpcError::application(&e))?;
            Ok(json!({ "closed": closed }))
        }
        SelftestDshAction::DshList {} => {
            let mut live = Vec::new();
            for sess in state.dsh.list_all() {
                if let Ok(b) = state.dsh.verify_live(state, &sess) {
                    live.push(json!({
                        "host": b.host.as_str(),
                        "session_name": b.session_name,
                        "endpoint": normalize_endpoint(&b.endpoint),
                        "pane_id": b.pane_id,
                        "full_name": b.full_name,
                        "instance_id": b.instance_id,
                        "acp_session_id": b.acp_session_id,
                        "dsh_pid": b.dsh_pid,
                        "status": sess.acp.status().roster_status(),
                    }));
                }
            }
            Ok(json!({ "bindings": live }))
        }
    }
}
