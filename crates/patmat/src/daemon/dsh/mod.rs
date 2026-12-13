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

use std::sync::Arc;
use std::time::{Duration, Instant};

use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::identity::{CallerClaims, HostKind};
use patmat_host::{
    CallerEvidence, CardPatch, DeliveryEvidence, Envelope, HostAdapter, HostAddress, HostAgent,
    HostResult, VerifiedInstance, WorkspaceSession,
};
use patmat_proto::{ClientKind, GetResultResult, RpcError, SessionSummary, WhoResult, rpc_code};
use patmat_store::{InstanceRecord, SessionRecord};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::daemon::dsh::binding::{normalize_endpoint, verify_caller_provenance};
use crate::daemon::dsh::lifecycle::DshLaunchRequest;
use crate::daemon::handlers::reply::persisted_to_request_record;
use crate::daemon::state::DaemonState;
use crate::sys::now_utc_ms;

pub use lifecycle::{DshManager, DshReplyNotifyResult, run_dsh_bridge_cli};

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

/// If the original requester is a `dsh` instance, deliver immediately when idle+empty OR enqueue
/// into its bounded per-session FIFO async reply notification queue (#205 B1). Returns `None` for
/// non-`dsh` targets so standard host adapters handle them synchronously.
pub fn notify_or_enqueue_reply_if_dsh(
    state: &Arc<DaemonState>,
    ask_id: &str,
    orig_session: &SessionRecord,
    orig_inst: &InstanceRecord,
    req_ws: &WorkspaceSession,
    req_pane: &str,
    envelope: Envelope,
) -> Option<DshReplyNotifyResult> {
    let is_dsh = orig_inst.kind.eq_ignore_ascii_case("dsh")
        || orig_inst.incarnation_kind == "dsh_acp"
        || state.dsh.has_binding_for(req_ws, req_pane);
    if !is_dsh {
        return None;
    }
    Some(state.dsh.notify_or_enqueue_reply(
        state,
        ask_id,
        orig_session,
        orig_inst,
        req_pane,
        envelope,
    ))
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
    /// Strictly read-only roster observation for a bound `dsh` test pane (MF-01: avoids any
    /// `ClientKind::Selftest` provenance bypass on ordinary handlers).
    DshWho {
        host: HostKind,
        endpoint: String,
        pane_id: String,
    },
    /// Strictly read-only delivery audit returning real ACP delivery & pane-input write counters
    /// (Codex ruling #184 §1B: `pane_input_writes == 0` proven by delivery path counter).
    DshAudit {},
    /// Strictly read-only request result observation for a bound `dsh` test pane enforcing Q16
    /// participant authorization (MF-01).
    DshGetResult {
        host: HostKind,
        endpoint: String,
        pane_id: String,
        ask_id: String,
        #[serde(default)]
        wait_seconds: u64,
    },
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
            let _guard = state
                .try_enter_mutation()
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
            let _guard = state
                .try_enter_mutation()
                .map_err(|e| RpcError::application(&e))?;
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
            let _guard = state
                .try_enter_mutation()
                .map_err(|e| RpcError::application(&e))?;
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
                        "pending_notifications": sess.reply_queue.pending_count(),
                    }));
                }
            }
            let audit = state.dsh.delivery_audit();
            Ok(json!({
                "bindings": live,
                "acp_deliveries": audit.acp_deliveries,
                "pane_input_writes": audit.pane_input_writes,
            }))
        }
        SelftestDshAction::DshAudit {} => {
            let audit = state.dsh.delivery_audit();
            serde_json::to_value(audit)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshWho {
            host,
            endpoint,
            pane_id,
        } => handle_dsh_who_readonly(state, host, &endpoint, &pane_id),
        SelftestDshAction::DshGetResult {
            host,
            endpoint,
            pane_id,
            ask_id,
            wait_seconds,
        } => {
            handle_dsh_get_result_readonly(state, host, &endpoint, &pane_id, &ask_id, wait_seconds)
        }
    }
}

fn handle_dsh_who_readonly(
    state: &DaemonState,
    host: HostKind,
    endpoint: &str,
    pane_id: &str,
) -> Result<Value, RpcError> {
    let Some(sess) = state.dsh.get_session(host, endpoint, pane_id) else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "no live bound dsh instance on {} ({pane_id})",
                    host.as_str()
                ),
            )
            .with_stage("identity")
            .with_host(host.as_str()),
        ));
    };
    let binding = state
        .dsh
        .verify_live(state, &sess)
        .map_err(|e| RpcError::application(&e))?;
    let ws = WorkspaceSession {
        host: binding.host,
        session_name: binding.session_name.clone(),
        endpoint: binding.endpoint.clone(),
        host_generation: binding.host_generation.clone(),
    };
    let raw_agents = state
        .adapter(binding.host)
        .roster(&ws, now_utc_ms())
        .unwrap_or_default();
    let merged = augment_roster(state, &ws, raw_agents);
    let agents: Vec<Value> = merged
        .into_iter()
        .filter(|a| a.listed)
        .map(|a| a.raw)
        .collect();
    let res = WhoResult {
        me: Some(binding.pane_id),
        agents,
        session: SessionSummary {
            host: ws.host,
            name: Some(ws.session_name),
            endpoint: Some(ws.endpoint),
        },
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn handle_dsh_get_result_readonly(
    state: &DaemonState,
    host: HostKind,
    endpoint: &str,
    pane_id: &str,
    ask_id: &str,
    wait_seconds: u64,
) -> Result<Value, RpcError> {
    let Some(sess) = state.dsh.get_session(host, endpoint, pane_id) else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "no live bound dsh instance on {} ({pane_id})",
                    host.as_str()
                ),
            )
            .with_stage("identity")
            .with_host(host.as_str()),
        ));
    };
    let binding = state
        .dsh
        .verify_live(state, &sess)
        .map_err(|e| RpcError::application(&e))?;
    let caller_instance_id = binding.instance_id.clone();

    let initial = {
        let store = state.store();
        match store
            .get_ask_record(ask_id)
            .map_err(|e| RpcError::application(&e))?
        {
            Some(rec) => rec,
            None => {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::UnknownId,
                        format!("ask {ask_id} has no durable request record."),
                    )
                    .with_stage("request")
                    .with_host(host.as_str())
                    .with_request_id(ask_id),
                ));
            }
        }
    };

    // Enforce Q16 participant access control (never leak across requesters!).
    let is_requester = initial.from_type == "agent" && initial.from_id == caller_instance_id;
    let is_recipient = initial.to_instance_id == caller_instance_id;
    if !is_requester && !is_recipient {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                format!("caller is not authorized to query request {}.", initial.id),
            )
            .with_stage("auth")
            .with_host(host.as_str())
            .with_request_id(&initial.id),
        ));
    }

    let capped_wait = wait_seconds.min(30);
    if initial.reply.is_some()
        || initial.delivery == "failed"
        || initial.delivery == "unknown"
        || capped_wait == 0
    {
        let res = GetResultResult {
            record: persisted_to_request_record(&initial),
            error: None,
        };
        return serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    let _waiter_slot = state
        .try_acquire_waiter_slot()
        .map_err(|e| RpcError::application(&e))?;
    let sub = state.waiters.subscribe(ask_id);
    let deadline = Instant::now() + Duration::from_secs(capped_wait);

    loop {
        if state.is_stopping() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DaemonStopping,
                    format!("patmat daemon is shutting down while waiting for {ask_id}"),
                )
                .with_stage("daemon")
                .with_host(host.as_str())
                .with_request_id(ask_id),
            ));
        }

        let seen_epoch = sub.epoch();
        let latest = {
            let store = state.store();
            match store
                .get_ask_record(ask_id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => rec,
                None => {
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::UnknownId,
                            format!("ask {ask_id} has no durable request record."),
                        )
                        .with_stage("request")
                        .with_host(host.as_str())
                        .with_request_id(ask_id),
                    ));
                }
            }
        };

        if latest.reply.is_some() || latest.delivery == "failed" || latest.delivery == "unknown" {
            let res = GetResultResult {
                record: persisted_to_request_record(&latest),
                error: None,
            };
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let mut record = persisted_to_request_record(&latest);
            record.timed_out = true;
            let err = PatmatError::new(
                ErrorCode::WaitTimeout,
                format!("Timed out after {capped_wait}s waiting for a reply to {ask_id}."),
            )
            .with_stage("wait")
            .with_host(latest.to_host.as_str())
            .with_request_id(&latest.id)
            .with_operation_id(&latest.operation_id)
            .with_delivery(DeliveryCertainty::Delivered);
            let res = GetResultResult {
                record,
                error: Some(err),
            };
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }

        let _ = sub.wait_timeout(seen_epoch, remaining.min(Duration::from_millis(100)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::RuntimePaths;
    use patmat_host::process::HostExecEnv;
    use patmat_store::Store;

    #[test]
    fn dsh_mutation_rpc_rejects_when_daemon_stopping() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid: unsafe { libc::geteuid() },
        };
        let exec_env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: None,
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let state = DaemonState::new("d_guard".into(), now, paths, store, exec_env);
        state.request_stop();

        let err = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            json!({
                "action": "dsh_close",
                "host": "herdr",
                "endpoint": "/tmp/s.sock",
                "pane_id": "w1:p1",
            }),
        )
        .unwrap_err();
        assert_eq!(
            err.data
                .as_ref()
                .and_then(|d| d.get("code"))
                .and_then(Value::as_str),
            Some("daemon_stopping")
        );
        assert_eq!(
            state
                .active_mutations
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }
}
