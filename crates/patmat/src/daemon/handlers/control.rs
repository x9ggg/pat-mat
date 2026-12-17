//! Daemon control handlers: `ping`, `daemon_status`, `daemon_stop` (rulings Q5, Q7, Q23).

use std::sync::atomic::Ordering;

use patmat_core::VERSION;
use patmat_core::service::DaemonStopReason;
use patmat_proto::{DaemonStatusResult, DaemonStopParams, PROTO_VERSION, RpcError, rpc_code};
use serde_json::{Value, json};

use crate::daemon::state::DaemonState;
use crate::service::available_hosts_from_exec_env;
use crate::sys::now_utc_ms;

pub fn handle_ping() -> Result<Value, RpcError> {
    Ok(json!({ "ok": true }))
}

pub fn handle_status(state: &DaemonState) -> Result<Value, RpcError> {
    let schema_version = state.schema_version;
    let uptime_ms = now_utc_ms().saturating_sub(state.started_at_ms).max(0);
    let (relay_enabled, relay_allowed_hosts) = state.relay_status();
    let loopback_listen_addr = state.loopback_listen_addr();
    let res = DaemonStatusResult {
        daemon_id: state.daemon_id.clone(),
        pid: state.pid,
        proto: PROTO_VERSION,
        daemon_version: VERSION.to_string(),
        schema_version,
        started_at_ms: state.started_at_ms,
        socket: state.paths.socket_path.to_string_lossy().into_owned(),
        state_dir: state.paths.state_dir.to_string_lossy().into_owned(),
        test_mode: state.paths.test_mode,
        active_connections: state.active_connections.load(Ordering::SeqCst),
        active_waiters: state.active_waiters.load(Ordering::SeqCst),
        capabilities: patmat_proto::DAEMON_CAPABILITIES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        uptime_ms: Some(uptime_ms),
        generation: Some(state.generation),
        start_mode: Some(state.start_mode),
        paused_by_manual_stop: Some(false),
        available_hosts: available_hosts_from_exec_env(&state.exec_env),
        last_error: state.last_error(),
        queue_paused_pending_confirm: Some(state.is_queue_paused_pending_confirm()),
        preserved_exec_handles: Some(state.preserved_exec_handle_count()),
        reattach_decisions: state.reattach_decisions(),
        relay_enabled: Some(relay_enabled),
        relay_allowed_hosts,
        loopback_listen_addr,
    };
    serde_json::to_value(res)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

pub fn handle_stop(state: &DaemonState, params: Value) -> Result<Value, RpcError> {
    let parsed: DaemonStopParams = if params.is_null() {
        DaemonStopParams::default()
    } else {
        serde_json::from_value(params).map_err(|e| {
            RpcError::new(
                rpc_code::INVALID_PARAMS,
                format!("invalid daemon_stop params: {e}"),
            )
        })?
    };
    let reason = parsed.reason.unwrap_or(DaemonStopReason::ManualStop);
    let paused = reason == DaemonStopReason::ManualStop;
    state.request_stop_with_reason(reason);
    Ok(json!({
        "stopping": true,
        "daemon_id": state.daemon_id,
        "pid": state.pid,
        "stop_reason": reason.as_str(),
        "paused_by_manual_stop": paused,
        "preserved_exec_handles": state.preserved_exec_handle_count(),
    }))
}
