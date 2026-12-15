//! Daemon control handlers: `ping`, `daemon_status`, `daemon_stop` (rulings Q5, Q7).

use std::sync::atomic::Ordering;

use patmat_core::VERSION;
use patmat_proto::{DaemonStatusResult, PROTO_VERSION, RpcError};
use serde_json::{Value, json};

use crate::daemon::state::DaemonState;

pub fn handle_ping() -> Result<Value, RpcError> {
    Ok(json!({ "ok": true }))
}

pub fn handle_status(state: &DaemonState) -> Result<Value, RpcError> {
    let schema_version = state.schema_version;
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
    };
    serde_json::to_value(res)
        .map_err(|e| RpcError::new(patmat_proto::rpc_code::INTERNAL_ERROR, e.to_string()))
}

pub fn handle_stop(state: &DaemonState) -> Result<Value, RpcError> {
    state.request_stop();
    Ok(json!({
        "stopping": true,
        "daemon_id": state.daemon_id,
        "pid": state.pid,
    }))
}
