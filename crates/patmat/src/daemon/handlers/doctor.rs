//! `doctor` IPC handler (Issue #12; rulings Q20, Q26).
//!
//! Performs read-only daemon, store, host-connectivity, and in-host caller-identity probes.
//! Never mutates collaboration state, never writes cards or claims Codex threads, and never
//! launches paid models. In `--no-start` passive mode, skips host commands that could wake a
//! host service and reports `unknown` with `reason = "would_start_service"`.

use patmat_core::VERSION;
use patmat_core::doctor::{CheckStatus, DoctorCheck, DoctorLayer};
use patmat_core::identity::{CallerClaims, HostKind};
use patmat_host::{HostAdapter, WorkspaceSession};
use patmat_proto::{
    ClientKind, DoctorDaemonResult, DoctorDeliverySummary, DoctorManagementClientInfo,
    DoctorParams, PROTO_VERSION, RpcError, rpc_code,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms};

pub fn handle_doctor(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: DoctorParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid doctor parameters: {e}"),
        )
    })?;

    // 1. Short read-only SQLite snapshot; drop the lock before any host subprocess (rulings Q8).
    let (schema_version, delivery_summary, management_clients) = {
        let store = state.store();
        let conn = store.connection();
        let schema_version = store.schema_version();

        let unknown_deliveries: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM deliveries WHERE state = 'unknown'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize;
        let failed_deliveries: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM deliveries WHERE state = 'failed'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize;
        let unknown_notifications: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM notifications WHERE state = 'unknown'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize;

        let mut clients = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT c.client_id, c.client_type, c.display_name, c.paired_at, c.revoked_at,
                    (SELECT COUNT(*) FROM management_connections mc
                     WHERE mc.client_id = c.client_id AND mc.disconnected_at IS NULL)
             FROM management_clients c
             ORDER BY c.client_id",
        ) {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok(DoctorManagementClientInfo {
                    client_id: row.get(0)?,
                    client_type: row.get(1)?,
                    display_name: row.get(2)?,
                    paired_at: row.get(3)?,
                    revoked_at: row.get(4)?,
                    active_connections: row.get::<_, i64>(5).unwrap_or(0).max(0) as usize,
                })
            }) {
                for r in rows.flatten() {
                    clients.push(r);
                }
            }
        }

        (
            schema_version,
            DoctorDeliverySummary {
                unknown_deliveries,
                unknown_notifications,
                failed_deliveries,
            },
            clients,
        )
    };

    let now = now_utc_ms();
    let caller_host = parsed.caller.as_ref().and_then(|c| c.host);

    // 2. Host connectivity checks (read-only; respects `--no-start` passive mode).
    let host_checks = vec![
        probe_herdr(
            state,
            parsed.caller.as_ref(),
            caller_host == Some(HostKind::Herdr),
            parsed.no_start,
            now,
        ),
        probe_hc(
            state,
            parsed.caller.as_ref(),
            caller_host == Some(HostKind::Hc),
            parsed.no_start,
            now,
        ),
    ];

    // 3. Current host/pane identity check (ONLY when inside a host context).
    let mut identity_checks = Vec::new();
    if let Some(claims) = parsed.caller.as_ref() {
        if let Some(host_kind) = claims.host {
            identity_checks.push(probe_identity(
                state,
                host_kind,
                claims,
                client_kind,
                peer.pid,
                parsed.no_start,
                now,
            ));
        }
    }

    let result = DoctorDaemonResult {
        daemon_id: state.daemon_id.clone(),
        pid: state.pid,
        proto: PROTO_VERSION,
        daemon_version: VERSION.to_string(),
        schema_version,
        socket: state.paths.socket_path.to_string_lossy().into_owned(),
        state_dir: state.paths.state_dir.to_string_lossy().into_owned(),
        test_mode: state.paths.test_mode,
        herdr_bin: state
            .exec_env
            .herdr_bin
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        hc_bin: state
            .exec_env
            .hc_bin
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        host_checks,
        identity_checks,
        delivery_summary,
        management_clients,
    };

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn probe_herdr(
    state: &DaemonState,
    caller: Option<&CallerClaims>,
    caller_in_herdr: bool,
    no_start: bool,
    now_ms: i64,
) -> DoctorCheck {
    let Some(bin) = &state.exec_env.herdr_bin else {
        let status = if caller_in_herdr {
            CheckStatus::Fail
        } else {
            CheckStatus::NotApplicable
        };
        let mut c = DoctorCheck::new(
            DoctorLayer::Host,
            "herdr",
            status,
            "herdr is not installed on the daemon PATH.",
        );
        if caller_in_herdr {
            c = c
                .with_code("host_unavailable")
                .with_next_step("Install herdr from https://herdr.dev");
        }
        return c;
    };

    let bin_str = bin.to_string_lossy().into_owned();
    if no_start {
        return DoctorCheck::new(
            DoctorLayer::Host,
            "herdr",
            CheckStatus::Unknown,
            "herdr is installed; live session probe skipped under --no-start to avoid waking host services.",
        )
        .with_path(bin_str)
        .with_reason("would_start_service")
        .with_wakes_service(false)
        .with_next_step("Run patmat doctor (without --no-start) to check live herdr connectivity.");
    }

    match state.herdr.discover_sessions() {
        Ok(sessions) if !sessions.is_empty() => {
            let names: Vec<&str> = sessions.iter().map(|s| s.session_name.as_str()).collect();
            DoctorCheck::new(
                DoctorLayer::Host,
                "herdr",
                CheckStatus::Pass,
                format!(
                    "herdr is reachable ({} running session(s): {}).",
                    sessions.len(),
                    names.join(", ")
                ),
            )
            .with_path(bin_str)
            .with_wakes_service(true)
        }
        Ok(_) => {
            // In test mode, mock `herdr` may not provide `sessions.json` and instead answer
            // `herdr agent list` on the default/claimed socket.
            if state.paths.test_mode {
                let endpoint = caller
                    .filter(|c| c.host == Some(HostKind::Herdr))
                    .and_then(|c| c.socket_path.clone())
                    .unwrap_or_default();
                let session = WorkspaceSession {
                    host: HostKind::Herdr,
                    session_name: "default".into(),
                    endpoint,
                    host_generation: "mock".into(),
                };
                match state.herdr.roster(&session, now_ms) {
                    Ok(agents) => {
                        return DoctorCheck::new(
                            DoctorLayer::Host,
                            "herdr",
                            CheckStatus::Pass,
                            format!("herdr is reachable ({} agent(s) on roster).", agents.len()),
                        )
                        .with_path(bin_str)
                        .with_wakes_service(true);
                    }
                    Err(e) => {
                        let norm = e.normalized();
                        let status = if caller_in_herdr {
                            CheckStatus::Fail
                        } else {
                            CheckStatus::Warn
                        };
                        let mut c = DoctorCheck::new(
                            DoctorLayer::Host,
                            "herdr",
                            status,
                            format!("herdr is unreachable: {}", norm.message),
                        )
                        .with_code(norm.code.as_str())
                        .with_path(bin_str)
                        .with_wakes_service(true);
                        if let Some(next) = norm.next_step {
                            c = c.with_next_step(next);
                        }
                        return c;
                    }
                }
            }
            let status = if caller_in_herdr {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            };
            DoctorCheck::new(
                DoctorLayer::Host,
                "herdr",
                status,
                "herdr is installed, but no running herdr sessions were discovered.",
            )
            .with_code("host_unavailable")
            .with_path(bin_str)
            .with_wakes_service(true)
            .with_next_step("Start a herdr session, then rerun patmat doctor.")
        }
        Err(e) => {
            let norm = e.normalized();
            let status = if caller_in_herdr {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            };
            let mut c = DoctorCheck::new(
                DoctorLayer::Host,
                "herdr",
                status,
                format!("herdr check failed: {}", norm.message),
            )
            .with_code(norm.code.as_str())
            .with_path(bin_str)
            .with_wakes_service(true);
            if let Some(next) = norm.next_step {
                c = c.with_next_step(next);
            }
            c
        }
    }
}

fn probe_hc(
    state: &DaemonState,
    caller: Option<&CallerClaims>,
    caller_in_hc: bool,
    no_start: bool,
    now_ms: i64,
) -> DoctorCheck {
    let Some(bin) = &state.exec_env.hc_bin else {
        let status = if caller_in_hc {
            CheckStatus::Fail
        } else {
            CheckStatus::NotApplicable
        };
        let mut c = DoctorCheck::new(
            DoctorLayer::Host,
            "hc",
            status,
            "hc (Herdr app backend) is not installed on the daemon PATH.",
        );
        if caller_in_hc {
            c = c
                .with_code("host_unavailable")
                .with_next_step("Install the Herdr app from https://herdr.dev");
        }
        return c;
    };

    let bin_str = bin.to_string_lossy().into_owned();
    if no_start {
        return DoctorCheck::new(
            DoctorLayer::Host,
            "hc",
            CheckStatus::Unknown,
            "hc (Herdr app) is installed; live connectivity probe skipped under --no-start to avoid starting herdr-core.",
        )
        .with_path(bin_str)
        .with_reason("would_start_service")
        .with_wakes_service(false)
        .with_next_step("Run patmat doctor (without --no-start) to check live Herdr app connectivity.");
    }

    let endpoint = caller
        .filter(|c| c.host == Some(HostKind::Hc))
        .and_then(|c| c.hc_terminal_socket.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".into());
    let session = WorkspaceSession {
        host: HostKind::Hc,
        session_name: "app".into(),
        endpoint,
        host_generation: "probe".into(),
    };

    match state.hc.roster(&session, now_ms) {
        Ok(agents) => DoctorCheck::new(
            DoctorLayer::Host,
            "hc",
            CheckStatus::Pass,
            format!(
                "hc (Herdr app) is reachable ({} listed agent(s)).",
                agents.len()
            ),
        )
        .with_path(bin_str)
        .with_wakes_service(true),
        Err(e) => {
            let norm = e.normalized();
            let status = if caller_in_hc {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            };
            let mut c = DoctorCheck::new(
                DoctorLayer::Host,
                "hc",
                status,
                format!("hc (Herdr app) is not reachable: {}", norm.message),
            )
            .with_code(norm.code.as_str())
            .with_path(bin_str)
            .with_wakes_service(true);
            if let Some(next) = norm.next_step {
                c = c.with_next_step(next);
            }
            c
        }
    }
}

fn probe_identity(
    state: &DaemonState,
    host_kind: HostKind,
    claims: &CallerClaims,
    client_kind: ClientKind,
    peer_pid: Option<u32>,
    no_start: bool,
    now_ms: i64,
) -> DoctorCheck {
    let host_str = host_kind.as_str();
    if no_start {
        let mut c = DoctorCheck::new(
            DoctorLayer::Identity,
            host_str,
            CheckStatus::Unknown,
            format!(
                "Inside {host_str}, but live pane identity verification was skipped under --no-start to avoid waking host services."
            ),
        )
        .with_reason("would_start_service")
        .with_wakes_service(false)
        .with_next_step("Run patmat doctor (without --no-start) to verify current pane identity.");
        if let Some(pane) = &claims.pane_id {
            c = c.with_target(pane.clone());
        }
        return c;
    }

    let ident_res = match dsh::identify_caller_if_dsh(state, claims, peer_pid, client_kind) {
        Some(res) => res,
        None => state
            .adapter(host_kind)
            .identify_caller(claims, peer_pid, now_ms),
    };
    match ident_res {
        Ok(evidence) => {
            let pane = evidence.pane_id.as_deref().unwrap_or("unknown");
            let name = evidence
                .agent
                .as_ref()
                .and_then(|a| a.name.as_deref())
                .unwrap_or(pane);
            let kind = evidence
                .agent
                .as_ref()
                .map(|a| a.kind.as_str())
                .unwrap_or("agent");
            let pane_word = match host_kind {
                HostKind::Herdr => "pane",
                HostKind::Hc => "terminal",
            };
            let claimed = claims.pane_id.as_deref().unwrap_or("");
            let msg = if !claimed.is_empty() && claimed != pane {
                format!(
                    "this session is {name} ({kind}), in {pane_word} {pane} (identified by Codex thread id; inherited {claimed} belongs to another session)"
                )
            } else {
                format!("this session is {name} ({kind}), in {pane_word} {pane}")
            };
            DoctorCheck::new(DoctorLayer::Identity, host_str, CheckStatus::Pass, msg)
                .with_target(pane.to_string())
                .with_wakes_service(true)
        }
        Err(err) => {
            let norm = err.normalized();
            let mut c = DoctorCheck::new(
                DoctorLayer::Identity,
                host_str,
                CheckStatus::Fail,
                norm.message,
            )
            .with_code(norm.code.as_str())
            .with_wakes_service(true);
            if let Some(t) = norm.target {
                c = c.with_target(t);
            } else if let Some(pane) = &claims.pane_id {
                c = c.with_target(pane.clone());
            }
            if let Some(next) = norm.next_step {
                c = c.with_next_step(next);
            }
            c
        }
    }
}
