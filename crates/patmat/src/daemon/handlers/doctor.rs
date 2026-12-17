//! `doctor` IPC handler (Issue #12; rulings Q20, Q26).
//!
//! Performs read-only daemon, store, host-connectivity, and in-host caller-identity probes.
//! Never mutates collaboration state, never writes cards or claims Codex threads, and never
//! launches paid models. In `--no-start` passive mode, skips host commands that could wake a
//! host service and reports `unknown` with `reason = "would_start_service"`.

use patmat_core::VERSION;
use patmat_core::doctor::{CheckStatus, DoctorCheck, DoctorLayer};
use patmat_core::identity::{CallerClaims, HostKind};
use patmat_host::{CallerEvidence, HostAdapter, WorkspaceSession};
use patmat_proto::{
    ClientKind, DoctorDaemonResult, DoctorDeliverySummary, DoctorManagementClientInfo,
    DoctorParams, PROTO_VERSION, RpcError, rpc_code,
};
use patmat_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms};

/// Backwards-compatible IPC payload extending [`DoctorDaemonResult`] with SQLite query failure
/// diagnostics so `doctor` never mistakes a database error for zero rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DoctorDaemonPayload {
    #[serde(flatten)]
    pub base: DoctorDaemonResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_query_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_query_error: Option<String>,
}

fn query_non_negative_count(store: &Store, sql: &str, label: &str) -> Result<usize, String> {
    let raw: i64 = store
        .connection()
        .query_row(sql, [], |r| r.get(0))
        .map_err(|e| format!("{label}: {e}"))?;
    usize::try_from(raw).map_err(|_| format!("{label}: negative count {raw}"))
}

fn query_delivery_summary(store: &Store) -> Result<DoctorDeliverySummary, String> {
    let unknown_deliveries = query_non_negative_count(
        store,
        "SELECT COUNT(*) FROM deliveries WHERE state = 'unknown'",
        "deliveries(unknown)",
    )?;
    let failed_deliveries = query_non_negative_count(
        store,
        "SELECT COUNT(*) FROM deliveries WHERE state = 'failed'",
        "deliveries(failed)",
    )?;
    let unknown_notifications = query_non_negative_count(
        store,
        "SELECT COUNT(*) FROM notifications WHERE state = 'unknown'",
        "notifications(unknown)",
    )?;
    Ok(DoctorDeliverySummary {
        unknown_deliveries,
        unknown_notifications,
        failed_deliveries,
    })
}

fn query_management_clients(store: &Store) -> Result<Vec<DoctorManagementClientInfo>, String> {
    let mut stmt = store
        .connection()
        .prepare(
            "SELECT c.client_id, c.client_type, c.display_name, c.paired_at, c.revoked_at,
                    (SELECT COUNT(*) FROM management_connections mc
                     WHERE mc.client_id = c.client_id AND mc.disconnected_at IS NULL)
             FROM management_clients c
             ORDER BY c.client_id",
        )
        .map_err(|e| format!("management_clients prepare: {e}"))?;

    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })
        .map_err(|e| format!("management_clients query: {e}"))?;

    let mut clients = Vec::new();
    for row in rows {
        let (client_id, client_type, display_name, paired_at, revoked_at, active_raw) =
            row.map_err(|e| format!("management_clients row: {e}"))?;
        let active_connections = usize::try_from(active_raw).map_err(|_| {
            format!("management_clients({client_id}): negative active count {active_raw}")
        })?;
        clients.push(DoctorManagementClientInfo {
            client_id,
            client_type,
            display_name,
            paired_at,
            revoked_at,
            active_connections,
        });
    }
    Ok(clients)
}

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
    //    NEVER swallow SQL query failures into zero rows.
    let (
        schema_version,
        delivery_summary,
        delivery_query_error,
        management_clients,
        management_query_error,
    ) = {
        let store = state.store();
        let schema_version = store.schema_version();

        let (delivery_summary, delivery_query_error) = match query_delivery_summary(&store) {
            Ok(summary) => (summary, None),
            Err(err) => (DoctorDeliverySummary::default(), Some(err)),
        };

        let (management_clients, management_query_error) = match query_management_clients(&store) {
            Ok(clients) => (clients, None),
            Err(err) => (Vec::new(), Some(err)),
        };

        (
            schema_version,
            delivery_summary,
            delivery_query_error,
            management_clients,
            management_query_error,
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

    let uptime_ms = now.saturating_sub(state.started_at_ms).max(0);
    let payload = DoctorDaemonPayload {
        base: DoctorDaemonResult {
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
            started_at_ms: Some(state.started_at_ms),
            uptime_ms: Some(uptime_ms),
            generation: Some(state.generation),
            start_mode: Some(state.start_mode),
            last_error: state.last_error(),
            queue_paused_pending_confirm: Some(state.is_queue_paused_pending_confirm()),
            preserved_exec_handles: Some(state.preserved_exec_handle_count()),
        },
        delivery_query_error,
        management_query_error,
    };

    serde_json::to_value(payload)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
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
        Ok(evidence) => classify_identity_evidence(host_kind, claims, &evidence),
        Err(err) => {
            let norm = err.normalized();
            let mut c = DoctorCheck::new(
                DoctorLayer::Identity,
                host_str,
                CheckStatus::Fail,
                norm.message,
            )
            .with_code(norm.code.as_str())
            .with_pane_located(false)
            .with_incarnation_verified(false)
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

/// Separate "pane located" from "trusted `incarnation` verified (required for `ask`/`reply`)"
/// so `doctor` NEVER reports full Identity PASS when an agent incarnation cannot be verified.
fn classify_identity_evidence(
    host_kind: HostKind,
    claims: &CallerClaims,
    evidence: &CallerEvidence,
) -> DoctorCheck {
    let host_str = host_kind.as_str();
    let pane_word = match host_kind {
        HostKind::Herdr => "pane",
        HostKind::Hc => "terminal",
    };
    let Some(pane) = evidence.pane_id.as_deref().filter(|s| !s.is_empty()) else {
        return DoctorCheck::new(
            DoctorLayer::Identity,
            host_str,
            CheckStatus::Fail,
            format!("could not locate current {host_str} {pane_word} identity"),
        )
        .with_code("identity_unverified")
        .with_pane_located(false)
        .with_incarnation_verified(false)
        .with_wakes_service(true)
        .with_next_step(format!(
            "Start this agent inside a live {host_str} {pane_word} and rerun patmat doctor."
        ));
    };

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
    let claimed = claims.pane_id.as_deref().unwrap_or("");
    let thread_note = if !claimed.is_empty() && claimed != pane {
        format!("; identified by Codex thread id; inherited {claimed} belongs to another session")
    } else {
        String::new()
    };

    let verified_inc = evidence.agent.as_ref().and_then(|a| {
        a.identity_verified
            .then_some(a.incarnation.as_ref())
            .flatten()
    });
    let delivery_eligible = evidence.agent.as_ref().is_none_or(|a| a.delivery_eligible);

    if let Some(inc) = verified_inc {
        if host_kind == HostKind::Hc && !delivery_eligible {
            let msg = format!(
                "this session is {name} ({kind}), in {pane_word} {pane} ({pane_word} located; incarnation verified via {}; host has not reported native status — read-only discovery only, inbound delivery disabled{thread_note})",
                inc.source
            );
            return DoctorCheck::new(DoctorLayer::Identity, host_str, CheckStatus::Warn, msg)
                .with_code("capability_unverified")
                .with_reason("unreported_hc_agent")
                .with_target(pane.to_string())
                .with_pane_located(true)
                .with_incarnation_verified(true)
                .with_wakes_service(true)
                .with_next_step(
                    "Unreported hc agents are discoverable read-only; inbound ask/tell delivery stays disabled (capability_unverified, exit 12) until the host reports native status.",
                );
        }
        let msg = format!(
            "this session is {name} ({kind}), in {pane_word} {pane} ({pane_word} located; incarnation verified via {}{thread_note})",
            inc.source
        );
        DoctorCheck::new(DoctorLayer::Identity, host_str, CheckStatus::Pass, msg)
            .with_target(pane.to_string())
            .with_pane_located(true)
            .with_incarnation_verified(true)
            .with_wakes_service(true)
    } else {
        let msg = format!(
            "{pane_word} {pane} located as {name} ({kind}), but trusted incarnation is NOT verified (required for ask/reply/card/spawn{thread_note})"
        );
        DoctorCheck::new(DoctorLayer::Identity, host_str, CheckStatus::Warn, msg)
            .with_code("incarnation_unverified")
            .with_reason("missing_incarnation")
            .with_target(pane.to_string())
            .with_pane_located(true)
            .with_incarnation_verified(false)
            .with_wakes_service(true)
            .with_next_step(format!(
                "Ensure {host_str} reports a verified agent session or process incarnation for {pane_word} {pane} before running ask/reply."
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::identity::Incarnation;
    use patmat_host::{HostAgent, WorkspaceSession};
    use serde_json::json;

    fn sample_session(host: HostKind) -> WorkspaceSession {
        WorkspaceSession {
            host,
            session_name: "default".into(),
            endpoint: "default".into(),
            host_generation: "gen1".into(),
        }
    }

    #[test]
    fn identity_check_distinguishes_pane_located_from_verified_incarnation() {
        let claims = CallerClaims {
            host: Some(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            ..CallerClaims::default()
        };

        // 1. Pane located WITHOUT incarnation -> MUST NOT report Pass!
        let unverified = CallerEvidence {
            session: sample_session(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            agent: Some(HostAgent {
                pane_id: "w1:p1".into(),
                name: Some("dev".into()),
                kind: "codex".into(),
                status: "idle".into(),
                incarnation: None,
                listed: true,
                identity_verified: false,
                delivery_eligible: true,
                raw: json!({}),
            }),
        };
        let chk_warn = classify_identity_evidence(HostKind::Herdr, &claims, &unverified);
        assert_eq!(chk_warn.status, CheckStatus::Warn);
        assert_eq!(chk_warn.code.as_deref(), Some("incarnation_unverified"));
        assert_eq!(chk_warn.pane_located, Some(true));
        assert_eq!(chk_warn.incarnation_verified, Some(false));
        assert_eq!(chk_warn.target.as_deref(), Some("w1:p1"));
        assert!(chk_warn.message.contains("NOT verified"));

        // 2. Pane located WITH verified incarnation -> Pass with both booleans true.
        let verified = CallerEvidence {
            session: sample_session(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            agent: Some(HostAgent {
                pane_id: "w1:p1".into(),
                name: Some("dev".into()),
                kind: "codex".into(),
                status: "idle".into(),
                incarnation: Some(Incarnation {
                    kind: "host_session".into(),
                    value: "v1:term:uuid".into(),
                    source: "herdr:codex".into(),
                }),
                listed: true,
                identity_verified: true,
                delivery_eligible: true,
                raw: json!({}),
            }),
        };
        let chk_pass = classify_identity_evidence(HostKind::Herdr, &claims, &verified);
        assert_eq!(chk_pass.status, CheckStatus::Pass);
        assert_eq!(chk_pass.pane_located, Some(true));
        assert_eq!(chk_pass.incarnation_verified, Some(true));
        assert!(chk_pass.message.contains("herdr:codex"));

        // 3. No pane located -> Fail with both booleans false.
        let missing = CallerEvidence {
            session: sample_session(HostKind::Hc),
            pane_id: None,
            agent: None,
        };
        let chk_fail = classify_identity_evidence(HostKind::Hc, &claims, &missing);
        assert_eq!(chk_fail.status, CheckStatus::Fail);
        assert_eq!(chk_fail.pane_located, Some(false));
        assert_eq!(chk_fail.incarnation_verified, Some(false));

        // 4. Unreported `hc` Kimi with verified incarnation -> non-blocking Warn surfacing the
        //    read-only discovery / no-delivery boundary (`capability_unverified`).
        let hc_claims = CallerClaims {
            host: Some(HostKind::Hc),
            pane_id: Some("t4".into()),
            ..CallerClaims::default()
        };
        let hc_kimi = CallerEvidence {
            session: sample_session(HostKind::Hc),
            pane_id: Some("t4".into()),
            agent: Some(HostAgent {
                pane_id: "t4".into(),
                name: Some("kimi-dev".into()),
                kind: "kimi".into(),
                status: "unknown".into(),
                incarnation: Some(Incarnation {
                    kind: "process".into(),
                    value: "4201:1700000000000".into(),
                    source: "hc:foreground_pid_created".into(),
                }),
                listed: true,
                identity_verified: true,
                delivery_eligible: false,
                raw: json!({}),
            }),
        };
        let chk_kimi = classify_identity_evidence(HostKind::Hc, &hc_claims, &hc_kimi);
        assert_eq!(chk_kimi.status, CheckStatus::Warn);
        assert_eq!(chk_kimi.code.as_deref(), Some("capability_unverified"));
        assert_eq!(chk_kimi.reason.as_deref(), Some("unreported_hc_agent"));
        assert_eq!(chk_kimi.pane_located, Some(true));
        assert_eq!(chk_kimi.incarnation_verified, Some(true));
        assert!(chk_kimi.message.contains("read-only discovery only"));
    }

    #[test]
    fn sqlite_query_helpers_never_swallow_errors_into_zero_rows() {
        let dir = tempfile::TempDir::new().unwrap();
        let now = 1_700_000_000_000_i64;
        let store = Store::open(dir.path(), now).unwrap();

        // Healthy empty store returns Ok(0) and Ok(empty).
        let ok_deliv = query_delivery_summary(&store).unwrap();
        assert_eq!(ok_deliv.unknown_deliveries, 0);
        assert_eq!(ok_deliv.failed_deliveries, 0);
        assert_eq!(ok_deliv.unknown_notifications, 0);
        assert!(query_management_clients(&store).unwrap().is_empty());

        // Dropping `notifications` MUST return Err (NOT 0).
        store
            .connection()
            .execute_batch("DROP TABLE notifications;")
            .unwrap();
        let notif_err = query_delivery_summary(&store).unwrap_err();
        assert!(
            notif_err.contains("notifications"),
            "unexpected err: {notif_err}"
        );

        // Dropping `deliveries` MUST return Err (NOT 0).
        store
            .connection()
            .execute_batch("DROP TABLE deliveries;")
            .unwrap();
        let deliv_err = query_delivery_summary(&store).unwrap_err();
        assert!(
            deliv_err.contains("deliveries"),
            "unexpected err: {deliv_err}"
        );

        // Dropping `management_clients` MUST return Err (NOT empty Vec).
        store
            .connection()
            .execute_batch("DROP TABLE management_connections; DROP TABLE management_clients;")
            .unwrap();
        let mgmt_err = query_management_clients(&store).unwrap_err();
        assert!(
            mgmt_err.contains("management_clients"),
            "unexpected err: {mgmt_err}"
        );
    }
}
