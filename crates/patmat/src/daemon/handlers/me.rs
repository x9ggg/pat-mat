//! Strictly read-only `me` IPC handler (Issue #21).
//!
//! Hard invariants:
//! - ZERO SQLite writes (never calls `upsert_workspace_session`, `reconcile_instance`,
//!   `mark_missing_instances_ended`, `reserve_operation`, or any `INSERT`/`UPDATE`/`DELETE`).
//! - ZERO host mutations (never updates cards, renames panes, or projects Codex `sid`).
//! - NEVER blocked by `[card]` strict mode or config errors.

use patmat_core::config::CardRequirementMode;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::roster::{evaluate_card_completeness, format_missing_card_hint};
use patmat_host::HostAgent;
use patmat_host::herdr::{
    HERDR_SPAWN_TERMINAL_KIND, HERDR_SPAWN_TERMINAL_SOURCE, herdr_codex_spawn_terminal_incarnation,
};
use patmat_proto::{
    ClientKind, MeArgs, MeCardInfo, MeChildSummary, MeParentInfo, MeResult, OrdinaryParams,
    RpcError, SessionSummary, rpc_code,
};
use patmat_store::InstanceRecord;
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::card::load_patmat_config_or_warn;
use crate::daemon::handlers::peek::build_readonly_progress_info;
use crate::daemon::handlers::reservations::{to_capacity_summary, to_reservation_summary};
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms};

/// Strict live-agent-to-SQLite-instance identity match (mirrors `dismiss.rs` MF-04):
///
/// - Requires `live.listed`, exact `pane_id`, and exact `kind`.
/// - Requires exact verified incarnation match, EXCEPT when `host == Herdr`, `inst.kind == "codex"`,
///   and `inst.incarnation_kind == HERDR_SPAWN_TERMINAL_KIND` (pre-turn-1 spawned `codex` placeholder),
///   in which case ONLY the matching `terminal_id` pre-turn-1 `codex` or its exact turn-1
///   `herdr:codex` upgrade (`v1:<terminal_id>:<uuid>`) is accepted.
/// - Replaced panes (different kind, different `terminal_id`, different session UUID, or unlisted
///   panes) NEVER match.
pub(crate) fn live_agent_matches_instance(
    host: HostKind,
    live: &HostAgent,
    inst: &InstanceRecord,
) -> bool {
    if !live.listed || live.pane_id != inst.pane_id || live.kind != inst.kind {
        return false;
    }
    if live.identity_verified
        && live.incarnation.as_ref().is_some_and(|inc| {
            inc.kind == inst.incarnation_kind && inc.value == inst.incarnation_value
        })
    {
        return true;
    }
    if host == HostKind::Herdr
        && inst.kind == "codex"
        && inst.incarnation_kind == HERDR_SPAWN_TERMINAL_KIND
        && !inst.incarnation_value.is_empty()
    {
        let still_same_spawn_terminal = herdr_codex_spawn_terminal_incarnation(live)
            .is_some_and(|p| p.kind == inst.incarnation_kind && p.value == inst.incarnation_value);
        let upgraded_first_session = live.identity_verified
            && live.incarnation.as_ref().is_some_and(|inc| {
                inc.kind == "host_session"
                    && inc.source == "herdr:codex"
                    && inc
                        .value
                        .strip_prefix(&format!("v1:{}:", inst.incarnation_value))
                        .is_some_and(|uuid| !uuid.is_empty())
            });
        return still_same_spawn_terminal || upgraded_first_session;
    }
    false
}

/// Extract the read-only pre-turn-1 `herdr:spawn_terminal` placeholder incarnation corresponding to
/// a verified turn-1 `herdr:codex` session (`v1:<terminal_id>:<uuid>`), so strictly read-only `me`
/// still recognizes a child whose turn-1 session arrived before any `who`/`ask`/`dismiss` upgraded
/// its SQLite row in place.
fn herdr_codex_turn1_spawn_terminal_fallback(
    host: HostKind,
    agent: &HostAgent,
    inc: &Incarnation,
) -> Option<Incarnation> {
    if host != HostKind::Herdr
        || agent.kind != "codex"
        || inc.kind != "host_session"
        || inc.source != "herdr:codex"
    {
        return None;
    }
    let tid = agent
        .raw
        .get("terminal_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    let prefix = format!("v1:{tid}:");
    let uuid = inc.value.strip_prefix(&prefix)?;
    if uuid.is_empty() {
        return None;
    }
    Some(Incarnation {
        kind: HERDR_SPAWN_TERMINAL_KIND.into(),
        value: tid.to_string(),
        source: HERDR_SPAWN_TERMINAL_SOURCE.into(),
    })
}

pub fn handle_me(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<MeArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid me parameters: {e}"),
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

    // 1. Read-only live caller verification (ZERO SQLite lock held, ZERO host card mutations).
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;

    let Some(caller_pane) = caller.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified for me",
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

    // Never block `me` even in strict card mode or on malformed config.
    let (cfg, cfg_warn) = load_patmat_config_or_warn(&state.paths);

    // 2. Strictly read-only SQLite lookups (`&Store`, SELECT-only, ZERO writes).
    let (
        instance_id,
        session_id_opt,
        parent_info,
        parent_rec,
        has_subagent_reservation,
        db_children,
        capacity,
        raw_orphans,
    ) = {
        let store = state.store();
        let live_inst = if let Some(inc) = caller_agent.incarnation.as_ref() {
            match store
                .find_live_instance_readonly(
                    caller.session.host,
                    &caller.session.endpoint,
                    &caller.session.host_generation,
                    &caller_pane,
                    &caller_agent.kind,
                    inc,
                )
                .map_err(|e| RpcError::application(&e))?
            {
                Some(found) => Some(found),
                None => {
                    if let Some(fallback_inc) = herdr_codex_turn1_spawn_terminal_fallback(
                        caller.session.host,
                        &caller_agent,
                        inc,
                    ) {
                        store
                            .find_live_instance_readonly(
                                caller.session.host,
                                &caller.session.endpoint,
                                &caller.session.host_generation,
                                &caller_pane,
                                &caller_agent.kind,
                                &fallback_inc,
                            )
                            .map_err(|e| RpcError::application(&e))?
                    } else {
                        None
                    }
                }
            }
        } else if caller.session.host == HostKind::Herdr {
            if let Some(placeholder) = herdr_codex_spawn_terminal_incarnation(&caller_agent) {
                store
                    .find_live_instance_readonly(
                        caller.session.host,
                        &caller.session.endpoint,
                        &caller.session.host_generation,
                        &caller_pane,
                        &caller_agent.kind,
                        &placeholder,
                    )
                    .map_err(|e| RpcError::application(&e))?
            } else {
                None
            }
        } else {
            None
        };

        let readonly_session_id = match live_inst.as_ref() {
            Some(inst) => Some(inst.session_id.clone()),
            None => store
                .find_workspace_session_id_readonly(
                    caller.session.host,
                    &caller.session.endpoint,
                    &caller.session.host_generation,
                )
                .map_err(|e| RpcError::application(&e))?,
        };
        let matching_res = store
            .find_unreleased_subagent_reservation_for_caller(
                live_inst.as_ref().map(|i| i.instance_id.as_str()),
                readonly_session_id.as_deref(),
                &caller_pane,
            )
            .map_err(|e| RpcError::application(&e))?;
        let has_sub_res = matching_res.is_some();

        let parent_id_opt = if let Some(inst) = live_inst.as_ref() {
            store
                .get_active_spawn_relation(&inst.instance_id)
                .map_err(|e| RpcError::application(&e))?
                .map(|rel| rel.parent_instance_id)
                .or_else(|| matching_res.as_ref().map(|r| r.parent_instance_id.clone()))
        } else {
            matching_res.as_ref().map(|r| r.parent_instance_id.clone())
        };

        let (parent_info, parent_rec) = if let Some(parent_id) = parent_id_opt {
            let p_rec = store
                .get_instance(&parent_id)
                .map_err(|e| RpcError::application(&e))?;
            let (pane_id, address) = match p_rec.as_ref() {
                Some(p) => {
                    let addr = match p.current_name.as_deref().filter(|s| !s.is_empty()) {
                        Some(n) => format!("{n}@{}", p.pane_id),
                        None => p.pane_id.clone(),
                    };
                    (Some(p.pane_id.clone()), Some(addr))
                }
                None => (None, None),
            };
            (
                Some(MeParentInfo {
                    instance_id: parent_id,
                    pane_id,
                    address,
                }),
                p_rec,
            )
        } else {
            (None, None)
        };

        let is_sub_caller = parent_info.is_some() || has_sub_res;
        let (cap, orphans) = if is_sub_caller {
            (None, Vec::new())
        } else {
            let cap = store
                .get_spawn_capacity(
                    live_inst.as_ref().map(|i| i.instance_id.as_str()),
                    &cfg.concurrency,
                )
                .ok()
                .map(|s| to_capacity_summary(&s));
            let orphans = store
                .list_unreleased_reservations(None, true)
                .unwrap_or_default();
            (cap, orphans)
        };

        if let Some(inst) = live_inst {
            let db_children = if is_sub_caller {
                Vec::new()
            } else {
                store
                    .list_active_child_relations_for_parent(&inst.instance_id)
                    .map_err(|e| RpcError::application(&e))?
            };

            (
                Some(inst.instance_id),
                Some(inst.session_id),
                parent_info,
                parent_rec,
                has_sub_res,
                db_children,
                cap,
                orphans,
            )
        } else {
            (
                None,
                readonly_session_id,
                parent_info,
                parent_rec,
                has_sub_res,
                Vec::new(),
                cap,
                orphans,
            )
        }
    };

    // 3. Cross-check active children, parent, & unreleased orphans against a read-only live roster
    //    snapshot (including `transient_live`) verifying exact kind + incarnation so exited or
    //    replaced panes are never misreported, still with ZERO SQLite or host writes.
    let (parent_info, children, live_roster_opt, transient_live_opt) =
        if parent_info.is_some() || !db_children.is_empty() || !raw_orphans.is_empty() {
            match adapter.roster_snapshot(&caller.session, now) {
                Ok(snap) => {
                    let live_roster = dsh::augment_roster(state, &caller.session, snap.agents);
                    let refreshed_parent = parent_info.map(|mut p| {
                        if let Some(p_rec) = parent_rec.as_ref() {
                            if let Some(live_p) = live_roster.iter().find(|a| {
                                live_agent_matches_instance(caller.session.host, a, p_rec)
                            }) {
                                let addr = match live_p.name.as_deref().filter(|s| !s.is_empty()) {
                                    Some(n) => format!("{n}@{}", live_p.pane_id),
                                    None => live_p.pane_id.clone(),
                                };
                                p.address = Some(addr);
                            }
                        }
                        p
                    });

                    let mut children = Vec::new();
                    for (_rel, child_inst) in db_children {
                        let live = live_roster.iter().find(|a| {
                            live_agent_matches_instance(caller.session.host, a, &child_inst)
                        });
                        if let Some(live_child) = live {
                            let full_name = live_child
                                .name
                                .clone()
                                .filter(|s| !s.is_empty())
                                .or(child_inst.current_name.clone());
                            let address = match full_name.as_deref() {
                                Some(n) => format!("{n}@{}", live_child.pane_id),
                                None => live_child.pane_id.clone(),
                            };
                            let progress = {
                                let store = state.store();
                                build_readonly_progress_info(
                                    &store,
                                    &child_inst.instance_id,
                                    &live_child.status,
                                    now,
                                )
                            };
                            children.push(MeChildSummary {
                                instance_id: child_inst.instance_id,
                                pane_id: live_child.pane_id.clone(),
                                full_name,
                                address,
                                kind: live_child.kind.clone(),
                                status: live_child.status.clone(),
                                progress,
                            });
                        }
                    }
                    (
                        refreshed_parent,
                        children,
                        Some(live_roster),
                        Some(snap.transient_live),
                    )
                }
                Err(_) => (parent_info, Vec::new(), None, None),
            }
        } else {
            (parent_info, Vec::new(), None, None)
        };

    let orphan_reservations = raw_orphans
        .iter()
        .map(|(rec, parent_ended)| {
            to_reservation_summary(
                rec,
                *parent_ended,
                instance_id.as_deref(),
                session_id_opt.as_deref(),
                live_roster_opt.as_deref(),
                transient_live_opt.as_deref(),
            )
        })
        .collect();

    let card_eval = evaluate_card_completeness(&caller_agent.raw);
    let full_name = caller_agent
        .name
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| card_eval.full_name.clone());
    let address = full_name.clone().unwrap_or_else(|| caller_pane.clone());
    let qualified_address = match full_name.as_deref() {
        Some(n) => format!("{n}@{caller_pane}"),
        None => caller_pane.clone(),
    };
    let cwd = caller_agent
        .raw
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            parsed
                .caller
                .cwd
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    let is_sub_agent = parent_info.is_some() || has_subagent_reservation;
    let agent_role = if is_sub_agent {
        "sub_agent".to_string()
    } else {
        "main".to_string()
    };

    let mut warnings = Vec::new();
    if let Some(w) = cfg_warn {
        warnings.push(w);
    }
    if cfg.card.require_on_collaborate != CardRequirementMode::Off {
        if let Some(hint) = format_missing_card_hint(&card_eval) {
            warnings.push(hint);
        }
    }

    let result = MeResult {
        host: caller.session.host,
        session: SessionSummary {
            host: caller.session.host,
            name: Some(caller.session.session_name),
            endpoint: Some(caller.session.endpoint),
        },
        pane_id: caller_pane,
        instance_id,
        full_name: full_name.clone(),
        address,
        qualified_address,
        kind: caller_agent.kind,
        status: caller_agent.status,
        cwd,
        identity_verified: caller_agent.identity_verified,
        delivery_eligible: caller_agent.delivery_eligible,
        agent_role,
        parent: parent_info,
        children,
        card: MeCardInfo {
            full_name: card_eval.full_name,
            short: card_eval.short,
            role: card_eval.role,
            doing: card_eval.doing,
            complete: card_eval.complete,
            missing_fields: card_eval.missing_fields,
        },
        agent: caller_agent.raw,
        capacity: if is_sub_agent { None } else { capacity },
        orphan_reservations: if is_sub_agent {
            Vec::new()
        } else {
            orphan_reservations
        },
        warnings,
    };

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use patmat_core::identity::{CallerClaims, HostKind, Incarnation};
    use patmat_host::process::HostExecEnv;
    use patmat_store::Store;
    use serde_json::json;

    use crate::paths::RuntimePaths;

    fn make_state(
        tmp: &std::path::Path,
        bin_dir: &std::path::Path,
        mock_state: &std::path::Path,
    ) -> DaemonState {
        let state_dir = tmp.join("state");
        let runtime_dir = tmp.path_join_or_create("run");
        fs::create_dir_all(&state_dir).unwrap();
        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            socket_path: runtime_dir.join("d.sock"),
            config_dir: state_dir.join("config"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid: unsafe { libc::geteuid() },
        };
        let exec_env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", bin_dir.display()),
            home: Some(tmp.join("home").to_string_lossy().into_owned()),
            mock_state: Some(mock_state.to_string_lossy().into_owned()),
            herdr_bin: Some(bin_dir.join("herdr")),
            hc_bin: Some(bin_dir.join("hc")),
        };
        DaemonState::new("d_me_test".into(), now, paths, store, exec_env)
    }

    trait PathExt {
        fn path_join_or_create(&self, name: &str) -> std::path::PathBuf;
    }
    impl PathExt for std::path::Path {
        fn path_join_or_create(&self, name: &str) -> std::path::PathBuf {
            let p = self.join(name);
            fs::create_dir_all(&p).unwrap();
            p
        }
    }

    #[test]
    fn me_is_strictly_readonly_zero_sqlite_writes_and_zero_host_mutations() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let mock_state = tmp.path().join("mock");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();

        let sock_path = tmp.path().join("herdr.sock");
        fs::write(&sock_path, "").unwrap();
        let canon_sock = fs::canonicalize(&sock_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        // Unnamed Codex pane (with CODEX_THREAD_ID!) + a live child pane; `w1:p9` is recorded
        // live in SQLite but ABSENT from host roster so `who` WOULD mark it ended, while `me` MUST NOT!
        let agents = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1",
                        "name": null,
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": "/tmp/payments",
                        "terminal_id": "term_1",
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "thread-me-1"},
                        "tokens": {}
                    },
                    {
                        "pane_id": "w1:p2",
                        "name": "payments-claude",
                        "agent": "claude",
                        "agent_status": "working",
                        "cwd": "/tmp/payments",
                        "terminal_id": "term_2",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-child-1"},
                        "tokens": {"name": "payments-claude", "parent": "w1:p1", "short": "审查", "role": "code review"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("agents.json"), agents.to_string()).unwrap();

        let herdr_script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
printf '%s\n' "$*" >>"$state/herdr.log"
case "${{1:-}}" in
  session)
    if [ "${{2:-}}" = list ]; then
      printf '{{"sessions":[{{"name":"dev","socket_path":"{sock}","running":true,"pid":4242}}]}}\n'
    fi
    ;;
  agent)
    if [ "${{2:-}}" = list ]; then
      cat "$state/agents.json"
    fi
    ;;
esac
"#,
            sock = canon_sock
        );
        let herdr_bin = bin_dir.join("herdr");
        fs::write(&herdr_bin, herdr_script).unwrap();
        fs::set_permissions(&herdr_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let state = make_state(tmp.path(), &bin_dir, &mock_state);
        let now = now_utc_ms();

        // Discover the exact session generation and verified incarnations via the adapter
        // (matching production `who`/`spawn` reconciliation), then clear `herdr.log` before `me`.
        let adapter = state.adapter(HostKind::Herdr);
        let init_caller = adapter
            .identify_caller(
                &CallerClaims {
                    host: Some(HostKind::Herdr),
                    pane_id: Some("w1:p1".into()),
                    socket_path: Some(canon_sock.clone()),
                    thread_id: Some("thread-me-1".into()),
                    ..CallerClaims::default()
                },
                Some(std::process::id()),
                now,
            )
            .unwrap();
        let init_roster = adapter.roster(&init_caller.session, now).unwrap();
        let p_inc = init_roster
            .iter()
            .find(|a| a.pane_id == "w1:p1")
            .and_then(|a| a.incarnation.clone())
            .expect("w1:p1 verified incarnation");
        let c_inc = init_roster
            .iter()
            .find(|a| a.pane_id == "w1:p2")
            .and_then(|a| a.incarnation.clone())
            .expect("w1:p2 verified incarnation");
        let _ = fs::remove_file(mock_state.join("herdr.log"));

        // Pre-seed parent (`w1:p1`), active child (`w1:p2`), and a missing sibling (`w1:p9`).
        let (parent_id, child_id) = {
            let mut store = state.store();
            let sess = store
                .upsert_workspace_session(
                    HostKind::Herdr,
                    &init_caller.session.session_name,
                    &init_caller.session.endpoint,
                    &init_caller.session.host_generation,
                    now,
                    || [0x11; 16],
                )
                .unwrap();
            let p_rec = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "codex",
                    &p_inc,
                    None,
                    now,
                    || [0x12; 16],
                )
                .unwrap();
            let op_id = "op_11111111111111111111111111111111";
            store
                .reserve_operation(op_id, &p_rec.instance_id, "spawn", b"{}", now)
                .unwrap();
            let (c_rec, _) = store
                .commit_spawn_child(
                    &p_rec.instance_id,
                    &sess.session_id,
                    "w1:p2",
                    "claude",
                    &c_inc,
                    Some("payments-claude"),
                    op_id,
                    Some("tab-2"),
                    now,
                    || [0x13; 16],
                    |_| "{}".into(),
                )
                .unwrap();
            let ghost_inc = Incarnation {
                kind: "host_session".into(),
                value: "v1:term_9:sess-ghost".into(),
                source: "herdr:claude".into(),
            };
            store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p9",
                    "claude",
                    &ghost_inc,
                    Some("ghost"),
                    now,
                    || [0x14; 16],
                )
                .unwrap();

            // Hard mathematical proof: put SQLite in strict `query_only = ON` mode!
            store
                .connection()
                .execute_batch("PRAGMA query_only = ON;")
                .unwrap();
            (p_rec.instance_id, c_rec.instance_id)
        };

        let changes_before = state.store().connection().total_changes();
        let peer = PeerCreds {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };

        // Call `me` as parent (unnamed Codex with CODEX_THREAD_ID).
        let me_params = serde_json::to_value(OrdinaryParams {
            operation_id: None,
            caller: CallerClaims {
                host: Some(HostKind::Herdr),
                pane_id: Some("w1:p1".into()),
                socket_path: Some(canon_sock.clone()),
                thread_id: Some("thread-me-1".into()),
                ..CallerClaims::default()
            },
            args: MeArgs {},
        })
        .unwrap();
        let val = handle_me(&state, ClientKind::Cli, peer, me_params).unwrap();
        let res: MeResult = serde_json::from_value(val).unwrap();
        assert_eq!(res.pane_id, "w1:p1");
        assert_eq!(res.instance_id.as_deref(), Some(parent_id.as_str()));
        assert_eq!(res.agent_role, "main");
        assert!(res.parent.is_none());
        assert_eq!(res.children.len(), 1);
        assert_eq!(res.children[0].instance_id, child_id);
        assert_eq!(res.children[0].pane_id, "w1:p2");
        assert!(!res.card.complete);
        assert_eq!(res.card.missing_fields, vec!["name", "role"]);

        // Call `me` as sub-agent (`w1:p2`).
        let child_params = serde_json::to_value(OrdinaryParams {
            operation_id: None,
            caller: CallerClaims {
                host: Some(HostKind::Herdr),
                pane_id: Some("w1:p2".into()),
                socket_path: Some(canon_sock),
                ..CallerClaims::default()
            },
            args: MeArgs {},
        })
        .unwrap();
        let child_val = handle_me(&state, ClientKind::Cli, peer, child_params).unwrap();
        let child_res: MeResult = serde_json::from_value(child_val).unwrap();
        assert_eq!(child_res.agent_role, "sub_agent");
        assert_eq!(
            child_res.parent.as_ref().map(|p| p.instance_id.as_str()),
            Some(parent_id.as_str())
        );
        assert!(child_res.card.complete);
        assert!(child_res.children.is_empty());

        // Verify ZERO SQLite changes AND `w1:p9` is STILL live (`ended_at IS NULL`)!
        let store = state.store();
        assert_eq!(store.connection().total_changes(), changes_before);
        let ghost_ended: Option<i64> = store
            .connection()
            .query_row(
                "SELECT ended_at FROM instances WHERE pane_id = 'w1:p9'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            ghost_ended.is_none(),
            "me MUST NOT mark missing sibling w1:p9 ended in SQLite"
        );

        // Verify ZERO host card mutations (`rename` / `report-metadata`) in herdr.log!
        let log = fs::read_to_string(mock_state.join("herdr.log")).unwrap_or_default();
        assert!(
            !log.contains("rename") && !log.contains("report-metadata"),
            "me MUST NOT mutate host card/name: {log}"
        );
    }

    #[test]
    fn me_handles_pre_turn1_codex_turn1_upgrade_and_rejects_replaced_child_and_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let mock_state = tmp.path().join("mock");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();

        let sock_path = tmp.path().join("herdr.sock");
        fs::write(&sock_path, "").unwrap();
        let canon_sock = fs::canonicalize(&sock_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let initial_agents = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1",
                        "name": "coord",
                        "agent": "claude",
                        "agent_status": "idle",
                        "cwd": "/tmp/app",
                        "terminal_id": "term_1",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-parent"},
                        "tokens": {"name": "coord", "short": "主控", "role": "coordinator"}
                    },
                    {
                        "pane_id": "w1:p2",
                        "name": "review-claude",
                        "agent": "claude",
                        "agent_status": "idle",
                        "cwd": "/tmp/app",
                        "terminal_id": "term_2",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-child-claude"},
                        "tokens": {"name": "review-claude", "short": "审查", "role": "code review"}
                    },
                    {
                        "pane_id": "w1:p81",
                        "name": "coord-codex",
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": "/tmp/app",
                        "terminal_id": "term_preturn_1",
                        "agent_session": null,
                        "tokens": {"name": "coord-codex", "short": "码农", "role": "codex worker"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("agents.json"), initial_agents.to_string()).unwrap();

        let herdr_script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
case "${{1:-}}" in
  session)
    if [ "${{2:-}}" = list ]; then
      printf '{{"sessions":[{{"name":"dev","socket_path":"{sock}","running":true,"pid":4242}}]}}\n'
    fi
    ;;
  agent)
    if [ "${{2:-}}" = list ]; then
      cat "$state/agents.json"
    fi
    ;;
esac
"#,
            sock = canon_sock
        );
        let herdr_bin = bin_dir.join("herdr");
        fs::write(&herdr_bin, herdr_script).unwrap();
        fs::set_permissions(&herdr_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let state = make_state(tmp.path(), &bin_dir, &mock_state);
        let now = now_utc_ms();
        let adapter = state.adapter(HostKind::Herdr);
        let init_caller = adapter
            .identify_caller(
                &CallerClaims {
                    host: Some(HostKind::Herdr),
                    pane_id: Some("w1:p1".into()),
                    socket_path: Some(canon_sock.clone()),
                    ..CallerClaims::default()
                },
                Some(std::process::id()),
                now,
            )
            .unwrap();
        let init_roster = adapter.roster(&init_caller.session, now).unwrap();
        let p_inc = init_roster
            .iter()
            .find(|a| a.pane_id == "w1:p1")
            .and_then(|a| a.incarnation.clone())
            .unwrap();
        let claude_child_inc = init_roster
            .iter()
            .find(|a| a.pane_id == "w1:p2")
            .and_then(|a| a.incarnation.clone())
            .unwrap();
        let codex_placeholder = init_roster
            .iter()
            .find(|a| a.pane_id == "w1:p81")
            .and_then(herdr_codex_spawn_terminal_incarnation)
            .expect("pre-turn-1 codex placeholder");

        let (parent_id, claude_child_id, codex_child_id) = {
            let mut store = state.store();
            let sess = store
                .upsert_workspace_session(
                    HostKind::Herdr,
                    &init_caller.session.session_name,
                    &init_caller.session.endpoint,
                    &init_caller.session.host_generation,
                    now,
                    || [0x21; 16],
                )
                .unwrap();
            let p_rec = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "claude",
                    &p_inc,
                    Some("coord"),
                    now,
                    || [0x22; 16],
                )
                .unwrap();
            let op1 = "op_21212121212121212121212121212121";
            store
                .reserve_operation(op1, &p_rec.instance_id, "spawn", b"{}", now)
                .unwrap();
            let (c1, _) = store
                .commit_spawn_child(
                    &p_rec.instance_id,
                    &sess.session_id,
                    "w1:p2",
                    "claude",
                    &claude_child_inc,
                    Some("review-claude"),
                    op1,
                    Some("tab-2"),
                    now,
                    || [0x23; 16],
                    |_| "{}".into(),
                )
                .unwrap();
            let op2 = "op_22222222222222222222222222222222";
            store
                .reserve_operation(op2, &p_rec.instance_id, "spawn", b"{}", now)
                .unwrap();
            let (c2, _) = store
                .commit_spawn_child(
                    &p_rec.instance_id,
                    &sess.session_id,
                    "w1:p81",
                    "codex",
                    &codex_placeholder,
                    Some("coord-codex"),
                    op2,
                    Some("tab-81"),
                    now,
                    || [0x24; 16],
                    |_| "{}".into(),
                )
                .unwrap();

            // Enforce strict read-only SQLite for ALL `me` calls below!
            store
                .connection()
                .execute_batch("PRAGMA query_only = ON;")
                .unwrap();
            (p_rec.instance_id, c1.instance_id, c2.instance_id)
        };

        let changes_before = state.store().connection().total_changes();
        let peer = PeerCreds {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };

        // 1. Pre-turn-1 `codex` child calls `me`: recognized as sub_agent with parent `w1:p1`!
        let preturn_me: MeResult = serde_json::from_value(
            handle_me(
                &state,
                ClientKind::Cli,
                peer,
                serde_json::to_value(OrdinaryParams {
                    operation_id: None,
                    caller: CallerClaims {
                        host: Some(HostKind::Herdr),
                        pane_id: Some("w1:p81".into()),
                        socket_path: Some(canon_sock.clone()),
                        ..CallerClaims::default()
                    },
                    args: MeArgs {},
                })
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            preturn_me.instance_id.as_deref(),
            Some(codex_child_id.as_str())
        );
        assert_eq!(preturn_me.agent_role, "sub_agent");
        assert_eq!(
            preturn_me.parent.as_ref().map(|p| p.instance_id.as_str()),
            Some(parent_id.as_str())
        );

        // 2. Parent calls `me`: sees BOTH `w1:p2` (claude) and `w1:p81` (pre-turn-1 codex).
        let parent_me: MeResult = serde_json::from_value(
            handle_me(
                &state,
                ClientKind::Cli,
                peer,
                serde_json::to_value(OrdinaryParams {
                    operation_id: None,
                    caller: CallerClaims {
                        host: Some(HostKind::Herdr),
                        pane_id: Some("w1:p1".into()),
                        socket_path: Some(canon_sock.clone()),
                        ..CallerClaims::default()
                    },
                    args: MeArgs {},
                })
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let child_ids: Vec<&str> = parent_me
            .children
            .iter()
            .map(|c| c.instance_id.as_str())
            .collect();
        assert_eq!(
            child_ids,
            vec![claude_child_id.as_str(), codex_child_id.as_str()]
        );

        // 3. Turn-1 session arrives on `w1:p81` (`v1:term_preturn_1:uuid-turn1`) WITHOUT any DB write:
        //    strictly read-only `me` still recognizes BOTH child and parent!
        let upgraded_agents = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "coord", "agent": "claude", "agent_status": "idle",
                        "cwd": "/tmp/app", "terminal_id": "term_1",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-parent"},
                        "tokens": {"name": "coord", "short": "主控", "role": "coordinator"}
                    },
                    {
                        "pane_id": "w1:p81", "name": "coord-codex", "agent": "codex", "agent_status": "idle",
                        "cwd": "/tmp/app", "terminal_id": "term_preturn_1",
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-turn1"},
                        "tokens": {"name": "coord-codex", "short": "码农", "role": "codex worker"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("agents.json"), upgraded_agents.to_string()).unwrap();
        let upgraded_child_me: MeResult = serde_json::from_value(
            handle_me(
                &state,
                ClientKind::Cli,
                peer,
                serde_json::to_value(OrdinaryParams {
                    operation_id: None,
                    caller: CallerClaims {
                        host: Some(HostKind::Herdr),
                        pane_id: Some("w1:p81".into()),
                        socket_path: Some(canon_sock.clone()),
                        thread_id: Some("uuid-turn1".into()),
                        ..CallerClaims::default()
                    },
                    args: MeArgs {},
                })
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            upgraded_child_me.instance_id.as_deref(),
            Some(codex_child_id.as_str())
        );
        assert_eq!(upgraded_child_me.agent_role, "sub_agent");

        // 4. Pane replacement (MUST-FIX #2):
        //    - `w1:p2` (claude child) replaced by unrelated pre-turn `codex` (`term_99_replaced`)
        //    - `w1:p81` (codex child `term_preturn_1`) replaced by unrelated pre-turn `codex` (`term_88_replaced`)
        //    Parent `me` MUST report ZERO children!
        let replaced_children = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "coord", "agent": "claude", "agent_status": "idle",
                        "cwd": "/tmp/app", "terminal_id": "term_1",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-parent"},
                        "tokens": {"name": "coord", "short": "主控", "role": "coordinator"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "unrelated-codex", "agent": "codex", "agent_status": "idle",
                        "cwd": "/tmp/other", "terminal_id": "term_99_replaced", "agent_session": null,
                        "tokens": {"name": "unrelated-codex"}
                    },
                    {
                        "pane_id": "w1:p81", "name": "other-codex", "agent": "codex", "agent_status": "idle",
                        "cwd": "/tmp/other", "terminal_id": "term_88_replaced", "agent_session": null,
                        "tokens": {"name": "other-codex"}
                    }
                ]
            }
        });
        fs::write(
            mock_state.join("agents.json"),
            replaced_children.to_string(),
        )
        .unwrap();
        let parent_after_replace: MeResult = serde_json::from_value(
            handle_me(
                &state,
                ClientKind::Cli,
                peer,
                serde_json::to_value(OrdinaryParams {
                    operation_id: None,
                    caller: CallerClaims {
                        host: Some(HostKind::Herdr),
                        pane_id: Some("w1:p1".into()),
                        socket_path: Some(canon_sock.clone()),
                        ..CallerClaims::default()
                    },
                    args: MeArgs {},
                })
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            parent_after_replace.children.is_empty(),
            "replaced child panes MUST NOT be reported in parent me.children: {:?}",
            parent_after_replace.children
        );

        // 5. Replaced parent pane (`w1:p1` now runs unrelated `grok` named `hijacker`):
        //    child `w1:p2` calling `me` MUST NOT refresh `parent.address` to `hijacker@w1:p1`!
        let replaced_parent = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "hijacker", "agent": "grok", "agent_status": "idle",
                        "cwd": "/tmp/other", "terminal_id": "term_hijack",
                        "agent_session": {"agent": "grok", "source": "herdr:grok", "kind": "id", "value": "sess-hijack"},
                        "tokens": {"name": "hijacker"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "review-claude", "agent": "claude", "agent_status": "idle",
                        "cwd": "/tmp/app", "terminal_id": "term_2",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-child-claude"},
                        "tokens": {"name": "review-claude", "short": "审查", "role": "code review"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("agents.json"), replaced_parent.to_string()).unwrap();
        let child_after_parent_replace: MeResult = serde_json::from_value(
            handle_me(
                &state,
                ClientKind::Cli,
                peer,
                serde_json::to_value(OrdinaryParams {
                    operation_id: None,
                    caller: CallerClaims {
                        host: Some(HostKind::Herdr),
                        pane_id: Some("w1:p2".into()),
                        socket_path: Some(canon_sock),
                        ..CallerClaims::default()
                    },
                    args: MeArgs {},
                })
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            child_after_parent_replace
                .parent
                .as_ref()
                .and_then(|p| p.address.as_deref()),
            Some("coord@w1:p1"),
            "replaced parent pane MUST NOT overwrite parent.address with hijacker name"
        );

        assert_eq!(state.store().connection().total_changes(), changes_before);
    }
}
