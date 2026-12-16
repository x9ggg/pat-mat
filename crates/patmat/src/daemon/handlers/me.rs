//! Strictly read-only `me` IPC handler (Issue #21).
//!
//! Hard invariants:
//! - ZERO SQLite writes (never calls `upsert_workspace_session`, `reconcile_instance`,
//!   `mark_missing_instances_ended`, `reserve_operation`, or any `INSERT`/`UPDATE`/`DELETE`).
//! - ZERO host mutations (never updates cards, renames panes, or projects Codex `sid`).
//! - NEVER blocked by `[card]` strict mode or config errors.

use patmat_core::config::CardRequirementMode;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::roster::{evaluate_card_completeness, format_missing_card_hint};
use patmat_proto::{
    ClientKind, MeArgs, MeCardInfo, MeChildSummary, MeParentInfo, MeResult, OrdinaryParams,
    RpcError, SessionSummary, rpc_code,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::card::load_patmat_config_or_warn;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms};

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

    // 2. Strictly read-only SQLite lookups (`&Store`, SELECT-only, ZERO writes).
    let (instance_id, parent_info, db_children) = {
        let store = state.store();
        let live_inst = if let Some(inc) = caller_agent.incarnation.as_ref() {
            store
                .find_live_instance_readonly(
                    caller.session.host,
                    &caller.session.endpoint,
                    &caller.session.host_generation,
                    &caller_pane,
                    &caller_agent.kind,
                    inc,
                )
                .map_err(|e| RpcError::application(&e))?
        } else {
            None
        };

        if let Some(inst) = live_inst {
            let parent_rel = store
                .get_active_spawn_relation(&inst.instance_id)
                .map_err(|e| RpcError::application(&e))?;
            let parent_info = if let Some(rel) = parent_rel {
                let parent_rec = store
                    .get_instance(&rel.parent_instance_id)
                    .map_err(|e| RpcError::application(&e))?;
                let (pane_id, address) = match parent_rec {
                    Some(p) => {
                        let addr = match p.current_name.as_deref().filter(|s| !s.is_empty()) {
                            Some(n) => format!("{n}@{}", p.pane_id),
                            None => p.pane_id.clone(),
                        };
                        (Some(p.pane_id), Some(addr))
                    }
                    None => (None, None),
                };
                Some(MeParentInfo {
                    instance_id: rel.parent_instance_id,
                    pane_id,
                    address,
                })
            } else {
                None
            };

            let db_children = store
                .list_active_child_relations_for_parent(&inst.instance_id)
                .map_err(|e| RpcError::application(&e))?;

            (Some(inst.instance_id), parent_info, db_children)
        } else {
            (None, None, Vec::new())
        }
    };

    // 3. Cross-check active children against a read-only live roster snapshot (only when children
    //    or parent exist) so exited children are omitted and live status/names stay accurate,
    //    still with ZERO SQLite or host writes.
    let (parent_info, children) = if parent_info.is_some() || !db_children.is_empty() {
        let live_roster = adapter
            .roster(&caller.session, now)
            .map(|r| dsh::augment_roster(state, &caller.session, r))
            .unwrap_or_default();

        let refreshed_parent = parent_info.map(|mut p| {
            if let Some(pane) = p.pane_id.as_deref() {
                if let Some(live_p) = live_roster.iter().find(|a| a.pane_id == pane) {
                    let addr = match live_p.name.as_deref().filter(|s| !s.is_empty()) {
                        Some(n) => format!("{n}@{pane}"),
                        None => pane.to_string(),
                    };
                    p.address = Some(addr);
                }
            }
            p
        });

        let mut children = Vec::new();
        for (_rel, child_inst) in db_children {
            let live = live_roster.iter().find(|a| {
                a.pane_id == child_inst.pane_id
                    && a.incarnation.as_ref().is_none_or(|inc| {
                        inc.kind == child_inst.incarnation_kind
                            && inc.value == child_inst.incarnation_value
                    })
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
                children.push(MeChildSummary {
                    instance_id: child_inst.instance_id,
                    pane_id: live_child.pane_id.clone(),
                    full_name,
                    address,
                    kind: live_child.kind.clone(),
                    status: live_child.status.clone(),
                });
            }
        }
        (refreshed_parent, children)
    } else {
        (parent_info, Vec::new())
    };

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
    let agent_role = if parent_info.is_some() {
        "sub_agent".to_string()
    } else {
        "main".to_string()
    };

    // Never block `me` even in strict card mode or on malformed config.
    let (cfg, cfg_warn) = load_patmat_config_or_warn(&state.paths);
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
        warnings,
    };

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[cfg(test)]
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
}
