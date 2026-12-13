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

    // 2 & 3. Serialize roster fetch + `dsh` augmentation + SQLite reconciliation under the
    //        per-session reconcile lock (MF-10 / rulings Q11) so a stale `who` snapshot cannot
    //        race `spawn`, `dsh` binding publication, or restarts and mark live instances ended.
    //        No SQLite lock is held across host subprocess calls.
    let transient_shell_caller = caller.pane_id.as_deref().and_then(|pane| {
        caller.agent.as_ref().and_then(|agent| {
            agent
                .incarnation
                .as_ref()
                .filter(|inc| inc.source == "hc:agent_ancestry_pid")
                .map(|inc| (pane, agent, inc))
        })
    });
    let agents = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

        let host_agents = adapter
            .roster(&caller.session, now)
            .map_err(|e| RpcError::application(&e))?;
        let agents = dsh::augment_roster(state, &caller.session, host_agents);

        let mut store = state.store();
        if let Ok(sess_rec) = store.upsert_workspace_session(
            caller.session.host,
            &caller.session.session_name,
            &caller.session.endpoint,
            &caller.session.host_generation,
            now,
            random_16,
        ) {
            let mut live_panes: Vec<&str> = agents.iter().map(|a| a.pane_id.as_str()).collect();
            if let Some((caller_pane, _, _)) = transient_shell_caller {
                if !live_panes.contains(&caller_pane) {
                    live_panes.push(caller_pane);
                }
            }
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
            if let Some((caller_pane, caller_agent, caller_inc)) = transient_shell_caller {
                if !agents.iter().any(|a| a.pane_id == caller_pane) {
                    let _ = store.reconcile_instance(
                        &sess_rec.session_id,
                        caller_pane,
                        &caller_agent.kind,
                        caller_inc,
                        caller_agent.name.as_deref(),
                        now,
                        random_16,
                    );
                }
            }
        }
        agents
    };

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use patmat_core::identity::{CallerClaims, HostKind, Incarnation};
    use patmat_host::process::HostExecEnv;
    use patmat_host::{HostAdapter, WorkspaceSession};
    use patmat_store::Store;
    use serde_json::json;

    use crate::paths::RuntimePaths;

    fn make_state(
        tmp: &std::path::Path,
        bin_dir: &std::path::Path,
        mock_state: &std::path::Path,
    ) -> DaemonState {
        let state_dir = tmp.join("state");
        let runtime_dir = tmp.join("run");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();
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
            path: format!("{}:/usr/bin:/bin", bin_dir.display()),
            home: Some(tmp.join("home").to_string_lossy().into_owned()),
            mock_state: Some(mock_state.to_string_lossy().into_owned()),
            herdr_bin: Some(bin_dir.join("herdr")),
            hc_bin: Some(bin_dir.join("hc")),
        };
        DaemonState::new("d_who_test".into(), now, paths, store, exec_env)
    }

    #[test]
    fn mf10_who_serializes_with_session_reconcile_lock_and_preserves_new_instance() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let mock_state = tmp.path().join("mock");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();

        let sock_path = tmp.path().join("herdr.sock");
        fs::write(&sock_path, "").unwrap();
        let canon_sock = fs::canonicalize(&sock_path).unwrap();
        let canon_sock_str = canon_sock.to_string_lossy().into_owned();

        let initial_agents = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "claude",
                        "agent_status": "idle", "terminal_id": "term_1",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-web-1"},
                        "tokens": {"name": "web"}
                    }
                ]
            }
        });
        let updated_agents = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "web", "agent": "claude",
                        "agent_status": "idle", "terminal_id": "term_1",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-web-1"},
                        "tokens": {"name": "web"}
                    },
                    {
                        "pane_id": "w1:p3", "name": "child", "agent": "codex",
                        "agent_status": "idle", "terminal_id": "term_3",
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "sess-child-1"},
                        "tokens": {"name": "child"}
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
      n=$(cat "$state/list_calls" 2>/dev/null || echo 0)
      n=$((n + 1))
      printf '%s\n' "$n" >"$state/list_calls"
      cat "$state/agents.json"
    fi
    ;;
esac
"#,
            sock = canon_sock_str
        );
        let herdr_bin = bin_dir.join("herdr");
        fs::write(&herdr_bin, herdr_script).unwrap();
        fs::set_permissions(&herdr_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let state = Arc::new(make_state(tmp.path(), &bin_dir, &mock_state));
        let now = now_utc_ms();

        // Discover the exact WorkspaceSession that `identify_caller` will resolve so we lock the
        // identical `session_reconcile_lock` key.
        let claims = CallerClaims {
            host: Some(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            socket_path: Some(canon_sock_str.clone()),
            ..CallerClaims::default()
        };
        let verified = state.herdr.identify_caller(&claims, None, now).unwrap();
        let ws: WorkspaceSession = verified.session.clone();

        // Reset call counter after discovery probe.
        let _ = fs::remove_file(mock_state.join("list_calls"));

        // Hold `session_reconcile_lock` (simulating an in-flight `spawn` committing `w1:p3`).
        let sess_lock = state.session_reconcile_lock(&ws);
        let guard = sess_lock.lock().unwrap();

        let state_who = Arc::clone(&state);
        let claims_who = claims.clone();
        let who_handle = thread::spawn(move || {
            let params = serde_json::to_value(OrdinaryParams {
                caller: claims_who,
                operation_id: None,
                args: WhoArgs {},
            })
            .unwrap();
            handle_who(
                &state_who,
                ClientKind::Cli,
                PeerCreds {
                    uid: unsafe { libc::geteuid() },
                    gid: unsafe { libc::getegid() },
                    pid: Some(std::process::id()),
                },
                params,
            )
        });

        // Wait until `handle_who` finishes `identify_caller` (1st `agent list`) and blocks on
        // `session_reconcile_lock` BEFORE fetching the roster (2nd `agent list`).
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let count = fs::read_to_string(mock_state.join("list_calls"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            if count >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "handle_who never reached identify_caller"
            );
            thread::sleep(Duration::from_millis(10));
        }

        // Give an unlocked implementation time to mistakenly invoke the 2nd `agent list`.
        thread::sleep(Duration::from_millis(80));
        let calls_while_locked = fs::read_to_string(mock_state.join("list_calls"))
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap();
        assert_eq!(
            calls_while_locked, 1,
            "MF-10: handle_who MUST block on session_reconcile_lock before calling adapter.roster"
        );

        // Now atomically publish the newly spawned `w1:p3` in both SQLite and the host roster,
        // then release `session_reconcile_lock`.
        {
            let mut store = state.store();
            let sess_rec = store
                .upsert_workspace_session(
                    ws.host,
                    &ws.session_name,
                    &ws.endpoint,
                    &ws.host_generation,
                    now,
                    random_16,
                )
                .unwrap();
            let inc = Incarnation {
                kind: "host_session".into(),
                value: "v1:term_3:sess-child-1".into(),
                source: "herdr:codex".into(),
            };
            store
                .reconcile_instance(
                    &sess_rec.session_id,
                    "w1:p3",
                    "codex",
                    &inc,
                    Some("child"),
                    now,
                    random_16,
                )
                .unwrap();
        }
        fs::write(mock_state.join("agents.json"), updated_agents.to_string()).unwrap();
        drop(guard);

        let who_val = who_handle.join().unwrap().unwrap();
        let who_res: WhoResult = serde_json::from_value(who_val).unwrap();
        assert!(
            who_res
                .agents
                .iter()
                .any(|a| a.get("pane_id").and_then(Value::as_str) == Some("w1:p3")),
            "who must observe the freshly spawned child after session_reconcile_lock releases"
        );

        // Verify `w1:p3` is STILL live (`ended_at IS NULL`) in SQLite!
        let store = state.store();
        let ended_at: Option<i64> = store
            .connection()
            .query_row(
                "SELECT ended_at FROM instances WHERE pane_id = 'w1:p3'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            ended_at.is_none(),
            "MF-10: concurrent who MUST NOT mark newly spawned w1:p3 ended; ended_at={ended_at:?}"
        );
    }

    #[test]
    fn mf10_who_preserves_hc_agent_ancestry_pid_transient_shell_caller() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let mock_state = tmp.path().join("mock");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();

        let hc_sock = tmp.path().join("hc.sock");
        fs::write(&hc_sock, "").unwrap();
        let canon_hc_sock = fs::canonicalize(&hc_sock).unwrap();
        let canon_hc_sock_str = canon_hc_sock.to_string_lossy().into_owned();

        // Use our own PID as the simulated ancestor agent process (`codex`) inside `t1` while
        // `t1`'s foreground process is `zsh` (transient shell) so `hc` excludes `t1` from the
        // listed roster while verifying the caller via `hc:agent_ancestry_pid`!
        let my_pid = std::process::id();
        let hc_script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
while [ "${{#}}" -gt 0 ]; do
  case "${{1:-}}" in
    --socket) shift 2 ;;
    *) break ;;
  esac
done
t1='{{"address":"t1","state":"live","reported":false,"program":{{"name":"codex","pid":{my_pid}}},"foreground":{{"name":"zsh","pid":{my_pid}}},"labels":{{"patmat.name":"web","patmat.short":"web"}}}}'
t2='{{"address":"t2","state":"live","reported":true,"program":{{"name":"codex","pid":99999}},"foreground":{{"name":"codex","pid":99999}},"status":{{"app":"codex","state":"idle"}},"labels":{{"patmat.name":"db","patmat.short":"db"}}}}'
case "${{1:-}}" in
  connect)
    printf '{{"jsonrpc":"2.0","id":1,"result":{{"terminals":[%s,%s]}}}}\n' "$t1" "$t2"
    ;;
  ls)
    printf '[%s,%s]\n' "$t1" "$t2"
    ;;
  get)
    if [ "${{2:-}}" = t1 ]; then
      printf '%s\n' "$t1"
    else
      printf '%s\n' "$t2"
    fi
    ;;
  server)
    printf '{{"pid":5555,"socket":"{sock}"}}\n'
    ;;
esac
"#,
            my_pid = my_pid,
            sock = canon_hc_sock_str
        );
        let hc_bin = bin_dir.join("hc");
        fs::write(&hc_bin, hc_script).unwrap();
        fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let state = make_state(tmp.path(), &bin_dir, &mock_state);
        let now = now_utc_ms();

        let claims = CallerClaims {
            host: Some(HostKind::Hc),
            pane_id: Some("t1".into()),
            hc_terminal_socket: Some(canon_hc_sock_str.clone()),
            ..CallerClaims::default()
        };
        let verified = state
            .hc
            .identify_caller(&claims, Some(my_pid), now)
            .unwrap();
        let caller_agent = verified.agent.as_ref().unwrap();
        let caller_inc = caller_agent.incarnation.as_ref().unwrap();
        assert_eq!(
            caller_inc.source, "hc:agent_ancestry_pid",
            "test fixture must trigger hc:agent_ancestry_pid transient-shell verification"
        );

        // Pre-seed live SQLite row for `t1`.
        {
            let mut store = state.store();
            let sess_rec = store
                .upsert_workspace_session(
                    verified.session.host,
                    &verified.session.session_name,
                    &verified.session.endpoint,
                    &verified.session.host_generation,
                    now,
                    random_16,
                )
                .unwrap();
            store
                .reconcile_instance(
                    &sess_rec.session_id,
                    "t1",
                    &caller_agent.kind,
                    caller_inc,
                    caller_agent.name.as_deref(),
                    now,
                    random_16,
                )
                .unwrap();
        }

        // Invoke `handle_who` as the transient-shell `t1` caller.
        let params = serde_json::to_value(OrdinaryParams {
            caller: claims,
            operation_id: None,
            args: WhoArgs {},
        })
        .unwrap();
        let _ = handle_who(
            &state,
            ClientKind::Cli,
            PeerCreds {
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
                pid: Some(my_pid),
            },
            params,
        )
        .unwrap();

        // `t1` MUST remain live (`ended_at IS NULL`)!
        let store = state.store();
        let ended_at: Option<i64> = store
            .connection()
            .query_row(
                "SELECT ended_at FROM instances WHERE pane_id = 't1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            ended_at.is_none(),
            "MF-10: who MUST include hc:agent_ancestry_pid caller_pane in live_panes; ended_at={ended_at:?}"
        );
    }
}
