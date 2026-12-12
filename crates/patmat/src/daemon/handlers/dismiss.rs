//! `dismiss` IPC handler (Issue #10; rulings Q3, Q8, Q11, Q12, Q13, Q20, Q24).
//!
//! Enforces daemon-recorded authoritative parent-child ownership (`spawn_relations`):
//! - Host `parent` labels/tokens alone NEVER authorize dismissal (Q24).
//! - Non-parent ordinary callers are rejected EVEN WITH `--force` (`not_parent`, exit 9).
//! - Working children are protected by default (`child_working`, exit 11); `--force` bypasses ONLY
//!   working-state protection and still verifies real parent-child ownership and live incarnations.
//! - Reinspects the exact target immediately before closing and closes only the child (or its
//!   original created tab when that tab still holds solely that one verified pane), never affecting
//!   peers or unrelated work.

use std::sync::atomic::Ordering;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::HostKind;
use patmat_host::{DismissSpec, HostAddress, HostAgent, VerifiedInstance};
use patmat_proto::{DismissArgs, DismissResult, OrdinaryParams, RpcError, rpc_code};
use patmat_store::OperationReservation;
use serde_json::{Value, json};

use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

struct MutationGuard<'a>(&'a DaemonState);
impl<'a> MutationGuard<'a> {
    fn enter(state: &'a DaemonState) -> Result<Self, PatmatError> {
        state.check_accepting_mutations()?;
        state.active_mutations.fetch_add(1, Ordering::SeqCst);
        if state.is_stopping() {
            state.active_mutations.fetch_sub(1, Ordering::SeqCst);
            return Err(PatmatError::new(
                ErrorCode::DaemonStopping,
                "patmat daemon is shutting down; retry after restart",
            )
            .with_stage("daemon"));
        }
        Ok(MutationGuard(state))
    }
}
impl Drop for MutationGuard<'_> {
    fn drop(&mut self) {
        self.0.active_mutations.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn handle_dismiss(
    state: &DaemonState,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<DismissArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid dismiss parameters: {e}"),
        )
    })?;

    let _mut_guard = MutationGuard::enter(state).map_err(|e| RpcError::application(&e))?;

    let Some(host_kind) = parsed.caller.host else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotInHost,
                "Not inside herdr or the Herdr app (neither HERDR_ENV=1 nor HC_TERMINAL_ID is set). Start this agent inside one of them, then try again.",
            )
            .with_stage("identity"),
        ));
    };

    let operation_id = parsed
        .operation_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "dismiss requires a client-generated operation_id",
                )
                .with_stage("admission"),
            )
        })?
        .to_string();

    let target_input = parsed.args.full_name.trim();
    if target_input.is_empty() || target_input.starts_with('-') || target_input.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid target: {target_input}"),
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }

    // 1. Verify caller identity against live host state (NO SQLite lock held).
    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);
    let caller = adapter
        .identify_caller(&parsed.caller, peer.pid, now)
        .map_err(|e| RpcError::application(&e))?;

    let (Some(caller_pane), Some(caller_agent)) = (caller.pane_id.clone(), caller.agent.clone())
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "Cannot verify caller agent identity; dismiss requires a live verified agent caller.",
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    let Some(caller_incarnation) = caller_agent.incarnation.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "Caller agent at {caller_pane} lacks verified incarnation evidence (Q11); cannot authorize dismiss."
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&caller_pane),
        ));
    };

    // 2. Resolve live target within the caller's verified workspace session (rulings Q13 & Q24 step 1).
    let roster = adapter
        .roster(&caller.session, now)
        .map_err(|e| RpcError::application(&e))?;
    let target_agent = resolve_dismiss_target(&roster, target_input, host_kind)
        .map_err(|e| RpcError::application(&e))?;

    let Some(child_incarnation) = target_agent.incarnation.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "Target {} ({}) lacks verified incarnation evidence (Q11); cannot authorize dismiss.",
                    target_input, target_agent.pane_id
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_agent.pane_id),
        ));
    };

    // 3. Reconcile workspace session, caller instance, and target instance, then serialize on the
    //    target child pane so concurrent dismiss calls cannot race.
    let (sess_rec, caller_rec, child_rec) = {
        let mut store = state.store();
        let sess_rec = store
            .upsert_workspace_session(
                caller.session.host,
                &caller.session.session_name,
                &caller.session.endpoint,
                &caller.session.host_generation,
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        let caller_rec = store
            .reconcile_instance(
                &sess_rec.session_id,
                &caller_pane,
                &caller_agent.kind,
                &caller_incarnation,
                caller_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        let child_rec = store
            .reconcile_instance(
                &sess_rec.session_id,
                &target_agent.pane_id,
                &target_agent.kind,
                &child_incarnation,
                target_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        (sess_rec, caller_rec, child_rec)
    };

    let target_lock_key = format!("{}:{}", sess_rec.session_id, target_agent.pane_id);
    let target_lock = state.instance_locks.lock_for(&target_lock_key);
    let _target_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());

    let canonical_args = json!({
        "host": host_kind.as_str(),
        "session_id": sess_rec.session_id,
        "caller_instance_id": caller_rec.instance_id,
        "child_instance_id": child_rec.instance_id,
        "full_name": target_input,
        "force": parsed.args.force,
    });
    let canonical_bytes = serde_json::to_vec(&canonical_args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                &operation_id,
                &caller_rec.instance_id,
                "dismiss",
                &canonical_bytes,
                now,
            )
            .map_err(|e| RpcError::application(&e))?
    };

    if let OperationReservation::Replay {
        state: op_state,
        outcome_json,
        ..
    } = reservation
    {
        if op_state == "completed" {
            if let Some(raw) = outcome_json {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    return Ok(val);
                }
            }
        }
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationUnknown,
                format!(
                    "dismiss operation {operation_id} is already in state '{op_state}'; inspect the roster before retrying."
                ),
            )
            .with_stage("admission")
            .with_host(host_kind.as_str()),
        ));
    }

    let fail_op = |err: PatmatError| -> RpcError {
        let err_json = serde_json::to_string(&err).ok();
        let mut store = state.store();
        let _ = store.finish_operation(
            &operation_id,
            "failed",
            None,
            err_json.as_deref(),
            now_utc_ms(),
        );
        RpcError::application(&err)
    };

    // 4. Verify daemon-recorded authoritative parent-child ownership (rulings Q24 steps 2–3).
    //    Host labels/tokens alone NEVER authorize dismissal, and `--force` NEVER bypasses this!
    let relation = {
        let store = state.store();
        store
            .get_active_spawn_relation(&child_rec.instance_id)
            .map_err(fail_op)?
    };

    let Some(rel) = relation else {
        let replaced = {
            let store = state.store();
            store
                .has_replaced_child_on_pane(
                    &sess_rec.session_id,
                    &target_agent.pane_id,
                    &caller_rec.instance_id,
                    &child_rec.instance_id,
                )
                .unwrap_or(false)
        };
        if replaced {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "{target_input} at {} is a replacement instance and not the sub-agent you started; only the user can close it.",
                        target_agent.pane_id
                    ),
                )
                .with_stage("authorization")
                .with_host(host_kind.as_str())
                .with_target(target_input),
            ));
        }
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{target_input} is not a sub-agent you started; only the agent that started it, or the user, can close it."
                ),
            )
            .with_stage("authorization")
            .with_host(host_kind.as_str())
            .with_target(target_input),
        ));
    };

    if rel.parent_instance_id != caller_rec.instance_id || rel.session_id != sess_rec.session_id {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{target_input} is not a sub-agent you started; only the agent that started it, or the user, can close it."
                ),
            )
            .with_stage("authorization")
            .with_host(host_kind.as_str())
            .with_target(target_input),
        ));
    }

    // 5. Working-state protection (rulings Q24 step 4): refuse working child unless `--force`.
    if target_agent.status == "working" && !parsed.args.force {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::ChildWorking,
                format!(
                    "{target_input} is still working. Wait for it to stop before dismissing, or add --force if you mean to abort it."
                ),
            )
            .with_stage("protection")
            .with_host(host_kind.as_str())
            .with_target(target_input),
        ));
    }

    // 6. Reinspect the exact terminal immediately before closure (rulings Q24 step 5).
    let live_child = adapter
        .inspect(
            &HostAddress {
                session: caller.session.clone(),
                pane_id: target_agent.pane_id.clone(),
            },
            now_utc_ms(),
        )
        .map_err(|e| {
            let mapped = if e.code == ErrorCode::TargetNotFound {
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("{target_input} ({}) is already gone.", target_agent.pane_id),
                )
                .with_stage("dismiss")
                .with_host(host_kind.as_str())
                .with_target(&target_agent.pane_id)
            } else {
                e
            };
            fail_op(mapped)
        })?;

    if live_child.incarnation.as_ref() != Some(&child_incarnation)
        || live_child.kind != target_agent.kind
    {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{target_input} ({}) changed incarnation before closure; aborting dismiss.",
                    target_agent.pane_id
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_agent.pane_id),
        ));
    }

    if live_child.status == "working" && !parsed.args.force {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::ChildWorking,
                format!(
                    "{target_input} is still working. Wait for it to stop before dismissing, or add --force if you mean to abort it."
                ),
            )
            .with_stage("protection")
            .with_host(host_kind.as_str())
            .with_target(target_input),
        ));
    }

    // On hc, corroborate native parent if reported and non-empty so a host contradiction aborts.
    if host_kind == HostKind::Hc {
        if let Some(native_parent) = live_child
            .raw
            .get("tokens")
            .and_then(|t| t.get("parent"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if native_parent != caller_pane {
                return Err(fail_op(
                    PatmatError::new(
                        ErrorCode::NotParent,
                        format!(
                            "{target_input} is not a sub-agent you started (host parent={native_parent}, caller={caller_pane})."
                        ),
                    )
                    .with_stage("authorization")
                    .with_host("hc")
                    .with_target(target_input),
                ));
            }
        }
    }

    // 7. Close ONLY the verified child on the host (NO SQLite lock held).
    let child_verified = VerifiedInstance {
        instance_id: child_rec.instance_id.clone(),
        session: caller.session.clone(),
        pane_id: target_agent.pane_id.clone(),
        kind: target_agent.kind.clone(),
        incarnation: child_incarnation,
    };
    let current_tab_id = live_child
        .raw
        .get("tab_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let close_ev = adapter
        .dismiss(
            &child_verified,
            &DismissSpec {
                force: parsed.args.force,
                created_tab_id: rel.created_tab_id.clone(),
                current_tab_id,
            },
        )
        .map_err(|err| {
            let op_state = if err.code == ErrorCode::OperationUnknown {
                "unknown"
            } else {
                "failed"
            };
            let err_json = serde_json::to_string(&err).ok();
            let mut store = state.store();
            let _ = store.finish_operation(
                &operation_id,
                op_state,
                None,
                err_json.as_deref(),
                now_utc_ms(),
            );
            RpcError::application(&err)
        })?;

    let resolved_name = target_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(target_input)
        .to_string();
    let message = match host_kind {
        HostKind::Hc => format!(
            "Closed sub-agent {target_input} (terminal {}).",
            target_agent.pane_id
        ),
        HostKind::Herdr => {
            if close_ev.closed_tab {
                let tab = close_ev
                    .closed_tab_id
                    .as_deref()
                    .or(rel.created_tab_id.as_deref())
                    .unwrap_or("unknown");
                format!("Closed sub-agent {target_input} (tab {tab}).")
            } else {
                format!(
                    "Closed sub-agent {target_input} (pane {}).",
                    target_agent.pane_id
                )
            }
        }
    };

    let result = DismissResult {
        operation_id: operation_id.clone(),
        host: host_kind,
        session_id: sess_rec.session_id.clone(),
        parent_instance_id: caller_rec.instance_id.clone(),
        child_instance_id: child_rec.instance_id.clone(),
        full_name: resolved_name,
        pane_id: target_agent.pane_id.clone(),
        tab_id: close_ev.closed_tab_id.or(rel.created_tab_id),
        closed_tab: close_ev.closed_tab,
        message,
    };
    let outcome_json = serde_json::to_string(&result)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    // 8. Mark the relation and child instance ended after confirmed termination (Q24 step 8).
    {
        let mut store = state.store();
        store
            .end_spawn_relation(
                &child_rec.instance_id,
                &operation_id,
                &outcome_json,
                now_utc_ms(),
            )
            .map_err(|e| RpcError::application(&e))?;
    }

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

/// Resolve an ordinary target within one verified workspace session following Q13 order:
/// 1. `fullname@pane` (exact live pane + matching live full name; NO silent fallback on mismatch)
/// 2. Exact pane/terminal address
/// 3. Exact full name
/// 4. Unique short label
fn resolve_dismiss_target(
    roster: &[HostAgent],
    target: &str,
    host: HostKind,
) -> Result<HostAgent, PatmatError> {
    if let Some((first, pane)) = target.split_once('@') {
        if first.is_empty() || pane.is_empty() || pane.starts_with('-') {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid target: {target}"),
            )
            .with_stage("validation")
            .with_host(host.as_str()));
        }
        let Some(found) = roster.iter().find(|a| a.pane_id == pane) else {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("Pane {pane} is no longer on the roster; cannot dismiss {target}."),
            )
            .with_stage("resolution")
            .with_host(host.as_str())
            .with_target(target));
        };
        if found.name.as_deref() != Some(first) {
            let cur = found.name.as_deref().unwrap_or("(unnamed)");
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("Pane {pane} is now {cur}, not {first}; cannot dismiss."),
            )
            .with_stage("resolution")
            .with_host(host.as_str())
            .with_target(target));
        }
        return Ok(found.clone());
    }

    // 2. Exact pane or terminal address.
    if let Some(by_pane) = roster.iter().find(|a| a.pane_id == target) {
        return Ok(by_pane.clone());
    }

    // 3. Exact full name.
    let by_name: Vec<&HostAgent> = roster
        .iter()
        .filter(|a| a.name.as_deref() == Some(target))
        .collect();
    if by_name.len() == 1 {
        return Ok(by_name[0].clone());
    }
    if by_name.len() > 1 {
        let cands = format_candidates(&by_name);
        return Err(PatmatError::new(
            ErrorCode::AmbiguousTarget,
            format!("multiple agents are named {target} ({cands}); use fullname@pane or a pane id from patmat who --json"),
        )
        .with_stage("resolution")
        .with_host(host.as_str())
        .with_target(target));
    }

    // 4. Unique short label.
    let by_short: Vec<&HostAgent> = roster
        .iter()
        .filter(|a| {
            a.raw
                .get("tokens")
                .and_then(|t| t.get("short"))
                .and_then(Value::as_str)
                == Some(target)
        })
        .collect();
    if by_short.len() == 1 {
        return Ok(by_short[0].clone());
    }
    if by_short.len() > 1 {
        let cands = format_candidates(&by_short);
        return Err(PatmatError::new(
            ErrorCode::AmbiguousTarget,
            format!("multiple agents have --name {target} ({cands}); use a full name or pane id from patmat who"),
        )
        .with_stage("resolution")
        .with_host(host.as_str())
        .with_target(target));
    }

    Err(PatmatError::new(
        ErrorCode::TargetNotFound,
        format!("{target} is not on the roster. Run patmat who to see who is online."),
    )
    .with_stage("resolution")
    .with_host(host.as_str())
    .with_target(target))
}

fn format_candidates(agents: &[&HostAgent]) -> String {
    agents
        .iter()
        .map(|a| {
            let name = a.name.as_deref().unwrap_or(&a.pane_id);
            let cwd = a.raw.get("cwd").and_then(Value::as_str).unwrap_or("?");
            format!("{name}@{} ({cwd})", a.pane_id)
        })
        .collect::<Vec<_>>()
        .join(", ")
}
