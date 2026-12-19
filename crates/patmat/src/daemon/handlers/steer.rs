//! `steer` IPC handler (Phase 2 Issue #29; ADR 0006).
//!
//! Allows ONLY the original active parent agent to send supplementary guidance to its own
//! sub-agent during an open managed turn (`active` or `awaiting_reply`), continuing the exact same
//! `ask_id` and `turn`:
//! - Rejects non-parent callers and sub-agents (`NotParent`, exit 9).
//! - Rejects `stopping`, `closed`, or absent turns (`OperationConflict`, exit 11) with guidance to
//!   start a new turn via `patmat ask`.
//! - Validates optional `--turn N` to guard against steering a different turn.
//! - Enforces 65,536B body normalization, anti-spoofing envelope escaping, 98,304B rendered ceiling,
//!   and strict zero-screen-persistence.
//! - Truthfully reports four states (`injected` / `queued` / `unsupported` / `unknown`) without
//!   ever holding SQLite locks across host subprocesses or holding two instance locks at once.

use patmat_core::envelope::{format_sender_desc, normalize_body, render_steer_envelope};
use patmat_core::error::{DeliveryCertainty, ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::evidence::{ManagedTurnState, SteerStatus};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::ids::{IdKind, is_id};
use patmat_host::herdr::{
    HERDR_SPAWN_TERMINAL_KIND, HERDR_SPAWN_TERMINAL_SOURCE, herdr_codex_spawn_terminal_incarnation,
};
use patmat_host::{
    Envelope, HostAdapter, HostAddress, HostAgent, VerifiedInstance, WorkspaceSession,
};
use patmat_proto::{ClientKind, OrdinaryParams, RpcError, SteerArgs, SteerResult, rpc_code};
use patmat_store::{InstanceRecord, OperationReservation};
use serde_json::{Value, json};

use crate::daemon::handlers::ask::project_codex_caller_identity_with_rule;
use crate::daemon::handlers::card::load_patmat_config_or_warn;
use crate::daemon::handlers::me::live_agent_matches_instance;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

/// Live resolved child instance matched from a parent-supplied selector (`instance_id`,
/// `fullname@pane`, `pane_id`, `full_name`, or unique short label).
pub(crate) struct ResolvedLiveChild {
    pub agent: HostAgent,
    pub incarnation: Incarnation,
    pub record: InstanceRecord,
}

fn build_hc_transient_resolved_child(
    inst: InstanceRecord,
    mut live: HostAgent,
) -> ResolvedLiveChild {
    live.kind = inst.kind.clone();
    if live.name.as_deref().is_none_or(str::is_empty) {
        live.name = inst.current_name.clone();
    }
    live.status = "working".to_string();
    let inc = Incarnation {
        kind: inst.incarnation_kind.clone(),
        value: inst.incarnation_value.clone(),
        source: "store:hc_transient_live".to_string(),
    };
    ResolvedLiveChild {
        agent: live,
        incarnation: inc,
        record: inst,
    }
}

fn hc_transient_steer_unsupported_err(selector: &str, pane_id: &str) -> PatmatError {
    PatmatError::new(
        ErrorCode::HostUnsupported,
        format!(
            "sub-agent {selector} ({pane_id}) is currently executing a foreground command on hc and is not listed for mid-turn steer."
        ),
    )
    .with_stage("steer")
    .with_host("hc")
    .with_target(pane_id)
    .with_next_step(format!(
        "Wait for the foreground command to finish, or interrupt it with `patmat stop {selector}`."
    ))
}

/// Determine whether a non-matching live host `inspect` response proves the original child
/// instance exited or was replaced on the pane (as opposed to a temporarily unverified identity
/// or `hc` transient foreground command, which must be checked separately).
pub(crate) fn is_confirmed_absent_or_replaced(
    host_kind: HostKind,
    live: &HostAgent,
    expected_kind: &str,
) -> bool {
    if !live.listed || live.kind != expected_kind {
        return true;
    }
    if live.identity_verified && live.incarnation.is_some() {
        return true;
    }
    if host_kind == HostKind::Herdr && herdr_codex_spawn_terminal_incarnation(live).is_some() {
        return true;
    }
    false
}

/// Conservatively verify a parent-owned live child that was missing from a single `roster_snapshot`
/// before ever ending the instance, archiving open turns, or releasing its `spawn_reservations` row.
///
/// Strict lock hierarchy (SPEC-W3):
/// - Caller holds ONLY `session_reconcile_lock` and MUST have dropped `store()` before calling.
/// - Calls `adapter.inspect()` (and on `hc` `!listed`, corroborating `adapter.roster_snapshot()`)
///   with ZERO `store()` lock and ZERO `instance_lock` held.
/// - Re-acquires a short `store()` lock ONLY to re-verify parent-child ownership, `ended_at`, and
///   incarnation identity before committing.
#[allow(clippy::too_many_arguments)]
fn verify_absent_child_via_inspect(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    host_kind: HostKind,
    session: &WorkspaceSession,
    sess_id: &str,
    caller_instance_id: &str,
    selector: &str,
    action_verb: &str,
    inst: InstanceRecord,
    allow_hc_transient_live: bool,
    now: i64,
    archived_all: &mut Vec<String>,
) -> Result<Option<ResolvedLiveChild>, PatmatError> {
    let addr = HostAddress {
        session: session.clone(),
        pane_id: inst.pane_id.clone(),
    };
    let live = match match crate::daemon::dsh::inspect_if_dsh(state, &addr) {
        Some(res) => res,
        None => adapter.inspect(&addr, now),
    } {
        Ok(agent) => agent,
        Err(e) if e.code == ErrorCode::TargetNotFound => {
            let end_now = now_utc_ms();
            let mut store = state.store();
            let still_owned_live =
                reverify_owned_live_child(&store, &inst, caller_instance_id, sess_id)?;
            if still_owned_live.is_some() {
                let mut archived = store.end_instance_archive_turns_and_release_reservation(
                    &inst.instance_id,
                    end_now,
                )?;
                state.prompts.observe_unblocked(&inst.instance_id, end_now);
                archived_all.append(&mut archived);
            }
            return Ok(None);
        }
        Err(e) => return Err(e),
    };

    // 1. Confirmed same instance is STILL LIVE on host -> preserve instance, turns, and quota!
    if live_agent_matches_instance(host_kind, &live, &inst) {
        let sync_now = now_utc_ms();
        let mut store = state.store();
        let Some(fresh_inst) =
            reverify_owned_live_child(&store, &inst, caller_instance_id, sess_id)?
        else {
            return Ok(None);
        };
        if let Some(child_inc) = live
            .identity_verified
            .then(|| live.incarnation.clone())
            .flatten()
        {
            let (child_rec, mut archived) = store.reconcile_instance_with_archived_turns(
                sess_id,
                &live.pane_id,
                &live.kind,
                &child_inc,
                live.name.as_deref(),
                sync_now,
                random_16,
            )?;
            archived_all.append(&mut archived);
            let _ = store.restore_live_orphan_reservations_active(
                sess_id,
                &[child_rec.instance_id.as_str()],
                sync_now,
            );
            return Ok(Some(ResolvedLiveChild {
                agent: live,
                incarnation: child_inc,
                record: child_rec,
            }));
        }
        if let Some(placeholder_inc) = (host_kind == HostKind::Herdr)
            .then(|| herdr_codex_spawn_terminal_incarnation(&live))
            .flatten()
        {
            if fresh_inst.kind == "codex"
                && fresh_inst.incarnation_kind == placeholder_inc.kind
                && fresh_inst.incarnation_value == placeholder_inc.value
            {
                let _ = store.restore_live_orphan_reservations_active(
                    sess_id,
                    &[fresh_inst.instance_id.as_str()],
                    sync_now,
                );
                return Ok(Some(ResolvedLiveChild {
                    agent: live,
                    incarnation: placeholder_inc,
                    record: fresh_inst,
                }));
            }
        }
        return Err(PatmatError::new(
            ErrorCode::IdentityUnverified,
            format!(
                "Target {} ({}) lacks verified incarnation evidence (Q11); cannot authorize {action_verb}.",
                selector, live.pane_id
            ),
        )
        .with_stage("identity")
        .with_host(host_kind.as_str())
        .with_target(&live.pane_id));
    }

    // 2. On `hc`, `!live.listed` may mean a transient foreground shell (`bash`/`cargo test`) OR
    //    real exit/shell fallback. Corroborate via `roster_snapshot` (NO `store()` lock held!)
    //    before EVER ending the instance or releasing its reservation.
    if host_kind == HostKind::Hc && !live.listed {
        let snap = adapter.roster_snapshot(session, now_utc_ms())?;
        let snap_agents = crate::daemon::dsh::augment_roster(state, session, snap.agents);
        if let Some(recovered) = snap_agents
            .iter()
            .find(|a| live_agent_matches_instance(HostKind::Hc, a, &inst))
            .cloned()
        {
            let sync_now = now_utc_ms();
            let mut store = state.store();
            let Some(_fresh_inst) =
                reverify_owned_live_child(&store, &inst, caller_instance_id, sess_id)?
            else {
                return Ok(None);
            };
            if let Some(child_inc) = recovered
                .identity_verified
                .then(|| recovered.incarnation.clone())
                .flatten()
            {
                let (child_rec, mut archived) = store.reconcile_instance_with_archived_turns(
                    sess_id,
                    &recovered.pane_id,
                    &recovered.kind,
                    &child_inc,
                    recovered.name.as_deref(),
                    sync_now,
                    random_16,
                )?;
                archived_all.append(&mut archived);
                let _ = store.restore_live_orphan_reservations_active(
                    sess_id,
                    &[child_rec.instance_id.as_str()],
                    sync_now,
                );
                return Ok(Some(ResolvedLiveChild {
                    agent: recovered,
                    incarnation: child_inc,
                    record: child_rec,
                }));
            }
        }

        let sync_now = now_utc_ms();
        let mut store = state.store();
        let Some(fresh_inst) =
            reverify_owned_live_child(&store, &inst, caller_instance_id, sess_id)?
        else {
            return Ok(None);
        };
        let preserved = collect_preserved_live_panes(
            &store,
            HostKind::Hc,
            sess_id,
            &snap_agents,
            &snap.transient_live,
        )?;
        if preserved.iter().any(|p| p == &fresh_inst.pane_id) {
            let _ = store.restore_live_orphan_reservations_active(
                sess_id,
                &[fresh_inst.instance_id.as_str()],
                sync_now,
            );
            if allow_hc_transient_live {
                return Ok(Some(build_hc_transient_resolved_child(fresh_inst, live)));
            }
            return Err(hc_transient_steer_unsupported_err(
                selector,
                &fresh_inst.pane_id,
            ));
        }

        // Confirmed absent from live agents and not preserved (exited, dead PID, or replaced).
        let mut archived = store.end_instance_archive_turns_and_release_reservation(
            &fresh_inst.instance_id,
            sync_now,
        )?;
        state
            .prompts
            .observe_unblocked(&fresh_inst.instance_id, sync_now);
        archived_all.append(&mut archived);
        return Ok(None);
    }

    // 3. Confirmed exited or replaced by another instance on the pane -> end ONLY old instance!
    if is_confirmed_absent_or_replaced(host_kind, &live, &inst.kind) {
        let end_now = now_utc_ms();
        let mut store = state.store();
        if reverify_owned_live_child(&store, &inst, caller_instance_id, sess_id)?.is_some() {
            let mut archived = store
                .end_instance_archive_turns_and_release_reservation(&inst.instance_id, end_now)?;
            state.prompts.observe_unblocked(&inst.instance_id, end_now);
            archived_all.append(&mut archived);
        }
        return Ok(None);
    }

    // 4. Listed with same kind but temporarily unverified identity (no conflicting incarnation) ->
    //    preserve instance, turns, and reservation!
    Err(PatmatError::new(
        ErrorCode::IdentityUnverified,
        format!(
            "Target {} ({}) lacks verified incarnation evidence (Q11); cannot authorize {action_verb}.",
            selector, live.pane_id
        ),
    )
    .with_stage("identity")
    .with_host(host_kind.as_str())
    .with_target(&live.pane_id))
}

fn reverify_owned_live_child(
    store: &patmat_store::Store,
    original: &InstanceRecord,
    caller_instance_id: &str,
    sess_id: &str,
) -> Result<Option<InstanceRecord>, PatmatError> {
    let Some(fresh_inst) = store.get_instance(&original.instance_id)? else {
        return Ok(None);
    };
    if fresh_inst.ended_at.is_some()
        || fresh_inst.session_id != sess_id
        || fresh_inst.pane_id != original.pane_id
        || fresh_inst.kind != original.kind
    {
        return Ok(None);
    }
    let Some(fresh_rel) = store.get_spawn_relation_any(&original.instance_id)? else {
        return Ok(None);
    };
    if fresh_rel.ended_at.is_some()
        || fresh_rel.parent_instance_id != caller_instance_id
        || fresh_rel.session_id != sess_id
    {
        return Ok(None);
    }
    Ok(Some(fresh_inst))
}

/// Shared parent-only child selector resolution used by `steer` and `stop`.
///
/// Acquires ONLY `session_reconcile_lock` -> brief `store()` (never any instance lock, never
/// holding `store()` across any host subprocess) and returns any `archived_asks` from
/// reconciliation so the caller wakes blocked waiters immediately after dropping the session lock.
///
/// When `allow_hc_transient_live` is `true` (used by `stop` / `stop --abandon`), an `hc` child
/// transiently running a foreground shell command (`preserved_panes`) is resolved from its
/// authoritative SQLite `InstanceRecord` + `inspect` with effective status `"working"`, so `stop`
/// can interrupt or abandon stalled foreground commands without ever allowing `steer` to write
/// into an unlisted raw shell.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_live_child_for_parent(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    host_kind: HostKind,
    session: &WorkspaceSession,
    sess_id: &str,
    caller_instance_id: &str,
    selector: &str,
    action_verb: &str,
    allow_hc_transient_live: bool,
    now: i64,
) -> Result<(Option<ResolvedLiveChild>, Vec<String>), PatmatError> {
    let sess_lock = state.session_reconcile_lock(session);
    let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

    let snapshot = adapter.roster_snapshot(session, now)?;
    let roster = crate::daemon::dsh::augment_roster(state, session, snapshot.agents);

    let mut archived_all = Vec::new();
    let mut store = state.store();
    let preserved_panes = collect_preserved_live_panes(
        &store,
        host_kind,
        sess_id,
        &roster,
        &snapshot.transient_live,
    )?;

    // 1. Direct `inst_...` selector: verify ownership in SQLite before checking live roster so
    //    cross-parent probes immediately fail closed with `NotParent` and zero data leaks.
    let target_agent_opt = if is_id(IdKind::Instance, selector) {
        let Some(inst) = store.get_instance(selector)? else {
            return Err(PatmatError::new(
                ErrorCode::TargetNotFound,
                format!("No sub-agent instance '{selector}' was found."),
            )
            .with_stage("resolution")
            .with_host(host_kind.as_str())
            .with_target(selector));
        };
        let Some(rel) = store.get_spawn_relation_any(selector)? else {
            return Err(PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{selector} is not a sub-agent you started; only the parent agent that started it can {action_verb} it."
                ),
            )
            .with_stage("authorization")
            .with_host(host_kind.as_str())
            .with_target(selector)
            .with_next_step(format!(
                "Only the parent agent that spawned this sub-agent can {action_verb} it."
            )));
        };
        if rel.parent_instance_id != caller_instance_id || rel.session_id != sess_id {
            return Err(PatmatError::new(
                ErrorCode::NotParent,
                format!(
                    "{selector} is not a sub-agent you started; only the parent agent that started it can {action_verb} it."
                ),
            )
            .with_stage("authorization")
            .with_host(host_kind.as_str())
            .with_target(selector)
            .with_next_step(format!(
                "Only the parent agent that spawned this sub-agent can {action_verb} it."
            )));
        }
        if inst.ended_at.is_some() || rel.ended_at.is_some() {
            return Ok((None, archived_all));
        }
        let by_pane = roster.iter().find(|a| a.pane_id == inst.pane_id).cloned();
        match by_pane {
            Some(agent) => Some(agent),
            None => {
                // Single roster miss: NEVER end instance or release reservation without first
                // dropping `store()` and verifying live host state via `adapter.inspect()`.
                drop(store);
                let resolved = verify_absent_child_via_inspect(
                    state,
                    adapter,
                    host_kind,
                    session,
                    sess_id,
                    caller_instance_id,
                    selector,
                    action_verb,
                    inst,
                    allow_hc_transient_live,
                    now,
                    &mut archived_all,
                )?;
                return Ok((resolved, archived_all));
            }
        }
    } else {
        match match_roster_target(&roster, selector, host_kind)? {
            Some(agent) => Some(agent),
            None => {
                // Not on the live host roster: check SQLite for parent-owned ended/vanished child
                // or transiently missing / `hc` `transient_live` child before cross-parent check.
                let owned =
                    store.find_child_instances_for_parent_selector(caller_instance_id, selector)?;
                let live_in_session: Vec<_> = owned
                    .iter()
                    .filter(|c| c.is_live && c.session_id == sess_id)
                    .collect();
                if live_in_session.len() > 1 {
                    return Err(PatmatError::new(
                        ErrorCode::AmbiguousTarget,
                        format!(
                            "Multiple sub-agents match \"{selector}\"; specify full name@pane, pane id, or instance_id."
                        ),
                    )
                    .with_stage("resolution")
                    .with_host(host_kind.as_str())
                    .with_target(selector));
                }
                if let Some(first_live) = live_in_session.first() {
                    let inst_opt = store
                        .get_instance(&first_live.child_instance_id)?
                        .filter(|i| i.ended_at.is_none());
                    drop(store);
                    let Some(inst) = inst_opt else {
                        return Ok((None, archived_all));
                    };
                    let resolved = verify_absent_child_via_inspect(
                        state,
                        adapter,
                        host_kind,
                        session,
                        sess_id,
                        caller_instance_id,
                        selector,
                        action_verb,
                        inst,
                        allow_hc_transient_live,
                        now,
                        &mut archived_all,
                    )?;
                    return Ok((resolved, archived_all));
                } else if !owned.is_empty() {
                    return Ok((None, archived_all));
                } else {
                    // Check unique short label (`tokens.short`) / live name across the parent's
                    // active children absent from `roster` (including `hc` `preserved_panes`).
                    // Drop `store()` strictly before any `adapter.inspect()`!
                    let missing_children: Vec<InstanceRecord> = store
                        .list_active_child_relations_for_parent(caller_instance_id)?
                        .into_iter()
                        .filter(|(rel, inst)| {
                            rel.session_id == sess_id
                                && inst.ended_at.is_none()
                                && !roster.iter().any(|a| a.pane_id == inst.pane_id)
                        })
                        .map(|(_, inst)| inst)
                        .collect();
                    let mut short_matches: Vec<(InstanceRecord, HostAgent, bool)> = Vec::new();
                    if !missing_children.is_empty() {
                        drop(store);
                        for inst in missing_children {
                            let paddr = HostAddress {
                                session: session.clone(),
                                pane_id: inst.pane_id.clone(),
                            };
                            if let Ok(live) =
                                match crate::daemon::dsh::inspect_if_dsh(state, &paddr) {
                                    Some(res) => res,
                                    None => adapter.inspect(&paddr, now),
                                }
                            {
                                let matches_short =
                                    live.raw.pointer("/tokens/short").and_then(Value::as_str)
                                        == Some(selector);
                                let matches_name = live.name.as_deref() == Some(selector);
                                if matches_short || matches_name {
                                    let same_inst =
                                        live_agent_matches_instance(host_kind, &live, &inst);
                                    let is_hc_preserved = host_kind == HostKind::Hc
                                        && !live.listed
                                        && preserved_panes.iter().any(|p| p == &inst.pane_id);
                                    if same_inst || is_hc_preserved {
                                        short_matches.push((inst, live, same_inst));
                                    }
                                }
                            }
                        }
                        store = state.store();
                    }
                    if short_matches.len() > 1 {
                        return Err(PatmatError::new(
                            ErrorCode::AmbiguousTarget,
                            format!(
                                "Multiple sub-agents match short name \"{selector}\"; specify full name, pane id, or instance_id."
                            ),
                        )
                        .with_stage("resolution")
                        .with_host(host_kind.as_str())
                        .with_target(selector));
                    }
                    if let Some((inst, live, same_inst)) = short_matches.into_iter().next() {
                        let Some(fresh_inst) =
                            reverify_owned_live_child(&store, &inst, caller_instance_id, sess_id)?
                        else {
                            return Ok((None, archived_all));
                        };
                        if same_inst {
                            if live.identity_verified && live.incarnation.is_some() {
                                Some(live)
                            } else if let Some(placeholder_inc) = (host_kind == HostKind::Herdr)
                                .then(|| herdr_codex_spawn_terminal_incarnation(&live))
                                .flatten()
                            {
                                let _ = store.restore_live_orphan_reservations_active(
                                    sess_id,
                                    &[fresh_inst.instance_id.as_str()],
                                    now_utc_ms(),
                                );
                                return Ok((
                                    Some(ResolvedLiveChild {
                                        agent: live,
                                        incarnation: placeholder_inc,
                                        record: fresh_inst,
                                    }),
                                    archived_all,
                                ));
                            } else {
                                Some(live)
                            }
                        } else if allow_hc_transient_live {
                            let _ = store.restore_live_orphan_reservations_active(
                                sess_id,
                                &[fresh_inst.instance_id.as_str()],
                                now_utc_ms(),
                            );
                            return Ok((
                                Some(build_hc_transient_resolved_child(fresh_inst, live)),
                                archived_all,
                            ));
                        } else {
                            return Err(hc_transient_steer_unsupported_err(
                                selector,
                                &fresh_inst.pane_id,
                            ));
                        }
                    } else if store.other_parent_owns_child_selector(
                        caller_instance_id,
                        sess_id,
                        selector,
                    )? {
                        return Err(PatmatError::new(
                            ErrorCode::NotParent,
                            format!(
                                "{selector} is not a sub-agent you started; only the parent agent that started it can {action_verb} it."
                            ),
                        )
                        .with_stage("authorization")
                        .with_host(host_kind.as_str())
                        .with_target(selector)
                        .with_next_step(format!(
                            "Only the parent agent that spawned this sub-agent can {action_verb} it."
                        )));
                    } else {
                        return Err(PatmatError::new(
                            ErrorCode::TargetNotFound,
                            format!(
                                "{selector} is not on the roster. Run patmat who to see who is online."
                            ),
                        )
                        .with_stage("resolution")
                        .with_host(host_kind.as_str())
                        .with_target(selector));
                    }
                }
            }
        }
    };

    let Some(target_agent) = target_agent_opt else {
        return Ok((None, archived_all));
    };

    if let Some(child_inc) = target_agent
        .identity_verified
        .then(|| target_agent.incarnation.clone())
        .flatten()
    {
        let (child_rec, mut archived) = store.reconcile_instance_with_archived_turns(
            sess_id,
            &target_agent.pane_id,
            &target_agent.kind,
            &child_inc,
            target_agent.name.as_deref(),
            now,
            random_16,
        )?;
        archived_all.append(&mut archived);
        let _ = store.restore_live_orphan_reservations_active(
            sess_id,
            &[child_rec.instance_id.as_str()],
            now,
        );
        return Ok((
            Some(ResolvedLiveChild {
                agent: target_agent,
                incarnation: child_inc,
                record: child_rec,
            }),
            archived_all,
        ));
    }

    if let Some(placeholder_inc) = (host_kind == HostKind::Herdr)
        .then(|| herdr_codex_spawn_terminal_incarnation(&target_agent))
        .flatten()
    {
        if let Some(inst) = store.get_live_instance_on_pane(sess_id, &target_agent.pane_id)? {
            if inst.kind == "codex"
                && inst.incarnation_kind == placeholder_inc.kind
                && inst.incarnation_value == placeholder_inc.value
                && store
                    .get_active_spawn_relation(&inst.instance_id)?
                    .is_some()
            {
                let _ = store.restore_live_orphan_reservations_active(
                    sess_id,
                    &[inst.instance_id.as_str()],
                    now,
                );
                return Ok((
                    Some(ResolvedLiveChild {
                        agent: target_agent,
                        incarnation: placeholder_inc,
                        record: inst,
                    }),
                    archived_all,
                ));
            }
        }
    }

    Err(PatmatError::new(
        ErrorCode::IdentityUnverified,
        format!(
            "Target {} ({}) lacks verified incarnation evidence (Q11); cannot authorize {action_verb}.",
            selector, target_agent.pane_id
        ),
    )
    .with_stage("identity")
    .with_host(host_kind.as_str())
    .with_target(&target_agent.pane_id))
}

/// Match a live roster agent in Q13 precedence order (`fullname@pane`, exact `pane_id`, exact
/// `full_name`, unique short label). Returns `Ok(None)` when no live agent matches.
fn match_roster_target(
    roster: &[HostAgent],
    target: &str,
    host: HostKind,
) -> Result<Option<HostAgent>, PatmatError> {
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
            return Ok(None);
        };
        if found.name.as_deref() != Some(first) {
            let cur = found.name.as_deref().unwrap_or("(unnamed)");
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("Pane {pane} is now {cur}, not {first}."),
            )
            .with_stage("resolution")
            .with_host(host.as_str())
            .with_target(target));
        }
        return Ok(Some(found.clone()));
    }

    if let Some(by_pane) = roster.iter().find(|a| a.pane_id == target) {
        return Ok(Some(by_pane.clone()));
    }

    let by_name: Vec<&HostAgent> = roster
        .iter()
        .filter(|a| a.name.as_deref() == Some(target))
        .collect();
    if by_name.len() == 1 {
        return Ok(Some(by_name[0].clone()));
    }
    if by_name.len() > 1 {
        let cands = format_candidates(&by_name);
        return Err(PatmatError::new(
            ErrorCode::AmbiguousTarget,
            format!(
                "multiple agents are named {target} ({cands}); use fullname@pane, pane id, or instance_id"
            ),
        )
        .with_stage("resolution")
        .with_host(host.as_str())
        .with_target(target));
    }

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
        return Ok(Some(by_short[0].clone()));
    }
    if by_short.len() > 1 {
        let cands = format_candidates(&by_short);
        return Err(PatmatError::new(
            ErrorCode::AmbiguousTarget,
            format!(
                "multiple agents have --name {target} ({cands}); use a full name, pane id, or instance_id"
            ),
        )
        .with_stage("resolution")
        .with_host(host.as_str())
        .with_target(target));
    }

    Ok(None)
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

/// Shared live child incarnation matcher (handles both standard incarnations and pre-turn-1
/// `herdr:spawn_terminal` -> `herdr:codex` in-place upgrade).
pub(crate) fn live_child_incarnation_matches(
    host_kind: HostKind,
    live_child: &HostAgent,
    expected_kind: &str,
    child_incarnation: &Incarnation,
    child_inst_live: &InstanceRecord,
) -> bool {
    if !live_child.listed || live_child.kind != expected_kind {
        return false;
    }
    if host_kind == HostKind::Herdr && child_incarnation.source == HERDR_SPAWN_TERMINAL_SOURCE {
        if child_inst_live.incarnation_kind == HERDR_SPAWN_TERMINAL_KIND {
            let still_same_spawn_terminal = herdr_codex_spawn_terminal_incarnation(live_child)
                .is_some_and(|p| {
                    p.kind == child_inst_live.incarnation_kind
                        && p.value == child_inst_live.incarnation_value
                });
            let upgraded_first_session = live_child.identity_verified
                && live_child.incarnation.as_ref().is_some_and(|inc| {
                    inc.kind == "host_session"
                        && inc.source == "herdr:codex"
                        && inc
                            .value
                            .strip_prefix(&format!("v1:{}:", child_inst_live.incarnation_value))
                            .is_some_and(|uuid| !uuid.is_empty())
                });
            still_same_spawn_terminal || upgraded_first_session
        } else {
            live_child.identity_verified
                && live_child.incarnation.as_ref().is_some_and(|inc| {
                    inc.kind == child_inst_live.incarnation_kind
                        && inc.value == child_inst_live.incarnation_value
                        && inc.source == "herdr:codex"
                })
        }
    } else {
        live_child.identity_verified
            && live_child.incarnation.as_ref().is_some_and(|inc| {
                inc.kind == child_incarnation.kind && inc.value == child_incarnation.value
            })
            && child_inst_live.incarnation_kind == child_incarnation.kind
            && child_inst_live.incarnation_value == child_incarnation.value
    }
}

pub fn handle_steer(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                "Management clients cannot steer sub-agents directly; only the parent agent that spawned the sub-agent may steer it.",
            )
            .with_stage("auth")
            .with_next_step("Run `patmat steer` from the parent agent session inside herdr or the Herdr app."),
        ));
    }

    let parsed: OrdinaryParams<SteerArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid steer parameters: {e}"),
        )
    })?;

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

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
                    "steer requires a client-generated operation_id",
                )
                .with_stage("admission"),
            )
        })?
        .to_string();
    if !is_id(IdKind::Operation, &operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {operation_id}"),
            )
            .with_stage("admission"),
        ));
    }

    let target_input = parsed.args.child.trim();
    if target_input.is_empty() || target_input.starts_with('-') || target_input.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid child target: {target_input}"),
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }
    if parsed.args.turn.is_some_and(|t| t <= 0) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "--turn must be >= 1")
                .with_stage("validation")
                .with_host(host_kind.as_str()),
        ));
    }

    let normalized_body =
        normalize_body(&parsed.args.body).map_err(|e| RpcError::application(&e))?;

    // 1. Verify caller identity against live host (or daemon-held `dsh`) state (NO SQLite lock held).
    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);
    let caller = match crate::daemon::dsh::identify_caller_if_dsh(
        state,
        &parsed.caller,
        peer.pid,
        client_kind,
    ) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;
    let (Some(caller_pane), Some(mut caller_agent)) =
        (caller.pane_id.clone(), caller.agent.clone())
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "Cannot verify caller agent identity; steer requires a live verified agent caller.",
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let Some(caller_incarnation) = caller_agent
        .identity_verified
        .then(|| caller_agent.incarnation.clone())
        .flatten()
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "Caller agent at {caller_pane} lacks verified incarnation evidence (Q11); cannot authorize steer."
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&caller_pane),
        ));
    };

    // 2. Reconcile caller session/instance and check idempotent operation_id replay.
    let (sess_rec, caller_rec) = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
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
        (sess_rec, caller_rec)
    };

    let canonical_args = json!({
        "host": host_kind.as_str(),
        "session_id": sess_rec.session_id,
        "caller_instance_id": caller_rec.instance_id,
        "child": target_input,
        "turn": parsed.args.turn,
        "body": normalized_body,
    });
    let canonical_bytes = serde_json::to_vec(&canonical_args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    {
        let store = state.store();
        if let Some(OperationReservation::Replay {
            state: op_state,
            outcome_json,
            ..
        }) = store
            .check_operation_replay(
                &operation_id,
                &caller_rec.instance_id,
                "steer",
                &canonical_bytes,
            )
            .map_err(|e| RpcError::application(&e))?
        {
            return replay_steer_outcome(
                &operation_id,
                &op_state,
                outcome_json.as_deref(),
                host_kind,
            );
        }
    }

    // 3. Project verified Codex thread claim under caller lock, then drop caller lock strictly
    //    before resolving child or acquiring `child_rec.instance_id` lock (no nested instance locks).
    {
        let caller_lock = state.instance_locks.lock_for(&caller_rec.instance_id);
        let _caller_guard = caller_lock.lock().unwrap_or_else(|e| e.into_inner());
        let prev_name = caller_agent.name.clone();
        let (cfg, _) = load_patmat_config_or_warn(&state.paths);
        caller_agent = project_codex_caller_identity_with_rule(
            adapter,
            host_kind,
            &caller.session,
            &caller_pane,
            caller_agent,
            &caller_incarnation,
            &parsed.caller,
            now,
            cfg.naming.default_full_name,
        )
        .map_err(|e| RpcError::application(&e))?;
        if caller_agent.name != prev_name {
            let mut store = state.store();
            store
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
        }
    }

    // 4. Resolve live target child under short session lock; wake any archived waiters on exit.
    let (resolved_opt, archived_reconcile) = resolve_live_child_for_parent(
        state,
        adapter,
        host_kind,
        &caller.session,
        &sess_rec.session_id,
        &caller_rec.instance_id,
        target_input,
        "steer",
        false,
        now,
    )
    .map_err(|e| RpcError::application(&e))?;
    for ask_id in archived_reconcile {
        state.waiters.notify_ask(&ask_id);
    }

    let Some(resolved) = resolved_opt else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::TargetGone,
                format!("sub-agent {target_input} is no longer live; cannot steer."),
            )
            .with_stage("steer")
            .with_host(host_kind.as_str())
            .with_target(target_input),
        ));
    };
    let target_agent = resolved.agent;
    let child_incarnation = resolved.incarnation;
    let child_rec = resolved.record;

    // 5. Acquire SINGLE `child_rec.instance_id` lock (unified with `ask`/`reply`/`stop`/`dismiss`).
    //    NEVER hold SQLite lock across host calls.
    let target_lock = state.instance_locks.lock_for(&child_rec.instance_id);
    let mut target_guard = Some(target_lock.lock().unwrap_or_else(|e| e.into_inner()));

    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                &operation_id,
                &caller_rec.instance_id,
                "steer",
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
        return replay_steer_outcome(&operation_id, &op_state, outcome_json.as_deref(), host_kind);
    }

    let fail_op =
        |err: PatmatError| -> RpcError { finish_steer_op_err(state, &operation_id, "failed", err) };

    // 6. Verify authoritative parent-child ownership, live child row, and open steerable turn
    //    (`active` or `awaiting_reply`, never `stopping` or `closed`).
    let (child_inst_live, turn_rec, ask_rec) = {
        let store = state.store();
        let turn_res = store.verify_steer_target_turn(
            &child_rec.instance_id,
            &caller_rec.instance_id,
            target_input,
            parsed.args.turn,
        );
        match turn_res {
            Ok(turn_rec) => {
                let child_inst = store.get_instance(&child_rec.instance_id);
                let ask = store.get_ask_record(&turn_rec.ask_id);
                drop(store);
                let child_inst = child_inst
                    .map_err(fail_op)?
                    .filter(|i| i.ended_at.is_none())
                    .ok_or_else(|| {
                        fail_op(
                            PatmatError::new(
                                ErrorCode::TargetGone,
                                format!("sub-agent {target_input} has ended; cannot steer."),
                            )
                            .with_stage("steer")
                            .with_host(host_kind.as_str())
                            .with_target(target_input),
                        )
                    })?;
                let ask_rec = ask.map_err(fail_op)?.ok_or_else(|| {
                    fail_op(
                        PatmatError::new(
                            ErrorCode::UnknownId,
                            format!(
                                "ask {} for turn {} was not found.",
                                turn_rec.ask_id, turn_rec.turn
                            ),
                        )
                        .with_stage("request")
                        .with_host(host_kind.as_str())
                        .with_request_id(&turn_rec.ask_id),
                    )
                })?;
                if ask_rec.reply.is_some() {
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::OperationConflict,
                            format!(
                                "sub-agent {target_input} turn {} (ask {}) already received a final reply.",
                                turn_rec.turn, turn_rec.ask_id
                            ),
                        )
                        .with_stage("state")
                        .with_host(host_kind.as_str())
                        .with_target(target_input)
                        .with_request_id(&turn_rec.ask_id)
                        .with_next_step(format!(
                            "Start a new turn with `patmat ask {target_input}`."
                        )),
                    ));
                }
                (child_inst, turn_rec, ask_rec)
            }
            Err(err) => {
                let replaced = if err.code == ErrorCode::NotParent {
                    store
                        .has_replaced_child_on_pane(
                            &sess_rec.session_id,
                            &target_agent.pane_id,
                            &caller_rec.instance_id,
                            &child_rec.instance_id,
                        )
                        .unwrap_or(false)
                } else {
                    false
                };
                drop(store);
                if replaced {
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::StaleInstance,
                            format!(
                                "{target_input} at {} is a replacement instance and not the sub-agent you started.",
                                target_agent.pane_id
                            ),
                        )
                        .with_stage("authorization")
                        .with_host(host_kind.as_str())
                        .with_target(target_input),
                    ));
                }
                return Err(fail_op(err.with_host(host_kind.as_str())));
            }
        }
    };

    // 7. Render steer envelope BEFORE host I/O (enforces 98,304B ceiling and anti-spoofing).
    let home = std::env::var("HOME").ok();
    let caller_addr = caller_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&caller_pane)
        .to_string();
    let caller_cwd = caller_agent
        .raw
        .get("cwd")
        .and_then(Value::as_str)
        .or(parsed.caller.cwd.as_deref());
    let from_desc = format_sender_desc(
        &caller_agent.kind,
        caller_cwd,
        home.as_deref(),
        &caller_pane,
    )
    .map_err(|e| fail_op(e.with_host(host_kind.as_str())))?;
    let rendered = render_steer_envelope(
        &turn_rec.ask_id,
        turn_rec.turn,
        &caller_addr,
        &from_desc,
        &ask_rec.subject,
        &normalized_body,
    )
    .map_err(|e| fail_op(e.with_host(host_kind.as_str())))?;

    // 8. Re-inspect live child immediately before host steer (NO SQLite lock held).
    let child_addr = HostAddress {
        session: caller.session.clone(),
        pane_id: target_agent.pane_id.clone(),
    };
    let live_child = match match crate::daemon::dsh::inspect_if_dsh(state, &child_addr) {
        Some(res) => res,
        None => adapter.inspect(&child_addr, now_utc_ms()),
    } {
        Ok(a) => a,
        Err(e) if e.code == ErrorCode::TargetNotFound => {
            let end_now = now_utc_ms();
            let archived = {
                let mut store = state.store();
                store
                    .end_instance_archive_turns_and_release_reservation(
                        &child_rec.instance_id,
                        end_now,
                    )
                    .unwrap_or_default()
            };
            state
                .prompts
                .observe_unblocked(&child_rec.instance_id, end_now);
            for id in archived {
                state.waiters.notify_ask(&id);
            }
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("{target_input} ({}) is already gone.", target_agent.pane_id),
                )
                .with_stage("steer")
                .with_host(host_kind.as_str())
                .with_target(&target_agent.pane_id)
                .with_request_id(&turn_rec.ask_id),
            ));
        }
        Err(e) => {
            let safe_err = sanitize_host_error_for_steer_persistence(
                &e,
                host_kind,
                "inspection",
                &target_agent.pane_id,
                &turn_rec.ask_id,
                &operation_id,
            );
            return Err(fail_op(safe_err));
        }
    };

    if !live_child_incarnation_matches(
        host_kind,
        &live_child,
        &target_agent.kind,
        &child_incarnation,
        &child_inst_live,
    ) {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{target_input} ({}) changed incarnation or is no longer a verified live agent; steer refused.",
                    target_agent.pane_id
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_agent.pane_id)
            .with_request_id(&turn_rec.ask_id),
        ));
    }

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

    let child_display = live_child
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|n| format!("{n}@{}", live_child.pane_id))
        .unwrap_or_else(|| live_child.pane_id.clone());
    let child_verified = VerifiedInstance {
        instance_id: child_rec.instance_id.clone(),
        session: caller.session.clone(),
        pane_id: target_agent.pane_id.clone(),
        kind: target_agent.kind.clone(),
        incarnation: child_incarnation,
    };
    let seq_before = live_child
        .raw
        .get("state_change_seq")
        .or_else(|| live_child.raw.get("turn"))
        .and_then(Value::as_i64);
    let envelope = Envelope {
        marker: rendered.marker,
        text: rendered.text,
        seq_before,
        target_label: child_display.clone(),
    };

    // 9. Deliver supplementary steer ONCE via ACP (for `dsh`, dropping `target_guard` first so
    //    nested MCP `reply` never deadlocks!) or host adapter (NO SQLite lock held, zero auto-retry).
    let dropped_for_dsh = crate::daemon::dsh::is_dsh_target(state, &child_verified);
    if dropped_for_dsh {
        drop(target_guard.take());
    }
    let steer_ev = crate::daemon::dsh::steer_or_host(
        state,
        adapter,
        &child_verified,
        &envelope,
        &live_child.status,
    )
    .map_err(|err| {
        let safe_err = sanitize_host_error_for_steer_persistence(
            &err,
            host_kind,
            "steer",
            &child_display,
            &turn_rec.ask_id,
            &operation_id,
        );
        let op_state = if safe_err.code == ErrorCode::DeliveryUnknown
            || safe_err.code == ErrorCode::OperationUnknown
        {
            "unknown"
        } else {
            "failed"
        };
        finish_steer_op_err(state, &operation_id, op_state, safe_err)
    })?;
    if dropped_for_dsh {
        target_guard = Some(target_lock.lock().unwrap_or_else(|e| e.into_inner()));
    }
    let _ = &target_guard;

    // 10. Invalidate any RAM-only `prompt_id` on supplementary steer delivery (MF-1), transition
    //     `awaiting_reply -> active` when injected/queued, and immediately synchronize compact
    //     progress projection under our already-held `_target_guard` (MF-2, zero `store()` held
    //     across host I/O).
    let mut final_turn_state = turn_rec.state;
    if matches!(
        steer_ev.status,
        SteerStatus::Injected | SteerStatus::Queued | SteerStatus::Unknown
    ) {
        state
            .prompts
            .observe_unblocked(&child_rec.instance_id, now_utc_ms());
    }
    if matches!(steer_ev.status, SteerStatus::Injected | SteerStatus::Queued) {
        let sync_now = now_utc_ms();
        if turn_rec.state == ManagedTurnState::AwaitingReply {
            let mut store = state.store();
            if store
                .mark_turn_active(&turn_rec.ask_id, sync_now)
                .unwrap_or(false)
            {
                final_turn_state = ManagedTurnState::Active;
            }
        }
        let proj_status = if steer_ev.status == SteerStatus::Injected {
            "working"
        } else {
            live_child.status.as_str()
        };
        let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
            state,
            adapter,
            &caller.session,
            &child_rec.instance_id,
            &target_agent.pane_id,
            proj_status,
            None,
            None,
            None,
            sync_now,
        );
    }

    // X4 zero-persistence boundary: NEVER embed raw/unredacted host error strings (`steer_ev.detail`)
    // into `operations.outcome_json` or persisted error summaries. Use ONLY controlled error codes
    // and fixed deterministic summaries.
    let controlled_host_code = controlled_steer_host_code(steer_ev.host_code.as_deref());
    let (controlled_message, controlled_err_detail) = controlled_steer_summary(
        steer_ev.status,
        host_kind,
        controlled_host_code,
        &child_display,
        turn_rec.turn,
        &turn_rec.ask_id,
    );

    let structured_error = match steer_ev.status {
        SteerStatus::Injected | SteerStatus::Queued => None,
        SteerStatus::Unsupported => Some(
            PatmatError::new(
                ErrorCode::HostUnsupported,
                controlled_err_detail.unwrap_or_else(|| {
                    format!(
                        "{} does not support steering {} in its current state.",
                        host_kind.as_str(),
                        child_display
                    )
                }),
            )
            .with_stage("steer")
            .with_host(host_kind.as_str())
            .with_target(&child_display)
            .with_request_id(&turn_rec.ask_id)
            .with_operation_id(&operation_id)
            .with_recovery(ErrorRecovery::Terminal)
            .with_retry_safe(false)
            .with_next_step(format!(
                "Wait for {target_input} to reach awaiting_reply, or run `patmat stop {target_input} --turn {}` before starting a new turn with `patmat ask {target_input}`.",
                turn_rec.turn
            ))
            .normalized(),
        ),
        SteerStatus::Unknown => Some(
            PatmatError::new(
                ErrorCode::DeliveryUnknown,
                controlled_err_detail.unwrap_or_else(|| {
                    format!(
                        "Steer delivery to {} could not be confirmed; no automatic retry was performed.",
                        child_display
                    )
                }),
            )
            .with_stage("steer")
            .with_host(host_kind.as_str())
            .with_target(&child_display)
            .with_request_id(&turn_rec.ask_id)
            .with_operation_id(&operation_id)
            .with_delivery(DeliveryCertainty::Unknown)
            .with_recovery(ErrorRecovery::Waitable)
            .with_retry_safe(false)
            .with_next_step(format!(
                "Check {target_input} or run `patmat result {} --wait 60` before deciding whether to resend or run `patmat stop {target_input} --turn {}`.",
                turn_rec.ask_id, turn_rec.turn
            ))
            .normalized(),
        ),
    };

    let result = SteerResult {
        operation_id: operation_id.clone(),
        ask_id: turn_rec.ask_id.clone(),
        turn: turn_rec.turn,
        turn_state: final_turn_state,
        steer_status: steer_ev.status,
        host: host_kind,
        session_id: sess_rec.session_id,
        parent_instance_id: caller_rec.instance_id,
        child_instance_id: child_rec.instance_id,
        child_address: child_display,
        pane_id: target_agent.pane_id,
        message: controlled_message,
        warnings: Vec::new(),
        error: structured_error,
    };

    let op_state = if result.steer_status == SteerStatus::Unknown {
        "unknown"
    } else {
        "completed"
    };
    if let Ok(res_json) = serde_json::to_string(&result) {
        let mut store = state.store();
        let _ = store.finish_operation(
            &operation_id,
            op_state,
            Some(&result.ask_id),
            Some(&res_json),
            now_utc_ms(),
        );
    }

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn controlled_steer_host_code(raw: Option<&str>) -> Option<&'static str> {
    match raw {
        Some("working_steer_unsupported") => Some("working_steer_unsupported"),
        Some("unsupported") => Some("unsupported"),
        Some("unimplemented") => Some("unimplemented"),
        Some("unknown_command") => Some("unknown_command"),
        Some("steer_unsupported") => Some("steer_unsupported"),
        Some("not_supported") => Some("not_supported"),
        Some("status_mismatch") => Some("status_mismatch"),
        Some("unreported") => Some("unreported"),
        Some("agent_prompt_stalled") => Some("agent_prompt_stalled"),
        Some("timeout") => Some("timeout"),
        Some("transport_lost") => Some("transport_lost"),
        Some("malformed_receipt") => Some("malformed_receipt"),
        Some("missing_receipt") => Some("missing_receipt"),
        Some("started_false") => Some("started_false"),
        Some("started_null") => Some("started_null"),
        _ => None,
    }
}

fn controlled_steer_summary(
    status: SteerStatus,
    host_kind: HostKind,
    host_code: Option<&'static str>,
    child_display: &str,
    turn: i64,
    ask_id: &str,
) -> (String, Option<String>) {
    let code_suffix = host_code.map(|c| format!(" ({c})")).unwrap_or_default();
    match status {
        SteerStatus::Injected => (
            format!("Steered {child_display} [turn {turn}, ask {ask_id}, status=injected]."),
            None,
        ),
        SteerStatus::Queued => (
            format!("Steered {child_display} [turn {turn}, ask {ask_id}, status=queued]."),
            None,
        ),
        SteerStatus::Unsupported => {
            let detail = format!(
                "{} does not support steering {child_display} in its current state{code_suffix}.",
                host_kind.as_str()
            );
            let msg = format!(
                "Steer unsupported for {child_display} [turn {turn}, ask {ask_id}, status=unsupported]{code_suffix}."
            );
            (msg, Some(detail))
        }
        SteerStatus::Unknown => {
            let detail = format!(
                "Steer delivery to {child_display} could not be confirmed{code_suffix}; no automatic retry was performed."
            );
            let msg = format!(
                "Steer outcome unknown for {child_display} [turn {turn}, ask {ask_id}, status=unknown]{code_suffix}."
            );
            (msg, Some(detail))
        }
    }
}

/// Strip raw/unredacted host error messages before persisting `operations.outcome_json`,
/// preserving ONLY controlled error codes, delivery certainty, recovery/retry flags, and fixed
/// deterministic summaries (X4 zero-persistence boundary).
fn sanitize_host_error_for_steer_persistence(
    err: &PatmatError,
    host_kind: HostKind,
    stage: &'static str,
    target: &str,
    ask_id: &str,
    operation_id: &str,
) -> PatmatError {
    let fixed_message = match err.code {
        ErrorCode::Blocked => format!(
            "{target} is stopped at a confirmation or question prompt (blocked); steer was not delivered on {}.",
            host_kind.as_str()
        ),
        ErrorCode::HostUnsupported => format!(
            "Host {} does not support this steer request (code={}).",
            host_kind.as_str(),
            err.code.as_str()
        ),
        ErrorCode::HostUnavailable => format!(
            "Host {} was unavailable during {stage} (code={}).",
            host_kind.as_str(),
            err.code.as_str()
        ),
        ErrorCode::DeliveryUnknown | ErrorCode::OperationUnknown => format!(
            "Steer outcome on {} is unknown (code={}); no automatic retry was performed.",
            host_kind.as_str(),
            err.code.as_str()
        ),
        ErrorCode::DeliveryFailed => format!(
            "Steer delivery to {target} failed on {} (code={}).",
            host_kind.as_str(),
            err.code.as_str()
        ),
        ErrorCode::Busy => format!(
            "{target} is currently busy on {}; steer was not delivered (code={}).",
            host_kind.as_str(),
            err.code.as_str()
        ),
        _ => format!(
            "Steer {stage} failed on {} (code={}).",
            host_kind.as_str(),
            err.code.as_str()
        ),
    };
    let mut clean = PatmatError::new(err.code, fixed_message)
        .with_stage(stage)
        .with_host(host_kind.as_str())
        .with_target(target)
        .with_request_id(ask_id)
        .with_operation_id(operation_id)
        .with_recovery(err.recovery)
        .with_retry_safe(err.retry_safe);
    if let Some(delivery) = err.delivery {
        clean = clean.with_delivery(delivery);
    }
    clean.normalized()
}

fn finish_steer_op_err(
    state: &DaemonState,
    operation_id: &str,
    op_state: &str,
    mut err: PatmatError,
) -> RpcError {
    let err_json = Some(err.to_persisted_json().to_string());
    let finish_res = {
        let mut store = state.store();
        store.finish_operation(
            operation_id,
            op_state,
            None,
            err_json.as_deref(),
            now_utc_ms(),
        )
    };
    if let Err(persist_err) = finish_res {
        err = err.with_operation_id(operation_id);
        err.message = format!(
            "{} (additionally, failed to persist steer operation {operation_id} state '{op_state}': {})",
            err.message, persist_err.message
        );
    }
    RpcError::application(&err)
}

fn replay_steer_outcome(
    operation_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
    host_kind: HostKind,
) -> Result<Value, RpcError> {
    if matches!(op_state, "completed" | "unknown") {
        if let Some(raw) = outcome_json {
            if let Ok(res) = serde_json::from_str::<SteerResult>(raw) {
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
        }
    }
    if op_state == "failed" {
        if let Some(raw) = outcome_json {
            if let Ok(err) = serde_json::from_str::<PatmatError>(raw) {
                return Err(RpcError::application(&err));
            }
        }
    }
    Err(RpcError::application(
        &PatmatError::new(
            ErrorCode::OperationUnknown,
            format!(
                "steer operation {operation_id} is already in state '{op_state}'; inspect the sub-agent before retrying."
            ),
        )
        .with_stage("admission")
        .with_host(host_kind.as_str())
        .with_operation_id(operation_id),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_child_incarnation_matches_ignores_source_label_for_store_reconstructed_incarnation() {
        let inst = InstanceRecord {
            instance_id: "inst-hc-1".into(),
            session_id: "sess-hc-1".into(),
            pane_id: "t2".into(),
            kind: "codex".into(),
            incarnation_kind: "process".into(),
            incarnation_value: "12345:999999".into(),
            current_name: Some("api-hc".into()),
            first_seen_at: 1,
            last_seen_at: 1,
            ended_at: None,
        };
        let store_inc = Incarnation {
            kind: inst.incarnation_kind.clone(),
            value: inst.incarnation_value.clone(),
            source: "store".into(),
        };
        let live_agent = HostAgent {
            pane_id: "t2".into(),
            name: Some("api-hc".into()),
            kind: "codex".into(),
            status: "idle".into(),
            incarnation: Some(Incarnation {
                kind: "process".into(),
                value: "12345:999999".into(),
                source: "hc:foreground_pid".into(),
            }),
            listed: true,
            identity_verified: true,
            delivery_eligible: true,
            raw: Value::Null,
        };
        assert!(
            live_child_incarnation_matches(HostKind::Hc, &live_agent, "codex", &store_inc, &inst),
            "identical (kind, value) must match across 'store' vs 'hc:foreground_pid' source labels"
        );

        let mut wrong_val = live_agent.clone();
        wrong_val.incarnation = Some(Incarnation {
            kind: "process".into(),
            value: "12345:888888".into(),
            source: "hc:foreground_pid".into(),
        });
        assert!(!live_child_incarnation_matches(
            HostKind::Hc,
            &wrong_val,
            "codex",
            &store_inc,
            &inst
        ));

        let mut wrong_kind = live_agent;
        wrong_kind.incarnation = Some(Incarnation {
            kind: "terminal".into(),
            value: "12345:999999".into(),
            source: "hc:terminal_pid_created".into(),
        });
        assert!(!live_child_incarnation_matches(
            HostKind::Hc,
            &wrong_kind,
            "codex",
            &store_inc,
            &inst
        ));
    }
}
