//! `who` IPC handler (Issue #6; rulings Q11, Q12, Q13, and board #25).
//!
//! Performs full Q12 caller verification on EVERY `who` request (including `who --json`), scopes
//! the roster strictly to the caller's verified workspace session, reconciles session/instance
//! records in SQLite without holding a DB transaction across host calls, and preserves the exact
//! baseline host-normalized agent objects.

use std::collections::HashMap;
use std::sync::Arc;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::HostKind;
use patmat_core::roster::{RosterAgentMeta, RosterScope, RosterSearchContext, search_roster};
use patmat_host::herdr::{HERDR_SPAWN_TERMINAL_KIND, herdr_codex_spawn_terminal_incarnation};
use patmat_host::process::{is_process_descendant, process_start_time_and_ppid};
use patmat_host::{HostAgent, TransientLiveAgent};
use patmat_proto::{
    ClientKind, OrdinaryParams, ProgressProjectionInfo, RpcError, SessionSummary,
    SpawnCapacitySummary, SpawnReservationSummary, WhoArgs, WhoCandidateSummary, WhoMatch,
    WhoNoMatchInfo, WhoResult, rpc_code,
};
use patmat_store::{
    InstanceReconcileStatus, InstanceRecord, LongTermCardKey, Store, TerminatedQueueOutcome,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::card::{
    RosterRestoreCandidate, apply_long_term_cards_for_roster, effective_current_name,
    has_patmat_card, has_stale_ephemeral_card_fields, load_patmat_config_or_warn,
};
use crate::daemon::handlers::peek::{
    apply_projection_tokens_to_raw, has_any_progress_tokens, scrub_stale_progress_with_lock,
    sync_subagent_progress_with_lock,
};
use crate::daemon::handlers::reservations::{to_capacity_summary, to_reservation_summary};
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

/// Return pane IDs of currently live SQLite instances in `session_id` that lack a verified
/// incarnation in `agents` ONLY because either:
/// 1. On `herdr`, the pane holds a pre-turn-1 spawned `codex` placeholder (`host_terminal` /
///    `term_X`) AND the live roster still lists that same `pane_id` with `kind == "codex"`,
///    `agent_session` absent or JSON `null`, and matching `raw.terminal_id == term_X`; or
/// 2. On `hc`, the verified original agent process is transiently invisible (e.g. temporarily
///    running a foreground shell command).
///
/// Confirmed exits, kind changes, malformed `agent_session`, terminal replacements (`term_Y != term_X`),
/// dead original PIDs, or foreground shells no longer descending from the original agent PID are
/// NEVER returned here so `mark_missing_instances_ended` marks them ended immediately.
pub(crate) fn collect_preserved_live_panes(
    store: &Store,
    host: HostKind,
    session_id: &str,
    agents: &[HostAgent],
    transient_live: &[TransientLiveAgent],
) -> Result<Vec<String>, PatmatError> {
    let has_pre_turn_herdr_codex = host == HostKind::Herdr
        && agents
            .iter()
            .any(|a| herdr_codex_spawn_terminal_incarnation(a).is_some());
    if transient_live.is_empty() && !has_pre_turn_herdr_codex {
        return Ok(Vec::new());
    }

    let mut stmt = store
        .connection()
        .prepare(
            "SELECT pane_id, kind, incarnation_kind, incarnation_value
             FROM instances
             WHERE session_id = ?1 AND ended_at IS NULL",
        )
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!("prepare active instances query for transient live preservation: {e}"),
            )
            .with_stage("store")
        })?;
    let rows = stmt
        .query_map([session_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!("query active instances for transient live preservation: {e}"),
            )
            .with_stage("store")
        })?;

    let mut preserved = Vec::new();
    for row_res in rows {
        let (pane_id, inst_kind, inc_kind, inc_val) = row_res.map_err(|e| {
            PatmatError::new(
                ErrorCode::StoreFailure,
                format!("decode active instance row for transient live preservation: {e}"),
            )
            .with_stage("store")
        })?;
        if agents
            .iter()
            .any(|a| a.pane_id == pane_id && a.incarnation.is_some())
        {
            continue;
        }
        if host == HostKind::Herdr
            && inst_kind == "codex"
            && inc_kind == HERDR_SPAWN_TERMINAL_KIND
            && !inc_val.is_empty()
        {
            if let Some(live_agent) = agents.iter().find(|a| a.pane_id == pane_id) {
                if herdr_codex_spawn_terminal_incarnation(live_agent)
                    .is_some_and(|p| p.kind == inc_kind && p.value == inc_val)
                {
                    preserved.push(pane_id);
                }
            }
            continue;
        }
        if agents.iter().any(|a| a.pane_id == pane_id) {
            continue;
        }
        let Some(transient) = transient_live.iter().find(|t| t.pane_id == pane_id) else {
            continue;
        };

        if let Some(t_inc) = &transient.incarnation {
            let kind_matches = transient.kind.as_deref().is_none_or(|k| k == inst_kind);
            if kind_matches && t_inc.kind == inc_kind && t_inc.value == inc_val {
                preserved.push(pane_id);
            }
            continue;
        }

        if let Some(fg_pid) = transient.foreground_pid {
            if inc_kind == "process" {
                if let Some((pid_str, start_str)) = inc_val.split_once(':') {
                    if let (Ok(agent_pid), Ok(expected_start_us)) =
                        (pid_str.parse::<i32>(), start_str.parse::<u64>())
                    {
                        let still_alive = agent_pid > 0
                            && matches!(
                                process_start_time_and_ppid(agent_pid),
                                Some((live_start_us, _)) if live_start_us == expected_start_us
                            );
                        if still_alive && is_process_descendant(fg_pid as i32, agent_pid) {
                            preserved.push(pane_id);
                        }
                    }
                }
            }
        }
    }

    Ok(preserved)
}

pub fn handle_who(
    state: &Arc<DaemonState>,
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

    // Validate query terms before touching host or store.
    let mut normalized_query = Vec::with_capacity(parsed.args.query.len());
    for raw in &parsed.args.query {
        if raw.contains('\0') {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "who query term must not contain NUL bytes",
                )
                .with_stage("input"),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "who query terms must be non-empty",
                )
                .with_stage("input"),
            ));
        }
        for token in trimmed.split_whitespace() {
            normalized_query.push(token.to_string());
        }
    }
    let scope = parsed.args.scope;
    let orphans_only = parsed.args.orphans;
    let has_filters = !normalized_query.is_empty() || scope != RosterScope::All;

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
    let (
        mut agents,
        meta_by_pane,
        bound_child_ids,
        caller_instance_id,
        caller_is_sub_agent,
        restore_warnings,
        capacity_summary,
        orphan_reservations,
    ) = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

        let snapshot = adapter
            .roster_snapshot(&caller.session, now)
            .map_err(|e| RpcError::application(&e))?;
        let mut agents = dsh::augment_roster(state, &caller.session, snapshot.agents);

        let mut inst_by_pane: HashMap<String, InstanceRecord> = HashMap::new();
        let mut status_by_pane: HashMap<String, InstanceReconcileStatus> = HashMap::new();
        let mut active_relations = Vec::new();
        let mut unreleased_reservations = Vec::new();
        let mut parent_pane_by_inst: HashMap<String, String> = HashMap::new();
        let mut restore_candidates: Vec<RosterRestoreCandidate> = Vec::new();
        let mut sess_id_opt: Option<String> = None;
        let mut terminated_outcome = TerminatedQueueOutcome::default();
        let mut unblocked_inst_ids: Vec<String> = Vec::new();

        let store_res: Result<(), RpcError> = (|| {
            let mut store = state.store();
            let sess_rec_opt = match store.upsert_workspace_session(
                caller.session.host,
                &caller.session.session_name,
                &caller.session.endpoint,
                &caller.session.host_generation,
                now,
                random_16,
            ) {
                Ok(rec) => Some(rec),
                Err(e) if has_filters => return Err(RpcError::application(&e)),
                Err(_) => None,
            };
            if let Some(sess_rec) = sess_rec_opt {
                sess_id_opt = Some(sess_rec.session_id.clone());
                let preserved_panes = collect_preserved_live_panes(
                    &store,
                    caller.session.host,
                    &sess_rec.session_id,
                    &agents,
                    &snapshot.transient_live,
                )
                .map_err(|e| RpcError::application(&e))?;
                let mut live_panes: Vec<&str> = agents
                    .iter()
                    .filter(|a| a.incarnation.is_some())
                    .map(|a| a.pane_id.as_str())
                    .collect();
                for p in &preserved_panes {
                    if !live_panes.contains(&p.as_str()) {
                        live_panes.push(p.as_str());
                    }
                }
                if let Some((caller_pane, _, _)) = transient_shell_caller {
                    if !live_panes.contains(&caller_pane) {
                        live_panes.push(caller_pane);
                    }
                }
                match store.mark_missing_instances_ended_and_archive_turns_detailed(
                    &sess_rec.session_id,
                    &live_panes,
                    now,
                ) {
                    Ok((_, outcome)) => terminated_outcome.merge(outcome),
                    Err(e) => {
                        if has_filters {
                            return Err(RpcError::application(&e));
                        }
                    }
                }
                // Phase 2 #31: transition active reservations whose child disappeared from roster to
                // `orphan` (keeping quota occupied without auto-killing or prematurely releasing).
                let _ = store.mark_missing_active_reservations_orphan(
                    &sess_rec.session_id,
                    &live_panes,
                    now,
                );
                for a in &agents {
                    if let Some(inc) = &a.incarnation {
                        match store.reconcile_instance_full_detailed(
                            &sess_rec.session_id,
                            &a.pane_id,
                            &a.kind,
                            inc,
                            a.name.as_deref(),
                            now,
                            random_16,
                        ) {
                            Ok((rec, status, rep_outcome)) => {
                                terminated_outcome.merge(rep_outcome);
                                inst_by_pane.insert(a.pane_id.clone(), rec);
                                status_by_pane.insert(a.pane_id.clone(), status);
                            }
                            Err(e) if has_filters => return Err(RpcError::application(&e)),
                            Err(_) => {}
                        }
                    } else if caller.session.host == HostKind::Herdr {
                        // Pre-turn-1 spawned `codex` child (`host_terminal` / `agent_session: null`):
                        // bind it to its existing authoritative SQLite instance so `--mine`, `--peers`,
                        // and sub-agent isolation stay accurate before turn 1 completes. If the same
                        // pane now reports a different `terminal_id` or reverted from an upgraded
                        // session, end the replaced instance and release its reservation immediately.
                        if let Some(placeholder) = herdr_codex_spawn_terminal_incarnation(a) {
                            match store.get_live_instance_on_pane(&sess_rec.session_id, &a.pane_id)
                            {
                                Ok(Some(existing)) => {
                                    if existing.kind == "codex"
                                        && existing.incarnation_kind == placeholder.kind
                                        && existing.incarnation_value == placeholder.value
                                    {
                                        inst_by_pane.insert(a.pane_id.clone(), existing);
                                    } else if let Ok(rep_outcome) = store
                                        .end_instance_archive_turns_and_release_reservation_detailed(
                                            &existing.instance_id,
                                            now,
                                        )
                                    {
                                        unblocked_inst_ids.push(existing.instance_id);
                                        terminated_outcome.merge(rep_outcome);
                                    }
                                }
                                Ok(None) => {}
                                Err(e) if has_filters => return Err(RpcError::application(&e)),
                                Err(_) => {}
                            }
                        }
                    }
                }
                if let Some((caller_pane, caller_agent, caller_inc)) = transient_shell_caller {
                    if !agents.iter().any(|a| a.pane_id == caller_pane) {
                        match store.reconcile_instance_full_detailed(
                            &sess_rec.session_id,
                            caller_pane,
                            &caller_agent.kind,
                            caller_inc,
                            caller_agent.name.as_deref(),
                            now,
                            random_16,
                        ) {
                            Ok((rec, status, rep_outcome)) => {
                                terminated_outcome.merge(rep_outcome);
                                inst_by_pane.insert(caller_pane.to_string(), rec);
                                status_by_pane.insert(caller_pane.to_string(), status);
                            }
                            Err(e) if has_filters => return Err(RpcError::application(&e)),
                            Err(_) => {}
                        }
                    }
                }
                let live_inst_ids: Vec<&str> = inst_by_pane
                    .values()
                    .map(|r| r.instance_id.as_str())
                    .collect();
                let _ = store.restore_live_orphan_reservations_active(
                    &sess_rec.session_id,
                    &live_inst_ids,
                    now,
                );

                // Collect eligible Main Agent long-term card restore candidates (Issue #22).
                // Sub-agents (authoritatively verified via `spawn_relations` / `spawn_reservations`)
                // NEVER read or restore `long_term_cards`.
                for (idx, a) in agents.iter().enumerate() {
                    let Some(inc) = a.incarnation.as_ref() else {
                        continue;
                    };
                    if !a.listed || !a.identity_verified || inc.kind == "dsh_acp" {
                        continue;
                    }
                    let Some(inst) = inst_by_pane.get(&a.pane_id) else {
                        continue;
                    };
                    let Some(status) = status_by_pane.get(&a.pane_id) else {
                        continue;
                    };
                    let is_sub = store
                        .is_sub_agent_instance(&inst.instance_id, &sess_rec.session_id, &a.pane_id)
                        .unwrap_or(true);
                    if is_sub {
                        continue;
                    }
                    let is_replaced = status.is_replaced();
                    let eligible_blank = !has_patmat_card(caller.session.host, a)
                        && !store
                            .has_completed_card_operation(&inst.instance_id, None)
                            .unwrap_or(true);
                    if !is_replaced && !eligible_blank {
                        continue;
                    }
                    let cwd = a
                        .raw
                        .get("cwd")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| {
                            if caller.pane_id.as_deref() == Some(a.pane_id.as_str()) {
                                parsed
                                    .caller
                                    .cwd
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string)
                            } else {
                                None
                            }
                        });
                    let ltc = cwd
                        .as_deref()
                        .and_then(|c| LongTermCardKey::resolve_from_cwd(c, &a.kind).ok())
                        .and_then(|k| store.get_long_term_card(&k).ok().flatten())
                        .filter(|rec| status.is_new() || inst.first_seen_at >= rec.created_at);
                    if ltc.is_some()
                        || (is_replaced
                            && (has_stale_ephemeral_card_fields(a)
                                || effective_current_name(caller.session.host, a).is_some()))
                    {
                        restore_candidates.push(RosterRestoreCandidate {
                            index: idx,
                            instance: inst.clone(),
                            status: status.clone(),
                            cwd,
                            long_term_card: ltc,
                        });
                    }
                }

                let rels_res = store.list_active_spawn_relations_in_session(&sess_rec.session_id);
                match rels_res {
                    Ok(rels) => {
                        for (rel, _) in &rels {
                            if let Some(pane) = inst_by_pane.values().find_map(|rec| {
                                (rec.instance_id == rel.parent_instance_id)
                                    .then(|| rec.pane_id.clone())
                            }) {
                                parent_pane_by_inst.insert(rel.parent_instance_id.clone(), pane);
                            } else if let Ok(Some(parent_rec)) =
                                store.get_instance(&rel.parent_instance_id)
                            {
                                parent_pane_by_inst
                                    .insert(rel.parent_instance_id.clone(), parent_rec.pane_id);
                            }
                        }
                        active_relations = rels;
                    }
                    Err(e) if has_filters => return Err(RpcError::application(&e)),
                    Err(_) => {}
                }

                if let Ok(unrel) =
                    store.list_unreleased_reservations(Some(&sess_rec.session_id), false)
                {
                    for (res, _) in &unrel {
                        if !parent_pane_by_inst.contains_key(&res.parent_instance_id) {
                            if let Some(pane) = inst_by_pane.values().find_map(|rec| {
                                (rec.instance_id == res.parent_instance_id)
                                    .then(|| rec.pane_id.clone())
                            }) {
                                parent_pane_by_inst.insert(res.parent_instance_id.clone(), pane);
                            } else if let Ok(Some(parent_rec)) =
                                store.get_instance(&res.parent_instance_id)
                            {
                                parent_pane_by_inst
                                    .insert(res.parent_instance_id.clone(), parent_rec.pane_id);
                            }
                        }
                    }
                    unreleased_reservations = unrel;
                }
            }
            drop(store);
            Ok(())
        })();
        for inst_id in unblocked_inst_ids {
            state.prompts.observe_unblocked(&inst_id, now);
        }
        for ask_id in terminated_outcome.ended_ask_ids {
            state.waiters.notify_ask(&ask_id);
        }
        for target_id in terminated_outcome.notification_target_ids {
            state.queue.nudge_target(&target_id);
        }
        store_res?;

        // Apply long-term card restores & stale-card cleanup AFTER releasing SQLite lock (still
        // serialized under `session_reconcile_lock` so concurrent renames never collide).
        let restore_warnings = apply_long_term_cards_for_roster(
            state,
            adapter,
            &caller.session,
            &mut agents,
            &mut inst_by_pane,
            restore_candidates,
            now,
        );

        let mut bound_child_ids: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut child_to_parent: HashMap<String, String> = HashMap::new();
        for (rel, _) in active_relations {
            bound_child_ids.insert(rel.child_instance_id.clone());
            child_to_parent.insert(rel.child_instance_id, rel.parent_instance_id);
        }
        let mut unbound_pane_to_parent: HashMap<String, String> = HashMap::new();
        for (res, _) in unreleased_reservations {
            if let Some(cid) = res.child_instance_id {
                child_to_parent
                    .entry(cid)
                    .or_insert_with(|| res.parent_instance_id.clone());
            } else if let Some(pane) = res.pane_id {
                unbound_pane_to_parent
                    .entry(pane)
                    .or_insert_with(|| res.parent_instance_id.clone());
            }
        }

        let caller_instance_id = caller
            .pane_id
            .as_deref()
            .and_then(|p| inst_by_pane.get(p))
            .map(|rec| rec.instance_id.clone());
        let caller_is_sub_agent = caller_instance_id
            .as_deref()
            .is_some_and(|cid| child_to_parent.contains_key(cid))
            || caller.pane_id.as_deref().is_some_and(|p| {
                unbound_pane_to_parent
                    .get(p)
                    .is_some_and(|pid| caller_instance_id.as_deref() != Some(pid.as_str()))
            });

        let mut meta_by_pane: HashMap<String, RosterAgentMeta> = HashMap::new();
        for a in &agents {
            let inst_id = inst_by_pane
                .get(&a.pane_id)
                .map(|rec| rec.instance_id.clone());
            let parent_instance_id = inst_id
                .as_deref()
                .and_then(|cid| child_to_parent.get(cid))
                .cloned()
                .or_else(|| {
                    unbound_pane_to_parent
                        .get(&a.pane_id)
                        .filter(|pid| inst_id.as_deref() != Some(pid.as_str()))
                        .cloned()
                });
            let parent_pane_id = parent_instance_id
                .as_deref()
                .and_then(|pid| parent_pane_by_inst.get(pid))
                .cloned();
            let is_sub_agent = parent_instance_id.is_some();
            meta_by_pane.insert(
                a.pane_id.clone(),
                RosterAgentMeta {
                    pane_id: a.pane_id.clone(),
                    instance_id: inst_id,
                    is_sub_agent,
                    parent_instance_id,
                    parent_pane_id,
                },
            );
        }

        let (cfg, _) = load_patmat_config_or_warn(&state.paths);
        let (capacity_summary, orphan_reservations): (
            Option<SpawnCapacitySummary>,
            Vec<SpawnReservationSummary>,
        ) = if caller_is_sub_agent {
            (None, Vec::new())
        } else {
            let store = state.store();
            let cap = store
                .get_spawn_capacity(caller_instance_id.as_deref(), &cfg.concurrency)
                .ok()
                .map(|s| to_capacity_summary(&s));
            let raw_orphans = store
                .list_unreleased_reservations(None, true)
                .unwrap_or_default();
            let mut summaries: Vec<SpawnReservationSummary> = raw_orphans
                .iter()
                .map(|(rec, parent_ended)| {
                    to_reservation_summary(
                        rec,
                        *parent_ended,
                        caller_instance_id.as_deref(),
                        sess_id_opt.as_deref(),
                        Some(&agents),
                        Some(&snapshot.transient_live),
                    )
                })
                .collect();
            if orphans_only && scope == RosterScope::Mine {
                summaries.retain(|s| s.owned_by_caller);
            }
            (cap, summaries)
        };

        (
            agents,
            meta_by_pane,
            bound_child_ids,
            caller_instance_id,
            caller_is_sub_agent,
            restore_warnings,
            capacity_summary,
            orphan_reservations,
        )
    };

    let mut warnings = restore_warnings;
    if !orphans_only && !orphan_reservations.is_empty() {
        let cap_note = match capacity_summary.as_ref() {
            Some(c) => format!(" (global {}/{})", c.global_used, c.global_limit),
            None => String::new(),
        };
        warnings.push(format!(
            "{} unreleased orphan spawn reservation(s) currently hold quota{cap_note}; inspect with `patmat who --orphans` or release manually with `patmat dismiss --reservation <id>` after checking the terminal.",
            orphan_reservations.len()
        ));
    }

    // 4. Phase 3 #38: AFTER releasing `session_reconcile_lock`, clean up owned sub-agents of any
    //    parent confirmed exited during roster reconciliation (no-op with zero host calls when no
    //    ended parent holds active `spawn_relations`).
    let _ = super::manage_close::cleanup_confirmed_exited_parents(state, &[]);

    // 5. Phase 2 #28: AFTER releasing `session_reconcile_lock` (preserving Level 1 -> Level 3 lock
    //    hierarchy), synchronize daemon-owned monotonic compact progress projections one-way for
    //    live sub-agents and scrub stale progress tokens left behind on reused Main Agent panes.
    let mut progress_by_pane: HashMap<String, ProgressProjectionInfo> = HashMap::new();
    for agent in &mut agents {
        let Some(meta) = meta_by_pane.get(&agent.pane_id) else {
            continue;
        };
        if meta.is_sub_agent {
            let Some(inst_id) = meta.instance_id.as_deref() else {
                continue;
            };
            if !bound_child_ids.contains(inst_id) {
                continue;
            }
            if let Some(proj) = sync_subagent_progress_with_lock(
                state,
                adapter,
                &caller.session,
                inst_id,
                &agent.pane_id,
                &agent.status,
                None,
                None,
                Some(&agent.raw),
                now,
            ) {
                apply_projection_tokens_to_raw(&mut agent.raw, Some(&proj));
                progress_by_pane.insert(agent.pane_id.clone(), proj);
            } else if has_any_progress_tokens(&agent.raw) {
                apply_projection_tokens_to_raw(&mut agent.raw, None);
            }
        } else if has_any_progress_tokens(&agent.raw) {
            let lock_key = meta
                .instance_id
                .as_deref()
                .unwrap_or(agent.pane_id.as_str());
            scrub_stale_progress_with_lock(
                state,
                adapter,
                &caller.session,
                lock_key,
                &agent.pane_id,
                now,
            );
            apply_projection_tokens_to_raw(&mut agent.raw, None);
        }
    }

    let raw_agents: Vec<Value> = agents.into_iter().map(|a| a.raw).collect();

    let result = if !has_filters {
        WhoResult {
            agents: raw_agents,
            me: caller.pane_id,
            session: SessionSummary {
                host: caller.session.host,
                name: Some(caller.session.session_name),
                endpoint: Some(caller.session.endpoint),
            },
            scope: RosterScope::All,
            query: Vec::new(),
            matches: Vec::new(),
            ambiguous: false,
            no_match: None,
            orphans_only,
            capacity: if orphans_only || !orphan_reservations.is_empty() {
                capacity_summary
            } else {
                None
            },
            orphan_reservations,
            warnings,
        }
    } else {
        let outcome = search_roster(
            &raw_agents,
            &meta_by_pane,
            &RosterSearchContext {
                host: caller.session.host,
                session_name: &caller.session.session_name,
                caller_pane_id: caller.pane_id.as_deref(),
                caller_instance_id: caller_instance_id.as_deref(),
                caller_is_sub_agent,
                scope,
                query: &normalized_query,
            },
        );
        let matched_agents: Vec<Value> = outcome
            .entries
            .iter()
            .map(|e| raw_agents[e.index].clone())
            .collect();
        let matches: Vec<WhoMatch> = outcome
            .entries
            .into_iter()
            .map(|e| {
                let progress = progress_by_pane.get(&e.pane_id).cloned();
                WhoMatch {
                    pane_id: e.pane_id,
                    full_name: e.full_name,
                    short: e.short,
                    qualified_address: e.qualified_address,
                    session_address: e.session_address,
                    agent: e.kind,
                    status: e.status,
                    cwd: e.cwd,
                    role: e.role,
                    doing: e.doing,
                    agent_role: if e.is_sub_agent {
                        "sub_agent".to_string()
                    } else {
                        "main".to_string()
                    },
                    parent_pane_id: e.parent_pane_id,
                    is_me: e.is_me,
                    duplicate_name: e.duplicate_name,
                    match_kind: e.match_kind,
                    matched_fields: e.matched_fields,
                    progress,
                }
            })
            .collect();
        let no_match = outcome.no_match.map(|nm| WhoNoMatchInfo {
            reason: nm.reason,
            missing_info: nm.missing_info,
            candidates: nm
                .candidates
                .into_iter()
                .map(|c| WhoCandidateSummary {
                    pane_id: c.pane_id,
                    qualified_address: c.qualified_address,
                    short: c.short,
                    agent: c.kind,
                    cwd: c.cwd,
                    role: c.role,
                    doing: c.doing,
                    missing_card_fields: c.missing_card_fields,
                })
                .collect(),
            auto_dispatched: nm.auto_dispatched,
        });
        WhoResult {
            agents: matched_agents,
            me: caller.pane_id,
            session: SessionSummary {
                host: caller.session.host,
                name: Some(caller.session.session_name),
                endpoint: Some(caller.session.endpoint),
            },
            scope,
            query: normalized_query,
            matches,
            ambiguous: outcome.ambiguous,
            no_match,
            orphans_only,
            capacity: if orphans_only
                || scope == RosterScope::Mine
                || !orphan_reservations.is_empty()
            {
                capacity_summary
            } else {
                None
            },
            orphan_reservations,
            warnings,
        }
    };
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[cfg(all(test, unix))]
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
    ) -> Arc<DaemonState> {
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
            config_dir: state_dir.join("config"),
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
        Arc::new(DaemonState::new(
            "d_who_test".into(),
            now,
            paths,
            store,
            exec_env,
        ))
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
                args: WhoArgs::default(),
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
            args: WhoArgs::default(),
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

    #[test]
    fn p1_hc_peer_who_preserves_transient_shell_agent_and_marks_confirmed_exit_ended() {
        use std::process::{Command, Stdio};

        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let mock_state = tmp.path().join("mock");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();

        let hc_sock = tmp.path().join("hc.sock");
        fs::write(&hc_sock, "").unwrap();
        let canon_hc_sock = fs::canonicalize(&hc_sock)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        // Spawn a real 2-level process tree (simulated shell-launched agent `sh` -> child `sleep`)
        // so kernel `process_start_time_and_ppid` + `is_process_descendant` verify BOTH direct
        // `program.pid` agents (`t1`) AND shell-launched agents (`t3`)!
        let pid_file = tmp.path().join("grandchild.pid");
        let mut sh_agent = Command::new("/bin/sh")
            .args([
                "-c",
                &format!("sleep 30 & echo $! > '{}'; wait", pid_file.display()),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let sh_agent_pid = sh_agent.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        let child_cmd_pid: u32 = loop {
            if let Ok(raw) = fs::read_to_string(&pid_file) {
                if let Ok(p) = raw.trim().parse::<u32>() {
                    break p;
                }
            }
            assert!(Instant::now() < deadline, "grandchild pid never appeared");
            thread::sleep(Duration::from_millis(10));
        };

        let my_pid = std::process::id();
        let hc_script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
while [ "${{#}}" -gt 0 ]; do
  case "${{1:-}}" in
    --socket) shift 2 ;;
    *) break ;;
  esac
done
case "${{1:-}}" in
  connect)
    cat >/dev/null
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0]' "$state/terminals.json"
    ;;
  server)
    printf '{{"pid":5555,"socket":"{sock}"}}\n'
    ;;
esac
"#,
            sock = canon_hc_sock
        );
        let hc_bin = bin_dir.join("hc");
        fs::write(&hc_bin, hc_script).unwrap();
        fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();

        // Phase 1: All 4 agents live and visible on roster (`t1` direct codex, `t2` peer caller,
        // `t3` shell-launched claude with PID `sh_agent_pid`, `t4` peer that will later exit).
        let phase1 = json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {
                "terminals": [
                    {
                        "address": "t1", "state": "live", "reported": true,
                        "program": {"name": "codex", "pid": my_pid},
                        "foreground": {"name": "codex", "pid": my_pid},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "alpha"}
                    },
                    {
                        "address": "t2", "state": "live", "reported": true,
                        "pid": 2002, "created_ms": 1700000002000u64,
                        "foreground": {"name": "codex"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "beta"}
                    },
                    {
                        "address": "t3", "state": "live", "reported": true,
                        "program": {"name": "zsh", "pid": 1},
                        "foreground": {"name": "claude", "pid": sh_agent_pid},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "gamma"}
                    },
                    {
                        "address": "t4", "state": "live", "reported": true,
                        "pid": 2004, "created_ms": 1700000004000u64,
                        "foreground": {"name": "claude"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "delta"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("terminals.json"), phase1.to_string()).unwrap();

        let state = make_state(tmp.path(), &bin_dir, &mock_state);
        let peer_claims = CallerClaims {
            host: Some(HostKind::Hc),
            pane_id: Some("t2".into()),
            hc_terminal_socket: Some(canon_hc_sock.clone()),
            ..CallerClaims::default()
        };
        let call_who_as_t2 = || -> WhoResult {
            let params = serde_json::to_value(OrdinaryParams {
                caller: peer_claims.clone(),
                operation_id: None,
                args: WhoArgs::default(),
            })
            .unwrap();
            let val = handle_who(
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
            serde_json::from_value(val).unwrap()
        };

        let r1 = call_who_as_t2();
        assert_eq!(r1.agents.len(), 4);

        let query_inst = |pane: &str| -> (String, Option<i64>) {
            let store = state.store();
            store
                .connection()
                .query_row(
                    "SELECT instance_id, ended_at FROM instances WHERE pane_id = ?1 ORDER BY first_seen_at DESC LIMIT 1",
                    [pane],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap()
        };
        let (t1_id_before, t1_end_1) = query_inst("t1");
        let (t3_id_before, t3_end_1) = query_inst("t3");
        let (_t4_id_before, t4_end_1) = query_inst("t4");
        assert!(t1_end_1.is_none() && t3_end_1.is_none() && t4_end_1.is_none());

        // Phase 2: `t1` and `t3` temporarily spawn foreground shells (`zsh`/`sh`), while `t4`
        // EXITS (`state = "exited"`). Peer `t2` refreshes `who`!
        let phase2 = json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {
                "terminals": [
                    {
                        "address": "t1", "state": "live", "reported": true,
                        "program": {"name": "codex", "pid": my_pid},
                        "foreground": {"name": "zsh", "pid": my_pid},
                        "status": {"app": "codex", "state": "working"},
                        "labels": {"patmat.name": "alpha"}
                    },
                    {
                        "address": "t2", "state": "live", "reported": true,
                        "pid": 2002, "created_ms": 1700000002000u64,
                        "foreground": {"name": "codex"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "beta"}
                    },
                    {
                        "address": "t3", "state": "live", "reported": true,
                        "program": {"name": "zsh", "pid": 1},
                        "foreground": {"name": "sh", "pid": child_cmd_pid},
                        "status": {"app": "claude", "state": "working"},
                        "labels": {"patmat.name": "gamma"}
                    },
                    {
                        "address": "t4", "state": "exited", "reported": true,
                        "pid": 2004, "created_ms": 1700000004000u64,
                        "foreground": {"name": "claude"},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "delta"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("terminals.json"), phase2.to_string()).unwrap();

        let r2 = call_who_as_t2();
        // Neither `t1` nor `t3` is listed on `who` while running a shell (safe against `hc send`),
        // ONLY `t2` is visible!
        assert_eq!(r2.agents.len(), 1);
        assert_eq!(r2.agents[0]["pane_id"], "t2");

        // `t1` and `t3` MUST remain live (`ended_at IS NULL`) in SQLite, while confirmed-exited
        // `t4` MUST be marked ended!
        let (_, t1_end_2) = query_inst("t1");
        let (_, t3_end_2) = query_inst("t3");
        let (_, t4_end_2) = query_inst("t4");
        assert!(
            t1_end_2.is_none(),
            "peer who must NOT mark direct-program transient-shell t1 ended"
        );
        assert!(
            t3_end_2.is_none(),
            "peer who must NOT mark shell-launched transient-shell t3 ended"
        );
        assert!(
            t4_end_2.is_some(),
            "peer who MUST mark confirmed-exited t4 ended"
        );

        // Phase 3: `t1` and `t3` finish their shell commands and return to foreground agents ->
        // peer `who` reconciles them back to the EXACT SAME `instance_id`s (zero orphaned asks!).
        fs::write(mock_state.join("terminals.json"), phase1.to_string()).unwrap();
        let _ = call_who_as_t2();
        let (t1_id_after, t1_end_3) = query_inst("t1");
        let (t3_id_after, t3_end_3) = query_inst("t3");
        assert_eq!(
            t1_id_after, t1_id_before,
            "t1 must retain identical instance_id after transient shell"
        );
        assert_eq!(
            t3_id_after, t3_id_before,
            "t3 must retain identical instance_id after transient shell"
        );
        assert!(t1_end_3.is_none() && t3_end_3.is_none());

        // Phase 4: Kill the shell-launched agent (`sh_agent`) so `t3` genuinely exits back to
        // plain `zsh` (`foreground.pid = my_pid` which is NOT a descendant of dead `sh_agent_pid`)!
        let _ = unsafe { libc::kill(child_cmd_pid as i32, libc::SIGKILL) };
        let _ = sh_agent.kill();
        let _ = sh_agent.wait();

        let phase4 = json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {
                "terminals": [
                    {
                        "address": "t1", "state": "live", "reported": true,
                        "program": {"name": "codex", "pid": my_pid},
                        "foreground": {"name": "codex", "pid": my_pid},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "alpha"}
                    },
                    {
                        "address": "t2", "state": "live", "reported": true,
                        "pid": 2002, "created_ms": 1700000002000u64,
                        "foreground": {"name": "codex"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "beta"}
                    },
                    {
                        "address": "t3", "state": "live", "reported": true,
                        "program": {"name": "zsh", "pid": my_pid},
                        "foreground": {"name": "zsh", "pid": my_pid},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "gamma"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("terminals.json"), phase4.to_string()).unwrap();
        let _ = call_who_as_t2();
        let (_, t3_end_4) = query_inst("t3");
        assert!(
            t3_end_4.is_some(),
            "once shell-launched agent genuinely exits back to zsh, t3 MUST be marked ended"
        );
    }

    #[test]
    fn herdr_who_preserves_pre_turn1_spawn_terminal_and_ends_on_exit_kind_malformed_or_replacement()
    {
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

        let parent_entry = json!({
            "pane_id": "w1:p1", "name": "parent", "agent": "codex", "agent_status": "idle",
            "terminal_id": "term_p1",
            "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "uuid-parent"},
            "tokens": {"name": "parent", "sid": "uuid-parent"}
        });
        let pre_turn1_agents = json!({
            "result": {
                "agents": [
                    parent_entry,
                    {
                        "pane_id": "w1:p2", "name": "c_keep", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_keep", "agent_session": null, "tokens": {"name": "c_keep"}
                    },
                    {
                        "pane_id": "w1:p3", "name": "c_exit", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_exit", "agent_session": null, "tokens": {"name": "c_exit"}
                    },
                    {
                        "pane_id": "w1:p4", "name": "c_repl", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_repl_old", "agent_session": null, "tokens": {"name": "c_repl"}
                    },
                    {
                        "pane_id": "w1:p5", "name": "c_mal", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_mal", "agent_session": null, "tokens": {"name": "c_mal"}
                    },
                    {
                        "pane_id": "w1:p6", "name": "c_kind", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_kind", "agent_session": null, "tokens": {"name": "c_kind"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("agents.json"), pre_turn1_agents.to_string()).unwrap();

        let state = make_state(tmp.path(), &bin_dir, &mock_state);
        let now = now_utc_ms();
        let claims = CallerClaims {
            host: Some(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            socket_path: Some(canon_sock),
            thread_id: Some("uuid-parent".into()),
            ..CallerClaims::default()
        };
        let verified = state.herdr.identify_caller(&claims, None, now).unwrap();
        let ws = verified.session;

        // Seed parent + 5 pre-turn-1 `herdr:spawn_terminal` children in SQLite.
        let seeded_ids: Vec<(&str, String)> = {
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
            let mut out = Vec::new();
            for (pane, tid, name) in [
                ("w1:p2", "term_keep", "c_keep"),
                ("w1:p3", "term_exit", "c_exit"),
                ("w1:p4", "term_repl_old", "c_repl"),
                ("w1:p5", "term_mal", "c_mal"),
                ("w1:p6", "term_kind", "c_kind"),
            ] {
                let rec = store
                    .reconcile_instance(
                        &sess_rec.session_id,
                        pane,
                        "codex",
                        &Incarnation {
                            kind: HERDR_SPAWN_TERMINAL_KIND.into(),
                            value: tid.into(),
                            source: "herdr:spawn_terminal".into(),
                        },
                        Some(name),
                        now,
                        random_16,
                    )
                    .unwrap();
                out.push((pane, rec.instance_id));
            }
            out
        };

        let run_who = || {
            let params = serde_json::to_value(OrdinaryParams {
                caller: claims.clone(),
                operation_id: None,
                args: WhoArgs::default(),
            })
            .unwrap();
            handle_who(
                &state,
                ClientKind::Cli,
                PeerCreds {
                    uid: unsafe { libc::geteuid() },
                    gid: unsafe { libc::getegid() },
                    pid: Some(std::process::id()),
                },
                params,
            )
            .unwrap()
        };

        // Refresh 1: all 5 match their pre-turn-1 `terminal_id` -> ALL 5 preserved live!
        let _ = run_who();
        {
            let store = state.store();
            for (pane, inst_id) in &seeded_ids {
                let rec = store.get_instance(inst_id).unwrap().unwrap();
                assert!(
                    rec.ended_at.is_none(),
                    "pre-turn-1 spawn_terminal on {pane} must stay live when terminal_id unchanged"
                );
            }
        }

        // Refresh 2: `w1:p2` stays unchanged; `w1:p3` disappears; `w1:p4` changes `terminal_id`;
        // `w1:p5` gets malformed `agent_session`; `w1:p6` changes `kind` to unverified `claude`.
        let mutated_agents = json!({
            "result": {
                "agents": [
                    parent_entry,
                    {
                        "pane_id": "w1:p2", "name": "c_keep", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_keep", "agent_session": null, "tokens": {"name": "c_keep"}
                    },
                    {
                        "pane_id": "w1:p4", "name": "c_repl", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_repl_NEW", "agent_session": null, "tokens": {"name": "c_repl"}
                    },
                    {
                        "pane_id": "w1:p5", "name": "c_mal", "agent": "codex", "agent_status": "idle",
                        "terminal_id": "term_mal",
                        "agent_session": {"agent": "codex", "source": "patmat", "kind": "id", "value": "forged"},
                        "tokens": {"name": "c_mal"}
                    },
                    {
                        "pane_id": "w1:p6", "name": "c_kind", "agent": "claude", "agent_status": "idle",
                        "terminal_id": "term_kind",
                        "agent_session": {"agent": "codex", "source": "herdr:claude", "kind": "id", "value": "wrong"},
                        "tokens": {"name": "c_kind"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("agents.json"), mutated_agents.to_string()).unwrap();

        let _ = run_who();
        {
            let store = state.store();
            for (pane, inst_id) in &seeded_ids {
                let rec = store.get_instance(inst_id).unwrap().unwrap();
                if *pane == "w1:p2" {
                    assert!(
                        rec.ended_at.is_none(),
                        "unchanged pre-turn-1 w1:p2 must remain live"
                    );
                } else {
                    assert!(
                        rec.ended_at.is_some(),
                        "mutated/exited pre-turn-1 {pane} MUST be marked ended immediately"
                    );
                }
            }
        }
    }

    #[test]
    fn filtered_who_peers_and_mine_fail_closed_on_sqlite_errors() {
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

        let agents = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "parent", "agent": "claude", "agent_status": "idle",
                        "cwd": "/tmp/app", "terminal_id": "term_1",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-p1"},
                        "tokens": {"name": "parent", "short": "主控", "role": "coordinator"}
                    },
                    {
                        "pane_id": "w1:p2", "name": "peer", "agent": "codex", "agent_status": "idle",
                        "cwd": "/tmp/db", "terminal_id": "term_2",
                        "agent_session": {"agent": "codex", "source": "herdr:codex", "kind": "id", "value": "sess-p2"},
                        "tokens": {"name": "peer", "short": "同事", "role": "db"}
                    },
                    {
                        "pane_id": "w1:p3", "name": "child", "agent": "claude", "agent_status": "idle",
                        "cwd": "/tmp/app", "terminal_id": "term_3",
                        "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "sess-p3"},
                        "tokens": {"name": "child", "short": "子代理", "role": "worker"}
                    }
                ]
            }
        });
        fs::write(mock_state.join("agents.json"), agents.to_string()).unwrap();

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
        let peer = PeerCreds {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };

        let call_who_peers = |pane: &str| {
            let params = serde_json::to_value(OrdinaryParams {
                operation_id: None,
                caller: CallerClaims {
                    host: Some(HostKind::Herdr),
                    pane_id: Some(pane.to_string()),
                    socket_path: Some(canon_sock.clone()),
                    ..CallerClaims::default()
                },
                args: WhoArgs {
                    query: Vec::new(),
                    scope: RosterScope::Peers,
                    orphans: false,
                },
            })
            .unwrap();
            handle_who(&state, ClientKind::Cli, peer, params)
        };

        // Case 1: SQLite refuses writes (`PRAGMA query_only = ON`) -> `upsert_workspace_session` fails,
        // `who --peers` MUST fail closed with `StoreFailure` instead of treating caller as main!
        state
            .store()
            .connection()
            .execute_batch("PRAGMA query_only = ON;")
            .unwrap();
        let err1 =
            call_who_peers("w1:p3").expect_err("who --peers must fail closed on write error");
        let perr1: PatmatError = serde_json::from_value(err1.data.unwrap()).unwrap();
        assert_eq!(perr1.code, ErrorCode::StoreFailure);

        // Case 2: Re-enable writes, drop `spawn_relations` so `list_active_spawn_relations_in_session`
        // fails -> sub-agent `who --peers` MUST fail closed with `StoreFailure` (zero peer leak)!
        state
            .store()
            .connection()
            .execute_batch("PRAGMA query_only = OFF; DROP TABLE spawn_relations;")
            .unwrap();
        let err2 = call_who_peers("w1:p3")
            .expect_err("who --peers must fail closed when spawn_relations query fails");
        let perr2: PatmatError = serde_json::from_value(err2.data.unwrap()).unwrap();
        assert_eq!(perr2.code, ErrorCode::StoreFailure);
    }
}
