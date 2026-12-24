//! `card` IPC handler (Issue #7; rulings Q5, Q8, Q11–Q13, Q19, Q20, board #43, and Phase 2 #22).
//!
//! Lock hierarchy (strictly deadlock-free across all daemon handlers):
//!   Level 1: single `instance_lock(caller_instance_id)`
//!   Level 2: `session_reconcile_lock(session)`
//!   Level 3: `store()` (NEVER held across any host subprocess call)
//!
//! Write sequence:
//!   1. Validate CardPatch & `--remember`/`--forget` mutual exclusion
//!   2. Verify caller identity (incarnation required)
//!   3. Reconcile workspace session & caller instance under `session_reconcile_lock` (then release)
//!   4. Acquire `instance_lock(caller_instance_id)` -> Reserve `operation_id` (replay check)
//!   5. Acquire `session_reconcile_lock(session)` -> Revalidate live caller -> Enforce authoritative
//!      sub-agent isolation (`spawn_relations` / `spawn_reservations`) -> Check same-session rename
//!      conflict (`OperationConflict` exit 11) & optional new-Main-Agent long-term card merge
//!      -> Execute `HostAdapter::update_card` (no SQLite lock held) -> Verify host projection
//!      -> Commit `instances.current_name`, optional `long_term_cards` upsert/delete, and completed
//!      operation atomically in one SQLite transaction -> Return `CardResult`.

use std::collections::HashMap;

use patmat_core::address::{
    auto_name_candidates_with_rule, is_hc_reserved_name, validate_display_name,
    validate_full_name_for_host,
};
use patmat_core::config::{CardRequirementMode, PatmatConfig, parse_config_toml};
use patmat_core::envelope::sanitize_single_line;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, is_id};
use patmat_core::roster::{
    card_incomplete_error, evaluate_card_completeness, format_missing_card_hint,
};
use patmat_host::{
    CardPatch, HostAdapter, HostAddress, HostAgent, ProgressProjectionPatch, VerifiedInstance,
    WorkspaceSession,
};
use patmat_proto::{
    CardArgs, CardResult, ClientKind, LongTermCardSummary, OrdinaryParams, RpcError,
    SessionSummary, rpc_code,
};
use patmat_store::{
    InstanceReconcileStatus, InstanceRecord, LongTermCardKey, LongTermCardMutation,
    LongTermCardRecord, OperationReservation,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::peek::{apply_projection_tokens_to_raw, has_any_progress_tokens};
use crate::daemon::state::DaemonState;
use crate::paths::{RuntimePaths, read_config_file};
use crate::sys::{PeerCreds, now_utc_ms, random_16};

/// Load and strictly validate `~/.config/patmat/config.toml` (or the isolated test config path
/// under `PATMAT_TEST_MODE=1`) via `#23`'s unified `paths::read_config_file` and
/// `patmat_core::config::parse_config_toml`.
pub fn load_patmat_config(paths: &RuntimePaths) -> Result<PatmatConfig, PatmatError> {
    let cfg_path = paths.config_path();
    let cfg_path_str = cfg_path.to_string_lossy().into_owned();
    let Some(raw) = read_config_file(&cfg_path)? else {
        return Ok(PatmatConfig::default());
    };
    parse_config_toml(&raw).map_err(|e| e.to_patmat_error(Some(&cfg_path_str)))
}

/// Non-blocking config loader for commands that MUST NEVER fail due to config errors
/// (`card`, `me`, `who`, `reply`, `dismiss`).
pub fn load_patmat_config_or_warn(paths: &RuntimePaths) -> (PatmatConfig, Option<String>) {
    match load_patmat_config(paths) {
        Ok(cfg) => (cfg, None),
        Err(err) => (PatmatConfig::default(), Some(err.message)),
    }
}

/// Evaluate `[card]` completeness policy before admitting a new collaboration action
/// (`ask`, `tell`, or `spawn`).
///
/// - `CardRequirementMode::Warn` (default): never blocks; returns a hint warning when `name` or
///   `role` is missing.
/// - `CardRequirementMode::Strict`: fails closed with `ErrorCode::CardIncomplete` (exit 11)
///   before any host delivery/spawn or SQLite admission.
/// - `CardRequirementMode::Off`: returns no warnings and does not block.
///
/// NEVER invoked by `reply`, `me`, `who`, `find`, `card`, `result`, `doctor`, or `dismiss`.
pub fn evaluate_collab_card_policy(
    paths: &RuntimePaths,
    caller_agent_raw: &Value,
    action: &str,
    host: &str,
) -> Result<(PatmatConfig, Vec<String>), PatmatError> {
    let cfg = load_patmat_config(paths)?;
    let card = evaluate_card_completeness(caller_agent_raw);
    if card.complete {
        return Ok((cfg, Vec::new()));
    }
    match cfg.card.require_on_collaborate {
        CardRequirementMode::Strict => Err(card_incomplete_error(&card, action, host)),
        CardRequirementMode::Warn => {
            let mut warnings = Vec::new();
            if let Some(hint) = format_missing_card_hint(&card) {
                warnings.push(hint);
            }
            Ok((cfg, warnings))
        }
        CardRequirementMode::Off => Ok((cfg, Vec::new())),
    }
}

/// True when `agent` already carries a configured patmat card (explicit non-reserved name,
/// `tokens.name`, `tokens.short`, or `tokens.role`).
///
/// On `hc`, a freshly started terminal may report `name = "t5"` (its terminal address) while
/// `labels` / `tokens` are completely empty; such a terminal does NOT have a patmat card yet.
pub(crate) fn has_patmat_card(host: HostKind, agent: &HostAgent) -> bool {
    let tokens = agent.raw.get("tokens");
    let has_token_name = token_non_empty(tokens, "name").is_some();
    let has_short = token_non_empty(tokens, "short").is_some();
    let has_role = token_non_empty(tokens, "role").is_some();
    let has_explicit_name = match host {
        HostKind::Herdr => has_token_name || agent.name.as_deref().is_some_and(|s| !s.is_empty()),
        HostKind::Hc => {
            has_token_name
                || agent
                    .name
                    .as_deref()
                    .is_some_and(|n| !n.is_empty() && n != agent.pane_id && !is_hc_reserved_name(n))
        }
    };
    has_explicit_name || has_short || has_role
}

/// Return the live agent's existing patmat full name if it is a real configured name (filtering
/// out bare `hc` terminal-address defaults like `t1` when no `patmat.name` label is set).
pub(crate) fn effective_current_name(host: HostKind, agent: &HostAgent) -> Option<String> {
    let name = agent.name.as_deref().filter(|s| !s.is_empty())?;
    if host == HostKind::Hc
        && token_non_empty(agent.raw.get("tokens"), "name").is_none()
        && (name == agent.pane_id || is_hc_reserved_name(name))
    {
        return None;
    }
    Some(name.to_string())
}

/// True when a pane still carries stale `short`, `role`, or `doing` tokens from a previous
/// incarnation (used to clear leftover card state on same-pane restart).
pub(crate) fn has_stale_ephemeral_card_fields(agent: &HostAgent) -> bool {
    let tokens = agent.raw.get("tokens");
    token_non_empty(tokens, "doing").is_some()
        || token_non_empty(tokens, "short").is_some()
        || token_non_empty(tokens, "role").is_some()
}

/// Find another live agent in `roster` currently occupying `want_name` (excluding `self_pane`).
fn find_name_conflict<'a>(
    roster: &'a [HostAgent],
    self_pane: &str,
    want_name: &str,
) -> Option<&'a HostAgent> {
    roster
        .iter()
        .find(|a| a.pane_id != self_pane && a.name.as_deref() == Some(want_name))
}

/// Filter auto-name candidates to remove names invalid for `host`, currently taken in `roster`, or
/// matching an explicitly excluded colliding name.
fn filter_available_auto_names(
    candidates: Vec<String>,
    host: HostKind,
    roster: &[HostAgent],
    self_pane: &str,
    exclude_name: Option<&str>,
) -> Vec<String> {
    let filtered: Vec<String> = candidates
        .iter()
        .filter(|cand| {
            validate_full_name_for_host(cand, host).is_ok()
                && exclude_name != Some(cand.as_str())
                && !roster
                    .iter()
                    .any(|a| a.pane_id != self_pane && a.name.as_deref() == Some(cand.as_str()))
        })
        .cloned()
        .collect();
    if filtered.is_empty() {
        candidates
    } else {
        filtered
    }
}

/// Candidate prepared by `who.rs` while holding `session_reconcile_lock` (after dropping `store`)
/// for Main Agent long-term card auto-restore or same-pane restart stale-card cleanup (#22).
pub(crate) struct RosterRestoreCandidate {
    pub index: usize,
    pub instance: InstanceRecord,
    pub status: InstanceReconcileStatus,
    pub cwd: Option<String>,
    pub long_term_card: Option<LongTermCardRecord>,
}

/// Apply conflict-safe long-term card restoration (and stale `doing`/`short`/`role` cleanup on
/// same-pane incarnation replacement) for newly observed Main Agents inside `who.rs`.
///
/// Callers MUST hold `session_reconcile_lock(session)` and MUST NOT hold `state.store()`.
/// Sub-agents are already excluded by the caller via `Store::is_sub_agent_instance`.
pub(crate) fn apply_long_term_cards_for_roster(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    session: &WorkspaceSession,
    agents: &mut [HostAgent],
    inst_by_pane: &mut HashMap<String, InstanceRecord>,
    candidates: Vec<RosterRestoreCandidate>,
    now: i64,
) -> Vec<String> {
    if candidates.is_empty() {
        return Vec::new();
    }

    let (cfg, _) = load_patmat_config_or_warn(&state.paths);
    let home = std::env::var("HOME").ok();
    let mut warnings = Vec::new();

    for cand in candidates {
        let Some(agent) = agents.get(cand.index).cloned() else {
            continue;
        };
        let Some(incarnation) = agent.incarnation.clone() else {
            continue;
        };
        let is_replaced = cand.status.is_replaced();
        let tokens = agent.raw.get("tokens");
        let has_doing = token_non_empty(tokens, "doing").is_some();
        let has_short = token_non_empty(tokens, "short").is_some();
        let has_role = token_non_empty(tokens, "role").is_some();

        let verified = VerifiedInstance {
            instance_id: cand.instance.instance_id.clone(),
            session: session.clone(),
            pane_id: agent.pane_id.clone(),
            kind: agent.kind.clone(),
            incarnation,
        };

        if let Some(ltc) = cand.long_term_card {
            let host_name_ok = validate_full_name_for_host(&ltc.full_name, session.host).is_ok();
            let conflict_owner = find_name_conflict(agents, &agent.pane_id, &ltc.full_name)
                .map(|o| o.pane_id.clone());

            let mut restored = false;
            let mut conflict_reason: Option<String> = None;

            if host_name_ok && conflict_owner.is_none() {
                let short_patch = if ltc.short.is_some() {
                    Some(ltc.short.clone())
                } else if is_replaced || has_short {
                    Some(None)
                } else {
                    None
                };
                let role_patch = if ltc.role.is_some() {
                    Some(ltc.role.clone())
                } else if is_replaced || has_role {
                    Some(None)
                } else {
                    None
                };
                // NEVER inherit `doing` from long-term card or prior incarnation on the same pane.
                let doing_patch = if is_replaced || has_doing {
                    Some(None)
                } else {
                    None
                };
                let patch = CardPatch {
                    full_name: Some(ltc.full_name.clone()),
                    current_name: effective_current_name(session.host, &agent),
                    short: short_patch,
                    role: role_patch,
                    doing: doing_patch,
                    auto_name_candidates: Vec::new(),
                    codex_thread_id: None,
                    now_ms: now,
                };
                match adapter.update_card(&verified, &patch) {
                    Ok(updated) => {
                        let projected_name = updated
                            .name
                            .clone()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| ltc.full_name.clone());
                        if updated.pane_id == agent.pane_id && projected_name == ltc.full_name {
                            {
                                let mut store = state.store();
                                let _ = store.update_instance_current_name(
                                    &cand.instance.instance_id,
                                    &projected_name,
                                    now,
                                );
                            }
                            if let Some(rec) = inst_by_pane.get_mut(&agent.pane_id) {
                                rec.current_name = Some(projected_name);
                            }
                            agents[cand.index] = updated;
                            restored = true;
                        } else {
                            warnings.push(format!(
                                "Host did not confirm long-term card '{}' restoration for {}.",
                                ltc.full_name, agent.pane_id
                            ));
                            continue;
                        }
                    }
                    Err(e) if e.code == ErrorCode::OperationConflict => {
                        conflict_reason = Some(format!(
                            "Long-term card name '{}' is already in use by another live agent",
                            ltc.full_name
                        ));
                    }
                    Err(e) => {
                        warnings.push(format!(
                            "Could not restore long-term card '{}' for {}: {}",
                            ltc.full_name, agent.pane_id, e.message
                        ));
                        continue;
                    }
                }
            } else if let Some(owner_pane) = conflict_owner {
                conflict_reason = Some(format!(
                    "Long-term card name '{}' is already in use by {owner_pane}",
                    ltc.full_name
                ));
            } else {
                conflict_reason = Some(format!(
                    "Long-term card name '{}' is reserved on {}",
                    ltc.full_name,
                    session.host.as_str()
                ));
            }

            if !restored {
                // Conflict fallback: NEVER overwrite the live colleague and NEVER partially copy
                // the conflicting long-term card's short/role; assign a conflict-free default name
                // and clear any stale tokens from a replaced incarnation.
                let raw_cands = auto_name_candidates_with_rule(
                    cand.cwd.as_deref(),
                    home.as_deref(),
                    &agent.kind,
                    cfg.naming.default_full_name,
                );
                let auto_cands = filter_available_auto_names(
                    raw_cands,
                    session.host,
                    agents,
                    &agent.pane_id,
                    Some(&ltc.full_name),
                );
                let fallback_patch = CardPatch {
                    full_name: None,
                    current_name: None,
                    short: if is_replaced || has_short {
                        Some(None)
                    } else {
                        None
                    },
                    role: if is_replaced || has_role {
                        Some(None)
                    } else {
                        None
                    },
                    doing: if is_replaced || has_doing {
                        Some(None)
                    } else {
                        None
                    },
                    auto_name_candidates: auto_cands,
                    codex_thread_id: None,
                    now_ms: now,
                };
                let reason = conflict_reason.unwrap_or_else(|| {
                    format!("Long-term card name '{}' conflicted", ltc.full_name)
                });
                match adapter.update_card(&verified, &fallback_patch) {
                    Ok(updated) => {
                        let assigned = updated
                            .name
                            .clone()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| agent.pane_id.clone());
                        {
                            let mut store = state.store();
                            let _ = store.update_instance_current_name(
                                &cand.instance.instance_id,
                                &assigned,
                                now,
                            );
                        }
                        if let Some(rec) = inst_by_pane.get_mut(&agent.pane_id) {
                            rec.current_name = Some(assigned.clone());
                        }
                        agents[cand.index] = updated;
                        warnings.push(format!(
                            "{reason}; fell back to default name '{assigned}' for {}.",
                            agent.pane_id
                        ));
                    }
                    Err(e) => {
                        warnings.push(format!(
                            "{reason}; automatic fallback naming for {} failed: {}",
                            agent.pane_id, e.message
                        ));
                    }
                }
            }
        } else if is_replaced {
            // Same-pane incarnation replacement with NO remembered long-term card: wipe stale
            // ephemeral card tokens (`doing`, `short`, `role`) AND reset any unremembered old
            // custom `full_name` back to the first conflict-free default auto-name so restarted
            // instances never inherit old identity or in-progress state (#22).
            let raw_cands = auto_name_candidates_with_rule(
                cand.cwd.as_deref(),
                home.as_deref(),
                &agent.kind,
                cfg.naming.default_full_name,
            );
            let avail_cands =
                filter_available_auto_names(raw_cands, session.host, agents, &agent.pane_id, None);
            let cur_name = effective_current_name(session.host, &agent);
            let needs_name_reset =
                match (cur_name.as_deref(), avail_cands.first().map(String::as_str)) {
                    (Some(cur), Some(def)) => cur != def,
                    _ => false,
                };
            if !needs_name_reset && !has_doing && !has_short && !has_role {
                continue;
            }
            let clear_patch = CardPatch {
                full_name: None,
                current_name: if needs_name_reset { None } else { cur_name },
                short: has_short.then_some(None),
                role: has_role.then_some(None),
                doing: has_doing.then_some(None),
                auto_name_candidates: avail_cands,
                codex_thread_id: None,
                now_ms: now,
            };
            if let Ok(updated) = adapter.update_card(&verified, &clear_patch) {
                if let Some(name) = updated.name.as_deref().filter(|s| !s.is_empty()) {
                    {
                        let mut store = state.store();
                        let _ = store.update_instance_current_name(
                            &cand.instance.instance_id,
                            name,
                            now,
                        );
                    }
                    if let Some(rec) = inst_by_pane.get_mut(&agent.pane_id) {
                        rec.current_name = Some(name.to_string());
                    }
                }
                agents[cand.index] = updated;
            }
        }
    }

    warnings
}

pub fn handle_card(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<CardArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid card parameters: {e}"),
        )
    })?;

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let Some(op_id) = parsed.operation_id.as_deref() else {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "card requires an operation_id")
                .with_stage("admission"),
        ));
    };
    if !is_id(IdKind::Operation, op_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {op_id}"),
            )
            .with_stage("admission"),
        ));
    }

    let Some(host_kind) = parsed.caller.host else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotInHost,
                "Not inside herdr or the Herdr app (neither HERDR_ENV=1 nor HC_TERMINAL_ID is set). Start this agent inside one of them, then try again.",
            )
            .with_stage("identity"),
        ));
    };

    // 1. Validate CardPatch & long-term card inputs before touching host or store.
    if parsed.args.remember && parsed.args.forget {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "card: --remember and --forget cannot be used together",
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }
    let validated_full_name = match parsed.args.full_name.as_deref() {
        Some(n) => {
            validate_full_name_for_host(n, host_kind).map_err(|e| RpcError::application(&e))?;
            Some(n.to_string())
        }
        None => None,
    };
    let validated_short = match parsed.args.name.as_deref() {
        Some(raw) => {
            let clean = sanitize_single_line(raw).map_err(|e| RpcError::application(&e))?;
            validate_display_name(&clean).map_err(|e| RpcError::application(&e))?;
            Some(if clean.is_empty() { None } else { Some(clean) })
        }
        None => None,
    };
    let validated_role = match parsed.args.role.as_deref() {
        Some(raw) => {
            let clean = sanitize_single_line(raw).map_err(|e| RpcError::application(&e))?;
            Some(if clean.is_empty() { None } else { Some(clean) })
        }
        None => None,
    };
    let validated_doing = match parsed.args.doing.as_deref() {
        Some(raw) => {
            let clean = sanitize_single_line(raw).map_err(|e| RpcError::application(&e))?;
            Some(if clean.is_empty() { None } else { Some(clean) })
        }
        None => None,
    };

    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);

    // 2. Verify caller identity & require verified incarnation (board #43 Q1).
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;
    let Some(caller_pane) = caller.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified for card update",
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
    let Some(caller_inc) = caller_agent
        .identity_verified
        .then(|| caller_agent.incarnation.clone())
        .flatten()
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "caller in {caller_pane} lacks verified agent incarnation evidence; card update refused"
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    // 3. Reconcile workspace session & caller instance in SQLite under `session_reconcile_lock`
    //    (released BEFORE acquiring `instance_lock` to preserve strict lock hierarchy!).
    let (sess_rec, caller_inst, reconcile_status) = {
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
        let (inst, status) = store
            .reconcile_instance_with_status(
                &sess_rec.session_id,
                &caller_pane,
                &caller_agent.kind,
                &caller_inc,
                caller_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        (sess_rec, inst, status)
    };

    // 4. Serialize per-instance mutations (Level 1 lock) without holding SQLite across host calls.
    let inst_lock = state.instance_locks.lock_for(&caller_inst.instance_id);
    let _inst_guard = inst_lock.lock().unwrap_or_else(|e| e.into_inner());

    // 5. Reserve operation_id (commit pending) before any external host mutation.
    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                op_id,
                &caller_inst.instance_id,
                "card",
                &canonical_args,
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
        return replay_card_outcome(op_id, &op_state, outcome_json.as_deref(), host_kind);
    }

    // 6. Acquire `session_reconcile_lock` (Level 2 lock, strictly nested INSIDE Level 1
    //    `instance_lock`, matching `spawn.rs` / `reply.rs` and preventing concurrent name
    //    collisions between live renames and same-location long-term card auto-restores!).
    let sess_lock = state.session_reconcile_lock(&caller.session);
    let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

    // 7. Revalidate live caller instance immediately before mutating host metadata or store.
    let fresh =
        match match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
            Some(res) => res,
            None => adapter.identify_caller(&parsed.caller, peer.pid, now),
        } {
            Ok(c) => c,
            Err(e) => {
                finish_card_error(state, op_id, "failed", &e, now);
                return Err(RpcError::application(&e));
            }
        };
    let same_live = fresh.pane_id.as_deref() == Some(caller_pane.as_str())
        && fresh.agent.as_ref().is_some_and(|a| {
            a.identity_verified
                && a.kind == caller_agent.kind
                && a.incarnation.as_ref() == Some(&caller_inc)
        });
    if !same_live {
        let err = PatmatError::new(
            ErrorCode::StaleInstance,
            format!("caller instance in {caller_pane} changed before card update"),
        )
        .with_stage("identity")
        .with_host(host_kind.as_str())
        .with_operation_id(op_id);
        finish_card_error(state, op_id, "failed", &err, now);
        return Err(RpcError::application(&err));
    }
    let live_agent = fresh.agent.unwrap();

    // 8. Authoritative sub-agent hard isolation (#22): sub-agents NEVER read/write/restore/forget
    //    `long_term_cards`. Drop `store` BEFORE any `finish_card_error` call!
    let isolation_check: Result<(bool, bool), PatmatError> = {
        let store = state.store();
        store
            .is_sub_agent_instance(&caller_inst.instance_id, &sess_rec.session_id, &caller_pane)
            .and_then(|sub| {
                store
                    .has_completed_card_operation(&caller_inst.instance_id, Some(op_id))
                    .map(|prior| (sub, prior))
            })
    };
    let (is_sub_agent, has_prior_card_op) = match isolation_check {
        Ok(v) => v,
        Err(e) => {
            finish_card_error(state, op_id, "failed", &e, now);
            return Err(RpcError::application(&e));
        }
    };

    if is_sub_agent && parsed.args.uses_long_term_card() {
        let err = PatmatError::new(
            ErrorCode::NotAuthorized,
            "Sub-agents cannot remember or forget long-term cards; only Main Agents may manage long-term cards.",
        )
        .with_stage("auth")
        .with_host(host_kind.as_str())
        .with_operation_id(op_id)
        .normalized();
        finish_card_error(state, op_id, "failed", &err, now);
        return Err(RpcError::application(&err));
    }

    // 9. Resolve canonical `(project_root, worktree_root, kind)` for Main Agents.
    //    `card` MUST NEVER be blocked by config errors or strict card mode (#21 AC3).
    let (cfg, cfg_warn) = load_patmat_config_or_warn(&state.paths);
    let mut warnings = Vec::new();
    if let Some(w) = cfg_warn {
        warnings.push(w);
    }

    let agent_cwd = live_agent
        .raw
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or(parsed.caller.cwd.as_deref());

    let ltc_key = if is_sub_agent {
        None
    } else if parsed.args.uses_long_term_card() {
        let Some(cwd) = agent_cwd else {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "Cannot determine working directory (cwd) to remember or forget a long-term card.",
            )
            .with_stage("validation")
            .with_host(host_kind.as_str())
            .with_operation_id(op_id);
            finish_card_error(state, op_id, "failed", &err, now);
            return Err(RpcError::application(&err));
        };
        match LongTermCardKey::resolve_from_cwd(cwd, &live_agent.kind) {
            Ok(key) => Some(key),
            Err(e) => {
                let err = e.with_host(host_kind.as_str()).with_operation_id(op_id);
                finish_card_error(state, op_id, "failed", &err, now);
                return Err(RpcError::application(&err));
            }
        }
    } else {
        agent_cwd.and_then(|cwd| LongTermCardKey::resolve_from_cwd(cwd, &live_agent.kind).ok())
    };

    // 10. Fast path: `card --forget` with NO live card field edits (and NOT a same-pane
    //     replacement that still needs stale old-instance card cleanup!) only clears
    //     `long_term_cards` atomically without mutating host pane metadata.
    let is_replaced = reconcile_status.is_replaced();
    let has_field_updates = validated_full_name.is_some()
        || validated_short.is_some()
        || validated_role.is_some()
        || validated_doing.is_some();
    if parsed.args.forget && !has_field_updates && !is_replaced {
        let key = ltc_key
            .as_ref()
            .expect("forget requires validated ltc_key for Main Agent");
        let tokens = live_agent.raw.get("tokens");
        let current_name_opt = effective_current_name(host_kind, &live_agent);
        let display_full_name = current_name_opt
            .clone()
            .unwrap_or_else(|| caller_pane.clone());
        let current_short = token_non_empty(tokens, "short");
        let current_role = token_non_empty(tokens, "role");
        let current_doing = token_non_empty(tokens, "doing");

        let mut final_result: Option<CardResult> = None;
        let commit_res = {
            let mut store = state.store();
            store.complete_card_update_with_long_term(
                op_id,
                &caller_inst.instance_id,
                &sess_rec.session_id,
                &caller_pane,
                current_name_opt.as_deref(),
                Some(LongTermCardMutation::Forget { key }),
                now_utc_ms(),
                |deleted| {
                    let res = CardResult {
                        operation_id: op_id.to_string(),
                        instance_id: Some(caller_inst.instance_id.clone()),
                        pane_id: caller_pane.clone(),
                        full_name: display_full_name.clone(),
                        short: current_short.clone(),
                        role: current_role.clone(),
                        doing: current_doing.clone(),
                        agent: live_agent.raw.clone(),
                        session: SessionSummary {
                            host: caller.session.host,
                            name: Some(caller.session.session_name.clone()),
                            endpoint: Some(caller.session.endpoint.clone()),
                        },
                        warnings: warnings.clone(),
                        long_term_card: Some(LongTermCardSummary {
                            action: if deleted {
                                "forgotten".to_string()
                            } else {
                                "not_found".to_string()
                            },
                            project_root: key.project_root.clone(),
                            worktree_root: key.worktree_root.clone(),
                            kind: key.kind.clone(),
                            full_name: None,
                            short: None,
                            role: None,
                        }),
                    };
                    let json = serde_json::to_string(&res).map_err(|e| {
                        PatmatError::new(ErrorCode::InternalError, e.to_string())
                            .with_stage("store")
                    })?;
                    final_result = Some(res);
                    Ok(json)
                },
            )
        };
        match commit_res {
            Ok(_) => {
                let res = final_result.expect("outcome built on commit");
                if res
                    .long_term_card
                    .as_ref()
                    .is_some_and(|l| l.action == "forgotten")
                {
                    state.wake_discovery();
                }
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
            Err(e) if e.code == ErrorCode::NotAuthorized => {
                let err = e.with_host(host_kind.as_str()).with_operation_id(op_id);
                finish_card_error(state, op_id, "failed", &err, now);
                return Err(RpcError::application(&err));
            }
            Err(e) => {
                let store_err = PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!("failed to forget long-term card: {}", e.message),
                )
                .with_stage("store")
                .with_host(host_kind.as_str())
                .with_operation_id(op_id);
                finish_card_error(state, op_id, "failed", &store_err, now);
                return Err(RpcError::application(&store_err));
            }
        }
    }

    // 11. Determine whether this is a newly observed / restarted Main Agent eligible for
    //     long-term card auto-restore merge (never for sub-agents, `--forget`, or explicit
    //     `--full-name` override).
    let mut restore_ltc = if !is_sub_agent && !parsed.args.forget && validated_full_name.is_none() {
        let eligible_blank = !has_patmat_card(host_kind, &live_agent) && !has_prior_card_op;
        if is_replaced || eligible_blank {
            if let Some(key) = ltc_key.as_ref() {
                let store = state.store();
                match store.get_long_term_card(key) {
                    Ok(Some(ltc))
                        if reconcile_status.is_new()
                            || caller_inst.first_seen_at >= ltc.created_at =>
                    {
                        Some(ltc)
                    }
                    _ => None,
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // Fetch live session roster under `session_reconcile_lock` whenever checking explicit rename
    // conflicts, auto-restoring a long-term card, or resetting a replaced pane's unremembered name
    // (NO SQLite lock held).
    // - Explicit `--full-name`: fail CLOSED if live roster inspection fails so a rename can never
    //   bypass same-session (including `dsh`) duplicate checks.
    // - Automatic long-term card restore: NEVER blindly claim `ltc.full_name` when live roster
    //   inspection fails; conservatively skip long-term restore and emit a warning instead.
    let need_live_roster = validated_full_name.is_some() || restore_ltc.is_some() || is_replaced;
    let live_roster: Vec<HostAgent> = if need_live_roster {
        match adapter.roster(&caller.session, now) {
            Ok(r) => dsh::augment_roster(state, &caller.session, r),
            Err(e) => {
                if validated_full_name.is_some() {
                    let err = e
                        .with_stage("card")
                        .with_host(host_kind.as_str())
                        .with_operation_id(op_id);
                    finish_card_error(state, op_id, "failed", &err, now);
                    return Err(RpcError::application(&err));
                }
                if let Some(ltc) = restore_ltc.take() {
                    warnings.push(format!(
                        "Could not verify live session roster for long-term card '{}' ({}); skipping automatic long-term card restore.",
                        ltc.full_name, e.message
                    ));
                }
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    // Unified same-session full_name conflict check (`OperationConflict`, exit 11) across herdr,
    // hc, and dsh under `session_reconcile_lock` before any host mutation.
    if let Some(want) = validated_full_name.as_deref() {
        if find_name_conflict(&live_roster, &caller_pane, want).is_some() {
            let err = PatmatError::new(
                ErrorCode::OperationConflict,
                format!("another agent is named {want}"),
            )
            .with_stage("card")
            .with_host(host_kind.as_str())
            .with_operation_id(op_id)
            .normalized();
            finish_card_error(state, op_id, "failed", &err, now);
            return Err(RpcError::application(&err));
        }
    }

    // 12. Build CardPatch, applying atomic long-term card restore when eligible and conflict-free,
    //     and ALWAYS clearing stale old-instance state (`doing`/`short`/`role` + unremembered
    //     custom `full_name`) on same-pane incarnation replacement (`is_replaced == true`).
    let home = std::env::var("HOME").ok();
    let raw_auto_cands = auto_name_candidates_with_rule(
        agent_cwd,
        home.as_deref(),
        &live_agent.kind,
        cfg.naming.default_full_name,
    );

    let tokens_before = live_agent.raw.get("tokens");
    let has_doing_before = token_non_empty(tokens_before, "doing").is_some();
    let has_short_before = token_non_empty(tokens_before, "short").is_some();
    let has_role_before = token_non_empty(tokens_before, "role").is_some();

    let mut effective_full_name = validated_full_name.clone();
    let mut effective_current = effective_current_name(host_kind, &live_agent);
    let mut effective_short = validated_short.clone();
    let mut effective_role = validated_role.clone();
    let mut effective_doing = validated_doing.clone();
    let mut auto_candidates = raw_auto_cands.clone();
    let mut restoring_ltc_name: Option<String> = None;

    if let Some(ltc) = restore_ltc.as_ref() {
        let host_name_ok = validate_full_name_for_host(&ltc.full_name, host_kind).is_ok();
        let conflict_owner = find_name_conflict(&live_roster, &caller_pane, &ltc.full_name)
            .map(|o| o.pane_id.clone());
        if host_name_ok && conflict_owner.is_none() {
            effective_full_name = Some(ltc.full_name.clone());
            restoring_ltc_name = Some(ltc.full_name.clone());
            if effective_short.is_none() {
                if ltc.short.is_some() {
                    effective_short = Some(ltc.short.clone());
                } else if is_replaced || has_short_before {
                    effective_short = Some(None);
                }
            }
            if effective_role.is_none() {
                if ltc.role.is_some() {
                    effective_role = Some(ltc.role.clone());
                } else if is_replaced || has_role_before {
                    effective_role = Some(None);
                }
            }
            if effective_doing.is_none() && (is_replaced || has_doing_before) {
                effective_doing = Some(None);
            }
        } else {
            // Conflict fallback: never steal the live colleague's name or partially apply the
            // conflicting long-term card; force a conflict-free default name and warn.
            effective_current = None;
            auto_candidates = filter_available_auto_names(
                raw_auto_cands.clone(),
                host_kind,
                &live_roster,
                &caller_pane,
                Some(&ltc.full_name),
            );
            if effective_short.is_none() && (is_replaced || has_short_before) {
                effective_short = Some(None);
            }
            if effective_role.is_none() && (is_replaced || has_role_before) {
                effective_role = Some(None);
            }
            if effective_doing.is_none() && (is_replaced || has_doing_before) {
                effective_doing = Some(None);
            }
            let reason = if let Some(owner_pane) = conflict_owner {
                format!(
                    "Long-term card name '{}' is already in use by {owner_pane}; using default name instead.",
                    ltc.full_name
                )
            } else {
                format!(
                    "Long-term card name '{}' is reserved on {}; using default name instead.",
                    ltc.full_name,
                    host_kind.as_str()
                )
            };
            warnings.push(reason);
        }
    } else if is_replaced {
        // Same-pane incarnation replacement without restoring a long-term card (either none saved,
        // `--forget`, explicit `--full-name` override, or roster inspection failed):
        // - NEVER inherit stale `doing`, `short`, or `role` unless explicitly provided in this call.
        // - If no explicit `--full-name` was given, reset any unremembered custom `full_name` back
        //   to the first conflict-free default auto-name (avoiding a no-op self-rename when the
        //   existing pane name already equals that default).
        if effective_full_name.is_none() {
            let avail_cands = filter_available_auto_names(
                raw_auto_cands.clone(),
                host_kind,
                &live_roster,
                &caller_pane,
                None,
            );
            let needs_name_reset = match (
                effective_current.as_deref(),
                avail_cands.first().map(String::as_str),
            ) {
                (Some(cur), Some(def)) => cur != def,
                _ => false,
            };
            if needs_name_reset {
                effective_current = None;
            }
            auto_candidates = avail_cands;
        }
        if effective_short.is_none() && has_short_before {
            effective_short = Some(None);
        }
        if effective_role.is_none() && has_role_before {
            effective_role = Some(None);
        }
        if effective_doing.is_none() && has_doing_before {
            effective_doing = Some(None);
        }
    }

    let codex_thread_id = if host_kind == HostKind::Herdr {
        parsed.caller.thread_id.clone()
    } else {
        None
    };

    let patch = CardPatch {
        full_name: effective_full_name.clone(),
        current_name: effective_current,
        short: effective_short,
        role: effective_role,
        doing: effective_doing,
        auto_name_candidates: auto_candidates,
        codex_thread_id: codex_thread_id.clone(),
        now_ms: now,
    };
    let verified = VerifiedInstance {
        instance_id: caller_inst.instance_id.clone(),
        session: caller.session.clone(),
        pane_id: caller_pane.clone(),
        kind: live_agent.kind.clone(),
        incarnation: caller_inc.clone(),
    };

    // 13. Execute HostAdapter::update_card (NO SQLite transaction held).
    //     If an automatic long-term card restore raced with an external host rename and got
    //     `OperationConflict`, degrade cleanly to a conflict-free default name + warning.
    let mut expected_explicit_name = validated_full_name.clone();
    let update_attempt = match dsh::update_card_if_dsh(state, &verified, &patch) {
        Some(res) => res,
        None => adapter.update_card(&verified, &patch),
    };
    let mut updated = match update_attempt {
        Ok(a) => a,
        Err(e)
            if e.code == ErrorCode::OperationConflict
                && validated_full_name.is_none()
                && restoring_ltc_name.is_some() =>
        {
            let conflicted_name = restoring_ltc_name.take().unwrap();
            warnings.push(format!(
                "Long-term card name '{conflicted_name}' is already in use by another live agent; using default name instead."
            ));
            let fallback_patch = CardPatch {
                full_name: None,
                current_name: None,
                short: if validated_short.is_some() {
                    validated_short.clone()
                } else if is_replaced || has_short_before {
                    Some(None)
                } else {
                    None
                },
                role: if validated_role.is_some() {
                    validated_role.clone()
                } else if is_replaced || has_role_before {
                    Some(None)
                } else {
                    None
                },
                doing: if validated_doing.is_some() {
                    validated_doing.clone()
                } else if is_replaced || has_doing_before {
                    Some(None)
                } else {
                    None
                },
                auto_name_candidates: filter_available_auto_names(
                    raw_auto_cands,
                    host_kind,
                    &live_roster,
                    &caller_pane,
                    Some(&conflicted_name),
                ),
                codex_thread_id,
                now_ms: now,
            };
            expected_explicit_name = None;
            match match dsh::update_card_if_dsh(state, &verified, &fallback_patch) {
                Some(res) => res,
                None => adapter.update_card(&verified, &fallback_patch),
            } {
                Ok(a) => a,
                Err(fallback_err) => {
                    let err = fallback_err.with_operation_id(op_id);
                    finish_card_error(state, op_id, "failed", &err, now);
                    return Err(RpcError::application(&err));
                }
            }
        }
        Err(e) => {
            let definitive_failure = matches!(
                e.code,
                ErrorCode::InvalidArgument
                    | ErrorCode::OperationConflict
                    | ErrorCode::TargetNotFound
                    | ErrorCode::Blocked
                    | ErrorCode::CapabilityUnverified
            );
            if definitive_failure {
                let err = e.with_operation_id(op_id);
                finish_card_error(state, op_id, "failed", &err, now);
                return Err(RpcError::application(&err));
            }
            let unknown_err = PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("card update outcome is unknown: {}", e.message),
            )
            .with_stage("card")
            .with_host(host_kind.as_str())
            .with_operation_id(op_id)
            .with_next_step("Inspect the roster with patmat who before retrying.");
            finish_card_error(state, op_id, "unknown", &unknown_err, now);
            return Err(RpcError::application(&unknown_err));
        }
    };

    // 13b. Phase 2 #28: scrub any leftover sub-agent progress tokens if a Main Agent now
    //      occupies a reused pane/terminal.
    if !is_sub_agent && has_any_progress_tokens(&updated.raw) {
        let addr = HostAddress {
            session: caller.session.clone(),
            pane_id: caller_pane.clone(),
        };
        let _ = adapter.project_progress(&addr, &ProgressProjectionPatch::clear(now));
        apply_projection_tokens_to_raw(&mut updated.raw, None);
    }

    // 14. Verify host projection matches the requested update.
    let projected_name = updated
        .name
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| expected_explicit_name.clone())
        .unwrap_or_else(|| caller_pane.clone());
    if updated.pane_id != caller_pane
        || expected_explicit_name
            .as_deref()
            .is_some_and(|want| projected_name != want)
    {
        let err = PatmatError::new(
            ErrorCode::OperationUnknown,
            format!("host projection for {caller_pane} did not confirm the requested card update"),
        )
        .with_stage("card")
        .with_host(host_kind.as_str())
        .with_operation_id(op_id);
        finish_card_error(state, op_id, "unknown", &err, now);
        return Err(RpcError::application(&err));
    }

    let tokens = updated.raw.get("tokens");
    let projected_short = token_non_empty(tokens, "short");
    let projected_role = token_non_empty(tokens, "role");
    let projected_doing = token_non_empty(tokens, "doing");

    if parsed.args.remember {
        if let Err(e) = validate_full_name_for_host(&projected_name, host_kind) {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Cannot remember long-term card without a valid agent full name for {} (got '{projected_name}'): {}; pass --full-name.",
                    host_kind.as_str(),
                    e.message
                ),
            )
            .with_stage("validation")
            .with_host(host_kind.as_str())
            .with_operation_id(op_id);
            finish_card_error(state, op_id, "failed", &err, now);
            return Err(RpcError::application(&err));
        }
    }

    // 15. Persist updated `current_name`, optional `long_term_cards` mutation (`--remember` or
    //     `--forget`), and completed operation atomically in one SQLite transaction.
    let ltc_mutation = if parsed.args.remember {
        let key = ltc_key
            .as_ref()
            .expect("remember requires validated ltc_key for Main Agent");
        Some(LongTermCardMutation::Upsert {
            key,
            full_name: &projected_name,
            short: projected_short.as_deref(),
            role: projected_role.as_deref(),
        })
    } else if parsed.args.forget {
        let key = ltc_key
            .as_ref()
            .expect("forget requires validated ltc_key for Main Agent");
        Some(LongTermCardMutation::Forget { key })
    } else {
        None
    };

    let mut committed_result: Option<CardResult> = None;
    let commit_res = {
        let mut store = state.store();
        store.complete_card_update_with_long_term(
            op_id,
            &caller_inst.instance_id,
            &sess_rec.session_id,
            &caller_pane,
            Some(&projected_name),
            ltc_mutation,
            now_utc_ms(),
            |acted| {
                let long_term_card = if parsed.args.remember {
                    let key = ltc_key.as_ref().unwrap();
                    Some(LongTermCardSummary {
                        action: "remembered".to_string(),
                        project_root: key.project_root.clone(),
                        worktree_root: key.worktree_root.clone(),
                        kind: key.kind.clone(),
                        full_name: Some(projected_name.clone()),
                        short: projected_short.clone(),
                        role: projected_role.clone(),
                    })
                } else if parsed.args.forget {
                    let key = ltc_key.as_ref().unwrap();
                    Some(LongTermCardSummary {
                        action: if acted {
                            "forgotten".to_string()
                        } else {
                            "not_found".to_string()
                        },
                        project_root: key.project_root.clone(),
                        worktree_root: key.worktree_root.clone(),
                        kind: key.kind.clone(),
                        full_name: None,
                        short: None,
                        role: None,
                    })
                } else {
                    None
                };
                let res = CardResult {
                    operation_id: op_id.to_string(),
                    instance_id: Some(caller_inst.instance_id.clone()),
                    pane_id: caller_pane.clone(),
                    full_name: projected_name.clone(),
                    short: projected_short.clone(),
                    role: projected_role.clone(),
                    doing: projected_doing.clone(),
                    agent: updated.raw.clone(),
                    session: SessionSummary {
                        host: caller.session.host,
                        name: Some(caller.session.session_name.clone()),
                        endpoint: Some(caller.session.endpoint.clone()),
                    },
                    warnings: warnings.clone(),
                    long_term_card,
                };
                let json = serde_json::to_string(&res).map_err(|e| {
                    PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("store")
                })?;
                committed_result = Some(res);
                Ok(json)
            },
        )
    };
    if let Err(e) = commit_res {
        if e.code == ErrorCode::NotAuthorized {
            let err = e.with_host(host_kind.as_str()).with_operation_id(op_id);
            finish_card_error(state, op_id, "failed", &err, now);
            return Err(RpcError::application(&err));
        }
        let store_err = PatmatError::new(
            ErrorCode::StoreFailure,
            format!(
                "failed to commit card update after host projection: {}",
                e.message
            ),
        )
        .with_stage("store")
        .with_host(host_kind.as_str())
        .with_operation_id(op_id)
        .with_next_step("The host card may already be updated; check with patmat who.");
        return Err(RpcError::application(&store_err));
    }

    state.wake_discovery();

    let result = committed_result.expect("CardResult built on commit");
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn token_non_empty(tokens: Option<&Value>, key: &str) -> Option<String> {
    tokens?
        .get(key)?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn finish_card_error(
    state: &DaemonState,
    op_id: &str,
    op_state: &str,
    err: &PatmatError,
    now_ms: i64,
) {
    let err_json = Some(err.to_persisted_json().to_string());
    let mut store = state.store();
    let _ = store.finish_operation(op_id, op_state, None, err_json.as_deref(), now_ms);
}

fn replay_card_outcome(
    op_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
    host_kind: HostKind,
) -> Result<Value, RpcError> {
    if op_state == "completed" {
        if let Some(json) = outcome_json {
            if let Ok(res) = serde_json::from_str::<CardResult>(json) {
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
        }
    }
    if op_state == "failed" {
        if let Some(json) = outcome_json {
            if let Ok(err) = serde_json::from_str::<PatmatError>(json) {
                return Err(RpcError::application(&err));
            }
        }
    }
    Err(RpcError::application(
        &PatmatError::new(
            ErrorCode::OperationUnknown,
            format!("card operation {op_id} is in {op_state} state; outcome is unknown"),
        )
        .with_stage("card")
        .with_host(host_kind.as_str())
        .with_operation_id(op_id)
        .with_next_step("Check the current card with patmat who before retrying."),
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Barrier};
    use std::thread;

    use patmat_core::identity::CallerClaims;
    use patmat_host::process::HostExecEnv;
    use patmat_proto::{WhoArgs, WhoResult};
    use patmat_store::Store;
    use serde_json::json;

    use crate::daemon::handlers::who::handle_who;

    fn make_state(
        tmp: &std::path::Path,
        bin_dir: &std::path::Path,
        mock_state: &std::path::Path,
    ) -> DaemonState {
        let state_dir = tmp.join("state");
        let runtime_dir = tmp.join("run");
        let config_dir = tmp.join("config");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir,
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid: unsafe { libc::geteuid() },
        };
        let exec_env = HostExecEnv {
            path: format!("{}:/opt/homebrew/bin:/usr/bin:/bin", bin_dir.display()),
            home: Some(tmp.join("home").to_string_lossy().into_owned()),
            mock_state: Some(mock_state.to_string_lossy().into_owned()),
            herdr_bin: Some(bin_dir.join("herdr")),
            hc_bin: Some(bin_dir.join("hc")),
        };
        DaemonState::new("d_card_race_test".into(), now, paths, store, exec_env)
    }

    #[test]
    fn concurrent_card_rename_and_who_long_term_restore_serialize_without_collision_or_deadlock() {
        for round in 0..4u8 {
            let tmp = tempfile::tempdir().unwrap();
            let bin_dir = tmp.path().join("bin");
            let mock_state = tmp.path().join("mock");
            let repo_dir = tmp.path().join("payments");
            fs::create_dir_all(&bin_dir).unwrap();
            fs::create_dir_all(&mock_state).unwrap();
            fs::create_dir_all(&repo_dir).unwrap();

            let sock_path = tmp.path().join("herdr.sock");
            fs::write(&sock_path, "").unwrap();
            let canon_sock = fs::canonicalize(&sock_path)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let repo_str = repo_dir.to_string_lossy().into_owned();

            // `w1:p1` is an existing colleague (`alice`); `w1:p2` is a brand-new blank Main Agent
            // at `repo_dir` (`claude`) with a saved long-term card named `payments`.
            let agents = json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p1", "name": "alice", "agent": "claude",
                            "agent_status": "idle", "cwd": "/tmp/other", "terminal_id": "term_1",
                            "agent_session": {"value": "sess-alice-1"},
                            "tokens": {"name": "alice"}
                        },
                        {
                            "pane_id": "w1:p2", "name": null, "agent": "claude",
                            "agent_status": "idle", "cwd": repo_str, "terminal_id": "term_2",
                            "agent_session": {"value": "sess-new-2"},
                            "tokens": {}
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
    sub=${{2:-}}; shift 2
    case "$sub" in
      list) cat "$state/agents.json" ;;
      get)
        target=$1
        jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] | {{result:{{agent:.}}}}' "$state/agents.json"
        ;;
      rename)
        pane=$1 newname=$2
        taken=$(jq -r --arg p "$pane" --arg n "$newname" '[.result.agents[] | select(.pane_id != $p and .name == $n)] | length' "$state/agents.json")
        if [ "$taken" -gt 0 ]; then
          printf '{{"error":{{"code":"agent_name_taken","message":"another agent is named %s"}}}}\n' "$newname" >&2
          exit 1
        fi
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{{"result":{{"ok":true}}}}\n'
        ;;
    esac
    ;;
  pane)
    if [ "${{2:-}}" = report-metadata ]; then
      pane=$3; shift 3
      tmp=$(mktemp)
      cp "$state/agents.json" "$tmp"
      while [ $# -gt 0 ]; do
        case "$1" in
          --token)
            kv=$2; k=${{kv%%=*}}; v=${{kv#*=}}
            jq --arg p "$pane" --arg k "$k" --arg v "$v" '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {{}}) + {{($k): $v}}) else . end)' "$tmp" >"$tmp.2"
            mv "$tmp.2" "$tmp"
            shift 2 ;;
          --clear-token)
            k=$2
            jq --arg p "$pane" --arg k "$k" '.result.agents |= map(if .pane_id == $p then del(.tokens[$k]) else . end)' "$tmp" >"$tmp.2"
            mv "$tmp.2" "$tmp"
            shift 2 ;;
          --source|--ttl-ms) shift 2 ;;
          *) shift ;;
        esac
      done
      mv "$tmp" "$state/agents.json"
      printf '{{"result":{{"ok":true}}}}\n'
    fi
    ;;
esac
"#,
                sock = canon_sock
            );
            let herdr_bin = bin_dir.join("herdr");
            fs::write(&herdr_bin, herdr_script).unwrap();
            fs::set_permissions(&herdr_bin, fs::Permissions::from_mode(0o755)).unwrap();

            let state = Arc::new(make_state(tmp.path(), &bin_dir, &mock_state));
            {
                let mut store = state.store();
                let key = LongTermCardKey::resolve_from_cwd(&repo_str, "claude").unwrap();
                store
                    .upsert_long_term_card(&key, "payments", Some("支付"), Some("支付网关"), 1_000)
                    .unwrap();
            }

            let peer = PeerCreds {
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
                pid: Some(std::process::id()),
            };
            let barrier = Arc::new(Barrier::new(2));

            let s1 = Arc::clone(&state);
            let b1 = Arc::clone(&barrier);
            let sock1 = canon_sock.clone();
            let t_card = thread::spawn(move || {
                b1.wait();
                if round % 2 == 1 {
                    thread::sleep(std::time::Duration::from_millis(15));
                }
                let params = serde_json::to_value(OrdinaryParams {
                    operation_id: Some(format!("op_{:032x}", 0xA000u128 + round as u128)),
                    caller: CallerClaims {
                        host: Some(HostKind::Herdr),
                        pane_id: Some("w1:p1".into()),
                        socket_path: Some(sock1),
                        ..CallerClaims::default()
                    },
                    args: CardArgs {
                        full_name: Some("payments".into()),
                        ..CardArgs::default()
                    },
                })
                .unwrap();
                handle_card(&s1, ClientKind::Cli, peer, params)
            });

            let s2 = Arc::clone(&state);
            let b2 = Arc::clone(&barrier);
            let sock2 = canon_sock.clone();
            let t_who = thread::spawn(move || {
                b2.wait();
                if round % 2 == 0 {
                    thread::sleep(std::time::Duration::from_millis(15));
                }
                let params = serde_json::to_value(OrdinaryParams {
                    operation_id: None,
                    caller: CallerClaims {
                        host: Some(HostKind::Herdr),
                        pane_id: Some("w1:p2".into()),
                        socket_path: Some(sock2),
                        ..CallerClaims::default()
                    },
                    args: WhoArgs::default(),
                })
                .unwrap();
                handle_who(&s2, ClientKind::Cli, peer, params)
            });

            let card_res = t_card.join().expect("card thread panicked");
            let who_res = t_who.join().expect("who thread panicked");
            let who_val: WhoResult = serde_json::from_value(who_res.unwrap()).unwrap();

            // Inspect final host roster: strictly ONE pane may own `payments` (zero duplicates!).
            let final_agents: Value =
                serde_json::from_str(&fs::read_to_string(mock_state.join("agents.json")).unwrap())
                    .unwrap();
            let arr = final_agents["result"]["agents"].as_array().unwrap();
            let payments_owners: Vec<&str> = arr
                .iter()
                .filter(|a| a["name"].as_str() == Some("payments"))
                .map(|a| a["pane_id"].as_str().unwrap())
                .collect();
            assert_eq!(
                payments_owners.len(),
                1,
                "round {round}: strictly one pane must own 'payments', got {arr:?}"
            );

            match card_res {
                Ok(val) => {
                    let cres: CardResult = serde_json::from_value(val).unwrap();
                    assert_eq!(cres.full_name, "payments");
                    assert_eq!(payments_owners, vec!["w1:p1"]);
                    let p2 = arr.iter().find(|a| a["pane_id"] == "w1:p2").unwrap();
                    assert_ne!(p2["name"].as_str(), Some("payments"));
                    assert!(p2["tokens"].get("role").is_none());
                    assert!(
                        !who_val.warnings.is_empty(),
                        "who must emit collision fallback warning when card won 'payments'"
                    );
                }
                Err(rpc_err) => {
                    let pe = rpc_err.into_patmat_error();
                    assert_eq!(
                        pe.code,
                        ErrorCode::OperationConflict,
                        "losing card rename must fail with operation_conflict (exit 11), got {pe:?}"
                    );
                    assert_eq!(pe.exit_code, 11);
                    assert_eq!(payments_owners, vec!["w1:p2"]);
                }
            }
        }
    }

    #[test]
    fn roster_failure_fails_closed_on_explicit_rename_and_skips_blind_ltc_restore() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let mock_state = tmp.path().join("mock");
        let repo_dir = tmp.path().join("alpha-proj");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();
        fs::create_dir_all(&repo_dir).unwrap();

        let sock_path = tmp.path().join("herdr.sock");
        fs::write(&sock_path, "").unwrap();
        let canon_sock = fs::canonicalize(&sock_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let repo_str = repo_dir.to_string_lossy().into_owned();

        let agents = json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1", "name": "alice", "agent": "claude",
                        "agent_status": "idle", "cwd": "/tmp/other", "terminal_id": "term_1",
                        "agent_session": {"value": "sess-alice-1"},
                        "tokens": {"name": "alice"}
                    },
                    {
                        "pane_id": "w1:p2", "name": null, "agent": "claude",
                        "agent_status": "idle", "cwd": repo_str, "terminal_id": "term_2",
                        "agent_session": {"value": "sess-fresh-2"},
                        "tokens": {}
                    }
                ]
            }
        });
        fs::write(mock_state.join("agents.json"), agents.to_string()).unwrap();

        // Mock `herdr` where `agent list` fails on the 3rd call (inside `handle_card`'s
        // `adapter.roster` conflict check after the two `identify_caller` calls).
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
    sub=${{2:-}}; shift 2
    case "$sub" in
      list)
        n=$(cat "$state/list_calls" 2>/dev/null || echo 0)
        n=$((n + 1))
        printf '%s\n' "$n" >"$state/list_calls"
        fail_on=$(cat "$state/fail_list_on" 2>/dev/null || echo 0)
        if [ "$n" = "$fail_on" ]; then
          printf '{{"error":{{"code":"unavailable","message":"transient roster failure"}}}}\n' >&2
          exit 1
        fi
        cat "$state/agents.json"
        ;;
      get)
        target=$1
        jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] | {{result:{{agent:.}}}}' "$state/agents.json"
        ;;
      rename)
        pane=$1 newname=$2
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{{"result":{{"ok":true}}}}\n'
        ;;
    esac
    ;;
  pane)
    if [ "${{2:-}}" = report-metadata ]; then
      pane=$3; shift 3
      tmp=$(mktemp)
      cp "$state/agents.json" "$tmp"
      while [ $# -gt 0 ]; do
        case "$1" in
          --token)
            kv=$2; k=${{kv%%=*}}; v=${{kv#*=}}
            jq --arg p "$pane" --arg k "$k" --arg v "$v" '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {{}}) + {{($k): $v}}) else . end)' "$tmp" >"$tmp.2"
            mv "$tmp.2" "$tmp"
            shift 2 ;;
          --clear-token)
            k=$2
            jq --arg p "$pane" --arg k "$k" '.result.agents |= map(if .pane_id == $p then del(.tokens[$k]) else . end)' "$tmp" >"$tmp.2"
            mv "$tmp.2" "$tmp"
            shift 2 ;;
          --source|--ttl-ms) shift 2 ;;
          *) shift ;;
        esac
      done
      mv "$tmp" "$state/agents.json"
      printf '{{"result":{{"ok":true}}}}\n'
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
        {
            let mut store = state.store();
            let key = LongTermCardKey::resolve_from_cwd(&repo_str, "claude").unwrap();
            store
                .upsert_long_term_card(&key, "custom-saved", Some("长卡"), Some("长期职责"), 1_000)
                .unwrap();
        }
        let peer = PeerCreds {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };

        // 1. Explicit rename (`--full-name bob`): MUST FAIL CLOSED when `adapter.roster` errors,
        //    with ZERO `agent rename` or `report-metadata` calls!
        fs::write(mock_state.join("list_calls"), "0").unwrap();
        fs::write(mock_state.join("fail_list_on"), "3").unwrap();
        let rename_params = serde_json::to_value(OrdinaryParams {
            operation_id: Some("op_0000000000000000000000000000f401".into()),
            caller: CallerClaims {
                host: Some(HostKind::Herdr),
                pane_id: Some("w1:p1".into()),
                socket_path: Some(canon_sock.clone()),
                ..CallerClaims::default()
            },
            args: CardArgs {
                full_name: Some("bob".into()),
                ..CardArgs::default()
            },
        })
        .unwrap();
        let err = handle_card(&state, ClientKind::Cli, peer, rename_params)
            .unwrap_err()
            .into_patmat_error();
        assert_eq!(err.code, ErrorCode::HostUnavailable);
        let log1 = fs::read_to_string(mock_state.join("herdr.log")).unwrap_or_default();
        assert!(
            !log1.contains("agent rename") && !log1.contains("report-metadata"),
            "explicit rename MUST fail closed with zero host mutations on roster error: {log1}"
        );

        // 2. Auto-restore path (`card --doing work` on fresh blank Main Agent): when `adapter.roster`
        //    fails, MUST NOT blindly claim `custom-saved`; skips automatic long-term restore with
        //    warning and falls back to default auto-name (`alpha-proj`).
        fs::write(mock_state.join("list_calls"), "0").unwrap();
        fs::write(mock_state.join("fail_list_on"), "3").unwrap();
        let restore_params = serde_json::to_value(OrdinaryParams {
            operation_id: Some("op_0000000000000000000000000000f402".into()),
            caller: CallerClaims {
                host: Some(HostKind::Herdr),
                pane_id: Some("w1:p2".into()),
                socket_path: Some(canon_sock),
                ..CallerClaims::default()
            },
            args: CardArgs {
                doing: Some("work".into()),
                ..CardArgs::default()
            },
        })
        .unwrap();
        let res_val = handle_card(&state, ClientKind::Cli, peer, restore_params).unwrap();
        let res: CardResult = serde_json::from_value(res_val).unwrap();
        assert_eq!(
            res.full_name, "alpha-proj",
            "must NOT blindly claim long-term name when roster check failed: {res:?}"
        );
        assert!(res.short.is_none());
        assert!(res.role.is_none());
        assert_eq!(res.doing.as_deref(), Some("work"));
        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains("custom-saved") && w.contains("skipping automatic")),
            "expected warning explaining skipped long-term restore: {:?}",
            res.warnings
        );
    }
}
