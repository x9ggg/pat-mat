//! Global `close_agent` management handler, zero-draft-leak impact confirmation/re-verification,
//! cascade sub-agent cleanup, and confirmed true parent-exit cleanup (Phase 3 Issue #38;
//! ADR 0005, ADR 0006, ADR 0007, ADR 0008).
//!
//! Hard invariants:
//! - Centralized authorization FIRST (`authorize_management_operation`): direct IPC only,
//!   `ManagementScope::Full` required, and ambiguous-origin local confirmation BEFORE any
//!   discovery, screen read, SQLite write, or host close.
//! - Direct close ONLY when target is positively confirmed idle with zero running turns, zero
//!   open delivered asks, zero pending/unknown queue items, zero unsent draft, and zero
//!   working/impacted owned sub-agents.
//! - ZERO draft or screen text leak: screen snapshots stay strictly ephemeral in memory and are
//!   converted immediately into zero-text [`ScreenAssessment`] booleans/enums before dropping.
//! - Explicit force confirmation requires a RAM-only `confirm_snapshot_id` (`cls_<32 hex>`)
//!   bound to `(caller, target_instance_id, target_incarnation, impact_digest)` and re-verified
//!   under per-instance locks right before host close; any drift triggers re-verification with
//!   zero host closes, and stale/replacement instances are NEVER harmed.
//! - Closing a Main Agent or detecting confirmed true parent exit handles ONLY actual owned
//!   sub-agents (`spawn_relations`), in-flight turns, and pending queue items, wakes blocked
//!   waiters, notifies actual live originators per item, preserves independent colleagues, and
//!   NEVER falsely claims full success on partial close failure.
//! - Management client disconnect or temporary host unreachable NEVER triggers cascade cleanup.
//! - Lock-hierarchy safe: NEVER holds `store()` across host subprocesses, acquires multi-instance
//!   locks strictly in sorted `instance_id` order, and drops ALL instance locks strictly BEFORE
//!   waking waiters or delivering originator notifications.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use patmat_core::address::{
    ManagementCandidate, ManagementTargetQuery, parse_management_target, resolve_management_target,
};
use patmat_core::close::{
    AffectedTaskOutcomeKind, CloseImpactReason, CloseItemOutcomeKind, CloseStatus,
    SingleAgentCloseCheckInput, evaluate_single_agent_close_safety,
};
use patmat_core::envelope::{
    format_sender_desc, render_target_closed_notification_envelope, sanitize_single_line,
};
use patmat_core::error::{ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::ids::{IdKind, is_id};
use patmat_core::reattach::ExecutionOwnerKind;
use patmat_core::screen::{InputState, ScreenAssessment, ScreenPromptKind};
use patmat_core::transport::TransportChannel;
use patmat_host::herdr::{HERDR_SPAWN_TERMINAL_KIND, herdr_codex_spawn_terminal_incarnation};
use patmat_host::{
    DismissSpec, HostAdapter, HostAddress, HostAgent, VerifiedInstance, WorkspaceSession,
};
use patmat_proto::{
    ClientKind, CloseAffectedTaskOutcome, CloseAgentItemOutcome, CloseAgentParams,
    CloseAgentResult, CloseImpactScope, CloseImpactSubAgentSummary, CloseImpactTaskSummary,
    ManagementOperation, RpcError, SessionSummary, rpc_code,
};
use patmat_store::{
    ClosedInstanceTerminationSummary, InstanceRecord, NotificationJobCasKey, NotificationKind,
    OperationReservation, SessionRecord, SpawnRelationRecord, sha256_hex,
};
use serde_json::{Value, json};

use crate::daemon::dsh;
use crate::daemon::handlers::isolation;
use crate::daemon::handlers::manage::{
    DiscoveredAgent, ManagementAuthRequest, VerifiedManagementCaller,
    authorize_management_operation, classify_missing_management_target,
    discover_all_workspace_agents,
};
use crate::daemon::handlers::me::live_agent_matches_instance;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::notifications::{self, NotificationOutcome};
use crate::daemon::state::{
    CloseSnapshotConsumeCheck, CloseSnapshotConsumeOutcome, DaemonState,
    effective_close_snapshot_ttl_ms,
};
use crate::sys::{PeerCreds, daemon_now_ms, now_utc_ms, random_16};

const CLOSE_SCREEN_READ_LINES: usize = 40;
const MAX_LOCK_SET_RETRIES: usize = 3;
const PARENT_MONITOR_PROD_POLL_MS: u64 = 2_000;
const PARENT_MONITOR_TEST_IDLE_MS: u64 = 250;

static PARENT_CLEANUP_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

struct ParentCleanupGuard;
impl ParentCleanupGuard {
    fn try_enter() -> Option<Self> {
        PARENT_CLEANUP_IN_PROGRESS
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| ParentCleanupGuard)
    }
}
impl Drop for ParentCleanupGuard {
    fn drop(&mut self) {
        PARENT_CLEANUP_IN_PROGRESS.store(false, Ordering::SeqCst);
    }
}

struct ResolvedCloseTarget {
    disc: DiscoveredAgent,
    inst: InstanceRecord,
    incarnation: Incarnation,
    parent_instance_id: Option<String>,
    own_spawn_relation: Option<SpawnRelationRecord>,
}

impl ResolvedCloseTarget {
    fn agent_role(&self) -> &'static str {
        if self.parent_instance_id.is_some() {
            "sub_agent"
        } else {
            "main"
        }
    }

    fn is_dsh(&self, state: &DaemonState) -> bool {
        is_dsh_instance(
            state,
            &self.disc.session,
            &self.disc.host_agent.pane_id,
            &self.disc.host_agent.kind,
            &self.inst,
            Some(&self.incarnation),
        )
    }

    fn host_addr(&self) -> HostAddress {
        HostAddress {
            session: self.disc.session.clone(),
            pane_id: self.disc.host_agent.pane_id.clone(),
        }
    }

    fn session_summary(&self) -> SessionSummary {
        SessionSummary {
            host: self.disc.session.host,
            name: Some(self.disc.session.session_name.clone()),
            endpoint: Some(self.disc.session.endpoint.clone()),
        }
    }
}

fn is_dsh_instance(
    state: &DaemonState,
    session: &WorkspaceSession,
    pane_id: &str,
    live_kind: &str,
    inst: &InstanceRecord,
    incarnation: Option<&Incarnation>,
) -> bool {
    live_kind.eq_ignore_ascii_case("dsh")
        || inst.kind.eq_ignore_ascii_case("dsh")
        || inst.incarnation_kind == "dsh_acp"
        || incarnation.is_some_and(|i| i.kind == "dsh_acp")
        || state.dsh.has_binding_for(session, pane_id)
        || state.dsh.is_known_dsh_instance(&inst.instance_id)
}

fn extract_verified_incarnation(
    host: HostKind,
    live: &HostAgent,
    inst: &InstanceRecord,
) -> Option<Incarnation> {
    live.identity_verified
        .then(|| live.incarnation.clone())
        .flatten()
        .or_else(|| {
            if host == HostKind::Herdr
                && inst.kind == "codex"
                && inst.incarnation_kind == HERDR_SPAWN_TERMINAL_KIND
                && !inst.incarnation_value.is_empty()
            {
                herdr_codex_spawn_terminal_incarnation(live).filter(|inc| {
                    inc.kind == inst.incarnation_kind && inc.value == inst.incarnation_value
                })
            } else {
                None
            }
        })
}

fn live_matches_close_instance(
    host: HostKind,
    live: &HostAgent,
    inst: &InstanceRecord,
    expected_inc: &Incarnation,
) -> bool {
    if !live.listed || live.kind != inst.kind {
        return false;
    }
    if host == HostKind::Herdr && inst.incarnation_kind == HERDR_SPAWN_TERMINAL_KIND {
        let same_placeholder = herdr_codex_spawn_terminal_incarnation(live)
            .is_some_and(|p| p.kind == inst.incarnation_kind && p.value == inst.incarnation_value);
        let upgraded_first = live.identity_verified
            && live.incarnation.as_ref().is_some_and(|inc| {
                inc.kind == "host_session"
                    && inc.source == "herdr:codex"
                    && inc
                        .value
                        .strip_prefix(&format!("v1:{}:", inst.incarnation_value))
                        .is_some_and(|u| !u.is_empty())
            });
        return same_placeholder || upgraded_first;
    }
    live.identity_verified
        && live.incarnation.as_ref().is_some_and(|inc| {
            inc.kind == inst.incarnation_kind
                && inc.value == inst.incarnation_value
                && inc.kind == expected_inc.kind
                && inc.value == expected_inc.value
        })
}

fn format_qualified_address(
    host: HostKind,
    session_name: &str,
    full_name: Option<&str>,
    pane_id: &str,
) -> String {
    let target_part = match full_name.filter(|s| !s.is_empty()) {
        Some(n) => format!("{n}@{pane_id}"),
        None => pane_id.to_string(),
    };
    match host {
        HostKind::Herdr => format!("herdr/{session_name}/{target_part}"),
        HostKind::Hc => format!("hc/app/{target_part}"),
    }
}

fn resolve_close_target(
    state: &DaemonState,
    caller: &VerifiedManagementCaller,
    raw_to: &str,
    now_ms: i64,
) -> Result<ResolvedCloseTarget, RpcError> {
    let parsed_query = parse_management_target(raw_to).map_err(|e| RpcError::application(&e))?;
    let snapshot = discover_all_workspace_agents(state, now_ms);
    let discovery_complete = snapshot.unavailable_sessions.is_empty();
    let candidates: Vec<ManagementCandidate> = snapshot
        .agents
        .iter()
        .map(|d| d.candidate.clone())
        .collect();

    let resolved = match resolve_management_target(raw_to, &candidates, discovery_complete) {
        Ok(c) => c,
        Err(orig_err) => {
            if let Some(refined) =
                classify_missing_management_target(&parsed_query, raw_to, &snapshot.sessions)
            {
                return Err(RpcError::application(&refined));
            }
            if let ManagementTargetQuery::Instance(ref inst_id) = parsed_query {
                let ended_inst = {
                    let store = state.store();
                    store
                        .get_instance(inst_id)
                        .ok()
                        .flatten()
                        .filter(|i| i.ended_at.is_some())
                };
                if ended_inst.is_some() {
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::StaleInstance,
                            format!(
                                "target {inst_id} has already exited; run list_agents / patmat manage who to inspect live targets."
                            ),
                        )
                        .with_stage("address")
                        .with_target(raw_to),
                    ));
                }
            }
            return Err(RpcError::application(&orig_err));
        }
    };

    let target_disc = snapshot
        .agents
        .into_iter()
        .find(|d| {
            d.session_id == resolved.session_id && d.host_agent.pane_id == resolved.ordinary.pane_id
        })
        .expect("resolved management candidate came from snapshot");

    let host_kind = target_disc.session.host;
    let Some(target_inst) = target_disc.instance_rec.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "{} lacks verified agent incarnation evidence; refusing close.",
                    target_disc.entry.address
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_disc.entry.address),
        ));
    };
    let Some(incarnation) =
        extract_verified_incarnation(host_kind, &target_disc.host_agent, &target_inst)
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "{} lacks verified agent incarnation evidence; refusing close.",
                    target_disc.entry.address
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_disc.entry.address),
        ));
    };

    let (parent_instance_id, own_spawn_relation) = {
        let store = state.store();
        let parent_id = isolation::ensure_manage_target_allowed(
            &store,
            caller.management_scope,
            &target_inst.instance_id,
            &target_disc.entry.address,
            host_kind,
        )
        .map_err(|e| RpcError::application(&e))?;
        let rel = store
            .get_active_spawn_relation(&target_inst.instance_id)
            .map_err(|e| RpcError::application(&e))?;
        (parent_id, rel)
    };

    Ok(ResolvedCloseTarget {
        disc: target_disc,
        inst: target_inst,
        incarnation,
        parent_instance_id,
        own_spawn_relation,
    })
}

fn check_existing_close_replay(
    state: &DaemonState,
    op_id: &str,
    principal_id: &str,
    canonical_args: &[u8],
) -> Result<Option<(String, Option<String>)>, RpcError> {
    let args_digest = sha256_hex(canonical_args);
    let store = state.store();
    let Some(op) = store
        .get_operation(op_id)
        .map_err(|e| RpcError::application(&e))?
    else {
        return Ok(None);
    };
    let stored_digest: String = store
        .connection()
        .query_row(
            "SELECT args_sha256 FROM operations WHERE operation_id = ?1",
            [op_id],
            |row| row.get(0),
        )
        .map_err(|e| {
            RpcError::application(
                &PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!("load close operation args_sha256: {e}"),
                )
                .with_stage("store")
                .with_operation_id(op_id),
            )
        })?;
    if op.principal_id == principal_id && op.method == "close_agent" && stored_digest == args_digest
    {
        Ok(Some((op.state, op.outcome_json)))
    } else {
        Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationConflict,
                format!("operation_id {op_id} was already used for a different request"),
            )
            .with_stage("admission")
            .with_operation_id(op_id),
        ))
    }
}

fn replay_close_outcome(
    op_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
) -> Result<Value, RpcError> {
    if op_state == "completed" {
        if let Some(raw) = outcome_json {
            if let Ok(val) = serde_json::from_str::<Value>(raw) {
                return Ok(val);
            }
        }
    }
    if op_state == "failed" {
        if let Some(raw) = outcome_json {
            if let Ok(err) = serde_json::from_str::<PatmatError>(raw) {
                return Err(RpcError::application(&err));
            }
            if let Ok(val) = serde_json::from_str::<Value>(raw) {
                if val.get("status").is_some() {
                    return Ok(val);
                }
            }
        }
    }
    Err(RpcError::application(
        &PatmatError::new(
            ErrorCode::OperationUnknown,
            format!(
                "close_agent operation {op_id} is in state '{op_state}'; inspect targets with list_agents before retrying."
            ),
        )
        .with_stage("admission")
        .with_operation_id(op_id),
    ))
}

/// Live state snapshot for one owned sub-agent collected inside sorted instance locks.
struct InspectedOwnedChild {
    relation: SpawnRelationRecord,
    inst: InstanceRecord,
    address: String,
    live_state: OwnedChildLiveState,
    summary: CloseImpactSubAgentSummary,
    running_turns: Vec<CloseImpactTaskSummary>,
    pending_queue: Vec<CloseImpactTaskSummary>,
    unknown_items: Vec<CloseImpactTaskSummary>,
}

enum OwnedChildLiveState {
    LiveVerified {
        agent: Box<HostAgent>,
        incarnation: Incarnation,
    },
    AlreadyGone,
    ReplacedUntouched,
    Unreachable(String),
    IdentityUnverified,
}

type ChildCloseAttempt = Result<
    (CloseItemOutcomeKind, bool, Option<String>, String),
    (CloseItemOutcomeKind, String, String),
>;

/// Acquire sorted per-instance locks for `target_id` and all its currently active owned children,
/// looping until the child set stabilizes while holding the locks and passing the LIVE
/// `MutexGuard`s directly to `f` WITHOUT ever dropping them between child re-query, impact
/// inspection, and close execution (eliminates the lock-drop TOCTOU gap; ADR 0005 §操作边界).
fn with_close_lock_set<R>(
    state: &DaemonState,
    target_id: &str,
    is_main_agent: bool,
    f: impl FnOnce(
        Vec<MutexGuard<'_, ()>>,
        Vec<(SpawnRelationRecord, InstanceRecord)>,
    ) -> Result<R, RpcError>,
) -> Result<R, RpcError> {
    for _ in 0..MAX_LOCK_SET_RETRIES {
        let initial_children = if is_main_agent {
            let store = state.store();
            store
                .list_active_owned_children_for_parent(target_id)
                .map_err(|e| RpcError::application(&e))?
        } else {
            Vec::new()
        };
        let mut ids: Vec<String> = Vec::with_capacity(1 + initial_children.len());
        ids.push(target_id.to_string());
        for (_, ch) in &initial_children {
            ids.push(ch.instance_id.clone());
        }
        ids.sort();
        ids.dedup();

        let locks: Vec<Arc<Mutex<()>>> = ids
            .iter()
            .map(|id| state.instance_locks.lock_for(id))
            .collect();
        let guards: Vec<MutexGuard<'_, ()>> = locks
            .iter()
            .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
            .collect();

        if !is_main_agent {
            return f(guards, Vec::new());
        }

        let current_children = {
            let store = state.store();
            store
                .list_active_owned_children_for_parent(target_id)
                .map_err(|e| RpcError::application(&e))?
        };
        let covered = current_children
            .iter()
            .all(|(_, ch)| ids.binary_search(&ch.instance_id).is_ok());
        if covered {
            return f(guards, current_children);
        }
        drop(guards);
    }

    Err(RpcError::application(
        &PatmatError::new(
            ErrorCode::Busy,
            "owned sub-agent set changed repeatedly while acquiring close locks; retry shortly.",
        )
        .with_stage("close")
        .with_retry_safe(true),
    ))
}

/// Read screen strictly in memory and return ONLY the zero-text `ScreenAssessment` (dropping raw
/// ANSI/text immediately so draft text can never escape this function).
fn assess_live_screen_zero_text(
    adapter: &dyn HostAdapter,
    addr: &HostAddress,
) -> Option<ScreenAssessment> {
    let snap = adapter.read_screen(addr, CLOSE_SCREEN_READ_LINES).ok()?;
    let assessment = snap.assess_for_host();
    drop(snap);
    Some(assessment)
}

#[allow(clippy::too_many_arguments)]
fn inspect_close_impact_under_locks(
    state: &DaemonState,
    target: &ResolvedCloseTarget,
    live_target: &HostAgent,
    live_target_inc: &Incarnation,
    owned_children: Vec<(SpawnRelationRecord, InstanceRecord)>,
    now_ms: i64,
) -> Result<(CloseImpactScope, Vec<InspectedOwnedChild>), PatmatError> {
    let host_kind = target.disc.session.host;
    let adapter = state.adapter(host_kind);
    let target_addr = target.host_addr();
    let target_address_str = target.disc.entry.address.clone();
    let target_is_dsh = target.is_dsh(state);

    // 1. Read target screen in memory ONLY (NO SQLite lock held!).
    let target_screen = if target_is_dsh {
        None
    } else {
        assess_live_screen_zero_text(adapter, &target_addr)
    };

    // 2. Query target SQLite turns, open asks, pending queue, unknown items, and reservations.
    let (
        target_open_turn,
        target_open_turn_origin,
        target_open_asks,
        target_pending_queue,
        target_unknown_items,
        target_queue_paused_reason,
        target_in_progress_res,
    ) = {
        let store = state.store();
        let mt = store.get_open_managed_turn(&target.inst.instance_id)?;
        let mt_origin = match &mt {
            Some(t) => store
                .get_ask_record(&t.ask_id)?
                .map(|a| (a.from_type, a.from_id, a.from_address)),
            None => None,
        };
        let open_asks =
            store.list_open_asks_for_target_instance(&target.inst.instance_id, now_ms)?;
        let pending_q = store.list_pending_queue_items_for_target(&target.inst.instance_id)?;
        let unknown_q =
            store.list_unresolved_unknown_queue_items_for_target(&target.inst.instance_id)?;
        let paused = store
            .get_target_queue_state(&target.inst.instance_id)?
            .and_then(|s| s.paused_reason);
        let active_res = if target.parent_instance_id.is_none() {
            store.list_in_progress_spawn_reservations_for_parent(&target.inst.instance_id)?
        } else {
            Vec::new()
        };
        (
            mt, mt_origin, open_asks, pending_q, unknown_q, paused, active_res,
        )
    };

    let target_is_stopping = state.main_turn_stops.is_stopping(&target.inst.instance_id)
        || target_open_turn
            .as_ref()
            .is_some_and(|mt| mt.state == patmat_core::evidence::ManagedTurnState::Stopping);

    let target_eval = evaluate_single_agent_close_safety(SingleAgentCloseCheckInput {
        host: host_kind,
        is_dsh: target_is_dsh,
        raw_host_status: &live_target.status,
        screen: target_screen,
        has_open_managed_turn: target_open_turn.is_some(),
        open_delivered_ask_count: target_open_asks.len(),
        is_stopping: target_is_stopping,
        pending_queue_count: target_pending_queue.len(),
        unknown_delivery_count: target_unknown_items.len(),
        queue_paused: target_queue_paused_reason.is_some(),
        active_spawn_reservation_count: target_in_progress_res.len(),
    });

    let mut running_turns = Vec::new();
    if let Some(ref mt) = target_open_turn {
        let (otype, oid, oaddr) = target_open_turn_origin
            .clone()
            .unwrap_or_else(|| ("agent".into(), mt.parent_instance_id.clone(), String::new()));
        running_turns.push(CloseImpactTaskSummary {
            task_id: mt.ask_id.clone(),
            kind: "managed_turn".into(),
            target_instance_id: target.inst.instance_id.clone(),
            target_address: target_address_str.clone(),
            origin_type: otype,
            origin_id: oid,
            origin_address: if oaddr.is_empty() { None } else { Some(oaddr) },
            state: mt.state.as_str().into(),
            turn: Some(mt.turn),
        });
    }
    for ask in &target_open_asks {
        running_turns.push(CloseImpactTaskSummary {
            task_id: ask.ask_id.clone(),
            kind: "open_ask".into(),
            target_instance_id: target.inst.instance_id.clone(),
            target_address: target_address_str.clone(),
            origin_type: ask.from_type.clone(),
            origin_id: ask.from_id.clone(),
            origin_address: Some(ask.from_address.clone()),
            state: "open".into(),
            turn: None,
        });
    }

    let mut pending_queue_items: Vec<CloseImpactTaskSummary> = target_pending_queue
        .iter()
        .map(|q| CloseImpactTaskSummary {
            task_id: q.message_id.clone(),
            kind: format!("queued_{}", q.message_kind.as_str()),
            target_instance_id: q.target_instance_id.clone(),
            target_address: q.target_address.clone(),
            origin_type: q.from_type.clone(),
            origin_id: q.from_id.clone(),
            origin_address: None,
            state: q.state.as_str().into(),
            turn: None,
        })
        .collect();

    let mut unknown_delivery_items: Vec<CloseImpactTaskSummary> = target_unknown_items
        .iter()
        .map(|u| CloseImpactTaskSummary {
            task_id: u.message_id.clone(),
            kind: "delivery_unknown".into(),
            target_instance_id: u.target_instance_id.clone(),
            target_address: u.target_address.clone(),
            origin_type: u.from_type.clone(),
            origin_id: u.from_id.clone(),
            origin_address: None,
            state: u.state.as_str().into(),
            turn: None,
        })
        .collect();

    let mut impact_reasons = target_eval.reasons.clone();
    let mut push_reason = |r: CloseImpactReason| {
        if !impact_reasons.contains(&r) {
            impact_reasons.push(r);
        }
    };

    // 3. Inspect EVERY actual owned sub-agent (strictly NO SQLite lock held across host I/O!).
    let mut inspected_children = Vec::with_capacity(owned_children.len());
    let mut owned_subagent_summaries = Vec::with_capacity(owned_children.len());
    let mut working_subagent_count = 0usize;

    for (rel, child_inst) in owned_children {
        let child_addr = HostAddress {
            session: target.disc.session.clone(),
            pane_id: child_inst.pane_id.clone(),
        };
        let child_address = format_qualified_address(
            host_kind,
            &target.disc.session.session_name,
            child_inst.current_name.as_deref(),
            &child_inst.pane_id,
        );
        let child_is_dsh = is_dsh_instance(
            state,
            &target.disc.session,
            &child_inst.pane_id,
            &child_inst.kind,
            &child_inst,
            None,
        );

        let (
            child_open_turn,
            child_open_turn_origin,
            child_pending_q,
            child_unknown_q,
            child_paused,
        ) = {
            let store = state.store();
            let mt = store.get_open_managed_turn(&child_inst.instance_id)?;
            let mt_origin = match &mt {
                Some(t) => store
                    .get_ask_record(&t.ask_id)?
                    .map(|a| (a.from_type, a.from_id, a.from_address)),
                None => None,
            };
            let pq = store.list_pending_queue_items_for_target(&child_inst.instance_id)?;
            let uq =
                store.list_unresolved_unknown_queue_items_for_target(&child_inst.instance_id)?;
            let paused = store
                .get_target_queue_state(&child_inst.instance_id)?
                .and_then(|s| s.paused_reason);
            (mt, mt_origin, pq, uq, paused)
        };

        let mut child_running_turns = Vec::new();
        if let Some(ref mt) = child_open_turn {
            let (otype, oid, oaddr) = child_open_turn_origin
                .clone()
                .unwrap_or_else(|| ("agent".into(), mt.parent_instance_id.clone(), String::new()));
            let item = CloseImpactTaskSummary {
                task_id: mt.ask_id.clone(),
                kind: "managed_turn".into(),
                target_instance_id: child_inst.instance_id.clone(),
                target_address: child_address.clone(),
                origin_type: otype,
                origin_id: oid,
                origin_address: if oaddr.is_empty() { None } else { Some(oaddr) },
                state: mt.state.as_str().into(),
                turn: Some(mt.turn),
            };
            running_turns.push(item.clone());
            child_running_turns.push(item);
        }

        let child_pending_summaries: Vec<CloseImpactTaskSummary> = child_pending_q
            .iter()
            .map(|q| CloseImpactTaskSummary {
                task_id: q.message_id.clone(),
                kind: format!("queued_{}", q.message_kind.as_str()),
                target_instance_id: q.target_instance_id.clone(),
                target_address: q.target_address.clone(),
                origin_type: q.from_type.clone(),
                origin_id: q.from_id.clone(),
                origin_address: None,
                state: q.state.as_str().into(),
                turn: None,
            })
            .collect();
        pending_queue_items.extend(child_pending_summaries.iter().cloned());

        let child_unknown_summaries: Vec<CloseImpactTaskSummary> = child_unknown_q
            .iter()
            .map(|u| CloseImpactTaskSummary {
                task_id: u.message_id.clone(),
                kind: "delivery_unknown".into(),
                target_instance_id: u.target_instance_id.clone(),
                target_address: u.target_address.clone(),
                origin_type: u.from_type.clone(),
                origin_id: u.from_id.clone(),
                origin_address: None,
                state: u.state.as_str().into(),
                turn: None,
            })
            .collect();
        unknown_delivery_items.extend(child_unknown_summaries.iter().cloned());

        let child_inspect = if child_inst.ended_at.is_some() {
            Err(PatmatError::new(
                ErrorCode::TargetGone,
                "child instance already marked ended",
            ))
        } else if child_is_dsh {
            match dsh::inspect_if_dsh(state, &child_addr) {
                Some(res) => res,
                None => Err(PatmatError::new(
                    ErrorCode::TargetGone,
                    "dsh ACP sub-agent binding is no longer live",
                )),
            }
        } else {
            adapter.inspect(&child_addr, now_utc_ms())
        };

        let (live_state, child_summary, is_working_child, has_child_impact) = match child_inspect {
            Ok(live_ch) => {
                let matches = live_agent_matches_instance(host_kind, &live_ch, &child_inst);
                if matches {
                    let verified_inc =
                        extract_verified_incarnation(host_kind, &live_ch, &child_inst)
                            .unwrap_or_else(|| Incarnation {
                                kind: child_inst.incarnation_kind.clone(),
                                value: child_inst.incarnation_value.clone(),
                                source: host_kind.as_str().into(),
                            });
                    let child_screen = if child_is_dsh {
                        None
                    } else {
                        assess_live_screen_zero_text(adapter, &child_addr)
                    };
                    let child_is_stopping = child_open_turn.as_ref().is_some_and(|mt| {
                        mt.state == patmat_core::evidence::ManagedTurnState::Stopping
                    });
                    let eval = evaluate_single_agent_close_safety(SingleAgentCloseCheckInput {
                        host: host_kind,
                        is_dsh: child_is_dsh,
                        raw_host_status: &live_ch.status,
                        screen: child_screen,
                        has_open_managed_turn: child_open_turn.is_some(),
                        open_delivered_ask_count: 0,
                        is_stopping: child_is_stopping,
                        pending_queue_count: child_pending_q.len(),
                        unknown_delivery_count: child_unknown_q.len(),
                        queue_paused: child_paused.is_some(),
                        active_spawn_reservation_count: 0,
                    });
                    let working_now = eval.normalized_status == "working"
                        || eval.normalized_status == "blocked"
                        || eval.active_work
                        || child_open_turn.is_some()
                        || child_is_stopping;
                    let summary = CloseImpactSubAgentSummary {
                        instance_id: child_inst.instance_id.clone(),
                        pane_id: child_inst.pane_id.clone(),
                        full_name: live_ch
                            .name
                            .clone()
                            .or_else(|| child_inst.current_name.clone()),
                        address: child_address.clone(),
                        kind: child_inst.kind.clone(),
                        host_status: eval.normalized_status.into(),
                        idle_verified: eval.idle_verified,
                        has_unsent_draft: eval.has_unsent_draft,
                        multiline_draft: eval.multiline_draft,
                        input_state: eval.input_state,
                        blocking_prompt: eval.blocking_prompt,
                        active_work: eval.active_work,
                        has_impact: eval.has_impact,
                        impact_reasons: eval.reasons,
                        open_turn_ask_id: child_open_turn.as_ref().map(|t| t.ask_id.clone()),
                        open_turn: child_open_turn.as_ref().map(|t| t.turn),
                        open_turn_origin_type: child_open_turn_origin
                            .as_ref()
                            .map(|(t, _, _)| t.clone()),
                        pending_queue_count: child_pending_q.len(),
                        unknown_delivery_count: child_unknown_q.len(),
                    };
                    (
                        OwnedChildLiveState::LiveVerified {
                            agent: Box::new(live_ch),
                            incarnation: verified_inc,
                        },
                        summary,
                        working_now,
                        eval.has_impact,
                    )
                } else if live_ch.listed && live_ch.identity_verified {
                    // Replacement instance now occupies the pane: NEVER kill it!
                    let mut c_reasons = Vec::new();
                    if child_open_turn.is_some() {
                        c_reasons.push(CloseImpactReason::OpenTurn);
                    }
                    if !child_pending_q.is_empty() {
                        c_reasons.push(CloseImpactReason::PendingQueueItems);
                    }
                    if !child_unknown_q.is_empty() || child_paused.is_some() {
                        c_reasons.push(CloseImpactReason::DeliveryUnknownPaused);
                    }
                    let has_imp = !c_reasons.is_empty();
                    let summary = CloseImpactSubAgentSummary {
                        instance_id: child_inst.instance_id.clone(),
                        pane_id: child_inst.pane_id.clone(),
                        full_name: child_inst.current_name.clone(),
                        address: child_address.clone(),
                        kind: child_inst.kind.clone(),
                        host_status: "replaced".into(),
                        idle_verified: true,
                        has_unsent_draft: false,
                        multiline_draft: false,
                        input_state: InputState::Empty,
                        blocking_prompt: ScreenPromptKind::None,
                        active_work: false,
                        has_impact: has_imp,
                        impact_reasons: c_reasons,
                        open_turn_ask_id: child_open_turn.as_ref().map(|t| t.ask_id.clone()),
                        open_turn: child_open_turn.as_ref().map(|t| t.turn),
                        open_turn_origin_type: child_open_turn_origin
                            .as_ref()
                            .map(|(t, _, _)| t.clone()),
                        pending_queue_count: child_pending_q.len(),
                        unknown_delivery_count: child_unknown_q.len(),
                    };
                    (
                        OwnedChildLiveState::ReplacedUntouched,
                        summary,
                        child_open_turn.is_some(),
                        has_imp,
                    )
                } else {
                    // Unlisted/transiently masked (e.g. hc foreground command) -> NOT verified idle!
                    let mut c_reasons = vec![CloseImpactReason::IdleUnverified];
                    if child_open_turn.is_some() {
                        c_reasons.push(CloseImpactReason::OpenTurn);
                    }
                    if !child_pending_q.is_empty() {
                        c_reasons.push(CloseImpactReason::PendingQueueItems);
                    }
                    if !child_unknown_q.is_empty() || child_paused.is_some() {
                        c_reasons.push(CloseImpactReason::DeliveryUnknownPaused);
                    }
                    let summary = CloseImpactSubAgentSummary {
                        instance_id: child_inst.instance_id.clone(),
                        pane_id: child_inst.pane_id.clone(),
                        full_name: child_inst.current_name.clone(),
                        address: child_address.clone(),
                        kind: child_inst.kind.clone(),
                        host_status: "unknown".into(),
                        idle_verified: false,
                        has_unsent_draft: false,
                        multiline_draft: false,
                        input_state: InputState::Unknown,
                        blocking_prompt: ScreenPromptKind::None,
                        active_work: false,
                        has_impact: true,
                        impact_reasons: c_reasons,
                        open_turn_ask_id: child_open_turn.as_ref().map(|t| t.ask_id.clone()),
                        open_turn: child_open_turn.as_ref().map(|t| t.turn),
                        open_turn_origin_type: child_open_turn_origin
                            .as_ref()
                            .map(|(t, _, _)| t.clone()),
                        pending_queue_count: child_pending_q.len(),
                        unknown_delivery_count: child_unknown_q.len(),
                    };
                    (OwnedChildLiveState::IdentityUnverified, summary, true, true)
                }
            }
            Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
                let mut c_reasons = Vec::new();
                if child_open_turn.is_some() {
                    c_reasons.push(CloseImpactReason::OpenTurn);
                }
                if !child_pending_q.is_empty() {
                    c_reasons.push(CloseImpactReason::PendingQueueItems);
                }
                if !child_unknown_q.is_empty() || child_paused.is_some() {
                    c_reasons.push(CloseImpactReason::DeliveryUnknownPaused);
                }
                let has_imp = !c_reasons.is_empty();
                let summary = CloseImpactSubAgentSummary {
                    instance_id: child_inst.instance_id.clone(),
                    pane_id: child_inst.pane_id.clone(),
                    full_name: child_inst.current_name.clone(),
                    address: child_address.clone(),
                    kind: child_inst.kind.clone(),
                    host_status: "exited".into(),
                    idle_verified: true,
                    has_unsent_draft: false,
                    multiline_draft: false,
                    input_state: InputState::Empty,
                    blocking_prompt: ScreenPromptKind::None,
                    active_work: false,
                    has_impact: has_imp,
                    impact_reasons: c_reasons,
                    open_turn_ask_id: child_open_turn.as_ref().map(|t| t.ask_id.clone()),
                    open_turn: child_open_turn.as_ref().map(|t| t.turn),
                    open_turn_origin_type: child_open_turn_origin
                        .as_ref()
                        .map(|(t, _, _)| t.clone()),
                    pending_queue_count: child_pending_q.len(),
                    unknown_delivery_count: child_unknown_q.len(),
                };
                (
                    OwnedChildLiveState::AlreadyGone,
                    summary,
                    child_open_turn.is_some(),
                    has_imp,
                )
            }
            Err(e) => {
                let mut c_reasons = vec![CloseImpactReason::IdleUnverified];
                if child_open_turn.is_some() {
                    c_reasons.push(CloseImpactReason::OpenTurn);
                }
                if !child_pending_q.is_empty() {
                    c_reasons.push(CloseImpactReason::PendingQueueItems);
                }
                if !child_unknown_q.is_empty() || child_paused.is_some() {
                    c_reasons.push(CloseImpactReason::DeliveryUnknownPaused);
                }
                let summary = CloseImpactSubAgentSummary {
                    instance_id: child_inst.instance_id.clone(),
                    pane_id: child_inst.pane_id.clone(),
                    full_name: child_inst.current_name.clone(),
                    address: child_address.clone(),
                    kind: child_inst.kind.clone(),
                    host_status: "unreachable".into(),
                    idle_verified: false,
                    has_unsent_draft: false,
                    multiline_draft: false,
                    input_state: InputState::Unknown,
                    blocking_prompt: ScreenPromptKind::None,
                    active_work: false,
                    has_impact: true,
                    impact_reasons: c_reasons,
                    open_turn_ask_id: child_open_turn.as_ref().map(|t| t.ask_id.clone()),
                    open_turn: child_open_turn.as_ref().map(|t| t.turn),
                    open_turn_origin_type: child_open_turn_origin
                        .as_ref()
                        .map(|(t, _, _)| t.clone()),
                    pending_queue_count: child_pending_q.len(),
                    unknown_delivery_count: child_unknown_q.len(),
                };
                (
                    OwnedChildLiveState::Unreachable(e.code.as_str().to_string()),
                    summary,
                    true,
                    true,
                )
            }
        };

        if is_working_child {
            working_subagent_count += 1;
            push_reason(CloseImpactReason::WorkingSubAgents);
        } else if has_child_impact {
            push_reason(CloseImpactReason::ImpactedSubAgents);
        }

        owned_subagent_summaries.push(child_summary.clone());
        inspected_children.push(InspectedOwnedChild {
            relation: rel,
            inst: child_inst,
            address: child_address,
            live_state,
            summary: child_summary,
            running_turns: child_running_turns,
            pending_queue: child_pending_summaries,
            unknown_items: child_unknown_summaries,
        });
    }

    // Sort collections deterministically so `snapshot_digest` is canonical and stable.
    running_turns.sort_by(|a, b| {
        (&a.target_instance_id, &a.task_id, &a.state, a.turn).cmp(&(
            &b.target_instance_id,
            &b.task_id,
            &b.state,
            b.turn,
        ))
    });
    pending_queue_items.sort_by(|a, b| {
        (&a.target_instance_id, &a.task_id, &a.state).cmp(&(
            &b.target_instance_id,
            &b.task_id,
            &b.state,
        ))
    });
    unknown_delivery_items.sort_by(|a, b| {
        (&a.target_instance_id, &a.task_id, &a.state).cmp(&(
            &b.target_instance_id,
            &b.task_id,
            &b.state,
        ))
    });
    owned_subagent_summaries.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
    let mut active_spawn_reservations: Vec<String> = target_in_progress_res
        .iter()
        .map(|r| format!("{}:{}", r.reservation_id, r.state.as_str()))
        .collect();
    active_spawn_reservations.sort();
    impact_reasons.sort();
    impact_reasons.dedup();

    let has_impact = !impact_reasons.is_empty()
        || !target_eval.idle_verified
        || !running_turns.is_empty()
        || !pending_queue_items.is_empty()
        || !unknown_delivery_items.is_empty()
        || working_subagent_count > 0
        || owned_subagent_summaries.iter().any(|s| s.has_impact)
        || !active_spawn_reservations.is_empty();
    let direct_close_allowed = !has_impact;

    // Canonical zero-draft-text fingerprint hashed into `snapshot_digest`.
    let fingerprint = json!({
        "target_instance_id": target.inst.instance_id,
        "target_incarnation_kind": live_target_inc.kind,
        "target_incarnation_value": live_target_inc.value,
        "target_host": host_kind.as_str(),
        "target_session_id": target.disc.session_id,
        "target_pane_id": target.disc.host_agent.pane_id,
        "target_role": target.agent_role(),
        "target_host_status": target_eval.normalized_status,
        "target_idle_verified": target_eval.idle_verified,
        "target_has_unsent_draft": target_eval.has_unsent_draft,
        "target_multiline_draft": target_eval.multiline_draft,
        "target_input_state": target_eval.input_state.as_str(),
        "target_blocking_prompt": target_eval.blocking_prompt.as_str(),
        "target_active_work": target_eval.active_work,
        "target_is_stopping": target_is_stopping,
        "target_queue_paused_reason": target_queue_paused_reason,
        "impact_reasons": impact_reasons,
        "running_turns": running_turns,
        "pending_queue_items": pending_queue_items,
        "unknown_delivery_items": unknown_delivery_items,
        "owned_subagents": owned_subagent_summaries,
        "active_spawn_reservations": active_spawn_reservations,
    });
    let fp_bytes = serde_json::to_vec(&fingerprint).unwrap_or_default();
    let snapshot_digest = sha256_hex(&fp_bytes);

    let scope = CloseImpactScope {
        has_impact,
        direct_close_allowed,
        impact_reasons,
        target_host_status: target_eval.normalized_status.into(),
        target_idle_verified: target_eval.idle_verified,
        target_has_unsent_draft: target_eval.has_unsent_draft,
        target_multiline_draft: target_eval.multiline_draft,
        target_input_state: target_eval.input_state,
        target_blocking_prompt: target_eval.blocking_prompt,
        target_active_work: target_eval.active_work,
        target_is_stopping,
        target_queue_paused_reason,
        running_turns,
        pending_queue_items,
        unknown_delivery_items,
        owned_subagents: owned_subagent_summaries,
        working_subagent_count,
        active_spawn_reservations,
        snapshot_digest,
    };

    Ok((scope, inspected_children))
}

struct PendingOriginatorNotify {
    task_id: String,
    kind: String,
    target_instance_id: String,
    target_address: String,
    target_kind: String,
    target_pane_id: String,
    origin_type: String,
    origin_id: String,
    origin_address: Option<String>,
    subject: String,
    previous_state: String,
    actual_outcome: AffectedTaskOutcomeKind,
    detail: String,
}

fn collect_pending_notifies_from_termination(
    target_inst: &InstanceRecord,
    target_address: &str,
    term: &ClosedInstanceTerminationSummary,
    close_reason: &str,
    out: &mut Vec<PendingOriginatorNotify>,
) {
    let mut seen_ask_ids: HashSet<String> = HashSet::new();
    // Emit unresolved `delivery_unknown` items FIRST so an uncertain delivery is NEVER masked
    // behind `turn_exited` / `ask_exited` (preserving original unknown delivery evidence).
    for u in &term.unresolved_unknown_items {
        if !seen_ask_ids.insert(u.message_id.clone()) {
            continue;
        }
        out.push(PendingOriginatorNotify {
            task_id: u.message_id.clone(),
            kind: "delivery_unknown".into(),
            target_instance_id: target_inst.instance_id.clone(),
            target_address: target_address.to_string(),
            target_kind: target_inst.kind.clone(),
            target_pane_id: target_inst.pane_id.clone(),
            origin_type: u.from_type.clone(),
            origin_id: u.from_id.clone(),
            origin_address: None,
            subject: u.subject.clone().unwrap_or_default(),
            previous_state: "delivery_unknown".into(),
            actual_outcome: AffectedTaskOutcomeKind::DeliveryUnknownTargetClosed,
            detail: format!(
                "Target {} closed/exited ({close_reason}) while delivery of {} was unknown; original unknown evidence is preserved.",
                target_address, u.message_id
            ),
        });
    }
    for t in &term.archived_turns {
        if !seen_ask_ids.insert(t.ask_id.clone()) {
            continue;
        }
        out.push(PendingOriginatorNotify {
            task_id: t.ask_id.clone(),
            kind: "managed_turn".into(),
            target_instance_id: target_inst.instance_id.clone(),
            target_address: target_address.to_string(),
            target_kind: target_inst.kind.clone(),
            target_pane_id: target_inst.pane_id.clone(),
            origin_type: t.from_type.clone(),
            origin_id: t.from_id.clone(),
            origin_address: Some(t.from_address.clone()),
            subject: t.subject.clone(),
            previous_state: t.previous_state.clone(),
            actual_outcome: AffectedTaskOutcomeKind::TurnExited,
            detail: format!(
                "Sub-agent {} turn {} ended (exited: {close_reason}) without a reply.",
                target_address, t.turn
            ),
        });
    }
    for a in &term.exited_open_asks {
        if !seen_ask_ids.insert(a.ask_id.clone()) {
            continue;
        }
        out.push(PendingOriginatorNotify {
            task_id: a.ask_id.clone(),
            kind: "open_ask".into(),
            target_instance_id: target_inst.instance_id.clone(),
            target_address: target_address.to_string(),
            target_kind: target_inst.kind.clone(),
            target_pane_id: target_inst.pane_id.clone(),
            origin_type: a.from_type.clone(),
            origin_id: a.from_id.clone(),
            origin_address: Some(a.from_address.clone()),
            subject: a.subject.clone(),
            previous_state: "open".into(),
            actual_outcome: AffectedTaskOutcomeKind::AskExited,
            detail: format!(
                "Target {} ended ({close_reason}) before replying to {}.",
                target_address, a.ask_id
            ),
        });
    }
    for q in &term.terminated_queue_items {
        if !seen_ask_ids.insert(q.message_id.clone()) {
            continue;
        }
        out.push(PendingOriginatorNotify {
            task_id: q.message_id.clone(),
            kind: format!("queued_{}", q.message_kind),
            target_instance_id: target_inst.instance_id.clone(),
            target_address: target_address.to_string(),
            target_kind: target_inst.kind.clone(),
            target_pane_id: target_inst.pane_id.clone(),
            origin_type: q.from_type.clone(),
            origin_id: q.from_id.clone(),
            origin_address: None,
            subject: q.subject.clone().unwrap_or_default(),
            previous_state: "queued".into(),
            actual_outcome: AffectedTaskOutcomeKind::QueueEndedTargetGone,
            detail: format!(
                "Target {} closed/exited ({close_reason}) before delivery of {}; confirmed not delivered.",
                target_address, q.message_id
            ),
        });
    }
}

/// Deliver actual per-item `target_closed` outcome notifications to every affected originator
/// AFTER all closed instance locks have been dropped, routing BOTH `ask` AND `tell` through
/// `D/notifications.rs` so input protection, generation CAS, target pause isolation, and
/// pre-reinstall notification gates apply uniformly (FIX-10.5/10.6)!
fn deliver_close_originator_notifications(
    state: &Arc<DaemonState>,
    pending: Vec<PendingOriginatorNotify>,
    closed_instance_ids: &HashSet<String>,
) -> Vec<CloseAffectedTaskOutcome> {
    let mut outcomes = Vec::with_capacity(pending.len());
    for item in pending {
        let originator_notified = if item.origin_type == "management" {
            "reported_in_response".to_string()
        } else if item.origin_type == "agent" {
            let cas_key =
                NotificationJobCasKey::new(&item.task_id, NotificationKind::TargetClosed, 0);
            if closed_instance_ids.contains(&item.origin_id) {
                let mut store = state.store();
                let _ = store.skip_pending_notification_job(
                    &cas_key,
                    "originator_closed",
                    now_utc_ms(),
                );
                "skipped".to_string()
            } else {
                let target_desc = format_sender_desc(
                    &item.target_kind,
                    None,
                    state.exec_env.home.as_deref(),
                    &item.target_pane_id,
                )
                .unwrap_or_else(|_| item.target_pane_id.clone());
                match render_target_closed_notification_envelope(
                    &item.task_id,
                    &item.target_address,
                    &target_desc,
                    &item.subject,
                    item.actual_outcome.as_str(),
                    &item.detail,
                ) {
                    Ok(rendered) => match notifications::attempt_deliver_notification_job(
                        state,
                        &cas_key,
                        Some(rendered),
                    ) {
                        NotificationOutcome::Delivered { .. } => "delivered".to_string(),
                        NotificationOutcome::Pending { .. } => "pending".to_string(),
                        NotificationOutcome::Suppressed => "suppressed".to_string(),
                        NotificationOutcome::AlreadyClaimed => "already_notified".to_string(),
                        NotificationOutcome::NotDelivered { state: ns, .. } => {
                            ns.as_str().to_string()
                        }
                    },
                    Err(e) => {
                        let mut store = state.store();
                        let _ = store.skip_pending_notification_job(
                            &cas_key,
                            e.code.as_str(),
                            now_utc_ms(),
                        );
                        "skipped".to_string()
                    }
                }
            }
        } else {
            "none".to_string()
        };

        outcomes.push(CloseAffectedTaskOutcome {
            task_id: item.task_id,
            kind: item.kind,
            target_instance_id: item.target_instance_id,
            target_address: item.target_address,
            origin_type: item.origin_type,
            origin_id: item.origin_id,
            origin_address: item.origin_address,
            previous_state: item.previous_state,
            actual_outcome: item.actual_outcome,
            waiter_notified: true,
            originator_notified,
            detail: item.detail,
        });
    }
    outcomes
}

// ===========================================================================
// 1. `close_agent` — Global Management Close with Verified Impact & Cascade
// ===========================================================================

pub fn handle_close_agent(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: CloseAgentParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid close_agent parameters: {e}"),
        )
    })?;

    if !is_id(IdKind::Operation, &parsed.operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {}", parsed.operation_id),
            )
            .with_stage("admission"),
        ));
    }

    let raw_to = parsed.args.to.trim();
    if raw_to.is_empty() || raw_to.starts_with('-') || raw_to.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "close_agent requires a valid target address (\"to\")",
            )
            .with_stage("input"),
        ));
    }

    if let Some(ref snap_id) = parsed.args.confirm_snapshot_id {
        if !parsed.args.force {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "confirm_snapshot_id requires force=true to execute a confirmed force close.",
                )
                .with_stage("input"),
            ));
        }
        if !is_id(IdKind::CloseSnapshot, snap_id.trim()) {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "confirm_snapshot_id must be a valid daemon-issued snapshot ID (cls_<32 hex>).",
                )
                .with_stage("input"),
            ));
        }
    }

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(raw_to).ok().filter(|s| !s.is_empty());

    // 1. Centralized management authorization FIRST (direct IPC, Full scope, revocation,
    //    and ambiguous-origin local confirmation BEFORE any discovery, screen read, or host call).
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::CloseAgent,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    // 2. Check idempotent `operation_id` replay BEFORE discovery so replaying a completed close
    //    returns its recorded result and NEVER harms a replacement instance.
    if let Some((op_state, outcome_json)) = check_existing_close_replay(
        state,
        &parsed.operation_id,
        &caller.principal_id,
        &canonical_args,
    )? {
        return replay_close_outcome(&parsed.operation_id, &op_state, outcome_json.as_deref());
    }

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    // 3. Discover & disambiguate live target across all workspace sessions.
    let now = daemon_now_ms(&state.paths);
    let target = resolve_close_target(state, &caller, raw_to, now)?;
    let host_kind = target.disc.session.host;
    let adapter = state.adapter(host_kind);
    let is_main_agent = target.parent_instance_id.is_none();
    let target_address = target.disc.entry.address.clone();
    let target_full_name = target
        .disc
        .host_agent
        .name
        .clone()
        .or_else(|| target.inst.current_name.clone());

    let target_is_dsh = target.is_dsh(state);
    let target_has_formal_dsh_binding = target_is_dsh
        && (target.inst.incarnation_kind == "dsh_acp"
            || state
                .dsh
                .has_binding_for(&target.disc.session, &target.disc.host_agent.pane_id));
    if target_is_dsh && !target_has_formal_dsh_binding {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::ClientUnsupported,
                format!(
                    "close_agent is not supported for unmanaged dsh target {target_address}; pane close is forbidden for unmanaged dsh."
                ),
            )
            .with_stage("close")
            .with_host(host_kind.as_str())
            .with_target(&target_address),
        ));
    }

    // 4. Acquire sorted per-instance locks covering target + all actual owned sub-agents,
    //    holding every acquired `MutexGuard` continuously across child stabilization, impact
    //    inspection, and close execution (zero lock-drop TOCTOU gap).
    with_close_lock_set(
        state,
        &target.inst.instance_id,
        is_main_agent,
        |guards, owned_children| {
            // F7: Re-verify desktop pairing & connection still active inside lock.
            caller
                .verify_desktop_still_active(state, "close_agent")
                .map_err(|e| RpcError::application(&e))?;

            // 5. Re-verify target instance still live in SQLite AND on host with exact incarnation.
            let target_still_live = {
                let store = state.store();
                store
                    .get_instance(&target.inst.instance_id)
                    .map_err(|e| RpcError::application(&e))?
                    .filter(|i| i.ended_at.is_none())
            };
            let Some(target_inst_live) = target_still_live else {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::StaleInstance,
                        format!(
                            "{target_address} ({}) is no longer a live instance; aborting close.",
                            target.inst.instance_id
                        ),
                    )
                    .with_stage("identity")
                    .with_host(host_kind.as_str())
                    .with_target(&target_address),
                ));
            };

            let live_target = if target_is_dsh {
                match dsh::inspect_if_dsh(state, &target.host_addr()) {
                    Some(res) => res,
                    None => Err(PatmatError::new(
                        ErrorCode::TargetGone,
                        format!("{target_address} dsh ACP binding is already gone."),
                    )
                    .with_stage("close")
                    .with_host(host_kind.as_str())
                    .with_target(&target_address)),
                }
            } else {
                adapter.inspect(&target.host_addr(), now_utc_ms())
            }
            .map_err(|e| {
                if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                    RpcError::application(
                        &PatmatError::new(
                            ErrorCode::TargetGone,
                            format!("{target_address} is already gone."),
                        )
                        .with_stage("close")
                        .with_host(host_kind.as_str())
                        .with_target(&target_address),
                    )
                } else {
                    RpcError::application(&e)
                }
            })?;

            if !live_matches_close_instance(
                host_kind,
                &live_target,
                &target_inst_live,
                &target.incarnation,
            ) {
                return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{target_address} changed incarnation or was replaced before close; refusing to close the replacement instance."
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_address),
        ));
            }
            let verified_target_inc =
                extract_verified_incarnation(host_kind, &live_target, &target_inst_live)
                    .unwrap_or_else(|| target.incarnation.clone());

            // 6. Inspect live impact scope for target + all actual owned sub-agents (ZERO draft leak!).
            let check_now = daemon_now_ms(&state.paths);
            let (impact, inspected_children) = inspect_close_impact_under_locks(
                state,
                &target,
                &live_target,
                &verified_target_inc,
                owned_children,
                check_now,
            )
            .map_err(|e| RpcError::application(&e))?;

            let owner = caller.prompt_owner();
            let ttl_ms = effective_close_snapshot_ttl_ms(&state.paths);

            // 7. Confirmation / Re-verification Gate:
            //    - If caller supplied `confirm_snapshot_id`: ALWAYS validate against live target instance,
            //      incarnation, caller, TTL, and `impact.snapshot_digest`! Any drift returns
            //      `ImpactChanged` with a fresh snapshot token and ZERO host closes.
            //    - Otherwise: direct close is permitted ONLY when `!impact.has_impact &&
            //      impact.direct_close_allowed`; any impact or unverified idle returns
            //      `ConfirmationRequired` with a fresh snapshot token and ZERO host closes (even if bare
            //      `force=true` was sent without a bound `confirm_snapshot_id`).
            if let Some(ref snap_id) = parsed.args.confirm_snapshot_id {
                let consume_res = state
                    .close_snapshots
                    .validate_and_consume(CloseSnapshotConsumeCheck {
                        snapshot_id: snap_id.trim(),
                        owner: &owner,
                        live_target_instance_id: &target.inst.instance_id,
                        live_incarnation_kind: &verified_target_inc.kind,
                        live_incarnation_value: &verified_target_inc.value,
                        live_impact_digest: &impact.snapshot_digest,
                        now_ms: check_now,
                        host: host_kind,
                        target_label: &target_address,
                    })
                    .map_err(|e| RpcError::application(&e))?;

                if consume_res == CloseSnapshotConsumeOutcome::ImpactChanged {
                    let fresh_snap = state.close_snapshots.issue(
                        owner,
                        target.inst.instance_id.clone(),
                        verified_target_inc.kind.clone(),
                        verified_target_inc.value.clone(),
                        impact.snapshot_digest.clone(),
                        check_now,
                        ttl_ms,
                        random_16(),
                    );
                    drop(guards);
                    let msg = format!(
                        "Impact scope for {target_address} changed since snapshot {snap_id}; zero agents were closed. Review updated impact and re-confirm with {}.",
                        fresh_snap.snapshot_id
                    );
                    let err = PatmatError::new(ErrorCode::OperationConflict, msg.clone())
                .with_stage("confirmation")
                .with_host(host_kind.as_str())
                .with_target(&target_address)
                .with_operation_id(&parsed.operation_id)
                .with_recovery(ErrorRecovery::NeedsUser)
                .with_retry_safe(true)
                .with_next_step(format!(
                    "Review updated impact scope, then confirm with `patmat manage close instance:{} --force --confirm-snapshot {}` (or MCP force=true + confirm_snapshot_id).",
                    target.inst.instance_id, fresh_snap.snapshot_id
                ));
                    let res = CloseAgentResult {
                        operation_id: parsed.operation_id,
                        status: CloseStatus::ImpactChanged,
                        all_succeeded: false,
                        host: host_kind,
                        session: target.session_summary(),
                        session_id: target.disc.session_id.clone(),
                        instance_id: target.inst.instance_id.clone(),
                        agent_role: target.agent_role().into(),
                        parent_instance_id: target.parent_instance_id.clone(),
                        pane_id: target.disc.host_agent.pane_id.clone(),
                        full_name: target_full_name,
                        address: target_address,
                        kind: target.inst.kind.clone(),
                        confirm_snapshot_id: Some(fresh_snap.snapshot_id),
                        snapshot_expires_at: Some(fresh_snap.expires_at),
                        impact,
                        target_outcome: None,
                        subagent_outcomes: Vec::new(),
                        affected_tasks: Vec::new(),
                        message: msg,
                        warnings: Vec::new(),
                        error: Some(err),
                    };
                    return serde_json::to_value(res)
                        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
                }
            } else if impact.has_impact || !impact.direct_close_allowed {
                let snap = state.close_snapshots.issue(
                    owner,
                    target.inst.instance_id.clone(),
                    verified_target_inc.kind.clone(),
                    verified_target_inc.value.clone(),
                    impact.snapshot_digest.clone(),
                    check_now,
                    ttl_ms,
                    random_16(),
                );
                drop(guards);
                let reason_summary = impact
                    .impact_reasons
                    .iter()
                    .map(|r| r.human_summary())
                    .collect::<Vec<_>>()
                    .join("; ");
                let msg = if parsed.args.force {
                    format!(
                        "Cannot force-close {target_address} without confirming the verified impact snapshot ({reason_summary}); zero agents were closed."
                    )
                } else {
                    format!(
                        "Direct close refused for {target_address}: {reason_summary}. Explicit force confirmation is required."
                    )
                };
                let err = PatmatError::new(ErrorCode::OperationConflict, msg.clone())
            .with_stage("confirmation")
            .with_host(host_kind.as_str())
            .with_target(&target_address)
            .with_operation_id(&parsed.operation_id)
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(true)
            .with_next_step(format!(
                "Review the listed impact scope, then confirm with `patmat manage close instance:{} --force --confirm-snapshot {}` (or MCP force=true + confirm_snapshot_id).",
                target.inst.instance_id, snap.snapshot_id
            ));
                let res = CloseAgentResult {
                    operation_id: parsed.operation_id,
                    status: CloseStatus::ConfirmationRequired,
                    all_succeeded: false,
                    host: host_kind,
                    session: target.session_summary(),
                    session_id: target.disc.session_id.clone(),
                    instance_id: target.inst.instance_id.clone(),
                    agent_role: target.agent_role().into(),
                    parent_instance_id: target.parent_instance_id.clone(),
                    pane_id: target.disc.host_agent.pane_id.clone(),
                    full_name: target_full_name,
                    address: target_address,
                    kind: target.inst.kind.clone(),
                    confirm_snapshot_id: Some(snap.snapshot_id),
                    snapshot_expires_at: Some(snap.expires_at),
                    impact,
                    target_outcome: None,
                    subagent_outcomes: Vec::new(),
                    affected_tasks: Vec::new(),
                    message: msg,
                    warnings: Vec::new(),
                    error: Some(err),
                };
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }

            // 8. Reserve durable `operations` row right before executing host closures.
            let reservation = {
                let mut store = state.store();
                store
                    .reserve_operation(
                        &parsed.operation_id,
                        &caller.principal_id,
                        "close_agent",
                        &canonical_args,
                        check_now,
                    )
                    .map_err(|e| RpcError::application(&e))?
            };
            if let OperationReservation::Replay {
                state: op_state,
                outcome_json,
                ..
            } = reservation
            {
                return replay_close_outcome(
                    &parsed.operation_id,
                    &op_state,
                    outcome_json.as_deref(),
                );
            }

            // 9. Execute closures (owned sub-agents first, then primary target), recording per-item
            //    actual outcomes truthfully and NEVER marking a failed/unknown host close as ended!
            let mut subagent_outcomes: Vec<CloseAgentItemOutcome> =
                Vec::with_capacity(inspected_children.len());
            let mut closed_instance_ids: HashSet<String> = HashSet::new();
            let mut all_wake_ids: Vec<String> = Vec::new();
            let mut pending_notifies: Vec<PendingOriginatorNotify> = Vec::new();
            let mut unchanged_failed_tasks: Vec<CloseAffectedTaskOutcome> = Vec::new();
            let mut warnings: Vec<String> = Vec::new();
            let mut store_failure_seen: Option<PatmatError> = None;

            for child in inspected_children {
                let child_is_dsh = is_dsh_instance(
                    state,
                    &target.disc.session,
                    &child.inst.pane_id,
                    &child.inst.kind,
                    &child.inst,
                    None,
                );
                let child_formal_dsh = child_is_dsh
                    && (child.inst.incarnation_kind == "dsh_acp"
                        || state
                            .dsh
                            .has_binding_for(&target.disc.session, &child.inst.pane_id));
                let close_attempt: ChildCloseAttempt = if child_is_dsh && !child_formal_dsh {
                    Err((
                        CloseItemOutcomeKind::Skipped,
                        ErrorCode::ClientUnsupported.as_str().into(),
                        "unmanaged dsh sub-agent cannot be closed via pane dismiss".into(),
                    ))
                } else {
                    match child.live_state {
                    OwnedChildLiveState::AlreadyGone => Ok((
                        CloseItemOutcomeKind::AlreadyGone,
                        false,
                        None,
                        "sub-agent was already gone on host; finalized daemon records".into(),
                    )),
                    OwnedChildLiveState::ReplacedUntouched => Ok((
                        CloseItemOutcomeKind::ReplacedUntouched,
                        false,
                        None,
                        "pane now hosts a replacement instance; replacement left untouched and old sub-agent finalized".into(),
                    )),
                    OwnedChildLiveState::Unreachable(code) => Err((
                        CloseItemOutcomeKind::Failed,
                        code,
                        "sub-agent host was unreachable; not marked closed".into(),
                    )),
                    OwnedChildLiveState::IdentityUnverified => Err((
                        CloseItemOutcomeKind::Failed,
                        ErrorCode::IdentityUnverified.as_str().into(),
                        "sub-agent live incarnation could not be verified; refused blind host close".into(),
                    )),
                    OwnedChildLiveState::LiveVerified { agent, incarnation } => {
                        let verified = VerifiedInstance {
                            instance_id: child.inst.instance_id.clone(),
                            session: target.disc.session.clone(),
                            pane_id: child.inst.pane_id.clone(),
                            kind: child.inst.kind.clone(),
                            incarnation,
                        };
                        let current_tab_id = agent
                            .raw
                            .get("tab_id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        match dsh::close_formal_or_host(
                            state,
                            adapter,
                            &verified,
                            ExecutionOwnerKind::ManagedSubAgent,
                            &DismissSpec {
                                force: true,
                                created_tab_id: child.relation.created_tab_id.clone(),
                                current_tab_id,
                            },
                        ) {
                            Ok(ev) => Ok((
                                CloseItemOutcomeKind::Closed,
                                ev.closed_tab,
                                ev.closed_tab_id.or(child.relation.created_tab_id.clone()),
                                format!("closed owned sub-agent {}", child.address),
                            )),
                            Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
                                Ok((
                                    CloseItemOutcomeKind::AlreadyGone,
                                    false,
                                    None,
                                    "sub-agent exited right before host close; finalized daemon records".into(),
                                ))
                            }
                            Err(e) => {
                                let kind = if e.code == ErrorCode::OperationUnknown {
                                    CloseItemOutcomeKind::Unknown
                                } else {
                                    CloseItemOutcomeKind::Failed
                                };
                                Err((kind, e.code.as_str().into(), e.message))
                            }
                        }
                    }
                }
                };

                match close_attempt {
                    Ok((outcome_kind, closed_tab, tab_id, detail)) => {
                        let end_now = now_utc_ms();
                        let term_res = {
                            let mut store = state.store();
                            store.finalize_closed_instance_atomic(
                                &child.inst.instance_id,
                                "parent_closed",
                                end_now,
                            )
                        };
                        match term_res {
                            Ok(term) => {
                                closed_instance_ids.insert(child.inst.instance_id.clone());
                                state
                                    .prompts
                                    .observe_unblocked(&child.inst.instance_id, end_now);
                                state
                                    .close_snapshots
                                    .invalidate_target(&child.inst.instance_id, end_now);
                                for id in &term.wake_ask_ids {
                                    if !all_wake_ids.contains(id) {
                                        all_wake_ids.push(id.clone());
                                    }
                                }
                                collect_pending_notifies_from_termination(
                                    &child.inst,
                                    &child.address,
                                    &term,
                                    "parent_closed",
                                    &mut pending_notifies,
                                );
                                subagent_outcomes.push(CloseAgentItemOutcome {
                                    instance_id: child.inst.instance_id,
                                    role: "sub_agent".into(),
                                    pane_id: child.inst.pane_id,
                                    full_name: child.summary.full_name,
                                    address: child.address,
                                    outcome: outcome_kind,
                                    closed_tab,
                                    tab_id,
                                    error_code: None,
                                    detail,
                                });
                            }
                            Err(store_err) => {
                                warnings.push(format!(
                            "sub-agent {} closed on host but SQLite finalization failed: {}",
                            child.address, store_err.message
                        ));
                                if store_failure_seen.is_none() {
                                    store_failure_seen = Some(store_err.clone());
                                }
                                subagent_outcomes.push(CloseAgentItemOutcome {
                                    instance_id: child.inst.instance_id,
                                    role: "sub_agent".into(),
                                    pane_id: child.inst.pane_id,
                                    full_name: child.summary.full_name,
                                    address: child.address,
                                    outcome: CloseItemOutcomeKind::Failed,
                                    closed_tab,
                                    tab_id,
                                    error_code: Some(store_err.code.as_str().into()),
                                    detail: format!(
                                        "host closed, store finalization failed: {}",
                                        store_err.message
                                    ),
                                });
                            }
                        }
                    }
                    Err((outcome_kind, err_code, err_msg)) => {
                        for t in child
                            .running_turns
                            .iter()
                            .chain(child.pending_queue.iter())
                            .chain(child.unknown_items.iter())
                        {
                            unchanged_failed_tasks.push(CloseAffectedTaskOutcome {
                                task_id: t.task_id.clone(),
                                kind: t.kind.clone(),
                                target_instance_id: t.target_instance_id.clone(),
                                target_address: t.target_address.clone(),
                                origin_type: t.origin_type.clone(),
                                origin_id: t.origin_id.clone(),
                                origin_address: t.origin_address.clone(),
                                previous_state: t.state.clone(),
                                actual_outcome: AffectedTaskOutcomeKind::UnchangedCloseFailed,
                                waiter_notified: false,
                                originator_notified: "none".into(),
                                detail: format!(
                                    "sub-agent {} close failed ({err_code}); task left unchanged.",
                                    child.address
                                ),
                            });
                        }
                        subagent_outcomes.push(CloseAgentItemOutcome {
                            instance_id: child.inst.instance_id,
                            role: "sub_agent".into(),
                            pane_id: child.inst.pane_id,
                            full_name: child.summary.full_name,
                            address: child.address,
                            outcome: outcome_kind,
                            closed_tab: false,
                            tab_id: None,
                            error_code: Some(err_code),
                            detail: err_msg,
                        });
                    }
                }
            }

            // Close primary target on host (re-using verified incarnation under target_lock).
            let target_verified = VerifiedInstance {
                instance_id: target.inst.instance_id.clone(),
                session: target.disc.session.clone(),
                pane_id: target.disc.host_agent.pane_id.clone(),
                kind: target.inst.kind.clone(),
                incarnation: verified_target_inc,
            };
            let target_created_tab_id = target
                .own_spawn_relation
                .as_ref()
                .and_then(|r| r.created_tab_id.clone());
            let target_current_tab_id = live_target
                .raw
                .get("tab_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let target_owner_kind = if is_main_agent {
                ExecutionOwnerKind::IndependentMainAgent
            } else {
                ExecutionOwnerKind::ManagedSubAgent
            };
            let target_close_res = dsh::close_formal_or_host(
                state,
                adapter,
                &target_verified,
                target_owner_kind,
                &DismissSpec {
                    force: true,
                    created_tab_id: target_created_tab_id.clone(),
                    current_tab_id: target_current_tab_id,
                },
            );

            let target_outcome = match target_close_res {
                Ok(ev) => {
                    let end_now = now_utc_ms();
                    let term_res = {
                        let mut store = state.store();
                        store.finalize_closed_instance_atomic(
                            &target.inst.instance_id,
                            "closed",
                            end_now,
                        )
                    };
                    match term_res {
                        Ok(term) => {
                            closed_instance_ids.insert(target.inst.instance_id.clone());
                            state
                                .prompts
                                .observe_unblocked(&target.inst.instance_id, end_now);
                            state.main_turn_stops.clear(&target.inst.instance_id);
                            state
                                .close_snapshots
                                .invalidate_target(&target.inst.instance_id, end_now);
                            for id in &term.wake_ask_ids {
                                if !all_wake_ids.contains(id) {
                                    all_wake_ids.push(id.clone());
                                }
                            }
                            collect_pending_notifies_from_termination(
                                &target.inst,
                                &target_address,
                                &term,
                                "closed",
                                &mut pending_notifies,
                            );
                            CloseAgentItemOutcome {
                                instance_id: target.inst.instance_id.clone(),
                                role: target.agent_role().into(),
                                pane_id: target.disc.host_agent.pane_id.clone(),
                                full_name: target_full_name.clone(),
                                address: target_address.clone(),
                                outcome: CloseItemOutcomeKind::Closed,
                                closed_tab: ev.closed_tab,
                                tab_id: ev.closed_tab_id.or(target_created_tab_id),
                                error_code: None,
                                detail: format!(
                                    "closed {} {}",
                                    target.agent_role(),
                                    target_address
                                ),
                            }
                        }
                        Err(store_err) => {
                            warnings.push(format!(
                        "target {target_address} closed on host but SQLite finalization failed: {}",
                        store_err.message
                    ));
                            if store_failure_seen.is_none() {
                                store_failure_seen = Some(store_err.clone());
                            }
                            CloseAgentItemOutcome {
                                instance_id: target.inst.instance_id.clone(),
                                role: target.agent_role().into(),
                                pane_id: target.disc.host_agent.pane_id.clone(),
                                full_name: target_full_name.clone(),
                                address: target_address.clone(),
                                outcome: CloseItemOutcomeKind::Failed,
                                closed_tab: ev.closed_tab,
                                tab_id: ev.closed_tab_id.or(target_created_tab_id),
                                error_code: Some(store_err.code.as_str().into()),
                                detail: format!(
                                    "host closed, store finalization failed: {}",
                                    store_err.message
                                ),
                            }
                        }
                    }
                }
                Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
                    let end_now = now_utc_ms();
                    let term_res = {
                        let mut store = state.store();
                        store.finalize_closed_instance_atomic(
                            &target.inst.instance_id,
                            "closed",
                            end_now,
                        )
                    };
                    match term_res {
                        Ok(term) => {
                            closed_instance_ids.insert(target.inst.instance_id.clone());
                            state
                                .prompts
                                .observe_unblocked(&target.inst.instance_id, end_now);
                            state.main_turn_stops.clear(&target.inst.instance_id);
                            state
                                .close_snapshots
                                .invalidate_target(&target.inst.instance_id, end_now);
                            for id in &term.wake_ask_ids {
                                if !all_wake_ids.contains(id) {
                                    all_wake_ids.push(id.clone());
                                }
                            }
                            collect_pending_notifies_from_termination(
                                &target.inst,
                                &target_address,
                                &term,
                                "closed",
                                &mut pending_notifies,
                            );
                            CloseAgentItemOutcome {
                        instance_id: target.inst.instance_id.clone(),
                        role: target.agent_role().into(),
                        pane_id: target.disc.host_agent.pane_id.clone(),
                        full_name: target_full_name.clone(),
                        address: target_address.clone(),
                        outcome: CloseItemOutcomeKind::AlreadyGone,
                        closed_tab: false,
                        tab_id: None,
                        error_code: None,
                        detail: "target exited right before host close; finalized daemon records".into(),
                    }
                        }
                        Err(store_err) => {
                            if store_failure_seen.is_none() {
                                store_failure_seen = Some(store_err.clone());
                            }
                            CloseAgentItemOutcome {
                                instance_id: target.inst.instance_id.clone(),
                                role: target.agent_role().into(),
                                pane_id: target.disc.host_agent.pane_id.clone(),
                                full_name: target_full_name.clone(),
                                address: target_address.clone(),
                                outcome: CloseItemOutcomeKind::Failed,
                                closed_tab: false,
                                tab_id: None,
                                error_code: Some(store_err.code.as_str().into()),
                                detail: store_err.message,
                            }
                        }
                    }
                }
                Err(e) => {
                    let outcome_kind = if e.code == ErrorCode::OperationUnknown {
                        CloseItemOutcomeKind::Unknown
                    } else {
                        CloseItemOutcomeKind::Failed
                    };
                    for t in impact
                        .running_turns
                        .iter()
                        .chain(impact.pending_queue_items.iter())
                        .chain(impact.unknown_delivery_items.iter())
                        .filter(|t| t.target_instance_id == target.inst.instance_id)
                    {
                        unchanged_failed_tasks.push(CloseAffectedTaskOutcome {
                            task_id: t.task_id.clone(),
                            kind: t.kind.clone(),
                            target_instance_id: t.target_instance_id.clone(),
                            target_address: t.target_address.clone(),
                            origin_type: t.origin_type.clone(),
                            origin_id: t.origin_id.clone(),
                            origin_address: t.origin_address.clone(),
                            previous_state: t.state.clone(),
                            actual_outcome: AffectedTaskOutcomeKind::UnchangedCloseFailed,
                            waiter_notified: false,
                            originator_notified: "none".into(),
                            detail: format!(
                                "target {target_address} close failed ({}); task left unchanged.",
                                e.code
                            ),
                        });
                    }
                    CloseAgentItemOutcome {
                        instance_id: target.inst.instance_id.clone(),
                        role: target.agent_role().into(),
                        pane_id: target.disc.host_agent.pane_id.clone(),
                        full_name: target_full_name.clone(),
                        address: target_address.clone(),
                        outcome: outcome_kind,
                        closed_tab: false,
                        tab_id: None,
                        error_code: Some(e.code.as_str().into()),
                        detail: e.message,
                    }
                }
            };

            // 10. Release ALL closed instance locks strictly BEFORE waking waiters & delivering
            //     notifications to live originators (prevents any lock-order inversion!).
            drop(guards);

            for ask_id in &all_wake_ids {
                state.waiters.notify_ask(ask_id);
            }

            let mut affected_tasks = deliver_close_originator_notifications(
                state,
                pending_notifies,
                &closed_instance_ids,
            );
            affected_tasks.extend(unchanged_failed_tasks);

            // 11. Compute truthful aggregate status (partial failure NEVER falsely claims full success!).
            let target_ok = target_outcome.outcome.is_success();
            let sub_ok_count = subagent_outcomes
                .iter()
                .filter(|s| s.outcome.is_success())
                .count();
            let sub_fail_count = subagent_outcomes.len().saturating_sub(sub_ok_count);
            let any_ok = target_ok || sub_ok_count > 0;
            let all_succeeded = target_ok && sub_fail_count == 0 && store_failure_seen.is_none();
            let any_unknown = target_outcome.outcome == CloseItemOutcomeKind::Unknown
                || subagent_outcomes
                    .iter()
                    .any(|s| s.outcome == CloseItemOutcomeKind::Unknown);

            let (status, message, final_error, op_state) = if all_succeeded {
                let sub_note = if subagent_outcomes.is_empty() {
                    String::new()
                } else {
                    format!(" and {} owned sub-agent(s)", subagent_outcomes.len())
                };
                (
                    CloseStatus::Closed,
                    format!("Closed {target_address}{sub_note}."),
                    None,
                    "completed",
                )
            } else if any_ok {
                let total = 1 + subagent_outcomes.len();
                let succeeded = usize::from(target_ok) + sub_ok_count;
                let failed = total - succeeded;
                let msg = format!(
                    "Partial close failure for {target_address}: {succeeded}/{total} agent(s) closed, {failed} failed or unknown; inspect per-item outcomes before retrying."
                );
                let code = if store_failure_seen.is_some() {
                    ErrorCode::StoreFailure
                } else if any_unknown {
                    ErrorCode::OperationUnknown
                } else {
                    ErrorCode::HostUnavailable
                };
                let err = PatmatError::new(code, msg.clone())
            .with_stage("close")
            .with_host(host_kind.as_str())
            .with_target(&target_address)
            .with_operation_id(&parsed.operation_id)
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
            .with_next_step(
                "Inspect per-item outcomes and run `list_agents` / `patmat manage who` to handle remaining live agents.",
            );
                (CloseStatus::PartialFailure, msg, Some(err), "failed")
            } else {
                let code = if let Some(ref se) = store_failure_seen {
                    se.code
                } else if any_unknown {
                    ErrorCode::OperationUnknown
                } else {
                    target_outcome
                        .error_code
                        .as_deref()
                        .and_then(ErrorCode::parse)
                        .unwrap_or(ErrorCode::HostUnavailable)
                };
                let status = if any_unknown {
                    CloseStatus::Unknown
                } else {
                    CloseStatus::Failed
                };
                let msg = format!(
                    "Failed to close {target_address}: {}",
                    target_outcome.detail
                );
                let err = PatmatError::new(code, msg.clone())
                    .with_stage("close")
                    .with_host(host_kind.as_str())
                    .with_target(&target_address)
                    .with_operation_id(&parsed.operation_id)
                    .with_retry_safe(false);
                (
                    status,
                    msg,
                    Some(err),
                    if any_unknown { "unknown" } else { "failed" },
                )
            };

            let result = CloseAgentResult {
                operation_id: parsed.operation_id.clone(),
                status,
                all_succeeded,
                host: host_kind,
                session: target.session_summary(),
                session_id: target.disc.session_id.clone(),
                instance_id: target.inst.instance_id.clone(),
                agent_role: target.agent_role().into(),
                parent_instance_id: target.parent_instance_id.clone(),
                pane_id: target.disc.host_agent.pane_id.clone(),
                full_name: target_full_name,
                address: target_address,
                kind: target.inst.kind.clone(),
                confirm_snapshot_id: None,
                snapshot_expires_at: None,
                impact,
                target_outcome: Some(target_outcome),
                subagent_outcomes,
                affected_tasks,
                message,
                warnings,
                error: final_error,
            };

            if let Ok(outcome_str) = serde_json::to_string(&result) {
                let mut store = state.store();
                let _ = store.finish_operation(
                    &parsed.operation_id,
                    op_state,
                    None,
                    Some(&outcome_str),
                    now_utc_ms(),
                );
            }

            serde_json::to_value(result)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        },
    )
}

// ===========================================================================
// 2. Confirmed True Parent Exit Detection & Cascade Sub-Agent Cleanup
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParentLivenessVerdict {
    StillAlive,
    HostUnreachable,
    ConfirmedExited {
        session_authoritatively_exited: bool,
    },
}

/// Classify a live host observation for a parent instance using positive-evidence rules (FIX-06):
/// - Matching identity (`live_agent_matches_instance`) -> `StillAlive`.
/// - Pane mismatch or `listed == true` with unverified/missing/degraded incarnation ->
///   `HostUnreachable` (insufficient evidence; NEVER treat unverified or fallback identity as exit!).
/// - Unlisted record (e.g. `hc` non-live/exited terminal after transient foreground checks) ->
///   `ConfirmedExited`.
/// - Same pane positively hosting a reliably verified DIFFERENT incarnation (different verified
///   agent kind, or same `incarnation_kind` with different verified value, or `herdr` codex
///   `v1:<other_tid>:<uuid>`) -> `ConfirmedExited`.
fn classify_parent_observation(
    host: HostKind,
    original: &InstanceRecord,
    live: &HostAgent,
) -> ParentLivenessVerdict {
    if live_agent_matches_instance(host, live, original) {
        return ParentLivenessVerdict::StillAlive;
    }
    if live.pane_id != original.pane_id {
        return ParentLivenessVerdict::HostUnreachable;
    }
    if !live.listed {
        return ParentLivenessVerdict::ConfirmedExited {
            session_authoritatively_exited: false,
        };
    }
    if live.identity_verified {
        if let Some(inc) = live.incarnation.as_ref() {
            if live.kind != original.kind {
                return ParentLivenessVerdict::ConfirmedExited {
                    session_authoritatively_exited: false,
                };
            }
            if inc.kind == original.incarnation_kind && inc.value != original.incarnation_value {
                return ParentLivenessVerdict::ConfirmedExited {
                    session_authoritatively_exited: false,
                };
            }
            if host == HostKind::Herdr
                && original.kind == "codex"
                && original.incarnation_kind == HERDR_SPAWN_TERMINAL_KIND
                && inc.kind == "host_session"
                && inc.source == "herdr:codex"
            {
                if let Some(rest) = inc.value.strip_prefix("v1:") {
                    if let Some((live_tid, _)) = rest.split_once(':') {
                        if !live_tid.is_empty() && live_tid != original.incarnation_value {
                            return ParentLivenessVerdict::ConfirmedExited {
                                session_authoritatively_exited: false,
                            };
                        }
                    }
                }
            }
            // Different incarnation kind on the same agent kind (e.g. transient loss of
            // `agent_session` falling back to `host_terminal` on `herdr`, or `process` ->
            // `terminal` on `hc`) does NOT positively prove the original incarnation exited.
            return ParentLivenessVerdict::HostUnreachable;
        }
    }
    ParentLivenessVerdict::HostUnreachable
}

/// Classify a transient foreground-shell `hc` observation for a parent terminal when `hc.inspect`
/// sees `!live.listed`:
/// - Matching verified transient incarnation -> `StillAlive`.
/// - Reliably verified DIFFERENT transient incarnation -> `ConfirmedExited`.
/// - Known transient foreground shell without conflicting incarnation -> conservative defer
///   (`HostUnreachable`).
fn classify_hc_transient_parent_observation(
    original: &InstanceRecord,
    transient: &patmat_host::TransientLiveAgent,
) -> ParentLivenessVerdict {
    if let Some(t_inc) = &transient.incarnation {
        let kind_matches = transient.kind.as_deref().is_none_or(|k| k == original.kind);
        if kind_matches
            && t_inc.kind == original.incarnation_kind
            && t_inc.value == original.incarnation_value
        {
            return ParentLivenessVerdict::StillAlive;
        }
        return ParentLivenessVerdict::ConfirmedExited {
            session_authoritatively_exited: false,
        };
    }
    ParentLivenessVerdict::HostUnreachable
}

/// Probe a host to verify whether a parent instance is TRULY exited/replaced versus alive or
/// temporarily unreachable. NEVER holds SQLite locks across host subprocesses!
fn probe_parent_exit_from_host(
    state: &DaemonState,
    parent_sess: &SessionRecord,
    parent_inst: &InstanceRecord,
) -> ParentLivenessVerdict {
    let now = now_utc_ms();
    let ws = WorkspaceSession {
        host: parent_sess.host,
        session_name: parent_sess.session_name.clone(),
        endpoint: parent_sess.endpoint.clone(),
        host_generation: parent_sess.host_generation.clone(),
    };

    // Formal `dsh` Main Agents live in `state.dsh` (augmented over host roster): check ACP
    // binding liveness directly so a live `dsh` parent is NEVER falsely declared exited (#46 AC2).
    // Explicitly handle `None` so an official `dsh` instance during a reconnect/deferred-reattach
    // window NEVER falls through to generic host pane-missing cleanup (FIX-06 / SPEC-2).
    if is_dsh_instance(
        state,
        &ws,
        &parent_inst.pane_id,
        &parent_inst.kind,
        parent_inst,
        None,
    ) {
        let addr = HostAddress {
            session: ws.clone(),
            pane_id: parent_inst.pane_id.clone(),
        };
        return match dsh::inspect_if_dsh(state, &addr) {
            Some(Ok(live)) => classify_parent_observation(parent_sess.host, parent_inst, &live),
            Some(Err(e)) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
                ParentLivenessVerdict::ConfirmedExited {
                    session_authoritatively_exited: false,
                }
            }
            Some(Err(_)) => ParentLivenessVerdict::HostUnreachable,
            None => {
                if parent_sess.host == HostKind::Herdr {
                    if let Ok(listing) = state.herdr.list_all_sessions() {
                        let running_match =
                            listing.running.iter().any(|s| s.endpoint == ws.endpoint);
                        if listing.authoritative && !running_match {
                            return ParentLivenessVerdict::ConfirmedExited {
                                session_authoritatively_exited: true,
                            };
                        }
                    }
                }
                ParentLivenessVerdict::HostUnreachable
            }
        };
    }

    match parent_sess.host {
        HostKind::Herdr => {
            // 1. Check authoritative herdr session list when available.
            if let Ok(listing) = state.herdr.list_all_sessions() {
                let running_match = listing.running.iter().any(|s| s.endpoint == ws.endpoint);
                if listing.authoritative && !running_match {
                    return ParentLivenessVerdict::ConfirmedExited {
                        session_authoritatively_exited: true,
                    };
                }
            }
            // 2. Query live session roster.
            let snap = match state.herdr.roster_snapshot(&ws, now) {
                Ok(s) => s,
                Err(_) => return ParentLivenessVerdict::HostUnreachable,
            };
            if snap.agents.iter().any(|a| {
                a.pane_id == parent_inst.pane_id
                    && live_agent_matches_instance(HostKind::Herdr, a, parent_inst)
            }) {
                return ParentLivenessVerdict::StillAlive;
            }
            // 3. Corroborate absence or replacement via direct `inspect`.
            let addr = HostAddress {
                session: ws,
                pane_id: parent_inst.pane_id.clone(),
            };
            match state.herdr.inspect(&addr, now_utc_ms()) {
                Ok(live) => classify_parent_observation(HostKind::Herdr, parent_inst, &live),
                Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
                    ParentLivenessVerdict::ConfirmedExited {
                        session_authoritatively_exited: false,
                    }
                }
                Err(_) => ParentLivenessVerdict::HostUnreachable,
            }
        }
        HostKind::Hc => {
            let snap = match state.hc.roster_snapshot(&ws, now) {
                Ok(s) => s,
                Err(_) => return ParentLivenessVerdict::HostUnreachable,
            };
            // Preserve parent transiently running a foreground shell command on hc!
            let preserved = {
                let store = state.store();
                collect_preserved_live_panes(
                    &store,
                    HostKind::Hc,
                    &parent_sess.session_id,
                    &snap.agents,
                    &snap.transient_live,
                )
                .unwrap_or_default()
            };
            if preserved.iter().any(|p| p == &parent_inst.pane_id) {
                return ParentLivenessVerdict::StillAlive;
            }
            if snap.agents.iter().any(|a| {
                a.pane_id == parent_inst.pane_id
                    && live_agent_matches_instance(HostKind::Hc, a, parent_inst)
            }) {
                return ParentLivenessVerdict::StillAlive;
            }
            let addr = HostAddress {
                session: ws,
                pane_id: parent_inst.pane_id.clone(),
            };
            match state.hc.inspect(&addr, now_utc_ms()) {
                Ok(live) => {
                    if !live.listed {
                        if let Some(transient) = snap
                            .transient_live
                            .iter()
                            .find(|t| t.pane_id == parent_inst.pane_id)
                        {
                            return classify_hc_transient_parent_observation(
                                parent_inst,
                                transient,
                            );
                        }
                    }
                    classify_parent_observation(HostKind::Hc, parent_inst, &live)
                }
                Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
                    ParentLivenessVerdict::ConfirmedExited {
                        session_authoritatively_exited: false,
                    }
                }
                Err(_) => ParentLivenessVerdict::HostUnreachable,
            }
        }
    }
}

/// Clean up ONLY actual owned sub-agents (`spawn_relations`), in-flight turns, and pending queue
/// items for parent instances confirmed truly exited. Returns `true` if at least one ended parent
/// or owned sub-agent was finalized.
///
/// Safety guarantees:
/// - NEVER triggers when host/session is unreachable or parent is transiently masked (`hc`).
/// - NEVER touches independent Main Agent colleagues or unverified orphan `spawn_reservations`.
/// - NEVER closes a replacement instance occupying an exited child's old pane.
/// - NEVER marks a child ended if closing it on the host fails.
pub fn cleanup_confirmed_exited_parents(
    state: &Arc<DaemonState>,
    authoritatively_exited_session_ids: &[String],
) -> bool {
    cleanup_confirmed_exited_parents_inner(state, authoritatively_exited_session_ids, None)
}

fn cleanup_confirmed_exited_parents_inner(
    state: &Arc<DaemonState>,
    authoritatively_exited_session_ids: &[String],
    barrier_name: Option<&str>,
) -> bool {
    if state.is_stopping() {
        return false;
    }
    let Some(_guard) = ParentCleanupGuard::try_enter() else {
        return false;
    };

    let ended_parents = {
        let store = state.store();
        match store.list_ended_parent_instances_with_active_children() {
            Ok(v) if !v.is_empty() => v,
            _ => return false,
        }
    };

    let mut cleaned_any = false;
    for (parent_sess, parent_inst) in ended_parents {
        if state.is_stopping() {
            break;
        }
        let session_exited = authoritatively_exited_session_ids
            .iter()
            .any(|sid| sid == &parent_sess.session_id);
        let confirmed_session_exited = if session_exited {
            true
        } else {
            match probe_parent_exit_from_host(state, &parent_sess, &parent_inst) {
                ParentLivenessVerdict::ConfirmedExited {
                    session_authoritatively_exited,
                } => session_authoritatively_exited,
                ParentLivenessVerdict::StillAlive | ParentLivenessVerdict::HostUnreachable => {
                    continue;
                }
            }
        };

        let Ok(_mutation) = state.try_enter_mutation() else {
            break;
        };
        if cleanup_one_confirmed_exited_parent(
            state,
            &parent_sess,
            &parent_inst,
            confirmed_session_exited,
            barrier_name,
        ) {
            cleaned_any = true;
        }
    }
    cleaned_any
}

fn cleanup_one_confirmed_exited_parent(
    state: &Arc<DaemonState>,
    parent_sess: &SessionRecord,
    parent_inst: &InstanceRecord,
    session_authoritatively_exited: bool,
    #[allow(unused_variables)] barrier_name: Option<&str>,
) -> bool {
    let ws = WorkspaceSession {
        host: parent_sess.host,
        session_name: parent_sess.session_name.clone(),
        endpoint: parent_sess.endpoint.clone(),
        host_generation: parent_sess.host_generation.clone(),
    };
    let adapter = state.adapter(parent_sess.host);

    let mut closed_instance_ids: HashSet<String> = HashSet::new();
    closed_instance_ids.insert(parent_inst.instance_id.clone());
    let mut wake_ids: Vec<String> = Vec::new();
    let mut pending_notifies: Vec<PendingOriginatorNotify> = Vec::new();

    // 1. Finalize any remaining open asks / queued items on the exited parent itself.
    {
        let p_lock = state.instance_locks.lock_for(&parent_inst.instance_id);
        let _p_guard = p_lock.lock().unwrap_or_else(|e| e.into_inner());
        let end_now = now_utc_ms();
        let parent_addr = format_qualified_address(
            parent_sess.host,
            &parent_sess.session_name,
            parent_inst.current_name.as_deref(),
            &parent_inst.pane_id,
        );
        let term = {
            let mut store = state.store();
            store
                .finalize_closed_instance_atomic(&parent_inst.instance_id, "parent_exited", end_now)
                .ok()
        };
        state
            .prompts
            .observe_unblocked(&parent_inst.instance_id, end_now);
        state.main_turn_stops.clear(&parent_inst.instance_id);
        state
            .close_snapshots
            .invalidate_target(&parent_inst.instance_id, end_now);
        if let Some(term) = term {
            for id in &term.wake_ask_ids {
                if !wake_ids.contains(id) {
                    wake_ids.push(id.clone());
                }
            }
            collect_pending_notifies_from_termination(
                parent_inst,
                &parent_addr,
                &term,
                "parent_exited",
                &mut pending_notifies,
            );
        }
    }

    // 2. Re-query actual owned active sub-agents and clean up each one under its own instance lock.
    let owned_children = {
        let store = state.store();
        store
            .list_active_owned_children_for_parent(&parent_inst.instance_id)
            .unwrap_or_default()
    };

    for (_rel, child_inst) in owned_children {
        if state.is_stopping() {
            break;
        }
        #[cfg(feature = "test-support")]
        if let Some(name) = barrier_name {
            crate::daemon::state::test_wait_background_barrier(
                state,
                name,
                &child_inst.instance_id,
            );
        }
        let child_lock = state.instance_locks.lock_for(&child_inst.instance_id);
        let _child_guard = child_lock.lock().unwrap_or_else(|e| e.into_inner());

        // Re-verify active `spawn_relations` and child instance identity inside child's target lock.
        let verified_owned = {
            let store = state.store();
            let rel_opt = store
                .get_active_spawn_relation(&child_inst.instance_id)
                .ok()
                .flatten();
            let inst_opt = store.get_instance(&child_inst.instance_id).ok().flatten();
            match (rel_opt, inst_opt) {
                (Some(r), Some(inst))
                    if r.parent_instance_id == parent_inst.instance_id
                        && r.session_id == parent_sess.session_id
                        && inst.instance_id == child_inst.instance_id
                        && inst.pane_id == child_inst.pane_id
                        && inst.incarnation_kind == child_inst.incarnation_kind
                        && inst.incarnation_value == child_inst.incarnation_value =>
                {
                    Some((r, inst))
                }
                _ => None,
            }
        };
        let Some((rel, child_inst)) = verified_owned else {
            continue;
        };

        let child_is_dsh = is_dsh_instance(
            state,
            &ws,
            &child_inst.pane_id,
            &child_inst.kind,
            &child_inst,
            None,
        );
        let child_address = format_qualified_address(
            parent_sess.host,
            &parent_sess.session_name,
            child_inst.current_name.as_deref(),
            &child_inst.pane_id,
        );
        let should_finalize = if child_is_dsh {
            let child_addr = HostAddress {
                session: ws.clone(),
                pane_id: child_inst.pane_id.clone(),
            };
            let verified = VerifiedInstance {
                instance_id: child_inst.instance_id.clone(),
                session: ws.clone(),
                pane_id: child_inst.pane_id.clone(),
                kind: child_inst.kind.clone(),
                incarnation: Incarnation {
                    kind: child_inst.incarnation_kind.clone(),
                    value: child_inst.incarnation_value.clone(),
                    source: "daemon:dsh_acp".into(),
                },
            };
            if session_authoritatively_exited {
                let _ = dsh::dismiss_or_host(
                    state,
                    adapter,
                    &verified,
                    &DismissSpec {
                        force: true,
                        created_tab_id: rel.created_tab_id.clone(),
                        current_tab_id: None,
                    },
                );
                true
            } else {
                match dsh::inspect_if_dsh(state, &child_addr) {
                    Some(Ok(live_ch)) => {
                        if live_agent_matches_instance(parent_sess.host, &live_ch, &child_inst) {
                            match dsh::dismiss_or_host(
                                state,
                                adapter,
                                &verified,
                                &DismissSpec {
                                    force: true,
                                    created_tab_id: rel.created_tab_id.clone(),
                                    current_tab_id: None,
                                },
                            ) {
                                Ok(_) => true,
                                Err(e)
                                    if matches!(
                                        e.code,
                                        ErrorCode::TargetNotFound | ErrorCode::TargetGone
                                    ) =>
                                {
                                    true
                                }
                                Err(_) => false,
                            }
                        } else if live_ch.listed
                            && live_ch.identity_verified
                            && live_ch.incarnation.is_some()
                        {
                            // Replacement instance occupies old child's pane -> leave untouched,
                            // finalize ONLY old child's SQLite records.
                            true
                        } else {
                            // Unverified observation -> wait for clarity.
                            false
                        }
                    }
                    Some(Err(e))
                        if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) =>
                    {
                        let _ = dsh::dismiss_or_host(
                            state,
                            adapter,
                            &verified,
                            &DismissSpec {
                                force: true,
                                created_tab_id: rel.created_tab_id.clone(),
                                current_tab_id: None,
                            },
                        );
                        true
                    }
                    Some(Err(_)) => false,
                    None => {
                        // No live daemon-held `dsh` binding remains for this child; clean up any
                        // lingering descriptor strictly scoped to its `instance_id` and finalize.
                        let _ = dsh::dismiss_or_host(
                            state,
                            adapter,
                            &verified,
                            &DismissSpec {
                                force: true,
                                created_tab_id: rel.created_tab_id.clone(),
                                current_tab_id: None,
                            },
                        );
                        true
                    }
                }
            }
        } else if session_authoritatively_exited {
            true
        } else {
            let child_addr = HostAddress {
                session: ws.clone(),
                pane_id: child_inst.pane_id.clone(),
            };
            match adapter.inspect(&child_addr, now_utc_ms()) {
                Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
                    true
                }
                Err(_) => {
                    // Host temporarily unreachable -> do NOT falsely claim closed!
                    false
                }
                Ok(live_ch) => {
                    if live_agent_matches_instance(parent_sess.host, &live_ch, &child_inst) {
                        let verified_inc =
                            extract_verified_incarnation(parent_sess.host, &live_ch, &child_inst)
                                .unwrap_or_else(|| Incarnation {
                                    kind: child_inst.incarnation_kind.clone(),
                                    value: child_inst.incarnation_value.clone(),
                                    source: parent_sess.host.as_str().into(),
                                });
                        let verified = VerifiedInstance {
                            instance_id: child_inst.instance_id.clone(),
                            session: ws.clone(),
                            pane_id: child_inst.pane_id.clone(),
                            kind: child_inst.kind.clone(),
                            incarnation: verified_inc,
                        };
                        let current_tab_id = live_ch
                            .raw
                            .get("tab_id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        match adapter.dismiss(
                            &verified,
                            &DismissSpec {
                                force: true,
                                created_tab_id: rel.created_tab_id.clone(),
                                current_tab_id,
                            },
                        ) {
                            Ok(_) => true,
                            Err(e)
                                if matches!(
                                    e.code,
                                    ErrorCode::TargetNotFound | ErrorCode::TargetGone
                                ) =>
                            {
                                true
                            }
                            Err(_) => false,
                        }
                    } else if live_ch.listed
                        && live_ch.identity_verified
                        && live_ch.incarnation.is_some()
                    {
                        // Replacement instance occupies old child's pane -> NEVER kill it;
                        // finalize ONLY old child's SQLite records.
                        true
                    } else {
                        // Transiently unverified (e.g. hc foreground command) -> wait for clarity.
                        false
                    }
                }
            }
        };

        if should_finalize {
            let end_now = now_utc_ms();
            let term = {
                let mut store = state.store();
                store
                    .finalize_closed_instance_atomic(
                        &child_inst.instance_id,
                        "parent_exited",
                        end_now,
                    )
                    .ok()
            };
            if let Some(term) = term {
                closed_instance_ids.insert(child_inst.instance_id.clone());
                state
                    .prompts
                    .observe_unblocked(&child_inst.instance_id, end_now);
                state
                    .close_snapshots
                    .invalidate_target(&child_inst.instance_id, end_now);
                for id in &term.wake_ask_ids {
                    if !wake_ids.contains(id) {
                        wake_ids.push(id.clone());
                    }
                }
                collect_pending_notifies_from_termination(
                    &child_inst,
                    &child_address,
                    &term,
                    "parent_exited",
                    &mut pending_notifies,
                );
            }
        }
    }

    // 3. After releasing all instance locks, wake all waiters & notify actual live originators!
    for ask_id in &wake_ids {
        state.waiters.notify_ask(ask_id);
    }
    let _ = deliver_close_originator_notifications(state, pending_notifies, &closed_instance_ids);
    closed_instance_ids.len() > 1 || !wake_ids.is_empty()
}

fn effective_parent_monitor_poll_ms(state: &DaemonState) -> Option<u64> {
    #[cfg(feature = "test-support")]
    if state.paths.test_mode {
        let cfg_path = state
            .paths
            .state_dir
            .join("test_parent_monitor_config.json");
        let raw = std::fs::read_to_string(&cfg_path).ok()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        let ms = val.get("poll_interval_ms").and_then(Value::as_u64)?;
        return Some(ms.max(40));
    }
    if state.paths.test_mode {
        None
    } else {
        Some(PARENT_MONITOR_PROD_POLL_MS)
    }
}

/// Spawn the background parent-exit monitor thread tied to `state.is_stopping()`.
///
/// Only probes hosts when SQLite actually holds active `spawn_relations` (`ended_at IS NULL`).
/// In `test_mode`, stays quiet unless `test_parent_monitor_config.json` enables background polling
/// so unrelated tests asserting empty host logs are unaffected while dedicated #38 tests can drive
/// the exact production monitor deterministically.
pub fn start_parent_exit_monitor(state: Arc<DaemonState>) {
    let _ = thread::Builder::new()
        .name("parent-exit-mon".into())
        .spawn(move || {
            while !state.is_stopping() {
                let Some(poll_ms) = effective_parent_monitor_poll_ms(&state) else {
                    if state.wait_stop_timeout(Duration::from_millis(PARENT_MONITOR_TEST_IDLE_MS)) {
                        break;
                    }
                    continue;
                };
                sweep_parent_exits_once(&state);
                if state.wait_stop_timeout(Duration::from_millis(poll_ms)) {
                    break;
                }
            }
        });
}

/// Non-blocking startup reconciliation for any parent instance that was ALREADY marked ended in
/// SQLite prior to a daemon crash/restart while its owned sub-agents remained active (#46 AC2).
/// Strictly probes host liveness first so `HostUnreachable` NEVER triggers premature cleanup,
/// guards each cleanup decision with `state.try_enter_mutation()` (FIX-15), and performs zero
/// host subprocesses when no ended parents have active children.
pub fn reconcile_ended_parents_on_startup(state: Arc<DaemonState>) {
    if state.is_stopping() {
        return;
    }
    let has_ended_parents = {
        let store = state.store();
        store
            .list_ended_parent_instances_with_active_children()
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    };
    if !has_ended_parents {
        return;
    }
    let _ = thread::Builder::new()
        .name("parent-exit-rec".into())
        .spawn(move || {
            let _ = cleanup_confirmed_exited_parents_inner(&state, &[], Some("parent_exit_rec"));
        });
}

fn sweep_parent_exits_once(state: &Arc<DaemonState>) {
    if state.is_stopping() {
        return;
    }
    {
        let Ok(_mutation) = state.try_enter_mutation() else {
            return;
        };
        state.dsh.try_reattach_deferred_handles();
    }
    let _ = cleanup_confirmed_exited_parents_inner(state, &[], Some("parent_exit_mon"));
    if state.is_stopping() {
        return;
    }
    let Some(_guard) = ParentCleanupGuard::try_enter() else {
        return;
    };
    let active_parents = {
        let store = state.store();
        match store.list_active_parent_instances_with_children() {
            Ok(v) if !v.is_empty() => v,
            _ => return,
        }
    };

    for (parent_sess, parent_inst) in active_parents {
        if state.is_stopping() {
            break;
        }
        match probe_parent_exit_from_host(state, &parent_sess, &parent_inst) {
            ParentLivenessVerdict::StillAlive | ParentLivenessVerdict::HostUnreachable => {}
            ParentLivenessVerdict::ConfirmedExited {
                session_authoritatively_exited,
            } => {
                let Ok(_mutation) = state.try_enter_mutation() else {
                    break;
                };
                cleanup_one_confirmed_exited_parent(
                    state,
                    &parent_sess,
                    &parent_inst,
                    session_authoritatively_exited,
                    Some("parent_exit_mon"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn make_test_daemon_state() -> (tempfile::TempDir, Arc<DaemonState>) {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let paths = crate::paths::RuntimePaths {
            state_dir: state_dir.clone(),
            config_dir: state_dir.join("config"),
            backups_dir: state_dir.join("backups"),
            log_dir: state_dir.join("logs"),
            credentials_dir: state_dir.join("credentials"),
            runtime_dir: tmp.path().join("run"),
            socket_path: tmp.path().join("run/d.sock"),
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            uid: crate::paths::effective_uid(),
            test_mode: true,
        };
        let store = patmat_store::Store::open(&state_dir, 1_000).unwrap();
        let exec_env = patmat_host::process::HostExecEnv::resolve("", None, None, false);
        let state = Arc::new(DaemonState::new(
            "d_close_test".into(),
            1_000,
            paths,
            store,
            exec_env,
        ));
        (tmp, state)
    }

    fn seed_parent_and_child(
        state: &DaemonState,
        session_id: &str,
        parent_id: &str,
        child_pane: &str,
        child_seed: u8,
        op_id: &str,
    ) -> InstanceRecord {
        let mut store = state.store();
        let child = store
            .reconcile_instance(
                session_id,
                child_pane,
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: format!("child-{child_pane}"),
                    source: "herdr".into(),
                },
                Some(child_pane),
                1_000 + i64::from(child_seed),
                || [child_seed; 16],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO operations(operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at) \
                 VALUES(?1, ?2, 'spawn', '00', 'completed', NULL, NULL, 1000, 1000)",
                (op_id, parent_id),
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO spawn_relations(child_instance_id, parent_instance_id, session_id, operation_id, created_tab_id, created_at, ended_at) \
                 VALUES(?1, ?2, ?3, ?4, NULL, 1000, NULL)",
                (&child.instance_id, parent_id, session_id, op_id),
            )
            .unwrap();
        child
    }

    /// Regression test for Standards #10 (D8):
    /// 1. When a child spawns concurrently while `parent_lock` is held before `with_close_lock_set`
    ///    settles, `with_close_lock_set` retries and captures ALL owned children.
    /// 2. Once `with_close_lock_set` enters its callback, EVERY acquired lock (`parent` + ALL
    ///    children) stays continuously held with ZERO lock-drop TOCTOU gap, blocking any concurrent
    ///    spawner trying to acquire `parent_lock` until the close critical section finishes!
    #[test]
    fn with_close_lock_set_holds_locks_continuously_across_concurrent_child_spawn() {
        let (_tmp, state) = make_test_daemon_state();
        let (sess_id, parent_id) = {
            let mut store = state.store();
            let sess = store
                .upsert_workspace_session(
                    HostKind::Herdr,
                    "main",
                    "/tmp/close-lock-test.sock",
                    "gen-1",
                    1_000,
                    || [0x11; 16],
                )
                .unwrap();
            let parent = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "codex",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "parent-1".into(),
                        source: "herdr".into(),
                    },
                    Some("lead"),
                    1_000,
                    || [0x12; 16],
                )
                .unwrap();
            (sess.session_id, parent.instance_id)
        };
        let child1 = seed_parent_and_child(
            &state,
            &sess_id,
            &parent_id,
            "w1:p2",
            0x21,
            "op_close_lock_child_1",
        );

        // Hold `parent_lock` on a spawner thread while `with_close_lock_set` starts:
        // spawner inserts `child2` BEFORE releasing `parent_lock`, forcing `with_close_lock_set`
        // to see `child2` in its re-query, retry, and acquire locks for `[parent, child1, child2]`.
        let spawner_holding = Arc::new(Barrier::new(2));
        let state_spawner = Arc::clone(&state);
        let sess_sp = sess_id.clone();
        let parent_sp = parent_id.clone();
        let bar_sp = Arc::clone(&spawner_holding);
        let spawner1 = thread::spawn(move || {
            let plock = state_spawner.instance_locks.lock_for(&parent_sp);
            let _pg = plock.lock().unwrap();
            bar_sp.wait();
            // Brief yield so `with_close_lock_set` reads `initial_children = [child1]` and blocks
            // waiting on `parent_lock`.
            thread::sleep(Duration::from_millis(40));
            let c2 = seed_parent_and_child(
                &state_spawner,
                &sess_sp,
                &parent_sp,
                "w1:p3",
                0x22,
                "op_close_lock_child_2",
            );
            c2.instance_id
        });

        spawner_holding.wait();

        // Also prepare a second concurrent spawner that tries to acquire `parent_lock` while
        // `with_close_lock_set`'s callback is executing — MUST stay blocked until callback drops
        // `guards`!
        let callback_entered = Arc::new(Barrier::new(2));
        let spawner2_acquired = Arc::new(AtomicBool::new(false));
        let state_sp2 = Arc::clone(&state);
        let parent_sp2 = parent_id.clone();
        let bar_cb = Arc::clone(&callback_entered);
        let acquired_sp2 = Arc::clone(&spawner2_acquired);
        let spawner2 = thread::spawn(move || {
            bar_cb.wait();
            let plock = state_sp2.instance_locks.lock_for(&parent_sp2);
            let _g = plock.lock().unwrap();
            acquired_sp2.store(true, Ordering::SeqCst);
        });

        let observed_children: Vec<String> = with_close_lock_set(&state, &parent_id, true, |guards, children| {
            // Verify EVERY lock (`parent` + ALL returned children) is CURRENTLY held right now!
            let p_lock = state.instance_locks.lock_for(&parent_id);
            assert!(
                p_lock.try_lock().is_err(),
                "parent_lock MUST stay continuously held upon entering close callback"
            );
            for (_, ch) in &children {
                let c_lock = state.instance_locks.lock_for(&ch.instance_id);
                assert!(
                    c_lock.try_lock().is_err(),
                    "child lock {} MUST stay continuously held upon entering close callback",
                    ch.instance_id
                );
            }
            assert_eq!(guards.len(), 1 + children.len());

            // Unblock spawner2 and sleep briefly while holding `guards`: spawner2 MUST stay
            // blocked (zero TOCTOU gap!).
            callback_entered.wait();
            thread::sleep(Duration::from_millis(60));
            assert!(
                !spawner2_acquired.load(Ordering::SeqCst),
                "concurrent child spawner MUST NOT acquire parent_lock before close drops guards"
            );

            drop(guards);
            Ok(children.into_iter().map(|(_, ch)| ch.instance_id).collect())
        })
        .expect("with_close_lock_set must stabilize and succeed");

        let child2_id = spawner1.join().unwrap();
        spawner2.join().unwrap();
        assert!(
            spawner2_acquired.load(Ordering::SeqCst),
            "spawner2 must proceed cleanly once close drops guards"
        );
        assert!(observed_children.contains(&child1.instance_id));
        assert!(
            observed_children.contains(&child2_id),
            "with_close_lock_set MUST capture concurrently spawned child2: {observed_children:?}"
        );
        assert_eq!(observed_children.len(), 2);
    }

    #[test]
    fn classify_parent_observation_requires_positive_evidence_across_hosts() {
        let orig = InstanceRecord {
            instance_id: "inst_01010101010101010101010101010101".into(),
            session_id: "sess_01010101010101010101010101010101".into(),
            pane_id: "w1:p1".into(),
            kind: "claude".into(),
            incarnation_kind: "host_session".into(),
            incarnation_value: "sess-lead-1".into(),
            current_name: Some("lead".into()),
            first_seen_at: 1_000,
            last_seen_at: 1_000,
            ended_at: None,
        };

        let make_live =
            |pane_id: &str, kind: &str, listed: bool, verified: bool, inc: Option<Incarnation>| {
                HostAgent {
                    pane_id: pane_id.into(),
                    name: Some("lead".into()),
                    kind: kind.into(),
                    status: "idle".into(),
                    incarnation: inc,
                    listed,
                    identity_verified: verified,
                    delivery_eligible: verified,
                    raw: json!({}),
                }
            };

        // 1. Matching identity -> StillAlive.
        let matching = make_live(
            "w1:p1",
            "claude",
            true,
            true,
            Some(Incarnation {
                kind: "host_session".into(),
                value: "sess-lead-1".into(),
                source: "herdr:claude".into(),
            }),
        );
        assert_eq!(
            classify_parent_observation(HostKind::Herdr, &orig, &matching),
            ParentLivenessVerdict::StillAlive
        );

        // 2. Pane exists with `identity_verified == false` -> HostUnreachable (NEVER ConfirmedExited!).
        let unverified_same_kind = make_live("w1:p1", "claude", true, false, None);
        assert_eq!(
            classify_parent_observation(HostKind::Herdr, &orig, &unverified_same_kind),
            ParentLivenessVerdict::HostUnreachable
        );
        assert_eq!(
            classify_parent_observation(HostKind::Hc, &orig, &unverified_same_kind),
            ParentLivenessVerdict::HostUnreachable
        );

        // 3. Pane exists with `identity_verified == false` even with unverified different kind -> HostUnreachable.
        let unverified_diff_kind = make_live("w1:p1", "codex", true, false, None);
        assert_eq!(
            classify_parent_observation(HostKind::Herdr, &orig, &unverified_diff_kind),
            ParentLivenessVerdict::HostUnreachable
        );

        // 4. `identity_verified == true` but missing incarnation payload (insufficient identity info) -> HostUnreachable.
        let missing_inc = make_live("w1:p1", "claude", true, true, None);
        assert_eq!(
            classify_parent_observation(HostKind::Herdr, &orig, &missing_inc),
            ParentLivenessVerdict::HostUnreachable
        );

        // 4b. Degraded fallback incarnation kind on same agent kind (`host_session` ->
        //     `host_terminal` when `herdr` transiently omits `agent_session`) -> HostUnreachable.
        let degraded_fallback = make_live(
            "w1:p1",
            "claude",
            true,
            true,
            Some(Incarnation {
                kind: "host_terminal".into(),
                value: "term_lead_1".into(),
                source: "herdr:terminal_id".into(),
            }),
        );
        assert_eq!(
            classify_parent_observation(HostKind::Herdr, &orig, &degraded_fallback),
            ParentLivenessVerdict::HostUnreachable
        );

        // 5. Same pane shows reliably verified DIFFERENT incarnation -> ConfirmedExited.
        let replaced_same_kind = make_live(
            "w1:p1",
            "claude",
            true,
            true,
            Some(Incarnation {
                kind: "host_session".into(),
                value: "sess-lead-2".into(),
                source: "herdr:claude".into(),
            }),
        );
        assert_eq!(
            classify_parent_observation(HostKind::Herdr, &orig, &replaced_same_kind),
            ParentLivenessVerdict::ConfirmedExited {
                session_authoritatively_exited: false,
            }
        );

        // 6. Same pane shows reliably verified DIFFERENT kind + incarnation -> ConfirmedExited.
        let replaced_diff_kind = make_live(
            "w1:p1",
            "codex",
            true,
            true,
            Some(Incarnation {
                kind: "host_session".into(),
                value: "v1:term_2:uuid-2".into(),
                source: "herdr:codex".into(),
            }),
        );
        assert_eq!(
            classify_parent_observation(HostKind::Herdr, &orig, &replaced_diff_kind),
            ParentLivenessVerdict::ConfirmedExited {
                session_authoritatively_exited: false,
            }
        );

        // 7. Unlisted record (e.g. exited `hc` terminal after transient check) -> ConfirmedExited.
        let unlisted = make_live("w1:p1", "claude", false, false, None);
        assert_eq!(
            classify_parent_observation(HostKind::Hc, &orig, &unlisted),
            ParentLivenessVerdict::ConfirmedExited {
                session_authoritatively_exited: false,
            }
        );

        // 8. Pane mismatch (parse/routing anomaly) -> HostUnreachable.
        let wrong_pane = make_live("w1:p9", "claude", true, true, matching.incarnation.clone());
        assert_eq!(
            classify_parent_observation(HostKind::Herdr, &orig, &wrong_pane),
            ParentLivenessVerdict::HostUnreachable
        );

        // 9. `hc` transient foreground shell classification.
        let matching_transient = patmat_host::TransientLiveAgent {
            pane_id: "w1:p1".into(),
            kind: Some("claude".into()),
            incarnation: Some(Incarnation {
                kind: "host_session".into(),
                value: "sess-lead-1".into(),
                source: "hc:program_pid".into(),
            }),
            foreground_pid: Some(4001),
        };
        assert_eq!(
            classify_hc_transient_parent_observation(&orig, &matching_transient),
            ParentLivenessVerdict::StillAlive
        );
        let unverified_transient = patmat_host::TransientLiveAgent {
            pane_id: "w1:p1".into(),
            kind: None,
            incarnation: None,
            foreground_pid: Some(4002),
        };
        assert_eq!(
            classify_hc_transient_parent_observation(&orig, &unverified_transient),
            ParentLivenessVerdict::HostUnreachable
        );
        let replaced_transient = patmat_host::TransientLiveAgent {
            pane_id: "w1:p1".into(),
            kind: Some("codex".into()),
            incarnation: Some(Incarnation {
                kind: "process".into(),
                value: "9999:1700000099000".into(),
                source: "hc:program_pid".into(),
            }),
            foreground_pid: Some(9999),
        };
        assert_eq!(
            classify_hc_transient_parent_observation(&orig, &replaced_transient),
            ParentLivenessVerdict::ConfirmedExited {
                session_authoritatively_exited: false,
            }
        );
    }

    #[test]
    fn probe_parent_exit_formal_dsh_none_binding_returns_host_unreachable() {
        let (_tmp, state) = make_test_daemon_state();
        for (host, ep, pane, seed) in [
            (HostKind::Herdr, "/tmp/dsh-none-herdr.sock", "w1:p9", 0x51u8),
            (HostKind::Hc, "default", "t9", 0x52u8),
        ] {
            let (sess, parent) = {
                let mut store = state.store();
                let sess = store
                    .upsert_workspace_session(host, "main", ep, "gen-1", 1_000, || [seed; 16])
                    .unwrap();
                let parent = store
                    .reconcile_instance(
                        &sess.session_id,
                        pane,
                        "dsh",
                        &Incarnation {
                            kind: "dsh_acp".into(),
                            value: format!("dsh:1:sess-dsh-{seed}"),
                            source: "daemon:dsh_acp".into(),
                        },
                        Some("dsh-parent"),
                        1_000,
                        || [seed.wrapping_add(1); 16],
                    )
                    .unwrap();
                (sess, parent)
            };
            // No live ACP binding in `state.dsh` (`dsh::inspect_if_dsh` returns `None`):
            // MUST return `HostUnreachable`, NEVER fall through to pane-missing cleanup!
            assert_eq!(
                probe_parent_exit_from_host(&state, &sess, &parent),
                ParentLivenessVerdict::HostUnreachable,
                "formal dsh parent on {host:?} with None binding must defer as HostUnreachable"
            );
        }
    }
}
