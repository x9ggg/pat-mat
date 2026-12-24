//! `peek` IPC handler and daemon-owned one-way compact progress projection engine
//! (Phase 2 Issue #28; ADR 0006).
//!
//! Hard invariants:
//! - Strictly parent-only: ONLY the original active parent instance (`spawn_relations.ended_at IS NULL`)
//!   may `peek` its own live sub-agent (`NotParent` / `NotAuthorized`, exit 9).
//! - ZERO writes to `operations`: `peek` never reserves or records an operation row.
//! - ZERO screen persistence: `ScreenSnapshot` and extracted preview `lines` live strictly in memory
//!   and are NEVER written to `card_projections`, `operations`, SQLite/WAL, logs, or backups.
//! - Per-instance serialized monotonic projection (`card_projections` + `herdr` tokens / `hc` labels):
//!   prevents delayed out-of-order overwrites and scrubs stale progress residue on terminal reuse.
//! - Lock-hierarchy safe: NEVER acquires `instance_lock` while holding `session_reconcile_lock`,
//!   and NEVER holds `store()` across any host subprocess call.

use patmat_core::DOING_TTL_MS;
use patmat_core::answer::{DialogAnalysis, analyze_blocking_dialog};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::ManagedTurnState;
use patmat_core::identity::HostKind;
use patmat_core::projection::{
    HERDR_PROGRESS_TOKEN_KEYS, PEEK_MAX_BYTES, PEEK_MAX_LINES, PeekScreenExtraction, WaitingOn,
    derive_waiting_on, extract_peek_lines_and_blocking, format_compact_progress_label,
    format_peek_summary, validate_peek_lines,
};
use patmat_core::screen::{InputState, ScreenPromptKind};
use patmat_host::{
    HostAdapter, HostAddress, HostAgent, ProgressProjectionPatch, ScreenReadCoverage,
    ScreenReadDegradation, WorkspaceSession,
};
use patmat_proto::{
    ClientKind, HumanHandoffPath, OrdinaryParams, PeekArgs, PeekBlockingPrompt, PeekResult,
    ProgressProjectionInfo, RpcError, SessionSummary, rpc_code,
};
use patmat_store::{InstanceRecord, ProjectionUpdateOutcome, Store};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::daemon::dsh;
use crate::daemon::handlers::me::live_agent_matches_instance;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::state::{DaemonState, IssuePromptRequest, PromptOwner, effective_prompt_ttl_ms};
use crate::sys::{PeerCreds, daemon_now_ms, now_utc_ms, random_16};

/// Compute lowercase SHA-256 hex digest strictly in memory (used for RAM-only prompt fingerprints).
pub(crate) fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    patmat_core::ids::hex(&digest)
}

/// Extract host monotonic state counter (`state_change_seq` on `herdr`, `turn` on `hc`) from a
/// live host-normalized agent payload.
pub(crate) fn extract_host_seq(raw_agent: &Value) -> Option<i64> {
    raw_agent
        .get("state_change_seq")
        .or_else(|| raw_agent.get("turn"))
        .and_then(Value::as_i64)
}

/// Build canonical host-specific human jump-in guidance for a sub-agent pane/terminal (#30).
pub(crate) fn build_human_handoff_path(
    session: &WorkspaceSession,
    pane_id: &str,
    address: &str,
) -> HumanHandoffPath {
    match session.host {
        HostKind::Herdr => {
            let sess_label = if session.session_name.is_empty() {
                "default"
            } else {
                session.session_name.as_str()
            };
            HumanHandoffPath {
                host: HostKind::Herdr,
                session_name: Some(sess_label.to_string()),
                pane_id: pane_id.to_string(),
                address: address.to_string(),
                summary: format!(
                    "Switch to herdr session '{sess_label}' pane {pane_id} ({address}) to handle this prompt directly."
                ),
                inspect_command: format!("herdr agent read {pane_id}"),
            }
        }
        HostKind::Hc => HumanHandoffPath {
            host: HostKind::Hc,
            session_name: None,
            pane_id: pane_id.to_string(),
            address: address.to_string(),
            summary: format!(
                "Switch to terminal {pane_id} ({address}) in the Herdr app to handle this prompt directly."
            ),
            inspect_command: format!("hc read {pane_id}"),
        },
    }
}

/// True when `raw_agent["tokens"]` carries any daemon-projected progress token.
pub(crate) fn has_any_progress_tokens(raw_agent: &Value) -> bool {
    let Some(tokens) = raw_agent.get("tokens").and_then(Value::as_object) else {
        return false;
    };
    HERDR_PROGRESS_TOKEN_KEYS.iter().any(|k| {
        tokens
            .get(*k)
            .and_then(|v| match v {
                Value::String(s) => Some(!s.trim().is_empty()),
                Value::Number(_) => Some(true),
                _ => None,
            })
            .unwrap_or(false)
    })
}

fn token_as_string(tokens: &Map<String, Value>, key: &str) -> Option<String> {
    match tokens.get(key)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// True when the host's live `raw_agent["tokens"]` already match `proj` identically (allowing us
/// to skip redundant `herdr pane report-metadata` / `hc label` subprocess calls).
pub(crate) fn host_tokens_match_projection(
    raw_agent: &Value,
    proj: &ProgressProjectionInfo,
) -> bool {
    let Some(tokens) = raw_agent.get("tokens").and_then(Value::as_object) else {
        return false;
    };
    if token_as_string(tokens, "instance_id").as_deref() != Some(proj.instance_id.as_str()) {
        return false;
    }
    if token_as_string(tokens, "progress_rev").as_deref()
        != Some(proj.revision.to_string().as_str())
    {
        return false;
    }
    if token_as_string(tokens, "progress_at").is_none() {
        return false;
    }
    let expected_turn = (proj.turn > 0).then(|| proj.turn.to_string());
    if token_as_string(tokens, "turn") != expected_turn {
        return false;
    }
    if token_as_string(tokens, "progress") != proj.label {
        return false;
    }
    let expected_ts = proj.turn_state.map(|s| s.as_str().to_string());
    if token_as_string(tokens, "turn_state") != expected_ts {
        return false;
    }
    if token_as_string(tokens, "waiting_on").as_deref() != Some(proj.waiting_on.as_str()) {
        return false;
    }
    let expected_started = proj.started_at.filter(|&v| v > 0).map(|v| v.to_string());
    token_as_string(tokens, "turn_started_at") == expected_started
}

/// Mirror the daemon's authoritative progress projection (or cleared state) into an in-memory
/// host-normalized `raw_agent["tokens"]` object so `who`, `who --mine`, `who --json`, and host
/// cards always agree on the very same call.
pub(crate) fn apply_projection_tokens_to_raw(
    raw_agent: &mut Value,
    proj: Option<&ProgressProjectionInfo>,
) {
    let Some(obj) = raw_agent.as_object_mut() else {
        return;
    };
    let tokens = obj
        .entry("tokens")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(map) = tokens.as_object_mut() else {
        return;
    };

    for &key in HERDR_PROGRESS_TOKEN_KEYS {
        map.remove(key);
    }

    let Some(p) = proj else {
        return;
    };
    map.insert("instance_id".into(), Value::String(p.instance_id.clone()));
    map.insert("progress_rev".into(), Value::String(p.revision.to_string()));
    map.insert(
        "progress_at".into(),
        Value::String(p.updated_at.to_string()),
    );
    if p.turn > 0 {
        map.insert("turn".into(), Value::String(p.turn.to_string()));
    }
    if let Some(lbl) = p.label.as_deref().filter(|s| !s.is_empty()) {
        map.insert("progress".into(), Value::String(lbl.to_string()));
    }
    if let Some(ts) = p.turn_state {
        map.insert("turn_state".into(), Value::String(ts.as_str().to_string()));
    }
    map.insert(
        "waiting_on".into(),
        Value::String(p.waiting_on.as_str().to_string()),
    );
    if let Some(sa) = p.started_at.filter(|&v| v > 0) {
        map.insert("turn_started_at".into(), Value::String(sa.to_string()));
    }
}

fn waiting_on_from_preserved_blocked_label(label: &str) -> Option<WaitingOn> {
    if label.ends_with("blocked (login)")
        || label.ends_with("blocked (trust)")
        || label.ends_with("blocked (hook)")
    {
        Some(WaitingOn::User)
    } else if label.ends_with("blocked (approval)")
        || label.ends_with("blocked (choice)")
        || label.ends_with("blocked (update)")
    {
        Some(WaitingOn::Parent)
    } else {
        None
    }
}

fn is_specific_blocked_label_for_turn(label: &str, turn: i64) -> bool {
    let prefix_ok = if turn > 0 {
        label.starts_with(&format!("T{turn} · blocked ("))
    } else {
        label.starts_with("blocked (")
    };
    prefix_ok && waiting_on_from_preserved_blocked_label(label).is_some()
}

/// Read-only assembly of [`ProgressProjectionInfo`] from `&Store` (ZERO SQLite writes, ZERO host
/// mutations; used by strictly read-only `me`).
pub(crate) fn build_readonly_progress_info(
    store: &Store,
    child_instance_id: &str,
    host_status: &str,
    now: i64,
) -> Option<ProgressProjectionInfo> {
    let latest_turn = store
        .get_latest_managed_turn_for_child(child_instance_id)
        .ok()
        .flatten();
    let stored_proj = store.get_card_projection(child_instance_id).ok().flatten();

    let turn = latest_turn.as_ref().map_or(0, |t| t.turn);
    let turn_state = latest_turn.as_ref().map(|t| t.state);
    let terminal_outcome = latest_turn.as_ref().and_then(|t| t.terminal_outcome);
    let ask_id = latest_turn.as_ref().map(|t| t.ask_id.clone());
    let started_at = latest_turn.as_ref().map(|t| t.started_at);
    let elapsed_ms = latest_turn.as_ref().map(|t| {
        t.closed_at
            .unwrap_or(now)
            .saturating_sub(t.started_at)
            .max(0)
    });
    let mut waiting_on = derive_waiting_on(host_status, turn_state, None);
    let computed_label =
        format_compact_progress_label(turn, turn_state, terminal_outcome, host_status, None);
    let is_live_active =
        turn_state.is_some_and(ManagedTurnState::is_open) || host_status == "blocked";
    let can_preserve_blocked = !matches!(
        turn_state,
        Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
    );

    let (eff_turn, revision, label, updated_at) = match stored_proj {
        Some(cp) => {
            let (lbl, eff_updated_at) = if cp.turn == turn {
                if let Some(prev) = cp.label.as_deref() {
                    if can_preserve_blocked
                        && host_status == "blocked"
                        && is_specific_blocked_label_for_turn(prev, turn)
                    {
                        if let Some(wo) = waiting_on_from_preserved_blocked_label(prev) {
                            waiting_on = wo;
                        }
                        (prev.to_string(), cp.updated_at)
                    } else if prev == computed_label {
                        (computed_label, cp.updated_at)
                    } else {
                        let ts = latest_turn
                            .as_ref()
                            .and_then(|t| t.closed_at)
                            .unwrap_or(now);
                        (computed_label, ts)
                    }
                } else {
                    let ts = latest_turn
                        .as_ref()
                        .and_then(|t| t.closed_at)
                        .unwrap_or(now);
                    (computed_label, ts)
                }
            } else {
                let ts = latest_turn
                    .as_ref()
                    .and_then(|t| t.closed_at)
                    .unwrap_or(now);
                (computed_label, ts)
            };
            (turn.max(cp.turn), cp.revision, lbl, eff_updated_at)
        }
        None => {
            let ts = latest_turn
                .as_ref()
                .and_then(|t| t.closed_at)
                .unwrap_or(now);
            (turn, 0, computed_label, ts)
        }
    };

    if !is_live_active && updated_at.saturating_add(DOING_TTL_MS) <= now {
        return None;
    }

    Some(ProgressProjectionInfo {
        instance_id: child_instance_id.to_string(),
        turn: eff_turn,
        revision,
        label: Some(label),
        updated_at,
        turn_state,
        terminal_outcome,
        ask_id,
        started_at,
        elapsed_ms,
        waiting_on,
    })
}

/// Advance monotonic `card_projections` and project one-way to the host while the caller ALREADY
/// holds `state.instance_locks.lock_for(child_instance_id)` (and does NOT hold `store()` or
/// `session_reconcile_lock`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_subagent_progress_under_lock(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    session: &WorkspaceSession,
    child_instance_id: &str,
    pane_id: &str,
    host_status: &str,
    prompt_kind: Option<ScreenPromptKind>,
    waiting_on_override: Option<WaitingOn>,
    live_raw_opt: Option<&Value>,
    now: i64,
) -> Option<ProgressProjectionInfo> {
    sync_subagent_progress_under_lock_with_host_write(
        state,
        adapter,
        session,
        child_instance_id,
        pane_id,
        host_status,
        prompt_kind,
        waiting_on_override,
        live_raw_opt,
        true,
        now,
    )
}

/// Like [`sync_subagent_progress_under_lock`], with explicit control over whether host projection
/// tokens/labels may be written (`write_to_host = false` updates conservative SQLite state only,
/// e.g. when the host was unreachable and live pane continuity could not be re-verified).
///
/// Hard invariants:
/// - Never writes when `inst.ended_at.is_some()`.
/// - Never lets `waiting_on_override` overwrite `ManagedTurnState::Closed` or `Stopping` turns.
/// - Never holds `store()` across host I/O and never acquires any lock.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_subagent_progress_under_lock_with_host_write(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    session: &WorkspaceSession,
    child_instance_id: &str,
    pane_id: &str,
    host_status: &str,
    prompt_kind: Option<ScreenPromptKind>,
    waiting_on_override: Option<WaitingOn>,
    live_raw_opt: Option<&Value>,
    write_to_host: bool,
    now: i64,
) -> Option<ProgressProjectionInfo> {
    let (info, needs_host_write) = {
        let mut store = state.store();
        let inst = store.get_instance(child_instance_id).ok().flatten()?;
        if inst.ended_at.is_some() {
            return None;
        }
        let latest_turn = store
            .get_latest_managed_turn_for_child(child_instance_id)
            .ok()
            .flatten();
        let turn = latest_turn.as_ref().map_or(0, |t| t.turn);
        let turn_state = latest_turn.as_ref().map(|t| t.state);
        let terminal_outcome = latest_turn.as_ref().and_then(|t| t.terminal_outcome);
        let ask_id = latest_turn.as_ref().map(|t| t.ask_id.clone());
        let started_at = latest_turn.as_ref().map(|t| t.started_at);
        let elapsed_ms = latest_turn.as_ref().map(|t| {
            t.closed_at
                .unwrap_or(now)
                .saturating_sub(t.started_at)
                .max(0)
        });
        let effective_override = if matches!(
            turn_state,
            Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
        ) {
            None
        } else {
            waiting_on_override
        };
        let mut waiting_on = effective_override
            .unwrap_or_else(|| derive_waiting_on(host_status, turn_state, prompt_kind));
        let downgraded_human_block = effective_override == Some(WaitingOn::User)
            && matches!(
                prompt_kind,
                Some(
                    ScreenPromptKind::Approval
                        | ScreenPromptKind::Choice
                        | ScreenPromptKind::Update
                )
            );
        let mut label = if downgraded_human_block {
            if turn > 0 {
                format!("T{turn} · blocked")
            } else {
                "blocked".to_string()
            }
        } else {
            format_compact_progress_label(
                turn,
                turn_state,
                terminal_outcome,
                host_status,
                prompt_kind,
            )
        };

        // When caller did not read the screen (e.g. `who --mine`) and the child is still host-blocked
        // on the exact same open non-stopping turn, preserve a more specific screen-classified
        // `blocked (<kind>)` label previously recorded by `peek` so `who --mine` and sidebar never
        // downgrade it.
        let can_preserve_blocked = !matches!(
            turn_state,
            Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
        );
        if can_preserve_blocked
            && prompt_kind.is_none()
            && waiting_on_override.is_none()
            && host_status == "blocked"
        {
            if let Ok(Some(prev)) = store.get_card_projection(child_instance_id) {
                if prev.turn == turn {
                    if let Some(prev_lbl) = prev.label.as_deref() {
                        if is_specific_blocked_label_for_turn(prev_lbl, turn) {
                            label = prev_lbl.to_string();
                            if let Some(wo) = waiting_on_from_preserved_blocked_label(prev_lbl) {
                                waiting_on = wo;
                            }
                        }
                    }
                }
            }
        }

        let is_live_active = turn_state.is_some_and(ManagedTurnState::is_open)
            || host_status == "blocked"
            || prompt_kind.is_some_and(|pk| pk != ScreenPromptKind::None);
        let refresh_after_ms = is_live_active.then_some(DOING_TTL_MS / 2);

        let outcome = match store.advance_card_projection_with_refresh(
            child_instance_id,
            turn,
            Some(&label),
            now,
            refresh_after_ms,
        ) {
            Ok(o) => o,
            Err(_) => return None,
        };
        let rec = outcome.record().clone();
        let expired_closed = !is_live_active && rec.updated_at.saturating_add(DOING_TTL_MS) <= now;
        if expired_closed {
            // Closed/idle progress past DOING_TTL_MS: never loop re-pushing the same expired
            // timestamp; clear any remaining host progress tokens once so herdr, hc, who, me, and
            // mods/patmat/main.js stay consistently hidden.
            let needs_clear = live_raw_opt.is_some_and(has_any_progress_tokens);
            (None, needs_clear)
        } else {
            let info = ProgressProjectionInfo {
                instance_id: rec.instance_id,
                turn: rec.turn,
                revision: rec.revision,
                label: rec.label,
                updated_at: rec.updated_at,
                turn_state,
                terminal_outcome,
                ask_id,
                started_at,
                elapsed_ms,
                waiting_on,
            };
            let host_stale =
                live_raw_opt.is_none_or(|raw| !host_tokens_match_projection(raw, &info));
            let should_push = match outcome {
                ProjectionUpdateOutcome::Updated(_) => true,
                ProjectionUpdateOutcome::Unchanged(_)
                | ProjectionUpdateOutcome::StaleIgnored { .. } => host_stale,
            };
            (Some(info), should_push)
        }
    };

    match (info, write_to_host && needs_host_write) {
        (Some(info), true) => {
            let patch = ProgressProjectionPatch {
                instance_id: info.instance_id.clone(),
                turn: info.turn,
                revision: info.revision,
                label: info.label.clone(),
                turn_state: info.turn_state.map(|s| s.as_str().to_string()),
                waiting_on: Some(info.waiting_on.as_str().to_string()),
                turn_started_at: info.started_at,
                updated_at: info.updated_at,
                clear_only: false,
            };
            if !state.dsh.has_binding_for(session, pane_id) {
                let addr = HostAddress {
                    session: session.clone(),
                    pane_id: pane_id.to_string(),
                };
                let _ = adapter.project_progress(&addr, &patch);
            }
            Some(info)
        }
        (Some(info), false) => Some(info),
        (None, true) => {
            if !state.dsh.has_binding_for(session, pane_id) {
                let addr = HostAddress {
                    session: session.clone(),
                    pane_id: pane_id.to_string(),
                };
                let _ = adapter.project_progress(&addr, &ProgressProjectionPatch::clear(now));
            }
            None
        }
        (None, false) => None,
    }
}

/// Acquire `instance_locks.lock_for(child_instance_id)` and synchronize monotonic progress
/// projection to SQLite `card_projections` + host tokens/labels.
///
/// Caller MUST NOT hold `session_reconcile_lock`, another `instance_lock`, or `store()`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_subagent_progress_with_lock(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    session: &WorkspaceSession,
    child_instance_id: &str,
    pane_id: &str,
    host_status: &str,
    prompt_kind: Option<ScreenPromptKind>,
    waiting_on_override: Option<WaitingOn>,
    live_raw_opt: Option<&Value>,
    now: i64,
) -> Option<ProgressProjectionInfo> {
    let lock = state.instance_locks.lock_for(child_instance_id);
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    sync_subagent_progress_under_lock(
        state,
        adapter,
        session,
        child_instance_id,
        pane_id,
        host_status,
        prompt_kind,
        waiting_on_override,
        live_raw_opt,
        now,
    )
}

/// Scrub leftover `patmat.*` progress tokens/labels from a reused pane/terminal now occupied by a
/// Main Agent (acquires per-instance lock; caller MUST NOT hold `session_reconcile_lock` or `store()`).
pub(crate) fn scrub_stale_progress_with_lock(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    session: &WorkspaceSession,
    instance_id: &str,
    pane_id: &str,
    now: i64,
) {
    let lock = state.instance_locks.lock_for(instance_id);
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if !state.dsh.has_binding_for(session, pane_id) {
        let addr = HostAddress {
            session: session.clone(),
            pane_id: pane_id.to_string(),
        };
        let _ = adapter.project_progress(&addr, &ProgressProjectionPatch::clear(now));
    }
}

pub(crate) fn live_child_matches_selector(
    selector: &str,
    child_inst: &InstanceRecord,
    live: &HostAgent,
) -> bool {
    if child_inst.instance_id == selector {
        return true;
    }
    if let Some((want_name, want_pane)) = selector.split_once('@') {
        if !want_name.is_empty() && !want_pane.is_empty() {
            return live.pane_id == want_pane
                && (live.name.as_deref() == Some(want_name)
                    || child_inst.current_name.as_deref() == Some(want_name));
        }
    }
    if live.pane_id == selector {
        return true;
    }
    if live.name.as_deref() == Some(selector)
        || child_inst.current_name.as_deref() == Some(selector)
    {
        return true;
    }
    live.raw
        .get("tokens")
        .and_then(|t| t.get("short"))
        .and_then(Value::as_str)
        .is_some_and(|s| s == selector)
}

pub(crate) fn live_agent_matches_any_selector(selector: &str, live: &HostAgent) -> bool {
    if let Some((want_name, want_pane)) = selector.split_once('@') {
        if !want_name.is_empty() && !want_pane.is_empty() {
            return live.pane_id == want_pane && live.name.as_deref() == Some(want_name);
        }
    }
    live.pane_id == selector
        || live.name.as_deref() == Some(selector)
        || live
            .raw
            .get("tokens")
            .and_then(|t| t.get("short"))
            .and_then(Value::as_str)
            .is_some_and(|s| s == selector)
}

/// Strictly read-only bounded screen preview for parent-owned sub-agents (`Method::Peek`).
///
/// NEVER writes to `operations`, NEVER persists screen lines to SQLite/WAL/logs/backups.
pub fn handle_peek(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    // ADR 0006 & #28 hard boundary: management clients (CLI or desktop MCP) can NEVER peek
    // sub-agent screens, even if they forge in-host caller claims over raw IPC.
    if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                "peek is restricted to the spawning parent agent inside a host; management clients cannot peek sub-agent screens.",
            )
            .with_stage("auth"),
        ));
    }

    let parsed: OrdinaryParams<PeekArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid peek parameters: {e}"),
        )
    })?;

    let child_sel = parsed.args.child.trim();
    if child_sel.is_empty() || child_sel.starts_with('-') || child_sel.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "peek requires a valid sub-agent target (<child>)",
            )
            .with_stage("input"),
        ));
    }
    let requested_lines =
        validate_peek_lines(parsed.args.lines).map_err(|e| RpcError::application(&e))?;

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

    // 1. Verify live caller identity (read-only on host, no SQLite lock held).
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;

    let Some(caller_pane) = caller.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified for peek",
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
                    "caller in {caller_pane} lacks verified agent incarnation evidence; peek refused"
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    // 2. Resolve caller's live SQLite instance (read-only fast path first, ZERO `operations` write).
    let existing_caller = {
        let store = state.store();
        store
            .find_matching_live_instance(
                caller.session.host,
                &caller.session.session_name,
                &caller.session.endpoint,
                &caller.session.host_generation,
                &caller_pane,
                &caller_agent.kind,
                &caller_inc,
                caller_agent.name.as_deref(),
            )
            .map_err(|e| RpcError::application(&e))?
    };
    let caller_inst = match existing_caller {
        Some(existing) => existing,
        None => {
            let (inst, archived) = {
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
                store
                    .reconcile_instance_with_archived_turns(
                        &sess_rec.session_id,
                        &caller_pane,
                        &caller_agent.kind,
                        &caller_inc,
                        caller_agent.name.as_deref(),
                        now,
                        random_16,
                    )
                    .map_err(|e| RpcError::application(&e))?
            };
            for ask_id in archived {
                state.waiters.notify_ask(&ask_id);
            }
            inst
        }
    };

    // 3. Enforce ADR 0006 single-layer isolation: sub-agents (including unbound reservations) cannot peek anyone.
    {
        let store = state.store();
        if store
            .get_spawn_relation_any(&caller_inst.instance_id)
            .map_err(|e| RpcError::application(&e))?
            .is_some()
            || store
                .has_unreleased_subagent_reservation_for_instance(&caller_inst.instance_id)
                .map_err(|e| RpcError::application(&e))?
        {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::NotAuthorized,
                    "sub-agents cannot peek other agents; report back to your parent using `patmat reply <ask_id>`.",
                )
                .with_stage("auth")
                .with_host(host_kind.as_str()),
            ));
        }
    }

    // 4. Fetch live roster snapshot (no SQLite lock held) and verify parent->child ownership,
    //    preserving `hc` sub-agents temporarily executing a foreground shell tool command.
    let snapshot = adapter
        .roster_snapshot(&caller.session, now)
        .map_err(|e| RpcError::application(&e))?;
    let live_roster = dsh::augment_roster(state, &caller.session, snapshot.agents);

    let (active_children, historical_own, other_parent_owns, preserved_panes) = {
        let store = state.store();
        let active = store
            .list_active_child_relations_for_parent(&caller_inst.instance_id)
            .map_err(|e| RpcError::application(&e))?;
        let hist = store
            .find_child_instances_for_parent_selector(&caller_inst.instance_id, child_sel)
            .map_err(|e| RpcError::application(&e))?;
        let other = store
            .other_parent_owns_child_selector(
                &caller_inst.instance_id,
                &caller_inst.session_id,
                child_sel,
            )
            .map_err(|e| RpcError::application(&e))?;
        let preserved = collect_preserved_live_panes(
            &store,
            caller.session.host,
            &caller_inst.session_id,
            &live_roster,
            &snapshot.transient_live,
        )
        .map_err(|e| RpcError::application(&e))?;
        (active, hist, other, preserved)
    };

    let mut matched: Vec<(InstanceRecord, HostAgent)> = Vec::new();
    for (_rel, child_inst) in active_children {
        if let Some(live) = live_roster
            .iter()
            .find(|a| live_agent_matches_instance(caller.session.host, a, &child_inst))
        {
            if live_child_matches_selector(child_sel, &child_inst, live) {
                matched.push((child_inst, live.clone()));
            }
        } else if preserved_panes.iter().any(|p| p == &child_inst.pane_id) {
            let synth = HostAgent {
                pane_id: child_inst.pane_id.clone(),
                name: child_inst.current_name.clone(),
                kind: child_inst.kind.clone(),
                status: "working".to_string(),
                incarnation: None,
                listed: true,
                identity_verified: true,
                delivery_eligible: false,
                raw: serde_json::json!({
                    "pane_id": child_inst.pane_id,
                    "name": child_inst.current_name,
                    "agent": child_inst.kind,
                    "agent_status": "working",
                    "tokens": {}
                }),
            };
            if live_child_matches_selector(child_sel, &child_inst, &synth) {
                matched.push((child_inst, synth));
            }
        }
    }

    if matched.len() > 1 {
        let summary = matched
            .iter()
            .map(|(inst, live)| {
                let lbl = live
                    .name
                    .as_deref()
                    .or(inst.current_name.as_deref())
                    .unwrap_or(&live.pane_id);
                format!("{} ({lbl}@{})", inst.instance_id, live.pane_id)
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::AmbiguousTarget,
                format!(
                    "multiple live sub-agents match '{child_sel}': {summary}; specify instance_id or fullname@pane."
                ),
            )
            .with_stage("resolution")
            .with_host(host_kind.as_str())
            .with_target(child_sel),
        ));
    }

    let Some((child_inst, live_child)) = matched.into_iter().next() else {
        if child_sel == caller_inst.instance_id
            || live_agent_matches_any_selector(child_sel, &caller_agent)
        {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::NotParent,
                    "cannot peek yourself; peek only inspects live sub-agents you started.",
                )
                .with_stage("auth")
                .with_host(host_kind.as_str())
                .with_target(child_sel),
            ));
        }
        if other_parent_owns {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::NotParent,
                    format!("only the original parent agent can peek sub-agent '{child_sel}'."),
                )
                .with_stage("auth")
                .with_host(host_kind.as_str())
                .with_target(child_sel),
            ));
        }
        if !historical_own.is_empty() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::TargetGone,
                    format!(
                        "sub-agent '{child_sel}' is no longer live (exited or terminal replaced); screen cannot be peeked."
                    ),
                )
                .with_stage("peek")
                .with_host(host_kind.as_str())
                .with_target(child_sel)
                .with_next_step(format!(
                    "Inspect preserved turn results with `patmat result --child {child_sel}`."
                )),
            ));
        }
        if live_roster
            .iter()
            .any(|a| live_agent_matches_any_selector(child_sel, a))
        {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::NotParent,
                    format!(
                        "cannot peek '{child_sel}': only live sub-agents started by you can be peeked."
                    ),
                )
                .with_stage("auth")
                .with_host(host_kind.as_str())
                .with_target(child_sel),
            ));
        }
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::TargetNotFound,
                format!("no sub-agent matching '{child_sel}' was found under this parent agent."),
            )
            .with_stage("resolution")
            .with_host(host_kind.as_str())
            .with_target(child_sel),
        ));
    };

    // 5. Read bounded screen strictly in memory (ZERO locks held, ZERO SQLite/log persistence).
    //    Request at least 32 lines (or requested+1) so the offline dialog classifier and truncation
    //    flag stay accurate even when the caller asks for a small `--lines N` preview.
    let read_lines = requested_lines
        .saturating_add(1)
        .clamp(32, PEEK_MAX_LINES + 1);
    let child_addr = HostAddress {
        session: caller.session.clone(),
        pane_id: live_child.pane_id.clone(),
    };
    let is_dsh_child = live_child.kind == "dsh"
        || child_inst.kind == "dsh"
        || state
            .dsh
            .has_binding_for(&caller.session, &live_child.pane_id);
    let caps = adapter.capabilities();

    let (
        screen,
        extracted,
        answerable_meta,
        block_reason,
        read_coverage,
        read_degradation,
        host_reported_incomplete,
    ) = if is_dsh_child {
        let obs =
            dsh::observe_acp_blocking(state, &child_addr).map_err(|e| RpcError::application(&e))?;
        let total = obs.lines.len();
        let extracted = PeekScreenExtraction {
            lines: obs.lines,
            total_lines: total,
            truncated: false,
            blocking: obs.blocking,
        };
        (
            obs.screen,
            extracted,
            obs.answerable_meta
                .map(|(kind, actions, fp)| (kind, actions, None, fp)),
            obs.block_reason,
            patmat_host::ScreenReadCoverage::ScrollbackRequested,
            None,
            false,
        )
    } else {
        let snap = adapter.read_screen(&child_addr, read_lines).map_err(|e| {
            if e.code == ErrorCode::TargetNotFound || e.code == ErrorCode::TargetGone {
                RpcError::application(
                    &PatmatError::new(
                        ErrorCode::TargetGone,
                        format!(
                            "sub-agent '{}' ({}) is no longer live; screen cannot be peeked.",
                            child_sel, live_child.pane_id
                        ),
                    )
                    .with_stage("peek")
                    .with_host(host_kind.as_str())
                    .with_target(&live_child.pane_id),
                )
            } else {
                RpcError::application(
                    &PatmatError::new(
                        ErrorCode::ReadFailed,
                        format!(
                            "failed to read live screen for sub-agent '{}' ({}): {}",
                            child_sel, live_child.pane_id, e.message
                        ),
                    )
                    .with_stage("peek")
                    .with_host(host_kind.as_str())
                    .with_target(&live_child.pane_id)
                    .with_retry_safe(true),
                )
            }
        })?;

        let screen = snap.assess_for_host();
        let mut extracted = extract_peek_lines_and_blocking(
            &snap.raw_ansi,
            requested_lines,
            PEEK_MAX_BYTES,
            &screen,
            &live_child.status,
        );
        let dialog_analysis = analyze_blocking_dialog(&snap.raw_ansi, &screen, &live_child.status);
        let (answerable_meta, block_reason) = match dialog_analysis {
            DialogAnalysis::ParentAnswerable(parsed) => {
                let fingerprint = sha256_hex_bytes(&parsed.canonical_material);
                let reason = parsed.prompt_kind.as_str().to_string();
                (
                    Some((
                        parsed.prompt_kind,
                        parsed.allowed_actions,
                        parsed.text_constraint,
                        fingerprint,
                    )),
                    Some(reason),
                )
            }
            DialogAnalysis::RequiresHuman { reason, .. } => {
                if let Some(ref mut blk) = extracted.blocking {
                    blk.requires_human = true;
                    blk.parent_answerable = false;
                }
                (None, Some(reason.to_string()))
            }
            DialogAnalysis::NotBlocked => (None, None),
        };
        let read_coverage = snap.coverage;
        let read_degradation = snap.degradation;
        let host_reported_incomplete = snap.host_reported_incomplete;
        drop(snap);
        (
            screen,
            extracted,
            answerable_meta,
            block_reason,
            read_coverage,
            read_degradation,
            host_reported_incomplete,
        )
    };

    // 6. Synchronize monotonic compact progress projection (strictly allowlisted metadata ONLY).
    //    Compute `waiting_on_override = Some(WaitingOn::User)` BEFORE syncing so downgraded
    //    `requires_human` dialogs NEVER write `waiting_on = parent` to `card_projections` or host tokens.
    let requires_human = extracted
        .blocking
        .as_ref()
        .is_some_and(|b| b.requires_human);
    let waiting_on_override = requires_human.then_some(WaitingOn::User);
    let sync_now = now_utc_ms();
    let progress = sync_subagent_progress_with_lock(
        state,
        adapter,
        &caller.session,
        &child_inst.instance_id,
        &live_child.pane_id,
        &live_child.status,
        Some(screen.prompt_kind),
        waiting_on_override,
        Some(&live_child.raw),
        sync_now,
    );

    let (turn, turn_state, terminal_outcome, ask_id, elapsed_ms, waiting_on) = match &progress {
        Some(p) => (
            (p.turn > 0).then_some(p.turn),
            p.turn_state,
            p.terminal_outcome,
            p.ask_id.clone(),
            p.elapsed_ms,
            p.waiting_on,
        ),
        None => {
            let store = state.store();
            let latest = store
                .get_latest_managed_turn_for_child(&child_inst.instance_id)
                .ok()
                .flatten();
            let t = latest.as_ref().map(|m| m.turn);
            let ts = latest.as_ref().map(|m| m.state);
            let out = latest.as_ref().and_then(|m| m.terminal_outcome);
            let aid = latest.as_ref().map(|m| m.ask_id.clone());
            let el = latest.as_ref().map(|m| {
                m.closed_at
                    .unwrap_or(sync_now)
                    .saturating_sub(m.started_at)
                    .max(0)
            });
            let wo = waiting_on_override.unwrap_or_else(|| {
                derive_waiting_on(&live_child.status, ts, Some(screen.prompt_kind))
            });
            (t, ts, out, aid, el, wo)
        }
    };

    let full_name = live_child
        .name
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| child_inst.current_name.clone());
    let short = live_child
        .raw
        .get("tokens")
        .and_then(|t| t.get("short"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let address = match full_name.as_deref() {
        Some(n) => format!("{n}@{}", live_child.pane_id),
        None => live_child.pane_id.clone(),
    };
    let handoff = build_human_handoff_path(&caller.session, &live_child.pane_id, &address);

    // 7. RAM-only one-time `prompt_id` issuance (#30, #37, #43 AC1): ONLY when
    //    `parent_answerable == true`, `!requires_human`, the managed turn is NOT
    //    `stopping`/`closed` (MF-1), AND the open turn is NOT owned by a management caller
    //    (parent may inspect progress/screen on management turns without receiving a
    //    parent-answerable prompt token OR invalidating management's active prompt token!).
    let prompt_now = daemon_now_ms(&state.paths);
    let management_turn_open = turn_state.is_some_and(ManagedTurnState::is_open)
        && ask_id.as_deref().is_some_and(|aid| {
            let store = state.store();
            store.is_ask_management_initiated(aid).unwrap_or(false)
        });
    let turn_open_for_prompt = !matches!(
        turn_state,
        Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
    );
    let turn_allows_prompt = !management_turn_open && turn_open_for_prompt;
    let issued_prompt = if turn_allows_prompt {
        if let Some((prompt_kind, allowed_actions, text_constraint, screen_fingerprint)) =
            answerable_meta
        {
            let ttl_ms = effective_prompt_ttl_ms(&state.paths);
            Some(state.prompts.issue(
                IssuePromptRequest {
                    owner: PromptOwner::ParentInstance(caller_inst.instance_id.clone()),
                    target_instance_id: child_inst.instance_id.clone(),
                    turn,
                    turn_state,
                    ask_id: ask_id.clone(),
                    prompt_kind,
                    allowed_actions,
                    text_constraint,
                    screen_fingerprint,
                    host_seq: extract_host_seq(&live_child.raw),
                    read_lines,
                    force_new_generation: false,
                },
                prompt_now,
                ttl_ms,
                random_16(),
            ))
        } else {
            state
                .prompts
                .observe_unblocked(&child_inst.instance_id, prompt_now);
            None
        }
    } else if !turn_open_for_prompt || answerable_meta.is_none() {
        // Only clear/supersede active prompt tokens when the turn is actually stopping/closed
        // or the dialog actually disappeared / escalated to human-only; NEVER clear an active
        // management caller's prompt token merely because the parent observed its sub-agent!
        state
            .prompts
            .observe_unblocked(&child_inst.instance_id, prompt_now);
        None
    } else {
        None
    };

    let summary = format_peek_summary(
        turn,
        turn_state,
        terminal_outcome,
        elapsed_ms,
        &live_child.status,
        waiting_on,
        extracted.blocking.as_ref(),
        &screen,
    );

    let blocking = extracted.blocking.map(|b| {
        let can_answer = b.parent_answerable
            && !b.requires_human
            && turn_allows_prompt
            && issued_prompt.is_some();
        let (prompt_id, prompt_generation, allowed_actions, text_input, expires_at) = if can_answer
        {
            match issued_prompt {
                Some(binding) => (
                    Some(binding.prompt_id),
                    Some(binding.prompt_generation),
                    binding.allowed_actions,
                    binding.text_constraint,
                    Some(binding.expires_at),
                ),
                None => (None, None, Vec::new(), None, None),
            }
        } else {
            (None, None, Vec::new(), None, None)
        };
        PeekBlockingPrompt {
            kind: b.kind,
            requires_human: b.requires_human,
            parent_answerable: can_answer,
            management_answerable: None,
            reason: block_reason,
            line_start: b.line_start,
            line_end: b.line_end,
            location: b.location,
            prompt_id,
            prompt_generation,
            allowed_actions,
            text_input,
            expires_at,
            human_handoff: Some(handoff),
        }
    });

    let mut warnings = Vec::new();
    if !caps.supports_screen_ansi
        && screen.has_placeholder
        && screen.input_state == InputState::Unknown
    {
        warnings.push(
            "Host hc strips ANSI styling; dim input placeholder could not be proved empty (input_state=unknown)."
                .to_string(),
        );
    }
    match (read_coverage, read_degradation) {
        (ScreenReadCoverage::VisibleFallback, Some(ScreenReadDegradation::ScrollbackTimeout)) => {
            warnings.push(
                "Host hc scrollback read timed out and fell back to the visible screen only; earlier output may be missing."
                    .to_string(),
            );
        }
        (ScreenReadCoverage::VisibleFallback, _) => {
            warnings.push(
                "Host hc scrollback read failed and fell back to the visible screen only; earlier output may be missing."
                    .to_string(),
            );
        }
        (ScreenReadCoverage::VisibleOnly, _) if extracted.total_lines < requested_lines => {
            warnings.push(format!(
                "Host hc read the visible screen only (scrollback not requested on fast-path reads); returned {} of {} requested lines, so earlier output may exist.",
                extracted.lines.len(),
                requested_lines
            ));
        }
        _ => {}
    }
    if host_reported_incomplete {
        warnings.push(
            "Host hc reported incomplete output; earlier scrollback history may be missing."
                .to_string(),
        );
    }

    let returned_lines = extracted.lines.len();
    let result = PeekResult {
        host: caller.session.host,
        session: SessionSummary {
            host: caller.session.host,
            name: Some(caller.session.session_name),
            endpoint: Some(caller.session.endpoint),
        },
        child_instance_id: child_inst.instance_id,
        parent_instance_id: caller_inst.instance_id,
        pane_id: live_child.pane_id,
        full_name,
        short,
        address,
        kind: live_child.kind,
        host_status: live_child.status,
        supports_screen_ansi: caps.supports_screen_ansi,
        turn,
        turn_state,
        terminal_outcome,
        ask_id,
        elapsed_ms,
        waiting_on,
        progress,
        screen,
        blocking,
        summary,
        requested_lines,
        returned_lines,
        total_lines: extracted.total_lines,
        truncated: extracted.truncated,
        lines: extracted.lines,
        warnings,
    };

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}
