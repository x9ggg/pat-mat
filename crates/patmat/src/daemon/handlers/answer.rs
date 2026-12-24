//! Parent-only structured sub-agent dialog answering (`Method::Answer`, Phase 2 Issue #30).
//!
//! Hard invariants:
//! - Strictly parent-only: `ClientKind::ManageCli | ClientKind::ManageMcp` are rejected FIRST
//!   (`NotAuthorized`, exit 9, stage `"auth"`). Peers, other parents, and sub-agents are rejected
//!   before touching `PromptRegistry` or any host terminal.
//! - One-time RAM-only `prompt_id`: atomically validated & consumed against `(parent_instance_id,
//!   child_instance_id, turn, ask_id, prompt_generation, prompt_kind, screen_fingerprint, host_seq,
//!   allowed_actions, expires_at)` under the child's per-instance lock.
//! - Structured choices ONLY: never accepts unrestricted raw `--keys`; `dsh` pane input stays
//!   permanently forbidden (`ClientUnsupported`, exit 12).
//! - ABSOLUTE ZERO PERSISTENCE: choice input text, option labels, dialog bodies, and screen lines
//!   NEVER enter SQLite (`operations.outcome_json`, `deliveries.*`, `asks.*`, `card_projections`),
//!   WAL/SHM, `daemon.log`, `PATMAT_MCP_LOG`, or backups. `operations` records ONLY `args_sha256`
//!   plus a strictly allowlisted scalar/enum `PersistedAnswerOutcome`.
//! - Lock-hierarchy safe: NEVER holds `store()` across any host subprocess call, and NEVER nests
//!   two instance locks or `session_reconcile_lock` -> `instance_lock`.

use std::thread;
use std::time::Duration;

use patmat_core::answer::{
    AnswerStatus, DialogAnalysis, analyze_blocking_dialog, normalize_structured_choice,
};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::ManagedTurnState;
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, format_id, is_id};
use patmat_core::projection::{
    PEEK_DEFAULT_LINES, PEEK_MAX_BYTES, PEEK_MAX_LINES, PeekScreenExtraction, WaitingOn,
    derive_waiting_on, extract_peek_lines_and_blocking,
};
use patmat_core::screen::{InputState, ScreenPromptKind};
use patmat_host::herdr::{HERDR_SPAWN_TERMINAL_KIND, herdr_codex_spawn_terminal_incarnation};
use patmat_host::{DialogKeySendOutcome, HostAddress, HostAgent, VerifiedInstance};
use patmat_proto::{
    AnswerArgs, AnswerResult, ClientKind, HumanHandoffPath, OrdinaryParams, PeekBlockingPrompt,
    RpcError, SessionSummary, rpc_code,
};
use patmat_store::{InstanceRecord, OperationReservation};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::me::live_agent_matches_instance;
use crate::daemon::handlers::peek::{
    build_human_handoff_path, extract_host_seq, live_agent_matches_any_selector,
    live_child_matches_selector, sha256_hex_bytes, sync_subagent_progress_under_lock,
    sync_subagent_progress_under_lock_with_host_write,
};
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::state::{
    ConsumePromptCheck, DaemonState, IssuePromptRequest, PromptOwner, effective_prompt_ttl_ms,
};
use crate::sys::{PeerCreds, daemon_now_ms, now_utc_ms, random_16};

/// Strictly allowlisted, zero-text metadata persisted into `operations.outcome_json` for `answer`.
/// Deliberately omits choice input, key names, `prompt_id`, option labels, dialog bodies, and
/// screen lines so sensitive dialog/input bytes can NEVER reach SQLite, WAL, or backups.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedAnswerOutcome {
    operation_id: String,
    host: HostKind,
    child_instance_id: String,
    parent_instance_id: String,
    pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ask_id: Option<String>,
    prompt_kind: ScreenPromptKind,
    prompt_generation: u64,
    status: AnswerStatus,
    retry_safe: bool,
    host_status_after: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prompt_kind_after: Option<ScreenPromptKind>,
}

enum UnknownContinuity {
    /// Re-confirmed same live child instance: safe to update SQLite + host projection.
    ConfirmedSame(Box<HostAgent>),
    /// Host transiently unreachable on re-inspect: update conservative SQLite projection ONLY
    /// (`write_to_host = false`) so an unverified pane is never mutated.
    HostUnreachable,
    /// Target exited/gone or pane was replaced by another instance: NEVER write stale progress to
    /// SQLite or to the replaced host pane.
    ReplacedOrGone,
}

enum ReadbackOutcome {
    Complete(Box<(HostAgent, patmat_host::ScreenSnapshot)>),
    Failed(UnknownContinuity),
}

fn is_gone_or_replaced_err(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::TargetNotFound | ErrorCode::TargetGone | ErrorCode::StaleInstance
    )
}

fn probe_unknown_continuity(
    state: &DaemonState,
    adapter: &dyn patmat_host::HostAdapter,
    child_addr: &HostAddress,
    child_inst: &InstanceRecord,
    now_ms: i64,
) -> UnknownContinuity {
    match match dsh::inspect_if_dsh(state, child_addr) {
        Some(res) => res,
        None => adapter.inspect(child_addr, now_ms),
    } {
        Ok(agent) if live_agent_matches_instance(child_addr.session.host, &agent, child_inst) => {
            UnknownContinuity::ConfirmedSame(Box::new(agent))
        }
        Ok(_) => UnknownContinuity::ReplacedOrGone,
        Err(err) if is_gone_or_replaced_err(err.code) => UnknownContinuity::ReplacedOrGone,
        Err(_) => UnknownContinuity::HostUnreachable,
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_early_unknown_answer(
    state: &DaemonState,
    adapter: &dyn patmat_host::HostAdapter,
    session: &patmat_host::WorkspaceSession,
    session_summary: SessionSummary,
    op_id: String,
    parent_instance_id: String,
    child_inst: &InstanceRecord,
    fresh_child: &HostAgent,
    full_name: Option<String>,
    address: String,
    live_turn_state: Option<ManagedTurnState>,
    consumed: &crate::daemon::state::PromptBinding,
    handoff: HumanHandoffPath,
    continuity: UnknownContinuity,
    summary: String,
    err: PatmatError,
    now_ms: i64,
) -> Result<Value, RpcError> {
    let host_kind = session.host;
    state
        .prompts
        .observe_unblocked(&child_inst.instance_id, now_ms);

    // Synchronize compact monotonic progress under the ALREADY-HELD child instance lock
    // (zero `store()` held across host I/O, zero nested locks, never mutating a replaced pane,
    // and never overwriting `Closed` / `Stopping` turns).
    let (progress, final_pane_id) = match continuity {
        UnknownContinuity::ConfirmedSame(agent_after) => {
            let pane_id = agent_after.pane_id.clone();
            let prog = sync_subagent_progress_under_lock_with_host_write(
                state,
                adapter,
                session,
                &child_inst.instance_id,
                &pane_id,
                "unknown",
                None,
                Some(WaitingOn::User),
                Some(&agent_after.raw),
                true,
                now_ms,
            );
            (prog, pane_id)
        }
        UnknownContinuity::HostUnreachable => {
            let prog = sync_subagent_progress_under_lock_with_host_write(
                state,
                adapter,
                session,
                &child_inst.instance_id,
                &fresh_child.pane_id,
                "unknown",
                None,
                Some(WaitingOn::User),
                None,
                false,
                now_ms,
            );
            (prog, fresh_child.pane_id.clone())
        }
        UnknownContinuity::ReplacedOrGone => (None, fresh_child.pane_id.clone()),
    };

    let (turn, turn_state, ask_id, waiting_on) = match &progress {
        Some(p) => (
            (p.turn > 0).then_some(p.turn).or(consumed.turn),
            p.turn_state.or(live_turn_state),
            p.ask_id.clone().or_else(|| consumed.ask_id.clone()),
            p.waiting_on,
        ),
        None => (
            consumed.turn,
            live_turn_state,
            consumed.ask_id.clone(),
            WaitingOn::User,
        ),
    };

    let persisted = PersistedAnswerOutcome {
        operation_id: op_id.clone(),
        host: host_kind,
        child_instance_id: child_inst.instance_id.clone(),
        parent_instance_id: parent_instance_id.clone(),
        pane_id: final_pane_id.clone(),
        turn,
        ask_id: ask_id.clone(),
        prompt_kind: consumed.prompt_kind,
        prompt_generation: consumed.prompt_generation,
        status: AnswerStatus::Unknown,
        retry_safe: false,
        host_status_after: "unknown".to_string(),
        prompt_kind_after: None,
    };
    finish_answer_outcome(state, &op_id, &persisted, now_ms);

    let res = AnswerResult {
        operation_id: op_id,
        host: host_kind,
        session: session_summary,
        child_instance_id: child_inst.instance_id.clone(),
        parent_instance_id,
        pane_id: final_pane_id,
        full_name,
        address,
        kind: fresh_child.kind.clone(),
        turn,
        turn_state,
        ask_id,
        prompt_kind: consumed.prompt_kind,
        prompt_generation: consumed.prompt_generation,
        status: AnswerStatus::Unknown,
        retry_safe: false,
        host_status: "unknown".to_string(),
        waiting_on,
        progress,
        screen: None,
        blocking: None,
        human_handoff: handoff,
        summary,
        lines: Vec::new(),
        warnings: Vec::new(),
        error: Some(err),
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn finish_answer_error(state: &DaemonState, op_id: &str, err: &PatmatError, now_ms: i64) {
    // Zero-persistence defense-in-depth (#30): NEVER persist dynamic host stderr, target strings,
    // next_step prose, or untrusted error messages into `operations.outcome_json`. Only persist a
    // fixed message derived exclusively from the closed `ErrorCode` enum plus allowlisted scalar
    // metadata (`stage`, `host`, `operation_id`, `retry_safe = false`).
    let mut safe = PatmatError::new(err.code, format!("answer failed ({})", err.code.as_str()))
        .with_operation_id(op_id)
        .with_retry_safe(false);
    if let Some(stage) = err.stage.as_deref() {
        safe = safe.with_stage(stage);
    }
    if let Some(host) = err.host.as_deref() {
        safe = safe.with_host(host);
    }
    let err_json = safe.normalized().to_persisted_json().to_string();
    let mut store = state.store();
    let _ = store.finish_operation(op_id, "failed", None, Some(&err_json), now_ms);
}

fn finish_answer_outcome(
    state: &DaemonState,
    op_id: &str,
    outcome: &PersistedAnswerOutcome,
    now_ms: i64,
) {
    let op_state = match outcome.status {
        AnswerStatus::Unblocked | AnswerStatus::StillBlocked => "completed",
        AnswerStatus::Unknown => "unknown",
    };
    if let Ok(json) = serde_json::to_string(outcome) {
        let mut store = state.store();
        let _ = store.finish_operation(op_id, op_state, None, Some(&json), now_ms);
    }
}

#[allow(clippy::too_many_arguments)]
fn replay_answer_outcome(
    op_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
    session: SessionSummary,
    full_name: Option<String>,
    address: String,
    kind: String,
    handoff: HumanHandoffPath,
) -> Result<Value, RpcError> {
    if op_state == "failed" {
        if let Some(raw) = outcome_json {
            if let Ok(err) = serde_json::from_str::<PatmatError>(raw) {
                return Err(RpcError::application(&err));
            }
        }
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationConflict,
                "previous answer operation failed; run `patmat peek` before retrying.",
            )
            .with_stage("answer")
            .with_operation_id(op_id)
            .with_retry_safe(false),
        ));
    }

    if let Some(raw) = outcome_json {
        if let Ok(persisted) = serde_json::from_str::<PersistedAnswerOutcome>(raw) {
            let err = if persisted.status == AnswerStatus::Unknown {
                Some(
                    PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "answer operation outcome was unknown; inspect the child before retrying.",
                    )
                    .with_stage("answer")
                    .with_host(persisted.host.as_str())
                    .with_target(&persisted.pane_id)
                    .with_operation_id(op_id)
                    .with_retry_safe(false)
                    .with_next_step(&handoff.summary)
                    .normalized(),
                )
            } else {
                None
            };
            let waiting_on = match persisted.status {
                AnswerStatus::Unblocked => WaitingOn::Child,
                AnswerStatus::StillBlocked | AnswerStatus::Unknown => WaitingOn::User,
            };
            let summary = format!(
                "{} (replayed operation {}; run `patmat peek` for live screen)",
                persisted.status.as_str(),
                op_id
            );
            let res = AnswerResult {
                operation_id: persisted.operation_id,
                host: persisted.host,
                session,
                child_instance_id: persisted.child_instance_id,
                parent_instance_id: persisted.parent_instance_id,
                pane_id: persisted.pane_id,
                full_name,
                address,
                kind,
                turn: persisted.turn,
                turn_state: None,
                ask_id: persisted.ask_id,
                prompt_kind: persisted.prompt_kind,
                prompt_generation: persisted.prompt_generation,
                status: persisted.status,
                retry_safe: false,
                host_status: persisted.host_status_after,
                waiting_on,
                progress: None,
                screen: None,
                blocking: None,
                human_handoff: handoff,
                summary,
                lines: Vec::new(),
                warnings: vec!["replayed idempotent answer operation; no keys re-sent.".into()],
                error: err,
            };
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }
    }

    Err(RpcError::application(
        &PatmatError::new(
            ErrorCode::OperationUnknown,
            "answer operation state is pending or unknown; run `patmat peek` before retrying.",
        )
        .with_stage("answer")
        .with_operation_id(op_id)
        .with_retry_safe(false),
    ))
}

/// Parent-only structured blocking-dialog answer handler (`Method::Answer`).
pub fn handle_answer(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    // 1. Hard Phase 2 management boundary: reject ManageCli / ManageMcp FIRST before touching
    //    caller claims, PromptRegistry, SQLite, or any host subprocess.
    if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                "answer is restricted to the spawning parent agent inside a host; management clients cannot answer sub-agent prompts in Phase 2.",
            )
            .with_stage("auth")
            .with_retry_safe(false),
        ));
    }

    let parsed: OrdinaryParams<AnswerArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid answer parameters: {e}"),
        )
    })?;

    // 2. Strict input validation BEFORE any DB write (NEVER echoes rejected raw choice input).
    let child_sel = parsed.args.child.trim();
    if child_sel.is_empty() || child_sel.starts_with('-') || child_sel.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "answer requires a valid sub-agent target (<child>)",
            )
            .with_stage("input"),
        ));
    }
    let prompt_id = parsed.args.prompt_id.trim();
    if !is_id(IdKind::Prompt, prompt_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidId,
                "answer requires a valid daemon-issued prompt_id (prm_<32 hex>); run `patmat peek <child>` first.",
            )
            .with_stage("input"),
        ));
    }
    let has_choice = !parsed.args.choice.trim().is_empty();
    let has_text = parsed.args.prompt_text.is_some();
    if has_choice == has_text {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "answer requires either a structured \"choice\" OR a prompt-bounded \"prompt_text\" (mutually exclusive).",
            )
            .with_stage("input"),
        ));
    }
    let (canonical_choice, validated_prompt_text) =
        if let Some(ref raw_text) = parsed.args.prompt_text {
            let validated = patmat_core::answer::normalize_restricted_prompt_text(
                raw_text,
                patmat_core::answer::RESTRICTED_TEXT_MAX_BYTES_DEFAULT,
            )
            .map_err(|e| RpcError::application(&e))?;
            (String::new(), Some(validated))
        } else {
            (
                normalize_structured_choice(&parsed.args.choice)
                    .map_err(|e| RpcError::application(&e))?,
                None,
            )
        };

    let op_id = match parsed.operation_id.as_deref() {
        Some(raw) => {
            if !is_id(IdKind::Operation, raw) {
                return Err(RpcError::application(
                    &PatmatError::new(ErrorCode::InvalidId, "invalid operation_id format")
                        .with_stage("input"),
                ));
            }
            raw.to_string()
        }
        None => format_id(IdKind::Operation, random_16()),
    };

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

    // 3. Verify live caller identity (read-only on host, zero SQLite lock held).
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;

    let Some(caller_pane) = caller.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified for answer",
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
                    "caller in {caller_pane} lacks verified agent incarnation evidence; answer refused"
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    // 4. Resolve caller's live SQLite instance (releasing session_reconcile_lock immediately).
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

    // 5. Enforce ADR 0006 single-layer isolation: sub-agents cannot answer prompts.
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
                    "sub-agents cannot answer prompts; report back to your parent using `patmat reply <ask_id>`.",
                )
                .with_stage("auth")
                .with_host(host_kind.as_str()),
            ));
        }
    }

    // 6. Verify direct active parent -> child ownership on live roster (no store lock held).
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
                identity_verified: false,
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
                    "cannot answer your own terminal; answer only targets live sub-agents you started.",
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
                    format!(
                        "only the original parent agent can answer prompts for sub-agent '{child_sel}'."
                    ),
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
                        "sub-agent '{child_sel}' is no longer live (exited or terminal replaced); prompt cannot be answered."
                    ),
                )
                .with_stage("answer")
                .with_host(host_kind.as_str())
                .with_target(child_sel),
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
                        "cannot answer '{child_sel}': only live sub-agents started by you can be answered."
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

    let is_dsh_child = live_child.kind == "dsh"
        || child_inst.kind == "dsh"
        || state
            .dsh
            .has_binding_for(&caller.session, &live_child.pane_id);

    let full_name = live_child
        .name
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| child_inst.current_name.clone());
    let address = match full_name.as_deref() {
        Some(n) => format!("{n}@{}", live_child.pane_id),
        None => live_child.pane_id.clone(),
    };
    if is_dsh_child && validated_prompt_text.is_some() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::ClientUnsupported,
                "prompt-bounded text answering is not supported for ACP-managed dsh sub-agents.",
            )
            .with_stage("answer")
            .with_host(host_kind.as_str())
            .with_target(&address),
        ));
    }
    let handoff = build_human_handoff_path(&caller.session, &live_child.pane_id, &address);
    let session_summary = SessionSummary {
        host: caller.session.host,
        name: Some(caller.session.session_name.clone()),
        endpoint: Some(caller.session.endpoint.clone()),
    };

    // 7. Enter mutation drain guard and serialize per-child under ONLY `child_inst.instance_id`
    //    lock (never nested with `session_reconcile_lock` or `parent_instance_id` lock!).
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;
    let child_lock = state.instance_locks.lock_for(&child_inst.instance_id);
    let _child_guard = child_lock.lock().unwrap_or_else(|e| e.into_inner());

    // 8. Reserve idempotent `operation_id` (stores ONLY redacted `args_sha256`, NEVER raw
    //    `prompt_text`, text length, choice, or screen!).
    let canonical_args = parsed
        .args
        .canonical_args_redacted_for_persistence()
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                &op_id,
                &caller_inst.instance_id,
                "answer",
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
        return replay_answer_outcome(
            &op_id,
            &op_state,
            outcome_json.as_deref(),
            session_summary,
            full_name,
            address,
            live_child.kind,
            handoff,
        );
    }

    // 9. Re-verify live child incarnation, managed turn, and live screen BEFORE consuming prompt
    //    or sending keys (zero `store()` lock held across host subprocess calls).
    let (live_turn, live_turn_state, live_ask_id) = {
        let store = state.store();
        let latest = store
            .get_latest_managed_turn_for_child(&child_inst.instance_id)
            .map_err(|e| {
                finish_answer_error(state, &op_id, &e, now_utc_ms());
                RpcError::application(&e)
            })?;
        (
            latest.as_ref().map(|t| t.turn),
            latest.as_ref().map(|t| t.state),
            latest.as_ref().map(|t| t.ask_id.clone()),
        )
    };
    if matches!(
        live_turn_state,
        Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
    ) {
        let reject_now = now_utc_ms();
        state
            .prompts
            .observe_unblocked(&child_inst.instance_id, reject_now);
        let msg = if live_turn_state == Some(ManagedTurnState::Stopping) {
            "sub-agent managed turn is currently stopping; no keys were sent."
        } else {
            "sub-agent managed turn is already closed; no keys were sent."
        };
        let err = PatmatError::new(ErrorCode::OperationConflict, msg)
            .with_stage("answer")
            .with_host(host_kind.as_str())
            .with_target(&live_child.pane_id)
            .with_operation_id(&op_id)
            .with_retry_safe(false);
        finish_answer_error(state, &op_id, &err, reject_now);
        return Err(RpcError::application(&err));
    }

    // #43 AC1 & #37 AC4: Parent CANNOT answer blocking prompts or otherwise interfere with a
    // management-owned turn (and MUST NOT invalidate management's active `prompt_id`!).
    if live_turn_state.is_some_and(ManagedTurnState::is_open) {
        let is_mgmt_turn = live_ask_id.as_deref().is_some_and(|aid| {
            let store = state.store();
            store.is_ask_management_initiated(aid).unwrap_or(false)
        });
        if is_mgmt_turn {
            let reject_now = now_utc_ms();
            let err = PatmatError::new(
                ErrorCode::NotAuthorized,
                "cannot answer blocking prompts during an active management-owned turn; the parent agent may observe status without interfering.",
            )
            .with_stage("auth")
            .with_host(host_kind.as_str())
            .with_target(&live_child.pane_id)
            .with_operation_id(&op_id)
            .with_retry_safe(false);
            finish_answer_error(state, &op_id, &err, reject_now);
            return Err(RpcError::application(&err));
        }
    }

    let child_addr = HostAddress {
        session: caller.session.clone(),
        pane_id: live_child.pane_id.clone(),
    };
    let check_now = now_utc_ms();
    let fresh_child = match match dsh::inspect_if_dsh(state, &child_addr) {
        Some(res) => res,
        None => adapter.inspect(&child_addr, check_now),
    } {
        Ok(agent) => agent,
        Err(e) => {
            if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                state
                    .prompts
                    .observe_unblocked(&child_inst.instance_id, check_now);
            }
            let err = if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!(
                        "sub-agent '{}' ({}) is no longer live; no keys were sent.",
                        child_sel, live_child.pane_id
                    ),
                )
            } else {
                PatmatError::new(
                    ErrorCode::HostUnavailable,
                    format!(
                        "failed to inspect sub-agent '{}' ({}) before answering; no keys were sent.",
                        child_sel, live_child.pane_id
                    ),
                )
            }
            .with_stage("answer")
            .with_host(host_kind.as_str())
            .with_target(&live_child.pane_id)
            .with_operation_id(&op_id)
            .with_retry_safe(false);
            finish_answer_error(state, &op_id, &err, now_utc_ms());
            return Err(RpcError::application(&err));
        }
    };
    if !live_agent_matches_instance(caller.session.host, &fresh_child, &child_inst) {
        state
            .prompts
            .observe_unblocked(&child_inst.instance_id, check_now);
        let err = PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "sub-agent '{}' ({}) was replaced by a different session incarnation; no keys were sent.",
                child_sel, live_child.pane_id
            ),
        )
        .with_stage("answer")
        .with_host(host_kind.as_str())
        .with_target(&live_child.pane_id)
        .with_operation_id(&op_id)
        .with_retry_safe(false);
        finish_answer_error(state, &op_id, &err, now_utc_ms());
        return Err(RpcError::application(&err));
    }
    let verified_inc = fresh_child
        .identity_verified
        .then(|| fresh_child.incarnation.clone())
        .flatten()
        .or_else(|| {
            if caller.session.host == HostKind::Herdr
                && child_inst.kind == "codex"
                && child_inst.incarnation_kind == HERDR_SPAWN_TERMINAL_KIND
                && !child_inst.incarnation_value.is_empty()
            {
                herdr_codex_spawn_terminal_incarnation(&fresh_child).filter(|inc| {
                    inc.kind == child_inst.incarnation_kind
                        && inc.value == child_inst.incarnation_value
                })
            } else {
                None
            }
        });
    let Some(verified_inc) = verified_inc else {
        let err = PatmatError::new(
            ErrorCode::IdentityUnverified,
            format!(
                "sub-agent '{}' ({}) lacks verified incarnation evidence; no keys were sent.",
                child_sel, live_child.pane_id
            ),
        )
        .with_stage("identity")
        .with_host(host_kind.as_str())
        .with_target(&live_child.pane_id)
        .with_operation_id(&op_id)
        .with_retry_safe(false);
        finish_answer_error(state, &op_id, &err, now_utc_ms());
        return Err(RpcError::application(&err));
    };

    let parent_owner = PromptOwner::ParentInstance(caller_inst.instance_id.clone());
    let read_lines = state
        .prompts
        .read_lines_hint(prompt_id, &parent_owner, &child_inst.instance_id)
        .unwrap_or(PEEK_DEFAULT_LINES.max(32))
        .clamp(32, PEEK_MAX_LINES + 1);
    let (live_prompt_kind, live_requires_human, live_fp_opt, parsed_dialog_opt) = if is_dsh_child {
        let obs = match dsh::observe_acp_blocking(state, &child_addr) {
            Ok(o) => o,
            Err(e) => {
                if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                    state
                        .prompts
                        .observe_unblocked(&child_inst.instance_id, now_utc_ms());
                }
                let err = e
                    .with_stage("answer")
                    .with_host(host_kind.as_str())
                    .with_target(&live_child.pane_id)
                    .with_operation_id(&op_id)
                    .with_retry_safe(false);
                finish_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
        };
        match obs.answerable_meta {
            Some((pk, _actions, fp)) => (Some(pk), false, Some(fp), None),
            None => (None, false, None, None),
        }
    } else {
        let snap_before = match adapter.read_screen(&child_addr, read_lines) {
            Ok(s) => s,
            Err(e) => {
                if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                    state
                        .prompts
                        .observe_unblocked(&child_inst.instance_id, now_utc_ms());
                }
                let err = if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                    PatmatError::new(
                        ErrorCode::TargetGone,
                        format!(
                            "sub-agent '{}' ({}) is no longer live; no keys were sent.",
                            child_sel, live_child.pane_id
                        ),
                    )
                } else {
                    PatmatError::new(
                        ErrorCode::ReadFailed,
                        format!(
                            "failed to read live screen for sub-agent '{}' ({}) before answering; no keys were sent.",
                            child_sel, live_child.pane_id
                        ),
                    )
                }
                .with_stage("answer")
                .with_host(host_kind.as_str())
                .with_target(&live_child.pane_id)
                .with_operation_id(&op_id)
                .with_retry_safe(false);
                finish_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
        };

        let screen_before = snap_before.assess_for_host();
        let analysis_before =
            analyze_blocking_dialog(&snap_before.raw_ansi, &screen_before, &fresh_child.status);
        drop(snap_before);

        match analysis_before {
            DialogAnalysis::ParentAnswerable(parsed_dialog) => {
                let fp = sha256_hex_bytes(&parsed_dialog.canonical_material);
                (
                    Some(parsed_dialog.prompt_kind),
                    false,
                    Some(fp),
                    Some(parsed_dialog),
                )
            }
            DialogAnalysis::RequiresHuman { .. } => (None, true, None, None),
            DialogAnalysis::NotBlocked => (None, false, None, None),
        }
    };
    let live_host_seq = extract_host_seq(&fresh_child.raw);

    // 10. Atomically validate EVERY binding field and consume the one-time `prompt_id` BEFORE
    //     sending any keys or restricted text to the host!
    let consume_now = daemon_now_ms(&state.paths);
    let consumed = match state.prompts.validate_and_consume(ConsumePromptCheck {
        prompt_id,
        owner: &parent_owner,
        target_instance_id: &child_inst.instance_id,
        canonical_choice: &canonical_choice,
        is_restricted_text: validated_prompt_text.is_some(),
        text_len: validated_prompt_text.as_deref().map_or(0, str::len),
        live_turn,
        live_turn_state,
        live_ask_id: live_ask_id.as_deref(),
        live_prompt_kind,
        live_requires_human,
        live_screen_fingerprint: live_fp_opt.as_deref(),
        live_host_seq,
        now_ms: consume_now,
        host: host_kind,
        target_label: &address,
        human_handoff_summary: &handoff.summary,
    }) {
        Ok(b) => b,
        Err(err) => {
            let err = err.with_operation_id(&op_id);
            finish_answer_error(state, &op_id, &err, now_utc_ms());
            return Err(RpcError::application(&err));
        }
    };

    // 11. Dispatch the authorized answer (strictly via ACP for `dsh` with ZERO pane writes,
    //     prompt-bounded `send_dialog_text` for restricted text dialogs, or structured key
    //     sequence for choice dialogs; zero `store()` lock held).
    let verified_child = VerifiedInstance {
        instance_id: child_inst.instance_id.clone(),
        session: caller.session.clone(),
        pane_id: fresh_child.pane_id.clone(),
        kind: fresh_child.kind.clone(),
        incarnation: verified_inc,
    };
    let send_outcome = if is_dsh_child {
        match dsh::respond_permission_acp(
            state,
            &verified_child,
            &consumed.screen_fingerprint,
            &canonical_choice,
        ) {
            Ok(()) => DialogKeySendOutcome::Sent,
            Err(err) => DialogKeySendOutcome::Rejected(err),
        }
    } else if let Some(ref text_val) = validated_prompt_text {
        let parsed_dialog =
            parsed_dialog_opt.expect("validate_and_consume guarantees parsed dialog");
        let (Some(live_tc), Some(bound_tc)) =
            (&parsed_dialog.text_constraint, &consumed.text_constraint)
        else {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "this prompt does not permit text input.",
            )
            .with_stage("answer")
            .with_host(host_kind.as_str())
            .with_target(&address)
            .with_operation_id(&op_id)
            .with_retry_safe(false);
            finish_answer_error(state, &op_id, &err, now_utc_ms());
            return Err(RpcError::application(&err));
        };
        let effective_max_bytes = live_tc.max_bytes.min(bound_tc.max_bytes);
        if live_tc.policy_id != bound_tc.policy_id || text_val.len() > effective_max_bytes {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "prompt_text violates the prompt's allowed text constraint (max_bytes={effective_max_bytes})."
                ),
            )
            .with_stage("answer")
            .with_host(host_kind.as_str())
            .with_target(&address)
            .with_operation_id(&op_id)
            .with_retry_safe(false);
            finish_answer_error(state, &op_id, &err, now_utc_ms());
            return Err(RpcError::application(&err));
        }
        match adapter.send_dialog_text(&verified_child, text_val, effective_max_bytes) {
            Ok(o) => o,
            Err(err) => {
                let err = err
                    .with_stage("answer")
                    .with_host(host_kind.as_str())
                    .with_target(&address)
                    .with_operation_id(&op_id)
                    .with_retry_safe(false);
                finish_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
        }
    } else {
        let parsed_dialog =
            parsed_dialog_opt.expect("validate_and_consume guarantees parsed dialog");
        let keys = match parsed_dialog.plan_keys_for_choice(&canonical_choice) {
            Ok(k) => k,
            Err(err) => {
                let err = err
                    .with_host(host_kind.as_str())
                    .with_target(&address)
                    .with_operation_id(&op_id)
                    .with_retry_safe(false);
                finish_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
        };
        match adapter.send_dialog_keys(&verified_child, &keys) {
            Ok(o) => o,
            Err(err) => {
                let err = err
                    .with_stage("answer")
                    .with_host(host_kind.as_str())
                    .with_target(&address)
                    .with_operation_id(&op_id)
                    .with_retry_safe(false);
                finish_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
        }
    };

    match send_outcome {
        DialogKeySendOutcome::Rejected(err) => {
            let err = err
                .with_stage("answer")
                .with_host(host_kind.as_str())
                .with_target(&address)
                .with_operation_id(&op_id)
                .with_retry_safe(false);
            finish_answer_error(state, &op_id, &err, now_utc_ms());
            return Err(RpcError::application(&err));
        }
        DialogKeySendOutcome::Unknown(err) => {
            let err = err
                .with_stage("answer")
                .with_host(host_kind.as_str())
                .with_target(&address)
                .with_operation_id(&op_id)
                .with_retry_safe(false)
                .with_next_step(&handoff.summary)
                .normalized();
            let done_now = now_utc_ms();
            let continuity =
                probe_unknown_continuity(state, adapter, &child_addr, &child_inst, done_now);
            return finalize_early_unknown_answer(
                state,
                adapter,
                &caller.session,
                session_summary,
                op_id,
                caller_inst.instance_id,
                &child_inst,
                &fresh_child,
                full_name,
                address,
                live_turn_state,
                &consumed,
                handoff,
                continuity,
                "unknown: structured key delivery outcome could not be confirmed (retry_safe=false); inspect child terminal before retrying."
                    .to_string(),
                err,
                done_now,
            );
        }
        DialogKeySendOutcome::Sent => {}
    }

    // 12. Brief settle + read back live child status and live screen/ACP state to classify
    //     `unblocked` / `still_blocked` / `unknown`.
    let settle_rounds: &[Duration] = if state.paths.test_mode {
        &[Duration::from_millis(25)]
    } else {
        &[Duration::from_millis(250), Duration::from_millis(250)]
    };

    let (
        agent_after,
        screen_after,
        mut extracted_after,
        next_answerable_opt,
        next_requires_human_reason,
    ) = if is_dsh_child {
        let mut dsh_after: Option<(HostAgent, dsh::DshAcpPeekObservation)> = None;
        let mut fail_cont = UnknownContinuity::HostUnreachable;
        for (idx, delay) in settle_rounds.iter().enumerate() {
            thread::sleep(*delay);
            let agent_probe = match dsh::inspect_if_dsh(state, &child_addr) {
                Some(Ok(a)) => a,
                Some(Err(e)) if is_gone_or_replaced_err(e.code) => {
                    fail_cont = UnknownContinuity::ReplacedOrGone;
                    break;
                }
                _ => {
                    fail_cont = UnknownContinuity::HostUnreachable;
                    break;
                }
            };
            if !live_agent_matches_instance(caller.session.host, &agent_probe, &child_inst) {
                fail_cont = UnknownContinuity::ReplacedOrGone;
                break;
            }
            match dsh::observe_acp_blocking(state, &child_addr) {
                Ok(obs) => {
                    let is_last = idx + 1 == settle_rounds.len();
                    let still_same_prompt = !is_last
                        && agent_probe.status == "blocked"
                        && obs
                            .answerable_meta
                            .as_ref()
                            .is_some_and(|(_, _, fp)| fp == &consumed.screen_fingerprint)
                        && obs.host_seq == consumed.host_seq;
                    dsh_after = Some((agent_probe, obs));
                    if still_same_prompt {
                        continue;
                    }
                    break;
                }
                Err(e) if is_gone_or_replaced_err(e.code) => {
                    fail_cont = UnknownContinuity::ReplacedOrGone;
                    break;
                }
                Err(_) => {
                    fail_cont = UnknownContinuity::ConfirmedSame(Box::new(agent_probe));
                    break;
                }
            }
        }
        let readback_now = now_utc_ms();
        let Some((agent_after, obs_after)) = dsh_after else {
            let err = PatmatError::new(
                    ErrorCode::OperationUnknown,
                    "ACP approval answer was sent, but post-answer dsh state could not be read back; inspect target before retrying.",
                )
                .with_stage("answer")
                .with_host(host_kind.as_str())
                .with_target(&address)
                .with_operation_id(&op_id)
                .with_retry_safe(false)
                .with_next_step(&handoff.summary)
                .normalized();
            return finalize_early_unknown_answer(
                    state,
                    adapter,
                    &caller.session,
                    session_summary,
                    op_id,
                    caller_inst.instance_id,
                    &child_inst,
                    &fresh_child,
                    full_name,
                    address,
                    live_turn_state,
                    &consumed,
                    handoff,
                    fail_cont,
                    "unknown: post-answer ACP readback failed (retry_safe=false); inspect child before retrying."
                        .to_string(),
                    err,
                    readback_now,
                );
        };
        let total_lines = obs_after.lines.len();
        let extracted_after = PeekScreenExtraction {
            lines: obs_after.lines,
            total_lines,
            truncated: false,
            blocking: obs_after.blocking,
        };
        (
            agent_after,
            obs_after.screen,
            extracted_after,
            obs_after
                .answerable_meta
                .map(|(pk, actions, fp)| (pk, actions, None, fp)),
            None::<String>,
        )
    } else {
        let mut readback_outcome = ReadbackOutcome::Failed(UnknownContinuity::HostUnreachable);
        for (idx, delay) in settle_rounds.iter().enumerate() {
            thread::sleep(*delay);
            let probe_now = now_utc_ms();
            let agent_after = match adapter.inspect(&child_addr, probe_now) {
                Ok(a) => a,
                Err(e) if is_gone_or_replaced_err(e.code) => {
                    readback_outcome = ReadbackOutcome::Failed(UnknownContinuity::ReplacedOrGone);
                    break;
                }
                Err(_) => {
                    readback_outcome = ReadbackOutcome::Failed(UnknownContinuity::HostUnreachable);
                    break;
                }
            };
            if !live_agent_matches_instance(caller.session.host, &agent_after, &child_inst) {
                readback_outcome = ReadbackOutcome::Failed(UnknownContinuity::ReplacedOrGone);
                break;
            }
            let snap_after = match adapter.read_screen(&child_addr, read_lines) {
                Ok(s) => s,
                Err(e) if is_gone_or_replaced_err(e.code) => {
                    readback_outcome = ReadbackOutcome::Failed(UnknownContinuity::ReplacedOrGone);
                    break;
                }
                Err(_) => {
                    readback_outcome = ReadbackOutcome::Failed(UnknownContinuity::ConfirmedSame(
                        Box::new(agent_after),
                    ));
                    break;
                }
            };
            let is_last = idx + 1 == settle_rounds.len();
            if !is_last && agent_after.status == "blocked" {
                let assess_tmp = snap_after.assess_for_host();
                if let DialogAnalysis::ParentAnswerable(ref p_tmp) =
                    analyze_blocking_dialog(&snap_after.raw_ansi, &assess_tmp, &agent_after.status)
                {
                    let fp_tmp = sha256_hex_bytes(&p_tmp.canonical_material);
                    if fp_tmp == consumed.screen_fingerprint
                        && extract_host_seq(&agent_after.raw) == consumed.host_seq
                    {
                        readback_outcome =
                            ReadbackOutcome::Complete(Box::new((agent_after, snap_after)));
                        continue;
                    }
                }
            }
            readback_outcome = ReadbackOutcome::Complete(Box::new((agent_after, snap_after)));
            break;
        }

        let readback_now = now_utc_ms();
        let (agent_after, snap_after) = match readback_outcome {
            ReadbackOutcome::Complete(boxed) => *boxed,
            ReadbackOutcome::Failed(continuity) => {
                let err = PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "keys were sent, but post-answer child state or screen could not be read back; inspect target before retrying.",
                    )
                    .with_stage("answer")
                    .with_host(host_kind.as_str())
                    .with_target(&address)
                    .with_operation_id(&op_id)
                    .with_retry_safe(false)
                    .with_next_step(&handoff.summary)
                    .normalized();
                return finalize_early_unknown_answer(
                        state,
                        adapter,
                        &caller.session,
                        session_summary,
                        op_id,
                        caller_inst.instance_id,
                        &child_inst,
                        &fresh_child,
                        full_name,
                        address,
                        live_turn_state,
                        &consumed,
                        handoff,
                        continuity,
                        "unknown: post-answer readback failed (retry_safe=false); inspect child terminal before retrying."
                            .to_string(),
                        err,
                        readback_now,
                    );
            }
        };

        let screen_after = snap_after.assess_for_host();
        let extracted_after = extract_peek_lines_and_blocking(
            &snap_after.raw_ansi,
            PEEK_DEFAULT_LINES,
            PEEK_MAX_BYTES,
            &screen_after,
            &agent_after.status,
        );
        let analysis_after =
            analyze_blocking_dialog(&snap_after.raw_ansi, &screen_after, &agent_after.status);
        drop(snap_after);
        let (ans_meta, req_human_reason) = match analysis_after {
            DialogAnalysis::ParentAnswerable(p) => (
                Some((
                    p.prompt_kind,
                    p.allowed_actions,
                    p.text_constraint,
                    sha256_hex_bytes(&p.canonical_material),
                )),
                None,
            ),
            DialogAnalysis::RequiresHuman { reason, .. } => (None, Some(reason.to_string())),
            DialogAnalysis::NotBlocked => (None, None),
        };
        (
            agent_after,
            screen_after,
            extracted_after,
            ans_meta,
            req_human_reason,
        )
    };
    let readback_now = now_utc_ms();

    let (latest_turn, latest_turn_state, latest_ask_id) = {
        let store = state.store();
        let latest = store
            .get_latest_managed_turn_for_child(&child_inst.instance_id)
            .ok()
            .flatten();
        (
            latest.as_ref().map(|t| t.turn),
            latest.as_ref().map(|t| t.state),
            latest.as_ref().map(|t| t.ask_id.clone()),
        )
    };

    let is_still_blocked =
        screen_after.prompt_kind != ScreenPromptKind::None || agent_after.status == "blocked";
    let is_confirmed_unblocked = !is_still_blocked
        && (matches!(agent_after.status.as_str(), "working" | "idle" | "done")
            || (screen_after.recognizable
                && (screen_after.active_work
                    || matches!(
                        screen_after.input_state,
                        InputState::Empty | InputState::NonEmpty
                    ))));

    let (status, blocking_after, lines_after, summary, result_err) = if is_still_blocked {
        let latest_turn_is_mgmt = latest_turn_state.is_some_and(ManagedTurnState::is_open)
            && latest_ask_id.as_deref().is_some_and(|aid| {
                let store = state.store();
                store.is_ask_management_initiated(aid).unwrap_or(false)
            });
        let turn_allows_next_prompt = !latest_turn_is_mgmt
            && !matches!(
                latest_turn_state,
                Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
            );
        let prompt_now = daemon_now_ms(&state.paths);
        let (issued_next, reason_after) = match (next_answerable_opt, next_requires_human_reason) {
            (Some((pk, actions, text_constraint_next, fp_next)), _) if turn_allows_next_prompt => {
                let ttl_ms = effective_prompt_ttl_ms(&state.paths);
                let reason = pk.as_str().to_string();
                (
                    Some(state.prompts.issue(
                        IssuePromptRequest {
                            owner: parent_owner.clone(),
                            target_instance_id: child_inst.instance_id.clone(),
                            turn: latest_turn,
                            turn_state: latest_turn_state,
                            ask_id: latest_ask_id.clone(),
                            prompt_kind: pk,
                            allowed_actions: actions,
                            text_constraint: text_constraint_next,
                            screen_fingerprint: fp_next,
                            host_seq: extract_host_seq(&agent_after.raw),
                            read_lines,
                            force_new_generation: true,
                        },
                        prompt_now,
                        ttl_ms,
                        random_16(),
                    )),
                    Some(reason),
                )
            }
            (Some((pk, _, _, _)), _) => {
                if let Some(ref mut blk) = extracted_after.blocking {
                    blk.parent_answerable = false;
                }
                if !latest_turn_is_mgmt {
                    state
                        .prompts
                        .observe_unblocked(&child_inst.instance_id, prompt_now);
                }
                (None, Some(pk.as_str().to_string()))
            }
            (None, Some(reason)) => {
                if let Some(ref mut blk) = extracted_after.blocking {
                    blk.requires_human = true;
                    blk.parent_answerable = false;
                }
                state
                    .prompts
                    .observe_unblocked(&child_inst.instance_id, prompt_now);
                (None, Some(reason))
            }
            (None, None) => {
                if let Some(ref mut blk) = extracted_after.blocking {
                    blk.requires_human = true;
                    blk.parent_answerable = false;
                }
                state
                    .prompts
                    .observe_unblocked(&child_inst.instance_id, prompt_now);
                (
                    None,
                    Some("host_blocked_without_recognized_dialog".to_string()),
                )
            }
        };

        let blk = extracted_after.blocking.map(|b| {
            let can_answer = b.parent_answerable && !b.requires_human && issued_next.is_some();
            let (pid, pgen, actions, text_input, exp) = if can_answer {
                match issued_next {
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
                reason: reason_after,
                line_start: b.line_start,
                line_end: b.line_end,
                location: b.location,
                prompt_id: pid,
                prompt_generation: pgen,
                allowed_actions: actions,
                text_input,
                expires_at: exp,
                human_handoff: Some(handoff.clone()),
            }
        });

        let summary_text = match &blk {
            Some(b) if b.requires_human => format!(
                "still_blocked: {} prompt requires direct human handling; no new prompt_id issued.",
                if b.kind == ScreenPromptKind::None {
                    "host-reported"
                } else {
                    b.kind.as_str()
                }
            ),
            Some(b) => format!(
                "still_blocked: {} prompt active (new one-time prompt_id issued at generation {}).",
                b.kind.as_str(),
                b.prompt_generation.unwrap_or(0)
            ),
            None => {
                "still_blocked: host still reports blocked; inspect terminal directly.".to_string()
            }
        };

        (
            AnswerStatus::StillBlocked,
            blk,
            extracted_after.lines,
            summary_text,
            None,
        )
    } else if is_confirmed_unblocked {
        state
            .prompts
            .observe_unblocked(&child_inst.instance_id, readback_now);
        let summary_text = match latest_turn {
            Some(t) => format!(
                "unblocked: child resumed ({}) on turn {t}.",
                agent_after.status
            ),
            None => format!("unblocked: child resumed ({}).", agent_after.status),
        };
        (
            AnswerStatus::Unblocked,
            None,
            Vec::new(),
            summary_text,
            None,
        )
    } else {
        state
            .prompts
            .observe_unblocked(&child_inst.instance_id, readback_now);
        let err = PatmatError::new(
            ErrorCode::OperationUnknown,
            "keys were sent, but post-answer screen/status could not confirm unblocked or blocked state; inspect child before retrying.",
        )
        .with_stage("answer")
        .with_host(host_kind.as_str())
        .with_target(&address)
        .with_operation_id(&op_id)
        .with_retry_safe(false)
        .with_next_step(&handoff.summary)
        .normalized();
        (
            AnswerStatus::Unknown,
            None,
            extracted_after.lines,
            "unknown: post-answer screen and host status could not confirm progress (retry_safe=false)."
                .to_string(),
            Some(err),
        )
    };

    // 13. Synchronize compact monotonic progress projection under our ALREADY-HELD child lock
    //     (strictly allowlisted progress label ONLY; zero screen text).
    //     Compute `waiting_on_override = Some(WaitingOn::User)` BEFORE syncing so `requires_human`
    //     and `AnswerStatus::Unknown` NEVER project `waiting_on = parent` to `card_projections` or host.
    let waiting_on_override = (blocking_after.as_ref().is_some_and(|b| b.requires_human)
        || status == AnswerStatus::Unknown)
        .then_some(WaitingOn::User);
    let progress = sync_subagent_progress_under_lock(
        state,
        adapter,
        &caller.session,
        &child_inst.instance_id,
        &agent_after.pane_id,
        &agent_after.status,
        Some(screen_after.prompt_kind),
        waiting_on_override,
        Some(&agent_after.raw),
        readback_now,
    );

    let waiting_on = progress.as_ref().map_or_else(
        || {
            waiting_on_override.unwrap_or_else(|| {
                derive_waiting_on(
                    &agent_after.status,
                    latest_turn_state,
                    Some(screen_after.prompt_kind),
                )
            })
        },
        |p| p.waiting_on,
    );

    // 14. Persist strictly allowlisted scalar/enum `PersistedAnswerOutcome` (ZERO choice/screen).
    let persisted = PersistedAnswerOutcome {
        operation_id: op_id.clone(),
        host: host_kind,
        child_instance_id: child_inst.instance_id.clone(),
        parent_instance_id: caller_inst.instance_id.clone(),
        pane_id: agent_after.pane_id.clone(),
        turn: latest_turn,
        ask_id: latest_ask_id.clone(),
        prompt_kind: consumed.prompt_kind,
        prompt_generation: consumed.prompt_generation,
        status,
        retry_safe: false,
        host_status_after: agent_after.status.clone(),
        prompt_kind_after: blocking_after.as_ref().map(|b| b.kind),
    };
    finish_answer_outcome(state, &op_id, &persisted, readback_now);

    let res = AnswerResult {
        operation_id: op_id,
        host: host_kind,
        session: session_summary,
        child_instance_id: child_inst.instance_id,
        parent_instance_id: caller_inst.instance_id,
        pane_id: agent_after.pane_id,
        full_name,
        address,
        kind: agent_after.kind,
        turn: latest_turn,
        turn_state: latest_turn_state,
        ask_id: latest_ask_id,
        prompt_kind: consumed.prompt_kind,
        prompt_generation: consumed.prompt_generation,
        status,
        retry_safe: false,
        host_status: agent_after.status,
        waiting_on,
        progress,
        screen: Some(screen_after),
        blocking: blocking_after,
        human_handoff: handoff,
        summary,
        lines: lines_after,
        warnings: Vec::new(),
        error: result_err,
    };

    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}
