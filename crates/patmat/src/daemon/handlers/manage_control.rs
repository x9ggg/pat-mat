//! Global management observation, turn-scoped interruption, and one-shot structured dialog
//! answering handlers (`Method::PeekAgent`, `Method::InterruptAgent`, `Method::AnswerDialog`,
//! Phase 3 Issue #37; ADR 0005 / ADR 0006 / ADR 0007).
//!
//! Hard invariants:
//! - Centralized authorization FIRST (`authorize_management_operation`): direct IPC only,
//!   `ManagementScope::Full` required (rejects `LegacyBasic`, ordinary peers, and non-direct
//!   transports), and ambiguous-origin local confirmation BEFORE any discovery, screen read,
//!   `PromptRegistry` call, SQLite write, or host subprocess.
//! - Shared per-instance locks (`state.instance_locks`) & shared RAM-only `PromptRegistry` across
//!   Desktop MCP, explicit management CLI, and parent agents (`peek` / `answer` / `stop`).
//! - ABSOLUTE ZERO PERSISTENCE for screen bodies and answer inputs: `peek_agent` performs ZERO
//!   writes to `operations`; `answer_dialog` stores ONLY `args_sha256` plus strictly allowlisted
//!   scalar/enum `PersistedManageAnswerOutcome` (NEVER choice, keys, prompt_id, option labels,
//!   dialog bodies, screen lines, or raw host stderr).
//! - Lock-hierarchy safe: NEVER holds `store()` across host subprocesses, NEVER acquires
//!   `target_lock` while holding `session_reconcile_lock`, and releases `target_lock` strictly
//!   BEFORE Stage 2 stop confirmation polling.

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::address::{
    ManagementCandidate, parse_management_target, resolve_management_target,
};
use patmat_core::answer::{
    AnswerStatus, DialogAnalysis, analyze_blocking_dialog, normalize_structured_choice,
};
use patmat_core::envelope::sanitize_single_line;
use patmat_core::error::{DeliveryCertainty, ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::evidence::{ManagedTurnOutcome, ManagedTurnState, StopStatus};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::ids::{IdKind, is_id};
use patmat_core::projection::{
    PEEK_DEFAULT_LINES, PEEK_MAX_BYTES, PEEK_MAX_LINES, PeekScreenExtraction, WaitingOn,
    derive_waiting_on, extract_peek_lines_and_blocking, format_peek_summary, validate_peek_lines,
};
use patmat_core::screen::{InputState, ScreenAssessment, ScreenPromptKind};
use patmat_core::transport::TransportChannel;
use patmat_host::herdr::{HERDR_SPAWN_TERMINAL_KIND, herdr_codex_spawn_terminal_incarnation};
use patmat_host::{
    DialogKeySendOutcome, HostAdapter, HostAddress, HostAgent, HostInterruptOutcome,
    ScreenReadCoverage, ScreenReadDegradation, VerifiedInstance,
};
use patmat_proto::{
    AnswerDialogParams, AnswerDialogResult, ClientKind, DEFAULT_STOP_TIMEOUT_SECONDS,
    HumanHandoffPath, InterruptAgentParams, InterruptAgentResult, MAX_STOP_TIMEOUT_SECONDS,
    ManagementOperation, PeekAgentParams, PeekAgentResult, PeekBlockingPrompt, RpcError,
    SessionSummary, rpc_code,
};
use patmat_store::{
    InstanceRecord, ManagedTurnFinalizeResult, ManagedTurnRecord, OperationReservation,
    StopPrepareOutcome, sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::isolation;
use crate::daemon::handlers::manage::{
    DiscoveredAgent, ManagementAuthRequest, VerifiedManagementCaller,
    authorize_management_operation, classify_missing_management_target,
    discover_all_workspace_agents,
};
use crate::daemon::handlers::me::live_agent_matches_instance;
use crate::daemon::handlers::peek::{
    build_human_handoff_path, extract_host_seq, sha256_hex_bytes,
    sync_subagent_progress_under_lock, sync_subagent_progress_under_lock_with_host_write,
    sync_subagent_progress_with_lock,
};
use crate::daemon::handlers::steer::{
    is_confirmed_absent_or_replaced, live_child_incarnation_matches,
};
use crate::daemon::handlers::stop::{HcTransientCheck, check_hc_transient_live};
use crate::daemon::state::{
    ConsumePromptCheck, DaemonState, IssuePromptRequest, MainTurnStopEntry, PromptBinding,
    effective_prompt_ttl_ms,
};
use crate::sys::{PeerCreds, daemon_now_ms, now_utc_ms, random_16};

const INTERRUPT_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Resolved live management target (Main Agent or bound Sub-Agent) after discovery and isolation.
struct ResolvedManagementTarget {
    disc: DiscoveredAgent,
    inst: InstanceRecord,
    incarnation: Incarnation,
    parent_instance_id: Option<String>,
}

impl ResolvedManagementTarget {
    fn agent_role(&self) -> &'static str {
        if self.parent_instance_id.is_some() {
            "sub_agent"
        } else {
            "main"
        }
    }

    fn is_dsh(&self, state: &DaemonState) -> bool {
        self.disc.host_agent.kind.eq_ignore_ascii_case("dsh")
            || self.inst.kind.eq_ignore_ascii_case("dsh")
            || self.inst.incarnation_kind == "dsh_acp"
            || self.incarnation.kind == "dsh_acp"
            || state
                .dsh
                .has_binding_for(&self.disc.session, &self.disc.host_agent.pane_id)
            || state.dsh.is_known_dsh_instance(&self.inst.instance_id)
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

fn resolve_management_live_target(
    state: &DaemonState,
    caller: &VerifiedManagementCaller,
    raw_to: &str,
    now_ms: i64,
) -> Result<ResolvedManagementTarget, RpcError> {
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
            let refined =
                classify_missing_management_target(&parsed_query, raw_to, &snapshot.sessions)
                    .unwrap_or(orig_err);
            return Err(RpcError::application(&refined));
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
                    "{} lacks verified agent incarnation evidence.",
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
                    "{} lacks verified agent incarnation evidence.",
                    target_disc.entry.address
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_disc.entry.address),
        ));
    };

    let parent_instance_id = {
        let store = state.store();
        isolation::ensure_manage_target_allowed(
            &store,
            caller.management_scope,
            &target_inst.instance_id,
            &target_disc.entry.address,
            host_kind,
        )
        .map_err(|e| RpcError::application(&e))?
    };

    Ok(ResolvedManagementTarget {
        disc: target_disc,
        inst: target_inst,
        incarnation,
        parent_instance_id,
    })
}

fn check_existing_operation_replay(
    state: &DaemonState,
    op_id: &str,
    principal_id: &str,
    op_method: &str,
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
                    format!("load operation args_sha256: {e}"),
                )
                .with_stage("store")
                .with_operation_id(op_id),
            )
        })?;
    if op.principal_id == principal_id && op.method == op_method && stored_digest == args_digest {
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

// ===========================================================================
// 1. `peek_agent` — Global Bounded Screen Observation (Phase 3 #37)
// ===========================================================================

/// Global management bounded screen peek (`Method::PeekAgent`).
///
/// Strictly read-only with respect to `operations`: NEVER persists screen lines, dialog bodies,
/// or `prompt_id`s to SQLite, WAL, logs, or backups.
pub fn handle_peek_agent(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: PeekAgentParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid peek_agent parameters: {e}"),
        )
    })?;

    let raw_to = parsed.args.to.trim();
    if raw_to.is_empty() || raw_to.starts_with('-') || raw_to.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "peek_agent requires a valid target address (\"to\")",
            )
            .with_stage("input"),
        ));
    }
    let requested_lines =
        validate_peek_lines(parsed.args.lines).map_err(|e| RpcError::application(&e))?;

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(raw_to).ok().filter(|s| !s.is_empty());

    // 1. Centralized management authorization FIRST (scope, revocation, ambiguous-origin confirm).
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::PeekAgent,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    // 2. Discover & disambiguate target across all local workspace sessions.
    let now = daemon_now_ms(&state.paths);
    let target = resolve_management_live_target(state, &caller, raw_to, now)?;
    let host_kind = target.disc.session.host;
    let adapter = state.adapter(host_kind);
    let caps = adapter.capabilities();
    let agent_role = target.agent_role().to_string();
    let address = target.disc.entry.address.clone();
    let pane_id = target.disc.host_agent.pane_id.clone();
    let full_name = target
        .disc
        .host_agent
        .name
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| target.inst.current_name.clone());
    let short = target.disc.entry.short.clone();
    let host_seq = extract_host_seq(&target.disc.host_agent.raw);
    let handoff = build_human_handoff_path(&target.disc.session, &pane_id, &address);

    // 3. Read live state strictly in memory (ZERO locks held, ZERO SQLite/log persistence).
    //    `dsh` targets are observed strictly over ACP stdio (ZERO `read_screen`, ZERO pane keys).
    let read_lines = requested_lines
        .saturating_add(1)
        .clamp(32, PEEK_MAX_LINES + 1);
    let target_addr = target.host_addr();
    let is_dsh = target.is_dsh(state);
    if is_dsh && !state.dsh.has_binding_for(&target.disc.session, &pane_id) {
        let TargetTurnContext {
            turn,
            turn_state,
            terminal_outcome,
            ask_id,
            turn_origin,
            elapsed_ms,
        } = load_target_turn_context(
            state,
            &target.inst.instance_id,
            target.parent_instance_id.is_some(),
            host_seq,
            now,
        );
        let screen = ScreenAssessment {
            input_state: InputState::Unknown,
            prompt_kind: ScreenPromptKind::None,
            has_placeholder: false,
            multiline_draft: false,
            recognizable: false,
            active_work: target.disc.host_agent.status == "working",
        };
        let waiting_on = if target.disc.host_agent.status == "blocked" {
            WaitingOn::User
        } else if target.disc.host_agent.status == "working" {
            WaitingOn::Child
        } else {
            WaitingOn::None
        };
        let res = PeekAgentResult {
            host: host_kind,
            session: target.session_summary(),
            session_id: target.disc.session_id.clone(),
            instance_id: target.inst.instance_id.clone(),
            agent_role,
            parent_instance_id: target.parent_instance_id.clone(),
            pane_id,
            full_name,
            short,
            address,
            kind: target.disc.host_agent.kind.clone(),
            host_status: target.disc.host_agent.status.clone(),
            supports_screen_ansi: false,
            turn,
            host_seq,
            turn_state,
            terminal_outcome,
            turn_origin,
            ask_id,
            elapsed_ms,
            waiting_on,
            progress: None,
            screen,
            block_reason: (target.disc.host_agent.status == "blocked")
                .then(|| "dsh_acp_blocked_requires_human".to_string()),
            blocking: None,
            summary: format!("unmanaged dsh pane ({})", target.disc.host_agent.status),
            requested_lines,
            returned_lines: 0,
            total_lines: 0,
            truncated: false,
            lines: Vec::new(),
            warnings: vec![
                "dsh runs over ACP stdio; this pane has no daemon-held ACP session, so terminal screen peek and pane-key dialog answering are disabled."
                    .to_string(),
            ],
        };
        return serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }
    let (
        live_status,
        host_seq,
        screen,
        extracted,
        answerable_meta,
        block_reason,
        read_coverage,
        read_degradation,
        host_reported_incomplete,
    ) = if is_dsh {
        let obs = dsh::observe_acp_blocking(state, &target_addr).map_err(|e| {
            if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                RpcError::application(
                    &PatmatError::new(
                        ErrorCode::TargetGone,
                        format!(
                            "target '{address}' ({pane_id}) is no longer live; ACP state cannot be peeked."
                        ),
                    )
                    .with_stage("peek_agent")
                    .with_host(host_kind.as_str())
                    .with_target(&address),
                )
            } else {
                RpcError::application(
                    &PatmatError::new(
                        ErrorCode::ReadFailed,
                        format!(
                            "failed to observe live ACP state for target '{}' ({}) [{}].",
                            address,
                            pane_id,
                            e.code.as_str()
                        ),
                    )
                    .with_stage("peek_agent")
                    .with_host(host_kind.as_str())
                    .with_target(&address)
                    .with_retry_safe(true),
                )
            }
        })?;
        let total_lines = obs.lines.len();
        let extracted = PeekScreenExtraction {
            lines: obs.lines,
            total_lines,
            truncated: false,
            blocking: obs.blocking,
        };
        (
            obs.status,
            obs.host_seq.or(host_seq),
            obs.screen,
            extracted,
            obs.answerable_meta
                .map(|(pk, actions, fp)| (pk, actions, None, fp)),
            obs.block_reason,
            ScreenReadCoverage::ScrollbackRequested,
            None,
            false,
        )
    } else {
        let snap = adapter.read_screen(&target_addr, read_lines).map_err(|e| {
            if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                RpcError::application(
                    &PatmatError::new(
                        ErrorCode::TargetGone,
                        format!("target '{address}' ({pane_id}) is no longer live; screen cannot be peeked."),
                    )
                    .with_stage("peek_agent")
                    .with_host(host_kind.as_str())
                    .with_target(&address),
                )
            } else {
                // Zero-persistence defense-in-depth: use controlled error code, never raw host stderr.
                RpcError::application(
                    &PatmatError::new(
                        ErrorCode::ReadFailed,
                        format!(
                            "failed to read live screen for target '{}' ({}) [{}].",
                            address,
                            pane_id,
                            e.code.as_str()
                        ),
                    )
                    .with_stage("peek_agent")
                    .with_host(host_kind.as_str())
                    .with_target(&address)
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
            &target.disc.host_agent.status,
        );
        let dialog_analysis =
            analyze_blocking_dialog(&snap.raw_ansi, &screen, &target.disc.host_agent.status);
        let (answerable_meta, block_reason) = match dialog_analysis {
            DialogAnalysis::ParentAnswerable(parsed_dialog) => {
                let fingerprint = sha256_hex_bytes(&parsed_dialog.canonical_material);
                let reason = parsed_dialog.prompt_kind.as_str().to_string();
                (
                    Some((
                        parsed_dialog.prompt_kind,
                        parsed_dialog.allowed_actions,
                        parsed_dialog.text_constraint,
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
            target.disc.host_agent.status.clone(),
            host_seq,
            screen,
            extracted,
            answerable_meta,
            block_reason,
            read_coverage,
            read_degradation,
            host_reported_incomplete,
        )
    };

    // 4. Gather authoritative turn context and sync compact sub-agent progress (strictly allowlisted).
    let sync_now = now_utc_ms();
    let prompt_now = daemon_now_ms(&state.paths);
    let requires_human = extracted
        .blocking
        .as_ref()
        .is_some_and(|b| b.requires_human);
    let is_subagent = target.parent_instance_id.is_some();

    let (turn, turn_state, terminal_outcome, turn_origin, ask_id, elapsed_ms, waiting_on, progress) =
        if is_subagent {
            let pre_mgmt_turn_open = {
                let store = state.store();
                store
                    .get_latest_managed_turn_for_child(&target.inst.instance_id)
                    .ok()
                    .flatten()
                    .is_some_and(|mt| {
                        mt.state.is_open()
                            && store
                                .is_ask_management_initiated(&mt.ask_id)
                                .unwrap_or(false)
                    })
            };
            let waiting_on_override = (requires_human
                || (pre_mgmt_turn_open && extracted.blocking.is_some()))
            .then_some(WaitingOn::User);
            let prog = sync_subagent_progress_with_lock(
                state,
                adapter,
                &target.disc.session,
                &target.inst.instance_id,
                &pane_id,
                &live_status,
                Some(screen.prompt_kind),
                waiting_on_override,
                Some(&target.disc.host_agent.raw),
                sync_now,
            );
            let (t, ts, out, aid, el, wo) = match &prog {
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
                        .get_latest_managed_turn_for_child(&target.inst.instance_id)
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
                        derive_waiting_on(&live_status, ts, Some(screen.prompt_kind))
                    });
                    (t, ts, out, aid, el, wo)
                }
            };
            let origin = aid.as_deref().and_then(|a| {
                let store = state.store();
                store.get_ask_origin_type(a).ok().flatten()
            });
            (t, ts, out, origin, aid, el, wo, prog)
        } else {
            let TargetTurnContext {
                turn: t,
                turn_state: ts,
                terminal_outcome: out,
                ask_id: aid,
                turn_origin: origin,
                elapsed_ms: el,
            } = load_target_turn_context(
                state,
                &target.inst.instance_id,
                false,
                host_seq,
                sync_now,
            );
            let wo = if ts == Some(ManagedTurnState::Stopping) {
                WaitingOn::Child
            } else if extracted.blocking.is_some() || live_status == "blocked" {
                WaitingOn::User
            } else if live_status == "working" {
                WaitingOn::Child
            } else {
                WaitingOn::None
            };
            (t, ts, out, origin, aid, el, wo, None)
        };

    // 5. Issue RAM-only one-time `prompt_id` bound to THIS management caller + target + turn +
    //    prompt_generation + allowed_actions + TTL (ONLY when recognized, answerable, !requires_human,
    //    and target turn is NOT Stopping/Closed).
    let turn_allows_mgmt_prompt = !matches!(
        turn_state,
        Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
    );
    let parent_can_answer = is_subagent
        && turn_allows_mgmt_prompt
        && turn_origin.as_deref() != Some("management")
        && answerable_meta.is_some()
        && !requires_human;

    let issued_prompt = if turn_allows_mgmt_prompt {
        if let Some((prompt_kind, allowed_actions, text_constraint, screen_fingerprint)) =
            answerable_meta
        {
            let ttl_ms = effective_prompt_ttl_ms(&state.paths);
            Some(state.prompts.issue(
                IssuePromptRequest {
                    owner: caller.prompt_owner(),
                    target_instance_id: target.inst.instance_id.clone(),
                    turn,
                    turn_state,
                    ask_id: ask_id.clone(),
                    prompt_kind,
                    allowed_actions,
                    text_constraint,
                    screen_fingerprint,
                    host_seq,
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
                .observe_unblocked(&target.inst.instance_id, prompt_now);
            None
        }
    } else {
        state
            .prompts
            .observe_unblocked(&target.inst.instance_id, prompt_now);
        None
    };

    let summary = format_peek_summary(
        turn,
        turn_state,
        terminal_outcome,
        elapsed_ms,
        &live_status,
        waiting_on,
        extracted.blocking.as_ref(),
        &screen,
    );

    let blocking = extracted.blocking.map(|b| {
        let mgmt_can_answer = !b.requires_human && issued_prompt.is_some();
        let (prompt_id, prompt_generation, allowed_actions, text_input, expires_at) =
            if mgmt_can_answer {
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
            parent_answerable: parent_can_answer,
            management_answerable: Some(mgmt_can_answer),
            reason: block_reason.clone(),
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
    let result = PeekAgentResult {
        host: host_kind,
        session: target.session_summary(),
        session_id: target.disc.session_id,
        instance_id: target.inst.instance_id,
        agent_role,
        parent_instance_id: target.parent_instance_id,
        pane_id,
        full_name,
        short,
        address,
        kind: target.disc.host_agent.kind,
        host_status: live_status,
        supports_screen_ansi: !is_dsh && caps.supports_screen_ansi,
        turn,
        host_seq,
        turn_state,
        terminal_outcome,
        turn_origin,
        ask_id,
        elapsed_ms,
        waiting_on,
        progress,
        screen,
        block_reason,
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

struct TargetTurnContext {
    turn: Option<i64>,
    turn_state: Option<ManagedTurnState>,
    terminal_outcome: Option<ManagedTurnOutcome>,
    ask_id: Option<String>,
    turn_origin: Option<String>,
    elapsed_ms: Option<i64>,
}

fn load_target_turn_context(
    state: &DaemonState,
    instance_id: &str,
    is_subagent: bool,
    host_seq: Option<i64>,
    now_ms: i64,
) -> TargetTurnContext {
    if is_subagent {
        let store = state.store();
        let latest = store
            .get_latest_managed_turn_for_child(instance_id)
            .ok()
            .flatten();
        let ask_id = latest.as_ref().map(|m| m.ask_id.clone());
        let turn_origin = ask_id
            .as_deref()
            .and_then(|aid| store.get_ask_origin_type(aid).ok().flatten());
        let elapsed_ms = latest.as_ref().map(|m| {
            m.closed_at
                .unwrap_or(now_ms)
                .saturating_sub(m.started_at)
                .max(0)
        });
        TargetTurnContext {
            turn: latest.as_ref().map(|m| m.turn),
            turn_state: latest.as_ref().map(|m| m.state),
            terminal_outcome: latest.as_ref().and_then(|m| m.terminal_outcome),
            ask_id,
            turn_origin,
            elapsed_ms,
        }
    } else {
        let stopping_entry = state.main_turn_stops.get(instance_id);
        let turn_state = stopping_entry.as_ref().map(|_| ManagedTurnState::Stopping);
        let active_ask = {
            let store = state.store();
            store
                .get_active_delivered_ask_for_instance(instance_id)
                .ok()
                .flatten()
        };
        let ask_id = active_ask
            .as_ref()
            .map(|a| a.ask_id.clone())
            .or_else(|| stopping_entry.as_ref().and_then(|s| s.ask_id.clone()));
        let turn_origin = active_ask.as_ref().map(|a| a.from_type.clone());
        let elapsed_ms = active_ask
            .as_ref()
            .map(|a| now_ms.saturating_sub(a.created_at).max(0));
        let turn = host_seq.or_else(|| stopping_entry.and_then(|s| s.host_seq));
        TargetTurnContext {
            turn,
            turn_state,
            terminal_outcome: None,
            ask_id,
            turn_origin,
            elapsed_ms,
        }
    }
}

// ===========================================================================
// 2. `interrupt_agent` — Turn-Scoped Global Interruption (Phase 3 #37)
// ===========================================================================

enum ManageStopPollVerdict {
    Stopped,
    Exited,
    ObservedClosedSub(ManagedTurnRecord),
    ObservedClosedMain,
    Unknown { last_status: Option<String> },
}

pub fn handle_interrupt_agent(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: InterruptAgentParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid interrupt_agent parameters: {e}"),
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
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let raw_to = parsed.args.to.trim();
    if raw_to.is_empty() || raw_to.starts_with('-') || raw_to.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "interrupt_agent requires a valid target address (\"to\")",
            )
            .with_stage("validation"),
        ));
    }
    if parsed.args.turn.is_some_and(|t| t <= 0) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "turn must be >= 1")
                .with_stage("validation"),
        ));
    }
    if let Some(ref aid) = parsed.args.ask_id {
        let trimmed = aid.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c == '\0') {
            return Err(RpcError::application(
                &PatmatError::new(ErrorCode::InvalidId, "invalid ask_id format")
                    .with_stage("validation"),
            ));
        }
    }
    if parsed.args.abandon && parsed.args.turn.is_none() && parsed.args.ask_id.is_none() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "interrupt_agent --abandon requires explicit turn or ask_id to prevent abandoning the wrong turn.",
            )
            .with_stage("validation"),
        ));
    }
    let timeout_secs = parsed
        .args
        .timeout_seconds
        .unwrap_or(DEFAULT_STOP_TIMEOUT_SECONDS);
    if timeout_secs == 0 || timeout_secs > MAX_STOP_TIMEOUT_SECONDS {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "interrupt_agent timeout_seconds must be between 1 and {MAX_STOP_TIMEOUT_SECONDS} (got {timeout_secs})"
                ),
            )
            .with_stage("validation"),
        ));
    }

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(raw_to).ok().filter(|s| !s.is_empty());

    // 1. Centralized management authorization FIRST.
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::InterruptAgent,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    let op_id = parsed.operation_id.clone();

    // 2. Check idempotent `operation_id` replay BEFORE target discovery.
    if let Some((op_state, outcome_json)) = check_existing_operation_replay(
        state,
        &op_id,
        &caller.principal_id,
        "interrupt_agent",
        &canonical_args,
    )? {
        return replay_interrupt_outcome(&op_id, &op_state, outcome_json.as_deref());
    }

    // 3. Discover & resolve live target across all workspace sessions.
    let now = now_utc_ms();
    let target = resolve_management_live_target(state, &caller, raw_to, now)?;
    let host_kind = target.disc.session.host;
    let adapter = state.adapter(host_kind);
    if target.is_dsh(state)
        && !state
            .dsh
            .has_binding_for(&target.disc.session, &target.disc.host_agent.pane_id)
        && !state.dsh.is_known_dsh_instance(&target.inst.instance_id)
    {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::ClientUnsupported,
                "pane interrupt delivery is disabled for unmanaged dsh panes without an active ACP binding.",
            )
            .with_stage("interrupt_agent")
            .with_host(host_kind.as_str())
            .with_target(&target.disc.entry.address),
        ));
    }
    let target_lock = state.instance_locks.lock_for(&target.inst.instance_id);
    let target_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());

    // F7: Re-verify desktop pairing/connection is still active after acquiring target lock.
    caller
        .verify_desktop_still_active(state, "interrupt_agent")
        .map_err(|e| RpcError::application(&e))?;

    // Reserve idempotent `operation_id` under target lock.
    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                &op_id,
                &caller.principal_id,
                "interrupt_agent",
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
        return replay_interrupt_outcome(&op_id, &op_state, outcome_json.as_deref());
    }

    let req_ask_id = parsed
        .args
        .ask_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if target.parent_instance_id.is_some() {
        handle_interrupt_subagent(
            state,
            adapter,
            &target,
            &target_lock,
            target_guard,
            &op_id,
            parsed.args.turn,
            req_ask_id,
            parsed.args.abandon,
            timeout_secs,
        )
    } else {
        handle_interrupt_main_agent(
            state,
            adapter,
            &target,
            &target_lock,
            target_guard,
            &op_id,
            parsed.args.turn,
            req_ask_id,
            parsed.args.abandon,
            timeout_secs,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_interrupt_subagent(
    state: &Arc<DaemonState>,
    adapter: &dyn HostAdapter,
    target: &ResolvedManagementTarget,
    target_lock: &Arc<std::sync::Mutex<()>>,
    target_guard: std::sync::MutexGuard<'_, ()>,
    op_id: &str,
    expected_turn: Option<i64>,
    expected_ask_id: Option<&str>,
    abandon: bool,
    timeout_secs: u64,
) -> Result<Value, RpcError> {
    let host_kind = target.disc.session.host;
    let address = target.disc.entry.address.as_str();
    let pane_id = target.disc.host_agent.pane_id.as_str();
    let child_addr = target.host_addr();
    let fail_op =
        |err: PatmatError| -> RpcError { finish_interrupt_op_err(state, op_id, "failed", err) };

    // 1. Re-verify live child instance row in SQLite.
    let child_inst_live = {
        let store = state.store();
        let rel = store
            .get_spawn_relation_any(&target.inst.instance_id)
            .map_err(fail_op)?;
        if rel.as_ref().is_none_or(|r| r.ended_at.is_some()) {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("{address} ({pane_id}) is already closed."),
                )
                .with_stage("interrupt_agent")
                .with_host(host_kind.as_str())
                .with_target(address),
            ));
        }
        store
            .get_instance(&target.inst.instance_id)
            .map_err(fail_op)?
            .filter(|i| i.ended_at.is_none())
            .ok_or_else(|| {
                fail_op(
                    PatmatError::new(
                        ErrorCode::TargetGone,
                        format!("{address} ({pane_id}) is no longer live."),
                    )
                    .with_stage("interrupt_agent")
                    .with_host(host_kind.as_str())
                    .with_target(address),
                )
            })?
    };

    // 2. Explicit `--abandon` path for sub-agent.
    if abandon {
        let mut warnings = Vec::new();
        let mut observed_status = target.disc.host_agent.status.clone();
        match dsh::inspect_if_dsh(state, &child_addr)
            .unwrap_or_else(|| adapter.inspect(&child_addr, now_utc_ms()))
        {
            Ok(live) => {
                observed_status = live.status.clone();
                if !live_child_incarnation_matches(
                    host_kind,
                    &live,
                    &target.disc.host_agent.kind,
                    &target.incarnation,
                    &child_inst_live,
                ) {
                    let confirmed_gone = if host_kind == HostKind::Hc && !live.listed {
                        match check_hc_transient_live(
                            state,
                            adapter,
                            &child_addr,
                            &target.disc.session_id,
                            &target.disc.host_agent.kind,
                            &target.incarnation,
                            &child_inst_live,
                        ) {
                            HcTransientCheck::ConfirmedTransient => {
                                warnings.push(format!(
                                    "{address} still appeared to be running a foreground command; --abandon closed the turn without confirming stop."
                                ));
                                false
                            }
                            HcTransientCheck::Unknown => false,
                            HcTransientCheck::NotTransient => true,
                        }
                    } else {
                        is_confirmed_absent_or_replaced(
                            host_kind,
                            &live,
                            &target.disc.host_agent.kind,
                        )
                    };
                    if confirmed_gone {
                        let end_now = now_utc_ms();
                        let archived = {
                            let mut store = state.store();
                            store
                                .end_instance_archive_turns_and_release_reservation(
                                    &target.inst.instance_id,
                                    end_now,
                                )
                                .unwrap_or_default()
                        };
                        state.prompts.observe_unblocked(
                            &target.inst.instance_id,
                            daemon_now_ms(&state.paths),
                        );
                        for id in archived {
                            state.waiters.notify_ask(&id);
                        }
                    }
                } else if live.status == "working" {
                    warnings.push(format!(
                        "{address} still appeared to be working; --abandon closed the turn without confirming stop."
                    ));
                }
            }
            Err(e) if e.code == ErrorCode::TargetNotFound => {
                let end_now = now_utc_ms();
                let archived = {
                    let mut store = state.store();
                    store
                        .end_instance_archive_turns_and_release_reservation(
                            &target.inst.instance_id,
                            end_now,
                        )
                        .unwrap_or_default()
                };
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                for id in archived {
                    state.waiters.notify_ask(&id);
                }
            }
            Err(_) => {}
        }

        let finalized = {
            let mut store = state.store();
            store.abandon_managed_turn_for_management(
                &target.inst.instance_id,
                address,
                expected_turn,
                expected_ask_id,
                now_utc_ms(),
            )
        }
        .map_err(|e| fail_op(e.with_host(host_kind.as_str())))?;

        let res = match finalized {
            ManagedTurnFinalizeResult::ClosedNow(mt) => {
                let sync_now = now_utc_ms();
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                let _ = sync_subagent_progress_under_lock(
                    state,
                    adapter,
                    &target.disc.session,
                    &target.inst.instance_id,
                    pane_id,
                    &observed_status,
                    None,
                    None,
                    None,
                    sync_now,
                );
                drop(target_guard);
                state.waiters.notify_ask(&mt.ask_id);
                state.queue.nudge_target(&target.inst.instance_id);
                InterruptAgentResult {
                    operation_id: op_id.to_string(),
                    host: host_kind,
                    session_id: target.disc.session_id.clone(),
                    instance_id: target.inst.instance_id.clone(),
                    agent_role: "sub_agent".to_string(),
                    parent_instance_id: target.parent_instance_id.clone(),
                    address: address.to_string(),
                    pane_id: pane_id.to_string(),
                    ask_id: Some(mt.ask_id.clone()),
                    turn: Some(mt.turn),
                    host_seq: extract_host_seq(&target.disc.host_agent.raw),
                    turn_state: Some(ManagedTurnState::Closed),
                    terminal_outcome: Some(ManagedTurnOutcome::Abandoned),
                    stop_status: StopStatus::Abandoned,
                    session_preserved: true,
                    message: format!(
                        "Abandoned {address} turn {} (ask {}); session preserved.",
                        mt.turn, mt.ask_id
                    ),
                    warnings,
                    error: None,
                }
            }
            ManagedTurnFinalizeResult::AlreadyClosed(mt) => {
                drop(target_guard);
                state.waiters.notify_ask(&mt.ask_id);
                state.queue.nudge_target(&target.inst.instance_id);
                build_manage_already_closed_subagent(op_id, target, &mt, None, true)
            }
            ManagedTurnFinalizeResult::StillOpen(mt) => {
                return Err(fail_op(
                    PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!(
                            "turn {} (ask {}) could not be abandoned (state={}).",
                            mt.turn,
                            mt.ask_id,
                            mt.state.as_str()
                        ),
                    )
                    .with_stage("state")
                    .with_host(host_kind.as_str())
                    .with_request_id(&mt.ask_id),
                ));
            }
        };
        persist_interrupt_result(state, op_id, "completed", &res);
        return serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    // 3. Stage 1b: Re-inspect live child on host BEFORE mutating `managed_turns` (NO store lock).
    let live_child = match dsh::inspect_if_dsh(state, &child_addr)
        .unwrap_or_else(|| adapter.inspect(&child_addr, now_utc_ms()))
    {
        Ok(mut live) => {
            let matches_inc = live_child_incarnation_matches(
                host_kind,
                &live,
                &target.disc.host_agent.kind,
                &target.incarnation,
                &child_inst_live,
            );
            if !matches_inc {
                let confirmed_gone = if host_kind == HostKind::Hc && !live.listed {
                    match check_hc_transient_live(
                        state,
                        adapter,
                        &child_addr,
                        &target.disc.session_id,
                        &target.disc.host_agent.kind,
                        &target.incarnation,
                        &child_inst_live,
                    ) {
                        HcTransientCheck::ConfirmedTransient => {
                            live.status = "working".to_string();
                            false
                        }
                        HcTransientCheck::Unknown => {
                            return Err(fail_op(
                                PatmatError::new(
                                    ErrorCode::ReadFailed,
                                    format!(
                                        "Failed to confirm live status for {address} ({pane_id}) on hc; turn preserved."
                                    ),
                                )
                                .with_stage("interrupt_agent")
                                .with_host("hc")
                                .with_target(address)
                                .with_retry_safe(true),
                            ));
                        }
                        HcTransientCheck::NotTransient => true,
                    }
                } else if is_confirmed_absent_or_replaced(
                    host_kind,
                    &live,
                    &target.disc.host_agent.kind,
                ) {
                    true
                } else {
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::IdentityUnverified,
                            format!(
                                "{address} ({pane_id}) lacks verified incarnation evidence before interrupt; no signal sent."
                            ),
                        )
                        .with_stage("identity")
                        .with_host(host_kind.as_str())
                        .with_target(address),
                    ));
                };
                if confirmed_gone {
                    let end_now = now_utc_ms();
                    let archived = {
                        let mut store = state.store();
                        store
                            .end_instance_archive_turns_and_release_reservation(
                                &target.inst.instance_id,
                                end_now,
                            )
                            .unwrap_or_default()
                    };
                    state
                        .prompts
                        .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                    drop(target_guard);
                    for id in &archived {
                        state.waiters.notify_ask(id);
                    }
                    if let Some(res) = build_manage_exited_from_archived(
                        state,
                        op_id,
                        target,
                        &archived,
                        expected_turn,
                        expected_ask_id,
                    ) {
                        persist_interrupt_result(state, op_id, "completed", &res);
                        return serde_json::to_value(res)
                            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
                    }
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::StaleInstance,
                            format!(
                                "{address} ({pane_id}) changed incarnation or exited before interrupt; no interrupt sent."
                            ),
                        )
                        .with_stage("identity")
                        .with_host(host_kind.as_str())
                        .with_target(address),
                    ));
                }
            }
            live
        }
        Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
            let end_now = now_utc_ms();
            let archived = {
                let mut store = state.store();
                store
                    .end_instance_archive_turns_and_release_reservation(
                        &target.inst.instance_id,
                        end_now,
                    )
                    .unwrap_or_default()
            };
            state
                .prompts
                .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
            drop(target_guard);
            for id in &archived {
                state.waiters.notify_ask(id);
            }
            if let Some(res) = build_manage_exited_from_archived(
                state,
                op_id,
                target,
                &archived,
                expected_turn,
                expected_ask_id,
            ) {
                persist_interrupt_result(state, op_id, "completed", &res);
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("{address} ({pane_id}) is already gone."),
                )
                .with_stage("interrupt_agent")
                .with_host(host_kind.as_str())
                .with_target(address),
            ));
        }
        Err(e) => {
            return Err(fail_op(
                PatmatError::new(
                    e.code,
                    format!(
                        "Host {} inspection failed before interrupt (code={}); turn preserved.",
                        host_kind.as_str(),
                        e.code.as_str()
                    ),
                )
                .with_stage("inspection")
                .with_host(host_kind.as_str())
                .with_target(address)
                .with_recovery(e.recovery)
                .with_retry_safe(e.retry_safe)
                .normalized(),
            ));
        }
    };

    // 4. Stage 1c: Lazily sync an `active` turn whose child is already idle without replying to
    //    `awaiting_reply` so we NEVER emit `ctrl+c` to an idle child or fabricate `interrupted`.
    let child_already_idle = live_child.status == "idle" || live_child.status == "done";
    if child_already_idle {
        let mut store = state.store();
        if let Ok(Some(open)) = store.get_open_managed_turn(&target.inst.instance_id) {
            let turn_matches = expected_turn.is_none_or(|t| t == open.turn)
                && expected_ask_id.is_none_or(|aid| aid == open.ask_id);
            if turn_matches && open.state == ManagedTurnState::Active {
                let _ = store.mark_turn_awaiting_reply(&open.ask_id, now_utc_ms());
            }
        }
    }

    // 5. Stage 1d: Atomically validate (turn, ask_id) and transition `active -> stopping`.
    let prep = {
        let mut store = state.store();
        store.prepare_turn_stop_for_management(
            &target.inst.instance_id,
            address,
            expected_turn,
            expected_ask_id,
            now_utc_ms(),
        )
    }
    .map_err(|e| fail_op(e.with_host(host_kind.as_str())))?;

    let (stopping_turn, already_stopping) = match prep {
        StopPrepareOutcome::AlreadyClosed { turn, current_open } => {
            let sync_now = now_utc_ms();
            let _ = sync_subagent_progress_under_lock(
                state,
                adapter,
                &target.disc.session,
                &target.inst.instance_id,
                pane_id,
                &live_child.status,
                None,
                None,
                Some(&live_child.raw),
                sync_now,
            );
            drop(target_guard);
            let res = build_manage_already_closed_subagent(
                op_id,
                target,
                &turn,
                current_open.as_ref(),
                expected_turn.is_some() || expected_ask_id.is_some(),
            );
            persist_interrupt_result(state, op_id, "completed", &res);
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }
        StopPrepareOutcome::AwaitingReply(mt) => {
            if matches!(live_child.status.as_str(), "working" | "blocked") {
                let transitioned = {
                    let mut store = state.store();
                    store.begin_turn_stopping(&mt.ask_id, now_utc_ms())
                }
                .map_err(fail_op)?;
                if !transitioned {
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::OperationConflict,
                            format!(
                                "turn {} (ask {}) changed state concurrently before stopping.",
                                mt.turn, mt.ask_id
                            ),
                        )
                        .with_stage("state")
                        .with_host(host_kind.as_str())
                        .with_request_id(&mt.ask_id),
                    ));
                }
                let mut updated = mt;
                updated.state = ManagedTurnState::Stopping;
                (updated, false)
            } else {
                let sync_now = now_utc_ms();
                let _ = sync_subagent_progress_under_lock(
                    state,
                    adapter,
                    &target.disc.session,
                    &target.inst.instance_id,
                    pane_id,
                    &live_child.status,
                    None,
                    None,
                    Some(&live_child.raw),
                    sync_now,
                );
                return Err(fail_op(
                    PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!(
                            "sub-agent {address} turn {} (ask {}) is already idle in awaiting_reply (not actively running); refusing to mark as interrupted.",
                            mt.turn, mt.ask_id
                        ),
                    )
                    .with_stage("state")
                    .with_host(host_kind.as_str())
                    .with_target(address)
                    .with_request_id(&mt.ask_id)
                    .with_next_step(format!(
                        "Explicitly abandon with `patmat manage interrupt {address} --turn {} --abandon` or wait for explicit reply.",
                        mt.turn
                    )),
                ));
            }
        }
        StopPrepareOutcome::Stopping {
            turn,
            was_already_stopping,
        } => (turn, was_already_stopping),
    };

    // Invalidate RAM-only prompts & project `stopping` BEFORE releasing lock / emitting signal.
    let stopping_sync_now = now_utc_ms();
    state
        .prompts
        .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
    let _ = sync_subagent_progress_under_lock(
        state,
        adapter,
        &target.disc.session,
        &target.inst.instance_id,
        pane_id,
        &live_child.status,
        None,
        None,
        Some(&live_child.raw),
        stopping_sync_now,
    );

    // 6. Stage 1e: Emit host interrupt signal ONCE under `target_guard`, then release BEFORE polling.
    let poll_verdict = if already_stopping && child_already_idle {
        drop(target_guard);
        ManageStopPollVerdict::Stopped
    } else {
        let verified = VerifiedInstance {
            instance_id: target.inst.instance_id.clone(),
            session: target.disc.session.clone(),
            pane_id: pane_id.to_string(),
            kind: target.disc.host_agent.kind.clone(),
            incarnation: target.incarnation.clone(),
        };
        let intr_res = dsh::interrupt_turn_or_host(state, adapter, &verified);
        drop(target_guard);

        match intr_res {
            Err(e) if matches!(e.code, ErrorCode::TargetGone | ErrorCode::TargetNotFound) => {
                ManageStopPollVerdict::Exited
            }
            Err(e) => ManageStopPollVerdict::Unknown {
                last_status: Some(format!("interrupt_error: {}", e.code.as_str())),
            },
            Ok(intr_ev) => match intr_ev.outcome {
                HostInterruptOutcome::Stopped => ManageStopPollVerdict::Stopped,
                HostInterruptOutcome::Exited => ManageStopPollVerdict::Exited,
                HostInterruptOutcome::StillWorking | HostInterruptOutcome::Unknown => {
                    let extra_budget = if host_kind == HostKind::Hc {
                        timeout_secs.saturating_sub(5)
                    } else {
                        timeout_secs
                    };
                    poll_target_until_stopped(
                        state,
                        adapter,
                        host_kind,
                        &child_addr,
                        &target.disc.session_id,
                        &target.disc.host_agent.kind,
                        &target.incarnation,
                        &child_inst_live,
                        Some(&stopping_turn.ask_id),
                        true,
                        Duration::from_secs(extra_budget),
                    )?
                }
                HostInterruptOutcome::SignalSent => poll_target_until_stopped(
                    state,
                    adapter,
                    host_kind,
                    &child_addr,
                    &target.disc.session_id,
                    &target.disc.host_agent.kind,
                    &target.incarnation,
                    &child_inst_live,
                    Some(&stopping_turn.ask_id),
                    true,
                    Duration::from_secs(timeout_secs),
                )?,
            },
        }
    };

    // 7. Stage 3: Short re-acquire of `target_lock` for atomic finalization.
    let (result, op_state, notify_asks) = {
        let _final_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());
        match poll_verdict {
            ManageStopPollVerdict::Stopped => {
                let fin = {
                    let mut store = state.store();
                    store.finalize_stopping_turn(
                        &stopping_turn.ask_id,
                        ManagedTurnOutcome::Interrupted,
                        now_utc_ms(),
                    )
                }
                .map_err(|e| finish_interrupt_op_err(state, op_id, "failed", e))?;
                match fin {
                    ManagedTurnFinalizeResult::ClosedNow(mt) => {
                        let sync_now = now_utc_ms();
                        state.prompts.observe_unblocked(
                            &target.inst.instance_id,
                            daemon_now_ms(&state.paths),
                        );
                        let _ = sync_subagent_progress_under_lock(
                            state,
                            adapter,
                            &target.disc.session,
                            &target.inst.instance_id,
                            pane_id,
                            "idle",
                            None,
                            None,
                            None,
                            sync_now,
                        );
                        (
                            InterruptAgentResult {
                                operation_id: op_id.to_string(),
                                host: host_kind,
                                session_id: target.disc.session_id.clone(),
                                instance_id: target.inst.instance_id.clone(),
                                agent_role: "sub_agent".to_string(),
                                parent_instance_id: target.parent_instance_id.clone(),
                                address: address.to_string(),
                                pane_id: pane_id.to_string(),
                                ask_id: Some(mt.ask_id.clone()),
                                turn: Some(mt.turn),
                                host_seq: extract_host_seq(&live_child.raw),
                                turn_state: Some(ManagedTurnState::Closed),
                                terminal_outcome: Some(ManagedTurnOutcome::Interrupted),
                                stop_status: StopStatus::Interrupted,
                                session_preserved: true,
                                message: format!(
                                    "Interrupted {address} turn {} (ask {}); session preserved.",
                                    mt.turn, mt.ask_id
                                ),
                                warnings: Vec::new(),
                                error: None,
                            },
                            "completed",
                            vec![mt.ask_id],
                        )
                    }
                    ManagedTurnFinalizeResult::AlreadyClosed(mt) => {
                        let sync_now = now_utc_ms();
                        state.prompts.observe_unblocked(
                            &target.inst.instance_id,
                            daemon_now_ms(&state.paths),
                        );
                        let _ = sync_subagent_progress_under_lock(
                            state,
                            adapter,
                            &target.disc.session,
                            &target.inst.instance_id,
                            pane_id,
                            "idle",
                            None,
                            None,
                            None,
                            sync_now,
                        );
                        (
                            build_manage_already_closed_subagent(op_id, target, &mt, None, false),
                            "completed",
                            vec![mt.ask_id],
                        )
                    }
                    ManagedTurnFinalizeResult::StillOpen(mt) => (
                        build_manage_unknown_stop(
                            op_id,
                            target,
                            Some(mt.ask_id.clone()),
                            Some(mt.turn),
                            extract_host_seq(&live_child.raw),
                            Some(mt.state),
                            mt.terminal_outcome,
                            &format!(
                                "Managed turn {} (ask {}) did not remain in stopping state during finalization.",
                                mt.turn, mt.ask_id
                            ),
                        ),
                        "unknown",
                        Vec::new(),
                    ),
                }
            }
            ManageStopPollVerdict::Exited => {
                let end_now = now_utc_ms();
                let (archived, reloaded) = {
                    let mut store = state.store();
                    let archived = store
                        .end_instance_archive_turns_and_release_reservation(
                            &target.inst.instance_id,
                            end_now,
                        )
                        .map_err(|e| finish_interrupt_op_err(state, op_id, "failed", e))?;
                    let reloaded = store
                        .get_managed_turn_by_ask_id(&stopping_turn.ask_id)
                        .map_err(|e| finish_interrupt_op_err(state, op_id, "failed", e))?;
                    (archived, reloaded)
                };
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                let archived_this = archived.iter().any(|id| id == &stopping_turn.ask_id);
                let res = match reloaded {
                    Some(mt)
                        if archived_this
                            && mt.terminal_outcome == Some(ManagedTurnOutcome::Exited) =>
                    {
                        InterruptAgentResult {
                            operation_id: op_id.to_string(),
                            host: host_kind,
                            session_id: target.disc.session_id.clone(),
                            instance_id: target.inst.instance_id.clone(),
                            agent_role: "sub_agent".to_string(),
                            parent_instance_id: target.parent_instance_id.clone(),
                            address: address.to_string(),
                            pane_id: pane_id.to_string(),
                            ask_id: Some(mt.ask_id.clone()),
                            turn: Some(mt.turn),
                            host_seq: extract_host_seq(&live_child.raw),
                            turn_state: Some(ManagedTurnState::Closed),
                            terminal_outcome: Some(ManagedTurnOutcome::Exited),
                            stop_status: StopStatus::Exited,
                            session_preserved: false,
                            message: format!(
                                "Sub-agent {address} exited during interrupt; turn {} (ask {}) archived as exited.",
                                mt.turn, mt.ask_id
                            ),
                            warnings: Vec::new(),
                            error: None,
                        }
                    }
                    Some(mt) => {
                        build_manage_already_closed_subagent(op_id, target, &mt, None, false)
                    }
                    None => build_manage_unknown_stop(
                        op_id,
                        target,
                        Some(stopping_turn.ask_id.clone()),
                        Some(stopping_turn.turn),
                        extract_host_seq(&live_child.raw),
                        Some(stopping_turn.state),
                        stopping_turn.terminal_outcome,
                        "Managed turn record disappeared during interrupt finalization.",
                    ),
                };
                let mut to_notify = archived;
                if !to_notify.iter().any(|id| id == &stopping_turn.ask_id) {
                    to_notify.push(stopping_turn.ask_id.clone());
                }
                (res, "completed", to_notify)
            }
            ManageStopPollVerdict::ObservedClosedSub(observed) => {
                let sync_now = now_utc_ms();
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                let latest = {
                    let store = state.store();
                    store
                        .get_managed_turn_by_ask_id(&observed.ask_id)
                        .ok()
                        .flatten()
                        .unwrap_or(observed)
                };
                let _ = sync_subagent_progress_under_lock(
                    state,
                    adapter,
                    &target.disc.session,
                    &target.inst.instance_id,
                    pane_id,
                    "idle",
                    None,
                    None,
                    None,
                    sync_now,
                );
                let ask = latest.ask_id.clone();
                (
                    build_manage_already_closed_subagent(op_id, target, &latest, None, false),
                    "completed",
                    vec![ask],
                )
            }
            ManageStopPollVerdict::ObservedClosedMain
            | ManageStopPollVerdict::Unknown { last_status: _ } => {
                let last_status = match &poll_verdict {
                    ManageStopPollVerdict::Unknown { last_status } => last_status.as_deref(),
                    _ => None,
                };
                let latest = {
                    let store = state.store();
                    store
                        .get_managed_turn_by_ask_id(&stopping_turn.ask_id)
                        .ok()
                        .flatten()
                };
                if let Some(mt) = latest {
                    if mt.state == ManagedTurnState::Closed {
                        let sync_now = now_utc_ms();
                        state.prompts.observe_unblocked(
                            &target.inst.instance_id,
                            daemon_now_ms(&state.paths),
                        );
                        let _ = sync_subagent_progress_under_lock(
                            state,
                            adapter,
                            &target.disc.session,
                            &target.inst.instance_id,
                            pane_id,
                            "idle",
                            None,
                            None,
                            None,
                            sync_now,
                        );
                        let ask = mt.ask_id.clone();
                        (
                            build_manage_already_closed_subagent(op_id, target, &mt, None, false),
                            "completed",
                            vec![ask],
                        )
                    } else {
                        let status_note = last_status
                            .map(|s| format!(" (last observed status: {s})"))
                            .unwrap_or_default();
                        (
                            build_manage_unknown_stop(
                                op_id,
                                target,
                                Some(mt.ask_id.clone()),
                                Some(mt.turn),
                                extract_host_seq(&live_child.raw),
                                Some(mt.state),
                                mt.terminal_outcome,
                                &format!(
                                    "Timed out after {timeout_secs}s waiting for {address} turn {} (ask {}) to stop{status_note}; turn remains in stopping and new turns are blocked.",
                                    mt.turn, mt.ask_id
                                ),
                            ),
                            "unknown",
                            Vec::new(),
                        )
                    }
                } else {
                    (
                        build_manage_unknown_stop(
                            op_id,
                            target,
                            Some(stopping_turn.ask_id.clone()),
                            Some(stopping_turn.turn),
                            extract_host_seq(&live_child.raw),
                            Some(stopping_turn.state),
                            stopping_turn.terminal_outcome,
                            &format!(
                                "Timed out after {timeout_secs}s waiting for {address} turn {} to stop.",
                                stopping_turn.turn
                            ),
                        ),
                        "unknown",
                        Vec::new(),
                    )
                }
            }
        }
    };

    for ask_id in notify_asks {
        state.waiters.notify_ask(&ask_id);
    }
    if result.turn_state == Some(ManagedTurnState::Closed) {
        state.queue.nudge_target(&result.instance_id);
    }

    persist_interrupt_result(state, op_id, op_state, &result);
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn handle_interrupt_main_agent(
    state: &Arc<DaemonState>,
    adapter: &dyn HostAdapter,
    target: &ResolvedManagementTarget,
    target_lock: &Arc<std::sync::Mutex<()>>,
    target_guard: std::sync::MutexGuard<'_, ()>,
    op_id: &str,
    expected_turn: Option<i64>,
    expected_ask_id: Option<&str>,
    abandon: bool,
    timeout_secs: u64,
) -> Result<Value, RpcError> {
    let host_kind = target.disc.session.host;
    let address = target.disc.entry.address.as_str();
    let pane_id = target.disc.host_agent.pane_id.as_str();
    let target_addr = target.host_addr();
    let fail_op =
        |err: PatmatError| -> RpcError { finish_interrupt_op_err(state, op_id, "failed", err) };

    // 1. Re-verify live Main Agent row in SQLite.
    let target_inst_live = {
        let store = state.store();
        store
            .get_instance(&target.inst.instance_id)
            .map_err(fail_op)?
            .filter(|i| i.ended_at.is_none())
            .ok_or_else(|| {
                fail_op(
                    PatmatError::new(
                        ErrorCode::TargetGone,
                        format!("{address} ({pane_id}) is no longer live."),
                    )
                    .with_stage("interrupt_agent")
                    .with_host(host_kind.as_str())
                    .with_target(address),
                )
            })?
    };

    // 2. Re-inspect live Main Agent on host BEFORE emitting any signal (NO store lock held).
    let live_target = match dsh::inspect_if_dsh(state, &target_addr)
        .unwrap_or_else(|| adapter.inspect(&target_addr, now_utc_ms()))
    {
        Ok(mut live) => {
            if !live_agent_matches_instance(host_kind, &live, &target_inst_live) {
                let confirmed_gone = if host_kind == HostKind::Hc && !live.listed {
                    match check_hc_transient_live(
                        state,
                        adapter,
                        &target_addr,
                        &target.disc.session_id,
                        &target.disc.host_agent.kind,
                        &target.incarnation,
                        &target_inst_live,
                    ) {
                        HcTransientCheck::ConfirmedTransient => {
                            live.status = "working".to_string();
                            false
                        }
                        HcTransientCheck::Unknown => {
                            return Err(fail_op(
                                PatmatError::new(
                                    ErrorCode::ReadFailed,
                                    format!(
                                        "Failed to confirm live status for {address} ({pane_id}) on hc; no interrupt sent."
                                    ),
                                )
                                .with_stage("interrupt_agent")
                                .with_host("hc")
                                .with_target(address)
                                .with_retry_safe(true),
                            ));
                        }
                        HcTransientCheck::NotTransient => true,
                    }
                } else if is_confirmed_absent_or_replaced(
                    host_kind,
                    &live,
                    &target.disc.host_agent.kind,
                ) {
                    true
                } else {
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::IdentityUnverified,
                            format!(
                                "{address} ({pane_id}) lacks verified incarnation evidence before interrupt; no signal sent."
                            ),
                        )
                        .with_stage("identity")
                        .with_host(host_kind.as_str())
                        .with_target(address),
                    ));
                };
                if confirmed_gone {
                    let end_now = now_utc_ms();
                    state.main_turn_stops.clear(&target.inst.instance_id);
                    state
                        .prompts
                        .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                    let affected = {
                        let mut store = state.store();
                        store
                            .end_target_and_terminate_queue(
                                &target.inst.instance_id,
                                "target_gone",
                                end_now,
                            )
                            .unwrap_or_default()
                    };
                    drop(target_guard);
                    for id in affected {
                        state.waiters.notify_ask(&id);
                    }
                    return Err(fail_op(
                        PatmatError::new(
                            ErrorCode::StaleInstance,
                            format!(
                                "{address} ({pane_id}) changed incarnation or exited before interrupt; no interrupt sent."
                            ),
                        )
                        .with_stage("identity")
                        .with_host(host_kind.as_str())
                        .with_target(address),
                    ));
                }
            }
            live
        }
        Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
            let end_now = now_utc_ms();
            state.main_turn_stops.clear(&target.inst.instance_id);
            state
                .prompts
                .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
            let affected = {
                let mut store = state.store();
                store
                    .end_target_and_terminate_queue(
                        &target.inst.instance_id,
                        "target_gone",
                        end_now,
                    )
                    .unwrap_or_default()
            };
            drop(target_guard);
            for id in affected {
                state.waiters.notify_ask(&id);
            }
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("{address} ({pane_id}) is already gone; no interrupt sent."),
                )
                .with_stage("interrupt_agent")
                .with_host(host_kind.as_str())
                .with_target(address),
            ));
        }
        Err(e) => {
            return Err(fail_op(
                PatmatError::new(
                    e.code,
                    format!(
                        "Host {} inspection failed before interrupt (code={}); no interrupt sent.",
                        host_kind.as_str(),
                        e.code.as_str()
                    ),
                )
                .with_stage("inspection")
                .with_host(host_kind.as_str())
                .with_target(address)
                .with_recovery(e.recovery)
                .with_retry_safe(e.retry_safe)
                .normalized(),
            ));
        }
    };

    let live_host_seq = extract_host_seq(&live_target.raw);
    let target_already_idle = live_target.status == "idle" || live_target.status == "done";
    let stopping_entry = state.main_turn_stops.get(&target.inst.instance_id);

    // 3. Strictly validate `expected_ask_id` (prevents late interrupt from harming next turn!).
    let active_ask = {
        let store = state.store();
        store
            .get_active_delivered_ask_for_instance(&target.inst.instance_id)
            .map_err(fail_op)?
    };
    if let Some(req_ask) = expected_ask_id {
        let (ask_opt, queued_unstarted) = {
            let store = state.store();
            let a = store.get_ask_record(req_ask).map_err(fail_op)?;
            let q = store.is_ask_queued_unstarted(req_ask).map_err(fail_op)?;
            (a, q)
        };
        let Some(ask) = ask_opt else {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::UnknownId,
                    format!("ask {req_ask} was not found; no interrupt sent."),
                )
                .with_stage("request")
                .with_host(host_kind.as_str())
                .with_target(address)
                .with_request_id(req_ask),
            ));
        };
        if ask.to_instance_id != target.inst.instance_id {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::TargetMismatch,
                    format!("ask {req_ask} belongs to a different instance than {address}; no interrupt sent."),
                )
                .with_stage("validation")
                .with_host(host_kind.as_str())
                .with_target(address)
                .with_request_id(req_ask),
            ));
        }
        let already_completed = ask.reply.is_some()
            || ask
                .task_meta
                .as_ref()
                .is_some_and(|m| m.completed_at.is_some());
        if already_completed {
            drop(target_guard);
            let res = build_manage_already_closed_main(
                op_id,
                target,
                req_ask,
                expected_turn.or(live_host_seq),
                live_host_seq,
                active_ask.as_ref().map(|a| a.ask_id.as_str()),
            );
            persist_interrupt_result(state, op_id, "completed", &res);
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }
        if queued_unstarted {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "task {req_ask} on {address} is still queued and has not started executing; refusing to interrupt active work."
                    ),
                )
                .with_stage("state")
                .with_host(host_kind.as_str())
                .with_target(address)
                .with_request_id(req_ask),
            ));
        }
        if let Some(ref cur) = active_ask {
            if cur.ask_id != req_ask {
                return Err(fail_op(
                    PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!(
                            "target {address} has already moved to newer task {}; refusing late interrupt for {req_ask}.",
                            cur.ask_id
                        ),
                    )
                    .with_stage("state")
                    .with_host(host_kind.as_str())
                    .with_target(address)
                    .with_request_id(req_ask),
                ));
            }
        }
    }

    // 4. Strictly validate `expected_turn` against live host monotonic sequence (`state_change_seq`/`turn`).
    let effective_turn = live_host_seq.or_else(|| stopping_entry.as_ref().and_then(|s| s.host_seq));
    if let Some(req_turn) = expected_turn {
        if effective_turn != Some(req_turn) {
            let observed_desc = effective_turn
                .map(|t| t.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "target {address} is currently on turn/seq {observed_desc}, not turn {req_turn}; refusing stale or mismatched interrupt."
                    ),
                )
                .with_stage("state")
                .with_host(host_kind.as_str())
                .with_target(address),
            ));
        }
    }

    let target_ask_id = expected_ask_id
        .map(str::to_string)
        .or_else(|| stopping_entry.as_ref().and_then(|s| s.ask_id.clone()))
        .or_else(|| active_ask.as_ref().map(|a| a.ask_id.clone()));

    // 5. Explicit `--abandon` path for Main Agent stuck in `stopping` or active task.
    if abandon {
        state.main_turn_stops.clear(&target.inst.instance_id);
        state
            .prompts
            .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
        if let Some(ref aid) = target_ask_id {
            let mut store = state.store();
            let _ = store.mark_main_task_stopped(aid, false, now_utc_ms());
        }
        drop(target_guard);
        if let Some(ref aid) = target_ask_id {
            state.waiters.notify_ask(aid);
        }
        state.queue.nudge_target(&target.inst.instance_id);
        let res = InterruptAgentResult {
            operation_id: op_id.to_string(),
            host: host_kind,
            session_id: target.disc.session_id.clone(),
            instance_id: target.inst.instance_id.clone(),
            agent_role: "main".to_string(),
            parent_instance_id: None,
            address: address.to_string(),
            pane_id: pane_id.to_string(),
            ask_id: target_ask_id,
            turn: effective_turn,
            host_seq: live_host_seq,
            turn_state: Some(ManagedTurnState::Closed),
            terminal_outcome: Some(ManagedTurnOutcome::Abandoned),
            stop_status: StopStatus::Abandoned,
            session_preserved: true,
            message: format!("Abandoned stopping/active turn on {address}; session preserved."),
            warnings: Vec::new(),
            error: None,
        };
        persist_interrupt_result(state, op_id, "completed", &res);
        return serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    // 6. Never send `ctrl+c` to an already-idle Main Agent (unless confirming a prior `stopping`).
    if stopping_entry.is_none() && target_already_idle {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "target {address} is already idle (status={}); no active turn to interrupt.",
                    live_target.status
                ),
            )
            .with_stage("state")
            .with_host(host_kind.as_str())
            .with_target(address),
        ));
    }

    // 7. Enter `stopping` mutual exclusion in RAM & invalidate active `prompt_id`s BEFORE emitting signal.
    let was_already_stopping = state.main_turn_stops.enter_stopping(
        &target.inst.instance_id,
        MainTurnStopEntry {
            host_seq: live_host_seq,
            ask_id: target_ask_id.clone(),
            started_at_ms: now_utc_ms(),
        },
    );
    state
        .prompts
        .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));

    // 8. Emit host interrupt signal ONCE under `target_guard`, then release BEFORE Stage 2 polling.
    let poll_verdict = if was_already_stopping && target_already_idle {
        drop(target_guard);
        ManageStopPollVerdict::Stopped
    } else {
        let verified = VerifiedInstance {
            instance_id: target.inst.instance_id.clone(),
            session: target.disc.session.clone(),
            pane_id: pane_id.to_string(),
            kind: target.disc.host_agent.kind.clone(),
            incarnation: target.incarnation.clone(),
        };
        let intr_res = dsh::interrupt_turn_or_host(state, adapter, &verified);
        drop(target_guard);

        match intr_res {
            Err(e) if matches!(e.code, ErrorCode::TargetGone | ErrorCode::TargetNotFound) => {
                ManageStopPollVerdict::Exited
            }
            Err(e) => ManageStopPollVerdict::Unknown {
                last_status: Some(format!("interrupt_error: {}", e.code.as_str())),
            },
            Ok(intr_ev) => match intr_ev.outcome {
                HostInterruptOutcome::Stopped => ManageStopPollVerdict::Stopped,
                HostInterruptOutcome::Exited => ManageStopPollVerdict::Exited,
                HostInterruptOutcome::StillWorking | HostInterruptOutcome::Unknown => {
                    let extra_budget = if host_kind == HostKind::Hc {
                        timeout_secs.saturating_sub(5)
                    } else {
                        timeout_secs
                    };
                    poll_target_until_stopped(
                        state,
                        adapter,
                        host_kind,
                        &target_addr,
                        &target.disc.session_id,
                        &target.disc.host_agent.kind,
                        &target.incarnation,
                        &target_inst_live,
                        target_ask_id.as_deref(),
                        false,
                        Duration::from_secs(extra_budget),
                    )?
                }
                HostInterruptOutcome::SignalSent => poll_target_until_stopped(
                    state,
                    adapter,
                    host_kind,
                    &target_addr,
                    &target.disc.session_id,
                    &target.disc.host_agent.kind,
                    &target.incarnation,
                    &target_inst_live,
                    target_ask_id.as_deref(),
                    false,
                    Duration::from_secs(timeout_secs),
                )?,
            },
        }
    };

    // 9. Stage 3: Short re-acquire of `target_lock` for atomic finalization.
    let (result, op_state, notify_asks, should_nudge) = {
        let _final_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());
        match poll_verdict {
            ManageStopPollVerdict::Stopped => {
                state.main_turn_stops.clear(&target.inst.instance_id);
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                let mut notify = Vec::new();
                if let Some(ref aid) = target_ask_id {
                    let mut store = state.store();
                    let _ = store.mark_main_task_stopped(aid, true, now_utc_ms());
                    notify.push(aid.clone());
                }
                (
                    InterruptAgentResult {
                        operation_id: op_id.to_string(),
                        host: host_kind,
                        session_id: target.disc.session_id.clone(),
                        instance_id: target.inst.instance_id.clone(),
                        agent_role: "main".to_string(),
                        parent_instance_id: None,
                        address: address.to_string(),
                        pane_id: pane_id.to_string(),
                        ask_id: target_ask_id.clone(),
                        turn: effective_turn,
                        host_seq: live_host_seq,
                        turn_state: Some(ManagedTurnState::Closed),
                        terminal_outcome: Some(ManagedTurnOutcome::Interrupted),
                        stop_status: StopStatus::Interrupted,
                        session_preserved: true,
                        message: format!("Interrupted {address}; session preserved."),
                        warnings: Vec::new(),
                        error: None,
                    },
                    "completed",
                    notify,
                    true,
                )
            }
            ManageStopPollVerdict::Exited => {
                state.main_turn_stops.clear(&target.inst.instance_id);
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                let affected = {
                    let mut store = state.store();
                    store
                        .end_target_and_terminate_queue(
                            &target.inst.instance_id,
                            "target_gone",
                            now_utc_ms(),
                        )
                        .unwrap_or_default()
                };
                (
                    InterruptAgentResult {
                        operation_id: op_id.to_string(),
                        host: host_kind,
                        session_id: target.disc.session_id.clone(),
                        instance_id: target.inst.instance_id.clone(),
                        agent_role: "main".to_string(),
                        parent_instance_id: None,
                        address: address.to_string(),
                        pane_id: pane_id.to_string(),
                        ask_id: target_ask_id.clone(),
                        turn: effective_turn,
                        host_seq: live_host_seq,
                        turn_state: Some(ManagedTurnState::Closed),
                        terminal_outcome: Some(ManagedTurnOutcome::Exited),
                        stop_status: StopStatus::Exited,
                        session_preserved: false,
                        message: format!("Target {address} exited during interrupt."),
                        warnings: Vec::new(),
                        error: None,
                    },
                    "completed",
                    affected,
                    false,
                )
            }
            ManageStopPollVerdict::ObservedClosedMain
            | ManageStopPollVerdict::ObservedClosedSub(_) => {
                state.main_turn_stops.clear(&target.inst.instance_id);
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                let aid = target_ask_id.as_deref().unwrap_or("unknown");
                let res = build_manage_already_closed_main(
                    op_id,
                    target,
                    aid,
                    effective_turn,
                    live_host_seq,
                    None,
                );
                let notify = target_ask_id.into_iter().collect();
                (res, "completed", notify, true)
            }
            ManageStopPollVerdict::Unknown { last_status } => {
                // Keep `main_turn_stops` set so queued tasks do NOT dispatch before stop confirms!
                let status_note = last_status
                    .as_deref()
                    .map(|s| format!(" (last observed status: {s})"))
                    .unwrap_or_default();
                let res = build_manage_unknown_stop(
                    op_id,
                    target,
                    target_ask_id,
                    effective_turn,
                    live_host_seq,
                    Some(ManagedTurnState::Stopping),
                    None,
                    &format!(
                        "Timed out after {timeout_secs}s waiting for {address} to stop{status_note}; stop unconfirmed and queued tasks remain paused."
                    ),
                );
                (res, "unknown", Vec::new(), false)
            }
        }
    };

    for ask_id in notify_asks {
        state.waiters.notify_ask(&ask_id);
    }
    if should_nudge {
        state.queue.nudge_target(&result.instance_id);
    }

    persist_interrupt_result(state, op_id, op_state, &result);
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn poll_target_until_stopped(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    host_kind: HostKind,
    target_addr: &HostAddress,
    sess_id: &str,
    expected_kind: &str,
    incarnation: &Incarnation,
    inst_live: &InstanceRecord,
    ask_id: Option<&str>,
    is_subagent: bool,
    budget: Duration,
) -> Result<ManageStopPollVerdict, RpcError> {
    let deadline = Instant::now() + budget;

    loop {
        if state.is_stopping() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DaemonStopping,
                    "patmat daemon is shutting down while interrupting target; turn remains stopping.",
                )
                .with_stage("daemon")
                .with_host(host_kind.as_str()),
            ));
        }

        if let Some(aid) = ask_id {
            let store = state.store();
            if is_subagent {
                if let Ok(Some(mt)) = store.get_managed_turn_by_ask_id(aid) {
                    if mt.state == ManagedTurnState::Closed {
                        return Ok(ManageStopPollVerdict::ObservedClosedSub(mt));
                    }
                }
            } else if let Ok(Some(ask)) = store.get_ask_record(aid) {
                if ask.reply.is_some()
                    || ask
                        .task_meta
                        .as_ref()
                        .is_some_and(|m| m.completed_at.is_some())
                {
                    return Ok(ManageStopPollVerdict::ObservedClosedMain);
                }
            }
        }

        let last_status = match dsh::inspect_if_dsh(state, target_addr)
            .unwrap_or_else(|| adapter.inspect(target_addr, now_utc_ms()))
        {
            Ok(live) => {
                let matches = if is_subagent {
                    live_child_incarnation_matches(
                        host_kind,
                        &live,
                        expected_kind,
                        incarnation,
                        inst_live,
                    )
                } else {
                    live_agent_matches_instance(host_kind, &live, inst_live)
                };
                if !matches {
                    if host_kind == HostKind::Hc && !live.listed {
                        match check_hc_transient_live(
                            state,
                            adapter,
                            target_addr,
                            sess_id,
                            expected_kind,
                            incarnation,
                            inst_live,
                        ) {
                            HcTransientCheck::ConfirmedTransient => Some("working".to_string()),
                            HcTransientCheck::Unknown => Some("unknown".to_string()),
                            HcTransientCheck::NotTransient => {
                                return Ok(ManageStopPollVerdict::Exited);
                            }
                        }
                    } else if is_confirmed_absent_or_replaced(host_kind, &live, expected_kind) {
                        return Ok(ManageStopPollVerdict::Exited);
                    } else {
                        Some("unknown".to_string())
                    }
                } else if live.status == "idle" || live.status == "done" {
                    return Ok(ManageStopPollVerdict::Stopped);
                } else {
                    Some(live.status)
                }
            }
            Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
                return Ok(ManageStopPollVerdict::Exited);
            }
            Err(_) => Some("unknown".to_string()),
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(ManageStopPollVerdict::Unknown { last_status });
        }
        thread::sleep(remaining.min(INTERRUPT_POLL_INTERVAL));
    }
}

fn build_manage_already_closed_subagent(
    op_id: &str,
    target: &ResolvedManagementTarget,
    closed_turn: &ManagedTurnRecord,
    current_open: Option<&ManagedTurnRecord>,
    explicit_target: bool,
) -> InterruptAgentResult {
    let host_kind = target.disc.session.host;
    let address = &target.disc.entry.address;
    let outcome_str = closed_turn
        .terminal_outcome
        .map(ManagedTurnOutcome::as_str)
        .unwrap_or("closed");
    let detail = if let Some(open) = current_open {
        format!(
            "Sub-agent {address} turn {} (ask {}) is already closed ({outcome_str}); active turn {} (ask {}) was not interrupted.",
            closed_turn.turn, closed_turn.ask_id, open.turn, open.ask_id
        )
    } else if explicit_target {
        format!(
            "Sub-agent {address} turn {} (ask {}) is already closed ({outcome_str}); terminal state preserved.",
            closed_turn.turn, closed_turn.ask_id
        )
    } else {
        format!(
            "Sub-agent {address} turn {} (ask {}) already closed concurrently ({outcome_str}); existing terminal outcome preserved.",
            closed_turn.turn, closed_turn.ask_id
        )
    };
    let err = PatmatError::new(ErrorCode::OperationConflict, detail.clone())
        .with_stage("state")
        .with_host(host_kind.as_str())
        .with_target(address)
        .with_request_id(&closed_turn.ask_id)
        .with_operation_id(op_id)
        .with_recovery(ErrorRecovery::Terminal)
        .with_retry_safe(false)
        .normalized();
    InterruptAgentResult {
        operation_id: op_id.to_string(),
        host: host_kind,
        session_id: target.disc.session_id.clone(),
        instance_id: target.inst.instance_id.clone(),
        agent_role: "sub_agent".to_string(),
        parent_instance_id: target.parent_instance_id.clone(),
        address: address.clone(),
        pane_id: target.disc.host_agent.pane_id.clone(),
        ask_id: Some(closed_turn.ask_id.clone()),
        turn: Some(closed_turn.turn),
        host_seq: extract_host_seq(&target.disc.host_agent.raw),
        turn_state: Some(ManagedTurnState::Closed),
        terminal_outcome: closed_turn.terminal_outcome,
        stop_status: StopStatus::AlreadyClosed,
        session_preserved: true,
        message: detail,
        warnings: Vec::new(),
        error: Some(err),
    }
}

fn build_manage_already_closed_main(
    op_id: &str,
    target: &ResolvedManagementTarget,
    ask_id: &str,
    turn: Option<i64>,
    host_seq: Option<i64>,
    current_active_ask: Option<&str>,
) -> InterruptAgentResult {
    let host_kind = target.disc.session.host;
    let address = &target.disc.entry.address;
    let detail = match current_active_ask {
        Some(active) if active != ask_id => format!(
            "Task {ask_id} on {address} is already closed; newer active task {active} was not interrupted."
        ),
        _ => format!("Task {ask_id} on {address} is already closed; no interrupt sent."),
    };
    let err = PatmatError::new(ErrorCode::OperationConflict, detail.clone())
        .with_stage("state")
        .with_host(host_kind.as_str())
        .with_target(address)
        .with_request_id(ask_id)
        .with_operation_id(op_id)
        .with_recovery(ErrorRecovery::Terminal)
        .with_retry_safe(false)
        .normalized();
    InterruptAgentResult {
        operation_id: op_id.to_string(),
        host: host_kind,
        session_id: target.disc.session_id.clone(),
        instance_id: target.inst.instance_id.clone(),
        agent_role: "main".to_string(),
        parent_instance_id: None,
        address: address.clone(),
        pane_id: target.disc.host_agent.pane_id.clone(),
        ask_id: Some(ask_id.to_string()),
        turn,
        host_seq,
        turn_state: Some(ManagedTurnState::Closed),
        terminal_outcome: None,
        stop_status: StopStatus::AlreadyClosed,
        session_preserved: true,
        message: detail,
        warnings: Vec::new(),
        error: Some(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_manage_unknown_stop(
    op_id: &str,
    target: &ResolvedManagementTarget,
    ask_id: Option<String>,
    turn: Option<i64>,
    host_seq: Option<i64>,
    turn_state: Option<ManagedTurnState>,
    terminal_outcome: Option<ManagedTurnOutcome>,
    detail: &str,
) -> InterruptAgentResult {
    let host_kind = target.disc.session.host;
    let address = &target.disc.entry.address;
    let mut err = PatmatError::new(ErrorCode::OperationUnknown, detail.to_string())
        .with_stage("interrupt_agent")
        .with_host(host_kind.as_str())
        .with_target(address)
        .with_operation_id(op_id)
        .with_delivery(DeliveryCertainty::Unknown)
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Inspect {address} with `patmat manage peek {address}`, retry `patmat manage interrupt`, or pass `--abandon` with the exact turn/ask_id."
        ));
    if let Some(ref aid) = ask_id {
        err = err.with_request_id(aid);
    }
    let err = err.normalized();
    InterruptAgentResult {
        operation_id: op_id.to_string(),
        host: host_kind,
        session_id: target.disc.session_id.clone(),
        instance_id: target.inst.instance_id.clone(),
        agent_role: target.agent_role().to_string(),
        parent_instance_id: target.parent_instance_id.clone(),
        address: address.clone(),
        pane_id: target.disc.host_agent.pane_id.clone(),
        ask_id,
        turn,
        host_seq,
        turn_state,
        terminal_outcome,
        stop_status: StopStatus::Unknown,
        session_preserved: true,
        message: detail.to_string(),
        warnings: Vec::new(),
        error: Some(err),
    }
}

fn build_manage_exited_from_archived(
    state: &DaemonState,
    op_id: &str,
    target: &ResolvedManagementTarget,
    archived: &[String],
    expected_turn: Option<i64>,
    expected_ask_id: Option<&str>,
) -> Option<InterruptAgentResult> {
    let ask_id = expected_ask_id
        .and_then(|req| archived.iter().find(|id| id.as_str() == req))
        .or_else(|| archived.first())?;
    let mt = {
        let store = state.store();
        store.get_managed_turn_by_ask_id(ask_id).ok().flatten()
    }?;
    if expected_turn.is_some() && expected_turn != Some(mt.turn) {
        return None;
    }
    Some(InterruptAgentResult {
        operation_id: op_id.to_string(),
        host: target.disc.session.host,
        session_id: target.disc.session_id.clone(),
        instance_id: target.inst.instance_id.clone(),
        agent_role: "sub_agent".to_string(),
        parent_instance_id: target.parent_instance_id.clone(),
        address: target.disc.entry.address.clone(),
        pane_id: target.disc.host_agent.pane_id.clone(),
        ask_id: Some(mt.ask_id.clone()),
        turn: Some(mt.turn),
        host_seq: extract_host_seq(&target.disc.host_agent.raw),
        turn_state: Some(ManagedTurnState::Closed),
        terminal_outcome: Some(ManagedTurnOutcome::Exited),
        stop_status: StopStatus::Exited,
        session_preserved: false,
        message: format!(
            "Sub-agent {} exited; turn {} (ask {}) archived as exited.",
            target.disc.entry.address, mt.turn, mt.ask_id
        ),
        warnings: Vec::new(),
        error: None,
    })
}

fn persist_interrupt_result(
    state: &DaemonState,
    op_id: &str,
    op_state: &str,
    res: &InterruptAgentResult,
) {
    if let Ok(res_json) = serde_json::to_string(res) {
        let mut store = state.store();
        let _ = store.finish_operation(
            op_id,
            op_state,
            res.ask_id.as_deref(),
            Some(&res_json),
            now_utc_ms(),
        );
    }
}

fn finish_interrupt_op_err(
    state: &DaemonState,
    op_id: &str,
    op_state: &str,
    err: PatmatError,
) -> RpcError {
    let err_json = Some(err.to_persisted_json().to_string());
    let mut store = state.store();
    let _ = store.finish_operation(op_id, op_state, None, err_json.as_deref(), now_utc_ms());
    RpcError::application(&err)
}

fn replay_interrupt_outcome(
    op_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
) -> Result<Value, RpcError> {
    if matches!(op_state, "completed" | "unknown") {
        if let Some(raw) = outcome_json {
            if let Ok(res) = serde_json::from_str::<InterruptAgentResult>(raw) {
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
                "interrupt_agent operation {op_id} is already in state '{op_state}'; inspect the target before retrying."
            ),
        )
        .with_stage("admission")
        .with_operation_id(op_id),
    ))
}

// ===========================================================================
// 3. `answer_dialog` — Global One-Shot Structured Dialog Answer (Phase 3 #37)
// ===========================================================================

/// Strictly allowlisted, zero-text metadata persisted into `operations.outcome_json` for
/// `answer_dialog`. Deliberately omits choice input, key names, `prompt_id`, option labels,
/// dialog bodies, and screen lines so sensitive dialog/input bytes NEVER reach SQLite/WAL/backups.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedManageAnswerOutcome {
    operation_id: String,
    host: HostKind,
    session_id: String,
    instance_id: String,
    agent_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_instance_id: Option<String>,
    pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_seq: Option<i64>,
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

enum ManageUnknownContinuity {
    ConfirmedSame(Box<HostAgent>),
    HostUnreachable,
    ReplacedOrGone,
}

enum ManageReadbackOutcome {
    Complete(Box<(HostAgent, patmat_host::ScreenSnapshot)>),
    Failed(ManageUnknownContinuity),
}

fn is_gone_or_replaced_err(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::TargetNotFound | ErrorCode::TargetGone | ErrorCode::StaleInstance
    )
}

fn probe_manage_unknown_continuity(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    target_addr: &HostAddress,
    inst: &InstanceRecord,
    now_ms: i64,
) -> ManageUnknownContinuity {
    match dsh::inspect_if_dsh(state, target_addr)
        .unwrap_or_else(|| adapter.inspect(target_addr, now_ms))
    {
        Ok(agent) if live_agent_matches_instance(target_addr.session.host, &agent, inst) => {
            ManageUnknownContinuity::ConfirmedSame(Box::new(agent))
        }
        Ok(_) => ManageUnknownContinuity::ReplacedOrGone,
        Err(err) if is_gone_or_replaced_err(err.code) => ManageUnknownContinuity::ReplacedOrGone,
        Err(_) => ManageUnknownContinuity::HostUnreachable,
    }
}

fn finish_manage_answer_error(state: &DaemonState, op_id: &str, err: &PatmatError, now_ms: i64) {
    // Zero-persistence defense-in-depth (#37): NEVER persist choice input, prompt_id, raw target
    // text, or untrusted host stderr into `operations.outcome_json`.
    let mut safe = PatmatError::new(
        err.code,
        format!("answer_dialog failed ({})", err.code.as_str()),
    )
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

fn finish_manage_answer_outcome(
    state: &DaemonState,
    op_id: &str,
    outcome: &PersistedManageAnswerOutcome,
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
fn replay_manage_answer_outcome(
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
                "previous answer_dialog operation failed; run `peek_agent` / `patmat manage peek` before retrying.",
            )
            .with_stage("answer_dialog")
            .with_operation_id(op_id)
            .with_retry_safe(false),
        ));
    }

    if let Some(raw) = outcome_json {
        if let Ok(persisted) = serde_json::from_str::<PersistedManageAnswerOutcome>(raw) {
            let err = if persisted.status == AnswerStatus::Unknown {
                Some(
                    PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "answer_dialog outcome was unknown; inspect the target before retrying.",
                    )
                    .with_stage("answer_dialog")
                    .with_host(persisted.host.as_str())
                    .with_target(&address)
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
            let res = AnswerDialogResult {
                operation_id: persisted.operation_id,
                host: persisted.host,
                session,
                session_id: persisted.session_id,
                instance_id: persisted.instance_id,
                agent_role: persisted.agent_role,
                parent_instance_id: persisted.parent_instance_id,
                pane_id: persisted.pane_id,
                full_name,
                address,
                kind,
                turn: persisted.turn,
                host_seq: persisted.host_seq,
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
                summary: format!(
                    "{} (replayed operation {}; run `peek_agent` for live screen)",
                    persisted.status.as_str(),
                    op_id
                ),
                lines: Vec::new(),
                warnings: vec![
                    "replayed idempotent answer_dialog operation; no keys re-sent.".into(),
                ],
                error: err,
            };
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }
    }

    Err(RpcError::application(
        &PatmatError::new(
            ErrorCode::OperationUnknown,
            "answer_dialog operation state is pending or unknown; run `peek_agent` before retrying.",
        )
        .with_stage("answer_dialog")
        .with_operation_id(op_id)
        .with_retry_safe(false),
    ))
}

#[allow(clippy::too_many_arguments)]
fn finalize_early_unknown_manage_answer(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    target: &ResolvedManagementTarget,
    op_id: String,
    fresh_target: &HostAgent,
    full_name: Option<String>,
    live_turn_state: Option<ManagedTurnState>,
    live_host_seq: Option<i64>,
    consumed: &PromptBinding,
    handoff: HumanHandoffPath,
    continuity: ManageUnknownContinuity,
    summary: String,
    err: PatmatError,
    now_ms: i64,
) -> Result<Value, RpcError> {
    let host_kind = target.disc.session.host;
    let is_subagent = target.parent_instance_id.is_some();
    state
        .prompts
        .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));

    let (progress, final_pane_id) = if is_subagent {
        match continuity {
            ManageUnknownContinuity::ConfirmedSame(agent_after) => {
                let pane_id = agent_after.pane_id.clone();
                let prog = sync_subagent_progress_under_lock_with_host_write(
                    state,
                    adapter,
                    &target.disc.session,
                    &target.inst.instance_id,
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
            ManageUnknownContinuity::HostUnreachable => {
                let prog = sync_subagent_progress_under_lock_with_host_write(
                    state,
                    adapter,
                    &target.disc.session,
                    &target.inst.instance_id,
                    &fresh_target.pane_id,
                    "unknown",
                    None,
                    Some(WaitingOn::User),
                    None,
                    false,
                    now_ms,
                );
                (prog, fresh_target.pane_id.clone())
            }
            ManageUnknownContinuity::ReplacedOrGone => (None, fresh_target.pane_id.clone()),
        }
    } else {
        let pane_id = match continuity {
            ManageUnknownContinuity::ConfirmedSame(agent_after) => agent_after.pane_id,
            ManageUnknownContinuity::HostUnreachable | ManageUnknownContinuity::ReplacedOrGone => {
                fresh_target.pane_id.clone()
            }
        };
        (None, pane_id)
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

    let persisted = PersistedManageAnswerOutcome {
        operation_id: op_id.clone(),
        host: host_kind,
        session_id: target.disc.session_id.clone(),
        instance_id: target.inst.instance_id.clone(),
        agent_role: target.agent_role().to_string(),
        parent_instance_id: target.parent_instance_id.clone(),
        pane_id: final_pane_id.clone(),
        turn,
        host_seq: live_host_seq,
        ask_id: ask_id.clone(),
        prompt_kind: consumed.prompt_kind,
        prompt_generation: consumed.prompt_generation,
        status: AnswerStatus::Unknown,
        retry_safe: false,
        host_status_after: "unknown".to_string(),
        prompt_kind_after: None,
    };
    finish_manage_answer_outcome(state, &op_id, &persisted, now_ms);

    let res = AnswerDialogResult {
        operation_id: op_id,
        host: host_kind,
        session: target.session_summary(),
        session_id: target.disc.session_id.clone(),
        instance_id: target.inst.instance_id.clone(),
        agent_role: target.agent_role().to_string(),
        parent_instance_id: target.parent_instance_id.clone(),
        pane_id: final_pane_id,
        full_name,
        address: target.disc.entry.address.clone(),
        kind: fresh_target.kind.clone(),
        turn,
        host_seq: live_host_seq,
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

/// Global management one-shot structured dialog answering (`Method::AnswerDialog`).
pub fn handle_answer_dialog(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: AnswerDialogParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid answer_dialog parameters: {e}"),
        )
    })?;
    if !is_id(IdKind::Operation, &parsed.operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidId, "invalid operation_id format")
                .with_stage("input"),
        ));
    }
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let canonical_args = parsed
        .args
        .canonical_args_redacted_for_persistence()
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(&parsed.args.to)
        .ok()
        .filter(|s| !s.is_empty());

    // 1. Centralized management authorization FIRST (NEVER leak prompt existence or mutate state
    //    when scope is LegacyBasic, transport is relayed, or sensitive local confirm is canceled!).
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::AnswerDialog,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    // 2. Strict input validation BEFORE any DB write (NEVER echoes rejected raw choice input).
    let raw_to = parsed.args.to.trim();
    if raw_to.is_empty() || raw_to.starts_with('-') || raw_to.contains('\0') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "answer_dialog requires a valid target address (\"to\")",
            )
            .with_stage("input"),
        ));
    }
    let prompt_id = parsed.args.prompt_id.trim();
    if !is_id(IdKind::Prompt, prompt_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidId,
                "answer_dialog requires a valid daemon-issued prompt_id (prm_<32 hex>); run `peek_agent` / `patmat manage peek` first.",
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
                "answer_dialog requires either a structured \"choice\" OR a prompt-bounded \"prompt_text\" (mutually exclusive).",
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

    let op_id = parsed.operation_id.clone();

    // 3. Discover & resolve live target across all workspace sessions.
    let now = now_utc_ms();
    let target = resolve_management_live_target(state, &caller, raw_to, now)?;
    let host_kind = target.disc.session.host;
    let adapter = state.adapter(host_kind);
    let address = target.disc.entry.address.clone();
    let pane_id = target.disc.host_agent.pane_id.clone();
    let full_name = target
        .disc
        .host_agent
        .name
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| target.inst.current_name.clone());
    let handoff = build_human_handoff_path(&target.disc.session, &pane_id, &address);
    let is_dsh = target.is_dsh(state);
    if is_dsh && validated_prompt_text.is_some() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::ClientUnsupported,
                "prompt-bounded text answering is not supported for ACP-managed dsh instances.",
            )
            .with_stage("answer_dialog")
            .with_host(host_kind.as_str())
            .with_target(&address),
        ));
    }
    if is_dsh
        && !state.dsh.has_binding_for(&target.disc.session, &pane_id)
        && !state.dsh.is_known_dsh_instance(&target.inst.instance_id)
    {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::ClientUnsupported,
                "structured dialog key delivery is permanently disabled for unmanaged dsh panes without an active ACP binding.",
            )
            .with_stage("answer_dialog")
            .with_host(host_kind.as_str())
            .with_target(&address),
        ));
    }

    // 4. Serialize per-target under `target_inst.instance_id` lock (shared with parent `answer`,
    //    `stop`, `interrupt_agent`, and `queue.rs`!).
    let target_lock = state.instance_locks.lock_for(&target.inst.instance_id);
    let _target_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());

    // F7: Re-verify desktop pairing/connection is still active after acquiring target lock.
    caller
        .verify_desktop_still_active(state, "answer_dialog")
        .map_err(|e| RpcError::application(&e))?;

    // 5. Reserve idempotent `operation_id` (stores ONLY `args_sha256`, NEVER raw choice/screen!).
    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                &op_id,
                &caller.principal_id,
                "answer_dialog",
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
        return replay_manage_answer_outcome(
            &op_id,
            &op_state,
            outcome_json.as_deref(),
            target.session_summary(),
            full_name,
            address,
            target.disc.host_agent.kind,
            handoff,
        );
    }

    let is_subagent = target.parent_instance_id.is_some();

    // 6. Check current turn stopping/closed guard BEFORE touching host.
    let (live_turn_sub, live_turn_state, live_ask_id) = if is_subagent {
        let store = state.store();
        let latest = store
            .get_latest_managed_turn_for_child(&target.inst.instance_id)
            .map_err(|e| {
                finish_manage_answer_error(state, &op_id, &e, now_utc_ms());
                RpcError::application(&e)
            })?;
        (
            latest.as_ref().map(|t| t.turn),
            latest.as_ref().map(|t| t.state),
            latest.as_ref().map(|t| t.ask_id.clone()),
        )
    } else {
        let is_stopping = state.main_turn_stops.is_stopping(&target.inst.instance_id);
        let active_ask = {
            let store = state.store();
            store
                .get_active_delivered_ask_for_instance(&target.inst.instance_id)
                .map_err(|e| {
                    finish_manage_answer_error(state, &op_id, &e, now_utc_ms());
                    RpcError::application(&e)
                })?
        };
        (
            None,
            is_stopping.then_some(ManagedTurnState::Stopping),
            active_ask.map(|a| a.ask_id),
        )
    };

    if matches!(
        live_turn_state,
        Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
    ) {
        let reject_now = now_utc_ms();
        state
            .prompts
            .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
        let msg = if live_turn_state == Some(ManagedTurnState::Stopping) {
            "target turn is currently stopping; no keys were sent."
        } else {
            "target turn is already closed; no keys were sent."
        };
        let err = PatmatError::new(ErrorCode::OperationConflict, msg)
            .with_stage("answer_dialog")
            .with_host(host_kind.as_str())
            .with_target(&address)
            .with_operation_id(&op_id)
            .with_retry_safe(false);
        finish_manage_answer_error(state, &op_id, &err, reject_now);
        return Err(RpcError::application(&err));
    }

    // 7. Re-inspect live target & observe live dialog/ACP state BEFORE consuming `prompt_id`.
    let target_addr = target.host_addr();
    let check_now = now_utc_ms();
    let fresh_target = match dsh::inspect_if_dsh(state, &target_addr)
        .unwrap_or_else(|| adapter.inspect(&target_addr, check_now))
    {
        Ok(agent) => agent,
        Err(e) => {
            if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
            }
            let err = if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("target '{address}' ({pane_id}) is no longer live; no keys were sent."),
                )
            } else {
                PatmatError::new(
                    ErrorCode::HostUnavailable,
                    format!(
                        "failed to inspect target '{address}' ({pane_id}) before answering; no keys were sent."
                    ),
                )
            }
            .with_stage("answer_dialog")
            .with_host(host_kind.as_str())
            .with_target(&address)
            .with_operation_id(&op_id)
            .with_retry_safe(false);
            finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
            return Err(RpcError::application(&err));
        }
    };
    if !live_agent_matches_instance(host_kind, &fresh_target, &target.inst) {
        state
            .prompts
            .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
        let err = PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "target '{address}' ({pane_id}) was replaced by a different session incarnation; no keys were sent."
            ),
        )
        .with_stage("answer_dialog")
        .with_host(host_kind.as_str())
        .with_target(&address)
        .with_operation_id(&op_id)
        .with_retry_safe(false);
        finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
        return Err(RpcError::application(&err));
    }
    let Some(verified_inc) = extract_verified_incarnation(host_kind, &fresh_target, &target.inst)
    else {
        let err = PatmatError::new(
            ErrorCode::IdentityUnverified,
            format!(
                "target '{address}' ({pane_id}) lacks verified incarnation evidence; no keys were sent."
            ),
        )
        .with_stage("identity")
        .with_host(host_kind.as_str())
        .with_target(&address)
        .with_operation_id(&op_id)
        .with_retry_safe(false);
        finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
        return Err(RpcError::application(&err));
    };

    let caller_owner = caller.prompt_owner();
    let read_lines = state
        .prompts
        .read_lines_hint(prompt_id, &caller_owner, &target.inst.instance_id)
        .unwrap_or(PEEK_DEFAULT_LINES.max(32))
        .clamp(32, PEEK_MAX_LINES + 1);

    let (live_prompt_kind, live_requires_human, live_fp_opt, parsed_dialog_opt) = if is_dsh {
        let obs = match dsh::observe_acp_blocking(state, &target_addr) {
            Ok(o) => o,
            Err(e) => {
                if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                    state
                        .prompts
                        .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                }
                let err = e
                    .with_stage("answer_dialog")
                    .with_host(host_kind.as_str())
                    .with_target(&address)
                    .with_operation_id(&op_id)
                    .with_retry_safe(false);
                finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
        };
        if let Some((pk, _, fp)) = obs.answerable_meta {
            (Some(pk), false, Some(fp), None)
        } else {
            (None, false, None, None)
        }
    } else {
        let snap_before = match adapter.read_screen(&target_addr, read_lines) {
            Ok(s) => s,
            Err(e) => {
                if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                    state
                        .prompts
                        .observe_unblocked(&target.inst.instance_id, daemon_now_ms(&state.paths));
                }
                let err = if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                    PatmatError::new(
                        ErrorCode::TargetGone,
                        format!("target '{address}' ({pane_id}) is no longer live; no keys were sent."),
                    )
                } else {
                    PatmatError::new(
                        ErrorCode::ReadFailed,
                        format!(
                            "failed to read live screen for target '{address}' ({pane_id}) before answering; no keys were sent."
                        ),
                    )
                }
                .with_stage("answer_dialog")
                .with_host(host_kind.as_str())
                .with_target(&address)
                .with_operation_id(&op_id)
                .with_retry_safe(false);
                finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
        };

        let screen_before = snap_before.assess_for_host();
        let analysis_before =
            analyze_blocking_dialog(&snap_before.raw_ansi, &screen_before, &fresh_target.status);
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
    let live_host_seq = extract_host_seq(&fresh_target.raw);
    let live_turn = if is_subagent {
        live_turn_sub
    } else {
        live_host_seq
    };

    // 8. Atomically validate EVERY binding invariant and consume one-shot `prompt_id` BEFORE
    //    sending any keys or ACP permission response!
    let consume_now = daemon_now_ms(&state.paths);
    let consumed = match state.prompts.validate_and_consume(ConsumePromptCheck {
        prompt_id,
        owner: &caller_owner,
        target_instance_id: &target.inst.instance_id,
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
            finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
            return Err(RpcError::application(&err));
        }
    };

    // 9. Dispatch ONCE to the verified target instance (ACP permission response for `dsh`,
    //    structured keys for pane-based targets; zero store lock).
    let verified_target = VerifiedInstance {
        instance_id: target.inst.instance_id.clone(),
        session: target.disc.session.clone(),
        pane_id: fresh_target.pane_id.clone(),
        kind: fresh_target.kind.clone(),
        incarnation: verified_inc,
    };
    let send_outcome = if is_dsh {
        match dsh::respond_permission_acp(
            state,
            &verified_target,
            &consumed.screen_fingerprint,
            &canonical_choice,
        ) {
            Ok(()) => DialogKeySendOutcome::Sent,
            Err(err) => {
                let err = err
                    .with_stage("answer_dialog")
                    .with_host(host_kind.as_str())
                    .with_target(&address)
                    .with_operation_id(&op_id)
                    .with_retry_safe(false);
                finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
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
            .with_stage("answer_dialog")
            .with_host(host_kind.as_str())
            .with_target(&address)
            .with_operation_id(&op_id)
            .with_retry_safe(false);
            finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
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
            .with_stage("answer_dialog")
            .with_host(host_kind.as_str())
            .with_target(&address)
            .with_operation_id(&op_id)
            .with_retry_safe(false);
            finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
            return Err(RpcError::application(&err));
        }
        match adapter.send_dialog_text(&verified_target, text_val, effective_max_bytes) {
            Ok(o) => o,
            Err(err) => {
                let err = err
                    .with_stage("answer_dialog")
                    .with_host(host_kind.as_str())
                    .with_target(&address)
                    .with_operation_id(&op_id)
                    .with_retry_safe(false);
                finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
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
                finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
        };
        match adapter.send_dialog_keys(&verified_target, &keys) {
            Ok(o) => o,
            Err(err) => {
                let err = err
                    .with_stage("answer_dialog")
                    .with_host(host_kind.as_str())
                    .with_target(&address)
                    .with_operation_id(&op_id)
                    .with_retry_safe(false);
                finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
                return Err(RpcError::application(&err));
            }
        }
    };

    match send_outcome {
        DialogKeySendOutcome::Rejected(err) => {
            let err = err
                .with_stage("answer_dialog")
                .with_host(host_kind.as_str())
                .with_target(&address)
                .with_operation_id(&op_id)
                .with_retry_safe(false);
            finish_manage_answer_error(state, &op_id, &err, now_utc_ms());
            return Err(RpcError::application(&err));
        }
        DialogKeySendOutcome::Unknown(err) => {
            let err = err
                .with_stage("answer_dialog")
                .with_host(host_kind.as_str())
                .with_target(&address)
                .with_operation_id(&op_id)
                .with_retry_safe(false)
                .with_next_step(&handoff.summary)
                .normalized();
            let done_now = now_utc_ms();
            let continuity = probe_manage_unknown_continuity(
                state,
                adapter,
                &target_addr,
                &target.inst,
                done_now,
            );
            return finalize_early_unknown_manage_answer(
                state,
                adapter,
                &target,
                op_id,
                &fresh_target,
                full_name,
                live_turn_state,
                live_host_seq,
                &consumed,
                handoff,
                continuity,
                "unknown: structured key delivery outcome could not be confirmed (retry_safe=false); inspect target before retrying."
                    .to_string(),
                err,
                done_now,
            );
        }
        DialogKeySendOutcome::Sent => {}
    }

    // 10. Brief settle + read back REAL target status & screen/ACP state to classify
    //     `unblocked` / `still_blocked` / `unknown`.
    let settle_rounds: &[Duration] = if state.paths.test_mode {
        &[Duration::from_millis(25)]
    } else {
        &[Duration::from_millis(250), Duration::from_millis(250)]
    };

    let (
        agent_after,
        host_seq_after,
        screen_after,
        mut extracted_after,
        next_answerable_opt,
        next_requires_human_reason,
    ) = if is_dsh {
        let mut dsh_after: Option<(HostAgent, dsh::DshAcpPeekObservation)> = None;
        let mut fail_cont = ManageUnknownContinuity::HostUnreachable;
        for (idx, delay) in settle_rounds.iter().enumerate() {
            thread::sleep(*delay);
            let agent_probe = match dsh::inspect_if_dsh(state, &target_addr) {
                Some(Ok(a)) => a,
                Some(Err(e)) if is_gone_or_replaced_err(e.code) => {
                    fail_cont = ManageUnknownContinuity::ReplacedOrGone;
                    break;
                }
                _ => {
                    fail_cont = ManageUnknownContinuity::HostUnreachable;
                    break;
                }
            };
            if !live_agent_matches_instance(host_kind, &agent_probe, &target.inst) {
                fail_cont = ManageUnknownContinuity::ReplacedOrGone;
                break;
            }
            match dsh::observe_acp_blocking(state, &target_addr) {
                Ok(obs) => {
                    let is_last = idx + 1 == settle_rounds.len();
                    let still_same = !is_last
                        && agent_probe.status == "blocked"
                        && obs
                            .answerable_meta
                            .as_ref()
                            .is_some_and(|(_, _, fp)| fp == &consumed.screen_fingerprint)
                        && obs.host_seq == consumed.host_seq;
                    dsh_after = Some((agent_probe, obs));
                    if still_same {
                        continue;
                    }
                    break;
                }
                Err(e) if is_gone_or_replaced_err(e.code) => {
                    fail_cont = ManageUnknownContinuity::ReplacedOrGone;
                    break;
                }
                Err(_) => {
                    fail_cont = ManageUnknownContinuity::ConfirmedSame(Box::new(agent_probe));
                    break;
                }
            }
        }
        let readback_now = now_utc_ms();
        let Some((agent_after, obs_after)) = dsh_after else {
            let err = PatmatError::new(
                ErrorCode::OperationUnknown,
                "ACP permission response was sent, but post-answer dsh state could not be read back; inspect target before retrying.",
            )
            .with_stage("answer_dialog")
            .with_host(host_kind.as_str())
            .with_target(&address)
            .with_operation_id(&op_id)
            .with_retry_safe(false)
            .with_next_step(&handoff.summary)
            .normalized();
            return finalize_early_unknown_manage_answer(
                state,
                adapter,
                &target,
                op_id,
                &fresh_target,
                full_name,
                live_turn_state,
                live_host_seq,
                &consumed,
                handoff,
                fail_cont,
                "unknown: post-answer ACP readback failed (retry_safe=false); inspect target before retrying."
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
        let seq_after = obs_after
            .host_seq
            .or_else(|| extract_host_seq(&agent_after.raw));
        (
            agent_after,
            seq_after,
            obs_after.screen,
            extracted_after,
            obs_after
                .answerable_meta
                .map(|(pk, actions, fp)| (pk, actions, None, fp)),
            None::<String>,
        )
    } else {
        let mut readback_outcome =
            ManageReadbackOutcome::Failed(ManageUnknownContinuity::HostUnreachable);
        for (idx, delay) in settle_rounds.iter().enumerate() {
            thread::sleep(*delay);
            let probe_now = now_utc_ms();
            let agent_after = match adapter.inspect(&target_addr, probe_now) {
                Ok(a) => a,
                Err(e) if is_gone_or_replaced_err(e.code) => {
                    readback_outcome =
                        ManageReadbackOutcome::Failed(ManageUnknownContinuity::ReplacedOrGone);
                    break;
                }
                Err(_) => {
                    readback_outcome =
                        ManageReadbackOutcome::Failed(ManageUnknownContinuity::HostUnreachable);
                    break;
                }
            };
            if !live_agent_matches_instance(host_kind, &agent_after, &target.inst) {
                readback_outcome =
                    ManageReadbackOutcome::Failed(ManageUnknownContinuity::ReplacedOrGone);
                break;
            }
            let snap_after = match adapter.read_screen(&target_addr, read_lines) {
                Ok(s) => s,
                Err(e) if is_gone_or_replaced_err(e.code) => {
                    readback_outcome =
                        ManageReadbackOutcome::Failed(ManageUnknownContinuity::ReplacedOrGone);
                    break;
                }
                Err(_) => {
                    readback_outcome = ManageReadbackOutcome::Failed(
                        ManageUnknownContinuity::ConfirmedSame(Box::new(agent_after)),
                    );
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
                            ManageReadbackOutcome::Complete(Box::new((agent_after, snap_after)));
                        continue;
                    }
                }
            }
            readback_outcome = ManageReadbackOutcome::Complete(Box::new((agent_after, snap_after)));
            break;
        }

        let readback_now = now_utc_ms();
        let (agent_after, snap_after) = match readback_outcome {
            ManageReadbackOutcome::Complete(boxed) => *boxed,
            ManageReadbackOutcome::Failed(continuity) => {
                let err = PatmatError::new(
                    ErrorCode::OperationUnknown,
                    "keys were sent, but post-answer target state or screen could not be read back; inspect target before retrying.",
                )
                .with_stage("answer_dialog")
                .with_host(host_kind.as_str())
                .with_target(&address)
                .with_operation_id(&op_id)
                .with_retry_safe(false)
                .with_next_step(&handoff.summary)
                .normalized();
                return finalize_early_unknown_manage_answer(
                    state,
                    adapter,
                    &target,
                    op_id,
                    &fresh_target,
                    full_name,
                    live_turn_state,
                    live_host_seq,
                    &consumed,
                    handoff,
                    continuity,
                    "unknown: post-answer readback failed (retry_safe=false); inspect target before retrying."
                        .to_string(),
                    err,
                    readback_now,
                );
            }
        };

        let host_seq_after = extract_host_seq(&agent_after.raw);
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
        let (next_ans, next_req_human) = match analysis_after {
            DialogAnalysis::ParentAnswerable(parsed_next) => {
                let fp_next = sha256_hex_bytes(&parsed_next.canonical_material);
                (
                    Some((
                        parsed_next.prompt_kind,
                        parsed_next.allowed_actions,
                        parsed_next.text_constraint,
                        fp_next,
                    )),
                    None,
                )
            }
            DialogAnalysis::RequiresHuman { reason, .. } => (None, Some(reason.to_string())),
            DialogAnalysis::NotBlocked => (None, None),
        };
        (
            agent_after,
            host_seq_after,
            screen_after,
            extracted_after,
            next_ans,
            next_req_human,
        )
    };

    let readback_now = now_utc_ms();
    let prompt_now = daemon_now_ms(&state.paths);

    let (latest_turn, latest_turn_state, latest_ask_id, turn_origin_after) = if is_subagent {
        let store = state.store();
        let latest = store
            .get_latest_managed_turn_for_child(&target.inst.instance_id)
            .ok()
            .flatten();
        let aid = latest.as_ref().map(|t| t.ask_id.clone());
        let origin = aid
            .as_deref()
            .and_then(|a| store.get_ask_origin_type(a).ok().flatten());
        (
            latest.as_ref().map(|t| t.turn),
            latest.as_ref().map(|t| t.state),
            aid,
            origin,
        )
    } else {
        let is_stopping = state.main_turn_stops.is_stopping(&target.inst.instance_id);
        let active = {
            let store = state.store();
            store
                .get_active_delivered_ask_for_instance(&target.inst.instance_id)
                .ok()
                .flatten()
        };
        (
            host_seq_after,
            is_stopping.then_some(ManagedTurnState::Stopping),
            active.as_ref().map(|a| a.ask_id.clone()),
            active.map(|a| a.from_type),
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
        let turn_allows_next_prompt = !matches!(
            latest_turn_state,
            Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
        );
        let (issued_next, reason_after) = match (next_answerable_opt, next_requires_human_reason) {
            (Some((prompt_kind_next, allowed_next, text_constraint_next, fp_next)), _)
                if turn_allows_next_prompt =>
            {
                let ttl_ms = effective_prompt_ttl_ms(&state.paths);
                let reason = prompt_kind_next.as_str().to_string();
                (
                    Some(state.prompts.issue(
                        IssuePromptRequest {
                            owner: caller_owner,
                            target_instance_id: target.inst.instance_id.clone(),
                            turn: latest_turn,
                            turn_state: latest_turn_state,
                            ask_id: latest_ask_id.clone(),
                            prompt_kind: prompt_kind_next,
                            allowed_actions: allowed_next,
                            text_constraint: text_constraint_next,
                            screen_fingerprint: fp_next,
                            host_seq: host_seq_after,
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
            (Some((prompt_kind_next, _, _, _)), _) => {
                if let Some(ref mut blk) = extracted_after.blocking {
                    blk.parent_answerable = false;
                }
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, prompt_now);
                (None, Some(prompt_kind_next.as_str().to_string()))
            }
            (None, Some(reason)) => {
                if let Some(ref mut blk) = extracted_after.blocking {
                    blk.requires_human = true;
                    blk.parent_answerable = false;
                }
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, prompt_now);
                (None, Some(reason))
            }
            (None, None) => {
                if let Some(ref mut blk) = extracted_after.blocking {
                    blk.requires_human = true;
                    blk.parent_answerable = false;
                }
                state
                    .prompts
                    .observe_unblocked(&target.inst.instance_id, prompt_now);
                (
                    None,
                    Some("host_blocked_without_recognized_dialog".to_string()),
                )
            }
        };

        let parent_can_answer_after = is_subagent
            && turn_allows_next_prompt
            && turn_origin_after.as_deref() != Some("management")
            && issued_next.is_some();

        let blk = extracted_after.blocking.map(|b| {
            let mgmt_can_answer = !b.requires_human && issued_next.is_some();
            let (pid, pgen, actions, text_input, exp) = if mgmt_can_answer {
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
                parent_answerable: parent_can_answer_after,
                management_answerable: Some(mgmt_can_answer),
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
            .observe_unblocked(&target.inst.instance_id, prompt_now);
        let summary_text = match latest_turn {
            Some(t) => format!(
                "unblocked: target resumed ({}) on turn {t}.",
                agent_after.status
            ),
            None => format!("unblocked: target resumed ({}).", agent_after.status),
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
            .observe_unblocked(&target.inst.instance_id, prompt_now);
        let err = PatmatError::new(
            ErrorCode::OperationUnknown,
            "keys were sent, but post-answer screen/status could not confirm unblocked or blocked state; inspect target before retrying.",
        )
        .with_stage("answer_dialog")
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

    // 11. For sub-agents, synchronize compact monotonic progress under our ALREADY-HELD lock
    //     (strictly allowlisted progress label ONLY; zero screen text).
    let waiting_on_override = (blocking_after.as_ref().is_some_and(|b| b.requires_human)
        || status == AnswerStatus::Unknown
        || (turn_origin_after.as_deref() == Some("management") && blocking_after.is_some()))
    .then_some(WaitingOn::User);

    let progress = if is_subagent {
        sync_subagent_progress_under_lock(
            state,
            adapter,
            &target.disc.session,
            &target.inst.instance_id,
            &agent_after.pane_id,
            &agent_after.status,
            Some(screen_after.prompt_kind),
            waiting_on_override,
            Some(&agent_after.raw),
            readback_now,
        )
    } else {
        None
    };

    let waiting_on = progress.as_ref().map_or_else(
        || {
            waiting_on_override.unwrap_or_else(|| {
                if is_subagent {
                    derive_waiting_on(
                        &agent_after.status,
                        latest_turn_state,
                        Some(screen_after.prompt_kind),
                    )
                } else if blocking_after.is_some() || agent_after.status == "blocked" {
                    WaitingOn::User
                } else if agent_after.status == "working" {
                    WaitingOn::Child
                } else {
                    WaitingOn::None
                }
            })
        },
        |p| p.waiting_on,
    );

    // 12. Persist strictly allowlisted scalar/enum `PersistedManageAnswerOutcome` (ZERO choice/screen).
    let persisted = PersistedManageAnswerOutcome {
        operation_id: op_id.clone(),
        host: host_kind,
        session_id: target.disc.session_id.clone(),
        instance_id: target.inst.instance_id.clone(),
        agent_role: target.agent_role().to_string(),
        parent_instance_id: target.parent_instance_id.clone(),
        pane_id: agent_after.pane_id.clone(),
        turn: latest_turn,
        host_seq: host_seq_after,
        ask_id: latest_ask_id.clone(),
        prompt_kind: consumed.prompt_kind,
        prompt_generation: consumed.prompt_generation,
        status,
        retry_safe: false,
        host_status_after: agent_after.status.clone(),
        prompt_kind_after: blocking_after.as_ref().map(|b| b.kind),
    };
    finish_manage_answer_outcome(state, &op_id, &persisted, readback_now);

    let agent_role = target.agent_role().to_string();
    let res = AnswerDialogResult {
        operation_id: op_id,
        host: host_kind,
        session: target.session_summary(),
        session_id: target.disc.session_id,
        instance_id: target.inst.instance_id,
        agent_role,
        parent_instance_id: target.parent_instance_id,
        pane_id: agent_after.pane_id,
        full_name,
        address,
        kind: agent_after.kind,
        turn: latest_turn,
        host_seq: host_seq_after,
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
