//! Unified CLI automatic final-output observer and transcript binding for Codex (`codex`),
//! Antigravity CLI (`agy`), and Claude Code (`claude`) (Phase 3 Issues #43, #44; ADR 0007).
//!
//! Responsibilities:
//! - Capture baseline transcript file & byte offset right before delivering an `auto_result`
//!   work item (`management_send`, `parent_spawn_prompt`, `parent_child_ask`).
//! - Match CLI transcripts strictly by verified instance session/conversation ID (or unique
//!   unverified candidate excluding all other live instances, nested subagents, and ambiguous
//!   same-directory peers), unique `input_marker`, turn boundaries, and baseline byte offset.
//! - Never guess adjacent sessions, never leak stale earlier-turn text, never fabricate answers on
//!   idle or `no_output`, and keep the explicit `patmat reply` path open whenever unmatchable.
//! - Commit matched auto-results atomically via `Store::commit_auto_result` (reconciling BOTH
//!   arrival orders with explicit `reply`), wake waiters & per-target queue workers, and notify
//!   original agent initiators unless suppressed by an active initiator wait/pull.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use patmat_core::agy_transcript::{
    AgyCandidateFile, AgyConversationMeta, AgyMatchOutcome, filter_unverified_agy_candidates,
    match_agy_turn_from_bytes, parse_agy_history_workspaces,
};
use patmat_core::claude_transcript::{
    ClaudeCandidateFile, ClaudeMatchOutcome, ClaudeSessionSelection,
    filter_unverified_claude_candidates, match_claude_turn_from_bytes, parse_claude_session_meta,
    select_verified_claude_session,
};
use patmat_core::codex_transcript::{
    CodexCandidateFile, CodexMatchOutcome, CodexSessionSelection,
    filter_unverified_codex_candidates, match_codex_turn_from_bytes, parse_codex_session_meta,
    select_verified_codex_session,
};
use patmat_core::dsh_transcript::{DshMatchOutcome, match_dsh_acp_turn_from_bytes};
use patmat_core::envelope::{format_sender_desc, render_auto_result_notification_envelope};
use patmat_core::error::PatmatError;
use patmat_core::evidence::ManagedTurnState;
use patmat_core::grok_transcript::{
    GrokCandidateFile, GrokMatchOutcome, GrokSessionSelection, decode_grok_encoded_cwd,
    filter_unverified_grok_candidates, match_grok_turn_from_bytes, parse_grok_summary_meta,
    select_verified_grok_session,
};
use patmat_core::identity::Incarnation;
use patmat_core::results::{
    AutoResultKind, ResultMode, extract_transcript_session_id,
    extract_transcript_session_id_from_stored, is_plausible_session_id,
    supports_auto_result_kind as core_supports_auto_result_kind,
};
use patmat_host::WorkspaceSession;
use patmat_host::process::HostExecEnv;
use patmat_store::{
    AutoResultCommitOutcome, NotificationJobCasKey, NotificationKind, PersistedAskRecord,
    read_agy_conversation_summaries_ro,
};
use serde_json::Value;

use crate::daemon::notifications::{self, NotificationOutcome};
use crate::daemon::state::DaemonState;
use crate::sys::now_utc_ms;

const MAX_SCAN_DEPTH: usize = 4;
const MAX_SCAN_FILES: usize = 2048;
const HEADER_PROBE_BYTES: usize = 32 * 1024;
const MAX_TRANSCRIPT_READ_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HISTORY_READ_BYTES: u64 = 16 * 1024 * 1024;
const EXPLICIT_DISCREPANCY_LOOKBACK_MS: i64 = 5 * 60 * 1000;
const OBSERVER_SLEEP_TEST_MS: u64 = 80;
const OBSERVER_SLEEP_PROD_MS: u64 = 400;
const INITIATOR_SUPPRESSION_WAIT_MS: u64 = 250;

/// True when `target_kind` supports automatic transcript final-output collection (`codex`, `agy`, `claude`).
pub fn supports_auto_result_kind(target_kind: &str) -> bool {
    core_supports_auto_result_kind(target_kind)
}

/// Resolve the Codex CLI sessions directory (`$CODEX_HOME/sessions` or `$HOME/.codex/sessions`).
pub fn codex_sessions_dir(exec_env: &HostExecEnv) -> Option<PathBuf> {
    if let Some(codex_home) = std::env::var_os("CODEX_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(codex_home).join("sessions"));
    }
    if let Some(home) = exec_env.home.as_deref().filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(home).join(".codex").join("sessions"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".codex").join("sessions"))
}

/// Resolve the Antigravity CLI (`agy`) app data directory
/// (`$ANTIGRAVITY_CLI_DATA_DIR`, `$AGY_APP_DATA_DIR`, or `$HOME/.gemini/antigravity-cli`).
pub fn agy_app_data_dir(exec_env: &HostExecEnv) -> Option<PathBuf> {
    for var in ["ANTIGRAVITY_CLI_DATA_DIR", "AGY_APP_DATA_DIR"] {
        if let Some(dir) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(dir));
        }
    }
    if let Some(home) = exec_env.home.as_deref().filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(home).join(".gemini").join("antigravity-cli"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".gemini").join("antigravity-cli"))
}

/// Resolve the Claude Code (`claude`) projects directory
/// (`$CLAUDE_CONFIG_DIR/projects` or `$HOME/.claude/projects`).
pub fn claude_projects_dir(exec_env: &HostExecEnv) -> Option<PathBuf> {
    if let Some(cfg_dir) = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(cfg_dir).join("projects"));
    }
    if let Some(home) = exec_env.home.as_deref().filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(home).join(".claude").join("projects"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".claude").join("projects"))
}

/// Resolve the Grok Build (`grok`) sessions directory
/// (`$GROK_HOME/sessions` or `$HOME/.grok/sessions`).
pub fn grok_sessions_dir(exec_env: &HostExecEnv) -> Option<PathBuf> {
    if let Some(grok_home) = std::env::var_os("GROK_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(grok_home).join("sessions"));
    }
    if let Some(home) = exec_env.home.as_deref().filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(home).join(".grok").join("sessions"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".grok").join("sessions"))
}

/// Extract a verified CLI session/conversation ID from either an [`Incarnation`] or raw host JSON
/// metadata for `codex`, `agy`, `claude`, `grok`, or `dsh`.
pub fn extract_transcript_session_id_from_target(
    target_kind: &str,
    target_incarnation: Option<&Incarnation>,
    target_raw: Option<&Value>,
) -> Option<String> {
    if !supports_auto_result_kind(target_kind) {
        return None;
    }
    if let Some(sid) =
        target_incarnation.and_then(|inc| extract_transcript_session_id(target_kind, inc))
    {
        return Some(sid);
    }
    if let Some(raw) = target_raw {
        if target_kind == "dsh" {
            if let Some(val) = raw
                .get("acp_session_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| is_plausible_session_id(s))
            {
                return Some(val.to_string());
            }
            return None;
        }
        if let Some(val) = raw
            .get("agent_session")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Some(sid) =
                extract_transcript_session_id_from_stored(target_kind, "host_session", val)
            {
                return Some(sid);
            }
        }
        if target_kind == "agy" {
            if let Some(val) = raw
                .get("conversation_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                if let Some(sid) =
                    extract_transcript_session_id_from_stored("agy", "conversation_id", val)
                {
                    return Some(sid);
                }
            }
        }
        if let Some(val) = raw
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Some(sid) =
                extract_transcript_session_id_from_stored(target_kind, "session_id", val)
            {
                return Some(sid);
            }
        }
    }
    None
}

/// Capture `(session_id, transcript_path, baseline_offset)` immediately before delivering a task
/// to any auto-result CLI (`codex`, `agy`, `claude`, `grok`, `dsh`) so stale output from earlier
/// turns is strictly excluded (#43/#44/#45 AC1).
pub fn capture_transcript_baseline_for_instance(
    state: &DaemonState,
    target_instance_id: Option<&str>,
    target_kind: &str,
    target_incarnation: Option<&Incarnation>,
    target_raw: Option<&Value>,
) -> (Option<String>, Option<String>, Option<i64>) {
    if target_kind == "dsh" {
        let sid = extract_transcript_session_id_from_target("dsh", target_incarnation, target_raw);
        if let Some(inst_id) = target_instance_id {
            if let Some((live_sid, offset)) = state
                .dsh
                .current_turn_events_offset_for_instance(inst_id, sid.as_deref())
            {
                return (
                    Some(live_sid),
                    None,
                    Some(i64::try_from(offset).unwrap_or(0)),
                );
            }
        }
        return (sid, None, Some(0));
    }
    capture_transcript_baseline(&state.exec_env, target_kind, target_incarnation, target_raw)
}

/// Capture `(session_id, transcript_path, baseline_offset)` immediately before delivering a task
/// to a filesystem-backed auto-result CLI (`codex`, `agy`, `claude`, `grok`) so stale output from
/// earlier turns is strictly excluded (#43/#44/#45 AC1).
pub fn capture_transcript_baseline(
    exec_env: &HostExecEnv,
    target_kind: &str,
    target_incarnation: Option<&Incarnation>,
    target_raw: Option<&Value>,
) -> (Option<String>, Option<String>, Option<i64>) {
    if !supports_auto_result_kind(target_kind) {
        return (None, None, None);
    }
    let sid =
        extract_transcript_session_id_from_target(target_kind, target_incarnation, target_raw);
    let Some(ref expected_sid) = sid else {
        return (None, None, Some(0));
    };

    match target_kind {
        "codex" => {
            let Some(sessions_dir) = codex_sessions_dir(exec_env) else {
                return (sid, None, Some(0));
            };
            if !sessions_dir.is_dir() {
                return (sid, None, Some(0));
            }
            let candidates = scan_codex_rollout_files(&sessions_dir);
            match select_verified_codex_session(&candidates, Some(expected_sid.as_str())) {
                CodexSessionSelection::Matched(cand) => (
                    sid,
                    Some(cand.path),
                    Some(i64::try_from(cand.file_len).unwrap_or(0)),
                ),
                _ => (sid, None, Some(0)),
            }
        }
        "agy" => {
            let Some(data_dir) = agy_app_data_dir(exec_env) else {
                return (sid, None, Some(0));
            };
            match resolve_agy_conversation_transcript(&data_dir, expected_sid) {
                Some((path, file_len, _is_full)) => (
                    sid,
                    Some(path.to_string_lossy().into_owned()),
                    Some(i64::try_from(file_len).unwrap_or(0)),
                ),
                None => (sid, None, Some(0)),
            }
        }
        "claude" => {
            let Some(projects_dir) = claude_projects_dir(exec_env) else {
                return (sid, None, Some(0));
            };
            if !projects_dir.is_dir() {
                return (sid, None, Some(0));
            }
            let candidates = scan_claude_project_files(&projects_dir);
            match select_verified_claude_session(&candidates, Some(expected_sid.as_str())) {
                ClaudeSessionSelection::Matched(cand) => (
                    sid,
                    Some(cand.path),
                    Some(i64::try_from(cand.file_len).unwrap_or(0)),
                ),
                _ => (sid, None, Some(0)),
            }
        }
        "grok" => {
            let Some(sessions_dir) = grok_sessions_dir(exec_env) else {
                return (sid, None, Some(0));
            };
            if !sessions_dir.is_dir() {
                return (sid, None, Some(0));
            }
            let candidates = scan_grok_session_files(&sessions_dir);
            match select_verified_grok_session(&candidates, Some(expected_sid.as_str())) {
                GrokSessionSelection::Matched(cand) => (
                    sid,
                    Some(cand.chat_history_path),
                    Some(i64::try_from(cand.file_len).unwrap_or(0)),
                ),
                _ => (sid, None, Some(0)),
            }
        }
        "dsh" => (sid, None, Some(0)),
        _ => (None, None, None),
    }
}

/// Spawn the background automatic-result observer thread tied to `state.is_stopping()`.
///
/// Acquires `state.try_enter_mutation()` strictly per candidate observation + commit inside
/// [`observe_open_auto_results_sweep_inner`] and NEVER holds a mutation guard across loop sleeps
/// (`state.wait_stop_timeout`, FIX-15).
pub fn start_auto_result_observer(state: Arc<DaemonState>) {
    let _ = thread::Builder::new()
        .name("auto-result-obs".into())
        .spawn(move || {
            let sleep_dur = Duration::from_millis(if state.paths.test_mode {
                OBSERVER_SLEEP_TEST_MS
            } else {
                OBSERVER_SLEEP_PROD_MS
            });
            while !state.is_stopping() {
                observe_open_auto_results_sweep_inner(&state, true);
                if state.wait_stop_timeout(sleep_dur) {
                    break;
                }
            }
        });
}

/// Sweep all open (and recently explicit-replied) `auto_result` tasks across all supported CLIs.
pub fn observe_open_auto_results_sweep(state: &Arc<DaemonState>) {
    observe_open_auto_results_sweep_inner(state, false);
}

fn observe_open_auto_results_sweep_inner(
    state: &Arc<DaemonState>,
    #[allow(unused_variables)] is_background_observer: bool,
) {
    if state.is_stopping() {
        return;
    }
    let now = now_utc_ms();
    let cutoff = now.saturating_sub(EXPLICIT_DISCREPANCY_LOOKBACK_MS);
    let candidates = {
        let store = state.store();
        match store.list_open_auto_result_candidates(cutoff) {
            Ok(list) => list,
            Err(_) => return,
        }
    };
    for cand in candidates {
        let Ok(_mutation) = state.try_enter_mutation() else {
            break;
        };
        #[cfg(feature = "test-support")]
        if is_background_observer {
            crate::daemon::state::test_wait_background_barrier(state, "auto_result", &cand.ask_id);
        }
        let _ = observe_auto_result_for_ask_opts_guarded(state, &cand.ask_id, false, false);
    }
}

/// Observe CLI transcripts for a single `ask_id` on demand.
pub fn observe_auto_result_for_ask(
    state: &Arc<DaemonState>,
    ask_id: &str,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    observe_auto_result_for_ask_opts(state, ask_id, false, false)
}

/// Observe CLI transcripts for a single `ask_id` on demand, knowing whether the calling IPC thread
/// itself belongs to the original agent initiator (so an immediate pull or active wait suppresses
/// an unstarted success notification atomically without waiting on itself).
pub fn observe_auto_result_for_ask_for_caller(
    state: &Arc<DaemonState>,
    ask_id: &str,
    caller_is_original_initiator: bool,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    observe_auto_result_for_ask_opts(state, ask_id, false, caller_is_original_initiator)
}

/// Observe CLI transcripts for `ask_id`, optionally marking `unmatched` if the host already
/// indicated the turn ended (`turn_ended_hint == true`) without a matchable transcript entry.
#[allow(dead_code)]
pub fn observe_auto_result_for_ask_with_hint(
    state: &Arc<DaemonState>,
    ask_id: &str,
    turn_ended_hint: bool,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    observe_auto_result_for_ask_opts(state, ask_id, turn_ended_hint, false)
}

struct UnifiedEvidence {
    session_id: String,
    turn_id: Option<String>,
    baseline_offset: u64,
    matched_user_offset: u64,
    end_offset: u64,
    duration_ms: Option<i64>,
    match_kind: String,
    source: String,
}

enum UnifiedOutcome {
    Matched {
        kind: AutoResultKind,
        body: Option<String>,
        evidence: UnifiedEvidence,
        matched_path: Option<String>,
    },
    InProgress,
    NotFoundYet,
    Unmatched {
        #[allow(dead_code)]
        reason: &'static str,
    },
}

/// Observe CLI transcripts for `ask_id` with full caller & turn-ended hints, guarded by
/// `state.try_enter_mutation()` so stopping rejects new auto-result mutations and drains admitted
/// ones cleanly (FIX-15).
pub fn observe_auto_result_for_ask_opts(
    state: &Arc<DaemonState>,
    ask_id: &str,
    turn_ended_hint: bool,
    caller_is_original_initiator: bool,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    let _mutation = state.try_enter_mutation()?;
    observe_auto_result_for_ask_opts_guarded(
        state,
        ask_id,
        turn_ended_hint,
        caller_is_original_initiator,
    )
}

fn observe_auto_result_for_ask_opts_guarded(
    state: &Arc<DaemonState>,
    ask_id: &str,
    turn_ended_hint: bool,
    caller_is_original_initiator: bool,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    let (ask, meta, target_inst, target_sess) = {
        let store = state.store();
        let Some(ask) = store.get_ask_record(ask_id)? else {
            return Ok(None);
        };
        let Some(meta) = ask.task_meta.clone() else {
            return Ok(None);
        };
        let inst = store.get_instance(&ask.to_instance_id)?;
        let sess = store.get_session(&ask.to_session_id)?;
        (ask, meta, inst, sess)
    };

    if meta.result_mode != ResultMode::AutoResult || meta.auto_result_saved_at.is_some() {
        return Ok(None);
    }
    if matches!(ask.delivery.as_str(), "failed" | "queued" | "sending") {
        return Ok(None);
    }
    if ask.reply.is_none() && ask.turn_state == Some(ManagedTurnState::Closed) {
        return Ok(None);
    }

    let target_kind = meta
        .target_kind
        .as_deref()
        .or_else(|| target_inst.as_ref().map(|i| i.kind.as_str()))
        .unwrap_or("");
    if !supports_auto_result_kind(target_kind) {
        return Ok(None);
    }

    let input_marker = meta
        .input_marker
        .clone()
        .unwrap_or_else(|| match meta.task_kind {
            patmat_core::results::TaskKind::ManagementSend => {
                format!("[pat&mat send {}]", ask.id)
            }
            _ => format!("[pat&mat ask {}]", ask.id),
        });
    let baseline_offset = meta
        .transcript_baseline_offset
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    let expected_sid = meta.codex_session_id.clone().or_else(|| {
        target_inst.as_ref().and_then(|inst| {
            extract_transcript_session_id_from_stored(
                target_kind,
                &inst.incarnation_kind,
                &inst.incarnation_value,
            )
        })
    });

    let unified = match target_kind {
        "codex" => observe_codex_transcript(
            state,
            &ask,
            &meta,
            target_sess.as_ref(),
            expected_sid.as_deref(),
            &input_marker,
            baseline_offset,
        ),
        "agy" => observe_agy_transcript(
            state,
            &ask,
            &meta,
            target_sess.as_ref(),
            expected_sid.as_deref(),
            &input_marker,
            baseline_offset,
        ),
        "claude" => observe_claude_transcript(
            state,
            &ask,
            &meta,
            target_sess.as_ref(),
            expected_sid.as_deref(),
            &input_marker,
            baseline_offset,
        ),
        "grok" => observe_grok_transcript(
            state,
            &ask,
            &meta,
            target_sess.as_ref(),
            expected_sid.as_deref(),
            &input_marker,
            baseline_offset,
        ),
        "dsh" => observe_dsh_transcript(
            state,
            &ask,
            &meta,
            expected_sid.as_deref(),
            &input_marker,
            baseline_offset,
        ),
        _ => return Ok(None),
    };

    match unified {
        UnifiedOutcome::InProgress => Ok(None),
        UnifiedOutcome::NotFoundYet => {
            if turn_ended_hint {
                maybe_mark_unmatched(state, &ask, true)
            } else {
                Ok(None)
            }
        }
        UnifiedOutcome::Unmatched { .. } => {
            // Definitive mismatch/ambiguity/truncation/duplicate-trailing/format-drift: mark
            // `result_availability = 'unmatched'` immediately (while keeping explicit `patmat reply`
            // fully open and never fabricating an answer!).
            maybe_mark_unmatched(state, &ask, true)
        }
        UnifiedOutcome::Matched {
            kind,
            body,
            evidence,
            matched_path,
        } => {
            let evidence_json = serde_json::json!({
                "source": evidence.source,
                "session_id": evidence.session_id,
                "turn_id": evidence.turn_id,
                "baseline_offset": evidence.baseline_offset,
                "matched_user_offset": evidence.matched_user_offset,
                "end_offset": evidence.end_offset,
                "duration_ms": evidence.duration_ms,
                "match_kind": evidence.match_kind,
                "outcome": kind.as_str(),
            })
            .to_string();

            let commit_now = now_utc_ms();
            let target_lock = state.instance_locks.lock_for(&ask.to_instance_id);
            let target_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());

            let outcome = {
                let mut store = state.store();
                let _ = store.update_task_transcript_binding(
                    ask_id,
                    Some(&evidence.session_id),
                    None,
                    matched_path.as_deref(),
                    Some(i64::try_from(evidence.baseline_offset).unwrap_or(0)),
                    commit_now,
                );
                store.commit_auto_result(
                    ask_id,
                    kind,
                    body.as_deref(),
                    &evidence_json,
                    commit_now,
                )?
            };

            match outcome {
                AutoResultCommitOutcome::CommittedNew {
                    record,
                    closed_turn,
                    notify_agent,
                } => {
                    let record = *record;
                    if closed_turn.is_some() {
                        state
                            .prompts
                            .observe_unblocked(&ask.to_instance_id, commit_now);
                        if let Some(ref sess) = target_sess {
                            let ws = WorkspaceSession {
                                host: sess.host,
                                session_name: sess.session_name.clone(),
                                endpoint: sess.endpoint.clone(),
                                host_generation: sess.host_generation.clone(),
                            };
                            let adapter = state.adapter(sess.host);
                            let _ =
                                crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                                    state,
                                    adapter,
                                    &ws,
                                    &ask.to_instance_id,
                                    &ask.to_pane_id,
                                    "idle",
                                    None,
                                    None,
                                    None,
                                    commit_now,
                                );
                        }
                    }
                    drop(target_guard);

                    state.waiters.notify_ask(ask_id);
                    if closed_turn.is_some() || ask.delivery == "unknown" {
                        state.queue.nudge_target(&ask.to_instance_id);
                    }

                    if notify_agent {
                        let rev_seq = record
                            .result_revisions
                            .last()
                            .map(|r| r.revision_seq)
                            .unwrap_or(0);
                        // If the original agent initiator's own `get_result` call triggered this
                        // match for a positive `FinalAnswer`, suppress the unstarted success
                        // notification right here so it never stalls waiting on itself or sends a
                        // duplicate push (#43/#44 AC2; FIX-10.6 generation-scoped suppression).
                        // Clarifications/failures/interruptions still notify!
                        if caller_is_original_initiator && kind == AutoResultKind::FinalAnswer {
                            {
                                let mut store = state.store();
                                let _ = store.suppress_pending_success_notification_for_revision(
                                    ask_id, true, rev_seq, commit_now,
                                );
                            }
                            state.waiters.notify_suppression_done(ask_id);
                            let store = state.store();
                            return store.get_ask_record(ask_id);
                        }
                        if kind == AutoResultKind::FinalAnswer
                            && state.waiters.has_initiator_waiter(ask_id)
                        {
                            state.waiters.wait_for_initiator_suppression(
                                ask_id,
                                Duration::from_millis(INITIATOR_SUPPRESSION_WAIT_MS),
                            );
                        }
                        let notif_kind = match kind {
                            AutoResultKind::FinalAnswer => NotificationKind::Success,
                            AutoResultKind::Refused => NotificationKind::Refusal,
                            AutoResultKind::Clarification
                            | AutoResultKind::Failed
                            | AutoResultKind::Interrupted => NotificationKind::Failure,
                            AutoResultKind::NoOutput => NotificationKind::Failure,
                        };
                        let cas_key = NotificationJobCasKey::new(&record.id, notif_kind, rev_seq);
                        let sender_addr = meta
                            .target_name
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .unwrap_or(&record.to_pane_id);
                        let from_desc = format_sender_desc(
                            target_kind,
                            meta.target_cwd.as_deref(),
                            state.exec_env.home.as_deref(),
                            &record.to_pane_id,
                        );
                        let outcome_label = match kind {
                            AutoResultKind::FinalAnswer => "answered",
                            AutoResultKind::Clarification => "clarification",
                            AutoResultKind::NoOutput => "no_output",
                            AutoResultKind::Failed => "failed",
                            AutoResultKind::Refused => "refused",
                            AutoResultKind::Interrupted => "interrupted",
                        };
                        let notif_body = body.as_deref().unwrap_or(match kind {
                            AutoResultKind::Failed => "Task failed without final answer text.",
                            AutoResultKind::Refused => "Agent refused the task.",
                            AutoResultKind::Interrupted => "Task turn was interrupted.",
                            AutoResultKind::Clarification => {
                                "Agent requested clarification before completing the task."
                            }
                            _ => "",
                        });
                        match from_desc.and_then(|desc| {
                            render_auto_result_notification_envelope(
                                &record.id,
                                sender_addr,
                                &desc,
                                &record.subject,
                                outcome_label,
                                notif_body,
                            )
                        }) {
                            Ok(rendered) => {
                                let _outcome: NotificationOutcome =
                                    notifications::attempt_deliver_notification_job(
                                        state,
                                        &cas_key,
                                        Some(rendered),
                                    );
                            }
                            Err(e) => {
                                let mut store = state.store();
                                let _ = store.skip_pending_notification_job(
                                    &cas_key,
                                    e.code.as_str(),
                                    now_utc_ms(),
                                );
                            }
                        }
                        let store = state.store();
                        return store.get_ask_record(ask_id);
                    }

                    Ok(Some(record))
                }
                AutoResultCommitOutcome::RecordedAfterExplicit { record, .. } => {
                    drop(target_guard);
                    state.waiters.notify_ask(ask_id);
                    Ok(Some(*record))
                }
                AutoResultCommitOutcome::AlreadyRecorded
                | AutoResultCommitOutcome::SkippedIneligible => {
                    drop(target_guard);
                    Ok(None)
                }
            }
        }
    }
}

fn observe_codex_transcript(
    state: &DaemonState,
    ask: &PersistedAskRecord,
    meta: &patmat_store::TaskResultMetaRecord,
    target_sess: Option<&patmat_store::SessionRecord>,
    expected_sid: Option<&str>,
    input_marker: &str,
    baseline_offset: u64,
) -> UnifiedOutcome {
    let Some(sessions_dir) = codex_sessions_dir(&state.exec_env) else {
        return UnifiedOutcome::NotFoundYet;
    };

    let (match_outcome, matched_path): (CodexMatchOutcome, Option<String>) = if let Some(sid) =
        expected_sid
    {
        let peers = {
            let store = state.store();
            match store.inspect_other_live_transcript_peers(
                "codex",
                &ask.to_instance_id,
                Some(sid),
                meta.target_cwd.as_deref(),
            ) {
                Ok(p) => p,
                Err(_) => {
                    return UnifiedOutcome::Unmatched {
                        reason: "codex_peer_inspection_failed",
                    };
                }
            }
        };
        if peers.duplicate_session_id_conflict {
            return UnifiedOutcome::Unmatched {
                reason: "duplicate_session_id",
            };
        }
        let bound_file = meta
            .transcript_path
            .as_deref()
            .and_then(|p| read_verified_codex_candidate_file(Path::new(p), sid));
        let selected = match bound_file {
            Some(cand) => CodexSessionSelection::Matched(cand),
            None if sessions_dir.is_dir() => {
                let candidates = scan_codex_rollout_files(&sessions_dir);
                select_verified_codex_session(&candidates, Some(sid))
            }
            None => CodexSessionSelection::NotFound,
        };
        match selected {
            CodexSessionSelection::Matched(cand) => {
                let Some(bytes) = read_regular_file_bounded(Path::new(&cand.path)) else {
                    return UnifiedOutcome::InProgress;
                };
                let outcome =
                    match_codex_turn_from_bytes(&bytes, Some(sid), input_marker, baseline_offset);
                (outcome, Some(cand.path))
            }
            CodexSessionSelection::NotFound => (CodexMatchOutcome::NotFoundYet, None),
            CodexSessionSelection::Unmatched { reason } => {
                (CodexMatchOutcome::Unmatched { reason }, None)
            }
        }
    } else if sessions_dir.is_dir() {
        let mut peers = {
            let store = state.store();
            match store.inspect_other_live_transcript_peers(
                "codex",
                &ask.to_instance_id,
                None,
                meta.target_cwd.as_deref(),
            ) {
                Ok(p) => p,
                Err(_) => {
                    return UnifiedOutcome::Unmatched {
                        reason: "codex_peer_inspection_failed",
                    };
                }
            }
        };
        if peers.unverified_ambiguous_count > 0 {
            return UnifiedOutcome::Unmatched {
                reason: "ambiguous_same_cwd_unverified_codex_instances",
            };
        }
        let excluded_refs: Vec<&str> = peers
            .verified_session_ids
            .iter()
            .map(String::as_str)
            .collect();
        let candidates = scan_codex_rollout_files(&sessions_dir);
        let mut filtered = filter_unverified_codex_candidates(
            &candidates,
            meta.target_cwd.as_deref(),
            &excluded_refs,
            ask.created_at,
        );
        if !filtered.is_empty() {
            // Only consult the live host roster once an actual candidate transcript exists on disk
            // (detects unpersisted same-directory Codex peers without spawning host subprocesses on
            // idle observer sweeps).
            let prev_verified_len = peers.verified_session_ids.len();
            augment_peers_from_live_host(
                state,
                target_sess,
                &ask.to_pane_id,
                "codex",
                None,
                meta.target_cwd.as_deref(),
                &mut peers,
            );
            if peers.unverified_ambiguous_count > 0 {
                return UnifiedOutcome::Unmatched {
                    reason: "ambiguous_same_cwd_unverified_codex_instances",
                };
            }
            if peers.verified_session_ids.len() != prev_verified_len {
                let updated_excluded: Vec<&str> = peers
                    .verified_session_ids
                    .iter()
                    .map(String::as_str)
                    .collect();
                filtered = filter_unverified_codex_candidates(
                    &candidates,
                    meta.target_cwd.as_deref(),
                    &updated_excluded,
                    ask.created_at,
                );
            }
        }
        let mut matched_entries = Vec::new();
        let mut any_in_progress = false;
        for cand in filtered {
            let Some(bytes) = read_regular_file_bounded(Path::new(&cand.path)) else {
                continue;
            };
            match match_codex_turn_from_bytes(&bytes, None, input_marker, baseline_offset) {
                CodexMatchOutcome::Matched {
                    kind,
                    body,
                    evidence,
                } => matched_entries.push((kind, body, evidence, cand.path.clone())),
                CodexMatchOutcome::InProgress { .. } => any_in_progress = true,
                CodexMatchOutcome::NotFoundYet | CodexMatchOutcome::Unmatched { .. } => {}
            }
        }
        if matched_entries.len() == 1 && !any_in_progress {
            let (kind, body, evidence, path) = matched_entries.remove(0);
            (
                CodexMatchOutcome::Matched {
                    kind,
                    body,
                    evidence,
                },
                Some(path),
            )
        } else if matched_entries.len() > 1 || (matched_entries.len() == 1 && any_in_progress) {
            (
                CodexMatchOutcome::Unmatched {
                    reason: "ambiguous_unverified_codex_candidates",
                },
                None,
            )
        } else if any_in_progress {
            (
                CodexMatchOutcome::InProgress {
                    turn_id: None,
                    matched_user_offset: baseline_offset,
                },
                None,
            )
        } else {
            (CodexMatchOutcome::NotFoundYet, None)
        }
    } else {
        (CodexMatchOutcome::NotFoundYet, None)
    };

    match match_outcome {
        CodexMatchOutcome::InProgress { .. } => UnifiedOutcome::InProgress,
        CodexMatchOutcome::NotFoundYet => UnifiedOutcome::NotFoundYet,
        CodexMatchOutcome::Unmatched { reason } => UnifiedOutcome::Unmatched { reason },
        CodexMatchOutcome::Matched {
            kind,
            body,
            evidence,
        } => UnifiedOutcome::Matched {
            kind,
            body,
            evidence: UnifiedEvidence {
                session_id: evidence.session_id,
                turn_id: evidence.turn_id,
                baseline_offset: evidence.baseline_offset,
                matched_user_offset: evidence.matched_user_offset,
                end_offset: evidence.end_offset,
                duration_ms: evidence.duration_ms,
                match_kind: evidence.match_kind,
                source: evidence.source,
            },
            matched_path,
        },
    }
}

fn augment_peers_from_live_host(
    state: &DaemonState,
    target_sess: Option<&patmat_store::SessionRecord>,
    target_pane_id: &str,
    target_kind: &str,
    expected_sid: Option<&str>,
    target_cwd: Option<&str>,
    peers: &mut patmat_store::LiveTranscriptPeerInfo,
) {
    let Some(sess) = target_sess else {
        return;
    };
    let ws = WorkspaceSession {
        host: sess.host,
        session_name: sess.session_name.clone(),
        endpoint: sess.endpoint.clone(),
        host_generation: sess.host_generation.clone(),
    };
    let adapter = state.adapter(sess.host);
    let Ok(agents) = adapter.roster(&ws, now_utc_ms()) else {
        return;
    };
    let want_cwd = target_cwd
        .map(patmat_core::results::normalize_cwd_for_match)
        .filter(|s| !s.is_empty());
    for agent in agents {
        if agent.pane_id == target_pane_id || agent.kind != target_kind {
            continue;
        }
        let sid = extract_transcript_session_id_from_target(
            target_kind,
            agent.incarnation.as_ref(),
            Some(&agent.raw),
        );
        if let Some(sid) = sid {
            if expected_sid == Some(sid.as_str()) {
                peers.duplicate_session_id_conflict = true;
            }
            if !peers.verified_session_ids.contains(&sid) {
                peers.verified_session_ids.push(sid);
            }
        } else {
            let peer_cwd = agent
                .raw
                .get("cwd")
                .and_then(Value::as_str)
                .map(patmat_core::results::normalize_cwd_for_match)
                .filter(|s| !s.is_empty());
            let same_or_unknown_cwd = match (want_cwd.as_deref(), peer_cwd.as_deref()) {
                (Some(w), Some(p)) => w == p,
                _ => true,
            };
            if same_or_unknown_cwd {
                peers.unverified_ambiguous_count += 1;
            }
        }
    }
}

fn observe_agy_transcript(
    state: &DaemonState,
    ask: &PersistedAskRecord,
    meta: &patmat_store::TaskResultMetaRecord,
    target_sess: Option<&patmat_store::SessionRecord>,
    expected_sid: Option<&str>,
    input_marker: &str,
    baseline_offset: u64,
) -> UnifiedOutcome {
    let Some(data_dir) = agy_app_data_dir(&state.exec_env) else {
        return UnifiedOutcome::NotFoundYet;
    };
    let mut peers = {
        let store = state.store();
        match store.inspect_other_live_transcript_peers(
            "agy",
            &ask.to_instance_id,
            expected_sid,
            meta.target_cwd.as_deref(),
        ) {
            Ok(p) => p,
            Err(_) => {
                return UnifiedOutcome::Unmatched {
                    reason: "agy_peer_inspection_failed",
                };
            }
        }
    };

    let summaries = read_agy_conversation_summaries_ro(&data_dir.join("conversation_summaries.db"));

    let (match_outcome, matched_path): (AgyMatchOutcome, Option<String>) =
        if let Some(sid) = expected_sid {
            if peers.duplicate_session_id_conflict {
                return UnifiedOutcome::Unmatched {
                    reason: "duplicate_session_id",
                };
            }
            if !is_plausible_session_id(sid) {
                return UnifiedOutcome::Unmatched {
                    reason: "invalid_conversation_id",
                };
            }
            let conv_meta = summaries.get(sid);
            let resolved = meta
                .transcript_path
                .as_deref()
                .and_then(|p| verify_bound_agy_transcript_path(&data_dir, sid, Path::new(p)))
                .or_else(|| resolve_agy_conversation_transcript(&data_dir, sid));
            match resolved {
                Some((path, _len, is_full)) => {
                    let Some(bytes) = read_regular_file_bounded(&path) else {
                        return UnifiedOutcome::InProgress;
                    };
                    let sibling_full = if !is_full {
                        let sib = agy_logs_dir(&data_dir, sid).join("transcript_full.jsonl");
                        read_regular_file_bounded(&sib)
                    } else {
                        None
                    };
                    let outcome = match_agy_turn_from_bytes(
                        &bytes,
                        sibling_full.as_deref(),
                        sid,
                        is_full,
                        conv_meta.and_then(|m| m.run_status.as_deref()),
                        conv_meta.and_then(|m| m.not_fully_idle),
                        input_marker,
                        baseline_offset,
                    );
                    (outcome, Some(path.to_string_lossy().into_owned()))
                }
                None => (AgyMatchOutcome::NotFoundYet, None),
            }
        } else {
            // Unverified AGY instance (e.g. `hc` or pre-turn-1 `herdr` without conversation ID):
            // NEVER guess when another unverified live AGY instance shares the same/unknown cwd,
            // or when target cwd is unknown, or when multiple active unexcluded transcripts exist
            // in the same directory!
            if peers.unverified_ambiguous_count > 0 {
                return UnifiedOutcome::Unmatched {
                    reason: "same_cwd_multi_instance_ambiguous",
                };
            }
            if meta.target_cwd.is_none() {
                return UnifiedOutcome::Unmatched {
                    reason: "unverified_instance_without_cwd",
                };
            }
            let brain_dir = data_dir.join("brain");
            if !brain_dir.is_dir() {
                return UnifiedOutcome::NotFoundYet;
            }
            let history_map = read_agy_history_map(&data_dir.join("history.jsonl"));
            let candidates = scan_agy_brain_candidates(&brain_dir, &summaries, &history_map);
            let excluded_refs: Vec<&str> = peers
                .verified_session_ids
                .iter()
                .map(String::as_str)
                .collect();
            let filtered = filter_unverified_agy_candidates(
                &candidates,
                meta.target_cwd.as_deref(),
                &excluded_refs,
                ask.created_at,
            );
            if filtered.is_empty() {
                return UnifiedOutcome::NotFoundYet;
            }
            if filtered.len() > 1 {
                return UnifiedOutcome::Unmatched {
                    reason: "same_cwd_multi_instance_ambiguous",
                };
            }
            // Only consult the live host roster once an actual candidate transcript exists on disk
            // (avoids spawning host subprocesses on every idle observer sweep while still detecting
            // any unpersisted same-directory peer before attributing an unverified transcript!).
            augment_peers_from_live_host(
                state,
                target_sess,
                &ask.to_pane_id,
                "agy",
                expected_sid,
                meta.target_cwd.as_deref(),
                &mut peers,
            );
            if peers.unverified_ambiguous_count > 0 {
                return UnifiedOutcome::Unmatched {
                    reason: "same_cwd_multi_instance_ambiguous",
                };
            }
            let cand = filtered[0];
            if peers
                .verified_session_ids
                .iter()
                .any(|sid| sid == &cand.conversation_id)
            {
                return UnifiedOutcome::NotFoundYet;
            }
            let path = Path::new(&cand.transcript_path);
            let Some(bytes) = read_regular_file_bounded(path) else {
                return UnifiedOutcome::InProgress;
            };
            let sibling_full = if !cand.is_full_transcript {
                cand.full_transcript_path
                    .as_deref()
                    .and_then(|p| read_regular_file_bounded(Path::new(p)))
            } else {
                None
            };
            let outcome = match_agy_turn_from_bytes(
                &bytes,
                sibling_full.as_deref(),
                &cand.conversation_id,
                cand.is_full_transcript,
                cand.meta.run_status.as_deref(),
                cand.meta.not_fully_idle,
                input_marker,
                baseline_offset,
            );
            (outcome, Some(cand.transcript_path.clone()))
        };

    match match_outcome {
        AgyMatchOutcome::InProgress { .. } => UnifiedOutcome::InProgress,
        AgyMatchOutcome::NotFoundYet => UnifiedOutcome::NotFoundYet,
        AgyMatchOutcome::Unmatched { reason } => UnifiedOutcome::Unmatched { reason },
        AgyMatchOutcome::Matched {
            kind,
            body,
            evidence,
        } => UnifiedOutcome::Matched {
            kind,
            body,
            evidence: UnifiedEvidence {
                session_id: evidence.session_id,
                turn_id: evidence.turn_id,
                baseline_offset: evidence.baseline_offset,
                matched_user_offset: evidence.matched_user_offset,
                end_offset: evidence.end_offset,
                duration_ms: evidence.duration_ms,
                match_kind: evidence.match_kind,
                source: evidence.source,
            },
            matched_path,
        },
    }
}

fn observe_claude_transcript(
    state: &DaemonState,
    ask: &PersistedAskRecord,
    meta: &patmat_store::TaskResultMetaRecord,
    target_sess: Option<&patmat_store::SessionRecord>,
    expected_sid: Option<&str>,
    input_marker: &str,
    baseline_offset: u64,
) -> UnifiedOutcome {
    let Some(projects_dir) = claude_projects_dir(&state.exec_env) else {
        return UnifiedOutcome::NotFoundYet;
    };
    let mut peers = {
        let store = state.store();
        match store.inspect_other_live_transcript_peers(
            "claude",
            &ask.to_instance_id,
            expected_sid,
            meta.target_cwd.as_deref(),
        ) {
            Ok(p) => p,
            Err(_) => {
                return UnifiedOutcome::Unmatched {
                    reason: "claude_peer_inspection_failed",
                };
            }
        }
    };

    let (match_outcome, matched_path): (ClaudeMatchOutcome, Option<String>) = if let Some(sid) =
        expected_sid
    {
        if peers.duplicate_session_id_conflict {
            return UnifiedOutcome::Unmatched {
                reason: "duplicate_session_id",
            };
        }
        let bound_file = meta
            .transcript_path
            .as_deref()
            .and_then(|p| read_verified_claude_candidate_file(Path::new(p), sid));
        let selected = match bound_file {
            Some(cand) => ClaudeSessionSelection::Matched(cand),
            None if projects_dir.is_dir() => {
                let candidates = scan_claude_project_files(&projects_dir);
                select_verified_claude_session(&candidates, Some(sid))
            }
            None => ClaudeSessionSelection::NotFound,
        };
        match selected {
            ClaudeSessionSelection::Matched(cand) => {
                let Some(bytes) = read_regular_file_bounded(Path::new(&cand.path)) else {
                    return UnifiedOutcome::InProgress;
                };
                let outcome =
                    match_claude_turn_from_bytes(&bytes, Some(sid), input_marker, baseline_offset);
                (outcome, Some(cand.path))
            }
            ClaudeSessionSelection::NotFound => (ClaudeMatchOutcome::NotFoundYet, None),
            ClaudeSessionSelection::Unmatched { reason } => {
                (ClaudeMatchOutcome::Unmatched { reason }, None)
            }
        }
    } else {
        // Unverified Claude instance (e.g. `hc` or pre-turn-1 `herdr` without session ID):
        // NEVER guess among multiple unverified live Claude instances or active transcripts
        // in the same directory!
        if peers.unverified_ambiguous_count > 0 {
            return UnifiedOutcome::Unmatched {
                reason: "same_cwd_multi_instance_ambiguous",
            };
        }
        if meta.target_cwd.is_none() {
            return UnifiedOutcome::Unmatched {
                reason: "unverified_instance_without_cwd",
            };
        }
        if !projects_dir.is_dir() {
            return UnifiedOutcome::NotFoundYet;
        }
        let candidates = scan_claude_project_files(&projects_dir);
        let excluded_refs: Vec<&str> = peers
            .verified_session_ids
            .iter()
            .map(String::as_str)
            .collect();
        let filtered = filter_unverified_claude_candidates(
            &candidates,
            meta.target_cwd.as_deref(),
            &excluded_refs,
            ask.created_at,
        );
        if filtered.is_empty() {
            return UnifiedOutcome::NotFoundYet;
        }
        if filtered.len() > 1 {
            return UnifiedOutcome::Unmatched {
                reason: "same_cwd_multi_instance_ambiguous",
            };
        }
        // Only consult the live host roster once an actual candidate transcript exists on disk.
        augment_peers_from_live_host(
            state,
            target_sess,
            &ask.to_pane_id,
            "claude",
            expected_sid,
            meta.target_cwd.as_deref(),
            &mut peers,
        );
        if peers.unverified_ambiguous_count > 0 {
            return UnifiedOutcome::Unmatched {
                reason: "same_cwd_multi_instance_ambiguous",
            };
        }
        let cand = filtered[0];
        if peers
            .verified_session_ids
            .iter()
            .any(|sid| sid == &cand.meta.session_id)
        {
            return UnifiedOutcome::NotFoundYet;
        }
        let Some(bytes) = read_regular_file_bounded(Path::new(&cand.path)) else {
            return UnifiedOutcome::InProgress;
        };
        let outcome = match_claude_turn_from_bytes(&bytes, None, input_marker, baseline_offset);
        (outcome, Some(cand.path.clone()))
    };

    match match_outcome {
        ClaudeMatchOutcome::InProgress { .. } => UnifiedOutcome::InProgress,
        ClaudeMatchOutcome::NotFoundYet => UnifiedOutcome::NotFoundYet,
        ClaudeMatchOutcome::Unmatched { reason } => UnifiedOutcome::Unmatched { reason },
        ClaudeMatchOutcome::Matched {
            kind,
            body,
            evidence,
        } => UnifiedOutcome::Matched {
            kind,
            body,
            evidence: UnifiedEvidence {
                session_id: evidence.session_id,
                turn_id: evidence.turn_id,
                baseline_offset: evidence.baseline_offset,
                matched_user_offset: evidence.matched_user_offset,
                end_offset: evidence.end_offset,
                duration_ms: evidence.duration_ms,
                match_kind: evidence.match_kind,
                source: evidence.source,
            },
            matched_path,
        },
    }
}

fn observe_grok_transcript(
    state: &DaemonState,
    ask: &PersistedAskRecord,
    meta: &patmat_store::TaskResultMetaRecord,
    target_sess: Option<&patmat_store::SessionRecord>,
    expected_sid: Option<&str>,
    input_marker: &str,
    baseline_offset: u64,
) -> UnifiedOutcome {
    let Some(sessions_dir) = grok_sessions_dir(&state.exec_env) else {
        return UnifiedOutcome::NotFoundYet;
    };
    let mut peers = {
        let store = state.store();
        match store.inspect_other_live_transcript_peers(
            "grok",
            &ask.to_instance_id,
            expected_sid,
            meta.target_cwd.as_deref(),
        ) {
            Ok(p) => p,
            Err(_) => {
                return UnifiedOutcome::Unmatched {
                    reason: "grok_peer_inspection_failed",
                };
            }
        }
    };

    let (match_outcome, matched_path): (GrokMatchOutcome, Option<String>) = if let Some(sid) =
        expected_sid
    {
        if peers.duplicate_session_id_conflict {
            return UnifiedOutcome::Unmatched {
                reason: "duplicate_session_id",
            };
        }
        if !is_plausible_session_id(sid) {
            return UnifiedOutcome::Unmatched {
                reason: "invalid_session_id",
            };
        }
        let bound_file = meta
            .transcript_path
            .as_deref()
            .and_then(|p| read_verified_grok_candidate_file(Path::new(p), sid));
        let selected = match bound_file {
            Some(cand) => GrokSessionSelection::Matched(cand),
            None if sessions_dir.is_dir() => {
                let candidates = scan_grok_session_files(&sessions_dir);
                select_verified_grok_session(&candidates, Some(sid))
            }
            None => GrokSessionSelection::NotFound,
        };
        match selected {
            GrokSessionSelection::Matched(cand) => {
                let Some(chat_bytes) =
                    read_regular_file_bounded(Path::new(&cand.chat_history_path))
                else {
                    return UnifiedOutcome::InProgress;
                };
                let events_bytes = cand
                    .events_path
                    .as_deref()
                    .and_then(|p| read_regular_file_bounded(Path::new(p)));
                let updates_bytes = cand
                    .updates_path
                    .as_deref()
                    .and_then(|p| read_regular_file_bounded(Path::new(p)));
                let resume_bytes = cand
                    .resume_status_path
                    .as_deref()
                    .and_then(|p| read_regular_file_bounded(Path::new(p)));
                let outcome = match_grok_turn_from_bytes(
                    &chat_bytes,
                    events_bytes.as_deref(),
                    updates_bytes.as_deref(),
                    resume_bytes.as_deref(),
                    sid,
                    input_marker,
                    baseline_offset,
                );
                (outcome, Some(cand.chat_history_path))
            }
            GrokSessionSelection::NotFound => (GrokMatchOutcome::NotFoundYet, None),
            GrokSessionSelection::Unmatched { reason } => {
                (GrokMatchOutcome::Unmatched { reason }, None)
            }
        }
    } else {
        // Unverified Grok instance (e.g. `hc` or pre-turn-1 `herdr` without session ID):
        // NEVER guess when another unverified live Grok instance shares the same/unknown cwd,
        // or when target cwd is unknown, or when multiple unexcluded sessions exist in the
        // same working directory!
        if peers.unverified_ambiguous_count > 0 {
            return UnifiedOutcome::Unmatched {
                reason: "same_cwd_multi_instance_ambiguous",
            };
        }
        if meta.target_cwd.is_none() {
            return UnifiedOutcome::Unmatched {
                reason: "unverified_instance_without_cwd",
            };
        }
        if !sessions_dir.is_dir() {
            return UnifiedOutcome::NotFoundYet;
        }
        let candidates = scan_grok_session_files(&sessions_dir);
        let excluded_refs: Vec<&str> = peers
            .verified_session_ids
            .iter()
            .map(String::as_str)
            .collect();
        let filtered = filter_unverified_grok_candidates(
            &candidates,
            meta.target_cwd.as_deref(),
            &excluded_refs,
            ask.created_at,
        );
        if filtered.is_empty() {
            return UnifiedOutcome::NotFoundYet;
        }
        if filtered.len() > 1 {
            return UnifiedOutcome::Unmatched {
                reason: "same_cwd_multi_instance_ambiguous",
            };
        }
        augment_peers_from_live_host(
            state,
            target_sess,
            &ask.to_pane_id,
            "grok",
            expected_sid,
            meta.target_cwd.as_deref(),
            &mut peers,
        );
        if peers.unverified_ambiguous_count > 0 {
            return UnifiedOutcome::Unmatched {
                reason: "same_cwd_multi_instance_ambiguous",
            };
        }
        let cand = filtered[0];
        if peers
            .verified_session_ids
            .iter()
            .any(|sid| sid == &cand.session_id)
        {
            return UnifiedOutcome::NotFoundYet;
        }
        let Some(chat_bytes) = read_regular_file_bounded(Path::new(&cand.chat_history_path)) else {
            return UnifiedOutcome::InProgress;
        };
        let events_bytes = cand
            .events_path
            .as_deref()
            .and_then(|p| read_regular_file_bounded(Path::new(p)));
        let updates_bytes = cand
            .updates_path
            .as_deref()
            .and_then(|p| read_regular_file_bounded(Path::new(p)));
        let resume_bytes = cand
            .resume_status_path
            .as_deref()
            .and_then(|p| read_regular_file_bounded(Path::new(p)));
        let outcome = match_grok_turn_from_bytes(
            &chat_bytes,
            events_bytes.as_deref(),
            updates_bytes.as_deref(),
            resume_bytes.as_deref(),
            &cand.session_id,
            input_marker,
            baseline_offset,
        );
        (outcome, Some(cand.chat_history_path.clone()))
    };

    match match_outcome {
        GrokMatchOutcome::InProgress { .. } => UnifiedOutcome::InProgress,
        GrokMatchOutcome::NotFoundYet => UnifiedOutcome::NotFoundYet,
        GrokMatchOutcome::Unmatched { reason } => UnifiedOutcome::Unmatched { reason },
        GrokMatchOutcome::Matched {
            kind,
            body,
            evidence,
        } => UnifiedOutcome::Matched {
            kind,
            body,
            evidence: UnifiedEvidence {
                session_id: evidence.session_id,
                turn_id: evidence.turn_id,
                baseline_offset: evidence.baseline_offset,
                matched_user_offset: evidence.matched_user_offset,
                end_offset: evidence.end_offset,
                duration_ms: evidence.duration_ms,
                match_kind: evidence.match_kind,
                source: evidence.source,
            },
            matched_path,
        },
    }
}

fn observe_dsh_transcript(
    state: &DaemonState,
    ask: &PersistedAskRecord,
    meta: &patmat_store::TaskResultMetaRecord,
    expected_sid: Option<&str>,
    input_marker: &str,
    baseline_offset: u64,
) -> UnifiedOutcome {
    let peers = {
        let store = state.store();
        match store.inspect_other_live_transcript_peers(
            "dsh",
            &ask.to_instance_id,
            expected_sid,
            meta.target_cwd.as_deref(),
        ) {
            Ok(p) => p,
            Err(_) => {
                return UnifiedOutcome::Unmatched {
                    reason: "dsh_peer_inspection_failed",
                };
            }
        }
    };
    if peers.duplicate_session_id_conflict {
        return UnifiedOutcome::Unmatched {
            reason: "duplicate_session_id",
        };
    }
    let exported = match state
        .dsh
        .export_turn_events_for_instance(&ask.to_instance_id, expected_sid)
    {
        Ok(Some(v)) => v,
        Ok(None) => return UnifiedOutcome::NotFoundYet,
        Err(reason) => return UnifiedOutcome::Unmatched { reason },
    };
    let (live_sid, bytes, truncated) = exported;
    if truncated {
        return UnifiedOutcome::Unmatched {
            reason: "transcript_truncated_before_baseline",
        };
    }
    let expected = expected_sid.or(if live_sid.is_empty() {
        None
    } else {
        Some(live_sid.as_str())
    });
    match match_dsh_acp_turn_from_bytes(&bytes, expected, input_marker, baseline_offset) {
        DshMatchOutcome::InProgress { .. } => UnifiedOutcome::InProgress,
        DshMatchOutcome::NotFoundYet => UnifiedOutcome::NotFoundYet,
        DshMatchOutcome::Unmatched { reason } => UnifiedOutcome::Unmatched { reason },
        DshMatchOutcome::Matched {
            kind,
            body,
            evidence,
        } => UnifiedOutcome::Matched {
            kind,
            body,
            evidence: UnifiedEvidence {
                session_id: evidence.session_id,
                turn_id: evidence.turn_id,
                baseline_offset: evidence.baseline_offset,
                matched_user_offset: evidence.matched_user_offset,
                end_offset: evidence.end_offset,
                duration_ms: evidence.duration_ms,
                match_kind: evidence.match_kind,
                source: evidence.source,
            },
            matched_path: None,
        },
    }
}

fn maybe_mark_unmatched(
    state: &DaemonState,
    ask: &PersistedAskRecord,
    should_mark: bool,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    if !should_mark || ask.reply.is_some() {
        return Ok(None);
    }
    let mut store = state.store();
    store.mark_task_result_unmatched(&ask.id, now_utc_ms())?;
    store.get_ask_record(&ask.id)
}

/// Strictly read-only transcript probe used by Issue #42 automatic `delivery_unknown`
/// verification (by verified session ID, exact `input_marker`, and pre-send byte offset) for
/// Codex, Grok Build, and DeepSeek `dsh` ACP.
///
/// Returns `(matched_completed, matched_in_progress, optional_turn_id)`. Never mutates DB or files.
pub fn probe_codex_transcript_for_unknown_item(
    state: &DaemonState,
    item: &patmat_store::DeliveryQueueItem,
    target_inst: Option<&patmat_store::InstanceRecord>,
) -> (bool, bool, Option<String>) {
    let target_kind = target_inst.map(|i| i.kind.as_str()).unwrap_or("");
    if target_kind == "dsh" {
        let task_meta = {
            let store = state.store();
            store
                .get_ask_record(&item.message_id)
                .ok()
                .flatten()
                .and_then(|a| a.task_meta)
        };
        let expected_sid = item
            .pre_send_codex_session_id
            .clone()
            .or_else(|| task_meta.as_ref().and_then(|m| m.codex_session_id.clone()))
            .or_else(|| {
                target_inst.and_then(|inst| {
                    extract_transcript_session_id_from_stored(
                        "dsh",
                        &inst.incarnation_kind,
                        &inst.incarnation_value,
                    )
                })
            });
        let baseline_offset = item
            .pre_send_transcript_offset
            .or_else(|| {
                task_meta
                    .as_ref()
                    .and_then(|m| m.transcript_baseline_offset)
            })
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);
        if let Ok(Some((live_sid, bytes, false))) = state
            .dsh
            .export_turn_events_for_instance(&item.target_instance_id, expected_sid.as_deref())
        {
            let sid = expected_sid.as_deref().or(if live_sid.is_empty() {
                None
            } else {
                Some(live_sid.as_str())
            });
            return match match_dsh_acp_turn_from_bytes(
                &bytes,
                sid,
                &item.input_marker,
                baseline_offset,
            ) {
                DshMatchOutcome::Matched { evidence, .. } => (true, false, evidence.turn_id),
                DshMatchOutcome::InProgress { turn_id, .. } => (false, true, turn_id),
                DshMatchOutcome::NotFoundYet | DshMatchOutcome::Unmatched { .. } => {
                    (false, false, None)
                }
            };
        }
        return (false, false, None);
    }
    if target_kind == "grok" {
        let Some(sessions_dir) = grok_sessions_dir(&state.exec_env) else {
            return (false, false, None);
        };
        let task_meta = {
            let store = state.store();
            store
                .get_ask_record(&item.message_id)
                .ok()
                .flatten()
                .and_then(|a| a.task_meta)
        };
        let expected_sid = item
            .pre_send_codex_session_id
            .clone()
            .or_else(|| task_meta.as_ref().and_then(|m| m.codex_session_id.clone()))
            .or_else(|| {
                target_inst.and_then(|inst| {
                    extract_transcript_session_id_from_stored(
                        "grok",
                        &inst.incarnation_kind,
                        &inst.incarnation_value,
                    )
                })
            });
        let bound_path = item
            .pre_send_transcript_path
            .clone()
            .or_else(|| task_meta.as_ref().and_then(|m| m.transcript_path.clone()));
        let baseline_offset = item
            .pre_send_transcript_offset
            .or_else(|| {
                task_meta
                    .as_ref()
                    .and_then(|m| m.transcript_baseline_offset)
            })
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);
        if let Some(ref sid) = expected_sid {
            let selected = match bound_path
                .as_deref()
                .and_then(|p| read_verified_grok_candidate_file(Path::new(p), sid))
            {
                Some(cand) => GrokSessionSelection::Matched(cand),
                None if sessions_dir.is_dir() => {
                    let candidates = scan_grok_session_files(&sessions_dir);
                    select_verified_grok_session(&candidates, Some(sid.as_str()))
                }
                None => GrokSessionSelection::NotFound,
            };
            if let GrokSessionSelection::Matched(cand) = selected {
                if let Some(chat_bytes) =
                    read_regular_file_bounded(Path::new(&cand.chat_history_path))
                {
                    let events_bytes = cand
                        .events_path
                        .as_deref()
                        .and_then(|p| read_regular_file_bounded(Path::new(p)));
                    let updates_bytes = cand
                        .updates_path
                        .as_deref()
                        .and_then(|p| read_regular_file_bounded(Path::new(p)));
                    let resume_bytes = cand
                        .resume_status_path
                        .as_deref()
                        .and_then(|p| read_regular_file_bounded(Path::new(p)));
                    return match match_grok_turn_from_bytes(
                        &chat_bytes,
                        events_bytes.as_deref(),
                        updates_bytes.as_deref(),
                        resume_bytes.as_deref(),
                        sid,
                        &item.input_marker,
                        baseline_offset,
                    ) {
                        GrokMatchOutcome::Matched { evidence, .. } => {
                            (true, false, evidence.turn_id)
                        }
                        GrokMatchOutcome::InProgress { turn_id, .. } => (false, true, turn_id),
                        GrokMatchOutcome::NotFoundYet | GrokMatchOutcome::Unmatched { .. } => {
                            (false, false, None)
                        }
                    };
                }
            }
        }
        return (false, false, None);
    }
    if target_kind != "codex" {
        return (false, false, None);
    }
    let Some(sessions_dir) = codex_sessions_dir(&state.exec_env) else {
        return (false, false, None);
    };
    if !sessions_dir.is_dir() {
        return (false, false, None);
    }

    let task_meta = {
        let store = state.store();
        store
            .get_ask_record(&item.message_id)
            .ok()
            .flatten()
            .and_then(|a| a.task_meta)
    };
    let expected_sid = item
        .pre_send_codex_session_id
        .clone()
        .or_else(|| task_meta.as_ref().and_then(|m| m.codex_session_id.clone()))
        .or_else(|| {
            target_inst.and_then(|inst| {
                extract_transcript_session_id_from_stored(
                    "codex",
                    &inst.incarnation_kind,
                    &inst.incarnation_value,
                )
            })
        });
    let bound_path = item
        .pre_send_transcript_path
        .clone()
        .or_else(|| task_meta.as_ref().and_then(|m| m.transcript_path.clone()));
    let baseline_offset = item
        .pre_send_transcript_offset
        .or_else(|| {
            task_meta
                .as_ref()
                .and_then(|m| m.transcript_baseline_offset)
        })
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    if let Some(ref sid) = expected_sid {
        let selected = match bound_path
            .as_deref()
            .and_then(|p| read_verified_codex_candidate_file(Path::new(p), sid))
        {
            Some(cand) => CodexSessionSelection::Matched(cand),
            None => {
                let candidates = scan_codex_rollout_files(&sessions_dir);
                select_verified_codex_session(&candidates, Some(sid.as_str()))
            }
        };
        let CodexSessionSelection::Matched(cand) = selected else {
            return (false, false, None);
        };
        let Some(bytes) = read_regular_file_bounded(Path::new(&cand.path)) else {
            return (false, false, None);
        };
        return match match_codex_turn_from_bytes(
            &bytes,
            Some(sid),
            &item.input_marker,
            baseline_offset,
        ) {
            CodexMatchOutcome::Matched { evidence, .. } => (true, false, evidence.turn_id),
            CodexMatchOutcome::InProgress { turn_id, .. } => (false, true, turn_id),
            CodexMatchOutcome::NotFoundYet | CodexMatchOutcome::Unmatched { .. } => {
                (false, false, None)
            }
        };
    }

    // Pre-turn-1 unverified Codex child fallback: strictly exclude all other live Codex sessions
    // and accept ONLY a unique match.
    let excluded_sids = {
        let store = state.store();
        store
            .list_other_live_codex_session_ids(&item.target_instance_id)
            .unwrap_or_default()
    };
    let excluded_refs: Vec<&str> = excluded_sids.iter().map(String::as_str).collect();
    let candidates = scan_codex_rollout_files(&sessions_dir);
    let target_cwd = task_meta.as_ref().and_then(|m| m.target_cwd.as_deref());
    let filtered = filter_unverified_codex_candidates(
        &candidates,
        target_cwd,
        &excluded_refs,
        item.created_at,
    );
    let mut completed_turns: Vec<Option<String>> = Vec::new();
    let mut in_progress_turns: Vec<Option<String>> = Vec::new();
    for cand in filtered {
        let Some(bytes) = read_regular_file_bounded(Path::new(&cand.path)) else {
            continue;
        };
        match match_codex_turn_from_bytes(&bytes, None, &item.input_marker, baseline_offset) {
            CodexMatchOutcome::Matched { evidence, .. } => completed_turns.push(evidence.turn_id),
            CodexMatchOutcome::InProgress { turn_id, .. } => in_progress_turns.push(turn_id),
            CodexMatchOutcome::NotFoundYet | CodexMatchOutcome::Unmatched { .. } => {}
        }
    }
    if completed_turns.len() == 1 && in_progress_turns.is_empty() {
        (true, false, completed_turns.remove(0))
    } else if completed_turns.is_empty() && in_progress_turns.len() == 1 {
        (false, true, in_progress_turns.remove(0))
    } else {
        (false, false, None)
    }
}

// ---------------------------------------------------------------------------
// AGY transcript discovery helpers
// ---------------------------------------------------------------------------

fn agy_logs_dir(data_dir: &Path, conversation_id: &str) -> PathBuf {
    data_dir
        .join("brain")
        .join(conversation_id)
        .join(".system_generated")
        .join("logs")
}

fn resolve_agy_conversation_transcript(
    data_dir: &Path,
    conversation_id: &str,
) -> Option<(PathBuf, u64, bool)> {
    if !is_plausible_session_id(conversation_id) {
        return None;
    }
    let logs = agy_logs_dir(data_dir, conversation_id);
    let full = logs.join("transcript_full.jsonl");
    if let Ok(meta) = fs::symlink_metadata(&full) {
        if meta.file_type().is_file() {
            return Some((full, meta.len(), true));
        }
    }
    let compact = logs.join("transcript.jsonl");
    if let Ok(meta) = fs::symlink_metadata(&compact) {
        if meta.file_type().is_file() {
            return Some((compact, meta.len(), false));
        }
    }
    None
}

fn verify_bound_agy_transcript_path(
    data_dir: &Path,
    conversation_id: &str,
    bound: &Path,
) -> Option<(PathBuf, u64, bool)> {
    let logs = agy_logs_dir(data_dir, conversation_id);
    let expected_full = logs.join("transcript_full.jsonl");
    let expected_compact = logs.join("transcript.jsonl");
    let is_full = if bound == expected_full {
        true
    } else if bound == expected_compact {
        false
    } else {
        return None;
    };
    let meta = fs::symlink_metadata(bound).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some((bound.to_path_buf(), meta.len(), is_full))
}

fn read_agy_history_map(history_path: &Path) -> BTreeMap<String, Vec<String>> {
    let Ok(meta) = fs::symlink_metadata(history_path) else {
        return BTreeMap::new();
    };
    if !meta.file_type().is_file() || meta.len() > MAX_HISTORY_READ_BYTES {
        return BTreeMap::new();
    }
    match fs::read(history_path) {
        Ok(bytes) => parse_agy_history_workspaces(&bytes),
        Err(_) => BTreeMap::new(),
    }
}

fn scan_agy_brain_candidates(
    brain_dir: &Path,
    summaries: &BTreeMap<String, AgyConversationMeta>,
    history_map: &BTreeMap<String, Vec<String>>,
) -> Vec<AgyCandidateFile> {
    let Ok(entries) = fs::read_dir(brain_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut visited = 0usize;
    for entry in entries.flatten() {
        if visited >= MAX_SCAN_FILES {
            break;
        }
        let conv_dir = entry.path();
        let Ok(dmeta) = fs::symlink_metadata(&conv_dir) else {
            continue;
        };
        if dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir() {
            continue;
        }
        let Some(cid) = conv_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_plausible_session_id(cid) {
            continue;
        }
        visited += 1;
        let logs = conv_dir.join(".system_generated").join("logs");
        let full_path = logs.join("transcript_full.jsonl");
        let compact_path = logs.join("transcript.jsonl");
        let (primary_path, file_meta, is_full, sibling_full) =
            match fs::symlink_metadata(&full_path) {
                Ok(m) if m.file_type().is_file() => (full_path, m, true, None),
                _ => match fs::symlink_metadata(&compact_path) {
                    Ok(m) if m.file_type().is_file() => (compact_path, m, false, None),
                    _ => continue,
                },
            };
        let modified_ms = file_modified_ms(&file_meta);
        let mut meta = summaries
            .get(cid)
            .cloned()
            .unwrap_or_else(|| AgyConversationMeta {
                conversation_id: cid.to_string(),
                ..Default::default()
            });
        if let Some(h_workspaces) = history_map.get(cid) {
            for w in h_workspaces {
                if !meta.workspaces.contains(w) {
                    meta.workspaces.push(w.clone());
                }
            }
        }
        out.push(AgyCandidateFile {
            conversation_id: cid.to_string(),
            transcript_path: primary_path.to_string_lossy().into_owned(),
            full_transcript_path: sibling_full,
            is_full_transcript: is_full,
            meta,
            file_len: file_meta.len(),
            modified_ms,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Claude transcript discovery helpers
// ---------------------------------------------------------------------------

fn read_verified_claude_candidate_file(
    path: &Path,
    expected_sid: &str,
) -> Option<ClaudeCandidateFile> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    if path.components().any(|c| c.as_os_str() == "subagents") {
        return None;
    }
    let header = read_header_bounded(path)?;
    let session_meta = parse_claude_session_meta(&header)?;
    if session_meta.is_sidechain_file || session_meta.session_id != expected_sid {
        return None;
    }
    Some(ClaudeCandidateFile {
        path: path.to_string_lossy().into_owned(),
        meta: session_meta,
        file_len: meta.len(),
        modified_ms: file_modified_ms(&meta),
    })
}

fn scan_claude_project_files(projects_root: &Path) -> Vec<ClaudeCandidateFile> {
    let Ok(proj_dirs) = fs::read_dir(projects_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut visited = 0usize;
    for proj in proj_dirs.flatten() {
        if visited >= MAX_SCAN_FILES {
            break;
        }
        let ppath = proj.path();
        let Ok(pmeta) = fs::symlink_metadata(&ppath) else {
            continue;
        };
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&ppath) else {
            continue;
        };
        // Only inspect top-level `<session-id>.jsonl` directly inside each project dir; NEVER
        // descend into `<session-id>/subagents/*.jsonl`!
        for entry in files.flatten() {
            if visited >= MAX_SCAN_FILES {
                break;
            }
            let fpath = entry.path();
            let Ok(fmeta) = fs::symlink_metadata(&fpath) else {
                continue;
            };
            if fmeta.file_type().is_symlink() || !fmeta.file_type().is_file() {
                continue;
            }
            if fpath.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            visited += 1;
            let Some(header) = read_header_bounded(&fpath) else {
                continue;
            };
            let Some(session_meta) = parse_claude_session_meta(&header) else {
                continue;
            };
            if session_meta.is_sidechain_file {
                continue;
            }
            out.push(ClaudeCandidateFile {
                path: fpath.to_string_lossy().into_owned(),
                meta: session_meta,
                file_len: fmeta.len(),
                modified_ms: file_modified_ms(&fmeta),
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Grok Build transcript discovery helpers
// ---------------------------------------------------------------------------

fn read_grok_candidate_from_session_dir(
    session_dir: &Path,
    dir_cwd_hint: Option<&str>,
) -> Option<GrokCandidateFile> {
    let dir_meta = fs::symlink_metadata(session_dir).ok()?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return None;
    }
    if session_dir
        .components()
        .any(|c| c.as_os_str() == "subagents")
    {
        return None;
    }
    let dir_sid = session_dir.file_name()?.to_str()?;
    if !is_plausible_session_id(dir_sid) {
        return None;
    }
    let chat_path = session_dir.join("chat_history.jsonl");
    let chat_meta = fs::symlink_metadata(&chat_path).ok()?;
    if chat_meta.file_type().is_symlink() || !chat_meta.file_type().is_file() {
        return None;
    }
    let summary_path = session_dir.join("summary.json");
    let summary_bytes = read_regular_file_bounded(&summary_path);
    let session_meta = parse_grok_summary_meta(summary_bytes.as_deref(), dir_sid, dir_cwd_hint)?;
    if session_meta.is_subagent_session {
        return None;
    }
    let opt_sibling = |name: &str| -> Option<String> {
        let p = session_dir.join(name);
        let m = fs::symlink_metadata(&p).ok()?;
        if !m.file_type().is_symlink() && m.file_type().is_file() {
            Some(p.to_string_lossy().into_owned())
        } else {
            None
        }
    };
    let events_path = opt_sibling("events.jsonl");
    let updates_path = opt_sibling("updates.jsonl");
    let resume_status_path = opt_sibling("resume_status.json");

    let mut modified_ms = file_modified_ms(&chat_meta);
    for sib in [events_path.as_deref(), updates_path.as_deref()]
        .into_iter()
        .flatten()
    {
        if let Ok(m) = fs::symlink_metadata(sib) {
            modified_ms = modified_ms.max(file_modified_ms(&m));
        }
    }

    Some(GrokCandidateFile {
        session_id: session_meta.session_id.clone(),
        chat_history_path: chat_path.to_string_lossy().into_owned(),
        events_path,
        updates_path,
        resume_status_path,
        meta: session_meta,
        file_len: chat_meta.len(),
        modified_ms,
    })
}

fn read_verified_grok_candidate_file(
    chat_history_path: &Path,
    expected_sid: &str,
) -> Option<GrokCandidateFile> {
    if chat_history_path.file_name().and_then(|n| n.to_str()) != Some("chat_history.jsonl") {
        return None;
    }
    if chat_history_path
        .components()
        .any(|c| c.as_os_str() == "subagents")
    {
        return None;
    }
    let session_dir = chat_history_path.parent()?;
    let cwd_hint = session_dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .and_then(decode_grok_encoded_cwd);
    let cand = read_grok_candidate_from_session_dir(session_dir, cwd_hint.as_deref())?;
    if cand.session_id == expected_sid {
        Some(cand)
    } else {
        None
    }
}

fn scan_grok_session_files(sessions_root: &Path) -> Vec<GrokCandidateFile> {
    let Ok(level1) = fs::read_dir(sessions_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut visited = 0usize;
    for entry in level1.flatten() {
        if visited >= MAX_SCAN_FILES {
            break;
        }
        let l1_path = entry.path();
        let Ok(l1_meta) = fs::symlink_metadata(&l1_path) else {
            continue;
        };
        if l1_meta.file_type().is_symlink() || !l1_meta.file_type().is_dir() {
            continue;
        }
        let Some(l1_name) = l1_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if l1_name == "subagents" {
            continue;
        }
        // Check if flattened `<sessions>/<session-id>/chat_history.jsonl`
        if let Some(cand) = read_grok_candidate_from_session_dir(&l1_path, None) {
            visited += 1;
            out.push(cand);
            continue;
        }
        // Standard real Grok Build layout: `<sessions>/<url-encoded-cwd>/<session-id>/chat_history.jsonl`.
        // Strictly never descends into `subagents/`.
        let cwd_hint = decode_grok_encoded_cwd(l1_name);
        let Ok(level2) = fs::read_dir(&l1_path) else {
            continue;
        };
        for s_entry in level2.flatten() {
            if visited >= MAX_SCAN_FILES {
                break;
            }
            let s_path = s_entry.path();
            if s_path.file_name().and_then(|n| n.to_str()) == Some("subagents") {
                continue;
            }
            visited += 1;
            if let Some(cand) = read_grok_candidate_from_session_dir(&s_path, cwd_hint.as_deref()) {
                out.push(cand);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Codex transcript discovery helpers
// ---------------------------------------------------------------------------

fn read_verified_codex_candidate_file(
    path: &Path,
    expected_sid: &str,
) -> Option<CodexCandidateFile> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let header = read_header_bounded(path)?;
    let session_meta = parse_codex_session_meta(&header)?;
    if session_meta.session_id != expected_sid {
        return None;
    }
    Some(CodexCandidateFile {
        path: path.to_string_lossy().into_owned(),
        meta: session_meta,
        file_len: meta.len(),
        modified_ms: file_modified_ms(&meta),
    })
}

fn scan_codex_rollout_files(root: &Path) -> Vec<CodexCandidateFile> {
    let mut out = Vec::new();
    let mut visited = 0usize;
    scan_dir_recursive(root, 0, &mut visited, &mut out);
    out
}

fn scan_dir_recursive(
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<CodexCandidateFile>,
) {
    if depth > MAX_SCAN_DEPTH || *visited >= MAX_SCAN_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *visited >= MAX_SCAN_FILES {
            break;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            scan_dir_recursive(&path, depth + 1, visited, out);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        *visited += 1;
        let Some(header) = read_header_bounded(&path) else {
            continue;
        };
        let Some(session_meta) = parse_codex_session_meta(&header) else {
            continue;
        };
        out.push(CodexCandidateFile {
            path: path.to_string_lossy().into_owned(),
            meta: session_meta,
            file_len: meta.len(),
            modified_ms: file_modified_ms(&meta),
        });
    }
}

fn file_modified_ms(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn read_header_bounded(path: &Path) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let mut buf = vec![0u8; HEADER_PROBE_BYTES];
    let n = file.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

fn read_regular_file_bounded(path: &Path) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_TRANSCRIPT_READ_BYTES {
        return None;
    }
    fs::read(path).ok()
}
