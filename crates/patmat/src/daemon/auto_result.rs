//! Codex CLI automatic final-output observer and transcript binding (Phase 3 Issue #43; ADR 0007).
//!
//! Responsibilities:
//! - Capture baseline Codex rollout file & byte offset right before delivering an `auto_result`
//!   work item (`management_send`, `parent_spawn_prompt`, `parent_child_ask`).
//! - Match Codex CLI rollout JSONL transcripts strictly by verified instance `codex_session_id`
//!   (or unique unverified pre-turn-1 candidate excluding all other live Codex sessions), unique
//!   `input_marker`, turn boundaries, and baseline byte offset.
//! - Never guess adjacent sessions, never leak stale earlier-turn text, never fabricate answers on
//!   idle or `no_output`, and keep the explicit `patmat reply` path open when unmatchable.
//! - Commit matched auto-results atomically via `Store::commit_auto_result` (reconciling BOTH
//!   arrival orders with explicit `reply`), wake waiters & per-target queue workers, and notify
//!   original agent initiators unless suppressed by an active initiator wait/pull.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use patmat_core::codex_transcript::{
    CodexCandidateFile, CodexMatchEvidence, CodexMatchOutcome, CodexSessionSelection,
    extract_codex_session_id, extract_codex_session_id_from_stored,
    filter_unverified_codex_candidates, match_codex_turn_from_bytes, parse_codex_session_meta,
    select_verified_codex_session,
};
use patmat_core::envelope::{format_sender_desc, render_auto_result_notification_envelope};
use patmat_core::error::PatmatError;
use patmat_core::evidence::ManagedTurnState;
use patmat_core::identity::Incarnation;
use patmat_core::results::{AutoResultKind, ResultMode};
use patmat_host::WorkspaceSession;
use patmat_host::process::HostExecEnv;
use patmat_store::{AutoResultCommitOutcome, PersistedAskRecord};
use serde_json::Value;

use crate::daemon::handlers::reply::{self, NotifyOutcome};
use crate::daemon::state::DaemonState;
use crate::sys::now_utc_ms;

const MAX_SCAN_DEPTH: usize = 4;
const MAX_SCAN_FILES: usize = 2048;
const HEADER_PROBE_BYTES: usize = 16 * 1024;
const MAX_TRANSCRIPT_READ_BYTES: u64 = 64 * 1024 * 1024;
const EXPLICIT_DISCREPANCY_LOOKBACK_MS: i64 = 5 * 60 * 1000;
const OBSERVER_SLEEP_TEST_MS: u64 = 80;
const OBSERVER_SLEEP_PROD_MS: u64 = 400;
const INITIATOR_SUPPRESSION_WAIT_MS: u64 = 250;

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

/// Extract a verified Codex session UUID from either an [`Incarnation`] or raw host JSON metadata.
pub fn extract_codex_session_id_from_target(
    target_kind: &str,
    target_incarnation: Option<&Incarnation>,
    target_raw: Option<&Value>,
) -> Option<String> {
    if target_kind != "codex" {
        return None;
    }
    if let Some(sid) = target_incarnation.and_then(extract_codex_session_id) {
        return Some(sid);
    }
    if let Some(raw) = target_raw {
        if let Some(val) = raw
            .get("agent_session")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Some(sid) = extract_codex_session_id_from_stored("host_session", val) {
                return Some(sid);
            }
        }
        if let Some(val) = raw
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Some(sid) = extract_codex_session_id_from_stored("codex_session", val) {
                return Some(sid);
            }
        }
    }
    None
}

/// Capture `(codex_session_id, transcript_path, baseline_offset)` immediately before delivering a
/// task to a Codex agent so stale output from earlier turns is strictly excluded (#43 AC2).
pub fn capture_codex_baseline(
    exec_env: &HostExecEnv,
    target_kind: &str,
    target_incarnation: Option<&Incarnation>,
    target_raw: Option<&Value>,
) -> (Option<String>, Option<String>, Option<i64>) {
    if target_kind != "codex" {
        return (None, None, None);
    }
    let sid = extract_codex_session_id_from_target(target_kind, target_incarnation, target_raw);
    let Some(ref expected_sid) = sid else {
        return (None, None, Some(0));
    };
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

/// Spawn the background Codex automatic-result observer thread tied to `state.is_stopping()`.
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
                observe_open_auto_results_sweep(&state);
                if state.is_stopping() {
                    break;
                }
                thread::sleep(sleep_dur);
            }
        });
}

/// Sweep all open (and recently explicit-replied) Codex `auto_result` tasks for matched outputs.
pub fn observe_open_auto_results_sweep(state: &Arc<DaemonState>) {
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
        if state.is_stopping() {
            break;
        }
        let _ = observe_auto_result_for_ask_with_hint(state, &cand.ask_id, false);
    }
}

/// Observe Codex CLI rollout transcripts for a single `ask_id` on demand.
pub fn observe_auto_result_for_ask(
    state: &Arc<DaemonState>,
    ask_id: &str,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    observe_auto_result_for_ask_opts(state, ask_id, false, false)
}

/// Observe Codex CLI rollout transcripts for a single `ask_id` on demand, knowing whether the
/// calling IPC thread itself belongs to the original agent initiator (so an immediate pull or
/// active wait suppresses an unstarted success notification atomically without waiting on itself).
pub fn observe_auto_result_for_ask_for_caller(
    state: &Arc<DaemonState>,
    ask_id: &str,
    caller_is_original_initiator: bool,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    observe_auto_result_for_ask_opts(state, ask_id, false, caller_is_original_initiator)
}

/// Observe Codex CLI rollout transcripts for `ask_id`, optionally marking `unmatched` if the host
/// already indicated the turn ended (`turn_ended_hint == true`) without a matchable rollout entry.
pub fn observe_auto_result_for_ask_with_hint(
    state: &Arc<DaemonState>,
    ask_id: &str,
    turn_ended_hint: bool,
) -> Result<Option<PersistedAskRecord>, PatmatError> {
    observe_auto_result_for_ask_opts(state, ask_id, turn_ended_hint, false)
}

/// Observe Codex CLI rollout transcripts for `ask_id` with full caller and turn-ended hints.
pub fn observe_auto_result_for_ask_opts(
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
    if target_kind != "codex" {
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
            extract_codex_session_id_from_stored(&inst.incarnation_kind, &inst.incarnation_value)
        })
    });

    let Some(sessions_dir) = codex_sessions_dir(&state.exec_env) else {
        return maybe_mark_unmatched(state, &ask, turn_ended_hint);
    };

    let (match_outcome, matched_path): (CodexMatchOutcome, Option<String>) =
        if let Some(ref sid) = expected_sid {
            let bound_file = meta
                .transcript_path
                .as_deref()
                .and_then(|p| read_verified_candidate_file(Path::new(p), sid));
            let selected = match bound_file {
                Some(cand) => CodexSessionSelection::Matched(cand),
                None if sessions_dir.is_dir() => {
                    let candidates = scan_codex_rollout_files(&sessions_dir);
                    select_verified_codex_session(&candidates, Some(sid.as_str()))
                }
                None => CodexSessionSelection::NotFound,
            };
            match selected {
                CodexSessionSelection::Matched(cand) => {
                    let Some(bytes) = read_regular_file_bounded(Path::new(&cand.path)) else {
                        return Ok(None);
                    };
                    let outcome =
                        match_codex_turn_from_bytes(&bytes, Some(sid), &input_marker, baseline_offset);
                    (outcome, Some(cand.path))
                }
                CodexSessionSelection::NotFound => (CodexMatchOutcome::NotFoundYet, None),
                CodexSessionSelection::Unmatched { reason } => {
                    (CodexMatchOutcome::Unmatched { reason }, None)
                }
            }
        } else if sessions_dir.is_dir() {
            // Unverified pre-turn-1 Codex child: exclude all other live Codex sessions, filter by
            // cwd & mtime, and accept ONLY if a single candidate uniquely matches `input_marker`.
            let excluded_sids = {
                let store = state.store();
                store
                    .list_other_live_codex_session_ids(&ask.to_instance_id)
                    .unwrap_or_default()
            };
            let excluded_refs: Vec<&str> = excluded_sids.iter().map(String::as_str).collect();
            let candidates = scan_codex_rollout_files(&sessions_dir);
            let filtered = filter_unverified_codex_candidates(
                &candidates,
                meta.target_cwd.as_deref(),
                &excluded_refs,
                ask.created_at,
            );
            let mut matched_entries: Vec<(
                AutoResultKind,
                Option<String>,
                CodexMatchEvidence,
                String,
            )> = Vec::new();
            let mut any_in_progress = false;
            for cand in filtered {
                let Some(bytes) = read_regular_file_bounded(Path::new(&cand.path)) else {
                    continue;
                };
                match match_codex_turn_from_bytes(&bytes, None, &input_marker, baseline_offset) {
                    CodexMatchOutcome::Matched {
                        kind,
                        body,
                        evidence,
                    } => matched_entries.push((kind, body, evidence, cand.path.clone())),
                    CodexMatchOutcome::InProgress { .. } => any_in_progress = true,
                    CodexMatchOutcome::NotFoundYet | CodexMatchOutcome::Unmatched { .. } => {}
                }
            }
            if matched_entries.len() == 1 {
                let (kind, body, evidence, path) = matched_entries.remove(0);
                (
                    CodexMatchOutcome::Matched {
                        kind,
                        body,
                        evidence,
                    },
                    Some(path),
                )
            } else if matched_entries.len() > 1 {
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
        CodexMatchOutcome::InProgress { .. } => Ok(None),
        CodexMatchOutcome::NotFoundYet => {
            if turn_ended_hint {
                maybe_mark_unmatched(state, &ask, true)
            } else {
                Ok(None)
            }
        }
        CodexMatchOutcome::Unmatched { .. } => {
            maybe_mark_unmatched(state, &ask, turn_ended_hint || ask.execution == "turn_ended")
        }
        CodexMatchOutcome::Matched {
            kind,
            body,
            evidence,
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
                        // If the original agent initiator's own `get_result` call triggered this
                        // match for a positive `FinalAnswer`, suppress the unstarted success
                        // notification right here so it never stalls waiting on itself or sends a
                        // duplicate push (#43 AC4). Clarifications/failures/interruptions still notify!
                        if caller_is_original_initiator && kind == AutoResultKind::FinalAnswer {
                            {
                                let mut store = state.store();
                                let _ = store.suppress_pending_success_notification(
                                    ask_id,
                                    true,
                                    commit_now,
                                );
                            }
                            state.waiters.notify_suppression_done(ask_id);
                            let store = state.store();
                            return store.get_ask_record(ask_id);
                        }
                        // Otherwise, if another thread holds an active original-initiator waiter
                        // for this `FinalAnswer`, briefly allow it to suppress before notifying.
                        if kind == AutoResultKind::FinalAnswer
                            && state.waiters.has_initiator_waiter(ask_id)
                        {
                            state.waiters.wait_for_initiator_suppression(
                                ask_id,
                                Duration::from_millis(INITIATOR_SUPPRESSION_WAIT_MS),
                            );
                        }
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
                            AutoResultKind::Interrupted => "interrupted",
                        };
                        let notif_body = body.as_deref().unwrap_or(match kind {
                            AutoResultKind::Failed => "Task failed without final answer text.",
                            AutoResultKind::Interrupted => "Task turn was interrupted.",
                            AutoResultKind::Clarification => {
                                "Agent requested clarification before completing the task."
                            }
                            _ => "",
                        });
                        if let Ok(desc) = from_desc {
                            if let Ok(rendered) = render_auto_result_notification_envelope(
                                &record.id,
                                sender_addr,
                                &desc,
                                &record.subject,
                                outcome_label,
                                notif_body,
                            ) {
                                let _outcome: NotifyOutcome =
                                    reply::deliver_agent_notification_envelope(
                                        state,
                                        &record,
                                        rendered,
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

/// Strictly read-only Codex rollout JSONL probe used by Issue #42 automatic `delivery_unknown`
/// verification (by verified `codex_session_id`, exact `input_marker`, and pre-send byte offset).
///
/// Returns `(matched_completed, matched_in_progress, optional_turn_id)`. Never mutates DB or files.
pub fn probe_codex_transcript_for_unknown_item(
    state: &DaemonState,
    item: &patmat_store::DeliveryQueueItem,
    target_inst: Option<&patmat_store::InstanceRecord>,
) -> (bool, bool, Option<String>) {
    let target_kind = target_inst.map(|i| i.kind.as_str()).unwrap_or("");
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
                extract_codex_session_id_from_stored(&inst.incarnation_kind, &inst.incarnation_value)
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
            .and_then(|p| read_verified_candidate_file(Path::new(p), sid))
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
    let filtered =
        filter_unverified_codex_candidates(&candidates, target_cwd, &excluded_refs, item.created_at);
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

fn read_verified_candidate_file(path: &Path, expected_sid: &str) -> Option<CodexCandidateFile> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let header = read_header_bounded(path)?;
    let session_meta = parse_codex_session_meta(&header)?;
    if session_meta.session_id != expected_sid {
        return None;
    }
    let modified_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    Some(CodexCandidateFile {
        path: path.to_string_lossy().into_owned(),
        meta: session_meta,
        file_len: meta.len(),
        modified_ms,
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
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        out.push(CodexCandidateFile {
            path: path.to_string_lossy().into_owned(),
            meta: session_meta,
            file_len: meta.len(),
            modified_ms,
        });
    }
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
