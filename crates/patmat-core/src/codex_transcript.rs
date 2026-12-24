//! Pure deterministic Codex CLI rollout JSONL parser and turn-output matcher
//! (Phase 3 Issue #43; ADR 0007).
//!
//! Guarantees:
//! - Zero filesystem/clock/process I/O: callers pass session metadata and raw transcript bytes.
//! - Excludes adjacent sessions in the same working directory via strict `session_meta.id`
//!   verification (and exclusion of other known live instances' session IDs).
//! - Excludes stale prior-turn text via strict `baseline_offset` slicing AND verifying that
//!   assistant output occurred AFTER the matched `input_marker` within the same turn boundary.
//! - Ignores tool calls/outputs, reasoning items, nested agent messages, and `phase=commentary`
//!   interim narrations.
//! - Tolerates partial trailing writes without misclassifying in-progress turns as complete.
//! - Never fabricates answers when unmatchable or empty; truthfully classifies `FinalAnswer`,
//!   `Clarification`, `NoOutput`, `Interrupted`, `Failed`, `InProgress`, or `Unmatched`.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::identity::Incarnation;
use crate::results::AutoResultKind;

/// Parsed metadata from the `session_meta` header line of a Codex CLI rollout JSONL file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodexSessionMeta {
    pub session_id: String,
    pub cwd: Option<String>,
    pub timestamp: Option<String>,
}

/// Candidate rollout file descriptor supplied by the daemon for strict session selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodexCandidateFile {
    pub path: String,
    pub meta: CodexSessionMeta,
    pub file_len: u64,
    pub modified_ms: i64,
}

/// Outcome of selecting the exact Codex rollout file for an instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodexSessionSelection {
    /// Exactly one verified rollout file matches this instance's session identity.
    Matched(CodexCandidateFile),
    /// No rollout file exists yet for this instance (e.g. cold session before first write).
    NotFound,
    /// Ambiguous or unverified session identity (refuses to guess adjacent sessions!).
    Unmatched { reason: &'static str },
}

/// Structured evidence captured from a matched Codex turn (allowlisted metadata only;
/// NEVER contains raw terminal screens, drafts, or dialog inputs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexMatchEvidence {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    pub baseline_offset: u64,
    pub matched_user_offset: u64,
    pub end_offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    pub match_kind: String,
    pub source: String,
}

/// Result of matching a single work item's `input_marker` against a Codex rollout JSONL slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodexMatchOutcome {
    /// Reliable terminal outcome matched for this exact turn.
    Matched {
        kind: AutoResultKind,
        body: Option<String>,
        evidence: CodexMatchEvidence,
    },
    /// The input marker was found in the transcript, and the turn is still running (or trailing
    /// JSON line is currently being written).
    InProgress {
        turn_id: Option<String>,
        matched_user_offset: u64,
    },
    /// The input marker has not appeared at or after `baseline_offset` yet.
    NotFoundYet,
    /// Transcript format could not be reliably matched (corrupt, unrecognized schema, or session
    /// mismatch); caller MUST keep the explicit `reply` path open and never fabricate an answer.
    Unmatched { reason: &'static str },
}

/// Extract a verified Codex session UUID from an instance [`Incarnation`], if present.
///
/// Supported formats:
/// - `herdr:codex` `host_session`: `"v1:<term_id>:<uuid>"` -> `<uuid>`
/// - `hc` / direct `host_session` or `codex_session`: raw `<uuid>` or `"<prefix>:<uuid>"`
/// - `host_terminal` (`herdr:spawn_terminal`) -> `None` (pre-turn-1 placeholder)
pub fn extract_codex_session_id(inc: &Incarnation) -> Option<String> {
    if inc.kind == "host_terminal" || inc.source == "herdr:spawn_terminal" {
        return None;
    }
    let val = inc.value.trim();
    if val.is_empty() {
        return None;
    }
    if let Some(rest) = val.strip_prefix("v1:") {
        let (term, sid_raw) = rest.rsplit_once(':')?;
        let sid = sid_raw.trim();
        if !term.is_empty() && is_plausible_session_id(sid) {
            return Some(sid.to_string());
        }
        return None;
    }
    if inc.source == "herdr:codex" {
        if is_plausible_session_id(val) {
            return Some(val.to_string());
        }
        return None;
    }
    if matches!(
        inc.kind.as_str(),
        "host_session" | "codex_session" | "session_id" | "thread_id" | "id"
    ) {
        if is_plausible_session_id(val) {
            return Some(val.to_string());
        }
        if let Some((_, tail)) = val.rsplit_once(':') {
            let sid = tail.trim();
            if is_plausible_session_id(sid) {
                return Some(sid.to_string());
            }
        }
    }
    None
}

/// Extract a Codex session ID directly from stored `(incarnation_kind, incarnation_value)` columns.
pub fn extract_codex_session_id_from_stored(
    incarnation_kind: &str,
    incarnation_value: &str,
) -> Option<String> {
    extract_codex_session_id(&Incarnation {
        kind: incarnation_kind.to_string(),
        value: incarnation_value.to_string(),
        source: String::new(),
    })
}

fn is_plausible_session_id(s: &str) -> bool {
    // Codex session IDs are UUIDs or opaque alphanumeric/dash/underscore tokens >= 8 chars without whitespace.
    s.len() >= 8
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Parse the `session_meta` header from the initial lines of a Codex rollout JSONL file.
pub fn parse_codex_session_meta(header_bytes: &[u8]) -> Option<CodexSessionMeta> {
    let text = String::from_utf8_lossy(header_bytes);
    for line in text.lines().take(16) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("type").and_then(Value::as_str) != Some("session_meta") {
            continue;
        }
        let payload = val.get("payload").unwrap_or(&val);
        let session_id = payload
            .get("id")
            .or_else(|| payload.get("session_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_string();
        let cwd = payload
            .get("cwd")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let timestamp = payload
            .get("timestamp")
            .or_else(|| val.get("timestamp"))
            .and_then(Value::as_str)
            .map(str::to_string);
        return Some(CodexSessionMeta {
            session_id,
            cwd,
            timestamp,
        });
    }
    None
}

/// Strictly select the rollout file belonging to a specific Codex instance.
///
/// Rules:
/// - When `expected_session_id` is `Some(sid)`: ONLY files with `meta.session_id == sid` match.
///   Adjacent sessions in the same `cwd` are ALWAYS excluded.
/// - When `expected_session_id` is `None` (e.g., pre-turn-1 Codex child before session upgrade):
///   we NEVER pick a file solely by `cwd`! The caller must instead inspect only files whose
///   `session_id` is NOT in `excluded_session_ids`, whose `cwd` matches (if known), and whose
///   `modified_ms >= min_modified_ms` — and require a UNIQUE match containing our cryptographic
///   `input_marker`. This function returns `Unmatched { reason: "session_id_unverified" }` when
///   `expected_session_id` is `None`.
pub fn select_verified_codex_session(
    candidates: &[CodexCandidateFile],
    expected_session_id: Option<&str>,
) -> CodexSessionSelection {
    let Some(expected_sid) = expected_session_id.filter(|s| !s.is_empty()) else {
        return CodexSessionSelection::Unmatched {
            reason: "session_id_unverified",
        };
    };
    let mut matches: Vec<&CodexCandidateFile> = candidates
        .iter()
        .filter(|c| c.meta.session_id == expected_sid)
        .collect();
    match matches.len() {
        0 => CodexSessionSelection::NotFound,
        1 => CodexSessionSelection::Matched(matches.remove(0).clone()),
        _ => CodexSessionSelection::Unmatched {
            reason: "duplicate_session_files",
        },
    }
}

/// Filter fallback candidate files for a pre-turn-1 spawned Codex child whose `session_id` has not
/// yet been reported by the host: excludes ALL known session IDs of other instances, checks `cwd`
/// equality (when both are known), and checks modification timestamp floor.
pub fn filter_unverified_codex_candidates<'a>(
    candidates: &'a [CodexCandidateFile],
    expected_cwd: Option<&str>,
    excluded_session_ids: &[&str],
    min_modified_ms: i64,
) -> Vec<&'a CodexCandidateFile> {
    candidates
        .iter()
        .filter(|c| {
            if excluded_session_ids
                .iter()
                .any(|ex| *ex == c.meta.session_id)
            {
                return false;
            }
            if c.modified_ms < min_modified_ms {
                return false;
            }
            if let (Some(want), Some(have)) = (expected_cwd, c.meta.cwd.as_deref()) {
                if want.trim_end_matches('/') != have.trim_end_matches('/') {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Match a work item identified by `input_marker` within raw Codex rollout JSONL `full_bytes`,
/// strictly starting at `baseline_offset` (so prior-turn text is NEVER matched).
///
/// If `expected_session_id` is `Some(sid)`, verifies that the file's `session_meta.id` matches
/// `sid` before scanning (returning `Unmatched { reason: "session_id_mismatch" }` on mismatch).
pub fn match_codex_turn_from_bytes(
    full_bytes: &[u8],
    expected_session_id: Option<&str>,
    input_marker: &str,
    baseline_offset: u64,
) -> CodexMatchOutcome {
    if input_marker.trim().is_empty() {
        return CodexMatchOutcome::Unmatched {
            reason: "empty_input_marker",
        };
    }

    let header_slice = &full_bytes[..full_bytes.len().min(32 * 1024)];
    let meta = parse_codex_session_meta(header_slice);
    if let (Some(meta), Some(expected_sid)) = (&meta, expected_session_id.filter(|s| !s.is_empty()))
    {
        if meta.session_id != expected_sid {
            return CodexMatchOutcome::Unmatched {
                reason: "session_id_mismatch",
            };
        }
    }

    let Ok(start_pos) = usize::try_from(baseline_offset) else {
        return CodexMatchOutcome::Unmatched {
            reason: "transcript_truncated_before_baseline",
        };
    };
    if start_pos > full_bytes.len() {
        return CodexMatchOutcome::Unmatched {
            reason: "transcript_truncated_before_baseline",
        };
    }

    let Some(meta) = meta else {
        return CodexMatchOutcome::Unmatched {
            reason: "missing_session_meta",
        };
    };
    // Capture the last assistant message strictly BEFORE `baseline_offset` so we can detect
    // stale carry-over if Codex repeats a prior `last_agent_message` on an empty turn.
    let prior_last_assistant = if start_pos > 0 {
        extract_last_assistant_message_before(&full_bytes[..start_pos])
    } else {
        None
    };

    let slice = &full_bytes[start_pos..];
    if slice.is_empty() {
        return CodexMatchOutcome::NotFoundYet;
    }

    let mut parsed_any_event = false;
    let mut bad_middle_lines = 0usize;
    let mut saw_partial_trailing_line = false;

    let mut current_task_turn_id: Option<String> = None;
    let mut matched = false;
    let mut matched_turn_id: Option<String> = None;
    let mut matched_user_offset: u64 = 0;
    let mut matched_end_offset: u64 = baseline_offset;

    // Assistant outputs strictly INSIDE the matched turn (after matched user message).
    let mut turn_final_answer: Option<String> = None;
    let mut turn_unphased_assistant: Option<String> = None;
    let mut turn_event_agent_msg: Option<String> = None;
    let mut saw_any_assistant_item_in_turn = false;
    let mut turn_completed = false;
    let mut task_complete_last_msg: Option<String> = None;
    let mut task_complete_duration_ms: Option<i64> = None;
    let mut turn_interrupted = false;
    let mut turn_failed_detail: Option<String> = None;
    let mut streaming_in_progress = false;
    let mut saw_incomplete_output = false;
    let mut incomplete_texts: Vec<String> = Vec::new();
    let mut unknown_status_drift = false;
    let mut nested_tasks = NestedTaskTracker::default();

    let mut rel_offset = 0usize;
    let total_len = slice.len();
    while rel_offset < total_len {
        let line_start = rel_offset;
        let nl_pos = slice[line_start..].iter().position(|&b| b == b'\n');
        let (line_bytes, next_offset, has_newline) = match nl_pos {
            Some(pos) => (
                &slice[line_start..line_start + pos],
                line_start + pos + 1,
                true,
            ),
            None => (&slice[line_start..], total_len, false),
        };
        rel_offset = next_offset;
        let abs_line_start = (start_pos + line_start) as u64;
        let abs_line_end = (start_pos + next_offset) as u64;

        let line_str = match std::str::from_utf8(line_bytes) {
            Ok(s) => s.trim(),
            Err(_) => {
                if !has_newline {
                    saw_partial_trailing_line = true;
                } else {
                    bad_middle_lines += 1;
                }
                continue;
            }
        };
        if line_str.is_empty() {
            continue;
        }
        let val: Value = match serde_json::from_str(line_str) {
            Ok(v) => v,
            Err(_) => {
                if !has_newline {
                    saw_partial_trailing_line = true;
                } else {
                    bad_middle_lines += 1;
                }
                continue;
            }
        };
        parsed_any_event = true;

        let top_type = val.get("type").and_then(Value::as_str).unwrap_or("");
        let payload = val.get("payload").unwrap_or(&Value::Null);

        match top_type {
            "event_msg" => {
                let ev_type = payload.get("type").and_then(Value::as_str).unwrap_or("");
                match ev_type {
                    "task_started" => {
                        let tid = non_empty_str(payload.get("turn_id")).map(str::to_string);
                        if matched {
                            // A NEW task_started with a different turn_id means our matched turn
                            // ended before this next turn began! Stop scanning so Turn N+1 text
                            // NEVER leaks into Turn N.
                            if tid.is_some()
                                && (matched_turn_id.is_none()
                                    || !turn_ids_compatible(
                                        matched_turn_id.as_deref(),
                                        tid.as_deref(),
                                    ))
                            {
                                break;
                            }
                        } else {
                            current_task_turn_id = tid;
                        }
                    }
                    "user_message" => {
                        let msg = payload
                            .get("message")
                            .or_else(|| payload.get("text"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if !matched {
                            if msg.contains(input_marker) {
                                matched = true;
                                matched_turn_id = current_task_turn_id.clone().or_else(|| {
                                    non_empty_str(payload.get("turn_id")).map(str::to_string)
                                });
                                matched_user_offset = abs_line_start;
                                matched_end_offset = abs_line_end;
                            }
                        } else if !msg.contains(input_marker) {
                            // Next user message started -> hard turn boundary!
                            break;
                        }
                    }
                    "agent_message" => {
                        if matched {
                            let phase = payload.get("phase").and_then(Value::as_str);
                            if phase != Some("commentary") {
                                if let Some(msg) = payload
                                    .get("message")
                                    .or_else(|| payload.get("text"))
                                    .and_then(Value::as_str)
                                {
                                    saw_any_assistant_item_in_turn = true;
                                    turn_event_agent_msg = Some(msg.to_string());
                                    matched_end_offset = abs_line_end;
                                }
                            }
                        }
                    }
                    "task_complete" => {
                        if matched {
                            let tid = non_empty_str(payload.get("turn_id")).map(str::to_string);
                            // Ignore completion of an unrelated turn_id if both are known.
                            if !turn_ids_compatible(matched_turn_id.as_deref(), tid.as_deref()) {
                                continue;
                            }
                            if matched_turn_id.is_none() {
                                matched_turn_id = tid;
                            }
                            turn_completed = true;
                            task_complete_duration_ms =
                                payload.get("duration_ms").and_then(Value::as_i64);
                            task_complete_last_msg = payload
                                .get("last_agent_message")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            matched_end_offset = abs_line_end;
                            break;
                        } else {
                            current_task_turn_id = None;
                        }
                    }
                    "turn_aborted" | "task_aborted" | "interrupted" => {
                        if matched {
                            let tid = non_empty_str(payload.get("turn_id")).map(str::to_string);
                            if !turn_ids_compatible(matched_turn_id.as_deref(), tid.as_deref()) {
                                continue;
                            }
                            turn_interrupted = true;
                            matched_end_offset = abs_line_end;
                            break;
                        } else {
                            current_task_turn_id = None;
                        }
                    }
                    "task_failed" | "turn_failed" | "error" if matched => {
                        let tid = non_empty_str(payload.get("turn_id")).map(str::to_string);
                        if !turn_ids_compatible(matched_turn_id.as_deref(), tid.as_deref()) {
                            continue;
                        }
                        let fatal = ev_type != "error"
                            || payload
                                .get("will_retry")
                                .and_then(Value::as_bool)
                                .map(|r| !r)
                                .unwrap_or(true);
                        if fatal {
                            let msg = payload
                                .get("message")
                                .or_else(|| payload.get("error"))
                                .and_then(Value::as_str)
                                .unwrap_or("Codex turn failed")
                                .to_string();
                            turn_failed_detail = Some(msg);
                            matched_end_offset = abs_line_end;
                            break;
                        }
                    }
                    other
                        if matched
                            && nested_tasks.handle_event_msg(
                                other,
                                payload,
                                matched_turn_id.as_deref(),
                            ) =>
                    {
                        matched_end_offset = abs_line_end;
                    }
                    _ => {}
                }
            }
            "response_item" => {
                let item_type = payload.get("type").and_then(Value::as_str).unwrap_or("");
                if item_type == "message" {
                    let role = payload.get("role").and_then(Value::as_str).unwrap_or("");
                    match role {
                        "user" => {
                            let text = extract_message_content_text(payload, "input_text");
                            if !matched {
                                if text.contains(input_marker) {
                                    matched = true;
                                    matched_turn_id = current_task_turn_id.clone().or_else(|| {
                                        non_empty_str(payload.get("turn_id")).map(str::to_string)
                                    });
                                    matched_user_offset = abs_line_start;
                                    matched_end_offset = abs_line_end;
                                }
                            } else if !text.contains(input_marker) {
                                // Subsequent user message -> stop scanning!
                                break;
                            }
                        }
                        "assistant" if matched => {
                            let phase = payload.get("phase").and_then(Value::as_str);
                            let status = parse_assistant_status(payload);
                            let text = extract_message_content_text(payload, "output_text");
                            if phase == Some("commentary") {
                                // Commentary narration is NEVER treated as final output.
                                continue;
                            }
                            match status {
                                AssistantStatus::InProgress => {
                                    // P5 / P-C1: Streaming / in-progress output invalidates prior
                                    // candidates and must NEVER be accepted as final.
                                    streaming_in_progress = true;
                                    turn_final_answer = None;
                                    turn_unphased_assistant = None;
                                    matched_end_offset = abs_line_end;
                                    continue;
                                }
                                AssistantStatus::Incomplete => {
                                    // P5 / P-C1: Truncated / incomplete assistant output
                                    // invalidates prior candidates and must NEVER be accepted as a
                                    // credible final answer (nor via `last_agent_message` fallback).
                                    saw_incomplete_output = true;
                                    turn_final_answer = None;
                                    turn_unphased_assistant = None;
                                    let trimmed = text.trim();
                                    if !trimmed.is_empty() {
                                        incomplete_texts.push(trimmed.to_string());
                                    }
                                    matched_end_offset = abs_line_end;
                                    continue;
                                }
                                AssistantStatus::UnknownOrInvalid => {
                                    // Unknown string status OR non-string status type drift ->
                                    // invalidate prior candidates and fail closed unless superseded
                                    // by a later non-empty `phase=final_answer` + `status="completed"`.
                                    unknown_status_drift = true;
                                    turn_final_answer = None;
                                    turn_unphased_assistant = None;
                                    matched_end_offset = abs_line_end;
                                    continue;
                                }
                                AssistantStatus::Completed | AssistantStatus::Missing => {}
                            }
                            if !text.trim().is_empty() {
                                saw_any_assistant_item_in_turn = true;
                                matched_end_offset = abs_line_end;
                                if phase == Some("final_answer") {
                                    if status == AssistantStatus::Completed {
                                        turn_final_answer = Some(text);
                                        streaming_in_progress = false;
                                        saw_incomplete_output = false;
                                        unknown_status_drift = false;
                                    } else if !streaming_in_progress
                                        && !saw_incomplete_output
                                        && !unknown_status_drift
                                    {
                                        // Legacy format compatibility (missing `status` field):
                                        // accepted ONLY when no prior blocking status occurred.
                                        turn_final_answer = Some(text);
                                    }
                                } else if !streaming_in_progress
                                    && !saw_incomplete_output
                                    && !unknown_status_drift
                                {
                                    turn_unphased_assistant = Some(text);
                                }
                            }
                        }
                        _ => {}
                    }
                } else if matched && item_type == "function_call" {
                    let ev_tid = non_empty_str(payload.get("turn_id"));
                    if !turn_ids_compatible(matched_turn_id.as_deref(), ev_tid) {
                        continue;
                    }
                    let fn_name = payload.get("name").and_then(Value::as_str).unwrap_or("");
                    if matches!(
                        fn_name,
                        "spawn_agent" | "wait_agent" | "subagent" | "collab_agent_spawn"
                    ) {
                        let call_id = non_empty_str(payload.get("call_id"));
                        nested_tasks
                            .function_call
                            .start(call_id, ev_tid.or(matched_turn_id.as_deref()));
                        matched_end_offset = abs_line_end;
                    }
                } else if matched && item_type == "function_call_output" {
                    let ev_tid = non_empty_str(payload.get("turn_id"));
                    if !turn_ids_compatible(matched_turn_id.as_deref(), ev_tid) {
                        continue;
                    }
                    if let Some(call_id) = non_empty_str(payload.get("call_id")) {
                        nested_tasks.function_call.end(Some(call_id), ev_tid);
                        matched_end_offset = abs_line_end;
                    }
                }
                // Deliberately ignore: custom_tool_call, custom_tool_call_output,
                // non-subagent function_call/output, reasoning, local_shell_call,
                // web_search_call, agent_message.
            }
            _ => {}
        }
    }

    if bad_middle_lines > 0 {
        return CodexMatchOutcome::Unmatched {
            reason: "corrupt_transcript_slice",
        };
    }

    if !parsed_any_event {
        return CodexMatchOutcome::NotFoundYet;
    }

    if !matched {
        return CodexMatchOutcome::NotFoundYet;
    }

    if turn_interrupted {
        return CodexMatchOutcome::Matched {
            kind: AutoResultKind::Interrupted,
            body: None,
            evidence: CodexMatchEvidence {
                session_id: meta.session_id,
                turn_id: matched_turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms: task_complete_duration_ms,
                match_kind: "interrupted".to_string(),
                source: "codex_rollout_jsonl".to_string(),
            },
        };
    }

    if let Some(detail) = turn_failed_detail {
        return CodexMatchOutcome::Matched {
            kind: AutoResultKind::Failed,
            body: Some(detail),
            evidence: CodexMatchEvidence {
                session_id: meta.session_id,
                turn_id: matched_turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms: task_complete_duration_ms,
                match_kind: "failed".to_string(),
                source: "codex_rollout_jsonl".to_string(),
            },
        };
    }

    // P5 / FIX-05: Wait until a reliable turn-end event (`task_complete`) arrives; NEVER commit
    // early on `response_item(phase=final_answer)` alone before the turn finishes!
    if !turn_completed {
        return CodexMatchOutcome::InProgress {
            turn_id: matched_turn_id,
            matched_user_offset,
        };
    }

    if saw_partial_trailing_line || streaming_in_progress || nested_tasks.has_pending() {
        return CodexMatchOutcome::InProgress {
            turn_id: matched_turn_id,
            matched_user_offset,
        };
    }

    if saw_incomplete_output {
        return CodexMatchOutcome::Unmatched {
            reason: "incomplete_assistant_output",
        };
    }

    if unknown_status_drift {
        return CodexMatchOutcome::Unmatched {
            reason: "unknown_assistant_status_format",
        };
    }

    let is_rejected_incomplete = |cand: &str| -> bool {
        let t = cand.trim();
        !t.is_empty() && incomplete_texts.iter().any(|inc| inc == t)
    };

    // Turn completed (`task_complete` seen)!
    // Priority:
    //   1. `response_item` with `phase == "final_answer"` in this turn
    //   2. `task_complete.last_agent_message` (ONLY if not a stale carry-over from before
    //      `baseline_offset` AND not matching a rejected `incomplete` emission!)
    //   3. unphased `response_item` (`role == "assistant"`) in this turn
    //   4. `event_msg` `agent_message` in this turn (never matching a rejected `incomplete` emission)
    let candidate_text = turn_final_answer
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let tc = task_complete_last_msg
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            if is_rejected_incomplete(tc) {
                return None;
            }
            if !saw_any_assistant_item_in_turn {
                if let Some(ref prior) = prior_last_assistant {
                    if prior.trim() == tc {
                        // Duplicate carry-over of prior turn's last message when this turn
                        // emitted ZERO assistant items -> treat as NoOutput, never stale text!
                        return None;
                    }
                }
            }
            task_complete_last_msg.clone()
        })
        .or_else(|| turn_unphased_assistant.filter(|s| !s.trim().is_empty()))
        .or_else(|| {
            turn_event_agent_msg.filter(|s| !s.trim().is_empty() && !is_rejected_incomplete(s))
        });

    match candidate_text {
        Some(text) => {
            let kind = classify_codex_output_kind(&text);
            CodexMatchOutcome::Matched {
                kind,
                body: Some(text),
                evidence: CodexMatchEvidence {
                    session_id: meta.session_id,
                    turn_id: matched_turn_id,
                    baseline_offset,
                    matched_user_offset,
                    end_offset: matched_end_offset,
                    duration_ms: task_complete_duration_ms,
                    match_kind: "task_complete".to_string(),
                    source: "codex_rollout_jsonl".to_string(),
                },
            }
        }
        None => CodexMatchOutcome::Matched {
            kind: AutoResultKind::NoOutput,
            body: None,
            evidence: CodexMatchEvidence {
                session_id: meta.session_id,
                turn_id: matched_turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms: task_complete_duration_ms,
                match_kind: "task_complete_no_output".to_string(),
                source: "codex_rollout_jsonl".to_string(),
            },
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AssistantStatus {
    Missing,
    Completed,
    InProgress,
    Incomplete,
    UnknownOrInvalid,
}

fn parse_assistant_status(payload: &Value) -> AssistantStatus {
    match payload.get("status") {
        None => AssistantStatus::Missing,
        Some(Value::String(s)) => match s.as_str() {
            "completed" => AssistantStatus::Completed,
            "in_progress" => AssistantStatus::InProgress,
            "incomplete" => AssistantStatus::Incomplete,
            _ => AssistantStatus::UnknownOrInvalid,
        },
        Some(_) => AssistantStatus::UnknownOrInvalid,
    }
}

fn non_empty_str(val: Option<&Value>) -> Option<&str> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn turn_ids_compatible(expected: Option<&str>, actual: Option<&str>) -> bool {
    match (expected, actual) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

fn extract_first_id<'a>(payload: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(id) = non_empty_str(payload.get(*key)) {
            return Some(id);
        }
    }
    None
}

#[derive(Default)]
struct PendingFamily {
    keyed: HashMap<String, Option<String>>,
    unkeyed: Vec<Option<String>>,
}

impl PendingFamily {
    fn start(&mut self, id: Option<&str>, turn_id: Option<&str>) {
        let tid = turn_id.map(str::to_string);
        match id {
            Some(key) => match self.keyed.get_mut(key) {
                Some(existing_tid) => {
                    if existing_tid.is_none() {
                        *existing_tid = tid;
                    }
                }
                None => {
                    self.keyed.insert(key.to_string(), tid);
                }
            },
            None => {
                self.unkeyed.push(tid);
            }
        }
    }

    fn end(&mut self, id: Option<&str>, turn_id: Option<&str>) {
        match id {
            Some(key) => {
                let can_remove = self
                    .keyed
                    .get(key)
                    .map(|start_tid| turn_ids_compatible(start_tid.as_deref(), turn_id))
                    .unwrap_or(false);
                if can_remove {
                    self.keyed.remove(key);
                }
            }
            None => {
                if let Some(pos) = self
                    .unkeyed
                    .iter()
                    .position(|start_tid| turn_ids_compatible(start_tid.as_deref(), turn_id))
                {
                    self.unkeyed.remove(pos);
                }
            }
        }
    }

    fn has_pending(&self) -> bool {
        !self.keyed.is_empty() || !self.unkeyed.is_empty()
    }
}

#[derive(Default)]
struct NestedTaskTracker {
    subagent: PendingFamily,
    nested_task: PendingFamily,
    collab_agent_spawn: PendingFamily,
    agent_spawn: PendingFamily,
    collab_agent_wait: PendingFamily,
    function_call: PendingFamily,
}

impl NestedTaskTracker {
    fn handle_event_msg(
        &mut self,
        ev_type: &str,
        payload: &Value,
        matched_turn_id: Option<&str>,
    ) -> bool {
        const SUBAGENT_ID_KEYS: &[&str] = &["subagent_id", "agent_id", "task_id", "call_id", "id"];
        const NESTED_TASK_ID_KEYS: &[&str] =
            &["task_id", "subagent_id", "agent_id", "call_id", "id"];
        const SPAWN_ID_KEYS: &[&str] = &["call_id", "agent_id", "subagent_id", "task_id", "id"];
        const WAIT_ID_KEYS: &[&str] = &["call_id", "task_id", "agent_id", "subagent_id", "id"];

        let (family, is_start, id_keys): (&mut PendingFamily, bool, &[&str]) = match ev_type {
            "subagent_started" => (&mut self.subagent, true, SUBAGENT_ID_KEYS),
            "subagent_completed" | "subagent_failed" => {
                (&mut self.subagent, false, SUBAGENT_ID_KEYS)
            }
            "nested_task_started" => (&mut self.nested_task, true, NESTED_TASK_ID_KEYS),
            "nested_task_completed" | "nested_task_failed" => {
                (&mut self.nested_task, false, NESTED_TASK_ID_KEYS)
            }
            "collab_agent_spawn_begin" => (&mut self.collab_agent_spawn, true, SPAWN_ID_KEYS),
            "collab_agent_spawn_end" => (&mut self.collab_agent_spawn, false, SPAWN_ID_KEYS),
            "agent_spawn_begin" => (&mut self.agent_spawn, true, SPAWN_ID_KEYS),
            "agent_spawn_end" => (&mut self.agent_spawn, false, SPAWN_ID_KEYS),
            "collab_agent_wait_begin" => (&mut self.collab_agent_wait, true, WAIT_ID_KEYS),
            "collab_agent_wait_end" => (&mut self.collab_agent_wait, false, WAIT_ID_KEYS),
            _ => return false,
        };

        let ev_tid = non_empty_str(payload.get("turn_id"));
        if !turn_ids_compatible(matched_turn_id, ev_tid) {
            return false;
        }
        let id = extract_first_id(payload, id_keys);
        if is_start {
            family.start(id, ev_tid.or(matched_turn_id));
        } else {
            family.end(id, ev_tid);
        }
        true
    }

    fn has_pending(&self) -> bool {
        self.subagent.has_pending()
            || self.nested_task.has_pending()
            || self.collab_agent_spawn.has_pending()
            || self.agent_spawn.has_pending()
            || self.collab_agent_wait.has_pending()
            || self.function_call.has_pending()
    }
}

fn extract_message_content_text(payload: &Value, preferred_part_type: &str) -> String {
    let Some(content) = payload.get("content") else {
        return String::new();
    };
    if let Some(s) = content.as_str() {
        return s.to_string();
    }
    let Some(arr) = content.as_array() else {
        return String::new();
    };
    let mut parts = Vec::new();
    for item in arr {
        let ptype = item.get("type").and_then(Value::as_str).unwrap_or("");
        if ptype == preferred_part_type || ptype == "text" {
            if let Some(t) = item.get("text").and_then(Value::as_str) {
                parts.push(t);
            }
        }
    }
    parts.join("\n")
}

fn extract_last_assistant_message_before(prefix_bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(prefix_bytes);
    let mut last: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let top_type = val.get("type").and_then(Value::as_str).unwrap_or("");
        let payload = val.get("payload").unwrap_or(&Value::Null);
        match top_type {
            "event_msg" if payload.get("type").and_then(Value::as_str) == Some("task_complete") => {
                if let Some(msg) = payload
                    .get("last_agent_message")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    last = Some(msg.to_string());
                }
            }
            "response_item"
                if payload.get("type").and_then(Value::as_str) == Some("message")
                    && payload.get("role").and_then(Value::as_str) == Some("assistant")
                    && payload.get("phase").and_then(Value::as_str) != Some("commentary") =>
            {
                let t = extract_message_content_text(payload, "output_text");
                if !t.trim().is_empty() {
                    last = Some(t);
                }
            }
            _ => {}
        }
    }
    last
}

/// Truthfully classify whether a non-empty Codex final assistant response is requesting
/// clarification/confirmation from the caller (`AutoResultKind::Clarification`) vs delivering a
/// substantive final answer (`AutoResultKind::FinalAnswer`).
pub fn classify_codex_output_kind(text: &str) -> AutoResultKind {
    crate::results::classify_auto_output_kind(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn jsonl(lines: &[Value]) -> Vec<u8> {
        let mut out = String::new();
        for l in lines {
            out.push_str(&serde_json::to_string(l).unwrap());
            out.push('\n');
        }
        out.into_bytes()
    }

    fn session_meta_line(sid: &str, cwd: &str) -> Value {
        json!({
            "timestamp": "2026-12-18T00:00:00Z",
            "type": "session_meta",
            "payload": {
                "id": sid,
                "cwd": cwd,
                "timestamp": "2026-12-18T00:00:00Z",
                "cli_version": "0.120.0"
            }
        })
    }

    fn user_msg(text: &str) -> Value {
        json!({
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "user",
                "content": [{ "type": "input_text", "text": text }]
            }
        })
    }

    fn assistant_msg(phase: Option<&str>, text: &str) -> Value {
        let mut payload = json!({
            "type": "message",
            "role": "assistant",
            "status": "completed",
            "content": [{ "type": "output_text", "text": text }]
        });
        if let Some(p) = phase {
            payload["phase"] = json!(p);
        }
        json!({ "type": "response_item", "payload": payload })
    }

    #[test]
    fn extracts_codex_session_id_and_ignores_pre_turn1_placeholder() {
        let upgraded = Incarnation {
            kind: "host_session".into(),
            value: "v1:term_9:019d0501-abcd-7000-8000-111122223333".into(),
            source: "herdr:codex".into(),
        };
        assert_eq!(
            extract_codex_session_id(&upgraded).as_deref(),
            Some("019d0501-abcd-7000-8000-111122223333")
        );

        let placeholder = Incarnation {
            kind: "host_terminal".into(),
            value: "term_9".into(),
            source: "herdr:spawn_terminal".into(),
        };
        assert_eq!(extract_codex_session_id(&placeholder), None);

        let hc_inc = Incarnation {
            kind: "host_session".into(),
            value: "019d0501-abcd-7000-8000-999988887777".into(),
            source: "hc:codex".into(),
        };
        assert_eq!(
            extract_codex_session_id(&hc_inc).as_deref(),
            Some("019d0501-abcd-7000-8000-999988887777")
        );
    }

    #[test]
    fn excludes_adjacent_sessions_in_same_directory() {
        let c1 = CodexCandidateFile {
            path: "/tmp/sessions/rollout-a.jsonl".into(),
            meta: CodexSessionMeta {
                session_id: "sid-aaaa-1111".into(),
                cwd: Some("/work/repo".into()),
                timestamp: None,
            },
            file_len: 100,
            modified_ms: 1000,
        };
        let c2 = CodexCandidateFile {
            path: "/tmp/sessions/rollout-b.jsonl".into(),
            meta: CodexSessionMeta {
                session_id: "sid-bbbb-2222".into(),
                cwd: Some("/work/repo".into()),
                timestamp: None,
            },
            file_len: 200,
            modified_ms: 2000,
        };
        assert_eq!(
            select_verified_codex_session(&[c1.clone(), c2.clone()], Some("sid-aaaa-1111")),
            CodexSessionSelection::Matched(c1)
        );
        assert_eq!(
            select_verified_codex_session(&[c2], Some("sid-aaaa-1111")),
            CodexSessionSelection::NotFound
        );
        assert_eq!(
            select_verified_codex_session(&[], None),
            CodexSessionSelection::Unmatched {
                reason: "session_id_unverified"
            }
        );
    }

    #[test]
    fn baseline_offset_excludes_stale_turns_and_ignores_commentary_and_tool_outputs() {
        let prefix = jsonl(&[
            session_meta_line("sid-1111-aaaa", "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-old"}}),
            user_msg("[pat&mat send mgr-1111] Old turn"),
            assistant_msg(Some("final_answer"), "STALE OLD ANSWER"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn-old", "last_agent_message": "STALE OLD ANSWER"}}),
        ]);
        let baseline = prefix.len() as u64;

        // Searching for the old marker AFTER baseline MUST NOT match stale turn!
        assert_eq!(
            match_codex_turn_from_bytes(
                &prefix,
                Some("sid-1111-aaaa"),
                "[pat&mat send mgr-1111]",
                baseline
            ),
            CodexMatchOutcome::NotFoundYet
        );

        let mut full = prefix;
        full.extend_from_slice(&jsonl(&[
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-new"}}),
            user_msg("[pat&mat send mgr-2222] Check build status"),
            assistant_msg(Some("commentary"), "Running cargo test now..."),
            json!({"type": "response_item", "payload": {"type": "custom_tool_call", "name": "exec_command", "input": "cargo test"}}),
            json!({"type": "response_item", "payload": {"type": "custom_tool_call_output", "output": "TOOL NOISE OUTPUT"}}),
            json!({"type": "response_item", "payload": {"type": "reasoning", "summary": []}}),
            assistant_msg(Some("final_answer"), "Build passed with 0 errors."),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn-new", "duration_ms": 4200, "last_agent_message": "Build passed with 0 errors."}}),
            // Next turn must never leak into mgr-2222
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-next"}}),
            user_msg("[pat&mat send mgr-3333] Another task"),
            assistant_msg(Some("final_answer"), "NEXT TURN ANSWER"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn-next", "last_agent_message": "NEXT TURN ANSWER"}}),
        ]));

        let res = match_codex_turn_from_bytes(
            &full,
            Some("sid-1111-aaaa"),
            "[pat&mat send mgr-2222]",
            baseline,
        );
        match res {
            CodexMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Build passed with 0 errors."));
                assert_eq!(evidence.session_id, "sid-1111-aaaa");
                assert_eq!(evidence.turn_id.as_deref(), Some("turn-new"));
                assert_eq!(evidence.duration_ms, Some(4200));
                assert!(evidence.matched_user_offset >= baseline);
            }
            other => panic!("expected Matched final answer, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_last_agent_message_on_empty_turn_reports_no_output_not_stale_answer() {
        let prefix = jsonl(&[
            session_meta_line("sid-dup-1111", "/repo"),
            user_msg("previous prompt"),
            assistant_msg(Some("final_answer"), "STALE_PREV_OUTPUT"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t1", "last_agent_message": "STALE_PREV_OUTPUT"}}),
        ]);
        let baseline = prefix.len() as u64;
        let mut full = prefix;
        full.extend_from_slice(&jsonl(&[
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t2"}}),
            user_msg("[pat&mat send mgr-empty] Silent task"),
            // Codex emits task_complete carrying over previous turn's last_agent_message without emitting any assistant item in t2!
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t2", "last_agent_message": "STALE_PREV_OUTPUT"}}),
        ]));

        let res = match_codex_turn_from_bytes(
            &full,
            Some("sid-dup-1111"),
            "[pat&mat send mgr-empty]",
            baseline,
        );
        match res {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::NoOutput);
                assert_eq!(body, None);
            }
            other => panic!("expected NoOutput, got {other:?}"),
        }
    }

    #[test]
    fn handles_clarification_interrupted_failed_and_truncated_trailing_write() {
        // 1. Clarification
        let clar = jsonl(&[
            session_meta_line("sid-clar-1111", "/repo"),
            user_msg("[pat&mat send mgr-clar] Deploy"),
            assistant_msg(
                Some("final_answer"),
                "Before I proceed, please confirm: should I target staging or production?",
            ),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t1", "last_agent_message": "Before I proceed, please confirm: should I target staging or production?"}}),
        ]);
        match match_codex_turn_from_bytes(
            &clar,
            Some("sid-clar-1111"),
            "[pat&mat send mgr-clar]",
            0,
        ) {
            CodexMatchOutcome::Matched { kind, .. } => {
                assert_eq!(kind, AutoResultKind::Clarification);
            }
            other => panic!("expected Clarification, got {other:?}"),
        }

        // 2. Interrupted
        let intr = jsonl(&[
            session_meta_line("sid-intr-1111", "/repo"),
            user_msg("[pat&mat send mgr-intr] Long job"),
            assistant_msg(Some("commentary"), "Working..."),
            json!({"type": "event_msg", "payload": {"type": "turn_aborted", "reason": "interrupted"}}),
        ]);
        match match_codex_turn_from_bytes(
            &intr,
            Some("sid-intr-1111"),
            "[pat&mat send mgr-intr]",
            0,
        ) {
            CodexMatchOutcome::Matched { kind, .. } => {
                assert_eq!(kind, AutoResultKind::Interrupted);
            }
            other => panic!("expected Interrupted, got {other:?}"),
        }

        // 3. Partial trailing write -> InProgress (never premature answer or crash)
        let mut partial = jsonl(&[
            session_meta_line("sid-part-1111", "/repo"),
            user_msg("[pat&mat send mgr-part] Slow task"),
            assistant_msg(Some("commentary"), "Still running"),
        ]);
        partial.extend_from_slice(br#"{"type":"event_msg","payload":{"type":"task_com"#);
        match match_codex_turn_from_bytes(
            &partial,
            Some("sid-part-1111"),
            "[pat&mat send mgr-part]",
            0,
        ) {
            CodexMatchOutcome::InProgress { .. } => {}
            other => panic!("expected InProgress on truncated trailing write, got {other:?}"),
        }

        // 4. Session ID mismatch -> Unmatched
        assert_eq!(
            match_codex_turn_from_bytes(
                &clar,
                Some("sid-other-9999"),
                "[pat&mat send mgr-clar]",
                0
            ),
            CodexMatchOutcome::Unmatched {
                reason: "session_id_mismatch"
            }
        );

        // 5. `v1:<term>:<uuid>` handles terminal IDs that contain colons (e.g. `term_w1:p91`)
        //    and raw `herdr:codex` session IDs without `terminal_id`.
        let inc_colon = Incarnation {
            kind: "host_session".into(),
            value: "v1:term_w1:p91:11111111-2222-3333-4444-555555555555".into(),
            source: "herdr:codex".into(),
        };
        assert_eq!(
            extract_codex_session_id(&inc_colon).as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        let inc_bare = Incarnation {
            kind: "host_session".into(),
            value: "11111111-2222-3333-4444-555555555555".into(),
            source: "herdr:codex".into(),
        };
        assert_eq!(
            extract_codex_session_id(&inc_bare).as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
    }

    #[test]
    fn baseline_offset_truncation_and_overflow_fail_closed_while_exact_eof_waits() {
        let prefix = jsonl(&[
            session_meta_line("sid-trunc-1111", "/repo"),
            user_msg("[pat&mat send mgr-old] Old prompt"),
            assistant_msg(Some("final_answer"), "STALE_ANSWER"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t0", "last_agent_message": "STALE_ANSWER"}}),
        ]);
        let exact_eof = prefix.len() as u64;

        // Baseline exactly equal to file length -> NotFoundYet (waiting for new bytes).
        assert_eq!(
            match_codex_turn_from_bytes(
                &prefix,
                Some("sid-trunc-1111"),
                "[pat&mat send mgr-new]",
                exact_eof
            ),
            CodexMatchOutcome::NotFoundYet
        );

        // Baseline strictly past EOF -> transcript_truncated_before_baseline (never NotFoundYet or tail fallback).
        assert_eq!(
            match_codex_turn_from_bytes(
                &prefix,
                Some("sid-trunc-1111"),
                "[pat&mat send mgr-new]",
                exact_eof + 1
            ),
            CodexMatchOutcome::Unmatched {
                reason: "transcript_truncated_before_baseline"
            }
        );

        // File truncated all the way to empty / partial header with positive baseline -> truncated.
        assert_eq!(
            match_codex_turn_from_bytes(
                b"",
                Some("sid-trunc-1111"),
                "[pat&mat send mgr-new]",
                exact_eof
            ),
            CodexMatchOutcome::Unmatched {
                reason: "transcript_truncated_before_baseline"
            }
        );

        // Extreme baseline_offset (`u64::MAX`, overflows usize on 32-bit / exceeds len on 64-bit).
        assert_eq!(
            match_codex_turn_from_bytes(
                &prefix,
                Some("sid-trunc-1111"),
                "[pat&mat send mgr-new]",
                u64::MAX
            ),
            CodexMatchOutcome::Unmatched {
                reason: "transcript_truncated_before_baseline"
            }
        );

        // Session ID mismatch still takes precedence when a different session header is present.
        assert_eq!(
            match_codex_turn_from_bytes(
                &prefix,
                Some("sid-other-9999"),
                "[pat&mat send mgr-new]",
                exact_eof + 100
            ),
            CodexMatchOutcome::Unmatched {
                reason: "session_id_mismatch"
            }
        );
    }

    #[test]
    fn corrupt_complete_middle_lines_fail_closed_across_all_match_paths_while_partial_trailing_waits()
     {
        let sid = "sid-corrupt-1111";
        let marker = "[pat&mat send mgr-corrupt]";
        let header = jsonl(&[session_meta_line(sid, "/repo")]);
        let baseline = header.len() as u64;

        // 1. Corrupt complete JSON line between user_message and task_complete -> Unmatched!
        let mut with_complete = header.clone();
        with_complete.extend_from_slice(&jsonl(&[
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t1"}}),
            user_msg(&format!("{marker} run")),
        ]));
        with_complete.extend_from_slice(b"{not valid json middle line\n");
        with_complete.extend_from_slice(&jsonl(&[
            assistant_msg(Some("final_answer"), "MUST_NOT_TRUST_THIS"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t1", "last_agent_message": "MUST_NOT_TRUST_THIS"}}),
        ]));
        assert_eq!(
            match_codex_turn_from_bytes(&with_complete, Some(sid), marker, baseline),
            CodexMatchOutcome::Unmatched {
                reason: "corrupt_transcript_slice"
            }
        );

        // 2. Corrupt invalid-UTF8 complete line before response_item final_answer (no task_complete) -> Unmatched!
        let mut with_final_only = header.clone();
        with_final_only.extend_from_slice(&jsonl(&[user_msg(&format!("{marker} run"))]));
        with_final_only.extend_from_slice(&[0xff, 0xfe, b'\n']);
        with_final_only.extend_from_slice(&jsonl(&[assistant_msg(
            Some("final_answer"),
            "MUST_NOT_TRUST_FINAL_ITEM",
        )]));
        assert_eq!(
            match_codex_turn_from_bytes(&with_final_only, Some(sid), marker, baseline),
            CodexMatchOutcome::Unmatched {
                reason: "corrupt_transcript_slice"
            }
        );

        // 3. Corrupt complete line before turn_aborted (interrupted) -> Unmatched!
        let mut with_interrupted = header.clone();
        with_interrupted.extend_from_slice(&jsonl(&[user_msg(&format!("{marker} run"))]));
        with_interrupted.extend_from_slice(b"CORRUPT_MIDDLE_BEFORE_ABORT\n");
        with_interrupted.extend_from_slice(&jsonl(&[
            json!({"type": "event_msg", "payload": {"type": "turn_aborted", "reason": "interrupted"}}),
        ]));
        assert_eq!(
            match_codex_turn_from_bytes(&with_interrupted, Some(sid), marker, baseline),
            CodexMatchOutcome::Unmatched {
                reason: "corrupt_transcript_slice"
            }
        );

        // 4. Corrupt complete line before task_failed -> Unmatched!
        let mut with_failed = header.clone();
        with_failed.extend_from_slice(&jsonl(&[user_msg(&format!("{marker} run"))]));
        with_failed.extend_from_slice(b"CORRUPT_MIDDLE_BEFORE_FAIL\n");
        with_failed.extend_from_slice(&jsonl(&[
            json!({"type": "event_msg", "payload": {"type": "task_failed", "message": "boom"}}),
        ]));
        assert_eq!(
            match_codex_turn_from_bytes(&with_failed, Some(sid), marker, baseline),
            CodexMatchOutcome::Unmatched {
                reason: "corrupt_transcript_slice"
            }
        );

        // 5. Valid event + corrupt complete line with NO matched marker (`parsed_any_event == true && !matched`) -> Unmatched!
        let mut unmatched_with_corrupt = header.clone();
        unmatched_with_corrupt.extend_from_slice(&jsonl(&[
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t1"}}),
        ]));
        unmatched_with_corrupt.extend_from_slice(b"{corrupt_user_message_line\n");
        assert_eq!(
            match_codex_turn_from_bytes(&unmatched_with_corrupt, Some(sid), marker, baseline),
            CodexMatchOutcome::Unmatched {
                reason: "corrupt_transcript_slice"
            }
        );

        // 6. Corrupt complete line BEFORE matched user_message within scanned slice -> Unmatched!
        let mut corrupt_before_marker = header.clone();
        corrupt_before_marker.extend_from_slice(b"{corrupt_prefix_after_baseline\n");
        corrupt_before_marker.extend_from_slice(&jsonl(&[
            user_msg(&format!("{marker} run")),
            assistant_msg(Some("final_answer"), "MUST_NOT_TRUST_AFTER_CORRUPT"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t1", "last_agent_message": "MUST_NOT_TRUST_AFTER_CORRUPT"}}),
        ]));
        assert_eq!(
            match_codex_turn_from_bytes(&corrupt_before_marker, Some(sid), marker, baseline),
            CodexMatchOutcome::Unmatched {
                reason: "corrupt_transcript_slice"
            }
        );

        // 7. Partial incomplete FINAL line (no trailing newline) STILL waits (InProgress),
        //    even after a `final_answer` response_item!
        let mut partial_after_final = header.clone();
        partial_after_final.extend_from_slice(&jsonl(&[
            user_msg(&format!("{marker} run")),
            assistant_msg(Some("final_answer"), "Answer waiting for task_complete"),
        ]));
        partial_after_final
            .extend_from_slice(br#"{"type":"event_msg","payload":{"type":"task_com"#);
        assert!(matches!(
            match_codex_turn_from_bytes(&partial_after_final, Some(sid), marker, baseline),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 8. Once the partial final line finishes cleanly as valid JSON, it matches normally!
        partial_after_final.extend_from_slice(
            br#"plete","turn_id":"t1","last_agent_message":"Answer waiting for task_complete"}}"#,
        );
        partial_after_final.push(b'\n');
        match match_codex_turn_from_bytes(&partial_after_final, Some(sid), marker, baseline) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Answer waiting for task_complete"));
            }
            other => panic!("expected Matched after partial line completed, got {other:?}"),
        }
    }

    #[test]
    fn p5_codex_rejects_incomplete_waits_for_task_complete_filters_turn_id_and_holds_nested_subtasks()
     {
        let sid = "sid-p5-hardened";
        let marker = "[pat&mat send mgr-p5]";

        // 1. Assistant final_answer with status="in_progress" MUST stay InProgress (never premature answer).
        let in_prog = jsonl(&[
            session_meta_line(sid, "/repo"),
            user_msg(&format!("{marker} run")),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "phase": "final_answer",
                    "status": "in_progress",
                    "content": [{"type": "output_text", "text": "Partial stream..."}]
                }
            }),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&in_prog, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 2. Assistant final_answer WITHOUT task_complete stays InProgress (does not close turn early).
        let no_complete = jsonl(&[
            session_meta_line(sid, "/repo"),
            user_msg(&format!("{marker} run")),
            assistant_msg(Some("final_answer"), "Draft before completion"),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&no_complete, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 3. status="incomplete" MUST fail closed even if task_complete carries last_agent_message!
        let incomplete = jsonl(&[
            session_meta_line(sid, "/repo"),
            user_msg(&format!("{marker} run")),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "phase": "final_answer",
                    "status": "incomplete",
                    "content": [{"type": "output_text", "text": "Truncated output"}]
                }
            }),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t1",
                    "last_agent_message": "Truncated output"
                }
            }),
        ]);
        assert_eq!(
            match_codex_turn_from_bytes(&incomplete, Some(sid), marker, 0),
            CodexMatchOutcome::Unmatched {
                reason: "incomplete_assistant_output"
            }
        );

        // 4. Unknown status drift fails closed!
        let status_drift = jsonl(&[
            session_meta_line(sid, "/repo"),
            user_msg(&format!("{marker} run")),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "phase": "final_answer",
                    "status": "schema_v99_unknown",
                    "content": [{"type": "output_text", "text": "Unknown status"}]
                }
            }),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t1"}}),
        ]);
        assert_eq!(
            match_codex_turn_from_bytes(&status_drift, Some(sid), marker, 0),
            CodexMatchOutcome::Unmatched {
                reason: "unknown_assistant_status_format"
            }
        );

        // 5. Stale/mismatched turn_id abort event MUST NOT abort active turn t2!
        let mismatch_abort = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t2"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "turn_aborted", "turn_id": "t1"}}),
            assistant_msg(Some("final_answer"), "Turn 2 finished cleanly"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t2", "last_agent_message": "Turn 2 finished cleanly"}}),
        ]);
        match match_codex_turn_from_bytes(&mismatch_abort, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Turn 2 finished cleanly"));
            }
            other => panic!("stale turn_id abort must be ignored, got {other:?}"),
        }

        // 6. Unsettled nested sub-task function_call holds in InProgress until its output arrives!
        let nested_open = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t3"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "response_item", "payload": {"type": "function_call", "name": "spawn_agent", "call_id": "call_sub_1"}}),
            assistant_msg(Some("final_answer"), "Spawned helper"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t3", "last_agent_message": "Spawned helper"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&nested_open, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));
    }

    fn assistant_msg_without_status(phase: Option<&str>, text: &str) -> Value {
        let mut payload = json!({
            "type": "message",
            "role": "assistant",
            "content": [{ "type": "output_text", "text": text }]
        });
        if let Some(p) = phase {
            payload["phase"] = json!(p);
        }
        json!({ "type": "response_item", "payload": payload })
    }

    fn assistant_msg_with_raw_status(phase: Option<&str>, status: Value, text: &str) -> Value {
        let mut payload = json!({
            "type": "message",
            "role": "assistant",
            "status": status,
            "content": [{ "type": "output_text", "text": text }]
        });
        if let Some(p) = phase {
            payload["phase"] = json!(p);
        }
        json!({ "type": "response_item", "payload": payload })
    }

    #[test]
    fn p_c1_1_subsequent_incomplete_or_unknown_status_invalidates_prior_final_answer() {
        let sid = "sid-pc1-invalidate";
        let marker = "[pat&mat send mgr-pc1-inv]";

        // 1. completed final -> incomplete -> task_complete => Unmatched
        let completed_then_incomplete = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t1"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg(Some("final_answer"), "Earlier completed final"),
            assistant_msg_with_raw_status(
                Some("final_answer"),
                json!("incomplete"),
                "Truncated follow-up",
            ),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t1",
                    "last_agent_message": "Earlier completed final"
                }
            }),
        ]);
        assert_eq!(
            match_codex_turn_from_bytes(&completed_then_incomplete, Some(sid), marker, 0),
            CodexMatchOutcome::Unmatched {
                reason: "incomplete_assistant_output"
            }
        );

        // 2. completed final -> unknown status -> task_complete => Unmatched
        let completed_then_unknown = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t2"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg(Some("final_answer"), "Earlier completed final"),
            assistant_msg_with_raw_status(
                None,
                json!("future_unknown_state"),
                "Unknown status follow-up",
            ),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t2",
                    "last_agent_message": "Earlier completed final"
                }
            }),
        ]);
        assert_eq!(
            match_codex_turn_from_bytes(&completed_then_unknown, Some(sid), marker, 0),
            CodexMatchOutcome::Unmatched {
                reason: "unknown_assistant_status_format"
            }
        );

        // 3. completed final -> in_progress -> task_complete => InProgress (prior candidate cleared)
        let completed_then_in_progress = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t3"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg(Some("final_answer"), "Earlier completed final"),
            assistant_msg_with_raw_status(
                Some("final_answer"),
                json!("in_progress"),
                "Still streaming...",
            ),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t3",
                    "last_agent_message": "Earlier completed final"
                }
            }),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&completed_then_in_progress, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));
    }

    #[test]
    fn p_c1_1_missing_status_cannot_clear_prior_incomplete_or_unknown_block_but_legacy_still_works()
    {
        let sid = "sid-pc1-nostatus";
        let marker = "[pat&mat send mgr-pc1-ns]";

        // 1. incomplete -> no-status final -> task_complete => Unmatched
        let incomplete_then_no_status = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t1"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg_with_raw_status(Some("final_answer"), json!("incomplete"), "Partial"),
            assistant_msg_without_status(Some("final_answer"), "Statusless final bypass attempt"),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t1",
                    "last_agent_message": "Statusless final bypass attempt"
                }
            }),
        ]);
        assert_eq!(
            match_codex_turn_from_bytes(&incomplete_then_no_status, Some(sid), marker, 0),
            CodexMatchOutcome::Unmatched {
                reason: "incomplete_assistant_output"
            }
        );

        // 2. unknown -> no-status final -> task_complete => Unmatched
        let unknown_then_no_status = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t2"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg_with_raw_status(
                Some("final_answer"),
                json!("v2_weird_status"),
                "Weird status",
            ),
            assistant_msg_without_status(Some("final_answer"), "Statusless final bypass attempt"),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t2",
                    "last_agent_message": "Statusless final bypass attempt"
                }
            }),
        ]);
        assert_eq!(
            match_codex_turn_from_bytes(&unknown_then_no_status, Some(sid), marker, 0),
            CodexMatchOutcome::Unmatched {
                reason: "unknown_assistant_status_format"
            }
        );

        // 3. legacy transcript: no-status final -> task_complete => Matched
        let legacy_no_status = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t3"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg_with_raw_status(
                Some("commentary"),
                json!("incomplete"),
                "Commentary ignored",
            ),
            assistant_msg_without_status(Some("final_answer"), "Legacy statusless answer"),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t3",
                    "last_agent_message": "Legacy statusless answer"
                }
            }),
        ]);
        match match_codex_turn_from_bytes(&legacy_no_status, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Legacy statusless answer"));
            }
            other => panic!("expected legacy Matched, got {other:?}"),
        }
    }

    #[test]
    fn p_c1_1_explicit_completed_final_answer_recovers_from_incomplete_and_unknown_blocks() {
        let sid = "sid-pc1-recover";
        let marker = "[pat&mat send mgr-pc1-rec]";

        // 1. incomplete -> completed final -> task_complete => Matched (later body)
        let incomplete_then_completed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t1"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg_with_raw_status(
                Some("final_answer"),
                json!("incomplete"),
                "First truncated draft",
            ),
            assistant_msg(Some("final_answer"), "Recovered complete final answer"),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t1",
                    "last_agent_message": "Recovered complete final answer"
                }
            }),
        ]);
        match match_codex_turn_from_bytes(&incomplete_then_completed, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Recovered complete final answer"));
            }
            other => panic!("expected Matched after explicit completed final, got {other:?}"),
        }

        // 2. unknown (both string and object drift) -> completed final -> task_complete => Matched (later body)
        let unknown_str_then_completed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t2a"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg_with_raw_status(Some("final_answer"), json!("v99_unknown"), "Draft"),
            assistant_msg(Some("final_answer"), "Recovered after unknown string"),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t2a",
                    "last_agent_message": "Recovered after unknown string"
                }
            }),
        ]);
        match match_codex_turn_from_bytes(&unknown_str_then_completed, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Recovered after unknown string"));
            }
            other => panic!("expected Matched after unknown string recovery, got {other:?}"),
        }

        let unknown_then_completed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t2"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg_with_raw_status(Some("final_answer"), json!({"state": "draft"}), "Draft"),
            assistant_msg(Some("final_answer"), "Recovered after drift"),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t2",
                    "last_agent_message": "Recovered after drift"
                }
            }),
        ]);
        match match_codex_turn_from_bytes(&unknown_then_completed, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Recovered after drift"));
            }
            other => panic!("expected Matched after drift recovery, got {other:?}"),
        }

        // 3. incomplete / unknown -> completed UNPHASED (not final_answer) -> task_complete => Unmatched
        let incomplete_then_unphased_completed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t3"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg_with_raw_status(Some("final_answer"), json!("incomplete"), "Truncated"),
            assistant_msg(None, "Unphased completed cannot clear incomplete"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t3"}}),
        ]);
        assert_eq!(
            match_codex_turn_from_bytes(&incomplete_then_unphased_completed, Some(sid), marker, 0),
            CodexMatchOutcome::Unmatched {
                reason: "incomplete_assistant_output"
            }
        );

        let unknown_then_unphased_completed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t3b"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg_with_raw_status(Some("final_answer"), json!(999), "Drifted"),
            assistant_msg(None, "Unphased completed cannot clear unknown drift"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t3b"}}),
        ]);
        assert_eq!(
            match_codex_turn_from_bytes(&unknown_then_unphased_completed, Some(sid), marker, 0),
            CodexMatchOutcome::Unmatched {
                reason: "unknown_assistant_status_format"
            }
        );

        // 4. incomplete -> completed EMPTY final_answer -> task_complete => Unmatched
        let incomplete_then_empty_completed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t4"}}),
            user_msg(&format!("{marker} run")),
            assistant_msg_with_raw_status(Some("final_answer"), json!("incomplete"), "Truncated"),
            assistant_msg(Some("final_answer"), "   "),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "t4",
                    "last_agent_message": "Fallback must not bypass"
                }
            }),
        ]);
        assert_eq!(
            match_codex_turn_from_bytes(&incomplete_then_empty_completed, Some(sid), marker, 0),
            CodexMatchOutcome::Unmatched {
                reason: "incomplete_assistant_output"
            }
        );
    }

    #[test]
    fn p_c1_1_non_string_status_values_fail_closed_as_format_drift() {
        let sid = "sid-pc1-status-type";
        let marker = "[pat&mat send mgr-pc1-type]";

        let bad_statuses = [
            json!({"state": "completed"}),
            json!(200),
            json!(["completed"]),
            json!(true),
            json!(null),
        ];

        for (idx, bad_status) in bad_statuses.into_iter().enumerate() {
            let turn_id = format!("t-bad-{idx}");
            let bytes = jsonl(&[
                session_meta_line(sid, "/repo"),
                json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": turn_id}}),
                user_msg(&format!("{marker} run")),
                assistant_msg_with_raw_status(
                    Some("final_answer"),
                    bad_status.clone(),
                    "Non-string status must fail closed",
                ),
                json!({
                    "type": "event_msg",
                    "payload": {
                        "type": "task_complete",
                        "turn_id": turn_id,
                        "last_agent_message": "Non-string status must fail closed"
                    }
                }),
            ]);
            assert_eq!(
                match_codex_turn_from_bytes(&bytes, Some(sid), marker, 0),
                CodexMatchOutcome::Unmatched {
                    reason: "unknown_assistant_status_format"
                },
                "expected non-string status {bad_status:?} to fail closed"
            );

            // Also ensure a non-string status AFTER an earlier completed final_answer invalidates it.
            let invalidate_bytes = jsonl(&[
                session_meta_line(sid, "/repo"),
                json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": turn_id}}),
                user_msg(&format!("{marker} run")),
                assistant_msg(Some("final_answer"), "Earlier valid final"),
                assistant_msg_with_raw_status(
                    Some("final_answer"),
                    bad_status.clone(),
                    "Later drifted status",
                ),
                json!({
                    "type": "event_msg",
                    "payload": {
                        "type": "task_complete",
                        "turn_id": turn_id,
                        "last_agent_message": "Earlier valid final"
                    }
                }),
            ]);
            assert_eq!(
                match_codex_turn_from_bytes(&invalidate_bytes, Some(sid), marker, 0),
                CodexMatchOutcome::Unmatched {
                    reason: "unknown_assistant_status_format"
                },
                "expected non-string status {bad_status:?} to invalidate prior final_answer"
            );
        }
    }

    #[test]
    fn p_c1_2_nested_event_families_pair_independently_and_support_failed_and_spawn_end() {
        let sid = "sid-pc1-nested-ok";
        let marker = "[pat&mat send mgr-pc1-ok]";

        // 1. collab_agent_spawn_begin -> collab_agent_spawn_end -> final -> task_complete => Matched
        let collab_spawn = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t1"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_spawn_begin", "turn_id": "t1", "call_id": "spawn-1"}}),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_spawn_end", "turn_id": "t1", "call_id": "spawn-1", "agent_id": "agent-1"}}),
            assistant_msg(Some("final_answer"), "Collab spawn finished"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t1", "last_agent_message": "Collab spawn finished"}}),
        ]);
        match match_codex_turn_from_bytes(&collab_spawn, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Collab spawn finished"));
            }
            other => panic!("expected Matched after collab_agent_spawn_end, got {other:?}"),
        }

        // 2. agent_spawn_begin -> agent_spawn_end (without ID) -> final -> task_complete => Matched
        let agent_spawn = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t2"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "agent_spawn_begin", "turn_id": "t2"}}),
            json!({"type": "event_msg", "payload": {"type": "agent_spawn_end", "turn_id": "t2"}}),
            assistant_msg(Some("final_answer"), "Agent spawn finished"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t2", "last_agent_message": "Agent spawn finished"}}),
        ]);
        match match_codex_turn_from_bytes(&agent_spawn, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Agent spawn finished"));
            }
            other => panic!("expected Matched after agent_spawn_end, got {other:?}"),
        }

        // 3. nested_task_started -> nested_task_failed -> final -> task_complete => Matched
        let nested_failed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t3"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "nested_task_started", "turn_id": "t3", "task_id": "nt-1"}}),
            json!({"type": "event_msg", "payload": {"type": "nested_task_failed", "turn_id": "t3", "task_id": "nt-1"}}),
            assistant_msg(Some("final_answer"), "Handled failed nested task"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t3", "last_agent_message": "Handled failed nested task"}}),
        ]);
        match match_codex_turn_from_bytes(&nested_failed, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Handled failed nested task"));
            }
            other => panic!("expected Matched after nested_task_failed, got {other:?}"),
        }

        // 4. collab_agent_wait_begin -> collab_agent_wait_end -> final -> task_complete => Matched
        let collab_wait = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t4"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_wait_begin", "turn_id": "t4", "call_id": "wait-1"}}),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_wait_end", "turn_id": "t4", "call_id": "wait-1"}}),
            assistant_msg(Some("final_answer"), "Wait completed"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t4", "last_agent_message": "Wait completed"}}),
        ]);
        match match_codex_turn_from_bytes(&collab_wait, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Wait completed"));
            }
            other => panic!("expected Matched after collab_agent_wait_end, got {other:?}"),
        }

        // 5. subagent_started -> subagent_failed -> final -> task_complete => Matched
        let subagent_failed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t5"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t5", "subagent_id": "sa-fail"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_failed", "turn_id": "t5", "subagent_id": "sa-fail"}}),
            assistant_msg(Some("final_answer"), "Handled failed subagent"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t5", "last_agent_message": "Handled failed subagent"}}),
        ]);
        match match_codex_turn_from_bytes(&subagent_failed, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Handled failed subagent"));
            }
            other => panic!("expected Matched after subagent_failed, got {other:?}"),
        }

        // 6. Interrupt / failure still takes precedence over pending nested subtasks.
        let abort_with_open_subtask = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t6"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t6", "subagent_id": "sa-open"}}),
            json!({"type": "event_msg", "payload": {"type": "turn_aborted", "turn_id": "t6"}}),
        ]);
        match match_codex_turn_from_bytes(&abort_with_open_subtask, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, .. } => {
                assert_eq!(kind, AutoResultKind::Interrupted);
            }
            other => panic!("expected Interrupted precedence, got {other:?}"),
        }
    }

    #[test]
    fn p_c1_2_two_subtasks_wrong_id_duplicate_end_and_other_turn_end_keep_in_progress() {
        let sid = "sid-pc1-nested-hold";
        let marker = "[pat&mat send mgr-pc1-hold]";

        // 1. Two subtasks started, only one finished => InProgress
        let two_started_one_ended = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t1"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t1", "subagent_id": "sa-1"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t1", "subagent_id": "sa-2"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_completed", "turn_id": "t1", "subagent_id": "sa-1"}}),
            assistant_msg(Some("final_answer"), "Waiting on second subagent"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t1"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&two_started_one_ended, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 2. Duplicate end of sa-1 MUST NOT release sa-2 => InProgress
        let duplicate_end = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t2"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t2", "subagent_id": "sa-1"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t2", "subagent_id": "sa-2"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_completed", "turn_id": "t2", "subagent_id": "sa-1"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_completed", "turn_id": "t2", "subagent_id": "sa-1"}}),
            assistant_msg(Some("final_answer"), "Duplicate end must not release sa-2"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t2"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&duplicate_end, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 3. Wrong ID end MUST NOT release sa-1 => InProgress
        let wrong_id_end = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t3"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t3", "subagent_id": "sa-1"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_completed", "turn_id": "t3", "subagent_id": "sa-wrong"}}),
            assistant_msg(Some("final_answer"), "Wrong ID must not release sa-1"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t3"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&wrong_id_end, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 4. End event from another turn_id MUST NOT release current turn's task (both keyed and unkeyed) => InProgress
        let other_turn_keyed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t4"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "nested_task_started", "turn_id": "t4", "task_id": "nt-1"}}),
            json!({"type": "event_msg", "payload": {"type": "nested_task_completed", "turn_id": "t-other", "task_id": "nt-1"}}),
            assistant_msg(Some("final_answer"), "Other turn end must be ignored"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t4"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&other_turn_keyed, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        let other_turn_unkeyed = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t5"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "nested_task_started", "turn_id": "t5"}}),
            json!({"type": "event_msg", "payload": {"type": "nested_task_completed", "turn_id": "t-other"}}),
            assistant_msg(
                Some("final_answer"),
                "Other turn unkeyed end must be ignored",
            ),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t5"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&other_turn_unkeyed, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 5. Even without `task_started`, mismatched turn_id on start vs end MUST NOT release!
        let other_turn_without_task_started = jsonl(&[
            session_meta_line(sid, "/repo"),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t6", "subagent_id": "sa-6"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_completed", "turn_id": "t-other", "subagent_id": "sa-6"}}),
            assistant_msg(Some("final_answer"), "Mismatched turn without task_started"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t6"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&other_turn_without_task_started, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 6. Keyed start vs unkeyed end (and unkeyed start vs keyed end) MUST NOT cross-release!
        let keyed_start_unkeyed_end = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t7"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t7", "subagent_id": "sa-7"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_completed", "turn_id": "t7"}}),
            assistant_msg(
                Some("final_answer"),
                "Unkeyed end must not release keyed start",
            ),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t7"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&keyed_start_unkeyed_end, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        let unkeyed_start_keyed_end = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t8"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t8"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_completed", "turn_id": "t8", "subagent_id": "sa-unrelated"}}),
            assistant_msg(
                Some("final_answer"),
                "Keyed end must not release unkeyed start",
            ),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t8"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&unkeyed_start_keyed_end, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 7. Open collab_agent_wait_begin without matching wait_end holds in InProgress.
        let open_wait = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t9"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_wait_begin", "turn_id": "t9", "call_id": "w-9"}}),
            assistant_msg(Some("final_answer"), "Wait still open"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t9"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&open_wait, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));
    }

    #[test]
    fn p_c1_2_spawn_end_and_wait_end_never_release_open_function_call_or_other_families() {
        let sid = "sid-pc1-cross-family";
        let marker = "[pat&mat send mgr-pc1-xf]";

        // 1. Open keyed function_call encountering unrelated spawn_end & collab_agent_wait_end => InProgress
        let keyed_fc = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t1"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "response_item", "payload": {"type": "function_call", "name": "spawn_agent", "call_id": "fc-1"}}),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_spawn_end", "turn_id": "t1", "call_id": "fc-1"}}),
            json!({"type": "event_msg", "payload": {"type": "agent_spawn_end", "turn_id": "t1", "call_id": "fc-1"}}),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_wait_end", "turn_id": "t1", "call_id": "fc-1"}}),
            assistant_msg(Some("final_answer"), "Function call still pending"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t1"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&keyed_fc, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 2. Open unkeyed function_call encountering unrelated spawn_end & collab_agent_wait_end => InProgress
        let unkeyed_fc = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t2"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "response_item", "payload": {"type": "function_call", "name": "spawn_agent"}}),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_spawn_end", "turn_id": "t2"}}),
            json!({"type": "event_msg", "payload": {"type": "agent_spawn_end", "turn_id": "t2"}}),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_wait_end", "turn_id": "t2"}}),
            assistant_msg(Some("final_answer"), "Unkeyed function call still pending"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t2"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&unkeyed_fc, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 3. spawn_end MUST NOT cancel an active subagent_started or nested_task_started (even same ID or unkeyed)
        let spawn_end_vs_subagent = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t3"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_spawn_begin", "turn_id": "t3", "call_id": "shared-1"}}),
            json!({"type": "event_msg", "payload": {"type": "subagent_started", "turn_id": "t3", "subagent_id": "shared-1"}}),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_spawn_end", "turn_id": "t3", "call_id": "shared-1"}}),
            json!({"type": "event_msg", "payload": {"type": "agent_spawn_end", "turn_id": "t3", "call_id": "shared-1"}}),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_wait_end", "turn_id": "t3", "call_id": "shared-1"}}),
            assistant_msg(
                Some("final_answer"),
                "Subagent still running after spawn_end",
            ),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t3"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&spawn_end_vs_subagent, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 4. collab_agent_wait_end without wait_begin MUST NOT release open nested_task_started => InProgress
        let wait_end_vs_nested = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t4"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "event_msg", "payload": {"type": "nested_task_started", "turn_id": "t4"}}),
            json!({"type": "event_msg", "payload": {"type": "collab_agent_wait_end", "turn_id": "t4"}}),
            assistant_msg(Some("final_answer"), "Nested task still open"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t4"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&wait_end_vs_nested, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        // 5. Keyed function_call closes cleanly ONLY when matching function_call_output arrives!
        let fc_wrong_then_right = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t5"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "response_item", "payload": {"type": "function_call", "name": "spawn_agent", "call_id": "fc-1"}}),
            json!({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "fc-wrong"}}),
            assistant_msg(Some("final_answer"), "Still waiting for fc-1"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t5"}}),
        ]);
        assert!(matches!(
            match_codex_turn_from_bytes(&fc_wrong_then_right, Some(sid), marker, 0),
            CodexMatchOutcome::InProgress { .. }
        ));

        let fc_matched = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t6"}}),
            user_msg(&format!("{marker} run")),
            json!({"type": "response_item", "payload": {"type": "function_call", "name": "spawn_agent", "call_id": "fc-1"}}),
            json!({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "fc-1", "output": "done"}}),
            assistant_msg(Some("final_answer"), "Subagent call finished"),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t6", "last_agent_message": "Subagent call finished"}}),
        ]);
        match match_codex_turn_from_bytes(&fc_matched, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Subagent call finished"));
            }
            other => panic!("expected Matched after matching function_call_output, got {other:?}"),
        }
    }

    #[test]
    fn batch3_p_w3_streaming_final_answer_followed_by_unphased_completed_stays_in_progress_and_empty_turn_id_ignored()
     {
        let sid = "sid-batch3-pw3";
        let marker = "[pat&mat send mgr-b3-pw3]";

        // 1. Streaming `final_answer` (`in_progress`) followed by an unphased `completed` message
        //    MUST NOT clear `streaming_in_progress` or write `turn_unphased_assistant` -> stays InProgress!
        let streaming_then_unphased = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "t-stream"}}),
            user_msg(&format!("{marker} stream test")),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "phase": "final_answer",
                    "status": "in_progress",
                    "content": [{"type": "output_text", "text": "Partial stream..."}]
                }
            }),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": "Unphased interim note"}]
                }
            }),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t-stream"}}),
        ]);
        assert!(
            matches!(
                match_codex_turn_from_bytes(&streaming_then_unphased, Some(sid), marker, 0),
                CodexMatchOutcome::InProgress { .. }
            ),
            "P-W3: unphased completed assistant message must not clear streaming_in_progress"
        );

        // 2. Empty string `turn_id: ""` on task_started/task_complete/turn_aborted must be treated
        //    as absent (None) rather than polluting `matched_turn_id` or failing compatibility!
        let empty_tid_complete = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": ""}}),
            user_msg(&format!("{marker} empty turn id")),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "   "}}),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "phase": "final_answer",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": "Clean result despite empty turn_id"}]
                }
            }),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": ""}}),
        ]);
        match match_codex_turn_from_bytes(&empty_tid_complete, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Clean result despite empty turn_id"));
                assert_eq!(evidence.turn_id, None);
            }
            other => panic!("expected Matched for empty turn_id completion, got {other:?}"),
        }

        let matched_tid_empty_complete = jsonl(&[
            session_meta_line(sid, "/repo"),
            json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-real"}}),
            user_msg(&format!("{marker} real turn id")),
            json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "phase": "final_answer",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": "Completed with blank event turn_id"}]
                }
            }),
            json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": ""}}),
        ]);
        match match_codex_turn_from_bytes(&matched_tid_empty_complete, Some(sid), marker, 0) {
            CodexMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Completed with blank event turn_id"));
                assert_eq!(evidence.turn_id.as_deref(), Some("turn-real"));
            }
            other => {
                panic!("expected Matched when task_complete carries empty turn_id, got {other:?}")
            }
        }
    }
}
